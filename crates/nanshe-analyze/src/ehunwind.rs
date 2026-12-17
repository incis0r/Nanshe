//! Linux: odwijanie stosu wątku czekającego w jądrze po tablicach `.eh_frame` modułów zmapowanych w procesie
//! (x86_64 i aarch64). Jądro udostępnia bez wstrzymywania wątku tylko wskaźnik stosu i adres instrukcji, więc
//! pozostałe rejestry są na początku nieznane: ramka, której reguły potrzebują nieznanego rejestru (wskaźnik
//! ramki, na arm64 rejestr powrotu w funkcji, która go nie zapisała), kończy odwijanie z powodem, a nie zgadywaniem.
//! Odwijanie daje to, czego nie daje przeszukanie stosu (`stackscan`): adres powrotu do pamięci bez pliku, która
//! nie jest wykonywalna (kod ukryty na czas uśpienia), i informację, że stos doszedł do dna przez same moduły.
//!
//! Wszystko, co tu jest czytane (nagłówek ELF, tablica wyszukiwania, opisy ramek, stos), pochodzi z pamięci
//! badanego procesu i jest niezaufane: każda długość i każdy licznik mają limit, a nieznana instrukcja albo
//! wyrażenie DWARF kończy odwijanie wątku.
use nanshe_core::Region;
use std::collections::HashMap;

/// Najwięcej ramek jednego stosu.
pub const MAX_FRAMES: usize = 64;
/// Najwięcej instrukcji opisu jednej ramki (wspólny opis i opis funkcji razem).
const MAX_CFI_OPS: usize = 4096;
/// Największy opis ramki (CIE albo FDE) czytany z pamięci.
const MAX_ENTRY: u64 = 64 << 10;
const MAX_PHDRS: u64 = 64;
/// Największa liczba funkcji w tablicy wyszukiwania jednego modułu.
const MAX_FDES: u64 = 8 << 20;
/// Największa odległość wskaźnika stosu od początku odwijania.
const MAX_STACK_SPAN: u64 = 64 << 20;
const MAX_SAVED_STATES: usize = 16;
/// Ile modułów wstecz szukamy początku pliku ELF od regionu z kodem.
const MAX_MODULE_REGIONS: usize = 32;

/// Budżet pamięci podręcznej jednego odwijacza. Badany proces może spreparować tablice tak, by każda
/// ramka wskazywała inny CIE, a wątków bywają setki; bez limitu pamięć rosłaby wraz z ich liczbą.
const MAX_CACHED_ENTRIES: usize = 4096;
const MAX_CACHED_BYTES: usize = 4 << 20;
/// Liczba śledzonych rejestrów DWARF (x86_64: 0-16, aarch64: 0-31); reguły dla dalszych są pomijane.
const NREG: usize = 34;
const PT_LOAD: u32 = 1;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;

type Mem<'a> = &'a dyn Fn(u64, &mut [u8]) -> bool;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    /// Adres instrukcji wątku nie leży w kodzie z pliku: jego stanu nie da się ocenić tą drogą.
    NotWaiting,
    /// Stos odwinięty do dna: każda ramka wraca do kodu z pliku.
    Complete { frames: usize },
    /// Pierwszy adres powrotu do pamięci bez pliku.
    Foreign { addr: u64, frames: usize },
    /// Odwijanie porzucone (stały token powodu, wspólny z pozostałymi sposobami badania stosów).
    Abandoned(&'static str),
}

#[derive(Clone, Copy, PartialEq)]
enum Arch {
    X64,
    Arm64,
}
impl Arch {
    fn sp(self) -> usize {
        match self {
            Arch::X64 => 7,
            Arch::Arm64 => 31,
        }
    }
}

/// Tablica wyszukiwania `.eh_frame_hdr` jednego modułu.
#[derive(Clone, Copy)]
struct Table {
    hdr: u64,
    table: u64,
    count: u64,
    enc: u8,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Rule {
    Undefined,
    Same,
    /// wartość leży w pamięci pod CFA + N
    Offset(i64),
    /// wartość to CFA + N
    ValOffset(i64),
    Reg(usize),
    /// wyrażenie DWARF: nieobsługiwane, rejestr staje się nieznany
    Unsupported,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Cfa {
    RegOff(usize, i64),
    Unsupported,
}

#[derive(Clone, PartialEq, Debug)]
struct Row {
    cfa: Cfa,
    rules: [Rule; NREG],
    ra: usize,
}

#[derive(Clone)]
struct Cie {
    code_align: u64,
    data_align: i64,
    ra: usize,
    fde_enc: u8,
    has_aug: bool,
    /// instrukcje początkowe (kopia z pamięci procesu)
    init: Vec<u8>,
}

/// Kursor po buforze skopiowanym z pamięci procesu; `addr` to adres pierwszego bajtu bufora.
struct Cur<'b> {
    buf: &'b [u8],
    pos: usize,
    addr: u64,
}
impl Cur<'_> {
    fn at(&self) -> u64 {
        self.addr.wrapping_add(self.pos as u64)
    }
    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let s = self.buf.get(self.pos..self.pos.checked_add(N)?)?;
        self.pos += N;
        s.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u64> {
        self.take().map(|b| u16::from_le_bytes(b) as u64)
    }
    fn u32(&mut self) -> Option<u64> {
        self.take().map(|b| u32::from_le_bytes(b) as u64)
    }
    fn u64(&mut self) -> Option<u64> {
        self.take().map(u64::from_le_bytes)
    }
    fn uleb(&mut self) -> Option<u64> {
        let (mut v, mut shift) = (0u64, 0u32);
        loop {
            let b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as u64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                return Some(v);
            }
            if shift > 70 {
                return None;
            }
        }
    }
    fn sleb(&mut self) -> Option<i64> {
        let (mut v, mut shift) = (0i64, 0u32);
        loop {
            let b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as i64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                return Some(v);
            }
            if shift > 70 {
                return None;
            }
        }
    }
    fn skip(&mut self, n: u64) -> Option<()> {
        let end = self.pos.checked_add(usize::try_from(n).ok()?)?;
        if end > self.buf.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }
    /// Wskaźnik w kodowaniu `DW_EH_PE_*`. `data`: baza dla kodowania względem danych; `mem`: do odczytu pośredniego.
    fn encoded(&mut self, enc: u8, data: u64, mem: Mem) -> Option<u64> {
        if enc == 0xff {
            return None;
        }
        let here = self.at();
        let raw = match enc & 0x0f {
            0x00 | 0x04 => self.u64()?,
            0x01 => self.uleb()?,
            0x02 => self.u16()?,
            0x03 => self.u32()?,
            0x09 => self.sleb()? as u64,
            0x0a => self.take().map(|b| i16::from_le_bytes(b) as i64 as u64)?,
            0x0b => self.take().map(|b| i32::from_le_bytes(b) as i64 as u64)?,
            0x0c => self.u64()?,
            _ => return None,
        };
        let v = match enc & 0x70 {
            0x00 => raw,
            0x10 => here.wrapping_add(raw),
            0x30 => data.wrapping_add(raw),
            _ => return None,
        };
        if enc & 0x80 != 0 {
            let mut b = [0u8; 8];
            return mem(v, &mut b).then(|| u64::from_le_bytes(b));
        }
        Some(v)
    }
}

fn read<const N: usize>(mem: Mem, addr: u64) -> Option<[u8; N]> {
    let mut b = [0u8; N];
    mem(addr, &mut b).then_some(b)
}

/// Opis ramki (CIE albo FDE) pod adresem: (adres pola identyfikatora, treść od tego pola do końca wpisu).
fn entry(mem: Mem, addr: u64) -> Option<(u64, Vec<u8>)> {
    let len = u32::from_le_bytes(read(mem, addr)?) as u64;
    // 0xffffffff: wpis 64-bitowy, w `.eh_frame` praktycznie niespotykany; zero: znacznik końca
    if !(4..=MAX_ENTRY).contains(&len) {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    mem(addr.checked_add(4)?, &mut buf).then_some((addr + 4, buf))
}

fn cie(mem: Mem, addr: u64) -> Option<Cie> {
    let (at, buf) = entry(mem, addr)?;
    let mut c = Cur { buf: &buf, pos: 0, addr: at };
    if c.u32()? != 0 {
        return None;
    }
    let version = c.u8()?;
    if version != 1 && version != 3 {
        return None;
    }
    let mut aug = Vec::new();
    loop {
        let b = c.u8()?;
        if b == 0 {
            break;
        }
        if aug.len() >= 8 {
            return None;
        }
        aug.push(b);
    }
    let code_align = c.uleb()?;
    let data_align = c.sleb()?;
    let ra = if version == 1 { c.u8()? as u64 } else { c.uleb()? };
    let mut fde_enc = 0u8;
    let has_aug = aug.first() == Some(&b'z');
    if has_aug {
        let n = c.uleb()?;
        let end = c.pos.checked_add(usize::try_from(n).ok()?)?;
        for ch in &aug[1..] {
            match ch {
                b'R' => fde_enc = c.u8()?,
                b'L' => {
                    c.u8()?;
                }
                b'P' => {
                    let enc = c.u8()?;
                    // sam wskaźnik nas nie obchodzi; odczyt pośredni nie jest tu wykonywany
                    c.encoded(enc & 0x7f, 0, &|_, _| false)?;
                }
                // S: ramka obsługi sygnału; B, G: znaczniki arm64 bez danych
                b'S' | b'B' | b'G' => {}
                _ => return None,
            }
        }
        if end > buf.len() || c.pos > end {
            return None;
        }
        c.pos = end;
    } else if !aug.is_empty() {
        return None;
    }
    if code_align == 0 || code_align > 16 || data_align == 0 || !(-16..=16).contains(&data_align) || ra as usize >= NREG {
        return None;
    }
    Some(Cie { code_align, data_align, ra: ra as usize, fde_enc, has_aug, init: buf[c.pos..].to_vec() })
}

/// Wykonuje instrukcje opisu ramki do adresu `target`. `loc`: adres początku funkcji.
#[allow(clippy::too_many_arguments)]
fn run(
    code: &[u8],
    at: u64,
    c: &Cie,
    arch: Arch,
    row: &mut Row,
    initial: Option<&Row>,
    mut loc: u64,
    target: u64,
    ops: &mut usize,
) -> Option<()> {
    let mut cur = Cur { buf: code, pos: 0, addr: at };
    let mut saved: Vec<Row> = Vec::new();
    let none: Mem = &|_, _| false;
    let set = |row: &mut Row, reg: u64, rule: Rule| {
        if let Some(slot) = usize::try_from(reg).ok().and_then(|r| row.rules.get_mut(r)) {
            *slot = rule;
        }
    };
    let reg_of = |r: u64| usize::try_from(r).ok().filter(|r| *r < NREG);
    while !cur.done() {
        *ops += 1;
        if *ops > MAX_CFI_OPS {
            return None;
        }
        let op = cur.u8()?;
        let advance = |loc: &mut u64, delta: u64| -> bool {
            let next = loc.wrapping_add(delta.wrapping_mul(c.code_align));
            if next > target {
                return false;
            }
            *loc = next;
            true
        };
        match op >> 6 {
            1 => {
                if !advance(&mut loc, (op & 0x3f) as u64) {
                    return Some(());
                }
                continue;
            }
            2 => {
                let off = cur.uleb()? as i64;
                set(row, (op & 0x3f) as u64, Rule::Offset(off.wrapping_mul(c.data_align)));
                continue;
            }
            3 => {
                let r = (op & 0x3f) as u64;
                let rule = initial.and_then(|i| i.rules.get(r as usize).copied()).unwrap_or(Rule::Same);
                set(row, r, rule);
                continue;
            }
            _ => {}
        }
        match op {
            0x00 => {}
            0x01 => {
                let a = cur.encoded(c.fde_enc, 0, none)?;
                if a > target {
                    return Some(());
                }
                loc = a;
            }
            0x02 => {
                let d = cur.u8()? as u64;
                if !advance(&mut loc, d) {
                    return Some(());
                }
            }
            0x03 => {
                let d = cur.u16()?;
                if !advance(&mut loc, d) {
                    return Some(());
                }
            }
            0x04 => {
                let d = cur.u32()?;
                if !advance(&mut loc, d) {
                    return Some(());
                }
            }
            0x05 => {
                let (r, off) = (cur.uleb()?, cur.uleb()? as i64);
                set(row, r, Rule::Offset(off.wrapping_mul(c.data_align)));
            }
            0x06 => {
                let r = cur.uleb()?;
                let rule = initial.and_then(|i| usize::try_from(r).ok().and_then(|r| i.rules.get(r).copied())).unwrap_or(Rule::Same);
                set(row, r, rule);
            }
            0x07 => {
                let r = cur.uleb()?;
                set(row, r, Rule::Undefined);
            }
            0x08 => {
                let r = cur.uleb()?;
                set(row, r, Rule::Same);
            }
            0x09 => {
                let (r, from) = (cur.uleb()?, cur.uleb()?);
                set(row, r, reg_of(from).map(Rule::Reg).unwrap_or(Rule::Unsupported));
            }
            0x0a => {
                if saved.len() >= MAX_SAVED_STATES {
                    return None;
                }
                saved.push(row.clone());
            }
            0x0b => *row = saved.pop()?,
            0x0c => {
                let (r, off) = (cur.uleb()?, cur.uleb()? as i64);
                row.cfa = reg_of(r).map(|r| Cfa::RegOff(r, off)).unwrap_or(Cfa::Unsupported);
            }
            0x0d => {
                let r = cur.uleb()?;
                row.cfa = match (reg_of(r), row.cfa) {
                    (Some(r), Cfa::RegOff(_, off)) => Cfa::RegOff(r, off),
                    _ => Cfa::Unsupported,
                };
            }
            0x0e => {
                let off = cur.uleb()? as i64;
                row.cfa = match row.cfa {
                    Cfa::RegOff(r, _) => Cfa::RegOff(r, off),
                    Cfa::Unsupported => Cfa::Unsupported,
                };
            }
            0x0f => {
                let n = cur.uleb()?;
                cur.skip(n)?;
                row.cfa = Cfa::Unsupported;
            }
            0x10 | 0x16 => {
                let r = cur.uleb()?;
                let n = cur.uleb()?;
                cur.skip(n)?;
                set(row, r, Rule::Unsupported);
            }
            0x11 => {
                let (r, off) = (cur.uleb()?, cur.sleb()?);
                set(row, r, Rule::Offset(off.wrapping_mul(c.data_align)));
            }
            0x12 => {
                let (r, off) = (cur.uleb()?, cur.sleb()?);
                row.cfa = reg_of(r).map(|r| Cfa::RegOff(r, off.wrapping_mul(c.data_align))).unwrap_or(Cfa::Unsupported);
            }
            0x13 => {
                let off = cur.sleb()?.wrapping_mul(c.data_align);
                row.cfa = match row.cfa {
                    Cfa::RegOff(r, _) => Cfa::RegOff(r, off),
                    Cfa::Unsupported => Cfa::Unsupported,
                };
            }
            0x14 => {
                let (r, off) = (cur.uleb()?, cur.uleb()? as i64);
                set(row, r, Rule::ValOffset(off.wrapping_mul(c.data_align)));
            }
            0x15 => {
                let (r, off) = (cur.uleb()?, cur.sleb()?);
                set(row, r, Rule::ValOffset(off.wrapping_mul(c.data_align)));
            }
            // arm64: przełączenie stanu podpisu adresu powrotu; podpis i tak jest zdejmowany maską
            0x2c | 0x2d if arch == Arch::Arm64 => {}
            0x2e => {
                cur.uleb()?;
            }
            0x2f => {
                let (r, off) = (cur.uleb()?, cur.uleb()? as i64);
                set(row, r, Rule::Offset(off.wrapping_neg().wrapping_mul(c.data_align)));
            }
            _ => return None,
        }
    }
    Some(())
}

/// Odwijanie stosów wątków jednego procesu; tablice modułów, opisy wspólne i wiersze reguł są zapamiętywane.
pub struct Unwinder<'a> {
    mem: Mem<'a>,
    regions: &'a [Region],
    arch: Arch,
    tables: HashMap<u64, Option<Table>>,
    cies: HashMap<u64, Option<Cie>>,
    rows: HashMap<u64, Result<Row, &'static str>>,
    cached_bytes: usize,
}

impl<'a> Unwinder<'a> {
    /// `None` dla architektury, której ten kod nie obsługuje.
    pub fn new(mem: Mem<'a>, regions: &'a [Region], arch: &str) -> Option<Self> {
        let arch = if arch == "x86_64" {
            Arch::X64
        } else if arch == "aarch64" || arch == "arm64" {
            Arch::Arm64
        } else {
            return None;
        };
        Some(Unwinder { mem, regions, arch, tables: HashMap::new(), cies: HashMap::new(), rows: HashMap::new(), cached_bytes: 0 })
    }

    fn region_index(&self, addr: u64) -> Option<usize> {
        let i = self.regions.partition_point(|r| r.base <= addr).checked_sub(1)?;
        (addr < self.regions[i].base.saturating_add(self.regions[i].size)).then_some(i)
    }

    /// Początek pliku ELF, do którego należy region `i`: najniższy z poprzedzających regionów tego samego pliku.
    fn module_base(&self, i: usize) -> u64 {
        let path = self.regions[i].backing.as_deref();
        let mut base = self.regions[i].base;
        if path.is_none() {
            return base;
        }
        for r in self.regions[..i].iter().rev().take(MAX_MODULE_REGIONS) {
            match r.backing.as_deref() {
                p if p == path => base = r.base,
                // pamięć bez pliku między segmentami jednego modułu (.bss) nie przerywa szukania
                None => {}
                Some(_) => break,
            }
        }
        base
    }

    fn table(&self, base: u64) -> Option<Table> {
        let mem = self.mem;
        let h: [u8; 64] = read(mem, base)?;
        // ELF 64-bitowy, kolejność bajtów little-endian
        if h[..4] != *b"\x7fELF" || h[4] != 2 || h[5] != 1 {
            return None;
        }
        let phoff = u64::from_le_bytes(h[0x20..0x28].try_into().ok()?);
        let phentsize = u16::from_le_bytes([h[0x36], h[0x37]]) as u64;
        let phnum = (u16::from_le_bytes([h[0x38], h[0x39]]) as u64).min(MAX_PHDRS);
        if phentsize < 56 || phoff > (1 << 20) {
            return None;
        }
        let (mut low, mut hdr_vaddr) = (u64::MAX, None);
        for n in 0..phnum {
            let p: [u8; 56] = read(mem, base.checked_add(phoff)?.checked_add(n * phentsize)?)?;
            let vaddr = u64::from_le_bytes(p[0x10..0x18].try_into().ok()?);
            match u32::from_le_bytes(p[..4].try_into().ok()?) {
                PT_LOAD => low = low.min(vaddr & !0xfff),
                PT_GNU_EH_FRAME => hdr_vaddr = Some(vaddr),
                _ => {}
            }
        }
        if low == u64::MAX {
            return None;
        }
        let hdr = base.wrapping_sub(low).wrapping_add(hdr_vaddr?);
        let head: [u8; 4] = read(mem, hdr)?;
        if head[0] != 1 {
            return None;
        }
        let mut raw = [0u8; 32];
        if !mem(hdr.checked_add(4)?, &mut raw) {
            return None;
        }
        let mut c = Cur { buf: &raw, pos: 0, addr: hdr + 4 };
        c.encoded(head[1], hdr, mem)?;
        let count = c.encoded(head[2], hdr, mem)?;
        // tablica musi mieć wpisy stałej szerokości, inaczej nie da się jej przeszukiwać połowieniem
        if count == 0 || count > MAX_FDES || !matches!(head[3] & 0x0f, 0x03 | 0x04 | 0x0b | 0x0c) || head[3] & 0x80 != 0 {
            return None;
        }
        Some(Table { hdr, table: c.at(), count, enc: head[3] })
    }

    /// Adres opisu funkcji (FDE) obejmującej `pc` według tablicy wyszukiwania.
    fn fde_for(&self, t: Table, pc: u64) -> Option<u64> {
        let width: u64 = if matches!(t.enc & 0x0f, 0x03 | 0x0b) { 4 } else { 8 };
        let pair = |i: u64| -> Option<(u64, u64)> {
            let at = t.table.checked_add(i.checked_mul(2 * width)?)?;
            let mut raw = [0u8; 16];
            let buf = &mut raw[..(2 * width) as usize];
            if !(self.mem)(at, buf) {
                return None;
            }
            let mut c = Cur { buf, pos: 0, addr: at };
            Some((c.encoded(t.enc, t.hdr, self.mem)?, c.encoded(t.enc, t.hdr, self.mem)?))
        };
        // największy wpis o adresie początkowym nie większym niż pc
        let (mut lo, mut hi) = (0u64, t.count);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if pair(mid)?.0 <= pc {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let (start, fde) = pair(lo)?;
        (start <= pc).then_some(fde)
    }

    /// Wiersz reguł dla adresu `pc` w module o początku `base`.
    fn row(&mut self, base: u64, pc: u64) -> Result<Row, &'static str> {
        if let Some(r) = self.rows.get(&pc) {
            return r.clone();
        }
        let r = self.row_uncached(base, pc);
        if self.rows.len() < MAX_CACHED_ENTRIES {
            self.rows.insert(pc, r.clone());
        }
        r
    }

    fn row_uncached(&mut self, base: u64, pc: u64) -> Result<Row, &'static str> {
        let table = match self.tables.get(&base) {
            Some(t) => *t,
            None => {
                let t = self.table(base);
                self.tables.insert(base, t);
                t
            }
        };
        let table = table.ok_or("no-table")?;
        let fde_addr = self.fde_for(table, pc).ok_or("no-table")?;
        let mem = self.mem;
        let (at, buf) = entry(mem, fde_addr).ok_or("unwind-info")?;
        let mut c = Cur { buf: &buf, pos: 0, addr: at };
        let back = c.u32().ok_or("unwind-info")?;
        if back == 0 {
            return Err("unwind-info");
        }
        let cie_addr = at.wrapping_sub(back);
        let cie = match self.cies.get(&cie_addr) {
            Some(c) => c.clone(),
            None => {
                let parsed = cie(mem, cie_addr);
                // Przy wyczerpanym budżecie CIE jest nadal rozbierany, tylko nie trafia do pamięci
                // podręcznej: wynik się nie zmienia, rośnie jedynie koszt powtórnego rozbioru.
                let cost = parsed.as_ref().map_or(0, |c| c.init.len());
                if self.cies.len() < MAX_CACHED_ENTRIES && self.cached_bytes + cost <= MAX_CACHED_BYTES {
                    self.cached_bytes += cost;
                    self.cies.insert(cie_addr, parsed.clone());
                }
                parsed
            }
        };
        let cie = cie.ok_or("unwind-info")?;
        let begin = c.encoded(cie.fde_enc, 0, mem).ok_or("unwind-info")?;
        let range = c.encoded(cie.fde_enc & 0x0f, 0, mem).ok_or("unwind-info")?;
        // dziura między funkcjami: tablica wskazała poprzednią funkcję, która tego adresu nie obejmuje
        if pc < begin || pc - begin >= range {
            return Err("no-table");
        }
        if cie.has_aug {
            let n = c.uleb().ok_or("unwind-info")?;
            c.skip(n).ok_or("unwind-info")?;
        }
        let mut row = Row { cfa: Cfa::Unsupported, rules: [Rule::Same; NREG], ra: cie.ra };
        let mut ops = 0usize;
        // instrukcje początkowe wspólnego opisu obowiązują od początku funkcji, więc wykonują się w całości
        run(&cie.init, 0, &cie, self.arch, &mut row, None, 0, u64::MAX, &mut ops).ok_or("unwind-info")?;
        let initial = row.clone();
        let code_at = c.at();
        run(&buf[c.pos..], code_at, &cie, self.arch, &mut row, Some(&initial), begin, pc, &mut ops).ok_or("unwind-info")?;
        Ok(row)
    }

    /// Odwija stos wątku o adresie instrukcji `pc` i wskaźniku stosu `sp` do pierwszego adresu powrotu do pamięci
    /// bez pliku albo do dna stosu.
    pub fn unwind(&mut self, pc: u64, sp: u64) -> Outcome {
        use Outcome::Abandoned;
        if sp == 0 || !sp.is_multiple_of(8) {
            return Outcome::NotWaiting;
        }
        let mut regs: [Option<u64>; NREG] = [None; NREG];
        regs[self.arch.sp()] = Some(sp);
        let (mut pc, mut cur_sp) = (pc, sp);
        for frames in 0..MAX_FRAMES {
            let Some(i) = self.region_index(pc) else {
                return if frames == 0 { Outcome::NotWaiting } else { Abandoned("outside-map") };
            };
            let r = &self.regions[i];
            let module = r.backing.is_some() || crate::detectors::is_kernel_special(r);
            if !module {
                return if frames == 0 { Outcome::NotWaiting } else { Outcome::Foreign { addr: pc, frames } };
            }
            let base = self.module_base(i);
            // adres powrotu wskazuje instrukcję za wywołaniem; reguły bierzemy dla samego wywołania
            let lookup = if frames == 0 { pc } else { pc - 1 };
            let row = match self.row(base, lookup) {
                Ok(r) => r,
                Err(why) => return Abandoned(why),
            };
            // pierwsza funkcja wątku nie ma dokąd wracać: jej adres powrotu jest w opisie nieokreślony
            if row.rules[row.ra] == Rule::Undefined {
                return Outcome::Complete { frames };
            }
            let cfa = match row.cfa {
                Cfa::RegOff(reg, off) => match regs[reg] {
                    Some(v) => v.wrapping_add(off as u64),
                    None => return Abandoned("register-unknown"),
                },
                Cfa::Unsupported => return Abandoned("unwind-info"),
            };
            // Stos rośnie w dół: po odwinięciu ramki wskaźnik musi być wyżej, wyrównany i niedaleko. Wyjątek to
            // pierwsza ramka na arm64: funkcja, która niczego nie odłożyła na stos, ma CFA równe wskaźnikowi stosu.
            if cfa < cur_sp || (cfa == cur_sp && frames > 0) || !cfa.is_multiple_of(8) || cfa - sp > MAX_STACK_SPAN {
                return Abandoned("stack-bounds");
            }
            let mut next = [None; NREG];
            for (n, rule) in row.rules.iter().enumerate() {
                next[n] = match *rule {
                    Rule::Same => regs[n],
                    Rule::Undefined | Rule::Unsupported => None,
                    Rule::Reg(from) => regs[from],
                    Rule::ValOffset(off) => Some(cfa.wrapping_add(off as u64)),
                    Rule::Offset(off) => match read::<8>(self.mem, cfa.wrapping_add(off as u64)) {
                        Some(b) => Some(u64::from_le_bytes(b)),
                        None if n == row.ra => return Abandoned("stack-read"),
                        None => None,
                    },
                };
            }
            next[self.arch.sp()] = Some(cfa);
            let Some(ra) = next[row.ra] else { return Abandoned("register-unknown") };
            // arm64: adres powrotu może nieść podpis w starszych bitach
            let ra = if self.arch == Arch::Arm64 { ra & 0x0000_ffff_ffff_ffff } else { ra };
            if ra == 0 {
                return Outcome::Complete { frames: frames + 1 };
            }
            regs = next;
            pc = ra;
            cur_sp = cfa;
        }
        Abandoned("frame-limit")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nanshe_core::{Prot, RegionKind};

    pub(crate) fn reg(base: u64, size: u64, prot: &str, backing: Option<&str>) -> Region {
        Region {
            base,
            size,
            prot: Prot::parse(prot),
            kind: if backing.is_some() { RegionKind::Mapped } else { RegionKind::Private },
            backing: backing.map(Into::into),
            backing_deleted: false,
            label: None,
            readable: true,
        }
    }

    pub(crate) const LIB: u64 = 0x7f00_0000_0000;
    pub(crate) const STACK: u64 = 0x7ffd_0000_0000;
    pub(crate) const ANON: u64 = 0x10_0000;

    /// Moduł ELF x86_64 o trzech funkcjach z opisami ramek:
    /// - `wait`  (0x1000..0x1100): CFA = rsp+8, adres powrotu pod CFA-8 (opakowanie wywołania jądra);
    /// - `work`  (0x1100..0x1200): `sub rsp, 0x18` od 0x1104: CFA = rsp+8, potem rsp+0x20;
    /// - `start` (0x1200..0x1300): adres powrotu nieokreślony (pierwsza funkcja wątku);
    /// - `framed`(0x1300..0x1400): CFA liczone od rbp (po `push rbp; mov rbp, rsp`).
    pub(crate) fn module() -> Vec<u8> {
        let mut m = vec![0u8; 0x3000];
        m[..4].copy_from_slice(b"\x7fELF");
        m[4] = 2;
        m[5] = 1;
        let put = |m: &mut Vec<u8>, o: usize, b: &[u8]| m[o..o + b.len()].copy_from_slice(b);
        put(&mut m, 0x20, &0x40u64.to_le_bytes());
        put(&mut m, 0x36, &56u16.to_le_bytes());
        put(&mut m, 0x38, &2u16.to_le_bytes());
        // PT_LOAD od adresu 0, PT_GNU_EH_FRAME pod 0x2000
        put(&mut m, 0x40, &PT_LOAD.to_le_bytes());
        put(&mut m, 0x40 + 56, &PT_GNU_EH_FRAME.to_le_bytes());
        put(&mut m, 0x40 + 56 + 0x10, &0x2000u64.to_le_bytes());
        // .eh_frame pod 0x2100: jeden opis wspólny i cztery opisy funkcji
        let mut eh: Vec<u8> = Vec::new();
        let cie_at = 0x2100usize;
        // CIE: wersja 1, "zR", wyrównania 1 i -8, rejestr powrotu 16, kodowanie pcrel|sdata4;
        // początkowo CFA = rsp+8, adres powrotu pod CFA-8
        let cie_body: Vec<u8> = [&[0u8, 0, 0, 0, 1][..], b"zR\0", &[1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1]].concat();
        let pad = |mut v: Vec<u8>| {
            while !(v.len() + 4).is_multiple_of(8) {
                v.push(0);
            }
            v
        };
        let cie_body = pad(cie_body);
        eh.extend((cie_body.len() as u32).to_le_bytes());
        eh.extend(&cie_body);
        let mut fdes = Vec::new();
        let funcs: [(u32, u32, &[u8]); 4] = [
            (0x1000, 0x100, &[]),
            // advance_loc 4; def_cfa_offset 0x20
            (0x1100, 0x100, &[0x44, 0x0e, 0x20]),
            // undefined rip
            (0x1200, 0x100, &[0x07, 16]),
            // advance_loc 1; def_cfa_offset 16; offset rbp at cfa-16; advance_loc 3; def_cfa_register rbp
            (0x1300, 0x100, &[0x41, 0x0e, 16, 0x86, 2, 0x43, 0x0d, 6]),
        ];
        for (begin, len, code) in funcs {
            let at = cie_at + eh.len();
            fdes.push((begin, at as u32));
            let id_at = at + 4;
            let mut body: Vec<u8> = Vec::new();
            body.extend(((id_at - cie_at) as u32).to_le_bytes());
            body.extend((begin as i32 - (id_at + 4) as i32).to_le_bytes());
            body.extend(len.to_le_bytes());
            body.push(0);
            body.extend(code);
            let body = pad(body);
            eh.extend((body.len() as u32).to_le_bytes());
            eh.extend(&body);
        }
        put(&mut m, cie_at, &eh);
        // .eh_frame_hdr pod 0x2000: wersja 1, wskaźnik pcrel|sdata4, licznik udata4, tablica datarel|sdata4
        let mut hdr = vec![1u8, 0x1b, 0x03, 0x3b];
        hdr.extend((cie_at as i32 - 0x2004).to_le_bytes());
        hdr.extend((fdes.len() as u32).to_le_bytes());
        for (begin, at) in &fdes {
            hdr.extend((*begin as i32 - 0x2000).to_le_bytes());
            hdr.extend((*at as i32 - 0x2000).to_le_bytes());
        }
        put(&mut m, 0x2000, &hdr);
        m
    }

    pub(crate) fn regions(anon_prot: &str) -> Vec<Region> {
        vec![
            reg(ANON, 0x1000, anon_prot, None),
            reg(LIB, 0x1000, "r--", Some("/usr/lib/libx.so")),
            reg(LIB + 0x1000, 0x1000, "r-x", Some("/usr/lib/libx.so")),
            reg(LIB + 0x2000, 0x1000, "r--", Some("/usr/lib/libx.so")),
            reg(STACK, 0x2000, "rw-", None),
        ]
    }

    /// Stos: wątek stoi w `wait`, które wywołało `work`, a `work` wraca pod `ret`.
    pub(crate) fn stack(ret: u64) -> Vec<u8> {
        let mut s = vec![0u8; 0x2000];
        let mut put = |a: u64, v: u64| s[a as usize..a as usize + 8].copy_from_slice(&v.to_le_bytes());
        put(0x1000, LIB + 0x1150); // powrót z wait do work
        put(0x1020, ret); // powrót z work
        put(0x1028, LIB + 0x1350); // gdy ret wskazuje start: nieużywane
        s
    }

    pub(crate) fn memory(module: Vec<u8>, stack: Vec<u8>) -> impl Fn(u64, &mut [u8]) -> bool {
        move |a, b| {
            let (base, m) = if a >= STACK {
                (STACK, &stack)
            } else if a >= LIB {
                (LIB, &module)
            } else {
                return false;
            };
            let o = (a - base) as usize;
            match m.get(o..o.saturating_add(b.len())) {
                Some(s) => {
                    b.copy_from_slice(s);
                    true
                }
                None => false,
            }
        }
    }

    fn go(module: Vec<u8>, ret: u64, pc: u64, sp: u64) -> Outcome {
        let regions = regions("rw-");
        let mem = memory(module, stack(ret));
        Unwinder::new(&mem, &regions, "x86_64").unwrap().unwind(pc, sp)
    }

    #[test]
    fn stack_is_unwound_through_modules_to_the_first_return_into_memory_without_a_file() {
        let (pc, sp) = (LIB + 0x1010, STACK + 0x1000);
        // powrót do pamięci bez pliku: adres i liczba ramek; ochrona regionu nie ma znaczenia (kod bywa ukryty)
        assert_eq!(go(module(), ANON + 0x180, pc, sp), Outcome::Foreign { addr: ANON + 0x180, frames: 2 });
        // `work` wraca do pierwszej funkcji wątku: stos doszedł do dna
        assert_eq!(go(module(), LIB + 0x1250, pc, sp), Outcome::Complete { frames: 2 });
        // zerowy adres powrotu to też dno stosu
        assert_eq!(go(module(), 0, pc, sp), Outcome::Complete { frames: 2 });
        // kontrole
        assert_eq!(go(module(), ANON + 0x180, ANON + 0x10, sp), Outcome::NotWaiting, "wątek sam stoi w pamięci bez pliku");
        assert_eq!(go(module(), ANON + 0x180, pc, 0), Outcome::NotWaiting);
        assert_eq!(go(module(), 0x5000, pc, sp), Outcome::Abandoned("outside-map"));
        assert_eq!(go(module(), LIB + 0x1800, pc, sp), Outcome::Abandoned("no-table"), "adres poza funkcjami z opisem");
        // ramka liczona od rbp, którego wartości jądro nie udostępnia: bez zgadywania
        assert_eq!(go(module(), LIB + 0x1350, pc, sp), Outcome::Abandoned("register-unknown"));
        // moduł bez nagłówka ELF albo bez tablicy wyszukiwania
        let mut bad = module();
        bad[0] = 0;
        assert_eq!(go(bad, ANON + 0x180, pc, sp), Outcome::Abandoned("no-table"));
        let mut bad = module();
        bad[0x2000] = 9;
        assert_eq!(go(bad, ANON + 0x180, pc, sp), Outcome::Abandoned("no-table"));
        // nieznana instrukcja w opisie funkcji `work`
        let mut bad = module();
        let work = bad.windows(3).position(|w| w == [0x44, 0x0e, 0x20]).unwrap();
        bad[work] = 0x3f;
        assert_eq!(go(bad, ANON + 0x180, pc, sp), Outcome::Abandoned("unwind-info"));
        // wyrażenie DWARF jako reguła CFA: nieobsługiwane
        let mut bad = module();
        bad[work..work + 3].copy_from_slice(&[0x0f, 0x01, 0x00]);
        assert_eq!(go(bad, ANON + 0x180, pc, sp), Outcome::Abandoned("unwind-info"));
        // stos, którego strony nie da się odczytać
        let regions = regions("rw-");
        let m = module();
        let mem = move |a: u64, b: &mut [u8]| a < STACK && memory(m.clone(), Vec::new())(a, b);
        assert_eq!(Unwinder::new(&mem, &regions, "x86_64").unwrap().unwind(pc, sp), Outcome::Abandoned("stack-read"));
        assert!(Unwinder::new(&mem, &regions, "riscv64").is_none());
    }

    /// Ziarno dla celu fuzzingu `ehframe`: 8 bajtów nagłówka (adres instrukcji, wskaźnik stosu, podział,
    /// architektura), moduł i stos.
    #[test]
    fn fuzz_seeds() {
        let Some(dir) = std::env::var_os("NANSHE_FUZZ_SEEDS") else { return };
        let dir = std::path::Path::new(&dir).join("ehframe");
        std::fs::create_dir_all(&dir).unwrap();
        let mut seed = Vec::new();
        for w in [0x1010u16, 0x1000, 0x3000, 0] {
            seed.extend(w.to_le_bytes());
        }
        seed.extend(module());
        seed.extend(stack(ANON + 0x180));
        std::fs::write(dir.join("stack"), seed).unwrap();
    }

    #[test]
    fn leb128_and_encoded_pointers_are_bounded() {
        let mut c = Cur { buf: &[0xe5, 0x8e, 0x26, 0x7f, 0x80, 0x7f], pos: 0, addr: 0x1000 };
        assert_eq!(c.uleb(), Some(624485));
        assert_eq!(c.sleb(), Some(-1));
        assert_eq!(c.sleb(), Some(-128));
        assert_eq!(c.uleb(), None, "koniec bufora");
        // liczba dłuższa niż 10 bajtów jest odrzucana
        assert_eq!(Cur { buf: &[0x80; 12], pos: 0, addr: 0 }.uleb(), None);
        let none: Mem = &|_, _| false;
        // pcrel|sdata4: wartość względem adresu samego pola
        let mut c = Cur { buf: &(-16i32).to_le_bytes(), pos: 0, addr: 0x2000 };
        assert_eq!(c.encoded(0x1b, 0, none), Some(0x1ff0));
        // nieznane kodowanie i odczyt pośredni bez pamięci
        assert_eq!(Cur { buf: &[0; 8], pos: 0, addr: 0 }.encoded(0x05, 0, none), None);
        assert_eq!(Cur { buf: &[0; 8], pos: 0, addr: 0 }.encoded(0x80, 0, none), None);
        assert_eq!(Cur { buf: &[0; 8], pos: 0, addr: 0 }.encoded(0xff, 0, none), None);
    }
}
