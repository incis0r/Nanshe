//! Przejście stosu wątku arm64 (macOS) po łańcuchu ramek: każda ramka zapisuje na stosie parę
//! (poprzedni wskaźnik ramki, adres powrotu), a rejestr x29 wskazuje ostatnią taką parę.
//!
//! Cel jest ten sam co przy odwijaniu na Windows: dla wątku czekającego w wywołaniu jądra ustalić
//! pierwszy adres powrotu leżący w pamięci, która nie pochodzi z pliku. Stos należy do badanego
//! procesu, więc jest niezaufany: pętla ma limit, wskaźnik ramki musi rosnąć, a wynik wątpliwy
//! jest porzucany zamiast zgadywany.

use nanshe_core::{FrameRegs, Region};

/// Najwięcej ramek jednego wątku.
pub const MAX_FRAMES: usize = 1024;
/// Instrukcja `svc #0x80`: wejście do jądra na macOS arm64.
pub const SVC_80: [u8; 4] = [0x01, 0x10, 0x00, 0xd4];
/// Bity adresu w przestrzeni użytkownika; starsze bity mogą nieść podpis wskaźnika (arm64e) i są odrzucane.
const ADDR_MASK: u64 = (1 << 47) - 1;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Walk {
    /// Wątek nie stoi tuż za wejściem do jądra w kodzie z pliku: jego stosu nie oceniamy.
    NotWaiting,
    /// Łańcuch ramek doszedł do końca; każdy adres powrotu leży w kodzie z pliku.
    Complete { frames: usize },
    /// Pierwszy adres powrotu w pamięci bez pliku.
    Foreign { addr: u64, frames: usize },
    /// Przejście porzucone; token powodu jak przy odwijaniu na Windows.
    Abandoned(&'static str),
}

/// Region zawierający adres (mapa posortowana po adresie).
pub fn region_at(regions: &[Region], addr: u64) -> Option<&Region> {
    let i = regions.partition_point(|r| r.base <= addr);
    regions.get(i.checked_sub(1)?).filter(|r| addr < r.base.saturating_add(r.size))
}

pub fn walk(mem: &dyn Fn(u64, &mut [u8]) -> bool, regions: &[Region], t: &FrameRegs) -> Walk {
    let pc = t.pc & ADDR_MASK;
    if pc < 4 || !region_at(regions, pc).is_some_and(|r| r.backing.is_some()) {
        return Walk::NotWaiting;
    }
    let mut ins = [0u8; 4];
    if !mem(pc - 4, &mut ins) || ins != SVC_80 {
        return Walk::NotWaiting;
    }
    // adres powrotu: Some(true) w kodzie z pliku, Some(false) w pamięci bez pliku, None poza mapą
    let from_file = |a: u64| region_at(regions, a).map(|r| r.backing.is_some());
    let mut frames = 0usize;
    // Funkcja wchodząca do jądra nie zakłada własnej ramki: jej adres powrotu jest w rejestrze.
    let lr = t.lr & ADDR_MASK;
    match from_file(lr) {
        Some(true) => frames += 1,
        Some(false) => return Walk::Foreign { addr: lr, frames: 1 },
        None => return Walk::Abandoned("outside-map"),
    }
    let sp = t.sp & ADDR_MASK;
    let (mut fp, mut last) = (t.fp & ADDR_MASK, 0u64);
    loop {
        if fp == 0 {
            return Walk::Complete { frames };
        }
        if frames >= MAX_FRAMES {
            return Walk::Abandoned("frame-limit");
        }
        // Ramki leżą coraz wyżej na stosie; cofnięcie albo niewyrównany wskaźnik to uszkodzony łańcuch.
        // Łańcuch, który przechodzi na inny stos (środowisko Go przełącza wątek na stos systemowy), też jest
        // porzucany: pomiar na dwóch programach w Go nie dał po takim przejściu ani jednego stosu dojścia do końca.
        if fp & 7 != 0 || fp < sp || fp <= last {
            return Walk::Abandoned("stack-bounds");
        }
        let mut pair = [0u8; 16];
        if !mem(fp, &mut pair) {
            return Walk::Abandoned("stack-read");
        }
        let next = u64::from_le_bytes(pair[..8].try_into().expect("8 bajtów")) & ADDR_MASK;
        let ret = u64::from_le_bytes(pair[8..].try_into().expect("8 bajtów")) & ADDR_MASK;
        // pierwsza funkcja wątku nie ma dokąd wracać
        if ret == 0 {
            return Walk::Complete { frames };
        }
        frames += 1;
        match from_file(ret) {
            Some(true) => {}
            Some(false) => return Walk::Foreign { addr: ret, frames },
            None => return Walk::Abandoned("outside-map"),
        }
        last = fp;
        fp = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanshe_core::{Prot, RegionKind};

    fn reg(base: u64, size: u64, file: Option<&str>, x: bool) -> Region {
        Region {
            base,
            size,
            prot: Some(Prot(if x { 5 } else { 3 })),
            kind: if file.is_some() { RegionKind::Mapped } else { RegionKind::Private },
            backing: file.map(Into::into),
            backing_deleted: false,
            label: None,
            readable: true,
        }
    }
    const LIB: u64 = 0x1_8000_0000;
    const STACK: u64 = 0x1_6000_0000;
    const ANON: u64 = 0x1_0400_0000;

    fn regions() -> Vec<Region> {
        vec![reg(ANON, 0x4000, None, true), reg(STACK, 0x10000, None, false), reg(LIB, 0x10000, Some("/usr/lib/libx.dylib"), true)]
    }

    /// Pamięć: `svc` przed adresem LIB+0x104 i łańcuch ramek o podanych adresach powrotu.
    fn memory(returns: &[u64]) -> impl Fn(u64, &mut [u8]) -> bool {
        let mut stack = vec![0u8; 0x10000];
        for (i, ret) in returns.iter().enumerate() {
            let at = 0x100 + i * 0x40;
            let next = if i + 1 < returns.len() { STACK + at as u64 + 0x40 } else { 0 };
            stack[at..at + 8].copy_from_slice(&next.to_le_bytes());
            stack[at + 8..at + 16].copy_from_slice(&ret.to_le_bytes());
        }
        move |a: u64, b: &mut [u8]| {
            // to samo wejście do jądra leży też w kodzie bez pliku: sam rozkaz nie wystarcza, liczy się pochodzenie kodu
            if (a == LIB + 0x100 || a == ANON + 0x100) && b.len() == 4 {
                b.copy_from_slice(&SVC_80);
                return true;
            }
            if a >= STACK && a + b.len() as u64 <= STACK + 0x10000 {
                let o = (a - STACK) as usize;
                b.copy_from_slice(&stack[o..o + b.len()]);
                return true;
            }
            if a >= LIB && a + b.len() as u64 <= LIB + 0x10000 {
                b.fill(0x1f);
                return true;
            }
            false
        }
    }
    fn thread() -> FrameRegs {
        FrameRegs { tid: 1, pc: LIB + 0x104, lr: LIB + 0x200, fp: STACK + 0x100, sp: STACK + 0x80 }
    }

    #[test]
    fn chain_of_frames_in_files_is_complete_and_a_return_outside_files_is_found() {
        let r = regions();
        assert_eq!(walk(&memory(&[LIB + 0x300, LIB + 0x400]), &r, &thread()), Walk::Complete { frames: 3 });
        assert_eq!(
            walk(&memory(&[LIB + 0x300, ANON + 0x180, LIB + 0x400]), &r, &thread()),
            Walk::Foreign { addr: ANON + 0x180, frames: 3 }
        );
        // adres powrotu w rejestrze, zanim funkcja założyła ramkę
        assert_eq!(
            walk(&memory(&[LIB + 0x300]), &r, &FrameRegs { lr: ANON + 0x40, ..thread() }),
            Walk::Foreign { addr: ANON + 0x40, frames: 1 }
        );
        // podpis wskaźnika w starszych bitach nie zmienia wyniku
        let signed = |a: u64| a | 0x00a5_8000_0000_0000;
        assert_eq!(
            walk(
                &memory(&[signed(LIB + 0x300), signed(ANON + 0x180)]),
                &r,
                &FrameRegs { pc: signed(LIB + 0x104), lr: signed(LIB + 0x200), ..thread() }
            ),
            Walk::Foreign { addr: ANON + 0x180, frames: 3 }
        );
    }

    #[test]
    fn only_a_thread_right_after_a_kernel_call_in_file_code_is_walked() {
        let r = regions();
        let m = memory(&[LIB + 0x300]);
        assert_eq!(walk(&m, &r, &FrameRegs { pc: LIB + 0x204, ..thread() }), Walk::NotWaiting, "przed adresem nie ma svc");
        assert_eq!(walk(&m, &r, &FrameRegs { pc: ANON + 0x104, ..thread() }), Walk::NotWaiting, "kod bez pliku");
        assert_eq!(walk(&m, &r, &FrameRegs { pc: 0x10, ..thread() }), Walk::NotWaiting, "poza mapą");
        assert_eq!(walk(&m, &r, &FrameRegs { pc: 2, ..thread() }), Walk::NotWaiting);
    }

    #[test]
    fn damaged_chains_are_abandoned_with_a_reason() {
        let r = regions();
        let m = memory(&[LIB + 0x300, LIB + 0x400]);
        assert_eq!(walk(&m, &r, &FrameRegs { lr: 0x10, ..thread() }), Walk::Abandoned("outside-map"));
        assert_eq!(walk(&m, &r, &FrameRegs { fp: STACK + 0x101, ..thread() }), Walk::Abandoned("stack-bounds"));
        assert_eq!(
            walk(&m, &r, &FrameRegs { fp: STACK + 0x40, ..thread() }),
            Walk::Abandoned("stack-bounds"),
            "ramka poniżej wskaźnika stosu"
        );
        assert_eq!(walk(&m, &r, &FrameRegs { fp: 0x7000_0000, sp: 0x7000_0000, ..thread() }), Walk::Abandoned("stack-read"));
        assert_eq!(walk(&memory(&[LIB + 0x300, 0x10]), &r, &thread()), Walk::Abandoned("outside-map"));
        // ramka wskazująca samą siebie albo wstecz
        let looped = |a: u64, b: &mut [u8]| {
            if a == LIB + 0x100 && b.len() == 4 {
                b.copy_from_slice(&SVC_80);
                return true;
            }
            if b.len() == 16 {
                b[..8].copy_from_slice(&(STACK + 0x100).to_le_bytes());
                b[8..].copy_from_slice(&(LIB + 0x300).to_le_bytes());
                return true;
            }
            false
        };
        assert_eq!(walk(&looped, &r, &thread()), Walk::Abandoned("stack-bounds"));
        // łańcuch dłuższy niż limit
        let endless = |a: u64, b: &mut [u8]| {
            if a == LIB + 0x100 && b.len() == 4 {
                b.copy_from_slice(&SVC_80);
                return true;
            }
            if b.len() == 16 {
                b[..8].copy_from_slice(&(a + 16).to_le_bytes());
                b[8..].copy_from_slice(&(LIB + 0x300).to_le_bytes());
                return true;
            }
            false
        };
        assert_eq!(walk(&endless, &r, &thread()), Walk::Abandoned("frame-limit"));
        // dno stosu z zerowym adresem powrotu, choć wskaźnik poprzedniej ramki nie jest zerem
        let bottom = |a: u64, b: &mut [u8]| {
            if a == LIB + 0x100 && b.len() == 4 {
                b.copy_from_slice(&SVC_80);
                return true;
            }
            if a == STACK + 0x100 && b.len() == 16 {
                b[..8].copy_from_slice(&(STACK + 0x200).to_le_bytes());
                b[8..].fill(0);
                return true;
            }
            false
        };
        assert_eq!(walk(&bottom, &r, &thread()), Walk::Complete { frames: 1 });
        // wątek bez ramek: sam rejestr powrotu
        assert_eq!(walk(&m, &r, &FrameRegs { fp: 0, ..thread() }), Walk::Complete { frames: 1 });
    }
}
