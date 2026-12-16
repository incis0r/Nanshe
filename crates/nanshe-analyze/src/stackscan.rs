//! Linux: przeszukanie stosu wątku czekającego w jądrze. Jądro udostępnia bez wstrzymywania wątku tylko
//! wskaźnik stosu i adres instrukcji (`/proc/<pid>/task/<tid>/syscall`); wskaźnika ramki nie, więc stosu nie da
//! się przejść ramka po ramce. Zamiast tego każde słowo stosu od wskaźnika stosu w górę jest sprawdzane: czy
//! wskazuje kod wykonywalny w pamięci bez pliku i czy tuż przed tym adresem stoi instrukcja wywołania. Takie
//! słowo to adres powrotu: kod bez pliku wywołał funkcję na tym wątku (zwykle bibliotekę, w której wątek teraz
//! czeka). Ograniczenia: adres powrotu do pamięci niewykonywalnej (kod ukryty na czas uśpienia) nie jest tu
//! rozpoznawany, bo jej treści nie da się sprawdzić; słowo może być pozostałością po wcześniejszym wywołaniu.
use nanshe_core::Region;

/// Najwięcej bajtów stosu jednego wątku, które są przeszukiwane (od wskaźnika stosu w górę).
pub const MAX_SCAN: u64 = 256 << 10;

#[derive(Debug, PartialEq)]
pub enum Scan {
    /// Wątek nie czeka w wywołaniu jądra (brak wskaźnika stosu).
    NotWaiting,
    /// Przeszukano; żadnego adresu powrotu do kodu bez pliku.
    Clean,
    /// Adres powrotu do kodu wykonywalnego bez pliku.
    Foreign { addr: u64 },
    /// Nie dało się przeszukać (stały token powodu, wspólny z odwijaniem stosów).
    Abandoned(&'static str),
}

/// Czy bajty kończące się tuż przed adresem są instrukcją wywołania (`before`: do 8 bajtów sprzed adresu).
pub fn call_before(arch: &str, before: &[u8]) -> bool {
    let n = before.len();
    if arch.contains("aarch64") || arch.contains("arm64") {
        if n < 4 {
            return false;
        }
        let w = u32::from_le_bytes([before[n - 4], before[n - 3], before[n - 2], before[n - 1]]);
        // bl <cel>  albo  blr <rejestr>
        return w & 0xfc00_0000 == 0x9400_0000 || w & 0xffff_fc1f == 0xd63f_0000;
    }
    // x86_64: call rel32 (e8) albo call pośredni (ff /2) o długości wynikającej z bajtu ModRM
    if n >= 5 && before[n - 5] == 0xe8 {
        return true;
    }
    [2usize, 3, 4, 6, 7].iter().any(|&len| {
        if n < len || before[n - len] != 0xff {
            return false;
        }
        let modrm = before[n - len + 1];
        if (modrm >> 3) & 7 != 2 {
            return false;
        }
        let (md, rm) = (modrm >> 6, modrm & 7);
        let want = match (md, rm) {
            (3, _) => 2,
            (0, 4) => {
                if len >= 3 && before[n - len + 2] & 7 == 5 {
                    7
                } else {
                    3
                }
            }
            (0, 5) => 6,
            (0, _) => 2,
            (1, 4) => 4,
            (1, _) => 3,
            (_, 4) => 7,
            _ => 6,
        };
        want == len
    })
}

pub fn scan(mem: &dyn Fn(u64, &mut [u8]) -> bool, regions: &[Region], arch: &str, sp: u64) -> Scan {
    if sp == 0 {
        return Scan::NotWaiting;
    }
    let Some(stack) = crate::fpwalk::region_at(regions, sp) else { return Scan::Abandoned("stack-bounds") };
    if !sp.is_multiple_of(8) || stack.backing.is_some() {
        return Scan::Abandoned("stack-bounds");
    }
    // cele: kod wykonywalny bez pliku, poza regionami jądra i poza własnym stosem wątku
    let targets: Vec<&Region> = regions
        .iter()
        .filter(|r| r.is_x() && r.backing.is_none() && !crate::detectors::is_kernel_special(r) && r.base != stack.base)
        .collect();
    if targets.is_empty() {
        return Scan::Clean;
    }
    let end = stack.base.saturating_add(stack.size).min(sp.saturating_add(MAX_SCAN));
    let mut buf = vec![0u8; (end - sp) as usize];
    // strona po stronie: niedostępny fragment stosu kończy przeszukiwanie z powodem, a nie cichym pominięciem
    for (i, chunk) in buf.chunks_mut(4096).enumerate() {
        if !mem(sp + (i * 4096) as u64, chunk) {
            return Scan::Abandoned("stack-read");
        }
    }
    let align = if arch.contains("86") { 1 } else { 4 };
    for w in buf.as_chunks::<8>().0 {
        let v = u64::from_le_bytes(*w);
        let Some(t) = targets.iter().find(|r| v > r.base && v < r.base.saturating_add(r.size)) else { continue };
        if !v.is_multiple_of(align) {
            continue;
        }
        let take = (v - t.base).min(8);
        let mut before = [0u8; 8];
        let b = &mut before[..take as usize];
        if mem(v - take, b) && call_before(arch, b) {
            return Scan::Foreign { addr: v };
        }
    }
    Scan::Clean
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanshe_core::{Prot, RegionKind};

    fn reg(base: u64, size: u64, prot: &str, backing: Option<&str>, label: Option<&str>) -> Region {
        Region {
            base,
            size,
            prot: Prot::parse(prot),
            kind: if backing.is_some() { RegionKind::Mapped } else { RegionKind::Private },
            backing: backing.map(Into::into),
            backing_deleted: false,
            label: label.map(Into::into),
            readable: true,
        }
    }

    #[test]
    fn call_instructions_before_an_address_are_recognised_per_architecture() {
        for good in [
            &[0xe8u8, 1, 2, 3, 4][..],
            &[0xff, 0xd0],
            &[0x41, 0xff, 0xd3],
            &[0xff, 0x15, 1, 2, 3, 4],
            &[0xff, 0x50, 0x08],
            &[0xff, 0x54, 0x24, 0x08],
            &[0xff, 0x90, 1, 2, 3, 4],
            &[0xff, 0x94, 0x24, 1, 2, 3, 4],
            &[0xff, 0x14, 0x25, 1, 2, 3, 4],
            &[0xff, 0x14, 0xc8],
            &[0xff, 0x10],
        ] {
            assert!(call_before("x86_64", good), "{good:x?}");
        }
        // skok (ff /4), push (ff /6), mov, długość niezgodna z ModRM, za mało bajtów
        for bad in [&[0xffu8, 0xe0][..], &[0xff, 0x25, 1, 2, 3, 4], &[0xff, 0x30], &[0x48, 0x89, 0xc8], &[0xff, 0x15, 1, 2], &[0xe8], &[]] {
            assert!(!call_before("x86_64", bad), "{bad:x?}");
        }
        assert!(call_before("aarch64", &[0x00, 0x02, 0x3f, 0xd6])); // blr x16
        assert!(call_before("aarch64", &[0x10, 0x00, 0x00, 0x94])); // bl
        assert!(!call_before("aarch64", &[0x00, 0x02, 0x1f, 0xd6])); // br x16
        assert!(!call_before("aarch64", &[0xc0, 0x03, 0x5f, 0xd6])); // ret
    }

    #[test]
    fn a_return_address_into_code_without_a_file_is_found_only_after_a_call_instruction() {
        let (stack, code, lib, data) = (0x7ffc_0000_0000u64, 0x7f00_0000_0000u64, 0x7f10_0000_0000u64, 0x7f20_0000_0000u64);
        let build = |code_prot: &str, word: u64, before: &[u8], sp: u64| {
            let regions = vec![
                reg(code, 0x1000, code_prot, None, None),
                reg(lib, 0x1000, "r-x", Some("/usr/lib/libc.so.6"), None),
                reg(data, 0x1000, "rw-", None, None),
                reg(stack, 0x4000, "rw-", None, Some("[stack]")),
            ];
            let mut s = vec![0u8; 0x4000];
            s[0x1010..0x1018].copy_from_slice(&(lib + 0x40).to_le_bytes()); // zwykły powrót do biblioteki
            s[0x1020..0x1028].copy_from_slice(&data.to_le_bytes()); // wskaźnik na dane
            s[0x1040..0x1048].copy_from_slice(&word.to_le_bytes());
            let mut c = vec![0x90u8; 0x1000];
            c[0x100 - before.len()..0x100].copy_from_slice(before);
            let mem = move |a: u64, b: &mut [u8]| {
                let (base, src) = if a >= stack {
                    (stack, &s)
                } else if a >= code && a < code + 0x1000 {
                    (code, &c)
                } else {
                    return false;
                };
                let o = (a - base) as usize;
                if o + b.len() > src.len() {
                    return false;
                }
                b.copy_from_slice(&src[o..o + b.len()]);
                true
            };
            scan(&mem, &regions, "x86_64", sp)
        };
        let sp = stack + 0x1000;
        assert_eq!(build("r-x", code + 0x100, &[0xff, 0xd0], sp), Scan::Foreign { addr: code + 0x100 });
        // bez instrukcji wywołania przed adresem, region niewykonywalny, słowo poniżej wskaźnika stosu, początek regionu
        assert_eq!(build("r-x", code + 0x100, &[0x90, 0x90], sp), Scan::Clean);
        assert_eq!(build("rw-", code + 0x100, &[0xff, 0xd0], sp), Scan::Clean);
        assert_eq!(build("r-x", code + 0x100, &[0xff, 0xd0], sp + 0x100), Scan::Clean);
        assert_eq!(build("r-x", code, &[], sp), Scan::Clean);
        // wątek nie czeka; wskaźnik stosu poza mapą albo niewyrównany
        assert_eq!(build("r-x", code + 0x100, &[0xff, 0xd0], 0), Scan::NotWaiting);
        assert_eq!(build("r-x", code + 0x100, &[0xff, 0xd0], 0x10), Scan::Abandoned("stack-bounds"));
        assert_eq!(build("r-x", code + 0x100, &[0xff, 0xd0], sp + 4), Scan::Abandoned("stack-bounds"));
    }
}
