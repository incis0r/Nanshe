//! Odwijanie stosu wątku po tablicach `.eh_frame` modułu ELF: nagłówek, tablica wyszukiwania, opisy ramek
//! i stos pochodzą z pamięci badanego procesu.
#![no_main]
use libfuzzer_sys::fuzz_target;
use nanshe_analyze::ehunwind::Unwinder;
use nanshe_core::{Prot, Region, RegionKind};

const LIB: u64 = 0x7f00_0000_0000;
const STACK: u64 = 0x7ffd_0000_0000;

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }
    let w = |i: usize| u16::from_le_bytes([data[i], data[i + 1]]) as u64;
    let (_, rest) = data.split_at(8);
    let split = (w(4) as usize) % rest.len();
    let (module, stack) = rest.split_at(split);
    let reg = |base: u64, size: usize, prot: &str, backing: Option<&str>| Region {
        base,
        size: size as u64,
        prot: Prot::parse(prot),
        kind: if backing.is_some() { RegionKind::Mapped } else { RegionKind::Private },
        backing: backing.map(Into::into),
        backing_deleted: false,
        label: None,
        readable: true,
    };
    let regions = vec![
        reg(0x10_0000, 0x1000, "rw-", None),
        reg(LIB, module.len(), "r-x", Some("/usr/lib/libx.so")),
        reg(STACK, stack.len(), "rw-", None),
    ];
    let mem = |a: u64, b: &mut [u8]| {
        let (base, m) = if a >= STACK { (STACK, stack) } else { (LIB, module) };
        match a.checked_sub(base).map(|o| o as usize) {
            Some(o) if o <= m.len() && b.len() <= m.len() - o => {
                b.copy_from_slice(&m[o..o + b.len()]);
                true
            }
            _ => false,
        }
    };
    let arch = if w(6) & 1 == 0 { "x86_64" } else { "aarch64" };
    if let Some(mut un) = Unwinder::new(&mem, &regions, arch) {
        let _ = un.unwind(LIB + w(0), STACK + (w(2) & !7));
    }
});
