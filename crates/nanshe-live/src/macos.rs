//! Backend macOS: mapa regionów przez `mach_vm_region_recurse`, odczyt przez `mach_vm_read_overwrite`.
//! Wyłącznie odczyt. Dostęp do cudzego procesu wymaga portu zadania (`task_for_pid`): uprawnień root,
//! a procesów chronionych przez SIP i programów z utwardzonym środowiskiem system nie udostępnia wcale.

// Wywołania systemowe Mach i libproc nie mają bezpiecznych odpowiedników w bibliotece standardowej.
#![allow(unsafe_code)]

use nanshe_core::{tr, trf, CodeChange, Error, MemorySource, Prot, Region, RegionKind, Result, SourceInfo};
#[cfg(target_arch = "aarch64")]
use nanshe_core::{FrameRegs, FrameSet};
use std::ffi::c_void;

/// `vm_region_submap_info_64` z `<mach/vm_region.h>` (układ z `#pragma pack(4)`).
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
pub(crate) struct SubmapInfo {
    protection: i32,
    max_protection: i32,
    inheritance: u32,
    offset: u64,
    user_tag: u32,
    pages_resident: u32,
    pages_shared_now_private: u32,
    pages_swapped_out: u32,
    pages_dirtied: u32,
    ref_count: u32,
    shadow_depth: u16,
    external_pager: u8,
    share_mode: u8,
    is_submap: u32,
    behavior: i32,
    object_id: u32,
    user_wired_count: u16,
    pages_reusable: u32,
    object_id_full: u64,
}
const INFO_COUNT: u32 = (std::mem::size_of::<SubmapInfo>() / 4) as u32;

extern "C" {
    static mach_task_self_: u32;
    fn task_for_pid(target: u32, pid: i32, task: *mut u32) -> i32;
    fn mach_port_deallocate(task: u32, name: u32) -> i32;
    fn mach_vm_region_recurse(task: u32, address: *mut u64, size: *mut u64, depth: *mut u32, info: *mut SubmapInfo, count: *mut u32)
        -> i32;
    fn mach_vm_read_overwrite(task: u32, address: u64, size: u64, data: u64, out_size: *mut u64) -> i32;
    fn proc_listallpids(buffer: *mut c_void, size: i32) -> i32;
    fn proc_pidpath(pid: i32, buffer: *mut c_void, size: u32) -> i32;
    fn proc_name(pid: i32, buffer: *mut c_void, size: u32) -> i32;
    fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut c_void, size: i32) -> i32;
    fn proc_pidfdinfo(pid: i32, fd: i32, flavor: i32, buffer: *mut c_void, size: i32) -> i32;
    fn task_threads(task: u32, list: *mut *mut u32, count: *mut u32) -> i32;
    fn thread_get_state(thread: u32, flavor: i32, state: *mut u32, count: *mut u32) -> i32;
    fn thread_info(thread: u32, flavor: u32, info: *mut u32, count: *mut u32) -> i32;
    fn mach_vm_deallocate(task: u32, address: u64, size: u64) -> i32;
    fn gethostname(name: *mut u8, len: usize) -> i32;
    fn sysctl(name: *const i32, namelen: u32, oldp: *mut c_void, oldlenp: *mut usize, newp: *const c_void, newlen: usize) -> i32;
    fn sysctlbyname(name: *const std::ffi::c_char, oldp: *mut c_void, oldlenp: *mut usize, newp: *const c_void, newlen: usize) -> i32;
    fn csops(pid: i32, ops: u32, useraddr: *mut c_void, usersize: usize) -> i32;
    fn getpwuid(uid: u32) -> *const *const std::ffi::c_char;
    fn getuid() -> u32;
    fn _dyld_get_shared_cache_range(length: *mut usize) -> *const c_void;
    fn dyld_shared_cache_file_path() -> *const std::ffi::c_char;
}

/// `PROC_PIDREGIONPATHINFO`: opis regionu zawierającego adres razem ze ścieżką jego pliku (pustą dla pamięci
/// bez pliku). `proc_regionfilename` się do tego nie nadaje: dla regionu bez pliku zwraca ścieżkę następnego
/// regionu z plikiem (zaobserwowane: anonimowy region próbki opisany jako /usr/lib/dyld).
const PROC_PIDREGIONPATHINFO: i32 = 8;
/// Rozmiar `struct proc_regionwithpathinfo` i położenie pól, z `<sys/proc_info.h>`.
const REGION_PATH_INFO_SIZE: usize = 96 + 152 + 1024;
const PRI_ADDRESS_OFFSET: usize = 80;
const VIP_PATH_OFFSET: usize = 96 + 152;
/// Urządzenie i i-węzeł pliku regionu (`vinfo_stat` na początku opisu pliku).
const VIP_DEV_OFFSET: usize = 96;
const VIP_INO_OFFSET: usize = 96 + 8;
pub(crate) const SHARED_CACHE_LABEL: &str = "[dyld shared cache]";

/// Ścieżka pliku regionu zaczynającego się pod `addr`; None dla pamięci bez pliku albo gdy jądro opisało inny region.
pub(crate) fn file_of(info: &[u8], addr: u64) -> Option<String> {
    if info.len() < REGION_PATH_INFO_SIZE {
        return None;
    }
    let found = u64::from_le_bytes(info[PRI_ADDRESS_OFFSET..PRI_ADDRESS_OFFSET + 8].try_into().ok()?);
    if found != addr {
        return None;
    }
    let path = &info[VIP_PATH_OFFSET..];
    let end = path.iter().position(|b| *b == 0).unwrap_or(path.len());
    (end > 0 && path[0] == b'/').then(|| String::from_utf8_lossy(&path[..end]).into_owned())
}

/// Zakres wspólnej pamięci bibliotek systemowych (dyld shared cache) i ścieżka jej pliku. System mapuje ją
/// pod tym samym adresem we wszystkich procesach tej samej architektury, więc wystarczy zapytać o własny proces.
fn shared_cache() -> Option<(u64, u64, String)> {
    let mut len = 0usize;
    // SAFETY: funkcje dyld zwracają wskaźniki do danych żyjących przez cały czas działania procesu albo null.
    let (base, path) = unsafe { (_dyld_get_shared_cache_range(&mut len), dyld_shared_cache_file_path()) };
    if base.is_null() || len == 0 {
        return None;
    }
    // SAFETY: niepusty wskaźnik wskazuje napis zakończony zerem.
    let path = if path.is_null() {
        "dyld shared cache".to_string()
    } else {
        unsafe { std::ffi::CStr::from_ptr(path) }.to_string_lossy().into_owned()
    };
    Some((base as u64, len as u64, path))
}

/// `ARM_THREAD_STATE64`: 29 rejestrów ogólnych, potem fp, lr, sp, pc (po dwa słowa), cpsr i wypełnienie.
#[cfg(target_arch = "aarch64")]
const ARM_THREAD_STATE64: i32 = 6;
#[cfg(target_arch = "aarch64")]
const ARM_THREAD_STATE64_COUNT: usize = 68;
#[cfg(target_arch = "aarch64")]
const THREAD_IDENTIFIER_INFO: u32 = 4;
/// Najwięcej wątków jednego procesu, których rejestry są czytane.
#[cfg(target_arch = "aarch64")]
const MAX_THREADS: usize = 8192;
const VM_MEMORY_STACK: u32 = 30;
/// Znaczniki alokatora `malloc` (`VM_MEMORY_MALLOC` .. `VM_MEMORY_MALLOC_NANO`).
const MALLOC_TAGS: std::ops::RangeInclusive<u32> = 1..=11;
/// Limit regionów jednego procesu (mapa pochodzi z badanego procesu).
const MAX_REGIONS: usize = 1 << 20;
const PATH_MAX: usize = 4096;

fn text(buf: &[u8], n: i32) -> Option<String> {
    (n > 0)
        .then(|| String::from_utf8_lossy(&buf[..(n as usize).min(buf.len())]).trim_end_matches('\0').to_string())
        .filter(|s| !s.is_empty())
}

pub fn hostname() -> Option<String> {
    let mut b = [0u8; 256];
    // SAFETY: bufor ma podany rozmiar; wynik jest zakończony zerem albo obcięty do rozmiaru bufora.
    if unsafe { gethostname(b.as_mut_ptr(), b.len() - 1) } != 0 {
        return None;
    }
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    Some(String::from_utf8_lossy(&b[..end]).into_owned()).filter(|s| !s.is_empty())
}

pub fn list() -> Result<Vec<super::ProcEntry>> {
    // SAFETY: pierwsze wywołanie tylko pyta o liczbę; drugie dostaje bufor o podanym rozmiarze w bajtach.
    let n = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return Err(Error::Access(tr!("nie udało się pobrać listy procesów", "could not get the process list").into()));
    }
    let mut pids = vec![0i32; n as usize + 64];
    let got = unsafe { proc_listallpids(pids.as_mut_ptr() as *mut c_void, (pids.len() * 4) as i32) };
    if got <= 0 {
        return Err(Error::Access(tr!("nie udało się pobrać listy procesów", "could not get the process list").into()));
    }
    pids.truncate(got as usize);
    let mut out: Vec<super::ProcEntry> =
        pids.into_iter().filter(|p| *p > 0).map(|p| super::ProcEntry { pid: p as u32, name: name_of(p).unwrap_or_default() }).collect();
    out.sort_by_key(|p| p.pid);
    Ok(out)
}

fn name_of(pid: i32) -> Option<String> {
    let mut b = [0u8; 256];
    // SAFETY: bufor ma podany rozmiar; funkcja zwraca liczbę zapisanych bajtów.
    let n = unsafe { proc_name(pid, b.as_mut_ptr() as *mut c_void, b.len() as u32) };
    text(&b, n)
}

fn path_of(pid: i32) -> Option<String> {
    let mut b = vec![0u8; PATH_MAX];
    // SAFETY: jak wyżej.
    let n = unsafe { proc_pidpath(pid, b.as_mut_ptr() as *mut c_void, b.len() as u32) };
    text(&b, n)
}

/// Dane regionu z plikiem potrzebne do porównania kodu z plikiem: przesunięcie w pliku, tożsamość pliku
/// według jądra i liczba stron, które proces zapisał (prywatne kopie stron pliku).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct FileMap {
    size: u64,
    offset: u64,
    dev: u32,
    ino: u64,
    written_pages: u32,
}

/// Przesunięcia w pliku, pod którymi może leżeć treść regionu `base`. Jądro podaje przesunięcie regionu, ale
/// dla stron skopiowanych przy zmianie ochrony (tak powstaje prawo zapisu do kodu z pliku) bywa ono zerem
/// (zaobserwowane). Dlatego kandydatami są też przesunięcia wyliczone z sąsiednich regionów tego samego pliku.
pub(crate) fn file_offsets(files: &std::collections::BTreeMap<u64, FileMap>, base: u64) -> Vec<u64> {
    let Some(m) = files.get(&base) else { return Vec::new() };
    let same = |o: &FileMap| o.dev == m.dev && o.ino == m.ino;
    let mut out = vec![m.offset];
    if let Some((pb, p)) = files.range(..base).next_back() {
        if same(p) && pb.checked_add(p.size) == Some(base) {
            if let Some(o) = p.offset.checked_add(p.size) {
                out.push(o);
            }
        }
    }
    if let Some((nb, n)) = files.range(base.saturating_add(1)..).next() {
        if same(n) && base.checked_add(m.size) == Some(*nb) {
            if let Some(o) = n.offset.checked_sub(m.size) {
                out.push(o);
            }
        }
    }
    out.dedup();
    out
}

/// Tożsamość pliku z opisu regionu; None, gdy opis jest za krótki.
pub(crate) fn file_id_of(info: &[u8]) -> Option<(u32, u64)> {
    Some((u32at(info, VIP_DEV_OFFSET)?, u64::from_le_bytes(info.get(VIP_INO_OFFSET..VIP_INO_OFFSET + 8)?.try_into().ok()?)))
}

/// Rozmiar strony pamięci procesu.
#[cfg(target_arch = "aarch64")]
const VM_PAGE: u64 = 16384;
#[cfg(not(target_arch = "aarch64"))]
const VM_PAGE: u64 = 4096;

pub struct MacProcess {
    pid: u32,
    task: u32,
    own_port: bool,
    name: Option<String>,
    exe: Option<String>,
    exe_verified: bool,
    /// regiony z plikiem z ostatnio pobranej mapy, według adresu początku
    files: std::cell::RefCell<std::collections::BTreeMap<u64, FileMap>>,
}

impl MacProcess {
    pub fn open(pid: u32) -> Result<Self> {
        let me = std::process::id();
        let (task, own_port) = if pid == me {
            // SAFETY: zmienna inicjowana przez system przy starcie procesu, tylko do odczytu.
            (unsafe { mach_task_self_ }, false)
        } else {
            if name_of(pid as i32).is_none() && path_of(pid as i32).is_none() {
                return Err(Error::NotFound(trf!("proces {pid}", "process {pid}")));
            }
            let mut t = 0u32;
            // SAFETY: wskaźnik na lokalną zmienną; przy błędzie port nie jest przydzielany.
            let mut kr = unsafe { task_for_pid(mach_task_self_, pid as i32, &mut t) };
            // pierwsze wywołanie po uruchomieniu bywa zwracane bez portu i bez kodu błędu (zaobserwowane): jedna powtórka
            if kr == 0 && t == 0 {
                kr = unsafe { task_for_pid(mach_task_self_, pid as i32, &mut t) };
            }
            // pierwsze wywołanie świeżo podpisanej kopii skanera bywa odrzucane kodem 5, a następne przechodzi
            // (zaobserwowane): jedna powtórka po krótkiej przerwie
            // (tylko pierwsza odmowa w życiu skanera: procesy chronione odmawiają tym samym kodem zawsze)
            static RETRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if kr == 5 && !RETRIED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(200));
                t = 0;
                kr = unsafe { task_for_pid(mach_task_self_, pid as i32, &mut t) };
            }
            if kr != 0 || t == 0 {
                return Err(Error::Access(trf!("proces {pid}: system odmówił dostępu do pamięci (kod {kr}); potrzebne są uprawnienia root, a procesów chronionych przez SIP i programów z utwardzonym środowiskiem macOS nie udostępnia",
                    "process {pid}: the system refused access to its memory (code {kr}); root privileges are required, and macOS does not give access to processes protected by SIP or to programs with a hardened runtime")));
            }
            (t, true)
        };
        let exe = path_of(pid as i32);
        // Ścieżkę podaje jądro, ale plik pod nią mógł zostać podmieniony po starcie procesu. Tożsamość pliku
        // faktycznie uruchomionego (urządzenie i numer i-węzła) pochodzi z mapowania obrazu programu w pamięci
        // procesu; plik jest potwierdzony na tych samych warunkach co na Linuksie: ten sam plik, który skaner
        // widzi pod tą ścieżką, własność roota, niezapisywalny dla grupy i pozostałych.
        let exe_verified = exe
            .as_deref()
            .and_then(|p| exe_identity(pid, p))
            .map(|(id, same)| same && crate::exe_is_trusted(Some(id), Some(id)))
            .unwrap_or(false);
        Ok(MacProcess { pid, task, own_port, name: name_of(pid as i32), exe_verified, exe, files: Default::default() })
    }
}

/// Najwyżej tyle pierwszych regionów procesu jest oglądanych w poszukiwaniu obrazu programu (leży na początku mapy).
const MAIN_IMAGE_REGIONS: usize = 64;

/// Tożsamość pliku (urządzenie, i-węzeł), z którego jądro zmapowało obraz programu: pierwszy region
/// z plikiem o ścieżce programu. Brak takiego regionu oznacza brak potwierdzenia. Zapytanie o region
/// pod adresem zwraca region zawierający ten adres albo następny, więc mapę da się przejść bez portu zadania.
fn main_image_id(pid: u32, exe: &str) -> Option<(u32, u64)> {
    let mut addr = 0u64;
    let mut info = vec![0u8; REGION_PATH_INFO_SIZE];
    for _ in 0..MAIN_IMAGE_REGIONS {
        info.fill(0);
        // SAFETY: bufor ma podany rozmiar; jądro zapisuje najwyżej tyle bajtów.
        let n = unsafe { proc_pidinfo(pid as i32, PROC_PIDREGIONPATHINFO, addr, info.as_mut_ptr() as *mut c_void, info.len() as i32) };
        if (n as usize) < REGION_PATH_INFO_SIZE {
            return None;
        }
        let at = |o: usize| info.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bajtów")));
        let (start, size) = (at(PRI_ADDRESS_OFFSET)?, at(PRI_ADDRESS_OFFSET + 8)?);
        if file_of(&info, start).as_deref() == Some(exe) {
            return file_id_of(&info);
        }
        addr = start.checked_add(size.max(1))?;
    }
    None
}

/// Czy plik pod ścieżką programu jest tym, który proces faktycznie wykonuje, oraz jego tożsamość.
/// `None`: nie udało się ustalić (brak pliku, brak regionu obrazu programu).
fn exe_identity(pid: u32, exe: &str) -> Option<(crate::FileId, bool)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(exe).ok().filter(|m| m.is_file())?;
    let (dev, ino) = main_image_id(pid, exe)?;
    // numer urządzenia w danych regionu ma 32 bity: porównanie na tej szerokości
    let id = crate::FileId { dev: m.dev() as u32 as u64, ino: m.ino(), uid: m.uid(), mode: m.mode() };
    Some((id, id.dev == dev as u64 && id.ino == ino))
}

impl Drop for MacProcess {
    fn drop(&mut self) {
        // SAFETY: zwalniamy tylko port, który sami dostaliśmy z task_for_pid.
        if self.own_port {
            unsafe {
                mach_port_deallocate(mach_task_self_, self.task);
            }
        }
    }
}

/// Region z danych jądra: ochrona, znacznik alokacji i ścieżka pliku (jeśli jest).
pub(crate) fn make_region(base: u64, size: u64, protection: i32, user_tag: u32, file: Option<String>) -> Region {
    let prot = Prot((protection & 7) as u8);
    let (kind, label) = match (&file, user_tag) {
        (Some(_), _) => (RegionKind::Mapped, None),
        (None, VM_MEMORY_STACK) => (RegionKind::Stack, Some("[stack]".to_string())),
        (None, t) if MALLOC_TAGS.contains(&t) => (RegionKind::Heap, Some("[malloc]".to_string())),
        (None, 0) => (RegionKind::Private, None),
        (None, t) => (RegionKind::Private, Some(format!("[vm tag {t}]"))),
    };
    Region { base, size, prot: Some(prot), kind, backing: file, backing_deleted: false, label, readable: prot.r() }
}

impl MemorySource for MacProcess {
    fn info(&self) -> SourceInfo {
        SourceInfo {
            os: "macos".into(),
            arch: std::env::consts::ARCH.into(),
            pid: Some(self.pid),
            name: self.name.clone(),
            source_type: "live".into(),
            exe: self.exe.clone(),
            exe_deleted: false,
            exe_verified: self.exe_verified,
        }
    }

    fn regions(&self) -> Result<Vec<Region>> {
        let mut out = Vec::new();
        let (mut addr, mut depth) = (0u64, 0u32);
        let mut path = vec![0u8; REGION_PATH_INFO_SIZE];
        let cache = shared_cache();
        let mut files = std::collections::BTreeMap::new();
        while out.len() < MAX_REGIONS {
            let (mut size, mut info, mut count) = (0u64, SubmapInfo::default(), INFO_COUNT);
            // SAFETY: wszystkie wskaźniki wskazują lokalne zmienne o rozmiarach zgodnych z `count`.
            let kr = unsafe { mach_vm_region_recurse(self.task, &mut addr, &mut size, &mut depth, &mut info, &mut count) };
            if kr != 0 || size == 0 {
                break;
            }
            if info.is_submap != 0 {
                depth += 1;
                continue;
            }
            let (protection, tag) = (info.protection, info.user_tag);
            // Region wewnątrz wspólnej pamięci bibliotek, widziany przez mapę podrzędną jądra (depth > 0): kod
            // bibliotek systemowych, ten sam we wszystkich procesach. Strona podmieniona prywatnie w tym zakresie
            // nie leży już w mapie podrzędnej (depth == 0), więc pozostaje zwykłym regionem prywatnym.
            let in_cache = cache.as_ref().filter(|(b, l, _)| depth > 0 && addr >= *b && addr.saturating_add(size) <= b.saturating_add(*l));
            let mut r = match in_cache {
                Some((_, _, file)) => {
                    let mut r = make_region(addr, size, protection, 0, Some(file.clone()));
                    r.kind = RegionKind::Image;
                    r.label = Some(SHARED_CACHE_LABEL.into());
                    r
                }
                None => {
                    path.fill(0);
                    // SAFETY: bufor ma podany rozmiar; jądro zapisuje najwyżej tyle bajtów.
                    let n = unsafe {
                        proc_pidinfo(self.pid as i32, PROC_PIDREGIONPATHINFO, addr, path.as_mut_ptr() as *mut c_void, path.len() as i32)
                    };
                    let file = if n as usize >= REGION_PATH_INFO_SIZE { file_of(&path, addr) } else { None };
                    if let (Some(_), Some((dev, ino))) = (&file, file_id_of(&path)) {
                        let (offset, dirtied, private) = (info.offset, info.pages_dirtied, info.pages_shared_now_private);
                        files.insert(addr, FileMap { size, offset, dev, ino, written_pages: dirtied.max(private) });
                    }
                    make_region(addr, size, protection, tag, file)
                }
            };
            if r.size == 0 {
                r.readable = false;
            }
            out.push(r);
            match addr.checked_add(size) {
                Some(next) => addr = next,
                None => break,
            }
        }
        *self.files.borrow_mut() = files;
        Ok(out)
    }

    /// Kod z pliku, którego strony proces zapisał (prywatne kopie): treść pamięci jest porównywana z plikiem
    /// pod tą samą ścieżką, o ile jest to nadal ten sam plik (urządzenie i i-węzeł według jądra). Kod programu
    /// na arm64 nie jest zmieniany przy ładowaniu, więc każda różnica jest zmianą w pamięci.
    fn modified_code(&self, r: &Region) -> Option<CodeChange> {
        if r.label.as_deref() == Some(SHARED_CACHE_LABEL) {
            return None;
        }
        let files = self.files.borrow();
        let m = files.get(&r.base).copied().filter(|m| m.written_pages > 0)?;
        let unverified =
            Some(CodeChange { bytes: (m.written_pages as u64 * VM_PAGE).min(r.size), first: r.base, compared: false, verified: false });
        if r.size > crate::sysctx::MAX_COMPARE_BYTES {
            return unverified;
        }
        let path = r.backing.as_deref().filter(|p| p.starts_with('/'))?;
        let mut mem = vec![0u8; r.size as usize];
        // niepełny odczyt regionu: nieodczytana część mogła się różnić, więc wynik porównania nie jest wiążący
        if !self.read_exact_at(r.base, &mut mem) {
            return unverified;
        }
        // spośród możliwych przesunięć liczy się to, pod którym plik jest najbliższy pamięci
        let mut best: Option<(u64, Option<usize>)> = None;
        for off in file_offsets(&files, r.base) {
            let Ok((file, dev, ino)) = crate::sysctx::read_file_range(path, off, r.size) else { continue };
            // plik pod tą ścieżką został podmieniony po zmapowaniu (np. aktualizacja programu): nie ma z czym porównać
            if dev as u32 != m.dev || ino != m.ino {
                return unverified;
            }
            let d = crate::sysctx::count_diff(&mem, &file);
            if best.is_none_or(|b| d.0 < b.0) {
                best = Some(d);
            }
        }
        let Some((n, first)) = best else { return unverified };
        Some(CodeChange { bytes: n, first: r.base + first.unwrap_or(0) as u64, compared: true, verified: true })
    }

    /// Rejestry wątków przez porty wątków zadania, bez wstrzymywania procesu.
    #[cfg(target_arch = "aarch64")]
    fn thread_frames(&self) -> FrameSet {
        let (mut list, mut count) = (std::ptr::null_mut::<u32>(), 0u32);
        // SAFETY: jądro przydziela tablicę portów w naszej przestrzeni adresowej i zapisuje jej adres oraz długość.
        if unsafe { task_threads(self.task, &mut list, &mut count) } != 0 || list.is_null() {
            return FrameSet::default();
        }
        let mut set = FrameSet::default();
        for i in 0..count as usize {
            // SAFETY: tablica ma `count` elementów; każdy port zwalniamy po użyciu.
            let th = unsafe { *list.add(i) };
            if set.regs.len() < MAX_THREADS {
                let mut state = [0u32; ARM_THREAD_STATE64_COUNT];
                let mut n = ARM_THREAD_STATE64_COUNT as u32;
                // SAFETY: bufor ma `n` słów; jądro zapisuje najwyżej tyle.
                if unsafe { thread_get_state(th, ARM_THREAD_STATE64, state.as_mut_ptr(), &mut n) } == 0
                    && n as usize == ARM_THREAD_STATE64_COUNT
                {
                    let reg = |word: usize| state[word] as u64 | (state[word + 1] as u64) << 32;
                    let mut id = [0u32; 6];
                    let mut idn = 6u32;
                    // SAFETY: bufor ma sześć słów (thread_identifier_info); przy błędzie numer wątku to numer portu.
                    let tid = if unsafe { thread_info(th, THREAD_IDENTIFIER_INFO, id.as_mut_ptr(), &mut idn) } == 0 { id[0] } else { th };
                    set.regs.push(FrameRegs { tid, fp: reg(58), lr: reg(60), sp: reg(62), pc: reg(64) });
                } else {
                    set.unread += 1;
                }
            } else {
                set.unread += 1;
            }
            // SAFETY: port wątku dostaliśmy z task_threads.
            unsafe {
                mach_port_deallocate(mach_task_self_, th);
            }
        }
        // SAFETY: zwalniamy dokładnie tablicę przydzieloną przez task_threads.
        unsafe {
            mach_vm_deallocate(mach_task_self_, list as u64, count as u64 * 4);
        }
        set
    }

    fn jit_evidence(&self) -> Option<String> {
        signing(self.pid).filter(jit_allowed).map(|_| "jit:macos-allow-jit".to_string())
    }

    fn read_at(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        let mut got = 0u64;
        // SAFETY: cel to bufor wywołującego o podanej długości; jądro kopiuje najwyżej tyle bajtów.
        let kr = unsafe { mach_vm_read_overwrite(self.task, addr, buf.len() as u64, buf.as_mut_ptr() as u64, &mut got) };
        if kr == 0 {
            return Ok(got as usize);
        }
        // odczyt całości się nie udał: czytamy stronami do pierwszej nieczytelnej (odczyt częściowy jest dozwolony)
        let mut done = 0usize;
        while done < buf.len() {
            let step = (4096 - ((addr as usize + done) & 4095)).min(buf.len() - done);
            let mut n = 0u64;
            // SAFETY: jak wyżej, dla fragmentu bufora.
            let kr = unsafe { mach_vm_read_overwrite(self.task, addr + done as u64, step as u64, buf[done..].as_mut_ptr() as u64, &mut n) };
            if kr != 0 || n == 0 {
                break;
            }
            done += n as usize;
        }
        if done == 0 {
            Err(Error::Access(trf!("odczyt pamięci pod adresem {addr:#x} nie powiódł się", "reading memory at {addr:#x} failed")))
        } else {
            Ok(done)
        }
    }
}

// ---- kontekst systemowy -------------------------------------------------------------------------

const PROC_PIDLISTFDS: i32 = 1;
const PROC_PIDFDVNODEPATHINFO: i32 = 2;
const PROC_PIDFDSOCKETINFO: i32 = 3;
const PROC_PIDVNODEPATHINFO: i32 = 9;
const PROX_FDTYPE_VNODE: u32 = 1;
const PROX_FDTYPE_SOCKET: u32 = 2;
const PROX_FDTYPE_PIPE: u32 = 6;
/// Rozmiary i położenia pól z `<sys/proc_info.h>` (sprawdzane testem na własnym procesie).
const VNODE_FDINFO_SIZE: usize = 1200;
const VNODE_FDINFO_NLINK: usize = 24 + 6;
const VNODE_FDINFO_PATH: usize = 176;
const SOCKET_FDINFO_SIZE: usize = 792;
const SOI: usize = 24;
const VNODE_PATHINFO_SIZE: usize = 2352;
const VNODE_PATHINFO_CWD: usize = 152;
/// Najwięcej deskryptorów jednego procesu zapisywanych w wyniku.
const MAX_FILES: usize = 300;
const MAX_FDS: usize = 65536;
const PROC_PIDTBSDINFO: i32 = 3;
const PROC_PIDTASKINFO: i32 = 4;
const PROC_PIDT_SHORTBSDINFO: i32 = 13;
const CS_OPS_STATUS: u32 = 0;
const CS_OPS_ENTITLEMENTS_BLOB: u32 = 7;
const CS_OPS_TEAMID: u32 = 14;
const CS_VALID: u32 = 0x1;
const CS_ADHOC: u32 = 0x2;
const CS_GET_TASK_ALLOW: u32 = 0x4;
const CS_HARD: u32 = 0x100;
const CS_KILL: u32 = 0x200;
const CS_RUNTIME: u32 = 0x1_0000;
const CS_PLATFORM_BINARY: u32 = 0x400_0000;
/// Uprawnienia programu, które zmieniają ocenę pamięci wykonywalnej albo dostęp do procesu.
const NOTABLE_ENTITLEMENTS: [&str; 6] = [
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.debugger",
];
const MAX_ARGS: usize = 1 << 20;

fn u32at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()))
}
fn cstr_at(b: &[u8], at: usize, max: usize) -> String {
    let part = &b[at.min(b.len())..(at + max).min(b.len())];
    String::from_utf8_lossy(&part[..part.iter().position(|c| *c == 0).unwrap_or(part.len())]).into_owned()
}

fn pidinfo(pid: u32, flavor: i32, size: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; size];
    // SAFETY: bufor ma podany rozmiar; jądro zapisuje najwyżej tyle bajtów i zwraca ich liczbę.
    let n = unsafe { proc_pidinfo(pid as i32, flavor, 0, b.as_mut_ptr() as *mut c_void, size as i32) };
    (n as usize >= size).then_some(b)
}

/// (ppid, uid, nazwa) z krótkiego opisu procesu, dostępnego także dla procesów innych użytkowników.
fn short_info(pid: u32) -> Option<(u32, u32, String)> {
    let b = pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 64)?;
    Some((u32at(&b, 4)?, u32at(&b, 36)?, cstr_at(&b, 16, 16)))
}

/// Lista deskryptorów procesu: (numer, typ). None, gdy system odmówił (proces innego użytkownika bez roota).
fn fd_list(pid: u32) -> Option<Vec<(u32, u32)>> {
    // SAFETY: zapytanie o rozmiar bez bufora.
    let need = unsafe { proc_pidinfo(pid as i32, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if need <= 0 {
        return None;
    }
    let mut b = vec![0u8; (need as usize + 8 * 32).min(MAX_FDS * 8)];
    // SAFETY: bufor ma podany rozmiar; jądro zwraca liczbę zapisanych bajtów.
    let n = unsafe { proc_pidinfo(pid as i32, PROC_PIDLISTFDS, 0, b.as_mut_ptr() as *mut c_void, b.len() as i32) };
    if n <= 0 {
        return None;
    }
    Some(parse_fds(&b[..(n as usize).min(b.len())]))
}

pub(crate) fn parse_fds(b: &[u8]) -> Vec<(u32, u32)> {
    b.as_chunks::<8>().0.iter().filter_map(|c| Some((u32at(c, 0)?, u32at(c, 4)?))).collect()
}

fn fdinfo(pid: u32, fd: u32, flavor: i32, size: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; size];
    // SAFETY: bufor ma podany rozmiar; jądro zapisuje najwyżej tyle bajtów i zwraca ich liczbę.
    let n = unsafe { proc_pidfdinfo(pid as i32, fd as i32, flavor, b.as_mut_ptr() as *mut c_void, size as i32) };
    (n as usize >= size).then_some(b)
}

/// Ścieżka otwartego pliku i to, czy plik został usunięty z dysku (brak dowiązań).
pub(crate) fn vnode_of(b: &[u8]) -> Option<(String, bool)> {
    if b.len() < VNODE_FDINFO_SIZE {
        return None;
    }
    let nlink = u16::from_le_bytes([b[VNODE_FDINFO_NLINK], b[VNODE_FDINFO_NLINK + 1]]);
    Some((cstr_at(b, VNODE_FDINFO_PATH, 1024), nlink == 0))
}

fn tcp_state(code: u32) -> &'static str {
    match code {
        0 => "CLOSED",
        1 => "LISTEN",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "ESTABLISHED",
        5 => "CLOSE_WAIT",
        6 => "FIN_WAIT1",
        7 => "CLOSING",
        8 => "LAST_ACK",
        9 => "FIN_WAIT2",
        10 => "TIME_WAIT",
        _ => "?",
    }
}

/// Gniazdo z opisu jądra (`socket_fdinfo`): TCP i UDP po IPv4 i IPv6 oraz gniazda lokalne. Inne rodziny: None.
pub(crate) fn socket_of(b: &[u8]) -> Option<nanshe_core::Socket> {
    if b.len() < SOCKET_FDINFO_SIZE {
        return None;
    }
    let (family, protocol, kind) = (u32at(b, SOI + 160)?, u32at(b, SOI + 156)?, u32at(b, SOI + 232)?);
    let pri = SOI + 240;
    match (family, kind) {
        (2 | 30, 1 | 2) => {
            let v6 = family == 30;
            let port = |at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
            let addr = |at: usize| -> String {
                if v6 {
                    format!("[{}]", std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[at..at + 16]).expect("16 bajtów")))
                } else {
                    std::net::Ipv4Addr::new(b[at + 12], b[at + 13], b[at + 14], b[at + 15]).to_string()
                }
            };
            let (fport, lport) = (port(pri), port(pri + 4));
            let remote_set = fport != 0 || b[pri + 32..pri + 48].iter().any(|x| *x != 0);
            let name = match (kind, protocol) {
                (2, _) => "tcp",
                (_, 17) => "udp",
                _ => "ip",
            };
            Some(nanshe_core::Socket {
                proto: format!("{name}{}", if v6 { "6" } else { "" }),
                local: format!("{}:{lport}", addr(pri + 48)),
                remote: remote_set.then(|| format!("{}:{fport}", addr(pri + 32))),
                state: (kind == 2).then(|| tcp_state(u32at(b, SOI + 320).unwrap_or(99)).to_string()),
            })
        }
        (1, 3) => {
            // sockaddr_un: długość, rodzina, ścieżka
            let path = |at: usize| cstr_at(b, at + 2, 104);
            let (own, peer) = (path(SOI + 256), path(SOI + 511));
            Some(nanshe_core::Socket {
                proto: "unix".into(),
                local: if own.is_empty() { tr!("(bez nazwy)", "(unnamed)").into() } else { own },
                remote: Some(peer).filter(|p| !p.is_empty()),
                state: None,
            })
        }
        _ => None,
    }
}

/// Czas uruchomienia systemu (sekundy od 1970) z `kern.boottime`.
fn boot_time() -> Option<i64> {
    let mut b = [0u8; 16];
    let mut len = b.len();
    // SAFETY: bufor ma rozmiar struktury timeval; nazwa jest zakończona zerem.
    if unsafe { sysctlbyname(c"kern.boottime".as_ptr(), b.as_mut_ptr() as *mut c_void, &mut len, std::ptr::null(), 0) } != 0 || len < 8 {
        return None;
    }
    Some(i64::from_le_bytes(b[..8].try_into().expect("8 bajtów"))).filter(|s| *s > 0)
}

/// Wiersz poleceń z `KERN_PROCARGS2`: liczba argumentów, ścieżka programu, wypełnienie zerami, argumenty.
/// Treść pochodzi z pamięci badanego procesu (może ją zmienić), więc jest tylko wskazówką.
pub(crate) fn parse_procargs(b: &[u8]) -> Option<String> {
    let argc = u32at(b, 0)? as usize;
    let rest = b.get(4..)?;
    let path_end = rest.iter().position(|c| *c == 0)?;
    let mut at = path_end;
    while at < rest.len() && rest[at] == 0 {
        at += 1;
    }
    let args: Vec<String> = rest[at..].split(|c| *c == 0).take(argc.min(4096)).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    (!args.is_empty() && argc > 0).then(|| args.join(" "))
}

/// Zmienne programu ładującego (dyld) ze środowiska w `KERN_PROCARGS2`: środowisko stoi za argumentami
/// i kończy się pustym napisem. Reszty środowiska nie zbieramy. Jak wiersz poleceń, treść pochodzi z pamięci
/// badanego procesu, a system oddaje ją tylko właścicielowi procesu i rootowi.
pub(crate) fn parse_procargs_env(b: &[u8]) -> Vec<(String, String)> {
    let Some(argc) = u32at(b, 0).map(|n| n as usize) else { return Vec::new() };
    let Some(rest) = b.get(4..) else { return Vec::new() };
    let Some(path_end) = rest.iter().position(|c| *c == 0) else { return Vec::new() };
    let mut at = path_end;
    while at < rest.len() && rest[at] == 0 {
        at += 1;
    }
    rest[at..]
        .split(|c| *c == 0)
        .skip(argc.min(4096))
        .take(MAX_ENV_VARS)
        .filter_map(|kv| {
            let kv = String::from_utf8_lossy(kv);
            let (k, v) = kv.split_once('=')?;
            DYLD_VARS.contains(&k).then(|| (k.to_string(), v.chars().take(300).collect()))
        })
        .collect()
}

/// Zmienne, którymi dyld daje się skłonić do załadowania innego kodu.
const DYLD_VARS: [&str; 3] = ["DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"];
const MAX_ENV_VARS: usize = 4096;

fn procargs(pid: u32) -> Option<Vec<u8>> {
    let mib = [1i32, 49, pid as i32]; // CTL_KERN, KERN_PROCARGS2
    let mut len = 0usize;
    // SAFETY: pierwsze wywołanie pyta o rozmiar; drugie dostaje bufor tej wielkości.
    if unsafe { sysctl(mib.as_ptr(), 3, std::ptr::null_mut(), &mut len, std::ptr::null(), 0) } != 0 || len == 0 || len > MAX_ARGS {
        return None;
    }
    let mut b = vec![0u8; len];
    if unsafe { sysctl(mib.as_ptr(), 3, b.as_mut_ptr() as *mut c_void, &mut len, std::ptr::null(), 0) } != 0 {
        return None;
    }
    b.truncate(len);
    Some(b)
}

fn sysctl_text(name: &std::ffi::CStr) -> Option<String> {
    let mut b = [0u8; 256];
    let mut len = b.len();
    // SAFETY: bufor ma podany rozmiar, nazwa jest zakończona zerem.
    if unsafe { sysctlbyname(name.as_ptr(), b.as_mut_ptr() as *mut c_void, &mut len, std::ptr::null(), 0) } != 0 {
        return None;
    }
    Some(cstr_at(&b, 0, len)).filter(|s| !s.is_empty())
}

fn user_name(uid: u32) -> String {
    // SAFETY: getpwuid zwraca wskaźnik na strukturę biblioteki (pierwsze pole to nazwa) albo null; skaner jest jednowątkowy.
    let name = unsafe {
        let p = getpwuid(uid);
        if p.is_null() || (*p).is_null() {
            None
        } else {
            Some(std::ffi::CStr::from_ptr(*p).to_string_lossy().into_owned())
        }
    };
    match name {
        Some(n) => format!("{n} (uid {uid})"),
        None => format!("uid {uid}"),
    }
}

/// Stan podpisu kodu procesu według jądra i lista jego istotnych uprawnień (entitlements).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Signing {
    flags: u32,
    entitlements: Vec<String>,
    /// Identyfikator zespołu wydawcy z podpisu (certyfikat wydany przez Apple); brak przy podpisie lokalnym.
    team: Option<String>,
}

fn signing(pid: u32) -> Option<Signing> {
    let mut flags = 0u32;
    // SAFETY: jądro zapisuje cztery bajty znaczników pod wskazany adres.
    if unsafe { csops(pid as i32, CS_OPS_STATUS, &mut flags as *mut u32 as *mut c_void, 4) } != 0 {
        return None;
    }
    let mut blob = vec![0u8; 64 << 10];
    // SAFETY: bufor ma podany rozmiar. Przy zbyt małym buforze albo braku uprawnień wywołanie zwraca błąd i lista jest pusta.
    let ok = unsafe { csops(pid as i32, CS_OPS_ENTITLEMENTS_BLOB, blob.as_mut_ptr() as *mut c_void, blob.len()) } == 0;
    let mut tb = [0u8; 64];
    // SAFETY: bufor ma podany rozmiar. Program bez tożsamości wydawcy nie ma identyfikatora zespołu i wywołanie zwraca błąd.
    let team = (unsafe { csops(pid as i32, CS_OPS_TEAMID, tb.as_mut_ptr() as *mut c_void, tb.len()) } == 0).then(|| team_in(&tb)).flatten();
    Some(Signing { flags, entitlements: if ok { entitlements_in(&blob) } else { Vec::new() }, team })
}

/// Uprawnienia ustawione na "prawda" w dokumencie XML uprawnień. Dokument jest częścią podpisu sprawdzanego przez jądro.
pub(crate) fn entitlements_in(blob: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(blob);
    NOTABLE_ENTITLEMENTS
        .iter()
        .filter(|e| {
            let key = format!("<key>{e}</key>");
            text.find(&key).map(|at| text[at + key.len()..].trim_start().starts_with("<true/>")).unwrap_or(false)
        })
        .map(|e| e.to_string())
        .collect()
}

/// Identyfikator zespołu z odpowiedzi jądra: 8 bajtów nagłówka, potem napis. Przyjmujemy tylko postać, jaką
/// nadaje Apple (10 znaków, wielkie litery i cyfry).
pub(crate) fn team_in(blob: &[u8]) -> Option<String> {
    let id = cstr_at(blob, 8, 32);
    (id.len() == 10 && id.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())).then_some(id)
}

/// Opis podpisu dla człowieka.
pub(crate) fn signing_text(s: &Signing) -> String {
    let mut parts: Vec<&str> = Vec::new();
    parts.push(if s.flags & CS_VALID != 0 { tr!("ważny", "valid") } else { tr!("NIEWAŻNY albo brak", "INVALID or missing") });
    if s.flags & CS_PLATFORM_BINARY != 0 {
        parts.push(tr!("program systemowy Apple", "Apple platform binary"));
    }
    let team;
    match &s.team {
        Some(t) => {
            team = trf!("wydawca: zespół {t}", "publisher: team {t}");
            parts.push(&team);
        }
        None if s.flags & CS_PLATFORM_BINARY == 0 => {
            parts.push(tr!("bez tożsamości wydawcy (podpis lokalny)", "no publisher identity (local signature)"))
        }
        None => {}
    }
    if s.flags & CS_RUNTIME != 0 {
        parts.push(tr!("utwardzone środowisko", "hardened runtime"));
    } else {
        parts.push(tr!("bez utwardzonego środowiska", "no hardened runtime"));
    }
    if s.flags & (CS_HARD | CS_KILL) != 0 {
        parts.push(tr!("wymuszanie podpisu stron", "page signature enforcement"));
    }
    if s.flags & CS_GET_TASK_ALLOW != 0 {
        parts.push(tr!("pozwala się debugować", "allows debugging"));
    }
    parts.join(", ")
}

/// Dowód, że region JIT jest w tym procesie dozwolony przez system i że za programem stoi znany wydawca:
/// ważny podpis z utwardzonym środowiskiem, uprawnienie allow-jit oraz tożsamość wydawcy (identyfikator zespołu
/// z certyfikatu Apple albo program systemowy). Podpis lokalny (adhoc) nie wystarcza: każdy może nim podpisać
/// własny program razem z dowolnymi uprawnieniami.
pub(crate) fn jit_allowed(s: &Signing) -> bool {
    let publisher = s.flags & CS_ADHOC == 0 && (s.team.is_some() || s.flags & CS_PLATFORM_BINARY != 0);
    s.flags & CS_VALID != 0
        && s.flags & CS_RUNTIME != 0
        && publisher
        && s.entitlements.iter().any(|e| e == "com.apple.security.cs.allow-jit")
}

/// Obraz hosta zebrany raz na skan: lista procesów z rodzicami.
pub struct Snapshot {
    procs: std::collections::HashMap<u32, (u32, u32, String)>,
}

impl Snapshot {
    pub fn take() -> Self {
        let procs = list().unwrap_or_default().into_iter().filter_map(|p| short_info(p.pid).map(|i| (p.pid, i))).collect();
        Snapshot { procs }
    }

    pub fn host(&self) -> nanshe_core::HostContext {
        // SAFETY: wywołanie bez argumentów.
        let uid = unsafe { getuid() };
        let me = signing(std::process::id());
        let debugger = me.as_ref().map(|s| s.entitlements.iter().any(|e| e == "com.apple.security.cs.debugger")).unwrap_or(false);
        let privileges = match (uid == 0, debugger) {
            (true, _) => tr!(
                "root; procesy chronione przez system (SIP, utwardzone środowisko) pozostają niedostępne",
                "root; processes protected by the system (SIP, hardened runtime) remain inaccessible"
            )
            .to_string(),
            (false, true) => tr!(
                "zwykły użytkownik z uprawnieniem debugera: tylko niechronione procesy tego samego użytkownika",
                "ordinary user with the debugger entitlement: only unprotected processes of the same user"
            )
            .to_string(),
            (false, false) => tr!(
                "zwykły użytkownik bez uprawnienia debugera: pamięć innych procesów jest niedostępna",
                "ordinary user without the debugger entitlement: the memory of other processes is inaccessible"
            )
            .to_string(),
        };
        nanshe_core::HostContext {
            os: sysctl_text(c"kern.osproductversion").map(|v| format!("macOS {v}")),
            kernel: sysctl_text(c"kern.osrelease").map(|v| format!("Darwin {v}")),
            boot: boot_time().map(nanshe_core::rfc3339),
            scanner_user: Some(user_name(uid)),
            scanner_privileges: Some(privileges),
            scanner_limited: uid != 0,
            ..Default::default()
        }
    }

    fn proc_ref(&self, pid: u32) -> nanshe_core::ProcRef {
        let name = self.procs.get(&pid).map(|p| p.2.clone()).filter(|n| !n.is_empty()).or_else(|| name_of(pid as i32)).unwrap_or_default();
        nanshe_core::ProcRef { pid, name, exe: path_of(pid as i32), cmdline: None }
    }

    pub fn context(&self, pid: u32) -> nanshe_core::ProcessContext {
        let mut c = nanshe_core::ProcessContext::default();
        if let Some((ppid, uid, _)) = self.procs.get(&pid).cloned().or_else(|| short_info(pid)) {
            c.ppid = Some(ppid);
            c.user = Some(user_name(uid));
        }
        if let Some(b) = pidinfo(pid, PROC_PIDTBSDINFO, 136) {
            let secs = b.get(120..128).map(|x| u64::from_le_bytes(x.try_into().unwrap())).unwrap_or(0);
            if secs > 0 {
                c.started = Some(nanshe_core::rfc3339(secs as i64));
            }
        }
        c.threads = pidinfo(pid, PROC_PIDTASKINFO, 96).and_then(|b| u32at(&b, 84)).filter(|n| *n > 0);
        let args = procargs(pid);
        c.cmdline = args.as_deref().and_then(parse_procargs);
        match &args {
            Some(b) => {
                for (k, v) in parse_procargs_env(b) {
                    c.flags.push((trf!("zmienna {k}", "env {k}"), v));
                }
            }
            None => c.notes.push(
                tr!(
                    "argumenty i środowisko procesu niedostępne: zmienna DYLD_INSERT_LIBRARIES niesprawdzona",
                    "process arguments and environment inaccessible: DYLD_INSERT_LIBRARIES variable not checked"
                )
                .into(),
            ),
        }
        c.cwd = pidinfo(pid, PROC_PIDVNODEPATHINFO, VNODE_PATHINFO_SIZE)
            .map(|b| cstr_at(&b, VNODE_PATHINFO_CWD, 1024))
            .filter(|p| !p.is_empty());
        // plik programu pod ścieżką podaną przez jądro; po podmianie pliku na dysku to już inny plik niż uruchomiony
        if let Some((_, false)) = path_of(pid as i32).and_then(|p| exe_identity(pid, &p)) {
            c.flags.push((
                tr!("plik programu na dysku", "program file on disk").into(),
                tr!(
                    "inny niż wykonywany (podmieniony po uruchomieniu procesu)",
                    "differs from the one being executed (replaced after the process started)"
                )
                .into(),
            ));
        }
        match path_of(pid as i32).and_then(|p| std::fs::metadata(&p).ok().map(|m| (p, m))) {
            Some((p, m)) => {
                use std::os::unix::fs::MetadataExt;
                c.exe_file = Some(nanshe_core::FileFacts {
                    size: m.len(),
                    modified: Some(nanshe_core::rfc3339(m.mtime())),
                    owner: Some(user_name(m.uid())),
                    mode: Some(format!("{:04o}", m.mode() & 0o7777)),
                    sha256: crate::sysctx::sha256_file(&p, m.len()),
                });
            }
            None => c.notes.push(
                tr!("plik programu niedostępny: brak rozmiaru i skrótu SHA-256", "program file inaccessible: no size or SHA-256 hash")
                    .into(),
            ),
        }
        // przodkowie: od rodzica w górę, z limitem (lista procesów pochodzi z jednej chwili, pętla jest niemożliwa
        // tylko w teorii)
        let mut at = c.ppid;
        while let Some(p) = at.filter(|p| *p > 0) {
            if c.ancestors.len() >= 32 || c.ancestors.iter().any(|a| a.pid == p) {
                break;
            }
            c.ancestors.push(self.proc_ref(p));
            at = self.procs.get(&p).map(|x| x.0);
        }
        let mut children: Vec<u32> = self.procs.iter().filter(|(_, v)| v.0 == pid).map(|(k, _)| *k).collect();
        children.sort_unstable();
        c.children = children.into_iter().take(64).map(|p| self.proc_ref(p)).collect();
        match signing(pid) {
            Some(s) => {
                c.flags.push((tr!("podpis kodu", "code signature").into(), signing_text(&s)));
                if !s.entitlements.is_empty() {
                    c.flags.push((
                        tr!("uprawnienia programu", "program entitlements").into(),
                        s.entitlements.iter().map(|e| e.rsplit('.').next().unwrap_or(e)).collect::<Vec<_>>().join(", "),
                    ));
                }
            }
            None => c
                .notes
                .push(tr!("stan podpisu kodu procesu jest niedostępny", "the code signature state of the process is unavailable").into()),
        }
        // deskryptory: pliki ze ścieżką, gniazda z adresami; potoki i pozostałe typy tylko policzone i nazwane
        match fd_list(pid) {
            Some(fds) => {
                c.files_total = fds.len() as u32;
                for (fd, kind) in fds.into_iter().take(MAX_FILES) {
                    let file = match kind {
                        PROX_FDTYPE_VNODE => {
                            match fdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO, VNODE_FDINFO_SIZE).as_deref().and_then(vnode_of) {
                                Some((path, deleted)) => nanshe_core::OpenFile {
                                    fd,
                                    kind: if path.starts_with("/dev/") { "device" } else { "file" }.into(),
                                    target: path,
                                    deleted,
                                },
                                None => nanshe_core::OpenFile { fd, kind: "file".into(), target: "?".into(), deleted: false },
                            }
                        }
                        PROX_FDTYPE_SOCKET => {
                            let s = fdinfo(pid, fd, PROC_PIDFDSOCKETINFO, SOCKET_FDINFO_SIZE).as_deref().and_then(socket_of);
                            let target = match &s {
                                Some(s) => format!("{} {}", s.proto, s.local),
                                None => "socket".into(),
                            };
                            if let Some(s) = s {
                                if !c.sockets.contains(&s) {
                                    c.sockets.push(s);
                                }
                            }
                            nanshe_core::OpenFile { fd, kind: "socket".into(), target, deleted: false }
                        }
                        PROX_FDTYPE_PIPE => nanshe_core::OpenFile { fd, kind: "pipe".into(), target: "pipe".into(), deleted: false },
                        other => nanshe_core::OpenFile {
                            fd,
                            kind: "other".into(),
                            target: match other {
                                3 => "posix shm",
                                4 => "posix sem",
                                5 => "kqueue",
                                _ => "?",
                            }
                            .into(),
                            deleted: false,
                        },
                    };
                    c.files.push(file);
                }
                if c.files_total as usize > MAX_FILES {
                    c.notes.push(trf!(
                        "deskryptorów: {}, zapisano pierwsze {MAX_FILES}",
                        "descriptors: {}, first {MAX_FILES} recorded",
                        c.files_total
                    ));
                }
            }
            None => c.notes.push(
                tr!(
                    "lista deskryptorów niedostępna (proces innego użytkownika albo chroniony): otwarte pliki i gniazda nieznane",
                    "descriptor list inaccessible (a process of another user or a protected one): open files and sockets unknown"
                )
                .into(),
            ),
        }
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_structure_has_the_documented_size() {
        assert_eq!(std::mem::size_of::<SubmapInfo>(), 76);
        assert_eq!(INFO_COUNT, 19);
    }

    #[test]
    fn region_kind_follows_file_and_allocation_tag() {
        let r = make_region(0x1000, 0x4000, 5, 0, Some("/usr/lib/dyld".into()));
        assert_eq!(
            (r.kind, r.backing.as_deref(), r.is_x(), r.is_w(), r.readable),
            (RegionKind::Mapped, Some("/usr/lib/dyld"), true, false, true)
        );
        assert_eq!(make_region(0, 1, 3, VM_MEMORY_STACK, None).kind, RegionKind::Stack);
        assert_eq!(make_region(0, 1, 3, 2, None).kind, RegionKind::Heap);
        let p = make_region(0, 1, 7, 0, None);
        assert_eq!((p.kind, p.is_x(), p.is_w(), p.label), (RegionKind::Private, true, true, None));
        assert_eq!(make_region(0, 1, 0, 64, None).label.as_deref(), Some("[vm tag 64]"));
        assert!(!make_region(0, 1, 0, 0, None).readable);
        // bity spoza odczyt/zapis/wykonanie (np. VM_PROT_COPY) nie trafiają do ochrony
        assert_eq!(make_region(0, 1, 0x15, 0, None).prot, Some(Prot(5)));
    }

    #[test]
    fn region_file_is_taken_only_for_the_exact_region() {
        let mut info = vec![0u8; REGION_PATH_INFO_SIZE];
        info[PRI_ADDRESS_OFFSET..PRI_ADDRESS_OFFSET + 8].copy_from_slice(&0x1000u64.to_le_bytes());
        info[VIP_PATH_OFFSET..VIP_PATH_OFFSET + 13].copy_from_slice(b"/usr/lib/dyld");
        assert_eq!(file_of(&info, 0x1000).as_deref(), Some("/usr/lib/dyld"));
        // jądro opisało inny (następny) region: jego ścieżka nie należy do pytanego adresu
        assert_eq!(file_of(&info, 0x800), None);
        // pamięć bez pliku, ścieżka względna i za krótki bufor
        info[VIP_PATH_OFFSET] = 0;
        assert_eq!(file_of(&info, 0x1000), None);
        info[VIP_PATH_OFFSET] = b'x';
        assert_eq!(file_of(&info, 0x1000), None);
        assert_eq!(file_of(&info[..200], 0x1000), None);
    }

    #[test]
    fn command_line_is_parsed_from_the_kernel_argument_block() {
        let mut b = Vec::new();
        b.extend(3u32.to_le_bytes());
        b.extend(b"/usr/local/bin/tool\0\0\0\0");
        b.extend(b"tool\0--mode\0x y\0ENV=1\0");
        assert_eq!(
            parse_procargs(&b).as_deref(),
            Some("tool --mode x y"),
            "zmienne środowiska za argumentami nie należą do wiersza poleceń"
        );
        // dane uszkodzone: brak końca ścieżki, zero argumentów, liczba argumentów większa niż dane, pusty bufor
        assert_eq!(parse_procargs(&[2, 0, 0, 0, b'a', b'b']), None);
        assert_eq!(parse_procargs(&[0, 0, 0, 0, b'a', 0, b'x', 0]), None);
        assert_eq!(parse_procargs(&[255, 255, 255, 255, b'a', 0, b'x', 0]).as_deref(), Some("x "));
        assert_eq!(parse_procargs(&[]), None);
        // środowisko stoi za argumentami; zbierane są tylko zmienne programu ładującego
        let mut e = vec![2u8, 0, 0, 0];
        e.extend(b"/bin/x\0\0\0x\0-a\0PATH=/bin\0TOKEN=tajne\0DYLD_INSERT_LIBRARIES=/tmp/evil.dylib\0DYLD_LIBRARY_PATH=/tmp\0\0DYLD_INSERT_LIBRARIES=/za/pustym\0");
        assert_eq!(
            parse_procargs_env(&e),
            vec![
                ("DYLD_INSERT_LIBRARIES".to_string(), "/tmp/evil.dylib".to_string()),
                ("DYLD_LIBRARY_PATH".to_string(), "/tmp".to_string()),
                ("DYLD_INSERT_LIBRARIES".to_string(), "/za/pustym".to_string())
            ],
            "pusty wpis nie kończy przeglądu: dyld bierze środowisko z tablicy wskaźników, więc zmienna za nim też działa"
        );
        // argument o postaci zmiennej nie jest środowiskiem
        assert!(parse_procargs_env(b"\x01\0\0\0/bin/x\0DYLD_INSERT_LIBRARIES=/a\0\0").is_empty());
        assert!(parse_procargs_env(&[]).is_empty() && parse_procargs_env(&[9, 0, 0, 0]).is_empty());
    }

    #[test]
    fn jit_is_allowed_only_by_a_valid_hardened_signature_with_the_entitlement() {
        let xml = b"<plist><dict><key>com.apple.security.cs.allow-jit</key><true/><key>com.apple.security.get-task-allow</key><false/><key>com.apple.security.cs.debugger</key>\n\t<true/></dict></plist>";
        let ent = entitlements_in(xml);
        assert_eq!(ent, ["com.apple.security.cs.allow-jit", "com.apple.security.cs.debugger"]);
        let ok = Signing { flags: CS_VALID | CS_RUNTIME, entitlements: ent.clone(), team: Some("ABCDE12345".into()) };
        assert!(jit_allowed(&ok));
        assert!(
            jit_allowed(&Signing { flags: CS_VALID | CS_RUNTIME | CS_PLATFORM_BINARY, team: None, ..ok.clone() }),
            "program systemowy Apple"
        );
        // podpis lokalny z tymi samymi uprawnieniami: każdy może taki zrobić, więc nie jest dowodem
        assert!(!jit_allowed(&Signing { team: None, ..ok.clone() }), "brak tożsamości wydawcy");
        assert!(!jit_allowed(&Signing { flags: CS_VALID | CS_RUNTIME | CS_ADHOC, ..ok.clone() }), "podpis adhoc mimo podanego zespołu");
        // identyfikator zespołu: tylko postać nadawana przez Apple
        let blob = |id: &[u8]| {
            let mut b = vec![0u8; 8];
            b.extend(id);
            b.push(0);
            b
        };
        assert_eq!(team_in(&blob(b"ABCDE12345")).as_deref(), Some("ABCDE12345"));
        assert_eq!((team_in(&blob(b"abcde12345")), team_in(&blob(b"ABC")), team_in(&blob(b"")), team_in(&[])), (None, None, None, None));
        // każdy brakujący element odbiera obniżkę: nieważny podpis, brak utwardzonego środowiska, brak uprawnienia
        assert!(!jit_allowed(&Signing { flags: CS_RUNTIME, ..ok.clone() }));
        assert!(!jit_allowed(&Signing { flags: CS_VALID | CS_ADHOC, ..ok.clone() }));
        assert!(!jit_allowed(&Signing { entitlements: vec!["com.apple.security.cs.debugger".into()], ..ok.clone() }));
        // nazwa uprawnienia w innym miejscu dokumentu (wartość, komentarz) nie wystarcza
        assert!(entitlements_in(b"<string>com.apple.security.cs.allow-jit</string><key>x</key><true/>").is_empty());
        assert!(signing_text(&ok).contains("ważny") && signing_text(&Signing::default()).contains("NIEWAŻNY"));
    }

    #[test]
    fn own_process_has_context_from_the_system() {
        let me = std::process::id();
        let snap = Snapshot::take();
        let c = snap.context(me);
        assert!(c.ppid.unwrap_or(0) > 0 && c.threads.unwrap_or(0) >= 1 && c.started.is_some(), "{c:?}");
        assert!(
            c.cmdline.as_deref().map(|l| !l.is_empty()).unwrap_or(false) && c.user.as_deref().map(|u| u.contains("uid")).unwrap_or(false),
            "{c:?}"
        );
        assert!(!c.ancestors.is_empty() && c.ancestors[0].pid == c.ppid.unwrap());
        assert!(c.flags.iter().any(|f| f.0 == "podpis kodu"), "{:?}", c.flags);
        let h = snap.host();
        assert!(h.os.as_deref().map(|o| o.starts_with("macOS ")).unwrap_or(false) && h.kernel.is_some() && h.scanner_user.is_some());
        // proces testu nie ma utwardzonego środowiska, więc nie ma dowodu na dozwolony JIT
        assert_eq!(MacProcess::open(me).unwrap().jit_evidence(), None);
    }

    #[test]
    fn own_process_has_cwd_program_file_descriptors_and_sockets() {
        let me = std::process::id();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let conn = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (lport, cport) = (l.local_addr().unwrap().port(), conn.local_addr().unwrap().port());
        let udp = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let uport = udp.local_addr().unwrap().port();
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let kept_path = dir.join(format!("nanshe-test-{me}.kept"));
        let gone_path = dir.join(format!("nanshe-test-{me}.gone"));
        let (_kept, _gone) = (std::fs::File::create(&kept_path).unwrap(), std::fs::File::create(&gone_path).unwrap());
        std::fs::remove_file(&gone_path).unwrap();
        let c = Snapshot::take().context(me);
        std::fs::remove_file(&kept_path).ok();
        assert_eq!(c.cwd.as_deref(), std::env::current_dir().unwrap().canonicalize().unwrap().to_str());
        let exe = c.exe_file.as_ref().expect("plik programu");
        assert!(
            exe.size > 0 && exe.sha256.as_deref().map(|h| h.len() == 64).unwrap_or(false) && exe.owner.is_some() && exe.mode.is_some(),
            "{exe:?}"
        );
        assert!(c.files_total >= 6 && c.files.len() as u32 <= c.files_total, "{}", c.files_total);
        let sock = |proto: &str, local: String| c.sockets.iter().find(|s| s.proto == proto && s.local == local).cloned();
        let listening = sock("tcp", format!("127.0.0.1:{lport}")).expect("gniazdo nasłuchujące");
        assert_eq!((listening.remote, listening.state.as_deref()), (None, Some("LISTEN")));
        let out = sock("tcp", format!("127.0.0.1:{cport}")).expect("połączenie");
        assert_eq!((out.remote, out.state.as_deref()), (Some(format!("127.0.0.1:{lport}")), Some("ESTABLISHED")));
        let u = sock("udp6", format!("[::1]:{uport}")).expect("gniazdo UDP po IPv6");
        assert_eq!((u.remote, u.state), (None, None));
        let file = |p: &std::path::Path| c.files.iter().find(|f| Some(f.target.as_str()) == p.to_str()).cloned();
        let kept = file(&kept_path).expect("otwarty plik");
        assert_eq!((kept.kind.as_str(), kept.deleted), ("file", false));
        assert!(file(&gone_path).expect("otwarty plik usunięty z dysku").deleted);
        assert!(c.files.iter().any(|f| f.kind == "socket" && f.target == format!("tcp 127.0.0.1:{lport}")));
        assert!(Snapshot::take().host().boot.is_some());
        // nieistniejący proces: brak listy deskryptorów jest powiedziany wprost
        let none = Snapshot::take().context(99_999_999);
        assert!(none.files.is_empty() && none.notes.iter().any(|n| n.contains("lista deskryptorów niedostępna")), "{:?}", none.notes);
    }

    #[test]
    fn kernel_descriptions_of_descriptors_are_parsed_and_short_ones_rejected() {
        assert_eq!(parse_fds(&[3, 0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 2, 0, 0, 0, 9, 9]), vec![(3, 1), (7, 2)]);
        let mut v = vec![0u8; VNODE_FDINFO_SIZE];
        v[VNODE_FDINFO_PATH..VNODE_FDINFO_PATH + 6].copy_from_slice(b"/tmp/a");
        assert_eq!(vnode_of(&v), Some(("/tmp/a".into(), true)));
        v[VNODE_FDINFO_NLINK] = 1;
        assert_eq!(vnode_of(&v), Some(("/tmp/a".into(), false)));
        assert_eq!(vnode_of(&v[..VNODE_FDINFO_SIZE - 1]), None);
        // gniazdo TCP po IPv4: porty w kolejności sieciowej, adres w ostatnich czterech bajtach pola
        let mut s = vec![0u8; SOCKET_FDINFO_SIZE];
        let put = |s: &mut Vec<u8>, at: usize, v: u32| s[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(&mut s, SOI + 160, 2);
        put(&mut s, SOI + 156, 6);
        put(&mut s, SOI + 232, 2);
        put(&mut s, SOI + 320, 4);
        let pri = SOI + 240;
        s[pri..pri + 2].copy_from_slice(&443u16.to_be_bytes());
        s[pri + 4..pri + 6].copy_from_slice(&50000u16.to_be_bytes());
        s[pri + 32 + 12..pri + 48].copy_from_slice(&[93, 184, 216, 34]);
        s[pri + 48 + 12..pri + 64].copy_from_slice(&[10, 0, 0, 5]);
        assert_eq!(
            socket_of(&s),
            Some(nanshe_core::Socket {
                proto: "tcp".into(),
                local: "10.0.0.5:50000".into(),
                remote: Some("93.184.216.34:443".into()),
                state: Some("ESTABLISHED".into())
            })
        );
        assert_eq!(socket_of(&s[..SOCKET_FDINFO_SIZE - 1]), None);
        // gniazdo lokalne z nazwą po drugiej stronie
        let mut u = vec![0u8; SOCKET_FDINFO_SIZE];
        put(&mut u, SOI + 160, 1);
        put(&mut u, SOI + 232, 3);
        u[SOI + 511 + 2..SOI + 511 + 2 + 9].copy_from_slice(b"/var/run/");
        assert_eq!(
            socket_of(&u),
            Some(nanshe_core::Socket { proto: "unix".into(), local: "(bez nazwy)".into(), remote: Some("/var/run/".into()), state: None })
        );
        // rodzina, której skaner nie opisuje
        put(&mut u, SOI + 160, 32);
        assert_eq!(socket_of(&u), None);
    }

    /// Plik programu procesu testowego: obraz w pamięci pochodzi z pliku pod ścieżką podaną przez jądro.
    /// Plik użytkownika nie jest potwierdzony (nie należy do roota); po podmianie pliku na dysku tożsamość się różni.
    #[test]
    fn identity_of_the_running_program_file_comes_from_its_mapping() {
        let me = std::process::id();
        let exe = path_of(me as i32).expect("ścieżka własnego programu");
        let (id, same) = exe_identity(me, &exe).expect("tożsamość własnego programu");
        assert!(same, "{id:?}");
        assert_eq!(main_image_id(me, "/nie/ma/takiego/pliku"), None);
        // inny plik pod inną ścieżką: brak regionu o tej ścieżce, więc brak ustalenia, a nie zgodność
        assert_eq!(exe_identity(me, "/bin/ls"), None);
        let p = MacProcess::open(me).expect("własny proces");
        assert_eq!(p.info().exe_verified, id.uid == 0 && id.mode & 0o022 == 0);
    }

    #[test]
    fn file_offset_candidates_come_from_the_region_and_its_neighbours_of_the_same_file() {
        let m = |size, offset, ino| FileMap { size, offset, dev: 1, ino, written_pages: 0 };
        let files: std::collections::BTreeMap<u64, FileMap> = [
            (0x1000, m(0x4000, 0x8000, 7)),
            (0x5000, m(0x1000, 0, 7)),
            (0x6000, m(0x2000, 0xd000, 7)),
            (0x9000, m(0x1000, 0, 7)),
            (0xa000, m(0x1000, 0x500, 8)),
        ]
        .into_iter()
        .collect();
        // region środkowy: własne przesunięcie, z poprzednika i z następnika (te dwa są zgodne)
        assert_eq!(file_offsets(&files, 0x5000), vec![0, 0xc000]);
        // region bez przylegających sąsiadów tego samego pliku: tylko własne przesunięcie
        assert_eq!(file_offsets(&files, 0x9000), vec![0]);
        // pierwszy region: następnik przylega, ale jego przesunięcie (0) nie daje wartości nieujemnej
        assert_eq!(file_offsets(&files, 0x1000), vec![0x8000]);
        // sąsiad innego pliku nie jest brany pod uwagę
        assert_eq!(file_offsets(&files, 0xa000), vec![0x500]);
        assert!(file_offsets(&files, 0x7777).is_empty());
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn own_threads_have_registers_and_a_parked_thread_stands_after_a_kernel_call() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || {
            let _ = rx.recv();
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        let p = MacProcess::open(std::process::id()).unwrap();
        let set = p.thread_frames();
        assert!(set.regs.len() >= 2 && set.unread == 0, "{} {}", set.regs.len(), set.unread);
        // wątek czekający na kanał stoi tuż za wejściem do jądra: przed adresem instrukcji jest svc #0x80
        let waiting = set
            .regs
            .iter()
            .filter(|r| {
                let mut ins = [0u8; 4];
                let pc = r.pc & ((1 << 47) - 1);
                p.read_exact_at(pc - 4, &mut ins) && ins == [0x01, 0x10, 0x00, 0xd4]
            })
            .count();
        assert!(waiting >= 1, "żaden wątek nie stoi za wejściem do jądra");
        assert!(set.regs.iter().all(|r| r.sp != 0 && r.tid != 0));
        drop(tx);
        t.join().unwrap();
    }

    #[test]
    fn own_process_is_listed_mapped_and_readable() {
        let me = std::process::id();
        assert!(list().unwrap().iter().any(|p| p.pid == me));
        let p = MacProcess::open(me).unwrap();
        let info = p.info();
        assert_eq!(info.os, "macos");
        assert!(info.exe.as_deref().map(|e| e.starts_with('/')).unwrap_or(false), "{:?}", info.exe);
        let regs = p.regions().unwrap();
        // regiony rosną i się nie nakładają
        assert!(regs.len() > 10 && regs.windows(2).all(|w| w[0].base + w[0].size <= w[1].base), "{}", regs.len());
        // dane testu leżą w zapisywalnym regionie i dają się przeczytać przez backend
        let marker: Vec<u8> = (0..8192u32).map(|i| (i * 31 + 7) as u8).collect();
        let at = marker.as_ptr() as u64;
        let r = regs.iter().find(|r| at >= r.base && at < r.base + r.size).expect("region z danymi testu");
        assert!(r.is_w() && !r.is_x(), "{r:?}");
        let mut buf = vec![0u8; marker.len()];
        assert_eq!(p.read_at(at, &mut buf).unwrap(), marker.len());
        assert_eq!(buf, marker);
        // kod testu leży w wykonywalnym regionie z pliku programu
        let code = own_process_is_listed_mapped_and_readable as *const () as usize as u64;
        let c = regs.iter().find(|r| code >= r.base && code < r.base + r.size).expect("region z kodem testu");
        assert!(c.is_x() && !c.is_w() && c.backing.is_some(), "{c:?}");
        // biblioteki systemowe ze wspólnej pamięci są rozpoznane i mają ścieżkę pliku; pamięć prywatna jej nie ma
        assert!(regs
            .iter()
            .any(|r| r.label.as_deref() == Some(SHARED_CACHE_LABEL) && r.is_x() && r.kind == RegionKind::Image && r.backing.is_some()));
        assert!(r.backing.is_none(), "dane testu nie pochodzą z pliku: {r:?}");
        assert!(
            c.backing.as_deref() == std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).as_deref().and_then(|p| p.to_str()),
            "{:?}",
            c.backing
        );
        // adres bez mapowania: błąd, nie panika
        assert!(p.read_at(8, &mut [0u8; 16]).is_err());
        assert!(matches!(MacProcess::open(0x7fff_fff0), Err(Error::NotFound(_))));
    }
}
