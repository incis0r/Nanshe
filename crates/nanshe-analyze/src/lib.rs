//! Entropia, detektory, punktacja. Widzi wyłącznie abstrakcję `MemorySource` (Z2).
#![forbid(unsafe_code)]

pub mod detectors;
pub mod ehunwind;
pub mod entropy;
pub mod fpwalk;
pub mod stackscan;
pub mod unwind;

use nanshe_core::trf;
use nanshe_core::*;

#[derive(Clone, Debug)]
pub struct Config {
    pub max_region_bytes: u64,
    /// 0 = bez podglądu bajtów (`--no-bytes`)
    pub preview_bytes: usize,
    pub heat_cell: u64,
    pub heatmap: bool,
    pub ent_high: f32,
    pub ent_very_high: f32,
    /// udział stron o wysokiej entropii, od którego kod z pliku dostaje pełną wagę ENT-X
    pub ent_file_fraction: f32,
    /// nazwy programów z silnikiem JIT; obniżają wagę RWX / X-PRIV / ENT-X.
    /// Dopasowanie po ścieżce programu z jądra, nigdy po nazwie, którą proces ustawia sam.
    pub allow_jit: Vec<String>,
    /// katalogi, z których program musi pochodzić, żeby lista dozwolonych zadziałała
    pub allow_jit_dirs: Vec<String>,
    /// zachowaj pełną mapę regionów procesu ze znaleziskami od wagi "podejrzane"
    pub keep_layout: bool,
    /// limit liczby regionów procesu; mapa o tej długości jest traktowana jako obcięta
    pub max_regions: usize,
}
impl Default for Config {
    fn default() -> Self {
        Config {
            max_region_bytes: 64 << 20,
            preview_bytes: 256,
            heat_cell: 64 << 10,
            heatmap: false,
            ent_high: 7.2,
            ent_very_high: 7.8,
            ent_file_fraction: 0.25,
            // Programy, które same tworzą kod w trakcie pracy. Druga grupa pochodzi z pomiaru na 20 hostach
            // Linux (2026-11-23): serwer WWW i PHP (wyrażenia regularne PCRE kompilowane w locie), powłoka
            // GNOME i gjs (silnik JavaScript), interpreter Pythona (libffi, a od 3.13 własny JIT).
            allow_jit: [
                "node",
                "java",
                "dotnet",
                "firefox",
                "firefox-esr",
                "chrome",
                "chromium",
                "msedge",
                "brave",
                "electron",
                "code",
                "pwsh",
                "powershell",
                "qemu-system-x86_64",
                "luajit",
                "apache2",
                "httpd",
                "php",
                "php-fpm",
                "gjs",
                "gjs-console",
                "gnome-shell",
                "gnome-terminal-server",
                "python",
                "uwsgi",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            allow_jit_dirs: ["/usr/", "/opt/", "/bin/", "/sbin/", "/snap/"].iter().map(|s| s.to_string()).collect(),
            keep_layout: false,
            max_regions: MAX_REGIONS,
        }
    }
}

pub const SCORE_SUSPICIOUS: u32 = 30;
pub const SCORE_HIGH: u32 = 60;
const JIT_TAGS: [&str; 4] = ["RWX", "X-PRIV", "X-MAP", "ENT-X"];
const JIT_DIVISOR: u32 = 3;

pub fn severity(score: u32) -> Severity {
    match score {
        0 => Severity::None,
        s if s < SCORE_SUSPICIOUS => Severity::Info,
        s if s < SCORE_HIGH => Severity::Suspicious,
        _ => Severity::High,
    }
}

pub struct Ctx<'a> {
    pub info: &'a SourceInfo,
    pub cfg: &'a Config,
    pub page_entropy: &'a [f32],
    /// wątki, których adres leży w tym regionie
    pub threads: &'a [ThreadInfo],
    /// wątki czekające w jądrze, których stos wywołań wraca pod adres w tym regionie (adres powrotu)
    pub returns: &'a [ThreadInfo],
    /// wątki czekające w jądrze, na których stosie adres powrotu w tym regionie nie stoi za instrukcją wywołania
    pub spoofed: &'a [ThreadInfo],
    /// zmieniony kod z pliku w tym regionie: (bajty, adres pierwszej strony)
    pub modified: Option<CodeChange>,
    pub traits: ProcTraits,
    /// Znacznik rozpoznanego środowiska tworzącego kod w locie (np. "jit:webview2"), jeśli proces je ma.
    pub allow: Option<&'a str>,
    data: &'a [u8],
}
impl<'a> Ctx<'a> {
    pub fn pid_str(&self) -> String {
        self.info.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into())
    }
    pub fn finding(&self, detector: &str, tag: &str, r: &Region, addr: u64, size: u64, weight: u32, reason: String) -> Finding {
        let off = addr.saturating_sub(r.base) as usize;
        let bytes_hex = if self.cfg.preview_bytes > 0 && off < self.data.len() {
            let end = (off + self.cfg.preview_bytes).min(self.data.len());
            Some(hex(&self.data[off..end]))
        } else {
            None
        };
        Finding {
            id: format!("{}:{:x}:{}", self.pid_str(), r.base, tag),
            detector: detector.into(),
            tag: tag.into(),
            addr,
            size,
            prot: r.prot,
            entropy: None,
            weight,
            reason,
            bytes_hex,
        }
    }
}

fn skip_read(r: &Region) -> bool {
    !r.readable || !r.prot.map(|p| p.r()).unwrap_or(true)
        || matches!(r.label.as_deref(), Some("[vvar]") | Some("[vsyscall]") | Some("[vvar_vclock]"))
        // macOS: kod bibliotek systemowych we wspólnej pamięci (ponad 1 GiB, identyczny w każdym procesie)
        // nie jest czytany; strona podmieniona prywatnie nie ma tej etykiety i jest czytana jak każda inna
        || r.label.as_deref() == Some("[dyld shared cache]")
}

/// Czyta region kawałkami; zatrzymuje się na pierwszym błędzie (częściowy wynik, Z8).
fn read_region(src: &dyn MemorySource, r: &Region, max: u64) -> Vec<u8> {
    let want = r.size.min(max) as usize;
    // Bufor rośnie po 1 MiB razem z udanymi odczytami: region nieczytelny nie kosztuje alokacji 64 MiB.
    let mut buf: Vec<u8> = Vec::new();
    let mut done = 0;
    while done < want {
        let end = (done + (1 << 20)).min(want);
        buf.resize(end, 0);
        match src.read_at(r.base + done as u64, &mut buf[done..end]) {
            Ok(n) if n > 0 => done += n,
            _ => break,
        }
    }
    buf.truncate(done);
    buf
}

/// Windows: środowisko JIT rozpoznajemy po załadowanym module, nie po nazwie programu, bo .NET
/// i WebView2 działają wewnątrz dowolnych programów. Oba warunki są konieczne:
/// - backend potwierdził, że plik programu leży w katalogu systemowym (`exe_verified`),
/// - moduł środowiska jest obrazem (`MEM_IMAGE`) załadowanym z `\Windows\` albo `\Program Files\`.
///
/// Bez pierwszego warunku wystarczyłoby załadować `clr.dll` do własnego programu z `%TEMP%`.
/// Ryzyko, które zostaje: kod wstrzyknięty do legalnego procesu .NET dziedziczy obniżkę
/// (tak samo jak na Linuksie w procesie `node`); `HDR` i `GUARD-X` nie są obniżane.
fn jit_allow_windows(info: &SourceInfo, regions: &[Region]) -> Option<String> {
    if !info.exe_verified || info.exe_deleted {
        return None;
    }
    regions.iter().filter(|r| r.kind == RegionKind::Image).find_map(|r| {
        let path = r.backing.as_deref()?.to_ascii_lowercase();
        // ścieżka urządzenia: \Device\HarddiskVolumeN\Windows\...; katalog musi stać w korzeniu wolumenu
        let rest = path.strip_prefix("\\device\\harddiskvolume")?.trim_start_matches(|c: char| c.is_ascii_digit());
        // Konkretne katalogi instalacyjne środowisk, nie całe \Windows ani \Program Files: w \Windows
        // są podkatalogi zapisywalne dla zwykłego użytkownika (Temp, Tasks, spool\drivers\color).
        let under = |dirs: &[&str]| dirs.iter().any(|d| rest.starts_with(d));
        match rest.rsplit('\\').next()? {
            "clr.dll" if under(&["\\windows\\microsoft.net\\framework\\", "\\windows\\microsoft.net\\framework64\\"]) => {
                Some("jit:dotnet".to_string())
            }
            "coreclr.dll"
                if under(&[
                    "\\program files\\dotnet\\shared\\",
                    "\\program files (x86)\\dotnet\\shared\\",
                    "\\program files\\windowsapps\\",
                ]) =>
            {
                Some("jit:dotnet".to_string())
            }
            "msedge.dll"
                if under(&[
                    "\\program files\\microsoft\\edgewebview\\application\\",
                    "\\program files (x86)\\microsoft\\edgewebview\\application\\",
                    "\\program files\\microsoft\\edge\\application\\",
                    "\\program files (x86)\\microsoft\\edge\\application\\",
                ]) =>
            {
                Some("jit:webview2".to_string())
            }
            _ => None,
        }
    })
}

fn jit_allow(cfg: &Config, info: &SourceInfo) -> Option<String> {
    // Nazwa procesu (comm) jest pod kontrolą samego procesu, więc nie może niczego obniżać.
    // Liczy się plik programu wg jądra: istniejący na dysku, z katalogu systemowego i potwierdzony
    // przez backend (ten sam plik, który widzi skaner, własność roota, niezapisywalny dla innych).
    // Sama ścieżka nie wystarcza: proces w kontenerze ma własne /usr.
    let exe = info.exe.as_deref()?;
    if !info.exe_verified || info.exe_deleted || exe.contains("/../") || !cfg.allow_jit_dirs.iter().any(|d| exe.starts_with(d.as_str())) {
        return None;
    }
    let base = exe.rsplit('/').next()?.to_lowercase();
    // Nazwa pliku bywa z numerem wersji (python3.14, php-fpm8.2): porównujemy też nazwę bez końcowych cyfr i kropek.
    let stem = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    // Do raportu (i dalej do modelu) trafia stały token z listy, nie ścieżka z badanego systemu.
    cfg.allow_jit.iter().find(|a| a.as_str() == base || (!stem.is_empty() && a.as_str() == stem)).map(|a| format!("jit:{a}"))
}

/// Cechy procesu ustalone raz z pliku programu i mapy regionów; zmieniają opis i wagę niektórych znalezisk.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ProcTraits {
    /// Proces hiperwizora QEMU: jego duże regiony danych to pamięć maszyn wirtualnych.
    pub vm_host: bool,
    /// Proces ma zmapowaną bibliotekę libffi z katalogu systemowego (tworzy wykonywalne mapowania memfd o nazwie "libffi").
    pub libffi: bool,
}

/// Tylko Linux i tylko dla potwierdzonego pliku programu z katalogu systemowego (te same warunki co obniżka JIT).
fn proc_traits(cfg: &Config, info: &SourceInfo, regions: &[Region]) -> ProcTraits {
    let Some(exe) = info.exe.as_deref() else { return ProcTraits::default() };
    if info.os != "linux"
        || !info.exe_verified
        || info.exe_deleted
        || exe.contains("/../")
        || !cfg.allow_jit_dirs.iter().any(|d| exe.starts_with(d.as_str()))
    {
        return ProcTraits::default();
    }
    let base = exe.rsplit('/').next().unwrap_or("");
    let sys_lib = |p: &str| ["/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"].iter().any(|d| p.starts_with(d)) && !p.contains("/../");
    ProcTraits {
        vm_host: base.starts_with("qemu-system-") || base == "qemu-kvm",
        libffi: regions.iter().any(|r| {
            r.is_x()
                && r.backing.as_deref().map(|b| sys_lib(b) && b.rsplit('/').next().unwrap_or("").starts_with("libffi.so")).unwrap_or(false)
        }),
    }
}

/// Wątki, których stos wywołań wraca do pamięci poza obrazami modułów (Windows x64), oraz pokrycie:
/// ile stosów odwinięto do dna, a ile porzucono i dlaczego. Rejestry są czytane bez wstrzymywania
/// procesu, więc liczą się tylko wątki stojące za instrukcją `syscall`, których adres instrukcji
/// i wskaźnik stosu nie zmieniły się w czasie odwijania. Adres powrotu poza mapą regionów albo
/// w regionie własnego stosu wątku to ślad nieudanego odwinięcia i jest liczony jako porzucony.
fn stack_returns(src: &dyn MemorySource, info: &SourceInfo, regions: &[Region], allocs: &[Allocation]) -> Stacks {
    use unwind::Outcome;
    let plain = |(returns, stats)| Stacks { returns, spoofed: Vec::new(), stats };
    if info.os == "macos" && info.arch == "aarch64" {
        return plain(frame_returns(src, regions));
    }
    if info.os == "linux" && info.source_type == "live" {
        return plain(searched_returns(src, info, regions));
    }
    if info.os != "windows" || info.arch != "x86_64" {
        return Stacks::default();
    }
    let set = src.thread_regs();
    if set.regs.is_empty() && set.unread == 0 {
        return Stacks::default();
    }
    let first = set.regs;
    let mem = |a: u64, b: &mut [u8]| src.read_exact_at(a, b);
    let mut un = unwind::Unwinder::new(&mem, regions, allocs);
    let region_of = |a: u64| regions.iter().position(|r| a >= r.base && a < r.base.saturating_add(r.size));
    let mut st = StackStats { threads: first.len() as u32, unread: set.unread, ..Default::default() };
    let drop = |st: &mut StackStats, why: &str, n: u32| {
        if n > 0 {
            st.abandoned += n;
            *st.reasons.entry(why.to_string()).or_insert(0) += n;
        }
    };
    drop(&mut st, "thread-limit", first.len().saturating_sub(MAX_UNWIND_THREADS) as u32);
    // wynik odwijania: None dla stosu odwiniętego do dna, adres dla powrotu poza obrazy albo dla adresu powrotu
    // w obrazie, przed którym nie ma instrukcji wywołania (drugi element: czy to ten drugi przypadek)
    let mut done: Vec<(&nanshe_core::ThreadRegs, Option<(u64, bool)>)> = Vec::new();
    for t in first.iter().take(MAX_UNWIND_THREADS) {
        match un.unwind(t) {
            Outcome::NotWaiting => continue,
            Outcome::Complete { .. } => done.push((t, None)),
            Outcome::Spoofed(f) => done.push((t, Some((f.addr, true)))),
            Outcome::Foreign(f) => match (region_of(f.addr), region_of(t.gpr[4])) {
                (Some(x), Some(y)) if x != y => done.push((t, Some((f.addr, false)))),
                (Some(_), _) => drop(&mut st, "own-stack", 1),
                (None, _) => drop(&mut st, "outside-map", 1),
            },
            Outcome::Abandoned(r) => drop(&mut st, r.token(), 1),
        }
        st.waiting += 1;
    }
    let (mut found, mut spoofed) = (Vec::new(), Vec::new());
    if !done.is_empty() {
        let again = src.thread_regs().regs;
        for (t, addr) in done {
            if !again.iter().any(|n| n.tid == t.tid && n.rip == t.rip && n.gpr[4] == t.gpr[4]) {
                drop(&mut st, "moved", 1);
                continue;
            }
            match addr {
                Some((addr, true)) => {
                    st.spoofed += 1;
                    spoofed.push(ThreadInfo { tid: t.tid, addr });
                }
                Some((addr, false)) => {
                    st.foreign += 1;
                    found.push(ThreadInfo { tid: t.tid, addr });
                }
                None => st.complete += 1,
            }
        }
    }
    Stacks { returns: found, spoofed, stats: Some(st) }
}

/// Wynik badania stosów wątków jednego procesu.
#[derive(Default)]
struct Stacks {
    /// adresy powrotu poza obrazami modułów
    returns: Vec<ThreadInfo>,
    /// adresy powrotu w obrazach modułów, przed którymi nie ma instrukcji wywołania (Windows x64)
    spoofed: Vec<ThreadInfo>,
    stats: Option<StackStats>,
}

/// To samo dla macOS arm64: stos przechodzony po łańcuchu ramek (`fpwalk`). Liczą się wątki stojące tuż za
/// `svc #0x80` w kodzie z pliku, których adres instrukcji i wskaźnik stosu są takie same przed przejściem i po nim.
fn frame_returns(src: &dyn MemorySource, regions: &[Region]) -> (Vec<ThreadInfo>, Option<StackStats>) {
    use fpwalk::Walk;
    let set = src.thread_frames();
    if set.regs.is_empty() && set.unread == 0 {
        return (Vec::new(), None);
    }
    let first = set.regs;
    let mem = |a: u64, b: &mut [u8]| src.read_exact_at(a, b);
    let region_of = |a: u64| fpwalk::region_at(regions, a).map(|r| r.base);
    let mut st = StackStats { threads: first.len() as u32, unread: set.unread, ..Default::default() };
    let drop = |st: &mut StackStats, why: &str, n: u32| {
        if n > 0 {
            st.abandoned += n;
            *st.reasons.entry(why.to_string()).or_insert(0) += n;
        }
    };
    drop(&mut st, "thread-limit", first.len().saturating_sub(MAX_UNWIND_THREADS) as u32);
    let mut done: Vec<(&FrameRegs, Option<u64>)> = Vec::new();
    for t in first.iter().take(MAX_UNWIND_THREADS) {
        match fpwalk::walk(&mem, regions, t) {
            Walk::NotWaiting => continue,
            Walk::Complete { .. } => done.push((t, None)),
            // adres powrotu w regionie własnego stosu wątku to ślad uszkodzonego łańcucha, nie kod
            Walk::Foreign { addr, .. } => {
                if region_of(addr) == region_of(t.sp) {
                    drop(&mut st, "own-stack", 1)
                } else {
                    done.push((t, Some(addr)))
                }
            }
            Walk::Abandoned(why) => drop(&mut st, why, 1),
        }
        st.waiting += 1;
    }
    let mut found = Vec::new();
    if !done.is_empty() {
        let again = src.thread_frames().regs;
        for (t, addr) in done {
            if !again.iter().any(|n| n.tid == t.tid && n.pc == t.pc && n.sp == t.sp) {
                drop(&mut st, "moved", 1);
                continue;
            }
            match addr {
                Some(addr) => {
                    st.foreign += 1;
                    found.push(ThreadInfo { tid: t.tid, addr });
                }
                None => st.complete += 1,
            }
        }
    }
    (found, Some(st))
}
/// Linux: stos wątku czekającego w jądrze jest przeszukiwany w poszukiwaniu adresów powrotu do kodu bez pliku
/// (`stackscan`). Liczą się wątki, których adres instrukcji i wskaźnik stosu są takie same przed i po.
fn searched_returns(src: &dyn MemorySource, info: &SourceInfo, regions: &[Region]) -> (Vec<ThreadInfo>, Option<StackStats>) {
    use stackscan::Scan;
    let set = src.thread_frames();
    if set.regs.is_empty() && set.unread == 0 {
        return (Vec::new(), None);
    }
    let first = set.regs;
    let mem = |a: u64, b: &mut [u8]| src.read_exact_at(a, b);
    let mut st = StackStats { threads: first.len() as u32, unread: set.unread, search_only: true, ..Default::default() };
    let drop = |st: &mut StackStats, why: &str, n: u32| {
        if n > 0 {
            st.abandoned += n;
            *st.reasons.entry(why.to_string()).or_insert(0) += n;
        }
    };
    drop(&mut st, "thread-limit", first.len().saturating_sub(MAX_UNWIND_THREADS) as u32);
    // Każdy czekający wątek jest badany dwiema drogami. Przeszukanie stosu znajduje adres powrotu do kodu
    // wykonywalnego bez pliku (potwierdzony instrukcją wywołania). Odwijanie po `.eh_frame` mówi, czy stos doszedł
    // do dna przez same moduły, i znajduje powrót do pamięci bez pliku, która nie jest wykonywalna (kod ukryty
    // na czas uśpienia): tam treści nie da się sprawdzić, więc dowodem jest sam łańcuch ramek.
    enum Seen {
        Foreign(u64),
        Complete,
        /// przeszukany bez trafienia; odwijanie nie doszło do dna z podanego powodu
        Searched(Option<&'static str>),
    }
    let mut un = ehunwind::Unwinder::new(&mem, regions, &info.arch);
    let mut done: Vec<(&FrameRegs, Seen)> = Vec::new();
    for t in first.iter().take(MAX_UNWIND_THREADS) {
        let seen = match stackscan::scan(&mem, regions, &info.arch, t.sp) {
            Scan::NotWaiting => continue,
            Scan::Foreign { addr } => Seen::Foreign(addr),
            Scan::Abandoned(why) => {
                st.waiting += 1;
                drop(&mut st, why, 1);
                continue;
            }
            Scan::Clean => match un.as_mut().map(|u| u.unwind(t.pc, t.sp)) {
                Some(ehunwind::Outcome::Complete { .. }) => Seen::Complete,
                Some(ehunwind::Outcome::Foreign { addr, .. }) => {
                    let (target, stack) = (fpwalk::region_at(regions, addr), fpwalk::region_at(regions, t.sp));
                    match target {
                        // adres w regionie własnego stosu wątku to ślad nieudanego odwinięcia, nie kod
                        Some(r) if stack.is_some_and(|s| s.base == r.base) => Seen::Searched(Some("own-stack")),
                        // kod wykonywalny bez pliku zgłasza przeszukanie (z potwierdzeniem instrukcją wywołania);
                        // tu liczy się tylko pamięć niewykonywalna
                        Some(r) if !r.is_x() && !detectors::is_kernel_special(r) => Seen::Foreign(addr),
                        _ => Seen::Searched(None),
                    }
                }
                Some(ehunwind::Outcome::Abandoned(why)) => Seen::Searched(Some(why)),
                Some(ehunwind::Outcome::NotWaiting) | None => Seen::Searched(None),
            },
        };
        st.waiting += 1;
        done.push((t, seen));
    }
    let mut found = Vec::new();
    let again = if done.iter().any(|d| matches!(d.1, Seen::Foreign(_))) { src.thread_frames().regs } else { Vec::new() };
    for (t, seen) in done {
        match seen {
            Seen::Complete => st.complete += 1,
            Seen::Searched(why) => {
                st.searched += 1;
                if let Some(why) = why {
                    *st.reasons.entry(why.to_string()).or_insert(0) += 1;
                }
            }
            Seen::Foreign(addr) => {
                if !again.iter().any(|n| n.tid == t.tid && n.pc == t.pc && n.sp == t.sp) {
                    drop(&mut st, "moved", 1);
                    continue;
                }
                st.foreign += 1;
                found.push(ThreadInfo { tid: t.tid, addr });
            }
        }
    }
    (found, Some(st))
}
/// Najwięcej wątków jednego procesu, których stosy są odwijane.
const MAX_UNWIND_THREADS: usize = 4096;

pub fn scan_source(src: &dyn MemorySource, cfg: &Config) -> ProcessReport {
    let info = src.info();
    let mut rep = ProcessReport {
        info: info.clone(),
        regions_total: 0,
        regions_unreadable: 0,
        bytes_scanned: 0,
        max_severity: Severity::None,
        error: None,
        regions: vec![],
        layout: None,
        stacks: None,
        context: None,
    };
    let mut regions = match src.regions() {
        Ok(r) => r,
        Err(e) => {
            rep.error = Some(e.to_string());
            return rep;
        }
    };
    // Mapa o długości limitu jest obcięta: skanujemy to, co mamy, ale wynik procesu jest niekompletny.
    if regions.len() >= cfg.max_regions {
        regions.truncate(cfg.max_regions);
        rep.error = Some(trf!(
            "mapa regionów obcięta do limitu {}; dalsze regiony nie zostały sprawdzone",
            "region map truncated at the limit of {}; further regions were not examined",
            cfg.max_regions
        ));
    }
    let dets: Vec<_> = detectors::all().into_iter().filter(|d| d.applies(&info)).collect();
    let threads = src.threads();
    let allocs = src.allocations();
    let Stacks { returns, spoofed, stats: stacks } = stack_returns(src, &info, &regions, &allocs);
    rep.stacks = stacks;
    // macOS: obniżka dla JIT opiera się wyłącznie na dowodach z jądra (`jit_evidence`), nie na nazwie programu
    let allow = match info.os.as_str() {
        "windows" => jit_allow_windows(&info, &regions),
        "macos" => None,
        _ => jit_allow(cfg, &info),
    };
    // dowód z systemu (np. podpis z uprawnieniem do JIT na macOS) ma pierwszeństwo przed listą nazw programów
    let allow = src.jit_evidence().or(allow);
    let traits = proc_traits(cfg, &info, &regions);
    rep.regions_total = regions.len() as u64;

    for r in &regions {
        let skip = skip_read(r);
        let data = if skip { Vec::new() } else { read_region(src, r, cfg.max_region_bytes) };
        if !skip && data.is_empty() && r.size > 0 {
            rep.regions_unreadable += 1;
        }
        // Wykonywalny region za strażnikiem liczy się jako nieczytelny (wynik częściowy). Zwykłych
        // strażników stosu (RW) nie liczymy: ma je każdy wątek, więc każdy skan byłby "częściowy".
        if detectors::is_guarded_exec(r) {
            rep.regions_unreadable += 1;
        }
        rep.bytes_scanned += data.len() as u64;
        let stats = entropy::page_stats(&data);
        let end = r.base.saturating_add(r.size);
        let here: Vec<ThreadInfo> = threads.iter().filter(|t| t.addr >= r.base && t.addr < end).cloned().collect();
        // pytamy tylko o wykonywalny, niezapisywalny kod z pliku: tam zmiana w pamięci jest nietypowa
        let modified = if r.backing.is_some() && r.is_x() && !r.is_w() {
            src.modified_code(r).filter(|m| m.bytes > 0 || (m.compared && !m.verified))
        } else {
            None
        };
        let back: Vec<ThreadInfo> = returns.iter().filter(|t| t.addr >= r.base && t.addr < end).cloned().collect();
        let fake: Vec<ThreadInfo> = spoofed.iter().filter(|t| t.addr >= r.base && t.addr < end).cloned().collect();
        let ctx = Ctx {
            info: &info,
            cfg,
            page_entropy: &stats.entropy,
            threads: &here,
            returns: &back,
            spoofed: &fake,
            modified,
            traits,
            allow: allow.as_deref(),
            data: &data,
        };

        let mut findings: Vec<Finding> = dets.iter().flat_map(|d| d.scan(r, &data, &ctx)).collect();
        if findings.is_empty() && !(cfg.heatmap && !data.is_empty()) {
            continue;
        }

        let mut allowlisted = None;
        if let Some(a) = &allow {
            // X-MAP jest obniżany tylko dla sekcji bez pliku (tak .NET mapuje wygenerowany kod);
            // wykonywalne mapowanie pliku nigdy nie dostaje obniżki.
            for f in findings.iter_mut().filter(|f| JIT_TAGS.contains(&f.tag.as_str()) && !(f.tag == "X-MAP" && r.backing.is_some())) {
                f.weight /= JIT_DIVISOR;
                allowlisted = Some(a.clone());
            }
        }
        let has_findings = !findings.is_empty();
        // rezerwacja, do której należy region ze znaleziskiem: jej rozmiar i liczba regionów mapy w jej zakresie
        let allocation = if has_findings {
            let i = allocs.partition_point(|a| a.base.saturating_add(a.size) <= r.base);
            allocs.get(i).filter(|a| a.base <= r.base).map(|a| {
                let aend = a.base.saturating_add(a.size);
                AllocInfo {
                    base: a.base,
                    size: a.size,
                    regions: regions.iter().filter(|x| x.base >= a.base && x.base < aend).count() as u32,
                }
            })
        } else {
            None
        };
        let score: u32 = findings.iter().map(|f| f.weight).sum();
        let sev = severity(score);
        rep.max_severity = rep.max_severity.max(sev);
        let nz: Vec<f32> = stats.entropy.clone();
        let (emax, emean) = if nz.is_empty() {
            (None, None)
        } else {
            (
                Some(detectors::round2(nz.iter().cloned().fold(0.0, f32::max))),
                Some(detectors::round2(nz.iter().sum::<f32>() / nz.len() as f32)),
            )
        };
        rep.regions.push(RegionReport {
            region: r.clone(),
            bytes_read: data.len() as u64,
            truncated: (data.len() as u64) < r.size && !skip,
            entropy_max: emax,
            entropy_mean: emean,
            zero_pages: stats.zero_pages,
            score,
            severity: sev,
            allowlisted,
            allocation,
            findings,
            heat: if cfg.heatmap { Some(entropy::heat_cells(&stats.entropy, cfg.heat_cell)) } else { None },
            profile: if has_findings && !stats.entropy.is_empty() { Some(entropy::profile(&stats.entropy, 64)) } else { None },
            strings: if has_findings && cfg.preview_bytes > 0 { entropy::text_strings(&data, 40) } else { Vec::new() },
            sha256: if has_findings && !data.is_empty() { Some(sha256_hex(&data)) } else { None },
        });
    }
    if cfg.keep_layout && rep.max_severity >= Severity::Suspicious {
        rep.layout = Some(regions);
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        name: &'static str,
        exe: Option<&'static str>,
        exe_deleted: bool,
        exe_verified: bool,
        regs: Vec<(Region, Vec<u8>)>,
    }
    impl MemorySource for Fake {
        fn info(&self) -> SourceInfo {
            SourceInfo {
                os: "linux".into(),
                arch: "x86_64".into(),
                pid: Some(7),
                name: Some(self.name.into()),
                source_type: "live".into(),
                exe: self.exe.map(Into::into),
                exe_deleted: self.exe_deleted,
                exe_verified: self.exe_verified,
            }
        }
        fn regions(&self) -> Result<Vec<Region>> {
            Ok(self.regs.iter().map(|r| r.0.clone()).collect())
        }
        fn read_at(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
            for (r, d) in &self.regs {
                if addr >= r.base && addr < r.base + d.len() as u64 {
                    let o = (addr - r.base) as usize;
                    let n = buf.len().min(d.len() - o);
                    buf[..n].copy_from_slice(&d[o..o + n]);
                    return Ok(n);
                }
            }
            Err(Error::Access("poza regionem".into()))
        }
    }
    fn reg(base: u64, size: u64, prot: &str, kind: RegionKind, backing: Option<&str>) -> Region {
        Region {
            base,
            size,
            prot: Prot::parse(prot),
            kind,
            backing: backing.map(Into::into),
            backing_deleted: false,
            label: None,
            readable: true,
        }
    }
    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x9e3779b97f4a7c15u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .collect()
    }
    fn tags(p: &ProcessReport) -> Vec<String> {
        p.regions.iter().flat_map(|r| r.findings.iter().map(|f| f.tag.clone())).collect()
    }

    #[test]
    fn clean_process_has_no_findings() {
        let f = Fake {
            name: "cat",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![
                (reg(0x1000, 8192, "r-x", RegionKind::Mapped, Some("/bin/cat")), vec![0x90; 8192]),
                (reg(0x9000, 8192, "rw-", RegionKind::Private, None), noise(8192)), // wysoka entropia w danych to nie znalezisko
            ],
        };
        let p = scan_source(&f, &Config::default());
        assert!(p.regions.is_empty(), "{:?}", tags(&p));
        assert_eq!(p.max_severity, Severity::None);
        assert_eq!(p.bytes_scanned, 16384);
    }

    #[test]
    fn rwx_anon_high_entropy_is_high() {
        let f = Fake {
            name: "evil",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![(reg(0x10000, 8192, "rwx", RegionKind::Private, None), noise(8192))],
        };
        let p = scan_source(&f, &Config::default());
        let mut t = tags(&p);
        t.sort();
        assert_eq!(t, ["ENT-X", "RWX", "X-PRIV"]);
        assert_eq!(p.regions[0].severity, Severity::High);
        assert_eq!(p.regions[0].findings[0].bytes_hex.as_ref().unwrap().len(), 512);
    }

    #[test]
    fn each_condition_is_necessary() {
        // mutacje: każda zmiana jednej cechy musi zgasić odpowiedni tag
        let cfg = Config::default();
        let base = |prot, backing: Option<&str>, data| Fake {
            name: "x",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![(reg(0x10000, 8192, prot, RegionKind::Private, backing), data)],
        };
        assert!(!tags(&scan_source(&base("r-x", None, noise(8192)), &cfg)).contains(&"RWX".to_string()));
        assert!(!tags(&scan_source(&base("rw-", None, noise(8192)), &cfg)).contains(&"X-PRIV".to_string()));
        assert!(!tags(&scan_source(&base("r-x", None, vec![0x90; 8192]), &cfg)).contains(&"ENT-X".to_string()));
        let mut mapped = base("r-x", Some("/lib/x.so"), vec![0x90; 8192]);
        mapped.regs[0].0.kind = RegionKind::Mapped;
        assert!(tags(&scan_source(&mapped, &cfg)).is_empty());
    }

    #[test]
    fn hdr_only_without_backing() {
        let mut d = vec![0u8; 8192];
        d[4096..4100].copy_from_slice(b"\x7fELF");
        d[4100] = 2;
        d[4101] = 1;
        d[4102] = 1;
        d[4112] = 3;
        let cfg = Config::default();
        let anon = Fake {
            name: "x",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![(reg(0x20000, 8192, "rw-", RegionKind::Private, None), d.clone())],
        };
        let p = scan_source(&anon, &cfg);
        assert_eq!(tags(&p), ["HDR"]);
        assert_eq!(p.regions[0].findings[0].addr, 0x21000);
        assert_eq!(p.regions[0].findings[0].id, "7:21000:HDR");
        let file = Fake {
            name: "x",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![(reg(0x20000, 8192, "rw-", RegionKind::Mapped, Some("/lib/x.so")), d)],
        };
        assert!(tags(&scan_source(&file, &cfg)).is_empty());
    }

    #[test]
    fn hdr_found_at_any_offset_with_same_validation() {
        // ładunek w buforze ze sterty: nagłówek 0x20 bajtów za początkiem strony (nagłówek alokatora)
        let cfg = Config::default();
        let mk_prot = |d: Vec<u8>, prot: &str| Fake {
            name: "x",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![(reg(0x20000, 8192, prot, RegionKind::Private, None), d)],
        };
        let mk = |d: Vec<u8>| mk_prot(d, "r-x");
        let hdr =
            |p: &ProcessReport| p.regions.iter().flat_map(|r| &r.findings).filter(|f| f.tag == "HDR").map(|f| f.addr).collect::<Vec<u64>>();
        let mut elf = vec![0u8; 8192];
        elf[0x1020..0x1024].copy_from_slice(b"\x7fELF");
        elf[0x1024] = 2;
        elf[0x1025] = 1;
        elf[0x1026] = 1;
        elf[0x1030] = 3;
        let p = scan_source(&mk(elf.clone()), &cfg);
        assert_eq!(hdr(&p), [0x21020]);
        assert!(p.regions[0].findings.iter().any(|f| f.reason.contains("0x20 bajtów za początkiem strony")));
        // kontrola: w danych niewykonywalnych kopia nagłówka poza granicą strony to codzienność (ld.so na stosie)
        assert!(hdr(&scan_source(&mk_prot(elf.clone(), "rw-"), &cfg)).is_empty());
        let mut pe = vec![0u8; 8192];
        pe[0x10..0x12].copy_from_slice(b"MZ");
        pe[0x10 + 0x3c] = 0x80;
        pe[0x90..0x94].copy_from_slice(b"PE\0\0");
        pe[0x90 + 4] = 0x64;
        pe[0x90 + 5] = 0x86;
        pe[0x90 + 6] = 1;
        assert_eq!(hdr(&scan_source(&mk(pe.clone()), &cfg)), [0x20010]);
        // kontrole: uszkodzone pole ELF, MZ bez PE i Mach-O poza początkiem strony nie są nagłówkiem
        elf[0x1030] = 9;
        assert!(hdr(&scan_source(&mk(elf), &cfg)).is_empty());
        pe[0x90] = b'X';
        assert!(hdr(&scan_source(&mk(pe), &cfg)).is_empty());
        let mut macho = vec![0u8; 8192];
        macho[0x40..0x44].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
        macho[0x4c] = 2;
        macho[0x50] = 20;
        assert!(hdr(&scan_source(&mk(macho.clone()), &cfg)).is_empty());
        macho.copy_within(0x40..0x60, 0x1000);
        assert_eq!(hdr(&scan_source(&mk(macho), &cfg)), [0x21000], "Mach-O na początku strony nadal wykrywany");
        // niewykonywalny stos: kopia nagłówka z programu ładującego, nawet na początku strony, to nie znalezisko;
        // ten sam nagłówek na stosie wykonywalnym nadal jest zgłaszany
        let mut hdr_page = vec![0u8; 8192];
        hdr_page[0x1000..0x1004].copy_from_slice(b"\x7fELF");
        hdr_page[0x1004] = 2;
        hdr_page[0x1005] = 1;
        hdr_page[0x1006] = 1;
        hdr_page[0x1010] = 3;
        let stack = |prot: &str| Fake {
            name: "x",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![(reg(0x20000, 8192, prot, RegionKind::Stack, None), hdr_page.clone())],
        };
        assert!(hdr(&scan_source(&stack("rw-"), &cfg)).is_empty());
        assert_eq!(hdr(&scan_source(&stack("rwx"), &cfg)), [0x21000]);
        // dane losowe nie dają fałszywych nagłówków
        assert!(!tags(&scan_source(&mk(noise(8192)), &cfg)).contains(&"HDR".to_string()));
    }

    #[test]
    fn x_map_is_windows_only_and_needs_exec_mapped() {
        struct Win(Fake);
        impl MemorySource for Win {
            fn info(&self) -> SourceInfo {
                SourceInfo { os: "windows".into(), ..self.0.info() }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                self.0.regions()
            }
            fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
                self.0.read_at(a, b)
            }
        }
        let cfg = Config::default();
        let mk = |prot, kind| Fake {
            name: "x",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![(reg(0x10000, 4096, prot, kind, None), vec![0x90; 4096])],
        };
        assert_eq!(tags(&scan_source(&Win(mk("r-x", RegionKind::Mapped)), &cfg)), ["X-MAP"]);
        assert!(tags(&scan_source(&Win(mk("r--", RegionKind::Mapped)), &cfg)).is_empty(), "bez X");
        assert!(tags(&scan_source(&Win(mk("r-x", RegionKind::Image)), &cfg)).is_empty(), "obraz modułu to nie X-MAP");
        assert!(tags(&scan_source(&mk("r-x", RegionKind::Mapped), &cfg)).is_empty(), "na Linuksie detektor nie działa");
        // MEMFD i DEL-EXEC nie dotyczą Windows
        let mut d = reg(0x40000, 4096, "r-x", RegionKind::Image, Some("C:\\x.dll"));
        d.backing_deleted = true;
        let w = Win(Fake { name: "x", exe: None, exe_deleted: false, exe_verified: false, regs: vec![(d, vec![1; 4096])] });
        assert!(tags(&scan_source(&w, &cfg)).is_empty());
    }

    #[test]
    fn memfd_and_deleted() {
        let cfg = Config::default();
        let mut m = reg(0x30000, 4096, "r-x", RegionKind::Mapped, Some("memfd:payload"));
        m.backing_deleted = true;
        let mut d = reg(0x40000, 4096, "r-x", RegionKind::Mapped, Some("/tmp/x"));
        d.backing_deleted = true;
        let f = Fake { name: "x", exe: None, exe_deleted: false, exe_verified: false, regs: vec![(m, vec![1; 4096]), (d, vec![1; 4096])] };
        assert_eq!(tags(&scan_source(&f, &cfg)), ["MEMFD", "DEL-EXEC"]);
    }

    #[test]
    fn x_tmp_flags_exec_from_world_writable_dir() {
        let cfg = Config::default();
        // NOP sled: niska entropia, żeby ENT-X nie mieszał w punktacji: liczy się sam X-TMP
        let mk = |path: &str, deleted: bool, prot: &str| {
            let mut r = reg(0x10000, 8192, prot, RegionKind::Mapped, Some(path));
            r.backing_deleted = deleted;
            Fake { name: "x", exe: None, exe_deleted: false, exe_verified: false, regs: vec![(r, vec![0x90u8; 8192])] }
        };
        // wykonywalne mapowanie pliku z /tmp (plik na dysku): X-TMP, waga 30 = podejrzane
        let p = scan_source(&mk("/tmp/ns-rxfile-123", false, "r-x"), &cfg);
        assert_eq!(tags(&p), ["X-TMP"]);
        assert_eq!((p.regions[0].score, p.regions[0].severity), (30, Severity::Suspicious));
        for dir in ["/var/tmp/x", "/dev/shm/x", "/run/shm/x"] {
            assert!(tags(&scan_source(&mk(dir, false, "r-x"), &cfg)).contains(&"X-TMP".to_string()), "{dir}");
        }
        // kontrole: każdy warunek jest konieczny
        assert!(tags(&scan_source(&mk("/usr/bin/foo", false, "r-x"), &cfg)).is_empty(), "katalog systemowy");
        assert!(tags(&scan_source(&mk("/tmp/x", false, "r--"), &cfg)).is_empty(), "bez prawa wykonania");
        // plik usunięty to domena DEL-EXEC; X-TMP nie dubluje
        let del = tags(&scan_source(&mk("/tmp/x", true, "r-x"), &cfg));
        assert_eq!(del, ["DEL-EXEC"]);
        // tylko Linux
        struct Win(Fake);
        impl MemorySource for Win {
            fn info(&self) -> SourceInfo {
                SourceInfo { os: "windows".into(), ..self.0.info() }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                self.0.regions()
            }
            fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
                self.0.read_at(a, b)
            }
        }
        assert!(!tags(&scan_source(&Win(mk("/tmp/x", false, "r-x")), &cfg)).contains(&"X-TMP".to_string()));
    }

    #[test]
    fn x_tmp_flags_windows_module_image_from_temp_dir() {
        let cfg = Config::default();
        struct Win(Region);
        impl MemorySource for Win {
            fn info(&self) -> SourceInfo {
                SourceInfo {
                    os: "windows".into(),
                    arch: "x86_64".into(),
                    pid: Some(7),
                    name: Some("app.exe".into()),
                    source_type: "live".into(),
                    exe: Some("C:\\Program Files\\App\\app.exe".into()),
                    exe_deleted: false,
                    exe_verified: true,
                }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                Ok(vec![self.0.clone()])
            }
            fn read_at(&self, _a: u64, b: &mut [u8]) -> Result<usize> {
                b.fill(0x90);
                Ok(b.len())
            }
        }
        let run = |path: &str, prot: &str, kind: RegionKind| tags(&scan_source(&Win(reg(0x10000, 8192, prot, kind, Some(path))), &cfg));
        // obraz modułu z katalogu tymczasowego: X-TMP, waga 30; wielkość liter i postać ścieżki bez znaczenia
        let p = scan_source(
            &Win(reg(0x10000, 8192, "r-x", RegionKind::Image, Some("C:\\Users\\jan\\AppData\\Local\\Temp\\ns-ximage-1.exe"))),
            &cfg,
        );
        assert_eq!(tags(&p), ["X-TMP"]);
        assert_eq!((p.regions[0].score, p.regions[0].severity), (30, Severity::Suspicious));
        for path in [
            "\\Device\\HarddiskVolume3\\WINDOWS\\TEMP\\a.dll",
            "C:\\Users\\Public\\a.dll",
            "\\Users\\x\\AppData\\LocalLow\\Temp\\a.dll",
            "C:\\$Recycle.Bin\\S-1-5\\a.exe",
        ] {
            assert_eq!(run(path, "r-x", RegionKind::Image), ["X-TMP"], "{path}");
        }
        // kontrole: każdy warunek jest konieczny
        assert!(run("C:\\Windows\\System32\\a.dll", "r-x", RegionKind::Image).is_empty(), "katalog systemowy");
        assert!(
            run("C:\\Users\\jan\\AppData\\Local\\Microsoft\\Teams\\a.dll", "r-x", RegionKind::Image).is_empty(),
            "profil użytkownika poza katalogiem tymczasowym"
        );
        assert!(run("C:\\Users\\jan\\AppData\\Local\\Temp\\a.dll", "r--", RegionKind::Image).is_empty(), "bez prawa wykonania");
        // sekcja niebędąca obrazem to domena X-MAP; X-TMP nie dubluje
        assert_eq!(run("C:\\Windows\\Temp\\a.dll", "r-x", RegionKind::Mapped), ["X-MAP"]);
    }

    /// Proces Windows z jednym obrazem modułu (nagłówek PE, kod, tablica funkcji), stosem wątku
    /// i regionem bez pliku, do którego wraca stos: ntdll (liść za syscall) <- A <- B <- region.
    struct Stacked {
        target_prot: &'static str,
        jit: bool,
        syscall: bool,
        version: u8,
        ret: u64,
        moved: bool,
        mapped: bool,
        known: u16,
        unread: u32,
        headless: bool,
        nameless: bool,
        holes: Option<bool>,
        /// przed pierwszym adresem powrotu na stosie nie ma instrukcji wywołania
        no_call: bool,
        allocs: Vec<nanshe_core::Allocation>,
        calls: std::cell::Cell<u32>,
    }
    impl Stacked {
        const IMG: u64 = 0x7ff0_0000_0000;
        const STACK: u64 = 0x10_0000;
        const TARGET: u64 = 0x20_0000;
        fn new(target_prot: &'static str) -> Self {
            Stacked {
                target_prot,
                jit: false,
                syscall: true,
                version: 1,
                ret: Self::TARGET + 0x10,
                moved: false,
                mapped: false,
                known: 0xffff,
                unread: 0,
                headless: false,
                nameless: false,
                holes: None,
                no_call: false,
                allocs: Vec::new(),
                calls: std::cell::Cell::new(0),
            }
        }
        fn image(&self) -> Vec<u8> {
            let mut m = vec![0u8; 0x3000];
            let put32 = |m: &mut Vec<u8>, o: usize, v: u32| m[o..o + 4].copy_from_slice(&v.to_le_bytes());
            m[0] = b'M';
            m[1] = b'Z';
            put32(&mut m, 0x3c, 0x80);
            m[0x80..0x84].copy_from_slice(b"PE\0\0");
            let opt = 0x80 + 24;
            m[opt] = 0x0b;
            m[opt + 1] = 0x02;
            put32(&mut m, opt + 108, 16);
            put32(&mut m, opt + 112 + 24, 0x2000);
            put32(&mut m, opt + 112 + 28, 24);
            if self.syscall {
                m[0x1010] = 0x0f;
                m[0x1011] = 0x05;
            }
            // adresy powrotu na stosie (A+0x50, B+0x50) stoją za instrukcjami wywołania: call rel32 i call rax
            if !self.no_call {
                m[0x114b] = 0xe8;
            }
            m[0x124e..0x1250].copy_from_slice(&[0xff, 0xd0]);
            // A+0x80: adres, pod który w części testów wraca B (call [rip+x])
            m[0x117a..0x1180].copy_from_slice(&[0xff, 0x15, 0, 0, 0, 0]);
            // tablica funkcji: A (0x1100-0x1200), B (0x1200-0x1300)
            for (i, (b, e, u)) in [(0x1100u32, 0x1200u32, 0x2100u32), (0x1200, 0x1300, 0x2200)].iter().enumerate() {
                put32(&mut m, 0x2000 + i * 12, *b);
                put32(&mut m, 0x2000 + i * 12 + 4, *e);
                put32(&mut m, 0x2000 + i * 12 + 8, *u);
            }
            // A: push rbx; sub rsp, 0x28
            m[0x2100..0x2108].copy_from_slice(&[self.version, 8, 2, 0, 8, 0x42, 4, 0x30]);
            // B: push rbp; sub rsp, 0x40; lea rbp, [rsp+0x20]
            m[0x2200..0x220c].copy_from_slice(&[self.version, 13, 4, 0x25, 13, 0x03, 8, 0x01, 8, 0, 1, 0x50]);
            m
        }
        fn stack(&self) -> Vec<u8> {
            let mut m = vec![0u8; 0x2000];
            let put = |m: &mut Vec<u8>, a: u64, v: u64| {
                let o = (a - Self::STACK) as usize;
                m[o..o + 8].copy_from_slice(&v.to_le_bytes());
            };
            put(&mut m, 0x10_1000, Self::IMG + 0x1150); // powrót ze stubu do A
            put(&mut m, 0x10_1038, Self::IMG + 0x1250); // powrót z A do B
            put(&mut m, 0x10_1088, self.ret); // powrót z B poza obrazy
            m
        }
    }
    impl MemorySource for Stacked {
        fn info(&self) -> SourceInfo {
            SourceInfo {
                os: "windows".into(),
                arch: "x86_64".into(),
                pid: Some(7),
                name: Some("app.exe".into()),
                source_type: "live".into(),
                exe: Some("C:\\Program Files\\App\\app.exe".into()),
                exe_deleted: false,
                exe_verified: true,
            }
        }
        fn regions(&self) -> Result<Vec<Region>> {
            let dll = if self.nameless { None } else { Some("C:\\Windows\\System32\\ntdll.dll") };
            Ok(vec![
                reg(Self::STACK, 0x2000, "rw-", RegionKind::Private, None),
                if self.mapped {
                    reg(Self::TARGET, 0x1000, self.target_prot, RegionKind::Mapped, Some("C:\\Dane\\plik.bin"))
                } else {
                    reg(Self::TARGET, 0x1000, self.target_prot, RegionKind::Private, None)
                },
                reg(
                    if self.headless { 0x30_0000 } else { Self::IMG },
                    0x1000,
                    "r--",
                    RegionKind::Image,
                    if self.headless { Some("C:\\Windows\\System32\\inny.dll") } else { dll },
                ),
                reg(Self::IMG + 0x1000, 0x1000, "r-x", RegionKind::Image, dll),
                reg(Self::IMG + 0x2000, 0x1000, "r--", RegionKind::Image, dll),
            ])
        }
        fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
            // źródło z dziurami: strona z tablicą funkcji nie leży w pamięci i czyta się jako zera
            let mut image = self.image();
            if self.holes.is_some() {
                image[0x2000..].fill(0);
            }
            let (base, m) = if a >= Self::IMG {
                (Self::IMG, image)
            } else if a >= Self::TARGET {
                (Self::TARGET, vec![0x90u8; 0x1000])
            } else {
                (Self::STACK, self.stack())
            };
            let o = a
                .checked_sub(base)
                .map(|o| o as usize)
                .filter(|o| *o < m.len())
                .ok_or_else(|| nanshe_core::Error::NotFound("poza zakresem".into()))?;
            let n = b.len().min(m.len() - o);
            b[..n].copy_from_slice(&m[o..o + n]);
            Ok(n)
        }
        fn allocations(&self) -> Vec<nanshe_core::Allocation> {
            self.allocs.clone()
        }
        fn read_exact_at(&self, a: u64, b: &mut [u8]) -> bool {
            if self.holes == Some(true) && a >= Self::IMG + 0x2000 {
                return false;
            }
            matches!(self.read_at(a, b), Ok(n) if n == b.len())
        }
        fn thread_regs(&self) -> nanshe_core::ThreadSet {
            self.calls.set(self.calls.get() + 1);
            let mut gpr = [0u64; 16];
            gpr[4] = 0x10_1000 + if self.moved && self.calls.get() > 1 { 8 } else { 0 };
            gpr[5] = 0x10_1060;
            nanshe_core::ThreadSet {
                regs: vec![nanshe_core::ThreadRegs { tid: 21, rip: Self::IMG + 0x1012, gpr, known: self.known }],
                unread: self.unread,
            }
        }
        fn jit_evidence(&self) -> Option<String> {
            self.jit.then(|| "jit:test".to_string())
        }
    }

    /// Ziarno dla celu fuzzingu `unwind`: 8 bajtów nagłówka (rip, rsp, rbp, podział), obraz i stos.
    #[test]
    fn fuzz_seeds() {
        let Some(dir) = std::env::var_os("NANSHE_FUZZ_SEEDS") else { return };
        let dir = std::path::Path::new(&dir).join("unwind");
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stacked::new("r-x");
        let mut seed = Vec::new();
        for w in [0x1012u16, 0x1000, 0x1060, 0x3000] {
            seed.extend(w.to_le_bytes());
        }
        seed.extend(s.image());
        seed.extend(s.stack());
        std::fs::write(dir.join("stack"), seed).unwrap();
    }

    #[test]
    fn stack_of_a_waiting_thread_returning_to_memory_without_a_file_is_reported() {
        let cfg = Config::default();
        let thr = |s: &dyn MemorySource| {
            scan_source(s, &cfg).regions.iter().flat_map(|r| r.findings.clone()).filter(|f| f.detector == "stk-priv").collect::<Vec<_>>()
        };
        // powrót do wykonywalnej pamięci bez pliku: THR-PRIV z adresem powrotu, waga 40
        let f = thr(&Stacked::new("r-x"));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].tag.as_str(), f[0].addr, f[0].weight), ("THR-PRIV", Stacked::TARGET + 0x10, 40));
        assert!(f[0].reason.contains("wątek 21") && f[0].reason.contains("wraca do kodu"), "{}", f[0].reason);
        // powrót do pamięci niewykonywalnej (kod ukryty na czas uśpienia): zgłaszany, innym opisem
        let f = thr(&Stacked::new("rw-"));
        assert!(f.len() == 1 && f[0].weight == 40 && f[0].reason.contains("nie jest wykonywalna"), "{f:?}");
        // środowisko JIT: powrót do kodu bez pliku jest zwykły, do pamięci niewykonywalnej nie
        assert!(thr(&Stacked { jit: true, ..Stacked::new("r-x") }).is_empty());
        assert_eq!(thr(&Stacked { jit: true, ..Stacked::new("rw-") }).len(), 1);
        // kontrole: każdy warunek jest konieczny
        assert!(thr(&Stacked { syscall: false, ..Stacked::new("r-x") }).is_empty(), "wątek nie stoi za syscall");
        assert!(thr(&Stacked { moved: true, ..Stacked::new("r-x") }).is_empty(), "rejestry zmieniły się w czasie odwijania");
        assert!(thr(&Stacked { version: 5, ..Stacked::new("r-x") }).is_empty(), "nieznana wersja informacji o odwijaniu");
        assert!(thr(&Stacked { ret: Stacked::IMG + 0x1180, ..Stacked::new("r-x") }).is_empty(), "stos wraca tylko do obrazów");
        assert!(thr(&Stacked { ret: Stacked::STACK + 0x1800, ..Stacked::new("r-x") }).is_empty(), "adres w regionie własnego stosu");
        assert!(thr(&Stacked { ret: 0x30_0000, ..Stacked::new("r-x") }).is_empty(), "adres poza mapą regionów");
        assert!(thr(&Stacked { mapped: true, ..Stacked::new("rw-") }).is_empty(), "region z plikiem to nie pamięć bez pliku");
        // pokrycie: każdy wynik odwijania trafia do właściwego licznika, porzucone mają powód
        let stats = |s: &dyn MemorySource| {
            let t = scan_source(s, &cfg).stacks.unwrap();
            (t.threads, t.waiting, t.complete, t.foreign, t.abandoned, t.reasons.into_iter().collect::<Vec<_>>())
        };
        let why = |k: &str| vec![(k.to_string(), 1u32)];
        assert_eq!(stats(&Stacked::new("r-x")), (1, 1, 0, 1, 0, vec![]));
        assert_eq!(stats(&Stacked { ret: 0, ..Stacked::new("r-x") }), (1, 1, 1, 0, 0, vec![]), "zerowy adres powrotu to dno stosu");
        assert_eq!(stats(&Stacked { syscall: false, ..Stacked::new("r-x") }), (1, 0, 0, 0, 0, vec![]));
        assert_eq!(stats(&Stacked { moved: true, ..Stacked::new("r-x") }), (1, 1, 0, 0, 1, why("moved")));
        assert_eq!(
            stats(&Stacked { moved: true, ret: 0, ..Stacked::new("r-x") }),
            (1, 1, 0, 0, 1, why("moved")),
            "stos czysty też musi być stabilny"
        );
        assert_eq!(stats(&Stacked { version: 5, ..Stacked::new("r-x") }), (1, 1, 0, 0, 1, why("unwind-info")));
        assert_eq!(
            stats(&Stacked { ret: Stacked::IMG + 0x1180, ..Stacked::new("r-x") }),
            (1, 1, 1, 0, 0, vec![]),
            "stos wraca tylko do obrazów i kończy się zerem"
        );
        assert_eq!(stats(&Stacked { ret: Stacked::STACK + 0x1800, ..Stacked::new("r-x") }), (1, 1, 0, 0, 1, why("own-stack")));
        assert_eq!(stats(&Stacked { ret: 0x30_0000, ..Stacked::new("r-x") }), (1, 1, 0, 0, 1, why("outside-map")));
        // Adres powrotu w obrazie, przed którym nie ma instrukcji wywołania: STK-SPOOF w regionie obrazu, z adresem
        // i bajtami sprzed niego; stos nie liczy się ani jako odwinięty do dna, ani jako wracający poza moduły.
        let spoof = |s: &dyn MemorySource| {
            let rep = scan_source(s, &cfg);
            let f: Vec<Finding> = rep.regions.iter().flat_map(|r| r.findings.clone()).filter(|f| f.tag == "STK-SPOOF").collect();
            let t = rep.stacks.unwrap();
            (f, (t.waiting, t.complete, t.foreign, t.spoofed, t.abandoned))
        };
        let (f, st) = spoof(&Stacked { no_call: true, ..Stacked::new("r-x") });
        assert_eq!((f.len(), st), (1, (1, 0, 0, 1, 0)));
        assert_eq!((f[0].addr, f[0].weight, f[0].detector.as_str()), (Stacked::IMG + 0x1150, 30, "stk-spoof"));
        assert!(
            f[0].reason.contains("wątek 21") && f[0].reason.contains("0x7ff000001150") && f[0].reason.contains("0000000000000000"),
            "{}",
            f[0].reason
        );
        assert!(thr(&Stacked { no_call: true, ..Stacked::new("r-x") }).is_empty(), "odwijanie kończy się na podrobionej ramce");
        // dalsza ramka też jest sprawdzana: B wraca do obrazu pod adres bez wywołania przed nim
        let (f, st) = spoof(&Stacked { ret: Stacked::IMG + 0x1190, ..Stacked::new("r-x") });
        assert_eq!((f.len(), f[0].addr, st), (1, Stacked::IMG + 0x1190, (1, 0, 0, 1, 0)));
        // kontrole: zwykły stos, stos, który zmienił się w czasie odwijania, i inny system niż Windows
        assert_eq!(spoof(&Stacked::new("r-x")).0.len(), 0);
        assert_eq!(spoof(&Stacked { ret: Stacked::IMG + 0x1180, ..Stacked::new("r-x") }), (vec![], (1, 1, 0, 0, 0)));
        assert_eq!(spoof(&Stacked { no_call: true, moved: true, ..Stacked::new("r-x") }), (vec![], (1, 0, 0, 0, 1)));
        // funkcja B odtwarza wskaźnik stosu z rbp: bez znanej wartości rbp nie wolno zgadywać
        assert_eq!(stats(&Stacked { known: 1 << 4, ..Stacked::new("r-x") }), (1, 1, 0, 0, 1, why("register-unknown")));
        assert_eq!(stats(&Stacked { known: 1 << 4 | 1 << 5, ..Stacked::new("r-x") }), (1, 1, 0, 1, 0, vec![]));
        // wątki, których rejestrów źródło nie odczytało, są w liczniku osobno
        assert_eq!(scan_source(&Stacked { unread: 7, ..Stacked::new("r-x") }, &cfg).stacks.unwrap().unread, 7);
        // mapa bez strony nagłówka obrazu (odczyt z hiperwizora: strona poza tablicami stron procesu):
        // bez rezerwacji obraz zaczyna się za nagłówkiem i tablicy funkcji nie ma, z rezerwacją odwijanie działa
        let headless = || Stacked { headless: true, ..Stacked::new("r-x") };
        assert_eq!(stats(&headless()), (1, 1, 0, 0, 1, why("no-table")));
        let whole = vec![nanshe_core::Allocation { base: Stacked::IMG, size: 0x3000 }];
        assert_eq!(stats(&Stacked { allocs: whole.clone(), ..headless() }), (1, 1, 0, 1, 0, vec![]));
        // rezerwacja jest dobierana po adresie obrazu, nie po kolejności: wcześniejsza rezerwacja innego modułu nie przeszkadza
        let two =
            vec![nanshe_core::Allocation { base: 0x30_0000, size: 0x1000 }, nanshe_core::Allocation { base: Stacked::IMG, size: 0x3000 }];
        assert_eq!(stats(&Stacked { allocs: two, ..headless() }), (1, 1, 0, 1, 0, vec![]));
        // kontrola: rezerwacja, która nie obejmuje obrazu, niczego nie zmienia
        assert_eq!(
            stats(&Stacked { allocs: vec![nanshe_core::Allocation { base: Stacked::IMG - 0x10000, size: 0x10000 }], ..headless() }),
            (1, 1, 0, 0, 1, why("no-table"))
        );
        // obraz, którego nazwy pliku źródło nie ustaliło, nadal jest obrazem: odwijanie przez niego działa
        assert_eq!(stats(&Stacked { nameless: true, ..Stacked::new("r-x") }), (1, 1, 0, 1, 0, vec![]));
        // źródło, które strony nieobecne w pamięci wypełnia zerami, musi to zgłosić przy odczycie ścisłym:
        // inaczej pusta tablica funkcji daje fałszywie "czysty" stos (pierwszy wiersz pokazuje ten błąd)
        assert_eq!(stats(&Stacked { holes: Some(false), ..Stacked::new("r-x") }), (1, 1, 1, 0, 0, vec![]));
        assert_eq!(stats(&Stacked { holes: Some(true), ..Stacked::new("r-x") }), (1, 1, 0, 0, 1, why("table-read")));
        // region ze znaleziskiem niesie opis swojej rezerwacji: rozmiar i liczbę regionów mapy w jej zakresie
        let alloc_of =
            |s: &dyn MemorySource| scan_source(s, &cfg).regions.iter().find(|r| r.region.base == Stacked::TARGET).unwrap().allocation;
        assert_eq!(alloc_of(&Stacked::new("r-x")), None);
        let wide = vec![nanshe_core::Allocation { base: Stacked::STACK, size: 0x10_1000 }];
        assert_eq!(
            alloc_of(&Stacked { allocs: wide, ..Stacked::new("r-x") }),
            Some(AllocInfo { base: Stacked::STACK, size: 0x10_1000, regions: 2 })
        );
        let island = vec![
            nanshe_core::Allocation { base: Stacked::STACK, size: 0x2000 },
            nanshe_core::Allocation { base: Stacked::TARGET, size: 0x1000 },
        ];
        assert_eq!(
            alloc_of(&Stacked { allocs: island, ..Stacked::new("r-x") }),
            Some(AllocInfo { base: Stacked::TARGET, size: 0x1000, regions: 1 })
        );
        // rezerwacja kończąca się przed regionem albo zaczynająca za nim go nie dotyczy
        let other = vec![
            nanshe_core::Allocation { base: Stacked::STACK, size: 0x2000 },
            nanshe_core::Allocation { base: Stacked::TARGET + 0x1000, size: 0x1000 },
        ];
        assert_eq!(alloc_of(&Stacked { allocs: other, ..Stacked::new("r-x") }), None);
        // tylko Windows x64
        struct Lin(Stacked);
        impl MemorySource for Lin {
            fn info(&self) -> SourceInfo {
                SourceInfo { os: "linux".into(), ..self.0.info() }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                self.0.regions()
            }
            fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
                self.0.read_at(a, b)
            }
            fn thread_regs(&self) -> nanshe_core::ThreadSet {
                self.0.thread_regs()
            }
        }
        assert!(thr(&Lin(Stacked::new("r-x"))).is_empty());
        assert_eq!(scan_source(&Lin(Stacked::new("r-x")), &cfg).stacks, None);
    }

    /// Proces macOS arm64: biblioteka z pliku (wejście do jądra pod LIB+0x100), stos wątku i region bez pliku.
    struct MacStack {
        target_prot: &'static str,
        jit: bool,
        ret: u64,
        moved: bool,
        unread: u32,
        calls: std::cell::Cell<u32>,
    }
    impl MacStack {
        const LIB: u64 = 0x1_8000_0000;
        const STACK: u64 = 0x1_6000_0000;
        const TARGET: u64 = 0x1_0400_0000;
        fn new(target_prot: &'static str) -> Self {
            MacStack { target_prot, jit: false, ret: Self::TARGET + 0x180, moved: false, unread: 0, calls: Default::default() }
        }
    }
    impl MemorySource for MacStack {
        fn info(&self) -> SourceInfo {
            SourceInfo {
                os: "macos".into(),
                arch: "aarch64".into(),
                pid: Some(7),
                name: Some("app".into()),
                source_type: "live".into(),
                exe: Some("/Applications/App.app/Contents/MacOS/app".into()),
                exe_deleted: false,
                exe_verified: false,
            }
        }
        fn regions(&self) -> Result<Vec<Region>> {
            Ok(vec![
                reg(Self::TARGET, 0x4000, self.target_prot, RegionKind::Private, None),
                reg(Self::STACK, 0x4000, "rw-", RegionKind::Stack, None),
                reg(Self::LIB, 0x4000, "r-x", RegionKind::Mapped, Some("/usr/lib/libx.dylib")),
            ])
        }
        fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
            // biblioteka: rozkazy nop z jednym svc #0x80; stos: dwie ramki, druga wraca pod `ret`; cel: nop
            let nop = [0x1f, 0x20, 0x03, 0xd5];
            for (i, x) in b.iter_mut().enumerate() {
                let at = a + i as u64;
                *x = if (Self::LIB + 0x100..Self::LIB + 0x104).contains(&at) {
                    fpwalk::SVC_80[(at - Self::LIB - 0x100) as usize]
                } else if (Self::STACK..Self::STACK + 0x4000).contains(&at) {
                    let o = at - Self::STACK;
                    let word = |v: u64, base: u64| v.to_le_bytes()[(o - base) as usize];
                    match o {
                        0x100..=0x107 => word(Self::STACK + 0x140, 0x100),
                        0x108..=0x10f => word(Self::LIB + 0x300, 0x108),
                        0x140..=0x147 => 0,
                        0x148..=0x14f => word(self.ret, 0x148),
                        _ => 0,
                    }
                } else {
                    nop[(at & 3) as usize]
                };
            }
            Ok(b.len())
        }
        fn thread_frames(&self) -> nanshe_core::FrameSet {
            let n = self.calls.get();
            self.calls.set(n + 1);
            let sp = Self::STACK + 0x80 + if self.moved && n > 0 { 0x10 } else { 0 };
            nanshe_core::FrameSet {
                regs: vec![nanshe_core::FrameRegs { tid: 31, pc: Self::LIB + 0x104, lr: Self::LIB + 0x200, fp: Self::STACK + 0x100, sp }],
                unread: self.unread,
            }
        }
        fn jit_evidence(&self) -> Option<String> {
            self.jit.then(|| "jit:test".to_string())
        }
    }

    #[test]
    fn macos_stack_of_a_waiting_thread_returning_to_memory_without_a_file_is_reported() {
        let cfg = Config::default();
        let thr = |s: &dyn MemorySource| {
            scan_source(s, &cfg).regions.into_iter().flat_map(|r| r.findings).filter(|f| f.tag == "THR-PRIV").collect::<Vec<_>>()
        };
        let f = thr(&MacStack::new("r-x"));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].addr, f[0].weight), (MacStack::TARGET + 0x180, 40));
        assert!(f[0].reason.contains("wątek 31") && f[0].reason.contains("wraca do kodu"), "{}", f[0].reason);
        let f = thr(&MacStack::new("rw-"));
        assert!(f.len() == 1 && f[0].reason.contains("nie jest wykonywalna"), "{f:?}");
        // dowód z systemu na dozwolony JIT: powrót do kodu bez pliku jest zwykły, do pamięci niewykonywalnej nie
        assert!(thr(&MacStack { jit: true, ..MacStack::new("r-x") }).is_empty());
        assert_eq!(thr(&MacStack { jit: true, ..MacStack::new("rw-") }).len(), 1);
        // kontrole
        assert!(thr(&MacStack { ret: MacStack::LIB + 0x400, ..MacStack::new("r-x") }).is_empty(), "stos wraca tylko do kodu z pliku");
        assert!(thr(&MacStack { moved: true, ..MacStack::new("r-x") }).is_empty(), "rejestry zmieniły się w czasie przejścia");
        assert!(thr(&MacStack { ret: MacStack::STACK + 0x2000, ..MacStack::new("r-x") }).is_empty(), "adres w regionie własnego stosu");
        let stats = |s: &dyn MemorySource| {
            let t = scan_source(s, &cfg).stacks.unwrap();
            (t.threads, t.unread, t.waiting, t.complete, t.foreign, t.abandoned, t.reasons.into_iter().collect::<Vec<_>>())
        };
        let why = |k: &str| vec![(k.to_string(), 1u32)];
        assert_eq!(stats(&MacStack::new("r-x")), (1, 0, 1, 0, 1, 0, vec![]));
        assert_eq!(stats(&MacStack { ret: MacStack::LIB + 0x400, ..MacStack::new("r-x") }), (1, 0, 1, 1, 0, 0, vec![]));
        assert_eq!(stats(&MacStack { moved: true, ..MacStack::new("r-x") }), (1, 0, 1, 0, 0, 1, why("moved")));
        assert_eq!(stats(&MacStack { ret: MacStack::STACK + 0x2000, ..MacStack::new("r-x") }), (1, 0, 1, 0, 0, 1, why("own-stack")));
        assert_eq!(stats(&MacStack { ret: 0x10, ..MacStack::new("r-x") }), (1, 0, 1, 0, 0, 1, why("outside-map")));
        assert_eq!(stats(&MacStack { unread: 3, ..MacStack::new("r-x") }).1, 3);
        // łańcuch ramek tylko na macOS arm64: te same dane w procesie innego systemu nie są oceniane
        struct Lin(MacStack);
        impl MemorySource for Lin {
            fn info(&self) -> SourceInfo {
                SourceInfo { os: "freebsd".into(), ..self.0.info() }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                self.0.regions()
            }
            fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
                self.0.read_at(a, b)
            }
            fn thread_frames(&self) -> nanshe_core::FrameSet {
                self.0.thread_frames()
            }
        }
        assert_eq!(scan_source(&Lin(MacStack::new("r-x")), &cfg).stacks, None);
    }

    /// Linux: stos wątku czekającego w jądrze jest przeszukiwany; adres powrotu do kodu bez pliku za instrukcją
    /// wywołania daje THR-PRIV, a pokrycie mówi o stosach przeszukanych, nie odwiniętych.
    #[test]
    fn linux_stack_holding_a_return_address_into_code_without_a_file_is_reported() {
        const CODE: u64 = 0x7f00_0000_0000;
        const LIB: u64 = 0x7f10_0000_0000;
        const STACK: u64 = 0x7ffc_0000_0000;
        struct Lin {
            call: bool,
            jit: bool,
            moved: bool,
            waiting: bool,
            n: std::cell::Cell<u32>,
        }
        impl Lin {
            fn new() -> Self {
                Lin { call: true, jit: false, moved: false, waiting: true, n: std::cell::Cell::new(0) }
            }
        }
        impl MemorySource for Lin {
            fn info(&self) -> SourceInfo {
                SourceInfo {
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    pid: Some(9),
                    name: Some("p".into()),
                    source_type: "live".into(),
                    exe: None,
                    exe_deleted: false,
                    exe_verified: false,
                }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                Ok(vec![
                    reg(CODE, 0x1000, "r-x", RegionKind::Private, None),
                    reg(LIB, 0x1000, "r-x", RegionKind::Mapped, Some("/usr/lib/libc.so.6")),
                    reg(STACK, 0x2000, "rw-", RegionKind::Private, None),
                ])
            }
            fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
                b.fill(0x90);
                for (i, x) in b.iter_mut().enumerate() {
                    let at = a + i as u64;
                    // call rax tuż przed CODE+0x100; na stosie pod STACK+0x1040 adres powrotu CODE+0x100
                    if self.call && at == CODE + 0xfe {
                        *x = 0xff
                    } else if self.call && at == CODE + 0xff {
                        *x = 0xd0
                    } else if (STACK + 0x1040..STACK + 0x1048).contains(&at) {
                        *x = (CODE + 0x100).to_le_bytes()[(at - STACK - 0x1040) as usize]
                    } else if at >= STACK {
                        *x = 0
                    }
                }
                Ok(b.len())
            }
            fn thread_frames(&self) -> nanshe_core::FrameSet {
                let n = self.n.get();
                self.n.set(n + 1);
                let sp = if !self.waiting { 0 } else { STACK + 0x1000 + if self.moved && n > 0 { 0x10 } else { 0 } };
                nanshe_core::FrameSet { regs: vec![nanshe_core::FrameRegs { tid: 44, pc: LIB + 0x10, lr: 0, fp: 0, sp }], unread: 0 }
            }
            fn jit_evidence(&self) -> Option<String> {
                self.jit.then(|| "jit:test".to_string())
            }
        }
        let cfg = Config::default();
        let run = |s: &Lin| {
            let r = scan_source(s, &cfg);
            let st = r.stacks.clone().unwrap();
            (r.regions.into_iter().flat_map(|r| r.findings).filter(|f| f.tag == "THR-PRIV").collect::<Vec<_>>(), st)
        };
        let (f, st) = run(&Lin::new());
        assert!(
            f.len() == 1
                && f[0].addr == CODE + 0x100
                && f[0].weight == 40
                && f[0].reason.contains("wątek 44")
                && f[0].reason.contains("adres powrotu"),
            "{f:?}"
        );
        assert_eq!((st.threads, st.waiting, st.searched, st.foreign, st.complete, st.abandoned, st.search_only), (1, 1, 0, 1, 0, 0, true));
        // bez instrukcji wywołania przed adresem: stos przeszukany, nic do zgłoszenia
        let (f, st) = run(&Lin { call: false, ..Lin::new() });
        assert!(f.is_empty() && (st.searched, st.foreign) == (1, 0), "{st:?}");
        // środowisko z dozwolonym JIT: powrót do kodu bez pliku jest zwykły
        assert!(run(&Lin { jit: true, ..Lin::new() }).0.is_empty());
        // wątek ruszył w czasie przeszukiwania; wątek, który nie czeka w jądrze
        let (f, st) = run(&Lin { moved: true, ..Lin::new() });
        assert!(f.is_empty() && st.reasons.get("moved") == Some(&1), "{st:?}");
        let (f, st) = run(&Lin { waiting: false, ..Lin::new() });
        assert!(f.is_empty() && (st.threads, st.waiting) == (1, 0), "{st:?}");
    }

    /// Linux: wątek czeka w bibliotece, a łańcuch ramek z `.eh_frame` wraca do pamięci bez pliku, która nie jest
    /// wykonywalna. Przeszukanie stosu tego nie widzi (szuka tylko kodu wykonywalnego); odwijanie tak.
    #[test]
    fn linux_stack_unwound_to_memory_without_a_file_that_is_not_executable_is_reported() {
        use ehunwind::tests::{memory, module, regions, stack, ANON, LIB, STACK};
        struct Lin {
            prot: &'static str,
            ret: u64,
            moved: bool,
            n: std::cell::Cell<u32>,
        }
        impl MemorySource for Lin {
            fn info(&self) -> SourceInfo {
                SourceInfo {
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    pid: Some(7),
                    name: Some("agent".into()),
                    source_type: "live".into(),
                    exe: Some("/usr/bin/agent".into()),
                    exe_deleted: false,
                    exe_verified: true,
                }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                Ok(regions(self.prot))
            }
            fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
                if memory(module(), stack(self.ret))(a, b) {
                    return Ok(b.len());
                }
                // pamięć bez pliku: szum zamiast kodu
                for (i, x) in b.iter_mut().enumerate() {
                    *x = (a as usize + i).wrapping_mul(131) as u8;
                }
                Ok(b.len())
            }
            fn thread_frames(&self) -> nanshe_core::FrameSet {
                let n = self.n.get();
                self.n.set(n + 1);
                let sp = STACK + 0x1000 + if self.moved && n > 0 { 0x10 } else { 0 };
                nanshe_core::FrameSet { regs: vec![nanshe_core::FrameRegs { tid: 61, pc: LIB + 0x1010, lr: 0, fp: 0, sp }], unread: 0 }
            }
        }
        let cfg = Config::default();
        let new = |prot, ret| Lin { prot, ret, moved: false, n: Default::default() };
        let run = |s: &Lin| {
            let r = scan_source(s, &cfg);
            let st = r.stacks.clone().unwrap();
            let f: Vec<Finding> = r.regions.into_iter().flat_map(|r| r.findings).filter(|f| f.tag == "THR-PRIV").collect();
            (f, (st.waiting, st.complete, st.searched, st.foreign, st.abandoned), st.reasons.into_iter().collect::<Vec<_>>())
        };
        let (f, st, _) = run(&new("rw-", ANON + 0x180));
        assert_eq!((f.len(), st), (1, (1, 0, 0, 1, 0)));
        assert_eq!((f[0].addr, f[0].weight), (ANON + 0x180, 40));
        assert!(f[0].reason.contains("wątek 61") && f[0].reason.contains("nie jest wykonywalna"), "{}", f[0].reason);
        // stos, który dochodzi do dna przez same moduły, jest policzony jako odwinięty
        assert_eq!(run(&new("rw-", LIB + 0x1250)), (vec![], (1, 1, 0, 0, 0), vec![]));
        // Kod wykonywalny bez pliku zgłasza tylko przeszukanie (z potwierdzeniem instrukcją wywołania); tu przed
        // adresem jej nie ma, więc wątek jest policzony jako przeszukany
        assert_eq!(run(&new("r-x", ANON + 0x180)), (vec![], (1, 0, 1, 0, 0), vec![]));
        // odwijanie przerwane: wątek zostaje przeszukany, a powód jest podany
        assert_eq!(run(&new("rw-", LIB + 0x1350)), (vec![], (1, 0, 1, 0, 0), vec![("register-unknown".to_string(), 1)]));
        assert_eq!(run(&new("rw-", STACK + 0x1800)), (vec![], (1, 0, 1, 0, 0), vec![("own-stack".to_string(), 1)]));
        // wątek ruszył w czasie badania
        let (f, st, why) = run(&Lin { moved: true, ..new("rw-", ANON + 0x180) });
        assert!(f.is_empty() && st == (1, 0, 0, 0, 1) && why == [("moved".to_string(), 1)], "{st:?} {why:?}");
    }

    #[test]
    fn x_tmp_on_macos_flags_code_mapped_from_shared_temporary_directories() {
        let cfg = Config::default();
        struct Mac(Region);
        impl MemorySource for Mac {
            fn info(&self) -> SourceInfo {
                SourceInfo {
                    os: "macos".into(),
                    arch: "aarch64".into(),
                    pid: Some(7),
                    name: Some("app".into()),
                    source_type: "live".into(),
                    exe: None,
                    exe_deleted: false,
                    exe_verified: false,
                }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                Ok(vec![self.0.clone()])
            }
            fn read_at(&self, _a: u64, b: &mut [u8]) -> Result<usize> {
                for (i, x) in b.iter_mut().enumerate() {
                    *x = [0x1f, 0x20, 0x03, 0xd5][i & 3];
                }
                Ok(b.len())
            }
        }
        let run = |path: &str, prot: &str| tags(&scan_source(&Mac(reg(0x1_0000_0000, 16384, prot, RegionKind::Mapped, Some(path))), &cfg));
        for path in ["/private/tmp/x.dylib", "/private/var/tmp/x", "/Users/Shared/x.dylib", "/tmp/x"] {
            assert_eq!(run(path, "r-x"), ["X-TMP"], "{path}");
        }
        assert!(run("/private/tmp/x.dylib", "r--").is_empty(), "bez prawa wykonania");
        assert!(run("/usr/lib/dyld", "r-x").is_empty());
        assert!(
            run("/private/var/folders/ab/cd/T/AppTranslocation/X/d/App.app/Contents/MacOS/App", "r-x").is_empty(),
            "katalog tymczasowy użytkownika nie jest na liście"
        );
        assert!(run("/Users/jan/Applications/x", "r-x").is_empty());
        assert!(run("/var/lock/x", "r-x").is_empty(), "lista Linuksa nie obowiązuje na macOS");
    }

    #[test]
    fn windows_jit_needs_verified_exe_and_system_runtime_image() {
        struct Win {
            verified: bool,
            runtime: Option<(&'static str, RegionKind)>,
            payload: Vec<u8>,
            map_x: bool,
        }
        impl MemorySource for Win {
            fn info(&self) -> SourceInfo {
                SourceInfo {
                    os: "windows".into(),
                    arch: "x86_64".into(),
                    pid: Some(7),
                    name: Some("app.exe".into()),
                    source_type: "live".into(),
                    exe: Some("C:\\Windows\\System32\\app.exe".into()),
                    exe_deleted: false,
                    exe_verified: self.verified,
                }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                let mut v = vec![reg(0x10000, 8192, "rwx", RegionKind::Private, None)];
                if self.map_x {
                    v.push(reg(0x30000, 4096, "r-x", RegionKind::Mapped, None));
                    v.push(reg(
                        0x40000,
                        4096,
                        "r-x",
                        RegionKind::Mapped,
                        Some("\\Device\\HarddiskVolume3\\Users\\jan\\AppData\\Local\\Temp\\payload.bin"),
                    ));
                }
                if let Some((path, kind)) = self.runtime {
                    v.push(reg(0x7ff0_0000, 4096, "r--", kind, Some(path)));
                }
                Ok(v)
            }
            fn read_at(&self, a: u64, b: &mut [u8]) -> Result<usize> {
                if (0x10000..0x12000).contains(&a) {
                    let o = (a - 0x10000) as usize;
                    let n = b.len().min(self.payload.len() - o);
                    b[..n].copy_from_slice(&self.payload[o..o + n]);
                    Ok(n)
                } else {
                    let n = b.len().min(4096);
                    b[..n].fill(0);
                    Ok(n)
                }
            }
        }
        const CLR: &str = "\\Device\\HarddiskVolume3\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll";
        let cfg = Config::default();
        let scan = |verified, runtime, payload: Vec<u8>, map_x| scan_source(&Win { verified, runtime, payload, map_x }, &cfg);
        let nop = || vec![0x90u8; 8192];
        // sterta JIT w procesie z systemowym .NET: 60 -> 20, znaleziska widoczne, stały token
        let p = scan(true, Some((CLR, RegionKind::Image)), nop(), true);
        assert_eq!(
            (p.regions[0].score, p.regions[0].severity, p.regions[0].allowlisted.as_deref()),
            (20, Severity::Info, Some("jit:dotnet"))
        );
        assert_eq!(p.regions[0].findings.len(), 2);
        assert_eq!((p.regions[1].score, p.regions[1].allowlisted.is_some()), (10, true), "X-MAP sekcji bez pliku obniżony");
        assert_eq!(
            (p.regions[2].score, p.regions[2].allowlisted.is_some()),
            (30, false),
            "wykonywalne mapowanie pliku nigdy nie jest obniżane"
        );
        assert_eq!(
            scan(
                true,
                Some((
                    "\\Device\\HarddiskVolume3\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\1.2\\msedge.dll",
                    RegionKind::Image
                )),
                nop(),
                false
            )
            .regions[0]
                .allowlisted
                .as_deref(),
            Some("jit:webview2")
        );
        // każdy warunek jest konieczny
        assert_eq!(scan(false, Some((CLR, RegionKind::Image)), nop(), false).regions[0].score, 60, "program spoza katalogów systemowych");
        assert_eq!(scan(true, None, nop(), false).regions[0].score, 60, "brak modułu środowiska");
        assert_eq!(scan(true, Some((CLR, RegionKind::Mapped)), nop(), false).regions[0].score, 60, "plik zmapowany jako dane, nie obraz");
        for fake in [
            "\\Device\\HarddiskVolume3\\Users\\jan\\AppData\\clr.dll",
            "\\Device\\HarddiskVolume3\\x\\Windows\\Microsoft.NET\\Framework64\\v4\\clr.dll",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\notclr.dll",
            "\\Device\\HarddiskVolume3\\Windows\\Temp\\clr.dll",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\spool\\drivers\\color\\coreclr.dll",
            "\\Device\\HarddiskVolume3\\Program Files\\Evil\\msedge.dll",
        ] {
            assert_eq!(scan(true, Some((fake, RegionKind::Image)), nop(), false).regions[0].score, 60, "{fake}");
        }
        // ładunek o wysokiej entropii przebija próg mimo obniżki, a nagłówek obrazu nie jest obniżany
        assert_eq!(scan(true, Some((CLR, RegionKind::Image)), noise(8192), false).regions[0].severity, Severity::Suspicious);
        let mut pe = nop();
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x88].copy_from_slice(b"PE\0\0\x64\x86\x01\x00");
        let h = scan(true, Some((CLR, RegionKind::Image)), pe, false);
        assert_eq!((h.regions[0].score, h.regions[0].severity), (60, Severity::High), "RWX 10 + X-PRIV 10 + HDR 40");
    }

    /// Źródło z wątkami i informacją o zmienionym kodzie, do testów detektorów THR-PRIV i IMG-MOD.
    struct Live {
        os: &'static str,
        verified: bool,
        regs: Vec<Region>,
        threads: Vec<ThreadInfo>,
        modified: Vec<(u64, u64)>,
        compared: bool,
        same_file: bool,
    }
    impl MemorySource for Live {
        fn info(&self) -> SourceInfo {
            SourceInfo {
                os: self.os.into(),
                arch: "x86_64".into(),
                pid: Some(7),
                name: Some("p".into()),
                source_type: "live".into(),
                exe: Some("C:\\Windows\\System32\\p.exe".into()),
                exe_deleted: false,
                exe_verified: self.verified,
            }
        }
        fn regions(&self) -> Result<Vec<Region>> {
            Ok(self.regs.clone())
        }
        fn read_at(&self, _a: u64, b: &mut [u8]) -> Result<usize> {
            let n = b.len().min(4096);
            b[..n].fill(0x90);
            Ok(n)
        }
        fn threads(&self) -> Vec<ThreadInfo> {
            self.threads.clone()
        }
        fn modified_code(&self, r: &Region) -> Option<CodeChange> {
            self.modified.iter().find(|m| m.0 == r.base).map(|m| CodeChange {
                bytes: m.1,
                first: r.base + 0x1000,
                compared: self.compared,
                verified: self.same_file,
            })
        }
    }

    #[test]
    fn thread_in_memory_without_a_file_is_flagged_at_full_weight() {
        let cfg = Config::default();
        let regs = vec![
            reg(0x10000, 4096, "r-x", RegionKind::Private, None),
            reg(0x7ff0_0000, 8192, "r-x", RegionKind::Image, Some("\\Device\\HarddiskVolume3\\Windows\\System32\\ntdll.dll")),
            reg(
                0x7ff1_0000,
                4096,
                "r--",
                RegionKind::Image,
                Some("\\Device\\HarddiskVolume3\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll"),
            ),
        ];
        let scan = |threads: Vec<ThreadInfo>, verified| {
            scan_source(
                &Live { os: "windows", verified, regs: regs.clone(), threads, modified: vec![], compared: false, same_file: false },
                &cfg,
            )
        };
        let p = scan(vec![ThreadInfo { tid: 44, addr: 0x10800 }, ThreadInfo { tid: 45, addr: 0x7ff0_0100 }], false);
        assert_eq!(tags(&p), ["X-PRIV", "THR-PRIV"]);
        let f = p.regions[0].findings.iter().find(|f| f.tag == "THR-PRIV").unwrap();
        assert_eq!((f.addr, f.weight, p.regions[0].score, p.regions[0].severity), (0x10800, 40, 70, Severity::High));
        assert!(f.reason.contains("44") && !f.reason.contains("45"));
        // kontrola: wątek w kodzie z pliku nie jest znaleziskiem, a bez wątków zostaje sam X-PRIV
        assert_eq!(tags(&scan(vec![ThreadInfo { tid: 45, addr: 0x7ff0_0100 }], false)), ["X-PRIV"]);
        assert_eq!(tags(&scan(vec![], false)), ["X-PRIV"]);
        // w procesie ze środowiskiem JIT X-PRIV jest obniżany, ale wątek w pamięci bez pliku nie
        let j = scan(vec![ThreadInfo { tid: 44, addr: 0x10800 }], true);
        assert_eq!(
            (j.regions[0].score, j.regions[0].severity, j.regions[0].allowlisted.as_deref()),
            (50, Severity::Suspicious, Some("jit:dotnet"))
        );
        // Linux: ten sam detektor; region jądra ([vdso]) nie jest znaleziskiem
        let mut vdso = reg(0x20000, 4096, "r-x", RegionKind::Unknown, None);
        vdso.label = Some("[vdso]".into());
        let l = scan_source(
            &Live {
                os: "linux",
                verified: false,
                regs: vec![vdso, reg(0x30000, 4096, "rwx", RegionKind::Private, None)],
                threads: vec![ThreadInfo { tid: 9, addr: 0x20010 }, ThreadInfo { tid: 10, addr: 0x30010 }],
                modified: vec![],
                compared: false,
                same_file: false,
            },
            &cfg,
        );
        assert_eq!(tags(&l), ["RWX", "X-PRIV", "THR-PRIV"]);
    }

    #[test]
    fn modified_code_of_a_file_is_flagged_only_in_read_only_executable_mappings() {
        let cfg = Config::default();
        let code = reg(0x7ff0_0000, 8192, "r-x", RegionKind::Image, Some("\\Device\\HarddiskVolume3\\Windows\\System32\\amsi.dll"));
        let scan = |r: Region, modified: Vec<(u64, u64)>| {
            scan_source(
                &Live { os: "windows", verified: false, regs: vec![r], threads: vec![], modified, compared: false, same_file: false },
                &cfg,
            )
        };
        let p = scan(code.clone(), vec![(0x7ff0_0000, 4096)]);
        assert_eq!(tags(&p), ["IMG-MOD"]);
        assert_eq!(
            (p.regions[0].findings[0].addr, p.regions[0].findings[0].weight, p.regions[0].severity),
            (0x7ff0_1000, 40, Severity::Suspicious)
        );
        assert!(p.regions[0].findings[0].reason.contains("4 KiB"));
        // Windows: zmiana w zwykłej bibliotece ma wagę "info" (łagodne przyczyny są częste), w Linuksie pełną
        let user32 = Region { backing: Some("\\Device\\HarddiskVolume3\\Windows\\System32\\user32.dll".into()), ..code.clone() };
        let u = scan(user32.clone(), vec![(0x7ff0_0000, 4096)]);
        assert_eq!((u.regions[0].findings[0].weight, u.regions[0].severity), (10, Severity::Info));
        let lin = scan_source(
            &Live {
                os: "linux",
                verified: false,
                regs: vec![Region { kind: RegionKind::Mapped, backing: Some("/usr/lib/libc.so.6".into()), ..code.clone() }],
                threads: vec![],
                modified: vec![(0x7ff0_0000, 4096)],
                compared: false,
                same_file: false,
            },
            &cfg,
        );
        assert_eq!((lin.regions[0].findings[0].weight, lin.regions[0].severity), (40, Severity::Suspicious));
        // po porównaniu z plikiem znalezisko podaje liczbę różnych bajtów i adres pierwszego; zwykła biblioteka
        // Windows ma nadal 10 punktów (takie różnice są na stacji powszechne), moduł ochronny 40
        let cmp_as = |r: Region, bytes, same_file| {
            scan_source(
                &Live {
                    os: "windows",
                    verified: false,
                    regs: vec![r],
                    threads: vec![],
                    modified: vec![(0x7ff0_0000, bytes)],
                    compared: true,
                    same_file,
                },
                &cfg,
            )
        };
        let cmp = |r: Region, bytes| cmp_as(r, bytes, true);
        let c = cmp(user32.clone(), 5);
        assert_eq!((c.regions[0].findings[0].weight, c.regions[0].severity), (10, Severity::Info));
        assert!(
            c.regions[0].findings[0].reason.contains("5 bajtów") && c.regions[0].findings[0].reason.contains("0x7ff01000"),
            "{}",
            c.regions[0].findings[0].reason
        );
        assert_eq!(cmp(code.clone(), 5).regions[0].findings[0].weight, 40);
        // kontrola: porównanie z plikiem o potwierdzonej tożsamości nie wykazało różnic, więc znaleziska nie ma
        assert!(tags(&cmp(user32.clone(), 0)).is_empty());
        // zgodność z plikiem, którego tożsamości nie potwierdzono, nie wygasza znaleziska (plik mógł zostać podmieniony)
        let u = cmp_as(user32, 0, false);
        assert_eq!((tags(&u), u.regions[0].findings[0].weight), (vec!["IMG-MOD".to_string()], 10));
        assert!(u.regions[0].findings[0].reason.contains("tożsamości pliku nie potwierdzono"), "{}", u.regions[0].findings[0].reason);
        assert_eq!(
            cmp_as(code.clone(), 0, false).regions[0].findings[0].weight,
            10,
            "także dla modułu ochronnego: różnicy nie stwierdzono"
        );
        // kontrole: brak zmian, zero bajtów, dane (bez prawa wykonania), kod zapisywalny (to domena RWX), pamięć bez pliku
        assert!(tags(&scan(code.clone(), vec![])).is_empty());
        assert!(tags(&scan(code.clone(), vec![(0x7ff0_0000, 0)])).is_empty());
        assert!(tags(&scan(Region { prot: Prot::parse("r--"), ..code.clone() }, vec![(0x7ff0_0000, 4096)])).is_empty());
        assert!(
            !tags(&scan(Region { prot: Prot::parse("rwx"), ..code.clone() }, vec![(0x7ff0_0000, 4096)])).contains(&"IMG-MOD".to_string())
        );
        assert!(!tags(&scan(Region { backing: None, kind: RegionKind::Private, ..code }, vec![(0x7ff0_0000, 4096)]))
            .contains(&"IMG-MOD".to_string()));
    }

    #[test]
    fn region_limit_keeps_findings_and_marks_result_incomplete() {
        let mk = || Fake {
            name: "x",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: (0..5u64).map(|i| (reg(0x10000 + i * 0x10000, 8192, "rwx", RegionKind::Private, None), vec![0x90u8; 8192])).collect(),
        };
        let cut = scan_source(&mk(), &Config { max_regions: 3, ..Config::default() });
        assert_eq!(cut.regions.len(), 3, "znaleziska z regionów przed limitem zostają");
        assert!(cut.error.as_deref().unwrap_or("").contains("obcięta do limitu 3"));
        // kontrola: poniżej limitu wynik jest pełny i bez błędu
        let full = scan_source(&mk(), &Config { max_regions: 6, ..Config::default() });
        assert_eq!((full.regions.len(), full.error.is_none()), (5, true));
    }

    #[test]
    fn unreadable_region_does_not_allocate_its_full_size() {
        struct Dead;
        impl MemorySource for Dead {
            fn info(&self) -> SourceInfo {
                SourceInfo {
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    pid: Some(1),
                    name: None,
                    source_type: "live".into(),
                    exe: None,
                    exe_deleted: false,
                    exe_verified: false,
                }
            }
            fn regions(&self) -> Result<Vec<Region>> {
                Ok(vec![])
            }
            fn read_at(&self, _: u64, _: &mut [u8]) -> Result<usize> {
                Err(Error::Access("x".into()))
            }
        }
        let big = reg(0x10000, 64 << 20, "r--", RegionKind::Private, None);
        let buf = read_region(&Dead, &big, 64 << 20);
        assert!(buf.is_empty() && buf.capacity() <= 1 << 20, "pojemność {}", buf.capacity());
    }

    #[test]
    fn jit_allowlist_lowers_but_shows() {
        let mk = |name, exe, exe_deleted| Fake {
            name,
            exe,
            exe_deleted,
            exe_verified: true,
            regs: vec![(reg(0x10000, 8192, "rwx", RegionKind::Private, None), vec![0x90; 8192])],
        };
        let cfg = Config::default();
        let jit = scan_source(&mk("node", Some("/usr/bin/node"), false), &cfg);
        assert_eq!(jit.regions[0].score, 20);
        assert_eq!(jit.regions[0].allowlisted.as_deref(), Some("jit:node"), "stały token, bez ścieżki z badanego systemu");
        // właściwa ścieżka, ale plik niepotwierdzony przez backend (np. /usr z kontenera)
        let mut unverified = mk("node", Some("/usr/bin/node"), false);
        unverified.exe_verified = false;
        assert_eq!(scan_source(&unverified, &cfg).regions[0].score, 60);
        assert_eq!(jit.regions[0].findings.len(), 2, "znaleziska pozostają widoczne");
        // sama nazwa procesu niczego nie obniża: proces może nazwać się dowolnie
        for (name, exe, deleted) in [
            ("node", None, false),                 // nieznany plik programu
            ("node", Some("/tmp/evil"), false),    // nazwa podszyta, inny plik
            ("node", Some("/tmp/node"), false),    // właściwa nazwa pliku, zły katalog
            ("node", Some("/usr/bin/node"), true), // plik usunięty z dysku
            ("node", Some("/usr/../tmp/node"), false),
            ("evil", Some("/usr/bin/evil"), false),
        ] {
            let p = scan_source(&mk(name, exe, deleted), &cfg);
            assert_eq!((p.regions[0].score, p.regions[0].allowlisted.clone()), (60, None), "{name} {exe:?} {deleted}");
        }
    }

    #[test]
    fn ent_x_in_file_backed_code_needs_large_share() {
        let cfg = Config::default();
        let file = |hot: usize| {
            // 40 stron kodu, z czego `hot` o wysokiej entropii
            let mut d = vec![0x90u8; 40 * 4096];
            d[..hot * 4096].copy_from_slice(&noise(hot * 4096));
            Fake {
                name: "x",
                exe: None,
                exe_deleted: false,
                exe_verified: false,
                regs: vec![(reg(0x10000, 40 * 4096, "r-x", RegionKind::Mapped, Some("/usr/lib/libc.so.6")), d)],
            }
        };
        let few = scan_source(&file(3), &cfg);
        assert_eq!((few.regions[0].score, few.regions[0].severity), (10, Severity::Info), "tablice stałych w .text to nie alarm");
        let many = scan_source(&file(20), &cfg);
        assert_eq!((many.regions[0].score, many.regions[0].severity), (30, Severity::Suspicious), "obraz spakowany");
        // ten sam układ bez zwykłego pliku: pełna waga już od jednej strony
        let mut del = file(3);
        del.regs[0].0.backing_deleted = true;
        assert!(scan_source(&del, &cfg).regions[0].findings.iter().any(|f| f.tag == "ENT-X" && f.weight == 30));
        // Biblioteka zaktualizowana na dysku (plik usunięty z katalogu pakietów) w procesie o potwierdzonym pliku
        // programu: pojedyncze strony mają niską wagę jak przy pliku istniejącym, a razem z DEL-EXEC 10 to "info".
        let updated = |exe_verified: bool, path: &'static str, hot: usize| {
            let mut f = file(hot);
            f.exe = Some("/usr/bin/dash");
            f.exe_verified = exe_verified;
            f.regs[0].0 = reg(0x10000, 40 * 4096, "r-x", RegionKind::Mapped, Some(path));
            f.regs[0].0.backing_deleted = true;
            let r = scan_source(&f, &cfg);
            (r.regions[0].findings.iter().find(|f| f.tag == "ENT-X").map(|f| f.weight), r.max_severity)
        };
        assert_eq!(updated(true, "/usr/lib/aarch64-linux-gnu/libc.so.6", 3), (Some(10), Severity::Info));
        // pełna waga zostaje: duży udział stron, plik programu niepotwierdzony, plik spoza katalogów pakietów
        assert_eq!(updated(true, "/usr/lib/aarch64-linux-gnu/libc.so.6", 20).0, Some(30));
        assert_eq!(updated(false, "/usr/lib/aarch64-linux-gnu/libc.so.6", 3).0, Some(30));
        assert_eq!(updated(true, "/home/jan/libc.so.6", 3).0, Some(30));
        // biblioteka z katalogu pakietów w procesie o potwierdzonym pliku programu: tablice stałych, niska waga
        let lib = |exe: &'static str, verified: bool, path: &'static str, prot: &'static str| {
            let mut f = file(20);
            f.exe = Some(exe);
            f.exe_verified = verified;
            f.regs[0].0 = reg(0x10000, 40 * 4096, prot, RegionKind::Mapped, Some(path));
            let r = scan_source(&f, &cfg);
            r.regions[0].findings.iter().find(|f| f.tag == "ENT-X").map(|f| f.weight)
        };
        assert_eq!(lib("/usr/lib/postgresql/15/bin/postgres", true, "/usr/lib/libhogweed.so.6", "r-x"), Some(10));
        // pełna waga zostaje: plik programu niepotwierdzony, sam plik programu, plik spoza katalogów pakietów,
        // ścieżka wychodząca z katalogu, region zapisywalny
        assert_eq!(lib("/usr/lib/postgresql/15/bin/postgres", false, "/usr/lib/libhogweed.so.6", "r-x"), Some(30));
        assert_eq!(lib("/usr/bin/packed", true, "/usr/bin/packed", "r-x"), Some(30));
        assert_eq!(lib("/usr/bin/p", true, "/home/jan/lib.so", "r-x"), Some(30));
        // katalogi oprogramowania instalowanego ręcznie nie dają obniżki
        for path in ["/usr/local/lib/libx.so", "/opt/app/libx.so", "/snap/app/1/libx.so"] {
            assert_eq!(lib("/usr/bin/p", true, path, "r-x"), Some(30), "{path}");
        }
        assert_eq!(lib("/usr/bin/p", true, "/usr/lib/../../tmp/lib.so", "r-x"), Some(30));
        assert_eq!(lib("/usr/bin/p", true, "/usr/lib/libhogweed.so.6", "rwx"), Some(30));
    }

    #[test]
    fn guarded_exec_region_is_flagged_and_counted_unreadable() {
        let mk = |prot, label: Option<&str>| {
            let mut r = reg(0x10000, 4096, prot, RegionKind::Private, None);
            r.label = label.map(String::from);
            r.readable = label.is_none();
            // dane z nagłówkiem PE: gdyby skaner czytał region strażnika, odpaliłby HDR
            let mut d = vec![0u8; 4096];
            d[..2].copy_from_slice(b"MZ");
            d[0x3c] = 0x80;
            d[0x80..0x84].copy_from_slice(b"PE\0\0");
            d[0x80 + 4] = 0x64;
            d[0x80 + 5] = 0x86;
            d[0x80 + 6] = 1;
            Fake { name: "x", exe: None, exe_deleted: false, exe_verified: false, regs: vec![(r, d)] }
        };
        let p = scan_source(&mk("r-x", Some(GUARD_LABEL)), &Config::default());
        assert_eq!(tags(&p), ["X-PRIV", "GUARD-X"]);
        assert_eq!((p.regions_unreadable, p.bytes_scanned, p.regions[0].score), (1, 0, 60));
        // kontrole: ten sam region bez strażnika jest czytany; strażnik bez X (stos) nie jest znaleziskiem
        let p = scan_source(&mk("r-x", None), &Config::default());
        assert_eq!((tags(&p), p.regions_unreadable), (vec!["X-PRIV".to_string(), "HDR".to_string()], 0));
        let p = scan_source(&mk("rw-", Some(GUARD_LABEL)), &Config::default());
        assert!(tags(&p).is_empty());
        assert_eq!(p.regions_unreadable, 0);
    }

    #[test]
    fn unreadable_region_is_counted_and_scan_continues() {
        let f = Fake {
            name: "x",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![
                (reg(0x50000, 4096, "r--", RegionKind::Private, None), vec![]), // odczyt się nie powiedzie
                (reg(0x60000, 4096, "rwx", RegionKind::Private, None), vec![0x90; 4096]),
            ],
        };
        let p = scan_source(&f, &Config::default());
        assert_eq!(p.regions_unreadable, 1);
        assert_eq!(p.regions.len(), 1);
    }

    #[test]
    fn deterministic_and_no_bytes() {
        let f = Fake {
            name: "evil",
            exe: None,
            exe_deleted: false,
            exe_verified: false,
            regs: vec![(reg(0x10000, 8192, "rwx", RegionKind::Private, None), noise(8192))],
        };
        let mut cfg = Config::default();
        assert_eq!(scan_source(&f, &cfg), scan_source(&f, &cfg));
        cfg.preview_bytes = 0;
        assert!(scan_source(&f, &cfg).regions[0].findings.iter().all(|f| f.bytes_hex.is_none()));
    }
    /// Strojenie z pomiaru na 20 hostach Linux: każda reguła ma kontrole, w których pełna waga zostaje.
    #[test]
    fn lab_tuning_lowers_only_the_measured_benign_classes() {
        let cfg = Config::default();
        let weights = |f: &Fake, tag: &str| -> Vec<u32> {
            scan_source(f, &cfg).regions.iter().flat_map(|r| r.findings.iter().filter(|x| x.tag == tag).map(|x| x.weight)).collect()
        };
        let fake = |exe: &'static str, verified: bool, regs: Vec<(Region, Vec<u8>)>| Fake {
            name: "p",
            exe: Some(exe),
            exe_deleted: false,
            exe_verified: verified,
            regs,
        };
        let code = vec![0x90u8; 8192];

        // 1. usunięty plik z katalogu pakietów: informacja o potrzebie restartu, nie "podejrzane"
        let del = |path: &'static str| {
            let mut r = reg(0x10000, 8192, "r-x", RegionKind::Mapped, Some(path));
            r.backing_deleted = true;
            fake("/usr/sbin/sshd", true, vec![(r, code.clone())])
        };
        assert_eq!(weights(&del("/usr/lib64/libssl.so.3.2.2"), "DEL-EXEC"), [10]);
        for other in ["/tmp/x.so", "/home/u/.cache/x.so", "/dev/shm/x", "/usr/../tmp/x.so", "/var/lib/app/x.so"] {
            assert_eq!(weights(&del(other), "DEL-EXEC"), [30], "{other}");
        }
        // proces bez potwierdzonego pliku programu (np. z kontenera z własnym /usr): pełna waga
        let mut unverified = del("/usr/lib64/libssl.so.3.2.2");
        unverified.exe_verified = false;
        assert_eq!(weights(&unverified, "DEL-EXEC"), [30]);

        // 2. memfd o nazwie libffi w procesie, który ma zmapowaną libffi: niska waga
        let ffi = |exe: &'static str, verified: bool, lib: Option<&'static str>, memfd: &'static str| {
            let mut m = reg(0x30000, 8192, "r-x", RegionKind::Mapped, Some(memfd));
            m.backing_deleted = true;
            let mut regs = vec![(m, code.clone())];
            if let Some(l) = lib {
                regs.push((reg(0x50000, 8192, "r-x", RegionKind::Mapped, Some(l)), code.clone()));
            }
            fake(exe, verified, regs)
        };
        assert_eq!(weights(&ffi("/usr/bin/python3.11", true, Some("/usr/lib64/libffi.so.8.1.2"), "memfd:libffi"), "MEMFD"), [10]);
        assert_eq!(
            weights(&ffi("/usr/bin/python3.11", true, Some("/usr/lib64/libffi.so.8.1.2"), "memfd:payload"), "MEMFD"),
            [40],
            "inna nazwa mapowania"
        );
        // ta sama nazwa, ale region nie wygląda jak tablica skoków libffi: duży, zapisywalny albo o wysokiej entropii
        let ffi_shape = |size: usize, prot: &'static str, noisy: bool| {
            let mut m = reg(0x30000, size as u64, prot, RegionKind::Mapped, Some("memfd:libffi"));
            m.backing_deleted = true;
            let data: Vec<u8> = if noisy {
                (0..size).map(|i| (i as u32).wrapping_mul(2654435761).rotate_left(13) as u8 ^ (i >> 3) as u8).collect()
            } else {
                vec![0x90u8; size]
            };
            fake(
                "/usr/bin/python3.11",
                true,
                vec![(m, data), (reg(0x5000000, 8192, "r-x", RegionKind::Mapped, Some("/usr/lib64/libffi.so.8.1.2")), code.clone())],
            )
        };
        assert_eq!(weights(&ffi_shape(4096, "r-x", false), "MEMFD"), [10]);
        assert_eq!(weights(&ffi_shape(1 << 20, "r-x", false), "MEMFD"), [40], "duży region");
        assert_eq!(weights(&ffi_shape(4096, "rwx", false), "MEMFD"), [40], "zapisywalny");
        assert_eq!(weights(&ffi_shape(4096, "r-x", true), "MEMFD"), [40], "wysoka entropia");
        // region nieprzeczytany (tylko wykonywalny) albo przeczytany częściowo: brak danych to nie "niska entropia"
        let unread = |prot: &'static str, have: usize| {
            let mut m = reg(0x30000, 8192, prot, RegionKind::Mapped, Some("memfd:libffi"));
            m.backing_deleted = true;
            fake(
                "/usr/bin/python3.11",
                true,
                vec![
                    (m, vec![0x90u8; have]),
                    (reg(0x5000000, 8192, "r-x", RegionKind::Mapped, Some("/usr/lib64/libffi.so.8.1.2")), code.clone()),
                ],
            )
        };
        assert_eq!(weights(&unread("--x", 0), "MEMFD"), [40], "bez prawa odczytu");
        assert_eq!(weights(&unread("r-x", 4096), "MEMFD"), [40], "odczyt częściowy");
        assert_eq!(weights(&unread("r-x", 8192), "MEMFD"), [10], "kontrola: odczyt pełny");
        assert_eq!(weights(&ffi("/usr/bin/python3.11", true, None, "memfd:libffi"), "MEMFD"), [40], "proces bez libffi");
        assert_eq!(
            weights(&ffi("/usr/bin/python3.11", true, Some("/tmp/libffi.so.8"), "memfd:libffi"), "MEMFD"),
            [40],
            "libffi spoza katalogu systemowego"
        );
        assert_eq!(
            weights(&ffi("/usr/bin/python3.11", false, Some("/usr/lib64/libffi.so.8.1.2"), "memfd:libffi"), "MEMFD"),
            [40],
            "niepotwierdzony plik programu"
        );
        assert_eq!(
            weights(&ffi("/home/u/python3.11", true, Some("/usr/lib64/libffi.so.8.1.2"), "memfd:libffi"), "MEMFD"),
            [40],
            "program spoza katalogów systemowych"
        );

        // 3. nagłówek programu w dużym regionie danych procesu QEMU: pamięć maszyny wirtualnej
        let guest = |exe: &'static str, size: usize, prot: &'static str| {
            let mut d = vec![0u8; size];
            for at in [0usize, 4096 * 3] {
                if at + 64 <= size {
                    d[at..at + 4].copy_from_slice(b"\x7fELF");
                    d[at + 4] = 2;
                    d[at + 5] = 1;
                    d[at + 6] = 1;
                    d[at + 16] = 3;
                }
            }
            fake(exe, true, vec![(reg(0x7f00_0000_0000, size as u64, prot, RegionKind::Private, None), d)])
        };
        assert_eq!(weights(&guest("/usr/libexec/qemu-kvm", 16 << 20, "rw-"), "HDR"), [10], "jeden wpis na region o niskiej wadze");
        assert_eq!(weights(&guest("/usr/bin/qemu-system-x86_64", 16 << 20, "rw-"), "HDR"), [10]);
        assert_eq!(weights(&guest("/usr/sbin/sshd", 16 << 20, "rw-"), "HDR"), [40, 40], "zwykły proces");
        assert_eq!(weights(&guest("/usr/bin/qemu-img", 16 << 20, "rw-"), "HDR"), [40, 40], "narzędzie QEMU, które nie jest hiperwizorem");
        assert_eq!(weights(&guest("/usr/libexec/qemu-kvm", 16384, "rw-"), "HDR"), [40, 40], "mały region w procesie hiperwizora");
        assert_eq!(weights(&guest("/usr/libexec/qemu-kvm", 16 << 20, "r-x"), "HDR"), [40, 40], "region wykonywalny w procesie hiperwizora");

        // 3b. odczyt z hiperwizora: nagłówek w regionie niewykonywalnym liczy się tylko przy znanym rodzaju "prywatny"
        struct Vm(Fake, RegionKind);
        impl MemorySource for Vm {
            fn info(&self) -> SourceInfo {
                SourceInfo { os: "windows".into(), source_type: "vm".into(), ..self.0.info() }
            }
            fn regions(&self) -> nanshe_core::Result<Vec<Region>> {
                self.0.regions().map(|v| {
                    v.into_iter()
                        .map(|mut r| {
                            r.kind = self.1;
                            r
                        })
                        .collect()
                })
            }
            fn read_at(&self, a: u64, b: &mut [u8]) -> nanshe_core::Result<usize> {
                self.0.read_at(a, b)
            }
        }
        let vm_hdr = |prot: &'static str, kind: RegionKind| -> usize {
            scan_source(&Vm(guest("/usr/sbin/sshd", 16384, prot), kind), &cfg)
                .regions
                .iter()
                .flat_map(|r| &r.findings)
                .filter(|x| x.tag == "HDR")
                .count()
        };
        assert_eq!(
            (
                vm_hdr("rw-", RegionKind::Unknown),
                vm_hdr("rw-", RegionKind::Mapped),
                vm_hdr("rw-", RegionKind::Private),
                vm_hdr("r-x", RegionKind::Unknown)
            ),
            (0, 0, 2, 2)
        );

        // 4. interpretery i programy z własną kompilacją w locie: obniżka także dla nazw z numerem wersji
        let rwx = |exe: &'static str, verified: bool| {
            scan_source(&fake(exe, verified, vec![(reg(0x10000, 8192, "rwx", RegionKind::Private, None), code.clone())]), &cfg)
        };
        for exe in ["/usr/bin/python3.14", "/usr/sbin/php-fpm8.2", "/usr/sbin/apache2", "/usr/bin/gnome-shell"] {
            let p = rwx(exe, true);
            assert!(
                p.regions[0].allowlisted.is_some() && p.regions[0].score == 20,
                "{exe}: {:?} {}",
                p.regions[0].allowlisted,
                p.regions[0].score
            );
        }
        assert_eq!(rwx("/usr/bin/python3.14", true).regions[0].allowlisted.as_deref(), Some("jit:python"));
        for (exe, verified) in
            [("/usr/bin/python3.14", false), ("/usr/bin/pythonista", true), ("/home/u/python3.14", true), ("/usr/bin/3.14", true)]
        {
            let p = rwx(exe, verified);
            assert!(p.regions[0].allowlisted.is_none() && p.regions[0].score == 60, "{exe} {verified}");
        }
    }

    /// Detektor wzorców shellcode'u: każda klasa osobno, zasady wagi i kontrole, w których nie ma znaleziska.
    #[test]
    fn shellcode_patterns_are_found_only_in_code_without_a_plain_file() {
        use crate::detectors::{shc_arm64, shc_x86, ShcClass};
        let pad = |code: &[u8]| {
            let mut d = vec![0x90u8; 4096];
            d[64..64 + code.len()].copy_from_slice(code);
            d
        };
        let classes = |code: &[u8]| -> Vec<ShcClass> { shc_x86(&pad(code)).into_iter().map(|h| h.0).collect() };
        assert_eq!(classes(&[0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0]), [ShcClass::Peb]); // mov rax, gs:[0x60]
        assert_eq!(classes(&[0x64, 0xa1, 0x30, 0, 0, 0]), [ShcClass::Peb]); // mov eax, fs:[0x30]
        assert_eq!(classes(&[0x64, 0x8b, 0x15, 0x30, 0, 0, 0]), [ShcClass::Peb]); // mov edx, fs:[0x30]
        assert_eq!(classes(&[0xac, 0x3c, 0x61, 0x7c, 0x02, 0x2c, 0x20, 0x41, 0xc1, 0xc9, 0x0d, 0x41, 0x01, 0xc1]), [ShcClass::ApiHash]); // pętla block_api
        assert_eq!(classes(&[0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0, 0, 0, 0x0f, 0x05, 0xc3]), [ShcClass::SyscallStub]);
        // pośrednie wywołanie jądra: numer, potem skok przez rejestr (jmp r11), przez rax albo przez pamięć
        assert_eq!(classes(&[0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0, 0, 0, 0x41, 0xff, 0xe3]), [ShcClass::IndirectSyscall]);
        assert_eq!(
            classes(&[0x4c, 0x8b, 0xd1, 0xb8, 0x50, 0, 0, 0, 0x49, 0xbb, 1, 2, 3, 4, 5, 6, 0, 0, 0xff, 0xe0]),
            [ShcClass::IndirectSyscall]
        );
        assert_eq!(classes(&[0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0, 0, 0, 0xff, 0x25, 0x10, 0, 0, 0]), [ShcClass::IndirectSyscall]);
        assert_eq!(classes(&[0xe8, 0, 0, 0, 0, 0x5b]), [ShcClass::GetPc]);
        assert_eq!(classes(&[0xd9, 0xee, 0xd9, 0x74, 0x24, 0xf4, 0x5b]), [ShcClass::GetPc]);
        assert_eq!(classes(&[0xfc, 0x48, 0x83, 0xe4, 0xf0, 0xe8, 0xc0, 0, 0, 0]), [ShcClass::StagerPrologue]);
        assert_eq!(classes(&[0x6a, 0x3b, 0x58, 0x99, 0x48, 0xbb, 0x2f, 0x62, 0x69, 0x6e, 0x0f, 0x05]), [ShcClass::Execve]);
        // kontrole: sama instrukcja ror 13 bez pętli, odczyt TEB (gs:[0x30]), mov eax bez syscall, zwykły call, nic
        for benign in [
            &[0xc1u8, 0xc9, 0x0d][..],
            &[0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0],
            &[0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0, 0, 0, 0xc3],
            &[0xe8, 0x10, 0, 0, 0, 0x5b],
            &[0x6a, 0x3b, 0x58, 0xc3],
            &[],
        ] {
            assert_eq!(classes(benign), [], "{benign:x?}");
        }
        // arm64: svc tylko jako wyrównana instrukcja
        // arm64: svc liczy się tylko z ustawieniem numeru wywołania tuż przed nim (mov x16 na macOS, mov x8 na Linuksie)
        let mac = [0x30u8, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4]; // mov x16, #1; svc #0x80
        let lin = [0xa8u8, 0x1b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4]; // mov x8, #221; svc #0
        assert_eq!((shc_arm64(&mac), shc_arm64(&lin)), (vec![(ShcClass::Svc, 4)], vec![(ShcClass::Svc, 4)]));
        // kontrole: samo svc (przypadkowe cztery bajty w kodzie JIT), numer w innym rejestrze, svc niewyrównane
        assert_eq!(shc_arm64(&[0x1f, 0x20, 0x03, 0xd5, 0x01, 0x10, 0x00, 0xd4]), []);
        assert_eq!(shc_arm64(&[0x28, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4]), []);
        assert_eq!(shc_arm64(&[0x00, 0x30, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4, 0x00, 0x00, 0x00]), []);

        let cfg = Config::default();
        let run = |arch: &'static str, prot: &'static str, backing: Option<&'static str>, deleted: bool, code: &[u8]| -> Vec<u32> {
            struct A(Fake, &'static str);
            impl MemorySource for A {
                fn info(&self) -> SourceInfo {
                    SourceInfo { arch: self.1.into(), ..self.0.info() }
                }
                fn regions(&self) -> nanshe_core::Result<Vec<Region>> {
                    self.0.regions()
                }
                fn read_at(&self, a: u64, b: &mut [u8]) -> nanshe_core::Result<usize> {
                    self.0.read_at(a, b)
                }
            }
            let mut r = reg(0x10000, 4096, prot, if backing.is_some() { RegionKind::Mapped } else { RegionKind::Private }, backing);
            r.backing_deleted = deleted;
            let f = Fake { name: "p", exe: Some("/usr/bin/p"), exe_deleted: false, exe_verified: true, regs: vec![(r, pad(code))] };
            scan_source(&A(f, arch), &cfg)
                .regions
                .iter()
                .flat_map(|r| r.findings.iter().filter(|x| x.tag == "SHC").map(|x| x.weight))
                .collect()
        };
        let peb = [0x65u8, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0];
        let two: Vec<u8> = [&peb[..], &[0xe8, 0, 0, 0, 0, 0x5b][..]].concat();
        let stager = [0xfcu8, 0x48, 0x83, 0xe4, 0xf0, 0xe8, 0xc0, 0, 0, 0];
        assert_eq!(run("x86_64", "r-x", None, false, &peb), [20], "pojedyncza słabsza klasa");
        assert_eq!(run("x86_64", "r-x", None, false, &two), [40], "dwie klasy");
        assert_eq!(run("x86_64", "rwx", None, false, &stager), [40], "mocna klasa");
        assert_eq!(run("x86_64", "r-x", Some("memfd:x"), true, &two), [40], "plik tylko w pamięci");
        // kontrole: kod z pliku na dysku (także usuniętego: zaktualizowana biblioteka), region niewykonywalny, inna architektura
        assert_eq!(run("x86_64", "r-x", Some("/usr/lib/x.so"), true, &two), []);
        assert_eq!(run("x86_64", "r-x", Some("/usr/lib/x.so"), false, &two), []);
        assert_eq!(run("x86_64", "rw-", None, false, &two), []);
        assert_eq!(run("aarch64", "r-x", None, false, &two), []);
        assert_eq!(run("aarch64", "r-x", None, false, &[0xa8, 0x1b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4]), [20]);
        // piaskownica Chromium kopiuje wejścia do jądra do własnej pamięci: w procesie rozpoznanym jako przeglądarka
        // sama taka kopia ma wagę 10; razem z inną klasą albo w zwykłym procesie zostaje pełna waga
        let stub = [0x4cu8, 0x8b, 0xd1, 0xb8, 0x18, 0, 0, 0, 0x0f, 0x05, 0xc3];
        let stub_and_peb: Vec<u8> = [&stub[..], &peb[..]].concat();
        let browser = |exe: &'static str, code: &[u8]| -> Vec<u32> {
            let r = reg(0x10000, 4096, "r-x", RegionKind::Private, None);
            let f = Fake { name: "p", exe: Some(exe), exe_deleted: false, exe_verified: true, regs: vec![(r, pad(code))] };
            scan_source(&f, &cfg).regions.iter().flat_map(|r| r.findings.iter().filter(|x| x.tag == "SHC").map(|x| x.weight)).collect()
        };
        assert_eq!(browser("/usr/bin/chromium", &stub), [10]);
        // ten sam kod w regionie zapisywalnym albo dużym nie wygląda jak piaskownica: pełna waga także w przeglądarce
        let shaped = |prot: &'static str, size: usize| -> Vec<u32> {
            let mut d = vec![0x90u8; size];
            d[64..64 + stub.len()].copy_from_slice(&stub);
            let f = Fake {
                name: "p",
                exe: Some("/usr/bin/chromium"),
                exe_deleted: false,
                exe_verified: true,
                regs: vec![(reg(0x10000, size as u64, prot, RegionKind::Private, None), d)],
            };
            scan_source(&f, &cfg).regions.iter().flat_map(|r| r.findings.iter().filter(|x| x.tag == "SHC").map(|x| x.weight)).collect()
        };
        assert_eq!((shaped("rwx", 4096), shaped("r-x", 1 << 20)), (vec![20], vec![20]));
        assert_eq!(browser("/usr/bin/chromium", &stub_and_peb), [40]);
        // pośrednie wywołanie jądra nie jest kopią wejścia z ntdll: w przeglądarce zachowuje pełną wagę
        assert_eq!(browser("/usr/bin/chromium", &[0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0, 0, 0, 0x41, 0xff, 0xe3]), [20]);
        assert_eq!(browser("/usr/bin/sshd", &stub), [20]);
        assert_eq!(browser("/usr/bin/java", &stub), [20], "środowisko JIT, które nie jest przeglądarką");
    }
}
