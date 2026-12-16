//! Detektory etapu M1 (+ MEMFD i DEL-EXEC, które wynikają wprost z mapy regionów).
use crate::{Config, Ctx};
use nanshe_core::{tr, trf, Finding, Region, RegionKind, PAGE};

pub trait Detector: Sync {
    fn id(&self) -> &'static str;
    fn applies(&self, _info: &nanshe_core::SourceInfo) -> bool {
        true
    }
    fn scan(&self, region: &Region, data: &[u8], ctx: &Ctx) -> Vec<Finding>;
}

pub fn all() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(Rwx),
        Box::new(XPriv),
        Box::new(XMap),
        Box::new(GuardX),
        Box::new(Memfd),
        Box::new(DelExec),
        Box::new(XTmp),
        Box::new(EntX),
        Box::new(Hdr),
        Box::new(ThrPriv),
        Box::new(StkPriv),
        Box::new(StkSpoof),
        Box::new(ImgMod),
        Box::new(Shc),
    ]
}

fn is_memfd(r: &Region) -> bool {
    r.backing.as_deref().map(|b| b.starts_with("memfd:")).unwrap_or(false)
}

/// Katalogi zapisywalne dla wszystkich (sticky), w których wykonywalne mapowanie pliku jest
/// rozpoznanym wskaźnikiem: utwardzanie (CIS) montuje je `noexec` właśnie z tego powodu.
const WORLD_WRITABLE_DIRS: [&str; 8] =
    ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/", "/var/lock/", "/run/lock/", "/dev/mqueue/"];
/// To samo na macOS (jądro podaje ścieżki bez dowiązania /tmp). Katalog tymczasowy użytkownika
/// (/private/var/folders) celowo nie jest na liście: stamtąd system uruchamia programy pobrane z sieci
/// (przeniesienie aplikacji przy pierwszym uruchomieniu) i działają programy aktualizujące.
const MAC_WORLD_WRITABLE_DIRS: [&str; 4] = ["/private/tmp/", "/private/var/tmp/", "/tmp/", "/Users/Shared/"];
pub(crate) fn is_kernel_special(r: &Region) -> bool {
    matches!(
        r.label.as_deref(),
        Some("[vdso]")
            | Some("[vvar]")
            | Some("[vsyscall]")
            | Some("[vvar_vclock]")
            | Some("[sigpage]")
            | Some("[vectors]")
            | Some("[uprobes]")
    )
}

struct Rwx;
impl Detector for Rwx {
    fn id(&self) -> &'static str {
        "rwx"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if r.is_w() && r.is_x() {
            vec![ctx.finding(
                self.id(),
                "RWX",
                r,
                r.base,
                r.size,
                30,
                tr!("region jednocześnie zapisywalny i wykonywalny", "region both writable and executable").into(),
            )]
        } else {
            vec![]
        }
    }
}

struct XPriv;
impl Detector for XPriv {
    fn id(&self) -> &'static str {
        "x-priv"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        let anon =
            r.backing.is_none() && matches!(r.kind, RegionKind::Private | RegionKind::Heap | RegionKind::Stack) && !is_kernel_special(r);
        if r.is_x() && anon {
            let what = match r.kind {
                RegionKind::Heap => tr!("sterta", "heap"),
                RegionKind::Stack => tr!("stos", "stack"),
                _ => tr!("pamięć prywatna/anonimowa", "private/anonymous memory"),
            };
            vec![ctx.finding(
                self.id(),
                "X-PRIV",
                r,
                r.base,
                r.size,
                30,
                trf!("wykonywalna {what} bez pliku źródłowego", "executable {what} not backed by a file"),
            )]
        } else {
            vec![]
        }
    }
}

struct XMap;
impl Detector for XMap {
    fn id(&self) -> &'static str {
        "x-map"
    }
    fn applies(&self, i: &nanshe_core::SourceInfo) -> bool {
        i.os == "windows"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if r.is_x() && r.kind == RegionKind::Mapped {
            vec![ctx.finding(
                self.id(),
                "X-MAP",
                r,
                r.base,
                r.size,
                30,
                trf!(
                    "wykonywalne mapowanie niebędące obrazem modułu ({})",
                    "executable mapping that is not a module image ({})",
                    r.backing.as_deref().unwrap_or(tr!("sekcja bez pliku", "section without a file"))
                ),
            )]
        } else {
            vec![]
        }
    }
}

/// Czy to wykonywalny region za strażnikiem, którego treści nie odczytano.
pub fn is_guarded_exec(r: &Region) -> bool {
    r.is_x() && r.label.as_deref() == Some(nanshe_core::GUARD_LABEL)
}

struct GuardX;
impl Detector for GuardX {
    fn id(&self) -> &'static str {
        "guard-x"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if is_guarded_exec(r) {
            vec![ctx.finding(
                self.id(),
                "GUARD-X",
                r,
                r.base,
                r.size,
                30,
                tr!(
                    "wykonywalny region za strażnikiem (PAGE_GUARD): treść nie została odczytana, detektory treści go nie sprawdziły",
                    "executable region behind a guard page (PAGE_GUARD): contents were not read, content detectors did not examine it"
                )
                .into(),
            )]
        } else {
            vec![]
        }
    }
}

/// Największy region memfd uznawany za tablicę skoków libffi (jedna strona, także przy stronach 64 KiB).
const LIBFFI_MAX: u64 = 0x1_0000;

struct Memfd;
impl Detector for Memfd {
    fn id(&self) -> &'static str {
        "memfd"
    }
    fn applies(&self, i: &nanshe_core::SourceInfo) -> bool {
        i.os == "linux"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if r.is_x() && is_memfd(r) {
            // Biblioteka libffi (wywołania zwrotne w Pythonie, GNOME i innych) tworzy wykonywalne mapowania memfd
            // o nazwie "libffi". Pomiar na 20 hostach Linux (2026-11-23): wszystkie 19 mapowań memfd miały tę nazwę.
            // Nazwę nadaje sam proces, więc obniżka dotyczy tylko procesu z potwierdzonym plikiem programu, który
            // faktycznie ma zmapowaną libffi; kod wstrzyknięty do takiego procesu mógłby się pod nią podszyć.
            // Dodatkowo tylko dla tego, co libffi faktycznie tworzy: mała tablica skoków, niezapisywalna, o niskiej
            // entropii (pomiar: 16 z 16 takich regionów miało 4 KiB, r-x i entropię poniżej 5). Większy, zapisywalny
            // albo gęsty region pod tą nazwą dostaje pełną wagę.
            // Ocena zawartości wymaga zawartości: region, którego nie udało się przeczytać w całości (np. tylko
            // wykonywalny, bez prawa odczytu), nie spełnia warunku i dostaje pełną wagę.
            let read_fully = ctx.data.len() as u64 == r.size && !ctx.page_entropy.is_empty();
            let small_table = r.size <= LIBFFI_MAX && !r.is_w() && read_fully && ctx.page_entropy.iter().all(|e| *e < 6.0);
            if ctx.traits.libffi && small_table && r.backing.as_deref() == Some("memfd:libffi") {
                return vec![ctx.finding(self.id(), "MEMFD", r, r.base, r.size, 10,
                    tr!("wykonywalne mapowanie memfd:libffi w procesie korzystającym z biblioteki libffi (wywołania zwrotne); nazwę mapowania nadaje sam proces",
                        "executable mapping memfd:libffi in a process that uses the libffi library (callbacks); the mapping name is chosen by the process itself").into())];
            }
            vec![ctx.finding(
                self.id(),
                "MEMFD",
                r,
                r.base,
                r.size,
                40,
                trf!("wykonywalne mapowanie {}", "executable mapping {}", r.backing.as_deref().unwrap_or("memfd:")),
            )]
        } else {
            vec![]
        }
    }
}

/// Katalogi, do których instalują pakiety systemu i oprogramowanie dodatkowe (zapis wymaga uprawnień root).
const PACKAGE_DIRS: [&str; 7] = ["/usr/", "/lib/", "/lib64/", "/opt/", "/bin/", "/sbin/", "/snap/"];
// Węższa lista dla obniżki ENT-X: tylko katalogi bibliotek zarządzane przez menedżera pakietów. Bez /usr/local,
// /opt i /snap, bo tam trafia oprogramowanie instalowane ręcznie, także przez napastnika z prawami roota.
const SYSTEM_LIB_DIRS: [&str; 5] = ["/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/"];

struct DelExec;
impl Detector for DelExec {
    fn id(&self) -> &'static str {
        "del-exec"
    }
    fn applies(&self, i: &nanshe_core::SourceInfo) -> bool {
        i.os == "linux" || i.os == "freebsd"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if r.is_x() && r.backing_deleted && !is_memfd(r) {
            let path = r.backing.as_deref().unwrap_or("?");
            // Plik z katalogu, do którego instalują pakiety: aktualizacja usuwa starą wersję biblioteki, a proces
            // używa jej do restartu. Pomiar na 20 hostach Linux (2026-11-23): 3660 z 3662 takich regionów.
            // To informacja dla administratora (usługa wymaga restartu), a nie ślad ukrywania kodu.
            // Sama ścieżka nie wystarcza: proces w kontenerze ma własne /usr, do którego może pisać. Obniżka
            // dotyczy więc tylko procesu z potwierdzonym plikiem programu (ten sam plik, który widzi skaner).
            if ctx.info.exe_verified && !ctx.info.exe_deleted && PACKAGE_DIRS.iter().any(|d| path.starts_with(d)) && !path.contains("/../")
            {
                return vec![ctx.finding(self.id(), "DEL-EXEC", r, r.base, r.size, 10,
                    trf!("wykonywalne mapowanie pliku {path} usuniętego z katalogu pakietów: zwykle biblioteka zaktualizowana na dysku, proces używa starej wersji do restartu",
                         "executable mapping of file {path} deleted from a package directory: usually a library updated on disk, the process uses the old version until restarted"))];
            }
            vec![ctx.finding(
                self.id(),
                "DEL-EXEC",
                r,
                r.base,
                r.size,
                30,
                trf!("wykonywalne mapowanie usuniętego pliku {path}", "executable mapping of deleted file {path}"),
            )]
        } else {
            vec![]
        }
    }
}

/// Wykonywalne mapowanie pliku z katalogu zapisywalnego dla wszystkich (np. `/tmp`). Zamyka
/// znany ślepy punkt M1 na Linuksie (próbka red team `rx-file`): tu nie ma semantyki obrazu
/// jak `X-MAP` na Windows, więc ładunek R-X z pliku omijał wszystkie detektory. Pliki usunięte
/// pokrywa `DEL-EXEC`, pamięć anonimowa `X-PRIV`; ten detektor celuje w plik, który pozostał na dysku.
struct XTmp;
/// Katalogi Windows, do których zwykły użytkownik zapisuje bez podniesienia uprawnień i z których
/// oprogramowanie na stałe nie działa. Profil użytkownika jako całość celowo nie jest na liście:
/// stamtąd działają zwykłe programy (Teams, aplikacje Electron).
const WIN_TEMP_DIRS: [&str; 5] =
    ["\\appdata\\local\\temp\\", "\\appdata\\locallow\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\$recycle.bin\\"];
impl Detector for XTmp {
    fn id(&self) -> &'static str {
        "x-tmp"
    }
    fn applies(&self, i: &nanshe_core::SourceInfo) -> bool {
        i.os == "linux" || i.os == "windows" || i.os == "macos"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        let Some(b) = r.backing.as_deref() else { return vec![] };
        if !r.is_x() {
            return vec![];
        }
        if ctx.info.os == "windows" {
            // Obraz modułu (SEC_IMAGE) załadowany z katalogu tymczasowego: treść zgadza się z plikiem,
            // więc IMG-MOD milczy, a X-MAP dotyczy tylko sekcji niebędących obrazem.
            let low = b.to_ascii_lowercase();
            return if r.kind == RegionKind::Image && WIN_TEMP_DIRS.iter().any(|d| low.contains(d)) {
                vec![ctx.finding(
                    self.id(),
                    "X-TMP",
                    r,
                    r.base,
                    r.size,
                    30,
                    trf!(
                        "kod modułu załadowanego z katalogu tymczasowego ({b})",
                        "code of a module loaded from a temporary directory ({b})"
                    ),
                )]
            } else {
                vec![]
            };
        }
        let dirs: &[&str] = if ctx.info.os == "macos" { &MAC_WORLD_WRITABLE_DIRS } else { &WORLD_WRITABLE_DIRS };
        if r.kind == RegionKind::Mapped && !r.backing_deleted && !is_memfd(r) && dirs.iter().any(|d| b.starts_with(d)) {
            vec![ctx.finding(
                self.id(),
                "X-TMP",
                r,
                r.base,
                r.size,
                30,
                trf!(
                    "wykonywalne mapowanie pliku z katalogu zapisywalnego dla wszystkich ({b})",
                    "executable mapping of a file from a world-writable directory ({b})"
                ),
            )]
        } else {
            vec![]
        }
    }
}

/// Wątek zlokalizowany w pamięci bez pliku. Sterty JIT mają wykonywalne regiony bez pliku, ale ich
/// wątki startują (Windows) i wywołują jądro (Linux) z kodu bibliotek, więc ten sygnał odróżnia
/// działający wstrzyknięty kod od zwykłej kompilacji w locie. Nie podlega obniżce dla JIT.
struct ThrPriv;
impl Detector for ThrPriv {
    fn id(&self) -> &'static str {
        "thr-priv"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if ctx.threads.is_empty() || r.backing.is_some() || r.kind == RegionKind::Image || is_kernel_special(r) {
            return vec![];
        }
        let tids = ctx.threads.iter().take(4).map(|t| t.tid.to_string()).collect::<Vec<_>>().join(", ");
        let more = if ctx.threads.len() > 4 { format!(" i {} kolejnych", ctx.threads.len() - 4) } else { String::new() };
        let what = if ctx.info.os == "windows" {
            tr!("ma adres startu w pamięci bez pliku", "has its start address in memory not backed by a file")
        } else {
            tr!("wywołuje jądro z kodu w pamięci bez pliku", "calls the kernel from code in memory not backed by a file")
        };
        vec![ctx.finding(
            self.id(),
            "THR-PRIV",
            r,
            ctx.threads[0].addr,
            PAGE as u64,
            40,
            trf!("wątek {tids}{more} {what}", "thread {tids}{more} {what}"),
        )]
    }
}

/// Wątek czeka w jądrze, a jego stos wywołań wraca do pamięci bez pliku (Windows x64, macOS arm64). Dwa przypadki:
/// pamięć wykonywalna (działający kod bez pliku, także gdy wątek przejęto, a adres startu jest
/// legalny) i pamięć niewykonywalna (kod ukryty na czas uśpienia: uprawnienia zdjęte, treść
/// zaszyfrowana). W procesie z rozpoznanym środowiskiem JIT powrót do pamięci wykonywalnej jest
/// zwykłym stanem wątku zarządzanego i nie jest zgłaszany; powrót do niewykonywalnej zawsze.
struct StkPriv;
impl Detector for StkPriv {
    fn id(&self) -> &'static str {
        "stk-priv"
    }
    fn applies(&self, i: &nanshe_core::SourceInfo) -> bool {
        i.os == "windows" || i.os == "macos" || i.os == "linux"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if ctx.returns.is_empty() || r.backing.is_some() {
            return vec![];
        }
        if r.is_x() && ctx.allow.is_some() {
            return vec![];
        }
        let tids = ctx.returns.iter().take(4).map(|t| t.tid.to_string()).collect::<Vec<_>>().join(", ");
        let more = if ctx.returns.len() > 4 { trf!(" i {} kolejnych", " and {} more", ctx.returns.len() - 4) } else { String::new() };
        // Linux: stos jest przeszukiwany, a nie odwijany ramka po ramce (jądro nie udostępnia wskaźnika ramki)
        // i dotyczy to kodu wykonywalnego; powrót do pamięci niewykonywalnej pochodzi z odwijania po `.eh_frame`
        let what = if ctx.info.os == "linux" && r.is_x() {
            tr!("czeka w jądrze, a na jego stosie jest adres powrotu do kodu w pamięci bez pliku (tuż za instrukcją wywołania)", "waits in the kernel and its stack holds a return address into code in memory not backed by a file (right after a call instruction)")
        } else if r.is_x() {
            tr!(
                "czeka w jądrze, a jego stos wywołań wraca do kodu w pamięci bez pliku",
                "waits in the kernel and its call stack returns to code in memory not backed by a file"
            )
        } else {
            tr!("czeka w jądrze, a jego stos wywołań wraca do pamięci bez pliku, która nie jest wykonywalna (tak wygląda kod ukryty na czas uśpienia)", "waits in the kernel and its call stack returns to memory not backed by a file that is not executable (this is what code hidden while sleeping looks like)")
        };
        vec![ctx.finding(
            self.id(),
            "THR-PRIV",
            r,
            ctx.returns[0].addr,
            PAGE as u64,
            40,
            trf!("wątek {tids}{more} {what}", "thread {tids}{more} {what}"),
        )]
    }
}

/// Wątek czeka w jądrze, a na jego stosie wywołań jest adres powrotu do modułu z pliku, przed którym nie stoi
/// instrukcja wywołania. Zwykłe wywołanie zawsze zostawia adres tuż za sobą, więc taką ramkę ktoś wstawił
/// ręcznie: tak ukrywa się, skąd naprawdę przyszło wywołanie (podstawiony adres powrotu, sfabrykowane ramki).
/// Detektor nie widzi podróbek, w których każdy adres starannie dobrano tak, żeby stał za wywołaniem.
struct StkSpoof;
impl Detector for StkSpoof {
    fn id(&self) -> &'static str {
        "stk-spoof"
    }
    fn applies(&self, i: &nanshe_core::SourceInfo) -> bool {
        i.os == "windows"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if ctx.spoofed.is_empty() || r.backing.is_none() {
            return vec![];
        }
        let tids = ctx.spoofed.iter().take(4).map(|t| t.tid.to_string()).collect::<Vec<_>>().join(", ");
        let more = if ctx.spoofed.len() > 4 { trf!(" i {} kolejnych", " and {} more", ctx.spoofed.len() - 4) } else { String::new() };
        let addr = ctx.spoofed[0].addr;
        // osiem bajtów sprzed adresu: analityk widzi od razu, że nie kończą się instrukcją wywołania
        let off = addr.saturating_sub(r.base) as usize;
        let before = off.checked_sub(8).and_then(|s| ctx.data.get(s..off)).map(nanshe_core::hex).unwrap_or_else(|| "?".into());
        vec![ctx.finding(
            self.id(),
            "STK-SPOOF",
            r,
            addr,
            1,
            STK_SPOOF_WEIGHT,
            trf!(
                "wątek {tids}{more} czeka w jądrze, a na jego stosie wywołań jest adres powrotu {addr:#x} do tego modułu, przed którym nie ma instrukcji wywołania (bajty przed adresem: {before}); takiej ramki nie tworzy zwykłe wywołanie",
                "thread {tids}{more} waits in the kernel and its call stack holds the return address {addr:#x} into this module with no call instruction before it (bytes before the address: {before}); an ordinary call does not create such a frame"
            ),
        )]
    }
}
/// Pomiar na stacji testowej Windows (2026-12-15, 241 procesów, 2095 czekających wątków): jedno trafienie,
/// w bibliotece zabezpieczającej przed analizą w programie firmy trzeciej (adres powrotu przesunięty o bajt za
/// instrukcję wywołania); w procesach systemowych żadnego. Stąd waga na progu "podejrzane", nie wyższa.
const STK_SPOOF_WEIGHT: u32 = 30;

/// Kod z pliku zmieniony w pamięci: strony wykonywalnego, niezapisywalnego mapowania pliku, które
/// przestały być współdzielone z plikiem. Tak wyglądają łatki funkcji (hooki, wyłączanie AMSI/ETW)
/// i podmiana obrazu. Detektor mówi, że kod zmieniono, a nie co zmieniono.
struct ImgMod;
impl Detector for ImgMod {
    fn id(&self) -> &'static str {
        "img-mod"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        let Some(c) = ctx.modified else { return vec![] };
        let (bytes, first) = (c.bytes, c.first);
        let name = r.backing.as_deref().unwrap_or("?");
        // Windows: strony obrazu przestają być współdzielone także z łagodnych powodów (relokacja
        // biblioteki bez ASLR, podpięcia piaskownicy Chromium w ntdll, samo środowisko .NET w clr.dll,
        // procesy 32-bitowe). Pomiar na stacji testowej Windows 2026-11-22: 28 takich regionów w 19 procesach.
        // Dlatego pełną wagę mają tylko moduły, których nikt poza obejściami zabezpieczeń nie zmienia;
        // reszta dostaje 10 punktów: razem z rzadkimi stronami o wysokiej entropii w tym samym kodzie
        // (ENT-X 10) nadal jest to "info" (przy 20 punktach dziesięć zwykłych procesów stawało się "podejrzane").
        let base = name.rsplit(['\\', '/']).next().unwrap_or(name).to_ascii_lowercase();
        let full = ctx.info.os != "windows" || matches!(base.as_str(), "amsi.dll" | "wldp.dll");
        let addr = first.clamp(r.base, r.base.saturating_add(r.size.saturating_sub(1)));
        // Po porównaniu z plikiem różnica jest faktem, a nie domysłem, ale waga zwykłej biblioteki Windows zostaje 10.
        // Pomiar na stacji testowej 2026-11-23 (232 procesy): 26 regionów z potwierdzoną różnicą, z czego 10 to te same
        // 12 bajtów w user32.dll we wszystkich procesach 32-bitowych, a 8 to te same 15 bajtów w clr.dll we wszystkich
        // procesach .NET. Przy 20 punktach (razem z ENT-X 10) liczba procesów "podejrzanych" rosła z 5 do 14.
        let (weight, reason) = if c.compared && bytes == 0 {
            // treść zgodna z plikiem pod tą ścieżką, ale nie wiadomo, czy to ten sam plik: znalezisko zostaje jako "info"
            (10, trf!("strony kodu są prywatną kopią; treść zgodna z plikiem pod tą ścieżką, ale tożsamości pliku nie potwierdzono ({name})", "code pages are a private copy; contents equal the file at this path, but the identity of the file was not confirmed ({name})"))
        } else if c.compared {
            (
                if full { 40 } else { 10 },
                trf!(
                    "kod w pamięci różni się od pliku na dysku: {bytes} bajtów, pierwszy pod adresem {addr:#x} ({name})",
                    "code in memory differs from the file on disk: {bytes} bytes, the first at address {addr:#x} ({name})"
                ),
            )
        } else {
            (if full { 40 } else { 10 }, trf!("kod z pliku zmieniony w pamięci: {} KiB stron niewspółdzielonych z plikiem; treści nie porównano z plikiem ({name})", "code from a file changed in memory: {} KiB of pages not shared with the file; contents were not compared with the file ({name})", bytes.div_ceil(1024)))
        };
        vec![ctx.finding(self.id(), "IMG-MOD", r, addr, PAGE as u64, weight, reason)]
    }
}

struct EntX;
impl Detector for EntX {
    fn id(&self) -> &'static str {
        "ent-x"
    }
    fn scan(&self, r: &Region, _d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if !r.is_x() {
            return vec![];
        }
        let cfg: &Config = ctx.cfg;
        let Some((idx, &max)) =
            ctx.page_entropy.iter().enumerate().max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
        else {
            return vec![];
        };
        if max < cfg.ent_high {
            return vec![];
        }
        let n = ctx.page_entropy.iter().filter(|&&e| e >= cfg.ent_high).count();
        let (mut w, lvl) = if max >= cfg.ent_very_high { (30, tr!("bardzo wysoka", "very high")) } else { (20, tr!("wysoka", "high")) };
        // Strojenie na próbkach: kod z pliku na dysku miewa pojedyncze strony o wysokiej entropii
        // (tablice stałych w .text, np. libc). Pełna waga dopiero, gdy dotyczy to dużej części
        // regionu (obraz spakowany) albo region nie ma zwykłego pliku źródłowego.
        let total = ctx.page_entropy.len();
        let plain_file = r.backing.is_some() && !r.backing_deleted && !is_memfd(r);
        // Biblioteka zaktualizowana na dysku: proces o potwierdzonym pliku programu trzyma starą wersję pliku
        // usuniętego z katalogu pakietów (ten sam warunek, przy którym DEL-EXEC ma niską wagę). Jej pojedyncze
        // strony o wysokiej entropii to nadal tablice stałych; bez tej reguły każdy długo działający proces po
        // aktualizacji biblioteki stawał się "podejrzany" (powłoka w studium przypadku, 2026-12-15).
        let updated = r.backing_deleted
            && !is_memfd(r)
            && ctx.info.os == "linux"
            && ctx.info.exe_verified
            && !ctx.info.exe_deleted
            && r.backing.as_deref().is_some_and(|p| PACKAGE_DIRS.iter().any(|d| p.starts_with(d)) && !p.contains("/../"));
        let sparse = (plain_file || updated) && (n as f32) < cfg.ent_file_fraction * total as f32;
        // Biblioteka z katalogu pakietów w procesie o potwierdzonym pliku programu: duży udział stron o wysokiej
        // entropii to tablice stałych kryptograficznych albo kompresji złączone z kodem w jednym segmencie
        // (libhogweed w sześciu procesach PostgreSQL, studium przypadku 2026-11-30). Strony zmienione w pamięci
        // zgłasza osobno IMG-MOD. Obniżka nie dotyczy pliku programu samego procesu (spakowany program to
        // klasyczny przypadek pełnej wagi) ani regionu zapisywalnego.
        let packaged = plain_file
            && !sparse
            && !r.is_w()
            && ctx.info.os == "linux"
            && ctx.info.exe_verified
            && !ctx.info.exe_deleted
            && r.backing.as_deref().is_some_and(|p| {
                SYSTEM_LIB_DIRS.iter().any(|d| p.starts_with(d)) && !p.contains("/../") && Some(p) != ctx.info.exe.as_deref()
            });
        if sparse || packaged {
            w = 10;
        }
        let mut f = ctx.finding(self.id(), "ENT-X", r, r.base + (idx * PAGE) as u64, PAGE as u64, w,
            trf!("{lvl} entropia w regionie wykonywalnym: max {max:.2}, stron powyżej progu: {n} z {total}{}", "{lvl} entropy in an executable region: max {max:.2}, pages above threshold: {n} of {total}{}",
                if sparse { tr!(" (pojedyncze strony w kodzie z pliku: niska waga)", " (isolated pages in code from a file: low weight)") }
                else if packaged { tr!(" (biblioteka z katalogu pakietów w procesie o potwierdzonym pliku programu: zwykle tablice stałych, niska waga)", " (library from a package directory in a process with a verified program file: usually constant tables, low weight)") } else { "" }));
        f.id = format!("{}:{:x}:ENT-X", ctx.pid_str(), r.base);
        f.entropy = Some(round2(max));
        vec![f]
    }
}

pub(crate) fn round2(v: f32) -> f32 {
    (v * 100.0).round() / 100.0
}

/// Najmniejszy region danych procesu hiperwizora traktowany jako pamięć maszyny wirtualnej.
const GUEST_RAM_MIN: u64 = 16 << 20;

struct Hdr;
impl Detector for Hdr {
    fn id(&self) -> &'static str {
        "hdr"
    }
    fn scan(&self, r: &Region, d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if r.backing.is_some() || is_kernel_special(r) {
            return vec![];
        }
        // Odczyt z hiperwizora: nagłówek w regionie niewykonywalnym liczy się tylko wtedy, gdy wiadomo, że region
        // jest prywatny (rodzaj z drzewa VAD jądra). Gdy rodzaj jest nieznany (regiony z samej listy modułów) albo
        // region jest sekcją bez pliku, nie da się go odróżnić od pliku zmapowanego jako dane, a takie zaczynają
        // się nagłówkiem: na kontrolerze domeny LAB dawało to 466 regionów w 96 procesach (2026-11-23).
        if ctx.info.source_type == "vm" && !r.is_x() && r.kind != RegionKind::Private {
            return vec![];
        }
        // Niewykonywalny stos pomijamy: program ładujący trzyma na nim kopię nagłówka każdej ładowanej
        // biblioteki, a przy losowym położeniu stosu kopia co jakiś czas wypada na początku strony
        // (zaobserwowane w e2e na próbce delexec, 2026-11-22).
        if r.kind == RegionKind::Stack && !r.is_x() {
            return vec![];
        }
        // Nagłówek może leżeć pod dowolnym przesunięciem: ładunek w buforze zaczyna się za nagłówkiem
        // alokatora, nie na granicy strony. Poza granicą strony szukamy jednak tylko w regionach
        // wykonywalnych: w zwykłych danych kopie nagłówków są codziennością (ld.so trzyma na stosie
        // nagłówek każdej ładowanej biblioteki, programy czytające pliki mają je na stercie).
        // Mach-O (sama 4-bajtowa sygnatura i dwa pola) tylko na początku strony.
        let any_offset = r.is_x();
        let mut out = Vec::new();
        let mut i = 0;
        while i + 64 <= d.len() {
            let aligned = i % PAGE == 0;
            if !aligned && !any_offset {
                i = (i / PAGE + 1) * PAGE;
                continue;
            }
            let candidate = matches!((d[i], d[i + 1]), (0x7f, b'E') | (b'M', b'Z')) || aligned;
            let found = if candidate { header_kind(&d[i..(i + PAGE).min(d.len())]).filter(|k| aligned || *k != "Mach-O") } else { None };
            if let Some(fmt) = found {
                let addr = r.base + i as u64;
                // Proces hiperwizora QEMU trzyma pamięć maszyn wirtualnych w dużych regionach danych: nagłówki
                // programów działających w gościu są tam normalne (pomiar 2026-11-23: wszystkie HDR na pięciu
                // hiperwizorach LAB). Region wykonywalny albo mały nadal dostaje pełną wagę.
                if ctx.traits.vm_host && !r.is_x() && r.size >= GUEST_RAM_MIN {
                    let mut f = ctx.finding(self.id(), "HDR", r, addr, PAGE as u64, 10,
                        trf!("nagłówek {fmt} w dużym regionie danych procesu hiperwizora: najpewniej pamięć maszyny wirtualnej, a nie kod samego procesu",
                             "{fmt} header in a large data region of a hypervisor process: most likely virtual machine memory, not code of the process itself"));
                    f.id = format!("{}:{:x}:HDR", ctx.pid_str(), addr);
                    out.push(f);
                    break; // jeden wpis na region: pamięć gościa zawiera wiele nagłówków
                }
                let reason = if aligned {
                    trf!("nagłówek {fmt} w regionie bez pliku źródłowego", "{fmt} header in a region not backed by a file")
                } else {
                    trf!(
                        "nagłówek {fmt} w regionie bez pliku źródłowego, {:#x} bajtów za początkiem strony",
                        "{fmt} header in a region not backed by a file, {:#x} bytes past the start of a page",
                        i % PAGE
                    )
                };
                let mut f = ctx.finding(self.id(), "HDR", r, addr, PAGE as u64, 40, reason);
                f.id = format!("{}:{:x}:HDR", ctx.pid_str(), addr);
                out.push(f);
                if out.len() >= 8 {
                    break;
                }
                i += 64; // nagłówek znaleziony: kolejnego nie szukamy w jego wnętrzu
            } else if aligned && any_offset {
                // Nagłówek z wymazanymi sygnaturami: znaczniki formatu usunięte po załadowaniu, ale tablica
                // sekcji albo segmentów została. Szukamy tylko w regionach wykonywalnych: w zwykłych danych
                // kopie nagłówków plików są codziennością (program czytający pliki wykonywalne ma je na stercie,
                // a tablica sekcji takiej kopii leży w środku strony). Pomiar na stacji testowej 2026-11-23:
                // szukanie także na początku regionów niewykonywalnych dało dwa fałszywe alarmy na stercie.
                if let Some(fmt) = wiped_header_kind(&d[i..(i + PAGE).min(d.len())]) {
                    let addr = r.base + i as u64;
                    let mut f = ctx.finding(self.id(), "HDR", r, addr, PAGE as u64, 40,
                        trf!("nagłówek {fmt} z wymazaną sygnaturą w regionie bez pliku źródłowego: jest tablica sekcji obrazu, brak znacznika formatu", "{fmt} header with a wiped signature in a region not backed by a file: the image section table is present, the format marker is missing"));
                    f.id = format!("{}:{:x}:HDR", ctx.pid_str(), addr);
                    out.push(f);
                    if out.len() >= 8 {
                        break;
                    }
                    i += PAGE;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        out
    }
}

fn u16_at(d: &[u8], o: usize, le: bool) -> Option<u16> {
    let b = d.get(o..o + 2)?;
    Some(if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) })
}
fn u32_at(d: &[u8], o: usize, le: bool) -> Option<u32> {
    let b = d.get(o..o + 4)?;
    let a = [b[0], b[1], b[2], b[3]];
    Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
}

/// Tablica sekcji PE bez sygnatur: co najmniej dwa kolejne 40-bajtowe wpisy o nazwach jak w plikach
/// wykonywalnych, adresach wyrównanych do strony i rosnących, z flagami pamięci, w tym jeden wykonywalny.
fn pe_section_table(p: &[u8]) -> bool {
    let entry = |o: usize| -> Option<(u32, u32)> {
        let e = p.get(o..o + 40)?;
        // nazwa: znaki drukowalne, potem same zera
        if !(e[0] == b'.' || e[0].is_ascii_alphanumeric() || e[0] == b'_') {
            return None;
        }
        let len = e[..8].iter().position(|c| *c == 0).unwrap_or(8);
        if !e[..len].iter().all(|c| (0x21..0x7f).contains(c)) || !e[len..8].iter().all(|c| *c == 0) {
            return None;
        }
        let (vsize, va, raw_size, raw, chars) =
            (u32_at(e, 8, true)?, u32_at(e, 12, true)?, u32_at(e, 16, true)?, u32_at(e, 20, true)?, u32_at(e, 36, true)?);
        let ok = vsize > 0
            && vsize < 0x4000_0000
            && va != 0
            && va % 0x1000 == 0
            && raw_size % 0x200 == 0
            && raw % 0x200 == 0
            && chars & 0xe000_0000 != 0
            && chars & 0x1f == 0;
        ok.then_some((va, chars))
    };
    let mut o = 0x40;
    while o + 80 <= p.len() {
        let (mut n, mut last, mut exec, mut at) = (0u32, 0u32, false, o);
        while let Some((va, chars)) = entry(at) {
            if va <= last {
                break;
            }
            last = va;
            n += 1;
            exec |= chars & 0x2000_0000 != 0;
            at += 40;
        }
        if n >= 2 && exec {
            return true;
        }
        o += 8;
    }
    false
}

/// Tablica segmentów ELF (64 bity, little endian) w zwykłym miejscu za nagłówkiem, bez sygnatury:
/// co najmniej dwa segmenty PT_LOAD o spójnych polach, w tym jeden wykonywalny.
fn elf_program_table(p: &[u8]) -> bool {
    let u64_at = |o: usize| p.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bajtów")));
    let (mut loads, mut exec, mut o) = (0u32, false, 64usize);
    while o + 56 <= p.len() && o < 64 + 56 * 32 {
        let Some(typ) = u32_at(p, o, true) else { break };
        match typ {
            1 => {
                let (Some(flags), Some(off), Some(vaddr), Some(filesz), Some(memsz), Some(align)) =
                    (u32_at(p, o + 4, true), u64_at(o + 8), u64_at(o + 16), u64_at(o + 32), u64_at(o + 40), u64_at(o + 48))
                else {
                    break;
                };
                if !(1..=7).contains(&flags)
                    || memsz == 0
                    || filesz > memsz
                    || !matches!(align, 0x1000 | 0x4000 | 0x1_0000 | 0x20_0000)
                    || vaddr % align != off % align
                {
                    break;
                }
                loads += 1;
                exec |= flags & 1 != 0;
            }
            // inne znane typy segmentów mogą leżeć między segmentami ładowanymi
            2..=7 | 0x6474_e550..=0x6474_e553 | 0x7000_0000..=0x7fff_ffff => {}
            _ => break,
        }
        o += 56;
    }
    loads >= 2 && exec
}

/// Nagłówek obrazu, z którego usunięto znaczniki formatu (częsty zabieg po ręcznym załadowaniu
/// programu do pamięci), rozpoznany po tablicy sekcji albo segmentów. Zwraca nazwę formatu.
pub fn wiped_header_kind(p: &[u8]) -> Option<&'static str> {
    if p.len() < 512 || header_kind(p).is_some() {
        return None;
    }
    if pe_section_table(p) {
        return Some("PE");
    }
    if elf_program_table(p) {
        return Some("ELF");
    }
    None
}

/// Rozpoznaje nagłówek obrazu na początku strony; sama sygnatura nie wystarcza.
pub fn header_kind(p: &[u8]) -> Option<&'static str> {
    if p.len() < 64 {
        return None;
    }
    if &p[..4] == b"\x7fELF" {
        let le = match p[5] {
            1 => true,
            2 => false,
            _ => return None,
        };
        if !(1..=2).contains(&p[4]) || p[6] != 1 {
            return None;
        }
        let et = u16_at(p, 16, le)?;
        if (1..=4).contains(&et) {
            return Some("ELF");
        }
        return None;
    }
    if &p[..2] == b"MZ" {
        let off = u32_at(p, 0x3c, true)? as usize;
        if (0x40..=PAGE - 4).contains(&off) && p.get(off..off + 4) == Some(b"PE\0\0") {
            // Same sygnatury nie wystarczają: szkielet "MZ...PE" z zerowym polem Machine zdarza się
            // w zwykłych danych systemowych (svchost, stacja testowa 2026-11-22). Obraz ma typ maszyny i sekcje.
            let (machine, sections) = (u16_at(p, off + 4, true)?, u16_at(p, off + 6, true)?);
            if machine != 0 && (1..=96).contains(&sections) {
                return Some("PE");
            }
        }
        return None;
    }
    let m = u32_at(p, 0, true)?;
    let le = match m {
        0xfeedface | 0xfeedfacf => true,
        0xcefaedfe | 0xcffaedfe => false,
        _ => return None,
    };
    let filetype = u32_at(p, 12, le)?;
    let ncmds = u32_at(p, 16, le)?;
    if (1..=12).contains(&filetype) && (1..=4096).contains(&ncmds) {
        Some("Mach-O")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn elf() -> Vec<u8> {
        let mut p = vec![0u8; PAGE];
        p[..4].copy_from_slice(b"\x7fELF");
        p[4] = 2;
        p[5] = 1;
        p[6] = 1;
        p[16] = 3;
        p
    }
    #[test]
    fn headers() {
        assert_eq!(header_kind(&elf()), Some("ELF"));
        let mut bad = elf();
        bad[16] = 9;
        assert_eq!(header_kind(&bad), None, "sama sygnatura ELF nie wystarcza");
        let mut pe = vec![0u8; PAGE];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 4] = 0x64;
        pe[0x80 + 5] = 0x86;
        pe[0x80 + 6] = 1;
        assert_eq!(header_kind(&pe), Some("PE"));
        pe[0x80] = b'X';
        assert_eq!(header_kind(&pe), None, "MZ bez PE to nie nagłówek");
        pe[0x80] = b'P';
        assert_eq!(header_kind(&pe), Some("PE"));
        pe[0x84] = 0;
        pe[0x85] = 0;
        assert_eq!(header_kind(&pe), None, "zerowe pole Machine: szkielet, nie obraz");
        pe[0x84] = 0x64;
        pe[0x85] = 0x86;
        pe[0x86] = 0;
        assert_eq!(header_kind(&pe), None, "zero sekcji");
        let mut m = vec![0u8; PAGE];
        m[..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
        m[12] = 2;
        m[16] = 20;
        assert_eq!(header_kind(&m), Some("Mach-O"));
        assert_eq!(header_kind(&vec![0u8; PAGE]), None);
        assert_eq!(header_kind(b"MZ"), None);
    }
    /// Strona z nagłówkiem PE: sygnatury i tablica sekcji (.text wykonywalna, .rdata, .data).
    fn pe_page() -> Vec<u8> {
        let mut p = vec![0u8; PAGE];
        p[..2].copy_from_slice(b"MZ");
        p[0x3c] = 0x80;
        p[0x80..0x84].copy_from_slice(b"PE\0\0");
        p[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        p[0x86] = 3;
        for (i, (name, va, chars)) in
            [(&b".text"[..], 0x1000u32, 0x6000_0020u32), (b".rdata", 0x3000, 0x4000_0040), (b".data", 0x5000, 0xc000_0040)]
                .iter()
                .enumerate()
        {
            let o = 0x188 + i * 40;
            p[o..o + name.len()].copy_from_slice(name);
            p[o + 8..o + 12].copy_from_slice(&0x1800u32.to_le_bytes());
            p[o + 12..o + 16].copy_from_slice(&va.to_le_bytes());
            p[o + 16..o + 20].copy_from_slice(&0x1800u32.to_le_bytes());
            p[o + 20..o + 24].copy_from_slice(&(0x400 + i as u32 * 0x1800).to_le_bytes());
            p[o + 36..o + 40].copy_from_slice(&chars.to_le_bytes());
        }
        p
    }
    /// Strona z nagłówkiem ELF 64-bit: sygnatura i trzy segmenty (PT_PHDR, PT_LOAD r-x, PT_LOAD rw-).
    fn elf_page() -> Vec<u8> {
        let mut p = elf();
        for (i, (typ, flags, off, memsz)) in [(6u32, 4u32, 0x40u64, 0xa8u64), (1, 5, 0, 0x2000), (1, 6, 0x2000, 0x1000)].iter().enumerate()
        {
            let o = 64 + i * 56;
            p[o..o + 4].copy_from_slice(&typ.to_le_bytes());
            p[o + 4..o + 8].copy_from_slice(&flags.to_le_bytes());
            p[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
            p[o + 16..o + 24].copy_from_slice(&(0x40_0000 + off).to_le_bytes());
            p[o + 32..o + 40].copy_from_slice(&memsz.to_le_bytes());
            p[o + 40..o + 48].copy_from_slice(&memsz.to_le_bytes());
            p[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        }
        p
    }

    #[test]
    fn header_with_wiped_signature_is_recognised_by_its_tables() {
        // z sygnaturą: zwykły nagłówek, a nie "wymazany" (żeby nie zgłaszać tego samego dwa razy)
        assert_eq!((header_kind(&pe_page()), wiped_header_kind(&pe_page())), (Some("PE"), None));
        assert_eq!((header_kind(&elf_page()), wiped_header_kind(&elf_page())), (Some("ELF"), None));
        // PE: wymazane MZ, wymazane PE, oba naraz, cały początek strony wyzerowany aż do tablicy sekcji
        let mut a = pe_page();
        a[..2].fill(0);
        let mut b = pe_page();
        b[0x80..0x84].fill(0);
        let mut c = pe_page();
        c[..0x188].fill(0);
        for (n, p) in [("MZ", &a), ("PE", &b), ("all", &c)] {
            assert_eq!((header_kind(p), wiped_header_kind(p)), (None, Some("PE")), "{n}");
        }
        // ELF: wymazane pierwsze 16 bajtów albo sam typ pliku
        let mut e = elf_page();
        e[..16].fill(0);
        let mut t = elf_page();
        t[16] = 0;
        for (n, p) in [("ident", &e), ("type", &t)] {
            assert_eq!((header_kind(p), wiped_header_kind(p)), (None, Some("ELF")), "{n}");
        }
        // kontrole: tylko jedna sekcja, żadna sekcja nie jest wykonywalna, adresy nierosnące, dane losowe, zera, tekst z nazwami sekcji
        let mut one = c.clone();
        one[0x188 + 40..0x188 + 120].fill(0);
        let mut noexec = c.clone();
        noexec[0x188 + 36..0x188 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        let mut order = c.clone();
        order[0x188 + 40 + 12..0x188 + 40 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        order[0x188 + 80 + 12..0x188 + 80 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        let noise: Vec<u8> = (0..PAGE as u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let mut text = vec![b' '; PAGE];
        for (i, w) in [".text", ".rdata", ".data", ".reloc"].iter().cycle().take(200).enumerate() {
            text[i * 16..i * 16 + w.len()].copy_from_slice(w.as_bytes());
        }
        let mut one_load = e.clone();
        one_load[64 + 2 * 56] = 4;
        for (n, p) in [
            ("one", &one),
            ("noexec", &noexec),
            ("order", &order),
            ("noise", &noise),
            ("zero", &vec![0u8; PAGE]),
            ("text", &text),
            ("one_load", &one_load),
        ] {
            assert_eq!(wiped_header_kind(p), None, "{n}");
        }
    }

    /// Tablica sekcji bez sygnatury liczy się tylko w regionie wykonywalnym: kopia nagłówka pliku w danych
    /// (sterta programu czytającego pliki wykonywalne) nie jest znaleziskiem.
    #[test]
    fn wiped_header_is_reported_only_in_executable_regions() {
        use crate::{scan_source, Config};
        use nanshe_core::*;
        struct One(Region, Vec<u8>);
        impl MemorySource for One {
            fn info(&self) -> SourceInfo {
                SourceInfo {
                    os: "windows".into(),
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
                Ok(vec![self.0.clone()])
            }
            fn read_at(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
                let o = (addr - self.0.base) as usize;
                let n = buf.len().min(self.1.len() - o);
                buf[..n].copy_from_slice(&self.1[o..o + n]);
                Ok(n)
            }
        }
        // sterta: na początku strony nagłówek alokatora, dalej kopia nagłówka pliku z tablicą sekcji
        let mut heap = vec![0u8; 2 * PAGE];
        heap[0x40..0x40 + PAGE - 0x40].copy_from_slice(&pe_page()[..PAGE - 0x40]);
        let mut wiped = pe_page();
        wiped[..2].fill(0);
        wiped[0x80..0x84].fill(0);
        wiped.resize(2 * PAGE, 0x90);
        let scan = |prot: &str, data: &Vec<u8>| {
            let r = Region {
                base: 0x10000,
                size: data.len() as u64,
                prot: Prot::parse(prot),
                kind: RegionKind::Private,
                backing: None,
                backing_deleted: false,
                label: None,
                readable: true,
            };
            let rep = scan_source(&One(r, data.clone()), &Config::default());
            rep.regions.iter().flat_map(|x| x.findings.iter().map(|f| (f.tag.clone(), f.reason.clone()))).collect::<Vec<_>>()
        };
        let hdr = |v: &Vec<(String, String)>| v.iter().filter(|f| f.0 == "HDR").count();
        assert_eq!(hdr(&scan("rw-", &heap)), 0, "kopia nagłówka w danych");
        assert_eq!(hdr(&scan("rw-", &wiped)), 0, "wymazany nagłówek w danych niewykonywalnych nie jest zgłaszany");
        let x = scan("r-x", &wiped);
        assert_eq!(hdr(&x), 1);
        assert!(x.iter().any(|f| f.0 == "HDR" && f.1.contains("wymazaną sygnaturą")), "{x:?}");
    }
}

/// Wzorce kodu typowe dla shellcode'u: kod, który sam odnajduje funkcje systemu (bez tablicy importów),
/// ustala własny adres albo wywołuje jądro z pominięciem bibliotek systemowych.
///
/// Pozostałe detektory oceniają właściwości regionu (uprawnienia, pochodzenie, entropię); ten patrzy na treść.
/// Szuka tylko w regionach wykonywalnych, których kod nie pochodzi z pliku na dysku: kod systemowy i biblioteki
/// zawierają te same sekwencje zasadnie (program ładujący, ntdll, libc), więc tam nie jest uruchamiany.
/// Wzorce mają co najmniej 5 stałych bajtów albo wymagają dwóch elementów blisko siebie, żeby przypadkowe
/// trafienie w dużym regionie kodu JIT było praktycznie niemożliwe.
struct Shc;

/// Znaczniki środowisk opartych na Chromium (z listy dozwolonych i z rozpoznania po bibliotekach).
const CHROMIUM_TOKENS: [&str; 7] = ["jit:webview2", "jit:chrome", "jit:chromium", "jit:msedge", "jit:brave", "jit:electron", "jit:code"];

/// Największy region uznawany za tablicę przejść piaskownicy Chromium.
const SANDBOX_THUNKS_MAX: u64 = 0x1_0000;

/// Klasa wzorca i adres pierwszego trafienia.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum ShcClass {
    Peb,
    ApiHash,
    SyscallStub,
    IndirectSyscall,
    GetPc,
    StagerPrologue,
    Execve,
    Svc,
}

impl ShcClass {
    fn label(self) -> &'static str {
        match self {
            ShcClass::Peb => tr!(
                "odczyt adresu PEB (lista załadowanych bibliotek bez pytania systemu)",
                "read of the PEB address (list of loaded libraries without asking the system)"
            ),
            ShcClass::ApiHash => tr!("pętla skrótów nazw funkcji (ROR 13)", "function-name hashing loop (ROR 13)"),
            ShcClass::SyscallStub => tr!("bezpośrednie wywołanie jądra Windows poza ntdll", "direct Windows system call outside ntdll"),
            ShcClass::IndirectSyscall => tr!(
                "pośrednie wywołanie jądra Windows: numer wywołania ustawiony przed skokiem pośrednim",
                "indirect Windows system call: call number set before an indirect jump"
            ),
            ShcClass::GetPc => tr!("ustalanie własnego adresu (call/pop albo fnstenv)", "finding its own address (call/pop or fnstenv)"),
            ShcClass::StagerPrologue => tr!(
                "prolog znanego etapu ładującego (Metasploit, Cobalt Strike)",
                "prologue of a known loader stage (Metasploit, Cobalt Strike)"
            ),
            ShcClass::Execve => tr!("bezpośrednie wywołanie execve jądra Linux", "direct Linux execve system call"),
            ShcClass::Svc => {
                tr!("bezpośrednie wywołanie jądra (svc) w kodzie bez pliku", "direct system call (svc) in code without a file")
            }
        }
    }
    /// Wzorzec, który sam w sobie jest mocnym dowodem.
    fn strong(self) -> bool {
        matches!(self, ShcClass::StagerPrologue | ShcClass::ApiHash)
    }
}

fn has_near(d: &[u8], at: usize, window: usize, needle: &[u8]) -> bool {
    let end = (at + window).min(d.len());
    d[at.min(end)..end].windows(needle.len()).any(|w| w == needle)
}

/// Klasy wzorców znalezione w kodzie x86 i x86_64, każda raz, z przesunięciem pierwszego trafienia.
pub(crate) fn shc_x86(d: &[u8]) -> Vec<(ShcClass, usize)> {
    let mut out: Vec<(ShcClass, usize)> = Vec::new();
    let add = |c: ShcClass, at: usize, out: &mut Vec<(ShcClass, usize)>| {
        if !out.iter().any(|x| x.0 == c) {
            out.push((c, at));
        }
    };
    let mut i = 0usize;
    while i + 6 <= d.len() {
        let w = &d[i..];
        match w[0] {
            // mov r64, gs:[0x60] (PEB w procesie 64-bitowym): 65 48|4C 8B modrm 25 60 00 00 00
            0x65 if w.len() >= 9
                && (w[1] == 0x48 || w[1] == 0x4c)
                && w[2] == 0x8b
                && w[3] & 0xc7 == 0x04
                && w[4..9] == [0x25, 0x60, 0, 0, 0] =>
            {
                add(ShcClass::Peb, i, &mut out)
            }
            // mov eax, fs:[0x30] / mov r32, fs:[0x30] (PEB w procesie 32-bitowym)
            0x64 if w[1..6] == [0xa1, 0x30, 0, 0, 0] => add(ShcClass::Peb, i, &mut out),
            0x64 if w.len() >= 7 && w[1] == 0x8b && w[2] & 0xc7 == 0x05 && w[3..7] == [0x30, 0, 0, 0] => add(ShcClass::Peb, i, &mut out),
            // ror r32, 13 razem z porównaniem znaku z 'a' (zamiana na wielkie litery) w pobliżu: pętla skrótów nazw
            0xc1 if matches!(w[1], 0xc8..=0xcf)
                && w[2] == 0x0d
                && (has_near(d, i.saturating_sub(24), 56, &[0x3c, 0x61]) || has_near(d, i.saturating_sub(24), 56, &[0xac]))
                && has_near(d, i, 12, &[0x01]) =>
            {
                add(ShcClass::ApiHash, i, &mut out)
            }
            // mov r10, rcx; mov eax, numer; ... syscall: wejście do jądra Windows skopiowane poza ntdll
            0x4c if w.len() >= 8 && w[1..4] == [0x8b, 0xd1, 0xb8] && w[6..8] == [0, 0] && has_near(d, i + 8, 24, &[0x0f, 0x05]) => {
                add(ShcClass::SyscallStub, i, &mut out)
            }
            // To samo bez instrukcji syscall w ładunku: po ustawieniu numeru skok pośredni do gotowego „syscall; ret"
            // w ntdll (jmp rejestr: ff e0..e7, z przedrostkiem 41 dla r8..r15; jmp [rip+x]: ff 25). W buforze nie ma
            // wtedy bajtów 0f 05, więc wzorzec powyżej go nie widzi.
            0x4c if w.len() >= 10
                && w[1..4] == [0x8b, 0xd1, 0xb8]
                && w[6..8] == [0, 0]
                && d[i + 8..(i + 8 + 24).min(d.len())]
                    .windows(2)
                    .any(|j| j[0] == 0xff && (matches!(j[1], 0xe0..=0xe7) || j[1] == 0x25)) =>
            {
                add(ShcClass::IndirectSyscall, i, &mut out)
            }
            // call $+5; pop reg
            0xe8 if w[1..5] == [0, 0, 0, 0] && matches!(w[5], 0x58..=0x5f) => add(ShcClass::GetPc, i, &mut out),
            // fldz/fld1...; fnstenv [esp-0xc]
            0xd9 if w[1..4] == [0x74, 0x24, 0xf4] => add(ShcClass::GetPc, i, &mut out),
            // cld; and rsp, -16; call ... (etap ładujący x64) oraz cld; call; pushad; mov ebp, esp (x86)
            0xfc if w[1..5] == [0x48, 0x83, 0xe4, 0xf0] && w[5] == 0xe8 => add(ShcClass::StagerPrologue, i, &mut out),
            0xfc if w.len() >= 9 && w[1] == 0xe8 && w[3..6] == [0, 0, 0] && w[6..9] == [0x60, 0x89, 0xe5] => {
                add(ShcClass::StagerPrologue, i, &mut out)
            }
            // push 0x3b; pop rax ... syscall  albo  mov eax, 0x3b ... syscall (execve na Linux x86_64)
            0x6a if w[1] == 0x3b && w[2] == 0x58 && has_near(d, i + 3, 32, &[0x0f, 0x05]) => add(ShcClass::Execve, i, &mut out),
            0xb8 if w[1..5] == [0x3b, 0, 0, 0] && has_near(d, i + 5, 32, &[0x0f, 0x05]) => add(ShcClass::Execve, i, &mut out),
            _ => {}
        }
        i += 1;
    }
    out
}

/// Wywołania jądra w kodzie arm64 (instrukcje 4-bajtowe, wyrównane): `svc #0` (Linux) i `svc #0x80` (macOS),
/// ale tylko gdy w poprzedzających ośmiu instrukcjach jest ustawienie numeru wywołania (`mov x8, #n` na Linuksie,
/// `mov x16, #n` na macOS). Sama instrukcja svc to cztery bajty: w dużym regionie kodu JIT trafia się przypadkiem
/// (zmierzone: po jednym trafieniu w regionach V8 o rozmiarze 128 i 256 MiB).
pub(crate) fn shc_arm64(d: &[u8]) -> Vec<(ShcClass, usize)> {
    let word = |i: usize| -> &[u8] { &d[i * 4..i * 4 + 4] };
    let sets_number = |w: &[u8], reg: u8| w[3] == 0xd2 && w[2] & 0xe0 == 0x80 && w[0] & 0x1f == reg;
    for i in 0..d.len() / 4 {
        let w = word(i);
        let reg = if w == [0x01, 0x00, 0x00, 0xd4] {
            8
        } else if w == [0x01, 0x10, 0x00, 0xd4] {
            16
        } else {
            continue;
        };
        if (i.saturating_sub(8)..i).any(|k| sets_number(word(k), reg)) {
            return vec![(ShcClass::Svc, i * 4)];
        }
    }
    Vec::new()
}

impl Detector for Shc {
    fn id(&self) -> &'static str {
        "shc"
    }
    fn scan(&self, r: &Region, d: &[u8], ctx: &Ctx) -> Vec<Finding> {
        if !r.is_x() || d.is_empty() || is_kernel_special(r) {
            return vec![];
        }
        // Badamy kod bez pliku i z pliku istniejącego tylko w pamięci (memfd). Kod z pliku na dysku pomijamy,
        // także z pliku usuniętego: to prawie zawsze biblioteka zaktualizowana pod działającym procesem, a każda
        // libc zawiera bezpośrednie execve. Pomiar na 20 hostach LAB (2026-11-24): 640 z 645 trafień pochodziło
        // z takich bibliotek. Usunięty plik zgłasza i tak DEL-EXEC.
        if r.backing.is_some() && !is_memfd(r) {
            return vec![];
        }
        let arch = ctx.info.arch.as_str();
        let hits = if arch.contains("86") {
            shc_x86(d)
        } else if arch.contains("aarch64") || arch.contains("arm64") {
            shc_arm64(d)
        } else {
            Vec::new()
        };
        if hits.is_empty() {
            return vec![];
        }
        // dwie różne klasy albo jedna mocna: 40 punktów; pojedyncza słabsza: 20 (sama nie przekracza progu)
        let mut weight = if hits.len() >= 2 || hits.iter().any(|h| h.0.strong()) { 40 } else { 20 };
        // Przeglądarki oparte na Chromium kopiują wejścia do jądra do własnej pamięci w ramach piaskownicy
        // (pomiar: każdy proces WebView2 i QtWebEngine na stacji testowej, 2026-11-24). W procesie rozpoznanym
        // jako taka przeglądarka sama kopia wejścia do jądra nie jest sygnałem; z inną klasą nadal jest.
        // Dodatkowo region musi wyglądać jak tablica przejść piaskownicy: mały i niezapisywalny (zmierzone: zawsze
        // 4 KiB, r-x). Większy albo zapisywalny region z takim kodem zachowuje pełną wagę także w przeglądarce.
        let sandbox = hits.len() == 1
            && hits[0].0 == ShcClass::SyscallStub
            && r.size <= SANDBOX_THUNKS_MAX
            && !r.is_w()
            && ctx.allow.map(|a| CHROMIUM_TOKENS.contains(&a)).unwrap_or(false);
        if sandbox {
            weight = 10;
        }
        let first = hits.iter().map(|h| h.1).min().unwrap_or(0);
        let list = hits.iter().map(|h| format!("{} @ {:#x}", h.0.label(), r.base + h.1 as u64)).collect::<Vec<_>>().join("; ");
        let note = if sandbox {
            tr!(" (w przeglądarce opartej na Chromium to zwykle piaskownica)", " (in a Chromium-based browser this is usually the sandbox)")
        } else {
            ""
        };
        vec![ctx.finding(
            self.id(),
            "SHC",
            r,
            r.base + first as u64,
            r.size.min((d.len() - first) as u64),
            weight,
            trf!("wzorce kodu typowe dla shellcode'u: {list}{note}", "code patterns typical of shellcode: {list}{note}"),
        )]
    }
}
