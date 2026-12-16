//! Typy wspólne: regiony, źródła pamięci, znaleziska, wynik skanu.
#![forbid(unsafe_code)]

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Etykieta regionu, którego treści celowo nie czytamy, bo odczyt zmieniłby stan celu (Windows PAGE_GUARD).
pub const GUARD_LABEL: &str = "[guard]";
pub const SCHEMA_VERSION: u32 = 1;
pub const PAGE: usize = 4096;
/// Limit liczby regionów jednego procesu. Po jego przekroczeniu backend zwraca pierwsze
/// MAX_REGIONS regionów, a analiza oznacza wynik procesu jako niekompletny (Z8).
pub const MAX_REGIONS: usize = 1 << 20;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("{}: {}", crate::tr!("brak dostępu", "access denied"), .0)]
    Access(String),
    #[error("{}: {}", crate::tr!("nie znaleziono", "not found"), .0)]
    NotFound(String),
    #[error("{}: {}", crate::tr!("błąd wejścia/wyjścia", "input/output error"), .0)]
    Io(#[from] std::io::Error),
    #[error("{}: {}", crate::tr!("nieobsługiwane", "unsupported"), .0)]
    Unsupported(String),
    #[error("{}: {}", crate::tr!("błędne dane", "invalid data"), .0)]
    Invalid(String),
}
pub type Result<T> = std::result::Result<T, Error>;

/// Zapis pliku z danymi z badanego hosta (wynik skanu, raport, mapa pamięci, odpowiedzi modelu): mogą w nim
/// być hasła i klucze z pamięci procesów, więc na systemach uniksowych plik jest czytelny tylko dla
/// właściciela (0600), także gdy istniał wcześniej z szerszymi prawami. Na Windows prawa wynikają
/// z katalogu docelowego.
pub fn write_private(path: &std::path::Path, data: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        // urządzenia i potoki (np. /dev/stdout, /dev/null) zostają z własnymi prawami
        let t = f.metadata()?.file_type();
        if !(t.is_char_device() || t.is_block_device() || t.is_fifo() || t.is_socket()) {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    f.write_all(data.as_ref())
}

/// Język tekstów dla człowieka (raport, opisy w wyniku skanu, komunikaty). Identyfikatory, tagi
/// i nazwy pól wyniku są niezależne od języka.
pub mod lang {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU8, Ordering};

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Lang {
        Pl,
        En,
    }

    impl Lang {
        pub fn parse(s: &str) -> Option<Lang> {
            match s.trim().to_ascii_lowercase().as_str() {
                "pl" => Some(Lang::Pl),
                "en" => Some(Lang::En),
                _ => None,
            }
        }
        pub fn code(self) -> &'static str {
            match self {
                Lang::Pl => "pl",
                Lang::En => "en",
            }
        }
    }

    static GLOBAL: AtomicU8 = AtomicU8::new(0);
    thread_local! { static LOCAL: Cell<Option<Lang>> = const { Cell::new(None) }; }

    /// Język całego programu (ustawiany raz, z wiersza poleceń).
    pub fn set(l: Lang) {
        GLOBAL.store(l as u8, Ordering::Relaxed);
    }
    /// Język tylko dla bieżącego wątku; ma pierwszeństwo przed językiem programu. `None` cofa wybór.
    pub fn set_thread(l: Option<Lang>) {
        LOCAL.with(|c| c.set(l));
    }
    pub fn get() -> Lang {
        LOCAL.with(|c| c.get()).unwrap_or(if GLOBAL.load(Ordering::Relaxed) == 1 { Lang::En } else { Lang::Pl })
    }
    /// Wykonuje `f` w podanym języku i przywraca poprzedni wybór wątku.
    pub fn with<T>(l: Lang, f: impl FnOnce() -> T) -> T {
        let prev = LOCAL.with(|c| c.replace(Some(l)));
        let out = f();
        LOCAL.with(|c| c.set(prev));
        out
    }
}

/// Stały tekst w języku programu: `tr!("po polsku", "in English")`.
#[macro_export]
macro_rules! tr {
    ($pl:expr, $en:expr) => {
        match $crate::lang::get() {
            $crate::lang::Lang::Pl => $pl,
            $crate::lang::Lang::En => $en,
        }
    };
}

/// Tekst z parametrami w języku programu: `trf!("{} procesów", "{} processes", n)`.
/// Oba wzorce muszą używać tych samych argumentów w tej samej kolejności.
#[macro_export]
macro_rules! trf {
    ($pl:literal, $en:literal $(, $($a:tt)*)?) => { match $crate::lang::get() {
        $crate::lang::Lang::Pl => format!($pl $(, $($a)*)?), $crate::lang::Lang::En => format!($en $(, $($a)*)?) } };
}

/// Uprawnienia regionu. Serializowane jako "rwx" / "r-x" itd.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Prot(pub u8);

impl Prot {
    pub const R: u8 = 1;
    pub const W: u8 = 2;
    pub const X: u8 = 4;
    pub fn r(self) -> bool {
        self.0 & Self::R != 0
    }
    pub fn w(self) -> bool {
        self.0 & Self::W != 0
    }
    pub fn x(self) -> bool {
        self.0 & Self::X != 0
    }
    pub fn parse(s: &str) -> Option<Prot> {
        let b = s.as_bytes();
        if b.len() < 3 {
            return None;
        }
        let mut p = 0;
        match b[0] {
            b'r' => p |= Self::R,
            b'-' => {}
            _ => return None,
        }
        match b[1] {
            b'w' => p |= Self::W,
            b'-' => {}
            _ => return None,
        }
        match b[2] {
            b'x' => p |= Self::X,
            b'-' => {}
            _ => return None,
        }
        Some(Prot(p))
    }
}
impl fmt::Display for Prot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}{}", if self.r() { 'r' } else { '-' }, if self.w() { 'w' } else { '-' }, if self.x() { 'x' } else { '-' })
    }
}
impl Serialize for Prot {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for Prot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Prot::parse(&s).ok_or_else(|| serde::de::Error::custom(crate::tr!("błędne uprawnienia", "invalid permissions")))
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RegionKind {
    Private,
    Mapped,
    Image,
    Stack,
    Heap,
    Physical,
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    /// None = nieznane (poziom B1, minidump bez MemoryInfo)
    pub prot: Option<Prot>,
    pub kind: RegionKind,
    /// plik źródłowy, jeśli jest
    pub backing: Option<String>,
    pub backing_deleted: bool,
    /// etykieta jądra, np. "[vdso]", "[anon:nazwa]"
    pub label: Option<String>,
    pub readable: bool,
}
impl Region {
    pub fn is_x(&self) -> bool {
        self.prot.map(|p| p.x()).unwrap_or(false)
    }
    pub fn is_w(&self) -> bool {
        self.prot.map(|p| p.w()).unwrap_or(false)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SourceInfo {
    pub os: String,
    pub arch: String,
    pub pid: Option<u32>,
    pub name: Option<String>,
    /// "live" | "process-dump" | "physical"
    pub source_type: String,
    /// ścieżka programu wg jądra (Linux: /proc/<pid>/exe), nie nazwa ustawiana przez sam proces
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default)]
    pub exe_deleted: bool,
    /// backend potwierdził, że `exe` to ten sam plik, który widzi skaner, należący do roota
    /// i niezapisywalny dla innych; bez tego lista dozwolonych nie działa
    #[serde(default)]
    pub exe_verified: bool,
}

/// Wątek procesu i adres, który go lokalizuje w pamięci. Windows: adres startu wątku.
/// Linux: adres instrukcji, z której wątek wywołał jądro (dostępny tylko dla wątków
/// czekających w wywołaniu systemowym).
#[derive(Clone, Debug, PartialEq)]
pub struct ThreadInfo {
    pub tid: u32,
    pub addr: u64,
}

/// Rejestry wątku potrzebne do odwinięcia jego stosu (x86_64): adres instrukcji i 16 rejestrów
/// ogólnych w numeracji procesora (0 rax, 1 rcx, 2 rdx, 3 rbx, 4 rsp, 5 rbp, 6 rsi, 7 rdi, 8-15).
/// `known`: maska bitowa rejestrów, których wartość źródło faktycznie zna (odczyt z jądra gościa
/// daje tylko część rejestrów); rsp musi być znany zawsze.
#[derive(Clone, Debug, PartialEq)]
pub struct ThreadRegs {
    pub tid: u32,
    pub rip: u64,
    pub gpr: [u64; 16],
    pub known: u16,
}

/// Rejestry wątków procesu i liczba wątków, których rejestrów źródło nie umiało odczytać (np. odmowa
/// dostępu albo stos jądrowy wątku wyrzucony z pamięci gościa).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct ThreadSet {
    pub regs: Vec<ThreadRegs>,
    pub unread: u32,
}

/// Rejestry wątku arm64 potrzebne do przejścia łańcucha ramek stosu: adres instrukcji, rejestr powrotu,
/// wskaźnik ramki i wskaźnik stosu. Wartości mogą nieść podpis wskaźnika w starszych bitach (arm64e).
#[derive(Clone, Debug, PartialEq)]
pub struct FrameRegs {
    pub tid: u32,
    pub pc: u64,
    pub lr: u64,
    pub fp: u64,
    pub sp: u64,
}

/// Rejestry wątków procesu arm64 i liczba żyjących wątków, których rejestrów źródło nie umiało odczytać.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct FrameSet {
    pub regs: Vec<FrameRegs>,
    pub unread: u32,
}

/// Rezerwacja przestrzeni adresowej (Windows: jedno wywołanie przydziału albo jedno mapowanie, czyli
/// jeden opis regionu w jądrze). Kilka regionów o różnej ochronie może należeć do jednej rezerwacji.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Allocation {
    pub base: u64,
    pub size: u64,
}

/// Rezerwacja, do której należy region ze znaleziskiem: adres, rozmiar i liczba regionów mapy w jej zakresie.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct AllocInfo {
    pub base: u64,
    pub size: u64,
    pub regions: u32,
}

/// Ile stosów wątków procesu udało się zbadać (Windows x64, macOS arm64). Brak znalezisk znaczy coś tylko wtedy,
/// gdy stosy faktycznie odwinięto do dna.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct StackStats {
    /// Wątki, których rejestry źródło odczytało.
    pub threads: u32,
    /// Wątki, których rejestrów źródło nie umiało odczytać: ich stosy nie zostały zbadane.
    #[serde(skip_serializing_if = "is_zero", default)]
    pub unread: u32,
    /// Wątki czekające w wywołaniu jądra (tylko ich stosy są odwijane).
    pub waiting: u32,
    /// Stosy odwinięte do dna; każda ramka wraca do obrazu modułu.
    pub complete: u32,
    /// Linux: stosy przeszukane w poszukiwaniu adresów powrotu, w których nie było adresu powrotu do kodu bez
    /// pliku. Stos nie jest tam odwijany ramka po ramce, więc te wątki nie liczą się jako odwinięte do dna.
    #[serde(skip_serializing_if = "is_zero", default)]
    pub searched: u32,
    /// Stosy tego procesu były przeszukiwane, a nie odwijane (Linux).
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub search_only: bool,
    /// Stosy z adresem powrotu poza obrazami modułów (zgłoszone jako znaleziska).
    pub foreign: u32,
    /// Stosy z adresem powrotu w obrazie modułu, przed którym nie ma instrukcji wywołania (Windows x64).
    #[serde(skip_serializing_if = "is_zero", default)]
    pub spoofed: u32,
    /// Stosy, których odwijanie porzucono, z podziałem na powody (stałe tokeny).
    pub abandoned: u32,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty", default)]
    pub reasons: std::collections::BTreeMap<String, u32>,
}

/// Zmiana kodu pochodzącego z pliku, stwierdzona przez backend dla jednego regionu.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CodeChange {
    /// Gdy `compared`: liczba bajtów pamięci różnych od pliku na dysku. W przeciwnym razie: rozmiar
    /// stron, które nie są już współdzielone z plikiem (wiadomo, że je zapisano, nie wiadomo czym).
    pub bytes: u64,
    /// Adres pierwszej różnicy (albo pierwszej takiej strony).
    pub first: u64,
    /// Treść pamięci została porównana z plikiem na dysku.
    pub compared: bool,
    /// Plik użyty do porównania to na pewno ten, z którego powstało mapowanie. Gdy tego nie wiadomo,
    /// zgodność treści nie wygasza znaleziska: plik pod tą samą ścieżką mógł zostać podmieniony.
    pub verified: bool,
}

pub trait MemorySource {
    fn info(&self) -> SourceInfo;
    fn regions(&self) -> Result<Vec<Region>>;
    /// Częściowy odczyt dozwolony; zwraca liczbę przeczytanych bajtów.
    fn read_at(&self, addr: u64, buf: &mut [u8]) -> Result<usize>;
    /// Odczyt całego bufora albo nic: true tylko wtedy, gdy każdy bajt pochodzi z pamięci procesu. Źródła,
    /// które w `read_at` wypełniają zerami strony nieobecne w pamięci, muszą tę metodę zastąpić.
    fn read_exact_at(&self, addr: u64, buf: &mut [u8]) -> bool {
        matches!(self.read_at(addr, buf), Ok(n) if n == buf.len())
    }
    /// Wątki z adresami; pusta lista, gdy źródło ich nie udostępnia.
    fn threads(&self) -> Vec<ThreadInfo> {
        Vec::new()
    }
    /// Rejestry wątków odczytane bez wstrzymywania procesu; pusta lista, gdy źródło ich nie udostępnia.
    /// Wartości wątku, który właśnie działa, mogą być niespójne: odbiorca sprawdza je sam.
    fn thread_regs(&self) -> ThreadSet {
        ThreadSet::default()
    }
    /// Rejestry wątków odczytane bez wstrzymywania procesu (macOS arm64: komplet; Linux: tylko adres instrukcji
    /// i wskaźnik stosu wątków czekających w jądrze, pozostałe pola zerowe); pusty zbiór, gdy źródło ich nie
    /// udostępnia. Wartości wątku, który właśnie działa, mogą być niespójne: odbiorca sprawdza je sam.
    fn thread_frames(&self) -> FrameSet {
        FrameSet::default()
    }
    /// Rezerwacje przestrzeni adresowej posortowane po adresie; pusta lista, gdy źródło ich nie zna.
    fn allocations(&self) -> Vec<Allocation> {
        Vec::new()
    }
    /// Ile bajtów kodu z pliku zostało w tym regionie zmienionych w pamięci (strony, które przestały
    /// być współdzielone z plikiem) i adres pierwszej takiej strony, jeśli znany. None: źródło tego nie wie.
    fn modified_code(&self, _r: &Region) -> Option<CodeChange> {
        None
    }
    /// Dowód z systemu operacyjnego, że proces ma prawo tworzyć kod w trakcie działania (stały token do
    /// raportu). None: backend takiego dowodu nie ma i decyduje lista dozwolonych programów.
    fn jit_evidence(&self) -> Option<String> {
        None
    }
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    None,
    Info,
    Suspicious,
    High,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Finding {
    /// stabilny identyfikator: "<pid>:<base hex>:<tag>"
    pub id: String,
    pub detector: String,
    pub tag: String,
    pub addr: u64,
    pub size: u64,
    pub prot: Option<Prot>,
    pub entropy: Option<f32>,
    pub weight: u32,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub bytes_hex: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RegionReport {
    pub region: Region,
    pub bytes_read: u64,
    pub truncated: bool,
    pub entropy_max: Option<f32>,
    pub entropy_mean: Option<f32>,
    pub zero_pages: u64,
    pub score: u32,
    pub severity: Severity,
    /// powód obniżenia punktacji (lista dozwolonych), jawnie w raporcie
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub allowlisted: Option<String>,
    /// rezerwacja przestrzeni adresowej, do której należy region (gdy źródło ją zna): pojedynczy
    /// przydział wstrzykniętego kodu to zwykle samotny region, sterta kodu JIT to duża rezerwacja
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub allocation: Option<AllocInfo>,
    pub findings: Vec<Finding>,
    /// entropia komórek mapy ciepła w dziesiątych częściach bita (0..=80)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub heat: Option<Vec<u8>>,
    /// profil entropii regionu ze znaleziskiem: najwyżej 64 równe odcinki, maksimum stron
    /// w odcinku, w dziesiątych częściach bita (0..=80)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub profile: Option<Vec<u8>>,
    /// ciągi tekstowe z regionu ze znaleziskiem (heurystyka; brak przy `--no-bytes`)
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub strings: Vec<String>,
    /// SHA-256 odczytanej zawartości regionu ze znaleziskiem: pozwala rozpoznać ten sam ładunek
    /// w innym procesie, na innej stacji albo w kolejnym skanie
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sha256: Option<String>,
}

/// Skrót pliku z dysku badanej stacji (program albo plik zmapowany do pamięci procesu).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct FileHash {
    pub path: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sha256: Option<String>,
    /// dlaczego skrótu nie ma (plik niedostępny, za duży)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProcessReport {
    pub info: SourceInfo,
    pub regions_total: u64,
    pub regions_unreadable: u64,
    pub bytes_scanned: u64,
    pub max_severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
    /// tylko regiony ze znaleziskami (lub wszystkie przy mapie ciepła)
    pub regions: Vec<RegionReport>,
    /// pełna mapa regionów procesu ze znaleziskami od wagi "podejrzane" (do diagramu w raporcie)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub layout: Option<Vec<Region>>,
    /// pokrycie odwijania stosów wątków; brak, gdy źródło nie udostępnia rejestrów wątków
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub stacks: Option<StackStats>,
    /// kontekst systemowy procesu zebrany poza pamięcią (rodzice, sieć, pliki)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub context: Option<ProcessContext>,
}

/// Odwołanie do innego procesu (rodzic, dziecko).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ProcRef {
    pub pid: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cmdline: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Socket {
    /// "tcp" | "tcp6" | "udp" | "udp6" | "unix"
    pub proto: String,
    pub local: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub remote: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub state: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct OpenFile {
    pub fd: u32,
    /// "file" | "socket" | "pipe" | "memfd" | "anon" | "device" | "other"
    pub kind: String,
    pub target: String,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct FileFacts {
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub modified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sha256: Option<String>,
}

/// Kontekst systemowy procesu. Wszystko zebrane wyłącznie odczytem (Z1); pola puste, gdy
/// system ich nie udostępnił, a powód jest w `notes`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ProcessContext {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ppid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub started: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cmdline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub threads: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exe_file: Option<FileFacts>,
    /// od rodzica w górę
    #[serde(default)]
    pub ancestors: Vec<ProcRef>,
    #[serde(default)]
    pub children: Vec<ProcRef>,
    #[serde(default)]
    pub sockets: Vec<Socket>,
    /// otwarte pliki (z limitem); `files_total` to liczba wszystkich deskryptorów
    #[serde(default)]
    pub files: Vec<OpenFile>,
    #[serde(default)]
    pub files_total: u32,
    /// cechy bezpieczeństwa: (nazwa, wartość), np. ("śledzony przez", "PID 12")
    #[serde(default)]
    pub flags: Vec<(String, String)>,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct HostContext {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub kernel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub boot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scanner_user: Option<String>,
    /// Windows: dysk systemowy wg środowiska skanera, np. "C:"
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub system_drive: Option<String>,
    /// uprawnienia, z którymi działał skaner (opis dla człowieka)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scanner_privileges: Option<String>,
    /// skaner nie miał pełnych uprawnień: część procesów mogła być niedostępna tylko z tego powodu
    #[serde(default)]
    pub scanner_limited: bool,
}

/// Czas uniksowy (sekundy) jako RFC 3339 w UTC.
pub fn rfc3339(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // algorytm dni -> data cywilna (H. Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ScanResult {
    pub schema_version: u32,
    pub tool_version: String,
    /// jedyne pole niedeterministyczne (Z6)
    pub timestamp: String,
    pub host: String,
    pub heat_cell_bytes: u64,
    pub partial: bool,
    pub processes: Vec<ProcessReport>,
    /// język opisów zapisanych w wyniku ("pl" albo "en"); brak pola oznacza "pl"
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub lang: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub host_info: Option<HostContext>,
    /// skróty SHA-256: pliki programów wszystkich procesów i pliki zmapowane w procesach ze znaleziskami
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub files: Vec<FileHash>,
    /// obecne, gdy wynik łączy kilka próbek tej samej stacji (`--watch`)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sampling: Option<Sampling>,
}

/// Opis próbkowania: wynik jest sumą znalezisk z kilku skanów wykonanych w odstępach.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Sampling {
    /// liczba wykonanych próbek
    pub samples: u32,
    /// zadany odstęp między początkami próbek (s)
    pub interval_s: u32,
    /// czas od początku pierwszej do końca ostatniej próbki (s)
    pub span_s: u32,
    /// regiony ze znaleziskami: w ilu próbkach je widziano
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub regions: Vec<SeenRegion>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct SeenRegion {
    pub pid: u32,
    pub base: u64,
    /// w ilu próbkach region miał znalezisko
    pub seen: u32,
    /// w ilu próbkach proces był zbadany
    pub present: u32,
    /// znaczniki widziane w innych próbkach, których nie ma w opisie regionu (opis pochodzi z jednej próbki)
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub other_tags: Vec<String>,
}

/// Najwyżej tyle próbek w jednym wyniku.
pub const MAX_SAMPLES: usize = 1000;

/// Łączy próbki tej samej stacji w jeden wynik: suma znalezisk. Kod, który jest wykonywalny tylko przez część
/// czasu (ukrywany na czas uśpienia, rozpakowywany na chwilę), jest w wyniku, jeśli trafiła na niego choć jedna próbka.
///
/// Proces to para (PID, plik programu). Opis procesu (kontekst, mapa, stosy) pochodzi z jednej próbki: tej
/// o najwyższej wadze i sumie punktów, przy remisie najpóźniejszej. Regiony ze znaleziskami z pozostałych próbek
/// są dołączane według adresu początku; region widziany kilka razy jest opisany raz, próbką o najwyższej punktacji.
/// Punktacja nie jest przeliczana ani sumowana między próbkami.
pub fn merge_samples(mut samples: Vec<ScanResult>, interval_s: u32, span_s: u32) -> Option<ScanResult> {
    samples.truncate(MAX_SAMPLES);
    let count = samples.len() as u32;
    let mut out = samples.pop()?;
    type Key = (Option<u32>, Option<String>, Option<String>);
    let key = |p: &ProcessReport| -> Key { (p.info.pid, p.info.exe.clone(), p.info.name.clone()) };
    // kolejność procesów: jak w ostatniej próbce, potem procesy widziane tylko wcześniej (od najpóźniejszych)
    let mut groups: Vec<(Key, Vec<ProcessReport>)> = out.processes.drain(..).map(|p| (key(&p), vec![p])).collect();
    for mut sample in samples.into_iter().rev() {
        out.partial |= sample.partial;
        for f in sample.files.drain(..) {
            if !out.files.contains(&f) {
                out.files.push(f);
            }
        }
        for p in sample.processes.drain(..) {
            let k = key(&p);
            match groups.iter().position(|(g, _)| *g == k) {
                Some(i) => groups[i].1.push(p),
                None => groups.push((k, vec![p])),
            }
        }
    }
    let mut seen = Vec::new();
    for (_, mut reports) in groups {
        // raporty stoją od najpóźniejszej próbki; opis procesu z próbki o najwyższej wadze, przy remisie najpóźniejszej
        let present = reports.len() as u32;
        let weight = |p: &ProcessReport| (p.max_severity, p.regions.iter().map(|r| r.score as u64).sum::<u64>());
        let best = (0..reports.len()).rev().max_by_key(|&i| weight(&reports[i])).unwrap_or(0);
        let mut base = reports.swap_remove(best);
        let pid = base.info.pid.unwrap_or(0);
        // (adres początku, liczba próbek ze znaleziskiem, znaczniki ze wszystkich próbek)
        let mut tally: Vec<(u64, u32, Vec<String>)> = Vec::new();
        let mut count = |r: &RegionReport| {
            let i = match tally.iter().position(|t| t.0 == r.region.base) {
                Some(i) => i,
                None => {
                    tally.push((r.region.base, 0, Vec::new()));
                    tally.len() - 1
                }
            };
            tally[i].1 += 1;
            for f in &r.findings {
                if !tally[i].2.contains(&f.tag) {
                    tally[i].2.push(f.tag.clone());
                }
            }
        };
        base.regions.iter().filter(|r| !r.findings.is_empty()).for_each(&mut count);
        for other in reports {
            for r in other.regions.into_iter().filter(|r| !r.findings.is_empty()) {
                count(&r);
                match base.regions.iter().position(|x| x.region.base == r.region.base) {
                    Some(j) if r.score > base.regions[j].score => base.regions[j] = r,
                    Some(_) => {}
                    None => base.regions.push(r),
                }
            }
        }
        for (at, n, tags) in tally {
            let kept = base.regions.iter().find(|r| r.region.base == at);
            let mut other_tags: Vec<String> =
                tags.into_iter().filter(|t| !kept.is_some_and(|k| k.findings.iter().any(|f| f.tag == *t))).collect();
            other_tags.sort();
            seen.push(SeenRegion { pid, base: at, seen: n, present, other_tags });
        }
        base.regions.sort_by_key(|r| r.region.base);
        base.max_severity = base.regions.iter().map(|r| r.severity).max().unwrap_or(Severity::None).max(base.max_severity);
        out.processes.push(base);
    }
    let mut regions: Vec<SeenRegion> = seen;
    regions.sort_by_key(|s| (s.pid, s.base));
    out.sampling = Some(Sampling { samples: count, interval_s, span_s, regions });
    Some(out)
}

impl ScanResult {
    pub fn max_severity(&self) -> Severity {
        self.processes.iter().map(|p| p.max_severity).max().unwrap_or(Severity::None)
    }
    pub fn finding_count(&self) -> usize {
        self.processes.iter().flat_map(|p| &p.regions).map(|r| r.findings.len()).sum()
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(data))
}

pub fn hex(bytes: &[u8]) -> String {
    const T: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(T[(b >> 4) as usize] as char);
        s.push(T[(b & 15) as usize] as char);
    }
    s
}
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod sampling_tests {
    use super::*;

    fn region(base: u64, tags: &[&str], score: u32) -> RegionReport {
        let prot = Prot::parse("r-x");
        let finding = |tag: &&str| Finding {
            id: format!("7:{base:x}:{tag}"),
            detector: tag.to_lowercase(),
            tag: tag.to_string(),
            addr: base,
            size: 4096,
            prot,
            entropy: None,
            weight: 30,
            reason: tag.to_string(),
            bytes_hex: None,
        };
        RegionReport {
            region: Region {
                base,
                size: 4096,
                prot,
                kind: RegionKind::Private,
                backing: None,
                backing_deleted: false,
                label: None,
                readable: true,
            },
            bytes_read: 4096,
            truncated: false,
            entropy_max: None,
            entropy_mean: None,
            zero_pages: 0,
            score,
            severity: if score >= 60 { Severity::High } else { Severity::Suspicious },
            allowlisted: None,
            allocation: None,
            findings: tags.iter().map(finding).collect(),
            heat: None,
            profile: None,
            strings: vec![],
            sha256: None,
        }
    }
    fn process(pid: u32, regions: Vec<RegionReport>) -> ProcessReport {
        ProcessReport {
            info: SourceInfo {
                os: "linux".into(),
                arch: "x86_64".into(),
                pid: Some(pid),
                name: Some("p".into()),
                source_type: "live".into(),
                exe: Some("/usr/bin/p".into()),
                exe_deleted: false,
                exe_verified: true,
            },
            regions_total: 10,
            regions_unreadable: 0,
            bytes_scanned: 1,
            max_severity: regions.iter().map(|r| r.severity).max().unwrap_or(Severity::None),
            error: None,
            regions,
            layout: None,
            stacks: None,
            context: None,
        }
    }
    fn scan(ts: &str, processes: Vec<ProcessReport>) -> ScanResult {
        ScanResult {
            schema_version: SCHEMA_VERSION,
            tool_version: "t".into(),
            timestamp: ts.into(),
            host: "h".into(),
            heat_cell_bytes: 0,
            partial: false,
            processes,
            lang: None,
            host_info: None,
            files: vec![],
            sampling: None,
        }
    }

    #[test]
    fn samples_are_merged_into_the_union_of_findings_with_counts() {
        // region 0x1000 jest wykonywalny tylko w próbkach 1 i 3 (kod ukrywany na czas uśpienia); 0x9000 pojawia się raz
        let a = scan("1", vec![process(7, vec![region(0x1000, &["X-PRIV"], 30)]), process(8, vec![])]);
        let b = scan("2", vec![process(7, vec![]), process(8, vec![])]);
        let c = scan("3", vec![process(7, vec![region(0x1000, &["X-PRIV", "THR-PRIV"], 70), region(0x9000, &["RWX"], 30)])]);
        let d = scan("4", vec![process(7, vec![region(0x9000, &["RWX", "ENT-X"], 50)]), process(9, vec![])]);
        let m = merge_samples(vec![a, b, c, d.clone()], 2, 7).expect("wynik");
        assert_eq!(m.timestamp, "4");
        let s = m.sampling.as_ref().expect("opis próbkowania");
        assert_eq!((s.samples, s.interval_s, s.span_s), (4, 2, 7));
        // kolejność: procesy ostatniej próbki, potem widziane tylko wcześniej
        assert_eq!(m.processes.iter().map(|p| p.info.pid.unwrap()).collect::<Vec<_>>(), vec![7, 9, 8]);
        let p = &m.processes[0];
        // opis procesu z próbki o najwyższej wadze (trzeciej); region 0x9000 w wersji o wyższej punktacji (czwartej)
        assert_eq!(p.max_severity, Severity::High);
        assert_eq!(p.regions.iter().map(|r| (r.region.base, r.score)).collect::<Vec<_>>(), vec![(0x1000, 70), (0x9000, 50)]);
        assert_eq!(
            s.regions,
            vec![
                SeenRegion { pid: 7, base: 0x1000, seen: 2, present: 4, other_tags: vec![] },
                SeenRegion { pid: 7, base: 0x9000, seen: 2, present: 4, other_tags: vec![] },
            ]
        );
        // jedna próbka: wynik bez zmian poza opisem próbkowania; brak próbek: brak wyniku
        let one = merge_samples(vec![d.clone()], 2, 0).expect("wynik");
        assert_eq!(one.processes, d.processes);
        assert_eq!(merge_samples(vec![], 2, 0), None);
    }

    #[test]
    fn tags_seen_only_in_other_samples_are_listed_and_scores_are_not_summed() {
        let a = scan("1", vec![process(7, vec![region(0x1000, &["X-PRIV", "HDR"], 70)])]);
        let b = scan("2", vec![process(7, vec![region(0x1000, &["X-PRIV", "ENT-X"], 50)])]);
        let m = merge_samples(vec![a, b], 1, 1).expect("wynik");
        let r = &m.processes[0].regions[0];
        assert_eq!((r.score, r.findings.len()), (70, 2));
        assert_eq!(
            m.sampling.unwrap().regions,
            vec![SeenRegion { pid: 7, base: 0x1000, seen: 2, present: 2, other_tags: vec!["ENT-X".into()] }]
        );
        // inny plik programu pod tym samym PID to inny proces
        let mut other = process(7, vec![region(0x1000, &["RWX"], 30)]);
        other.info.exe = Some("/tmp/x".into());
        let m = merge_samples(vec![scan("1", vec![other]), scan("2", vec![process(7, vec![])])], 1, 1).expect("wynik");
        assert_eq!(m.processes.len(), 2);
        // wynik częściowy w którejkolwiek próbce czyni całość częściową
        let mut part = scan("1", vec![]);
        part.partial = true;
        assert!(merge_samples(vec![part, scan("2", vec![])], 1, 1).unwrap().partial);
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn result_files_are_readable_by_the_owner_only_also_when_they_existed_with_wider_rights() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nanshe-private-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (new, old) = (dir.join("new.json"), dir.join("old.json"));
        std::fs::write(&old, b"stara dluzsza tresc").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        for f in [&new, &old] {
            super::write_private(f, b"sekret").unwrap();
            assert_eq!(std::fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600, "{}", f.display());
            assert_eq!(std::fs::read(f).unwrap(), b"sekret");
        }
        // urządzenie znakowe nie zmienia praw i nie daje błędu
        super::write_private(std::path::Path::new("/dev/null"), b"x").unwrap();
        assert_ne!(std::fs::metadata("/dev/null").unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    use super::*;
    #[test]
    fn prot_roundtrip() {
        for s in ["rwx", "r-x", "---", "rw-"] {
            assert_eq!(Prot::parse(s).unwrap().to_string(), s);
        }
        assert!(Prot::parse("zzz").is_none());
        let j = serde_json::to_string(&Prot(5)).unwrap();
        assert_eq!(j, "\"r-x\"");
        assert_eq!(serde_json::from_str::<Prot>(&j).unwrap(), Prot(5));
    }
    #[test]
    fn hex_roundtrip() {
        assert_eq!(unhex(&hex(&[0, 255, 16])).unwrap(), vec![0, 255, 16]);
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }
    #[test]
    fn rfc3339_known_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951782400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1795305599), "2026-11-21T23:59:59Z");
    }
}

/// Inwentaryzacja metadanych; niezależna od schematu wyników detektorów.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MemoryInventory {
    pub inventory_version: u32,
    pub timestamp: String,
    pub host: String,
    pub os: String,
    pub processes: Vec<ProcessMemory>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProcessMemory {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub regions: Vec<MappedRegion>,
    pub error: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MappedRegion {
    // Tekst chroni 64-bitowe adresy i liczniki przed utratą precyzji w JavaScript.
    pub base: String,
    pub size: String,
    pub prot: Option<Prot>,
    pub kind: RegionKind,
    pub backing: Option<String>,
    pub backing_deleted: bool,
    pub label: Option<String>,
    #[serde(default)]
    pub file_offset: Option<String>,
    /// Linux device:inode; identyfikator w kontekście przestrzeni montowań.
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub sharing: Option<String>,
    pub rss: Option<String>,
    pub pss: Option<String>,
}
impl From<Region> for MappedRegion {
    fn from(r: Region) -> Self {
        Self {
            base: format!("0x{:016x}", r.base),
            size: r.size.to_string(),
            prot: r.prot,
            kind: r.kind,
            backing: r.backing,
            backing_deleted: r.backing_deleted,
            label: r.label,
            file_offset: None,
            file_id: None,
            sharing: None,
            rss: None,
            pss: None,
        }
    }
}
