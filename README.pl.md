<p align="center"><img src="img/logo/nanshe-logo.svg" alt="Nanshe" width="420"></p>

# Nanshe

Triage pamięci: wskazuje regiony, którym powinien przyjrzeć się człowiek. Pełny opis: [docs/pl/dokumentacja-0.1.0.md](docs/pl/dokumentacja-0.1.0.md). Wersja angielska tego pliku: [README.md](README.md).

## Jak wygląda wynik

Skan 26 procesów małego serwera Linux z siedmioma podłożonymi technikami działania w pamięci trwał **1,3 s**. Początek wydruku (przebieg po angielsku):

```text
nanshe 0.2.0 | host 47082562955f | linux/aarch64 | 26 processes | 210 findings in 26 processes

HIGH (2)
[9716] python3  52 regions, 22 MiB
    X-PRIV,THR-PRIV,SHC    1 x 4 KiB             r-x  score  70  <anon> (reduced: jit:python)
[9729] metrics-agent  16 regions, 1.9 MiB
    X-PRIV,THR-PRIV        1 x 4 KiB             r-x  score  70  <anon>

SUSPICIOUS (4)
[9710] 3  19 regions, 2.5 MiB
    MEMFD                  1 x 32 KiB            r-x  score  40  memfd:kworker
[9736] telemetryd  18 regions, 10 MiB
    THR-PRIV               1 x 12 KiB            rw-  score  40  <anon>
...
TAGS
    MEMFD                  1 x 32 KiB            r-x  score  40  memfd:kworker
    X-TMP                  1 x 4 KiB             r-x  score  30  /tmp/libnss_cache.so
    MEMFD     executable mapping memfd:kworker
    X-TMP     executable mapping of a file from a world-writable directory (/tmp/libnss_cache.so)
```

Raport z tego skanu zaczyna się od procesów do sprawdzenia w pierwszej kolejności:

| Priority | Process | Why |
|---|---|---|
| P1 | 9716 python3 | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9729 metrics-agent | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9710 3 | A characteristic is present that a just-in-time (JIT) runtime does not explain: MEMFD (code from a file that exists only in memory). |
| P1 | 9736 telemetryd | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9721 sleep | The variable LD\_PRELOAD forces a library from a temporary directory (/tmp/libnss\_cache.so) into this program, and its code is mapped as executable. System programs do not load code from such directories. |
| P2 | 9712 .cache-update | Findings of severity "suspicious" in a program started from outside system directories. |

To fragment [studium przypadku](docs/pl/studium-przypadku.md), które każdy może powtórzyć jednym skryptem: 6 podłożonych technik, których kod jakiś wątek wykonuje albo w którym czeka, zostało wykrytych (jedna z nich trzyma kod jako niewykonywalny na czas uśpienia), wariant, na którego schowany kod nie wskazuje żaden wątek, został pominięty, a żaden z 19 zwykłych procesów nie dostał znaleziska. Wcześniejsze przebiegi studium dały 6 fałszywych alarmów, potem 1, i stawiały jedną technikę na końcu kolejki; studium opisuje, co zmieniono. Pełny raport z tego przebiegu: [Markdown](docs/examples/case-study/report.md), [PDF](docs/examples/case-study/report.pdf).

Inne zmierzone czasy skanu: wszystkie 694 procesy stacji z macOS jako root w 31 s (19 z nich czytelnych; resztę chroni system).

## Sprawdzenie pobranego pliku

Pliki wydań buduje workflow [.github/workflows/release.yml](.github/workflows/release.yml) na runnerach GitHub. Dla każdego pliku workflow podpisuje atestację pochodzenia builda (Sigstore, przez atestacje artefaktów GitHub), która wiąże skrót SHA-256 pliku z repozytorium, commitem i przebiegiem, który go zbudował. Sprawdzenie pobranego pliku:

```sh
gh attestation verify nanshe-<wersja>-linux-x86_64 --repo incis0r/Nanshe
sha256sum -c SHA256SUMS --ignore-missing
```

Pierwsze polecenie kończy się błędem dla pliku zmienionego albo zbudowanego poza workflow tego repozytorium. Paczki Windows i macOS są budowane z warstwą modelu językowego (cecha `llm`); statyczne binarki Linuksa są budowane bez niej i nie zawierają kodu sieciowego, więc można je kopiować na badany host bez dokładania tam klienta sieciowego. Warstwę na Linuksie daje build z `--features llm`.

Pliki wyniku i raportu Nanshe zapisuje na Linuksie i macOS jako czytelne tylko dla właściciela (prawa 0600), więc po `sudo nanshe ...` należą do roota; na Windows prawa wynikają z katalogu docelowego. `nanshe map` uruchomiony jako root nie startuje przeglądarki, tylko wypisuje ścieżkę zapisanego pliku.

Wydanie 0.2.0 powstało przed workflow i ma tylko `SHA256SUMS`. Workflow nie wydał jeszcze żadnej wersji, więc ścieżka atestacji jest na razie sprawdzona tylko przeglądem pliku workflow. Same pliki programu nie mają podpisu kodu wydawcy (Authenticode, notaryzacja Apple).

## Build i testy (kontener Linux, podman)

```sh
scripts/dev.sh cargo test --workspace --features nanshe-cli/llm   # testy jednostkowe
scripts/dev.sh sh scripts/e2e.sh                                  # próbki -> skan na żywo
scripts/dev.sh cargo build --release -p nanshe-cli                # binarium bez kodu sieciowego
scripts/dev.sh cargo build --release -p nanshe-cli --features llm # z warstwą LLM (stacja analityka)
scripts/dev.sh sh scripts/build-linux-static.sh                   # statyczne binaria musl (x86_64, aarch64), cechy domyślne
scripts/build-linux-vm.sh                                         # binarium x86_64 z cechą vm (nanshe vm)
```

## Windows (natywnie, toolchain MSVC)

```powershell
cargo build --release -p nanshe-cli -p nanshe-samples --features nanshe-cli/llm
powershell -ExecutionPolicy Bypass -File scripts\e2e.ps1 -Bin target\release -Out e2e-out
```

Testy end-to-end i testy instalatorów zmieniają stację, na której działają (uruchamiają próbki, instalują i usuwają program): tylko na dedykowanej stacji testowej.

Skan wymaga administratora (SeDebugPrivilege); procesy chronione (PPL) są raportowane jako niedostępne. Gościa Windows działającego pod KVM/QEMU można przeskanować z hosta, razem z procesami chronionymi: patrz „Skan gościa Windows z hosta KVM" niżej.

## Graficzna mapa pamięci

`nanshe` bez argumentów zbiera metadane wszystkich widocznych procesów, zapisuje
`nanshe.memory.html` i otwiera lokalny raport w przeglądarce. Raport działa offline,
bez serwera, zależności CDN i wysyłania danych. Nie czyta treści pamięci ani nie uruchamia detektorów.

```sh
nanshe map --json host.memory.json                 # wszystkie procesy, HTML + metadane
nanshe map --pid 1234 --output proces.memory.html
nanshe map --input host.memory.json                # otwarcie migawki, także na macOS
nanshe map --no-open                               # maszyna bez środowiska graficznego
```

Raport zawiera wybór i wyszukiwanie procesu, pasek regionów uporządkowanych po adresach,
grupowanie po ścieżce pliku, adresy i rozmiary, R/W/X, offset pliku oraz device:inode na Linuksie, RSS/PSS na Linuksie (gdy dostępne),
filtry wykonywalności, RWX i usuniętych plików. Sygnały metadanych nie są diagnozą infekcji.
Rozmiar wirtualny nie jest zajętością RAM; mapa pomija luki i nie reprezentuje pamięci fizycznej.
Nazwy bibliotek są rozpoznawane heurystycznie; pliki nie są haszowane ani weryfikowane.
Windows pokazuje tylko MEM_COMMIT; RSS/PSS i zgodność ścieżki NT ze ścieżką programu mogą być nieznane.
Błędy i ograniczenia są widoczne w raporcie; kod 3 oznacza ograniczony wynik.
Procesy są odczytywane kolejno, więc nie jest to atomowa migawka systemu.
JSON i HTML zawierają nazwy procesów, hosta i ścieżki: traktuj je jako dane wrażliwe.

W kontenerze użyj `scripts/dev.sh cargo run -p nanshe-cli -- map --no-open`; wynik opisuje
procesy **kontenera**, a HTML otwórz na hoście. Live działa na Linux, Windows i macOS (na macOS w granicach
dostępu, jaki daje system; zob. [docs/pl/macos.md](docs/pl/macos.md)).

## Użycie

```sh
nanshe ps
nanshe scan --pid 1234 --json wynik.json
nanshe scan --all --min high
nanshe llm check --url http://127.0.0.1:11434
nanshe explain wynik.json --dry-run            # pokazuje, co zostałoby wysłane
nanshe explain wynik.json --model gemma3:12b   # zapisuje wynik.llm.json
```

Raport dla człowieka (Markdown i PDF, czcionka wbudowana, bez zewnętrznych programów):

```sh
nanshe report wynik.json                 # wynik.report.md + wynik.report.pdf; dołącza wynik.llm.json, jeśli istnieje
nanshe report wynik.json --no-llm --min high --pdf raport.pdf
```

Raport ma być samodzielnym dokumentem dla analityka. Poza znaleziskami zawiera to, co skan zebrał o procesie poza pamięcią (schodzimy od pamięci do systemu):

- kontekst procesu: wiersz poleceń, użytkownik, czas startu, plik programu ze skrótem SHA-256, cechy bezpieczeństwa,
- drzewo procesów (przodkowie i dzieci), gniazda sieciowe, otwarte pliki, pliki zmapowane do pamięci,
- diagram całej przestrzeni adresowej z zaznaczonymi znaleziskami,
- dla każdego regionu: sąsiedzi, profil entropii, podgląd bajtów, odczytane pola nagłówka ELF/PE, ciągi tekstowe, skrót SHA-256 zawartości,
- diagram „od pamięci do sieci": regiony ze znaleziskami, proces i jego połączenia z chwili skanu,
- przegląd całego hosta: macierz procesy x cechy i wspólne drzewo procesów ze znaleziskami; dla procesu wykres rozmiar x entropia regionów,
- skróty SHA-256 plików programów wszystkich procesów i plików zmapowanych w procesach ze znaleziskami (`--no-hashes` wyłącza).

Zrzut pamięci procesu (plik core z Linuksa, minidump z Windows) analizuje się tym samym poleceniem: `nanshe scan plik-zrzutu --json wynik.json`; opis w [dokumentacji](docs/pl/dokumentacja-0.1.0.md), rozdział 4.

Procesy tego samego programu (ten sam plik i nazwa) o tym samym zestawie cech, priorytecie i wadze mają w raporcie jeden wiersz przeglądu („+N" przy numerze procesu) i jeden rozdział („i N podobnych").

Dwa skany tej samej stacji można porównać: `nanshe diff wczesniej.json pozniej.json` daje raport różnicowy (nowe regiony w działających procesach, nowe i zakończone procesy ze znaleziskami, zmiany w sieci i plikach).

Raport i opisy w wyniku skanu są dostępne po polsku i po angielsku: `nanshe --lang en scan ...`, potem `nanshe report ...` (raport powstaje w języku skanu; opis w [dokumentacji](docs/pl/dokumentacja-0.1.0.md), rozdział 4).

Żeby raport dało się czytać bez przygotowania z analizy pamięci, każda część ma objaśnienie prostym językiem z bazy wiedzy (`kb/`): czym jest program, co oznacza dany zestaw cech, jakie są łagodne i niepokojące wyjaśnienia i jakim poleceniem sprawdzić region. Opis: [docs/pl/baza-wiedzy.md](docs/pl/baza-wiedzy.md).

Kontekst jest zbierany tylko dla procesów ze znaleziskami od wagi „podejrzane"; `nanshe scan --no-context` go wyłącza. Raport i plik wyniku zawierają wtedy dane ze stacji bez filtrowania (wiersze poleceń, ścieżki, adresy, bajty z pamięci), więc trzeba je traktować jak materiał dowodowy. Model LLM tych danych nie dostaje. Przykład: [docs/examples/](docs/examples/).

`nanshe explain` generuje ten raport sam po zakończeniu interpretacji (`--no-report` wyłącza). Raport nie przyjmie interpretacji innego wyniku skanu (sprawdzane po SHA-256).

Chmura (dane wychodzą poza własną sieć, więc tylko za jawną zgodą):

```sh
nanshe cloud list providers                               # nous, anthropic, google, openai
nanshe cloud list models --provider nous --key-file nous.key --filter claude
nanshe explain wynik.json --llm nous --dry-run            # podgląd ładunku, bez klucza i bez sieci
nanshe explain wynik.json --llm nous --allow-cloud --key-file nous.key
```

Klucz: `NOUS_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` / `OPENAI_API_KEY`, `NANSHE_<DOSTAWCA>_KEY_FILE` albo `--key-file`. Chmura dostaje domyślnie poziom d0 (same metadane), d1 po `--data-level d1`, d2 nigdy; nazwa hosta, użytkownicy w ścieżkach i adresy IP są zastępowane etykietami.

Ollama po czystym HTTP poza loopback wymaga `--insecure-llm`; docelowo tunel SSH (`ssh -L 11434:127.0.0.1:11434 <host>`) albo proxy z TLS.

Wynik skanu zawiera fragmenty pamięci (do 256 B na znalezisko), więc może zawierać sekrety; `--no-bytes` je wyłącza.

## Skan gościa Windows z hosta KVM

```sh
sudo nanshe vm dc01 --ps --symbols ./symbols                    # lista procesów gościa
sudo nanshe vm dc01 --all --symbols ./symbols --json dc01.json  # skan wszystkich procesów gościa
nanshe report dc01.json
```

`nanshe vm` czyta pamięć działającego gościa Windows z hosta Linux z KVM/QEMU, bez niczego uruchamianego w gościu, także procesy chronione (LSASS, antywirus). Wymaga builda z cechą `vm` (`scripts/build-linux-vm.sh`) i pliku symboli jądra gościa; z sieci korzysta wyłącznie po podaniu `--fetch-symbols`. To pierwsza wersja, zmierzona na jednym gościu Windows Server 2025; ograniczenia opisuje [docs/pl/hiperwizor.md](docs/pl/hiperwizor.md).

## Dokumentacja

- [docs/pl/baza-wiedzy.md](docs/pl/baza-wiedzy.md): baza wiedzy (`kb/`), z której raport bierze objaśnienia prostym językiem; jak ją rozszerzać
- [docs/examples/](docs/examples/): przykładowy raport z próbki syntetycznej, z interpretacją LLM i bez (`.md` i `.pdf`)
- [docs/pl/dokumentacja-0.1.0.md](docs/pl/dokumentacja-0.1.0.md): pełny opis wersji 0.1.0: możliwości, budowa, detektory, plik wyniku, raport, bezpieczeństwo, co sprawdzono i czego narzędzie nie umie
- [docs/pl/linux.md](docs/pl/linux.md), [docs/pl/windows.md](docs/pl/windows.md), [docs/pl/macos.md](docs/pl/macos.md), [docs/pl/hiperwizor.md](docs/pl/hiperwizor.md) (skan gościa Windows z hosta KVM): build, uprawnienia, detektory i ograniczenia per system
- [docs/pl/testy.md](docs/pl/testy.md): wszystkie testy, co sprawdzają i czego nie obejmują

## Licencja

Apache License 2.0; pełny tekst jest w pliku [LICENSE](LICENSE), informacje o prawach autorskich w [NOTICE](NOTICE). Program jest rozpowszechniany bez jakiejkolwiek gwarancji.

Copyright 2026 HoneyLens.

Składniki na innych licencjach: czcionka DejaVu wbudowana w raport PDF ([LICENSE-DejaVu.txt](crates/nanshe-report/fonts/LICENSE-DejaVu.txt)) oraz biblioteki Rust na licencjach zezwalających (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode).
