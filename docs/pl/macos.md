# Nanshe na macOS

Wersja angielska: [../macos.md](../macos.md).

Stan: **skan żywych procesów** (nowy w 0.2.0), z tymi samymi detektorami co na Windows z wyjątkiem pojęć, których macOS nie ma. Budowana i testowana natywnie na Apple Silicon (arm64), macOS 26. Komputery Mac z procesorem Intel, starsze wersje macOS i procesy x86_64 działające pod Rosettą nie były testowane.

## Build

```sh
cargo build --release -p nanshe-cli            # z --features llm dla warstwy interpretacji
cargo test --workspace --features nanshe-cli/llm
scripts/e2e-macos.sh                           # testy end-to-end na próbkach syntetycznych
```

## Paczka

```sh
scripts/package-macos.sh [katalog]     # buduje nanshe-<wersja>-macos-arm64.tar.gz
tar -xzf nanshe-<wersja>-macos-arm64.tar.gz && cd nanshe-<wersja>-macos-arm64
./install.sh [katalog docelowy]        # domyślnie ~/.local/nanshe
```

Paczka zawiera program (z warstwą LLM), bazę wiedzy, plik uprawnień, licencje i listę skrótów SHA-256. Instalator sprawdza skróty wszystkich plików (zmieniony plik albo plik spoza listy przerywa instalację), kopiuje pliki do katalogu docelowego, zdejmuje z programu znacznik pobrania z sieci i podpisuje go lokalnie z uprawnieniem debugera. Niczego nie zmienia poza katalogiem docelowym; odinstalowanie to usunięcie tego katalogu.

Paczka nie jest podpisana tożsamością wydawcy ani notaryzowana (wymaga to konta dewelopera Apple). Sprawdzona 2026-11-28 na komputerze, na którym powstała; instalacji na innym komputerze Mac nie sprawdzałem.

## Jaki dostęp daje macOS

Odczyt pamięci innego procesu wymaga jego portu zadania. O tym, kto go dostanie, decyduje macOS:

| Skaner działa jako | Procesy, które może czytać |
|---|---|
| zwykły użytkownik, binarium bez podpisu albo ze zwykłym podpisem adhoc | żadne (działa tylko lista procesów) |
| zwykły użytkownik, binarium podpisane lokalnie z uprawnieniem debugera | procesy tego samego użytkownika, które nie są chronione: własne kompilacje, wiele aplikacji firm trzecich bez utwardzonego środowiska |
| root | dodatkowo procesy innych użytkowników, z tymi samymi wyjątkami |
| ktokolwiek, przy włączonej ochronie SIP | nigdy: procesy systemowe Apple i programy z utwardzonym środowiskiem, które nie zezwalają na debugowanie |

Podpisanie lokalnej kopii z uprawnieniem debugera (adhoc, bez konta dewelopera):

```sh
codesign -f -s - --entitlements packaging/macos/debugger.entitlements target/release/nanshe
```

Proces, którego nie da się otworzyć, jest w wyniku wymieniony jako niedostępny, z przyczyną; wynik skanu jest wtedy oznaczony jako częściowy. Na stacji deweloperskiej (SIP włączony, zwykły użytkownik, uprawnienie jak wyżej) czytelnych było 25 z 788 procesów. To cecha systemu, a nie usterka do obejścia: Nanshe nie prosi o wyłączenie SIP.

## Co jest badane

- **Mapa regionów** z jądra (`mach_vm_region_recurse`): adres, rozmiar, bieżąca ochrona, znacznik alokacji. Nazwy plików pochodzą z `proc_pidinfo` (`PROC_PIDREGIONPATHINFO`), ze sprawdzeniem, że opis dotyczy dokładnie pytanego regionu.
- **Biblioteki systemowe.** macOS mapuje wszystkie biblioteki systemowe z jednego wspólnego pliku (dyld shared cache) pod tym samym adresem w każdym procesie. Regiony widziane przez to wspólne mapowanie mają etykietę `[dyld shared cache]`, nie są zgłaszane jako kod bez pliku i nie są czytane (ponad 1 GiB, wszędzie identyczne). Strona w tym zakresie podmieniona prywatnie nie należy już do wspólnego mapowania i jest badana jak każdy region prywatny.
- **Zawartość** czytana przez `mach_vm_read_overwrite`, wyłącznie do odczytu.

`nanshe map` (interaktywna mapa pamięci) działa na macOS na tych samych zasadach dostępu.

Działające detektory:

| Tag | Punkty | Warunek na macOS |
|---|---|---|
| `RWX` | 30 | region zapisywalny i wykonywalny (na Apple Silicon tylko `MAP_JIT`) |
| `X-PRIV` | 30 | wykonywalna pamięć bez pliku |
| `ENT-X` | 20/30 | wysoka entropia w regionie wykonywalnym |
| `HDR` | 40 | nagłówek Mach-O, PE albo ELF w pamięci bez pliku |
| `SHC` | 40/20 | na arm64: bezpośrednie wywołanie jądra (`svc #0x80` z ustawieniem numeru wywołania tuż przed nim) w kodzie bez pliku |
| `THR-PRIV` | 40 | wątek czeka w jądrze, a jego stos wywołań wraca do pamięci bez pliku (zob. „Stos wywołań wątków") |
| `IMG-MOD` | 40 | kod z pliku zmieniony w pamięci (zob. „Kod z pliku zmieniony w pamięci") |
| `X-TMP` | 30 | wykonywalne mapowanie pliku z `/private/tmp`, `/private/var/tmp` albo `/Users/Shared` |

`X-TMP` nie obejmuje katalogu tymczasowego użytkownika (`/private/var/folders`): stamtąd system uruchamia programy pobrane z sieci przy pierwszym starcie i działają programy aktualizujące. Program uruchomiony z takiego katalogu nie jest więc punktowany.

### Stos wywołań wątków

Na Apple Silicon skaner czyta rejestry wszystkich wątków procesu (`task_threads`, `thread_get_state`) bez wstrzymywania wątków i dla każdego wątku, który stoi tuż za wejściem do jądra (`svc #0x80`) w kodzie z pliku, przechodzi stos po łańcuchu ramek (rejestr x29 wskazuje parę: poprzednia ramka, adres powrotu).

| Dokąd wraca stos | Wynik |
|---|---|
| kod z pliku (cały stos) | nic |
| pamięć wykonywalna bez pliku | `THR-PRIV` 40; w procesie z dowodem na dozwolony JIT (`jit:macos-allow-jit`) nic |
| pamięć niewykonywalna bez pliku | `THR-PRIV` 40, także w procesie z JIT: tak wygląda kod ukryty na czas uśpienia |

- Liczą się tylko wątki, których adres instrukcji i wskaźnik stosu są takie same przed przejściem i po nim.
- Podpis wskaźnika w starszych bitach adresu (arm64e) jest odrzucany przed oceną adresu.
- Wynik wątpliwy jest porzucany z powodem: wskaźnik ramki niewyrównany, cofający się albo poniżej wskaźnika stosu (`stack-bounds`), nieudany odczyt (`stack-read`), adres powrotu poza mapą (`outside-map`) albo w regionie własnego stosu (`own-stack`), ponad 1024 ramki (`frame-limit`), zmiana rejestrów w trakcie (`moved`).
- Pokrycie jest w wyniku (pole `stacks`) i w raporcie („Stosy wątków"), z tymi samymi licznikami co na Windows ([windows.md](windows.md)).
- macOS nie udostępnia adresu startu wątku, więc ta część `THR-PRIV` (znana z Windows) tu nie występuje.

Pomiar na stacji deweloperskiej (2026-11-28, zwykły użytkownik, 682 procesy, z czego 19 czytelnych, 33 s): rejestry 226 wątków odczytane, żadnego nieodczytanego; 224 czekały w jądrze, 200 stosów przeszło do końca, żaden nie wracał poza kod z pliku, 24 porzucono. Z porzuconych 23 należą do dwóch programów napisanych w Go (`stack-bounds` i `outside-map`): środowisko Go przełącza wątek na osobny stos i łańcuch ramek się urywa. To jeden pomiar na jednej stacji, bez procesów innych użytkowników.

Ograniczenia: sfałszowany łańcuch ramek omija tę kontrolę; kod skompilowany bez wskaźnika ramki przerywa łańcuch (stos jest wtedy porzucany albo kończy się wcześniej, niż powinien); stosy programów w Go w większości nie dają się przejść; wątki działające w chwili skanu, komputery Mac z procesorem Intel i procesy pod Rosettą nie są objęte.

### Kod z pliku zmieniony w pamięci

Dla każdego wykonywalnego, niezapisywalnego regionu z pliku skaner sprawdza, czy jądro wykazuje w nim strony zapisane przez proces (prywatne kopie stron pliku). Tylko wtedy czyta region i porównuje go z plikiem pod tą samą ścieżką, o ile jest to nadal ten sam plik (urządzenie i i-węzeł z opisu regionu).

- Treść różna od pliku: `IMG-MOD` 40 z liczbą różniących się bajtów i adresem pierwszego.
- Treść zgodna z plikiem (strona zapisana tą samą treścią): bez znaleziska.
- Plik podmieniony na dysku po zmapowaniu albo region nieodczytany w całości: `IMG-MOD` 40 z adnotacją, że treści nie porównano.
- Kod programu na arm64 nie jest zmieniany przy ładowaniu, więc nie ma tu łagodnych różnic znanych z Windows (relokacje); dlatego waga jest pełna dla każdego pliku.
- Przesunięcie w pliku: dla strony, do której proces dostał prawo zapisu przez zmianę ochrony z kopią, jądro podaje przesunięcie zero (zaobserwowane). Skaner bierze więc pod uwagę także przesunięcia wyliczone z sąsiednich regionów tego samego pliku i wybiera to, pod którym plik jest najbliższy pamięci.
- Biblioteki systemowe ze wspólnej pamięci (dyld shared cache) nie są porównywane: ich zmieniona strona przestaje należeć do wspólnego mapowania i jest zgłaszana jako `X-PRIV`.

Na pomiarze z 2026-11-28 (19 czytelnych procesów) `IMG-MOD` nie wystąpił ani razu. Znane łagodne źródła, których nie mierzyłem: debuger ustawiający pułapki i narzędzia podpinające funkcje w kodzie programu.

### Kontekst systemowy

Dla procesu ze znaleziskiem od wagi „podejrzane" skan zbiera dodatkowo, wyłącznie zapytaniami do jądra:

| Co | Skąd |
|---|---|
| rodzic, przodkowie, dzieci, użytkownik | `proc_pidinfo` (`PROC_PIDT_SHORTBSDINFO`) dla wszystkich procesów |
| czas startu, liczba wątków | `PROC_PIDTBSDINFO`, `PROC_PIDTASKINFO` |
| wiersz poleceń | `sysctl` `KERN_PROCARGS2` (treść z pamięci procesu, więc tylko wskazówka) |
| zmienne programu ładującego `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `DYLD_FRAMEWORK_PATH` | środowisko w tej samej odpowiedzi `KERN_PROCARGS2`; reszta środowiska nie jest zbierana |
| czy plik programu na dysku jest tym, który proces wykonuje | urządzenie i i-węzeł pliku stojącego za mapowaniem obrazu programu (`PROC_PIDREGIONPATHINFO`) porównane z plikiem pod ścieżką |
| katalog roboczy | `PROC_PIDVNODEPATHINFO` |
| plik programu: rozmiar, czas zmiany, właściciel, tryb, SHA-256 | ścieżka z `proc_pidpath`, plik czytany z dysku |
| deskryptory: liczba wszystkich i pierwsze 300 z typem; pliki ze ścieżką i znacznikiem „usunięty" | `PROC_PIDLISTFDS`, `PROC_PIDFDVNODEPATHINFO` |
| gniazda TCP i UDP (IPv4, IPv6) z adresami i stanem, gniazda lokalne ze ścieżką | `PROC_PIDFDSOCKETINFO` |
| podpis kodu i istotne uprawnienia programu | `csops` |
| czas uruchomienia systemu | `sysctl` `kern.boottime` |

Deskryptory, gniazda i katalog roboczy procesu innego użytkownika są dostępne tylko dla roota; gdy system odmawia, wynik mówi to wprost. Potoki i pozostałe typy deskryptorów są zapisywane bez nazwy. Plik programu jest czytany spod ścieżki podanej przez jądro: po podmianie pliku na dysku skrót dotyczy nowego pliku, nie uruchomionego. Kontekst zawiera wtedy wiersz „plik programu na dysku: inny niż wykonywany".

**Biblioteki wymuszone.** Proces uruchomiony ze zmienną `DYLD_INSERT_LIBRARIES` ma ją w kontekście. W raporcie daje to priorytet P2, a P1, gdy zmienna wskazuje plik, którego kod jest zmapowany z katalogu zapisywalnego dla wszystkich (`X-TMP`); ścieżka przez dowiązanie `/tmp` jest dopasowywana do `/private/tmp`. System ignoruje te zmienne w programach z utwardzonym środowiskiem i w programach systemowych, więc sama zmienna w środowisku nie dowodzi, że biblioteka została załadowana: dowodem jest mapa pamięci. Środowisko procesu innego użytkownika dostaje tylko root; gdy nie da się go odczytać, wynik mówi, że zmienna nie została sprawdzona.

**Potwierdzony plik programu.** Pole `exe_verified` w wyniku jest prawdziwe, gdy plik pod ścieżką jest plikiem wykonywanym (to samo urządzenie i i-węzeł co mapowanie obrazu programu), należy do roota i nie jest zapisywalny dla grupy ani pozostałych: te same warunki co na Linuksie. Pomiar na stacji (2026-12-15, jako root): 9 z 27 czytelnych procesów, wszystkie z katalogów należących do roota (MacPorts w `/opt/local`, jedna aplikacja zainstalowana dla wszystkich użytkowników); programy z katalogu domowego i pliki Homebrew należące do użytkownika nie są potwierdzone. Na macOS żadna waga nie zależy od tego pola: obniżka dla JIT nadal opiera się wyłącznie na opisanych niżej faktach o podpisie, a nazwy programów nie dają obniżki.

Uwagi do czytania wyników:

- Na Apple Silicon zwykły program nie może mieć pamięci jednocześnie zapisywalnej i wykonywalnej. `RWX` oznacza więc region kompilatora JIT (`MAP_JIT`), który przeglądarki, środowiska JavaScript i maszyny wirtualne mają zasadnie.
- **Obniżona waga regionów JIT opiera się na dowodzie z systemu, a nie na nazwach programów.** Znaleziska JIT mają obniżoną wagę (znacznik `jit:macos-allow-jit`) tylko wtedy, gdy zachodzą cztery fakty: ważny podpis, utwardzone środowisko, uprawnienie `allow-jit` i tożsamość wydawcy (identyfikator zespołu z certyfikatu wydanego przez Apple albo program systemowy Apple). Wszystkie sprawdza jądro. Program podpisany lokalnie nie dostaje obniżki nawet z tym uprawnieniem: każdy może tak podpisać własny program. Tożsamość wydawcy mówi, kto podpisał program, a nie że program jest nieszkodliwy.

## Czego nie ma w porównaniu z Windows

- Adres startu wątku: macOS go nie udostępnia. Stosy wątków są badane (wyżej).
- Zrzuty pamięci procesów macOS (pliki core w formacie Mach-O): jeszcze nie.
- Podpis tożsamością wydawcy i notaryzacja paczki: nie; paczka jest podpisywana lokalnie przy instalacji (zob. „Paczka"). Instalatora systemowego (odpowiednika MSI) nie ma.
- Opis rezerwacji regionu (`allocation`) i `GUARD-X`: pojęcia Windows bez odpowiednika w mapie pamięci macOS.
- Uchwyty do innych procesów (na macOS: porty zadań innych procesów): nie są zbierane.

## Testy

- Testy jednostkowe backendu: układ struktury jądra, klasyfikacja regionów, reguła dokładnego regionu dla nazw plików, skan samego procesu testu (lista, mapa, odczyt własnych danych i własnego kodu, etykieta wspólnej pamięci bibliotek), rejestry własnych wątków, kontekst własnego procesu (katalog roboczy, plik programu, gniazda TCP i UDP, otwarty i usunięty plik), opisy deskryptorów z jądra i przesunięcia w pliku wyliczane z sąsiednich regionów.
- Testy analizatora: przejście łańcucha ramek (`fpwalk`) i ocena stosów procesu macOS na danych syntetycznych, `X-TMP` dla katalogów macOS.
- Bez roota testy zależą od systemowej autoryzacji dostępu do innych procesów (`system.privilege.taskport`), którą macOS przyznaje na 10 godzin po potwierdzeniu hasłem przez użytkownika. Gdy wygaśnie, skaner czeka na systemowe okno z prośbą o hasło. Jako root okno się nie pojawia: `sudo env NANSHE_E2E_NO_BUILD=1 CARGO_TARGET_DIR=... sh scripts/e2e-macos.sh` używa plików zbudowanych wcześniej ze zwykłego konta (przebieg 2026-12-05: wszystkie kontrole przechodzą, 350 s).
- `scripts/e2e-macos.sh`: próbki `clean`, `data-noise`, `rx-stage`, `rx-lowent`, `shc`, `macho`, `jit`, `all`, `patch` (jeden bajt kodu własnego pliku zmieniony w pamięci: `IMG-MOD` z różnicą jednego bajtu), `touch` (ta sama strona zapisana tą samą treścią: bez znaleziska), `stack-rx` i `stack-masked` (wątek czekający w jądrze ze stosem wracającym do pamięci bez pliku), `rx-file` (program uruchomiony z `/private/tmp`), `ctx` (gniazdo nasłuchujące, połączenie, otwarty plik, plik usunięty, proces potomny); odmowa dla procesu chronionego; nieistniejący proces; raport polski i angielski z krokami sprawdzenia dla macOS; skan wszystkich procesów.
- Kroki sprawdzenia z bazy wiedzy dla `THR-PRIV` (`sample`), `IMG-MOD` (`vmmap`, `codesign --verify`) i `X-TMP` uruchomiono 2026-11-28 na próbkach; oba kroki z `lldb` (zapis regionu do pliku, deasemblacja przed adresem) uruchomiono jako root 2026-11-29 na próbce `shc`: region 16384 bajtów zapisany w całości, proces po odłączeniu działał dalej.
- Jako root (2026-11-29, 694 procesy, 31 s) czytelnych było 19 procesów, bez roota tego samego dnia 17: doszły po jednym procesie użytkownika `root` i `_tor`, pozostałe chroni system niezależnie od uprawnień. Stosy: 236 wątków odczytanych, 234 czekały w jądrze, 211 przeszło do końca, 0 poza kodem z pliku, 23 porzucone. Próbki `stack-rx`, `patch` i `ctx` uruchomione jako użytkownik `nobody` dały jako root oczekiwane znaleziska i kontekst (gniazda, otwarte pliki, proces potomny); skaner zwykłego użytkownika dostał dla nich odmowę dostępu (kod wyjścia 2).
- Nieobjęte: root, procesy innych użytkowników, Mac z procesorem Intel, Rosetta, prawdziwe złośliwe oprogramowanie.

## Studium przypadku: techniki działania w pamięci na stacji

`scripts/case-study-macos.sh` odtwarza kompilatorem systemu techniki działania w pamięci, których szuka Nanshe, obok prawdziwych procesów maszyny, po czym skanuje raz wszystkie procesy jako root i liczy, co wykryto, co pominięto i ile zwykłych procesów dostało znalezisko. Musi działać jako root na własnym Macu analityka, na wcześniej zbudowanym pliku z uprawnieniem debugera:

```sh
sudo -n env NANSHE_CS_BIN=dist/macos/nanshe sh scripts/case-study-macos.sh /tmp/cs-macos
```

Ładunki są nieszkodliwe (każdy wątek roboczy czeka w `pause`). Podłożone programy są budowane w `/usr/local` (nie w katalogu zapisywalnym dla wszystkich), więc tylko scenariusz celowo używający `/private/tmp` dostaje znalezisko za położenie; na końcu są zabijane.

| # | Technika | Jak jest odtworzona | Znaleziska | ATT&CK |
|---|---|---|---|---|
| 1 | Kod działający wyłącznie z pamięci | wątek roboczy czeka w wywołaniu biblioteki wykonanym z wykonywalnej pamięci anonimowej | `X-PRIV`, `THR-PRIV` | T1620 |
| 2 | Nagłówek modułu zmapowany ręcznie | cienki nagłówek Mach-O arm64 na bajtach o wysokiej entropii, w pamięci wykonywalnej bez pliku | `HDR`, `ENT-X`, `X-PRIV` | T1620, T1027 |
| 3 | Kod uruchomiony z katalogu tymczasowego | ten sam program skopiowany do `/private/tmp` i stamtąd uruchomiony | `X-TMP` (oraz `X-PRIV`, `THR-PRIV`) | T1036 |
| 4 | Biblioteka wymuszona w programie | `DYLD_INSERT_LIBRARIES` wskazujący bibliotekę w `/private/tmp`, wstrzyknięty do lokalnie zbudowanej ofiary (program z utwardzonym środowiskiem oraz każdy program systemowy ignoruje tę zmienną) | `X-TMP`, priorytet P1 | T1574.006 |
| 5 | Uśpiony implant chowający kod | wątek śpi w wywołaniu biblioteki wykonanym z kodu anonimowego, potem region traci prawo wykonania i jest zamazywany; prowadzi do niego tylko łańcuch ramek stosu | `THR-PRIV` | T1027 |
| 6 | Unikanie: schowany kod, na który nic nie wskazuje | ten sam kod zostawiony jako zapisywalny i nigdy nieuruchomiony | brak (pominięty) | - |

Inaczej niż studium linuksowe, które działa w świeżym kontenerze, tło jest tu prawdziwą stacją, więc przebieg nie jest powtarzalny proces po procesie, a surowe pliki nie są dołączone (nagłówek skanu zawiera nazwę hosta i listę zainstalowanych aplikacji). Jeden przebieg (2026-12-15, Apple Silicon, jako root): 696 procesów, 13 s; 5 z 5 podłożonych technik, które umieszczają albo wykonują kod, zostało wykrytych, wariant unikający został pominięty; wśród 28 czytelnych zwykłych procesów (resztę chroni system) oznaczono 4, wszystkie to środowiska kompilujące kod w locie z pamięcią zapisywalną i wykonywalną, których podpis nie ma tożsamości wydawcy (Steam i proces Node.js) - obniżka dla środowiska JIT opiera się na tożsamości wydawcy z certyfikatu Apple, której te procesy nie miały. To spodziewany kształt: Nanshe znajduje kod, który się wykonuje, i z założenia nie potrafi obniżyć wagi niepotwierdzonego regionu JIT.

## Jako stacja analityka

Niezależnie od skanu na żywo wynik zebrany na Linuksie albo Windows można tu zinterpretować i zamienić w raport: `explain`, `report`, `diff`, `llm check` i `cloud list` nie zależą od backendu skanu.
