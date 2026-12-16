# Studium przypadku: siedem technik działania w pamięci obok zwykłych usług

Jeden skan, policzony uczciwie: co podłożono, co Nanshe zgłosił, co analityk potwierdził ręcznie, co zostało pominięte i ile zwykłych procesów dostało znalezisko. Całość robi jeden skrypt i można ją powtórzyć:

```sh
scripts/dev.sh sh scripts/case-study.sh docs/examples/case-study
```

Skrypt działa w kontenerze budującym (Linux, podman, jedna do dwóch minut razem z instalacją pakietów) i zmienia tylko ten kontener. Pliki z opisanego tu przebiegu są w [../examples/case-study/](../examples/case-study/): wydruk skanu, raport (Markdown i PDF), polecenia analityka z wynikami i tabela podsumowania; są po angielsku. Numery procesów i adresy różnią się między przebiegami.

Wersja angielska: [../case-study.md](../case-study.md).

## Scenariusz

Techniki są powszechnie znane i odtworzone standardowymi narzędziami systemu (Python, kompilator C, `cp`, `rm`), a nie próbkami testowymi tego projektu. Żadna nie jest prawdziwym złośliwym programem: ładunkiem jest `sleep`, `pause` albo jedno blokujące wywołanie systemowe.

| # | Technika | Jak jest odtworzona | ATT&CK |
|---|---|---|---|
| 1 | Program uruchomiony wyłącznie z pamięci, udający wątek jądra | `memfd_create`, program zapisany do deskryptora i uruchomiony z niego pod nazwą `[kworker/0:1]` | T1620, T1036 |
| 2 | Program usunięty z dysku po starcie | kopia w `/var/tmp`, uruchomiona, potem skasowana | T1070.004 |
| 3 | Uruchomienie shellcode | kod zapisany do pamięci anonimowej, przełączonej na wykonywalną, uruchomiony we własnym wątku, woła jądro bezpośrednio | T1620 |
| 4 | Biblioteka wymuszona w zwykłym programie | `LD_PRELOAD` wskazujący plik w `/tmp` | T1574.006 |
| 5 | Unikanie wykrycia: schowany kod, na który nic nie wskazuje | ten sam kod co w 3, trzymany w pamięci niewykonywalnej; żaden wątek go nie wykonuje ani nie czeka w wywołaniu z niego | brak jednej techniki |
| 6 | Uśpiony implant | kod natywny w pamięci anonimowej woła funkcję biblioteki (`pause`) i w niej czeka, więc adres instrukcji wątku leży w libc | T1620 |
| 7 | Implant zamaskowany na czas uśpienia | program w C (`telemetryd`) uruchamia w wątku kod natywny z pamięci anonimowej; kod woła `pause`, a wątek główny zdejmuje wtedy z tej pamięci prawo wykonania i zamazuje ją | T1620, T1027 |

Tło: 19 zwykłych procesów małego serwera, czyli nginx (3), PostgreSQL (6), redis, sshd, cron, PHP-FPM (3), Node.js obsługujący HTTP (ze skompilowanym JavaScriptem), serwer HTTP w Pythonie, `sleep` i powłoka wykonująca skrypt.

## Wynik

Jedno polecenie, `nanshe scan --all`, jako root w kontenerze: 26 procesów, **1,3 s** (2 rdzenie laptopa z Apple Silicon, gość Linux arm64).

| Scenariusz | Waga | Priorytet w raporcie | Znaleziska | Rezultat |
|---|---|---|---|---|
| 1 memfd-exec | podejrzane | P1 | `MEMFD` | wykryty |
| 2 deleted-binary | podejrzane | P2 | `DEL-EXEC` | wykryty |
| 3 shellcode-thread | wysokie | P1 | `THR-PRIV`, `SHC`, `X-PRIV` | wykryty |
| 4 preload-tmp | podejrzane | P1 | `X-TMP` | wykryty |
| 6 sleeping-in-library | wysokie | P1 | `THR-PRIV`, `X-PRIV` | wykryty |
| 7 sleep-masked | podejrzane | P1 | `THR-PRIV` (w pamięci `rw-`) | wykryty |
| 5 hidden-code | informacyjne | brak | brak | **pominięty** |

Początek wydruku skanu:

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
```

## Weryfikacja analityka

Dla każdego procesu o wadze od „podejrzane" skrypt wykonuje pierwsze sprawdzenia zalecane w raporcie (czym jest region w mapie procesu, jaki plik proces wykonuje, kto i jak go uruchomił) oraz jedno dodatkowe dla kodu z plików z pakietów. Pełny wynik jest w [../examples/case-study/verification.txt](../examples/case-study/verification.txt).

| Proces | Co pokazało sprawdzenie | Wniosek |
|---|---|---|
| 1 `3` (w `ps` widoczny jako `[kworker/0:1]`) | `/proc/PID/exe -> /memfd:kworker (deleted)`; prawdziwy wątek jądra nie ma pliku programu ani mapy pamięci | potwierdzone: program działający z pamięci pod fałszywą nazwą |
| 2 `.cache-update` | `/proc/PID/exe -> /var/tmp/.cache-update (deleted)` | potwierdzone: plik programu skasowano po starcie |
| 3 `python3` | w mapie jeden region wykonywalny bez pliku; raport pokazuje bezpośrednie wywołanie systemowe pod zgłoszonym adresem i wskazuje wątek, który w nim czeka | potwierdzone: wykonuje się kod spoza jakiegokolwiek pliku |
| 4 `sleep` | w mapie wykonywalny `/tmp/libnss_cache.so`; w środowisku `LD_PRELOAD=/tmp/libnss_cache.so` | potwierdzone: biblioteka z katalogu tymczasowego wymuszona w programie systemowym |
| 6 `metrics-agent` | w mapie jeden region wykonywalny bez pliku; raport wskazuje wątek, na którego stosie jest adres powrotu do tego regionu | potwierdzone: kod spoza jakiegokolwiek pliku wywołał bibliotekę i w niej czeka |
| 7 `telemetryd` | w mapie nie ma regionu wykonywalnego bez pliku; zgłoszony adres leży w regionie `rw-` bez pliku; debugger (`gdb`, `thread apply all bt`) pokazuje `pause ()` z libc jako ramkę 0 i zgłoszony adres bez modułu (`?? ()`) jako ramkę 1 | potwierdzone: wątek czeka w wywołaniu wykonanym z pamięci, która nie jest już wykonywalna |

## Policzone

- **Wykryte:** 6 z 6 podłożonych technik, których kod jakiś wątek wykonuje albo w którym czeka. Pięć dostało najwyższy priorytet, jedna środkowy.
- **Pominięte:** 1 z 1 wariantu unikającego wykrycia. To wynika z konstrukcji narzędzia, a nie z przypadku: Nanshe bada pamięć wykonywalną i stosy wątków, więc kod, który nie jest wykonywalny i którego żaden wątek nie wykonuje ani nie czeka w wywołaniu z niego, nie zostawia nic do znalezienia. Scenariusz 7 jest wykrywany tylko dlatego, że jego wątek śpi w wywołaniu biblioteki wykonanym ze schowanego kodu; implant, który parkuje wątki gdzie indziej, pozostaje niewidoczny, dopóki się nie obudzi.
- **Fałszywe alarmy:** 0 z 19 zwykłych procesów.

## Co wykazał pierwszy przebieg i co zmieniono

Pierwszy przebieg tego studium (2026-11-30, pięć scenariuszy) dał gorszy wynik, a różnice są powodem, dla którego warto je powtarzać:

| | Pierwszy przebieg (2026-11-30) | Drugi przebieg (2026-12-05) | Ten przebieg (2026-12-15) |
|---|---|---|---|
| Fałszywe alarmy | 6 z 19 (wszystkie PostgreSQL: `ENT-X` w bibliotece kryptograficznej `libhogweed`) | 0 z 19 | 0 z 19; 1 z 19 przed ostatnią poprawką (zob. niżej) |
| Scenariusz 4 (`LD_PRELOAD` z `/tmp`) | priorytet P3, pierwszy krok „odnotuj" | priorytet P1 | priorytet P1 |
| Scenariusz 6 (kod uśpiony w wywołaniu biblioteki) | nie był częścią studium; narzędzie nie miało jak go zobaczyć na Linuksie | wykryty, P1 | wykryty, P1 |
| Scenariusz 7 (to samo, z zamaskowanym kodem) | nie był częścią studium | nie był częścią studium; powrót do pamięci niewykonywalnej nie był na Linuksie rozpoznawany | wykryty, P1 |

- `ENT-X` ma teraz niską wagę dla biblioteki z systemowego katalogu bibliotek w procesie o potwierdzonym pliku programu; sam plik programu i każde inne położenie zachowują pełną wagę.
- Kod z katalogu zapisywalnego dla wszystkich w programie systemowym daje co najmniej P2, a P1, gdy ten plik wskazuje `LD_PRELOAD` albo `LD_AUDIT`.
- Na Linuksie stos każdego wątku czekającego w jądrze jest przeszukiwany w poszukiwaniu adresów powrotu do pamięci wykonywalnej bez pliku (adres liczy się tylko tuż za instrukcją wywołania).
- Od tego przebiegu stos jest też odwijany ramka po ramce według tablic `.eh_frame` modułów, a adres powrotu do pamięci bez pliku, która nie jest wykonywalna, jest zgłaszany. W tym przebiegu 32 z 38 czekających wątków odwinięto do dna, 4 tylko przeszukano (3 z nich w module bez tablicy wyszukiwania), a 2 miały adres powrotu do pamięci bez pliku.
- Przebieg wykonany w trakcie przygotowania tej wersji oznaczył 1 z 19 zwykłych procesów: powłokę wykonującą skrypt, z `DEL-EXEC` i `ENT-X` na bibliotece C, którą instalacja pakietów w tym samym skrypcie podmieniła na dysku. Biblioteka zaktualizowana na dysku to najczęstsza łagodna przyczyna na długo działających hostach, więc pojedyncze strony o wysokiej entropii w takiej bibliotece mają teraz niską wagę, gdy plik programu procesu jest potwierdzony.

## Co to pokazuje, a czego nie

- Pokazuje całą drogę na jednym znanym wejściu: skan, raport, polecenia analityka oraz liczbę trafień, pominięć i fałszywych alarmów.
- Zmiany wprowadzono po obejrzeniu pierwszego wyniku, na tych samych scenariuszach. Późniejsze wyniki mówią więc, że konkretne słabości są usunięte, a nie jak narzędzie radzi sobie z wejściem, którego nie widziało.
- Ładunki są nieszkodliwymi atrapami, a techniki mają postać podręcznikową. Prawdziwe narzędzia łączą je i maskują; to studium nie mówi nic o wykrywaniu konkretnej rodziny złośliwego oprogramowania.
- Na Linuksie jądro udostępnia tylko wskaźnik stosu i adres instrukcji czekającego wątku, więc odwijanie kończy się na każdej ramce, która wymaga innego rejestru. Na arm64 dotyczy to też funkcji, która nie zapisała rejestru powrotu; scenariusz 7 udaje się odwinąć, bo `pause` w tej bibliotece C go zapisuje. Stos, którego nie udało się odwinąć, jest tylko przeszukiwany, a przeszukanie nie widzi powrotu do pamięci niewykonywalnej. Ścieżka x86_64 nie była uruchamiana lokalnie (tylko testy jednostkowe i CI).
- 19 procesów tła w świeżym kontenerze to znacznie mniej i znacznie czyściej niż na prawdziwym serwerze. W pełnych skanach 20 hostów laboratorium procesów do weryfikacji było łącznie 191 (zob. opis strojenia w [dzienniku zmian](../../CHANGELOG.md)); na długo działających systemach należy spodziewać się więcej fałszywych alarmów, głównie od bibliotek zaktualizowanych na dysku i od środowisk kompilujących kod w locie.
- Przebieg wykonano tylko na Linuksie arm64.
- Windows i macOS nie są częścią tego studium.
