#!/bin/sh
# Testy end-to-end na macOS: próbki syntetyczne skanowane przez prawdziwy backend.
# Użycie: scripts/e2e-macos.sh [katalog wyników]
# Bez roota: kopia binarium jest podpisywana lokalnie (adhoc) z uprawnieniem debugera, co pozwala czytać
# pamięć procesów tego samego użytkownika, które nie są chronione przez system. Oryginał nie jest zmieniany.
set -u
cd "$(dirname "$0")/.."
OUT="${1:-${TMPDIR:-/tmp}/nanshe-e2e-macos}"
mkdir -p "$OUT"
# NANSHE_E2E_NO_BUILD=1: użyj już zbudowanych plików (przebieg jako root nie powinien budować w katalogu użytkownika)
[ -n "${NANSHE_E2E_NO_BUILD:-}" ] || cargo build -q -p nanshe-cli -p nanshe-samples || exit 1
BIN="${CARGO_TARGET_DIR:-target}/debug"
N="$OUT/nanshe"; S="$BIN/nanshe-sample"
cp "$BIN/nanshe" "$N" && codesign -f -s - --entitlements packaging/macos/debugger.entitlements "$N" 2>/dev/null || { echo "podpis z uprawnieniem debugera nie powiódł się"; exit 1; }
fail=0
check() { # tryb próbki, oczekiwany kod, oczekiwane tagi (posortowane, po przecinku)
  mode=$1; want_rc=$2; want_tags=$3
  "$S" "$mode" 30 > "$OUT/$mode.pid" 2>&1 & spid=$!
  sleep 0.7
  "$N" scan --pid "$spid" --json "$OUT/$mode.json" > /dev/null 2> "$OUT/$mode.txt"; rc=$?
  "$N" scan --pid "$spid" --json "$OUT/$mode.2.json" > /dev/null 2>&1
  tags=$(grep -o '"tag": "[A-Z-]*"' "$OUT/$mode.json" 2>/dev/null | cut -d'"' -f4 | sort -u | paste -sd, -)
  # powtarzalność znalezisk: mapa procesu zmienia się między skanami o pojedyncze regiony (alokator), więc
  # porównujemy identyfikatory znalezisk, a nie cały wynik
  a=$(grep '"id": ' "$OUT/$mode.json" 2>/dev/null | shasum -a 256); b=$(grep '"id": ' "$OUT/$mode.2.json" 2>/dev/null | shasum -a 256)
  det=ok; [ "$a" = "$b" ] || det=ROZNE
  res=OK; { [ "$rc" = "$want_rc" ] && [ "$tags" = "$want_tags" ] && [ $det = ok ]; } || { res=FAIL; fail=1; }
  printf '%-10s %-4s kod=%s (oczek. %s) tagi=[%s] (oczek. [%s]) powtarzalnosc-znalezisk=%s\n' "$mode" "$res" "$rc" "$want_rc" "$tags" "$want_tags" "$det"
  [ $res = OK ] || { grep -E '^  0x' "$OUT/$mode.txt" | sed "s/^ */FAIL-REGION $mode: /" | cut -c1-200; tail -1 "$OUT/$mode.txt" | cut -c1-200; }
  { kill "$spid"; wait "$spid"; } 2>/dev/null
}
check clean      0 ""                 # program bez niczego: biblioteki systemowe nie dają znalezisk
check data-noise 0 ""                 # wysoka entropia w danych to nie znalezisko
check rx-stage   1 "ENT-X,X-PRIV"     # ładunek zapisany, potem przełączony na wykonywalny
check rx-lowent  1 "X-PRIV"           # to samo bez wysokiej entropii
check shc        1 "SHC,X-PRIV"       # kod o niskiej entropii z bezpośrednim wywołaniem jądra
check macho      1 "ENT-X,HDR,X-PRIV" # nagłówek Mach-O w pamięci bez pliku
check jit        1 "RWX,X-PRIV"       # region kompilatora JIT: jedyna pamięć RWX na Apple Silicon
check all        1 "ENT-X,HDR,X-PRIV"
check patch      1 "IMG-MOD"          # jeden bajt kodu własnego pliku zmieniony w pamięci
check touch      0 ""                 # ta sama strona zapisana tą samą treścią: zgodna z plikiem, bez znaleziska
check stack-rx   1 "THR-PRIV,X-PRIV"  # wątek czeka w jądrze, stos wraca do kodu bez pliku
check stack-masked 1 "THR-PRIV"       # to samo, region niewykonywalny z szumem (kod ukryty na czas uśpienia)
check rx-file    1 "X-TMP"            # program uruchomiony z /private/tmp
rm -f /private/tmp/ns-rxfile-*
# zmiana kodu: dokładnie jeden bajt, pod adresem w stronie próbki
grep -q 'różni się od pliku na dysku: 1 bajtów' "$OUT/patch.json" || { fail=1; echo "patch FAIL: oczekiwano różnicy jednego bajtu"; }
# pokrycie stosów: wątek próbki policzony jako powrót poza kod z pliku, żadnego porzuconego
grep -A8 '"stacks"' "$OUT/stack-rx.json" | tr -d ' \n' | grep -q '"foreign":1,"abandoned":0' || { fail=1; echo "stack-rx FAIL: pokrycie stosów"; }

# Program podpisany lokalnie z utwardzonym środowiskiem i uprawnieniem allow-jit: każdy może taki podpis zrobić,
# więc nie jest dowodem na zasadny JIT. Waga zostaje pełna, a wynik pokazuje brak tożsamości wydawcy.
# (Ścieżkę z prawdziwą tożsamością wydawcy sprawdza test jednostkowy; lokalnie nie da się jej podrobić.)
SJ="$OUT/nanshe-sample-jit"
cp "$S" "$SJ" && codesign -f -s - --options runtime --entitlements packaging/macos/sample-jit.entitlements "$SJ" 2>/dev/null
"$SJ" jit 30 > /dev/null 2>&1 & spid=$!; sleep 0.7
"$N" scan --pid "$spid" --json "$OUT/jit-adhoc.json" > /dev/null 2> "$OUT/jit-adhoc.txt"; rc=$?
{ kill "$spid"; wait "$spid"; } 2>/dev/null
res=OK
[ "$rc" = 1 ] || { res=FAIL; echo "  kod=$rc (oczek. 1)"; }
grep -q '"allowlisted"' "$OUT/jit-adhoc.json" && { res=FAIL; echo "  obniżka wagi mimo podpisu lokalnego"; }
grep -q 'allow-jit' "$OUT/jit-adhoc.json" || { res=FAIL; echo "  uprawnienie allow-jit nie zostało pokazane"; }
grep -q 'bez tożsamości wydawcy' "$OUT/jit-adhoc.json" || { res=FAIL; echo "  brak informacji o braku tożsamości wydawcy"; }
[ $res = OK ] || fail=1
echo "region JIT z podpisem lokalnym (bez obnizki): $res"
# kontekst procesu: rodzic, wiersz poleceń, podpis kodu
res=OK
"$S" rx-stage 30 > /dev/null 2>&1 & spid=$!; sleep 0.7
"$N" scan --pid "$spid" --json "$OUT/ctx.json" > /dev/null 2>&1
{ kill "$spid"; wait "$spid"; } 2>/dev/null
for want in '"ppid"' '"cmdline": ".*nanshe-sample rx-stage 30"' '"started"' '"threads"' 'podpis kodu' 'bez utwardzonego' '"ancestors"' '"host_info"' '"os": "macOS '; do
  grep -q -- "$want" "$OUT/ctx.json" || { res=FAIL; echo "  brak w kontekście: $want"; }
done
[ $res = OK ] || fail=1
echo "kontekst procesu i podpis kodu: $res"

# ślady poza pamięcią: gniazdo nasłuchujące, połączenie, otwarty plik, plik usunięty, proces potomny, katalog roboczy, skrót pliku programu
res=OK
"$S" ctx 30 > /dev/null 2>&1 & spid=$!; sleep 0.7
"$N" scan --pid "$spid" --json "$OUT/traces.json" > /dev/null 2>&1
{ pkill -P "$spid"; kill "$spid"; wait "$spid"; } 2>/dev/null
rm -f "${TMPDIR:-/tmp}"/ns-ctx-*.txt
for want in '"state": "LISTEN"' '"state": "ESTABLISHED"' '"remote": "127.0.0.1:' "ns-ctx-$spid.txt" '"deleted": true' '"name": "sleep"' '"cwd": "/' '"sha256": "[0-9a-f]\{64\}"' '"files_total"' '"boot"'; do
  grep -q -- "$want" "$OUT/traces.json" || { res=FAIL; echo "  brak w kontekście: $want"; }
done
grep -q 'nie zbiera jeszcze' "$OUT/traces.json" && { res=FAIL; echo "  stara adnotacja o braku gniazd i plików"; }
[ $res = OK ] || fail=1
echo "gniazda, otwarte pliki i proces potomny: $res"

# proces chroniony przez system: odmowa dostępu z czytelnym komunikatem, kod 2
"$N" scan --pid 1 --json "$OUT/launchd.json" > /dev/null 2> "$OUT/launchd.txt"; rc=$?
res=OK; { [ $rc = 2 ] && grep -q "SIP" "$OUT/launchd.txt"; } || { res=FAIL; fail=1; }
echo "proces chroniony (launchd): $res kod=$rc"
# nieistniejący proces
"$N" scan --pid 99999999 > /dev/null 2> "$OUT/none.txt"; rc=$?
res=OK; [ $rc = 2 ] || { res=FAIL; fail=1; }
echo "nieistniejacy pid: $res kod=$rc"
# raport po polsku i po angielsku z wyniku macOS, z krokami sprawdzenia dla tego systemu
res=OK
"$S" macho 30 > /dev/null 2>&1 & spid=$!; sleep 0.7
"$N" scan --pid "$spid" --json "$OUT/rep.json" > /dev/null 2>&1
"$N" --lang en scan --pid "$spid" --json "$OUT/rep.en.json" > /dev/null 2>&1
{ kill "$spid"; wait "$spid"; } 2>/dev/null
"$N" report "$OUT/rep.json" --no-llm --md "$OUT/rep.md" --pdf "$OUT/rep.pdf" 2>/dev/null || res=FAIL
"$N" --lang en report "$OUT/rep.en.json" --no-llm --md "$OUT/rep.en.md" --pdf "$OUT/rep.en.pdf" 2>/dev/null || res=FAIL
for want in "vmmap $spid" 'codesign -dv' 'Mach-O' 'Jak sprawdzić ten region'; do grep -q -- "$want" "$OUT/rep.md" || { res=FAIL; echo "  brak w raporcie: $want"; }; done
for want in "vmmap $spid" 'How to verify this region' 'Executive summary'; do grep -q -- "$want" "$OUT/rep.en.md" || { res=FAIL; echo "  brak w raporcie angielskim: $want"; }; done
if grep -n -F -e ą -e ć -e ę -e ł -e ń -e ó -e ś -e ź -e ż "$OUT/rep.en.md" | head -3 | grep .; then res=FAIL; echo "  polski tekst w raporcie angielskim"; fi
[ "$(head -c 5 "$OUT/rep.pdf")" = "%PDF-" ] || res=FAIL
[ $res = OK ] || fail=1
echo "raport md+pdf (pl, en): $res"
# Biblioteka wymuszona zmienną DYLD_INSERT_LIBRARIES z katalogu tymczasowego: zmienna trafia do kontekstu procesu,
# kod biblioteki daje X-TMP, a raport nadaje najwyższy priorytet. Ścieżka w zmiennej idzie przez dowiązanie /tmp.
# Katalog powstaje przez mktemp -d, a nie pod przewidywalną nazwą: /private/tmp jest zapisywalny dla
# wszystkich, a mkdir -p nie protestuje, gdy katalog już istnieje i należy do kogoś innego, kto mógłby
# podmienić bibliotekę ładowaną potem przez proces roota. X-TMP dopasowuje prefiks /private/tmp/.
DY="$(mktemp -d /private/tmp/ns-dyld.XXXXXX)"; chmod 700 "$DY"
printf 'int ns_hook(void){return 7;}\n' > "$DY/h.c"
if cc -dynamiclib -o "$DY/libhook.dylib" "$DY/h.c" 2>/dev/null; then
  DYLD_INSERT_LIBRARIES="/tmp/$(basename "$DY")/libhook.dylib" "$S" clean 30 > /dev/null 2>&1 & spid=$!; sleep 0.7
  "$N" scan --pid "$spid" --json "$OUT/dyld.json" > /dev/null 2> "$OUT/dyld.txt"; rc=$?
  { kill "$spid"; wait "$spid"; } 2>/dev/null
  "$N" report "$OUT/dyld.json" --no-llm --md "$OUT/dyld.md" --pdf "$OUT/dyld.pdf" 2>/dev/null
  res=OK
  [ "$rc" = 1 ] || res=FAIL
  grep -q 'DYLD_INSERT_LIBRARIES' "$OUT/dyld.json" && grep -q '"tag": "X-TMP"' "$OUT/dyld.json" || res=FAIL
  grep -q "^| P1 | $spid .*DYLD" "$OUT/dyld.md" || res=FAIL
  [ $res = OK ] || fail=1
  echo "dyld-insert $res kod=$rc (oczek. 1, X-TMP, zmienna w kontekście, P1 w raporcie)"
else
  echo "dyld-insert POMINIĘTY: brak kompilatora cc"
fi
rm -rf "$DY"
# skan wszystkich procesów: kończy się, a procesy niedostępne są policzone, nie pominięte
"$N" scan --all --no-hashes --json "$OUT/all.json" > /dev/null 2> "$OUT/all.txt"; rc=$?
res=OK; { [ $rc = 0 ] || [ $rc = 1 ] || [ $rc = 3 ]; } && grep -q '"processes"' "$OUT/all.json" || { res=FAIL; fail=1; }
echo "skan wszystkich procesow: $res kod=$rc"
exit $fail
