#!/bin/sh
# Instalator Nanshe dla macOS. Uruchamiać z rozpakowanego katalogu paczki:
#   ./install.sh [katalog docelowy]        (domyślnie ~/.local/nanshe)
# Sprawdza skróty plików paczki, kopiuje program i bazę wiedzy, zdejmuje z programu znacznik pobrania
# z sieci i podpisuje go lokalnie (adhoc) z uprawnieniem debugera, bez którego macOS nie daje dostępu
# do pamięci innych procesów. Niczego nie zmienia poza katalogiem docelowym.
set -eu
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="${1:-$HOME/.local/nanshe}"
cd "$SRC"
[ -f SHA256SUMS ] || { echo "BŁĄD: brak pliku SHA256SUMS; paczka jest niepełna"; exit 1; }
shasum -a 256 -c SHA256SUMS > /dev/null 2>&1 || { echo "BŁĄD: skróty plików paczki się nie zgadzają; nie instaluję"; exit 1; }
# lista skrótów musi obejmować każdy plik paczki: plik spoza listy nie jest kopiowany
EXTRA=$(find . -type f ! -name SHA256SUMS | sed 's#^\./##' | while IFS= read -r f; do cut -c67- SHA256SUMS | grep -qxF -- "$f" || echo "$f"; done)
[ -z "$EXTRA" ] || { echo "BŁĄD: pliki spoza listy skrótów: $EXTRA"; exit 1; }
mkdir -p "$DEST"
cp nanshe debugger.entitlements LICENSE NOTICE LICENSE-DejaVu.txt "$DEST/"
rm -rf "$DEST/kb"; cp -R kb "$DEST/kb"
xattr -d com.apple.quarantine "$DEST/nanshe" 2>/dev/null || true
codesign -f -s - --entitlements "$DEST/debugger.entitlements" "$DEST/nanshe" 2>/dev/null || { echo "BŁĄD: podpis lokalny nie powiódł się"; exit 1; }
"$DEST/nanshe" --version > /dev/null || { echo "BŁĄD: zainstalowany program się nie uruchamia"; exit 1; }
echo "zainstalowano: $DEST/nanshe ($("$DEST/nanshe" --version))"
echo "odinstalowanie: usuń katalog $DEST"
