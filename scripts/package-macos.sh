#!/bin/sh
# Buduje paczkę Nanshe dla macOS (Apple Silicon): katalog i plik tar.gz z programem podpisanym lokalnie
# (adhoc) z uprawnieniem debugera, bazą wiedzy, instalatorem i listą skrótów SHA-256.
# Paczka nie jest podpisana tożsamością wydawcy ani notaryzowana: instalator podpisuje program ponownie
# na docelowym komputerze i zdejmuje znacznik pobrania z sieci.
# Użycie (z katalogu repo, na macOS): scripts/package-macos.sh [katalog wyjściowy]
set -eu
cd "$(dirname "$0")/.."
OUT="${1:-dist}"
cargo build -q --release -p nanshe-cli --features llm
BIN="${CARGO_TARGET_DIR:-target}/release/nanshe"
[ -x "$BIN" ] || { echo "BŁĄD: brak $BIN"; exit 1; }
VER=$("$BIN" --version | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
ARCH=$(uname -m)
NAME="nanshe-$VER-macos-$ARCH"
STAGE="$OUT/$NAME"
rm -rf "$STAGE"; mkdir -p "$STAGE"
cp "$BIN" "$STAGE/nanshe"
codesign -f -s - --entitlements packaging/macos/debugger.entitlements "$STAGE/nanshe" 2>/dev/null || { echo "BŁĄD: podpis nie powiódł się"; exit 1; }
cp -R kb "$STAGE/kb"
cp packaging/macos/debugger.entitlements packaging/macos/install.sh "$STAGE/"
# licencja programu (Apache-2.0) i plik NOTICE idą z każdą kopią; brak pliku przerywa budowanie paczki
cp README.md LICENSE NOTICE "$STAGE/"
# czcionka DejaVu jest wbudowana w program (raport PDF): jej licencja idzie z paczką
cp crates/nanshe-report/fonts/LICENSE-DejaVu.txt "$STAGE/"
# lista skrótów wszystkich plików paczki (ścieżki względne); instalator sprawdza ją przed kopiowaniem
( cd "$STAGE" && find . -type f ! -name SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done > SHA256SUMS )
TAR="$OUT/$NAME.tar.gz"
rm -f "$TAR"
tar -czf "$TAR" -C "$OUT" "$NAME"
echo "paczka: $TAR"
echo "sha256: $(shasum -a 256 "$TAR" | cut -d' ' -f1)"
