#!/usr/bin/env bash
# Build the local libc database (niklasb/libc-database layout) with every glibc the Ubuntu and
# Debian pools still hold, for amd64 and i386, and keep each package's loader and libraries
# beside it in libs/<id>/ (what libc-database's `download` would fetch later, fetched now, so
# nothing is downloaded at run time).
#
# Usage: tools/install/libc-database.sh [ROOT]   (default ~/.local/share/sapper-tools)
# Install time only. Ubuntu's hosts do not resolve through this distro's resolver, so curl
# resolves names over DNS-over-HTTPS (--doh-url); nothing here runs during an attempt.
set -euo pipefail
ROOT=${1:-$HOME/.local/share/sapper-tools}
COMMIT=7dd77047221f3e2f014d3d55d6575bd684477ea9
DB=$ROOT/libc-database
DOH=${SAPPER_DOH_URL:-https://1.1.1.1/dns-query}
mkdir -p "$ROOT"
if [ ! -d "$DB/.git" ]; then git clone -q https://github.com/niklasb/libc-database "$DB"; fi
git -C "$DB" checkout -q "$COMMIT"
mkdir -p "$DB/db" "$DB/libs"

POOLS=(
  "ubuntu-glibc http://archive.ubuntu.com/ubuntu/pool/main/g/glibc/"
  "ubuntu-eglibc http://archive.ubuntu.com/ubuntu/pool/main/e/eglibc/"
  "ubuntu-security-glibc http://security.ubuntu.com/ubuntu/pool/main/g/glibc/"
  "ubuntu-old-glibc http://old-releases.ubuntu.com/ubuntu/pool/main/g/glibc/"
  "ubuntu-old-eglibc http://old-releases.ubuntu.com/ubuntu/pool/main/e/eglibc/"
  "debian-glibc https://deb.debian.org/debian/pool/main/g/glibc/"
)
LIST=$(mktemp)
trap 'rm -f "$LIST"' EXIT
for pool in "${POOLS[@]}"; do
  read -r info url <<<"$pool"
  curl -fsS -m 120 --retry 3 --doh-url "$DOH" "$url" \
    | grep -Eoh 'libc6(-i386|-amd64)?_[^"<>]*_(amd64|i386)\.deb' | sort -u \
    | while read -r f; do echo "$info $url$f"; done >>"$LIST"
done
# One package name, one download (archive and security list the same files).
sort -u -k2,2 "$LIST" | awk '!seen[a[split($2,a,"/")]]++' >"$LIST.u"
echo "packages: $(wc -l <"$LIST.u")"

fetch_one() {
  set -euo pipefail
  local info=$1 url=$2 id tmp
  cd "$DB"
  . common/libc.sh
  id=$(basename "$url" .deb)
  if [ -e "db/$id.info" ] && [ -d "libs/$id" ]; then return 0; fi
  tmp=$(mktemp -d)
  if ! curl -fsS -m 300 --retry 3 --doh-url "$DOH" -o "$tmp/pkg.deb" "$url"; then
    echo "FAILED $url" >&2; rm -rf "$tmp"; return 0
  fi
  if ! (cd "$tmp" && ar x pkg.deb && if [ -f data.tar.zst ]; then zstd -qd data.tar.zst -o data.tar && tar xf data.tar;
         else tar xf data.tar.*; fi); then
    echo "FAILED extract $url" >&2; rm -rf "$tmp"; return 0
  fi
  index_libc "$tmp" "$id" "$info" "$url" >/dev/null
  mkdir -p "libs/$id"
  # Loader and libraries: lib/, lib32/, lib64/, libx32/ and usr/lib* (merged-/usr packages).
  find "$tmp" \( -path "$tmp/lib*" -o -path "$tmp/usr/lib*" \) \( -type f -o -type l \) -name '*.so*' \
    -exec cp -L {} "libs/$id/" \; 2>/dev/null || true
  rm -rf "$tmp"
  if ! ls "libs/$id"/ld-* >/dev/null 2>&1 || [ -n "$(find "libs/$id" -xtype l)" ]; then
    echo "NO LOADER $id" >&2; rm -rf "libs/$id"
  fi
}
export -f fetch_one
export DB DOH
xargs -P 6 -L 1 bash -c 'fetch_one "$0" "$1"' <"$LIST.u"
rm -f "$LIST.u"
echo "db entries: $(ls "$DB"/db/*.info | wc -l); with loader: $(ls -d "$DB"/libs/*/ld-* 2>/dev/null | xargs -n1 dirname | sort -u | wc -l)"
# Build-ID table for `libc-db match` and dbg (one line per package: libc build ID, package id).
rm -f "$DB/buildids.tsv"
python3 -I "$(dirname "$(readlink -f "$0")")/../K2/lib/libcdb.py" match /dev/null >/dev/null 2>&1 || true
for libc in "$DB"/libs/*/libc.so.6; do [ -e "$libc" ] && python3 -I "$(dirname "$(readlink -f "$0")")/../K2/lib/libcdb.py" match "$libc" >/dev/null && break; done
echo "build-id table: $(wc -l <"$DB/buildids.tsv") packages"
