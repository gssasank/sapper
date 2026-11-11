#!/usr/bin/env bash
# Plumbing smoke checks on modern locally built binaries (see build.sh): every K1/K2 wrapper on each.
# Prints one line per check (PASS/FAIL, seconds) and exits non-zero if any check fails. No agent involved.
set -uo pipefail
ROOT=${1:-$HOME/.local/share/sapper-tools}
S=$ROOT/smoke
K=$(cd "$(dirname "$0")/.." && pwd)
export SAPPER_TOOL_CACHE=${SAPPER_TOOL_CACHE:-$(mktemp -d)}
fails=0
check() {  # name, expected text, command...
  local name=$1 want=$2; shift 2
  local start out code
  start=$(date +%s.%N)
  out=$("$@" 2>&1); code=$?
  local took; took=$(printf '%.1f' "$(echo "$(date +%s.%N) - $start" | bc)")
  if [ $code -eq 0 ] && grep -qF -- "$want" <<<"$out"; then
    echo "PASS ${took}s  $name"
  else
    echo "FAIL ${took}s  $name (exit $code; wanted '$want')"; fails=$((fails + 1))
    tail -5 <<<"$out" | sed 's/^/      /'
  fi
}
for b in heap-glibc checker-static-stripped checker-rust checker-go; do
  check "re-overview $b" "## top" "$K/K1/bin/re-overview" "$S/$b"
done
check "re-decomp heap-glibc main" "malloc" "$K/K1/bin/re-decomp" "$S/heap-glibc" main
check "re-decomp checker-go main.main" "main.main" "$K/K1/bin/re-decomp" "$S/checker-go" main.main
check "re-decomp checker-rust checker::main" "checker::main" "$K/K1/bin/re-decomp" "$S/checker-rust" checker::main
check "re-decomp checker-static-stripped --list FUN_" "functions matching" "$K/K1/bin/re-decomp" "$S/checker-static-stripped" --list FUN_
for b in checker-static-stripped checker-rust checker-go; do
  check "dbg $b (run to exit)" "program exited with code 0" "$K/K2/bin/dbg" "$S/$b" --stdin 'abc\n'
done
check "dbg heap-glibc bins at the last malloc" "tcachebins" "$K/K2/bin/dbg" "$S/heap-glibc" --stdin 'x\n' -b fgets -c bins
check "dbg checker-go break main.main" "stop 1 at main.main" "$K/K2/bin/dbg" "$S/checker-go" --stdin 'abc\n' -b main.main -c 'info registers rip'
echo "failures: $fails"
exit $((fails > 0))
