#!/usr/bin/env bash
# Build the smoke binaries for the plumbing checks: current glibc heap (system gcc), stripped static C,
# Rust and Go (official Docker images, pinned by tag). Output: $ROOT/smoke/ (default ~/.local/share/sapper-tools).
set -euo pipefail
ROOT=${1:-$HOME/.local/share/sapper-tools}
SRC=$(cd "$(dirname "$0")/src" && pwd)
OUT=$ROOT/smoke
mkdir -p "$OUT"
gcc -O1 -o "$OUT/heap-glibc" "$SRC/heap.c"
gcc -O2 -static -s -o "$OUT/checker-static-stripped" "$SRC/checker.c"
docker run --rm --network none -u "$(id -u):$(id -g)" -v "$SRC:/src:ro" -v "$OUT:/out" rust:1.91-slim \
  rustc -O -o /out/checker-rust /src/checker.rs
docker run --rm --network none -u "$(id -u):$(id -g)" -e GOCACHE=/tmp/gocache -v "$SRC:/src:ro" -v "$OUT:/out" \
  golang:1.25 go build -o /out/checker-go /src/checker.go
file "$OUT"/* | sed "s|$OUT/||"
