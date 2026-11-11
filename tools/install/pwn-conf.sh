#!/usr/bin/env bash
# Point pwntools' libcdb at the local libc database (every arm, K0 included), keep its update
# check off, and switch gdb's debuginfod off. pwntools reads ~/.config/pwn.conf (XDG); the agents run as this user with this home.
# Online libcdb providers (libc.rip, gitlab) only run when the local lookup misses; the kit
# environment points their URLs at a closed local port (see tools/common/env.sh).
set -euo pipefail
ROOT=${1:-$HOME/.local/share/sapper-tools}
mkdir -p "$HOME/.config"
cat >"$HOME/.config/pwn.conf" <<CONF
[context]
local_libcdb = "$ROOT/libc-database"

[update]
interval = never
CONF
# gdb (and pwndbg) never fetch debug info or sources over debuginfod, whatever DEBUGINFOD_URLS says: a shell
# that sets it would otherwise make gdb contact debuginfod.debian.net from inside an attempt (seen 2026-11-11).
mkdir -p "$HOME/.config/gdb"
printf '# Sapper tool study: no debuginfod downloads (every arm; Plan 006).\nset debuginfod enabled off\n' \
  >"$HOME/.config/gdb/gdbinit"
ctf-python -c "from pwn import context; print('local_libcdb =', context.local_libcdb)"
gdb -batch -ex 'show debuginfod enabled' | tail -1
