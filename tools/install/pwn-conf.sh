#!/usr/bin/env bash
# Point pwntools' libcdb at the local libc database (every arm, K0 included) and keep its update
# check off. pwntools reads ~/.config/pwn.conf (XDG); the agents run as this user with this home.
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
ctf-python -c "from pwn import context; print('local_libcdb =', context.local_libcdb)"
