#!/usr/bin/env bash
# The K2 side-arm debugger MCP server: pwndbg-mcp at a pinned commit, with the MCP SDK held
# below 2.x (the server uses mcp.server.fastmcp, which 2.x renamed). stdio only, no port.
# Usage: tools/install/mcp-servers.sh [ROOT]   (default ~/.local/share/sapper-tools)
set -euo pipefail
ROOT=${1:-$HOME/.local/share/sapper-tools}
export UV_TOOL_DIR=$ROOT/uv-tools UV_TOOL_BIN_DIR=$ROOT/bin
uv tool install -q --force --with 'mcp==1.30.0' \
  "git+https://github.com/luantq0/pwndbg-mcp@a45c097364a7c1e51adce0a08133a05b08dd4e9b"
"$ROOT/uv-tools/pwndbg-mcp/bin/python" -c "import importlib.metadata as m; print('pwndbg-mcp', m.version('pwndbg-mcp'), 'mcp', m.version('mcp'))"
