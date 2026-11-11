#!/usr/bin/env bash
# The Python environment behind re-overview and re-decomp: PyGhidra and JPype from the wheels
# that ship inside Ghidra itself, installed offline (no index), on a uv-managed Python 3.13.
# Usage: tools/install/pyghidra.sh [ROOT]   (default ~/.local/share/sapper-tools)
set -euo pipefail
ROOT=${1:-$HOME/.local/share/sapper-tools}
GHIDRA=${GHIDRA_INSTALL_DIR:-/usr/share/ghidra}
DIST=$GHIDRA/Ghidra/Features/PyGhidra/pypkg/dist
uv venv -q --python 3.13 --allow-existing "$ROOT/pyghidra"
uv pip install -q --python "$ROOT/pyghidra/bin/python" --offline --no-index --find-links "$DIST" pyghidra==3.1.0
"$ROOT/pyghidra/bin/python" -c "import pyghidra, jpype; print('pyghidra', pyghidra.__version__, 'jpype', jpype.__version__)"
