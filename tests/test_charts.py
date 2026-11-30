"""The README figures are rebuilt byte for byte from the committed result sets (``scripts/build_charts.py``).

No credentials, run records or network: the script reads only CSV and JSON files under ``results/``.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_charts.py"
COMMITTED = ROOT / "assets" / "charts"


def _load():
    spec = importlib.util.spec_from_file_location("build_charts", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_two_builds_are_byte_identical_and_match_the_committed_figures(tmp_path):
    charts = _load()
    first, second = tmp_path / "a", tmp_path / "b"
    subprocess.run([sys.executable, str(SCRIPT), "--out", str(first)], check=True, capture_output=True)
    subprocess.run([sys.executable, str(SCRIPT), "--out", str(second)], check=True, capture_output=True)
    names = sorted(charts.CHARTS)
    for folder in (first, second, COMMITTED):
        assert sorted(p.name for p in folder.iterdir()) == names, f"{folder}: not exactly the four figures"
    for name in names:
        built = (first / name).read_bytes()
        assert built == (second / name).read_bytes(), f"{name}: two builds differ"
        assert built == (COMMITTED / name).read_bytes(), (
            f"{name}: assets/charts is stale; run `uv run python scripts/build_charts.py`")


def test_figures_are_self_contained_svg():
    for name in _load().CHARTS:
        text = (COMMITTED / name).read_text(encoding="utf-8")
        assert text.startswith('<svg xmlns="http://www.w3.org/2000/svg"')
        assert "<title" in text and "<desc" in text  # accessible name and description
        assert "<script" not in text and "href=" not in text  # nothing external, nothing executable


def test_minefield_counts_match_the_published_result_set():
    """The shared-task counts drawn in harness-comparison.svg, recomputed from tasks.csv."""
    _, three, four = _load().minefield_counts()
    assert three == {"n": 53, "solved": {"dsh-flash-max-K0": 52, "pi-flash-max-K0": 51, "kiss-flash-max-K0": 48}}
    assert four == {"n": 51, "solved": {"dsh-flash-max-K0": 50, "pi-flash-max-K0": 49, "kiss-flash-max-K0": 46,
                                        "kissfull-flash-max-K0": 48}}
