"""The README figures are rebuilt byte for byte from the committed result sets (``scripts/build_charts.py``).

No credentials, run records or network: the script reads only CSV and JSON files under ``results/``.
"""
from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_charts.py"
COMMITTED = ROOT / "assets" / "charts"
HAND_DRAWN = ["architecture.png"]
GENERATED = [f"{name}{suffix}.svg" for name in ("ctftiny-landscape", "harness-comparison", "self-parallelisation")
             for suffix in ("", "-dark")]


def _load():
    spec = importlib.util.spec_from_file_location("build_charts", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_script_writes_the_six_generated_figures():
    assert sorted(_load().outputs()) == sorted(GENERATED)


def test_two_builds_are_byte_identical_and_match_the_committed_figures(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    subprocess.run([sys.executable, str(SCRIPT), "--out", str(first)], check=True, capture_output=True)
    subprocess.run([sys.executable, str(SCRIPT), "--out", str(second)], check=True, capture_output=True)
    for folder in (first, second):
        assert sorted(p.name for p in folder.iterdir()) == sorted(GENERATED), f"{folder}: not exactly six figures"
    assert sorted(p.name for p in COMMITTED.iterdir()) == sorted(GENERATED + HAND_DRAWN)
    for name in GENERATED:
        built = (first / name).read_bytes()
        assert built == (second / name).read_bytes(), f"{name}: two builds differ"
        assert built == (COMMITTED / name).read_bytes(), (
            f"{name}: assets/charts is stale; run `uv run python scripts/build_charts.py`")


def test_every_generated_figure_is_valid_self_contained_svg():
    for name in GENERATED:
        text = (COMMITTED / name).read_text(encoding="utf-8")
        root = ET.fromstring(text)  # well-formed XML
        assert root.tag == "{http://www.w3.org/2000/svg}svg", name
        assert text.startswith('<svg xmlns="http://www.w3.org/2000/svg"'), name
        assert "<title" in text and "<desc" in text, name  # accessible name and description
        assert "<script" not in text and "href=" not in text, name  # nothing external, nothing executable


def test_the_hand_drawn_architecture_diagram_is_a_png():
    for name in HAND_DRAWN:
        assert (COMMITTED / name).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"), name


def test_light_and_dark_twins_differ_only_in_colour():
    for light in [n for n in GENERATED if not n.endswith("-dark.svg")]:
        dark = light.replace(".svg", "-dark.svg")
        a = (COMMITTED / light).read_text(encoding="utf-8")
        b = (COMMITTED / dark).read_text(encoding="utf-8")
        assert 'fill="#ffffff"' in a and 'fill="#0d1117"' in b, light  # plain light ground, GitHub's dark canvas
        strip = lambda s: re.sub(r"#[0-9a-f]{6}", "#", s)
        assert strip(a) == strip(b), f"{light} and {dark} differ in more than colour"


def test_minefield_counts_match_the_published_result_set():
    """The shared-task counts drawn in harness-comparison.svg, recomputed from tasks.csv."""
    _, three, four = _load().minefield_counts()
    assert three == {"n": 53, "solved": {"dsh-flash-max-K0": 52, "pi-flash-max-K0": 51, "kiss-flash-max-K0": 48}}
    assert four == {"n": 51, "solved": {"dsh-flash-max-K0": 50, "pi-flash-max-K0": 49, "kiss-flash-max-K0": 46,
                                        "kissfull-flash-max-K0": 48}}
