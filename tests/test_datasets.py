"""The minefield dataset files (Plan 016): checked offline against tools/pool.toml and their schema, no /srv."""

import re
import tomllib

import pytest

from sapper import datasets, pool

FILES = {"minefield-lvl1": 105, "minefield-lvl2": 18}


def load(name):
    return (datasets.OUT_DIR / f"{name}.toml").read_text()


@pytest.mark.parametrize("name", FILES)
def test_file_passes_its_schema(name):
    doc = tomllib.loads(load(name))
    assert doc["name"] == name and len(doc["task"]) == FILES[name]
    assert datasets.validate(doc) == []


@pytest.mark.parametrize("name", FILES)
def test_no_inline_table_brace_or_long_hex_outside_the_two_fields(name):
    for number, line in enumerate(load(name).splitlines(), 1):  # failures name the line, never print it
        ok = "{" not in line and "}" not in line and (
            not re.search(r"[0-9a-fA-F]{32,}", line)
            or re.fullmatch(r'(id_sha256|source\.commit) = "[0-9a-f]{40,64}"', line))
        assert ok, f"{name}.toml line {number}"


def test_ids_match_the_pool_and_the_list_counts():
    rows = {t["id"]: t for t in pool.load_pool()}
    seen, counts = set(), {}
    for name in FILES:
        for task in tomllib.loads(load(name))["task"]:
            assert task["id"] not in seen
            seen.add(task["id"])
            row = rows[task["id"]]
            assert row["split"] == task["split"] and row["role"] == datasets.LISTS[task["list"]], task["id"]
            assert task["category"] == datasets.category_of(task["id"])
            counts[task["list"]] = counts.get(task["list"], 0) + 1
    assert counts == datasets.COUNTS


def test_validate_catches_a_leak_and_an_extra_key():
    doc = tomllib.loads(load("minefield-lvl2"))
    doc["task"][0]["notes"] = ["flag{x}"]
    doc["task"][1]["description"] = "text"
    doc["task"][2]["notes"] = ["a" * 32]
    doc["calibration"]["evaluations"] = [{"description": "text"}]
    problems = datasets.validate(doc)
    assert any(p.startswith("calibration: not the pinned") for p in problems)
    assert any("unexpected key 'description'" in p for p in problems)
    assert [p.split(":")[0] for p in problems if "long hex" in p] == ["file.task[0].notes[0]", "file.task[2].notes[0]"]
