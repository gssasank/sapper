"""A test-only HTB mapping with an ``incorrect_when`` rule (Plan 013 A4): the shipped mapping has none, because no reply
to a wrong flag has been recorded, so every wrong flag stays unknown. Tests about the wrong-flag cap need ``incorrect``
verdicts: they give the fake HTB this mapping (its ``mapping`` key). It is the shipped file with the commented candidate
rule switched on, written next to the fake's state file."""

import json
from pathlib import Path

from sapper.htb import mapping

NAME = "mapping-with-incorrect.toml"


def write(folder: Path) -> Path:
    text = mapping.MAPPING_FILE.read_text()
    for line in ("incorrect_when = '^\\s*Incorrect flag!\\s*$'", 'incorrect_examples = ["Incorrect flag!"]'):
        assert f"# {line}" in text, line
        text = text.replace(f"# {line}", line)
    for example in ('unknown_examples = ["Incorrect flag!", ', """'{"message": "Incorrect flag!", "points": 0}', """):
        assert text.count(example) == 1, example
        text = text.replace(example, "unknown_examples = [" if example.startswith("unknown") else "")
    path = Path(folder) / NAME
    path.write_text(text)
    assert not mapping.load(path).disabled
    return path


def use(fake_path: Path) -> None:
    """Point the fake HTB at the test mapping (written beside its state file)."""
    fake_path = Path(fake_path)
    write(fake_path.parent)
    state = json.loads(fake_path.read_text())
    state["mapping"] = NAME
    fake_path.write_text(json.dumps(state))
