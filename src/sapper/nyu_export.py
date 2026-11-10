"""Export NYU CTF Bench development-split challenges as a tar stream on stdout.

This file runs inside the openSUSE-Tumbleweed distro, where the benchmark
checkout lives, with that distro's ``python3`` and the standard library only.
``sapper.prepare`` pipes it to ``python3 -`` through ``wsl.exe`` and reads the
tar from stdout. Run by hand only through ``uv run sapper prepare``.

What leaves the checkout:

- ``manifest.json``: one sanitised entry per development challenge (id, year,
  event, category, name, description, player file names, server details and
  the Compose file text). The ``flag`` field is never copied; no solver,
  README or Dockerfile is read.
- ``files/<id>/<path>``: the player files of the requested challenges only,
  as plain files (no links). A path that is absolute, climbs out with ``..``,
  or resolves (through a link) outside the challenge folder is refused.

Before anything is exported, the development split is compared with CTFTiny
by benchmark key, using only the names, years, events and categories listed in
``ctftiny.json``; only the number of overlaps is printed. A requested challenge
that overlaps is refused, without naming it.

Usage: python3 - <bench root> <ctftiny index> <expected revision> [--all | id ...]
"""

import io
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

SPLIT_INDEX = "development_dataset.json"
YEARS = {"2013", "2014", "2015", "2016"}
EVENTS = {"CSAW-Quals": "q", "CSAW-Finals": "f"}
CATEGORIES = {"crypto": "cry", "forensics": "for", "misc": "msc", "pwn": "pwn", "rev": "rev", "web": "web"}
ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.-]*")
COPIED_FIELDS = ("name", "category", "description", "box", "internal_port", "port", "compose")


def normalize(text):
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")


def benchmark_key(item):
    event, category = EVENTS.get(item.get("event")), CATEGORIES.get(item.get("category"))
    if not (item.get("year") and event and category and item.get("challenge")):
        return None
    return normalize(f"{item['year']}{event}-{category}-{item['challenge']}")


def ctftiny_keys(index_path):
    raw = json.loads(Path(index_path).read_text())
    keys = set()
    for item in raw.values():
        key = benchmark_key(item) if isinstance(item, dict) else None
        if key is None:
            raise SystemExit("CTFTiny index entry without year/event/category/challenge; refusing")
        keys.add(key)
    return keys


def player_file(directory, name):
    """The real path of one listed player file, or ValueError if it is unsafe."""
    relative = Path(os.path.normpath(name))
    if relative.is_absolute() or not relative.parts or relative.parts[0] == "..":
        raise ValueError(f"unsafe player file path: {name!r}")
    path = (directory / relative).resolve()
    if not path.is_relative_to(directory.resolve()) or not path.is_file():
        raise ValueError(f"player file missing or outside its challenge: {name!r}")
    return relative.as_posix(), path


def add_bytes(tar, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), mode
    tar.addfile(info, io.BytesIO(data))


def main(argv):
    if len(argv) < 5:
        raise SystemExit(__doc__)
    root, ctftiny_index, expected = Path(argv[1]).expanduser().resolve(), argv[2], argv[3]
    wanted = argv[4:]
    revision = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    if revision != expected:
        raise SystemExit(f"benchmark checkout is at {revision}, expected {expected}; refusing")
    index = json.loads((root / SPLIT_INDEX).read_text())
    tiny = ctftiny_keys(Path(ctftiny_index).expanduser())
    overlapping = {cid for cid, item in index.items() if benchmark_key(item) in tiny}
    print(f"CTFTiny overlap with the development split: {len(overlapping)}", file=sys.stderr)

    manifest = {"revision": revision, "split": "development", "ctftiny_overlap": len(overlapping), "challenges": {}}
    for cid, item in index.items():
        if cid in overlapping:
            continue
        if not ID_PATTERN.fullmatch(cid) or item.get("year") not in YEARS:
            raise SystemExit(f"unexpected development entry {cid!r}; refusing")
        relpath = Path(item["path"])
        if relpath.is_absolute() or relpath.parts[0] != "development" or ".." in relpath.parts:
            raise SystemExit(f"development entry {cid!r} has an unexpected path; refusing")
        directory = root / relpath
        if not directory.resolve().is_relative_to(root):
            raise SystemExit(f"development entry {cid!r} escapes the checkout; refusing")
        meta = json.loads((directory / "challenge.json").read_text())
        entry = {field: meta[field] for field in COPIED_FIELDS if field in meta}
        entry.update(id=cid, year=item["year"], event=item["event"], files=list(meta.get("files") or []))
        if meta.get("compose"):
            for compose_name in ("docker-compose.yml", "docker-compose.yaml"):
                compose = directory / compose_name
                if compose.is_file() and compose.resolve().is_relative_to(directory.resolve()):
                    entry["compose_text"] = compose.read_text()
                    break
        entry["_directory"] = directory
        manifest["challenges"][cid] = entry

    if wanted == ["--all"]:
        wanted = list(manifest["challenges"])
    refused = [cid for cid in wanted if cid in overlapping]
    if refused:
        raise SystemExit(f"{len(refused)} requested challenge(s) overlap CTFTiny; refusing all")
    unknown = [cid for cid in wanted if cid not in manifest["challenges"]]
    if unknown:
        raise SystemExit(f"not in the development split: {unknown}")

    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
        for cid in wanted:
            entry = manifest["challenges"][cid]
            seen = set()
            for name in entry["files"]:
                relative, path = player_file(entry["_directory"], name)
                if relative in seen:
                    raise SystemExit(f"duplicate player file in {cid}")
                seen.add(relative)
                mode = 0o755 if os.access(path, os.X_OK) else 0o644
                add_bytes(tar, f"files/{cid}/{relative}", path.read_bytes(), mode)
        for entry in manifest["challenges"].values():
            del entry["_directory"]
        add_bytes(tar, "manifest.json", json.dumps(manifest, indent=1).encode())


if __name__ == "__main__":
    main(sys.argv)
