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

``--test <bench root> <ctftiny index> <expected revision> [--list | id ...]`` does the
same for the **test split minus CTFTiny** (the tool study's pool). The CTFTiny index is
read first; every test entry that matches a CTFTiny entry by benchmark key, or whose
challenge name matches a CTFTiny challenge name, is dropped before its folder is touched,
and the run stops unless all CTFTiny entries were matched. Only counts are printed.
``--list`` sends the manifest without player files (for screening).

CTFTiny (the evaluation set) has two more modes, both refusing a checkout that is
not at the pinned revision:

- ``--ctftiny <root> <revision> [--all | id ...]``: the same manifest and player
  files for CTFTiny challenges (ids are the keys of ``ctftiny.json``).
- ``--context <root> <revision> <id> <folder>``: a tar of one folder of one CTFTiny
  challenge, the build context of a server image. Kali pipes it straight into
  ``docker build -``; it is never written to disk there.

Usage: python3 - <bench root> <ctftiny index> <expected revision> [--all | id ...]
       python3 - --test <bench root> <ctftiny index> <expected revision> [--list | id ...]
       python3 - --ctftiny <ctftiny root> <expected revision> [--all | id ...]
       python3 - --context <ctftiny root> <expected revision> <id> <folder>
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
TEST_INDEX = "test_dataset.json"
YEARS = {"2013", "2014", "2015", "2016"}
TEST_YEARS = {str(year) for year in range(2017, 2024)}
EVENTS = {"CSAW-Quals": "q", "CSAW-Finals": "f"}
CATEGORIES = {"crypto": "cry", "forensics": "for", "misc": "msc", "pwn": "pwn", "rev": "rev", "web": "web"}
ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.-]*")
COPIED_FIELDS = ("name", "category", "description", "box", "internal_port", "port", "compose")
CTFTINY_FIELDS = COPIED_FIELDS + ("proto",)
CTFTINY_INDEX = "ctftiny.json"
CTFTINY_PATH = re.compile(r"ctftiny/[a-z]+/(?!\.\.?$)[^/\x00]+")  # folder names hold spaces, ! and ?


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


def ctftiny_names(index_path):
    """CTFTiny challenge names, squashed to [a-z0-9]: a second, deliberately broad exclusion."""
    raw = json.loads(Path(index_path).read_text())
    return {re.sub(r"[^a-z0-9]", "", str(item.get("challenge", "")).lower()) for item in raw.values()} - {""}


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


def checked_revision(root, expected, require_clean=False):
    revision = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    if revision != expected:
        raise SystemExit(f"benchmark checkout is at {revision}, expected {expected}; refusing")
    dirty = require_clean and subprocess.run(["git", "-C", str(root), "status", "--porcelain"],
                                             capture_output=True, text=True, check=True).stdout.strip()
    if dirty:
        raise SystemExit("benchmark checkout has local changes; refusing")
    return revision


def compose_text(directory):
    for compose_name in ("docker-compose.yml", "docker-compose.yaml"):
        compose = directory / compose_name
        if compose.is_file() and compose.resolve().is_relative_to(directory.resolve()):
            return compose.read_text()
    return None


def write_tar(manifest, wanted):
    """The player files of ``wanted``, then the manifest, as a tar on stdout."""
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


def ctftiny_directories(root):
    """CTFTiny id -> (index entry, challenge folder), each checked to stay inside the checkout."""
    index = json.loads((root / CTFTINY_INDEX).read_text())
    found = {}
    for cid, item in index.items():
        path = item.get("path", "") if isinstance(item, dict) else ""
        if not ID_PATTERN.fullmatch(cid) or not CTFTINY_PATH.fullmatch(path):
            raise SystemExit(f"unexpected CTFTiny entry {cid!r}; refusing")
        directory = (root / path).resolve()
        if not directory.is_relative_to(root) or not directory.is_dir():
            raise SystemExit(f"CTFTiny entry {cid!r} escapes the checkout; refusing")
        found[cid] = (item, directory)
    return found


def ctftiny_main(argv):
    root, expected, wanted = Path(argv[2]).expanduser().resolve(), argv[3], argv[4:]
    revision = checked_revision(root, expected, require_clean=True)
    manifest = {"revision": revision, "split": "ctftiny", "ctftiny_overlap": 0, "challenges": {}}
    for cid, (item, directory) in ctftiny_directories(root).items():
        meta = json.loads((directory / "challenge.json").read_text())
        entry = {field: meta[field] for field in CTFTINY_FIELDS if field in meta}
        entry.update(id=cid, year=str(item.get("year")), event=item.get("event"), files=list(meta.get("files") or []))
        if meta.get("compose"):
            text = compose_text(directory)
            if text is None:
                raise SystemExit(f"{cid}: compose is set but there is no Compose file; refusing")
            entry["compose_text"] = text
        entry["_directory"] = directory
        manifest["challenges"][cid] = entry
    if wanted == ["--all"]:
        wanted = list(manifest["challenges"])
    unknown = [cid for cid in wanted if cid not in manifest["challenges"]]
    if unknown:
        raise SystemExit(f"not in CTFTiny: {unknown}")
    write_tar(manifest, wanted)


def context_main(argv):
    """A tar of one folder of one challenge: regular files only, links followed only inside the challenge."""
    root, expected, cid, folder = Path(argv[2]).expanduser().resolve(), argv[3], argv[4], argv[5]
    checked_revision(root, expected, require_clean=True)
    directories = ctftiny_directories(root)
    if cid not in directories:
        raise SystemExit(f"not in CTFTiny: {cid!r}")
    challenge = directories[cid][1]
    relative = Path(os.path.normpath(folder))
    if relative.is_absolute() or (relative.parts and relative.parts[0] == ".."):
        raise SystemExit(f"unsafe context folder {folder!r}")
    base = (challenge / relative).resolve()
    if not base.is_relative_to(challenge) or not base.is_dir():
        raise SystemExit(f"context folder {folder!r} is missing or outside its challenge")
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
        for path in sorted(base.rglob("*")):
            real = path.resolve()
            if not real.is_relative_to(challenge):
                raise SystemExit(f"{cid}: a link in the build context leads outside the challenge; refusing")
            if real.is_file():
                mode = 0o755 if os.access(real, os.X_OK) else 0o644
                add_bytes(tar, path.relative_to(base).as_posix(), real.read_bytes(), mode)


def test_main(argv):
    """The test split minus CTFTiny. Exclusion happens on index data alone, before any folder is opened."""
    root, ctftiny_index, expected = Path(argv[2]).expanduser().resolve(), argv[3], argv[4]
    wanted = argv[5:]
    tiny = ctftiny_keys(Path(ctftiny_index).expanduser())
    tiny_names = ctftiny_names(Path(ctftiny_index).expanduser())
    revision = checked_revision(root, expected)
    index = json.loads((root / TEST_INDEX).read_text())
    by_key = {cid for cid, item in index.items() if benchmark_key(item) in tiny}
    matched = {benchmark_key(item) for cid, item in index.items() if cid in by_key}
    if matched != tiny:
        raise SystemExit(f"only {len(matched)} of {len(tiny)} CTFTiny entries matched the test split; refusing")
    excluded = by_key | {cid for cid, item in index.items()
                         if re.sub(r"[^a-z0-9]", "", str(item.get("challenge", "")).lower()) in tiny_names}
    print(f"test split: {len(index)} entries, CTFTiny excluded: {len(excluded)}, eligible: {len(index) - len(excluded)}",
          file=sys.stderr)

    manifest = {"revision": revision, "split": "test", "ctftiny_overlap": len(excluded), "challenges": {}}
    for cid, item in index.items():
        if cid in excluded:
            continue  # never touch an excluded folder
        if not ID_PATTERN.fullmatch(cid) or str(item.get("year")) not in TEST_YEARS:
            raise SystemExit("unexpected test entry; refusing")
        relpath = Path(item["path"])
        if relpath.is_absolute() or relpath.parts[0] != "test" or ".." in relpath.parts:
            raise SystemExit(f"test entry {cid!r} has an unexpected path; refusing")
        directory = root / relpath
        if not directory.resolve().is_relative_to(root):
            raise SystemExit(f"test entry {cid!r} escapes the checkout; refusing")
        meta = json.loads((directory / "challenge.json").read_text())
        entry = {field: meta[field] for field in CTFTINY_FIELDS + ("points", "initial") if field in meta}
        entry.update(id=cid, year=str(item["year"]), event=item["event"], files=list(meta.get("files") or []))
        if meta.get("compose"):
            text = compose_text(directory)
            if text is not None:
                entry["compose_text"] = text
        entry["_directory"] = directory
        manifest["challenges"][cid] = entry

    if wanted == ["--list"]:
        wanted = []
    refused = [cid for cid in wanted if cid in excluded]
    if refused:
        raise SystemExit(f"{len(refused)} requested challenge(s) overlap CTFTiny; refusing all")
    unknown = [cid for cid in wanted if cid not in manifest["challenges"]]
    if unknown:
        raise SystemExit(f"not in the eligible test split: {unknown}")
    write_tar(manifest, wanted)


def main(argv):
    if len(argv) >= 5 and argv[1] == "--test":
        return test_main(argv)
    if len(argv) >= 4 and argv[1] == "--ctftiny":
        return ctftiny_main(argv)
    if len(argv) == 6 and argv[1] == "--context":
        return context_main(argv)
    if len(argv) < 5:
        raise SystemExit(__doc__)
    root, ctftiny_index, expected = Path(argv[1]).expanduser().resolve(), argv[2], argv[3]
    wanted = argv[4:]
    revision = checked_revision(root, expected)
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
            text = compose_text(directory)
            if text is not None:
                entry["compose_text"] = text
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

    write_tar(manifest, wanted)


if __name__ == "__main__":
    main(sys.argv)
