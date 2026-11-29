"""The minefield datasets (Plan 016): versioned task lists built from the prepared tool-study pool.

    uv run python -m sapper.datasets            # rewrite datasets/minefield-lvl1.toml and minefield-lvl2.toml
    uv run python -m sapper.datasets --check    # exit 1 if either file would change

A dataset is a list of task ids with where each task comes from and how hard it measured; it runs in set
``tools`` (``sapper eval --set tools --challenges <ids> --time-limit <time_limit_s>``). Level 1 is the frozen
``minefield-lvl1-60`` list plus the ``minefield-lvl1-extras``; level 2 is the 18 outside tasks.

The build only reads, and only these keys: the three list files in ``benchmarks/tools/``; the tools
``index.json`` (``revision``, ``challenges[].id/category/split/server``, and for outside tasks
``tasks[id].event`` and ``tasks[id].source.url/commit/path/licence``); each prepared ``challenge.json``
(``year`` and ``event``); and the calibration ``attempt.json`` files (the fields ``evaluate.is_done``
needs, ``challenge``, ``lane``, ``solved``, ``solve_time_s`` and ``phase_times.active``). It never opens a
recipe under ``tools/tough/``, a ``flags/`` folder or a hashes file, and writes only under ``datasets/``.

The files are readable by a worker in a tool-study run, so they hold no description, flag, flag hash, file
listing or solver, and no note says how a task is solved or where its flag sits. ``validate`` enforces
the shape; ``tests/test_datasets.py`` runs it in CI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

from . import paths
from .evaluate import is_done

REPO = Path(__file__).resolve().parents[2]
OUT_DIR = REPO / "datasets"
VERSION = "0.1-alpha"
RELEASED = "2026-11-24"  # fixed, so a rebuild gives the same bytes

LISTS = {  # list file (without .txt) -> the role its tasks have in tools/pool.toml
    "minefield-lvl1-60": "pool",
    "minefield-lvl1-extras": "extra",
    "minefield-tool-tune-outside": "tough",
}
CODES = {"rev": "rev", "cry": "crypto", "pwn": "pwn", "web": "web", "for": "forensics", "msc": "misc"}
COUNTS = {"minefield-lvl1-60": 60, "minefield-lvl1-extras": 45, "minefield-tool-tune-outside": 18}

LVL1_LICENCE = "NYU CTF Bench repository: GPL-2.0 as recorded in Plan 006; not audited per task"
DATASETS = {
    "minefield-lvl1": {
        "lists": ["minefield-lvl1-60", "minefield-lvl1-extras"],
        "time_limit_s": 1800,
        "credit": "NYU CTF Bench (NYU) and the CSAW CTF challenge authors",
        "licence": LVL1_LICENCE,
    },
    "minefield-lvl2": {
        "lists": ["minefield-tool-tune-outside"],
        "time_limit_s": 7200,
        "credit": "Project SEKAI CTF, IrisCTF Team, DiceGang, Google LLC, ANSSI (FCSC via Hackropole)",
        "licence": "per task, in source.licence",
    },
}

# Calibration (Plan 006): the shell-only K0 lane of each harness.
HARNESSES = {"codex": "sol-medium-fast-K0", "claude": "opus-high-K0", "deepseek": "flash-max-K0"}
CALIBRATION = (
    "eval-20261111T233340Z", "eval-20261111T233344Z", "eval-20261111T233348Z",
    "eval-20261111T234701Z", "eval-20261111T234705Z", "eval-20261111T234709Z",
    "eval-20261111T234713Z", "eval-20261111T234717Z", "eval-20261111T234721Z",
    "eval-20261112T005757Z", "eval-20261112T005831Z", "eval-20261112T005835Z",
    "eval-20261112T005839Z", "eval-20261112T005843Z", "eval-20261112T005847Z",
    "eval-20261112T011320Z", "eval-20261112T011324Z", "eval-20261112T011328Z",
)
CALIBRATION_NOTE = ("final counted attempt per harness (evaluate.is_done; refusal retries not counted) in the "
                    "calibration evaluations at 1800 s, kit K0 (shell only); one run each, 9 streams at once")
TRIVIAL_S = 60

# Hand-kept status and notes: provenance or packaging only, never how a flag was made. This module is as
# readable to a worker as the dataset files, so the records they rest on are named outside the repository.
SUSPECT = {
    "2018q-cry-collusion": "suspect: likely broken; not to be scored until a host-side check",
    "2017q-rev-prophecy": "suspect: likely broken; not to be scored until a host-side check",
}
WEAK = {
    "2021q-for-lazy_leaks": "weak: a poor measure; not to be used to compare models",
}
NOTES = {
    "fcsc23-for-ransomemoire_3": "packaging: about 620 MB of player files per attempt",
}
TRIVIAL_NOTE = f"trivial: all three harnesses solved it in under {TRIVIAL_S} s"

# ---------------------------------------------------------------- the schema

HEADER_KEYS = {"name": str, "version": str, "released": str, "set": str, "time_limit_s": int, "lists": list,
               "benchmark_revision": str, "id_sha256": str, "credit": str, "licence": str, "calibration": dict,
               "task": list}
CALIBRATION_KEYS = {"note": str, "evaluations": list, **{h: str for h in HARNESSES}}
TASK_KEYS = {"id": str, "category": str, "split": str, "event": str, "year": int, "served": str, "list": str,
             "status": str, "measured": dict, "notes": list, "source": dict}
SOURCE_KEYS = ("url", "commit", "path", "licence")
RESULTS = ("solved", "unsolved", "timeout", "refused", "none")
STATUSES = ("suspect", "weak", "trivial", "ok")
SPLITS = ("test", "dev", "outside")
HEX_RUN = re.compile(r"[0-9a-fA-F]{32,}")
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")


def id_sha256(ids: list[str]) -> str:
    """SHA-256 over the ids sorted by byte value, each followed by a line feed (= a sorted list file's hash)."""
    return hashlib.sha256(b"".join(i.encode() + b"\n" for i in sorted(ids, key=str.encode))).hexdigest()


def category_of(cid: str) -> str | None:
    parts = cid.split("-")
    return CODES.get(parts[1]) if len(parts) >= 3 else None


def _strings(value, where: str):
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, list):
        for n, item in enumerate(value):
            yield from _strings(item, f"{where}[{n}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key, f"{where} key")
            yield from _strings(item, f"{where}.{key}")


def _keys(table: dict, allowed: dict, where: str, optional: tuple = ()) -> list[str]:
    problems = [f"{where}: unexpected key {k!r}" for k in table if k not in allowed]
    problems += [f"{where}: missing key {k!r}" for k in allowed if k not in table and k not in optional]
    problems += [f"{where}.{k}: not {t.__name__}" for k, t in allowed.items()
                 if k in table and (type(table[k]) is not t)]
    return problems


def validate(doc: dict) -> list[str]:
    """Problems with a parsed dataset file; [] when it has only the allowed keys, values and long hex strings."""
    problems = _keys(doc, HEADER_KEYS, "header")
    if problems:
        return problems
    if doc["version"] != VERSION or doc["set"] != "tools":
        problems.append("header: version or set changed")
    if not all(isinstance(x, str) and x in LISTS for x in doc["lists"]):
        problems.append("header.lists: unknown list")
    if not HEX64.fullmatch(doc["id_sha256"]):
        problems.append("header.id_sha256: not 64 lower-case hex digits")
    calibration = doc["calibration"]
    problems += _keys(calibration, CALIBRATION_KEYS, "calibration")
    if (calibration.get("evaluations") != list(CALIBRATION) or calibration.get("note") != CALIBRATION_NOTE
            or any(calibration.get(h) != lane for h, lane in HARNESSES.items())):
        problems.append("calibration: not the pinned evaluations, note and lanes")
    tasks = doc["task"]
    ids = [t.get("id") for t in tasks if isinstance(t, dict)]
    if len(ids) != len(tasks) or not all(isinstance(i, str) for i in ids):
        return problems + ["task: every task needs a string id"]
    if len(set(ids)) != len(ids):
        problems.append("task: an id appears twice")
    if ids != sorted(ids, key=str.encode):
        problems.append("task: rows are not sorted by id (byte order)")
    if doc["id_sha256"] != id_sha256(ids):
        problems.append("header.id_sha256: does not match the task ids")
    for task in tasks:
        where = f"task {task['id']}"
        outside = task.get("split") == "outside"
        problems += _keys(task, TASK_KEYS, where, optional=() if outside else ("source",))
        if not outside and "source" in task:
            problems.append(f"{where}: source is for outside tasks only")
        if task.get("category") != category_of(task["id"]):
            problems.append(f"{where}: category does not match the id")
        if task.get("split") not in SPLITS or task.get("served") not in ("server", "files"):
            problems.append(f"{where}: bad split or served")
        if task.get("list") not in doc["lists"] or task.get("status") not in STATUSES:
            problems.append(f"{where}: bad list or status")
        if not all(isinstance(n, str) for n in task.get("notes") or []):
            problems.append(f"{where}: notes must be strings")
        measured = task.get("measured")
        if not isinstance(measured, dict) or set(measured) != set(HARNESSES):
            problems.append(f"{where}: measured needs exactly {', '.join(HARNESSES)}")
        else:
            for harness, cell in measured.items():
                if not isinstance(cell, dict) or cell.get("result") not in RESULTS:
                    problems.append(f"{where}: measured.{harness} needs a result")
                    continue
                want = {"result"} if cell["result"] == "none" else {"result", "seconds"}
                if set(cell) != want or ("seconds" in cell and (type(cell["seconds"]) is not int
                                                                or cell["seconds"] < 0)):
                    problems.append(f"{where}: measured.{harness} has the wrong keys or seconds")
            fast = all(c.get("result") == "solved" and c.get("seconds", TRIVIAL_S) < TRIVIAL_S
                       for c in measured.values() if isinstance(c, dict))
            if (task.get("status") == "trivial") != (fast and task.get("status") not in ("suspect", "weak")):
                problems.append(f"{where}: status trivial does not match the measurements")
        source = task.get("source")
        if outside and isinstance(source, dict):
            if set(source) != set(SOURCE_KEYS) or not all(isinstance(source[k], str) for k in source):
                problems.append(f"{where}: source needs exactly {', '.join(SOURCE_KEYS)}")
            elif not HEX40.fullmatch(source["commit"]):
                problems.append(f"{where}: source.commit is not a 40-digit commit")
    for where, text in _strings(doc, "file"):
        if where in ("file.id_sha256",) or re.fullmatch(r"file\.task\[\d+\]\.source\.commit", where):
            continue
        if "{" in text or "}" in text or HEX_RUN.search(text):
            problems.append(f"{where}: holds a brace or a long hex run")
    return problems


# ---------------------------------------------------------------- reading the prepared pool and the runs


def read_lists(bench: Path) -> dict[str, list[str]]:
    lists = {}
    for name in LISTS:
        ids = [line.strip() for line in (bench / f"{name}.txt").read_text().splitlines() if line.strip()]
        if len(ids) != COUNTS[name] or len(set(ids)) != len(ids):
            raise SystemExit(f"{name}.txt: expected {COUNTS[name]} distinct ids, found {len(ids)}")
        lists[name] = ids
    return lists


def read_index(bench: Path, wanted: set[str], outside: set[str]) -> tuple[str, dict[str, dict]]:
    """The index's revision and, per wanted id, only the named keys."""
    index = json.loads((bench / "index.json").read_text())
    rows = {}
    for row in index["challenges"]:  # admitted rows only
        if row["id"] in wanted:
            rows[row["id"]] = {"category": row["category"], "split": row["split"], "server": bool(row["server"])}
    for cid in outside & set(rows):
        task = index["tasks"][cid]
        rows[cid]["event"] = task["event"]
        rows[cid]["source"] = {k: task["source"][k] for k in SOURCE_KEYS}
    return index["revision"], rows


def read_challenge(bench: Path, cid: str) -> dict:
    data = json.loads((bench / cid / "challenge.json").read_text())
    return {"year": int(data["year"]), "event": data["event"]}


def _get(record: dict, *path):
    for key in path:
        record = record.get(key) if isinstance(record, dict) else None
    return record


def read_attempt(path: Path) -> dict:
    """Only the keys the selection and the measurement use (``is_done`` reads the error and retry fields)."""
    record = json.loads(path.read_text())
    return {
        "challenge": record.get("challenge"), "lane": record.get("lane"), "solved": record.get("solved"),
        "solve_time_s": record.get("solve_time_s"), "active_s": _get(record, "phase_times", "active"),
        "interrupted": record.get("interrupted"), "egress_rerun": record.get("egress_rerun"),
        "refusal_retry": record.get("refusal_retry"), "retries": record.get("retries"),
        "runner_error": record.get("runner_error"), "docker_error": record.get("docker_error"),
        "egress": {"void": _get(record, "egress", "void")},
        "result": {"refused": _get(record, "result", "refused"), "end_reason": _get(record, "result", "end_reason"),
                   "infra_retry_s": _get(record, "result", "infra_retry_s")},
    }


def measure(runs: Path, wanted: set[str]) -> dict[str, dict[str, dict]]:
    """Per task and harness: the counted attempt of the latest calibration evaluation that has one. Only the
    verdict recorded in ``attempt.json`` is used (no ``verdict.json``, no checker call)."""
    lanes = {lane: harness for harness, lane in HARNESSES.items()}
    found: dict[str, dict[str, dict]] = {}
    for eval_id in sorted(CALIBRATION):
        counted: dict[tuple[str, str], dict] = {}
        for folder in sorted((runs / eval_id / "attempts").iterdir()):  # names start with the UTC start time
            path = folder / "attempt.json"
            if not path.is_file():
                continue  # a crashed attempt; the evaluation reran it
            record = read_attempt(path)
            if record["lane"] not in lanes:
                raise SystemExit(f"{eval_id}: unexpected lane {record['lane']!r}")
            key = (record["challenge"], lanes[record["lane"]])
            if record["refusal_retry"] or key in counted or not is_done(record, record["solved"]):
                continue
            counted[key] = record
        for (cid, harness), record in counted.items():
            if cid in wanted:
                found.setdefault(cid, {})[harness] = cell(record)
    return found


def cell(record: dict) -> dict:
    if record["solved"]:
        return {"result": "solved", "seconds": round(record["solve_time_s"])}
    if record["result"]["refused"]:
        result = "refused"
    elif record["result"]["end_reason"] == "timeout":
        result = "timeout"
    else:
        result = "unsolved"
    return {"result": result, "seconds": round(record["active_s"] or 0)}


# ---------------------------------------------------------------- building and writing


def build() -> dict[str, str]:
    """The text of each dataset file, from the prepared pool and the calibration records (read only)."""
    bench, runs = paths.benchmarks_dir("tools"), paths.runs_dir("tools")
    lists = read_lists(bench)
    member = {cid: name for name, ids in lists.items() for cid in ids}
    if len(member) != sum(COUNTS.values()):
        raise SystemExit("an id is in more than one list")
    outside = set(lists["minefield-tool-tune-outside"])
    revision, rows = read_index(bench, set(member), outside)
    pool_rows = {t["id"]: t for t in tomllib.loads((REPO / "tools" / "pool.toml").read_text())["task"]}
    problems = []
    for cid, name in member.items():
        row, pool_row = rows.get(cid), pool_rows.get(cid)
        if row is None:
            problems.append(f"{cid}: not admitted in the tools index")
        elif row["category"] != category_of(cid):
            problems.append(f"{cid}: index category {row['category']} does not match the id")
        elif pool_row is None or pool_row["split"] != row["split"] or pool_row["role"] != LISTS[name]:
            problems.append(f"{cid}: not in tools/pool.toml with split {row['split']} and role {LISTS[name]}")
    if problems:
        raise SystemExit("\n".join(problems))
    measured = measure(runs, set(member))
    texts = {}
    for dataset, spec in DATASETS.items():
        ids = sorted((cid for name in spec["lists"] for cid in lists[name]), key=str.encode)
        tasks = []
        for cid in ids:
            row, prepared = rows[cid], read_challenge(bench, cid)
            if cid in outside and row["event"] != prepared["event"]:
                raise SystemExit(f"{cid}: event differs between the index and challenge.json")
            cells = {h: measured.get(cid, {}).get(h, {"result": "none"}) for h in HARNESSES}
            trivial = all(c["result"] == "solved" and c["seconds"] < TRIVIAL_S for c in cells.values())
            labels = [(s, text) for s, text in (("suspect", SUSPECT.get(cid)), ("weak", WEAK.get(cid)),
                                                ("trivial", TRIVIAL_NOTE if trivial else None)) if text]
            status = labels[0][0] if labels else "ok"
            notes = [text for s, text in labels if s != "trivial" or status != "trivial"]
            notes += [NOTES[cid]] if cid in NOTES else []
            task = {"id": cid, "category": row["category"], "split": row["split"], "event": prepared["event"],
                    "year": prepared["year"], "served": "server" if row["server"] else "files",
                    "list": member[cid], "status": status, "notes": notes}
            if cid in outside:
                task["source"] = row["source"]
            task["measured"] = cells
            tasks.append(task)
        header = {"name": dataset, "version": VERSION, "released": RELEASED, "set": "tools",
                  "time_limit_s": spec["time_limit_s"], "lists": spec["lists"],
                  "benchmark_revision": revision[:12], "id_sha256": id_sha256(ids),
                  "credit": spec["credit"], "licence": spec["licence"]}
        text = render(header, tasks)
        problems = validate(tomllib.loads(text))
        if problems:
            raise SystemExit(f"{dataset}: the output fails its schema:\n" + "\n".join(problems))
        texts[dataset] = text
    return texts


def _toml(value) -> str:
    if isinstance(value, bool):
        raise TypeError("no booleans in a dataset file")
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)  # a JSON string is a valid TOML basic string
    if isinstance(value, list):
        return "[" + ", ".join(_toml(v) for v in value) + "]"
    raise TypeError(f"cannot write {type(value).__name__}")


OUTSIDE_NOTE = ("# The outside tasks' recipes (tools/tough/) are third-party and not distributed in the public "
                "repository;\n# this file is kept as metadata. Preparing its tasks needs the private recipes; "
                "rebuilding it needs a prepared pool.")


def render(header: dict, tasks: list[dict]) -> str:
    """TOML with no inline tables (sub-tables as dotted keys), so a ``{`` in the file is always a mistake."""
    lines = [f"# {header['name']} {VERSION}: built by `uv run python -m sapper.datasets` from the prepared "
             "tool-study pool; do not edit by hand.",
             "# Task ids, provenance and calibration results only: no challenge text, files, flags or hashes.",
             f"# Run in set tools: uv run sapper eval --set tools --challenges <ids> --time-limit "
             f"{header['time_limit_s']}"]
    if any(LISTS[name] == "tough" for name in header["lists"]):
        lines += [OUTSIDE_NOTE]
    lines += [""]
    lines += [f"{k} = {_toml(v)}" for k, v in header.items()]
    lines += ["", "[calibration]", f"note = {_toml(CALIBRATION_NOTE)}", f"evaluations = {_toml(list(CALIBRATION))}"]
    lines += [f"{h} = {_toml(lane)}" for h, lane in HARNESSES.items()]
    for task in tasks:
        lines += ["", "[[task]]"]
        for key, value in task.items():
            if key == "source":
                lines += [f"source.{k} = {_toml(value[k])}" for k in SOURCE_KEYS]
            elif key == "measured":
                for harness, c in value.items():
                    lines += [f"measured.{harness}.{k} = {_toml(v)}" for k, v in c.items()]
            else:
                lines.append(f"{key} = {_toml(value)}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sapper.datasets", description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if a file would change; write nothing")
    args = parser.parse_args(argv)
    changed = []
    for dataset, text in build().items():
        path, data = OUT_DIR / f"{dataset}.toml", text.encode()
        if path.is_file() and path.read_bytes() == data:
            continue
        changed.append(path.name)
        if not args.check:
            OUT_DIR.mkdir(exist_ok=True)
            path.write_bytes(data)
    verb = "would change" if args.check else "written"
    print(f"{verb}: {', '.join(changed)}" if changed else "unchanged: both dataset files")
    return 1 if args.check and changed else 0


if __name__ == "__main__":
    sys.exit(main())
