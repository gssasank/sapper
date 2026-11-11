"""``sapper watch <eval id>``: a plain table of a running evaluation, refreshed every few seconds.

    uv run sapper watch eval-20261111T090000Z [--interval 5] [--once]

Per lane: what it is doing now (the challenge of the attempt that is running, or why
the lane stopped), how long that attempt has been running, challenges solved so far
and challenges done. It reads the evaluation folder only (records and lane logs); it
never asks the checker and never changes anything. Ctrl-C ends it.
"""

from __future__ import annotations

import fcntl
import json
import time
from datetime import datetime
from pathlib import Path

from .evaluate import is_done, read_lane_log, refused_unsolved, saved_verdict
from .report import find_eval

_records: dict[Path, dict] = {}  # attempt.json never changes once written


def _attempt_record(run_dir: Path) -> dict | None:
    path = run_dir / "attempt.json"
    if path not in _records:
        if not path.is_file():
            return None
        _records[path] = json.loads(path.read_text())
    return _records[path]


def _running(eval_dir: Path) -> bool:
    """True while a ``sapper eval`` (or one of its slots) holds the evaluation's lock or a lane's lock."""
    return any(_held(path) for path in [eval_dir / "eval.lock", *(eval_dir / "lanes").glob("*.lock")])


def _held(path: Path) -> bool:
    try:
        with open(path, "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(lock, fcntl.LOCK_UN)
            return False
    except BlockingIOError:
        return True
    except OSError:
        return False


def _elapsed(seconds: float) -> str:
    seconds = int(max(seconds, 0))
    return f"{seconds // 3600}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"


def rows(eval_dir: Path, now: float | None = None) -> list[dict]:
    now = now or time.time()
    frozen = json.loads((eval_dir / "eval.json").read_text())
    by_lane: dict[str, list[tuple[Path, dict]]] = {name: [] for name in frozen["lanes"]}
    for started_path in (eval_dir / "attempts").glob("*/started.json"):
        started = json.loads(started_path.read_text())
        if started.get("lane") in by_lane:
            by_lane[started["lane"]].append((started_path.parent, started))
    out = []
    live = _running(eval_dir)
    for name, attempts in by_lane.items():
        log = read_lane_log(eval_dir, name)
        if not attempts and not log:
            continue
        attempts.sort(key=lambda item: item[1]["created_at"])
        solved, done = set(), set()
        for run_dir, started in attempts:  # as the report: a challenge's first done attempt is the one that counts
            record = _attempt_record(run_dir)
            if record is None or started["challenge"] in done:
                continue
            verdict = record.get("solved")
            if verdict is None:  # recovered later (never asks the checker); a late solve never counts
                verdict = False if record.get("late_solve") else (saved_verdict(run_dir) or {}).get("solved")
            if is_done(record, verdict) and not (started.get("followup_step") == 1 and refused_unsolved(record, verdict)):
                done.add(started["challenge"])
                if verdict:
                    solved.add(started["challenge"])
        now_doing, elapsed = "–", ""
        if attempts:
            run_dir, started = attempts[-1]
            running = live and _attempt_record(run_dir) is None and not (run_dir / "reconciled.json").is_file()
            if running:
                now_doing, elapsed = started["challenge"], _elapsed(now - started["created_at"])
        if now_doing == "–" and log:
            last = log[-1]["event"]
            now_doing = {"lane_finished": "finished", "freeze_mismatch": "stopped: freeze mismatch",
                         "cleanup_failed": "stopped: cleanup failed", "rate_limited": "waiting: usage limit",
                         "interrupted": "interrupted"}.get(last, "between attempts" if live else "not running")
        out.append({"lane": name, "now": now_doing, "elapsed": elapsed, "solved": len(solved),
                    "done": len(done), "of": len((frozen.get("followup") or {}).get("lanes", {}).get(name, frozen["challenges"])),
                    "attempts": len(attempts)})
    return out


def table(eval_dir: Path, now: float | None = None) -> str:
    header = ("Lane", "Now", "Elapsed", "Solved", "Done", "Attempts")
    lines = [(r["lane"], r["now"], r["elapsed"], str(r["solved"]), f"{r['done']}/{r['of']}", str(r["attempts"]))
             for r in rows(eval_dir, now)]
    widths = [max(len(h), *(len(line[i]) for line in lines)) if lines else len(h) for i, h in enumerate(header)]
    fmt = lambda cells: "  ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()  # noqa: E731
    out = [f"{eval_dir.name}  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "", fmt(header),
           fmt(["-" * w for w in widths])]
    out += [fmt(line) for line in lines] or ["(no lane has started)"]
    return "\n".join(out)


def main(eval_id: str, set_name: str | None = None, interval: float = 5.0, once: bool = False) -> int:
    eval_dir = find_eval(eval_id, set_name)
    if once:
        print(table(eval_dir))
        return 0
    try:
        while True:
            print("\033[H\033[2J" + table(eval_dir), flush=True)  # clear the screen, then redraw
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0
