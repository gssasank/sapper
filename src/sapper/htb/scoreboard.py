"""The event's scoreboard for the monitoring page (Plan 008, R3 and R3a): ``<event>/scoreboard.json``.

``build(store, client, previous, now, refresh_s)`` makes the document from read-only HTB calls only (``scores``,
``all_solves`` and, until it names exactly one team, ``my_teams``); ``run(...)`` is the controller's loop, on its own
thread, writing it through ``Store.write_json`` (atomic, 0600). The document (schema 1)::

    {"schema": 1, "written_at": float, "fetched_at": float | null, "ok": bool, "error": str | null,
     "last_ok_at": float | null, "refresh_s": int, "team_count": int | null, "our_team": {"id", "name"} | null,
     "teams": [{"rank", "id", "name", "points", "solves", "last_solve_at"}],
     "solves": [{"at", "team_id", "team_name", "challenge_id", "challenge_name"}]}

``teams`` holds the top 10 by rank, our team and three either side of ours (no repeats, in rank order; rows without a
rank come last, in HTB's order); ``team_count`` is how many rows the scores call returned. ``solves`` holds the newest
300, newest first (times HTB gives as a number or an ISO 8601 string are compared; any other come after, latest in the
reply first); ``challenge_id`` is our challenge id when the solve's HTB challenge id is one of the event's challenges,
else null. ``our_team`` comes from Get My Teams when it lists exactly one team; otherwise it is null and, if nothing
else failed, ``error`` says why (``ok`` stays true). Every string passes through the store's redactor and is capped
at 300 characters; a field HTB does not give is null. A failed fetch (any exception: client down, mapping mismatch,
``HTBError``, an unexpected reply) keeps the last good ``teams``, ``solves``, ``team_count``, ``our_team`` and
``last_ok_at``, and sets ``ok`` false, ``error`` and ``fetched_at`` (the failed attempt's time).

The loop writes nothing while ``scoreboard_refresh_s`` is 0, the event has no ``htb_event_id`` or the client is not
usable (client ``none``, or no client could be built); the first fetch is ``first_s`` after start, then one every
``refresh_s``. It never starts, stops, submits or joins anything.
"""

from __future__ import annotations

import math
import sys
import threading
import time
from datetime import datetime, timezone

from .client import DisabledClient, HTBError

FILE = "scoreboard.json"
SCHEMA = 1
FIRST_S = 5.0     # the first fetch, this long after the controller starts
TOP = 10
AROUND = 3        # teams either side of ours
MAX_SOLVES = 300
TEXT_CAP = 300
KEPT = ("team_count", "our_team", "teams", "solves", "last_ok_at")


def _text(redactor, value) -> str | None:
    return None if value is None else redactor.capped(str(value), TEXT_CAP)


def _ident(redactor, value):
    if isinstance(value, bool) or value is None:
        return None
    return value if isinstance(value, int) else _text(redactor, value)


def _count(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _when(redactor, value):
    """A time as HTB gives it: a finite number as a float, anything else as capped, redacted text."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) else None
    return _text(redactor, value)


def _epoch(value) -> float | None:
    """``value`` (a number or an ISO 8601 string) as seconds since the epoch, for ordering; None if neither."""
    if isinstance(value, float):
        return value
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def _failure(what: str, error: BaseException) -> str:
    detail = str(error) if isinstance(error, HTBError) else f"{type(error).__name__}: {error}"
    return f"{what}: {detail}"


def _our_team(redactor, client, previous: dict) -> tuple[dict | None, str | None]:
    if previous.get("our_team"):
        return previous["our_team"], None
    try:
        teams = list(client.my_teams())
    except Exception as error:
        return None, _failure("my_teams", error)
    if len(teams) != 1:
        return None, f"cannot tell our team: Get My Teams lists {len(teams)} team(s)"
    team = teams[0]
    return {"id": _ident(redactor, getattr(team, "id", None)), "name": _text(redactor, getattr(team, "name", None))}, None


def _teams(redactor, rows: list, ours: dict | None) -> list[dict]:
    ordered = [row for _i, row in sorted(enumerate(rows), key=lambda pair: (
        _count(getattr(pair[1], "rank", None)) is None, _count(getattr(pair[1], "rank", None)) or 0, pair[0]))]
    entries = [{"rank": _count(getattr(row, "rank", None)), "id": _ident(redactor, getattr(row, "team_id", None)),
                "name": _text(redactor, getattr(row, "team", None)), "points": _count(getattr(row, "points", None)),
                "solves": _count(getattr(row, "solves", None)),
                "last_solve_at": _when(redactor, getattr(row, "last_solve_at", None))} for row in ordered]
    picks = set(range(min(TOP, len(entries))))
    position = None
    if ours is not None:
        if ours.get("id") is not None:
            position = next((i for i, e in enumerate(entries) if e["id"] is not None and str(e["id"]) == str(ours["id"])),
                            None)
        if position is None and ours.get("name") is not None:
            position = next((i for i, e in enumerate(entries) if e["name"] == ours["name"]), None)
    if position is not None:
        picks.update(range(max(0, position - AROUND), min(len(entries), position + AROUND + 1)))
    return [entries[i] for i in sorted(picks)]


def _solves(redactor, solves: list, ours_by_htb: dict) -> list[dict]:
    out = []
    for item in solves:
        if not isinstance(item, dict):
            continue
        htb_id = item.get("challenge_id")
        out.append({"at": _when(redactor, item.get("at")), "team_id": _ident(redactor, item.get("team_id")),
                    "team_name": _text(redactor, item.get("team_name")),
                    "challenge_id": ours_by_htb.get(str(htb_id)) if htb_id is not None else None,
                    "challenge_name": _text(redactor, item.get("challenge_name"))})
    keyed = [(_epoch(s["at"]), i, s) for i, s in enumerate(out)]
    keyed.sort(key=lambda k: (k[0] is not None, k[0] or 0.0, k[1]), reverse=True)
    return [s for _t, _i, s in keyed[:MAX_SOLVES]]


def build(store, client, previous: dict | None, now: float, refresh_s: int) -> dict:
    """The scoreboard document after one fetch at ``now``; ``previous`` (the last document, or None) supplies the
    last good data when the fetch fails and our team once it is known."""
    redactor = store.redactor
    previous = previous if isinstance(previous, dict) and previous.get("schema") == SCHEMA else {}
    doc = {"schema": SCHEMA, "written_at": now, "fetched_at": now, "ok": True, "error": None,
           "last_ok_at": previous.get("last_ok_at"), "refresh_s": refresh_s, "team_count": previous.get("team_count"),
           "our_team": previous.get("our_team"), "teams": list(previous.get("teams") or []),
           "solves": list(previous.get("solves") or [])}
    event_id = store.event.get("htb_event_id")
    try:
        step = "scores"
        rows = client.scores(event_id)
        step = "all_solves"
        solves = client.all_solves(event_id)
        step = "reply"
        if not isinstance(rows, list) or not isinstance(solves, list):
            raise HTBError("unexpected reply (not a list)")
        ours, team_error = _our_team(redactor, client, previous)
        ours_by_htb = {str(c["htb_id"]): c["id"] for c in store.challenges() if c.get("htb_id") is not None}
        teams, recent = _teams(redactor, rows, ours), _solves(redactor, solves, ours_by_htb)
    except Exception as error:
        doc.update(ok=False, error=_text(redactor, _failure(step, error)))
        return doc
    doc.update(last_ok_at=now, team_count=len(rows), our_team=ours, teams=teams, solves=recent,
               error=_text(redactor, team_error))
    return doc


def usable(store, client) -> bool:
    """Whether a fetch may be tried: an HTB event id and a client that can talk to HTB at all."""
    return (store.event.get("htb_event_id") is not None and getattr(client, "kind", "none") != "none"
            and not isinstance(client, DisabledClient))


def run(store, client, stop: threading.Event, refresh_s, *, first_s: float = FIRST_S, every_s: float | None = None,
        clock=time.time, tick_s: float = 0.25) -> None:
    """Until ``stop`` is set: a fetch ``first_s`` after start, then every ``refresh_s()`` seconds (``every_s``, when
    given, replaces the period for tests; 0 still means off), each written to ``<event>/scoreboard.json``."""
    try:
        previous = store.read_json(FILE)  # the last run's file: its good data stays until a fetch succeeds
    except (OSError, ValueError):
        previous = None
    next_at = time.monotonic() + first_s
    while not stop.wait(tick_s):
        try:
            period = int(refresh_s() or 0)
            if period <= 0 or time.monotonic() < next_at or not usable(store, client):
                continue
            doc = build(store, client, previous, clock(), period)
            if stop.is_set():
                return
            store.write_json(FILE, doc)
            previous = doc
            next_at = time.monotonic() + (every_s if every_s is not None else period)
        except Exception as error:  # never an event: one per refresh would flood the log; the thread keeps going
            sys.stderr.write(store.redactor.capped(f"scoreboard.json not written: {type(error).__name__}: {error}")
                             + "\n")
            next_at = time.monotonic() + (every_s if every_s is not None else FIRST_S)
