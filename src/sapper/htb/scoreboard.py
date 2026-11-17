"""The event's scoreboard for the monitoring page (Plan 008, R3 and R3a): ``<event>/scoreboard.json``.

``build(store, client, previous, now, refresh_s)`` makes the document from read-only HTB calls only (``scores``,
``all_solves`` and, until it names exactly one team, ``my_teams``); ``run(...)`` is the controller's loop, on its own
thread, writing it through ``Store.write_json`` (atomic, 0600). The document (schema 1)::

    {"schema": 1, "written_at": float, "fetched_at": float | null, "ok": bool, "error": str | null,
     "last_ok_at": float | null, "refresh_s": int, "team_count": int | null, "our_team": {"id", "name"} | null,
     "teams": [{"rank", "id", "name", "points", "solves", "last_solve_at"}],
     "solves": [{"at", "team_id", "team_name", "challenge_id", "challenge_name"}]}

``teams`` holds the top 10 by rank, our team and three either side of ours (no repeats, in rank order; rows without a
rank come last, in HTB's order); ``team_count`` is HTB's count of teams when the scores reply gives one (``ctf_teams``),
else how many rows it returned. ``solves`` holds the newest 300, newest first (times HTB gives as a number or an ISO
8601 string are compared; any other come after, latest in the reply first); ``challenge_id`` is our challenge id when
the solve's HTB challenge id is one of the event's challenges, or, when HTB names the challenge but not its id (its
real all-solves reply), when that name is exactly one of the event's challenges' names; else null. ``teams`` lists a team id HTB repeats once (its best-ranked row); ``team_count`` still counts every row.

``ok`` true means ``teams``, ``solves`` and ``team_count`` are fresh from this fetch (``scores`` and ``all_solves`` both
answered) and ``last_ok_at`` is its time. ``our_team`` only says which row is ours: it comes from Get My Teams, asked
until it once lists exactly one team, and is then kept; while it is not known, the scores reply's own team
(``participating_team``) is used when the reply names one. While it is not known, a fetch whose scores and solves succeed
is still ``ok`` (written, ``last_ok_at`` advanced) with ``our_team`` as known before (null if never known) and
``error`` saying why (``our team unknown: ...``: Get My Teams failed or listed some other number of teams). A failed
fetch (``scores`` or ``all_solves`` raising, or an unexpected reply: client down, mapping mismatch, ``HTBError``)
keeps the last good ``teams``, ``solves``, ``team_count``, ``our_team`` and ``last_ok_at``, and sets ``ok`` false,
``error`` and ``fetched_at`` (the failed attempt's time). Every string passes through the store's redactor, loses
any URL query string (a signed link need not be known to the redactor) and is capped at 300 characters; a field HTB
does not give is null. The previous file is read back through the same checks (exact types, numbers finite and at most
2**53 in size, caps, redaction); a malformed or unreadable one is ignored as a whole.

The loop writes nothing while ``scoreboard_refresh_s`` is 0, the event has no ``htb_event_id`` or the client is not
usable (client ``none``, or no client could be built); the first fetch is ``first_s`` after start, then one every
``refresh_s`` (also after an error). A stop is honoured between the client calls, and a document is written only if,
under the store's lock, the loop is still not stopping and ``scoreboard_refresh_s`` is still above 0. It never
starts, stops, submits or joins anything.
"""

from __future__ import annotations

import math
import sys
import threading
import time
from datetime import datetime, timezone

from .client import DisabledClient, HTBError
from .redact import cap, strip_queries

FILE = "scoreboard.json"
SCHEMA = 1
FIRST_S = 5.0     # the first fetch, this long after the controller starts
TOP = 10
AROUND = 3        # teams either side of ours
MAX_SOLVES = 300
TEXT_CAP = 300
LIMIT = 2 ** 53    # a cached number larger than this marks the previous file as malformed
KEPT = ("team_count", "our_team", "teams", "solves", "last_ok_at")


def _text(redactor, value) -> str | None:
    return None if value is None else cap(strip_queries(redactor.redact(str(value))), TEXT_CAP)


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
    """``value`` (a number, a number as text, or an ISO 8601 string) as seconds since the epoch, for ordering; None
    if none of these. The real adapter gives a numeric time as text."""
    if isinstance(value, float):
        return value
    if not isinstance(value, str):
        return None
    try:
        number = float(value)
    except ValueError:
        pass
    else:
        return number if math.isfinite(number) else None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def _failure(what: str, error: BaseException) -> str:
    detail = str(error) if isinstance(error, HTBError) else f"{type(error).__name__}: {error}"
    return f"{what}: {detail}"


def _is_int(value) -> bool:
    return type(value) is int and abs(value) <= LIMIT


def _is_number(value) -> bool:
    return _is_int(value) or (type(value) is float and math.isfinite(value) and abs(value) <= LIMIT)


def _is_count(value) -> bool:
    return value is None or _is_int(value)


def _is_ident(value) -> bool:
    return value is None or isinstance(value, str) or _is_int(value)


def _is_text(value) -> bool:
    return value is None or isinstance(value, str)


def _is_when(value) -> bool:
    return value is None or isinstance(value, str) or _is_number(value)


def _row(redactor, item, fields: dict) -> dict:
    """A cached row through the same checks as a fresh one; ValueError unless each field has its exact type."""
    if not isinstance(item, dict) or not all(ok(item.get(k)) for k, (ok, _clean) in fields.items()):
        raise ValueError("malformed row")
    return {k: clean(redactor, item.get(k)) for k, (_ok, clean) in fields.items()}


_COUNT = (_is_count, lambda _r, v: _count(v))
_TEAM = {"rank": _COUNT, "id": (_is_ident, _ident), "name": (_is_text, _text), "points": _COUNT, "solves": _COUNT,
         "last_solve_at": (_is_when, _when)}
_SOLVE = {"at": (_is_when, _when), "team_id": (_is_ident, _ident), "team_name": (_is_text, _text),
          "challenge_id": (_is_text, _text), "challenge_name": (_is_text, _text)}
_OURS = {"id": (_is_ident, _ident), "name": (_is_text, _text)}


def _cached(redactor, previous) -> dict:
    """The kept fields of the previous document, checked and cleaned like fresh data; {} if it is malformed. Every
    field's type is checked before anything is converted, and any failure (OverflowError included) discards it all."""
    try:
        if not isinstance(previous, dict) or not _is_int(previous.get("schema")) or previous["schema"] != SCHEMA:
            return {}
        last_ok, count, ours = previous.get("last_ok_at"), previous.get("team_count"), previous.get("our_team")
        teams, solves = previous.get("teams"), previous.get("solves")
        if not (last_ok is None or _is_number(last_ok)) or not _is_count(count):
            raise ValueError("last_ok_at or team_count")
        if not isinstance(teams, (list, type(None))) or not isinstance(solves, (list, type(None))):
            raise ValueError("teams or solves")
        return {"last_ok_at": None if last_ok is None else float(last_ok), "team_count": count,
                "our_team": None if ours is None else _row(redactor, ours, _OURS),
                "teams": [_row(redactor, t, _TEAM) for t in (teams or [])[:TOP + 2 * AROUND + 1]],
                "solves": [_row(redactor, s, _SOLVE) for s in (solves or [])[:MAX_SOLVES]]}
    except Exception:  # a cache that cannot be checked is no cache: it must never stop a fetch
        return {}


def _our_team(redactor, client, previous: dict, rows=None) -> tuple[dict | None, str | None]:
    """Our team (asked of Get My Teams only while it is not known; else the scores reply's own team) and, when it
    stays unknown, why."""
    known = previous.get("our_team")
    if known:
        return known, None
    try:
        teams = list(client.my_teams())
    except Exception as error:
        teams, why = None, "our team unknown: " + _failure("my_teams", error)
    else:
        why = None if len(teams) == 1 else f"our team unknown: Get My Teams lists {len(teams)} team(s)"
    if why is not None:
        reply_team = getattr(rows, "our_team", None)
        if reply_team is not None and getattr(reply_team, "id", None) is not None:
            return {"id": _ident(redactor, reply_team.id), "name": _text(redactor, getattr(reply_team, "name", None))}, None
        return known, why
    team = teams[0]
    return {"id": _ident(redactor, getattr(team, "id", None)), "name": _text(redactor, getattr(team, "name", None))}, None


def _teams(redactor, rows: list, ours: dict | None) -> list[dict]:
    ordered = [row for _i, row in sorted(enumerate(rows), key=lambda pair: (
        _count(getattr(pair[1], "rank", None)) is None, _count(getattr(pair[1], "rank", None)) or 0, pair[0]))]
    entries = [{"rank": _count(getattr(row, "rank", None)), "id": _ident(redactor, getattr(row, "team_id", None)),
                "name": _text(redactor, getattr(row, "team", None)), "points": _count(getattr(row, "points", None)),
                "solves": _count(getattr(row, "solves", None)),
                "last_solve_at": _when(redactor, getattr(row, "last_solve_at", None))} for row in ordered]
    seen: set[str] = set()  # a team id HTB repeats: its first (best-ranked) row only
    entries = [e for e in entries if e["id"] is None or (str(e["id"]) not in seen and not seen.add(str(e["id"])))]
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


def _solves(redactor, solves: list, ours_by_htb: dict, ours_by_name: dict | None = None) -> list[dict]:
    out = []
    for item in solves:
        if not isinstance(item, dict):
            continue
        htb_id = item.get("challenge_id")
        ours = (ours_by_htb.get(str(htb_id)) if htb_id is not None
                else (ours_by_name or {}).get(str(item.get("challenge_name"))))
        out.append({"at": _when(redactor, item.get("at")), "team_id": _ident(redactor, item.get("team_id")),
                    "team_name": _text(redactor, item.get("team_name")),
                    "challenge_id": ours,
                    "challenge_name": _text(redactor, item.get("challenge_name"))})
    keyed = [(_epoch(s["at"]), i, s) for i, s in enumerate(out)]
    keyed.sort(key=lambda k: (k[0] is not None, k[0] or 0.0, k[1]), reverse=True)
    return [s for _t, _i, s in keyed[:MAX_SOLVES]]


class _Stopped(Exception):
    pass


def build(store, client, previous: dict | None, now: float, refresh_s: int,
          stop: threading.Event | None = None, learn=None) -> dict | None:
    """The scoreboard document after one fetch at ``now``; ``previous`` (the last document, or None) supplies the
    last good data when the fetch fails and our team once it is known. None if ``stop`` is set between client
    calls (the fetch is abandoned). ``learn``, if given, is handed the all-solves reply (the controller learns
    category names from it); its failure never fails the fetch."""
    redactor = store.redactor

    def check():
        if stop is not None and stop.is_set():
            raise _Stopped

    previous = _cached(redactor, previous)
    doc = {"schema": SCHEMA, "written_at": now, "fetched_at": now, "ok": True, "error": None,
           "last_ok_at": previous.get("last_ok_at"), "refresh_s": refresh_s, "team_count": previous.get("team_count"),
           "our_team": previous.get("our_team"), "teams": list(previous.get("teams") or []),
           "solves": list(previous.get("solves") or [])}
    event_id = store.event.get("htb_event_id")
    try:
        step = "scores"
        check()
        rows = client.scores(event_id)
        check()
        step = "all_solves"
        solves = client.all_solves(event_id)
        check()
        step = "reply"
        if not isinstance(rows, list) or not isinstance(solves, list):
            raise HTBError("unexpected reply (not a list)")
        ours, team_error = _our_team(redactor, client, previous, rows)  # never a failed fetch: scores, solves fresh
        check()
        challenges = [c for c in store.challenges() if c.get("htb_id") is not None]
        ours_by_htb = {str(c["htb_id"]): c["id"] for c in challenges}
        names: dict[str, list] = {}
        for c in challenges:
            names.setdefault(redactor.redact(str(c.get("name"))), []).append(c["id"])
        ours_by_name = {name: ids[0] for name, ids in names.items() if len(ids) == 1}
        teams, recent = _teams(redactor, rows, ours), _solves(redactor, solves, ours_by_htb, ours_by_name)
        if learn is not None:
            try:
                learn(solves)
            except Exception as error:  # the type only: a learning failure is not a fetch failure
                sys.stderr.write(f"scoreboard: learning from all solves failed: {type(error).__name__}\n")
    except _Stopped:
        return None
    except Exception as error:
        doc.update(ok=False, error=_text(redactor, _failure(step, error)))
        return doc
    count = _count(getattr(rows, "team_count", None))
    doc.update(last_ok_at=now, team_count=count if count is not None else len(rows), our_team=ours, teams=teams,
               solves=recent,
               error=_text(redactor, team_error))
    return doc


def usable(store, client) -> bool:
    """Whether a fetch may be tried: an HTB event id and a client that can talk to HTB at all."""
    return (store.event.get("htb_event_id") is not None and getattr(client, "kind", "none") != "none"
            and not isinstance(client, DisabledClient))


def run(store, client, stop: threading.Event, refresh_s, *, first_s: float = FIRST_S, every_s: float | None = None,
        clock=time.time, tick_s: float = 0.25, learn=None) -> None:
    """Until ``stop`` is set: a fetch ``first_s`` after start, then every ``refresh_s()`` seconds (``every_s``, when
    given, replaces the period for tests; 0 still means off), each written to ``<event>/scoreboard.json``."""
    try:
        previous = store.read_json(FILE)  # the last run's file: its good data stays until a fetch succeeds
    except Exception as error:  # unreadable (bad JSON, too deep, ...): no cache; the type only, never its text
        sys.stderr.write(f"scoreboard.json from the last run ignored: {type(error).__name__}\n")
        previous = None
    next_at, period = time.monotonic() + first_s, 0
    while not stop.wait(tick_s):
        try:
            period = int(refresh_s() or 0)
            if period <= 0 or time.monotonic() < next_at or not usable(store, client):
                continue
            doc = build(store, client, previous, clock(), period, stop, learn)
            if doc is None:
                return
            with store.lock:  # the lock write_json takes: no write once stopping or turned off, even one waiting here
                if stop.is_set():
                    return
                if int(refresh_s() or 0) <= 0:
                    continue
                store.write_json(FILE, doc)
            previous = doc
        except Exception as error:  # never an event: one per refresh would flood the log; the thread keeps going
            sys.stderr.write(cap(strip_queries(store.redactor.redact(
                f"scoreboard.json not written: {type(error).__name__}: {error}"))) + "\n")
        next_at = time.monotonic() + (every_s if every_s is not None else (period if period > 0 else FIRST_S))
