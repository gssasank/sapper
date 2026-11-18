"""The controller's HTB client: one synchronous interface, a real adapter over HTB's MCP server, ``none`` and a fake.

``make_client()`` picks ``real`` (default), ``fake`` (``SAPPER_HTB_CLIENT=fake``; tests and drills) or ``none`` (HTB
MCP disabled: every method raises ``Unavailable``). Each client has ``state`` (``ok`` | ``down`` |
``mapping_mismatch``) and ``reason`` for the controller to show.

The real adapter uses the ``mcp`` SDK (2.3.0) over Streamable HTTP only, with ``Authorization: Bearer <token>``, a fresh
session per call (one ``asyncio.run`` each: the controller is threaded), connect 30 s, read 60 s and an overall
deadline. With ``keep_session`` (default) every call but ``submit`` and ``tools`` goes, one at a time, through one kept
session on a background thread's event loop (``_kept``); any error drops it and that call is made once on a fresh
session, except a container start or stop already sent on the kept session (never sent twice: it raises). It calls
only the tools named in ``mapping.toml`` (never Join CTF Event) and checks the mapping against ``tools/list`` before its
first call. Every text it raises or returns passes through its ``Redactor``.

``submit`` never raises: it returns ``SubmitResult`` with ``outcome`` ``correct`` | ``incorrect`` (only on an
unambiguous verdict) | ``not_sent`` (failed before any byte of the ``tools/call`` request left: connect, DNS, TLS or
pool timeout for that request, 401/403 on the handshake, mapping mismatch, arguments its input schema rejects) |
``unknown`` (``kind`` ``no_reply``: timeout, transport error, 5xx, 429; or ``unparsed_reply``: ``isError``, another
result type, a JSON-RPC error, both or neither verdict rule matching). Constructing a ``RealClient`` installs its
redactor on logging (``redact.install``), so SDK log records never carry the token or a flag.

When HTB's upstream API refuses a request, HTB's MCP server answers with a successful tool result whose body is an
error object (``{"error": "...", "status_code": 403}``, seen 2026-11-16; rule in ``error_object``). Every other method
then raises ``ErrorReply`` (an ``HTBError`` with ``status_code``); ``submit`` returns ``unknown`` (see there).
``container_status`` is the exception for a 404: HTB says so when no container runs for the challenge, and the client
returns state ``stopped`` with no target.

Replies become results in ``Replies`` (by the mapping), shared with the fake, which builds HTB's real reply shapes
(seen 2026-11-17) so the controller's tests exercise this parsing. The keys the controller relies on are checked
strictly: a missing one, a null where HTB always sends a value or a wrong type raises ``ReplyMismatch`` (``details``: a
challenge without a usable id or name is left out and named in ``EventDetails.mismatches``; ``container_status``:
``status``, and ``hostname``/``ports`` when ready; ``team_solves``: each item's ``id`` and ``isOwned``; ``my_teams``: each
team's ``id``). ``reply_mismatches`` holds the latest mismatch text per method until a later reply of that method
passes. ``team_solves`` returns a ``TeamSolves`` (a set of
our solved HTB challenge ids that also carries what the reply says about categories) and ``scores`` a ``Scores`` (a
list of rows that also carries the team count and our team). The team id the team-solves call needs is the one the
last ``details`` of the event named (``participating_team``), else Get My Teams' only team.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import http
import json
import math
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.utils import collapse_rfc2231_value, parsedate_to_datetime
from pathlib import Path
from typing import Protocol

from . import mapping as mapping_mod
from .redact import Redactor, install as install_redaction, strip_url_queries
from .token import Secret, TokenError, read_token

HTB_MCP_URL = "https://mcp.hackthebox.ai/v1/ctf/mcp/"
CONNECT_S, READ_S, DEADLINE_S = 30.0, 60.0, 120.0
DOWNLOAD_CAP = 1 << 30          # 1 GB
DOWNLOAD_TIMEOUT_S = 120.0      # urllib has one socket timeout for connect and each read
MAX_REDIRECTS = 3
LOOPBACK = ("127.0.0.1", "localhost", "::1")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")
_URL = re.compile(r"https?://[^\s'\"<>()\[\]]+")
# The longest wait any retry hint may ask for. The gate keeps a hint as an event-wide "do not send before" time that
# survives restarts, so a huge (or infinite) hint from HTB must never block every later submission for the event.
MAX_RETRY_AFTER = 300.0
_RETRY_HINT = re.compile(r"(?i)(?:retry[-_ ]?after\D{0,5}|try again in\s+)(\d+(?:\.\d+)?)")


class HTBError(RuntimeError):
    """An HTB call failed. The text is already redacted and capped. ``status_code`` is HTB's upstream status when HTB
    answered with an error object (``ErrorReply``), else None."""

    def __init__(self, text: str, retry_after: float | None = None, status_code: int | None = None):
        super().__init__(text)
        self.retry_after = retry_after
        self.status_code = status_code


class ErrorReply(HTBError):
    """HTB answered with an error object (``error_object``): its upstream API refused the request."""


class Unavailable(HTBError):
    """The client cannot talk to HTB at all (client ``none``, no usable token, HTB down)."""


class MappingMismatch(HTBError):
    """The method is disabled: its mapping row does not fit HTB's tools/list (or its verdict rule is bad)."""


class ReplyMismatch(HTBError):
    """A reply lacks a key the controller relies on, has null where HTB always sends a value, or a wrong type:
    ``reply mismatch: <method> → <tool>: <path>: expected <kind>, got <type name or "missing">`` (never the value)."""


@dataclass
class Event:
    id: int | str | None
    name: str | None
    starts_at: str | None = None
    ends_at: str | None = None
    status: str | None = None           # e.g. "Ongoing"
    mcp_access_mode: str | None = None
    has_joined: bool | None = None


@dataclass
class Challenge:
    htb_id: int | str | None
    name: str | None
    category: str | None
    description: str | None
    points: int | None
    solves: int | None
    has_container: bool | None
    has_files: bool | None
    difficulty: str | None = None   # HTB's own wording ("Easy", "Hard", ...); the controller normalises it
    category_id: int | None = None  # HTB's challenge_category_id (its name comes from elsewhere: see the controller)
    solved: bool | None = None      # HTB says OUR team solved it


@dataclass
class EventDetails:
    event_id: int | str
    name: str | None
    flag_format: str | None
    challenges: list[Challenge] = field(default_factory=list)
    team_id: int | str | None = None    # our participating team
    team_name: str | None = None
    ai_usage_policy: str | None = None  # e.g. "agentic_ai"
    starts_at: str | None = None        # as HTB gives them (ISO 8601)
    ends_at: str | None = None
    status: str | None = None           # e.g. "Ongoing"
    mismatches: list[str] = field(default_factory=list)  # ReplyMismatch texts of the challenges left out


@dataclass
class Team:
    id: int | str | None
    name: str | None


@dataclass
class ScoreRow:
    team: str | None
    points: int | None
    rank: int | None
    team_id: int | str | None = None
    solves: int | None = None
    last_solve_at: float | str | None = None   # a number as HTB gives it, else (redacted) text


@dataclass
class ContainerStatus:
    state: str | None
    target: str | None   # "IP:PORT", one line per port; only once the container is ready
    message: str | None = None  # HTB's message (a start's reply is only this)

    @property
    def running(self) -> bool:
        """A container exists for the challenge (ready or still starting)."""
        return bool(self.target) or (self.state or "stopped").strip().lower() not in ("stopped", "")


class TeamSolves(set):
    """``team_solves``: our solved HTB challenge ids, plus ``categories`` {category id: name} and ``named`` {HTB
    challenge id: (category id, category name)} from the same reply."""

    def __init__(self, ids=(), categories: dict | None = None, named: dict | None = None):
        super().__init__(ids)
        self.categories = dict(categories or {})
        self.named = dict(named or {})


class Scores(list):
    """``scores``: the rows, plus ``team_count`` (HTB's count of teams), ``our_team`` (a ``Team``) and
    ``our_position`` when the reply names them."""

    def __init__(self, rows=(), team_count: int | None = None, our_team=None, our_position: int | None = None):
        super().__init__(rows)
        self.team_count, self.our_team, self.our_position = team_count, our_team, our_position


@dataclass
class SubmitResult:
    outcome: str            # correct | incorrect | not_sent | unknown
    kind: str | None        # None | no_reply | unparsed_reply
    text: str               # redacted, at most 300 characters
    retry_after: float | None = None


class Client(Protocol):
    kind: str
    state: str
    reason: str | None
    redactor: Redactor

    def tools(self) -> list[dict]: ...
    def events(self) -> list[Event]: ...
    def details(self, event_id) -> EventDetails: ...
    def challenge_solves(self, htb_id) -> int | None: ...
    def team_solves(self, event_id) -> TeamSolves: ...
    def all_solves(self, event_id) -> list[dict]: ...
    def scores(self, event_id) -> Scores: ...
    def my_teams(self) -> list[Team]: ...
    def download(self, htb_id, dest_dir) -> list[str]: ...
    def container_start(self, htb_id) -> ContainerStatus: ...
    def container_stop(self, htb_id) -> ContainerStatus: ...
    def container_status(self, htb_id) -> ContainerStatus: ...
    def submit(self, htb_id, flag: str) -> SubmitResult: ...


# --- shared parsing helpers ---

def _int(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _id(value):
    number = _int(value)
    return number if number is not None else (str(value) if value not in (None, "") else None)


def _https_strings(value) -> list[str]:
    """Every string starting with ``https://`` in a reply (a bare string, or in a dict or list at any depth)."""
    work = [value]
    for item in work:  # the work list grows as it is walked: any depth, no recursion
        work += item.values() if isinstance(item, dict) else item if isinstance(item, list) else []
    return [s for s in work if isinstance(s, str) and s.startswith("https://")]


def _shape(value) -> str:
    """A reply's key names and value types (a non-dict: its type), never a value: a link is a secret."""
    if isinstance(value, dict):
        return "keys: " + (", ".join(f"{k}: {type(v).__name__}" for k, v in value.items()) or "none")
    return f"type: {type(value).__name__}"


def _bool(value) -> bool | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "y")
    return bool(value)


def _yes_no(value) -> bool | None:
    """A ``truthy`` field, strictly: a bool, or the int 0 or 1; anything else (null, a missing key, another number, a
    string) is unknown (None), never "no". HTB's types differ between its tools (``hasDocker`` 1, ``isCaptain`` true
    in one reply and 1 in another)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return None


def _nonempty(value) -> bool | None:
    """A ``nonempty`` field, strictly: a string ("" = no, e.g. no file name; any other = yes); anything else (null, a
    missing key) is unknown (None)."""
    return bool(value.strip()) if isinstance(value, str) else None


_MISSING = object()


def _lookup(payload, path: str):
    """The value at a dotted path, or ``_MISSING`` when a key is absent (null stays None)."""
    value = payload
    for part in path.split(".") if path else []:
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return _MISSING
    return value


def _type_name(value) -> str:
    if value is _MISSING:
        return "missing"
    names = {type(None): "null", bool: "bool", int: "int", float: "float", str: "string", list: "list", dict: "object"}
    return names.get(type(value), type(value).__name__)


def _usable_id(value) -> bool:
    return (isinstance(value, int) and not isinstance(value, bool)) or (isinstance(value, str) and bool(value.strip()))


def _port(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 65536


def _str(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, dict):  # e.g. a category given as {"name": ...}
        value = value.get("name", json.dumps(value))
    return str(value)


def _capped_retry(seconds: float) -> float | None:
    """``seconds`` capped at ``MAX_RETRY_AFTER``; None (no hint) if it is negative or not finite."""
    if not math.isfinite(seconds) or seconds < 0:
        return None
    return min(seconds, MAX_RETRY_AFTER)


def retry_after_seconds(value) -> float | None:
    """A ``Retry-After`` value (seconds, or an HTTP date as seconds from now) capped at ``MAX_RETRY_AFTER``. None if
    absent or unusable: not a number or string, a bool, unparseable, negative, infinite or NaN. A number too large for
    a float (an int like ``10**400``, a numeric string like ``"1e309"`` or 400 digits) is no hint, as infinity is."""
    if not value or isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        return _capped_retry(float(value))
    except OverflowError:  # an int too large for a float
        return None
    except ValueError:
        pass
    if not isinstance(value, str):
        return None
    try:
        return _capped_retry(max(0.0, parsedate_to_datetime(value).timestamp() - time.time()))
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def safe_name(name, fallback: str) -> str:
    """A file name of ``[A-Za-z0-9._-]{1,100}`` with no leading dot (else ``fallback``)."""
    name = os.path.basename(urllib.parse.unquote(str(name or "")).replace("\\", "/"))
    name = _SAFE_NAME.sub("_", name).lstrip(".")[:100]
    return name or fallback


FLAG_MASK = "\x00flag\x00"  # matches no verdict rule, so a reply that echoes the flag stays unknown


def mask_flag(text: str, flag: str | None) -> str:
    """``text`` with the submitted flag (raw, stripped, JSON-escaped, URL-encoded) replaced by ``FLAG_MASK``, so the
    flag's own words (say, a flag containing "correct") cannot sway a verdict."""
    if not flag or not flag.strip():
        return text
    forms = {flag, flag.strip()}
    for form in list(forms):
        forms |= {json.dumps(form)[1:-1], urllib.parse.quote(form, safe=""), urllib.parse.quote_plus(form, safe="")}
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, FLAG_MASK)
    return text


# The keys an error object may have: HTB's two (seen 2026-11-16), plus at most a message, detail or retry hint.
_ERROR_KEYS = frozenset({"error", "status_code", "message", "detail", "retry_after"})


def error_object(payload) -> dict | None:
    """``payload`` if it is HTB's error object, else None.

    The rule: a dict with a non-empty string ``error`` and an integer (not bool) ``status_code`` from 400 to 599, and
    no key outside ``error``, ``status_code``, ``message``, ``detail``, ``retry_after``. The optional fields' values
    play no part: an unusable one (null, wrong type, non-numeric or non-finite hint) is ignored when the text and retry
    hint are read, never a reason to treat the object as data. A data reply that merely carries an ``error`` field
    among its own keys (``challenges``, ``data``, ``status``...), an empty or null ``error``, or a 2xx/absent
    ``status_code``, is data."""
    if not isinstance(payload, dict) or not set(payload) <= _ERROR_KEYS:
        return None
    error, code = payload.get("error"), payload.get("status_code")
    if not isinstance(error, str) or not error.strip():
        return None
    if isinstance(code, bool) or not isinstance(code, int) or not 400 <= code <= 599:
        return None
    return payload


def _error_said(payload: dict) -> str:
    """HTB's own words from an error object: URLs removed, "For more information" lines dropped, one line."""
    texts = [payload[key] for key in ("error", "message", "detail") if isinstance(payload.get(key), str)]
    lines = [line for text in texts for line in text.splitlines()
             if line.strip() and not line.strip().lower().startswith("for more information")]
    return " ".join(_URL.sub("[url]", " ".join(lines)).split())


def _error_retry(payload: dict) -> float | None:
    """A retry hint from the object's ``retry_after`` field if usable, else from its text ("retry after 30", "try again
    in 30 seconds"); capped at ``MAX_RETRY_AFTER``, None if there is no usable hint."""
    retry = retry_after_seconds(payload.get("retry_after"))
    if retry is not None:
        return retry
    for key in ("error", "message", "detail"):
        text = payload.get(key)
        match = _RETRY_HINT.search(text) if isinstance(text, str) else None
        if match:
            return _capped_retry(float(match.group(1)))
    return None


def verdict(rows: mapping_mod.Mapping, payload, text: str, flag: str | None = None) -> str | None:
    """``correct`` / ``incorrect`` on an unambiguous match of the submit row's rules (typed status key first, else the
    whole-message rules), with ``flag`` masked out of the reply first; else None. A row without ``incorrect_when``
    never says ``incorrect``."""
    row = rows.rows["submit"]
    key = row.get("status_key")
    if key and isinstance(payload, dict) and mapping_mod.get(payload, key) is not None:
        value = mapping_mod.get(payload, key)
        if isinstance(value, bool):
            return "correct" if value else "incorrect"
        value = mask_flag(str(value), flag).strip().lower()
        good = value in {str(v).lower() for v in row.get("correct_values", [])}
        bad = value in {str(v).lower() for v in row.get("incorrect_values", [])}
        return "correct" if good and not bad else "incorrect" if bad and not good else None
    if rows.correct_re is None:
        return None
    message = mapping_mod.get(payload, row["message_key"]) if row.get("message_key") and isinstance(payload, dict) else None
    if not isinstance(message, str):  # the reply's text; a JSON string text counts as its value ("Correct flag!")
        message = payload if isinstance(payload, str) else text
    message = mask_flag(message, flag)
    good = bool(rows.correct_re.fullmatch(message))
    bad = bool(rows.incorrect_re is not None and rows.incorrect_re.fullmatch(message))
    return "correct" if good and not bad else "incorrect" if bad and not good else None


class Replies:
    """HTB's replies → the client's results, by the mapping; shared by ``RealClient`` and the fake. Needs
    ``mapping``, ``redactor`` and ``_event_team`` (event id → our team id from the last details). Every returned
    string passes through the redactor."""

    def _mismatch(self, method: str, path: str, kind: str, value) -> ReplyMismatch:
        """A ``ReplyMismatch`` naming the method, its tool, the path and the type found (never the value)."""
        tool = self.mapping.rows[method]["tool"]
        return ReplyMismatch(self.redactor.capped(
            f"reply mismatch: {method} → {tool}: {path}: expected {kind}, got {_type_name(value)}"))

    def _reply_seen(self, method: str, problem: str | None = None) -> None:
        """Record the method's latest reply: a mismatch text, or None when it passed (the alert ends)."""
        mismatches = self.__dict__.setdefault("reply_mismatches", {})
        if problem:
            mismatches[method] = problem
        else:
            mismatches.pop(method, None)

    def _error_reply(self, method: str, payload: dict) -> ErrorReply:
        """A clear, redacted, capped, URL-free ``ErrorReply`` naming the method and HTB's upstream status."""
        code = payload["status_code"]
        try:
            phrase = f"{code} {http.HTTPStatus(code).phrase}"
        except ValueError:
            phrase = str(code)
        retry = _error_retry(payload) if code == 429 else None
        if code in (401, 403):
            what = f"HTB refused ({phrase}): not joined, not started, or not allowed"
        elif code == 429:
            what = f"HTB rate limited ({phrase})" + (f", retry after {retry:g} s" if retry is not None else "")
        elif code == 404:
            what = f"HTB says not found ({phrase})"
        else:
            what = f"HTB upstream error {code}"
        said = _error_said(payload)
        text = f"{method}: {what}" + (f"; HTB said: {said}" if said else "")
        return ErrorReply(self.redactor.capped(text), retry, code)

    def _checked(self, method: str, payload):
        """``payload``, or ``ErrorReply`` if it is HTB's error object."""
        found = error_object(payload)
        if found is not None:
            raise self._error_reply(method, found)
        return payload

    def _list(self, method: str, payload) -> list[dict]:
        row = self.mapping.rows[method]
        items = mapping_mod.items(payload, row.get("list", ""))
        if not isinstance(items, list):
            raise HTBError(self.redactor.capped(f"{method}: unexpected reply (no list at {row.get('list', '')!r})"))
        return [item for item in items if isinstance(item, dict)]

    def _fields(self, method: str, item: dict) -> dict:
        row = self.mapping.rows[method]
        convert = row.get("convert", {})
        out = {}
        for ours, theirs in row["fields"].items():
            value = mapping_mod.get(item, theirs)
            how = convert.get(ours)
            out[ours] = _yes_no(value) if how == "truthy" else _nonempty(value) if how == "nonempty" else value
        return out

    def _text(self, value) -> str | None:
        return None if value is None else self.redactor.redact(_str(value))

    def _ident(self, value):
        """``_id``, with a non-numeric (string) id redacted like any other text."""
        value = _id(value)
        return self.redactor.redact(value) if isinstance(value, str) else value

    def _parse_events(self, payload) -> list[Event]:
        out = []
        for item in self._list("events", payload):
            f = self._fields("events", item)
            out.append(Event(self._ident(f.get("id")), self._text(f.get("name")), self._text(f.get("starts_at")),
                             self._text(f.get("ends_at")), self._text(f.get("status")),
                             self._text(f.get("mcp_access_mode")), _yes_no(f.get("has_joined"))))
        return out

    def _parse_details(self, event_id, payload) -> EventDetails:
        row = self.mapping.rows["details"]
        challenges = mapping_mod.get(payload, row["challenges"])
        if not isinstance(challenges, list):
            raise HTBError(self.redactor.capped(f"details: unexpected reply (no list at {row['challenges']!r})"))
        out, mismatches = [], []
        for i, item in enumerate(challenges):
            where = f"{row['challenges']}[{i}]"
            raw_id = _lookup(item, row["fields"]["htb_id"]) if isinstance(item, dict) else _MISSING
            raw_name = _lookup(item, row["fields"]["name"]) if isinstance(item, dict) else _MISSING
            if not _usable_id(raw_id):  # left out and reported: the other challenges still count
                mismatches.append(str(self._mismatch("details", f"{where}.{row['fields']['htb_id']}", "an id", raw_id)))
                continue
            if not (isinstance(raw_name, str) and raw_name.strip()):
                mismatches.append(str(self._mismatch("details", f"{where}.{row['fields']['name']}",
                                                     "a non-empty string", raw_name)))
                continue
            f = self._fields("details", item)
            out.append(Challenge(self._ident(f.get("htb_id")), self._text(f.get("name")), self._text(f.get("category")),
                                 self._text(f.get("description")), _int(f.get("points")), _int(f.get("solves")),
                                 _yes_no(f.get("has_container")), _yes_no(f.get("has_files")),
                                 self._text(f.get("difficulty")) if f.get("difficulty") is not None else None,
                                 _int(f.get("category_id")), _yes_no(f.get("solved"))))
        facts = {key: mapping_mod.get(payload, path) for key, path in row.get("event", {}).items()}
        team_id = self._ident(facts.get("team_id"))
        if team_id is not None:
            self._event_team[str(event_id)] = team_id
        flag_format = mapping_mod.get(payload, row["flag_format"]) if row.get("flag_format") else None
        self._reply_seen("details", "; ".join(mismatches) if mismatches else None)
        return EventDetails(event_id, self._text(mapping_mod.get(payload, row["name"])) if row.get("name") else None,
                            self._text(flag_format) if flag_format else None, out, team_id,
                            *(self._text(facts.get(k)) for k in ("team_name", "ai_usage_policy", "starts_at",
                                                                 "ends_at", "status")), mismatches=mismatches)

    def _parse_challenge_solves(self, payload) -> int | None:
        value = mapping_mod.get(payload, self.mapping.rows["challenge_solves"]["count"])
        return len(value) if isinstance(value, list) else _int(value)

    def _parse_team_solves(self, payload) -> TeamSolves:
        row = self.mapping.rows["team_solves"]
        ids, named = set(), {}
        parts = row.get("list", "").split("[].")

        def walk(value, path: str, rest: list) -> None:  # every level a list of objects, nothing dropped silently
            if not isinstance(value, list):
                raise self._mismatch("team_solves", path, "a list", value)
            for i, entry in enumerate(value):
                if not isinstance(entry, dict):
                    raise self._mismatch("team_solves", f"{path}[{i}]", "an object", entry)
                if rest:
                    walk(_lookup(entry, rest[0]), f"{path}[{i}].{rest[0]}", rest[1:])

        try:
            walk(_lookup(payload, parts[0]) if parts[0] else payload, parts[0], parts[1:])
        except ReplyMismatch as error:
            self._reply_seen("team_solves", str(error))
            raise
        items = self._list("team_solves", payload)
        for i, item in enumerate(items):  # the flag gate reconciles unknown results through these: strictly
            for ours, kind, good in (("htb_id", "an id", _usable_id),
                                     ("owned", "a bool or 0/1", lambda v: _yes_no(v) is not None)):
                key = row["fields"].get(ours)
                if key and not good(raw := _lookup(item, key)):
                    error = self._mismatch("team_solves", f"{row.get('list', '')}[{i}].{key}", kind, raw)
                    self._reply_seen("team_solves", str(error))
                    raise error
        for item in items:
            f = self._fields("team_solves", item)
            htb_id = self._ident(f.get("htb_id"))
            category_id, category = _int(f.get("category_id")), self._text(f.get("category"))
            if category_id is not None or category:
                named[htb_id] = (category_id, category)
            if "owned" not in row["fields"] or f.get("owned"):
                ids.add(htb_id)
        categories = {}
        spec = row.get("categories") or {}
        if spec.get("id") and spec.get("name"):
            for item in mapping_mod.items(payload, spec.get("list", "")) or []:
                if isinstance(item, dict):
                    category_id, name = _int(mapping_mod.get(item, spec["id"])), self._text(mapping_mod.get(item, spec["name"]))
                    if category_id is not None and name:
                        categories[category_id] = name
        self._reply_seen("team_solves")
        return TeamSolves(ids, categories, named)

    def _parse_all_solves(self, payload) -> list[dict]:
        out = []
        for item in self._list("all_solves", payload):
            f = self._fields("all_solves", item)
            out.append({"team_id": self._ident(f.get("team_id")), "team_name": self._text(f.get("team_name")),
                        "challenge_id": self._ident(f.get("challenge_id")),
                        "challenge_name": self._text(f.get("challenge_name")),
                        "challenge_category": self._text(f.get("challenge_category")), "at": self._text(f.get("at"))})
        return out

    def _parse_scores(self, payload) -> Scores:
        row = self.mapping.rows["scores"]
        out = []
        for position, item in enumerate(self._list("scores", payload), 1):
            f = self._fields("scores", item)
            when = f.get("last_solve_at")
            when = when if isinstance(when, (int, float)) and not isinstance(when, bool) else self._text(when)
            rank = position if row.get("rank_from_order") else _int(f.get("rank"))
            out.append(ScoreRow(self._text(f.get("team")), _int(f.get("points")), rank,
                                self._ident(f.get("team_id")), _int(f.get("solves")), when))
        count = _int(mapping_mod.get(payload, row["team_count"])) if row.get("team_count") else None
        ours, position = None, None
        spec = row.get("our_team") or {}
        if spec.get("id"):
            our_id = self._ident(mapping_mod.get(payload, spec["id"]))
            if our_id is not None:
                ours = Team(our_id, self._text(mapping_mod.get(payload, spec["name"])) if spec.get("name") else None)
            position = _int(mapping_mod.get(payload, spec["position"])) if spec.get("position") else None
        return Scores(out, count, ours, position)

    def _parse_my_teams(self, payload) -> list[Team]:
        row = self.mapping.rows["my_teams"]
        items = self._list("my_teams", payload)
        for i, item in enumerate(items):
            if not _usable_id(raw := _lookup(item, row["fields"]["id"])):
                error = self._mismatch("my_teams", f"{row.get('list', '')}[{i}].{row['fields']['id']}", "an id", raw)
                self._reply_seen("my_teams", str(error))
                raise error
        self._reply_seen("my_teams")
        return [Team(self._ident(f.get("id")), self._text(f.get("name")))
                for f in (self._fields("my_teams", item) for item in items)]

    def _check_status(self, payload) -> None:
        """``container_status`` without an error object, strictly: ``status`` a string; when it is the ready value,
        ``hostname`` a non-empty string and ``ports`` a non-empty list of port numbers. Else ``ReplyMismatch``."""
        row = self.mapping.rows["container_status"]
        state = _lookup(payload, row["state"]) if isinstance(payload, dict) and row.get("state") else _MISSING
        checks = [(row.get("state"), state, "a string", isinstance(state, str))]
        if isinstance(state, str) and row.get("ready") and state.strip().lower() == str(row["ready"]).lower():
            host = _lookup(payload, row["host"]) if row.get("host") else _MISSING
            ports = _lookup(payload, row["port"]) if row.get("port") else _MISSING
            checks += [(row.get("host"), host, "a non-empty string", isinstance(host, str) and bool(host.strip())),
                       (row.get("port"), ports, "a non-empty list of port numbers",
                        isinstance(ports, list) and bool(ports) and all(_port(p) for p in ports))]
        for path, value, kind, good in checks:
            if not good:
                error = self._mismatch("container_status", path or "", kind, value)
                self._reply_seen("container_status", str(error))
                raise error
        self._reply_seen("container_status")

    def _parse_container(self, method: str, payload) -> ContainerStatus:
        if method == "container_status":
            self._check_status(payload)
        row = self.mapping.rows[method]
        value = lambda key: mapping_mod.get(payload, row[key]) if row.get(key) and isinstance(payload, dict) else None
        state, target = value("state"), value("target")
        ready = row.get("ready")
        if target is None and row.get("host") and (ready is None or str(state or "").strip().lower() == str(ready).lower()):
            host, ports = value("host"), value("port")
            ports = ports if isinstance(ports, list) else [ports] if ports is not None else []
            ports = [p for p in (_int(p) for p in ports) if p is not None and 0 < p < 65536]
            if isinstance(host, str) and host.strip() and ports:
                target = "\n".join(f"{host.strip()}:{port}" for port in ports)
            elif host and ready is None:
                target = host
        message = value("message")
        return ContainerStatus(self._text(state), self._text(target) if target else None, self._text(message))

    def _stopped(self, error: ErrorReply) -> ContainerStatus:
        """``container_status``'s 404: no container runs for the challenge (seen 2026-11-17)."""
        if error.status_code != 404:
            raise error
        self._reply_seen("container_status")  # HTB's "not running" answer is a reply that passes
        return ContainerStatus("stopped", None, str(error))

    def _already_stopped(self, error: ErrorReply) -> ContainerStatus:
        """``container_stop``'s error object for "nothing runs" (the row's ``already_stopped``: its status code and a
        phrase of HTB's text, seen 2026-11-17 as 403 "You haven't started this container yet.") is success: state
        ``stopped``. Any other error is raised."""
        rule = self.mapping.rows["container_stop"].get("already_stopped") or {}
        fold = lambda text: " ".join(str(text).lower().replace("\u2019", "'").replace("have not", "haven't").split())
        if rule.get("says") and error.status_code == rule.get("status_code") and fold(rule["says"]) in fold(error):
            return ContainerStatus("stopped", None, str(error))
        raise error


# --- downloads ---

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # every redirect comes back as an HTTPError; fetch() decides whether to follow it


_OPENER = urllib.request.build_opener(_NoRedirect)


def _download_allowed(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" or (parts.scheme == "http" and (parts.hostname or "") in LOOPBACK)


def fetch(url: str, dest_dir, name: str | None, redactor: Redactor, *, fallback: str = "download",
          cap_bytes: int = DOWNLOAD_CAP, timeout: float = DOWNLOAD_TIMEOUT_S) -> str:
    """Download ``url`` into ``dest_dir`` with a plain request (no Authorization header), https only (http only to
    loopback, for tests), at most 3 redirects, at most ``cap_bytes``, through a unique temp file and an atomic rename.
    Returns the saved file name. Errors name only the host; the URL is registered with ``redactor``."""
    redactor.add(url)
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    problem, saved = _fetch(url, dest, name, redactor, fallback, cap_bytes, timeout)
    if problem is not None:  # raised outside every except block, so no exception chain carries the URL
        raise HTBError(redactor.capped(problem))
    return saved


def _fetch(url, dest, name, redactor, fallback, cap_bytes, timeout) -> tuple[str | None, str | None]:
    current = url
    host = urllib.parse.urlsplit(current).hostname or "?"
    for hop in range(MAX_REDIRECTS + 1):
        if not _download_allowed(current):
            return f"download from {host} refused: only https links are fetched", None
        request = urllib.request.Request(current, headers={"User-Agent": "sapper"})
        try:
            response = _OPENER.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            location = error.headers.get("Location") if error.code in (301, 302, 303, 307, 308) else None
            error.close()
            if location is None:
                return f"download from {host} failed: HTTP {error.code}", None
            if hop == MAX_REDIRECTS:
                return f"download from {host} failed: more than {MAX_REDIRECTS} redirects", None
            current = urllib.parse.urljoin(current, location)
            redactor.add(current)
            host = urllib.parse.urlsplit(current).hostname or "?"
            continue
        except (urllib.error.URLError, OSError, ValueError) as error:
            reason = getattr(error, "reason", error)
            return f"download from {host} failed: {type(reason).__name__}", None
        try:
            with response:
                return _save(response, current, dest, name, fallback, cap_bytes, host)
        except (OSError, ValueError) as error:
            return f"download from {host} failed: {type(error).__name__}", None
    return f"download from {host} failed: more than {MAX_REDIRECTS} redirects", None


def _save(response, url, dest: Path, name, fallback, cap_bytes, host) -> tuple[str | None, str | None]:
    length = _int(response.headers.get("Content-Length"))
    if length is not None and length > cap_bytes:
        return f"download from {host} refused: larger than the {cap_bytes}-byte cap", None
    if not name:
        disposition = response.headers.get_param("filename", header="Content-Disposition")
        if isinstance(disposition, tuple):  # an RFC 2231 encoded name
            disposition = collapse_rfc2231_value(disposition)
        name = disposition or urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1]
    final = safe_name(name, fallback)
    fd, tmp = tempfile.mkstemp(prefix=".part-", dir=dest)  # O_CREAT|O_EXCL, mode 0600
    try:
        total = 0
        with os.fdopen(fd, "wb") as out:
            while chunk := response.read(1 << 20):
                total += len(chunk)
                if total > cap_bytes:
                    os.unlink(tmp)
                    return f"download from {host} refused: larger than the {cap_bytes}-byte cap", None
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        if length is not None and total != length:  # urllib returns a premature EOF as a short, clean read
            os.unlink(tmp)
            return f"download from {host} failed: incomplete ({total} of {length} bytes)", None
        os.replace(tmp, dest / final)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return None, final


# --- clients ---

class DisabledClient:
    """No HTB: client ``none``, or a real client without a usable token. Every method raises ``Unavailable``."""

    def __init__(self, kind: str, reason: str, redactor: Redactor | None = None):
        self.kind, self.state = kind, "down"
        self.redactor = redactor or Redactor()
        self.reason = self.redactor.capped(reason)

    def __repr__(self) -> str:
        return f"<DisabledClient {self.kind}: {self.reason}>"

    def _unavailable(self, *_args, **_kwargs):
        raise Unavailable(self.reason)

    tools = events = details = challenge_solves = team_solves = all_solves = scores = my_teams = _unavailable
    download = container_start = container_stop = container_status = submit = _unavailable


class RealClient(Replies):
    kind = "real"

    def __init__(self, token: Secret, *, url: str | None = None, mapping: mapping_mod.Mapping | None = None,
                 event_id=None, team_id=None, redactor: Redactor | None = None, connect_s: float = CONNECT_S,
                 read_s: float = READ_S, deadline_s: float = DEADLINE_S, download_cap: int = DOWNLOAD_CAP,
                 keep_session: bool = True):
        self._token = token
        self.url = url or os.environ.get("SAPPER_HTB_MCP_URL") or HTB_MCP_URL
        self.mapping = mapping or mapping_mod.load()
        self.event_id, self.team_id = event_id, team_id
        self._event_team: dict[str, object] = {}   # event id -> our team id, from the last details
        self._my_team = None                       # Get My Teams' only team, once known
        self.redactor = redactor or Redactor()
        self.redactor.add(token.reveal())
        install_redaction(self.redactor)  # before any transport activity: SDK log records carry tokens and flags
        self.connect_s, self.read_s, self.deadline_s, self.download_cap = connect_s, read_s, deadline_s, download_cap
        self._lock = threading.Lock()
        self.keep_session, self.reconnects = keep_session, 0   # reconnects: kept sessions dropped on an error
        self._kept_lock, self._loop, self._keeper = threading.Lock(), None, None
        self._tools: list[dict] | None = None
        self.checks: dict[str, str | None] = dict(self.mapping.disabled)
        self.reply_mismatches: dict[str, str] = {}  # method -> its latest reply's mismatch (Replies._reply_seen)
        self.state, self.reason = "ok", None
        self._set_state()

    def __repr__(self) -> str:
        return f"<RealClient {self.url} token=<htb token> state={self.state}>"

    def _set_state(self) -> None:
        problems = [reason for reason in self.checks.values() if reason]
        if problems:
            self.state, self.reason = "mapping_mismatch", self.redactor.capped("; ".join(problems))
        else:
            self.state, self.reason = "ok", None

    # -- transport --

    async def _session(self, tool: str | None, arguments: dict | None, phase: dict, responses: list,
                       prelist: bool = False, hold=None):
        import httpx2
        from mcp import ClientSession, types
        from mcp.client.streamable_http import streamable_http_client
        from mcp.shared._httpx_utils import create_mcp_http_client

        async def record(response):  # status and Retry-After of each POST, by JSON-RPC method
            try:
                method = json.loads(response.request.content or b"null").get("method")
            except (ValueError, AttributeError, TypeError):
                method = None
            responses.append((method, response.status_code, response.headers.get("retry-after")))

        async def list_all(session):
            tools, cursor = [], None
            while True:
                page = await session.list_tools(params=types.PaginatedRequestParams(cursor=cursor) if cursor else None)
                tools.extend(page.tools)
                cursor = page.next_cursor
                if not cursor:
                    return tools

        http = create_mcp_http_client(headers={"Authorization": f"Bearer {self._token.reveal()}"},
                                      timeout=httpx2.Timeout(self.connect_s, read=self.read_s))
        http.event_hooks = {"request": [], "response": [record]}
        http._transport = _Boundary(http._transport, phase)  # every request goes through _transport or a mount
        http._mounts = {pattern: _Boundary(t, phase) if t is not None else None for pattern, t in http._mounts.items()}
        async with http:
            async with streamable_http_client(self.url, http_client=http) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=self.read_s) as session:
                    await session.initialize()
                    if hold is not None:  # the kept session: lent to _kept until its task is cancelled
                        return await hold(session)
                    if tool is None:
                        return await list_all(session)
                    if prelist:  # call_tool lists tools after the reply to check output schemas; do it before send
                        await list_all(session)
                    return await session.call_tool(tool, arguments)  # _Boundary sets phase["sent"]

    def _run(self, tool, arguments, phase, responses, prelist: bool = False):
        return asyncio.run(asyncio.wait_for(self._session(tool, arguments, phase, responses, prelist), self.deadline_s))

    def _kept(self, tool, arguments, responses, replay: bool = True):
        """The call on the kept session (opened on first use); on any error the session is dropped (its task
        cancelled), ``reconnects`` grows and the call is made once on a fresh session. Without ``replay`` (a container
        start or stop) a call already sent on the kept session is not made again: its error is raised."""
        with self._kept_lock:
            sent = False
            try:
                if self._loop is None:
                    self._loop = asyncio.new_event_loop()
                    threading.Thread(target=self._loop.run_forever, name="htb-session", daemon=True).start()
                if self._keeper is None:
                    ready = concurrent.futures.Future()

                    async def hold(session):
                        ready.set_result(session)
                        await asyncio.Event().wait()
                    opened = self._session(None, None, {}, [], hold=hold)
                    self._keeper = asyncio.run_coroutine_threadsafe(opened, self._loop)
                    self._keeper.add_done_callback(lambda _done: ready.cancel())  # failed to open (or dropped)
                    self._session_kept = ready.result(self.deadline_s)
                call = asyncio.wait_for(self._session_kept.call_tool(tool, arguments), self.deadline_s)
                sent = True
                return asyncio.run_coroutine_threadsafe(call, self._loop).result()
            except (Exception, asyncio.CancelledError):
                if self._keeper is not None:
                    self._keeper.cancel()
                self._keeper = None
                self.reconnects += 1
                if sent and not replay:
                    raise
        return self._run(tool, arguments, {}, responses)

    def _describe(self, error: BaseException, responses: list) -> str:
        leaves, stack = [], [error]
        while stack:
            item = stack.pop()
            if isinstance(item, BaseExceptionGroup):
                stack.extend(item.exceptions)
            else:
                leaves.append(item)
        parts = []
        for leaf in leaves:
            text = f"{type(leaf).__name__}: {leaf}".rstrip(": ") if str(leaf) else type(leaf).__name__
            if text not in parts:
                parts.append(text)
        statuses = [s for _m, s, _r in responses if s >= 400]
        prefix = f"HTTP {statuses[-1]}; " if statuses else ""
        return self.redactor.capped(f"HTB call failed: {prefix}{'; '.join(parts)}")

    # -- tools and the mapping check --

    def tools(self) -> list[dict]:
        responses: list = []
        try:
            raw = self._run(None, None, {}, responses)
        except (Exception, asyncio.CancelledError) as error:
            text = self._describe(error, responses)
            with self._lock:
                self.state, self.reason = "down", text
            raise HTBError(text) from None
        tools = [strip_url_queries(self.redactor.redact_obj({"name": t.name, "description": t.description,
                                                             "input_schema": t.input_schema})) for t in raw]
        with self._lock:
            self._tools = tools
            self.checks = mapping_mod.check(self.mapping, tools)
            self._set_state()
        return tools

    def _ready(self, method: str) -> dict:
        """The method's mapping row, after the tools/list check; raises if the method is disabled."""
        if method not in mapping_mod.PARAMS:
            raise HTBError(self.redactor.capped(f"{method!r} is not an HTB client method"))  # Join CTF Event and raw tools are never called
        if method in self.mapping.disabled:  # disabled when the mapping was loaded: no need to ask HTB
            raise MappingMismatch(self.mapping.disabled[method])
        if self._tools is None:
            self.tools()
        reason = self.checks.get(method)
        if reason:
            raise MappingMismatch(reason)
        return self.mapping.rows[method]

    def _validate(self, method: str, arguments: dict) -> None:
        """Refuse arguments that HTB's advertised input schema rejects (types included), before anything is sent."""
        import jsonschema
        from referencing import Registry
        from referencing.exceptions import Unresolvable

        tool = self.mapping.rows[method]["tool"]
        offered = next((t for t in self._tools or [] if t.get("name") == tool), None)
        schema = (offered or {}).get("input_schema") or {}
        try:
            cls = jsonschema.validators.validator_for(schema)
            cls.check_schema(schema)
            # An explicit empty registry, as the SDK does for output schemas: a $ref resolves within the schema
            # document (and the bundled metaschemas) or not at all, never by fetching a URL.
            error = jsonschema.exceptions.best_match(cls(schema, registry=Registry()).iter_errors(arguments))
        except jsonschema.exceptions.SchemaError:
            raise MappingMismatch(mapping_mod.mismatch(method, tool, "its input schema is not valid JSON Schema")) from None
        except Unresolvable:
            raise MappingMismatch(mapping_mod.mismatch(method, tool, "its input schema has an unresolvable $ref")) from None
        except Exception as failure:  # any other validator-side failure: refuse, never raise out of submit()
            what = f"its input schema could not be checked ({type(failure).__name__})"
            raise MappingMismatch(mapping_mod.mismatch(method, tool, what)) from None
        if error is not None:  # name the argument and the rule, never the value (it may be the flag)
            where = ".".join(str(p) for p in error.absolute_path)
            rule = f"{error.validator} {json.dumps(error.validator_value, default=str)}"
            what = f"argument {where!r} fails its input schema ({rule})" if where else f"arguments fail its input schema ({error.validator})"
            raise MappingMismatch(self.redactor.capped(mapping_mod.mismatch(method, tool, what)))

    def _arguments(self, method: str, values: dict) -> dict:
        row = self.mapping.rows[method]
        arguments = {row["args"][name]: value for name, value in values.items()}
        for name, htb_name in row.get("context", {}).items():
            if name == "event_id":
                if self.event_id is None:
                    raise HTBError(self.redactor.capped(f"{method} needs the event id; the controller has not set it"))
                arguments[htb_name] = self.event_id
            else:
                arguments[htb_name] = self._team_id()
        self._validate(method, arguments)
        return arguments

    def _team_id(self):
        """The team the controller named, else the one the event's last details named (``participating_team``),
        else Get My Teams' only team."""
        if self.team_id is not None:
            return self.team_id
        known = self._event_team.get(str(self.event_id))
        if known is not None:
            return known
        if self._my_team is None:
            teams = self.my_teams()
            if len(teams) != 1:
                raise HTBError(self.redactor.capped(f"cannot tell the team: Get My Teams lists {len(teams)} team(s)"))
            self._my_team = teams[0].id
        return self._my_team

    @staticmethod
    def _payload(result) -> tuple[object, str]:
        texts = [c.text for c in result.content or [] if getattr(c, "type", None) == "text"]
        text = "\n".join(texts)
        if result.structured_content is not None:
            return result.structured_content, text
        if len(texts) == 1:
            try:
                return json.loads(texts[0]), text
            except ValueError:
                pass
        return text, text

    @classmethod
    def _error_object(cls, result) -> dict | None:
        """HTB's error object in the reply (``error_object``), in structuredContent or in the JSON text: a tool whose
        output is wrapped (``{"result": ...}``) still carries the object as its text."""
        payload, text = cls._payload(result)
        found = error_object(payload)
        if found is None and payload is not text:
            try:
                found = error_object(json.loads(text))
            except ValueError:
                pass
        return found

    def _call(self, method: str, **values):
        """Call the method's mapped tool; the parsed reply (structuredContent, else JSON text, else text). An error
        object from HTB raises ``ErrorReply``."""
        from mcp import types

        row = self._ready(method)
        arguments = self._arguments(method, values)
        responses: list = []
        try:
            if self.keep_session:
                result = self._kept(row["tool"], arguments, responses,
                                    replay=method not in ("container_start", "container_stop"))
            else:
                result = self._run(row["tool"], arguments, {}, responses)
        except (Exception, asyncio.CancelledError) as error:
            retry = next((retry_after_seconds(r) for _m, s, r in reversed(responses) if r), None)
            raise HTBError(self._describe(error, responses), retry) from None
        if not isinstance(result, types.CallToolResult):
            raise HTBError(self.redactor.capped(f"{method}: HTB answered with an unexpected result"))
        refused = self._error_object(result)
        if refused is not None:
            raise self._error_reply(method, refused)
        if result.is_error:
            raise HTBError(self.redactor.capped(f"{method}: HTB answered with an error or an unexpected result"))
        return self._payload(result)[0]

    # -- the interface --

    def events(self) -> list[Event]:
        return self._parse_events(self._call("events"))

    def details(self, event_id) -> EventDetails:
        return self._parse_details(event_id, self._call("details", event_id=event_id))

    def challenge_solves(self, htb_id) -> int | None:
        return self._parse_challenge_solves(self._call("challenge_solves", htb_id=htb_id))

    def team_solves(self, event_id) -> TeamSolves:
        return self._parse_team_solves(self._call("team_solves", event_id=event_id))

    def all_solves(self, event_id) -> list[dict]:
        """Every team's solves in the event: ``{team_id, team_name, challenge_id, challenge_name, challenge_category,
        at}`` each (HTB names the challenge, not its id: ``challenge_id`` is null)."""
        return self._parse_all_solves(self._call("all_solves", event_id=event_id))

    def scores(self, event_id) -> Scores:
        return self._parse_scores(self._call("scores", event_id=event_id))

    def my_teams(self) -> list[Team]:
        return self._parse_my_teams(self._call("my_teams"))

    def download(self, htb_id, dest_dir) -> list[str]:
        payload = self._call("download", htb_id=htb_id)
        row = self.mapping.rows["download"]
        url = mapping_mod.get(payload, row["url"])
        if not isinstance(url, str) or not url.startswith(("https://", "http://")):
            found = set(_https_strings(payload))  # unmapped key, bare string or nested: exactly one https link
            if len(found) != 1:
                raise HTBError(self.redactor.capped(f"download: no link in HTB's reply ({_shape(payload)})"))
            url = found.pop()
        self.redactor.add(url)
        name = mapping_mod.get(payload, row["filename"]) if row.get("filename") else None
        return [fetch(url, dest_dir, name if isinstance(name, str) else None, self.redactor,
                      fallback=safe_name(f"htb-{htb_id}", "download"), cap_bytes=self.download_cap)]

    def container_start(self, htb_id) -> ContainerStatus:
        return self._parse_container("container_start", self._call("container_start", htb_id=htb_id))

    def container_stop(self, htb_id) -> ContainerStatus:
        try:
            return self._parse_container("container_stop", self._call("container_stop", htb_id=htb_id))
        except ErrorReply as error:
            return self._already_stopped(error)

    def container_status(self, htb_id) -> ContainerStatus:
        try:
            return self._parse_container("container_status", self._call("container_status", htb_id=htb_id))
        except ErrorReply as error:
            return self._stopped(error)

    def submit(self, htb_id, flag: str) -> SubmitResult:
        from mcp import types

        self.redactor.add(flag)
        try:  # everything before the tools/call request leaves: not_sent
            row = self._ready("submit")
            arguments = self._arguments("submit", {"htb_id": htb_id, "flag": flag})
        except HTBError as error:
            return SubmitResult("not_sent", None, self.redactor.capped(str(error)), error.retry_after)
        phase, responses = {"sent": False}, []
        try:
            result = self._run(row["tool"], arguments, phase, responses, prelist=True)
        except (Exception, asyncio.CancelledError) as error:
            text = self._describe(error, responses)
            if not phase["sent"]:
                return SubmitResult("not_sent", None, text, None)
            calls = [(s, r) for m, s, r in responses if m == "tools/call"]
            status, retry = calls[-1] if calls else (None, None)
            timed_out = _has(error, (TimeoutError, asyncio.TimeoutError)) or "timed out" in text
            no_reply = status is None or status >= 500 or status in (401, 403, 429) or timed_out
            return SubmitResult("unknown", "no_reply" if no_reply else "unparsed_reply", text, retry_after_seconds(retry))
        if not isinstance(result, types.CallToolResult):
            return SubmitResult("unknown", "unparsed_reply", "HTB answered with an unexpected result type")
        payload, text = self._payload(result)
        refused = self._error_object(result)
        if refused is not None:
            # An error object comes back on the tools/call reply, so the submission reached HTB's MCP server and was
            # passed upstream: none of these is not_sent (resending could double-submit a flag HTB did judge).
            # 401/403 and anything unclassified: HTB may have refused before judging or after; we cannot tell, so
            # unknown/unparsed_reply. 429 and 5xx are upstream failures to answer: unknown/no_reply, which the gate
            # reconciles (team solves) before it may send once more, not before retry_after. Never a verdict.
            error = self._error_reply("submit", refused)
            code = refused["status_code"]
            kind = "no_reply" if code == 429 or code >= 500 else "unparsed_reply"
            return SubmitResult("unknown", kind, str(error), error.retry_after)
        if result.is_error:
            return SubmitResult("unknown", "unparsed_reply", self.redactor.capped(f"HTB reported an error: {text}"))
        outcome = verdict(self.mapping, payload, text, flag)
        message = mapping_mod.get(payload, row["message_key"]) if row.get("message_key") and isinstance(payload, dict) else None
        shown = message if isinstance(message, str) else text
        if outcome is None:
            return SubmitResult("unknown", "unparsed_reply", self.redactor.capped(f"no clear verdict: {shown}"))
        return SubmitResult(outcome, None, self.redactor.capped(shown))


class _Boundary:
    """An httpx2 transport wrapper that decides whether the submit ``tools/call`` request may have left.

    ``phase["sent"]`` turns true once a ``tools/call`` request has reached the inner transport, unless that attempt
    failed while establishing its connection (connect error, connect timeout, pool timeout: no byte of it was
    written). Any other outcome (a response, a write or read error, a cancel) may have transmitted it; a redirect hop
    follows a request that was sent, so ``sent`` never goes back to false."""

    def __init__(self, inner, phase: dict):
        self._inner, self._phase = inner, phase

    async def handle_async_request(self, request):
        is_call = False
        if request.method == "POST":
            try:
                is_call = json.loads(request.content).get("method") == "tools/call"
            except Exception:  # cannot tell: assume it is the submission
                is_call = True
        if not is_call:
            return await self._inner.handle_async_request(request)
        import httpx2

        try:
            response = await self._inner.handle_async_request(request)
        except (httpx2.ConnectError, httpx2.ConnectTimeout, httpx2.PoolTimeout):
            raise
        except BaseException:
            self._phase["sent"] = True
            raise
        self._phase["sent"] = True
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def __aenter__(self):
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, *exc) -> None:
        await self._inner.__aexit__(*exc)


def _has(error: BaseException, types_: tuple) -> bool:
    if isinstance(error, types_):
        return True
    if isinstance(error, BaseExceptionGroup):
        return any(_has(e, types_) for e in error.exceptions)
    return False


def make_client(kind: str | None = None, **options) -> Client:
    """``real`` (default), ``fake`` (or ``SAPPER_HTB_CLIENT=fake``) or ``none``. A real client without a usable token
    file comes back as a ``DisabledClient`` in state ``down`` whose reason names the file and the fix."""
    kind = kind or os.environ.get("SAPPER_HTB_CLIENT") or "real"
    if kind == "none":
        return DisabledClient("none", "HTB MCP is disabled (client none)")
    if kind == "fake":
        from .fake import FakeClient
        return FakeClient(**options)
    if kind != "real":
        raise ValueError(f"unknown HTB client {kind!r} (real, fake or none)")
    try:
        token = read_token()
    except TokenError as error:
        return DisabledClient("real", str(error))
    return RealClient(token, **options)
