"""Talking to a running HTB controller (Plan 008): the client side of ``<event>/control.sock``.

``call(op, args, by="cli", event=None, timeout=None)`` sends one request ``{"id", "op", "args", "by"}`` as a JSON line
and returns the reply ``{"id", "ok", "message", "data"}``. The socket is found through
``<data>/runs/htb/current.json`` (written by ``sapper htb serve``) unless ``event`` names the event. On a timeout the
same request id is sent once more (the controller answers a repeated id with its stored ack, so nothing happens
twice); a socket that is absent or refuses raises ``ControllerDown`` (nothing is queued while the controller is
down). ``read_state(event=None)`` reads ``state.json`` for a status when the controller is down.
``public(value, names, keep=())`` is a reply as the chat may see it: its lane-id fields as display names and the
internal names in its human-facing text replaced, field by field (the rule table is in its docstring); opaque data
(flag values, ids, names, targets, HTB's own data, every key) is never changed. ``replace_tokens(text, names, keep)``
is the whole-token replacement it and the controller's persisted text (``events.jsonl``, ``state.json``) share.

The CLI (``sapper htb ...``) and the MCP server (``sapper htb mcp``) use this module.
"""

from __future__ import annotations

import fcntl
import functools
import json
import os
import re
import socket
import time
import uuid
from datetime import datetime
from pathlib import Path

from .. import paths

TIMEOUT_S = 30.0
SLOW_TIMEOUT_S = 150.0          # htb_info waits on HTB (the client's own deadline is 120 s)
HEARTBEAT_STALE_S = 10.0
MAX_REPLY = 64 << 20


class ControllerDown(RuntimeError):
    """No controller answers on the event's socket."""


# Keys whose value is one lane id (a machine field): shown as the lane's display name.
LANE_FIELDS = frozenset({"lane", "from_lane", "to_lane", "last_lane"})
# Keys whose value is a list of lane ids (or, for ``lanes``, ``{id, display, agent}`` records): each one shown.
LANE_LISTS = frozenset({"lanes", "chain"})
# Keys whose value is text the controller writes for a person: internal names in it replaced as whole tokens.
TEXT_FIELDS = frozenset({"message", "text", "why", "last_note", "last_end"})
# Keys whose value is opaque data: never changed, and every string under them is protected inside text fields.
OPAQUE_FIELDS = frozenset({"value", "id", "challenge", "attempt_id", "flag_id", "command_id", "htb_id", "name",
                           "description", "target", "file", "files", "host", "hostname", "next_attempt_id",
                           "operation_id", "result", "reason", "note", "category", "htb_category"})
_TOKEN = r"(?<![A-Za-z0-9_-])({})(?![A-Za-z0-9_-])"


@functools.lru_cache(maxsize=16)
def _pattern(names: tuple) -> re.Pattern | None:
    keys = sorted((k for k, v in names if k and k != v), key=len, reverse=True)
    return re.compile(_TOKEN.format("|".join(map(re.escape, keys)))) if keys else None


def replace_tokens(text: str, names: dict[str, str], keep=()) -> str:
    """``text`` with every whole occurrence of a key of ``names`` (not part of a longer ``A-Z a-z 0-9 _ -`` word)
    replaced by its value, except where the occurrence overlaps an occurrence of a string of ``keep`` (opaque data
    quoted in the text: a challenge id or name, a target, ...). ``keep`` may be a callable giving them (asked only
    when something would be replaced)."""
    pattern = _pattern(tuple(sorted(names.items()))) if names else None
    if pattern is None or not isinstance(text, str) or not pattern.search(text):
        return text
    spans = []
    for item in (keep() if callable(keep) else keep):
        if isinstance(item, str) and item:
            at = text.find(item)
            while at >= 0:
                spans.append((at, at + len(item)))
                at = text.find(item, at + 1)

    def swap(match):
        if any(a < match.end() and match.start() < b for a, b in spans):
            return match.group(0)
        return names[match.group(1)]

    return pattern.sub(swap, text)


def _lane_list(key) -> bool:
    return key in LANE_LISTS or (isinstance(key, str) and key.startswith("chain."))


def opaque_strings(value, opaque: bool = False, key=None) -> set[str]:
    """Every string in ``value`` under an ``OPAQUE_FIELDS`` key (at any depth): what ``public`` never changes. A
    lane record's ``id`` (in a ``lanes`` list) is a lane id, not opaque."""
    out: set[str] = set()
    if isinstance(value, str):
        if opaque:
            out.add(value)
    elif isinstance(value, dict):
        lane_record = not opaque and key == "lanes"
        for k, item in value.items():
            if not (lane_record and k == "id"):
                out |= opaque_strings(item, opaque or k in OPAQUE_FIELDS, k)
    elif isinstance(value, (list, tuple)):
        for item in value:
            out |= opaque_strings(item, opaque, key)
    return out


def public(value, names: dict[str, str], keep=()):
    """``value`` (a reply, or a ``state.json``) as the chat may see it, translated by field. ``names`` maps internal
    names to what is shown (lane id -> display name, vendor model id -> its short tag: ``Settings.public_names``,
    or ``state_names``); ``keep`` are more opaque strings to protect in text (the request's arguments, the known
    challenge ids, names and targets).

    =============================================  =========================================================
    field (key, at any depth)                      what happens
    =============================================  =========================================================
    ``lane``, ``from_lane``, ``to_lane``,          a lane id becomes its display name (exact value only;
    ``last_lane``                                  anything else is left as it is)
    ``lanes``, ``chain``, ``chain.<category>``     each lane id in the list becomes its display name; a
                                                   ``{id, display, agent}`` record's ``id`` too
    ``message``, ``text``, ``why``,                lane ids and model ids replaced as whole tokens, except
    ``last_note``, ``last_end``                    inside any opaque string (below, or in ``keep``) quoted
                                                   in the text
    ``value``, ``id``, ``challenge``,              never changed, nor anything under them (``result``: HTB's
    ``attempt_id``, ``flag_id``, ``command_id``,   own data in ``htb_info``; flag records' ``value`` and
    ``htb_id``, ``name``, ``description``,         ``reason``), and protected where quoted in text
    ``target``, ``reason``, ``note``, files,
    ``category``, ``htb_category``, ...
    every other field                              unchanged (strings are not scanned)
    every key                                      never changed
    =============================================  =========================================================

    The lane fields are the real translation: the controller writes display names into its own text at the source
    (``Controller._show``) and passes all persisted text through ``replace_tokens`` (``state.Store.log_event``). The
    text rule here is only the refusal to leak what that misses: old ``events.jsonl`` lines written before display
    names existed, and an adapter's or HTB's error text quoted in a reply message (``Refused``). It cannot change
    a quoted flag, challenge or target, which are protected spans; a worker's own words never reach these fields
    (flag values are only in ``value``, never in events)."""
    if not any(k and k != v for k, v in names.items()):
        return value
    protected: list = []

    def guarded():  # gathered once, and only when some text would change
        if not protected:
            protected.append(opaque_strings(value) | {s for s in (keep() if callable(keep) else keep)
                                                      if isinstance(s, str) and s})
        return protected[0]

    def lane(item):
        return names.get(item, item) if isinstance(item, str) else item

    def walk(item, key=None):
        if isinstance(item, dict):
            if key == "chain":  # category -> list of lanes
                return {k: [lane(x) for x in v] if isinstance(v, list) else v for k, v in item.items()}
            if key == "lanes":  # a lane record {id, display, agent}: its id is a lane id
                return {k: lane(v) if k == "id" else v for k, v in item.items()}
            return {k: (v if k in OPAQUE_FIELDS else walk(v, k)) for k, v in item.items()}
        if isinstance(item, (list, tuple)):
            if _lane_list(key):
                return [lane(x) if isinstance(x, str) else walk(x, key) for x in item]
            return [walk(x, key) for x in item]
        if isinstance(item, str):
            if key in LANE_FIELDS:
                return lane(item)
            if key in TEXT_FIELDS:
                return replace_tokens(item, names, guarded)
        return item

    return walk(value)


def state_names(state: dict | None) -> dict[str, str]:
    """``public``'s table from a ``state.json`` (its ``lanes`` list: id -> display)."""
    return {lane["id"]: lane["display"] for lane in (state or {}).get("lanes") or []
            if isinstance(lane, dict) and isinstance(lane.get("id"), str) and isinstance(lane.get("display"), str)}


def current_file() -> Path:
    return paths.data_dir() / "runs" / "htb" / "current.json"


def event_slug(event: str | None = None) -> str:
    """``event``, or the event of the last controller started on this machine (``current.json``)."""
    if event:
        return event
    try:
        return json.loads(current_file().read_text())["event"]
    except (OSError, ValueError, KeyError):
        raise ControllerDown("no HTB controller has run here yet; start one: uv run sapper htb serve --event <slug>"
                             ) from None


def socket_path(event: str | None = None) -> Path:
    return paths.htb_dir(event_slug(event)) / "control.sock"


def _send(path: Path, line: bytes, timeout: float) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        sock.sendall(line)
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(1 << 16)
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_REPLY:
                raise ControllerDown("the controller's reply is too large")
    if not data.strip():
        raise ControllerDown("the controller closed the connection without a reply")
    return json.loads(data)


def call(op: str, args: dict | None = None, by: str = "cli", event: str | None = None,
         timeout: float | None = None, request_id: str | None = None) -> dict:
    """One request to the controller; its reply. Raises ``ControllerDown`` when nothing answers."""
    path = socket_path(event)
    timeout = timeout if timeout is not None else (SLOW_TIMEOUT_S if op == "htb_info" else TIMEOUT_S)
    line = (json.dumps({"id": request_id or str(uuid.uuid4()), "op": op, "args": args or {}, "by": by}) + "\n").encode()
    for attempt in (1, 2):
        try:
            return _send(path, line, timeout)
        except socket.timeout:
            if attempt == 2:
                raise ControllerDown(f"the controller did not answer {op} within {timeout:.0f}s (twice)") from None
        except (FileNotFoundError, ConnectionRefusedError):
            raise ControllerDown(f"the controller is not running ({path} does not answer); start it: "
                                 f"uv run sapper htb serve --event {path.parent.name}") from None
    raise AssertionError("unreachable")


def _locked(event: str) -> bool:
    """True when a controller holds the event's lock."""
    try:
        fd = os.open(paths.htb_dir(event) / "controller.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


def read_state(event: str | None = None) -> dict:
    """``{"running": bool, "message": str, "state": dict | None}`` from ``state.json`` (no socket needed). The
    controller counts as not running when no process holds its lock or its heartbeat is older than 10 s."""
    slug = event_slug(event)
    try:
        state = json.loads((paths.htb_dir(slug) / "state.json").read_text())
    except (OSError, ValueError):
        return {"running": False, "message": f"no state for event {slug}: the controller has not run", "state": None}
    beat = (state.get("controller") or {}).get("heartbeat_at")
    when = datetime.fromtimestamp(beat).strftime("%Y-%m-%d %H:%M:%S") if beat else "never"
    if not _locked(slug) or beat is None or time.time() - beat > HEARTBEAT_STALE_S:
        return {"running": False, "message": f"controller not running (last heartbeat {when})", "state": state}
    return {"running": True, "message": f"controller running (heartbeat {when})", "state": state}
