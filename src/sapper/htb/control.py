"""Talking to a running HTB controller (Plan 008): the client side of ``<event>/control.sock``.

``call(op, args, by="cli", event=None, timeout=None)`` sends one request ``{"id", "op", "args", "by"}`` as a JSON line
and returns the reply ``{"id", "ok", "message", "data"}``. The socket is found through
``<data>/runs/htb/current.json`` (written by ``sapper htb serve``) unless ``event`` names the event. On a timeout the
same request id is sent once more (the controller answers a repeated id with its stored ack, so nothing happens
twice); a socket that is absent or refuses raises ``ControllerDown`` (nothing is queued while the controller is
down). ``read_state(event=None)`` reads ``state.json`` for a status when the controller is down.
``public(value, names)`` is a reply as the chat may see it: every internal name in ``names`` (lane ids, model ids:
``config.Settings.public_names``, or ``state.json``'s ``lanes``) replaced by its display name, in every string and key.

The CLI (``sapper htb ...``) and the MCP server (``sapper htb mcp``) use this module.
"""

from __future__ import annotations

import fcntl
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


def public(value, names: dict[str, str]):
    """``value`` with every whole occurrence of a key of ``names`` (not part of a longer ``A-Z a-z 0-9 _ -`` word)
    replaced by its value, in every string and dict key at any depth."""
    names = {k: v for k, v in names.items() if k and k != v}
    if not names:
        return value
    pattern = re.compile(r"(?<![A-Za-z0-9_-])(" + "|".join(map(re.escape, sorted(names, key=len, reverse=True)))
                         + r")(?![A-Za-z0-9_-])")

    def walk(item):
        if isinstance(item, str):
            return pattern.sub(lambda m: names[m.group(1)], item)
        if isinstance(item, dict):
            return {walk(k) if isinstance(k, str) else k: walk(v) for k, v in item.items()}
        if isinstance(item, (list, tuple)):
            return [walk(v) for v in item]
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
