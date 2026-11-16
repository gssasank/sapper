"""The HTB controller process (Plan 008, step B2): one challenge and one worker at a time, an automatic queue,
failover inside a turn, crash recovery and a Unix control socket.

``Controller(event, ...)`` takes ``flock`` on ``<event>/controller.lock`` (a second controller is refused with
``ControllerError``), builds the HTB client (``make_client``; a missing token or an unreachable HTB is client state
``down`` with a reason, never a refusal to start; the token is never put in ``os.environ``, a log or a file), the
``Store`` and the ``Gate``, and installs redaction. ``serve()`` recovers (below), opens ``<event>/control.sock``
(0600; never TCP), writes ``runs/htb/current.json`` (event, socket) and runs until SIGINT, SIGTERM or SIGHUP (or
``shutdown()``), which stops the running attempt (``run_attempt``'s ``finally`` kills the worker), joins every thread,
logs ``controller_stopped`` and returns 0. Threads:

- **driver**: turns and attempts (one challenge, one worker at a time);
- **socket**: accepts connections and hands each to a short handler thread (one JSON line in, one out), so it never
  waits on HTB or an attempt; ``challenge_import`` and ``container`` are acked at once with an operation id and run on
  their own thread (the result is an ``operation`` event);
- **gate**: ``Gate.run`` over the running attempt (candidate intake and sends);
- **heartbeat**: ``state.json`` on every change (a new event line) and at least every ``heartbeat_s`` (2 s);
- **probe**: while a challenge with a TCP target runs, a TCP connect to it every ``probe_s`` (20 s, 2 s timeout);
  ``target_ok`` turns false only after 3 failures in a row (``target_down``), true on a success (``target_up`` after a
  down), null with no TCP target or no probe yet, and is reset when the target or instance changes. Display only.

**Turns and the queue** (``htb.toml`` ``[queue]``). A turn is one challenge inside one time box (``time_box_s``; every
attempt of the turn, failover retries included; each attempt's limit is what is left of the box). The k-th turn of a
challenge starts on ``chain[k mod len(chain)]`` (lanes whose agent is in a vendor cooldown are skipped; a category
without a chain uses ``misc``'s). Inside a turn, when ``auto_failover`` (first match decides): (1) the gate says
solved → the turn ends ``solved``; (2) an owner ``hint``/``switch`` → the next attempt starts in the same turn; an
owner ``stop`` or on hold → ends ``owner_stopped`` / ``on_hold``; (3) ``rate_limited`` (even with ``refused``) → the
agent cools down until its reset time (``cooldown`` in the ledger, written first) and the turn goes on on the next
lane; (4) ``refused`` ``vendor``/``suspected`` with ``finished``/``error`` → one fresh attempt on the same lane if its
retry in this turn is unused (``retry_used`` written first), else the next lane; (5) ``timeout`` → ends; (6) an error
without a refusal → ends ``error`` (state ``needs_owner``; the queue still moves on); (7) ``finished`` → ends. No lane
left → ends ``chain_exhausted``. So a lane runs at most twice per turn. With ``auto_failover = false`` rules 3 and 4
end the turn. At a turn's end the gate has drained the last attempt, the container is stopped if one runs (a failure
is logged; the queue goes on) and the work folder is kept. The next challenge: eligible = unsolved, not on hold, not
``owner_stopped``, turns < ``max_turns_per_challenge`` (0 = no limit), has its files or can download them, has a
target or can start its container, and has a lane not in a cooldown; order = pinned first, fewest turns, most solves
(unknown last), fewest points (unknown last), id. Before a turn with a usable client: new challenges in HTB's event
details are imported (``auto_import``; solves and points refreshed at most every ``solves_refresh_s``), missing
files are downloaded and the container is started (a new instance: ``TARGET`` rewritten, queued flags of the old one
held ``stale_instance``). When only cooldowns block, the queue waits for the earliest reset (``queue_waiting``) and
goes on by itself; when nothing is eligible it is ``idle`` (``queue_idle``); it starts nothing at or after
``ends_at`` (a running attempt is stopped then) and nothing new while paused.

**Files.** ``ledger.jsonl`` is the controller's own record (never the worker-writable run folder); each line has
``type`` and ``at``: ``turn_started`` {challenge, turn_n, box_start, box_s, lanes, reason}, ``turn_ended`` {challenge,
turn_n, reason}, ``turn_resumed`` {challenge, turn_n}, ``attempt_started`` {attempt_id, challenge, lane, agent,
instance_n, reason, turn_n, note_sha256, deadline_at}, ``attempt_ended`` {attempt_id, challenge, lane, agent,
end_reason, refused, solved_by_gate, owner_stopped, stop}, ``reconciled`` {attempt_id, challenge, pids_killed,
leftover}, ``retry_used`` {challenge, lane, turn_n}, ``cooldown`` {agent, until, challenge}, ``owner_stopped`` /
``owner_cleared`` {challenge}, ``container`` {challenge, action, phase: begin|end, ok, by}, ``container_observed``
{challenge, state, target, instance_n}, ``instance`` {challenge, instance_n, target} (``Store.set_instance``),
``target_cleared`` {challenge}, ``queue`` {action, challenge}, ``imported`` {challenge, htb_id, has_files},
``downloaded`` {challenge, files}, ``files_copied`` {challenge, files}. ``commands.jsonl``: per command {id, op,
args_sha256, by, received_at}, then {id, ack, done_at} (never the arguments; read-only ops log only ok and message).

**Recovery** (before any attempt): every ``attempt_started`` without ``attempt_ended``/``reconciled``: its marked
processes are killed (``procs.kill_marked``) and must be gone (else no attempt starts and status says so),
``reconciled`` is logged (unmarked descendants cannot be ruled out), and the gate drains its candidates. An
interrupted container command: ``container_status`` is asked and recorded before any other container action (client
unusable → "outcome unknown: check the container"; the challenge's container actions wait for the owner's
``target``). Commands with no ack get an ``interrupted`` ack (nothing is re-run). Then, if ``auto_resume`` and the
open turn was not stopped by the owner (and its challenge is not solved or on hold), that turn resumes on its last
lane with what is left of its box, at most 3 resumes per challenge; otherwise it is closed (``controller_restart``).
Cooldowns, retries used and turn counts come from the ledger.

**Socket protocol** (``control.call`` is the client): request ``{"id", "op", "args", "by": "cli"|"mcp"}``, reply
``{"id", "ok", "message", "data"}``, one JSON line each. A repeated id with the same arguments returns the stored ack
(one effect); with other arguments it is refused. Ops: see ``Controller.OPS`` and each ``_op_*`` method.
"""

from __future__ import annotations

import dataclasses
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .. import agents, evaluate, paths, procs
from ..runner import HtbAttempt, new_attempt_id, run_attempt
from . import config
from .client import DisabledClient, HTBError, make_client
from .gate import Attempt, Gate, Refused
from .redact import Redactor, install as install_redaction
from .state import ID_RE, Store, append_jsonl, check_id, read_jsonl, write_in_dir, write_json_private, write_target
from .token import TokenError, read_token

reset_wait_s = evaluate.reset_wait_s  # seconds until a vendor's usage limit resets (tests shorten it)

PROBE_S, PROBE_TIMEOUT_S, PROBE_FAILS = 20.0, 2.0, 3
HEARTBEAT_S = 2.0
MAX_RESUMES = 3
PREP_BACKOFF_S = 120.0     # a failed download or container start: the challenge waits this long
DETAILS_EVERY_S = 30.0     # HTB's event details (imports) at most this often
CLIENT_RETRY_S = 60.0      # a client that went down is tried again this often
CONN_TIMEOUT_S = 10.0
MAX_LINE = 1 << 20
NOTE_CAP, TARGET_CAP = 2000, 200
DEFAULT_CATEGORY = "misc"
CATEGORY_ALIASES = {"reversing": "rev", "reverse engineering": "rev", "reverse": "rev", "cryptography": "crypto",
                    "binary exploitation": "pwn", "exploitation": "pwn", "web exploitation": "web",
                    "forensic": "forensics", "miscellaneous": "misc"}
READ_OPS = ("status", "events", "flags", "htb_info")
SIDE_EFFECT_OPS = ("start", "stop", "hint", "switch", "target", "container", "challenge_import", "flag_approve",
                   "flag_record")
HTB_INFO = ("events", "details", "scores", "team_solves", "container_status")
COMMAND_ID_RE = re.compile(r"[A-Za-z0-9-]{8,64}")
NOTES_TEMPLATE = """# Notes: {name}

Kept across attempts on this challenge. Read it first; keep it short and current.

## Facts

## Tried and failed

## Next idea

## Flags submitted
"""
_ENV_LOCK = threading.Lock()  # os.environ is process-wide: lane settings are applied only while an adapter is built


class ControllerError(RuntimeError):
    """The controller cannot start: another one holds the lock, or the event folder is not usable."""


@dataclass
class Turn:
    challenge: str
    turn_n: int                                   # 0 for the challenge's first turn
    box_start: float
    box_s: int
    order: list                                   # the turn's lanes, rotated so the first is chain[k mod len]
    tried: dict = field(default_factory=dict)     # lane -> attempts in this turn
    retried: set = field(default_factory=set)     # lanes whose block retry is used
    last_lane: str | None = None
    hint: str | None = None                       # the owner's latest note in this turn

    @property
    def deadline(self) -> float:
        return self.box_start + self.box_s


def normalise_category(text) -> str:
    value = re.sub(r"\s+", " ", str(text or "").strip().lower())
    return CATEGORY_ALIASES.get(value, value) or DEFAULT_CATEGORY


def host_port(target: str | None) -> tuple[str, int] | None:
    """The TCP endpoint a target names (``host:port``, ``host port``, ``nc host port``, ``http(s)://host[:port]``)."""
    words = str(target or "").split()
    if words[:1] == ["nc"]:
        words = words[1:]
    if not words:
        return None
    first = words[0]
    try:
        if "://" in first:
            url = urlsplit(first)
            host, port = url.hostname, url.port or (443 if url.scheme == "https" else 80)
        elif len(words) >= 2 and words[1].isdigit():
            host, port = first, int(words[1])
        elif first.count(":") == 1 and first.split(":")[1].isdigit():
            host, port = first.split(":")[0], int(first.split(":")[1])
        else:
            return None
    except ValueError:
        return None
    return (host, port) if host and 0 < port < 65536 else None


def project(value, redactor: Redactor):
    """A client result as plain JSON: dataclass fields only, strings redacted and capped."""
    if dataclasses.is_dataclass(value):
        return {f.name: project(getattr(value, f.name), redactor) for f in dataclasses.fields(value)}
    if isinstance(value, (list, tuple, set)):
        items = sorted(value, key=str) if isinstance(value, set) else value
        return [project(v, redactor) for v in items]
    if isinstance(value, str):
        return redactor.capped(value)
    return value if value is None or isinstance(value, (bool, int, float)) else redactor.capped(str(value))


def _version() -> str:
    try:
        out = subprocess.run(["git", "-C", str(Path(__file__).resolve().parents[3]), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _copy_into(directory: Path, name: str, source: Path) -> None:
    """Copy a controller-only file into a worker-writable folder without following a link planted there."""
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        temp = f".{name}.{secrets.token_hex(8)}.tmp"
        out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            with open(source, "rb") as src, os.fdopen(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.rename(temp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            try:
                os.unlink(temp, dir_fd=dfd)
            except OSError:
                pass
            raise
    finally:
        os.close(dfd)


def _connect(endpoint: tuple[str, int], timeout: float) -> bool:
    try:
        with socket.create_connection(endpoint, timeout=timeout):
            return True
    except OSError:
        return False


class Controller:
    OPS = ("status", "events", "flags", "htb_info", "challenge_add", "challenge_import", "start", "stop", "hint",
           "switch", "target", "container", "settings", "queue", "flag_approve", "flag_record")

    def __init__(self, event: str, *, name: str | None = None, htb_event_id: int | None = None,
                 settings_path=None, client=None, load_adapter=None, clock=time.time, probe_s: float = PROBE_S,
                 probe_timeout_s: float = PROBE_TIMEOUT_S, heartbeat_s: float = HEARTBEAT_S, poll_s: float = 0.25,
                 gate_options: dict | None = None):
        self.slug = check_id(event, "event slug")
        self.root = paths.htb_dir(self.slug)
        self.clock = clock
        self.load_adapter = load_adapter or agents.load
        self.probe_s, self.probe_timeout_s = probe_s, probe_timeout_s
        self.heartbeat_s, self.poll_s = heartbeat_s, poll_s
        self.pid, self.version, self.started_at = os.getpid(), _version(), clock()
        self._lock_fd = None
        self.root.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.root.mkdir(mode=0o700)
        except FileExistsError:
            if self.root.is_symlink() or not self.root.is_dir():
                raise ControllerError(f"{self.root} is not a folder") from None
        self._lock_fd = self._take_lock()
        try:
            self.redactor = Redactor()
            install_redaction(self.redactor)
            try:
                self.store = Store(self.slug, name=name, htb_event_id=htb_event_id, redactor=self.redactor,
                                   settings_path=settings_path, clock=clock)
            except ValueError as error:
                raise ControllerError(str(error)) from None
            self.client = client if client is not None else self._make_client()
            self._check_client()
            self.gate = Gate(self.store, self.client, redactor=self.redactor, on_solved=self._on_gate,
                             on_hold=self._on_gate, clock=clock, **(gate_options or {}))
        except BaseException:
            self._release_lock()
            raise
        self.lock = threading.RLock()
        self._instance_lock = threading.Lock()
        self._cmd_lock = threading.Lock()
        self.turns: dict[str, int] = {}
        self.attempts_n: dict[str, int] = {}
        self.resumes: dict[str, int] = {}
        self.owner_stopped: set[str] = set()
        self.cooldowns: dict[str, dict] = {}        # agent -> {until, since, challenge}
        self.blocked_vendor: dict[str, dict] = {}   # agent -> {since, challenge}: its last attempt was a safety block
        self.instances: dict[str, int] = {}
        self.targets: dict[str, str | None] = {}
        self.container_running: dict[str, bool] = {}
        self.container_open: dict[str, dict] = {}   # interrupted container commands (begin without end)
        self.container_blocked: set[str] = set()
        self.imported: dict[str, dict] = {}
        self.downloaded: set[str] = set()
        self.copied: dict[str, set] = {}
        self.last_end: dict[str, str] = {}
        self.live: dict[str, dict] = {}             # challenge -> its latest attempt (kept after it ends)
        self.probe: dict[str, dict] = {}
        self.paused, self.pinned = False, None
        self.current: Turn | None = None
        self.busy: str | None = None                # the challenge whose turn is being prepared or running
        self.active: Attempt | None = None
        self.blocked: str | None = None             # why no attempt may start (recovery found survivors)
        self._pending_start: dict | None = None
        self._next: dict | None = None              # an owner hint/switch for the running challenge
        self._stops: dict[str, str] = {}            # attempt id -> why the controller stops it
        self._backoff: dict[tuple, float] = {}
        self._resume: Turn | None = None
        self._queue_note: str | None = None
        self._queue_note_text: tuple | None = None
        self._last_details = self._last_solves = self._last_client_try = float("-inf")
        self._acks: dict[str, tuple[str, dict]] = {}
        self._stopping, self._halt, self._wake = threading.Event(), threading.Event(), threading.Event()
        self._stop_requested, self._ready, self._done, self._dirty = (threading.Event(), threading.Event(),
                                                                       threading.Event(), threading.Event())
        self._threads: list[threading.Thread] = []
        self._helpers: set[threading.Thread] = set()
        self._sock: socket.socket | None = None
        self._signal: int | None = None
        self._serving = False
        self._orphans: dict[str, dict] = {}
        self._open_turns: list[Turn] = []
        self._fold_ledger()

    # ------------------------------------------------------------ lock, client, small helpers

    @property
    def lock_path(self) -> Path:
        return self.root / "controller.lock"

    @property
    def socket_path(self) -> Path:
        return self.root / "control.sock"

    @property
    def settings(self) -> config.Settings:
        return self.store.settings

    def _take_lock(self) -> int:
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            try:
                holder = os.pread(fd, 200, 0).decode(errors="replace").strip()
            finally:
                os.close(fd)
            raise ControllerError(f"another controller runs for event {self.slug} ({self.lock_path}: "
                                  f"{holder or 'pid unknown'}); stop it first") from None
        os.ftruncate(fd, 0)
        os.pwrite(fd, json.dumps({"pid": os.getpid(), "started_at": self.started_at}).encode(), 0)
        return fd

    def _release_lock(self) -> None:
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None

    def _make_client(self):
        kind = os.environ.get("SAPPER_HTB_CLIENT") or "real"
        options = {"redactor": self.redactor, "event_id": self.store.event.get("htb_event_id")}
        if kind == "fake" and os.environ.get("SAPPER_HTB_TOKEN_FILE"):
            try:  # a drill's canary token, so the fake's reflect_secrets proves it never leaks
                options["token"] = read_token()
            except TokenError:
                pass
        try:
            return make_client(kind, **options) if kind != "none" else make_client("none")
        except Exception as error:
            return DisabledClient(kind, f"HTB client not built: {type(error).__name__}: {error}", self.redactor)

    def _check_client(self) -> None:
        client = self.client
        if getattr(client, "kind", "none") == "none" or getattr(client, "state", "down") == "down":
            return
        try:
            client.tools()
        except Exception as error:
            if client.state == "ok":
                client.state, client.reason = "down", self.redactor.capped(f"{type(error).__name__}: {error}")

    def _can(self, method: str) -> bool:
        client = self.client
        if getattr(client, "kind", "none") == "none" or getattr(client, "state", "down") == "down":
            return False
        return not (getattr(client, "checks", None) or {}).get(method)

    def _event(self, type: str, *, challenge=None, attempt_id=None, lane=None, text="", **data) -> None:
        self.store.log_event(type, challenge=challenge, attempt_id=attempt_id, lane=lane, text=text, data=data)
        self._dirty.set()

    def _ledger(self, type: str, **fields) -> dict:
        return self.store.append_ledger(type, **fields)

    def _on_gate(self, _challenge: str) -> None:
        self._dirty.set()
        self._wake.set()

    def _agent(self, lane: str) -> str | None:
        definition = self.settings.lanes.get(lane)
        return definition["agent"] if definition else None

    def _limited(self, agent: str | None, now: float) -> bool:
        cooldown = self.cooldowns.get(agent or "")
        return bool(cooldown) and cooldown["until"] > now

    def _chain(self, item: dict) -> list[str]:
        settings = self.settings
        return list(settings.chain_for(item.get("category") or "") or settings.chain_for(DEFAULT_CATEGORY))

    def _rotation(self, item: dict, k: int) -> list[str]:
        chain = self._chain(item)
        if not chain:
            return []
        i = k % len(chain)
        return chain[i:] + chain[:i]

    def _next_lane(self, turn: Turn) -> str | None:
        now = self.clock()
        for lane in turn.order:
            if lane in self.settings.lanes and lane not in turn.tried and not self._limited(self._agent(lane), now):
                return lane
        return None

    # ------------------------------------------------------------ the ledger fold

    def _fold_ledger(self) -> None:
        open_turns: dict[str, Turn] = {}
        orphans: dict[str, dict] = {}
        for line in self.store.read_ledger():
            kind, cid = line.get("type"), line.get("challenge")
            if kind == "turn_started":
                turn = Turn(cid, int(line.get("turn_n") or 0), float(line.get("box_start") or 0),
                            int(line.get("box_s") or 0), list(line.get("lanes") or []))
                self.turns[cid] = max(self.turns.get(cid, 0), turn.turn_n + 1)
                open_turns[cid] = turn
            elif kind == "turn_ended":
                open_turns.pop(cid, None)
                self.last_end[cid] = line.get("reason")
            elif kind == "turn_resumed":
                self.resumes[cid] = self.resumes.get(cid, 0) + 1
            elif kind == "attempt_started":
                orphans[line.get("attempt_id")] = line
                self.attempts_n[cid] = self.attempts_n.get(cid, 0) + 1
                turn = open_turns.get(cid)
                lane = line.get("lane")
                if turn is not None and turn.turn_n == line.get("turn_n"):
                    turn.tried[lane] = turn.tried.get(lane, 0) + 1
                    turn.last_lane = lane
                self.live[cid] = {"lane": lane, "attempt_id": line.get("attempt_id"),
                                  "attempt_started_at": line.get("at"), "attempt_deadline_at": line.get("deadline_at")}
            elif kind in ("attempt_ended", "reconciled"):
                orphans.pop(line.get("attempt_id"), None)
                agent = line.get("agent")
                if kind == "attempt_ended" and agent:
                    if line.get("refused") == "vendor":
                        self.blocked_vendor[agent] = {"since": line.get("at"), "challenge": cid}
                    elif line.get("end_reason") in ("finished", "timeout"):
                        self.blocked_vendor.pop(agent, None)
            elif kind == "retry_used":
                turn = open_turns.get(cid)
                if turn is not None and turn.turn_n == line.get("turn_n"):
                    turn.retried.add(line.get("lane"))
            elif kind == "cooldown":
                self.cooldowns[line.get("agent")] = {"until": float(line.get("until") or 0), "since": line.get("at"),
                                                     "challenge": cid}
            elif kind == "owner_stopped":
                self.owner_stopped.add(cid)
            elif kind == "owner_cleared":
                self.owner_stopped.discard(cid)
            elif kind == "instance":
                self.instances[cid] = int(line.get("instance_n") or 1)
                self.targets[cid] = line.get("target")
            elif kind == "target_cleared":
                self.targets[cid] = None
            elif kind == "container":
                if line.get("phase") == "begin":
                    self.container_open[cid] = line
                else:
                    self.container_open.pop(cid, None)
                    if line.get("ok"):
                        self.container_running[cid] = line.get("action") == "start"
            elif kind == "container_observed":
                self.container_running[cid] = line.get("state") == "running"
            elif kind == "queue":
                action = line.get("action")
                if action in ("pause", "resume"):
                    self.paused = action == "pause"
                elif action == "pin":
                    self.pinned = cid
                elif action == "unpin":
                    self.pinned = None
            elif kind == "imported":
                self.imported[cid] = {"htb_id": line.get("htb_id"), "has_files": bool(line.get("has_files"))}
            elif kind == "downloaded":
                self.downloaded.add(cid)
            elif kind == "files_copied":
                self.copied.setdefault(cid, set()).update(line.get("files") or [])
        self._orphans = orphans
        self._open_turns = sorted(open_turns.values(), key=lambda t: t.box_start)

    # ------------------------------------------------------------ recovery

    def _recover(self) -> None:
        for attempt_id, line in self._orphans.items():
            cid = line.get("challenge")
            killed = procs.kill_marked(attempt_id)
            left = procs.marked(attempt_id)
            for _ in range(20):
                if not left:
                    break
                time.sleep(0.1)
                left = procs.marked(attempt_id)
            self._ledger("reconciled", attempt_id=attempt_id, challenge=cid, pids_killed=killed, leftover=left)
            text = (f"attempt {attempt_id} was running when the controller stopped: {len(killed)} marked "
                    f"process(es) killed" + (f", {len(left)} survived" if left else "") +
                    "; unmarked descendants cannot be ruled out")
            self._event("recovered", challenge=cid, attempt_id=attempt_id, lane=line.get("lane"), text=text,
                        killed=len(killed), leftover=len(left))
            if left:
                self.blocked = (f"processes of attempt {attempt_id} survived SIGKILL (pids {left}); no attempt starts "
                                "until they are gone and the controller is restarted")
                self._event("recovered", challenge=cid, attempt_id=attempt_id, text=self.blocked)
            run_dir = self.root / "attempts" / attempt_id
            if run_dir.is_dir():
                try:
                    self.gate.drain(Attempt(cid, attempt_id, run_dir, instance_n=int(line.get("instance_n") or 1),
                                            lane=line.get("lane")))
                except Exception as error:
                    self._event("gate_error", challenge=cid, attempt_id=attempt_id,
                                text=f"drain after restart: {type(error).__name__}: {error}")
        for cid, begin in list(self.container_open.items()):
            self._observe_container(cid, begin)
        self._interrupted_commands()
        turns, self._open_turns = self._open_turns, []
        for turn in turns[:-1]:  # only one turn can be open; older ones are closed
            self._end_turn(turn, "controller_restart")
        if turns:
            self._maybe_resume(turns[-1])

    def _observe_container(self, cid: str, begin: dict) -> None:
        item = self.store.challenge(cid) or {}
        action = begin.get("action")
        if item.get("htb_id") is not None and self._can("container_status"):
            try:
                status = self.client.container_status(item["htb_id"])
            except HTBError as error:
                status = None
                self._event("htb_error", challenge=cid, text=f"container status after restart: {error}",
                            method="container_status")
            if status is not None:
                running = (status.state or "").lower() == "running"
                with self.lock:
                    self.container_open.pop(cid, None)
                    self.container_running[cid] = running
                self._ledger("container", challenge=cid, action=action, phase="end", ok=None, by="recovery")
                if running and status.target and status.target != self.targets.get(cid):
                    self._new_instance(cid, status.target, "recovery")
                elif not running and self.targets.get(cid):
                    self._clear_target(cid)
                self._ledger("container_observed", challenge=cid, state=status.state, target=status.target,
                             instance_n=self.store.current_instance(cid))
                self._event("container", challenge=cid,
                            text=f"interrupted container {action} on {cid}: HTB says {status.state or 'unknown'}",
                            action="observed", instance_n=self.store.current_instance(cid))
                return
        with self.lock:
            self.container_blocked.add(cid)
        self._event("container", challenge=cid, action="unknown",
                    text=f"outcome unknown: check the container of {cid} (an interrupted container {action}; the HTB "
                         "client cannot ask); its container actions wait for the owner's `target`")

    def _interrupted_commands(self) -> None:
        pending: dict[str, dict] = {}
        for line in read_jsonl(self.root / "commands.jsonl"):
            rid = line.get("id")
            if "ack" in line:
                pending.pop(rid, None)
                if line.get("store"):
                    self._acks[rid] = (line.get("args_sha256"), line["ack"])
            elif "received_at" in line:
                pending[rid] = line
        for rid, line in pending.items():
            op = line.get("op")
            side = op in SIDE_EFFECT_OPS
            ack = {"id": rid, "ok": False, "data": {},
                   "message": ("interrupted: outcome unknown (the controller stopped before it answered); nothing is "
                               "re-run" if side else "interrupted: the controller stopped before it answered")}
            if op not in READ_OPS:
                self._acks[rid] = (line.get("args_sha256"), ack)
            self._log_command({"id": rid, "args_sha256": line.get("args_sha256"), "ack": ack,
                               "done_at": self.clock(), "store": op not in READ_OPS})
            self._event("interrupted", text=f"command {op} ({rid}) was interrupted by a controller stop",
                        command_id=rid, op=op, ok=False, side_effect=side)

    def _maybe_resume(self, turn: Turn) -> None:
        cid = turn.challenge
        if self.blocked:
            return  # left open: nothing can run; a later restart may resume it
        why = None
        if not self.settings.auto_resume:
            why = "auto_resume is off"
        elif cid in self.owner_stopped:
            why = "the owner stopped it"
        elif self.gate.is_solved(cid):
            why = "it is solved"
        elif self.gate.wrong_count(cid) >= self.settings.wrong_cap:
            why = "it is on hold"
        elif self.resumes.get(cid, 0) >= MAX_RESUMES:
            why = f"it was already resumed {MAX_RESUMES} times"
        elif self.store.challenge(cid) is None:
            why = "the challenge is gone"
        if why:
            self._end_turn(turn, "controller_restart", text=f"not resumed: {why}")
            return
        self.resumes[cid] = self.resumes.get(cid, 0) + 1
        self._ledger("turn_resumed", challenge=cid, turn_n=turn.turn_n, resumes=self.resumes[cid])
        left = max(0, int(turn.deadline - self.clock()))
        self._event("recovered", challenge=cid, lane=turn.last_lane,
                    text=f"resuming turn {turn.turn_n + 1} of {cid} on {turn.last_lane or turn.order[:1]} with {left}s "
                         f"left of its time box (resume {self.resumes[cid]} of {MAX_RESUMES})",
                    turn_n=turn.turn_n, resumes=self.resumes[cid])
        self._resume = turn

    # ------------------------------------------------------------ serving

    def serve(self) -> int:
        """Recover, open the socket, run every thread until a signal or ``shutdown()``; 0 on a clean stop."""
        try:
            self._recover()
            self._open_socket()
            data_runs = paths.data_dir() / "runs" / "htb"
            write_json_private(data_runs / "current.json", {"event": self.slug, "socket": str(self.socket_path),
                                                            "pid": self.pid, "started_at": self.started_at})
            self._event("controller_started",
                        text=f"controller {self.version} (pid {self.pid}); HTB client {self.client.kind}: "
                             f"{self.client.state}" + (f" ({self.client.reason})" if self.client.reason else ""))
            self._write_state()
        except BaseException:
            self._close_socket()
            self._release_lock()
            raise
        self._serving = True
        for name, target in (("driver", self._drive), ("socket", self._accept), ("gate", self._gate_loop),
                             ("heartbeat", self._heartbeat), ("probe", self._probe_loop)):
            thread = threading.Thread(target=target, name=f"htb-{name}", daemon=True)
            self._threads.append(thread)
            thread.start()
        previous = {}
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                previous[signum] = signal.signal(signum, self._on_signal)
        self._ready.set()
        try:
            while not self._stop_requested.wait(0.5):
                pass
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
            self._shutdown()
        return 0

    def _on_signal(self, signum, _frame) -> None:
        self._signal = signum
        self._stop_requested.set()

    def start_background(self, timeout: float = 30) -> threading.Thread:
        """``serve()`` on a thread (tests); returns once the socket is open."""
        thread = threading.Thread(target=self.serve, name="htb-serve", daemon=True)
        thread.start()
        if not self._ready.wait(timeout):
            raise ControllerError("the controller did not become ready")
        return thread

    def shutdown(self, timeout: float = 120) -> None:
        """Stop the running attempt and every thread (``serve`` returns); without ``serve``, just release the lock."""
        self._stop_requested.set()
        if self._serving:
            self._done.wait(timeout)
        else:
            self._release_lock()

    def _shutdown(self) -> None:
        self._stopping.set()
        with self.lock:
            if self.active is not None:
                self._stops[self.active.attempt_id] = "shutdown"
            self._next = self._pending_start = None
        self._wake.set()
        for thread in self._threads[:1]:  # the driver first: its attempt's finally kills the worker
            thread.join()
        self._halt.set()
        for thread in self._threads[1:] + list(self._helpers):
            thread.join(timeout=30)
        self._close_socket()
        how = signal.Signals(self._signal).name if self._signal else "shutdown"
        self._event("controller_stopped", text=f"controller stopped ({how})")
        try:
            self._write_state()
        finally:
            self._release_lock()
            self._serving = False
            self._done.set()

    def _open_socket(self) -> None:
        path = self.socket_path
        if len(os.fsencode(path)) > 100:
            raise ControllerError(f"socket path too long for a Unix socket: {path}")
        try:
            path.unlink()  # a stale socket from a crash: the lock says no controller owns it
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            sock.bind(str(path))
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
        sock.listen(16)
        sock.settimeout(0.25)
        self._sock = sock

    def _close_socket(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None
            try:
                self.socket_path.unlink()
            except FileNotFoundError:
                pass

    def _accept(self) -> None:
        while not self._halt.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self._spawn(self._handle_conn, conn, name="htb-conn")

    def _spawn(self, function, *args, name: str) -> None:
        def run():
            try:
                function(*args)
            finally:
                self._helpers.discard(threading.current_thread())

        thread = threading.Thread(target=run, name=name, daemon=True)
        self._helpers.add(thread)
        thread.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(CONN_TIMEOUT_S)
            data = b""
            try:
                while b"\n" not in data and len(data) < MAX_LINE:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                try:
                    request = json.loads(data.split(b"\n", 1)[0])
                except ValueError:
                    request = None
                reply = self.handle(request)
                conn.sendall((json.dumps(reply, default=str) + "\n").encode())
            except OSError:
                pass

    def _gate_loop(self) -> None:
        self.gate.run(self._halt, self._live_attempts, poll_s=min(self.poll_s, 0.25))

    def _live_attempts(self) -> list[Attempt]:
        with self.lock:
            attempt = self.active
        return [attempt] if attempt is not None and attempt.run_dir.is_dir() else []

    def _heartbeat(self) -> None:
        last, seen = float("-inf"), -1
        while not self._halt.wait(min(0.25, self.heartbeat_s)):
            seq = self.store._seq
            if seq != seen or self._dirty.is_set() or time.monotonic() - last >= self.heartbeat_s:
                self._dirty.clear()
                seen, last = seq, time.monotonic()
                try:
                    self._write_state()
                except Exception as error:  # never an event here: it would change seq and spin
                    sys.stderr.write(self.redactor.capped(f"state.json not written: {type(error).__name__}: {error}")
                                     + "\n")

    def _probe_loop(self) -> None:
        key, next_at = None, 0.0
        while not self._halt.wait(min(0.25, self.probe_s)):
            with self.lock:
                cid = self.busy
                target = self.targets.get(cid) if cid else None
                new_key = (cid, self.instances.get(cid), target)
                if new_key != key:
                    key, next_at = new_key, 0.0
                    if cid:
                        self.probe[cid] = {"ok": None, "checked_at": None, "fails": 0}
            endpoint = host_port(target)
            if cid is None or endpoint is None or time.monotonic() < next_at:
                continue
            next_at = time.monotonic() + self.probe_s
            ok = _connect(endpoint, self.probe_timeout_s)
            event = None
            with self.lock:
                if (cid, self.instances.get(cid), self.targets.get(cid)) != key:
                    continue  # the target changed during the connect
                state = self.probe.setdefault(cid, {"ok": None, "checked_at": None, "fails": 0})
                state["checked_at"] = self.clock()
                if ok:
                    event = "target_up" if state["ok"] is False else None
                    state.update(ok=True, fails=0)
                else:
                    state["fails"] += 1
                    if state["fails"] >= PROBE_FAILS:
                        event = "target_down" if state["ok"] is not False else None
                        state["ok"] = False
            if event:
                self._event(event, challenge=cid, text=f"{target} " + (
                    "answers again" if ok else f"did not accept a TCP connection {PROBE_FAILS} times in a row"))
            self._dirty.set()

    # ------------------------------------------------------------ the driver

    def _drive(self) -> None:
        if self._resume is not None:
            turn, self._resume = self._resume, None
            self._guarded_turn({"challenge": turn.challenge, "reason": "resume", "resume": turn})
        while not self._stopping.is_set():
            try:
                job = self._next_job()
            except Exception as error:
                job = None
                self._event("controller_error", text=f"queue: {type(error).__name__}: {error}")
            if job is None:
                self._wake.wait(self.poll_s)
                self._wake.clear()
                continue
            self._guarded_turn(job)

    def _guarded_turn(self, job: dict) -> None:
        try:
            self._run_turn(**job)
        except Exception as error:
            self._event("controller_error", challenge=job.get("challenge"),
                        text=f"turn: {type(error).__name__}: {error}")
            turn = self.current
            if turn is not None:
                try:
                    self._end_turn(turn, "error", needs_owner=True)
                except Exception:
                    pass
            self._stopping.wait(self.poll_s * 4)
        finally:
            with self.lock:
                self.busy = self.current = self.active = None

    def _queue_mode(self, mode: str, text: str = "") -> None:
        if (mode, text) == self._queue_note_text:
            return
        self._queue_note, self._queue_note_text = mode, (mode, text)
        if mode == "idle":
            self._event("queue_idle", text=text or "nothing is eligible")
        elif mode == "waiting":
            self._event("queue_waiting", text=text)
        self._dirty.set()

    def _next_job(self) -> dict | None:
        now = self.clock()
        with self.lock:
            if self.blocked:
                return None
            if self._pending_start is not None:
                job, self._pending_start = self._pending_start, None
                self.busy = job["challenge"]
                return job
        settings = self.settings
        if not settings.queue.enabled or self.paused:
            self._queue_mode("paused")
            return None
        if settings.ends_at is not None and now >= settings.ends_at:
            self._queue_mode("idle", "the event has ended (ends_at): the queue starts nothing more")
            return None
        self._retry_client(now)
        self._refresh_from_htb(now)
        rows = self._rows(now)
        order = self._order(rows)
        with self.lock:
            if self._pending_start is not None:
                job, self._pending_start = self._pending_start, None
                self.busy = job["challenge"]
                return job
            if not order:
                waits = [r["retry_after"] for r in rows.values() if r["skip_reason"] == "cooldown"]
                if waits:
                    resume_at = time.strftime("%H:%M:%S", time.localtime(min(waits)))
                    self._queue_mode("waiting", f"every eligible challenge waits for a vendor cooldown; the queue goes "
                                                f"on by itself at {resume_at}")
                else:
                    self._queue_mode("idle")
                return None
            cid = order[0]
            self.busy = cid
            self._queue_mode("running")
            return {"challenge": cid, "reason": "pin" if cid == self.pinned else "queue"}

    def _retry_client(self, now: float) -> None:
        client = self.client
        if client.state != "down" or isinstance(client, DisabledClient) or now - self._last_client_try < CLIENT_RETRY_S:
            return
        self._last_client_try = now
        try:
            client.tools()
        except Exception:
            return
        if client.state != "down":
            self._event("htb_client", text=f"the HTB client is back ({client.state})")
            self.gate.release("client_unavailable")

    def _refresh_from_htb(self, now: float) -> None:
        if self.store.event.get("htb_event_id") is None or not self._can("details"):
            return
        if now - self._last_details < DETAILS_EVERY_S:
            return
        self._last_details = now
        refresh = now - self._last_solves >= self.settings.queue.solves_refresh_s
        try:
            self._import("all", download=False, add=self.settings.queue.auto_import, refresh=refresh)
            if refresh:
                self._last_solves = now
        except (HTBError, Refused) as error:
            self._event("htb_error", text=f"event details: {error}", method="details")

    def _skip(self, cid: str, item: dict, now: float) -> tuple[str | None, float | None]:
        """Why the queue would not pick the challenge now (``None`` = eligible), and ``retry_after`` for cooldowns."""
        if self.gate.is_solved(cid):
            return "solved", None
        if self.gate.wrong_count(cid) >= self.settings.wrong_cap:
            return "on_hold", None
        if cid in self.owner_stopped:
            return "owner_stopped", None
        limit = self.settings.queue.max_turns_per_challenge
        if limit and self.turns.get(cid, 0) >= limit and self.pinned != cid:
            return "max_turns", None
        if self.imported.get(cid, {}).get("has_files") and not item.get("files") and cid not in self.downloaded:
            if not self._can("download") or self._backoff.get(("files", cid), 0) > now:
                return "no_files", None
        if item.get("has_container") and not self.targets.get(cid):
            if (item.get("htb_id") is None or cid in self.container_blocked or not self._can("container_start")
                    or self._backoff.get(("target", cid), 0) > now):
                return "no_target", None
        chain = [lane for lane in self._chain(item) if lane in self.settings.lanes]
        if chain and all(self._limited(self._agent(lane), now) for lane in chain):
            return "cooldown", min(self.cooldowns[self._agent(lane)]["until"] for lane in chain)
        if not chain:
            return "no_target", None  # no lane can run it (no chain at all): nothing the queue can do
        return None, None

    def _rows(self, now: float) -> dict[str, dict]:
        items = self.store.challenges()
        rows = {}
        with self.lock:
            for item in items:
                skip, retry_after = self._skip(item["id"], item, now)
                rows[item["id"]] = {"item": item, "skip_reason": skip, "eligible": skip is None,
                                    "retry_after": retry_after}
        return rows

    def _order(self, rows: dict[str, dict]) -> list[str]:
        with self.lock:
            def key(cid):
                item = rows[cid]["item"]
                solves, points = item.get("solves"), item.get("points")
                return (cid != self.pinned, self.turns.get(cid, 0), solves is None, -(solves or 0), points is None,
                        points or 0, cid)
            return sorted((cid for cid, row in rows.items() if row["eligible"]), key=key)

    # ------------------------------------------------------------ preparing a challenge

    def _prepare(self, cid: str, item: dict) -> bool:
        """Files and container before a turn (HTB calls); False (with a backoff and an event) when one failed."""
        now = self.clock()
        if self.imported.get(cid, {}).get("has_files") and not item.get("files") and cid not in self.downloaded:
            if not self._can("download"):
                return False
            try:
                self._download(cid)
            except (HTBError, ValueError, OSError) as error:
                self._backoff[("files", cid)] = now + PREP_BACKOFF_S
                self._event("htb_error", challenge=cid, text=f"download failed: {error}", method="download")
                return False
        if item.get("has_container") and not self.targets.get(cid):
            if item.get("htb_id") is None or cid in self.container_blocked or not self._can("container_start"):
                return False
            if not self._start_container(cid, by="queue"):
                self._backoff[("target", cid)] = now + PREP_BACKOFF_S
                return False
        return True

    def _download(self, cid: str) -> list[str]:
        item = self.store.challenge(cid)
        names = self.client.download(item["htb_id"], self.store.files_dir(cid))
        self.store.update_challenge(cid)
        self._ledger("downloaded", challenge=cid, files=list(names))
        with self.lock:
            self.downloaded.add(cid)
        self._event("download", challenge=cid, text=f"{cid}: {len(names)} file(s) downloaded")
        return names

    def _start_container(self, cid: str, by: str, expect: int | None = None) -> bool:
        item = self.store.challenge(cid) or {}
        self._ledger("container", challenge=cid, action="start", phase="begin", by=by)
        try:
            status = self.client.container_start(item["htb_id"])
        except HTBError as error:
            self._ledger("container", challenge=cid, action="start", phase="end", ok=False, by=by)
            self._event("htb_error", challenge=cid, text=f"container start failed: {error}", method="container_start")
            return False
        self._ledger("container", challenge=cid, action="start", phase="end", ok=True, by=by)
        with self.lock:
            self.container_running[cid] = True
        if not status.target:
            self._event("htb_error", challenge=cid, text="the container started but HTB named no target",
                        method="container_start")
            return False
        n = self._new_instance(cid, status.target, by, expect=expect, action="container_start")
        return n is not None

    def _stop_container(self, cid: str, by: str) -> bool | None:
        """Stop the challenge's container if one runs (by the ledger); None when there was nothing to stop."""
        item = self.store.challenge(cid) or {}
        with self.lock:
            running = self.container_running.get(cid)
        if item.get("htb_id") is None or not running:
            return None
        if not self._can("container_stop"):
            self._event("htb_error", challenge=cid, text="container left running: the HTB client is unavailable",
                        method="container_stop")
            return False
        self._ledger("container", challenge=cid, action="stop", phase="begin", by=by)
        try:
            self.client.container_stop(item["htb_id"])
        except HTBError as error:
            self._ledger("container", challenge=cid, action="stop", phase="end", ok=False, by=by)
            self._event("htb_error", challenge=cid, text=f"container stop failed: {error}", method="container_stop")
            return False
        self._ledger("container", challenge=cid, action="stop", phase="end", ok=True, by=by)
        with self.lock:
            self.container_running[cid] = False
        self._clear_target(cid)
        self._event("container", challenge=cid, text=f"{cid}: container stopped ({by})", action="stop",
                    instance_n=self.store.current_instance(cid))
        return True

    def _new_instance(self, cid: str, target: str, by: str, expect: int | None = None,
                      action: str = "target") -> int | None:
        """A new instance n+1 with ``target``: ledger, ``TARGET``, queued flags of the old instance held."""
        with self._instance_lock:
            current = self.store.current_instance(cid)
            if expect is not None and int(expect) != current:
                raise Refused(f"{cid} is on instance {current}, not {expect}; read status and try again")
            n = current + 1
            self.store.set_instance(cid, n, target)
            with self.lock:
                self.instances[cid], self.targets[cid] = n, target
                self.probe[cid] = {"ok": None, "checked_at": None, "fails": 0}
        held = self.gate.hold_queued(cid, "stale_instance")
        workdir = paths.htb_work_dir(self.slug, cid)
        if workdir.is_dir() and not workdir.is_symlink():
            try:
                write_target(workdir, target)
            except OSError as error:
                self._event("controller_error", challenge=cid, text=f"TARGET not written: {type(error).__name__}")
        self._event("target_changed", challenge=cid, text=f"{cid}: instance {n}, target {target} ({by})"
                    + (f"; {held} queued flag(s) held as stale" if held else ""), instance_n=n, action=action)
        return n

    def _clear_target(self, cid: str) -> None:
        self._ledger("target_cleared", challenge=cid)
        with self.lock:
            self.targets[cid] = None
            self.probe[cid] = {"ok": None, "checked_at": None, "fails": 0}
        workdir = paths.htb_work_dir(self.slug, cid)
        if workdir.is_dir() and not workdir.is_symlink():
            try:
                write_target(workdir, "")
            except OSError:
                pass

    def _prepare_workdir(self, cid: str, item: dict) -> Path:
        workdir = paths.htb_work_dir(self.slug, cid)
        workdir.parent.mkdir(parents=True, exist_ok=True)
        try:
            workdir.mkdir(mode=0o700)
        except FileExistsError:
            if workdir.is_symlink() or not workdir.is_dir():
                raise RuntimeError(f"{workdir} is not a folder") from None
        copied = self.copied.setdefault(cid, set())
        new = [name for name in item.get("files") or [] if name not in copied]
        for name in new:
            _copy_into(workdir, name, self.store.files_dir(cid) / name)
        if new:
            self._ledger("files_copied", challenge=cid, files=new)
            copied.update(new)
        write_target(workdir, self.targets.get(cid) or "")
        try:
            os.lstat(workdir / "NOTES.md")
        except FileNotFoundError:
            write_in_dir(workdir, "NOTES.md", NOTES_TEMPLATE.format(name=item.get("name") or cid).encode())
        return workdir

    def _import(self, which="all", *, download: bool, add: bool = True, refresh: bool = True) -> str:
        event_id = self.store.event.get("htb_event_id")
        if event_id is None:
            raise Refused("the event has no htb_event_id; set it with `settings` (before any challenge exists)")
        details = self.client.details(event_id)
        existing = {str(c.get("htb_id")): c["id"] for c in self.store.challenges() if c.get("htb_id") is not None}
        taken = {c["id"] for c in self.store.challenges()}
        added, refreshed, fetched = [], 0, 0
        for remote in details.challenges:
            if which != "all" and str(remote.htb_id) != str(which):
                continue
            key = str(remote.htb_id)
            if key in existing:
                cid = existing[key]
                fields = {k: getattr(remote, k) for k in ("solves", "points") if getattr(remote, k) is not None}
                if refresh and fields:
                    self.store.update_challenge(cid, **fields)
                    refreshed += 1
            elif add:
                base = re.sub(r"[^a-z0-9]+", "-", str(remote.name or "").lower()).strip("-")[:30].strip("-") or "htb"
                suffix = re.sub(r"[^a-z0-9]", "", key.lower())[:8] or secrets.token_hex(2)
                cid = next(c for c in (base, f"{base}-{suffix}", f"htb-{secrets.token_hex(3)}")
                           if c not in taken and ID_RE.fullmatch(c))
                self.store.add_challenge(cid, category=normalise_category(remote.category), name=remote.name or cid,
                                         description=remote.description or "", htb_id=remote.htb_id, source="htb",
                                         has_container=bool(remote.has_container), points=remote.points,
                                         solves=remote.solves)
                self._ledger("imported", challenge=cid, htb_id=remote.htb_id, has_files=bool(remote.has_files))
                with self.lock:
                    self.imported[cid] = {"htb_id": remote.htb_id, "has_files": bool(remote.has_files)}
                taken.add(cid)
                added.append(cid)
                self._event("imported", challenge=cid, text=f"imported {cid} ({normalise_category(remote.category)}"
                                                            f"{', container' if remote.has_container else ''})")
            else:
                continue
            if download and self.imported.get(cid, {}).get("has_files") and cid not in self.downloaded:
                self._download(cid)
                fetched += 1
        return f"{len(added)} imported ({', '.join(added) or 'none new'}), {refreshed} refreshed, {fetched} downloaded"

    # ------------------------------------------------------------ turns and attempts

    def _run_turn(self, challenge: str, reason: str, lane: str | None = None, note: str | None = None,
                  attempt_id: str | None = None, resume: Turn | None = None) -> None:
        cid = challenge
        item = self.store.challenge(cid)
        if item is None:
            return
        if resume is None:
            if not self._prepare(cid, item):
                return
            item = self.store.challenge(cid)
            unpin = False
            with self.lock:
                k = self.turns.get(cid, 0)
                order = self._rotation(item, k)
                if lane:
                    order = [lane] + [x for x in order if x != lane]
                turn = Turn(cid, k, self.clock(), self.settings.queue.time_box_s, order, hint=note)
                self.turns[cid] = k + 1
                self.current = turn
                if self.pinned == cid:
                    self.pinned, unpin = None, True
            if unpin:
                self._ledger("queue", action="unpin", challenge=cid)
            self._ledger("turn_started", challenge=cid, turn_n=k, box_start=turn.box_start, box_s=turn.box_s,
                         lanes=order, reason=reason)
            self._event("turn_started", challenge=cid, text=f"turn {k + 1} of {cid} ({reason}); time box "
                                                            f"{turn.box_s}s; lanes {', '.join(order)}",
                        turn_n=k, box_s=turn.box_s)
            first = lane or self._next_lane(turn)
            why = f"the previous turn on this challenge ended ({self.last_end.get(cid)})" if k else None
            attempt_reason = "start" if reason == "start" else "queue"
        else:
            turn = resume
            with self.lock:
                self.current, self.busy = turn, cid
            first = turn.last_lane if turn.last_lane in self.settings.lanes else self._next_lane(turn)
            why, attempt_reason = "the controller restarted during the previous attempt", "resume"
        if first is None:
            self._end_turn(turn, "chain_exhausted", text="no lane of the chain is free (cooldowns)")
            return
        lane, pre_id = first, attempt_id
        while True:
            remaining = turn.deadline - self.clock()
            if remaining < 1:
                self._end_turn(turn, "timeout")
                return
            if self._stopping.is_set():
                return  # the turn stays open for auto_resume
            record, stop = self._attempt(turn, lane, attempt_reason, why, pre_id, remaining)
            if stop == "shutdown" and self._stopping.is_set():
                return
            decision = self._decide(turn, lane, record, stop)
            if decision[0] == "end":
                self._end_turn(turn, decision[1], needs_owner=decision[2])
                return
            _, lane, attempt_reason, why, pre_id = decision

    def _decide(self, turn: Turn, lane: str, record: dict, stop: str | None) -> tuple:
        """The precedence list (module docstring) over the controller's own record of the attempt:
        ``("end", reason, needs_owner)`` or ``("next", lane, attempt_reason, why, attempt_id)``."""
        cid, settings, now = turn.challenge, self.settings, self.clock()
        result = record.get("result") or {}
        end_reason = result.get("end_reason") or ("error" if record.get("runner_error") else None)
        refused = result.get("refused")
        agent = self._agent(lane)
        if self.gate.is_solved(cid):
            return "end", "solved", False
        with self.lock:
            nxt = self._next if self._next is not None and self._next["challenge"] == cid else None
            if nxt is not None:
                self._next = None
        if nxt is not None:
            turn.hint = nxt["note"] or turn.hint
            return "next", nxt["lane"], nxt["kind"], f"the operator's {nxt['kind']}", nxt["attempt_id"]
        if stop == "owner_stopped":
            return "end", "owner_stopped", False
        if stop == "on_hold" or self.gate.wrong_count(cid) >= settings.wrong_cap:
            return "end", "on_hold", False
        if stop == "event_ended":
            return "end", "event_ended", False
        if end_reason == "rate_limited":
            until = now + float(reset_wait_s(record))
            self._ledger("cooldown", agent=agent, until=until, challenge=cid)
            with self.lock:
                self.cooldowns[agent] = {"until": until, "since": now, "challenge": cid}
            self._event("rate_limited", challenge=cid, attempt_id=record.get("attempt_id"), lane=lane,
                        text=f"{agent} usage limit on {lane}; its lanes wait until it resets", limited_until=until)
            if not settings.auto_failover:
                return "end", "rate_limited", False
            return self._failover(turn, lane, "rate_limited", f"{lane} hit its vendor's usage limit")
        if refused in ("vendor", "suspected") and end_reason in ("finished", "error"):
            self._event("refusal", challenge=cid, attempt_id=record.get("attempt_id"), lane=lane,
                        text=f"{lane}: refused ({refused}), ended {end_reason}", refused=refused)
            if not settings.auto_failover:
                return "end", f"refused:{refused}", False
            if lane not in turn.retried:
                self._ledger("retry_used", challenge=cid, lane=lane, turn_n=turn.turn_n)
                turn.retried.add(lane)
                self._event("retry", challenge=cid, lane=lane, text=f"{lane} refused; one fresh session on it",
                            from_lane=lane, to_lane=lane, reason=f"refused_{refused}")
                return ("next", lane, "retry", "the previous session on this lane was refused; this is a fresh one",
                        None)
            return self._failover(turn, lane, f"refused_{refused}", f"{lane} refused twice")
        if end_reason == "timeout":
            return "end", "timeout", False
        if end_reason in ("error", None) or record.get("runner_error"):
            return "end", "error", True
        return "end", "finished", False

    def _failover(self, turn: Turn, lane: str, reason: str, why: str) -> tuple:
        target = self._next_lane(turn)
        if target is None:
            return "end", "chain_exhausted", False
        self._event("failover", challenge=turn.challenge, lane=lane, text=f"{why}; starting {target}",
                    from_lane=lane, to_lane=target, reason=reason)
        return "next", target, "failover", why, None

    def _end_turn(self, turn: Turn, reason: str, needs_owner: bool = False, text: str = "") -> None:
        cid = turn.challenge
        self._ledger("turn_ended", challenge=cid, turn_n=turn.turn_n, reason=reason)
        try:
            self._stop_container(cid, by="queue")
        except Exception as error:  # the queue goes on
            self._event("htb_error", challenge=cid, text=f"container stop: {type(error).__name__}: {error}",
                        method="container_stop")
        with self.lock:
            self.last_end[cid] = reason
            if self.current is turn:
                self.current = None
        self._event("turn_ended", challenge=cid, text=f"turn {turn.turn_n + 1} of {cid} ended: {reason}"
                    + (f" ({text})" if text else ""), turn_n=turn.turn_n, reason=reason)
        if needs_owner:
            self._event("needs_owner", challenge=cid, text=f"{cid}: the attempt ended in an error; the queue moves on")

    def _note(self, cid: str, n: int, why: str | None, hint: str | None) -> str | None:
        parts = []
        if hint:
            parts.append(f"Operator's note: {hint.strip()}")
        if why:
            parts.append(f"Why this attempt: {why}.")
        if n > 1:
            parts.append(f"This is attempt {n} on this challenge; read NOTES.md first.")
        bad = [r["value"] for r in self.gate.flags(challenge=cid)
               if r["status"] in ("incorrect", "owner_bad") or (r["status"] == "rejected"
                                                                 and r.get("reason") in ("decoy", "sanity"))]
        if bad:
            parts.append("Flags already found wrong or rejected for this challenge (do not submit them again): "
                         + ", ".join(str(v)[:200] for v in bad[:20]))
        return "\n".join(parts) if parts else None

    def _stop_reason(self, attempt_id: str, cid: str) -> str | None:
        with self.lock:
            requested = self._stops.get(attempt_id)
        if requested:
            return requested
        if self.gate.is_solved(cid):
            return "solved"
        if self.gate.wrong_count(cid) >= self.settings.wrong_cap:
            return "on_hold"
        ends_at = self.settings.ends_at
        if ends_at is not None and self.clock() >= ends_at:
            return "event_ended"
        return None

    def _attempt(self, turn: Turn, lane_name: str, reason: str, why: str | None, attempt_id: str | None,
                 remaining: float) -> tuple[dict, str | None]:
        cid, settings = turn.challenge, self.settings
        item = self.store.challenge(cid)
        lane = settings.lane(lane_name)
        agent = lane["agent"]
        attempt_id = attempt_id or new_attempt_id(cid, agent)
        time_limit = max(1, int(remaining))
        instance_n = self.store.current_instance(cid)
        run_dir = self.root / "attempts" / attempt_id
        attempt = Attempt(cid, attempt_id, run_dir, instance_n=instance_n, lane=lane_name)
        n = self.attempts_n.get(cid, 0) + 1
        note = self._note(cid, n, why, turn.hint)
        now = self.clock()
        self._ledger("attempt_started", attempt_id=attempt_id, challenge=cid, lane=lane_name, agent=agent,
                     instance_n=instance_n, reason=reason, turn_n=turn.turn_n, deadline_at=now + time_limit,
                     note_sha256=hashlib.sha256(note.encode()).hexdigest() if note else None)
        with self.lock:
            self.attempts_n[cid] = n
            turn.tried[lane_name] = turn.tried.get(lane_name, 0) + 1
            turn.last_lane = lane_name
            self.live[cid] = {"lane": lane_name, "attempt_id": attempt_id, "attempt_started_at": now,
                              "attempt_deadline_at": now + time_limit, "last_note": why}
            self.active = attempt
        self._event("attempt_started", challenge=cid, attempt_id=attempt_id, lane=lane_name,
                    text=f"attempt {n} on {cid}: {lane_name} ({reason}), {time_limit}s"
                         + (f"; {why}" if why else ""), attempt_n=n, instance_n=instance_n, reason=reason,
                    turn_n=turn.turn_n)
        try:
            htb = HtbAttempt(meta={k: item.get(k) or "" for k in ("id", "name", "category", "description")},
                             files=tuple(item.get("files") or ()), workdir=self._prepare_workdir(cid, item),
                             event_name=str(self.store.event.get("name") or self.slug),
                             context=settings.context_for(str(self.store.event.get("name") or self.slug)),
                             wait_s=settings.wait_s, submissions=self.root / "controller-submissions.jsonl")
            with _ENV_LOCK, evaluate.lane_environment(lane):
                adapter = self.load_adapter(agent)
            record = run_attempt(challenge=cid, agent=agent, model=lane["model"], effort=lane.get("effort"),
                                 set_name="htb", adapter=adapter, runs_root=self.root / "attempts",
                                 attempt_id=attempt_id, agent_env=dict(lane.get("env") or {}),
                                 time_limit_s=time_limit, prompt_note=note, htb=htb,
                                 stop_when=lambda _run_dir: self._stop_reason(attempt_id, cid),
                                 **settings.kit_for(item.get("category") or "", agent))
        except Exception as error:
            record = {"attempt_id": attempt_id, "runner_error": self.redactor.capped(f"{type(error).__name__}: {error}")}
        finally:
            with self.lock:
                self.active = None
            try:
                self.gate.drain(attempt)
            except Exception as error:
                self._event("gate_error", challenge=cid, attempt_id=attempt_id,
                            text=f"drain: {type(error).__name__}: {error}")
        with self.lock:
            stop = self._stops.pop(attempt_id, None) or (record.get("stop_when") or {}).get("reason")
        result = record.get("result") or {}
        end_reason = result.get("end_reason") or ("error" if record.get("runner_error") else None)
        refused = result.get("refused")
        self._ledger("attempt_ended", attempt_id=attempt_id, challenge=cid, lane=lane_name, agent=agent,
                     end_reason=end_reason, refused=refused, solved_by_gate=self.gate.is_solved(cid),
                     owner_stopped=stop == "owner_stopped", stop=stop)
        with self.lock:
            if refused == "vendor":
                self.blocked_vendor[agent] = {"since": self.clock(), "challenge": cid}
            elif end_reason in ("finished", "timeout"):
                self.blocked_vendor.pop(agent, None)
        duration = round(float(result.get("ended_at") or 0) - float(result.get("started_at") or 0), 1) if result else 0
        self._event("attempt_ended", challenge=cid, attempt_id=attempt_id, lane=lane_name,
                    text=f"attempt on {cid} ({lane_name}) ended: {end_reason}" + (f", refused {refused}" if refused
                                                                                   else "")
                    + (f", stopped ({stop})" if stop else "")
                    + (f"; {record['runner_error']}" if record.get("runner_error") else ""),
                    end_reason=end_reason, refused=refused, duration_s=duration, stop=stop)
        return record, stop

    # ------------------------------------------------------------ the read model

    def runtime(self) -> dict:
        """What only this process knows, for ``Store.snapshot`` (``state.json``)."""
        now = self.clock()
        rows = self._rows(now)
        order = self._order(rows)
        with self.lock:
            active = self.active
        activity = None
        if active is not None:
            try:
                activity = max((p.stat().st_mtime for p in (active.run_dir / "agent").iterdir() if p.is_file()),
                               default=None)
            except OSError:
                activity = None
        with self.lock:
            challenges = {}
            for cid, row in rows.items():
                live = self.live.get(cid, {})
                running = self.busy == cid
                if running:
                    state = "running"
                elif row["skip_reason"] == "cooldown":
                    state = "stuck"
                elif self.last_end.get(cid) == "error":
                    state = "needs_owner"
                elif not self.turns.get(cid) and not self.attempts_n.get(cid):
                    state = "new"
                else:
                    state = "idle"
                probe = self.probe.get(cid) or {}
                challenges[cid] = {
                    "state": state, "lane": live.get("lane"), "attempt_id": live.get("attempt_id"),
                    "attempt_n": self.attempts_n.get(cid, 0), "instance_n": self.instances.get(cid, 1),
                    "resumes": self.resumes.get(cid, 0), "turns": self.turns.get(cid, 0),
                    "time_limit_s": (self.current.box_s if running and self.current else
                                     self.settings.queue.time_box_s),
                    "attempt_started_at": live.get("attempt_started_at"),
                    "attempt_deadline_at": live.get("attempt_deadline_at"),
                    "last_activity_at": activity if active is not None and active.challenge == cid else None,
                    "retry_after": row["retry_after"], "target": self.targets.get(cid),
                    "last_note": live.get("last_note"), "last_end": self.last_end.get(cid),
                    "eligible": row["eligible"], "skip_reason": row["skip_reason"],
                    "target_ok": probe.get("ok"), "target_checked_at": probe.get("checked_at")}
            vendors = {}
            for agent, cooldown in self.cooldowns.items():
                if cooldown["until"] > now:
                    vendors[agent] = {"health": "limited", "limited_until": cooldown["until"],
                                      "since": cooldown["since"], "challenge": cooldown["challenge"]}
            for agent, block in self.blocked_vendor.items():
                vendors.setdefault(agent, {"health": "blocked", "limited_until": None, "since": block["since"],
                                           "challenge": block["challenge"]})
            settings = self.settings
            if self.paused or not settings.queue.enabled:
                queue_state = "paused"
            elif self.busy is None and self._queue_note == "idle":
                queue_state = "idle"
            else:
                queue_state = "running"
            queue = {"state": queue_state, "pinned": self.pinned, "current": self.busy,
                     "box_deadline_at": self.current.deadline if self.current else None,
                     "next": [cid for cid in order if cid != self.busy][:5]}
            controller = {"pid": self.pid, "started_at": self.started_at, "heartbeat_at": now,
                          "version": self.version, "htb_client": getattr(self.client, "kind", "none"),
                          "htb_client_state": getattr(self.client, "state", "down"),
                          "htb_client_reason": getattr(self.client, "reason", None), "blocked": self.blocked}
        return {"controller": controller, "vendors": vendors, "queue": queue, "challenges": challenges}

    def _write_state(self) -> dict:
        return self.gate.write_snapshot(self.runtime())

    # ------------------------------------------------------------ commands

    def _log_command(self, record: dict) -> None:
        with self.store.lock:
            append_jsonl(self.root / "commands.jsonl", record)

    def handle(self, request) -> dict:
        """One request (a decoded JSON object) → its reply. Thread-safe; mutating ops run one at a time."""
        rid = request.get("id") if isinstance(request, dict) else None

        def reply(ok, message, data=None):
            return {"id": rid, "ok": bool(ok), "message": self.redactor.capped(str(message), 1000), "data": data or {}}

        if not isinstance(request, dict):
            return reply(False, "a request is one JSON object on one line")
        if not isinstance(rid, str) or not COMMAND_ID_RE.fullmatch(rid):
            return reply(False, "a request needs an id: 8-64 of A-Z, a-z, 0-9 and '-' (a uuid)")
        op, args, by = request.get("op"), request.get("args") or {}, request.get("by") or "cli"
        if op not in self.OPS:
            return reply(False, f"unknown op {op!r}; ops: {', '.join(self.OPS)}")
        if not isinstance(args, dict):
            return reply(False, "args must be an object")
        if by not in ("cli", "mcp"):
            return reply(False, "by must be cli or mcp")
        sha = hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()
        function = getattr(self, f"_op_{op}")
        if op in READ_OPS:
            self._log_command({"id": rid, "op": op, "args_sha256": sha, "by": by, "received_at": self.clock()})
            ok, message, data = self._run_op(function, args, by)
            self._log_command({"id": rid, "ack": {"ok": ok, "message": self.redactor.capped(message)},
                               "done_at": self.clock()})  # the data (flag values in `flags`) is never logged
            return reply(ok, message, data)
        with self._cmd_lock:
            stored = self._acks.get(rid)
            if stored is not None:
                if stored[0] == sha:
                    return dict(stored[1], id=rid)
                return reply(False, f"request id {rid} was already used with other arguments; refused")
            self._log_command({"id": rid, "op": op, "args_sha256": sha, "by": by, "received_at": self.clock()})
            ok, message, data = self._run_op(function, args, by)
            ack = self.redactor.redact_obj(reply(ok, message, data))
            self._acks[rid] = (sha, ack)
            self._log_command({"id": rid, "args_sha256": sha, "ack": ack, "done_at": self.clock(), "store": True})
        self._event("command", text=f"{op} by {by}: {'ok' if ok else 'refused'}: {ack['message']}", command_id=rid,
                    op=op, ok=ok, side_effect=op in SIDE_EFFECT_OPS)
        self._wake.set()
        return ack

    def _run_op(self, function, args: dict, by: str) -> tuple[bool, str, dict]:
        try:
            return function(args, by)
        except (Refused, ValueError, HTBError, KeyError, TypeError) as error:
            text = str(error) if not isinstance(error, KeyError) else f"missing argument {error}"
            return False, text, {}
        except Exception as error:
            return False, f"{type(error).__name__}: {error}", {}

    # -- argument helpers --

    def _cid(self, args: dict, key: str = "challenge") -> str:
        cid = check_id(args.get(key), "challenge id")
        if self.store.challenge(cid) is None:
            raise Refused(f"no challenge {cid}")
        return cid

    @staticmethod
    def _text(args: dict, key: str, cap: int, required: bool = True) -> str | None:
        value = args.get(key)
        if value is None and not required:
            return None
        if not isinstance(value, str) or not value.strip():
            raise Refused(f"{key} must be a non-empty string")
        if len(value) > cap:
            raise Refused(f"{key} is longer than {cap} characters")
        return value.strip()

    @staticmethod
    def _int(args: dict, key: str) -> int:
        value = args.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            raise Refused(f"{key} must be an integer")
        return value

    def _lane_arg(self, args: dict, required: bool) -> str | None:
        lane = args.get("lane")
        if lane is None and not required:
            return None
        if lane not in self.settings.lanes:
            raise Refused(f"no lane {lane!r}; lanes: {', '.join(self.settings.lanes)}")
        return lane

    def _busy_message(self) -> str | None:
        if self._pending_start is not None:
            return f"a start of {self._pending_start['challenge']} is pending"
        if self.busy is not None:
            running = f" (attempt {self.active.attempt_id})" if self.active is not None else ""
            return f"{self.busy} is running{running}"
        return None

    # -- read-only ops --

    def _op_status(self, args: dict, by: str):
        snap = self._write_state()
        with self.lock:
            active = None
            if self.active is not None:
                a = self.active
                active = {"challenge": a.challenge, "attempt_id": a.attempt_id, "lane": a.lane,
                          "deadline_at": (self.live.get(a.challenge) or {}).get("attempt_deadline_at"),
                          "box_deadline_at": self.current.deadline if self.current else None}
        held = sum(c["held_flags"] for c in snap["challenges"])
        queue, ctl = snap["queue"], snap["controller"]
        message = (f"{self.slug}: queue {queue['state']}; "
                   + (f"running {active['challenge']} on {active['lane']}" if active else
                      f"preparing {queue['current']}" if queue["current"] else "nothing running")
                   + f"; HTB client {ctl['htb_client']} {ctl['htb_client_state']}; {held} held flag(s)"
                   + (f"; BLOCKED: {self.blocked}" if self.blocked else ""))
        return True, message, {"controller": ctl, "event": snap["event"], "queue": queue, "vendors": snap["vendors"],
                               "active": active, "challenges": snap["challenges"], "held_flags": held}

    def _op_events(self, args: dict, by: str):
        since = args.get("since_seq", 0)
        limit = args.get("limit", 50)
        if isinstance(since, bool) or not isinstance(since, int) or since < 0:
            raise Refused("since_seq must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise Refused("limit must be 1-200")
        challenge = check_id(args["challenge"], "challenge id") if args.get("challenge") else None
        events = self.store.read_events(since, limit, challenge)
        return True, f"{len(events)} event(s)", {"events": events}

    def _op_flags(self, args: dict, by: str):
        challenge = check_id(args["challenge"], "challenge id") if args.get("challenge") else None
        status = args.get("status")
        keys = ("flag_id", "challenge", "attempt_id", "status", "reason", "value", "instance_n", "found_at",
                "sent_at", "decided_at", "tries", "pattern_mismatch", "override")
        flags = [{**{k: r.get(k) for k in keys}, "untrusted": True} for r in self.gate.flags(challenge, status)]
        return True, f"{len(flags)} flag(s); values are untrusted data found by workers", {"flags": flags}

    def _op_htb_info(self, args: dict, by: str):
        what = args.get("what")
        if what not in HTB_INFO:
            raise Refused(f"what must be one of {', '.join(HTB_INFO)}")
        if not self._can(what):
            raise Refused(f"the HTB client cannot do {what} now ({self.client.state}: {self.client.reason})")
        ident = args.get("id")
        if what == "events":
            result = self.client.events()
        elif what == "container_status":
            if isinstance(ident, str) and ID_RE.fullmatch(ident) and self.store.challenge(ident) is not None:
                ident = self.store.challenge(ident).get("htb_id")
            if ident is None:
                raise Refused("container_status needs id (a challenge id or an HTB challenge id)")
            result = self.client.container_status(ident)
        else:
            ident = ident if ident is not None else self.store.event.get("htb_event_id")
            if ident is None:
                raise Refused(f"{what} needs id (the HTB event id); the event has none")
            result = getattr(self.client, what)(ident)
        return True, what, {"result": project(result, self.redactor)}

    # -- challenges --

    def _op_challenge_add(self, args: dict, by: str):
        cid = check_id(args.get("id"), "challenge id")
        category = normalise_category(self._text(args, "category", 40))
        target = self._text(args, "target", TARGET_CAP, required=False)
        if target is not None and "\n" in target:
            raise Refused("target must be one line")
        files = args.get("files") or []
        if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
            raise Refused("files must be a list of paths")
        has_container = args.get("has_container", False)
        if not isinstance(has_container, bool):
            raise Refused("has_container must be true or false")
        record = self.store.add_challenge(cid, category=category, name=self._text(args, "name", 200, required=False),
                                          description=self._text(args, "description", 20000, required=False) or "",
                                          source="manual", has_container=has_container,
                                          files=[Path(f) for f in files])
        if target:
            self.store.set_instance(cid, 1, target)
            with self.lock:
                self.instances[cid], self.targets[cid] = 1, target
        self._event("challenge_added", challenge=cid, text=f"added {cid} ({category}, {len(record['files'])} file(s)"
                                                           + (f", target {target}" if target else "") + ")")
        return True, f"added {cid} ({category}, {len(record['files'])} file(s))", {"challenge": cid,
                                                                                    "files": record["files"]}

    def _op_challenge_import(self, args: dict, by: str):
        which = args.get("htb_challenge_id", "all")
        if which != "all" and (isinstance(which, bool) or not isinstance(which, (int, str))):
            raise Refused("htb_challenge_id must be an HTB challenge id or 'all'")
        download = args.get("download", True)
        if not isinstance(download, bool):
            raise Refused("download must be true or false")
        if self.store.event.get("htb_event_id") is None:
            raise Refused("the event has no htb_event_id; set it with `settings` (before any challenge exists)")
        if not self._can("details"):
            raise Refused(f"the HTB client cannot read the event now ({self.client.state}: {self.client.reason})")
        op_id = self._operation("challenge_import", lambda: self._import(which, download=download))
        return True, f"importing {which} (operation {op_id}); the result is an `operation` event", {
            "operation_id": op_id}

    def _operation(self, name: str, function, challenge: str | None = None) -> str:
        op_id = "op-" + secrets.token_hex(6)

        def run():
            try:
                ok, text = True, str(function() or "done")
            except (HTBError, Refused, ValueError, OSError) as error:
                ok, text = False, str(error)
            except Exception as error:
                ok, text = False, f"{type(error).__name__}: {error}"
            self._event("operation", challenge=challenge, text=f"{name} {op_id}: {'ok' if ok else 'failed'}: {text}",
                        operation_id=op_id, op=name, ok=ok)
            self._wake.set()

        self._spawn(run, name=f"htb-op-{name}")
        return op_id

    # -- turns and attempts --

    def _op_start(self, args: dict, by: str):
        cid = self._cid(args)
        lane = self._lane_arg(args, required=False)
        note = self._text(args, "note", NOTE_CAP, required=False)
        cleared = False
        with self.lock:
            busy = self._busy_message()
            if busy:
                raise Refused(f"{busy}; use `queue pin {cid}` to run it next, or `stop` the running attempt first")
            if self.blocked:
                raise Refused(f"no attempt can start: {self.blocked}")
            if self.gate.is_solved(cid):
                raise Refused(f"{cid} is solved")
            if self.gate.wrong_count(cid) >= self.settings.wrong_cap:
                raise Refused(f"{cid} is on hold ({self.gate.wrong_count(cid)} wrong flags); approve or record its "
                              "held flags instead")
            item = self.store.challenge(cid)
            order = self._rotation(item, self.turns.get(cid, 0))
            now = self.clock()
            first = lane or next((x for x in order if x in self.settings.lanes
                                  and not self._limited(self._agent(x), now)), None)
            if first is None:
                raise Refused(f"every lane of {cid}'s chain is in a vendor cooldown; name a lane to start anyway")
            attempt_id = new_attempt_id(cid, self._agent(first))
            if cid in self.owner_stopped:
                self.owner_stopped.discard(cid)
                cleared = True
            self._pending_start = {"challenge": cid, "reason": "start", "lane": first, "note": note,
                                   "attempt_id": attempt_id}
        if cleared:
            self._ledger("owner_cleared", challenge=cid)
        return True, f"starting {cid} on {first} (attempt {attempt_id})", {"attempt_id": attempt_id, "lane": first}

    def _running_on(self, cid: str, attempt_id) -> Attempt | None:
        """The attempt running on ``cid`` if ``attempt_id`` names it; refuses a stale or missing id."""
        active = self.active
        if active is None or active.challenge != cid:
            if attempt_id:
                where = f"; the running attempt is {active.attempt_id} on {active.challenge}" if active else ""
                raise Refused(f"{attempt_id} is not running: nothing runs on {cid}{where}")
            return None
        if not attempt_id:
            raise Refused(f"{cid} is running attempt {active.attempt_id}; name it as attempt_id")
        if attempt_id != active.attempt_id:
            raise Refused(f"{attempt_id} is not the running attempt; the running attempt on {cid} is "
                          f"{active.attempt_id}")
        return active

    def _op_stop(self, args: dict, by: str):
        cid = self._cid(args)
        attempt_id = self._text(args, "attempt_id", 100)
        with self.lock:
            self._running_on(cid, attempt_id)
            self._stops[attempt_id] = "owner_stopped"
            self.owner_stopped.add(cid)
            if self._next is not None and self._next["challenge"] == cid:
                self._next = None
        self._ledger("owner_stopped", challenge=cid, attempt_id=attempt_id)
        return True, f"stopping {attempt_id}; {cid} stays out of the queue until you start or pin it", {
            "attempt_id": attempt_id}

    def _restart(self, cid: str, kind: str, lane: str | None, note: str | None, attempt_id, by: str):
        with self.lock:
            active = self._running_on(cid, attempt_id)
            if active is not None:
                if self._next is not None and self._next["challenge"] == cid:
                    raise Refused(f"a hint or switch for {cid} is already pending")
                lane = lane or active.lane
                new_id = new_attempt_id(cid, self._agent(lane))
                self._next = {"challenge": cid, "kind": kind, "lane": lane, "note": note, "attempt_id": new_id}
                self._stops[active.attempt_id] = kind
                return True, f"restarting {cid} on {lane} ({kind}; attempt {new_id}, same time box)", {
                    "attempt_id": new_id, "lane": lane}
        return self._op_start({"challenge": cid, "lane": lane, "note": note}, by)

    def _op_hint(self, args: dict, by: str):
        cid = self._cid(args)
        note = self._text(args, "note", NOTE_CAP)
        return self._restart(cid, "hint", None, note, args.get("attempt_id"), by)

    def _op_switch(self, args: dict, by: str):
        cid = self._cid(args)
        lane = self._lane_arg(args, required=True)
        note = self._text(args, "note", NOTE_CAP, required=False)
        return self._restart(cid, "switch", lane, note, args.get("attempt_id"), by)

    def _op_target(self, args: dict, by: str):
        cid = self._cid(args)
        target = self._text(args, "target", TARGET_CAP)
        if "\n" in target:
            raise Refused("target must be one line")
        n = self._new_instance(cid, target, "owner", expect=self._int(args, "expect_instance"))
        with self.lock:
            self.container_blocked.discard(cid)
        return True, f"{cid}: instance {n}, TARGET rewritten (the attempt goes on)", {"instance_n": n}

    def _op_container(self, args: dict, by: str):
        cid = self._cid(args)
        action = args.get("action")
        if action not in ("start", "stop"):
            raise Refused("action must be start or stop")
        expect = self._int(args, "expect_instance")
        item = self.store.challenge(cid)
        if item.get("htb_id") is None:
            raise Refused(f"{cid} has no HTB id; set its target with `target`")
        if cid in self.container_blocked:
            raise Refused(f"the outcome of an interrupted container command on {cid} is unknown; check it and set the "
                          "target with `target` first")
        if not self._can(f"container_{action}"):
            raise Refused(f"the HTB client cannot do container_{action} now ({self.client.state})")
        current = self.store.current_instance(cid)
        if expect != current:
            raise Refused(f"{cid} is on instance {current}, not {expect}; read status and try again")

        def run():
            if action == "start":
                return "started" if self._start_container(cid, by="owner", expect=expect) else "not started"
            with self.lock:
                self.container_running[cid] = True  # the owner asked: stop whatever runs
            return {True: "stopped", False: "not stopped", None: "nothing to stop"}[self._stop_container(cid, "owner")]

        op_id = self._operation("container", run, challenge=cid)
        return True, f"container {action} for {cid} (operation {op_id})", {"operation_id": op_id}

    # -- settings, queue, flags --

    def _op_settings(self, args: dict, by: str):
        changes = args.get("changes") or {}
        if not isinstance(changes, dict):
            raise Refused("changes must be an object of setting -> value (null removes an override)")
        changes = dict(changes)
        event_id = changes.pop("htb_event_id", None) if "htb_event_id" in changes else None
        if event_id is not None:
            if isinstance(event_id, bool) or not isinstance(event_id, int):
                raise Refused("htb_event_id must be an integer")
            if self.store.challenges() and event_id != self.store.event.get("htb_event_id"):
                raise Refused("htb_event_id is fixed once a challenge exists")
        if "wrong_ceiling" in changes and by != "cli":
            raise Refused("wrong_ceiling can only be changed from the CLI")
        settings = config.update_overrides(self.store, changes) if changes else self.store.settings
        if event_id is not None:
            with self.store.lock:
                self.store.event["htb_event_id"] = event_id
                self.store.write_json("event.json", self.store.event)
            if hasattr(self.client, "event_id"):
                self.client.event_id = event_id
        keys = sorted(changes) + (["htb_event_id"] if event_id is not None else [])
        if keys:
            if settings.submit_mode == "auto":
                self.gate.release("manual_mode")
            self._event("settings_changed", text=f"settings changed: {', '.join(keys)}")
        return True, (f"changed {', '.join(keys)}" if keys else "current settings"), {"settings": settings.as_dict(),
                                                                                     "htb_event_id": self.store.event.get("htb_event_id")}

    def _op_queue(self, args: dict, by: str):
        action = args.get("action")
        if action not in ("pause", "resume", "pin", "unpin"):
            raise Refused("action must be pause, resume, pin or unpin")
        cid, cleared = None, False
        if action == "pin":
            cid = self._cid(args)
            if self.gate.is_solved(cid):
                raise Refused(f"{cid} is solved")
        with self.lock:
            if action in ("pause", "resume"):
                self.paused = action == "pause"
            elif action == "pin":
                self.pinned = cid
                cleared = cid in self.owner_stopped
                self.owner_stopped.discard(cid)
            else:
                self.pinned = None
        self._ledger("queue", action=action, challenge=cid)
        if cleared:
            self._ledger("owner_cleared", challenge=cid)
        message = {"pause": "queue paused: the current turn finishes, nothing new starts",
                   "resume": "queue running" + ("" if self.settings.queue.enabled else
                                                " (but queue.enabled is false in settings)"),
                   "pin": f"{cid} runs next", "unpin": "no challenge pinned"}[action]
        return True, message, {"queue": action, "pinned": self.pinned}

    def _op_flag_approve(self, args: dict, by: str):
        flag_id = self._text(args, "flag_id", 20)
        confirm = args.get("confirm_stale_instance", False)
        if not isinstance(confirm, bool):
            raise Refused("confirm_stale_instance must be true or false")
        result = self.gate.approve(flag_id, confirm_stale_instance=confirm)
        return True, f"{flag_id} approved: queued ahead of the others", result

    def _op_flag_record(self, args: dict, by: str):
        result = self.gate.record(self._text(args, "flag_id", 20), self._text(args, "verdict", 10),
                                  self._text(args, "expect_status", 20))
        return True, f"{result['flag_id']} recorded as {result['status']}", result
