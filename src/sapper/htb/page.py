"""The HTB monitoring page's server (Plan 009 §4.3, §4.6): ``uv run sapper htb page [--event SLUG] [--port 8765]
[--vpn-iface tun0] [--vpn-required] [--quiet-alert-s 300] [--no-usage] [--demo]``.

A separate, read-only process: it writes nothing under ``/srv/sapper``, starts nothing in the event and offers no
command. It follows one event: ``--event``, else the event ``runs/htb/current.json`` names at start (or, if none does
yet, the first one it names later); when ``current.json`` later names another event the view says so.

**One collector, immutable snapshots.** ``Collector.run`` is the only thread that reads files. Every ``cycle_s`` (2 s)
it reads, in this order: ``current.json``; ``<event>/state.json`` (≤ 4 MB); ``events.jsonl`` incrementally, only up
to the ``log_bytes`` of the ``state.json`` just read, and from the start again when its ``generation`` changes (≤ 4
MB per cycle, 64 KB per line, a ring of the last 500 events); the steps of the running attempt and of the latest
attempt of each challenge the browser asked about in the last 30 s (``steps.StepReader``); those challenges'
``NOTES.md`` (≤ 64 KB); ``flags.jsonl`` incrementally (≤ 8 MB; values for the reveal and for masking, read last so a
value recorded during the cycle is masked); the VPN interface; the usage probes' last results. Then it builds the
view and the details (``view.py``), masks them, serialises them to bytes and publishes one ``Snapshot``. Worker-
writable files are read only through ``steps.open_file`` (every component without following a link, one-link regular
files). A failed ``state.json`` read (or a failed cycle) keeps the last good view, marked ``stale``; a cut input is
listed in ``partial``.

**HTTP.** ``ThreadingHTTPServer`` with a plain ``BaseHTTPRequestHandler`` bound to 127.0.0.1 only. Handlers hand out
the last snapshot's bytes: they never read a file, hold a lock over IO or start a probe (asking for a challenge only
records that it was asked for). Rules: ``GET`` and ``HEAD`` only (anything else 405); exactly one ``Host`` header,
``localhost:<port>`` or ``127.0.0.1:<port>``, else 403; an ``Origin`` other than ``http://`` plus one of those, or a
``Sec-Fetch-Site`` other than ``same-origin`` / ``none``, is 403; the path is decoded once, the query dropped, and
matched against fixed routes (anything else 404):

- ``/`` and ``/static/<name>``: files of ``static/`` (and ``static/fonts/``), loaded into memory at start; names
  come from that fixed list, never joined from the URL;
- ``/api/view``: the home view (``view.py``'s docstring is the schema);
- ``/api/challenge/<id>``: the full-screen view of one challenge (``{"loading": true, "id"}`` until the collector
  has built it, within one cycle);
- ``/api/flag/<flag id>``: ``{"value": ...}``, the only response that ever carries a flag value.

Every response, errors included, has ``Content-Type``, ``Content-Length``, ``Cache-Control: no-store``,
``X-Content-Type-Options: nosniff``, ``Referrer-Policy: no-referrer`` and ``Content-Security-Policy: default-src
'self'; frame-ancestors 'none'; base-uri 'none'``; no CORS header. At most 16 connections at once (more are closed at
once), a 10 s socket timeout, no request logging, and error bodies are fixed texts (never an exception's text).

``--demo`` only tells the page to load its demo script (``"demo": true`` in ``/api/view``, which is otherwise the empty
"no event" view) and turns the usage probes off; ``--no-usage`` turns them off too.
"""

from __future__ import annotations

import json
import math
import re
import signal
import sys
import threading
import time
import traceback
import urllib.parse
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import paths
from . import view as views
from .steps import TOTAL_CAP, LineReader, Refused, StepReader, attempt_agent, attempt_challenge, read_capped
from .usage import UsageProbes

STATE_CAP, CURRENT_CAP, NOTES_CAP = 4 << 20, 64 << 10, 64 << 10
FLAGS_CAP, FLAG_LINE = 8 << 20, 64 << 10
EVENTS_CYCLE, EVENT_LINE, RING = 4 << 20, 64 << 10, 500
CYCLE_S, WANT_S, MAX_WANTED, MAX_READERS = 2.0, 30.0, 16, 200
MAX_BUCKETS = 600
MAX_CONNECTIONS, SOCKET_TIMEOUT_S = 16, 10
BIND = "127.0.0.1"
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                ".js": "text/javascript; charset=utf-8", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8",
                ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"}
STATIC_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
STATIC_FILE_CAP = 4 << 20
IFACE_RE = re.compile(r"[A-Za-z0-9_.:-]{1,15}")
CHALLENGE_PATH = re.compile(r"/api/challenge/([a-z0-9][a-z0-9-]{0,39})")
FLAG_PATH = re.compile(r"/api/flag/(F[1-9][0-9]{0,8})")
CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
JSON_TYPE = "application/json; charset=utf-8"
ERRORS = {400: "bad request", 403: "forbidden", 404: "not found", 405: "method not allowed",
          408: "request timeout", 414: "URI too long", 431: "request headers too large", 500: "internal error",
          503: "busy"}


def _json(data) -> bytes:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


# ---------------------------------------------------------------- the controller's files

def clean_event(line: bytes) -> dict | None:
    """One ``events.jsonl`` line as plain, typed data (None when it does not parse)."""
    try:
        event = json.loads(line.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    if not isinstance(event, dict) or not isinstance(event.get("type"), str) or not event["type"]:
        return None
    seq, at = event.get("seq"), event.get("at")
    data = event.get("data") if isinstance(event.get("data"), dict) else {}

    def text(key, limit):
        value = event.get(key)
        return value[:limit] if isinstance(value, str) else None
    return {"seq": seq if isinstance(seq, int) and not isinstance(seq, bool) else None,
            "at": float(at) if isinstance(at, (int, float)) and not isinstance(at, bool) and math.isfinite(at)
            else None,
            "type": event["type"][:60], "challenge": views._id(event.get("challenge")),
            "attempt_id": text("attempt_id", 120), "lane": text("lane", 60), "lane_display": text("lane_display", 60),
            "text": text("text", 2000) or "",
            "data": {k: v for k, v in list(data.items())[:40] if isinstance(k, str)
                     and (v is None or isinstance(v, (bool, int, str)) or views._num(v) is not None)}}


class EventTail:
    """The event log, read incrementally up to the state's ``log_bytes``, restarted on a new ``generation``."""

    def __init__(self, root):
        self.root = root
        self.reset(None)

    def reset(self, generation) -> None:
        self.generation = generation
        self.reader = LineReader(self.root, ("events.jsonl",), cycle_cap=EVENTS_CYCLE, total_cap=TOTAL_CAP,
                                 max_line=EVENT_LINE)
        self._clear()

    def _clear(self) -> None:
        self.ring: deque = deque(maxlen=RING)
        self.latest: dict = {}
        self.latest_attempt: dict = {}
        self.total = 0

    def sync(self, state: dict) -> bool:
        """Read what the state covers; True when the data is cut (behind, cut at the start, or unreadable)."""
        generation = state.get("generation")
        if generation != self.generation:
            self.reset(generation)
        limit = state.get("log_bytes")
        limit = limit if isinstance(limit, int) and not isinstance(limit, bool) and limit >= 0 else 0
        lines, restarted = self.reader.poll(limit=limit)
        if restarted:
            self._clear()
        if lines and lines[0][0] == 0 and not self._same_log(lines[0][1]):
            self.reset(generation)  # a newer log than this state.json: read it once the state names it
            return True
        for _, line in lines:
            event = clean_event(line)
            if event is None:
                continue
            self.ring.append(event)
            self.total += 1
            self.latest[(event["challenge"], event["type"])] = event
            if event["type"] == "attempt_started" and event["challenge"] and event["attempt_id"]:
                self.latest_attempt[event["challenge"]] = event["attempt_id"]
        return bool(self.reader.behind or self.reader.partial or self.reader.error)


    def _same_log(self, first: bytes) -> bool:
        """The log's first line (``log_created``) names the state's generation (or one of them is unknown)."""
        event = clean_event(first)
        if event is None or event["type"] != "log_created" or self.generation is None:
            return True
        return event["data"].get("generation") in (None, self.generation)


class FlagValues:
    """``flag_id`` → value from ``flags.jsonl`` (the value is on a flag's first line; later lines may repeat it)."""

    def __init__(self, root):
        self.reader = LineReader(root, ("flags.jsonl",), total_cap=FLAGS_CAP, max_line=FLAG_LINE)
        self.values: dict[str, str] = {}

    def sync(self) -> bool:
        lines, restarted = self.reader.poll()
        if restarted:
            self.values = {}
        for _, line in lines:
            try:
                record = json.loads(line.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            if not isinstance(record, dict):
                continue
            fid, value = record.get("flag_id"), record.get("value")
            if isinstance(fid, str) and views.FLAG_ID_RE.fullmatch(fid) and isinstance(value, str):
                self.values.setdefault(fid, value)
        return bool(self.reader.behind or self.reader.partial or self.reader.error)


def vpn_status(iface: str, sysfs: Path) -> dict:
    """``{iface, exists, up}``: the interface exists and has ``IFF_UP`` (a tun device's operstate says "unknown")."""
    if not IFACE_RE.fullmatch(iface) or iface in (".", ".."):
        return {"iface": iface, "exists": False, "up": None}
    try:
        flags = int((sysfs / iface / "flags").read_text().strip(), 16)
    except FileNotFoundError:
        return {"iface": iface, "exists": False, "up": False}
    except (OSError, ValueError):
        return {"iface": iface, "exists": None, "up": None}
    return {"iface": iface, "exists": True, "up": bool(flags & 0x1)}


def read_current() -> str | None:
    """The event ``runs/htb/current.json`` names, or None."""
    try:
        data, _ = read_capped(paths.data_dir() / "runs" / "htb", ("current.json",), CURRENT_CAP)
        return views._id(json.loads(data.decode("utf-8", errors="replace")).get("event"))
    except (OSError, ValueError, AttributeError):
        return None


class StateError(Exception):
    """``state.json`` exists but could not be used (refused, unreadable, too large, not JSON)."""


def read_state(root: Path) -> dict | None:
    """``state.json`` of the event folder ``root``: None when there is none yet; ``StateError`` when it is unusable."""
    try:
        data, cut = read_capped(root, ("state.json",), STATE_CAP)
    except FileNotFoundError:
        return None
    except Refused:
        raise StateError("state.json refused (not a plain one-link file)") from None
    except OSError as error:
        raise StateError(f"state.json unreadable ({type(error).__name__})") from None
    if cut:
        raise StateError(f"state.json is larger than {STATE_CAP} bytes")
    try:
        state = json.loads(data.decode("utf-8", errors="replace"))
    except ValueError:
        raise StateError("state.json is not JSON") from None
    if not isinstance(state, dict):
        raise StateError("state.json is not an object")
    return state


def read_notes(event: str, challenge: str) -> dict:
    """A challenge's ``NOTES.md`` (≤ 64 KB, untrusted text): ``{text, partial, missing, error}``."""
    try:
        data, cut = read_capped(paths.work_dir(), ("htb", event, challenge, "NOTES.md"), NOTES_CAP)
    except FileNotFoundError:
        return {"text": None, "partial": False, "missing": True, "error": None}
    except Refused:
        return {"text": None, "partial": False, "missing": False, "error": "refused (not a plain one-link file)"}
    except OSError as error:
        return {"text": None, "partial": False, "missing": False, "error": f"unreadable ({type(error).__name__})"}
    if cut:  # drop the cut last line: a flag across the cap would otherwise leave an unmasked prefix
        data = data[: data.rfind(b"\n") + 1]
    return {"text": data.decode("utf-8", errors="replace"), "partial": cut, "missing": False, "error": None}


# ---------------------------------------------------------------- the collector

@dataclass(frozen=True)
class Snapshot:
    """What the handlers serve: finished, masked bytes; flag values only for ``/api/flag``."""
    view: bytes
    details: dict = field(default_factory=dict)       # challenge id -> bytes
    flags: dict = field(default_factory=dict)         # flag id -> value
    known: frozenset = frozenset()                     # challenge ids in the state


class Collector:
    """The one thread that reads (module docstring). ``cycle()`` builds and publishes one snapshot."""

    def __init__(self, *, event: str | None = None, demo: bool = False, vpn_iface: str = "tun0",
                 vpn_required: bool = False, quiet_s: float = 300.0, usage: UsageProbes | None = None,
                 clock=time.time, sysfs: Path = Path("/sys/class/net"), cycle_s: float = CYCLE_S):
        self.event, self.demo, self.clock, self.cycle_s = event, demo, clock, cycle_s
        self.vpn_iface, self.vpn_required, self.quiet_s, self.usage, self.sysfs = (
            vpn_iface, vpn_required, quiet_s, usage, sysfs)
        self.started_at = clock()
        self._want_lock = threading.Lock()
        self._wanted: dict[str, float] = {}
        self.readers: OrderedDict[str, StepReader] = OrderedDict()
        self.dropped: set[str] = set()   # attempts whose reader was evicted (their steps were counted already)
        self.buckets: dict[int, int] = {}
        self.tail: EventTail | None = None
        self.flag_values: FlagValues | None = None
        self.last_built: dict | None = None       # the last good view and details, before masking
        self.last_built_details: dict = {}
        self.stale_since: float | None = None
        self._errors: dict[str, float] = {}
        self._snapshot = Snapshot(view=_json({"schema": views.VIEW_SCHEMA, "loading": True}))

    @property
    def snapshot(self) -> Snapshot:
        return self._snapshot

    def want(self, challenge: str) -> None:
        """The browser asked for a challenge: keep its detail for the next ``WANT_S`` seconds. No IO."""
        with self._want_lock:
            if challenge in self._wanted or len(self._wanted) < MAX_WANTED:
                self._wanted[challenge] = time.monotonic()

    def wanted(self) -> list[str]:
        cutoff = time.monotonic() - WANT_S
        with self._want_lock:
            for cid in [c for c, t in self._wanted.items() if t < cutoff]:
                del self._wanted[cid]
            return list(self._wanted)

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            began = time.monotonic()
            self.cycle()
            stop.wait(max(0.05, self.cycle_s - (time.monotonic() - began)))

    def cycle(self) -> None:
        now = self.clock()
        try:
            self._cycle(now)
        except StateError as error:
            self._stale(now, str(error))
        except Exception as error:  # a bug must not stop the page: keep the last view, say it is stale
            self._log(error)
            self._stale(now, "the page server could not build the view")

    # -- one cycle --

    def _model(self, now: float, **fields) -> views.Model:
        return views.Model(now=now, started_at=self.started_at, quiet_s=self.quiet_s, demo=self.demo,
                           vpn={**vpn_status(self.vpn_iface, self.sysfs), "required": self.vpn_required},
                           usage=self.usage.results() if self.usage is not None else None, **fields)

    def _cycle(self, now: float) -> None:
        if self.demo:
            self._publish(views.build_view(self._model(now)), {}, {}, frozenset())
            return
        current = read_current()
        if self.event is None and current is not None:
            self.event = current
        if self.event is None:
            self._publish(views.build_view(self._model(now, current_event=current)), {}, {}, frozenset())
            return
        root = paths.htb_dir(self.event)
        if self.tail is None:
            self.tail, self.flag_values = EventTail(root), FlagValues(root)
        state = read_state(root)
        partial = []
        if state is not None and state.get("schema") == views.STATE_SCHEMA:
            if self.tail.sync(state):
                partial.append("events")
        challenges = self._challenges(state)
        steps = self._steps(state, challenges, now, partial)
        wanted = [cid for cid in self.wanted() if cid in challenges]
        notes = {cid: read_notes(self.event, cid) for cid in wanted}
        if any(n["partial"] for n in notes.values()):
            partial.append("notes")
        if self.flag_values.sync():
            partial.append("flags")
        model = self._model(now, pinned=self.event, current_event=current, state=state,
                            events=list(self.tail.ring), latest=dict(self.tail.latest),
                            latest_attempt=dict(self.tail.latest_attempt), feed_total=self.tail.total, steps=steps,
                            notes=notes, timeline=self._timeline(state, now), partial=partial)
        built = views.build_view(model)
        details = {cid: d for cid in wanted if (d := views.build_detail(model, cid)) is not None}
        self._publish(built, details, dict(self.flag_values.values), frozenset(challenges))

    @staticmethod
    def _challenges(state) -> dict[str, dict]:
        if not isinstance(state, dict) or state.get("schema") != views.STATE_SCHEMA:
            return {}
        rows = state.get("challenges") if isinstance(state.get("challenges"), list) else []
        out = {}
        for row in rows[:views.MAX_CHALLENGES]:
            if isinstance(row, dict) and views._id(row.get("id")):
                out.setdefault(row["id"], row)
        return out

    def _attempts(self, challenges: dict, wanted: list[str]) -> dict[str, bool]:
        """Attempt id → live, for the running attempts and the wanted challenges' latest attempts."""
        out: dict[str, bool] = {}
        for cid, row in challenges.items():
            aid = row.get("attempt_id") if isinstance(row.get("attempt_id"), str) else None
            running = row.get("state") == "running"
            if not running and cid not in wanted:
                continue
            aid = aid or (self.tail.latest_attempt.get(cid) if self.tail else None)
            if aid is None or attempt_agent(aid) is None or attempt_challenge(aid) != cid:
                continue
            started = views._num(row.get("attempt_started_at"))
            live = running and aid == row.get("attempt_id") and started is not None and started >= self.started_at
            out[aid] = out.get(aid, False) or live
        return out

    def _steps(self, state, challenges: dict, now: float, partial: list) -> dict[str, dict]:
        out = {}
        root = paths.htb_dir(self.event)
        for aid, live in self._attempts(challenges, self.wanted()).items():
            reader = self.readers.get(aid)
            if reader is None:
                reader = self.readers[aid] = StepReader(root, aid)
            self.readers.move_to_end(aid)
            reader.poll(now, live)
            fresh = reader.take_fresh()
            if aid not in self.dropped:
                for step in fresh:
                    if step["at"] is not None and self.started_at <= step["at"] <= now + views.CLOCK_SLACK_S:
                        bucket = int(step["at"] // views.BUCKET_S)
                        self.buckets[bucket] = self.buckets.get(bucket, 0) + 1
            out[aid] = reader.view()
            if out[aid]["partial"]:
                partial.append("steps")
        while len(self.readers) > MAX_READERS:
            aid, _ = self.readers.popitem(last=False)
            self.dropped.add(aid)
        return out

    def _timeline(self, state, now: float) -> dict:
        event = state.get("event") if isinstance(state, dict) and isinstance(state.get("event"), dict) else {}
        starts = views._num(event.get("starts_at"))
        origin_bucket = int((starts if starts is not None and starts <= now else self.started_at) // views.BUCKET_S)
        last = int(now // views.BUCKET_S)
        origin_bucket = max(origin_bucket, last - MAX_BUCKETS + 1)
        counts = [self.buckets.get(b, 0) for b in range(origin_bucket, last + 1)]
        for b in [b for b in self.buckets if b < origin_bucket]:
            del self.buckets[b]
        return {"origin": float(origin_bucket * views.BUCKET_S), "counts": counts}

    # -- publishing --

    def _publish(self, built: dict, details: dict, flags: dict, known: frozenset) -> None:
        masker = views.Masker(flags.values())
        finished = views.finish(built, masker)
        finished_details = {cid: views.finish(d, masker) for cid, d in details.items()}
        # the unmasked data stays in memory only, so a stale view can be masked again with newer flag values
        self.last_built, self.last_built_details, self.stale_since = built, details, None
        self._snapshot = Snapshot(view=_json(finished), details={c: _json(d) for c, d in finished_details.items()},
                                  flags=dict(flags), known=known)

    def _refresh_flags(self) -> dict:
        """The newest flag values, read even when ``state.json`` cannot be (a stale view is masked with them)."""
        if self.flag_values is not None:
            try:
                self.flag_values.sync()
            except Exception as error:
                self._log(error)
            return dict(self.flag_values.values)
        return dict(self._snapshot.flags)

    def _stale(self, now: float, reason: str) -> None:
        if self.stale_since is None:
            self.stale_since = now
        flags = self._refresh_flags()
        masker = views.Masker(flags.values())
        base = self.last_built or views.build_view(self._model(now))
        stale = {"stale": True, "stale_since": self.stale_since, "stale_reason": reason, "server_now": now}
        view = views.finish({**base, **stale}, masker)
        details = {cid: _json(views.finish({**d, **stale}, masker)) for cid, d in self.last_built_details.items()}
        self._snapshot = Snapshot(view=_json(view), details=details, flags=flags, known=self._snapshot.known)

    def _log(self, error: Exception) -> None:
        """One line on stderr, at most once a minute per kind: the type and where, never the exception's text."""
        frame = traceback.extract_tb(error.__traceback__)[-1] if error.__traceback__ else None
        where = f"{Path(frame.filename).name}:{frame.lineno}" if frame else "?"
        key = f"{type(error).__name__} at {where}"
        if time.monotonic() - self._errors.get(key, -1e9) >= 60:
            self._errors[key] = time.monotonic()
            print(f"sapper htb page: collector: {key}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------- HTTP

def load_static(folder: Path = STATIC_DIR) -> dict[str, tuple[bytes, str]]:
    """``name`` → (bytes, content type) for the files of ``static/`` and ``static/fonts/``: the fixed list of names."""
    out = {}
    for sub, prefix in ((folder, ""), (folder / "fonts", "fonts/")):
        if not sub.is_dir() or sub.is_symlink():
            continue
        for path in sorted(sub.iterdir()):
            kind = STATIC_TYPES.get(path.suffix.lower())
            if (kind and STATIC_NAME_RE.fullmatch(path.name) and path.is_file() and not path.is_symlink()
                    and path.stat().st_size <= STATIC_FILE_CAP):
                out[prefix + path.name] = (path.read_bytes(), kind)
    return out


class PageServer(ThreadingHTTPServer):
    """127.0.0.1 only; at most ``MAX_CONNECTIONS`` requests at once (a further connection is closed at once)."""

    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True
    request_queue_size = MAX_CONNECTIONS

    def __init__(self, collector: Collector, port: int = 8765, bind: str = BIND, static: dict | None = None):
        if bind != BIND:
            raise ValueError(f"the page binds {BIND} only, not {bind!r}")
        self.collector = collector
        self.static = load_static() if static is None else static
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__((bind, port), Handler)
        self.port = self.server_address[1]
        self.hosts = {f"localhost:{self.port}", f"127.0.0.1:{self.port}"}
        self.origins = {f"http://{host}" for host in self.hosts}

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass  # no traceback on the console: it could carry request data


class Handler(BaseHTTPRequestHandler):
    server_version = "sapper-page"
    sys_version = ""
    protocol_version = "HTTP/1.0"
    timeout = SOCKET_TIMEOUT_S
    server: PageServer

    def version_string(self):
        return self.server_version

    def log_message(self, format, *args):
        pass

    def log_request(self, code="-", size="-"):
        pass

    def send_error(self, code, message=None, explain=None):
        code = 405 if code == 501 else code
        extra = (("Allow", "GET, HEAD"),) if code == 405 else ()
        self._send(code, _json({"error": ERRORS.get(code, "error")}), JSON_TYPE, extra)

    def _send(self, code: int, body: bytes, content_type: str, extra=()) -> None:
        self.send_response(code)
        for name, value in (("Content-Type", content_type), ("Content-Length", str(len(body))),
                            ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                            ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", CSP),
                            ("Connection", "close"), *extra):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._route()

    def do_HEAD(self):
        self._route()

    def _refuse_method(self):
        self.send_error(405)

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _refuse_method

    def _forbidden(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].strip().lower() not in self.server.hosts:
            return True
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1 or (origins and origins[0].strip().lower() not in self.server.origins):
            return True
        sites = self.headers.get_all("Sec-Fetch-Site") or []
        return any(site.strip().lower() not in ("same-origin", "none") for site in sites)

    def _path(self) -> str | None:
        raw = self.path
        if not raw.startswith("/"):
            return None
        raw = raw.split("?", 1)[0].split("#", 1)[0]
        try:
            path = urllib.parse.unquote(raw, errors="strict")
        except UnicodeDecodeError:
            return None
        return None if "\0" in path or "\\" in path else path

    def _route(self) -> None:
        try:
            if self._forbidden():
                return self.send_error(403)
            path = self._path()
            if path is None:
                return self.send_error(404)
            snapshot = self.server.collector.snapshot
            if path == "/" or path.startswith("/static/"):
                found = self.server.static.get("index.html" if path == "/" else path[len("/static/"):])
                return self._send(200, *found) if found else self.send_error(404)
            if path == "/api/view":
                return self._send(200, snapshot.view, JSON_TYPE)
            if match := CHALLENGE_PATH.fullmatch(path):
                return self._challenge(snapshot, match.group(1))
            if match := FLAG_PATH.fullmatch(path):
                value = snapshot.flags.get(match.group(1))
                return self._send(200, _json({"value": value}), JSON_TYPE) if value is not None else self.send_error(404)
            return self.send_error(404)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return None
        except Exception:
            try:
                self.send_error(500)
            except Exception:
                pass

    def _challenge(self, snapshot: Snapshot, cid: str) -> None:
        if cid not in snapshot.known:
            return self.send_error(404)
        self.server.collector.want(cid)
        body = snapshot.details.get(cid)
        if body is None:
            body = _json({"schema": views.VIEW_SCHEMA, "loading": True, "id": cid})
        return self._send(200, body, JSON_TYPE)


# ---------------------------------------------------------------- the command

def main(event: str | None = None, port: int = 8765, bind: str = BIND, vpn_iface: str = "tun0",
         vpn_required: bool = False, quiet_alert_s: float = 300.0, no_usage: bool = False, demo: bool = False) -> int:
    """Serve until SIGINT, SIGTERM or SIGHUP; 0 on a clean stop, 2 on a bad option."""
    if bind != BIND:
        print(f"sapper htb page: the page binds {BIND} only; --bind {bind} refused", file=sys.stderr)
        return 2
    if event is not None and not views.ID_RE.fullmatch(event):
        print("sapper htb page: bad --event (use a-z, 0-9 and '-')", file=sys.stderr)
        return 2
    if not IFACE_RE.fullmatch(vpn_iface):
        print("sapper htb page: bad --vpn-iface", file=sys.stderr)
        return 2
    if not 0 <= port <= 65535 or not (math.isfinite(quiet_alert_s) and quiet_alert_s > 0):
        print("sapper htb page: bad --port or --quiet-alert-s", file=sys.stderr)
        return 2
    usage = None if no_usage or demo else UsageProbes()
    collector = Collector(event=event or (None if demo else read_current()), demo=demo, vpn_iface=vpn_iface,
                          vpn_required=vpn_required, quiet_s=quiet_alert_s, usage=usage)
    collector.cycle()
    server = PageServer(collector, port=port)
    stop = threading.Event()

    def on_signal(signum, frame):
        if not stop.is_set():
            stop.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, on_signal)
    worker = threading.Thread(target=collector.run, args=(stop,), name="collector", daemon=True)
    worker.start()
    if usage is not None:
        usage.start()
    following = "demo" if demo else (f"event {collector.event}" if collector.event else "no event yet")
    print(f"sapper htb page: http://localhost:{server.port}/ ({following}); Ctrl-C stops it", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        stop.set()
        server.server_close()
        worker.join(10)
        if usage is not None:
            usage.stop()
    return 0
