"""Plan usage left per vendor, for the monitoring page's meters (Plan 009 §3, §4.9). A convenience: 008's ``vendors``
health stays the source of truth, and a probe that fails only hides its meter.

- **Claude**: ``claude -p /usage --output-format stream-json --verbose --no-session-persistence --safe-mode
  --strict-mcp-config``. A local command (no model turn): the reply carries ``usage_report.rate_limits.limits[]``
  (``kind``, ``percent`` used, ``resets_at``, ``scope.model.display_name``); rows ``weekly_all`` and
  ``weekly_scoped`` are kept. **Never a model prompt:** a reply counts only if it carries a ``usage_report`` and its
  ``result`` line says ``num_turns == 0`` (and no cost). A ``result`` with turns or cost above zero, or without a
  report, turns the Claude meter off for the rest of the run (``off``): a future CLI may treat ``/usage`` as a prompt.
- **Codex**: ``codex -c check_for_update_on_startup=false app-server`` over stdio: ``initialize`` (id 1), the
  ``initialized`` notification, ``account/rateLimits/read`` (id 2); each reply's id and type are checked.
- **DeepSeek**: ``GET https://api.deepseek.com/user/balance`` with the key the adapter itself reads
  (``agents.deepseek._read_key(KEY_FILE)``); TLS verified, no redirect followed, at most 64 KB read, errors cut to a
  host-only message. A balance of 0 or ``is_available == false`` is ``out_of_balance``.

**Guards and cleanup.** Each CLI runs with an environment built for that child (never the server's own): the Claude
adapter's strip list (``CLAUDECODE``, ``CLAUDE_CODE_*``, ``ANTHROPIC_*``, the API-key variables) plus
``DEEPSEEK_API_KEY``, and ``runner.FREEZE_ENV`` (no self-update); in a fresh ``mkdtemp`` folder outside
``/srv/sapper`` and the repository; in its own process group. One monotonic deadline covers the whole probe; stdout is
read as bytes with a 1 MB cap; in ``finally`` (success, failure, timeout, shutdown) the group is killed with SIGKILL,
the child reaped, the pipes closed and the folder removed. Probes are never killed by name.

``UsageProbes`` runs one thread per vendor: a probe every ``every_s`` (300); after a failure the wait doubles, up to
30 minutes. ``results()`` gives, per vendor, ``{ok, windows, balance, currency, available, out_of_balance, note,
plan, last_ok_at, last_try_at, error, off, off_reason}`` (the last good numbers are kept after a failure). A request
to the page never starts a probe. No key or token ever enters a result, an error text or a log line.
"""

from __future__ import annotations

import json
import os
import select
import shutil
import signal
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import weakref
from datetime import datetime
from pathlib import Path

from .. import runner
from ..agents.claude import _STRIP_EXACT, _STRIP_PREFIX

DEADLINE_S = 60.0
EVERY_S = 300.0
MAX_WAIT_S = 1800.0
OUTPUT_CAP = 1 << 20
BALANCE_CAP = 64 << 10
BALANCE_URL = "https://api.deepseek.com/user/balance"
BALANCE_HOST = "api.deepseek.com"
CLAUDE_ARGS = ["-p", "/usage", "--output-format", "stream-json", "--verbose", "--no-session-persistence",
               "--safe-mode", "--strict-mcp-config"]
CODEX_ARGS = ["-c", "check_for_update_on_startup=false", "app-server"]
CLAUDE_KINDS = ("weekly_all", "weekly_scoped")
VENDORS = ("claude", "codex", "deepseek")


class ProbeError(Exception):
    """A probe failed; the text is safe to show (no key, no token, no output)."""


class MeterOff(ProbeError):
    """The reply showed a model turn or cost: the meter turns itself off for the rest of the run."""


def clean_env(base: dict | None = None) -> dict:
    """The environment for one probe child: no vendor or session variables, no API key, no self-update."""
    source = dict(os.environ if base is None else base)
    env = {k: v for k, v in source.items()
           if k not in _STRIP_EXACT and not k.startswith(_STRIP_PREFIX) and k != "DEEPSEEK_API_KEY"}
    env.update(runner.FREEZE_ENV)
    return env


# ---------------------------------------------------------------- running one CLI

def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


_LIVE_LOCK = threading.Lock()
_LIVE: dict["Child", threading.Thread] = {}  # running children -> the thread that started them (for ``stop``)
_STOPPING: "weakref.WeakSet[threading.Thread]" = weakref.WeakSet()  # threads that may start no more children


class Child:
    """One CLI in its own group and folder, read as bytes against one monotonic deadline; ``close()`` always kills
    and reaps the group, closes the pipes and removes the folder. ``cancel()`` (from another thread, at shutdown)
    kills the group at once; the reading thread then fails and runs its own ``close()``."""

    def __init__(self, argv: list[str], deadline: float, *, stdin: bool = False, cap: int = OUTPUT_CAP,
                 env: dict | None = None):
        self.deadline, self.cap = deadline, cap
        self.folder = tempfile.mkdtemp(prefix="sapper-usage-")
        self.buffer, self.total, self.cancelled = b"", 0, False
        try:
            with _LIVE_LOCK:  # started and registered in one step, so ``stop`` can never miss a child
                if threading.current_thread() in _STOPPING:
                    raise ProbeError("cancelled at shutdown")
                self.proc = subprocess.Popen(
                    argv, cwd=self.folder, env=env if env is not None else clean_env(),
                    stdin=subprocess.PIPE if stdin else subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
                _LIVE[self] = threading.current_thread()
        except BaseException:
            shutil.rmtree(self.folder, ignore_errors=True)
            raise

    def cancel(self) -> None:
        self.cancelled = True
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def send(self, message: dict) -> None:
        try:
            self.proc.stdin.write((json.dumps(message) + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            raise ProbeError("the CLI closed its input") from None

    def _fill(self) -> bool:
        """Read what is there (waiting at most until the deadline); False at the end of the output."""
        if self.cancelled:
            raise ProbeError("cancelled at shutdown")
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ProbeError("no answer within the deadline")
        fd = self.proc.stdout.fileno()
        ready, _, _ = select.select([fd], [], [], min(remaining, 0.25))
        if not ready:
            if self.proc.poll() is not None:  # exited; a grandchild may still hold the pipe: stop reading soon
                ready, _, _ = select.select([fd], [], [], 0.05)
                if not ready:
                    return self._ended()
            else:
                return True
        data = os.read(fd, 65536)
        if not data:
            return self._ended()
        self.total += len(data)
        if self.total > self.cap:
            raise ProbeError(f"more than {self.cap} bytes of output")
        self.buffer += data
        return True

    def _ended(self) -> bool:
        """The output ended: False, unless the end came from ``cancel()`` (then the probe fails)."""
        if self.cancelled:
            raise ProbeError("cancelled at shutdown")
        return False

    def read_all(self) -> bytes:
        while self._fill():
            pass
        return self.buffer

    def read_message(self, want_id: int) -> dict:
        """The next JSON line whose ``id`` is ``want_id`` (notifications and other lines are skipped)."""
        while True:
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                try:
                    message = json.loads(line.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if isinstance(message, dict) and message.get("id") == want_id:
                    return message
            if not self._fill():
                raise ProbeError(f"the CLI ended before answering request {want_id}")

    def close(self) -> None:
        try:
            _kill_group(self.proc)
        finally:
            for stream in (self.proc.stdin, self.proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            shutil.rmtree(self.folder, ignore_errors=True)
            with _LIVE_LOCK:
                _LIVE.pop(self, None)


def run_cli(argv: list[str], deadline: float, cap: int = OUTPUT_CAP, env: dict | None = None) -> bytes:
    """All of a CLI's stdout (bytes), the group killed and reaped afterwards whatever happens."""
    child = Child(argv, deadline, cap=cap, env=env)
    try:
        return child.read_all()
    finally:
        child.close()


# ---------------------------------------------------------------- parsing replies

def _ts(value) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _left(percent_used) -> float | None:
    if isinstance(percent_used, bool) or not isinstance(percent_used, (int, float)):
        return None
    return max(0.0, min(1.0, 1 - float(percent_used) / 100))


def parse_claude(output: bytes) -> dict:
    """``{windows}`` from the stream-json reply; ``MeterOff`` when it shows a model turn or cost; ``ProbeError`` when
    it has no ``result`` line."""
    report, result = None, None
    for line in output.splitlines():
        try:
            event = json.loads(line.decode("utf-8", errors="replace"))
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        if isinstance(event.get("usage_report"), dict):
            report = event["usage_report"]
        if event.get("type") == "result":
            result = event
    if result is None:
        raise ProbeError("no result line in the reply")
    turns, cost = result.get("num_turns"), result.get("total_cost_usd")
    if turns != 0 or (isinstance(cost, (int, float)) and cost > 0) or report is None:
        shown = lambda v: str(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else "?"
        raise MeterOff(f"/usage looked like a model prompt (turns {shown(turns)}, cost {shown(cost)}, "
                       f"report {'present' if report else 'missing'}); meter off")
    windows = []
    limits = (report.get("rate_limits") or {}).get("limits") if isinstance(report.get("rate_limits"), dict) else None
    for row in limits if isinstance(limits, list) else []:
        if not isinstance(row, dict) or row.get("kind") not in CLAUDE_KINDS:
            continue
        left = _left(row.get("percent"))
        if left is None:
            continue
        scope = row.get("scope") if isinstance(row.get("scope"), dict) else {}
        model = scope.get("model") if isinstance(scope.get("model"), dict) else {}
        label = "all" if row["kind"] == "weekly_all" else str(model.get("display_name") or "scoped").lower()[:24]
        windows.append({"label": label, "kind": row["kind"], "left": left, "resets_at": _ts(row.get("resets_at"))})
    if not windows:
        raise ProbeError("the usage report has no weekly rows")
    return {"windows": windows}


def parse_codex(result) -> dict:
    """``{windows, note, plan}`` from the ``account/rateLimits/read`` result."""
    if not isinstance(result, dict):
        raise ProbeError("account/rateLimits/read: no result object")
    limits = result.get("rateLimits") if isinstance(result.get("rateLimits"), dict) else {}
    windows = []
    for key in ("primary", "secondary"):
        window = limits.get(key)
        if not isinstance(window, dict):
            continue
        left = _left(window.get("usedPercent"))
        if left is None:
            continue
        minutes = window.get("windowDurationMins") if isinstance(window.get("windowDurationMins"), int) else 0
        label = "week" if minutes >= 10080 else f"{minutes // 60}h" if minutes >= 60 else f"{minutes}m"
        windows.append({"label": label, "kind": key, "left": left, "resets_at": _ts(window.get("resetsAt"))})
    if not windows:
        raise ProbeError("account/rateLimits/read: no window")
    credits = result.get("rateLimitResetCredits") if isinstance(result.get("rateLimitResetCredits"), dict) else {}
    banked = credits.get("availableCount")
    plan = limits.get("planType")
    return {"windows": windows, "note": f"{banked} full resets banked" if isinstance(banked, int) and banked else None,
            "plan": plan[:24] if isinstance(plan, str) else None}


def parse_balance(data) -> dict:
    """``{balance, currency, available, out_of_balance}`` from DeepSeek's balance reply (USD preferred)."""
    if not isinstance(data, dict):
        raise ProbeError("balance: not a JSON object")
    infos = [i for i in data.get("balance_infos") or [] if isinstance(i, dict)]
    pick = next((i for i in infos if i.get("currency") == "USD"), infos[0] if infos else None)
    if pick is None:
        raise ProbeError("balance: no balance_infos")
    try:
        balance = float(pick.get("total_balance"))
    except (TypeError, ValueError):
        raise ProbeError("balance: total_balance is not a number") from None
    available = data.get("is_available") if isinstance(data.get("is_available"), bool) else None
    currency = pick.get("currency") if isinstance(pick.get("currency"), str) else None
    return {"balance": balance, "currency": currency[:8] if currency else None, "available": available,
            "out_of_balance": balance <= 0 or available is False}


# ---------------------------------------------------------------- the three probes

def probe_claude(deadline: float, executable: str | None = None) -> dict:
    claude = executable or shutil.which("claude") or str(Path.home() / ".local/bin/claude")
    return parse_claude(run_cli([claude, *CLAUDE_ARGS], deadline))


def probe_codex(deadline: float, executable: str | None = None) -> dict:
    codex = executable or shutil.which("codex") or "codex"
    child = Child([codex, *CODEX_ARGS], deadline, stdin=True)
    try:
        child.send({"id": 1, "method": "initialize",
                    "params": {"clientInfo": {"name": "sapper-page", "title": "Sapper page", "version": "1"}}})
        reply = child.read_message(1)
        if not isinstance(reply.get("result"), dict):
            raise ProbeError("initialize: no result")
        child.send({"method": "initialized"})
        child.send({"id": 2, "method": "account/rateLimits/read"})
        reply = child.read_message(2)
        if "error" in reply:
            raise ProbeError("account/rateLimits/read: error reply")
        return parse_codex(reply.get("result"))
    finally:
        child.close()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ProbeError(f"balance: {BALANCE_HOST} answered with a redirect")


def probe_deepseek(deadline: float, read_key=None, opener=None) -> dict:
    if read_key is None:
        from ..agents import deepseek

        def read_key():
            return deepseek._read_key(deepseek.KEY_FILE)
    try:
        key = read_key()
    except Exception as error:  # the key's text must never reach a message
        raise ProbeError(f"balance: no DeepSeek key ({type(error).__name__})") from None
    opener = opener or urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                                                   _NoRedirect())
    request = urllib.request.Request(BALANCE_URL, headers={"Authorization": f"Bearer {key}",
                                                           "Accept": "application/json"})
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProbeError("balance: no time left")
    try:
        with opener.open(request, timeout=min(remaining, 30)) as reply:
            body = _read_by(reply, deadline)
    except ProbeError:
        raise
    except urllib.error.HTTPError as error:
        raise ProbeError(f"balance: HTTP {error.code} from {BALANCE_HOST}") from None
    except Exception as error:
        raise ProbeError(f"balance: {type(error).__name__} talking to {BALANCE_HOST}") from None
    if len(body) > BALANCE_CAP:
        raise ProbeError(f"balance: reply larger than {BALANCE_CAP} bytes")
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        raise ProbeError("balance: reply is not JSON") from None
    return parse_balance(data)


def _read_by(reply, deadline: float) -> bytes:
    """At most ``BALANCE_CAP + 1`` bytes of ``reply``, finished before ``deadline``: each read waits at most the time
    left (the socket's timeout is set to it before every read, and ``read1`` makes one receive at most), and a reply
    that is complete only after the deadline is refused."""
    sock = getattr(getattr(getattr(reply, "fp", None), "raw", None), "_sock", None)
    read = getattr(reply, "read1", None) or reply.read
    body = b""
    while len(body) <= BALANCE_CAP:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProbeError(f"balance: no complete reply from {BALANCE_HOST} within the deadline")
        if sock is not None:
            sock.settimeout(remaining)
        chunk = read(8192)
        if not chunk:
            break
        body += chunk
    if time.monotonic() > deadline:
        raise ProbeError(f"balance: no complete reply from {BALANCE_HOST} within the deadline")
    return body


DEFAULT_PROBES = {"claude": probe_claude, "codex": probe_codex, "deepseek": probe_deepseek}


# ---------------------------------------------------------------- the threads

def _empty() -> dict:
    return {"ok": False, "windows": [], "balance": None, "currency": None, "available": None, "out_of_balance": False,
            "note": None, "plan": None, "last_ok_at": None, "last_try_at": None, "error": None, "off": False,
            "off_reason": None}


class UsageProbes:
    """One thread per vendor running its probe (``probes``: vendor → ``probe(deadline) -> dict``)."""

    def __init__(self, probes: dict | None = None, *, every_s: float = EVERY_S, deadline_s: float = DEADLINE_S,
                 max_wait_s: float = MAX_WAIT_S, clock=time.time):
        self.probes = dict(DEFAULT_PROBES if probes is None else probes)
        self.every_s, self.deadline_s, self.max_wait_s, self.clock = every_s, deadline_s, max_wait_s, clock
        self._lock = threading.Lock()
        self._results = {name: _empty() for name in self.probes}
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        for name in self.probes:
            thread = threading.Thread(target=self._loop, args=(name,), name=f"usage-{name}", daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self, join_s: float = 10.0) -> None:
        """Stop the threads: from now on they start no child; every child they run is cancelled (its group killed)
        and this waits until each one is reaped (``close()``), so no CLI outlives the server. A thread still in an
        HTTP call (DeepSeek, no child) is left to its own deadline."""
        self._stop.set()
        with _LIVE_LOCK:
            _STOPPING.update(self._threads)
        end = time.monotonic() + join_s
        while (mine := self._children()) and time.monotonic() < end:
            for child in mine:
                child.cancel()
            for thread in self._threads:
                thread.join(0.05)
        for child in self._children():  # a thread that did not get to its cleanup in time: do it here
            child.close()
        for thread in self._threads:
            thread.join(0.2)

    def _children(self) -> list:
        with _LIVE_LOCK:
            return [child for child, owner in _LIVE.items() if owner in self._threads]

    def results(self) -> dict:
        with self._lock:
            return {name: dict(result, windows=[dict(w) for w in result["windows"]])
                    for name, result in self._results.items()}

    def run_once(self, name: str) -> bool:
        """One probe of ``name``; True on success (the result is stored either way)."""
        tried = self.clock()
        try:
            got = self.probes[name](time.monotonic() + self.deadline_s)
        except MeterOff as error:
            self._store(name, tried, error=str(error)[:200], off=True)
            return False
        except ProbeError as error:
            self._store(name, tried, error=str(error)[:200])
            return False
        except Exception as error:  # a probe must never stop its thread; only the type is shown
            self._store(name, tried, error=f"probe failed ({type(error).__name__})")
            return False
        if not isinstance(got, dict):
            self._store(name, tried, error="probe failed (no result)")
            return False
        self._store(name, tried, got=got)
        return True

    def _store(self, name: str, tried: float, got: dict | None = None, error: str | None = None,
               off: bool = False) -> None:
        with self._lock:
            result = self._results[name]
            result["last_try_at"] = tried
            if got is not None:
                for key in ("windows", "balance", "currency", "available", "out_of_balance", "note", "plan"):
                    if key in got:
                        result[key] = got[key]
                result.update(ok=True, last_ok_at=tried, error=None)
            else:
                result.update(ok=False, error=error)
            if off:
                result.update(off=True, off_reason=error, windows=[])

    def _loop(self, name: str) -> None:
        failures = 0
        while not self._stop.is_set():
            if self.run_once(name):
                failures = 0
            else:
                failures += 1
            with self._lock:
                if self._results[name]["off"]:
                    return
            wait = min(self.every_s * (2 ** failures), self.max_wait_s) if failures else self.every_s
            self._stop.wait(wait)
