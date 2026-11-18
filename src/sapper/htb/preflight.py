"""``sapper htb preflight``: is HTB answering the way ``mapping.toml`` says, before the queue acts on it?

``run(client, event_id)`` makes one read-only call per method and checks each reply with the client's strict parser
(``ReplyMismatch``): ``tools/list`` against the mapping, ``events`` (the event is listed), ``details``, ``my_teams``
(the team id is known: the event details' participating team, else the account's only team), ``team_solves``,
``scores``, ``all_solves``, ``challenge_solves`` (the first challenge) and ``container_status`` (the first challenge
with an instance: ready and HTB's "not running" answer are both fine). ``download`` is not called (its reply has never
been seen). It never calls start, stop, submit, join or download. One ``Check`` per method: ``ok`` true, false
(failed) or None (not checked), a ``detail`` and the mapping row's ``verified`` flag. The controller runs it at
start-up: a failure of a method in ``HOLD`` keeps its queue paused (``Controller._preflight_check``).

``spawn(client, htb_id, ...)`` is the optional round trip (``--spawn <challenge>``): start the container, ask its status
until ready (the controller's bounds), build the target, a TCP connect to its first port (every ``REACH_EVERY_S`` for at
most ``REACH_WAIT_S``, as the controller does), and stop the container in a ``finally`` (any failure, Ctrl-C).
``hold_lock`` refuses it while a controller holds the event's lock (the controller owns the event's containers).
"""

from __future__ import annotations

import fcntl
import os
import time
from dataclasses import dataclass
from pathlib import Path

from . import mapping as mapping_mod
from .client import HTBError, ReplyMismatch, Unavailable

# A failure of one of these keeps the controller's queue paused (the queue needs them to pick and run a challenge).
HOLD = ("details", "team_solves", "my_teams", "container_status")
UNSEEN = "unverified: no reply seen yet"


@dataclass
class Check:
    method: str
    ok: bool | None          # None: not checked
    detail: str
    verified: bool | None    # the mapping row's flag (None: no row)

    def line(self) -> str:
        if self.ok is None:
            word = self.detail
        elif self.ok:
            word = "ok" + (f" ({self.detail})" if self.detail else "")
        else:
            word = f"FAIL: {self.detail}"
        return f"  {self.method:17} {word}" + ("  [mapping row unverified]" if self.verified is False and self.ok
                                                else "")


def summary(checks: list[Check]) -> str:
    failed = [c.method for c in checks if c.ok is False]
    counts = (f"{sum(c.ok is True for c in checks)} ok, {len(failed)} failed, "
              f"{sum(c.ok is None for c in checks)} not checked")
    return f"preflight: {counts}" + (f" ({', '.join(failed)})" if failed else "")


class Busy(RuntimeError):
    """A controller holds the event's lock."""


class _Failed(Exception):
    """A spawn step failed (and was reported)."""


def _verified(client, method: str) -> bool | None:
    row = (getattr(getattr(client, "mapping", None), "rows", None) or {}).get(method)
    return bool(row["verified"]) if row is not None else None


def _failure(client, error: BaseException) -> str:
    if isinstance(error, HTBError):
        return str(error)  # already redacted and capped
    return client.redactor.capped(f"{type(error).__name__}: {error}")


def run(client, event_id, stop=None) -> list[Check]:
    """The read-only check, one call per method (module docstring). Once ``stop()`` is true no further call is made
    (the rest: not checked); when the first call (``tools``) finds HTB not answering at all (``Unavailable``, or the
    client went down), the others are not made either and fail as "not checked: HTB did not answer"."""
    checks: list[Check] = []
    halted: list[str] = []

    def skipped() -> tuple | None:
        """``(ok, detail)`` when no call may be made now, else None."""
        if stop is not None and stop():
            return None, "not checked: stopped"
        return (False, halted[0]) if halted else None

    def call(method: str, function, judge):
        """``function()``'s value (None when it raised or was not made); ``judge(value)`` → ``(problem | None,
        detail)``."""
        if (why := skipped()) is not None:
            checks.append(Check(method, why[0], why[1], _verified(client, method)))
            return None
        try:
            value = function()
        except Exception as error:  # noqa: BLE001 - every failure is a FAIL line, never a crash
            checks.append(Check(method, False, _failure(client, error), _verified(client, method)))
            if method == "tools" and (isinstance(error, Unavailable) or getattr(client, "state", None) == "down"):
                halted.append("not checked: HTB did not answer")
            return None
        problem, detail = judge(value)
        checks.append(Check(method, problem is None, problem or detail, _verified(client, method)))
        return value

    def fit(tools):
        bad = [reason for reason in mapping_mod.check(client.mapping, tools).values() if reason]
        return ("; ".join(bad), "") if bad else (None, "every mapped method fits")

    call("tools", client.tools, fit)
    call("events", client.events, lambda events: (None, "the event is listed") if any(
        str(e.id) == str(event_id) for e in events) else (f"event {event_id} is not in HTB's list of events", ""))
    details = call("details", lambda: client.details(event_id), lambda d: (
        ("; ".join(d.mismatches), "") if d.mismatches else (None, f"{len(d.challenges)} challenge(s)")))

    def team(teams):
        if details is not None and details.team_id is not None:
            return None, "team id known from the event details"
        if len(teams) == 1:
            return None, "team id known: the account's only team"
        return f"cannot tell the team id: the event details name none and Get My Teams lists {len(teams)}", ""

    call("my_teams", client.my_teams, team)
    call("team_solves", lambda: client.team_solves(event_id), lambda s: (None, f"{len(s)} solved"))
    call("scores", lambda: client.scores(event_id), lambda s: (None, f"{len(s)} team(s)"))
    call("all_solves", lambda: client.all_solves(event_id), lambda s: (None, f"{len(s)} solve(s)"))
    challenges = details.challenges if details is not None else None
    for method, pick, ask, judge in (
            ("challenge_solves", lambda c: True, client.challenge_solves, lambda n: (
                (None, f"{n} solve(s)") if n is not None else ("no list of solves in the reply", ""))),
            ("container_status", lambda c: c.has_container is True, client.container_status, lambda s: (
                None, "ready" if s.target else "not running" if (s.state or "") == "stopped" else
                f"status {s.state}"))):
        if (why := skipped()) is not None:
            checks.append(Check(method, why[0], why[1], _verified(client, method)))
            continue
        if challenges is None:
            checks.append(Check(method, False, "not checked: details failed", _verified(client, method)))
            continue
        first = next((c for c in challenges if pick(c)), None)
        if first is None:
            checks.append(Check(method, True, "not called: no challenge to ask about", _verified(client, method)))
            continue
        call(method, lambda: ask(first.htb_id), judge)
    checks.append(Check("download", None, UNSEEN, _verified(client, "download")))
    return checks


def hold_lock(event_dir: Path) -> int | None:
    """Take the event's controller lock (shared with nothing: a controller started meanwhile is refused); the fd to
    keep open, or None when no controller ever ran there (no lock file; nothing is created). ``Busy`` if a controller
    holds it."""
    try:
        fd = os.open(Path(event_dir) / "controller.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Busy("a controller runs for this event (it holds controller.lock) and owns its containers; --spawn "
                   "refused (stop the controller first, or run without --spawn)") from None
    return fd


def spawn(client, htb_id, *, ready_s: float, poll_s: float, report, clock=time.monotonic, sleep=time.sleep) -> dict:
    """The container round trip; ``report(Check)`` is called for each step as it ends. Returns ``{"passed": bool,
    "stopped": bool | None (None: no start was sent), "interrupted": bool}``."""
    from .controller import REACH_EVERY_S, REACH_WAIT_S, _connect, host_port

    sent, passed, interrupted, stopped = False, False, False, None
    try:
        sent = True
        client.container_start(htb_id)
        report(Check("container_start", True, "HTB accepted the start", _verified(client, "container_start")))
        deadline, last, target = clock() + ready_s, "no answer", None
        while target is None:
            try:
                status = client.container_status(htb_id)
            except ReplyMismatch as error:
                report(Check("container_status", False, str(error), _verified(client, "container_status")))
                raise _Failed
            except HTBError as error:
                last = f"error: {error}"
            else:
                target, last = status.target, status.state or "unknown"
            if target is None:
                if clock() >= deadline:
                    report(Check("container_status", False, f"not ready after {ready_s:g}s; last status: {last}",
                                 _verified(client, "container_status")))
                    raise _Failed
                sleep(poll_s)
        report(Check("container_status", True, "ready", _verified(client, "container_status")))
        endpoint = host_port(target)
        if endpoint is None:
            report(Check("target", False, "the ready reply names no host:port", None))
            raise _Failed
        report(Check("target", True, f"{endpoint[0]}:{endpoint[1]}", None))
        deadline = clock() + REACH_WAIT_S
        while not _connect(endpoint, 2.0):
            if clock() >= deadline:
                report(Check("tcp_connect", False, f"no TCP connection accepted within {REACH_WAIT_S:g}s", None))
                raise _Failed
            sleep(REACH_EVERY_S)
        report(Check("tcp_connect", True, "the target accepted a TCP connection", None))
        passed = True
    except _Failed:  # reported already
        pass
    except KeyboardInterrupt:
        interrupted = True
        report(Check("interrupted", False, "Ctrl-C", None))
    except HTBError as error:
        report(Check("container_start", False, str(error), _verified(client, "container_start")))
    finally:
        if sent:  # whatever happened after the start was sent (a failure, Ctrl-C): stop what may run
            stopped = False
            for last_try in (False, True):  # a Ctrl-C during the stop: the stop is tried once more
                try:
                    client.container_stop(htb_id)
                    stopped = True
                    report(Check("container_stop", True, "stopped", _verified(client, "container_stop")))
                    break
                except KeyboardInterrupt:
                    interrupted = True
                    if last_try:
                        report(Check("container_stop", False, "interrupted (Ctrl-C) twice",
                                     _verified(client, "container_stop")))
                except Exception as error:  # noqa: BLE001 - reported; the caller says a container may be left running
                    report(Check("container_stop", False, _failure(client, error), _verified(client, "container_stop")))
                    break
    return {"passed": passed and stopped is True, "stopped": stopped, "interrupted": interrupted}
