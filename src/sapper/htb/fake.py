"""A fake HTB for tests and drills (never the default): the client interface over a JSON state file.

``SAPPER_HTB_FAKE=<path>`` (or ``FakeClient(path)``) names the file; it is read and written under a lock on every call,
so a controller and a test can share it. It holds::

    {"event": {"id": 1, "name": "Drill", "flag_format": "HTB{...}"},
     "teams": [{"id": 7, "name": "sapper"}], "scores": [{"team": "sapper", "points": 0, "rank": 1}],
     "challenges": [{"htb_id": 101, "name": "Web 1", "category": "web", "description": "...", "points": 100,
                     "solves": 12, "has_container": true, "files": "files/web1", "flag": "HTB{...}",
                     "difficulty": "Easy"}],
     "solved": [], "all_solves": [], "containers": {}, "knobs": {}, "calls": []}

A ``scores`` row may also have ``team_id``, ``solves`` and ``last_solve_at``. ``all_solves`` lists every team's solves
(``team_id``, ``team_name``, ``challenge_id``, ``challenge_name``, ``at``);
a correct submit adds our team's (the client's ``team_id``, else the first of ``teams``). ``files`` is a folder (relative to the state file) whose regular files a download copies. One container runs at a
time. ``calls`` records every call HTB "received" (method, arguments; a flag only as its SHA-256). Every string a
method returns passes through the redactor, as with the real client.

Knobs (``knobs`` in the file, or ``set_knob``): ``true`` (always), a count of calls, or a dict with ``times`` and
options. ``down`` (every call fails; submit → not_sent), ``fail_before_send`` (submit → not_sent, not received),
``timeout_after_send`` (received and judged, reply lost → unknown no_reply), ``unparsed_reply`` (received and judged
→ unknown unparsed_reply), ``reflect_secrets`` (the submit reply echoes the flag and the token; a ``scores``, ``all_solves`` or ``my_teams``
reply echoes the token and every solved challenge's flag in its names), ``rate_limited``
(``{"retry_after": s}``: submit → unknown no_reply with ``retry_after``, other calls raise), ``instance_dies`` (the
running container is gone at the next status).
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shutil
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from . import mapping as mapping_mod
from .client import (Challenge, ContainerStatus, Event, EventDetails, HTBError, ScoreRow,
                     SubmitResult, Team, Unavailable, safe_name)
from .redact import Redactor
from .token import Secret

KNOBS = ("down", "fail_before_send", "timeout_after_send", "unparsed_reply", "reflect_secrets", "rate_limited",
         "instance_dies")


@contextmanager
def _locked(path: Path):
    """The state, loaded under an exclusive lock and written back when the block ends (also on an error, so a knob
    that fired is counted)."""
    with open(path, "r+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        state = json.load(handle)
        for key, empty in (("knobs", {}), ("calls", []), ("solved", []), ("all_solves", []), ("containers", {})):
            state.setdefault(key, empty)
        try:
            yield state
        finally:
            handle.seek(0)
            handle.truncate()
            json.dump(state, handle, indent=1)
            handle.flush()
            os.fsync(handle.fileno())


def write_state(path, state: dict) -> Path:
    path = Path(path)
    path.write_text(json.dumps(state, indent=1))
    return path


def set_knob(path, name: str, value=True) -> None:
    if name not in KNOBS:
        raise ValueError(f"unknown fake knob {name!r}")
    with _locked(Path(path)) as state:
        if value in (None, False, 0):
            state["knobs"].pop(name, None)
        else:
            state["knobs"][name] = value


def calls(path, method: str | None = None) -> list[dict]:
    state = json.loads(Path(path).read_text())
    return [c for c in state.get("calls", []) if method is None or c["method"] == method]


def _knob(state: dict, name: str):
    """A non-empty dict (the knob's options) if it fires on this call (counting it down), else None."""
    value = state["knobs"].get(name)
    if value in (None, False, 0):
        return None
    if isinstance(value, bool):
        return {"on": True}
    if isinstance(value, int):
        if value <= 1:
            state["knobs"].pop(name)
        else:
            state["knobs"][name] = value - 1
        return {"on": True}
    if isinstance(value, dict):
        times = value.get("times")
        if times is not None:
            if times <= 1:
                state["knobs"].pop(name)
            else:
                state["knobs"][name] = {**value, "times": times - 1}
        return {"on": True, **value}
    return {"on": True}


class FakeClient:
    kind = "fake"

    def __init__(self, path=None, *, token: Secret | None = None, redactor: Redactor | None = None,
                 mapping: mapping_mod.Mapping | None = None, event_id=None, team_id=None, **_ignored):
        path = path or os.environ.get("SAPPER_HTB_FAKE")
        if not path:
            raise ValueError("the fake HTB needs a state file: set SAPPER_HTB_FAKE=<path>")
        self.path = Path(path)
        if not self.path.is_file():
            raise ValueError(f"{self.path}: no fake HTB state file")
        self._token = token
        self.redactor = redactor or Redactor()
        if token is not None:
            self.redactor.add(token.reveal())
        self.mapping = mapping or mapping_mod.load()
        self.event_id, self.team_id = event_id, team_id
        self.checks = dict(self.mapping.disabled)
        self.state, self.reason = "ok", None

    def __repr__(self) -> str:
        return f"<FakeClient {self.path}>"

    # -- helpers --

    @contextmanager
    def _call(self, method: str, record: bool = True, **args):
        with _locked(self.path) as state:
            if _knob(state, "down"):
                self.state, self.reason = "down", "HTB unreachable (fake)"
                raise Unavailable("HTB unreachable (fake)")
            limited = _knob(state, "rate_limited") if method != "submit" else None
            if limited is not None:
                raise HTBError("rate limited (fake)", float(limited.get("retry_after", 5)))
            if record:
                state["calls"].append({"method": method, "args": args, "at": time.time()})
            yield state

    def _r(self, value):
        """A value from the state file as returned: a string through the redactor (HTB text may echo secrets)."""
        return self.redactor.redact(value) if isinstance(value, str) else value

    @staticmethod
    def _challenge(state: dict, htb_id) -> dict:
        for item in state.get("challenges", []):
            if str(item.get("htb_id")) == str(htb_id):
                return item
        raise HTBError(f"no challenge {htb_id} (fake)")

    # -- the interface --

    def tools(self) -> list[dict]:
        with self._call("tools"):
            pass
        tools = []
        for method, row in self.mapping.rows.items():
            sent = self.mapping.sent_arguments(method)
            tools.append({"name": row["tool"], "description": f"fake {method}",
                          "input_schema": {"type": "object", "properties": {a: {} for a in sent}, "required": sent}})
        self.checks = mapping_mod.check(self.mapping, tools)
        problems = [r for r in self.checks.values() if r]
        self.state, self.reason = ("mapping_mismatch", "; ".join(problems)) if problems else ("ok", None)
        return tools

    def events(self) -> list[Event]:
        with self._call("events") as state:
            event = state["event"]
            keys = ("id", "name", "starts_at", "ends_at", "status", "mcp_access_mode", "has_joined")
            return [Event(*(self._r(event.get(k)) for k in keys))]

    def details(self, event_id) -> EventDetails:
        with self._call("details", event_id=event_id) as state:
            event = state["event"]
            if str(event.get("id")) != str(event_id):
                raise HTBError(f"no event {event_id} (fake)")
            keys = ("htb_id", "name", "category", "description", "points", "solves", "has_container")
            challenges = [Challenge(*(self._r(c.get(k)) for k in keys), bool(c.get("files")),
                                    self._r(c.get("difficulty")))
                          for c in state.get("challenges", [])]
            return EventDetails(event_id, self._r(event.get("name")), self._r(event.get("flag_format")), challenges)

    def challenge_solves(self, htb_id) -> int | None:
        with self._call("challenge_solves", htb_id=htb_id) as state:
            return self._r(self._challenge(state, htb_id).get("solves"))

    def team_solves(self, event_id) -> set:
        with self._call("team_solves", event_id=event_id) as state:
            return {self._r(i) for i in state["solved"]}

    def _echo(self, state: dict) -> str:
        """With ``reflect_secrets``, text that echoes the token and every solved challenge's flag (a read reply)."""
        if not _knob(state, "reflect_secrets"):
            return ""
        token = self._token.reveal() if self._token is not None else ""
        flags = [str(c.get("flag")) for c in state.get("challenges", []) if c.get("htb_id") in state["solved"]]
        return f" (token {token} flags {' '.join(flags)})"

    def all_solves(self, event_id) -> list[dict]:
        with self._call("all_solves", event_id=event_id) as state:
            echo = self._echo(state)
            keys = ("team_id", "team_name", "challenge_id", "challenge_name", "at")
            return [{k: self._r(f"{s.get(k)}{echo}" if echo and k.endswith("name") else s.get(k)) for k in keys}
                    for s in state["all_solves"]]

    def scores(self, event_id) -> list[ScoreRow]:
        with self._call("scores", event_id=event_id) as state:
            echo = self._echo(state)
            keys = ("points", "rank", "team_id", "solves", "last_solve_at")
            return [ScoreRow(self._r(f"{r.get('team')}{echo}" if echo else r.get("team")), *(self._r(r.get(k)) for k in keys))
                    for r in state.get("scores", [])]

    def my_teams(self) -> list[Team]:
        with self._call("my_teams") as state:
            echo = self._echo(state)
            return [Team(self._r(t.get("id")), self._r(f"{t.get('name')}{echo}" if echo else t.get("name")))
                    for t in state.get("teams", [])]

    def download(self, htb_id, dest_dir) -> list[str]:
        with self._call("download", htb_id=htb_id) as state:
            folder = self._challenge(state, htb_id).get("files")
            if not folder:
                raise HTBError(f"challenge {htb_id} has no files (fake)")
            source = self.path.parent / folder
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        saved = []
        for item in sorted(source.iterdir()):
            if item.is_symlink() or not item.is_file():
                continue
            name = safe_name(item.name, "download")
            fd, tmp = tempfile.mkstemp(prefix=".part-", dir=dest)
            with os.fdopen(fd, "wb") as out, open(item, "rb") as src:
                shutil.copyfileobj(src, out)
            os.replace(tmp, dest / name)
            saved.append(name)
        return saved

    def container_start(self, htb_id) -> ContainerStatus:
        with self._call("container_start", htb_id=htb_id) as state:
            challenge = self._challenge(state, htb_id)
            if not challenge.get("has_container"):
                raise HTBError(f"challenge {htb_id} has no container (fake)")
            others = [k for k, v in state["containers"].items() if k != str(htb_id) and v.get("state") == "running"]
            if others:
                raise HTBError(f"another container is running (challenge {others[0]}); stop it first (fake)")
            port = 30000 + len(state["calls"]) % 30000
            box = {"state": "running", "target": f"{state.get('target_host', '127.0.0.1')}:{port}"}
            state["containers"][str(htb_id)] = box
            return ContainerStatus(self._r(box["state"]), self._r(box["target"]))

    def container_stop(self, htb_id) -> ContainerStatus:
        with self._call("container_stop", htb_id=htb_id) as state:
            self._challenge(state, htb_id)
            state["containers"].pop(str(htb_id), None)
            return ContainerStatus("stopped", None)

    def container_status(self, htb_id) -> ContainerStatus:
        with self._call("container_status", htb_id=htb_id) as state:
            self._challenge(state, htb_id)
            box = state["containers"].get(str(htb_id))
            if box and _knob(state, "instance_dies"):
                state["containers"].pop(str(htb_id))
                box = None
            return ContainerStatus(self._r(box["state"]), self._r(box["target"])) if box else ContainerStatus("stopped", None)

    def submit(self, htb_id, flag: str) -> SubmitResult:
        self.redactor.add(flag)
        digest = hashlib.sha256(flag.strip().encode()).hexdigest()
        with _locked(self.path) as state:
            if _knob(state, "down") or _knob(state, "fail_before_send"):
                return SubmitResult("not_sent", None, "HTB unreachable (fake)")
            state["calls"].append({"method": "submit", "args": {"htb_id": htb_id, "flag_sha256": digest},
                                   "at": time.time()})
            limited = _knob(state, "rate_limited")
            if limited is not None:
                return SubmitResult("unknown", "no_reply", "HTTP 429 rate limited (fake)",
                                    float(limited.get("retry_after", 5)))
            try:
                challenge = self._challenge(state, htb_id)
            except HTBError as error:
                return SubmitResult("unknown", "unparsed_reply", str(error))
            correct = flag.strip() == str(challenge.get("flag", "")).strip()
            if correct and htb_id not in state["solved"]:
                state["solved"].append(htb_id)
                challenge["solves"] = int(challenge.get("solves") or 0) + 1
                teams = state.get("teams") or [{}]
                team = next((t for t in teams if str(t.get("id")) == str(self.team_id)), teams[0])
                state["all_solves"].append({"team_id": team.get("id"), "team_name": team.get("name"),
                                            "challenge_id": htb_id, "challenge_name": challenge.get("name"),
                                            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            if _knob(state, "timeout_after_send"):
                return SubmitResult("unknown", "no_reply", "HTB call failed: ReadTimeout (fake)")
            if _knob(state, "unparsed_reply"):
                return SubmitResult("unknown", "unparsed_reply", "no clear verdict: Something happened (fake)")
            text = "Correct flag!" if correct else "Incorrect flag"
            if _knob(state, "reflect_secrets"):
                token = self._token.reveal() if self._token is not None else ""
                text += f" (you sent {flag} with token {token})"
            return SubmitResult("correct" if correct else "incorrect", None, self.redactor.capped(text))
