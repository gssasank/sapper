"""A fake HTB for tests and drills (never the default): the client interface over a JSON state file.

It answers in HTB's real reply shapes (read from the live event, 2026-11-17) and turns them into results with the real
client's own parsing (``client.Replies``), so the controller's tests exercise that parsing: details carry
``challenge_category_id``, ``hasDocker``, ``filename``, ``solved`` and ``participating_team``; team solves nest
``challenge_categories[].solved_challenges``; scores are an object with ``scores`` in rank order; all solves, my teams
and challenge solves are bare lists; a container start says only ``{"message": "Container starting."}``, its status is
``ready`` with ``hostname`` and ``ports`` once ready, and HTB's 404 error object when none runs.

``SAPPER_HTB_FAKE=<path>`` (or ``FakeClient(path)``) names the file; it is read and written under a lock (``<path>.lock``)
on every call and replaced atomically, so a controller and a test can share it and a reader never sees half of it. It holds::

    {"event": {"id": 1, "name": "Drill", "flag_format": "HTB{...}"},
     "teams": [{"id": 7, "name": "sapper"}], "scores": [{"team": "sapper", "points": 0, "rank": 1}],
     "challenges": [{"htb_id": 101, "name": "Web 1", "category": "web", "description": "...", "points": 100,
                     "solves": 12, "has_container": true, "files": "files/web1", "flag": "HTB{...}",
                     "difficulty": "Easy"}],
     "solved": [], "all_solves": [], "containers": {}, "knobs": {}, "calls": []}

A ``scores`` row may also have ``team_id`` and ``solves`` (``last_solve_at`` is not in HTB's reply, so it is dropped).
A challenge's category id is its ``category_id``, else the id ``categories`` ({id: name}) gives its ``category``, else
a made-up id (1000 + its first appearance); ``team_categories`` (``"all"``, the default, or ``"solved"``) says whether
team solves list every category or only those with a solve. A challenge in ``solved`` is ``solved`` in the details. ``has_container: null`` sends ``hasDocker: null`` and a
``filename`` key (null included) is sent as it is, for HTB's unknowns; ``has_machine`` is sent as ``hasMachine`` (null by
default, as seen), and ``omit`` lists reply keys left out entirely (e.g. ``["hasDocker"]``: missing, not null).
The event may carry ``ai_usage_policy`` (default ``agentic_ai``), ``status``, ``starts_at`` and ``ends_at``. ``all_solves`` lists every team's solves
(``team_id``, ``team_name``, ``challenge_id``, ``challenge_name``, ``at``);
a correct submit adds our team's (the client's ``team_id``, else the first of ``teams``). ``files`` is a folder (relative to the state file) whose regular files a download copies. One container runs at a
time (``many_containers: true``: any number); its target is ``target_host`` (default 127.0.0.1) and ``target_port`` when set (a test's listener), else a
made-up port. ``replies`` ({method: raw payload}) makes ``details``, ``team_solves``, ``my_teams`` or
``container_status`` answer that payload as it is (``set_reply``), for replies HTB might send. ``calls`` records every
call HTB "received" (method, arguments; a flag only as its SHA-256). Every string a method returns passes through the
redactor, as with the real client. A submit reply ("Correct flag!", or the unrecorded guess "Incorrect flag!" for a
wrong one) is judged by the real client's parser (``client.verdict``) under the client's mapping: with the shipped
mapping a wrong flag is unknown (no incorrect wording is recorded); ``mapping`` (a file relative to the state file)
gives the fake another mapping, e.g. a test's with an ``incorrect_when`` rule.

Knobs (``knobs`` in the file, or ``set_knob``): ``true`` (always), a count of calls, or a dict with ``times`` and
options. ``down`` (every call fails; submit → not_sent), ``fail_before_send`` (submit → not_sent, not received),
``timeout_after_send`` (received and judged, reply lost → unknown no_reply), ``unparsed_reply`` (received and judged
→ unknown unparsed_reply), ``json_reply`` (``true`` or ``{"extra": {...}}``: the reply is HTB's JSON object
``{"message", "points"}`` seen on 2026-11-18, with the extra keys added), ``reflect_secrets`` (the submit reply echoes the flag and the token; a ``scores``, ``all_solves`` or ``my_teams``
reply echoes the token and every solved challenge's flag in its names), ``rate_limited``
(``{"retry_after": s}``: submit → unknown no_reply with ``retry_after``, other calls raise), ``instance_dies`` (the
running container is gone at the next status), ``ready_after`` (a number n, not counted down: a started container
answers ``starting`` to its first n status calls, then ``ready``).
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
from .client import (ContainerStatus, ErrorReply, Event, EventDetails, HTBError, Replies, Scores, SubmitResult, Team,
                     TeamSolves, Unavailable, safe_name, verdict)
from .redact import Redactor
from .token import Secret

KNOBS = ("down", "fail_before_send", "timeout_after_send", "unparsed_reply", "reflect_secrets", "rate_limited",
         "instance_dies", "ready_after", "json_reply")


@contextmanager
def _exclusive(path: Path):
    """The writers' lock: a lock file beside the state file (the state file itself is replaced on every write)."""
    with open(path.with_name(path.name + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _replace(path: Path, state: dict) -> None:
    """Write the state to a temp file in the same folder and rename it over the file: readers see all or nothing."""
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(state, out, indent=1)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


@contextmanager
def _locked(path: Path):
    """The state, loaded under an exclusive lock and written back when the block ends (also on an error, so a knob
    that fired is counted)."""
    with _exclusive(path):
        state = json.loads(path.read_text())
        for key, empty in (("knobs", {}), ("calls", []), ("solved", []), ("all_solves", []), ("containers", {})):
            state.setdefault(key, empty)
        try:
            yield state
        finally:
            _replace(path, state)


def write_state(path, state: dict) -> Path:
    path = Path(path)
    with _exclusive(path):
        _replace(path, state)
    return path


def set_knob(path, name: str, value=True) -> None:
    if name not in KNOBS:
        raise ValueError(f"unknown fake knob {name!r}")
    with _locked(Path(path)) as state:
        if value in (None, False, 0):
            state["knobs"].pop(name, None)
        else:
            state["knobs"][name] = value


def set_reply(path, method: str, payload=None) -> None:
    """Answer ``method`` with this raw payload from now on (None: build the reply again)."""
    with _locked(Path(path)) as state:
        replies = state.setdefault("replies", {})
        if payload is None:
            replies.pop(method, None)
        else:
            replies[method] = payload


def _reply(state: dict, method: str, payload):
    return (state.get("replies") or {}).get(method, payload)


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


def _category_ids(state: dict) -> dict:
    """category name -> id for the fake's challenges (``categories``, else 1000 + first appearance)."""
    ids = {str(name): int(cid) for cid, name in (state.get("categories") or {}).items()}
    for item in state.get("challenges", []):
        name = str(item.get("category") or "misc")
        if item.get("category_id") is not None:
            ids.setdefault(name, int(item["category_id"]))
        elif name not in ids:
            ids[name] = 1000 + len(ids)
    return ids


def _category(state: dict, item: dict) -> tuple[int, str]:
    name = str(item.get("category") or "misc")
    cid = item.get("category_id")
    return (int(cid) if cid is not None else _category_ids(state)[name]), name


class FakeClient(Replies):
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
        if mapping is None:  # a drill or test may name its own mapping file (e.g. one with an incorrect rule)
            with _locked(self.path) as state:
                named = state.get("mapping")
            mapping = mapping_mod.load(self.path.parent / named if named else None)
        self.mapping = mapping
        self.event_id, self.team_id = event_id, team_id
        self._event_team: dict = {}
        self.checks = dict(self.mapping.disabled)
        self.reply_mismatches: dict[str, str] = {}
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

    def _team(self, state: dict) -> dict:
        teams = state.get("teams") or [{}]
        return next((t for t in teams if str(t.get("id")) == str(self.team_id)), teams[0])

    def events(self) -> list[Event]:
        with self._call("events") as state:
            event = state["event"]
            payload = [{"id": event.get("id"), "name": event.get("name"), "starts_at": event.get("starts_at"),
                        "ends_at": event.get("ends_at"), "status": event.get("status"),
                        "mcp_access_mode": event.get("mcp_access_mode"), "hasJoined": event.get("has_joined")}]
        return self._parse_events(payload)

    def details(self, event_id) -> EventDetails:
        with self._call("details", event_id=event_id) as state:
            event = state["event"]
            if str(event.get("id")) != str(event_id):
                payload = {"error": "Request failed with status code 404 Not Found", "status_code": 404}
            else:
                team = self._team(state) if state.get("teams") else None
                challenges = []
                for c in state.get("challenges", []):
                    category_id, _name = _category(state, c)
                    challenges.append({key: value for key, value in {
                        "id": c.get("htb_id"), "name": c.get("name"), "creator": "fake",
                        "description": c.get("description"), "challenge_category_id": category_id,
                        "difficulty": c.get("difficulty"),
                        "filename": (c["filename"] if "filename" in c else
                                     os.path.basename(str(c.get("files"))) + ".zip" if c.get("files") else ""),
                        "hasDocker": (None if c.get("has_container", False) is None else
                                      1 if c.get("has_container") else 0),
                        "docker_online": None, "docker_ports": None,
                        "points": c.get("points"), "solves": c.get("solves"), "hostname": None,
                        "hasMachine": c.get("has_machine"),
                        "solved": c.get("htb_id") in state["solved"], "flagsInfo": [],
                        "team_solves": []}.items() if key not in (c.get("omit") or ())})
                payload = {"id": event.get("id"), "name": event.get("name"), "status": event.get("status", "Ongoing"),
                           "starts_at": event.get("starts_at"), "ends_at": event.get("ends_at"),
                           "ai_usage_policy": event.get("ai_usage_policy", "agentic_ai"), "mcp_access_mode": "both",
                           "participating_team": ({"id": team.get("id"), "name": team.get("name"), "rank": 1}
                                                  if team else None),
                           "challenges": challenges}
            payload = _reply(state, "details", payload)
        return self._parse_details(event_id, self._checked("details", payload))

    def challenge_solves(self, htb_id) -> int | None:
        with self._call("challenge_solves", htb_id=htb_id) as state:
            payload = [{"team_id": 100 + i, "team_name": f"team {i}"}
                       for i in range(int(self._challenge(state, htb_id).get("solves") or 0))]
        return self._parse_challenge_solves(payload)

    def team_solves(self, event_id) -> TeamSolves:
        with self._call("team_solves", event_id=event_id) as state:
            ids = _category_ids(state)
            groups: dict[int, dict] = {}
            if state.get("team_categories", "all") == "all":
                for name, cid in ids.items():
                    groups.setdefault(cid, {"id": cid, "name": name, "solved_challenges": []})
            for c in state.get("challenges", []):
                if c.get("htb_id") not in state["solved"]:
                    continue
                cid, name = _category(state, c)
                group = groups.setdefault(cid, {"id": cid, "name": name, "solved_challenges": []})
                group["solved_challenges"].append({"id": c.get("htb_id"), "category_id": cid, "category": name,
                                                   "isOwned": True, "name": c.get("name"), "flags_info": {}})
            payload = {"team_name": self._team(state).get("name"), "challenge_categories": list(groups.values())}
            payload = _reply(state, "team_solves", payload)
        return self._parse_team_solves(self._checked("team_solves", payload))

    def _echo(self, state: dict) -> str:
        """With ``reflect_secrets``, text that echoes the token and every solved challenge's flag (a read reply)."""
        if not _knob(state, "reflect_secrets"):
            return ""
        token = self._token.reveal() if self._token is not None else ""
        flags = [str(c.get("flag")) for c in state.get("challenges", []) if c.get("htb_id") in state["solved"]]
        return f" (token {token} flags {' '.join(flags)})"

    def all_solves(self, event_id) -> list[dict]:
        """HTB names the challenge (and its category), not its id; with ``reflect_secrets`` the team name echoes."""
        with self._call("all_solves", event_id=event_id) as state:
            echo = self._echo(state)
            names = {str(c.get("htb_id")): c for c in state.get("challenges", [])}
            payload = []
            for s in state["all_solves"]:
                ours = names.get(str(s.get("challenge_id")))
                payload.append({"challenge_name": s.get("challenge_name"),
                                "challenge_category": (ours or {}).get("category", s.get("challenge_category")),
                                "identifier": "flag", "team_id": s.get("team_id"),
                                "team_name": f"{s.get('team_name')}{echo}" if echo else s.get("team_name"),
                                "team_deleted": False, "user_name": "player", "created_at": s.get("at")})
        return self._parse_all_solves(payload)

    def scores(self, event_id) -> Scores:
        with self._call("scores", event_id=event_id) as state:
            echo = self._echo(state)
            rows = sorted(state.get("scores", []), key=lambda r: (r.get("rank") is None, r.get("rank") or 0))
            team = self._team(state)
            mine = next((i for i, r in enumerate(rows, 1) if r.get("team_id") is not None
                         and str(r.get("team_id")) == str(team.get("id"))), None)
            payload = {"ctf_id": event_id, "ctf_teams": len(rows),
                       "participating_team": {"id": team.get("id"), "name": team.get("name"), "position": mine},
                       "scores": [{"id": r.get("team_id"), "name": f"{r.get('team')}{echo}" if echo else r.get("team"),
                                   "points": r.get("points"), "owned_flags": r.get("solves"), "latestOwn": 1}
                                  for r in rows]}
        return self._parse_scores(payload)

    def my_teams(self) -> list[Team]:
        with self._call("my_teams") as state:
            echo = self._echo(state)
            payload = [{"id": t.get("id"), "name": f"{t.get('name')}{echo}" if echo else t.get("name"),
                        "isCaptain": True} for t in state.get("teams", [])]
            payload = _reply(state, "my_teams", payload)
        return self._parse_my_teams(self._checked("my_teams", payload))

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
            if others and not state.get("many_containers"):
                raise HTBError(f"another container is running (challenge {others[0]}); stop it first (fake)")
            port = state.get("target_port") or 30000 + len(state["calls"]) % 30000
            state["containers"][str(htb_id)] = {"state": "running", "polls": 0,
                                                "target": f"{state.get('target_host', '127.0.0.1')}:{port}"}
            payload = {"message": "Container starting."}
        return self._parse_container("container_start", payload)

    def container_stop(self, htb_id) -> ContainerStatus:
        with self._call("container_stop", htb_id=htb_id) as state:
            self._challenge(state, htb_id)
            box = state["containers"].pop(str(htb_id), None)
            payload = ({"message": "Container stopped."} if box is not None else
                       {"error": "You haven't started this container yet.", "status_code": 403})
        try:
            return self._parse_container("container_stop", self._checked("container_stop", payload))
        except ErrorReply as error:
            return self._already_stopped(error)

    def container_status(self, htb_id) -> ContainerStatus:
        with self._call("container_status", htb_id=htb_id) as state:
            self._challenge(state, htb_id)
            box = state["containers"].get(str(htb_id))
            if box and _knob(state, "instance_dies"):
                state["containers"].pop(str(htb_id))
                box = None
            if box is None:
                payload = {"error": "Request failed with status code 404 Not Found", "status_code": 404}
            else:
                ready_after = state["knobs"].get("ready_after") or 0
                polls = int(box.get("polls") or 0)
                box["polls"] = polls + 1
                if polls < int(ready_after):
                    payload = {"status": "starting"}
                else:
                    host, _, port = str(box.get("target")).rpartition(":")
                    payload = {"status": "ready", "hostname": host or box.get("target"),
                               "ports": [int(port)] if port.isdigit() else []}
            payload = _reply(state, "container_status", payload)
        try:
            return self._parse_container("container_status", self._checked("container_status", payload))
        except ErrorReply as error:
            return self._stopped(error)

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
            text = "Correct flag!" if correct else "Incorrect flag!"  # the wrong wording is a guess (never recorded)
            if _knob(state, "reflect_secrets"):
                token = self._token.reveal() if self._token is not None else ""
                text += f" (you sent {flag} with token {token})"
            shaped = _knob(state, "json_reply")
            if shaped is not None:  # HTB's structured reply, seen 2026-11-18
                payload = {"message": text, "points": int(challenge.get("points") or 0) if correct else 0,
                           **dict(shaped.get("extra") or {})}
                text = json.dumps(payload)
            else:
                payload = text
            outcome = verdict(self.mapping, payload, text, flag)  # the real client's parser decides
            if outcome is None:
                return SubmitResult("unknown", "unparsed_reply", self.redactor.capped(f"no clear verdict: {text}"))
            return SubmitResult(outcome, None, self.redactor.capped(text))
