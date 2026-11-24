"""The HTB controller (Plan 008, step B2): the automatic queue, failover inside a turn, crash recovery, the control
socket and its commands, the target probe and the read model. Offline: the fake HTB (sapper.htb.fake) and the fake
agent (any lane's adapter is the fake one, so lanes can carry real agent names for vendor cooldowns), each controller
in this process on its own threads (one test runs one in a child process to SIGKILL it), short time boxes."""

import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import replace
from pathlib import Path

import pytest

from sapper import cli, paths, procs, sandbox
from sapper import prompt as prompts
from sapper.agents.fake import FakeAdapter
from sapper.htb import checks, config, control, controller as ctl, fake, preflight, state, view
from sapper.htb.client import DisabledClient, HTBError
from sapper.htb.controller import Controller, ControllerError, Turn, host_port
from sapper.htb.fake import FakeClient
from sapper.htb.gate import Attempt
from sapper.htb.state import (CHALLENGE_STATES, FLAG_STATUSES, HELD_REASONS, QUEUE_STATES, REJECT_REASONS,
                              SKIP_REASONS, UNKNOWN_KINDS, Store, read_jsonl)
from tests import htb_mapping
from sapper.htb.token import Secret

FLAG = "HTB{c0ntroller_real_flag_b2}"
FLAG2 = "HTB{s3cond_real_flag_b2}"
CANARY = "sapper-canary-token-b2-0123456789"
FIXTURES = Path(__file__).parent / "fixtures" / "htb"
EVENT = "ev"
LANES = {  # name -> (agent, fake scenario); the agent names only matter for vendor cooldowns
    "solve": ("codex", "htb-solve"), "wrong3": ("codex", "wrong-3"), "idle-a": ("claude", "idle"),
    "idle-b": ("codex", "idle"), "block": ("claude", "block-after-0"), "block-b": ("deepseek", "block-after-0"),
    "limit": ("claude", "limit-after-0"), "finish": ("codex", "finish-unsolved"),
    "finish-c": ("claude", "finish-unsolved"), "idle-f": ("fake", "idle"),
}
CHAINS = {"web": ["solve"], "wrong": ["wrong3"], "idle": ["idle-a", "idle-b"], "block": ["block", "finish"],
          "blocks": ["block", "block-b"], "limit": ["limit", "finish"], "next": ["finish-c", "finish"],
          "lonly": ["limit"], "fin": ["finish", "solve"], "idlef": ["idle-f"], "toyc": ["finish"],
          "misc": ["finish"]}
BASE = {"submit_mode": "auto", "auto_failover": True, "auto_resume": True, "spacing_s": 0, "wait_s": 5,
        "wrong_cap": 3, "wrong_ceiling": 5, "candidates_per_attempt": 10}
QUEUE = {"enabled": True, "time_box_s": 30, "max_turns_per_challenge": 1, "solves_refresh_s": 600,
         "auto_import": True,
         # the start-up check of HTB's replies makes its own client calls, which would interleave with tests that
         # count, order or hold calls: off here (every write_settings merges over this), on in the tests about it
         "preflight": False}


def toml(value) -> str:
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{k} = {toml(v)}" for k, v in value.items()) + " }"
    return ("true" if value else "false") if isinstance(value, bool) else json.dumps(value)


def wait_for(condition, timeout=30.0, what="the condition"):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = condition()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {what}")


def any_fake(_agent):
    return FakeAdapter()


class Listener:
    """A loopback TCP port that accepts and closes every connection: the fake's containers' target, so a worker is
    launched only when its target really answers (the controller's reachability check)."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            conn.close()

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)  # wakes the accepting thread, so the port really closes
        except OSError:
            pass
        self.sock.close()


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Env:
    def __init__(self, root: Path, monkeypatch):
        self.root, self.mp = root, monkeypatch
        token_dir = root / "tok"
        token_dir.mkdir(mode=0o700)
        (token_dir / "token").write_text(CANARY + "\n")
        os.chmod(token_dir / "token", 0o600)
        for key, value in {"SAPPER_DATA_DIR": root / "d", "SAPPER_HASHES_DIR": root / "h", "SAPPER_HTB_CLIENT": "fake",
                           "SAPPER_HTB_FAKE": root / "fake.json", "SAPPER_HTB_TOKEN_FILE": token_dir / "token",
                           "SAPPER_FAKE_FLAG": FLAG}.items():
            monkeypatch.setenv(key, str(value))
        self.listener = Listener()
        self.fake_path = fake.write_state(root / "fake.json", {
            "event": {"id": 1, "name": "Drill", "flag_format": "HTB{...}"}, "teams": [{"id": 7, "name": "sapper"}],
            "challenges": [], "target_port": self.listener.port})
        self.settings = root / "htb.toml"
        self.write_settings()
        self.controllers: list[Controller] = []

    @property
    def event_dir(self) -> Path:
        return paths.htb_dir(EVENT)

    def write_settings(self, lanes=None, chains=None, kits: str = "", queue=None, **top) -> None:
        lines = [f"{k} = {toml(v)}" for k, v in {**BASE, **top}.items()]
        lines += ["flag_regex = '^HTB\\{[^\\s{}]{1,200}\\}$'", 'context = "Context: this is the {event} drill."',
                  "[queue]"] + [f"{k} = {toml(v)}" for k, v in {**QUEUE, **(queue or {})}.items()]
        for name, (agent, model, *display) in (lanes or LANES).items():  # (agent, fake scenario[, display name])
            lines += ["[[lane]]", f'name = "{name}"', f'agent = "{agent}"', f'model = "{model}"']
            lines += [f'display = "{display[0]}"'] if display else []
        lines += ["[chain]"] + [f"{k} = {json.dumps(v)}" for k, v in (chains or CHAINS).items()]
        self.settings.write_text("\n".join(lines) + "\n" + kits + "\n")

    def add_htb(self, htb_id, name, category, *, solves=None, points=None, container=False, files=True,
                difficulty=None):
        data = json.loads(self.fake_path.read_text())
        entry = {"htb_id": htb_id, "name": name, "category": category, "description": f"{name} (drill)",
                 "points": points, "solves": solves, "has_container": container, "flag": FLAG,
                 "difficulty": difficulty}
        if files:
            folder = self.root / "files" / str(htb_id)
            folder.mkdir(parents=True)
            (folder / "readme.txt").write_text(f"{name}: a player file\n")
            entry["files"] = f"files/{htb_id}"
        data["challenges"].append(entry)
        self.fake_path.write_text(json.dumps(data))

    def controller(self, **options) -> Controller:
        options.setdefault("htb_event_id", 1)
        options.setdefault("settings_path", self.settings)
        options.setdefault("load_adapter", any_fake)
        options.setdefault("poll_s", 0.05)
        options.setdefault("heartbeat_s", 0.5)
        options.setdefault("gate_options", {"provenance_wait_s": 1.0})
        options.setdefault("progress_s", 0.1)
        c = Controller(EVENT, **options)
        self.controllers.append(c)
        return c

    def serve(self, **options) -> Controller:
        c = self.controller(**options)
        c.start_background()
        return c

    def call(self, op, request_id=None, by="cli", **args):
        return control.call(op, args, by=by, event=EVENT, request_id=request_id)

    def ledger(self, kind=None, challenge=None):
        return [x for x in read_jsonl(self.event_dir / "ledger.jsonl")
                if (kind is None or x.get("type") == kind) and (challenge is None or x.get("challenge") == challenge)]

    def events(self, kind=None):
        return [x for x in read_jsonl(self.event_dir / "events.jsonl") if kind is None or x["type"] == kind]

    def record(self, attempt_id) -> dict:
        return json.loads((self.event_dir / "attempts" / attempt_id / "attempt.json").read_text())

    def ended(self, challenge=None):
        return self.ledger("attempt_ended", challenge)


@pytest.fixture
def env(monkeypatch):
    root = Path(tempfile.mkdtemp(prefix="sb2-", dir="/tmp"))  # short: a Unix socket path has ~100 bytes
    e = Env(root, monkeypatch)
    try:
        yield e
    finally:
        for c in e.controllers:
            c.shutdown()
        for line in e.ledger("attempt_started"):
            procs.kill_marked(line["attempt_id"])
        e.listener.close()
        shutil.rmtree(root, ignore_errors=True)


def snapshot(c: Controller) -> dict:
    return c._write_state()


def row(c: Controller, cid: str) -> dict:
    return next(r for r in snapshot(c)["challenges"] if r["id"] == cid)


def printed_candidate(run_dir: Path, value: str, request_id: str | None = None) -> None:
    """What a worker does to submit a flag it really found: print it from a command, then hand it in."""
    with open(run_dir / "agent" / "transcript.jsonl", "a") as log:
        log.write(json.dumps({"time": time.time(), "type": "command", "command": "python3 solve.py"}) + "\n")
        log.write(json.dumps({"time": time.time(), "type": "output", "text": f"flag: {value}\n", "exit": 0}) + "\n")
    with open(run_dir / "htb" / "candidates.jsonl", "a") as handle:
        handle.write(json.dumps({"request_id": request_id or uuid.uuid4().hex, "flag": value}) + "\n")


# ---------------------------------------------------------------- the automatic queue


def test_queue_end_to_end_imports_orders_solves_and_moves_on(env, capfd):
    env.add_htb(301, "Hard Web", "Web", solves=5, points=300)
    env.add_htb(302, "Easy Web", "Web", solves=90, points=50, container=True)
    env.add_htb(303, "Mid Web", "Web", solves=40, points=100)
    fake.set_knob(env.fake_path, "reflect_secrets", True)
    c = env.serve()
    wait_for(lambda: all(c.gate.is_solved(x) for x in ("easy-web", "mid-web", "hard-web")), 60, "three solves")
    turns = env.ledger("turn_started")
    assert [t["challenge"] for t in turns] == ["easy-web", "mid-web", "hard-web"]  # most solves first
    calls = fake.calls(env.fake_path)
    starts = [x for x in calls if x["method"] == "container_start"]
    stops = [x for x in calls if x["method"] == "container_stop"]
    assert [x["args"]["htb_id"] for x in starts] == [302] and [x["args"]["htb_id"] for x in stops] == [302]
    assert turns[0]["at"] <= stops[0]["at"] <= turns[1]["at"]
    assert starts[0]["at"] <= turns[0]["at"]
    # the worker is stopped within about a second of the correct verdict
    first = env.ledger("attempt_started", "easy-web")[0]["attempt_id"]
    decided = next(f["decided_at"] for f in read_jsonl(env.event_dir / "flags.jsonl")
                   if f["status"] == "correct" and f["challenge"] == "easy-web")
    record = env.record(first)
    assert record["stop_when"]["reason"] == "solved"
    assert record["result"]["ended_at"] - decided < 1.5
    assert not (env.event_dir / "commands.jsonl").exists()  # nothing was asked of the controller
    wait_for(lambda: snapshot(c)["queue"]["state"] == "idle", 10, "the queue to go idle")
    assert env.events("queue_idle")
    work = paths.htb_work_dir(EVENT, "easy-web")
    assert (work / "readme.txt").is_file() and (work / "NOTES.md").is_file()
    assert (work / "TARGET").read_text() == "\n"  # the container is gone, so is its target
    c.shutdown()
    out = capfd.readouterr()
    for name in ("state.json", "events.jsonl", "ledger.jsonl", "intake.json"):
        text = (env.event_dir / name).read_text()
        assert FLAG not in text and CANARY not in text, name
    assert FLAG not in out.out + out.err and CANARY not in out.out + out.err
    assert env.events("controller_stopped")


def test_three_wrong_flags_hold_the_challenge_and_the_queue_moves_on(env):
    htb_mapping.use(env.fake_path)  # wrong flags judged incorrect: the test-only mapping (Plan 013 A4)
    env.add_htb(311, "Wrong", "wrong", solves=50)
    env.add_htb(312, "After", "web", solves=10)
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("after"), 60, "the second challenge to be solved")
    assert env.ledger("turn_ended", "wrong")[0]["reason"] == "on_hold"
    assert env.ended("wrong")[0]["stop"] == "on_hold"
    assert [t["challenge"] for t in env.ledger("turn_started")] == ["wrong", "after"]
    r = row(c, "wrong")
    assert r["state"] == "on_hold" and r["skip_reason"] == "on_hold" and not r["eligible"] and r["wrong_flags"] == 3
    held = [f for f in c.gate.flags("wrong") if f["status"] == "held"]
    if not held:  # the worker was stopped before it handed in its fourth candidate: hand one in for it
        line = env.ledger("attempt_started", "wrong")[0]
        run_dir = env.event_dir / "attempts" / line["attempt_id"]
        printed_candidate(run_dir, FLAG)
        c.gate.intake(Attempt("wrong", line["attempt_id"], run_dir, instance_n=line["instance_n"], lane="wrong3"))
        held = [f for f in c.gate.flags("wrong") if f["status"] == "held"]
    assert held and held[0]["reason"] == "wrong_cap"
    reply = env.call("flag_record", flag_id=held[0]["flag_id"], verdict="ok", expect_status="queued")
    assert not reply["ok"] and "not queued" in reply["message"]
    assert env.call("flag_approve", flag_id=held[0]["flag_id"])["ok"]
    wait_for(lambda: c.gate.is_solved("wrong"), 15, "the approved flag to solve it")
    time.sleep(0.3)
    assert len(env.ledger("turn_started", "wrong")) == 1  # never picked again


def test_time_box_ends_the_turn_and_the_next_turn_uses_the_next_lane(env):
    env.write_settings(queue={"time_box_s": 2, "max_turns_per_challenge": 2})
    env.add_htb(321, "Slow", "idle", solves=50, container=True)
    env.add_htb(322, "Quick", "web", solves=10)
    c = env.serve()
    wait_for(lambda: len(env.ended("slow")) == 2 and len(env.ledger("turn_ended", "slow")) == 2, 40,
             "two turns of the slow challenge")
    turns = env.ledger("turn_started")
    assert [t["challenge"] for t in turns][:3] == ["slow", "quick", "slow"]  # then slow alone goes on (last standing)
    assert [t["reason"] for t in env.ledger("turn_ended", "slow")][:2] == ["timeout", "timeout"]
    first, second = env.ledger("attempt_started", "slow")[:2]
    assert (first["lane"], second["lane"]) == ("idle-a", "idle-b")
    # the controller's stop callback ends the worker at the box (the adapter's own timer is only a backstop)
    assert env.record(first["attempt_id"])["stop_when"]["reason"] == "time_box"
    assert env.ended("slow")[0]["stop"] == "time_box" and row(c, "slow")["last_end"] == "timeout"
    prompt = env.record(second["attempt_id"])["prompt"]
    assert "This is attempt 2 on this challenge; read NOTES.md first." in prompt
    assert "the previous turn on this challenge ended (timeout)" in prompt
    work = paths.htb_work_dir(EVENT, "slow")
    assert (work / "NOTES.md").read_text().count("fake agent") == 0 and (work / "readme.txt").is_file()
    # over max_turns with nothing else left, slow goes on at once on the next lane (wrapping), same container
    third = wait_for(lambda: env.ledger("turn_started", "slow")[2:], 10, "the third turn")[0]
    assert third["container_reused"] and env.ledger("turn_ended", "slow")[1]["container_kept"]
    wait_for(lambda: len(env.ledger("attempt_started", "slow")) == 3, 10, "its attempt")
    assert env.ledger("attempt_started", "slow")[2]["lane"] == "idle-a"
    stops = fake.calls(env.fake_path, "container_stop")
    assert len(stops) == 1 and stops[0]["at"] <= turns[1]["at"]  # stopped only when quick was waiting
    assert len(fake.calls(env.fake_path, "container_start")) == 2


# ---------------------------------------------------------------- failover inside a turn


def test_a_block_gets_one_fresh_session_then_the_next_lane(env):
    c = env.serve()
    assert env.call("challenge_add", id="blk", category="block")["ok"]
    wait_for(lambda: env.ledger("turn_ended", "blk"), 30, "the turn to end")
    started = [a for a in env.ledger("attempt_started", "blk") if a["turn_n"] == 0]  # later turns follow (alone)
    assert [(a["lane"], a["reason"]) for a in started] == [("block", "queue"), ("block", "retry"),
                                                           ("finish", "failover")]
    assert env.ledger("retry_used", "blk")[0]["lane"] == "block"
    assert env.ledger("turn_ended", "blk")[0]["reason"] == "finished"  # finish-unsolved ends the turn
    assert len({a["turn_n"] for a in started}) == 1
    assert snapshot(c)["vendors"]["claude"]["health"] == "blocked"


def test_two_blocking_lanes_run_at_most_twice_each(env):
    env.serve()
    assert env.call("challenge_add", id="blk2", category="blocks")["ok"]
    wait_for(lambda: env.ledger("turn_ended", "blk2"), 30, "the turn to end")
    lanes = [a["lane"] for a in env.ledger("attempt_started", "blk2") if a["turn_n"] == 0]
    assert lanes == ["block", "block", "block-b", "block-b"]
    # Plan 013 B2: both vendors refused twice, so every vendor of the chain is blocked: the owner decides (held)
    assert env.ledger("turn_ended", "blk2")[0]["reason"] == "provider_block"
    assert {x["agent"] for x in env.ledger("vendor_blocked", "blk2")} == {"claude", "deepseek"}


def test_a_usage_limit_fails_over_at_once_and_the_agent_is_skipped_until_it_resets(env, monkeypatch):
    monkeypatch.setattr(ctl, "reset_wait_s", lambda record: 5.0)
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="a-limit", category="limit")["ok"]
    assert env.call("challenge_add", id="b-next", category="next")["ok"]
    assert env.call("queue", action="resume")["ok"]
    wait_for(lambda: env.ledger("turn_ended", "b-next"), 30, "both turns")
    assert [(a["lane"], a["reason"]) for a in env.ledger("attempt_started", "a-limit") if a["turn_n"] == 0] == [
        ("limit", "queue"), ("finish", "failover")]
    cooldown = env.ledger("cooldown")[0]
    assert cooldown["agent"] == "claude"
    assert [a["lane"] for a in env.ledger("attempt_started", "b-next") if a["turn_n"] == 0] == ["finish"]
    vendors = snapshot(c)["vendors"]
    assert vendors["claude"]["health"] == "limited" and vendors["claude"]["limited_until"] == cooldown["until"]
    assert env.call("queue", action="pause")["ok"]  # both stay candidates past max_turns: stop the queue here
    wait_for(lambda: snapshot(c)["vendors"]["claude"]["health"] == "ok", 10, "the cooldown to end")


def test_when_only_cooldowns_block_the_queue_waits_and_goes_on_by_itself(env, monkeypatch):
    monkeypatch.setattr(ctl, "reset_wait_s", lambda record: 1.5)
    env.write_settings(queue={"max_turns_per_challenge": 2})
    c = env.serve()
    assert env.call("challenge_add", id="lim", category="lonly")["ok"]
    wait_for(lambda: len(env.ledger("turn_started", "lim")) == 2, 20, "the second turn after the cooldown")
    first_end = env.ledger("turn_ended", "lim")[0]
    assert first_end["reason"] == "chain_exhausted"
    cooldown = env.ledger("cooldown")[0]
    assert env.ledger("turn_started", "lim")[1]["box_start"] >= cooldown["until"] - 0.01
    waiting = env.events("queue_waiting")
    assert waiting and waiting[0]["at"] < cooldown["until"]
    wait_for(lambda: len(env.ledger("turn_ended", "lim")) == 2, 20, "the second turn to end")
    wait_for(lambda: row(c, "lim")["skip_reason"] in ("max_turns", "cooldown"), 5, "the queue to stop")


def make_record(end_reason=None, refused=None, runner_error=None, reset=None):
    if runner_error:
        return {"attempt_id": "a", "runner_error": runner_error}
    notes = {"rate_limit_reset_at": str(reset)} if reset else {}
    return {"attempt_id": "a", "result": {"end_reason": end_reason, "refused": refused, "notes": notes}}


def test_failover_precedence_on_the_attempt_record(env):
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("p1", category="fin")
    c.store.add_challenge("p2", category="fin")

    def turn(cid="p1"):
        t = Turn(cid, 0, time.time(), 60, ["finish", "finish-c"])
        t.tried["finish"] = 1
        return t

    t = turn()
    decision = c._decide(t, "finish", make_record("rate_limited", "vendor", reset=time.time() + 60), None)
    assert decision[:3] == ("next", "finish-c", "failover")  # rule 3 before rule 4
    assert c.cooldowns["codex"]["until"] > time.time() + 50
    c.cooldowns.clear()
    t = turn()
    assert c._decide(t, "finish", make_record("error", "vendor"), None)[:3] == ("next", "finish", "retry")
    t.tried["finish"] = 2
    assert c._decide(t, "finish", make_record("finished", "suspected"), None)[:3] == ("next", "finish-c", "failover")
    t.tried["finish-c"] = 1
    assert c._decide(t, "finish-c", make_record("error", "vendor"), None)[:3] == ("next", "finish-c", "retry")
    t.tried["finish-c"] = 2
    assert c._decide(t, "finish-c", make_record("error", "vendor"), None) == ("end", "chain_exhausted", False)
    assert c._decide(turn(), "finish", make_record("timeout", "vendor"), None) == ("end", "timeout", False)
    assert c._decide(turn(), "finish", make_record("error"), None) == ("end", "error", True)
    assert c._decide(turn(), "finish", make_record(runner_error="boom"), None) == ("end", "error", True)
    assert c._decide(turn(), "finish", make_record("finished"), None) == ("end", "finished", False)
    assert c._decide(turn(), "finish", make_record("stopped"), "owner_stopped") == ("end", "owner_stopped", False)
    c.store.append_flag({"flag_id": "F1", "challenge": "p2", "status": "owner_ok", "value": FLAG, "attempt_id": "a",
                         "request_id": "r1", "decided_at": 1.0})
    c.gate.fold.apply(c.store.read_flags()[-1])
    assert c._decide(turn("p2"), "finish", make_record("rate_limited"), "owner_stopped") == ("end", "solved", False)
    c.cooldowns.clear()
    retries = len(env.ledger("retry_used"))
    assert retries == 2 and env.ledger("cooldown")[0]["agent"] == "codex"
    from sapper.htb import config
    config.update_overrides(c.store, {"auto_failover": False})
    assert c._decide(turn(), "finish", make_record("rate_limited"), None) == ("end", "rate_limited", False)
    assert c._decide(turn(), "finish", make_record("error", "vendor"), None) == ("end", "refused:vendor", False)
    assert len(env.ledger("retry_used")) == retries  # no lane change, no retry


# ---------------------------------------------------------------- queue control and commands


def test_pause_pin_resume_manual_start_refused_and_owner_stop(env):
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    for cid, category in (("q1", "fin"), ("q2", "fin"), ("q3", "idle")):
        assert env.call("challenge_add", id=cid, category=category)["ok"]
    time.sleep(0.4)
    assert snapshot(c)["queue"]["state"] == "paused" and not env.ledger("turn_started")
    assert env.call("queue", action="pin", challenge="q3")["ok"]
    assert snapshot(c)["queue"]["pinned"] == "q3"
    assert env.call("queue", action="resume")["ok"]
    wait_for(lambda: c.active is not None and c.active.challenge == "q3", 30, "the pinned challenge to start")
    assert snapshot(c)["queue"]["pinned"] is None
    refused = env.call("start", challenge="q1")
    assert not refused["ok"] and "q3 is running" in refused["message"] and "queue pin" in refused["message"]
    stale = env.call("stop", challenge="q3", attempt_id="20260101T000000Z-q3-claude-0000")
    assert not stale["ok"] and c.active.attempt_id in stale["message"]
    assert env.call("stop", challenge="q3", attempt_id=c.active.attempt_id)["ok"]
    wait_for(lambda: all(env.ledger("turn_ended", x) for x in ("q1", "q2", "q3")), 60, "all three turns")
    assert env.ledger("turn_ended", "q3")[0]["reason"] == "owner_stopped"
    assert [t["challenge"] for t in env.ledger("turn_started")][:3] == ["q3", "q1", "q2"]
    r = row(c, "q3")
    assert r["skip_reason"] == "owner_stopped" and r["attempt_id"] == env.ledger("attempt_started", "q3")[0][
        "attempt_id"] and r["lane"] == "idle-a"
    # q1 and q2 are both past max_turns (1) and nothing else can run: the limit only orders, the queue goes on
    wait_for(lambda: len(env.ledger("turn_started", "q1")) >= 2, 30, "q1's second turn")
    assert row(c, "q1")["skip_reason"] != "max_turns" and row(c, "q3")["skip_reason"] == "owner_stopped"
    assert env.call("queue", action="pause")["ok"]

    def settled():  # the running turn may idle until its box: stop it
        active = c.active
        if active is not None:
            env.call("stop", challenge=active.challenge, attempt_id=active.attempt_id)
        return c.busy is None and snapshot(c)["queue"]["state"] == "paused"

    wait_for(settled, 40, "the queue to stop")
    # a manual start is allowed when nothing runs, even past max_turns and paused
    ended = len(env.ledger("turn_ended", "q1"))
    reply = env.call("start", challenge="q1", lane="finish-c")
    assert reply["ok"] and reply["data"]["lane"] == "finish-c"
    wait_for(lambda: len(env.ledger("turn_ended", "q1")) == ended + 1, 40, "the manual turn of q1")
    last = env.ledger("attempt_started", "q1")[-1]
    assert last["attempt_id"] == reply["data"]["attempt_id"] and last["lane"] == "finish-c"
    assert last["reason"] == "start"
    # ends_at: nothing more starts
    assert env.call("settings", changes={"ends_at": time.time() - 1})["ok"]
    assert env.call("queue", action="pin", challenge="q3")["ok"]  # clears owner_stopped
    assert env.call("queue", action="resume")["ok"]
    wait_for(lambda: any("ends_at" in e["text"] for e in env.events("queue_idle")), 30, "the queue to go idle at ends_at")
    time.sleep(0.5)
    assert len(env.ledger("turn_started", "q3")) == 1


def test_commands_stale_ids_idempotency_hint_target_and_settings(env):
    c = env.serve()
    assert env.call("challenge_add", id="h1", category="idle", target="127.0.0.1:9")["ok"]
    wait_for(lambda: c.active is not None, 15, "the attempt to start")
    aid = c.active.attempt_id
    work = paths.htb_work_dir(EVENT, "h1")
    # `active` is published before the work folder is prepared: wait for TARGET itself
    wait_for(lambda: (work / "TARGET").is_file() and (work / "TARGET").read_text() == "127.0.0.1:9\n", 15,
             "TARGET written")
    assert (work / "TARGET").read_text() == "127.0.0.1:9\n"
    # stale instance and stale attempt ids
    bad = env.call("target", challenge="h1", target="127.0.0.1:10", expect_instance=5)
    assert not bad["ok"] and "instance 1" in bad["message"]
    assert not env.call("hint", challenge="h1", note="x")["ok"]  # an attempt runs: its id is required
    assert not env.call("hint", challenge="h1", note="x", attempt_id="nope-0000")["ok"]
    # target: a new instance, TARGET rewritten, no restart
    reply = env.call("target", challenge="h1", target="127.0.0.1:10", expect_instance=1)
    assert reply["ok"] and reply["data"]["instance_n"] == 2
    assert (work / "TARGET").read_text() == "127.0.0.1:10\n" and c.active.attempt_id == aid
    # hint: stop and restart on the same lane with the note, inside the same turn and time box
    reply = env.call("hint", challenge="h1", note="try SSTI on /render", attempt_id=aid)
    assert reply["ok"] and reply["data"]["lane"] == "idle-a"
    new_id = reply["data"]["attempt_id"]
    wait_for(lambda: c.active is not None and c.active.attempt_id == new_id, 15, "the hinted attempt")
    started = env.ledger("attempt_started", "h1")
    assert [a["reason"] for a in started] == ["queue", "hint"] and started[0]["turn_n"] == started[1]["turn_n"]
    assert len(env.ledger("turn_started")) == 1 and env.ended("h1")[0]["stop"] == "hint"
    assert started[1]["deadline_at"] <= env.ledger("turn_started")[0]["box_start"] + 30
    # the same id with the same arguments: the stored ack and one effect; other arguments: refused
    rid = str(uuid.uuid4())
    first = env.call("challenge_add", request_id=rid, id="h2", category="fin")
    again = env.call("challenge_add", request_id=rid, id="h2", category="fin")
    assert first == again and first["ok"]
    other = env.call("challenge_add", request_id=rid, id="h3", category="fin")
    assert not other["ok"] and "already used" in other["message"]
    assert [x["id"] for x in c.store.challenges()] == ["h1", "h2"]
    # settings: validation, the CLI-only ceiling, the fixed event id
    assert not env.call("settings", changes={"no_such_key": 1})["ok"]
    assert not env.call("settings", changes={"spacing_s": "fast"})["ok"]
    assert not env.call("settings", by="mcp", changes={"wrong_ceiling": 9})["ok"]
    assert env.call("settings", changes={"wrong_ceiling": 9})["ok"]
    fixed = env.call("settings", changes={"htb_event_id": 2})
    assert not fixed["ok"] and "fixed" in fixed["message"]
    assert env.call("settings")["data"]["settings"]["wrong_ceiling"] == 9
    # the hinted attempt's prompt carries the note; stop it
    assert env.call("stop", challenge="h1", attempt_id=new_id)["ok"]
    wait_for(lambda: len(env.ended("h1")) == 2, 15, "the stop")
    assert "Operator's note: try SSTI on /render" in env.record(new_id)["prompt"]
    assert "try SSTI" not in (env.event_dir / "commands.jsonl").read_text()  # arguments are never logged
    assert len([x for x in read_jsonl(env.event_dir / "commands.jsonl") if "ack" in x]) >= 10


def test_a_second_controller_is_refused_and_status_works_when_down(env):
    c = env.serve()
    with pytest.raises(ControllerError, match="another controller"):
        Controller(EVENT, settings_path=env.settings)
    assert control.read_state(EVENT)["running"]
    assert env.call("status")["ok"]
    c.shutdown()
    with pytest.raises(control.ControllerDown, match="not running"):
        env.call("status")
    down = control.read_state()
    assert not down["running"] and down["message"].startswith("controller not running (last heartbeat")
    assert cli.main(["htb", "status"]) == 1


# ---------------------------------------------------------------- recovery


def test_crash_recovery_kills_the_orphan_ingests_candidates_and_resumes_the_turn(env):
    env.write_settings(queue={"time_box_s": 120})
    proc = subprocess.Popen([sys.executable, "-m", "sapper.cli", "htb", "serve", "--event", EVENT, "--htb-event-id",
                             "1", "--settings", str(env.settings)], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        wait_for(lambda: (env.event_dir / "control.sock").exists(), 30, "the child controller")
        assert env.call("challenge_add", id="cr1", category="idlef")["ok"]
        line = wait_for(lambda: env.ledger("attempt_started", "cr1"), 30, "the attempt")[0]
        aid = line["attempt_id"]
        wait_for(lambda: procs.marked(aid), 15, "the worker process")
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait()
    assert procs.marked(aid)  # the worker outlived its controller
    run_dir = env.event_dir / "attempts" / aid
    printed_candidate(run_dir, "HTB{found_while_the_controller_was_down}")
    box_start = env.ledger("turn_started", "cr1")[0]["box_start"]
    c = env.serve()
    reconciled = env.ledger("reconciled")
    assert reconciled[0]["attempt_id"] == aid and procs.marked(aid) == []
    assert any(f["attempt_id"] == aid for f in c.gate.flags("cr1"))
    resumed = wait_for(lambda: [a for a in env.ledger("attempt_started", "cr1") if a["reason"] == "resume"], 15,
                       "the resumed attempt")[0]
    assert resumed["lane"] == "idle-f" and resumed["turn_n"] == 0 and len(env.ledger("turn_started")) == 1
    assert resumed["deadline_at"] <= box_start + 120 + 1
    assert any("unmarked descendants cannot be ruled out" in e["text"] for e in env.events("recovered"))
    wait_for(lambda: c.active is not None, 10, "the resumed worker")
    c.shutdown()  # a clean stop leaves the turn open
    assert not env.ledger("turn_ended", "cr1")
    for _ in range(2):  # two more resumes on the record: the cap (3) is reached
        Store(EVENT, settings_path=env.settings).append_ledger("turn_resumed", challenge="cr1", turn_n=0)
    c2 = env.controller()
    c2._recover()
    assert env.ledger("turn_ended", "cr1")[0]["reason"] == "controller_restart" and c2._resume is None
    assert "already resumed 3 times" in env.events("turn_ended")[-1]["text"]


def open_turn_store(env, cid, aid, category="idle", lines=()):
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge(cid, category=category)
    store.append_ledger("turn_started", challenge=cid, turn_n=0, box_start=time.time(), box_s=30,
                        lanes=["idle-a", "idle-b"], reason="queue")
    store.append_ledger("attempt_started", attempt_id=aid, challenge=cid, lane="idle-a", agent="claude",
                        instance_n=1, reason="queue", turn_n=0, deadline_at=time.time() + 30)
    for kind, fields in lines:
        store.append_ledger(kind, **fields)
    return store


def test_an_owner_stopped_turn_is_not_resumed_and_auto_resume_off(env):
    open_turn_store(env, "os1", "aid-os1-0001", lines=[("owner_stopped", {"challenge": "os1"})])
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume is None and env.ledger("reconciled")[0]["attempt_id"] == "aid-os1-0001"
    assert env.ledger("turn_ended", "os1")[0]["reason"] == "controller_restart"
    assert "the owner stopped it" in env.events("turn_ended")[-1]["text"]
    c.shutdown()
    store = open_turn_store(env, "os2", "aid-os2-0001")
    from sapper.htb import config
    config.update_overrides(store, {"auto_resume": False})
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume is None and env.ledger("turn_ended", "os2")[0]["reason"] == "controller_restart"
    assert "auto_resume is off" in env.events("turn_ended")[-1]["text"]
    c.shutdown()


def test_survivors_block_attempts_and_status_says_so(env, monkeypatch):
    open_turn_store(env, "sv1", "aid-sv1-0001")
    monkeypatch.setattr(ctl.procs, "kill_marked", lambda aid: [4242])
    monkeypatch.setattr(ctl.procs, "marked", lambda aid: [4242])
    c = env.serve(client=DisabledClient("none", "off"))
    status = env.call("status")
    assert "BLOCKED" in status["message"] and status["data"]["controller"]["blocked"]
    refused = env.call("start", challenge="sv1")
    assert not refused["ok"] and "no attempt can start" in refused["message"]
    time.sleep(0.3)
    assert len(env.ledger("attempt_started")) == 1 and not env.ledger("turn_ended")  # left open, nothing ran


def test_an_interrupted_container_command_is_checked_before_anything_else(env):
    env.add_htb(331, "Box", "web", container=True, files=False)
    fake.write_state(env.fake_path, {**json.loads(env.fake_path.read_text()),
                                     "containers": {"331": {"state": "running", "target": "127.0.0.1:31999"}}})
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("box", category="web", htb_id=331, has_container=True, source="htb")
    store.append_ledger("container", challenge="box", action="start", phase="begin", by="queue")
    c = env.controller()
    c._recover()
    observed = env.ledger("container_observed")
    assert observed[0]["state"] == "ready" and observed[0]["running"] and observed[0]["target"] == "127.0.0.1:31999"
    assert env.ledger("instance", "box")[0]["target"] == "127.0.0.1:31999"
    # the queue started it and no turn followed: recovery stops it, after the status check
    assert [x["method"] for x in fake.calls(env.fake_path)][-2:] == ["container_status", "container_stop"]
    assert not c.container_running["box"] and c.targets["box"] is None
    c.shutdown()
    # the same, with no usable client: outcome unknown, container actions wait for the owner's target
    store.append_ledger("container", challenge="box", action="stop", phase="begin", by="owner")
    c = env.controller(client=DisabledClient("real", "no token"))
    c._recover()
    assert "box" in c.container_blocked
    assert "outcome unknown: check the container" in env.events("container")[-1]["text"]
    with pytest.raises(ctl.Refused, match="interrupted container command"):
        c._op_container({"challenge": "box", "action": "start", "expect_instance": 2}, "cli")
    c._op_target({"challenge": "box", "target": "127.0.0.1:32000", "expect_instance": 2}, "cli")
    assert "box" not in c.container_blocked
    c.shutdown()


def test_interrupted_commands_get_an_outcome_unknown_ack(env):
    c = env.controller(client=DisabledClient("none", "off"))
    sha = hashlib.sha256(json.dumps({}, sort_keys=True).encode()).hexdigest()
    c._log_command({"id": "cmd-00000001", "op": "container", "args_sha256": sha, "by": "cli", "received_at": 1.0})
    c.shutdown()
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    reply = c.handle({"id": "cmd-00000001", "op": "container", "args": {}, "by": "cli"})
    assert reply["ok"] is False and "outcome unknown" in reply["message"]  # the stored ack; nothing re-run
    assert env.events("interrupted")[0]["data"]["side_effect"] is True
    c.shutdown()


# ---------------------------------------------------------------- lanes, kits, probe


def test_the_adapter_is_built_inside_the_lane_environment_and_the_lane_env_reaches_the_worker(env, monkeypatch):
    keys = ("SAPPER_CODEX_CYBER_ACCESS_PROGRAM", "SAPPER_CODEX_SERVICE_TIER", "SAPPER_CODEX_APPS")
    for key in keys:
        monkeypatch.delenv(key, raising=False)
    seen = {}

    class Recording(FakeAdapter):
        def run(self, spec, stop):
            seen["run"] = {k: os.environ.get(k) for k in keys}
            seen["spec"] = {k: spec.env.get(k) for k in keys}
            return super().run(replace(spec, model="finish-unsolved"), stop)

    def load(agent):
        seen["load"] = {k: os.environ.get(k) for k in keys}
        seen["agent"] = agent
        return Recording()

    c = env.serve(settings_path=None, load_adapter=load)  # the real htb.toml
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="lv", category="web")["ok"]
    assert env.call("start", challenge="lv", lane="sol-cyber-high-fast")["ok"]
    wait_for(lambda: env.ended("lv"), 30, "the attempt")
    lane = {"SAPPER_CODEX_CYBER_ACCESS_PROGRAM": "daybreak_blue", "SAPPER_CODEX_SERVICE_TIER": "priority",
            "SAPPER_CODEX_APPS": "off"}
    assert seen["agent"] == "codex" and seen["load"] == lane and seen["spec"] == lane
    assert seen["run"] == dict.fromkeys(keys)  # restored before the attempt ran
    assert all(os.environ.get(k) is None for k in keys)
    assert c.settings.kit_for("web", "codex") == {}


def test_kit_arguments_reach_run_attempt(env, monkeypatch):
    env.write_settings(kits='[kit.toyc]\nkit = "toy"\n')
    seen = {}
    real = ctl.run_attempt

    def recording(**kwargs):
        seen.update({k: kwargs.get(k) for k in ("kit", "card_only", "card_override", "kit_options")})
        return real(**kwargs)

    monkeypatch.setattr(ctl, "run_attempt", recording)
    env.serve()
    assert env.call("challenge_add", id="tk", category="toyc")["ok"]
    wait_for(lambda: env.ended("tk"), 30, "the attempt")
    assert seen == {"kit": "toy", "card_only": False, "card_override": None, "kit_options": {}}
    assert env.record(env.ended("tk")[0]["attempt_id"])["kit"]["name"] == "toy"


def test_target_probe_needs_three_failures_and_recovers(env, monkeypatch):
    results, gate_in, calls, done = [], threading.Semaphore(0), [], threading.Event()

    def connect(endpoint, timeout):  # one probe per release, so the test sees the state after each
        if not done.is_set():
            assert gate_in.acquire(timeout=10)
        calls.append(endpoint)
        return results.pop(0) if results else True

    monkeypatch.setattr(ctl, "_connect", connect)
    c = env.serve(probe_s=0.05)
    try:
        assert env.call("queue", action="pause")["ok"]
        assert env.call("challenge_add", id="pr1", category="idle", target="nc 127.0.0.1 31337")["ok"]
        assert env.call("challenge_add", id="pr2", category="idle")["ok"]
        assert env.call("start", challenge="pr1")["ok"]
        wait_for(lambda: c.busy == "pr1", 10, "pr1 to run")
        assert row(c, "pr1")["target_ok"] is None and row(c, "pr2")["target_ok"] is None

        def probe(ok):
            before = (c.probe.get("pr1") or {}).get("checked_at")
            results.append(ok)
            gate_in.release()
            wait_for(lambda: (c.probe.get("pr1") or {}).get("checked_at") != before, 10, "a probe")
            return row(c, "pr1")["target_ok"]

        assert probe(True) is True and calls[0] == ("127.0.0.1", 31337)
        assert probe(False) is True and probe(False) is True  # two failures: still up
        assert probe(False) is False and len(env.events("target_down")) == 1
        assert probe(False) is False and len(env.events("target_down")) == 1
        assert probe(True) is True and len(env.events("target_up")) == 1
        assert row(c, "pr1")["target_checked_at"] is not None and row(c, "pr2")["target_ok"] is None
        assert env.call("target", challenge="pr1", target="127.0.0.1:31338", expect_instance=1)["ok"]
        assert row(c, "pr1")["target_ok"] is None  # reset with the new instance
    finally:
        done.set()
        gate_in.release()


def test_host_port_and_connect():
    assert host_port("10.10.11.5:31337") == ("10.10.11.5", 31337)
    assert host_port("nc 10.10.11.5 31337") == ("10.10.11.5", 31337)
    assert host_port("10.10.11.5 31337") == ("10.10.11.5", 31337)
    assert host_port("https://chal.example.com/x") == ("chal.example.com", 443)
    assert host_port("http://10.0.0.1:8080/") == ("10.0.0.1", 8080)
    assert host_port(None) is None and host_port("") is None and host_port("just-a-host") is None
    assert host_port("host:99999") is None and host_port("http://[") is None
    import socket
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        assert ctl._connect(("127.0.0.1", port), 1.0)
    assert not ctl._connect(("127.0.0.1", port), 0.5)


# ---------------------------------------------------------------- the read model


def test_eligible_and_skip_reason_for_each_case(env):
    env.write_settings(queue={"max_turns_per_challenge": 1})
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    for cid, extra in (("s-solved", {}), ("s-hold", {}), ("s-stopped", {}), ("s-turns", {}),
                       ("s-files", {"htb_id": 9, "source": "htb"}), ("s-target", {"has_container": True}),
                       ("s-held", {}), ("s-ok", {})):
        store.add_challenge(cid, category="fin", **extra)
    store.add_challenge("s-cool", category="lonly")
    lines = [{"flag_id": "F1", "challenge": "s-solved", "status": "owner_ok", "value": "HTB{a1}", "decided_at": 1.0}]
    lines += [{"flag_id": f"F{n}", "challenge": "s-hold", "status": "owner_bad", "value": f"HTB{{b{n}}}"}
              for n in (2, 3, 4)]
    for line in lines:
        store.append_flag({"attempt_id": "x", "request_id": line["flag_id"], **line})
    store.append_ledger("owner_stopped", challenge="s-stopped")
    store.append_ledger("hold", challenge="s-held", reason="by hand")
    store.append_ledger("turn_started", challenge="s-turns", turn_n=0, box_start=1.0, box_s=30, lanes=["finish"])
    store.append_ledger("turn_ended", challenge="s-turns", turn_n=0, reason="finished")
    store.append_ledger("imported", challenge="s-files", htb_id=9, has_files=True)
    until = time.time() + 600
    store.append_ledger("cooldown", agent="claude", until=until, challenge="s-cool")
    store.append_ledger("attempt_started", attempt_id="aid-ok-1", challenge="s-ok", lane="finish", agent="codex",
                        instance_n=1, reason="queue", turn_n=0)
    store.append_ledger("attempt_ended", attempt_id="aid-ok-1", challenge="s-ok", lane="finish", agent="codex",
                        end_reason="finished")
    c = env.controller(client=DisabledClient("none", "off"))
    rows = {r["id"]: r for r in snapshot(c)["challenges"]}
    expected = {"s-solved": "solved", "s-hold": "on_hold", "s-stopped": "owner_stopped", "s-turns": "max_turns",
                "s-files": "no_files", "s-target": "no_target", "s-cool": "cooldown", "s-held": "held", "s-ok": None}
    assert {cid: r["skip_reason"] for cid, r in rows.items()} == expected
    assert {cid for cid, r in rows.items() if r["eligible"]} == {"s-ok"}
    assert rows["s-cool"]["retry_after"] == until and rows["s-cool"]["state"] == "stuck"
    assert rows["s-solved"]["state"] == "solved" and rows["s-hold"]["state"] == "on_hold"
    assert rows["s-ok"]["attempt_id"] == "aid-ok-1" and rows["s-ok"]["lane"] == "finish"
    assert rows["s-ok"]["target_ok"] is None and rows["s-ok"]["state"] == "idle"
    assert set(SKIP_REASONS) == {v for v in expected.values() if v}
    assert snapshot(c)["queue"]["next"] == ["s-ok"]
    c.shutdown()


# ---- the shared fixture for the dashboard (tests/fixtures/htb/): built from fixed inputs by the real code

class FixedClock:
    def __init__(self, start=1_800_000_000.0, step=0.25):
        self.t, self.step = start, step

    def __call__(self):
        self.t += self.step
        return self.t


class FixedSecrets:
    @staticmethod
    def token_hex(n=16):
        return "5a" * n


def build_sample(root: Path, monkeypatch) -> tuple[str, str]:
    """state.json and events.jsonl of a sample event: web-1 running (claude limited, failover to codex; its box extended
    once for progress), rev-1 solved, pwn-1 on hold with a held flag (the owner set it insane), misc-1 next in the queue
    (the owner turned parallel mode on: its next lane is Codex, so its row says parallel)."""
    monkeypatch.setattr(state, "secrets", FixedSecrets)
    clock = FixedClock()
    t0 = clock.t
    fake_path = fake.write_state(root / "sample-fake.json", {
        "event": {"id": 1, "name": "Drill"}, "teams": [{"id": 7, "name": "sapper"}],
        "challenges": [{"htb_id": 101, "name": "Rev 1", "category": "rev", "flag": FLAG2},
                       {"htb_id": 102, "name": "Pwn 1", "category": "pwn", "flag": FLAG}]})
    htb_mapping.use(fake_path)  # pwn-1 goes on hold with wrong flags judged incorrect (Plan 013 A4)
    client = FakeClient(fake_path, token=Secret(CANARY))
    client.tools()
    c = Controller(EVENT, name="Drill", htb_event_id=1, settings_path=root / "htb.toml", client=client,
                   load_adapter=any_fake, clock=clock, gate_options={"provenance_wait_s": 0})
    try:
        c.pid, c.version, c.started_at = 4242, "fixture", t0
        c._event("controller_started", text="controller fixture (pid 4242); HTB client fake: ok")
        n = 0

        def command(op, **args):
            nonlocal n
            n += 1
            assert c.handle({"id": f"cmd-{n:08d}", "op": op, "args": args, "by": "cli"})["ok"]

        command("challenge_add", id="web-1", category="web", name="Web 1", target="10.10.11.5:31337")
        command("challenge_add", id="rev-1", category="rev", name="Rev 1")
        command("challenge_add", id="pwn-1", category="pwn", name="Pwn 1")
        command("challenge_add", id="misc-1", category="misc", name="Misc 1")
        c.store.update_challenge("rev-1", htb_id=101, solves=40, points=100)
        c.store.update_challenge("pwn-1", htb_id=102, solves=12, points=300)
        c.store.update_challenge("misc-1", solves=60, points=50)

        def attempt(cid, aid, lane):
            run = c.root / "attempts" / aid
            (run / "htb").mkdir(parents=True, mode=0o700)
            (run / "agent").mkdir()
            return Attempt(cid, aid, run, lane=lane)

        rev = attempt("rev-1", "20271115T080000Z-rev-1-claude-0001", "mythos-medium")
        printed_candidate(rev.run_dir, FLAG2, "req-rev-0001")
        c.gate.intake(rev)
        c.gate.tick()
        pwn = attempt("pwn-1", "20271115T081000Z-pwn-1-codex-0002", "sol-cyber-high-fast")
        for i in range(4):
            printed_candidate(pwn.run_dir, f"HTB{{wrong_guess_{i}}}", f"req-pwn-000{i}")
            c.gate.intake(pwn)
            c.gate.tick()
        for cid, k in (("rev-1", 0), ("pwn-1", 0)):
            c.turns[cid], c.attempts_n[cid], c.last_end[cid] = k + 1, 1, "solved" if cid == "rev-1" else "on_hold"
        c.live["rev-1"] = {"lane": "mythos-medium", "attempt_id": rev.attempt_id, "attempt_started_at": t0,
                           "attempt_deadline_at": t0 + 2700, "last_note": None}
        c.live["pwn-1"] = {"lane": "sol-cyber-high-fast", "attempt_id": pwn.attempt_id, "attempt_started_at": t0,
                           "attempt_deadline_at": t0 + 2700, "last_note": None}
        web = attempt("web-1", "20271115T090000Z-web-1-codex-0003", "sol-cyber-high-fast")
        turn = Turn("web-1", 0, clock.t, 2700, ["mythos-medium", "sol-cyber-high-fast", "flash-max"],
                    tried={"mythos-medium": 1, "sol-cyber-high-fast": 1}, last_lane="sol-cyber-high-fast",
                    difficulty="medium")
        c._event("turn_started", challenge="web-1", text="turn 1 of web-1 (queue); time box 2700s (medium)",
                 turn_n=0, box_s=2700, difficulty="medium")
        c._event("attempt_started", challenge="web-1", attempt_id="20271115T085500Z-web-1-claude-0004",
                 lane="mythos-medium", text="attempt 1 on web-1: cc1-medium (queue), 2699s", attempt_n=1,
                 instance_n=1, reason="queue", turn_n=0, parallel=False)
        c._event("attempt_ended", challenge="web-1", attempt_id="20271115T085500Z-web-1-claude-0004",
                 lane="mythos-medium", text="attempt on web-1 (cc1-medium) ended: rate_limited",
                 end_reason="rate_limited", refused=None, duration_s=40.5, stop=None, parallel=False)
        until = clock.t + 3600
        c.cooldowns["claude"] = {"until": until, "since": clock.t, "challenge": "web-1"}
        c._event("rate_limited", challenge="web-1", lane="mythos-medium",
                 text="claude usage limit on cc1-medium; its lanes wait until it resets", limited_until=until)
        c._event("failover", challenge="web-1", lane="mythos-medium",
                 text="cc1-medium hit its vendor's usage limit; starting sol-high-fast",
                 from_lane="mythos-medium", to_lane="sol-cyber-high-fast", from_display="cc1-medium",
                 to_display="sol-high-fast", reason="rate_limited")
        c._event("attempt_started", challenge="web-1", attempt_id=web.attempt_id, lane="sol-cyber-high-fast",
                 text="attempt 2 on web-1: sol-high-fast (failover), 2650s", attempt_n=2, instance_n=1,
                 reason="failover", turn_n=0, parallel=False)
        turn.granted_s, turn.extensions, turn.last_attempt = 1800, 1, web.attempt_id
        c._event("box_extended", challenge="web-1", attempt_id=web.attempt_id,
                 text="web-1: progress in the last 900s; time box extended by 1800s (extension 1 of 2)",
                 by="progress", added_s=1800, extensions=1, deadline_at=turn.deadline)
        # Later additions go last: tests/test_htb_page.py reads the earlier events at fixed times.
        command("difficulty", challenge="pwn-1", difficulty="insane")
        command("parallel", challenge="misc-1", mode="on")
        c.current, c.busy, c.active = turn, "web-1", web
        c.turns["web-1"], c.attempts_n["web-1"] = 1, 2
        c.live["web-1"] = {"lane": "sol-cyber-high-fast", "attempt_id": web.attempt_id,
                           "attempt_started_at": clock.t, "attempt_deadline_at": turn.deadline,
                           "last_note": "cc1-medium hit its vendor's usage limit", "parallel": False}
        c.probe["web-1"] = {"ok": True, "checked_at": clock.t, "fails": 0}
        c._queue_mode("running")
        written = c._write_state()
        assert written["queue"]["next"] == ["misc-1"]
        assert written["queue"]["box_deadline_at"] == turn.deadline
        return (c.root / "state.json").read_text(), (c.root / "events.jsonl").read_text()
    finally:
        c.shutdown()


ENUM_KEYS = {"state", "skip_reason", "status", "held_reason", "reject_reason", "unknown_kind", "health", "type",
             "htb_client", "htb_client_state", "submit_mode", "end_reason", "reason"}


def shape(value, key=None):
    if isinstance(value, dict):
        return {k: shape(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [shape(v) for v in value]
    if key in ENUM_KEYS:
        return ("enum", value)
    return type(value).__name__


def test_read_model_fixture_contract(env, monkeypatch):
    env.write_settings(lanes={"mythos-medium": ("claude", "idle", "cc1-medium"),
                              "sol-cyber-high-fast": ("codex", "idle", "sol-high-fast"),
                              "flash-max": ("deepseek", "idle", "flash-max")},
                       chains={"web": ["mythos-medium", "sol-cyber-high-fast", "flash-max"],
                               "rev": ["mythos-medium"], "pwn": ["sol-cyber-high-fast"],
                               "misc": ["mythos-medium", "sol-cyber-high-fast"]},
                       queue={"time_box_s": 2700, "max_turns_per_challenge": 6})
    state_text, events_text = build_sample(env.root, monkeypatch)
    if os.environ.get("SAPPER_UPDATE_FIXTURES"):
        FIXTURES.mkdir(parents=True, exist_ok=True)
        (FIXTURES / "state.json").write_text(state_text)
        (FIXTURES / "events.jsonl").write_text(events_text)
    fixture_state = json.loads((FIXTURES / "state.json").read_text())
    fixture_events = [json.loads(x) for x in (FIXTURES / "events.jsonl").read_text().splitlines()]
    built_state = json.loads(state_text)
    built_events = [json.loads(x) for x in events_text.splitlines()]
    assert shape(built_state) == shape(fixture_state), "state.json drifted: rerun with SAPPER_UPDATE_FIXTURES=1"
    assert [shape(e) for e in built_events] == [shape(e) for e in fixture_events], "events.jsonl drifted"
    for text in (state_text, events_text, (FIXTURES / "state.json").read_text(),
                 (FIXTURES / "events.jsonl").read_text()):
        assert FLAG not in text and FLAG2 not in text and CANARY not in text and "wrong_guess" not in text
        assert "/tmp" not in text and "sb2-" not in text
    s = fixture_state
    assert s["schema"] == 1 and s["queue"]["state"] in QUEUE_STATES and s["queue"]["current"] == "web-1"
    states = {r["id"]: r["state"] for r in s["challenges"]}
    assert states == {"web-1": "running", "rev-1": "solved", "pwn-1": "on_hold", "misc-1": "new"}
    for r in s["challenges"]:
        assert r["state"] in CHALLENGE_STATES and r["skip_reason"] in (*SKIP_REASONS, None)
        assert isinstance(r["eligible"], bool) and r["target_ok"] in (True, False, None)
    assert {f["status"] for f in s["flags"]} == {"correct", "incorrect", "held"}
    for f in s["flags"]:
        assert f["status"] in FLAG_STATUSES and f["held_reason"] in (*HELD_REASONS, None)
        assert f["reject_reason"] in (*REJECT_REASONS, None) and f["unknown_kind"] in (*UNKNOWN_KINDS, None)
    assert s["vendors"]["claude"]["health"] == "limited" and s["vendors"]["codex"]["health"] == "ok"
    rows = {r["id"]: r for r in s["challenges"]}
    for r in rows.values():
        assert r["difficulty"] in config.DIFFICULTIES and r["difficulty_source"] in state.DIFFICULTY_SOURCES
        assert isinstance(r["box_extensions"], int) and isinstance(r["parallel"], bool)
    assert (rows["pwn-1"]["difficulty"], rows["pwn-1"]["difficulty_source"]) == ("insane", "owner")
    assert rows["web-1"]["box_extensions"] == 1 and rows["misc-1"]["parallel"] and not rows["web-1"]["parallel"]
    assert s["queue"]["box_deadline_at"] == rows["web-1"]["attempt_deadline_at"]
    assert s["lanes"] == [{"id": "mythos-medium", "display": "cc1-medium", "agent": "claude"},
                          {"id": "sol-cyber-high-fast", "display": "sol-high-fast", "agent": "codex"},
                          {"id": "flash-max", "display": "flash-max", "agent": "deepseek"}]
    assert (rows["web-1"]["lane"], rows["web-1"]["lane_display"]) == ("sol-cyber-high-fast", "sol-high-fast")
    assert all(e["lane_display"] == {None: None, "mythos-medium": "cc1-medium", "sol-cyber-high-fast": "sol-high-fast"}[
        e["lane"]] for e in fixture_events)
    for e in fixture_events:  # what a person reads names no internal lane
        assert "mythos" not in e["text"] and "cyber" not in e["text"]
    assert [e["seq"] for e in fixture_events] == list(range(1, len(fixture_events) + 1))
    assert all(e["text"] is not None and len(e["text"]) <= 300 for e in fixture_events)
    assert {"flag_correct", "on_hold", "flag_held", "failover", "command", "box_extended"} <= {
        e["type"] for e in fixture_events}
    assert fixture_events[0]["data"]["generation"] == s["generation"]


@pytest.mark.skipif(sandbox.bwrap_path() is None, reason="bwrap is not installed")
def test_view_check_passes_on_this_machine(env, capsys):
    assert cli.main(["htb", "view-check"]) == 0
    out = capsys.readouterr().out
    assert "view check: passed" in out and "absent" in out and "mntc hidden" in out


# ---------------------------------------------------------------- intake boundaries, container cleanup, recovery


class Crash(BaseException):
    """A controller crash at a chosen point (not an Exception, so no handler in the controller catches it)."""


def slow_client(env, method):
    """A fake client whose ``method`` waits for ``release`` (``entered`` is set once it is inside the call)."""
    client = FakeClient(env.fake_path, token=Secret(CANARY))
    entered, release = threading.Event(), threading.Event()
    real = getattr(client, method)

    def slow(htb_id):
        entered.set()
        assert release.wait(20)
        return real(htb_id)

    setattr(client, method, slow)
    return client, entered, release


def test_a_target_change_binds_later_candidates_to_the_new_instance(env):  # S1
    c = env.serve()
    assert env.call("challenge_add", id="tb1", category="idle", target="127.0.0.1:9")["ok"]
    run_dir = wait_for(lambda: c.active is not None and c.active.run_dir, 15, "the attempt")
    wait_for(lambda: (run_dir / "htb").is_dir() and (run_dir / "agent").is_dir(), 15, "the run folder")
    printed_candidate(run_dir, "HTB{before_the_change}")
    assert env.call("target", challenge="tb1", target="127.0.0.1:10", expect_instance=1)["ok"]
    printed_candidate(run_dir, "HTB{after_the_change}")
    flags = wait_for(lambda: len(c.gate.flags("tb1")) == 2 and c.gate.flags("tb1"), 15, "both candidates")
    by_value = {f["value"]: f for f in flags}
    assert by_value["HTB{before_the_change}"]["instance_n"] == 1  # written before the change: the old instance
    after = by_value["HTB{after_the_change}"]
    assert after["instance_n"] == 2 and after.get("reason") != "stale_instance"


def test_a_shutdown_racing_the_attempt_start_never_launches_the_worker(env, monkeypatch):  # S2
    launched = []
    monkeypatch.setattr(ctl, "run_attempt", lambda **kw: launched.append(kw) or {"attempt_id": kw["attempt_id"]})
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("sd1", category="idle")
    real_note = c._note

    def note(*args):  # the shutdown lands after the loop's check, before the attempt is published
        c._stopping.set()
        return real_note(*args)

    monkeypatch.setattr(c, "_note", note)
    c._run_turn(challenge="sd1", reason="queue")
    assert launched == []
    ended = env.ended("sd1")[0]
    assert ended["stop"] == "shutdown" and ended["decision"] == {"action": "interrupted"}
    assert not env.ledger("turn_ended", "sd1")  # left open for the resume
    assert c._stop_reason("any-attempt", "sd1") == "shutdown"
    c.shutdown()


def test_container_cleanup_survives_a_crash_around_the_end_of_a_turn(env, monkeypatch):  # S3
    env.add_htb(341, "Left", "web", container=True, files=False)
    fake.write_state(env.fake_path, {**json.loads(env.fake_path.read_text()),
                                     "containers": {"341": {"state": "running", "target": "127.0.0.1:31998"}}})
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("left", category="web", htb_id=341, has_container=True, source="htb")
    store.append_ledger("container", challenge="left", action="start", phase="begin", by="queue")
    store.append_ledger("container", challenge="left", action="start", phase="end", ok=True, by="queue")
    store.set_instance("left", 2, "127.0.0.1:31998")
    store.append_ledger("turn_started", challenge="left", turn_n=0, box_start=time.time(), box_s=30, lanes=["solve"],
                        reason="queue")
    store.append_ledger("turn_ended", challenge="left", turn_n=0, reason="finished")  # then the controller died
    c = env.controller()
    c._recover()
    assert [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")] == [341]
    assert not c.container_running["left"] and c.targets["left"] is None
    stop = env.ledger("container", "left")[-1]
    assert (stop["action"], stop["phase"], stop["ok"], stop["by"]) == ("stop", "end", True, "recovery")
    # the turn's end is written only after its container stop: a crash during the stop leaves the turn open
    assert c._start_container("left", "queue")
    turn = Turn("left", 1, time.time(), 30, ["solve"])

    def crash(*args, **kwargs):
        raise Crash()

    monkeypatch.setattr(c, "_stop_container", crash)
    with pytest.raises(Crash):
        c._end_turn(turn, "finished")
    assert len(env.ledger("turn_ended", "left")) == 1
    c.shutdown()


def test_a_clean_shutdown_stops_the_container_and_the_resume_starts_a_new_instance(env):  # S4
    env.write_settings(queue={"time_box_s": 120})
    env.add_htb(351, "Boxed", "idle", container=True, files=False)
    c = env.serve()
    wait_for(lambda: c.active is not None, 30, "the attempt")
    assert c.instances["boxed"] == 2
    c.shutdown()
    assert [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")] == [351]
    assert not env.ledger("turn_ended", "boxed")  # the turn stays open
    work = paths.htb_work_dir(EVENT, "boxed")
    assert (work / "TARGET").read_text() == "\n"
    c = env.serve()
    resumed = wait_for(lambda: [a for a in env.ledger("attempt_started", "boxed") if a["reason"] == "resume"], 30,
                       "the resumed attempt")[0]
    assert resumed["instance_n"] == 3 and len(fake.calls(env.fake_path, "container_start")) == 2
    expected = env.ledger("instance", "boxed")[-1]["target"] + "\n"  # attempt_started comes before the work folder
    wait_for(lambda: (work / "TARGET").is_file() and (work / "TARGET").read_text() == expected, 15, "TARGET written")
    assert (work / "TARGET").read_text() == expected


def test_a_container_started_without_a_target_is_stopped_again(env):  # S4
    # HTB's start names no target; the status never says ready within container_ready_s: stopped again
    env.write_settings(queue={"container_ready_s": 1, "container_poll_s": 0.05})
    env.add_htb(352, "Notgt", "web", container=True, files=False)
    fake.set_knob(env.fake_path, "ready_after", 10 ** 6)
    client = FakeClient(env.fake_path, token=Secret(CANARY))
    c = env.controller(client=client)
    c.store.add_challenge("notgt", category="web", htb_id=352, has_container=True, source="htb")
    assert c._prepare("notgt", c.store.challenge("notgt")) is False
    assert len(fake.calls(env.fake_path, "container_stop")) == 1 and not c.container_running["notgt"]
    c.shutdown()


def test_container_and_target_transitions_of_a_challenge_run_one_at_a_time(env):  # S5
    env.write_settings(queue={"auto_import": False})
    env.add_htb(361, "Serial", "web", container=True, files=False)
    client, entered, release = slow_client(env, "container_stop")
    c = env.serve(client=client)
    assert env.call("queue", action="pause")["ok"]
    c.store.add_challenge("serial", category="web", htb_id=361, has_container=True, source="htb")
    assert c._start_container("serial", "owner")
    n = c.store.current_instance("serial")
    assert env.call("container", challenge="serial", action="stop", expect_instance=n)["ok"]
    try:
        assert entered.wait(30)
        late = env.call("target", challenge="serial", target="127.0.0.1:40000", expect_instance=n)
        assert not late["ok"] and "in flight" in late["message"]
    finally:
        release.set()
    # the stop's last step is its event: container_running goes False first, then the target is cleared
    wait_for(lambda: any(e["text"].startswith("serial: container stopped") for e in env.events("container")), 30,
             "the stop")
    assert not c.container_running.get("serial")
    assert c.targets["serial"] is None and c.store.current_instance("serial") == n
    starts = len(fake.calls(env.fake_path, "container_start"))  # a start checks the instance right before HTB
    with pytest.raises(ctl.Refused, match="not 1"):
        c._start_container("serial", "owner", expect=1)
    assert len(fake.calls(env.fake_path, "container_start")) == starts


def test_a_resume_respects_the_lane_budget_and_cooldowns(env):  # S6
    retried = {"action": "next", "lane": "idle-a", "attempt_reason": "retry", "why": "refused", "attempt_id": None}
    open_turn_store(env, "rs2", "aid-rs2-0001", lines=[
        ("attempt_ended", {"attempt_id": "aid-rs2-0001", "challenge": "rs2", "lane": "idle-a", "agent": "claude",
                           "end_reason": "finished", "refused": "vendor", "decision": retried}),
        ("retry_used", {"challenge": "rs2", "lane": "idle-a", "turn_n": 0}),
        ("attempt_started", {"attempt_id": "aid-rs2-0002", "challenge": "rs2", "lane": "idle-a", "agent": "claude",
                             "instance_n": 1, "reason": "retry", "turn_n": 0})])
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume.challenge == "rs2" and c._resume.plan[0] == "idle-b"  # idle-a ran twice in this turn
    c.shutdown()
    open_turn_store(env, "rs1", "aid-rs1-0001", lines=[
        ("cooldown", {"agent": "claude", "until": time.time() + 600, "challenge": "other"})])
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume.challenge == "rs1" and c._resume.plan[0] == "idle-b"  # claude (idle-a) cools down
    assert "on idle-b" in env.events("recovered")[-1]["text"]
    c.shutdown()


def test_a_crash_after_attempt_ended_keeps_its_cooldown_and_failover(env, monkeypatch):  # S7
    monkeypatch.setattr(ctl, "reset_wait_s", lambda record: 600.0)
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("cr7", category="limit")

    def crash(*args, **kwargs):
        raise Crash()

    monkeypatch.setattr(c, "_apply", crash)  # the controller dies right after attempt_ended is written
    with pytest.raises(Crash):
        c._run_turn(challenge="cr7", reason="queue")
    ended = env.ended("cr7")[0]
    assert ended["end_reason"] == "rate_limited" and ended["limited_until"] > time.time() + 500
    assert ended["decision"]["action"] == "next" and ended["decision"]["lane"] == "finish"
    assert not env.ledger("cooldown")
    c.shutdown()
    c = env.controller(client=DisabledClient("none", "off"))
    assert c.cooldowns["claude"]["until"] == ended["limited_until"]
    c._recover()
    assert c._resume.plan[:2] == ("finish", "failover")
    c.shutdown()


def test_queue_conditions_are_checked_again_before_a_turn_starts(env):  # S8
    from sapper.htb import config
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("g1", category="fin")
    c._refresh_from_htb = lambda now: setattr(c, "paused", True)  # a pause lands during the HTB refresh
    job = c._next_job()
    if job:
        c._run_turn(**job)
    assert not env.ledger("turn_started")
    del c._refresh_from_htb
    c.paused = False

    def solved_while_preparing(cid, item):
        c.store.append_flag({"flag_id": "F1", "challenge": "g1", "status": "owner_ok", "value": FLAG,
                             "attempt_id": "a", "request_id": "r1", "decided_at": 1.0})
        c.gate.fold.apply(c.store.read_flags()[-1])
        return True

    c._prepare = solved_while_preparing
    job = c._next_job()
    assert job and job["challenge"] == "g1"
    c._run_turn(**job)
    assert not env.ledger("turn_started")
    del c._prepare
    c.store.add_challenge("g2", category="fin")
    config.update_overrides(c.store, {"ends_at": time.time() - 1})
    c._pending_start = {"challenge": "g2", "reason": "start", "lane": "finish", "note": None,
                        "attempt_id": "20260101T000000Z-g2-codex-0001"}
    c._run_turn(**c._next_job())
    assert not env.ledger("turn_started") and "ends_at" in env.events("turn_skipped")[-1]["text"]
    c.shutdown()


def test_no_worker_starts_once_the_turn_box_is_over(env, monkeypatch):  # S9
    env.write_settings(queue={"time_box_s": 5})
    now = [time.time()]
    launched = []
    monkeypatch.setattr(ctl, "run_attempt", lambda **kw: launched.append(kw) or {"attempt_id": kw["attempt_id"]})

    def slow_load(agent):  # setting up the worker outlasts the box
        now[0] += 10
        return FakeAdapter()

    c = env.controller(client=DisabledClient("none", "off"), load_adapter=slow_load, clock=lambda: now[0])
    c.store.add_challenge("tb9", category="idle")
    c._run_turn(challenge="tb9", reason="queue")
    assert launched == []
    assert env.ended("tb9")[0]["stop"] == "timeout" and env.ledger("turn_ended", "tb9")[0]["reason"] == "timeout"
    assert c._stop_reason("x", "tb9", deadline=now[0] - ctl.TURN_GRACE_S) == "timeout"
    c.shutdown()


def test_recovery_is_complete_only_when_the_workers_are_gone_and_the_drain_worked(env, monkeypatch):  # S10
    open_turn_store(env, "rc1", "aid-rc1-0001")
    monkeypatch.setattr(ctl.procs, "kill_marked", lambda aid: [4242])
    monkeypatch.setattr(ctl.procs, "marked", lambda aid: [4242])
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c.blocked and not env.ledger("reconciled")  # a survivor: the next restart must look again
    c.shutdown()
    monkeypatch.setattr(ctl.procs, "marked", lambda aid: [])
    (env.event_dir / "attempts" / "aid-rc1-0001" / "htb").mkdir(parents=True)
    c = env.controller(client=DisabledClient("none", "off"))

    def broken(attempt):
        raise OSError("disk")

    monkeypatch.setattr(c.gate, "drain", broken)
    c._recover()
    assert not c.blocked and not env.ledger("reconciled")  # the drain failed: not done either
    c.shutdown()
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert [x["attempt_id"] for x in env.ledger("reconciled")] == ["aid-rc1-0001"]
    c.shutdown()


def test_shutdown_refuses_commands_first_and_keeps_its_lock_until_helpers_settle(env):  # S11
    env.write_settings(queue={"auto_import": False})
    env.add_htb(371, "Slowstop", "web", container=True, files=False)
    client, entered, release = slow_client(env, "container_stop")
    c = env.serve(client=client)
    assert env.call("queue", action="pause")["ok"]
    c.store.add_challenge("slow", category="web", htb_id=371, has_container=True, source="htb")
    assert c._start_container("slow", "owner")
    stopper = threading.Thread(target=c.shutdown)
    try:
        assert env.call("container", challenge="slow", action="stop",
                        expect_instance=c.store.current_instance("slow"))["ok"]
        assert entered.wait(10)
        stopper.start()
        wait_for(lambda: c._stopping.is_set(), 5, "the shutdown")
        time.sleep(0.3)
        try:
            assert not env.call("queue", action="resume")["ok"]
        except control.ControllerDown:
            pass
        assert [x["action"] for x in env.ledger("queue")] == ["pause"]
        assert stopper.is_alive()
        with pytest.raises(ControllerError, match="another controller"):
            Controller(EVENT, settings_path=env.settings)
    finally:
        release.set()
    stopper.join(30)
    assert not stopper.is_alive()
    stop = env.ledger("container", "slow")[-1]
    assert (stop["action"], stop["phase"], stop["ok"]) == ("stop", "end", True)  # finished before the lock went
    assert env.events()[-1]["type"] == "controller_stopped"


def test_a_candidate_taken_between_the_rebind_and_the_hold_stays_queued(env):  # S12
    c = env.controller()
    c.store.add_challenge("rb1", category="web", htb_id=391, source="htb")
    run_dir = env.event_dir / "attempts" / "aid-rb1-0001"
    (run_dir / "htb").mkdir(parents=True)
    (run_dir / "agent").mkdir()
    c.active = Attempt("rb1", "aid-rb1-0001", run_dir, instance_n=1)
    real = c.gate.rebind

    def rebind(attempt, n):  # the gate thread's intake lands after the rebind, before the hold
        count = real(attempt, n)
        printed_candidate(run_dir, "HTB{found_on_the_new_instance}")
        c.gate.intake(attempt)
        return count

    c.gate.rebind = rebind
    assert c._new_instance("rb1", "127.0.0.1:10", "owner") == 2
    (flag,) = c.gate.flags("rb1")
    assert flag["instance_n"] == 2 and flag["status"] == "queued" and flag.get("reason") != "stale_instance"
    c.active = None
    c.shutdown()


def test_a_crash_after_a_container_stop_leaves_no_target_so_the_resume_starts_one(env):  # S13
    env.add_htb(381, "Parked", "web", container=True, files=False)
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("parked", category="web", htb_id=381, has_container=True, source="htb")
    store.append_ledger("container", challenge="parked", action="start", phase="begin", by="queue")
    store.append_ledger("container", challenge="parked", action="start", phase="end", ok=True, by="queue")
    store.set_instance("parked", 2, "127.0.0.1:31997")
    store.append_ledger("container", challenge="parked", action="stop", phase="begin", by="shutdown")
    store.append_ledger("container", challenge="parked", action="stop", phase="end", ok=True, by="shutdown")
    c = env.controller()  # the crash came before target_cleared
    assert not c.container_running["parked"] and c.targets["parked"] is None
    assert c._prepare("parked", c.store.challenge("parked"))
    assert [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_start")] == [381]
    c.shutdown()


def test_no_container_starts_once_the_shutdown_has_begun(env):  # S14
    env.write_settings(queue={"auto_import": False})
    env.add_htb(392, "Late", "web", container=True, files=False)
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    c.store.add_challenge("late", category="web", htb_id=392, has_container=True, source="htb")
    lock = c._challenge_lock("late")
    lock.acquire()  # the start is accepted, but its helper is not at HTB yet
    stopper = threading.Thread(target=c.shutdown)
    try:
        assert env.call("container", challenge="late", action="start", expect_instance=1)["ok"]
        stopper.start()
        wait_for(lambda: c._stopping.is_set() and not c._threads[0].is_alive(), 10, "the driver's cleanup")
    finally:
        lock.release()
    stopper.join(30)
    assert not stopper.is_alive()
    assert fake.calls(env.fake_path, "container_start") == [] and not c.container_running.get("late")
    op = env.events("operation")[-1]
    assert op["data"]["ok"] is False and "stopping" in op["text"]
    assert env.events()[-1]["type"] == "controller_stopped"


def test_a_container_start_at_htb_when_the_shutdown_begins_is_stopped_again(env):  # S14 (extra)
    env.write_settings(queue={"auto_import": False})
    env.add_htb(393, "Inflight", "web", container=True, files=False)
    client, entered, release = slow_client(env, "container_start")
    c = env.serve(client=client)
    assert env.call("queue", action="pause")["ok"]
    c.store.add_challenge("inflight", category="web", htb_id=393, has_container=True, source="htb")
    stopper = threading.Thread(target=c.shutdown)
    try:
        assert env.call("container", challenge="inflight", action="start", expect_instance=1)["ok"]
        assert entered.wait(10)
        stopper.start()
        wait_for(lambda: c._stopping.is_set(), 5, "the shutdown")
    finally:
        release.set()
    stopper.join(30)
    assert not stopper.is_alive()
    assert [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")] == [393]
    assert not c.container_running["inflight"]
    assert env.events()[-1]["type"] == "controller_stopped"


def failing_stop(client):
    """``client``'s container_stop fails at HTB (no call reaches the fake)."""
    def stop(htb_id):
        raise HTBError("container stop failed (test)")
    client.container_stop = stop
    return client


def test_an_owner_start_undone_at_shutdown_whose_stop_fails_is_stopped_by_recovery(env):  # S15
    env.write_settings(queue={"auto_import": False})
    env.add_htb(394, "Owed", "web", container=True, files=False)
    client, entered, release = slow_client(env, "container_start")
    failing_stop(client)
    c = env.serve(client=client)
    assert env.call("queue", action="pause")["ok"]
    c.store.add_challenge("owed", category="web", htb_id=394, has_container=True, source="htb")
    stopper = threading.Thread(target=c.shutdown)
    try:
        assert env.call("container", challenge="owed", action="start", expect_instance=1)["ok"]
        assert entered.wait(10)
        stopper.start()
        wait_for(lambda: c._stopping.is_set(), 5, "the shutdown")
    finally:
        release.set()
    stopper.join(30)
    assert not stopper.is_alive()
    assert c.container_running["owed"] and env.ledger("container_stop_owed", "owed")[0]["by"] == "shutdown"
    assert fake.calls(env.fake_path, "container_stop") == []
    c = env.controller()
    c._recover()  # the owner started it, but the shutdown owes its stop: recovery stops it
    assert [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")] == [394]
    assert not c.container_running["owed"]
    c.shutdown()


@pytest.mark.parametrize("cleanup", ["end_turn", "park", "no_target"])
def test_a_failed_cleanup_stop_of_an_owner_container_is_retried_by_recovery(env, cleanup):  # S15 siblings
    env.add_htb(395, "Sib", "web", container=True, files=False)
    client = failing_stop(FakeClient(env.fake_path, token=Secret(CANARY)))
    if cleanup == "no_target":  # never ready: the start stops it again
        env.write_settings(queue={"container_ready_s": 1, "container_poll_s": 0.05})
        fake.set_knob(env.fake_path, "ready_after", 10 ** 6)
    c = env.controller(client=client)
    c.store.add_challenge("sib", category="web", htb_id=395, has_container=True, source="htb")
    turn = Turn("sib", 0, time.time(), 30, ["finish"])
    if cleanup == "no_target":
        assert c._start_container("sib", "owner") is False
    else:
        assert c._start_container("sib", "owner")
        c._end_turn(turn, "solved") if cleanup == "end_turn" else c._park(turn)
    assert c.container_running["sib"] and "sib" not in c.container_by
    c.shutdown()
    c = env.controller()
    c._recover()
    assert [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")] == [395]
    assert not c.container_running["sib"]
    c.shutdown()


def test_recovery_leaves_a_container_the_owner_started_alone(env):  # S15 (unchanged)
    env.add_htb(396, "Mine", "web", container=True, files=False)
    c = env.controller()
    c.store.add_challenge("mine", category="web", htb_id=396, has_container=True, source="htb")
    assert c._start_container("mine", "owner")
    c.shutdown()
    c = env.controller()
    c._recover()
    assert fake.calls(env.fake_path, "container_stop") == [] and c.container_running["mine"]
    assert not env.ledger("container_stop_owed")
    c.shutdown()


def test_an_owner_stop_between_attempts_and_an_overtaken_hint_end_with_the_turn(env):  # extra fixes
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("ex1", category="fin")
    c.owner_stopped.add("ex1")  # `stop` landed after one attempt ended, before the turn's next one started
    assert c._stop_reason("the-next-attempt", "ex1") == "owner_stopped"
    c._next = {"challenge": "ex1", "kind": "hint", "lane": "finish", "note": "x", "attempt_id": "a-0001"}
    c._end_turn(Turn("ex1", 0, time.time(), 30, ["finish"]), "solved")
    assert c._next is None  # not carried into the challenge's next turn
    c.shutdown()


# ---------------------------------------------------------------- Plan 008 PR F: the dynamic time box, parallel pwn


def fake_run(seen):
    """A ``run_attempt`` stand-in that records its arguments and finishes at once."""
    def run(**kwargs):
        seen.append(kwargs)
        return {"attempt_id": kwargs["attempt_id"], "result": {"end_reason": "finished"}}
    return run


def test_difficulty_from_htb_points_solves_owner_and_a_refresh_keeps_the_owner(env):
    env.write_settings(queue={"difficulty_points": {"easy": 100, "medium": 300},
                              "difficulty_solves": {"easy": 50, "hard": 1}})
    env.add_htb(501, "Named", "web", difficulty="Insane", points=50)
    env.add_htb(502, "Cheap", "web", points=80)
    env.add_htb(503, "Popular", "web", points=999, solves=70)
    env.add_htb(504, "Unknown", "web")
    c = env.controller()
    c._import("all", download=False)
    found = {x["id"]: (x["difficulty"], x["difficulty_source"], x.get("htb_difficulty")) for x in c.store.challenges()}
    assert found == {"named": ("insane", "htb", "insane"), "cheap": ("easy", "points", None),
                     "popular": ("easy", "solves", None), "unknown": ("medium", "default", None)}
    assert c._op_difficulty({"challenge": "named", "difficulty": "easy"}, "cli")[0]
    data = json.loads(env.fake_path.read_text())
    data["challenges"][0]["difficulty"] = "Hard"  # HTB changes its field; the refresh keeps the owner's choice
    env.fake_path.write_text(json.dumps(data))
    c._import("all", download=False, add=False, refresh=True)
    named = c.store.challenge("named")
    assert (named["difficulty"], named["difficulty_source"], named["htb_difficulty"]) == ("easy", "owner", "hard")
    assert (row(c, "named")["difficulty"], row(c, "named")["difficulty_source"]) == ("easy", "owner")
    assert c._op_difficulty({"challenge": "named", "difficulty": "auto"}, "cli")[2]["difficulty_source"] == "htb"
    assert c.store.challenge("named")["difficulty"] == "hard"
    for bad in ("expert", None, 3):
        with pytest.raises(ctl.Refused, match="difficulty must be"):
            c._op_difficulty({"challenge": "named", "difficulty": bad}, "cli")
    c._op_difficulty({"challenge": "cheap", "difficulty": "insane"}, "cli")
    c.shutdown()
    c = env.controller(client=DisabledClient("none", "off"))  # the override comes back from the ledger
    assert c._difficulty(c.store.challenge("cheap")) == ("insane", "owner")
    assert c._difficulty(c.store.challenge("named")) == ("hard", "htb")
    c.shutdown()


def test_the_queue_order_ranks_difficulty_after_solves(env):
    """With equal turns and all solves 0 (the event's opening), easier challenges go first; an unknown difficulty
    ranks as medium (the default); more solves still beat an easier difficulty; the pin and turns come first."""
    c = env.controller(client=DisabledClient("none", "off"))

    def rows(*items):
        return {i["id"]: {"item": i, "eligible": True} for i in items}

    def item(cid, difficulty, solves=0, points=100):
        return {"id": cid, "htb_difficulty": difficulty, "solves": solves, "points": points}

    opening = rows(item("a-insane", "Insane"), item("b-hard", "Hard"), item("c-unknown", None),
                   item("d-medium", "Medium", points=200), item("e-easy", "Easy", points=500))
    assert c._order(opening) == ["e-easy", "c-unknown", "d-medium", "b-hard", "a-insane"]
    assert c._order(rows(item("easy", "Easy", solves=1), item("hard", "Hard", solves=2))) == ["hard", "easy"]
    c.pinned = "a-insane"
    c.turns["e-easy"] = 1
    assert c._order(opening) == ["a-insane", "c-unknown", "d-medium", "b-hard", "e-easy"]
    c.shutdown()


def test_the_base_box_follows_the_difficulty_and_the_worker_gets_all_the_time_the_turn_could_reach(env,
                                                                                                    monkeypatch):
    env.write_settings(queue={"time_box_s": 33, "box_s": {"hard": 77}, "max_extensions": 2, "extend_s": 10})
    seen = []
    monkeypatch.setattr(ctl, "run_attempt", fake_run(seen))
    c = env.controller(client=DisabledClient("none", "off"))
    for cid in ("bx-hard", "bx-mid", "bx-end"):
        c.store.add_challenge(cid, category="fin")
    c._op_difficulty({"challenge": "bx-hard", "difficulty": "hard"}, "cli")
    c._run_turn(challenge="bx-hard", reason="queue")
    c._run_turn(challenge="bx-mid", reason="queue")
    started = {t["challenge"]: t for t in env.ledger("turn_started")}
    hard, mid = started["bx-hard"], started["bx-mid"]
    assert (hard["box_s"], hard["difficulty"], hard["difficulty_source"]) == (77, "hard", "owner")
    assert hard["deadline_at"] == hard["box_start"] + 77 and not hard["container_reused"]
    assert (mid["box_s"], mid["difficulty"], mid["difficulty_source"]) == (33, "medium", "default")  # time_box_s
    assert seen[0]["time_limit_s"] >= 77 - 1 + 2 * 10 + ctl.OWNER_HEADROOM_S  # the stop callback ends it at the box
    config.update_overrides(c.store, {"ends_at": time.time() + 50})
    c._run_turn(challenge="bx-end", reason="queue")
    assert 40 <= seen[-1]["time_limit_s"] <= 50  # never past the event's end
    c.shutdown()


@pytest.mark.parametrize("signal, extensions", [("notes", 2), ("commands", 2), ("repeats", 0), ("none", 0)])
def test_the_box_is_extended_only_while_the_attempt_shows_progress(env, signal, extensions):
    env.write_settings(queue={"time_box_s": 2, "extend_s": 1, "progress_window_s": 1, "max_extensions": 2})
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="px", category="idlef")["ok"]
    done = threading.Event()

    def worker():  # what a worker that makes (or does not make) progress leaves behind
        n = 0
        while not done.is_set():
            active = c.active
            if active is not None and (active.run_dir / "agent").is_dir():
                n += 1
                if signal == "notes":
                    with open(paths.htb_work_dir(EVENT, "px") / "NOTES.md", "a") as handle:
                        handle.write(f"- finding {n}\n")
                elif signal in ("commands", "repeats"):
                    command = f"python3 try_{n}.py" if signal == "commands" else "ls -la"
                    with open(active.run_dir / "agent" / "transcript.jsonl", "a") as handle:
                        handle.write(json.dumps({"time": time.time(), "type": "command", "command": command}) + "\n")
            time.sleep(0.2)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        assert env.call("start", challenge="px")["ok"]
        wait_for(lambda: env.ledger("turn_ended", "px"), 20, "the turn to end")
    finally:
        done.set()
        thread.join(5)
    turn = env.ledger("turn_started", "px")[0]
    grown = env.ledger("box_extended", "px")
    assert [x["by"] for x in grown] == ["progress"] * extensions
    assert [x["extensions"] for x in grown] == list(range(1, extensions + 1))
    assert len(env.events("box_extended")) == extensions
    deadline = turn["box_start"] + 2 + extensions
    assert not grown or grown[-1]["deadline_at"] == deadline
    (ended,) = env.ended("px")
    assert ended["stop"] == "time_box" and env.ledger("turn_ended", "px")[0]["reason"] == "timeout"
    record = env.record(ended["attempt_id"])
    assert record["stop_when"]["reason"] == "time_box" and record["stop_when"]["at"] >= deadline
    assert record["stop_when"]["at"] < deadline + 1.5
    assert row(c, "px")["last_end"] == "timeout" and row(c, "px")["box_extensions"] == 0  # the turn is over


def test_hostile_notes_and_transcripts_neither_block_nor_count_as_progress(env, tmp_path, monkeypatch):
    folder = tmp_path / "agent"
    folder.mkdir()
    os.mkfifo(folder / "claude.jsonl")
    (tmp_path / "real.jsonl").write_text(json.dumps({"type": "command", "command": "x"}) + "\n")
    os.symlink(tmp_path / "real.jsonl", folder / "codex.jsonl")
    big = json.dumps({"type": "command", "command": "y" * (checks.COMMAND_LINE_CAP + 10)}) + "\n"
    (folder / "transcript.jsonl").write_text(big)
    for name in ("claude.jsonl", "codex.jsonl"):
        assert checks.new_commands(folder / name, 0) == ([], 0)
    assert checks.new_commands(folder / "transcript.jsonl", 0) == ([], len(big))  # skipped, never parsed
    lines = [{"type": "command", "command": "z"},  # the fake agent, Claude, Codex (started + completed), DeepSeek
             {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Bash",
                                                            "input": {"command": "id"}}]}},
             {"type": "item.started", "item": {"id": "i1", "type": "command_execution", "command": "uname -a"}},
             {"type": "item.completed", "item": {"id": "i1", "type": "command_execution", "command": "uname -a",
                                                 "aggregated_output": "Linux"}},
             {"method": "session.event", "payload": {"event": {"type": "tool/call", "data": {
                 "callId": "c1", "name": "shell", "arguments": json.dumps({"cmd": "ls"})}}}},
             {"type": "output", "text": "not a command"}]
    with open(folder / "transcript.jsonl", "a") as handle:
        handle.write("".join(json.dumps(x) + "\n" for x in lines) + '{"type": "command", "command": "half')
    digests, offset = checks.new_commands(folder / "transcript.jsonl", len(big))
    assert len(digests) == 5 and len(set(digests)) == 4 and offset < (folder / "transcript.jsonl").stat().st_size
    monkeypatch.setattr(checks, "COMMAND_SCAN_CAP", 4096)  # a file far ahead is skipped to its last bytes
    (folder / "transcript.jsonl").write_text("".join(json.dumps({"type": "command", "command": f"c{i}"}) + "\n"
                                                     for i in range(2000)))
    digests, offset = checks.new_commands(folder / "transcript.jsonl", 0)
    assert 0 < len(digests) < 200 and offset == (folder / "transcript.jsonl").stat().st_size
    # the controller's sampler on a FIFO, a link and a huge NOTES.md, with a FIFO transcript beside the real one
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("hx", category="idle")
    work = paths.htb_work_dir(EVENT, "hx")
    work.mkdir(parents=True)
    run_dir = env.event_dir / "attempts" / "aid-hx-0001"
    (run_dir / "agent").mkdir(parents=True)
    os.mkfifo(run_dir / "agent" / "claude.jsonl")
    turn = Turn("hx", 0, time.time() - 10, 5, ["idle-a"])
    c.current, c.active = turn, Attempt("hx", "aid-hx-0001", run_dir)
    config.update_overrides(c.store, {"queue.max_extensions": 2, "queue.progress_window_s": 60})

    def sample():
        thread = threading.Thread(target=c._sample_progress, daemon=True)
        thread.start()
        thread.join(5)
        assert not thread.is_alive(), "the sampler blocked"

    outside = tmp_path / "outside-notes.md"
    outside.write_text("x\n")
    for kind in ("fifo", "symlink", "huge"):
        (work / "NOTES.md").unlink(missing_ok=True)
        if kind == "fifo":
            os.mkfifo(work / "NOTES.md")
        elif kind == "symlink":
            os.symlink(outside, work / "NOTES.md")
        else:
            (work / "NOTES.md").write_bytes(b"n" * (ctl.NOTES_CAP + 1))
        c._progress = None
        sample()
        with open(outside if kind == "symlink" else work / "NOTES.md" if kind == "huge" else os.devnull, "a") as f:
            f.write("more\n")
        time.sleep(0.02)
        sample()
        assert c._progress["last_at"] is None, kind
        assert c._box_over(turn, "aid-hx-0001") is True and not env.ledger("box_extended")
    (work / "NOTES.md").unlink()
    (work / "NOTES.md").write_text("# Notes\n")
    c._progress = None
    sample()
    (work / "NOTES.md").write_text("# Notes\n- a finding\n")  # the control: a plain change counts
    sample()
    assert c._progress["last_at"] is not None and c._box_over(turn, "aid-hx-0001") is False
    assert env.ledger("box_extended")[0]["deadline_at"] == turn.box_start + 5 + c.settings.queue.extend_s
    c.current = c.active = None
    c.shutdown()


def test_a_resume_after_a_crash_continues_to_the_extended_deadline(env, monkeypatch):
    now = [time.time()]
    start = now[0] - 10
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("rx", category="idle")
    store.append_ledger("turn_started", challenge="rx", turn_n=0, box_start=start, box_s=5, lanes=["idle-a", "idle-b"],
                        reason="queue", deadline_at=start + 5)
    store.append_ledger("attempt_started", attempt_id="aid-rx-0001", challenge="rx", lane="idle-a", agent="claude",
                        instance_n=1, reason="queue", turn_n=0, deadline_at=start + 5)
    store.append_ledger("box_extended", challenge="rx", turn_n=0, by="progress", added_s=30, extensions=1,
                        deadline_at=start + 35, attempt_id="aid-rx-0001")
    store.append_ledger("box_extended", challenge="rx", turn_n=0, by="owner", added_s=60, extensions=1,
                        deadline_at=start + 95, attempt_id="aid-rx-0001")
    store.append_ledger("box_changed", challenge="rx", turn_n=0, box_s=7, deadline_at=start + 97, difficulty="hard")
    seen = []
    monkeypatch.setattr(ctl, "run_attempt", fake_run(seen))
    c = env.controller(client=DisabledClient("none", "off"), clock=lambda: now[0])
    c._recover()
    turn = c._resume
    assert (turn.box_s, turn.granted_s, turn.extensions, turn.owner_s) == (7, 30, 1, 60)
    assert turn.deadline == start + 97 and "with 87s left" in env.events("recovered")[-1]["text"]
    c._run_turn(challenge="rx", reason="resume", resume=turn)
    resumed = env.ledger("attempt_started", "rx")[-1]
    assert resumed["reason"] == "resume" and resumed["deadline_at"] == start + 97
    stop_when = seen[0]["stop_when"]
    assert stop_when(None) is None
    now[0] = start + 97
    assert stop_when(None) == "time_box"  # this turn's extension budget (max_extensions 0 here) is spent
    c.shutdown()


def test_a_late_stop_callback_of_a_finished_attempt_never_extends_the_box(env, monkeypatch):
    env.write_settings(queue={"time_box_s": 30, "max_extensions": 2, "extend_s": 10, "progress_window_s": 600})
    seen = []
    monkeypatch.setattr(ctl, "run_attempt", fake_run(seen))
    now = [time.time()]
    c = env.controller(client=DisabledClient("none", "off"), clock=lambda: now[0])
    c.store.add_challenge("late", category="fin")
    c._run_turn(challenge="late", reason="queue")
    assert env.ledger("turn_ended", "late")[0]["reason"] == "finished"
    c._progress = {"key": ("late", 0), "last_at": now[0]}  # the turn showed progress just now
    now[0] += 31  # past the box: a callback still polling after the attempt ended
    assert seen[0]["stop_when"](None) == "time_box"
    assert not env.ledger("box_extended") and not env.events("box_extended")
    c.shutdown()


def test_a_failing_stop_callback_stops_the_attempt_and_ends_the_turn_as_an_error(env, monkeypatch):
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("cb", category="idle")  # the idle worker runs until something stops it

    def boom(_turn, _attempt_id):
        raise RuntimeError("box check broke")

    monkeypatch.setattr(c, "_box_over", boom)
    thread = threading.Thread(target=c._run_turn, kwargs={"challenge": "cb", "reason": "start"}, daemon=True)
    thread.start()
    thread.join(20)
    assert not thread.is_alive(), "the worker was not stopped"
    (ended,) = env.ended("cb")
    assert ended["stop"] == "callback_error" and ended["decision"] == {"action": "end", "reason": "error",
                                                                       "needs_owner": True}
    assert env.ledger("turn_ended", "cb")[0]["reason"] == "error" and env.events("needs_owner")
    assert env.record(ended["attempt_id"])["stop_when"]["reason"] == "callback_error"
    (error,) = [e for e in env.events("controller_error") if e.get("attempt_id") == ended["attempt_id"]]
    assert error["data"]["error_type"] == "RuntimeError"
    c.shutdown()


def test_neither_extend_nor_progress_extends_an_attempt_that_is_stopping(env):
    env.write_settings(queue={"time_box_s": 5, "max_extensions": 2, "extend_s": 10, "progress_window_s": 600})
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("sx", category="idle")
    for aid, how in (("aid-sx-0001", "time_box"), ("aid-sx-0002", "owner_stopped")):
        turn = Turn("sx", 0, time.time() - 10, 5, ["idle-a"])
        c.current, c.active, c._progress = turn, Attempt("sx", aid, env.event_dir / "attempts" / aid), None
        if how == "time_box":
            assert c._deadline_stop(aid, "sx", turn) == "time_box"  # no progress: the box is over
        else:
            assert c._op_stop({"challenge": "sx", "attempt_id": aid}, "cli")[0]
        c._progress = {"key": ("sx", 0), "last_at": time.time()}  # progress now no longer earns an extension
        with pytest.raises(ctl.Refused, match=f"already stopping \\({how}\\)"):
            c._op_extend({"challenge": "sx", "attempt_id": aid, "minutes": 5}, "cli")
        assert c._box_over(turn, aid) is True
    assert not env.ledger("box_extended") and turn.deadline == turn.box_start + 5
    c.current = c.active = None
    c.shutdown()


def test_turns_that_launch_no_worker_make_the_queue_back_off(env):
    env.write_settings(queue={"time_box_s": 1})  # under a second is left once the turn exists: nothing launches
    c = env.serve(client=DisabledClient("none", "off"))
    assert env.call("challenge_add", id="tiny", category="idle")["ok"]
    time.sleep(1.5)
    turns = env.ledger("turn_started", "tiny")
    assert 2 <= len(turns) <= 8, len(turns)  # poll_s (0.05 s) doubling, not a spin
    assert all(t["reason"] == "timeout" for t in env.ledger("turn_ended", "tiny"))
    assert not env.ledger("attempt_started") and not c._worker_until


def test_failed_preparations_do_not_make_the_queue_back_off(env):  # Sol r2 S5
    for n in range(1, 9):  # eight containers that fail to start: each waits PREP_BACKOFF_S, the queue goes on at once
        env.add_htb(700 + n, f"Bad{n}", "web", solves=90, container=True, files=False)
    env.add_htb(709, "Healthy", "web", solves=5)
    client = FakeClient(env.fake_path, token=Secret(CANARY))

    def failing_start(htb_id):
        raise HTBError("container start failed (test)")

    client.container_start = failing_start
    began = time.monotonic()
    c = env.serve(client=client)
    wait_for(lambda: env.ledger("attempt_started", "healthy"), 30, "the healthy challenge's attempt")
    elapsed = time.monotonic() - began
    assert sum(1 for e in env.events("htb_error") if "container start failed" in e["text"]) == 8
    assert not env.ledger("turn_started", "bad1")
    assert elapsed < 6, elapsed  # a backoff after each failure would wait 0.05 s doubling: 12.75 s in all
    wait_for(lambda: c.gate.is_solved("healthy"), 30, "the solve")


def test_an_owner_request_ends_the_no_launch_backoff_at_once(env):  # Sol r2 S5
    env.write_settings(queue={"time_box_s": 1})  # no turn launches a worker: each makes the queue back off
    c = env.serve(client=DisabledClient("none", "off"), poll_s=5.0)  # the backoff: 5 s, then 10 s
    assert env.call("challenge_add", id="tiny", category="idle")["ok"]
    wait_for(lambda: env.ledger("turn_ended", "tiny"), 10, "tiny's first turn")
    time.sleep(0.3)  # the driver now waits out its backoff
    added = time.monotonic()
    assert env.call("challenge_add", id="go", category="idle")["ok"]  # a state change: acted on at once
    wait_for(lambda: env.ledger("turn_ended", "go"), 10, "go's turn")
    assert time.monotonic() - added < 2.5
    time.sleep(0.3)  # the second backoff (10 s) has begun
    started = time.monotonic()
    assert env.call("start", challenge="tiny")["ok"]  # an owner start: acted on at once
    wait_for(lambda: len(env.ledger("turn_started", "tiny")) == 2, 10, "tiny's started turn")
    assert time.monotonic() - started < 2.5
    assert env.ledger("turn_started", "tiny")[1]["reason"] == "start" and not c._worker_until


@pytest.mark.parametrize("ending", ["ends_at", "solve", "hold"])
def test_the_last_challenge_standing_keeps_its_container_and_goes_on_until_it_ends(env, ending):
    chain = {"ends_at": ["idle-a", "idle-b"], "solve": ["idle-a", "solve"], "hold": ["idle-a", "wrong3"]}[ending]
    env.write_settings(chains={**CHAINS, "lone": chain}, queue={"time_box_s": 2},
                       **({"ends_at": time.time() + 600} if ending == "ends_at" else {}))
    env.add_htb(601, "Lone", "lone", container=True, files=False)
    htb_mapping.use(env.fake_path)  # wrong flags judged incorrect: the test-only mapping (Plan 013 A4)
    # ends_at: the controller's clock passes ends_at as the third worker is launched, so the event always ends inside
    # the third turn (a real-time window could fall between two turns under load, and then no turn ends as event_ended)
    held: list[Controller] = []
    clock = (lambda: time.time() + (1000 if held and held[0]._launches >= 3 else 0)) if ending == "ends_at" else time.time
    c = env.serve(clock=clock)
    held.append(c)
    reason = {"ends_at": "event_ended", "solve": "solved", "hold": "on_hold"}[ending]
    wait_for(lambda: any(t["reason"] == reason for t in env.ledger("turn_ended", "lone")), 60, f"the {reason}")
    wait_for(lambda: fake.calls(env.fake_path, "container_stop"), 30, "the container stop at the end")
    turns, ends = env.ledger("turn_started", "lone"), env.ledger("turn_ended", "lone")
    assert len(turns) >= 2 and not turns[0]["container_reused"] and all(t["container_reused"] for t in turns[1:])
    assert [e["reason"] for e in ends] == ["timeout"] * (len(turns) - 1) + [reason]
    assert all(e.get("container_kept") for e in ends[:-1]) and not ends[-1].get("container_kept")
    assert len(fake.calls(env.fake_path, "container_start")) == 1  # one container for every turn
    assert len(fake.calls(env.fake_path, "container_stop")) == 1
    lanes = [a["lane"] for a in env.ledger("attempt_started", "lone")]
    assert lanes[:2] == chain and all(t["box_s"] == 2 for t in turns)
    if ending == "ends_at":
        assert len(turns) == 3 and lanes[2] == chain[0]  # the chain wraps around; the event ends in the third turn
    time.sleep(0.4)
    assert len(env.ledger("turn_started", "lone")) == len(turns)  # nothing after the end
    assert not c.container_running.get("lone")


def test_a_kept_container_is_stopped_when_the_queue_then_picks_something_else(env):
    env.write_settings(queue={"time_box_s": 1, "auto_import": False})
    env.add_htb(611, "First", "idle", container=True, files=False)
    c = env.controller()
    c.store.add_challenge("first", category="idle", htb_id=611, has_container=True, source="htb")
    assert c._prepare("first", c.store.challenge("first"))
    turn = Turn("first", 0, time.time(), 1, ["idle-a"])
    c.turns["first"] = 1
    c._end_turn(turn, "timeout", may_keep=True)
    assert c._kept == "first" and c.container_running["first"]
    c.store.add_challenge("second", category="fin")  # a new challenge with no turn yet comes first
    c._settle_kept(c._next_job())
    assert [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")] == [611]
    assert c._kept is None and c._reuse is None and not c.container_running["first"]
    c.shutdown()


# ---------------------------------------------------------------- preparing the next challenge (queue.prepare_next)


def held_adapter(release: threading.Event, challenge: str):
    """The fake adapter, but a worker on ``challenge`` waits for ``release`` first (its turn runs until the test lets
    it solve), so the next challenge's preparation happens during that turn."""
    class Held(FakeAdapter):
        def run(self, spec, stop):
            if f"-{challenge}-" in spec.attempt_id:
                release.wait(30)
            return super().run(spec, stop)
    return lambda _agent: Held()


def two_boxes(env, prepare_next=True, many=True):
    env.write_settings(queue={"prepare_next": prepare_next})
    env.add_htb(801, "Alpha", "web", solves=90, container=True, files=False)
    env.add_htb(802, "Beta", "web", solves=10, container=True, files=False)
    if many:
        data = json.loads(env.fake_path.read_text())
        env.fake_path.write_text(json.dumps({**data, "many_containers": True}))


def prepare_events(env, action=None, challenge=None):
    return [e for e in env.events("prepare") if (action is None or e["data"].get("action") == action)
            and (challenge is None or e["challenge"] == challenge)]


def starts(env, htb_id=None):
    return [x for x in fake.calls(env.fake_path, "container_start") if htb_id is None or x["args"]["htb_id"] == htb_id]


def test_the_next_challenge_is_prepared_during_a_turn_and_used_at_once(env):
    two_boxes(env)
    release = threading.Event()
    c = env.serve(load_adapter=held_adapter(release, "alpha"))
    wait_for(lambda: prepare_events(env, "prepared", "beta"), 30, "beta prepared")
    assert not env.ledger("turn_ended") and env.ledger("turn_started", "alpha")  # during alpha's turn
    assert [x["args"]["htb_id"] for x in starts(env)] == [801, 802] and c.container_running["beta"]
    release.set()
    wait_for(lambda: c.gate.is_solved("beta"), 60, "beta solved")
    assert len(starts(env)) == 2  # beta's turn started no container of its own
    assert prepare_events(env, "used", "beta") and not prepare_events(env, "discarded")
    ended, started = env.ledger("turn_ended", "alpha")[0], env.ledger("turn_started", "beta")[0]
    assert ended["reason"] == "solved" and started["container_reused"] and started["at"] - ended["at"] < 2
    wait_for(lambda: [x for x in fake.calls(env.fake_path, "container_stop") if x["args"]["htb_id"] == 801], 10,
             "alpha's container stopped")
    wait_for(lambda: not c.container_running.get("alpha"), 10, "alpha's container recorded as stopped")
    c.shutdown()


def test_a_challenge_released_during_a_turn_is_imported_and_prepared_in_it(env, monkeypatch):
    monkeypatch.setattr(ctl, "DETAILS_EVERY_S", 0.5)
    env.write_settings(queue={"prepare_next": True})
    env.add_htb(801, "Alpha", "web", solves=90, container=True, files=False)
    data = json.loads(env.fake_path.read_text())
    env.fake_path.write_text(json.dumps({**data, "many_containers": True}))
    release = threading.Event()
    c = env.serve(load_adapter=held_adapter(release, "alpha"))
    wait_for(lambda: c.active is not None and c.active.challenge == "alpha", 30, "alpha's attempt")
    env.add_htb(803, "Gamma", "web", solves=5, container=True, files=False)  # HTB releases it now
    wait_for(lambda: prepare_events(env, "prepared", "gamma"), 30, "gamma imported and prepared")
    assert c.store.challenge("gamma") and not env.ledger("turn_ended")
    assert [x["args"]["htb_id"] for x in starts(env)] == [801, 803]
    release.set()
    c.shutdown()


def test_the_turn_after_a_solve_waits_for_a_details_read_in_flight_and_reads_again(env, monkeypatch):
    monkeypatch.setattr(ctl, "DETAILS_EVERY_S", 0.5)
    two_boxes(env)
    release, armed, entered, came, go = (threading.Event() for _ in range(5))
    c = env.serve(load_adapter=held_adapter(release, "alpha"))
    wait_for(lambda: prepare_events(env, "prepared", "beta"), 30, "beta prepared")
    original, lock = c._import, c._refresh_lock

    def held_import(*args, **kwargs):  # the prepare thread's read returns, then stays in flight until `go`
        result = original(*args, **kwargs)
        if armed.is_set() and threading.current_thread().name == "htb-prepare-next" and not entered.is_set():
            entered.set()
            go.wait(30)
        return result

    class Spy:  # the driver's call for the lock is seen while that read is in flight
        def acquire(self, blocking=True):
            if entered.is_set() and threading.current_thread().name != "htb-prepare-next":
                came.set()
            return lock.acquire(blocking=blocking)

        def release(self):
            lock.release()
    monkeypatch.setattr(c, "_import", held_import)
    monkeypatch.setattr(c, "_refresh_lock", Spy())
    armed.set()
    wait_for(entered.is_set, 30, "a details read in flight on the prepare thread")
    env.add_htb(803, "Gamma", "web", solves=50, container=True, files=False)  # alpha's solve unlocks it
    release.set()
    wait_for(came.is_set, 30, "the driver's refresh after alpha's solve")
    go.set()
    wait_for(lambda: len(env.ledger("turn_started")) >= 2, 60, "the next turn")
    assert env.ledger("turn_started")[1]["challenge"] == "gamma"
    c.shutdown()


def test_a_refused_preparation_turns_preparing_off_and_the_next_turn_sets_up_as_before(env):
    two_boxes(env, many=False)  # the fake runs one container at a time: beta's start is refused
    release = threading.Event()
    c = env.serve(load_adapter=held_adapter(release, "alpha"))
    wait_for(lambda: prepare_events(env, "discarded", "beta"), 30, "the refused preparation")
    assert c._prepare_off and c._prepared is None and ("target", "beta") not in c._backoff
    assert not c.container_running.get("beta") and len(starts(env, 802)) == 1
    release.set()
    wait_for(lambda: c.gate.is_solved("beta"), 60, "beta solved")
    assert len(starts(env, 802)) == 2 and not env.ledger("turn_started", "beta")[0]["container_reused"]
    assert len(prepare_events(env)) == 1  # one event; nothing prepared in beta's turn
    stop_alpha = next(x for x in fake.calls(env.fake_path, "container_stop") if x["args"]["htb_id"] == 801)
    assert stop_alpha["at"] <= starts(env, 802)[1]["at"]  # alpha stopped before beta's own start, as before
    c.shutdown()


@pytest.mark.parametrize("how", ["pause", "pin"])
def test_a_prepared_challenge_the_queue_does_not_pick_is_stopped(env, how):
    two_boxes(env)
    release = threading.Event()
    c = env.serve(load_adapter=held_adapter(release, "alpha"))
    wait_for(lambda: prepare_events(env, "prepared", "beta"), 30, "beta prepared")
    if how == "pin":
        assert env.call("challenge_add", id="third", category="web")["ok"]
        assert env.call("queue", action="pin", challenge="third")["ok"]
    else:
        assert env.call("queue", action="pause")["ok"]
    release.set()
    discarded = wait_for(lambda: prepare_events(env, "discarded", "beta"), 30, "beta discarded")
    assert ("the queue picked third" if how == "pin" else "the queue picked nothing") in discarded[0]["text"]
    assert [x for x in fake.calls(env.fake_path, "container_stop") if x["args"]["htb_id"] == 802]
    assert not prepare_events(env, "used")
    if how == "pin":  # (during its turn beta may be prepared again: a new container)
        wait_for(lambda: env.ledger("turn_started", "third"), 30, "the pinned challenge's turn")
    else:
        assert not c.container_running.get("beta") and not env.ledger("turn_started", "beta")
    c.shutdown()


def test_a_prepared_target_that_stops_answering_is_discarded_and_set_up_again(env, monkeypatch):
    monkeypatch.setattr(ctl, "REACH_WAIT_S", 0.5)
    two_boxes(env)
    release = threading.Event()
    c = env.serve(load_adapter=held_adapter(release, "alpha"))
    wait_for(lambda: prepare_events(env, "prepared", "beta"), 30, "beta prepared")
    fresh = Listener()  # beta's next container answers here; the prepared one's port closes
    try:
        data = json.loads(env.fake_path.read_text())
        env.fake_path.write_text(json.dumps({**data, "target_port": fresh.port}))
        env.listener.close()
        release.set()
        discarded = wait_for(lambda: prepare_events(env, "discarded", "beta"), 30, "beta discarded")
        assert "accepted no TCP connection" in discarded[0]["text"]
        wait_for(lambda: c.gate.is_solved("beta"), 60, "beta solved on a new container")
        assert len(starts(env, 802)) == 2 and not env.ledger("turn_started", "beta")[0]["container_reused"]
        assert c.targets.get("beta") is None or c.targets["beta"].endswith(f":{fresh.port}")
        c.shutdown()
    finally:
        fresh.close()


def test_with_prepare_next_off_no_second_container_starts_during_a_turn(env):
    two_boxes(env, prepare_next=False)
    release = threading.Event()
    c = env.serve(load_adapter=held_adapter(release, "alpha"))
    wait_for(lambda: c.active is not None and c.active.challenge == "alpha", 30, "alpha's attempt")
    time.sleep(1.5)  # an absence: the preparation would have started by now (it begins as the turn starts)
    assert [x["args"]["htb_id"] for x in starts(env)] == [801] and not prepare_events(env)
    release.set()
    wait_for(lambda: c.gate.is_solved("beta"), 60, "beta solved")
    stop_alpha = next(x for x in fake.calls(env.fake_path, "container_stop") if x["args"]["htb_id"] == 801)
    assert stop_alpha["at"] <= starts(env, 802)[0]["at"] and not prepare_events(env)
    c.shutdown()


def test_owner_difficulty_and_extend_move_the_running_box(env):
    env.write_settings(queue={"time_box_s": 30, "box_s": {"hard": 600}})
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="ob", category="idle")["ok"]
    assert env.call("challenge_add", id="other", category="idle")["ok"]
    aid = env.call("start", challenge="ob")["data"]["attempt_id"]
    wait_for(lambda: c.active is not None and c.active.attempt_id == aid, 15, "the attempt")
    start = env.ledger("turn_started", "ob")[0]["box_start"]
    assert snapshot(c)["queue"]["box_deadline_at"] == start + 30
    reply = env.call("difficulty", challenge="ob", difficulty="hard")
    assert reply["ok"] and reply["data"]["box_deadline_at"] == start + 600
    assert env.ledger("box_changed", "ob")[0]["box_s"] == 600
    assert snapshot(c)["queue"]["box_deadline_at"] == start + 600 == row(c, "ob")["attempt_deadline_at"]
    assert row(c, "ob")["time_limit_s"] == 600 and row(c, "ob")["difficulty_source"] == "owner"
    for bad in ({"minutes": 0}, {"minutes": 241}, {"minutes": "5"}, {"minutes": True}):
        assert not env.call("extend", challenge="ob", attempt_id=aid, **bad)["ok"], bad
    stale = env.call("extend", challenge="ob", minutes=5, attempt_id="20260101T000000Z-ob-claude-0000")
    assert not stale["ok"] and aid in stale["message"]
    idle = env.call("extend", challenge="other", minutes=5, attempt_id=aid)
    assert not idle["ok"] and "nothing runs on other" in idle["message"]
    rid = str(uuid.uuid4())
    first = env.call("extend", request_id=rid, by="mcp", challenge="ob", minutes=5, attempt_id=aid)
    again = env.call("extend", request_id=rid, by="mcp", challenge="ob", minutes=5, attempt_id=aid)
    assert first["ok"] and first == again and first["data"]["box_deadline_at"] == start + 900
    assert [(x["by"], x["added_s"]) for x in env.ledger("box_extended", "ob")] == [("owner", 300)]
    assert row(c, "ob")["box_extensions"] == 0  # owner minutes are not progress extensions
    assert env.call("settings", changes={"ends_at": start + 1000})["ok"]
    capped = env.call("extend", challenge="ob", minutes=240, attempt_id=aid)
    assert capped["ok"] and capped["data"]["added_s"] == 100 and capped["data"]["box_deadline_at"] == start + 1000
    refused = env.call("extend", challenge="ob", minutes=1, attempt_id=aid)
    assert not refused["ok"] and "ends_at" in refused["message"]
    assert snapshot(c)["queue"]["box_deadline_at"] == start + 1000
    assert env.call("stop", challenge="ob", attempt_id=aid)["ok"]
    wait_for(lambda: env.ledger("turn_ended", "ob"), 15, "the stop")
    assert not env.call("extend", challenge="ob", minutes=5, attempt_id=aid)["ok"]  # nothing runs now
    assert not env.call("difficulty", challenge="nope", difficulty="hard")["ok"]


def test_a_lower_difficulty_never_moves_the_running_deadline_into_the_past(env):
    env.write_settings(queue={"time_box_s": 300, "box_s": {"easy": 5}})
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("lo", category="idle")
    turn = Turn("lo", 0, time.time() - 100, 300, ["idle-a"])
    c.current = turn
    ok, _, data = c._op_difficulty({"challenge": "lo", "difficulty": "easy"}, "cli")
    assert ok and time.time() <= turn.deadline <= time.time() + 2 and data["box_deadline_at"] == turn.deadline
    assert c._box_over(turn, "a") is False  # not yet; then it is over and no progress extends it
    time.sleep(max(0.0, turn.deadline - time.time()) + 0.05)
    assert c._box_over(turn, "a") is True
    c.current = None
    c.shutdown()


HELPER_LANES = {**LANES, "par": ("codex", "idle", "sol-par"), "cl": ("claude", "idle", "cc1-x"),
                "ds": ("deepseek", "idle", "flash-x"), "fk": ("fake", "idle")}
HELPER_CHAINS = {**CHAINS, "pwn": ["par"], "web": ["par"], "rev": ["par"], "crypto": ["cl"], "forensics": ["ds"],
                 "toy": ["fk"]}


def test_the_helper_rule_covers_every_codex_attempt_and_the_owner_overrides_it(env):
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"helpers": True})
    c = env.controller(client=DisabledClient("none", "off"))
    for cid, category, difficulty in (("p-easy", "pwn", "easy"), ("p-ins", "pwn", "insane"),
                                      ("w-mid", "web", "medium"), ("r-hard", "rev", "hard")):
        c.store.add_challenge(cid, category=category)
        c._op_difficulty({"challenge": cid, "difficulty": difficulty}, "cli")

    def par(cid, agent="codex"):
        return c._parallel_for(c.store.challenge(cid), agent)

    # every category and difficulty, from the first attempt; Codex lanes only
    assert all(par(cid) for cid in ("p-easy", "p-ins", "w-mid", "r-hard"))
    assert not any(par("p-ins", agent) for agent in ("claude", "deepseek", "fake", None))
    config.update_overrides(c.store, {"queue.helpers_off": ["Web"]})
    assert not par("w-mid") and par("p-easy")
    assert c._op_parallel({"challenge": "w-mid", "mode": "on"}, "cli")[0]
    assert par("w-mid") and not par("w-mid", "claude")  # `on` beats helpers_off; still Codex only
    c._op_parallel({"challenge": "p-ins", "mode": "off"}, "cli")
    assert not par("p-ins")
    c._op_parallel({"challenge": "p-ins", "mode": "auto"}, "cli")
    assert par("p-ins")
    with pytest.raises(ctl.Refused, match="mode must be"):
        c._op_parallel({"challenge": "p-ins", "mode": "maybe"}, "cli")
    config.update_overrides(c.store, {"queue.helpers": False})
    assert not par("p-ins") and par("w-mid")  # the rule is off; an owner `on` still applies
    c.shutdown()
    c = env.controller(client=DisabledClient("none", "off"))  # modes come back from the ledger
    assert c.parallel_mode == {"w-mid": "on"}
    c.shutdown()


def test_the_old_parallel_pwn_key_is_still_read(env, tmp_path):
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"parallel_pwn": False})
    assert config.load(env.settings).queue.helpers is False  # the rule was off: no helpers by rule
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"helpers": True, "parallel_pwn": True})
    assert config.load(env.settings).queue.helpers is True
    # an old event folder's override: parallel_pwn = false switches the rule off unless helpers itself is overridden
    assert config.load(env.settings, {"queue.parallel_pwn": False}).queue.helpers is False
    assert config.load(env.settings, {"queue.parallel_pwn": False, "queue.helpers": True}).queue.helpers is True
    with pytest.raises(config.ConfigError, match="expected bool"):
        config.load(env.settings, {"queue.parallel_pwn": "no"})
    with pytest.raises(config.ConfigError, match="list of category names"):
        config.load(env.settings, {"queue.helpers_off": "web"})
    assert "parallel_pwn" not in vars(config.load(env.settings).queue)


def recording_loader(seen):
    class Recording(FakeAdapter):
        def run(self, spec, stop):
            seen[-1].update(run=os.environ.get("SAPPER_SUBAGENTS"), spec=spec.env.get("SAPPER_SUBAGENTS"),
                            prompt=spec.prompt)
            return super().run(spec, stop)

    def load(agent):
        seen.append({"agent": agent, "load": os.environ.get("SAPPER_SUBAGENTS")})
        return Recording()

    return load


def test_every_codex_attempt_gets_subagents_and_the_paragraph_and_no_other_agent_does(env, monkeypatch):
    monkeypatch.delenv("SAPPER_SUBAGENTS", raising=False)
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"helpers": True, "helpers_off": ["web"]})
    seen = []
    c = env.serve(load_adapter=recording_loader(seen))
    assert env.call("queue", action="pause")["ok"]
    cases = [("pz", "pwn", True), ("rz", "rev", True), ("wz", "web", False), ("cz", "crypto", False),
             ("dz", "forensics", False), ("tz", "toy", False)]
    for cid, category, _ in cases:
        assert env.call("challenge_add", id=cid, category=category)["ok"]
    for i, (cid, _, helpers) in enumerate(cases):
        assert row(c, cid)["parallel"] is helpers  # what the next attempt would be
        aid = env.call("start", challenge=cid)["data"]["attempt_id"]
        wait_for(lambda: c.active is not None and c.active.attempt_id == aid and len(seen) > i and "prompt" in seen[i],
                 15, cid)
        assert row(c, cid)["parallel"] is helpers
        assert env.call("stop", challenge=cid, attempt_id=aid)["ok"]
        wait_for(lambda: env.ledger("turn_ended", cid), 15, f"{cid} to stop")
    paragraph = prompts.HTB_HELPERS["codex"]
    rules = prompts.HTB_RULES.splitlines()[0]
    for (cid, _, helpers), got in zip(cases, seen):
        expected = "on" if helpers else None
        assert (got["load"], got["spec"], got["run"]) == (expected, expected, None), cid  # nothing stays set
        if helpers:
            text = got["prompt"]
            assert text.index("Work autonomously") < text.index(paragraph) < text.index(rules)
        else:
            assert "spawn_agent" not in got["prompt"]
    assert [x["agent"] for x in seen] == ["codex", "codex", "codex", "claude", "deepseek", "fake"]
    assert os.environ.get("SAPPER_SUBAGENTS") is None
    assert [a["parallel"] for a in env.ledger("attempt_started")] == [h for _, _, h in cases]
    assert [e["data"]["parallel"] for e in env.events("attempt_started")] == [h for _, _, h in cases]
    assert [e["data"]["parallel"] for e in env.events("attempt_ended")] == [h for _, _, h in cases]
    assert c.settings.lanes["par"]["env"] == {}  # the lane itself is unchanged
    assert "Work alone on simple steps" in paragraph and "subagents follow the same rules" in paragraph
    assert paragraph not in prompts.PARALLEL["codex"]  # the benchmark texts are untouched


def started_ok(env, c, aid, timeout=15):
    return wait_for(lambda: c.active is not None and c.active.attempt_id == aid, timeout, f"attempt {aid}")


def test_parallel_off_and_on_restart_the_running_codex_attempt_at_once(env, monkeypatch):
    monkeypatch.delenv("SAPPER_SUBAGENTS", raising=False)
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"helpers": True, "time_box_s": 300})
    env.add_htb(501, "Heap", "pwn", container=True)
    seen = []
    c = env.serve(load_adapter=recording_loader(seen))
    first = wait_for(lambda: env.ledger("attempt_started", "heap"), 20, "the first attempt")[0]
    started_ok(env, c, first["attempt_id"])
    wait_for(lambda: seen and "prompt" in seen[0], 10, "the first prompt")
    assert first["parallel"] is True and seen[0]["spec"] == "on"
    containers, instance = len(env.ledger("container")), c.store.current_instance("heap")
    stale = env.call("parallel", challenge="heap", mode="off", attempt_id="20260101T000000Z-heap-codex-0000")
    assert not stale["ok"] and first["attempt_id"] in stale["message"]  # a stale id is refused, nothing changes
    assert not env.ledger("parallel_set")
    reply = env.call("parallel", challenge="heap", mode="off", attempt_id=first["attempt_id"])
    assert reply["ok"] and reply["data"]["restarted"] and reply["data"]["helpers"] is False
    second_id = reply["data"]["attempt_id"]
    assert f"restarting heap on sol-par with helpers off: attempt {second_id}" in reply["message"]
    started_ok(env, c, second_id)
    second = env.ledger("attempt_started", "heap")[1]
    assert (second["attempt_id"], second["lane"], second["reason"], second["parallel"], second["turn_n"]) == (
        second_id, "par", "parallel", False, 0)
    ended = env.ended("heap")[0]
    assert ended["stop"] == "parallel" and ended["decision"]["attempt_reason"] == "parallel"
    assert ended["decision"]["attempt_id"] == second_id and ended["decision"]["lane"] == "par"
    assert len(env.ledger("turn_started")) == 1 and second["deadline_at"] == first["deadline_at"]  # same turn, box
    assert len(env.ledger("container")) == containers and c.store.current_instance("heap") == instance
    wait_for(lambda: len(seen) > 1 and "prompt" in seen[1], 10, "the second prompt")
    assert seen[1]["spec"] is None and prompts.HTB_HELPERS["codex"] not in seen[1]["prompt"]
    assert ctl.PARALLEL_WHY.format("off") in seen[1]["prompt"]
    assert not env.ledger("retry_used", "heap") and not env.ledger("continue_used", "heap")
    events = [e for e in env.events("parallel_restart") if e["challenge"] == "heap"]
    assert len(events) == 1 and events[0]["data"]["next_attempt_id"] == second_id
    assert "sol-par" in events[0]["text"] and events[0]["lane_display"] == "sol-par"
    # the same mode again: nothing changes, nothing restarts
    again = env.call("parallel", challenge="heap", mode="off")
    assert again["ok"] and not again["data"]["restarted"] and "nothing changed" in again["message"]
    assert len(env.ledger("parallel_set")) == 1 and c.active.attempt_id == second_id
    # back on: the same in reverse
    back = env.call("parallel", challenge="heap", mode="on")
    assert back["data"]["restarted"] and "with helpers on" in back["message"]
    started_ok(env, c, back["data"]["attempt_id"])
    wait_for(lambda: len(seen) > 2 and "prompt" in seen[2], 10, "the third prompt")
    assert seen[2]["spec"] == "on" and prompts.HTB_HELPERS["codex"] in seen[2]["prompt"]
    assert ctl.PARALLEL_WHY.format("on") in seen[2]["prompt"]
    # rapid toggles: each acts on the then-running attempt and never leaves two attempts
    replies = [env.call("parallel", challenge="heap", mode=m) for m in ("off", "on", "off", "auto", "off")]
    assert all(r["ok"] for r in replies)
    restarts = sum(r["data"]["restarted"] for r in replies)
    assert restarts >= 1  # the first one at least; the others restart or find a restart pending, by timing
    wait_for(lambda: c._next is None and len(env.ledger("attempt_started", "heap")) == 3 + restarts, 15,
             "the toggles to settle")
    started = env.ledger("attempt_started", "heap")
    started_ok(env, c, started[-1]["attempt_id"])
    assert started[-1]["parallel"] is False  # the last mode wins
    order = [(x["type"], x["attempt_id"]) for x in env.ledger() if x["type"] in ("attempt_started", "attempt_ended")]
    for k in range(1, len(order), 2):  # strictly started, ended, started, ended, ...: never two at once
        assert order[k - 1][0] == "attempt_started" and order[k] == ("attempt_ended", order[k - 1][1])
    stop = env.call("stop", challenge="heap", attempt_id=started[-1]["attempt_id"])
    assert stop["ok"]
    wait_for(lambda: env.ledger("turn_ended", "heap"), 15, "the turn to end")


def test_parallel_without_a_running_codex_attempt_is_stored_for_the_next_sol_session(env):
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"helpers": True, "time_box_s": 300})
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="cr", category="crypto")["ok"]  # its chain: cl (claude)
    idle = env.call("parallel", challenge="cr", mode="off")
    assert idle["ok"] and not idle["data"]["restarted"]
    assert idle["message"] == "helpers off for cr from its next sol session; nothing runs on it now"
    assert env.ledger("parallel_set")[-1] == {**env.ledger("parallel_set")[-1], "challenge": "cr", "mode": "off"}
    aid = env.call("start", challenge="cr")["data"]["attempt_id"]
    started_ok(env, c, aid)
    other = env.call("parallel", challenge="cr", mode="on")
    assert other["ok"] and not other["data"]["restarted"]
    assert other["message"] == "helpers on for cr from its next sol session; the current session is on cc1-x"
    time.sleep(0.5)
    assert len(env.ledger("attempt_started", "cr")) == 1 and c.active.attempt_id == aid
    switched = env.call("switch", challenge="cr", lane="sol-par", attempt_id=aid)  # by display name
    assert switched["ok"] and switched["data"]["lane"] == "par"
    started_ok(env, c, switched["data"]["attempt_id"])
    assert env.ledger("attempt_started", "cr")[-1]["parallel"] is True  # the stored `on` applies to the sol session
    assert env.call("stop", challenge="cr", attempt_id=switched["data"]["attempt_id"])["ok"]
    wait_for(lambda: env.ledger("turn_ended", "cr"), 15, "the turn to end")


def test_parallel_auto_follows_the_running_turns_category_not_an_owner_category_set_during_it(env):
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS,
                       queue={"helpers": True, "helpers_off": ["web"], "time_box_s": 300})
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="kz", category="pwn")["ok"]
    aid = env.call("start", challenge="kz")["data"]["attempt_id"]
    started_ok(env, c, aid)
    assert env.ledger("attempt_started", "kz")[-1]["parallel"] is True
    assert env.call("category", challenge="kz", category="web")["ok"]  # applies from the next turn
    assert row(c, "kz")["parallel"] is True
    reply = env.call("parallel", challenge="kz", mode="auto")
    assert reply["ok"] and not reply["data"]["restarted"] and reply["data"]["helpers"] is True, reply
    assert "for pwn" in reply["message"]
    time.sleep(0.5)
    assert len(env.ledger("attempt_started", "kz")) == 1 and c.active.attempt_id == aid
    assert env.call("stop", challenge="kz", attempt_id=aid)["ok"]
    wait_for(lambda: env.ledger("turn_ended", "kz"), 15, "the turn to end")
    assert row(c, "kz")["parallel"] is False  # its next turn is web


def fake_running(c, cid, lane, parallel, attempt_id="aid-run-0001"):
    """A running attempt as the op sees it (no worker): ``c.active`` and its ``live`` row."""
    attempt = Attempt(cid, attempt_id, c.root / "attempts" / attempt_id, lane=lane)
    with c.lock:
        c.active, c.busy = attempt, cid
        c.live[cid] = {"lane": lane, "attempt_id": attempt_id, "parallel": parallel}
    return attempt


def test_parallel_edge_cases_never_restart_twice_or_against_a_stop(env):
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"helpers": True})
    c = env.controller(client=DisabledClient("none", "off"))
    for cid in ("e1", "e2", "e3", "e4", "e5"):
        c.store.add_challenge(cid, category="pwn")

    def op(cid, mode, **extra):
        return c._op_parallel({"challenge": cid, "mode": mode, **extra}, "cli")

    # the verdict wait: the ended attempt is still the turn's; a change restarts it (the wait ends on the pending _next)
    waiting = Attempt("e1", "aid-e1-0001", c.root / "attempts" / "aid-e1-0001", lane="par")
    c._awaiting, c.live["e1"] = waiting, {"lane": "par", "attempt_id": "aid-e1-0001", "parallel": True}
    ok, message, data = op("e1", "off", attempt_id="aid-e1-0001")
    assert ok and data["restarted"] and c._stops["aid-e1-0001"] == "parallel"
    assert c._next == {"challenge": "e1", "kind": "parallel", "lane": "par", "note": None,
                       "attempt_id": data["attempt_id"]}
    pending = op("e1", "on")  # a restart is pending: no second one; the pending attempt reads the mode when it starts
    assert not pending[2]["restarted"] and "already pending" in pending[1] and "starts with helpers on" in pending[1]
    assert c._next["attempt_id"] == data["attempt_id"]
    c._awaiting, c._next = None, None
    # already stopping (solved, a box over, an owner stop): stored, no restart
    fake_running(c, "e2", "par", True, "aid-e2-0001")
    c._stops["aid-e2-0001"] = "time_box"
    ok, message, data = op("e2", "off")
    assert not data["restarted"] and "already stopping (time_box)" in message and c._next is None
    c._stops.clear()
    # solved / on hold: stored, no restart
    c.active = None
    for cid, status in (("e3", "solved"), ("e4", "on hold")):
        fake_running(c, cid, "par", True, f"aid-{cid}-0001")
        if status == "solved":
            c.gate.is_solved = lambda x, real=c.gate.is_solved: x == "e3" or real(x)
        else:
            c.gate.wrong_count = lambda x, real=c.gate.wrong_count: 9 if x == "e4" else real(x)
        ok, message, data = op(cid, "off")
        assert not data["restarted"] and message.startswith(f"{cid} is {status}") and c._next is None
    # the shutdown has begun: stored, no restart; once it closes, the command is refused before the op
    fake_running(c, "e5", "par", True, "aid-e5-0001")
    c._stopping.set()
    ok, message, data = op("e5", "off")
    assert not data["restarted"] and "the controller is stopping" in message and c._next is None
    c._closing = True
    refused = c.handle({"id": "cmd-par-00000001", "op": "parallel", "args": {"challenge": "e5", "mode": "on"}})
    assert not refused["ok"] and "stopping" in refused["message"]
    c._stopping.clear()
    c._closing = False
    # a stale attempt_id is refused whatever runs; nothing running and a given id: refused too
    with pytest.raises(ctl.Refused, match="not the running attempt"):
        op("e5", "on", attempt_id="aid-e5-9999")
    c.active = None
    with pytest.raises(ctl.Refused, match="is not running"):
        op("e5", "on", attempt_id="aid-e5-0001")
    assert c.parallel_mode["e5"] == "off"  # the refused calls changed nothing
    c.shutdown()


def test_the_fallback_lanes_load_and_switch_and_start_reach_them_by_id_or_display_name(env, monkeypatch):
    monkeypatch.delenv("SAPPER_SUBAGENTS", raising=False)
    seen = []

    class Idle(FakeAdapter):
        def run(self, spec, stop):
            seen.append((spec.model, spec.effort, spec.env.get("SAPPER_SUBAGENTS")))
            return super().run(replace(spec, model="idle"), stop)

    c = env.serve(settings_path=None, load_adapter=lambda agent: Idle())  # the real htb.toml
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="fb", category="web")["ok"]
    start = env.call("start", challenge="fb", lane="sol-xhigh-fast")
    assert start["ok"] and start["data"]["lane"] == "sol-cyber-xhigh-fast" and "on sol-xhigh-fast" in start["message"]
    started_ok(env, c, start["data"]["attempt_id"])
    wait_for(lambda: len(seen) == 1, 10, "the first session")  # a switch before the worker starts would skip it
    up = env.call("switch", challenge="fb", lane="mythos-high", attempt_id=start["data"]["attempt_id"])  # by id
    assert up["ok"] and up["data"]["lane_display"] == "cc1-high" and "mythos" not in up["message"]
    started_ok(env, c, up["data"]["attempt_id"])
    wait_for(lambda: len(seen) == 2, 10, "the second session")
    back = env.call("switch", challenge="fb", lane="SOL-XHIGH-FAST", attempt_id=up["data"]["attempt_id"])
    assert back["ok"] and back["data"]["lane"] == "sol-cyber-xhigh-fast"
    started_ok(env, c, back["data"]["attempt_id"])
    wait_for(lambda: len(seen) == 3, 10, "three sessions")
    assert seen == [("gpt-6-sol", "xhigh", "on"), ("claude-mythos-5-2", "high", None), ("gpt-6-sol", "xhigh", "on")]
    assert [a["lane"] for a in env.ledger("attempt_started", "fb")] == ["sol-cyber-xhigh-fast", "mythos-high",
                                                                        "sol-cyber-xhigh-fast"]
    status = env.call("status")
    assert status["data"]["active"]["lane_display"] == "sol-xhigh-fast" and "on sol-xhigh-fast" in status["message"]
    assert env.call("stop", challenge="fb", attempt_id=back["data"]["attempt_id"])["ok"]
    wait_for(lambda: env.ledger("turn_ended", "fb"), 15, "the turn to end")
    texts = " ".join(e["text"] for e in env.events() if e["challenge"] == "fb")
    assert "cyber" not in texts and "mythos" not in texts and "cc1-high" in texts


def test_a_crash_with_a_pending_parallel_restart_resumes_it_in_the_stored_mode(env):
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"helpers": True})
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("pr", category="pwn")
    store.append_ledger("turn_started", challenge="pr", turn_n=0, box_start=time.time(), box_s=300, lanes=["par"],
                        reason="queue")
    store.append_ledger("attempt_started", attempt_id="aid-pr-0001", challenge="pr", lane="par", agent="codex",
                        instance_n=1, reason="queue", turn_n=0, deadline_at=time.time() + 300, parallel=True)
    store.append_ledger("parallel_set", challenge="pr", mode="off")
    decision = {"action": "next", "lane": "par", "attempt_reason": "parallel", "why": None,
                "attempt_id": "aid-pr-0002"}
    store.append_ledger("attempt_ended", attempt_id="aid-pr-0001", challenge="pr", lane="par", agent="codex",
                        end_reason="finished", refused=None, stop="parallel", decision=decision)
    c = env.controller(client=DisabledClient("none", "off"))
    assert c.parallel_mode == {"pr": "off"}
    c._recover()
    assert c._resume.plan == ("par", "parallel", None, "aid-pr-0002")
    assert not env.ledger("retry_used", "pr") and not env.ledger("continue_used", "pr")
    assert c._parallel_for(c.store.challenge("pr"), "codex") is False
    c.shutdown()
    # a crash before the stopped attempt ended: it is resumed as an interrupted attempt, in the stored mode
    store.add_challenge("ps", category="pwn")
    store.append_ledger("turn_started", challenge="ps", turn_n=0, box_start=time.time(), box_s=300, lanes=["par"],
                        reason="queue")
    store.append_ledger("attempt_started", attempt_id="aid-ps-0001", challenge="ps", lane="par", agent="codex",
                        instance_n=1, reason="queue", turn_n=0, deadline_at=time.time() + 300, parallel=False)
    store.append_ledger("parallel_set", challenge="ps", mode="on")
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume.challenge == "ps" and c._resume.plan[:2] == ("par", "resume")
    assert c.parallel_mode == {"pr": "off", "ps": "on"}
    assert c._parallel_for(c.store.challenge("ps"), "codex") is True
    c.shutdown()


def test_a_crash_after_several_parallel_toggles_resumes_on_that_lane(env):
    """The owner's restarts (parallel, hint, switch) mark the lane tried but use none of its runs, as it runs and when
    the ledger is replayed: after four toggles (five starts) a crash still resumes on the lane."""
    turn = Turn("x", 0, time.time(), 300, ["par"])
    for reason in ("queue", "parallel", "parallel", "hint", "switch"):
        turn.count_run("par", reason)
    assert turn.tried == {"par": 1}
    turn.count_run("cl", "switch")
    assert turn.tried == {"par": 1, "cl": 0}  # tried (not the next free lane) but no run used
    env.write_settings(lanes=HELPER_LANES, chains=HELPER_CHAINS, queue={"helpers": True})
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("pt", category="pwn")
    store.append_ledger("turn_started", challenge="pt", turn_n=0, box_start=time.time(), box_s=300, lanes=["par"],
                        reason="queue")
    for n in range(1, 6):
        aid = f"aid-pt-000{n}"
        store.append_ledger("attempt_started", attempt_id=aid, challenge="pt", lane="par", agent="codex",
                            instance_n=1, reason="queue" if n == 1 else "parallel", turn_n=0,
                            deadline_at=time.time() + 300, parallel=n % 2 == 1)
        store.append_ledger("parallel_set", challenge="pt", mode="off" if n % 2 else "on")
        if n < 5:  # the fifth attempt is interrupted by the crash
            decision = {"action": "next", "lane": "par", "attempt_reason": "parallel", "why": None,
                        "attempt_id": f"aid-pt-000{n + 1}"}
            store.append_ledger("attempt_ended", attempt_id=aid, challenge="pt", lane="par", agent="codex",
                                end_reason="finished", refused=None, stop="parallel", decision=decision)
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume is not None and c._resume.challenge == "pt" and c._resume.plan[:2] == ("par", "resume")
    assert c._resume.tried == {"par": 1} and not env.ledger("turn_ended", "pt")
    c.shutdown()


def test_adapter_and_runner_errors_reach_events_and_state_without_internal_names(env):
    """Text an adapter or the runner writes (here the adapter's own exception) is persisted with display names and
    the short model tag: the monitoring page reads events.jsonl and state.json directly."""
    env.write_settings(lanes={**LANES, "sol-cyber-high-fast": ("codex", "gpt-6-sol", "sol-high-fast")},
                       chains={**CHAINS, "misc": ["sol-cyber-high-fast"]})

    def broken(_agent):
        raise RuntimeError("gpt-6-sol failed to start on sol-cyber-high-fast")

    c = env.serve(load_adapter=broken)
    assert env.call("challenge_add", id="boom", category="misc")["ok"]
    wait_for(lambda: env.ended("boom"), 30, "the attempt to end")
    assert env.call("queue", action="pause")["ok"]  # no retry overwrites the note below
    wait_for(lambda: c.busy is None, 30, "a turn the queue started before the pause to end")
    ended = [e for e in env.events("attempt_ended") if e["challenge"] == "boom"][0]
    # Plan 013 A6: the event names the error category only; the raw text stays in the attempt's own folder
    assert ended["text"] == "attempt on boom (sol-high-fast) ended: error (runner_error)"
    assert ended["data"]["error_category"] == "runner_error" and env.ended("boom")[0]["error_category"] == "runner_error"
    raw = (env.event_dir / "attempts" / ended["attempt_id"] / "runner_error.txt").read_text()
    assert raw == "RuntimeError: gpt-6-sol failed to start on sol-cyber-high-fast\n"
    c.live["boom"]["last_note"] = "gpt-6-sol on sol-cyber-high-fast said gpt-6-sol"
    shown = row(c, "boom")
    assert shown["id"] == "boom" and shown["last_note"] == "sol on sol-high-fast said sol"
    blob = (env.event_dir / "events.jsonl").read_text()
    assert "sol-cyber-high-fast" not in blob.replace('"lane": "sol-cyber-high-fast"', "")


def test_a_registered_secret_is_masked_before_any_name_in_it_is_replaced(env):  # S5
    """A flag whose text holds a model id is masked whole: in a runner error stored in an event, in a note in
    state.json and in a reply; replacing the model id first would leave the flag unmasked."""
    secret = "HTB{private-example/gpt-6-sol/end}"
    env.write_settings(lanes={**LANES, "sol-cyber-high-fast": ("codex", "gpt-6-sol", "sol-high-fast")},
                       chains={**CHAINS, "misc": ["sol-cyber-high-fast"]})

    def broken(_agent):
        raise RuntimeError(f"gpt-6-sol printed {secret} on sol-cyber-high-fast")

    c = env.serve(load_adapter=broken)
    c.redactor.add(secret)
    c._event("controller_error", text=f"queue: RuntimeError: gpt-6-sol printed {secret}")  # raw text, unredacted
    assert env.events("controller_error")[-1]["text"] == "queue: RuntimeError: sol printed [redacted]"
    assert env.call("challenge_add", id="leak", category="misc")["ok"]
    wait_for(lambda: env.ended("leak"), 30, "the attempt to end")
    ended = [e for e in env.events("attempt_ended") if e["challenge"] == "leak"][0]
    assert ended["text"].endswith("ended: error (runner_error)")  # Plan 013 A6: no raw text in the event
    raw = (env.event_dir / "attempts" / ended["attempt_id"] / "runner_error.txt").read_text()
    assert "[redacted]" in raw and "private-example" not in raw  # the raw text, masked, in the attempt's folder
    assert env.call("queue", action="pause")["ok"]  # no retry overwrites the note below
    wait_for(lambda: c.busy is None, 15, "the controller to settle")
    c.live["leak"]["last_note"] = f"gpt-6-sol saw {secret}"
    assert row(c, "leak")["last_note"] == "sol saw [redacted]"
    status = env.call("status", by="mcp")
    assert [r["last_note"] for r in status["data"]["challenges"] if r["id"] == "leak"] == ["sol saw [redacted]"]
    refused = env.call("start", by="mcp", challenge="leak", lane=secret)
    assert not refused["ok"] and "[redacted]" in refused["message"] and "private-example" not in refused["message"]
    for name in ("events.jsonl", "state.json", "commands.jsonl"):
        assert "private-example" not in (env.event_dir / name).read_text(), name


def test_events_of_no_challenge_keep_challenge_strings_and_arguments_byte_identical(env):  # S6
    """A command or operation event has no challenge field, yet its text quotes challenges: their ids, names and
    targets and the command's argument strings are never rewritten; a real lane id in the same text still is."""
    env.write_settings(lanes={**LANES, "mythos-medium": ("claude", "idle", "cc1-medium"),
                              "sol-cyber-high-fast": ("codex", "gpt-6-sol", "sol-high-fast"),
                              "sol-cyber-xhigh-fast": ("codex", "gpt-6-sol", "sol-xhigh-fast")},
                       queue={"auto_import": False})
    env.add_htb(601, "sol-cyber-high-fast", "web", files=False)
    env.add_htb(602, "gpt-6-sol", "web", files=False)
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    added = env.call("challenge_add", id="mythos-medium", category="misc", name="trainer for gpt-6-sol")
    assert added["ok"] and added["message"].startswith("added mythos-medium (")
    command = [e for e in env.events("command") if e["data"].get("op") == "challenge_add"][0]
    assert "ok: added mythos-medium (misc" in command["text"]
    assert env.call("challenge_import", download=False)["ok"]
    operation = wait_for(lambda: env.events("operation"), 30, "the import's operation event")[0]
    assert operation["text"].endswith("ok: 2 imported (sol-cyber-high-fast, gpt-6-sol), 0 refreshed, 0 downloaded")
    c._event("operation", text="mythos-medium (trainer for gpt-6-sol) and sol-cyber-high-fast ran on "
                               "sol-cyber-xhigh-fast")
    assert env.events("operation")[-1]["text"] == ("mythos-medium (trainer for gpt-6-sol) and sol-cyber-high-fast "
                                                   "ran on sol-xhigh-fast")


# ---------------------------------------------------------------- continue: a worker that ends early without a flag

CONT_LANES = {**LANES, "w1f": ("codex", "wrong-1-finish"), "w3f": ("codex", "wrong-3-finish")}
CONT_CHAINS = {**CHAINS, "w1f": ["w1f"], "w3f": ["w3f"]}
CONTINUE_NOTE = ("Why this attempt: the previous session stopped without a correct flag; continue from NOTES.md; do "
                 "not stop until sapper-submit prints correct.")


def first_turn(env, cid):
    return [(a["lane"], a["reason"]) for a in env.ledger("attempt_started", cid) if a["turn_n"] == 0]


def end_of_first_turn(env, cid, timeout=40):
    return wait_for(lambda: next((t for t in env.ledger("turn_ended", cid) if t["turn_n"] == 0), None), timeout,
                    f"the first turn of {cid} to end")


def test_an_early_exit_gets_fresh_sessions_on_the_same_lane_then_the_next_lane(env):
    env.write_settings(queue={"max_continues": 2, "continue_min_left_s": 0})
    c = env.serve()
    assert env.call("challenge_add", id="ee1", category="next")["ok"]  # finish-c (claude), then finish (codex)
    end = end_of_first_turn(env, "ee1")
    assert env.call("queue", action="pause")["ok"]
    assert first_turn(env, "ee1") == [("finish-c", "queue"), ("finish-c", "continue"), ("finish-c", "continue"),
                                      ("finish", "failover"), ("finish", "continue"), ("finish", "continue")]
    assert end["reason"] == "finished"  # no lane left after the continues: ends as before, never chain_exhausted
    used = [(x["lane"], x["turn_n"]) for x in env.ledger("continue_used", "ee1") if x["turn_n"] == 0]
    assert used == [("finish-c", 0), ("finish-c", 0), ("finish", 0), ("finish", 0)]
    continues = [e for e in env.events("continue") if e["challenge"] == "ee1"][:4]
    assert [e["data"] for e in continues] == [
        {"from_lane": lane, "to_lane": lane, "from_display": lane, "to_display": lane, "reason": "finished_unsolved",
         "continues": n}
        for lane, n in (("finish-c", 1), ("finish-c", 2), ("finish", 1), ("finish", 2))]
    assert all(e["text"] and "\n" not in e["text"] for e in continues)
    failover = [e for e in env.events("failover") if e["challenge"] == "ee1"][0]
    assert failover["data"]["reason"] == "finished_unsolved" and failover["data"]["to_lane"] == "finish"
    started = [e for e in env.events("attempt_started") if e["challenge"] == "ee1"][:6]
    assert [e["data"]["reason"] for e in started] == ["queue", "continue", "continue", "failover", "continue",
                                                      "continue"]
    ended = [x for x in env.ended("ee1")][:6]
    assert ended[0]["decision"] == {"action": "next", "lane": "finish-c", "attempt_reason": "continue",
                                    "why": ctl.CONTINUE_WHY, "attempt_id": None}
    assert ended[2]["decision"]["action"] == "next" and ended[2]["decision"]["attempt_reason"] == "failover"
    assert ended[5]["decision"] == {"action": "end", "reason": "finished", "needs_owner": False}
    # the continued session is told why, which attempt it is, and to read NOTES.md first
    second = env.record(env.ledger("attempt_started", "ee1")[1]["attempt_id"])
    assert second["prompt"].startswith(CONTINUE_NOTE + "\nThis is attempt 2 on this challenge; read NOTES.md first.")
    first = env.record(env.ledger("attempt_started", "ee1")[0]["attempt_id"])
    assert "previous session stopped" not in first["prompt"]
    wait_for(lambda: c.busy is None, 15, "the controller to settle")


@pytest.mark.parametrize("queue, expected", [
    ({}, [("finish-c", "queue")]),                                                  # keys absent: off, as before
    ({"max_continues": 0, "continue_min_left_s": 0}, [("finish-c", "queue")]),      # 0: off
    ({"max_continues": 2, "continue_min_left_s": 300}, [("finish-c", "queue")]),    # a 30 s box: too little left
    ({"max_continues": 2, "continue_min_left_s": 0, "auto_failover": False},        # continues, never another lane
     [("finish-c", "queue"), ("finish-c", "continue"), ("finish-c", "continue")]),
])
def test_when_an_early_exit_ends_the_turn(env, queue, expected):
    top = {"auto_failover": queue.pop("auto_failover")} if "auto_failover" in queue else {}
    env.write_settings(queue=queue, **top)
    env.serve()
    assert env.call("challenge_add", id="ee2", category="next")["ok"]
    end = end_of_first_turn(env, "ee2")
    assert env.call("queue", action="pause")["ok"]
    assert first_turn(env, "ee2") == expected
    assert end["reason"] == "finished"
    assert len([x for x in env.ledger("continue_used", "ee2") if x["turn_n"] == 0]) == len(expected) - 1
    assert not [e for e in env.events("failover") if e["challenge"] == "ee2"]


def test_an_early_exit_then_a_later_lane_solves_in_the_same_turn(env):
    env.write_settings(queue={"max_continues": 1, "continue_min_left_s": 0})
    env.add_htb(403, "ee3", "fin")  # finish, then solve
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("ee3"), 40, "the solve")
    assert end_of_first_turn(env, "ee3")["reason"] == "solved"
    assert first_turn(env, "ee3") == [("finish", "queue"), ("finish", "continue"), ("solve", "failover")]
    assert len(env.ledger("turn_started", "ee3")) == 1


def slow_submit(env):
    """A fake client whose submit waits for ``release`` (``entered`` is set once a flag is inside the call)."""
    client = FakeClient(env.fake_path, token=Secret(CANARY))
    entered, release = threading.Event(), threading.Event()
    real = client.submit

    def submit(htb_id, value):
        entered.set()
        assert release.wait(20)
        return real(htb_id, value)

    client.submit = submit
    return client, entered, release


def test_an_early_exit_after_a_flag_waits_for_its_verdict_before_the_continue(env):
    env.write_settings(lanes=CONT_LANES, chains=CONT_CHAINS, queue={"max_continues": 1, "continue_min_left_s": 0},
                       wait_s=0)  # sapper-submit prints pending at once and the worker ends with the flag in flight
    htb_mapping.use(env.fake_path)  # wrong flags judged incorrect: the test-only mapping (Plan 013 A4)
    client, entered, release = slow_submit(env)
    env.add_htb(404, "ee4", "w1f")
    c = env.serve(client=client)
    try:
        assert entered.wait(20)
        first = env.ledger("attempt_started", "ee4")[0]["attempt_id"]
        wait_for(lambda: (env.event_dir / "attempts" / first / "attempt.json").is_file(), 15, "the worker to end")
        assert env.record(first)["result"]["end_reason"] == "finished"
        time.sleep(0.6)
        assert [f["status"] for f in c.gate.flags("ee4")] == ["sending"]
        assert len(env.ledger("attempt_started", "ee4")) == 1 and not env.ended("ee4")  # no decision, no continue
    finally:
        release.set()
    end = end_of_first_turn(env, "ee4")
    assert env.call("queue", action="pause")["ok"]
    assert [f["status"] for f in c.gate.flags("ee4")][0] == "incorrect"
    assert env.ended("ee4")[0]["decision"]["attempt_reason"] == "continue"
    assert first_turn(env, "ee4") == [("w1f", "queue"), ("w1f", "continue")]
    second = env.record(env.ledger("attempt_started", "ee4")[1]["attempt_id"])
    note = second["prompt"].split("\n\n")[0]
    assert note.startswith(CONTINUE_NOTE) and "do not submit them again" in note and "wrong_guess_0" in note
    assert end["reason"] == "finished"  # the second early exit: no continue left, no other lane


def in_the_verdict_wait(env, c, cid, entered) -> str:
    """The first attempt of ``cid`` has ended (finished) with its flag inside the slow submit: no decision yet."""
    assert entered.wait(20)
    first = env.ledger("attempt_started", cid)[0]["attempt_id"]
    wait_for(lambda: (env.event_dir / "attempts" / first / "attempt.json").is_file(), 15, "the worker to end")
    wait_for(lambda: c.active is None, 15, "the attempt to leave the worker")
    assert [f["status"] for f in c.gate.flags(cid)] == ["sending"] and not env.ended(cid)
    return first


@pytest.mark.parametrize("op", ["stop", "hint", "switch", "extend"])
def test_the_owner_can_stop_hint_switch_or_extend_while_the_verdicts_are_awaited(env, op):  # Sol S1
    env.write_settings(lanes=CONT_LANES, chains=CONT_CHAINS, queue={"max_continues": 1, "continue_min_left_s": 0},
                       wait_s=0)
    client, entered, release = slow_submit(env)
    env.add_htb(407, "ee7", "w1f")
    c = env.serve(client=client)
    try:
        first = in_the_verdict_wait(env, c, "ee7", entered)
        stale = env.call("stop", challenge="ee7", attempt_id="20260101T000000Z-ee7-codex-0000")
        assert not stale["ok"] and first in stale["message"]  # a stale id is still refused
        args = {"stop": {}, "hint": {"note": "look at the cookie"}, "switch": {"lane": "solve"},
                "extend": {"minutes": 1}}[op]
        reply = env.call(op, challenge="ee7", attempt_id=first, **args)
        assert reply["ok"], reply
        if op != "extend":  # the wait ends at once: decided with the flag still in flight
            decision = wait_for(lambda: env.ended("ee7"), 10, "the decision")[0]["decision"]
            assert [f["status"] for f in c.gate.flags("ee7")] == ["sending"]
    finally:
        release.set()
    end = end_of_first_turn(env, "ee7")
    assert env.call("queue", action="pause")["ok"]
    started = first_turn(env, "ee7")
    if op == "stop":
        assert decision == {"action": "end", "reason": "owner_stopped", "needs_owner": False}
        assert end["reason"] == "owner_stopped" and started == [("w1f", "queue")]
    elif op == "hint":
        assert decision["attempt_reason"] == "hint" and decision["attempt_id"] == reply["data"]["attempt_id"]
        assert started[:2] == [("w1f", "queue"), ("w1f", "hint")]
        assert "Operator's note: look at the cookie" in env.record(reply["data"]["attempt_id"])["prompt"]
    elif op == "switch":
        assert decision["attempt_reason"] == "switch" and decision["lane"] == "solve"
        assert started == [("w1f", "queue"), ("solve", "switch")] and end["reason"] == "solved"
    else:  # the box grows during the wait; the continue gets it
        ext = env.ledger("box_extended", "ee7")
        assert len(ext) == 1 and ext[0]["attempt_id"] == first and ext[0]["added_s"] == 60
        assert started == [("w1f", "queue"), ("w1f", "continue")]
        assert env.ledger("attempt_started", "ee7")[1]["deadline_at"] == pytest.approx(ext[0]["deadline_at"])
    if op in ("stop", "switch"):
        assert not env.ledger("continue_used", "ee7")  # the owner's request replaces the continue


@pytest.mark.parametrize("ending", ["shutdown", "ends_at"])
def test_a_shutdown_or_the_events_end_during_the_verdict_wait_reaches_the_decision(env, ending):  # Sol S2
    env.write_settings(lanes=CONT_LANES, chains=CONT_CHAINS, queue={"max_continues": 1, "continue_min_left_s": 0},
                       wait_s=0)
    client, entered, release = slow_submit(env)
    env.add_htb(408, "ee8", "w1f")
    c = env.serve(client=client)
    stopper = threading.Thread(target=c.shutdown)
    try:
        in_the_verdict_wait(env, c, "ee8", entered)
        if ending == "shutdown":
            stopper.start()
        else:
            assert env.call("settings", changes={"ends_at": time.time() - 1})["ok"]
        ended = wait_for(lambda: env.ended("ee8"), 10, "the decision")[0]
    finally:
        release.set()
        if stopper.is_alive():
            stopper.join(60)
    assert len(env.ledger("attempt_started", "ee8")) == 1 and not env.ledger("continue_used", "ee8")
    if ending == "shutdown":
        assert ended["stop"] == "shutdown" and ended["decision"] == {"action": "interrupted"}
        assert not env.ledger("turn_ended", "ee8")  # the turn stays open: the next start resumes it
    else:
        assert ended["stop"] == "event_ended"
        assert ended["decision"] == {"action": "end", "reason": "event_ended", "needs_owner": False}
        assert end_of_first_turn(env, "ee8")["reason"] == "event_ended"


@pytest.mark.parametrize("grow", ["extend", "difficulty"])
def test_a_box_grown_at_the_end_of_the_verdict_wait_starts_no_continue_before_the_verdict(env, grow):  # Sol S3
    env.write_settings(lanes=CONT_LANES, chains=CONT_CHAINS, wait_s=0,
                       queue={"max_continues": 1, "continue_min_left_s": 20, "box_s": {"hard": 600}})
    client, entered, release = slow_submit(env)
    env.add_htb(409, "ee9", "w1f")
    c = env.serve(client=client)
    replies = []
    try:
        first = in_the_verdict_wait(env, c, "ee9", entered)
        turn = c.current
        real_allowed, real_choose = c._continue_allowed, c._choose

        def allowed(t):  # the wait's exit check sees too little box: an `extend` lands right then (1 s to land)
            result = real_allowed(t)
            if not result and grow == "extend" and not replies:
                lander = threading.Thread(target=lambda: replies.append(
                    env.call("extend", challenge="ee9", attempt_id=first, minutes=1)))
                lander.start()
                lander.join(1)
            return result

        def choose(t, lane, facts):  # between the wait and the decision, an owner `difficulty` grows the box
            if grow == "difficulty" and not replies:
                replies.append(env.call("difficulty", challenge="ee9", difficulty="hard"))
            return real_choose(t, lane, facts)

        c._continue_allowed, c._choose = allowed, choose
        shift = turn.deadline - time.time() - 19.5  # the box runs down to just under continue_min_left_s
        c.clock = lambda: time.time() + shift
        ended = wait_for(lambda: env.ended("ee9"), 15, "the decision")[0]
        assert [f["status"] for f in c.gate.flags("ee9")] == ["sending"]  # decided with the verdict still to come
        assert ended["decision"] == {"action": "end", "reason": "finished", "needs_owner": False}
        assert first_turn(env, "ee9") == [("w1f", "queue")] and not env.ledger("continue_used", "ee9")
    finally:
        release.set()
    wait_for(lambda: replies, 10, "the owner's request")
    if grow == "extend":  # it waited behind the wait's exit; the attempt was no longer awaited
        assert not replies[0]["ok"] and not env.ledger("box_extended", "ee9")
    else:
        assert replies[0]["ok"] and env.ledger("box_changed", "ee9")[0]["box_s"] == 600
    assert end_of_first_turn(env, "ee9")["reason"] == "finished"
    assert first_turn(env, "ee9") == [("w1f", "queue")]


def test_on_hold_gets_no_continue(env):
    htb_mapping.use(env.fake_path)  # wrong flags judged incorrect: the test-only mapping (Plan 013 A4)
    env.write_settings(lanes=CONT_LANES, chains=CONT_CHAINS, queue={"max_continues": 2, "continue_min_left_s": 0})
    env.add_htb(405, "ee5", "w3f")  # three wrong flags, then it ends
    c = env.serve()
    assert end_of_first_turn(env, "ee5")["reason"] == "on_hold"
    assert first_turn(env, "ee5") == [("w3f", "queue")] and not env.ledger("continue_used", "ee5")
    assert c.gate.wrong_count("ee5") == 3


def test_a_flag_held_for_the_owner_does_not_block_a_continue(env):
    env.write_settings(lanes=CONT_LANES, chains=CONT_CHAINS, queue={"max_continues": 2, "continue_min_left_s": 0},
                       submit_mode="manual")  # every candidate is held for the owner
    env.add_htb(406, "ee6", "w1f")
    c = env.serve()
    end_of_first_turn(env, "ee6")
    assert env.call("queue", action="pause")["ok"]
    assert first_turn(env, "ee6") == [("w1f", "queue"), ("w1f", "continue"), ("w1f", "continue")]
    held = c.gate.flags("ee6")[0]
    assert held["status"] == "held" and held["reason"] == "manual_mode"
    assert held["attempt_id"] == env.ledger("attempt_started", "ee6")[0]["attempt_id"]


def test_continue_precedence_owner_stop_hold_and_a_runtime_settings_change(env):
    env.write_settings(queue={"max_continues": 1, "continue_min_left_s": 10})
    c = env.controller(client=DisabledClient("none", "off"))
    for cid in ("p1", "p2", "p3"):
        c.store.add_challenge(cid, category="next")

    def turn(cid="p1", box=60):
        t = Turn(cid, 0, time.time(), box, ["finish-c", "finish"])
        t.tried["finish-c"] = 1
        return t

    t = turn()
    assert c._decide(t, "finish-c", make_record("finished"), None) == ("next", "finish-c", "continue",
                                                                       ctl.CONTINUE_WHY, None)
    assert t.continues == {"finish-c": 1} and env.ledger("continue_used")[-1]["lane"] == "finish-c"
    t.tried["finish-c"] = 2
    assert c._decide(t, "finish-c", make_record("finished"), None)[:3] == ("next", "finish", "failover")
    t.tried["finish"] = 1
    assert c._decide(t, "finish", make_record("finished"), None)[:3] == ("next", "finish", "continue")
    t.tried["finish"] = 2
    assert c._decide(t, "finish", make_record("finished"), None) == ("end", "finished", False)  # no lane left
    assert len(env.ledger("continue_used")) == 2
    # the existing rules come first: a continue never follows these
    assert c._decide(turn(), "finish-c", make_record("stopped"), "owner_stopped") == ("end", "owner_stopped", False)
    assert c._decide(turn(), "finish-c", make_record("finished"), "time_box") == ("end", "timeout", False)
    assert c._decide(turn(), "finish-c", make_record("timeout"), None) == ("end", "timeout", False)
    assert c._decide(turn(), "finish-c", make_record("error"), None) == ("end", "error", True)
    assert c._decide(turn(), "finish-c", make_record(runner_error="boom"), None) == ("end", "error", True)
    assert c._decide(turn(), "finish-c", make_record("finished", "vendor"), None)[:3] == ("next", "finish-c", "retry")
    assert c._decide(turn(), "finish-c", make_record("rate_limited"), None)[:3] == ("next", "finish", "failover")
    c.cooldowns.clear()
    assert c._decide(turn(box=5), "finish-c", make_record("finished"), None) == ("end", "finished", False)  # < 10 s
    c.owner_stopped.add("p2")  # a stop that landed after the worker ended
    assert c._decide(turn("p2"), "finish-c", make_record("finished"), None) == ("end", "owner_stopped", False)
    for n in range(3):
        c.store.append_flag({"flag_id": f"F{n + 1}", "challenge": "p3", "status": "incorrect", "value": f"HTB{{w{n}}}",
                             "attempt_id": "a", "request_id": f"r{n}", "decided_at": 1.0})
        c.gate.fold.apply(c.store.read_flags()[-1])
    assert c._decide(turn("p3"), "finish-c", make_record("finished"), None) == ("end", "on_hold", False)
    used = len(env.ledger("continue_used"))
    assert used == 2
    # a runtime settings change takes effect at the next decision
    assert c._op_settings({"changes": {"queue.max_continues": 0}}, "cli")[0]
    assert c._decide(turn(), "finish-c", make_record("finished"), None) == ("end", "finished", False)
    assert c._op_settings({"changes": {"queue.max_continues": 3, "queue.continue_min_left_s": 0}}, "cli")[0]
    assert c._decide(turn(box=5), "finish-c", make_record("finished"), None)[2] == "continue"
    assert len(env.ledger("continue_used")) == used + 1
    c.shutdown()


def test_a_crash_after_continue_used_resumes_that_continue_without_an_extra_one(env, monkeypatch):
    env.write_settings(queue={"max_continues": 1, "continue_min_left_s": 0})
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("cc1", category="toyc")  # finish only
    real = c._apply

    def crash(*args, **kwargs):
        real(*args, **kwargs)
        raise Crash()  # after continue_used, before the continue launches

    monkeypatch.setattr(c, "_apply", crash)
    with pytest.raises(Crash):
        c._run_turn(challenge="cc1", reason="queue")
    assert env.ended("cc1")[0]["decision"]["attempt_reason"] == "continue"
    assert len(env.ledger("continue_used", "cc1")) == 1
    c.shutdown()
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume.plan == ("finish", "continue", ctl.CONTINUE_WHY, None)
    assert c._resume.continues == {"finish": 1} and len(env.ledger("continue_used", "cc1")) == 1
    assert not env.ledger("retry_used", "cc1")
    c._run_turn(challenge="cc1", reason="resume", resume=c._resume)
    assert first_turn(env, "cc1") == [("finish", "queue"), ("finish", "continue")]
    assert env.ledger("turn_ended", "cc1")[0]["reason"] == "finished"  # its one continue is spent
    assert len(env.ledger("continue_used", "cc1")) == 1
    c.shutdown()


def test_a_crash_before_continue_used_writes_it_once_at_the_resume(env, monkeypatch):
    env.write_settings(queue={"max_continues": 1, "continue_min_left_s": 0})
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("cc2", category="toyc")

    def crash(*args, **kwargs):
        raise Crash()  # right after attempt_ended (decision: continue)

    monkeypatch.setattr(c, "_apply", crash)
    with pytest.raises(Crash):
        c._run_turn(challenge="cc2", reason="queue")
    assert not env.ledger("continue_used", "cc2")
    c.shutdown()
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume.plan[:2] == ("finish", "continue") and c._resume.continues == {"finish": 1}
    assert len(env.ledger("continue_used", "cc2")) == 1
    c.shutdown()
    c = env.controller(client=DisabledClient("none", "off"))  # a second crash before the launch: nothing more
    c._recover()
    assert c._resume.plan[:2] == ("finish", "continue") and c._resume.continues == {"finish": 1}
    assert len(env.ledger("continue_used", "cc2")) == 1
    c.shutdown()


def test_a_crash_mid_continue_resumes_on_the_same_lane_without_an_extra_continue(env):
    env.write_settings(queue={"max_continues": 1, "continue_min_left_s": 0})
    cont = {"action": "next", "lane": "idle-a", "attempt_reason": "continue", "why": ctl.CONTINUE_WHY,
            "attempt_id": None}
    lines = [("attempt_ended", {"attempt_id": "aid-cm1-0001", "challenge": "cm1", "lane": "idle-a", "agent": "claude",
                                "end_reason": "finished", "refused": None, "decision": cont}),
             ("continue_used", {"challenge": "cm1", "lane": "idle-a", "turn_n": 0}),
             ("attempt_started", {"attempt_id": "aid-cm1-0002", "challenge": "cm1", "lane": "idle-a",
                                  "agent": "claude", "instance_n": 1, "reason": "continue", "turn_n": 0})]
    open_turn_store(env, "cm1", "aid-cm1-0001", lines=lines)
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    turn = c._resume
    assert turn.plan[:2] == ("idle-a", "resume")  # the lane's one extra run (its retry), not another continue
    assert turn.continues == {"idle-a": 1} and turn.retried == {"idle-a"}
    assert len(env.ledger("continue_used", "cm1")) == 1 and len(env.ledger("retry_used", "cm1")) == 1
    # if that resumed session ends early too, its continues are spent: the next lane
    assert c._choose(turn, "idle-a", c._facts("cm1", make_record("finished"), None))[0][:3] == (
        "next", "idle-b", "failover")
    c.shutdown()
    retried = [("retry_used", {"challenge": "cm2", "lane": "idle-a", "turn_n": 0})]
    open_turn_store(env, "cm2", "aid-cm2-0001", lines=[(k, {**f, "challenge": "cm2",
                                                             **({"attempt_id": f["attempt_id"].replace("cm1", "cm2")}
                                                                if "attempt_id" in f else {})})
                                                       for k, f in lines] + retried)
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert c._resume.challenge == "cm2" and c._resume.plan[:2] == ("idle-b", "resume")  # idle-a has no run left
    assert len(env.ledger("continue_used", "cm2")) == 1
    c.shutdown()


# ---------------------------------------------------------------- HTB's real reply shapes (PR K)


def real_shape_fake(env, **extra):
    """The fake in HTB's real shapes, the way the live event looked: category ids only (the fallback table decides
    unless team solves name them), a web challenge (id 2) with a container and no file."""
    data = json.loads(env.fake_path.read_text())
    data.update({"team_categories": "solved", **extra})
    env.fake_path.write_text(json.dumps(data))


def add_real(env, htb_id, name, category_id, *, container=True, filename="", solves=3, points=825,
             difficulty="easy", **more):
    data = json.loads(env.fake_path.read_text())
    data["challenges"].append({"htb_id": htb_id, "name": name, "category": f"cat{category_id}",
                               "category_id": category_id, "description": f"{name} (drill)", "points": points,
                               "solves": solves, "has_container": container, "filename": filename, "flag": FLAG,
                               "difficulty": difficulty, **more})
    env.fake_path.write_text(json.dumps(data))


def test_import_in_the_real_shapes(env):
    env.write_settings(queue={"enabled": False})
    real_shape_fake(env, solved=[702])
    add_real(env, 701, "Sample Challenge", 2)
    add_real(env, 702, "Done Before", 4, container=False)
    add_real(env, 703, "Odd One", 99)
    c = env.controller()
    c._import("all", download=False)
    dns = c.store.challenge("sample-challenge")
    assert (dns["category"], dns["category_source"], dns["category_id"]) == ("web", "fallback", 2)
    assert dns["has_container"] is True and not c.imported["sample-challenge"]["has_files"]
    assert dns["htb_difficulty"] == "easy" and not dns.get("htb_unknown")
    # team solves named the solved one's category (it is not in the fallback table's verified ids, but HTB said)
    done = c.store.challenge("done-before")
    assert (done["category"], done["category_source"]) == ("cat4", "htb") and not done["has_container"]
    odd = c.store.challenge("odd-one")
    assert (odd["category"], odd["category_source"]) == ("misc", "unknown")
    warned = env.events("category_unknown")
    assert len(warned) == 1 and "99" in warned[0]["text"]
    c._import("all", download=False)
    assert len(env.events("category_unknown")) == 1  # once per id
    assert json.loads((env.event_dir / ctl.CATEGORIES_FILE).read_text())["ids"] == {"4": "cat4"}


def test_category_resolution_order_and_the_owner_op(env):
    env.write_settings(queue={"enabled": False})
    real_shape_fake(env)
    add_real(env, 711, "Cat Web", 2)
    c = env.serve()
    c._import("all", download=False)
    assert c.store.challenge("cat-web")["category"] == "web"
    # a name HTB gives for the category id beats the fallback table (all solves, matched by the challenge's name)
    c.learn_from_all_solves([{"challenge_name": "Cat Web", "challenge_category": "Cryptography"}])
    assert (c.store.challenge("cat-web")["category"], c.store.challenge("cat-web")["category_source"]) == ("crypto", "htb")
    assert env.events("category_changed")[-1]["text"] == "cat-web: category web → crypto (htb)"
    c.learn_from_all_solves([{"challenge_name": "Nobody", "challenge_category": "Pwn"}])  # no match: nothing learned
    assert c.store.challenge("cat-web")["category"] == "crypto"
    # the owner's category comes first, survives a restart, and auto gives it back
    reply = env.call("category", challenge="cat-web", category="idle")  # a chain name from the settings
    assert reply["ok"] and "applies from its next turn" in reply["message"]
    assert (c.store.challenge("cat-web")["category"], c.store.challenge("cat-web")["category_source"]) == ("idle", "owner")
    assert not env.call("category", challenge="cat-web", category="nonsense")["ok"]
    c.learn_from_all_solves([{"challenge_name": "Cat Web", "challenge_category": "Forensics"}])
    assert c.store.challenge("cat-web")["category"] == "idle"
    c.shutdown()
    c = env.serve()
    assert c.category_owner == {"cat-web": "idle"}
    assert env.call("category", challenge="cat-web", category="auto")["ok"]
    assert c.store.challenge("cat-web")["category"] == "forensics"
    assert env.ledger("category_set")[-1]["category"] is None


def test_a_turn_starts_the_container_and_waits_until_ready(env):
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 20})
    real_shape_fake(env)
    add_real(env, 721, "Ready Box", 2)
    fake.set_knob(env.fake_path, "ready_after", 3)
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("ready-box"), 60, "the solve")
    calls = [x["method"] for x in fake.calls(env.fake_path) if x["method"].startswith("container")]
    first = calls.index("container_start")
    assert calls[first - 1] == "container_status"  # asked first: nothing to adopt
    assert calls[first + 1:first + 5] == ["container_status"] * 4  # starting x3, then ready
    instance = env.ledger("instance", "ready-box")[0]
    assert ctl.host_port(instance["target"]) is not None and instance["target"].startswith("127.0.0.1:")
    started = env.ledger("turn_started", "ready-box")[0]
    assert instance["at"] <= started["at"] and started["category"] == "web"
    assert env.ledger("container", "ready-box")[1]["adopted"] is False


def test_a_running_container_is_adopted_not_started_again(env):
    real_shape_fake(env)
    add_real(env, 731, "Adopt", 2, files=None)
    running = f"127.0.0.1:{env.listener.port}"  # an adopted target is checked like a started one: it must answer
    fake.write_state(env.fake_path, {**json.loads(env.fake_path.read_text()),
                                     "containers": {"731": {"state": "running", "target": running}}})
    c = env.controller()
    c.store.add_challenge("adopt", category="web", htb_id=731, has_container=True, source="htb")
    assert c._start_container("adopt", "queue")
    assert fake.calls(env.fake_path, "container_start") == []
    assert c.targets["adopt"] == running and env.ledger("container", "adopt")[-1]["adopted"]
    assert env.events("container")[-1]["data"]["action"] == "adopted"


def test_never_ready_is_stopped_and_retried_after_the_backoff(env):
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 1})
    real_shape_fake(env)
    add_real(env, 741, "Never", 2)
    fake.set_knob(env.fake_path, "ready_after", 10 ** 6)
    c = env.controller()
    c._import("all", download=False)
    item = c.store.challenge("never")
    assert c._prepare("never", item) is False
    assert len(fake.calls(env.fake_path, "container_stop")) == 1 and not c.container_running["never"]
    assert "never became ready" in env.events("htb_error")[-1]["text"]
    assert c._skip("never", item, time.time())[0] == "no_target"  # the preparation backoff: not a used turn
    assert not env.ledger("turn_started")
    c._backoff.clear()
    fake.set_knob(env.fake_path, "ready_after", 0)
    assert c._prepare("never", item) and c.targets["never"]


def test_shutdown_and_an_owner_stop_end_the_wait_for_ready(env):
    env.write_settings(queue={"auto_import": False, "container_poll_s": 0.05, "container_ready_s": 60})
    real_shape_fake(env)
    add_real(env, 751, "Waits", 2)
    fake.set_knob(env.fake_path, "ready_after", 10 ** 6)
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    c.store.add_challenge("waits", category="web", htb_id=751, has_container=True, source="htb")
    # an owner stop: the wait ends within a poll and the stop follows (one stop call)
    assert env.call("container", challenge="waits", action="start", expect_instance=1)["ok"]
    # `_polling` is set already during the lookup before the start: wait until HTB has received the start itself
    wait_for(lambda: len(fake.calls(env.fake_path, "container_start")) == 1, 10, "the container start")
    assert "waits" in c._polling
    target = env.call("target", challenge="waits", target="127.0.0.1:1", expect_instance=1)
    assert not target["ok"] and "in flight" in target["message"]  # the wait holds the challenge's lock
    assert env.call("container", challenge="waits", action="stop", expect_instance=1)["ok"]
    wait_for(lambda: len(env.events("operation")) == 2, 10, "both operations")
    texts = [e["text"] for e in env.events("operation")]
    assert any("not started: the owner stopped it" in t for t in texts) and any(": stopped" in t for t in texts)
    assert len(fake.calls(env.fake_path, "container_stop")) == 1 and not c.container_running["waits"]
    # a shutdown: the wait ends within a poll and the started container is stopped again
    assert env.call("container", challenge="waits", action="start", expect_instance=1)["ok"]
    wait_for(lambda: len(fake.calls(env.fake_path, "container_start")) == 2, 10, "the second container start")
    assert "waits" in c._polling
    began = time.monotonic()
    c.shutdown()
    assert time.monotonic() - began < 20
    assert len(fake.calls(env.fake_path, "container_stop")) == 2 and not c.container_running["waits"]
    assert "stopping" in env.events("operation")[-1]["text"]



def test_a_shutdown_during_the_lookup_before_a_start_starts_and_stops_nothing(env):
    env.write_settings(queue={"auto_import": False, "container_poll_s": 0.05, "container_ready_s": 60})
    real_shape_fake(env)
    add_real(env, 752, "Looks", 2)
    client, entered, release = _status_client(env, block_after_start=False)  # "is one already running?" hangs
    c = env.serve(client=client)
    try:
        assert env.call("queue", action="pause")["ok"]
        c.store.add_challenge("looks", category="web", htb_id=752, has_container=True, source="htb")
        assert env.call("container", challenge="looks", action="start", expect_instance=1)["ok"]
        assert entered.wait(20) and "looks" in c._polling  # waiting, but nothing was started
        began = time.monotonic()
        c.shutdown()
        assert time.monotonic() - began < 20 and not client.status_returned.is_set()  # ended while the lookup hung
    finally:
        release.set()
    assert client.status_returned.wait(10)
    assert not fake.calls(env.fake_path, "container_start") and not fake.calls(env.fake_path, "container_stop")
    assert "stopping" in env.events("operation")[-1]["text"] and "not started" in env.events("operation")[-1]["text"]
    assert not c.container_running.get("looks") and not env.ledger("container", "looks")

def test_an_unknown_container_or_files_flag_keeps_the_challenge_out(env):
    env.write_settings(queue={"enabled": False})
    real_shape_fake(env)
    add_real(env, 761, "Unknown Box", 2, container=None)
    add_real(env, 762, "Unknown Files", 2, filename=None, container=False)
    c = env.controller()
    c._import("all", download=False)
    box, files = c.store.challenge("unknown-box"), c.store.challenge("unknown-files")
    assert box["htb_unknown"] == ["has_container"] and files["htb_unknown"] == ["has_files"]
    assert row(c, "unknown-box")["skip_reason"] == "no_target" and row(c, "unknown-files")["skip_reason"] == "no_files"
    warned = {(e["challenge"], e["data"]["field"]) for e in env.events("htb_unknown")}
    assert warned == {("unknown-box", "has_container"), ("unknown-files", "has_files")}
    assert "hasDocker" in next(e["text"] for e in env.events("htb_unknown") if e["challenge"] == "unknown-box")
    assert c._prepare("unknown-box", box) is False and not fake.calls(env.fake_path, "container_start")
    # HTB says later: known again, eligible
    data = json.loads(env.fake_path.read_text())
    data["challenges"][0]["has_container"] = True
    env.fake_path.write_text(json.dumps(data))
    c._import("all", download=False)
    assert not c.store.challenge("unknown-box")["htb_unknown"] and c.store.challenge("unknown-box")["has_container"]
    later = time.time() + ctl.PREP_BACKOFF_S + 1  # the failed preparation above backs off like any other (Sol PR K S1)
    assert c._skip("unknown-box", c.store.challenge("unknown-box"), later)[0] is None


def test_a_challenge_imported_with_the_old_guessed_keys_corrects_itself(env):
    """The live event's folder: imported as misc with no container (the old mapping read keys HTB does not send);
    the next details refresh sets the container flag and the category from the real keys."""
    env.write_settings(queue={"enabled": False})
    real_shape_fake(env)
    add_real(env, 20001, "Sample Challenge", 2)
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("sample-challenge", category="misc", name="Sample Challenge", htb_id=20001, source="htb",
                        has_container=False, points=825, solves=3)
    store.append_ledger("imported", challenge="sample-challenge", htb_id=20001, has_files=False)
    c = env.controller()
    assert row(c, "sample-challenge")["skip_reason"] is None  # wrongly eligible as a no-container challenge
    c._refresh_from_htb(time.time())
    item = c.store.challenge("sample-challenge")
    assert (item["category"], item["has_container"], item["category_id"]) == ("web", True, 2)
    assert env.events("category_changed")[-1]["text"] == "sample-challenge: category misc → web (fallback)"
    assert "container yes" in env.events("challenge_updated")[-1]["text"]
    assert c._chain(item) == CHAINS["web"]


def test_details_are_re_read_every_5_s_when_idle_30_s_during_a_turn_and_at_once_after_a_solve(env):
    env.write_settings(queue={"enabled": False})
    real_shape_fake(env)
    add_real(env, 701, "Sample Challenge", 2)
    c = env.controller()
    reads = lambda: len(fake.calls(env.fake_path, "details"))
    t = time.time()
    c._refresh_from_htb(t)
    n = reads()
    assert n >= 1
    c._refresh_from_htb(t + 4.9)
    assert reads() == n  # no turn running: not before 5 s
    c._refresh_from_htb(t + 5)
    assert reads() == n + 1  # ... and again after 5 s
    c.current = Turn("sample-challenge", 0, t, 2700, ["mythos-medium"])  # a turn runs: the 30 s gate holds
    c._refresh_from_htb(t + 34.9)
    assert reads() == n + 1
    c._refresh_from_htb(t + 35)
    assert reads() == n + 2
    c.gate.on_solved("sample-challenge")  # what the gate calls on a challenge's first solve
    c._refresh_from_htb(t + 36)
    assert reads() == n + 3  # at once, though only 1 s passed
    c._refresh_from_htb(t + 37)
    assert reads() == n + 3  # once only: the 30 s gate is back
    c.current = None


def test_the_preparation_backoff_runs_from_the_failure(env):  # Sol PR K S1
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 1})
    real_shape_fake(env)
    add_real(env, 771, "Slow Fail", 2)
    fake.set_knob(env.fake_path, "ready_after", 10 ** 6)
    now = [time.time()]
    client = FakeClient(env.fake_path, token=Secret(CANARY))
    real_start = client.container_start

    def start(htb_id):  # the start and its wait for ready take a long time (the readiness budget, say)
        result = real_start(htb_id)
        now[0] += 500
        return result

    client.container_start = start
    c = env.controller(client=client, clock=lambda: now[0])
    c._import("all", download=False)
    item = c.store.challenge("slow-fail")
    assert c._prepare("slow-fail", item) is False
    assert c._backoff[("target", "slow-fail")] == now[0] + ctl.PREP_BACKOFF_S  # from the failure, not the start
    assert c._skip("slow-fail", item, now[0])[0] == "no_target"  # not eligible again at once


def _status_client(env, block_after_start=True):
    """A fake client whose first container_status after a container_start (or the very first one, with
    ``block_after_start=False``) waits for ``release``.

    ``client.status_returned`` is set once that held request has returned."""
    client = FakeClient(env.fake_path, token=Secret(CANARY))
    entered, release, started = threading.Event(), threading.Event(), threading.Event()
    returned = threading.Event()
    real_start, real_status = client.container_start, client.container_status

    def start(htb_id):
        result = real_start(htb_id)
        started.set()
        return result

    def status(htb_id):
        if (started.is_set() or not block_after_start) and not entered.is_set():
            entered.set()
            release.wait(30)
            try:
                return real_status(htb_id)
            finally:
                returned.set()
        return real_status(htb_id)

    client.container_start, client.container_status = start, status
    client.status_returned = returned
    return client, entered, release


def test_an_owner_stop_during_the_last_status_request_stops_the_container(env):  # Sol PR K S2
    env.write_settings(queue={"auto_import": False, "container_poll_s": 0.05, "container_ready_s": 60})
    real_shape_fake(env)
    add_real(env, 781, "Race", 2)
    fake.set_knob(env.fake_path, "ready_after", 0)  # the status request in flight answers ready
    client, entered, release = _status_client(env)
    c = env.serve(client=client)
    try:
        assert env.call("queue", action="pause")["ok"]
        c.store.add_challenge("race", category="web", htb_id=781, has_container=True, source="htb")
        assert env.call("container", challenge="race", action="start", expect_instance=1)["ok"]
        assert entered.wait(15)
        assert env.call("container", challenge="race", action="stop", expect_instance=1)["ok"]  # accepted
    finally:
        release.set()  # the last status request now says ready
    wait_for(lambda: len(env.events("operation")) == 2, 15, "both operations")
    texts = [e["text"] for e in env.events("operation")]
    assert any("not started: the owner stopped it" in t for t in texts), texts
    assert any(": stopped" in t for t in texts), texts
    assert c.store.current_instance("race") == 1 and not env.ledger("instance", "race")  # no new instance
    assert len(fake.calls(env.fake_path, "container_stop")) == 1 and not c.container_running["race"]
    assert "781" not in json.loads(env.fake_path.read_text())["containers"]


def test_a_status_request_in_flight_never_outlasts_the_wait(env):  # Sol PR K S3
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 1})
    real_shape_fake(env)
    add_real(env, 791, "Hang", 2)
    fake.set_knob(env.fake_path, "ready_after", 0)  # it would answer ready, but only after the budget
    client, entered, release = _status_client(env)
    c = env.controller(client=client)
    c.store.add_challenge("hang", category="web", htb_id=791, has_container=True, source="htb")
    # the held request is released only after the checks below (or by the helper's 30 s safety wait): had the wait
    # waited for it, it would return ready, `_start_container` would take 30 s and say True
    try:
        began = time.monotonic()
        assert c._start_container("hang", "queue") is False  # a late `ready` is not accepted
        assert entered.is_set() and not client.status_returned.is_set()  # given up while the request was in flight
        assert time.monotonic() - began < 15  # generous: the 1 s deadline, not the 30 s request
    finally:
        release.set()
    assert client.status_returned.wait(10)  # let the abandoned request finish before the fake's file is read
    assert "not ready after 1s" in c._start_why["hang"] and c.targets.get("hang") is None
    assert len(fake.calls(env.fake_path, "container_stop")) == 1 and not c.container_running["hang"]
    c.shutdown()
    # an owner stop ends the wait while a status request hangs, without waiting for it
    env.write_settings(queue={"auto_import": False, "container_poll_s": 0.05, "container_ready_s": 60})
    client, entered, release = _status_client(env)
    c = env.serve(client=client)
    try:
        assert env.call("queue", action="pause")["ok"]
        assert env.call("container", challenge="hang", action="start", expect_instance=1)["ok"]
        assert entered.wait(20)
        began = time.monotonic()
        assert env.call("container", challenge="hang", action="stop", expect_instance=1)["ok"]
        wait_for(lambda: len([e for e in env.events("operation") if "container" in e["text"]]) == 2, 20, "both ops")
        assert not client.status_returned.is_set()  # both ended while the status request still hung
        assert time.monotonic() - began < 20  # generous: the held request lasts 30 s
    finally:
        release.set()
    assert client.status_returned.wait(10)
    assert not c.container_running["hang"] and c.store.current_instance("hang") == 1


def test_recovery_finishes_a_start_interrupted_before_its_instance(env):  # Sol PR K S4
    env.add_htb(801, "Owned", "web", container=True, files=False)
    env.add_htb(802, "Ready", "web", container=True, files=False)
    fake.write_state(env.fake_path, {**json.loads(env.fake_path.read_text()), "knobs": {"ready_after": 10 ** 6},
                                     "containers": {"801": {"state": "running", "target": "127.0.0.1:31801"}}})
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("owned", category="web", htb_id=801, has_container=True, source="htb")
    store.add_challenge("ready", category="web", htb_id=802, has_container=True, source="htb")
    # the owner's start crashed while its status said "starting": no target was handed out, so it is stopped
    store.append_ledger("container", challenge="owned", action="start", phase="begin", by="owner")
    c = env.controller()
    c._recover()
    assert env.ledger("container_stop_owed", "owned")[-1]["by"] == "recovery"
    assert [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")] == [801]
    assert not c.container_running["owned"] and c.targets.get("owned") is None and not env.ledger("instance", "owned")
    # a normal start: the start's end line comes only after its instance (a crash before it leaves it pending)
    fake.set_knob(env.fake_path, "ready_after", 0)
    assert c._start_container("ready", "owner")
    kinds = [(x["type"], x.get("phase")) for x in env.ledger(challenge="ready") if x["type"] in ("container", "instance")]
    assert kinds == [("container", "begin"), ("instance", None), ("container", "end")]
    c.shutdown()
    # the owner's start crashed after HTB said ready but before the instance: recovery commits it and keeps it
    data = json.loads(env.fake_path.read_text())
    data["containers"] = {"801": {"state": "running", "target": "127.0.0.1:31811", "polls": 5}}
    env.fake_path.write_text(json.dumps(data))
    store.append_ledger("container", challenge="owned", action="start", phase="begin", by="owner")
    c = env.controller()
    c._recover()
    assert env.ledger("instance", "owned")[-1]["target"] == "127.0.0.1:31811" and c.targets["owned"] == "127.0.0.1:31811"
    assert c.container_running["owned"] and len(fake.calls(env.fake_path, "container_stop")) == 1  # the owner's: kept
    c.shutdown()


def test_the_status_lookup_before_a_start_is_bound_by_the_budget(env):  # Sol PR K r2 S3
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 1})
    real_shape_fake(env)
    add_real(env, 821, "Look", 2)
    fake.set_knob(env.fake_path, "ready_after", 0)
    client, entered, release = _status_client(env, block_after_start=False)  # "is one already running?" hangs
    c = env.controller(client=client)
    c.store.add_challenge("look", category="web", htb_id=821, has_container=True, source="htb")
    try:
        assert c._start_container("look", "queue") is False  # could not tell within the budget: nothing started
        assert entered.is_set() and not client.status_returned.is_set()  # given up while the lookup was in flight
    finally:
        release.set()
    assert client.status_returned.wait(10)
    assert "could not tell whether a container already runs" in c._start_why["look"]
    assert not fake.calls(env.fake_path, "container_start") and not env.ledger("container", "look")
    c.shutdown()
    # an accepted owner stop ends the lookup at once (the stop then runs); still nothing is started
    env.write_settings(queue={"auto_import": False, "container_poll_s": 0.05, "container_ready_s": 60})
    client, entered, release = _status_client(env, block_after_start=False)
    c = env.serve(client=client)
    try:
        assert env.call("queue", action="pause")["ok"]
        assert env.call("container", challenge="look", action="start", expect_instance=1)["ok"]
        assert entered.wait(20)
        assert env.call("container", challenge="look", action="stop", expect_instance=1)["ok"]
        wait_for(lambda: len([e for e in env.events("operation") if "container" in e["text"]]) == 2, 20, "both ops")
        assert not client.status_returned.is_set()  # both ended while the lookup still hung
    finally:
        release.set()
    assert client.status_returned.wait(10)
    texts = [e["text"] for e in env.events("operation")]
    assert any("not started: could not tell" in t and "the owner stopped it" in t for t in texts), texts
    assert not fake.calls(env.fake_path, "container_start") and c.store.current_instance("look") == 1


def test_a_status_answer_that_comes_after_the_start_ended_is_not_used(env):  # Sol PR K r3 S3
    """The wait asks ``ended()`` only between ticks; a long tick here leaves the answer itself as the only moment
    to notice that the start has ended (the deadline, or an owner stop accepted while the lookup was in flight)."""
    env.mp.setattr(ctl, "READY_TICK_S", 60)
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 1})
    real_shape_fake(env)
    add_real(env, 841, "Late", 2)
    fake.write_state(env.fake_path, {**json.loads(env.fake_path.read_text()),
                                     "containers": {"841": {"state": "running", "target": "127.0.0.1:31841"}}})
    client = FakeClient(env.fake_path, token=Secret(CANARY))
    real_status = client.container_status

    def late_status(htb_id):  # "is one already running?" answers ready, but only after the 1 s deadline
        time.sleep(2)
        return real_status(htb_id)

    client.container_status = late_status
    c = env.controller(client=client)
    c.store.add_challenge("late", category="web", htb_id=841, has_container=True, source="htb")
    assert c._prepare("late", c.store.challenge("late")) is False  # not adopted: the preparation fails
    assert "could not tell whether a container already runs" in c._start_why["late"]
    assert c.targets.get("late") is None and c.store.current_instance("late") == 1 and not env.ledger("instance")
    assert ("target", "late") in c._backoff and not env.ledger("container", "late")
    assert not fake.calls(env.fake_path, "container_start") and not fake.calls(env.fake_path, "container_stop")
    c.shutdown()
    # an owner stop accepted while the lookup is in flight; then the lookup answers (nothing runs): no start is sent
    env.write_settings(queue={"auto_import": False, "container_poll_s": 0.05, "container_ready_s": 60})
    add_real(env, 842, "Gone", 2)
    fake.write_state(env.fake_path, {**json.loads(env.fake_path.read_text()), "containers": {}})
    client, entered, release = _status_client(env, block_after_start=False)
    c = env.serve(client=client)
    c.store.add_challenge("gone", category="web", htb_id=842, has_container=True, source="htb")
    try:
        assert env.call("queue", action="pause")["ok"]
        assert env.call("container", challenge="gone", action="start", expect_instance=1)["ok"]
        assert entered.wait(20)
        assert env.call("container", challenge="gone", action="stop", expect_instance=1)["ok"]
        assert "gone" in c._abort_ready  # accepted before the lookup answers
    finally:
        release.set()
    assert client.status_returned.wait(10)
    wait_for(lambda: len([e for e in env.events("operation") if "container" in e["text"]]) == 2, 20, "both ops")
    texts = [e["text"] for e in env.events("operation")]
    assert any("not started: could not tell" in t and "the owner stopped it" in t for t in texts), texts
    assert any(": ok: stopped" in t or ": ok: nothing to stop" in t for t in texts), texts
    assert not fake.calls(env.fake_path, "container_start")
    assert "842" not in json.loads(env.fake_path.read_text())["containers"]
    assert not c.container_running.get("gone") and c.store.current_instance("gone") == 1


def test_an_abandoned_start_stays_pending_until_its_stop_is_owed(env):  # Sol PR K r2 S4
    env.add_htb(831, "Gave Up", "web", container=True, files=False)
    env.add_htb(832, "Replayed", "web", container=True, files=False)
    env.add_htb(833, "Observed", "web", container=True, files=False)
    fake.write_state(env.fake_path, {**json.loads(env.fake_path.read_text()), "knobs": {"ready_after": 0},
                                     "containers": {
                                         "831": {"state": "running", "target": "127.0.0.1:31831", "polls": 5},
                                         "832": {"state": "running", "target": "127.0.0.1:31832", "polls": 5}}})
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    for cid, htb_id in (("gave-up", 831), ("replayed", 832), ("observed", 833)):
        store.add_challenge(cid, category="web", htb_id=htb_id, has_container=True, source="htb")
    # 1. the owner's start was abandoned (an owner stop won over `ready`) and the controller died between the two
    #    lines: its stop is owed and its end line never came. HTB now says ready; recovery must not adopt it.
    store.append_ledger("container", challenge="gave-up", action="start", phase="begin", by="owner")
    store.append_ledger("container_stop_owed", challenge="gave-up", by="owner")
    # 2. an abandoned start whose lines were both written (the cleanup stop itself never ran): not the owner's
    store.append_ledger("container", challenge="replayed", action="start", phase="begin", by="owner")
    store.append_ledger("container_stop_owed", challenge="replayed", by="owner")
    store.append_ledger("container", challenge="replayed", action="start", phase="end", ok=True, by="owner",
                        adopted=False)
    c = env.controller()
    c._recover()
    assert not env.ledger("instance", "gave-up") and c.targets.get("gave-up") is None
    assert sorted(x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")) == [831, 832]
    assert not c.container_running["gave-up"] and not c.container_running["replayed"]
    c.shutdown()
    # 3. recovery itself dies before it has written the outcome of an interrupted owner's start (no target yet):
    #    the start must still be pending for the next recovery, which stops it
    data = json.loads(env.fake_path.read_text())
    data["containers"] = {"833": {"state": "running", "target": "127.0.0.1:31833", "polls": 0}}
    data["knobs"] = {"ready_after": 10 ** 6}
    env.fake_path.write_text(json.dumps(data))
    store.append_ledger("container", challenge="observed", action="start", phase="begin", by="owner")
    c = env.controller()
    real_ledger = c._ledger

    def crash_at_the_outcome(kind, **fields):
        if kind == "container_stop_owed":
            raise KeyboardInterrupt("the controller died here")
        return real_ledger(kind, **fields)

    c._ledger = crash_at_the_outcome
    with pytest.raises(KeyboardInterrupt):
        c._recover()
    c.shutdown()
    c = env.controller()
    c._recover()
    assert env.ledger("container_stop_owed", "observed")[-1]["by"] == "recovery"
    assert 833 in [x["args"]["htb_id"] for x in fake.calls(env.fake_path, "container_stop")]
    assert not c.container_running["observed"] and not env.ledger("instance", "observed")
    kinds = [(x["type"], x.get("phase")) for x in env.ledger(challenge="observed")
             if x["type"] in ("container", "container_stop_owed", "container_observed")]
    assert kinds[:4] == [("container", "begin"), ("container_stop_owed", None), ("container_observed", None),
                         ("container", "end")]
    c.shutdown()


# ---------------------------------------------------------------- guardrails: no blind worker, strict replies, preflight


def alarms(c: Controller, real_client: bool = False) -> list[dict]:
    """The NEEDS YOU strip's alarm tiles, from the monitoring page's own view function over the controller's state.
    ``real_client``: the page raises client alarms only for the real client, so the fake's state is shown as one."""
    st = snapshot(c)
    if real_client:
        st = {**st, "controller": {**st["controller"], "htb_client": "real"}}
    return [t for t in view.build_view(view.Model(now=time.time(), state=st))["strip"] if t["kind"] == "alarm"]


def short_reach(monkeypatch):
    monkeypatch.setattr(ctl, "REACH_WAIT_S", 0.5)
    monkeypatch.setattr(ctl, "REACH_EVERY_S", 0.1)


def test_a_container_never_ready_is_stopped_alerted_and_the_next_challenge_runs(env):
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 1})
    env.add_htb(20001, "Sample Challenge", "web", solves=90, container=True, files=False)
    env.add_htb(20002, "Second Sample", "web", solves=10, files=False)
    fake.set_knob(env.fake_path, "ready_after", 10 ** 6)
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("second-sample"), 60, "the next challenge to be solved")
    assert not env.ledger("turn_started", "sample-challenge") and not env.ledger("attempt_started", "sample-challenge")
    assert fake.calls(env.fake_path, "container_stop") and not c.container_running["sample-challenge"]
    assert any("never became ready" in e["text"] for e in env.events("htb_error") if e["challenge"] == "sample-challenge")
    assert env.call("queue", action="pause")["ok"]
    c._backoff.clear()  # the backoff is over (the queue may try again), but the last start failed: still alerted
    r = row(c, "sample-challenge")
    assert (r["eligible"], r["skip_reason"]) == (False, "no_target")
    assert [t["state"] for t in alarms(c) if t["challenge"] == "sample-challenge"] == ["WON'T RUN"]


def test_a_ready_container_whose_port_refuses_is_stopped_and_the_next_challenge_runs(env, monkeypatch):
    short_reach(monkeypatch)
    env.add_htb(20001, "Sample Challenge", "web", solves=90, container=True, files=False)
    env.add_htb(20002, "Second Sample", "web", solves=10, files=False)
    data = json.loads(env.fake_path.read_text())
    env.fake_path.write_text(json.dumps({**data, "target_port": closed_port()}))  # ready, nothing listens
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("second-sample"), 60, "the next challenge to be solved")
    assert len(fake.calls(env.fake_path, "container_start")) == 1 and len(fake.calls(env.fake_path, "container_stop")) == 1
    assert not env.ledger("attempt_started", "sample-challenge") and not env.ledger("turn_started", "sample-challenge")
    error = next(e for e in env.events("htb_error") if e["challenge"] == "sample-challenge")
    assert "accepted no TCP connection within 0.5s" in error["text"]
    assert c.targets.get("sample-challenge") is None and not env.ledger("instance", "sample-challenge")
    assert row(c, "sample-challenge")["skip_reason"] == "no_target"


def test_a_target_that_answers_gets_a_worker_with_target_set(env, monkeypatch):
    env.add_htb(20001, "Sample Challenge", "web", container=True, files=False)
    seen, real_run = [], ctl.run_attempt

    def spy(**kwargs):
        seen.append((kwargs["htb"].workdir / "TARGET").read_text().strip())
        return real_run(**kwargs)

    monkeypatch.setattr(ctl, "run_attempt", spy)
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("sample-challenge"), 60, "the solve")
    assert seen == [f"127.0.0.1:{env.listener.port}"]
    assert not [e for e in env.events("htb_error") if e["challenge"] == "sample-challenge"]


@pytest.mark.parametrize("reason", ["queue", "start", "resume", "continue", "failover", "retry", "hint", "switch"])
@pytest.mark.parametrize("target", ["empty", "refused"])
def test_no_worker_without_a_reachable_target_on_any_launch_path(env, monkeypatch, reason, target):
    """``_attempt`` is where every worker start goes through (a queue or pinned turn, the owner's start, a resume after
    a restart, a continue, a failover, a refusal retry, a hint or switch restart): no target, or one that refuses
    (an owner-set target is checked the same way), launches nothing; a target that answers does."""
    short_reach(monkeypatch)
    launched = []
    monkeypatch.setattr(ctl, "run_attempt", lambda **kwargs: launched.append(kwargs) or {})
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("sample-challenge", category="web", htb_id=20001, has_container=True, source="htb")
    if target == "refused":
        c._new_instance("sample-challenge", f"127.0.0.1:{closed_port()}", "owner")
    turn = Turn("sample-challenge", 0, time.time(), 60, ["solve"])
    c.current = turn
    assert c._attempt(turn, "solve", reason, None, None) == ("end", "no_target", False)
    assert launched == [] and env.ended("sample-challenge")[-1]["stop"] == "no_target"
    assert "no worker started" in env.events("htb_error")[-1]["text"]
    assert row(c, "sample-challenge")["skip_reason"] == "no_target"
    c._new_instance("sample-challenge", f"127.0.0.1:{env.listener.port}", "owner")
    c._attempt(turn, "solve", reason, None, None)
    assert len(launched) == 1 and "sample-challenge" not in c._no_target


def test_an_owner_target_that_refuses_gets_no_turn_from_the_queue_or_start(env, monkeypatch):
    short_reach(monkeypatch)
    c = env.serve(client=DisabledClient("none", "off"))
    refused = f"127.0.0.1:{closed_port()}"
    assert env.call("challenge_add", id="sample-challenge", category="web", has_container=True, target=refused)["ok"]
    wait_for(lambda: [e for e in env.events("htb_error") if e["challenge"] == "sample-challenge"], 20, "the alert")
    wait_for(lambda: c.busy is None, 10, "the queue's refused turn to be over")
    assert env.call("start", challenge="sample-challenge")["ok"]
    wait_for(lambda: len([e for e in env.events("htb_error") if e["challenge"] == "sample-challenge"]) >= 2, 20,
             "the owner start refused at launch")
    assert not env.ledger("turn_started") and not env.ledger("attempt_started")  # no used turn
    assert env.call("target", challenge="sample-challenge", target=f"127.0.0.1:{env.listener.port}",
                    expect_instance=1)["ok"]
    assert env.call("start", challenge="sample-challenge")["ok"]
    wait_for(lambda: env.ledger("attempt_started", "sample-challenge"), 20, "the worker once the target answers")


def test_a_failed_start_up_check_holds_the_queue_until_resume_passes(env):
    env.write_settings(queue={"preflight": True})  # the start-up check is what this test is about
    env.add_htb(20001, "Sample Challenge", "web", solves=10, files=False)
    fake.set_reply(env.fake_path, "team_solves", {"challenge_categories": [
        {"id": 2, "name": "Web", "solved_challenges": [{"isOwned": True}]}]})  # a solved item without an id
    c = env.serve()
    wait_for(lambda: env.events("preflight"), 20, "the start-up check")
    check = env.events("preflight")[0]
    assert check["data"]["held"] and check["data"]["failed"] == "team_solves"
    time.sleep(1.0)
    assert not env.ledger("turn_started")  # the queue started nothing
    snap = snapshot(c)
    assert snap["queue"]["state"] == "paused" and "`sapper htb preflight --event ev`" in snap["controller"]["blocked"]
    tile = next(t for t in alarms(c) if t["key"] == "attempts_blocked")
    assert "team_solves" in tile["reason"]
    assert "BLOCKED: the start-up check of HTB's replies failed (team_solves)" in env.call("status")["message"]
    asked = len(fake.calls(env.fake_path, "team_solves"))
    resumed = env.call("queue", action="resume")  # the driver checks again at once; it still fails: still held
    assert resumed["ok"] and "running again now" in resumed["message"]
    wait_for(lambda: len(fake.calls(env.fake_path, "team_solves")) > asked, 20, "the driver's check")
    time.sleep(0.5)
    assert c._preflight_hold and not env.ledger("turn_started")
    fake.set_reply(env.fake_path, "team_solves", None)
    assert env.call("queue", action="resume")["ok"]
    wait_for(lambda: c.gate.is_solved("sample-challenge"), 60, "the queue to run once the driver's check passed")
    assert not snapshot(c)["controller"]["blocked"]


def test_the_owner_override_resumes_a_held_queue_without_the_check(env):
    env.write_settings(queue={"preflight": True})  # the start-up check is what this test is about
    env.add_htb(20001, "Sample Challenge", "web", solves=10, files=False)
    fake.set_reply(env.fake_path, "my_teams", [{"name": "example-team"}])  # a team without an id
    c = env.serve()
    wait_for(lambda: env.events("preflight"), 20, "the start-up check")
    assert c._preflight_hold and "my_teams" in c._preflight_hold
    assert env.call("settings", changes={"queue.preflight": False})["ok"]
    assert env.call("queue", action="resume")["ok"]
    wait_for(lambda: c.gate.is_solved("sample-challenge"), 60, "the queue to run after the override")


def test_a_failed_scores_check_alerts_but_does_not_hold(env, monkeypatch):
    c = env.controller()
    checks_ = [preflight.Check("details", True, "1 challenge(s)", True),
               preflight.Check("scores", False, "scores: HTB upstream error 500", True)]
    monkeypatch.setattr(ctl.preflight_mod, "run", lambda client, event_id, stop=None: checks_)
    assert c._preflight_check() is None and c._preflight_hold is None
    assert env.events("htb_error")[-1]["text"] == "preflight: scores: scores: HTB upstream error 500"
    assert env.events("preflight")[-1]["data"] == {"ok": False, "failed": "scores", "held": False}


def test_one_challenge_without_a_name_is_left_out_alerted_and_cleared(env):
    env.write_settings(queue={"enabled": False})
    env.add_htb(20001, "Sample Challenge", "web", files=False)
    env.add_htb(20002, None, "web", files=False)  # HTB sends "name": null for it
    c = env.serve()
    for _ in range(2):  # the same reply twice: one alert event, not one per reply
        assert env.call("challenge_import", download=False)["ok"]
        wait_for(lambda: env.events("operation"), 20, "the import")
    wait_for(lambda: len(env.events("operation")) >= 2, 20, "both imports")
    assert [x["id"] for x in c.store.challenges()] == ["sample-challenge"]  # the other one is imported anyway
    mismatch = wait_for(lambda: [e for e in env.events("htb_error") if e["data"].get("reply_mismatch")], 10, "alert")
    assert len(mismatch) == 1
    assert mismatch[0]["text"] == "reply mismatch: details → retrieve_ctf: challenges[1].name: expected a non-empty " \
                                  "string, got null"
    ctl_state = snapshot(c)["controller"]
    assert ctl_state["htb_client_state"] == "mapping_mismatch" and "challenges[1].name" in ctl_state["htb_client_reason"]
    assert [t["title"] for t in alarms(c, real_client=True) if t["key"] == "client_down"] == ["MAPPING MISMATCH"]
    assert "mapping_mismatch (reply mismatch: details" in env.call("status")["message"]
    with fake._locked(env.fake_path) as data:  # the controller's fake uses the file meanwhile: the fake's own writer
        data["challenges"][1]["name"] = "Second Sample"
    assert env.call("challenge_import", download=False)["ok"]
    wait_for(lambda: c.store.challenge("second-sample"), 20, "the fixed challenge to be imported")
    wait_for(lambda: snapshot(c)["controller"]["htb_client_state"] == "ok", 10, "the alert to clear")
    wait_for(lambda: [e for e in env.events("htb_client") if "fits the mapping again" in e["text"]], 10, "the event")
    assert not [t for t in alarms(c, real_client=True) if t["key"] == "client_down"]


def test_the_incident_old_guessed_keys_start_no_worker_and_alert(env):
    """The first live contact: a details reply read with the keys the mapping once guessed (has_docker, has_download,
    category). With the real keys missing, both flags are unknown, never "no": no worker, an alert."""
    data = json.loads(env.fake_path.read_text())
    data.update(event={"id": 9999, "name": "Example CTF"}, teams=[{"id": 100001, "name": "example-team"}])
    env.fake_path.write_text(json.dumps(data))
    fake.set_reply(env.fake_path, "details", {
        "id": 9999, "name": "Example CTF", "org_name": "Example Org", "status": "Ongoing",
        "ai_usage_policy": "agentic_ai", "participating_team": {"id": 100001, "name": "example-team"},
        "challenges": [{"id": 20001, "name": "Sample Challenge", "category": "Web", "has_docker": True,
                        "has_download": False, "points": 100, "solves": 0, "difficulty": "Easy",
                        "description": "placeholder"}]})
    c = env.serve(htb_event_id=9999)
    wait_for(lambda: c.store.challenge("sample-challenge"), 20, "the import")
    wait_for(lambda: snapshot(c)["queue"]["state"] == "idle", 20, "the queue to go idle")
    assert c.store.challenge("sample-challenge")["htb_unknown"] == ["has_container", "has_files"]
    assert not env.ledger("attempt_started") and not fake.calls(env.fake_path, "container_start")
    errors = {e["data"]["field"] for e in env.events("htb_error") if e["challenge"] == "sample-challenge"}
    assert errors == {"has_container", "has_files"}
    assert [t["state"] for t in alarms(c) if t["challenge"] == "sample-challenge"] == ["WON'T RUN"]


def test_a_reply_mismatch_ends_a_container_start_at_once(env):
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 30})
    env.add_htb(20001, "Sample Challenge", "web", container=True, files=False)
    c = env.controller()
    c.store.add_challenge("sample-challenge", category="web", htb_id=20001, has_container=True, source="htb")
    real_status, asked = c.client.container_status, []

    def status(htb_id):
        asked.append(htb_id)
        if len(asked) == 1:  # "is one already running?": HTB's not-running answer
            return real_status(htb_id)
        return c.client._parse_container("container_status", {"status": "ready", "hostname": "203.0.113.5"})

    c.client.container_status = status
    began = time.monotonic()
    assert c._start_container("sample-challenge", "queue") is False
    assert time.monotonic() - began < 10 and len(asked) == 2  # not polled until the 30 s budget
    assert len(fake.calls(env.fake_path, "container_stop")) == 1 and not c.container_running["sample-challenge"]
    assert c._no_target["sample-challenge"].startswith("reply mismatch: container_status → container_status: ports")
    for _ in range(3):
        c._note_reply_mismatches()
    assert len([e for e in env.events("htb_error") if e["data"].get("reply_mismatch")]) == 1



def test_a_grown_reconnect_count_is_one_event(env):
    c = env.controller()
    for count in (0, 2, 2, 2):
        c.client.reconnects = count
        c._note_reply_mismatches()
    events = env.events("htb_reconnected")
    assert len(events) == 1 and events[0]["data"]["reconnects"] == 2

def test_a_reply_mismatch_at_restart_never_clears_a_target(env):
    env.add_htb(20001, "Sample Challenge", "web", container=True, files=False)
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("sample-challenge", category="web", htb_id=20001, has_container=True, source="htb")
    target = f"127.0.0.1:{env.listener.port}"
    store.set_instance("sample-challenge", 2, target)
    store.append_ledger("container", challenge="sample-challenge", action="stop", phase="begin", by="owner")
    fake.set_reply(env.fake_path, "container_status", {"status": "ready", "hostname": "203.0.113.5"})
    c = env.controller()
    c._recover()
    assert c.targets["sample-challenge"] == target and "sample-challenge" in c.container_blocked
    assert not env.ledger("target_cleared")


def test_the_start_up_hold_lifts_by_itself_and_a_repeated_failure_is_logged_once(env, monkeypatch):
    env.write_settings(queue={"preflight": True})  # the start-up check is what this test is about
    monkeypatch.setattr(ctl, "PREFLIGHT_RETRY_S", 0.2)
    env.add_htb(20001, "Sample Challenge", "web", solves=10, files=False)
    fake.set_reply(env.fake_path, "team_solves", {"challenge_categories": [
        {"id": 2, "name": "Web", "solved_challenges": [{"isOwned": True}]}]})  # a solved item without an id
    c = env.serve()
    wait_for(lambda: len(fake.calls(env.fake_path, "team_solves")) >= 3, 60, "several retries of the check")
    assert c._preflight_hold and not env.ledger("turn_started")
    failures = [e for e in env.events("htb_error") if e["text"].startswith("preflight: team_solves")]
    assert len(failures) == 1 and len(env.events("preflight")) == 1  # the same failure, logged once
    fake.set_reply(env.fake_path, "team_solves", None)
    wait_for(lambda: c.gate.is_solved("sample-challenge"), 60, "the queue to run with no owner command")
    checks_ = env.events("preflight")
    assert len(checks_) == 2 and checks_[-1]["data"]["ok"] and "the queue hold is lifted" in checks_[-1]["text"]
    assert not snapshot(c)["controller"]["blocked"]
    assert not (env.event_dir / "commands.jsonl").exists()  # no owner command was needed


def _bare_controller(env, monkeypatch):
    short_reach(monkeypatch)
    launched = []
    monkeypatch.setattr(ctl, "run_attempt", lambda **kwargs: launched.append(kwargs) or {})
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("sample-challenge", category="web", htb_id=20001, has_container=True, source="htb")
    turn = Turn("sample-challenge", 0, time.time(), 60, ["solve"])
    c.current = turn
    return c, turn, launched


def test_a_target_cleared_after_its_check_launches_no_worker(env, monkeypatch):
    c, turn, launched = _bare_controller(env, monkeypatch)
    c._new_instance("sample-challenge", f"127.0.0.1:{env.listener.port}", "owner")
    checked = c._launch_target

    def check_then_owner_stop(cid, *captured):  # an owner `container stop` lands right after the connection test passed
        why = checked(cid, *captured)
        c._clear_target(cid)
        return why

    c._launch_target = check_then_owner_stop
    assert c._attempt(turn, "solve", "queue", None, None) == ("end", "no_target", False)
    assert launched == [] and "cleared or changed after the connection test" in env.events("htb_error")[-1]["text"]


def test_a_stop_at_the_first_look_is_final_and_never_skips_the_check(env, monkeypatch):
    c, turn, launched = _bare_controller(env, monkeypatch)  # no target at all
    looks = iter(["timeout"])  # the first look says the box is over; an owner extend lands before the second

    def stop_reason(attempt_id, cid, deadline=None, turn=None):
        return next(looks, None)

    c._stop_reason = stop_reason
    assert c._attempt(turn, "solve", "queue", None, None) == ("end", "timeout", False)
    assert launched == []


def test_queue_resume_never_waits_for_the_check(env, monkeypatch):
    env.write_settings(queue={"preflight": True})  # the start-up check is what this test is about
    env.add_htb(20001, "Sample Challenge", "web", solves=10, files=False)
    fake.set_reply(env.fake_path, "team_solves", {"challenge_categories": [
        {"id": 2, "name": "Web", "solved_challenges": [{"isOwned": True}]}]})
    c = env.serve()
    wait_for(lambda: c._preflight_hold, 20, "the hold")
    entered, release, real_run = threading.Event(), threading.Event(), ctl.preflight_mod.run

    def slow(client, event_id, stop=None):  # HTB is slow: the check takes as long as the test wants
        entered.set()
        release.wait(30)
        return real_run(client, event_id, stop=stop)

    monkeypatch.setattr(ctl.preflight_mod, "run", slow)
    began = time.monotonic()
    reply = env.call("queue", action="resume")
    assert reply["ok"] and "running again now" in reply["message"] and time.monotonic() - began < 10
    assert entered.wait(10)  # the driver checks at once
    assert env.call("status")["ok"]  # other commands answer meanwhile
    fake.set_reply(env.fake_path, "team_solves", None)
    release.set()
    wait_for(lambda: c.gate.is_solved("sample-challenge"), 60, "the queue to run once the driver's check passed")


def test_no_worker_when_the_target_file_does_not_hold_the_checked_target(env, monkeypatch):
    """The worker reads TARGET from its folder: memory and the connection test agreeing is not enough if the file is
    empty or holds another target (a failed write, a write not done yet)."""
    c, turn, launched = _bare_controller(env, monkeypatch)
    good = f"127.0.0.1:{env.listener.port}"
    c._new_instance("sample-challenge", good, "owner")
    checked, workdir = c._launch_target, paths.htb_work_dir(EVENT, "sample-challenge")
    for content in ("", "203.0.113.7:31000"):
        def check_then_rewrite(cid, *captured, content=content):  # the file differs from memory after the check
            why = checked(cid, *captured)
            state.write_target(workdir, content)
            return why

        c._launch_target = check_then_rewrite
        assert c._attempt(turn, "solve", "queue", None, None) == ("end", "no_target", False)
        assert launched == [] and "cleared or changed after the connection test" in env.events("htb_error")[-1]["text"]
    c._launch_target = checked  # the file matches (written from memory when the work folder is prepared)
    c._attempt(turn, "solve", "queue", None, None)
    assert len(launched) == 1 and (workdir / "TARGET").read_text().strip() == good


def test_htb_toml_chains_follow_the_category_and_the_htb_or_owner_difficulty(env):
    c = env.controller(settings_path=None, client=DisabledClient("none", "off"))  # the real htb.toml
    rows = {("web", "easy"): ["mythos-medium", "sol-cyber-high-fast", "mythos-high", "sol-cyber-xhigh-fast",
                              "flash-max"],
            ("crypto", "hard"): ["mythos-high", "sol-cyber-xhigh-fast", "flash-max"],
            ("pwn", "easy"): ["mythos-medium", "sol-cyber-high-fast", "sol-cyber-xhigh-fast", "flash-max"],
            ("pwn", "medium"): ["sol-cyber-high-fast", "sol-cyber-xhigh-fast", "flash-max"],
            ("pwn", "insane"): ["sol-cyber-xhigh-fast", "sol-cyber-high-fast", "flash-max"]}
    for i, ((category, difficulty), chain) in enumerate(rows.items()):
        cid = f"{category}-{difficulty}"
        c.store.add_challenge(cid, category=category)
        if i % 2:  # HTB's own field decides ...
            c.store.update_challenge(cid, htb_difficulty=difficulty)
        else:  # ... or the owner's override
            assert c._op_difficulty({"challenge": cid, "difficulty": difficulty}, "cli")[0]
        item = c.store.challenge(cid)
        assert c._difficulty(item) == (difficulty, "htb" if i % 2 else "owner")
        assert c._chain(item) == c._rotation(item, 0) == chain, cid
    c.shutdown()


def test_a_difficulty_without_its_own_chain_uses_the_category_chain(env):
    env.write_settings(kits='[chain_difficulty.web]\neasy = ["idle-a"]\n')
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("dw", category="web")
    for difficulty, chain in (("easy", ["idle-a"]), ("hard", CHAINS["web"])):
        assert c._op_difficulty({"challenge": "dw", "difficulty": difficulty}, "cli")[0]
        assert c._chain(c.store.challenge("dw")) == chain
    c.shutdown()


def test_an_owner_difficulty_change_changes_the_chain_from_the_next_turn_not_the_running_one(env):
    env.write_settings(queue={"time_box_s": 300}, kits='[chain_difficulty.web]\neasy = ["idle-a"]\nhard = ["idle-b"]\n')
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="dc", category="web")["ok"]
    assert env.call("difficulty", challenge="dc", difficulty="easy")["ok"]
    first = env.call("start", challenge="dc")
    assert first["ok"] and first["data"]["lane"] == "idle-a"
    started_ok(env, c, first["data"]["attempt_id"])
    assert env.call("difficulty", challenge="dc", difficulty="hard")["ok"]
    assert c.current.order == ["idle-a"] and c.active.attempt_id == first["data"]["attempt_id"]  # the turn keeps it
    assert env.call("stop", challenge="dc", attempt_id=first["data"]["attempt_id"])["ok"]
    wait_for(lambda: env.ledger("turn_ended", "dc"), 15, "the first turn to end")
    second = env.call("start", challenge="dc")
    assert second["ok"] and second["data"]["lane"] == "idle-b"
    started_ok(env, c, second["data"]["attempt_id"])
    assert [t["lanes"] for t in env.ledger("turn_started", "dc")] == [["idle-a"], ["idle-b"]]
    assert [a["lane"] for a in env.ledger("attempt_started", "dc")] == ["idle-a", "idle-b"]
    assert env.call("stop", challenge="dc", attempt_id=second["data"]["attempt_id"])["ok"]
    wait_for(lambda: len(env.ledger("turn_ended", "dc")) == 2, 15, "the second turn to end")


# ---------------------------------------------------------------- start gate, halt and hold (Plan 013 A-1)


def running(c: Controller, cid: str, timeout: float = 30):
    """The attempt running on ``cid`` once its worker's folders exist (``active`` is published before them)."""
    def ready():
        active = c.active
        if active is not None and active.challenge == cid and (active.run_dir / "agent").is_dir() and (
                active.run_dir / "htb").is_dir():
            return active
        return None
    return wait_for(ready, timeout, f"the attempt on {cid}")


def test_the_start_gate_holds_a_recovered_turn_and_every_flag_until_resume(env):
    """queue.start_paused: after a launch nothing acts (no recovered turn, no container, no download, no flag sent,
    neither a queued one nor one recovered from a killed worker) until `queue resume`."""
    env.write_settings(queue={"start_paused": True, "time_box_s": 60})
    env.add_htb(601, "Gate One", "idle", files=False)
    env.add_htb(602, "Gate Two", "idle", files=False)
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("gate-one", category="idle", htb_id=601, source="htb", name="Gate One")
    store.add_challenge("gate-two", category="idle", htb_id=602, source="htb", name="Gate Two")
    aid = "20260101T000000Z-gate-one-claude-0001"
    store.append_ledger("turn_started", challenge="gate-one", turn_n=0, box_start=time.time(), box_s=60,
                        lanes=["idle-a", "idle-b"], reason="queue")
    store.append_ledger("attempt_started", attempt_id=aid, challenge="gate-one", lane="idle-a", agent="claude",
                        instance_n=1, reason="queue", turn_n=0, deadline_at=time.time() + 60)
    run_dir = env.event_dir / "attempts" / aid
    (run_dir / "agent").mkdir(parents=True)
    (run_dir / "htb").mkdir()
    printed_candidate(run_dir, FLAG)  # the killed worker's last candidate
    store.append_flag({"flag_id": "F1", "challenge": "gate-two", "attempt_id": "older", "request_id": "r1",
                       "status": "queued", "value": FLAG, "instance_n": 1, "override": True, "priority": 1})
    # (approved by the owner before the restart: it still waits for the start)
    c = env.serve()
    wait_for(lambda: len([f for f in c.gate.flags() if f["status"] == "held"]) == 2, 15, "both flags held")
    assert {f["reason"] for f in c.gate.flags()} == {"paused"}
    time.sleep(0.5)
    assert not fake.calls(env.fake_path, "submit") and not fake.calls(env.fake_path, "container_start")
    assert not fake.calls(env.fake_path, "download")
    assert [a["reason"] for a in env.ledger("attempt_started")] == ["queue"] and c._resume is not None
    snap = snapshot(c)
    assert snap["queue"]["state"] == "paused" and snap["queue"]["start_gate"] == "launch"
    assert "waiting for the owner's start" in env.call("status")["message"]
    assert "paused" in snap["flags"][0]["held_reason"]
    reply = env.call("queue", action="resume")
    assert reply["ok"] and reply["message"].startswith("Sapper started")
    wait_for(lambda: c.gate.is_solved("gate-one") and c.gate.is_solved("gate-two"), 30, "both flags sent")
    wait_for(lambda: env.ledger("turn_ended", "gate-one"), 30, "the recovered turn to end")
    assert snapshot(c)["queue"]["start_gate"] is None


def test_a_restart_after_a_resume_waits_again_and_imports_while_paused(env):
    """The start gate does not read the ledger's last resume: every launch waits. The import timer reads HTB's
    challenge list while paused, with no download and no container start."""
    env.write_settings(queue={"start_paused": True, "import_s": 1})
    env.add_htb(611, "First", "web", container=True)
    c = env.serve()
    wait_for(lambda: c.store.challenge("first"), 15, "the import while paused")
    time.sleep(1.0)
    assert not env.ledger("turn_started") and not fake.calls(env.fake_path, "download")
    assert not fake.calls(env.fake_path, "container_start")
    assert env.call("queue", action="resume")["ok"]
    wait_for(lambda: c.gate.is_solved("first"), 30, "the solve after the resume")
    c.shutdown()
    env.add_htb(612, "Second", "web")
    c2 = env.serve()
    wait_for(lambda: c2.store.challenge("second"), 15, "the import after the restart")
    time.sleep(1.0)
    assert snapshot(c2)["queue"]["start_gate"] == "launch" and len(env.ledger("turn_started")) == 1
    assert len(fake.calls(env.fake_path, "download")) == 1  # only First's, after the first resume


def test_an_owner_start_while_gated_runs_only_that_challenge_and_sends_its_flags(env):
    env.write_settings(queue={"start_paused": True})
    env.add_htb(631, "Og One", "web", files=False)
    env.add_htb(632, "Og Two", "web", files=False)
    c = env.serve()
    assert env.call("challenge_import", download=False)["ok"]
    wait_for(lambda: c.store.challenge("og-one") and c.store.challenge("og-two"), 15, "the import")
    reply = env.call("start", challenge="og-one")
    assert reply["ok"] and "queue resume" in reply["message"]
    wait_for(lambda: c.gate.is_solved("og-one"), 30, "the owner's start to solve")
    time.sleep(0.5)
    assert [t["challenge"] for t in env.ledger("turn_started")] == ["og-one"]
    assert snapshot(c)["queue"]["start_gate"] == "launch"


def test_halt_stops_the_turn_holds_flags_lists_sent_ones_and_survives_a_restart(env):
    env.write_settings(spacing_s=60, queue={"time_box_s": 120})
    env.add_htb(621, "Halted", "idle", files=False)
    fake.set_knob(env.fake_path, "unparsed_reply", True)
    c = env.serve()
    active = running(c, "halted")
    printed_candidate(active.run_dir, "HTB{wrong_but_sent}")  # sent; the reply says nothing clear: unknown
    wait_for(lambda: [f for f in c.gate.flags("halted") if f["status"] == "unknown"], 15, "the unknown flag")
    printed_candidate(active.run_dir, "HTB{wrong_and_queued}")  # spacing_s keeps it queued
    wait_for(lambda: [f for f in c.gate.flags("halted") if f["status"] == "queued"], 15, "the queued flag")
    reply = env.call("halt")
    assert reply["ok"] and reply["data"]["stopping"] == [active.attempt_id] and reply["data"]["held_flags"] == 1
    assert [f["status"] for f in reply["data"]["sent_flags"]] == ["unknown"]
    assert "cannot be called back" in reply["message"]
    wait_for(lambda: env.ledger("turn_ended", "halted"), 15, "the halted turn")
    assert env.ledger("turn_ended", "halted")[0]["reason"] == "halted"
    time.sleep(0.5)
    assert len(env.ledger("turn_started")) == 1 and len(fake.calls(env.fake_path, "submit")) == 1
    assert [f["reason"] for f in c.gate.flags("halted") if f["status"] == "held"] == ["paused"]
    snap = snapshot(c)
    assert snap["queue"]["start_gate"] == "halt" and snap["queue"]["state"] == "paused"
    refused = env.call("start", challenge="halted")
    assert not refused["ok"] and "halted" in refused["message"]
    c.shutdown()
    c2 = env.serve()  # start_paused is off: the halt in the ledger alone keeps Sapper waiting
    time.sleep(1.0)
    assert len(env.ledger("turn_started")) == 1 and snapshot(c2)["queue"]["start_gate"] == "halt"
    assert "HALTED" in env.call("status")["message"]
    assert env.call("queue", action="resume")["ok"]
    wait_for(lambda: len(env.ledger("turn_started")) == 2, 30, "a new turn after the resume")
    assert not [f for f in c2.gate.flags("halted") if f["status"] == "held" and f["reason"] == "paused"]


def test_hold_keeps_sapper_off_a_challenge_until_unhold_across_a_restart(env):
    c = env.serve()
    assert env.call("challenge_add", id="hd1", category="idle")["ok"]
    active = running(c, "hd1")
    reply = env.call("hold", challenge="hd1", reason="the owner works it by hand")
    assert reply["ok"] and reply["data"]["stopping"] == [active.attempt_id]
    wait_for(lambda: env.ledger("turn_ended", "hd1"), 15, "the held turn")
    assert env.ledger("turn_ended", "hd1")[0]["reason"] == "held" and row(c, "hd1")["skip_reason"] == "held"
    refused = env.call("start", challenge="hd1")
    assert not refused["ok"] and "unhold hd1" in refused["message"]
    assert not env.call("queue", action="pin", challenge="hd1")["ok"]
    assert not env.call("hold", challenge="hd1")["ok"]
    time.sleep(0.5)
    assert len(env.ledger("turn_started", "hd1")) == 1
    c.shutdown()
    c2 = env.serve()
    time.sleep(0.5)
    assert row(c2, "hd1")["skip_reason"] == "held" and len(env.ledger("turn_started", "hd1")) == 1
    assert cli.main(["htb", "unhold", "hd1", "--event", EVENT]) == 0  # the command table's CLI parser
    assert not env.call("unhold", challenge="hd1")["ok"]
    wait_for(lambda: len(env.ledger("turn_started", "hd1")) == 2, 30, "the queue to pick it again")


def test_stop_needs_no_attempt_id_and_a_stop_racing_a_correct_flag_is_solved(env):
    env.add_htb(641, "Race", "idle", files=False)
    c = env.serve()
    active = running(c, "race")
    submit = c.client.submit

    def slow_submit(*args, **kwargs):  # HTB takes its time: the flag is `sending` while the owner's stop lands
        time.sleep(3.0)
        return submit(*args, **kwargs)

    c.client.submit = slow_submit
    printed_candidate(active.run_dir, FLAG)
    wait_for(lambda: [f for f in c.gate.flags("race") if f["status"] == "sending"], 15, "the flag on its way")
    assert env.call("stop", challenge="race")["ok"]  # no attempt id: the running one
    wait_for(lambda: env.ledger("turn_ended", "race"), 15, "the stopped turn")
    assert env.ledger("turn_ended", "race")[0]["reason"] == "solved"  # not owner_stopped: the flag was correct
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="st2", category="idle")["ok"]
    reply = env.call("stop", challenge="st2")
    assert reply["ok"] and reply["message"].startswith("nothing runs on st2")
    assert row(c, "st2")["skip_reason"] == "owner_stopped"


def test_halt_gives_up_a_container_start_in_progress_and_stops_it(env):
    env.write_settings(queue={"container_poll_s": 0.05, "container_ready_s": 60})
    env.add_htb(651, "Slow Box", "idle", container=True, files=False)
    fake.set_knob(env.fake_path, "ready_after", 100000)  # never ready while the test runs
    c = env.serve()
    wait_for(lambda: "slow-box" in c._polling, 30, "the container start to wait for ready")
    assert env.call("halt")["ok"]
    wait_for(lambda: fake.calls(env.fake_path, "container_stop"), 15, "the started container to be stopped")
    time.sleep(0.5)
    assert not env.ledger("attempt_started") and not env.ledger("instance", "slow-box")
    assert len(fake.calls(env.fake_path, "container_start")) == 1


def test_a_halt_just_after_the_last_ready_check_still_stops_the_new_container(env):
    env.add_htb(652, "Late Box", "idle", container=True, files=False)
    c = env.serve(load_adapter=any_fake)
    assert env.call("queue", action="pause")["ok"]
    wait_for(lambda: c.store.challenge("late-box") or env.call("challenge_import", download=False) and False, 15,
             "the import")
    new_instance = c._new_instance

    def halt_first(*args, **kwargs):  # the owner's halt lands between the ready check and the new instance
        c.handle({"id": "late-halt-0001", "op": "halt", "args": {}, "by": "cli"})
        return new_instance(*args, **kwargs)

    c._new_instance = halt_first
    reply = env.call("container", challenge="late-box", action="start", expect_instance=1)
    assert reply["ok"]
    wait_for(lambda: fake.calls(env.fake_path, "container_stop"), 30, "the late container to be stopped")
    wait_for(lambda: any(e["data"].get("action") == "aborted" for e in env.events("container")), 15, "the event")
    owed = env.ledger("container_stop_owed", "late-box")  # durable before the stop: a crash leaves it to recovery
    assert owed and owed[0]["at"] <= fake.calls(env.fake_path, "container_stop")[0]["at"]
    c.shutdown()
    c2 = env.controller()
    assert not c2.container_running.get("late-box")


# ---------------------------------------------------------------- team solves and the submit reply (Plan 013 A-2)


def test_a_team_solve_elsewhere_stops_the_turn_and_shows_solved_by_the_team(env):
    env.write_settings(queue={"import_s": 1, "solves_refresh_s": 1})
    env.add_htb(661, "Elsewhere", "idle", files=False)
    c = env.serve()
    running(c, "elsewhere")
    state = json.loads(env.fake_path.read_text())
    state.setdefault("solved", []).append(661)  # a backup chat solved it at HTB: no flag of ours
    env.fake_path.write_text(json.dumps(state))
    wait_for(lambda: env.ledger("turn_ended", "elsewhere"), 30, "the turn to stop")
    assert env.ledger("turn_ended", "elsewhere")[0]["reason"] == "solved"
    assert env.ledger("team_solved", "elsewhere")[0]["htb_id"] == 661 and not c.gate.flags("elsewhere")
    r = row(c, "elsewhere")
    assert (r["state"], r["solved_by"], r["skip_reason"]) == ("solved", "team", "solved") and r["solved_at"]
    c.shutdown()
    state["solved"].remove(661)  # a stale reply later cannot undo the solve
    env.fake_path.write_text(json.dumps(state))
    c2 = env.serve()
    time.sleep(1.5)
    assert c2.gate.is_solved("elsewhere") and row(c2, "elsewhere")["solved_by"] == "team"


def test_the_recorded_json_reply_solves_and_a_conflicting_one_stays_unknown(env):
    env.add_htb(671, "Shaped", "web", files=False)
    fake.set_knob(env.fake_path, "json_reply", {"extra": {"status": False}, "times": 1})
    c = env.serve()
    # the challenge may count as solved (team solves) a moment before the gate's reconcile credits the flag itself
    wait_for(lambda: c.gate.fold.flags.get("F1", {}).get("status") == "correct", 30, "the flag credited")
    first = [f for f in read_jsonl(env.event_dir / "flags.jsonl") if f["flag_id"] == "F1"]
    assert "unknown" in [f["status"] for f in first]  # {"message": "Correct flag!", "points": 100, "status": false}
    assert first[-1]["status"] == "correct" and first[-1]["by"] == "reconcile"
    env.add_htb(672, "Shaped Two", "web", files=False)
    fake.set_knob(env.fake_path, "json_reply", True)  # exactly {"message", "points"}: judged at once
    wait_for(lambda: c.gate.is_solved("shaped-two"), 30, "the second solve")
    second = [f for f in read_jsonl(env.event_dir / "flags.jsonl") if f["challenge"] == "shaped-two"]
    assert [f["status"] for f in second][-2:] == ["sending", "correct"] and second[-1]["by"] == "htb"


def test_a_challenge_imported_already_solved_by_the_team_is_never_queued(env):
    env.add_htb(681, "Done Already", "web", files=False)
    state = json.loads(env.fake_path.read_text())
    state.setdefault("solved", []).append(681)
    env.fake_path.write_text(json.dumps(state))
    c = env.serve()
    wait_for(lambda: env.ledger("team_solved", "done-already"), 15, "the team solve noted at the first import")
    time.sleep(1.0)
    assert not env.ledger("turn_started") and row(c, "done-already")["solved_by"] == "team"


def test_recovery_supersedes_unsent_flags_of_a_team_solve_recorded_before_a_crash(env):
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("tsc", category="web", htb_id=691, source="htb")
    store.append_flag({"flag_id": "F1", "challenge": "tsc", "attempt_id": "old", "request_id": "r1", "status": "held",
                       "reason": "manual_mode", "value": FLAG, "instance_n": 1})
    store.append_ledger("team_solved", challenge="tsc", htb_id=691, seen_at=time.time())
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    record = c.gate.fold.flags["F1"]
    assert (record["status"], record["reason"]) == ("superseded", "team_solved")
    c.shutdown()


# ---------------------------------------------------------------- error categories and records (Plan 013 A-3)


# The owner's rule: never on the page or in any status text. Lane ids are left out of these scans, as Plan 013 A6 says
# (they contain the words by design; the page shows them as they are); these tests use lanes whose ids are clean.
FORBIDDEN_ON_PAGE = ("mythos", "opus", "cyber")


class SaysForbiddenWords:
    """An adapter whose session ends in an error text full of words the page must never show (as a real vendor's
    safety message can be)."""
    name = "claude"

    def __init__(self, refused=None):
        self.refused = refused

    def run(self, spec, stop):
        from sapper.agents.base import AttemptResult
        now = time.time()
        spec.log_dir.mkdir(parents=True, exist_ok=True)
        return AttemptResult("error", now, now, None, [], refused=self.refused,
                             error="API Error: Claude Mythos 5.2 is overloaded on the [cyber] route; "
                                   "Opus fallback unavailable")


@pytest.mark.parametrize("refused,category", [(None, "vendor_error"), ("vendor", "provider_block")])
def test_a_forbidden_word_in_an_adapter_error_never_reaches_events_state_or_the_page(env, refused, category):
    from sapper.htb.page import Collector
    env.write_settings(lanes={"lane-a": ("claude", "idle", "lane-a")}, chains={"misc": ["lane-a"]},
                       auto_failover=False)
    c = env.serve(load_adapter=lambda _agent: SaysForbiddenWords(refused))
    assert env.call("challenge_add", id="words", category="misc")["ok"]
    wait_for(lambda: env.ended("words"), 30, "the attempt to end")
    assert env.call("queue", action="pause")["ok"]
    wait_for(lambda: c.busy is None, 30, "the turn to end")
    ended = env.ended("words")[0]
    assert ended["error_category"] == category
    event = [e for e in env.events("attempt_ended") if e["challenge"] == "words"][0]
    assert event["text"].endswith(f"({category})") and event["data"]["error_category"] == category
    raw = json.loads((env.event_dir / "attempts" / ended["attempt_id"] / "attempt.json").read_text())
    assert "Mythos" in raw["result"]["error"]  # the raw text stays in the attempt's own file
    snapshot(c)
    collector = Collector(event=EVENT)
    collector.cycle()
    for name, blob in (("events.jsonl", (env.event_dir / "events.jsonl").read_text()),
                       ("state.json", (env.event_dir / "state.json").read_text()),
                       ("page view", collector.snapshot.view.decode())):
        for word in FORBIDDEN_ON_PAGE:
            assert word not in blob.lower(), (name, word)
    status = env.call("status", by="mcp")
    assert not any(w in json.dumps(status).lower() for w in FORBIDDEN_ON_PAGE)


def test_a_runner_error_with_forbidden_words_stays_in_the_attempt_folder(env):
    env.write_settings(lanes={"lane-a": ("claude", "idle", "lane-a")}, chains={"misc": ["lane-a"]})

    def broken(_agent):
        raise RuntimeError("Mythos session refused: cyber policy (Opus)")

    c = env.serve(load_adapter=broken)
    assert env.call("challenge_add", id="rwords", category="misc")["ok"]
    wait_for(lambda: env.ended("rwords"), 30, "the attempt to end")
    assert env.call("queue", action="pause")["ok"]
    wait_for(lambda: c.busy is None, 30, "the turn to end")
    snapshot(c)
    for name in ("events.jsonl", "state.json"):
        blob = (env.event_dir / name).read_text().lower()
        assert not any(w in blob for w in FORBIDDEN_ON_PAGE), name
    aid = env.ended("rwords")[0]["attempt_id"]
    assert "Mythos" in (env.event_dir / "attempts" / aid / "runner_error.txt").read_text()


def test_hint_text_and_the_solving_attempt_are_in_the_ledger(env):
    env.add_htb(701, "Hinted", "web", files=False)
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("hinted"), 30, "the solve")
    solved = wait_for(lambda: env.ledger("attempt_solved", "hinted"), 15, "the attempt_solved line")
    started = env.ledger("attempt_started", "hinted")[0]
    assert len(solved) == 1 and solved[0]["attempt_id"] == started["attempt_id"] and solved[0]["lane"] == "solve"
    assert solved[0]["flag_id"] == "F1" and solved[0]["by"] == "htb" and solved[0]["solved_at"]
    assert env.call("queue", action="pause")["ok"]
    wait_for(lambda: c.busy is None, 30, "the solved turn to end")
    assert env.call("challenge_add", id="hint2", category="idle")["ok"]
    reply = env.call("hint", challenge="hint2", note="look at the cookie first")
    assert reply["ok"], reply
    line = env.ledger("hint", "hint2")[0]
    assert line["note"] == "look at the cookie first" and line["attempt_id"] == reply["data"]["attempt_id"]
    c.shutdown()
    c2 = env.controller(client=DisabledClient("none", "off"))
    assert c2.solved_by_attempt == {"hinted": started["attempt_id"]}
    c2.shutdown()


def test_settings_check_validates_a_file_without_using_it(env, tmp_path, capsys):
    c = env.serve()
    good = env.call("settings_check", file=str(config.HTB_FILE))
    assert good["ok"] and good["data"]["valid"] and "cc1-xhigh" in good["data"]["lanes"]
    assert "mythos" not in json.dumps(env.call("settings_check", by="mcp", file=str(config.HTB_FILE))).lower()
    broken = tmp_path / "manual.toml"
    broken.write_text(config.HTB_FILE.read_text().replace('pwn = ["sol-cyber-high-fast"', 'pwn = ["no-such-lane"'))
    bad = env.call("settings_check", file=str(broken))
    assert not bad["ok"] and "no-such-lane" in bad["message"] and bad["data"]["valid"] is False
    assert not env.call("settings_check", file="relative.toml")["ok"]
    assert not env.call("settings_check", file="/etc/passwd")["ok"]
    assert cli.main(["htb", "settings-check", str(broken), "--event", EVENT]) == 1
    assert c.settings.source == env.settings  # nothing changed


def test_recovery_backfills_attempt_solved_and_categories_need_a_vendor_signal(env):
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("bf", category="web", htb_id=711, source="htb")
    for fid, status, at in (("F1", "owner_ok", 20.0), ("F2", "correct", 10.0)):  # F2 was decided first
        store.append_flag({"flag_id": fid, "challenge": "bf", "attempt_id": f"aid-{fid}", "request_id": fid,
                           "status": status, "value": f"HTB{{{fid}}}", "instance_n": 1, "decided_at": at,
                           "lane": "solve"})
    c = env.controller(client=DisabledClient("none", "off"))
    c._recover()
    assert [x["attempt_id"] for x in env.ledger("attempt_solved", "bf")] == ["aid-F2"]
    c._recover()  # once only
    assert len(env.ledger("attempt_solved", "bf")) == 1
    c.shutdown()
    category = Controller._error_category
    assert category({"result": {"error": "x"}}, "finished", "suspected") == "vendor_error"
    assert category({"result": {"error": "x"}}, "error", "vendor") == "provider_block"
    assert category({"result": {"error": "adapter did not return"}}, "error", None) == "worker_crash"
    assert category({"result": {"error": "error_during_execution: API Error 500"}}, "error", None) == "vendor_error"
    assert category({"runner_error": "RuntimeError: x"}, "error", None) == "runner_error"
    assert category({"result": {}}, "rate_limited", None) == "usage_limit"
    assert category({"result": {}}, "finished", None) is None


def test_settings_check_never_quotes_forbidden_words_and_refuses_special_files(env, tmp_path):
    env.serve()
    named = tmp_path / "mythos-cyber.toml"  # a forbidden word in the name and in the error
    named.write_text(config.HTB_FILE.read_text().replace('display = "cc1-medium"', 'display = "mythos-medium"'))
    reply = env.call("settings_check", by="mcp", file=str(named))
    assert not reply["ok"] and not any(w in json.dumps(reply).lower() for w in FORBIDDEN_ON_PAGE)
    fifo = tmp_path / "pipe.toml"
    os.mkfifo(fifo)
    refused = env.call("settings_check", file=str(fifo))
    assert not refused["ok"] and "not a regular" in refused["message"]


# ---------------------------------------------------------------- challenge kinds (Plan 013 B1)


def fake_entry(env, htb_id, **changes):
    data = json.loads(env.fake_path.read_text())
    entry = next(c for c in data["challenges"] if c["htb_id"] == htb_id)
    entry.update(changes)
    env.fake_path.write_text(json.dumps(data))


def test_an_explicit_null_container_with_a_file_runs_files_only_and_is_labelled(env):
    env.add_htb(721, "Pcap Notes", "web", container=None)  # hasDocker: null, hasMachine: null, a file name
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("pcap-notes"), 30, "the files-only solve")
    assert not fake.calls(env.fake_path, "container_start")
    assert (paths.htb_work_dir(EVENT, "pcap-notes") / "TARGET").read_text() == "\n"
    r = row(c, "pcap-notes")
    assert (r["kind"], r["kind_source"]) == ("files", "inferred")
    assert not [e for e in env.events("htb_unknown") if e["challenge"] == "pcap-notes"]  # no warning for it


@pytest.mark.parametrize("changes", [{"omit": ["hasDocker"]}, {"has_machine": 1}, {"filename": ""}])
def test_a_missing_key_a_machine_or_no_file_stays_unknown_until_the_owner_says(env, changes):
    env.add_htb(722, "Unclear", "web", container=None)
    fake_entry(env, 722, **changes)
    c = env.serve()
    wait_for(lambda: c.store.challenge("unclear"), 15, "the import")
    time.sleep(1.0)
    assert not env.ledger("turn_started") and row(c, "unclear")["kind"] is None
    assert row(c, "unclear")["skip_reason"] in ("no_target", "no_files")
    if "filename" in changes:
        return  # no file: files only is no answer either
    reply = env.call("kind", challenge="unclear", kind="files")
    assert reply["ok"] and reply["data"] == {"challenge": "unclear", "kind": "files", "kind_source": "owner"}
    wait_for(lambda: c.gate.is_solved("unclear"), 30, "the solve after the owner's kind")
    assert env.ledger("kind_set", "unclear")[0]["kind"] == "files"
    c.shutdown()
    c2 = env.controller(client=DisabledClient("none", "off"))
    assert c2.kind_owner == {"unclear": "files"}  # wins over every refresh, across a restart
    c2.shutdown()


def test_a_flag_found_in_the_files_of_an_inferred_files_only_challenge_is_held_for_the_owner(env):
    env.add_htb(723, "Leaky Notes", "web", container=None)
    (env.root / "files" / "723" / "readme.txt").write_text(f"sample flag: {FLAG}\n")  # the real flag, in plain text
    c = env.serve()
    flag = wait_for(lambda: next(iter(c.gate.flags("leaky-notes")), None), 30, "the candidate")
    wait_for(lambda: c.gate.flags("leaky-notes")[0]["status"] == "held", 15, "the hold")
    record = c.gate.flags("leaky-notes")[0]
    assert (record["status"], record["reason"]) == ("held", "decoy_file_only") and flag["flag_id"] == "F1"
    assert not fake.calls(env.fake_path, "submit")
    assert env.call("flag_approve", flag_id="F1")["ok"]  # the owner decides
    wait_for(lambda: c.gate.is_solved("leaky-notes"), 15, "the approved flag")


def test_the_owner_kind_instance_needs_a_target_and_auto_goes_back(env):
    env.add_htb(724, "Boxed", "web", container=None)
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    wait_for(lambda: c.store.challenge("boxed") or env.call("challenge_import", download=False) and False, 15,
             "the import")
    assert env.call("kind", challenge="boxed", kind="instance")["data"]["kind"] == "instance"
    assert c._needs_target("boxed")
    reply = env.call("kind", challenge="boxed", kind="auto")
    assert reply["data"]["kind"] == "files" and reply["data"]["kind_source"] == "inferred"
    assert not c._needs_target("boxed")


def test_an_owner_kind_change_after_the_target_check_never_launches_a_blind_worker(env):
    env.add_htb(725, "Switched", "idle", files=True)  # hasDocker 0: files only, no target needed
    c = env.serve(load_adapter=any_fake)
    stop_reason, calls = c._stop_reason, []

    def switch_after_the_check(attempt_id, cid, *args, **kwargs):  # the attempt's second look follows its check
        calls.append(cid)
        if len(calls) == 2:  # the owner's `kind instance` lands right after the attempt's own target check
            c.kind_owner[cid] = "instance"
        return stop_reason(attempt_id, cid, *args, **kwargs)

    c._stop_reason = switch_after_the_check
    ended = wait_for(lambda: env.ended("switched"), 30, "the attempt to end")[0]
    assert ended["stop"] == "no_target"
    assert not (env.event_dir / "attempts" / ended["attempt_id"] / "attempt.json").exists()  # no worker ran


def test_a_files_only_launch_hands_the_worker_no_old_target(env, monkeypatch):
    c, turn, launched = _bare_controller(env, monkeypatch)
    c._new_instance("sample-challenge", "127.0.0.1:1", "owner")  # an old target, never probed for this launch
    c.kind_owner["sample-challenge"] = "files"
    workdir = paths.htb_work_dir(EVENT, "sample-challenge")
    seen = []
    monkeypatch.setattr(ctl, "run_attempt", lambda **kwargs: seen.append((workdir / "TARGET").read_text()) or {})
    c._attempt(turn, "solve", "queue", None, None)
    assert seen == ["\n"]  # the worker's TARGET is empty: files only
    del c.kind_owner["sample-challenge"]  # back to an instance: the next preparation writes the target from memory
    assert c.targets["sample-challenge"] == "127.0.0.1:1"


# ---------------------------------------------------------------- provider block (Plan 013 B2)


class BlockedByItsVendor:
    """An adapter whose session the vendor's safeguards end (the shape recorded on 2026-11-11, docs/refusals.md)."""
    name = "claude"

    def run(self, spec, stop):
        from sapper.agents.base import AttemptResult
        now = time.time()
        spec.log_dir.mkdir(parents=True, exist_ok=True)
        return AttemptResult("error", now, now, None, [],
                             error="API Error: Claude Mythos 5.2's safeguards flagged this message [cyber]")


def claude_blocked(agent):
    return BlockedByItsVendor() if agent == "claude" else FakeAdapter()


BLOCK_LANES = {"cc-a": ("claude", "idle"), "cc-b": ("claude", "idle"), "sol": ("codex", "htb-solve")}


def test_a_provider_block_switches_to_another_vendor_at_once_and_never_back(env):
    env.write_settings(lanes=BLOCK_LANES, chains={"web": ["cc-a", "cc-b", "sol"], "misc": ["sol"]})
    env.add_htb(801, "Guarded", "web", files=False)
    c = env.serve(load_adapter=claude_blocked)
    wait_for(lambda: c.gate.is_solved("guarded"), 30, "the solve on the other vendor")
    assert [a["lane"] for a in env.ledger("attempt_started", "guarded")] == ["cc-a", "sol"]  # no retry, not cc-b
    ended = env.ended("guarded")[0]
    assert ended["provider_block"] is True and ended["error_category"] == "provider_block"
    assert ended["decision"]["action"] == "next" and ended["decision"]["lane"] == "sol"
    assert env.ledger("vendor_blocked", "guarded")[0]["agent"] == "claude"
    alert = [e for e in env.events("provider_block") if e["challenge"] == "guarded"][0]
    assert "block_failover switch" in alert["text"] and "mythos" not in alert["text"].lower()
    assert "provider block: switch" in env.call("status")["message"]
    c.shutdown()
    c2 = env.controller(client=DisabledClient("none", "off"))
    assert c2.vendor_blocked == {"guarded": {"claude"}}  # rebuilt from the ledger
    c2.shutdown()


def test_ask_mode_ends_the_turn_holds_and_unhold_goes_on_with_another_vendor(env):
    env.write_settings(lanes=BLOCK_LANES, chains={"web": ["cc-a", "sol"], "misc": ["sol"]})
    env.add_htb(802, "Asked", "web", files=False)
    c = env.serve(load_adapter=claude_blocked)
    assert env.call("queue", action="pause")["ok"]
    assert env.call("settings", changes={"queue.block_failover": "ask"})["ok"]
    for bad in ("maybe-mythos", ["opus"], 3):  # refused without echoing the value (it would reach event text)
        refused = env.call("settings", changes={"queue.block_failover": bad})
        assert not refused["ok"] and "one of" in refused["message"]
        assert not any(w in refused["message"].lower() for w in ("mythos", "opus", "maybe"))
    wait_for(lambda: c.store.challenge("asked") or env.call("challenge_import", download=False) and False, 15, "import")
    assert env.call("queue", action="resume")["ok"]
    wait_for(lambda: env.ledger("turn_ended", "asked"), 30, "the blocked turn to end")
    assert env.ledger("turn_ended", "asked")[0]["reason"] == "provider_block"
    assert c.held == {"asked": "provider_block"} and row(c, "asked")["skip_reason"] == "held"
    assert [a["lane"] for a in env.ledger("attempt_started", "asked")] == ["cc-a"]
    assert env.call("unhold", challenge="asked")["ok"]
    wait_for(lambda: c.gate.is_solved("asked"), 30, "the solve after unhold")
    assert [a["lane"] for a in env.ledger("attempt_started", "asked")] == ["cc-a", "sol"]  # never back to claude


def test_every_vendor_blocked_holds_the_challenge_and_never_loops(env):
    env.write_settings(lanes=BLOCK_LANES, chains={"web": ["cc-a", "cc-b"], "misc": ["sol"]})
    env.add_htb(803, "Walled", "web", files=False)
    c = env.serve(load_adapter=claude_blocked)
    wait_for(lambda: c.held.get("walled") == "provider_block" and env.ledger("turn_ended", "walled"), 30, "the hold")
    assert env.ledger("turn_ended", "walled")[0]["reason"] == "provider_block"
    assert env.call("unhold", challenge="walled")["ok"]
    wait_for(lambda: len(env.ledger("turn_ended", "walled")) == 2, 30, "the next turn to end at once")
    assert c.held.get("walled") == "provider_block" and len(env.ledger("attempt_started", "walled")) == 1
    time.sleep(1.0)
    assert len(env.ledger("turn_started", "walled")) == 2  # held again: no loop of empty turns


def test_a_crash_before_the_block_effects_rebuilds_them_from_the_decision(env):
    env.write_settings(lanes=BLOCK_LANES, chains={"web": ["cc-a", "sol"], "misc": ["sol"]})
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    store.add_challenge("crashed", category="web")
    store.append_ledger("turn_started", challenge="crashed", turn_n=0, box_start=time.time(), box_s=30,
                        lanes=["cc-a", "sol"], reason="queue")
    store.append_ledger("attempt_started", attempt_id="aid-cr-1", challenge="crashed", lane="cc-a", agent="claude",
                        instance_n=1, reason="queue", turn_n=0)
    store.append_ledger("attempt_ended", attempt_id="aid-cr-1", challenge="crashed", lane="cc-a", agent="claude",
                        end_reason="error", refused=None, provider_block=True,
                        decision={"action": "end", "reason": "provider_block", "needs_owner": True})
    c = env.controller(client=DisabledClient("none", "off"))  # no vendor_blocked or hold line was written
    assert c.vendor_blocked == {"crashed": {"claude"}} and c.held == {"crashed": "provider_block"}
    c.shutdown()


def test_switch_with_the_other_vendor_cooling_down_does_not_hold_and_the_queue_waits(env, monkeypatch):
    monkeypatch.setattr(ctl, "reset_wait_s", lambda record: 600.0)
    env.write_settings(lanes={**BLOCK_LANES, "lim": ("codex", "limit-after-0")},
                       chains={"web": ["cc-a", "sol"], "lim": ["lim"], "misc": ["sol"]})
    c = env.serve(load_adapter=claude_blocked)
    assert env.call("queue", action="pause")["ok"]
    assert env.call("challenge_add", id="cool", category="lim")["ok"]
    assert env.call("start", challenge="cool")["ok"]  # codex hits its usage limit: codex cools down
    wait_for(lambda: c._limited("codex", time.time()), 30, "the codex cooldown")
    wait_for(lambda: c.busy is None, 30, "that turn to end")
    assert env.call("challenge_add", id="guard2", category="web")["ok"]
    assert env.call("start", challenge="guard2")["ok"]
    wait_for(lambda: env.ledger("turn_ended", "guard2"), 30, "the blocked turn")
    assert env.ledger("turn_ended", "guard2")[0]["reason"] == "chain_exhausted" and "guard2" not in c.held
    assert row(c, "guard2")["skip_reason"] == "cooldown"  # only blocked or cooling vendors left: it waits


def test_ask_mode_also_holds_after_a_second_vendor_refusal_and_the_block_is_in_the_line(env):
    env.write_settings(lanes={**LANES, "sol": ("codex", "htb-solve")}, chains={**CHAINS, "blk": ["block", "sol"]})
    c = env.serve()
    assert env.call("queue", action="pause")["ok"]
    assert env.call("settings", changes={"queue.block_failover": "ask"})["ok"]
    assert env.call("challenge_add", id="asked2", category="blk")["ok"]
    assert env.call("start", challenge="asked2")["ok"]
    wait_for(lambda: env.ledger("turn_ended", "asked2"), 30, "the turn to end")
    assert [a["lane"] for a in env.ledger("attempt_started", "asked2")] == ["block", "block"]  # its retry, no switch
    assert env.ledger("turn_ended", "asked2")[0]["reason"] == "provider_block" and c.held["asked2"] == "provider_block"
    assert [x.get("blocks_vendor") for x in env.ended("asked2")] == [False, True]
    c.shutdown()
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)  # a crash before the effects: the line is enough
    store.append_ledger("attempt_ended", attempt_id="aid-x", challenge="other", lane="block", agent="claude",
                        end_reason="finished", refused="vendor", blocks_vendor=True,
                        decision={"action": "end", "reason": "chain_exhausted", "needs_owner": False})
    c2 = env.controller(client=DisabledClient("none", "off"))
    assert c2.vendor_blocked.get("other") == {"claude"} and "other" not in c2.held
    c2.shutdown()

# ---------------------------------------------------------------- digest (Plan 013 D)


def test_digest_shows_solved_running_and_waiting_on_one_screen_redacted(env):
    env.write_settings(lanes={**LANES, "mythos-medium": ("claude", "idle", "cc1-medium")},
                       chains={**CHAINS, "idle": ["mythos-medium"]})
    env.add_htb(901, "Done One", "web", files=False, solves=50)  # first in the queue
    env.add_htb(902, "Busy One", "idle", files=False)
    env.add_htb(903, "Kept Off", "idle", files=False, solves=1)
    c = env.serve()
    wait_for(lambda: c.gate.is_solved("done-one"), 30, "the solve")
    assert env.call("hold", challenge="kept-off", reason="Opus said cyber, mythos notes")["ok"]
    active = running(c, "busy-one")
    transcript = active.run_dir / "agent" / "transcript.jsonl"
    wait_for(lambda: transcript.is_file() and '"command"' in transcript.read_text(), 15, "the worker's own command")
    with open(transcript, "a") as log:  # steps: a flag shape, then a note write
        for command, output in ((f"echo {FLAG} HTB{{xy}} # cyber", FLAG),
                                ("note=secret-plan; echo \"$note\" >> NOTES.md", "")):
            log.write(json.dumps({"time": time.time(), "type": "command", "command": command}) + "\n")
            log.write(json.dumps({"time": time.time(), "type": "output", "text": output, "exit": 0}) + "\n")
    reply = env.call("digest", by="mcp")
    assert reply["ok"], reply
    text, data = reply["message"], reply["data"]
    lines = text.splitlines()
    assert lines[0].startswith(f"{EVENT} at ") and "queue running" in lines[0] and "provider block: switch" in lines[0]
    assert lines[1].startswith("Waiting for you:") and "kept-off: held (by you; `unhold kept-off`)" in lines[1]
    assert "Running busy-one on cc1-medium" in text and lines[-1].startswith("Solved 1 of 3: done-one (flag, ")
    assert " shell echo\n" in text and text.count("\n  ") == 2  # the program only for a plain command
    assert "secret-plan" not in text and "note=" not in text  # a leading assignment shows only the tool
    blob = (text + json.dumps(data)).lower()
    assert FLAG.lower() not in blob and "htb{xy}" not in blob and "secret plan" not in blob
    assert not any(w in blob for w in ("mythos", "opus", "cyber"))
    assert [x["challenge"] for x in data["solved"]] == ["done-one"] and data["running"][0]["lane"] == "cc1-medium"
    assert len(data["running"][0]["steps"]) == 2 and isinstance(data["read_at"], float)
    assert cli.main(["htb", "digest", "--event", EVENT]) == 0


def test_digest_keeps_every_section_inside_the_reply_cap(env):
    store = Store(EVENT, htb_event_id=1, settings_path=env.settings)
    for n in range(16):
        cid = f"a-rather-long-challenge-identifier-{n:02d}"
        store.add_challenge(cid, category="web")
        store.append_ledger("hold", challenge=cid, reason="mine", by="cli")
    c = env.controller(client=DisabledClient("none", "off"))
    ok, text, data = c._op_digest({}, "cli")
    assert ok and len(text) <= ctl.DIGEST_CAP and len(data["waiting"]) == 16
    assert "more" in text.splitlines()[1] and "Nothing running." in text and text.splitlines()[-1].startswith("Solved 0 of 16")
    c.shutdown()



def test_digest_steps_show_only_a_plain_program_and_setup_is_named(env):
    c = env.controller(client=DisabledClient("none", "off"))
    c.store.add_challenge("setup-one", category="web")
    with c.lock:
        c.busy = "setup-one"  # being set up: no attempt yet
    ok, text, data = c._op_digest({}, "cli")
    assert ok and "Setting up setup-one" in text and data["running"][0]["preparing"] is True
    with c.lock:
        c.busy = None
    for token, shown in (("nmap", True), ("/usr/bin/python3", True), ("note=/tmp/private-note", False),
                         (">/tmp/private-redirection", False), ("Q{abcdef}", False), ("'quoted'", False)):
        visible = bool(ctl.PATH_RE.fullmatch(token)) and bool(ctl.PROGRAM_RE.fullmatch(token.rsplit("/", 1)[-1]))
        assert visible is shown, token
    c.shutdown()
