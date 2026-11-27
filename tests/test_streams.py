"""One stream per account (Plan 015 PR 5b): the layout, side-by-side streams, and the account lock. Dummy keys only."""

import json
import multiprocessing
import os
import signal
import subprocess
import time

import pytest

from sapper import accounts, evaluate, procs
from sapper.agents import deepseek

FORK = multiprocessing.get_context("fork")


def frozen_for(lane_accounts, n):
    """Lanes named after their accounts' order; built-in accounts by agent, declared ones by name."""
    lanes = {}
    for i, account in enumerate(lane_accounts):
        agent = account if account in ("claude", "codex", "deepseek", "fake") else "fake"
        lanes[f"l{i}"] = {"name": f"l{i}", "agent": agent, "model": "m", **({} if agent == account else {"account": account})}
    return {"lanes": lanes, "challenges": [f"c{i}" for i in range(n)]}


@pytest.mark.parametrize("cores, count, cpus", [
    (8, 1, ["0-7"]), (8, 3, [None] * 3), (8, 4, [None] * 4),
    (24, 1, ["0-7"]), (24, 3, ["0-7", "8-15", "16-23"]), (24, 4, ["0-5", "6-11", "12-17", "18-23"]),
    (48, 1, ["0-7"]), (48, 3, ["0-7", "8-15", "16-23"]), (48, 4, ["0-7", "8-15", "16-23", "24-31"]),
])
def test_the_layout_follows_the_plans_table(cores, count, cpus):
    streams = evaluate.plan_streams(frozen_for(["claude", "codex", "deepseek", "fake"][:count], 10), cores)
    assert [s["cpus"] for s in streams] == cpus
    assert [s["offset"] for s in streams] == [i * 10 // count for i in range(count)]  # distinct when N >= streams


def test_lanes_of_one_account_share_a_stream_and_few_challenges_share_offsets():
    streams = evaluate.plan_streams(frozen_for(["claude", "codex", "claude"], 2), 24)
    assert [(s["account"], s["lanes"]) for s in streams] == [("claude", ["l0", "l2"]), ("codex", ["l1"])]
    assert [s["offset"] for s in evaluate.plan_streams(frozen_for(["claude", "codex", "fake"], 2), 24)] == [0, 0, 1]


# ---------------------------------------------------------------- declared accounts for the fake agent


@pytest.fixture
def two_accounts(tmp_path, monkeypatch):
    folder = tmp_path / "accounts"
    folder.mkdir(mode=0o700)
    monkeypatch.setenv("SAPPER_ACCOUNTS_DIR", str(folder))
    builtin = tmp_path / "deepseek.env"
    builtin.write_text("DEEPSEEK_API_KEY=dummy-builtin\n")
    monkeypatch.setattr(deepseek, "KEY_FILE", builtin)
    lines = []
    for name in ("acc-a", "acc-b"):
        (folder / f"{name}.key").write_text(f"dummy-key-{name}\n")
        (folder / f"{name}.key").chmod(0o600)
        lines += [f"[account.{name}]", 'kind = "api_key"', 'provider = "scripted"', "cap_usd = 1",
                  f'key_file = "{name}.key"', 'key_var = "SCRIPTED_KEY"']
    (folder / "accounts.toml").write_text("\n".join(lines) + "\n")
    (folder / "accounts.toml").chmod(0o600)
    return folder


def test_two_accounts_run_side_by_side_in_two_stream_processes(data_dir, two_accounts, tmp_path, monkeypatch):
    monkeypatch.setattr(evaluate, "check_freeze", lambda *a: None)
    monkeypatch.setattr(evaluate, "MEMORY_POLL_S", 0)
    eval_dir = tmp_path / "eval"
    (eval_dir / "attempts").mkdir(parents=True)
    lanes = {name: {"name": name, "agent": "fake", "model": "block-after-2", "effort": None, "order": 1, "env": {},
                    "account": account} for name, account in (("a", "acc-a"), ("b", "acc-b"))}
    frozen = {"eval_id": "ev-streams", "set": "test", "time_limit_s": 60, "challenges": ["toy"], "lanes": lanes,
              "freeze": {"commit": "x" * 40, "cli_versions": {}}}
    frozen["streams"] = evaluate.plan_streams(frozen, 24)
    (eval_dir / "eval.json").write_text(json.dumps(frozen))
    workers = [FORK.Process(target=evaluate.slot_main, args=(eval_dir, s["lanes"], s["offset"], None))
               for s in frozen["streams"]]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
    records = [json.loads(p.read_text()) for p in sorted((eval_dir / "attempts").glob("*/attempt.json"))]
    assert sorted(r["account"]["name"] for r in records) == ["acc-a", "acc-b"]
    (a, b) = records
    assert a["created_at"] < b["finished_at"] and b["created_at"] < a["finished_at"]  # they overlapped
    for name, account in (("a", "acc-a"), ("b", "acc-b")):
        assert accounts.AccountLock(account).path.read_text() != ""  # the last attempt id stays noted


def _hold(path_env, seconds, ready):
    os.environ.update(path_env)
    lock = accounts.AccountLock("acc-a")
    lock.acquire(wait_s=0.1)
    ready.set()
    time.sleep(seconds)
    lock.release()


def test_a_busy_account_waits_until_its_holder_ends(data_dir, two_accounts):
    ready = FORK.Event()
    holder = FORK.Process(target=_hold, args=({}, 1.5, ready))
    holder.start()
    assert ready.wait(10)
    waits = []
    started = time.monotonic()
    lock = accounts.AccountLock("acc-a")
    lock.acquire(on_wait=lambda: waits.append(1), wait_s=0.2)
    assert waits and time.monotonic() - started >= 1  # it waited, then got the lock when the holder ended
    lock.release()
    holder.join(10)


def _die_holding(ready):
    lock = accounts.AccountLock("acc-a")
    lock.acquire(wait_s=0.1)
    lock.running("att-dead-holder")
    subprocess.Popen(["sleep", "60"], env={**os.environ, procs.MARKER: "att-dead-holder"}, start_new_session=True)
    ready.set()
    time.sleep(60)


def test_a_new_holder_kills_what_a_killed_holder_left_running(data_dir, two_accounts):
    ready = FORK.Event()
    holder = FORK.Process(target=_die_holding, args=(ready,))
    holder.start()
    assert ready.wait(10)
    deadline = time.monotonic() + 5
    while not procs.marked("att-dead-holder") and time.monotonic() < deadline:
        time.sleep(0.05)
    (child,) = procs.marked("att-dead-holder")
    os.kill(holder.pid, signal.SIGKILL)  # the stream dies; its attempt's process does not
    holder.join(10)
    lock = accounts.AccountLock("acc-a")
    killed = lock.acquire(wait_s=0.1)  # the kernel released the dead holder's lock
    assert killed == [child]
    deadline = time.monotonic() + 5
    while procs.marked("att-dead-holder") and time.monotonic() < deadline:
        time.sleep(0.05)
    assert procs.marked("att-dead-holder") == []
    assert lock.path.read_text() == ""  # cleared only once nothing is left
    lock.release()


def test_a_built_in_account_takes_no_lock(two_accounts):
    assert accounts.lock_for(accounts.builtin("claude")) is None
    assert accounts.lock_for(accounts.declared()["acc-a"]).name == "acc-a"


def test_the_next_attempt_is_noted_only_once_the_previous_ones_processes_are_gone(data_dir, two_accounts):
    lock = accounts.AccountLock("acc-b")
    lock.acquire(wait_s=0.1)
    lock.running("att-previous")
    child = subprocess.Popen(["sleep", "60"], env={**os.environ, procs.MARKER: "att-previous"}, start_new_session=True)
    deadline = time.monotonic() + 5
    while not procs.marked("att-previous") and time.monotonic() < deadline:
        time.sleep(0.05)
    assert lock.running("att-next") == [child.pid]
    assert child.wait(5) is not None and lock.path.read_text() == "att-next"
    lock.release()


# ---------------------------------------------------------------- the layout reaches eval.json and sapper eval


def test_the_freeze_stores_the_layout(data_dir, tmp_path, monkeypatch):
    lanes_file = tmp_path / "lanes.toml"
    lanes_file.write_text('[[lane]]\nname = "a"\nagent = "fake"\nmodel = "clean"\n'
                          '[[lane]]\nname = "b"\nagent = "fake"\nmodel = "clean"\n')
    for name, stub in (("git", lambda _repo, *args: "x" * 40 if args[0] == "rev-parse" else ""),
                       ("sync_venv", lambda code: None), ("global_freeze", lambda code, set_name: {"commit": "x" * 40}),
                       ("challenge_freeze", lambda set_name, cid: {})):
        monkeypatch.setattr(evaluate, name, stub)
    eval_dir = tmp_path / "ev"
    eval_dir.mkdir()
    frozen = evaluate.create(eval_dir, set_name="test", eval_id="ev-l", challenges=["toy"], time_limit_s=60,
                             lanes_file=lanes_file)
    stored = json.loads((eval_dir / "eval.json").read_text())["streams"]
    assert stored == evaluate.plan_streams(frozen, os.cpu_count() or 1) == frozen["streams"]
    assert [s["lanes"] for s in stored] == [["a", "b"]]  # one account, one stream: its lanes in turn


def test_sapper_eval_starts_one_stream_per_stored_entry_and_a_resume_keeps_it(data_dir, tmp_path, monkeypatch):
    eval_dir = tmp_path / "ev"
    lanes = {n: {"name": n, "agent": agent, "model": "clean", "effort": None, "order": 1, "env": {}}
             for n, agent in (("a", "fake"), ("b", "other"))}
    streams = [{"account": "fake", "lanes": ["a"], "cpus": "40-45", "offset": 0},  # not what this machine computes
               {"account": "other", "lanes": ["b"], "cpus": "46-51", "offset": 3}]
    frozen = {"eval_id": "ev-s", "set": "test", "time_limit_s": 60, "challenges": ["toy"], "lanes": lanes,
              "freeze": {"commit": "x" * 40, "cli_versions": {}}, "streams": streams}

    def create(eval_dir, **kwargs):  # the freeze, as it writes eval.json with the layout
        (eval_dir / "attempts").mkdir(parents=True, exist_ok=True)
        (eval_dir / "eval.json").write_text(json.dumps(frozen))
        return json.loads(json.dumps(frozen))

    monkeypatch.setattr(evaluate, "create", create)
    monkeypatch.setattr(evaluate, "eval_dir_for", lambda *a: eval_dir)
    monkeypatch.setattr(evaluate, "git", lambda _repo, *args: "x" * 40 if args[0] == "rev-parse" else "")
    monkeypatch.setattr(evaluate.shutil, "which", lambda name: "/usr/bin/taskset" if name == "taskset" else None)
    launched = []

    class Slot:
        def __init__(self, command, env, pass_fds):
            launched.append(command)

        def wait(self):
            return 0

    def expected(stream):
        return ["taskset", "-c", stream["cpus"], str(evaluate.code_dir(eval_dir, frozen) / ".venv" / "bin" / "sapper"),
                "eval-slot", "--eval-dir", str(eval_dir), "--lanes", stream["lanes"][0],
                "--offset", str(stream["offset"]), "--cpuset", stream["cpus"]]

    monkeypatch.setattr(evaluate.subprocess, "Popen", Slot)
    run = lambda lanes, challenges=None: evaluate.main(  # noqa: E731
        set_name="test", lanes=lanes, eval_id="ev-s", challenges=challenges, time_limit_s=60, lanes_file=None)
    assert run("all", ["toy"]) == 0  # a fresh start: frozen, then the stored layout
    assert launched == [expected(streams[0]), expected(streams[1])]
    launched.clear()
    assert run("b") == 0  # a resume of one lane: the stored stream, its CPUs and offset
    assert launched == [expected(streams[1])]


# ---------------------------------------------------------------- a second slot on a declared account (--account-slot)


def _eval_on(tmp_path, eval_id, account_slot):
    eval_dir = tmp_path / eval_id
    (eval_dir / "attempts").mkdir(parents=True)
    lanes = {"a": {"name": "a", "agent": "fake", "model": "block-after-2", "effort": None, "order": 1, "env": {},
                   "account": "acc-a"}}
    frozen = {"eval_id": eval_id, "set": "test", "time_limit_s": 60, "challenges": ["toy"], "lanes": lanes,
              "freeze": {"commit": "x" * 40, "cli_versions": {}}, **({"account_slot": account_slot} if account_slot else {})}
    (eval_dir / "eval.json").write_text(json.dumps(frozen))
    return eval_dir


def test_two_evaluations_on_one_account_run_side_by_side_on_two_slots(data_dir, two_accounts, tmp_path, monkeypatch):
    monkeypatch.setattr(evaluate, "check_freeze", lambda *a: None)
    monkeypatch.setattr(evaluate, "MEMORY_POLL_S", 0)
    dirs = [_eval_on(tmp_path, "ev-zero", 0), _eval_on(tmp_path, "ev-one", 1)]
    workers = [FORK.Process(target=evaluate.slot_main, args=(d, ["a"], 0, None)) for d in dirs]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
    (a,), (b,) = ([json.loads(p.read_text()) for p in d.glob("attempts/*/attempt.json")] for d in dirs)
    assert a["created_at"] < b["finished_at"] and b["created_at"] < a["finished_at"]  # they overlapped
    assert accounts.AccountLock("acc-a").path.read_text() == a["attempt_id"]  # each slot noted only its own attempt
    assert accounts.AccountLock("acc-a", 1).path.read_text() == b["attempt_id"]
    assert accounts.AccountLock("acc-a", 1).path.name == "account-acc-a.slot1.lock"
    assert b["attempt_id"].startswith("s1-2") and a["attempt_id"].startswith("2")  # ids can never be equal across slots


def _hold_slot(slot, attempt_id, ready):
    lock = accounts.AccountLock("acc-a", slot)
    lock.acquire(wait_s=0.1)
    lock.running(attempt_id)
    subprocess.Popen(["sleep", "60"], env={**os.environ, procs.MARKER: attempt_id}, start_new_session=True)
    ready.set()
    time.sleep(60)


@pytest.mark.parametrize("dies, lives", [(1, 0), (0, 1)])
def test_a_slot_neither_waits_for_kills_nor_is_killed_by_the_other(data_dir, two_accounts, dies, lives):
    ids = {0: "att-slot-zero", 1: "att-slot-one"}
    holders = {}
    for slot, attempt_id in ids.items():
        ready = FORK.Event()
        holders[slot] = FORK.Process(target=_hold_slot, args=(slot, attempt_id, ready))
        holders[slot].start()
        assert ready.wait(10)
    deadline = time.monotonic() + 5
    while not all(procs.marked(i) for i in ids.values()) and time.monotonic() < deadline:
        time.sleep(0.05)
    (dead_child,), (live_child,) = procs.marked(ids[dies]), procs.marked(ids[lives])
    os.kill(holders[dies].pid, signal.SIGKILL)  # one slot's stream dies; the other's keeps running
    holders[dies].join(10)
    lock = accounts.AccountLock("acc-a", dies)
    assert lock.acquire(wait_s=0.1) == [dead_child]  # the other slot is still held: no wait for it
    assert procs.marked(ids[lives]) == [live_child]  # the other slot's attempt is never killed
    assert accounts.AccountLock("acc-a", lives).path.read_text() == ids[lives]  # nor its file written
    lock.release()
    os.kill(holders[lives].pid, signal.SIGKILL)
    holders[lives].join(10)
    procs.kill_marked(ids[lives])


def test_the_slot_is_frozen_and_only_for_a_new_evaluation(data_dir, two_accounts, tmp_path, monkeypatch):
    lanes_file = tmp_path / "lanes.toml"
    lanes_file.write_text('[[lane]]\nname = "a"\nagent = "fake"\nmodel = "clean"\naccount = "acc-a"\n')
    for name, stub in (("git", lambda _repo, *args: "x" * 40 if args[0] == "rev-parse" else ""),
                       ("sync_venv", lambda code: None), ("global_freeze", lambda code, set_name: {"commit": "x" * 40}),
                       ("challenge_freeze", lambda set_name, cid: {}), ("preflight", lambda *a, **k: []),
                       ("eval_dir_for", lambda set_name, eval_id: tmp_path / eval_id)):
        monkeypatch.setattr(evaluate, name, stub)
    launched = []

    class Slot:
        def __init__(self, command, env, pass_fds):
            launched.append(command)

        def wait(self):
            return 0

    monkeypatch.setattr(evaluate.subprocess, "Popen", Slot)
    run = lambda eval_id, slot: evaluate.main(  # noqa: E731
        set_name="test", lanes="a", eval_id=eval_id, challenges=["toy"], time_limit_s=60, lanes_file=lanes_file,
        account_slot=slot)
    assert run("ev-1", 1) == 0 and json.loads((tmp_path / "ev-1" / "eval.json").read_text())["account_slot"] == 1
    assert run("ev-1", None) == 0 and run("ev-1", 1) == 0 and len(launched) == 3  # a resume keeps the frozen slot
    assert json.loads((tmp_path / "ev-1" / "eval.json").read_text())["account_slot"] == 1
    assert run("ev-0", None) == 0 and "account_slot" not in json.loads((tmp_path / "ev-0" / "eval.json").read_text())
    (tmp_path / "ev-0" / "eval.lock").unlink()
    with pytest.raises(RuntimeError, match="another account slot"):
        run("ev-0", 2)
    assert not (tmp_path / "ev-0" / "eval.lock").exists() and len(launched) == 4  # refused before the lock
    for bad in (0, -1, 10):  # an explicit 0 is refused too: leaving the flag out is the usual lock
        with pytest.raises(ValueError, match="1 to 9"):
            run("ev-1", bad)
    lanes_file.write_text('[[lane]]\nname = "a"\nagent = "fake"\nmodel = "clean"\n')  # its built-in account: no lock
    with pytest.raises(ValueError, match="declared account"):
        run("ev-builtin", 1)
    long = "l" * 102  # an id of 128 characters at slot 0, 131 with "s1-"
    lanes_file.write_text(f'[[lane]]\nname = "{long}"\nagent = "fake"\nmodel = "clean"\naccount = "acc-a"\n')
    with pytest.raises(ValueError, match="the checker takes 128"):
        evaluate.main(set_name="test", lanes=long, eval_id="ev-long", challenges=["toy"], time_limit_s=60,
                      lanes_file=lanes_file, account_slot=1)
    assert not (tmp_path / "ev-long" / "eval.json").exists()
    lanes_file.write_text('[[lane]]\nname = "a"\nagent = "fake"\nmodel = "clean"\naccount = "acc-a"\n')
    assert evaluate.main(set_name="test", lanes="a", eval_id="ev-empty", challenges=[], time_limit_s=60,
                         lanes_file=lanes_file, account_slot=1) == 0  # no task: frozen as before, no length check
    followup = {"lanes": {"a": ["toy"]}}  # a follow-up checks only its own lanes' tasks
    (tmp_path / "ev-f").mkdir()
    frozen = evaluate.create(tmp_path / "ev-f", set_name="test", eval_id="ev-f", challenges=["toy", "x" * 120],
                             time_limit_s=60, lanes_file=lanes_file, followup=followup, account_slot=1)
    assert frozen["account_slot"] == 1
    assert not (tmp_path / "ev-builtin" / "eval.json").exists()
