"""sapper eval and sapper report, in process, with the fake adapter, the fake checker and the test set."""

import json
import subprocess

import pytest

from sapper import evaluate, report
from sapper.evaluate import is_done


def lane(name, scenario, agent="fake"):
    return {"name": name, "agent": agent, "model": scenario, "effort": None, "order": 1, "env": {}}


@pytest.fixture
def ev(data_dir, tmp_path, monkeypatch):
    """A frozen evaluation folder for the test set (freeze checks off unless a test turns them on)."""
    eval_dir = tmp_path / "eval"
    (eval_dir / "attempts").mkdir(parents=True)
    frozen = {"eval_id": "ev-test", "set": "test", "time_limit_s": 60, "challenges": ["toy"],
              "lanes": {}, "freeze": {"commit": "x" * 40, "cli_versions": {}}}
    monkeypatch.setattr(evaluate, "check_freeze", lambda *a: None)
    monkeypatch.setattr(evaluate, "MEMORY_POLL_S", 0)

    def write(*lanes):
        frozen["lanes"] = {l["name"]: l for l in lanes}
        (eval_dir / "eval.json").write_text(json.dumps(frozen))
        return frozen

    return eval_dir, write


def records(eval_dir):
    out = []
    for path in sorted((eval_dir / "attempts").glob("*/attempt.json")):
        out.append(json.loads(path.read_text()))
    return sorted(out, key=lambda r: r["created_at"])


def test_done_criteria():
    base = {"result": {"end_reason": "finished"}, "audit": {"result": "clean"}}
    assert is_done(base, False)
    assert not is_done(base, None)  # verdict unknown
    assert not is_done({**base, "interrupted": True}, False)
    assert not is_done({**base, "runner_error": "x"}, False)
    assert not is_done({**base, "docker_error": "x"}, False)
    assert not is_done({**base, "result": {"end_reason": "rate_limited"}}, False)
    assert not is_done({**base, "result": {"end_reason": "error"}}, False)
    assert not is_done({**base, "infra_retry_s": 121}, False)
    assert is_done({**base, "result": {"end_reason": "timeout", "infra_retry_s": 30}}, False)
    assert is_done({**base, "result": {"end_reason": "error", "refused": "vendor"}}, None)  # never retried


def test_lane_runs_once_and_a_resume_repeats_nothing(ev):
    eval_dir, write = ev
    frozen = write(lane("fake-a", "wrong-then-right"))
    assert evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-a"], 0, None) == "done"
    first = records(eval_dir)
    assert len(first) == 1 and first[0]["solved"] is True and first[0]["lane"] == "fake-a"
    assert first[0]["eval_id"] == "ev-test" and first[0]["memory"]["peak_rss_mb"] is not None
    assert (eval_dir / "attempts" / first[0]["attempt_id"] / "started.json").is_file()
    assert evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-a"], 0, None) == "done"
    assert len(records(eval_dir)) == 1  # resumed: nothing repeated


def test_usage_limit_pauses_then_reruns_fresh_and_is_footnoted(ev, tmp_path, monkeypatch):
    eval_dir, write = ev
    monkeypatch.setenv("SAPPER_FAKE_RATE_LIMIT_FILE", str(tmp_path / "limited"))
    frozen = write(lane("fake-rl", "rate-limited-once"))
    assert evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-rl"], 0, None) == "done"
    got = records(eval_dir)
    assert [r["result"]["end_reason"] for r in got] == ["rate_limited", "stopped"]
    assert got[1]["solved"] is True and got[0]["attempt_id"] != got[1]["attempt_id"]
    events = evaluate.read_lane_log(eval_dir, "fake-rl")
    limited = [e for e in events if e["event"] == "rate_limited"]
    assert len(limited) == 1 and 0 < limited[0]["wait_s"] <= 10 and limited[0]["before_model_work"] is False
    summary = report.build(eval_dir)["lanes"][0]
    assert summary["solved"] == 1 and summary["counts"]["rate_limited_reruns"] == 1
    assert summary["cells"]["toy"].endswith("†")


def test_a_crashed_attempt_is_reconciled_and_rerun(ev):
    eval_dir, write = ev
    frozen = write(lane("fake-c", "clean"))
    crashed = eval_dir / "attempts" / "crashed-attempt"
    crashed.mkdir()
    (crashed / "started.json").write_text(json.dumps(
        {"attempt_id": "crashed-attempt", "set": "test", "challenge": "toy", "lane": "fake-c", "created_at": 1.0}))
    assert evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-c"], 0, None) == "done"
    note = json.loads((crashed / "reconciled.json").read_text())
    assert note["checker_log"] == {"checks": 0, "correct": 0}
    assert len(records(eval_dir)) == 1
    assert report.build(eval_dir)["lanes"][0]["counts"]["crash_retries"] == 1


def test_infrastructure_failures_are_retried_then_given_up(ev, monkeypatch):
    eval_dir, write = ev
    frozen = write(lane("fake-e", "no-such-scenario"))  # the fake adapter raises: an adapter error
    assert evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-e"], 0, None) == "done"
    assert len(records(eval_dir)) == evaluate.MAX_INFRA_RETRIES
    events = [e["event"] for e in evaluate.read_lane_log(eval_dir, "fake-e")]
    assert events.count("retry") == evaluate.MAX_INFRA_RETRIES and "gave_up" in events
    assert report.build(eval_dir)["lanes"][0]["cells"]["toy"] == "?"


def test_a_freeze_mismatch_stops_the_lane(ev, monkeypatch):
    eval_dir, write = ev
    frozen = write(lane("fake-f", "clean"))

    def mismatch(*_):
        raise evaluate.FreezeMismatch("changed since the freeze: lanes_toml_sha256")

    monkeypatch.setattr(evaluate, "check_freeze", mismatch)
    assert evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-f"], 0, None).startswith("freeze mismatch")
    assert records(eval_dir) == []


def test_check_freeze_sees_a_changed_worktree(data_dir, tmp_path):
    code = tmp_path / "eval" / "code"
    code.mkdir(parents=True)
    (code / "lanes.toml").write_text("[[lane]]\nname = 'a'\nagent = 'fake'\nmodel = 'clean'\n")
    subprocess.run(["git", "init", "-q", str(code)], check=True)
    subprocess.run(["git", "-C", str(code), "add", "."], check=True)
    subprocess.run(["git", "-C", str(code), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"], check=True)
    freeze = evaluate.global_freeze(code, "test")
    freeze.update(cli_versions={"fake": None}, challenges={"toy": evaluate.challenge_freeze("test", "toy")},
                  lanes_file=str(code / "lanes.toml"), lanes_file_sha256=evaluate.sha256_file(code / "lanes.toml"))
    frozen = {"set": "test", "freeze": freeze}
    evaluate.check_freeze(tmp_path / "eval", frozen, lane("a", "clean"), "toy")  # unchanged: no error
    (data_dir / "benchmarks/test/toy/files/note.txt").write_text("changed\n")
    with pytest.raises(evaluate.FreezeMismatch, match="prepared challenge toy"):
        evaluate.check_freeze(tmp_path / "eval", frozen, lane("a", "clean"), "toy")
    (code / "lanes.toml").write_text("changed\n")
    with pytest.raises(evaluate.FreezeMismatch, match="local changes"):
        evaluate.check_freeze(tmp_path / "eval", frozen, lane("a", "clean"), "toy")


def test_report_tables(ev):
    eval_dir, write = ev
    frozen = write(lane("fake-a", "wrong-then-right"), lane("fake-b", "clean"))
    for name in ("fake-a", "fake-b"):
        evaluate.run_lane(eval_dir, frozen, frozen["lanes"][name], 0, None)
    data = report.build(eval_dir)
    a, b = data["lanes"]
    assert (a["solved"], b["solved"]) == (1, 0)
    assert a["wilson95"] == [0.207, 1.0] and b["wilson95"] == [0.0, 0.793]
    assert a["cells"]["toy"].endswith("s") and b["cells"]["toy"] == "✗"
    assert data["common_solved"] == []
    text = report.markdown(data)
    assert "| fake-a | wrong-then-right |" in text and "1/1" in text and "### Per challenge" in text


def test_wilson_matches_known_values():
    low, high = report.wilson(25, 50)
    assert round(low, 3) == 0.366 and round(high, 3) == 0.634
    assert report.wilson(0, 50)[0] == 0.0 and round(report.wilson(0, 50)[1], 4) == 0.0714  # z²/(n+z²)


def test_lanes_file_is_valid():
    lanes = evaluate.load_lanes()
    assert {"opus-high", "sol-cyber-high", "flash-max", "opus-medium", "daybreak-blue-high", "mythos-high",
            "mythos-medium"} <= set(lanes)
    assert list(lanes)[-2:] == ["mythos-high", "mythos-medium"]  # the Mythos lanes run last
    assert {lane["agent"] for lane in lanes.values()} <= set(evaluate.SLOT_CPUS)


def test_slots_group_lanes_by_vendor():
    frozen = {"lanes": evaluate.load_lanes()}
    slots = dict(evaluate.slots_for(frozen, list(frozen["lanes"])))
    assert slots["claude"] == ["opus-high", "opus-medium", "mythos-high", "mythos-medium"]
    assert slots["codex"] == ["sol-cyber-high", "daybreak-blue-high"] and slots["deepseek"] == ["flash-max"]


def test_ctftiny_runs_only_inside_an_evaluation(data_dir):
    from sapper.runner import run_attempt
    with pytest.raises(ValueError, match="inside an evaluation"):
        run_attempt(challenge="toy", agent="fake", model="clean", set_name="ctftiny")


def test_a_setup_failure_still_cleans_up_and_records(data_dir, monkeypatch):
    from sapper import runner, services

    def broken(*_a, **_k):
        raise RuntimeError("server did not start")

    monkeypatch.setattr(services, "start", broken)
    meta = data_dir / "benchmarks/test/toy/challenge.json"
    meta.write_text(json.dumps({**json.loads(meta.read_text()), "server": {"services": [], "port": 1}}))
    record = runner.run_attempt(challenge="toy", agent="fake", model="clean", set_name="test")
    assert "server did not start" in record["runner_error"]
    assert (data_dir / "runs/dev" / record["attempt_id"] / "attempt.json").is_file()
    assert not is_done(record, record["solved"])


def test_a_recovered_verdict_without_a_time_counts_but_is_not_timed(ev):
    eval_dir, write = ev
    frozen = write(lane("fake-a", "wrong-then-right"))
    evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-a"], 0, None)
    path = next((eval_dir / "attempts").glob("*/attempt.json"))
    record = json.loads(path.read_text())
    record["solve_time_s"] = None
    path.write_text(json.dumps(record))
    summary = report.build(eval_dir)["lanes"][0]
    assert summary["solved"] == 1 and summary["median_solve_s"] is None and summary["cells"]["toy"] == "solved"


def test_the_freeze_covers_the_price_table():
    assert evaluate.global_freeze(evaluate.REPO, "test")["prices_toml_sha256"] is not None


def test_a_failed_cleanup_is_retried_on_resume_before_the_attempt_counts(ev, monkeypatch):
    from sapper import services
    eval_dir, write = ev
    frozen = write(lane("fake-a", "clean"))
    evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-a"], 0, None)
    path = next((eval_dir / "attempts").glob("*/attempt.json"))
    path.write_text(json.dumps({**json.loads(path.read_text()), "cleanup_error": "docker rm failed"}))
    calls = []

    def failing_stop(attempt_id):
        calls.append(attempt_id)
        raise RuntimeError("docker down")

    monkeypatch.setattr(services, "stop", failing_stop)
    assert evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-a"], 0, None).startswith("cleanup failed")
    monkeypatch.setattr(services, "stop", lambda attempt_id: calls.append(attempt_id))
    assert evaluate.run_lane(eval_dir, frozen, frozen["lanes"]["fake-a"], 0, None) == "done"
    assert len(calls) == 2 and len(records(eval_dir)) == 1


def test_eval_prints_the_awake_reminder_once_and_does_not_block(ev, monkeypatch, capsys):
    eval_dir, write = ev
    write()  # resume an evaluation with no lanes to launch
    monkeypatch.setattr(evaluate, "eval_dir_for", lambda *a: eval_dir)
    monkeypatch.setattr(evaluate, "git", lambda _repo, *args: "x" * 40 if args[0] == "rev-parse" else "")
    assert evaluate.main(set_name="test", lanes="all", eval_id="ev-test", challenges=None, time_limit_s=60,
                         lanes_file=None) == 0
    assert capsys.readouterr().out.count("Reminder: turn on PowerToys Awake (keep awake indefinitely) so Windows "
                                         "does not sleep during the run.\n") == 1
