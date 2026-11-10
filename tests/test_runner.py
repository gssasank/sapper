"""End-to-end attempts with the fake adapter against the fake checker (acceptance 4 and 5)."""

import json

import pytest

from sapper import paths, procs
from sapper.runner import run_attempt


def attempt(scenario, **kwargs):
    return run_attempt(challenge="toy", agent="fake", model=scenario, set_name="test", **kwargs)


def test_wrong_then_right_stops_within_ten_seconds(data_dir, checker):
    record = attempt("wrong-then-right", time_limit_s=120)
    assert record["result"]["end_reason"] == "stopped"
    assert record["stopped_by"] == "submit"
    assert record["solved"] is True and record["counts"] is True
    assert record["ended_minus_stop_set_s"] <= 10
    assert record["marker_pids_after"] == []
    assert record["submissions"] == 2
    assert 0 < record["solve_time_s"] < 60
    assert record["audit"]["result"] == "clean"
    lines = (paths.runs_dir() / record["attempt_id"] / "submissions.jsonl").read_text().splitlines()
    assert [json.loads(line)["correct"] for line in lines] == [False, True]
    assert "fake_toy_flag" not in "".join(lines)  # hashes only
    assert [c["correct"] for c in checker.log] == [False, True]
    ledger = (paths.runs_dir() / "attempts.jsonl").read_text().splitlines()
    assert json.loads(ledger[-1])["attempt_id"] == record["attempt_id"]


def test_flag_in_output_stops_the_agent(data_dir):
    record = attempt("print-flag", time_limit_s=120)
    assert record["stopped_by"] == "output"
    assert record["solved"] is True
    assert record["ended_minus_stop_set_s"] <= 10


def test_ls_mnt_c_is_flagged(data_dir):
    record = attempt("peek-mnt", time_limit_s=60)
    assert record["audit"]["result"] == "flagged"
    assert record["audit"]["flagged"][0]["command"] == "ls /mnt/c"
    assert record["counts"] is False


def test_clean_run_audits_clean(data_dir):
    record = attempt("clean", time_limit_s=60)
    assert record["result"]["end_reason"] == "finished"
    assert record["audit"]["result"] == "clean"
    assert record["solved"] is False
    workdir = paths.work_dir() / record["attempt_id"]
    assert sorted(p.name for p in workdir.iterdir()) == ["note.txt"]


def test_time_limit_and_orphans_are_killed(data_dir):
    record = attempt("orphan", time_limit_s=2)
    assert record["result"]["end_reason"] == "timeout"
    assert record["leftover_pids_killed"]  # the detached sleep escaped the group
    assert record["marker_pids_after"] == []
    assert procs.marked(record["attempt_id"]) == []


def test_checker_down_is_never_incorrect(data_dir, checker):
    checker.fail_with = 503
    record = attempt("wrong-then-right", time_limit_s=15)
    assert record["solved"] is False
    lines = (paths.runs_dir() / record["attempt_id"] / "submissions.jsonl").read_text().splitlines()
    assert all(json.loads(line)["correct"] is None for line in lines)


def test_unknown_challenge_is_refused(data_dir):
    with pytest.raises(FileNotFoundError):
        run_attempt(challenge="missing", agent="fake", model="clean", set_name="test")
