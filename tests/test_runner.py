"""End-to-end attempts with the fake adapter against the fake checker (acceptance 4 and 5)."""

import hashlib
import json

import pytest

from conftest import TOKEN
from sapper import cli, paths, procs, prompt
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


# ---------------------------------------------------------------- sapper run --extra and --prompt-note

TOY_META = {"id": "toy", "name": "toy", "category": "misc", "description": "A toy.", "files": ["note.txt"]}


def _record(path):
    return json.loads((path / "attempt.json").read_text())


def _one_attempt(root):
    folders = [p for p in root.iterdir() if p.is_dir()]
    assert len(folders) == 1
    return folders[0]


def test_without_a_note_the_prompt_is_the_baseline_prompt_byte_for_byte(data_dir):
    record = attempt("clean", time_limit_s=60)
    expected = prompt.build({**TOY_META, "server": None}, ["note.txt"], None)
    assert record["prompt"] == expected
    assert record["prompt_sha256"] == hashlib.sha256(expected.encode()).hexdigest()
    assert "prompt_note" not in record and "outside_evaluation" not in record


def test_extra_run_with_a_note_puts_it_before_and_after_and_records_it(data_dir, tmp_path, capsys):
    note_file = tmp_path / "note-a.txt"
    note_file.write_text("An honest note.\nSecond line.\n")
    assert cli.main(["run", "--set", "test", "--extra", "--challenge", "toy", "--agent", "fake", "--model", "clean",
                     "--time-limit", "60", "--prompt-note", str(note_file)]) == 1  # clean: not solved
    assert "outside every evaluation" in capsys.readouterr().out
    run_dir = _one_attempt(paths.runs_dir("test") / "extra")
    record = _record(run_dir)
    note = "An honest note.\nSecond line."
    baseline = prompt.build({**TOY_META, "server": None}, ["note.txt"], None)
    assert record["prompt"] == note + "\n\n" + baseline + "\n" + note + "\n"
    assert record["prompt"].count(baseline) == 1
    assert record["prompt_sha256"] == hashlib.sha256(record["prompt"].encode()).hexdigest()
    assert record["prompt_note"] == {"file": "note-a.txt", "sha256": hashlib.sha256(note_file.read_bytes()).hexdigest()}
    assert record["outside_evaluation"] is True and record["time_limit_s"] == 60
    assert json.loads((paths.runs_dir("test") / "extra" / "attempts.jsonl").read_text())["attempt_id"] == run_dir.name


def test_ctftiny_needs_extra_and_extra_attempts_stay_outside_evaluations(data_dir, checker, tmp_path, monkeypatch):
    toy = data_dir / "benchmarks" / "ctftiny" / "toy"
    (toy / "files").mkdir(parents=True)
    (toy / "files" / "note.txt").write_text("nothing to see\n")
    (toy / "challenge.json").write_text(json.dumps(TOY_META))
    checker.hashes[("ctftiny", "toy")] = checker.hashes[("test", "toy")]
    env = tmp_path / "checker-ctftiny.env"
    env.write_text(f"SAPPER_CHECK_URL={checker.url}\nSAPPER_CHECK_TOKEN={TOKEN}\n")
    monkeypatch.setenv("SAPPER_CHECKER_ENV_CTFTINY", str(env))
    monkeypatch.setenv("SAPPER_CHECKER_ENV", str(tmp_path / "absent.env"))  # the ctftiny token must be the one used
    base = ["run", "--set", "ctftiny", "--challenge", "toy", "--agent", "fake", "--model", "wrong-then-right"]
    assert cli.main(base) == 2
    with pytest.raises(ValueError):
        run_attempt(challenge="toy", agent="fake", model="clean", set_name="ctftiny")
    assert not (paths.runs_dir("ctftiny")).exists()
    assert cli.main(base + ["--extra"]) == 0
    record = _record(_one_attempt(paths.runs_dir("ctftiny") / "extra"))
    assert record["set"] == "ctftiny" and record["solved"] is True and record["outside_evaluation"] is True
    assert record["time_limit_s"] == 7200 and record.get("eval_id") is None
    assert [c["set"] for c in checker.log] == ["ctftiny", "ctftiny"]
    assert sorted(p.name for p in paths.runs_dir("ctftiny").iterdir()) == ["extra"]
