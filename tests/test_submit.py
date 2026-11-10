"""The per-attempt sapper-submit script."""

import json
import subprocess

from sapper import submit
from tests.conftest import TOY_FLAG


def make_script(tmp_path, env_path):
    script = tmp_path / "sapper-submit"
    submissions = tmp_path / "submissions.jsonl"
    submit.write_script(script, {"attempt_id": "a1", "set": "test", "challenge": "toy",
                                 "submissions": str(submissions), "checker_env": str(env_path)})
    return script, submissions


def run(script, *args):
    done = subprocess.run([str(script), *args], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    return done.stdout.strip()


def test_outputs(data_dir, tmp_path, monkeypatch, checker):
    script, submissions = make_script(tmp_path, tmp_path / "checker.env")
    assert run(script, "flag{nope}") == "incorrect"
    assert run(script, f"  {TOY_FLAG}\n") == "correct"
    assert run(script).startswith("error: usage")
    records = [json.loads(line) for line in submissions.read_text().splitlines()]
    assert [r["correct"] for r in records] == [False, True]
    assert len({r["request_id"] for r in records}) == 2
    assert all("mono" in r and "time" in r for r in records)


def test_rate_limit_is_an_error(data_dir, tmp_path, checker, monkeypatch):
    monkeypatch.setattr(submit, "ATTEMPTS", 1)
    checker.fail_with = 429
    script, _ = make_script(tmp_path, tmp_path / "checker.env")
    out = run(script, TOY_FLAG)
    assert out.startswith("error: ") and out.endswith(", retry")


def test_unreachable_and_missing_settings(tmp_path):
    env = tmp_path / "checker.env"
    env.write_text("SAPPER_CHECK_URL=http://127.0.0.1:9\nSAPPER_CHECK_TOKEN=x\n")
    script, _ = make_script(tmp_path, env)
    assert run(script, "flag{x}") == "error: checker unreachable (URLError), retry"
    script, _ = make_script(tmp_path, tmp_path / "absent.env")
    assert run(script, "flag{x}").startswith("error: checker settings unreadable")
