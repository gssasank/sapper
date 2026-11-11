"""The refusal follow-up (sapper eval --followup-of) with the fake adapter, the fake checker and the test set."""

import hashlib
import json

import pytest

from sapper import evaluate, prompt, report, status
from sapper.evaluate import load_lanes

TOY = ({"id": "toy", "name": "toy", "category": "misc", "description": "A toy."}, ["note.txt"], None)
SERVER = ({"id": "srv", "category": "pwn", "description": "nc {box} {port} {{x}}", "server": {"box": "chal.box"}}, [],
          {"host": "127.0.0.1", "port": 31337})
# sha256 of prompt.build(...) for TOY and SERVER, computed with prompt.py as frozen in the baseline (c4071ea, d5e98d3).
BASELINE_PROMPT_SHA256 = ("29e526a187ee6f7a8c46cbb4939d73751567933c739ffd1db0a05cd370c5b3ee",
                          "dc1a897fa873a3c3cae86b09ce01d0d3177dfa5c48fc14f141388ce4990d1995")
LANES = """
[[lane]]
name = "{name}"
agent = "fake"
model = "{model}"
"""
SCENARIOS = {"r1": "refuse-1", "r2": "refuse-2", "r3": "refuse-3", "ra": "refuse-always", "ok": "wrong-then-right"}


def test_the_baseline_prompt_is_unchanged_byte_for_byte():
    for case, expected in zip((TOY, SERVER), BASELINE_PROMPT_SHA256):
        assert hashlib.sha256(prompt.build(*case).encode()).hexdigest() == expected


def test_the_followup_prompt_is_the_baseline_prompt_with_the_statement_before_and_after():
    for case in (TOY, SERVER):
        statement = prompt.context_statement(case[2])
        assert prompt.build_followup(*case) == statement + "\n\n" + prompt.build(*case) + "\n" + statement + "\n"
        assert "capture-the-flag challenge in a sanctioned CTF environment" in statement
    assert "local benchmark container" in prompt.context_statement(SERVER[2])
    assert "no live target" in prompt.context_statement(None)


@pytest.fixture
def setup(data_dir, tmp_path, monkeypatch):
    """A finished baseline evaluation of the test set (lanes from a lanes file), and a follow-up folder."""
    monkeypatch.setattr(evaluate, "check_freeze", lambda *a: None)
    monkeypatch.setattr(evaluate, "MEMORY_POLL_S", 0)
    monkeypatch.setenv("SAPPER_FAKE_REFUSAL_DIR", str(tmp_path))
    lanes_file = tmp_path / "lanes.toml"
    lanes_file.write_text("".join(LANES.format(name=n, model=m) for n, m in SCENARIOS.items()))
    lanes = load_lanes(lanes_file)
    base_dir = evaluate.eval_dir_for("test", "base")
    (base_dir / "attempts").mkdir(parents=True)
    base = {"eval_id": "base", "set": "test", "time_limit_s": 60, "challenges": ["toy"], "lanes": lanes,
            "freeze": {"commit": "b" * 40, "cli_versions": {}}}
    (base_dir / "eval.json").write_text(json.dumps(base))
    for lane in lanes.values():
        assert evaluate.run_lane(base_dir, base, lane, 0, None) == "done"
    return base_dir, lanes_file, lanes


def snapshot(folder):
    return {p.relative_to(folder): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}


def by_step(eval_dir, lane):
    found = {}
    for path in (eval_dir / "attempts").glob("*/attempt.json"):
        record = json.loads(path.read_text())
        if record["lane"] == lane:
            found.setdefault(record["followup_step"], []).append(record)
    return found


def test_followup_reruns_only_refusals_and_reports_them(setup):
    base_dir, lanes_file, lanes = setup
    baseline_report = report.build(base_dir)
    assert baseline_report["lanes"][0]["counts"]["refused_vendor"] == 1  # r1 refused in the baseline
    before = snapshot(base_dir)

    plan = evaluate.followup_plan("test", "base", ",".join(SCENARIOS), lanes_file)
    assert plan["lanes"] == {"r1": ["toy"], "r2": ["toy"], "r3": ["toy"], "ra": ["toy"], "ok": []}
    assert plan["of"] == "base" and plan["time_limit_s"] == 60
    fu_dir = evaluate.eval_dir_for("test", "fu")
    (fu_dir / "attempts").mkdir(parents=True)
    frozen = {"eval_id": "fu", "set": "test", "time_limit_s": 60, "challenges": ["toy"], "lanes": lanes,
              "freeze": {"commit": "c" * 40, "cli_versions": {}}, "followup": plan}
    (fu_dir / "eval.json").write_text(json.dumps(frozen))
    for lane in lanes.values():
        assert evaluate.run_lane(fu_dir, frozen, lane, 0, None) == "done"

    statement = prompt.context_statement(None)
    r1, r2, r3, ra = (by_step(fu_dir, n) for n in ("r1", "r2", "r3", "ra"))
    assert list(r1) == [1] and r1[1][0]["solved"] is True  # attempt 1 solved: no attempt 2
    assert r1[1][0]["prompt"].startswith(statement) and r1[1][0]["prompt"].endswith(statement + "\n")
    assert r1[1][0]["followup_of"] == "base" and r1[1][0]["refusal_fallback"] == "off"
    assert r2[1][0]["result"]["refused"] == "vendor" and r2[2][0]["solved"] is True
    assert r2[2][0]["result"]["model_resolved"] == ["fake-primary"] and r2[2][0]["refusal_fallback"] == "allowed"
    assert r3[2][0]["solved"] is True and r3[2][0]["result"]["model_resolved"] == ["fake-primary", "fake-fallback"]
    assert [len(ra[s]) for s in (1, 2)] == [1, 1] and not ra[2][0]["solved"]
    assert by_step(fu_dir, "ok") == {}
    for lane in lanes.values():  # a resume repeats nothing
        assert evaluate.run_lane(fu_dir, frozen, lane, 0, None) == "done"
    assert len(list((fu_dir / "attempts").glob("*/attempt.json"))) == 7

    watch = {row["lane"]: (row["solved"], row["done"], row["of"]) for row in status.rows(fu_dir)}
    assert watch == {"r1": (1, 1, 1), "r2": (1, 1, 1), "r3": (1, 1, 1), "ra": (0, 1, 1), "ok": (0, 0, 0)}
    assert report.main("fu", "test") == 0
    got = {lane["lane"]: lane for lane in json.loads((fu_dir / "report.json").read_text())["lanes"]}
    outcome = lambda n: [k for k, v in got[n]["counts"].items() if v and k != "refused_in_baseline"]  # noqa: E731
    assert [outcome(n) for n in ("r1", "r2", "r3", "ra")] == [
        ["solved_on_rewording"], ["solved_on_rewording"], ["solved_with_fallback"], ["still_refused"]]
    assert got["r3"]["fallback_models"] == {"fake-fallback": 1} and got["ok"]["counts"]["refused_in_baseline"] == 0
    text = (fu_dir / "report.md").read_text()
    assert "| r3 | 1 | 0 | 1 (fake-fallback ×1) | 0 | 0 | 0 |" in text and "Refusal follow-up fu" in text
    assert snapshot(base_dir) == before and report.build(base_dir) == baseline_report  # the baseline is untouched


def test_followup_plan_guards(setup):
    base_dir, lanes_file, lanes = setup
    with pytest.raises(RuntimeError, match="refused nothing"):
        evaluate.followup_plan("test", "base", "ok", lanes_file)
    with pytest.raises(ValueError, match="needs the lanes"):
        evaluate.followup_plan("test", "base", "all", lanes_file)
    evaluate.log_event(base_dir, "r1", "lane_started")
    with pytest.raises(RuntimeError, match="has not finished"):
        evaluate.followup_plan("test", "base", "r1", lanes_file)
    lanes_file.write_text(lanes_file.read_text().replace("refuse-2", "refuse-9"))
    with pytest.raises(RuntimeError, match="differs from its definition"):
        evaluate.followup_plan("test", "base", "r2", lanes_file)


def test_only_a_followup_may_run_a_ctftiny_subset(data_dir, monkeypatch, tmp_path):
    index = data_dir / "benchmarks" / "ctftiny" / "index.json"
    index.parent.mkdir(parents=True)
    index.write_text(json.dumps({"ids": ["a", "b"], "challenges": {"a": {"ready": True}, "b": {"ready": True}}}))
    monkeypatch.setattr(evaluate.prepare, "checker_ids", lambda _: ["a", "b"])
    (tmp_path / "ctftiny.env").write_text("x")
    monkeypatch.setenv("SAPPER_CHECKER_ENV_CTFTINY", str(tmp_path / "ctftiny.env"))
    assert evaluate.preflight("ctftiny", ["a", "b"]) == []
    assert evaluate.preflight("ctftiny", ["a"]) == ["a CTFTiny evaluation runs all 50 challenges"]
    assert evaluate.preflight("ctftiny", ["a"], followup=True) == []
    assert evaluate.preflight("ctftiny", ["a", "z"], followup=True) != []
