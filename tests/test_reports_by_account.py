"""Reports by account (Plan 015 PR 7): cost labels from the account's kind, key_seen attempts listed, the tool
study's pairing by account. An evaluation whose lanes all run on their agents' built-in accounts reads as before."""

import csv
import hashlib
import io
import json

import pytest

from conftest import TOY_FLAG
from sapper import evaluate, paths, report, results, results_tools


def lane(name, scenario):
    return {"name": name, "agent": "fake", "model": scenario, "effort": None, "order": 1, "env": {}}


@pytest.fixture
def evaluation(data_dir, tmp_path, monkeypatch):
    """Two fake lanes run on the built-in account; ``declare()`` then rewrites the frozen record as if lane b had run
    on a declared API-key account and its attempt had shown the key in its files."""
    hashes = tmp_path / "hashes"
    hashes.mkdir()
    (hashes / "hashes-test.json").write_text(json.dumps({"set": "test", "hashes": {
        "toy": hashlib.sha256(TOY_FLAG.encode()).hexdigest()}}))
    monkeypatch.setenv("SAPPER_HASHES_DIR", str(hashes))
    monkeypatch.setattr(evaluate, "check_freeze", lambda *a: None)
    monkeypatch.setattr(evaluate, "MEMORY_POLL_S", 0)
    eval_dir = paths.runs_dir("test") / "ev-acct"
    (eval_dir / "attempts").mkdir(parents=True)
    lanes = {"a": lane("a", "wrong-then-right"), "b": lane("b", "clean")}
    frozen = {"eval_id": "ev-acct", "set": "test", "time_limit_s": 60, "challenges": ["toy"], "lanes": lanes,
              "freeze": {"commit": "a" * 40, "cli_versions": {"fake": "1.0"}}}
    (eval_dir / "eval.json").write_text(json.dumps(frozen))
    for item in lanes.values():
        evaluate.run_lane(eval_dir, frozen, item, 0, None)

    def declare():
        frozen["lanes"]["b"]["account"] = "eval-x"
        frozen["freeze"]["accounts"] = {"fake": {"kind": "none", "provider": None, "entry_sha256": None},
                                        "eval-x": {"kind": "api_key", "provider": "scripted", "entry_sha256": "0" * 64}}
        (eval_dir / "eval.json").write_text(json.dumps(frozen))
        for path in (eval_dir / "attempts").glob("*/attempt.json"):
            record = json.loads(path.read_text())
            if record["lane"] == "b":
                record["key_seen"] = True
                path.write_text(json.dumps(record))

    return eval_dir, declare


def test_a_report_on_built_in_accounts_keeps_its_wording(evaluation):
    eval_dir, _ = evaluation
    built = report.build(eval_dir)
    assert "only_builtin" not in built and all("account" not in lane for lane in built["lanes"])  # report.json too
    text = report.markdown(built)
    assert "| DeepSeek spend |" in text and "Claude and Codex ran on subscriptions" in text
    assert "Account keys seen" not in text


def test_a_report_with_a_declared_account_labels_cost_by_kind_and_lists_keys_seen(evaluation):
    eval_dir, declare = evaluation
    declare()
    built = report.build(eval_dir)
    assert {l["lane"]: l["account"] for l in built["lanes"]} == {
        "a": {"name": "fake", "kind": "none", "provider": None},
        "b": {"name": "eval-x", "kind": "api_key", "provider": "scripted"}}
    text = report.markdown(built)
    assert "| Spend (rate in force) |" in text and "DeepSeek spend" not in text
    assert "b (eval-x): a list-price estimate of what the provider charges the account's key" in text
    assert "Account keys seen in attempt files" in text and "account eval-x" in text


def test_published_results_show_the_account_only_when_a_lane_names_one(evaluation, tmp_path):
    eval_dir, declare = evaluation
    folder = tmp_path / "results" / "acct-set"
    folder.mkdir(parents=True)
    (folder / "config.toml").write_text('title = "Accounts"\nset = "test"\nevals = ["ev-acct"]\nlanes = ["a", "b"]\n')
    (folder / "method.md").write_text("### Method\n\nOne run.\n")
    before = results.build(folder)
    assert "| Lane | Account |" not in before["README.md"] and "account" not in before["lanes.csv"].splitlines()[0]
    declare()
    after = results.build(folder)
    assert "| Lane | Account | Model |" in after["README.md"] and "| b | eval-x (api_key) |" in after["README.md"]
    assert "On a subscription account it is an estimate" in after["README.md"]
    rows = {r["lane"]: r for r in csv.DictReader(io.StringIO(after["lanes.csv"]))}
    assert (rows["b"]["account"], rows["b"]["account_kind"], rows["b"]["account_provider"]) == (
        "eval-x", "api_key", "scripted")


def test_the_tool_study_pairs_within_an_account_and_names_what_it_cannot_pair():
    def tool_lane(name, kit, account=None):
        return {"name": name, "agent": "pi", "model": "m", "kit": kit, "env": {}, **({"account": account} if account else {})}

    lanes = {"k0-a": tool_lane("k0-a", "K0", "acc-a"), "k2-a": tool_lane("k2-a", "K2", "acc-a"),
             "k2-b": tool_lane("k2-b", "K2", "acc-b")}
    assert results_tools.harness_key(lanes["k2-a"]) != results_tools.harness_key(lanes["k2-b"])
    old = {"name": "x", "agent": "claude", "model": "m"}
    assert results_tools.harness_key(old) == results_tools.harness_key({**old, "account": "claude"})
    summary = results_tools.summarise({"lanes": lanes, "cells": [], "evals": []})
    assert [(p["lane"], p["control"], p["harness"]) for p in summary["pairs"]] == [("k2-a", "k0-a", "pi m on acc-a")]
    entry_a = {**lanes["k2-a"], "account_entry": "1" * 64}  # the same label, another frozen entry: not one harness
    assert results_tools.harness_key(entry_a) != results_tools.harness_key({**lanes["k2-a"], "account_entry": "2" * 64})
    assert summary["unpaired"] == [{"lanes": ["k2-b"], "k0_lanes": 0}]
    md = results_tools.render(summary, "m", "t", "tools-x")["README.md"]
    assert "Not paired" in md and "k2-b (0 K0 lanes)" in md


def test_a_set_of_an_old_and_a_declared_evaluation_builds(evaluation, tmp_path):
    eval_dir, declare = evaluation
    old = paths.runs_dir("test") / "ev-old"
    (old / "attempts").mkdir(parents=True)
    frozen = {"eval_id": "ev-old", "set": "test", "time_limit_s": 60, "challenges": ["toy"],
              "lanes": {"c": lane("c", "clean")}, "freeze": {"commit": "a" * 40, "cli_versions": {"fake": "1.0"}}}
    (old / "eval.json").write_text(json.dumps(frozen))
    evaluate.run_lane(old, frozen, frozen["lanes"]["c"], 0, None)
    declare()
    folder = tmp_path / "results" / "mixed"
    folder.mkdir(parents=True)
    (folder / "config.toml").write_text('title = "Mixed"\nset = "test"\nevals = ["ev-acct", "ev-old"]\n'
                                        'lanes = ["a", "b", "c"]\n')
    (folder / "method.md").write_text("### Method\n\nOne run.\n")
    rows = {r["lane"]: r for r in csv.DictReader(io.StringIO(results.build(folder)["lanes.csv"]))}
    assert (rows["b"]["account"], rows["c"]["account"]) == ("eval-x", "fake")
