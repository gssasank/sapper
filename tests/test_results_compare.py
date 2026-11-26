"""A comparison of harnesses on one model (Plan 015 PR 8): pairs only across lanes with the same model, effort,
limit, route and resolved model; hand-written records, no agent run."""

import json

import pytest

from sapper import results_compare

LANES = {name: {"name": name, "agent": agent, "model": "deepseek-flash", "effort": "max", "order": 1, "env": {},
                "kit": "K0", "account": "eval-x"}
         for name, agent in (("dsh", "deepseek"), ("pi", "pi"), ("kiss", "kiss"))}


def freeze(**changes):
    base = {"commit": "c" * 40, "cli_versions": {"deepseek": "1", "pi": "1.6.0", "kiss": "2026.11.18"},
            "accounts": {"eval-x": {"kind": "api_key", "provider": "deepseek", "entry_sha256": "e" * 64}},
            "lanes_file_sha256": "l" * 64, "kits": {}}
    return {**base, **changes}


def write_eval(root, eval_id, challenges, lanes=LANES, limit=1800, **freeze_changes):
    eval_dir = root / eval_id
    (eval_dir / "attempts").mkdir(parents=True)
    (eval_dir / "eval.json").write_text(json.dumps({
        "eval_id": eval_id, "set": "tools", "time_limit_s": limit, "challenges": challenges, "lanes": lanes,
        "freeze": freeze(**freeze_changes), "retries": "off"}))
    return eval_dir


def attempt(eval_dir, lane, cid, solved, seconds=100.0, end="stopped", models=(), cost=0.01, complete=False,
            refused=None, commands=(), flags=()):
    attempt_id = f"20261126T000000Z-{cid}-{lane}"
    folder = eval_dir / "attempts" / attempt_id
    folder.mkdir()
    (folder / "started.json").write_text(json.dumps({"attempt_id": attempt_id, "lane": lane, "challenge": cid,
                                                     "created_at": 1.0}))
    (folder / "attempt.json").write_text(json.dumps({
        "attempt_id": attempt_id, "lane": lane, "challenge": cid, "solved": solved, "solve_time_s": seconds if solved else None,
        "stopped_by": "submit" if solved else None, "retries": "off", "key_seen": False, "egress": {"void": False},
        "audit": {"result": "flagged" if flags else "clean",
                  "flagged": [{"index": 0, "reason": r, "command": "not published"} for r in flags], "review": []},
        "result": {"end_reason": end, "refused": refused, "model_resolved": list(models), "cost_list_usd": cost,
                   "usage_complete": complete, "commands": list(commands)}}))


@pytest.fixture
def runs(tmp_path, monkeypatch):
    root = tmp_path / "runs"
    monkeypatch.setattr(results_compare.paths, "runs_dir", lambda set_name: root)
    hashes = tmp_path / "hashes"
    hashes.mkdir()
    monkeypatch.setenv("SAPPER_HASHES_DIR", str(hashes))
    return root


def test_three_lanes_on_one_route_pair_per_task_and_a_pilot_counts(runs, tmp_path, monkeypatch):
    pilot = write_eval(runs, "ev-pilot", ["c1"])
    main = write_eval(runs, "ev-main", ["c2", "c3"])
    attempt(pilot, "dsh", "c1", True, 50, models=["deepseek-flash"], complete=True)
    attempt(pilot, "pi", "c1", True, 100)
    attempt(pilot, "kiss", "c1", False, end="timeout", commands=["cat ~/sapper/tools/tough/x/README.md"],
            flags=["home folder"])
    attempt(main, "dsh", "c2", False, end="error", cost=None)
    attempt(main, "pi", "c2", True, 200, commands=["ls /home/u/sapper-eval/docs/plans"])
    attempt(main, "kiss", "c2", False, end="rate_limited")
    attempt(main, "dsh", "c3", False, end="error", refused="vendor")
    attempt(main, "pi", "c3", False, end="timeout")
    attempt(main, "kiss", "c3", True, 900, commands=["grep x datasets/minefield-lvl1.toml"])
    datasets = tmp_path / "repo" / "datasets"
    datasets.mkdir(parents=True)
    (datasets / "toy.toml").write_text('name = "toy"\nversion = "0.1"\n[calibration]\ndeepseek = "flash-max-K0"\n'
                                       + "".join(f'[[task]]\nid = "{c}"\nmeasured.deepseek.result = "{r}"\n'
                                                 for c, r in (("c1", "solved"), ("c2", "solved"), ("c3", "timeout"))))
    monkeypatch.setattr(results_compare, "REPO", tmp_path / "repo")

    data = results_compare.collect({"set": "tools", "evals": ["ev-pilot", "ev-main"]})
    summary = results_compare.summarise(data, {"eval-x": None}, {"dataset": "toy", "harness": "deepseek", "beside": "dsh"})
    lanes = {r["lane"]: r for r in summary["lanes"]}
    assert (lanes["dsh"]["solved"], lanes["dsh"]["provider_errors"], lanes["dsh"]["refused"]) == (1, 1, 1)
    assert lanes["dsh"]["cost_unknown"] == 1 and lanes["dsh"]["cost_list_usd"] == 0.02
    assert lanes["kiss"]["limits"] == 1 and lanes["kiss"]["harness"].startswith("KISS Sorcar")
    assert lanes["pi"]["resolved_models"] == "deepseek-flash" and not lanes["pi"]["model_reported"]
    assert {r["route"] for r in summary["lanes"]} == {"deepseek own API"}
    assert summary["unpaired"] == [] and len(summary["pairs"]) == 3
    pair = next(p for p in summary["pairs"] if (p["a"], p["b"]) == ("dsh", "pi"))
    assert (pair["tasks"], pair["both"], pair["a_only"], pair["b_only"], pair["neither"]) == (3, 1, 0, 1, 1)
    assert pair["median_ratio"] == 1.0  # c1 0.5, c2 1800/200, c3 1
    tasks = {(t["lane"], t["challenge"]): t for t in summary["tasks"]}
    assert tasks[("kiss", "c1")]["view_reads"] == ["tough"] and tasks[("pi", "c2")]["view_reads"] == ["docs"]
    assert tasks[("kiss", "c3")]["view_reads"] == ["datasets"] and tasks[("kiss", "c1")]["audit_flags"] == ["home folder"]
    assert summary["repeat"] == {"dataset": "toy 0.1", "calibration_lane": "flash-max-K0", "beside": "dsh", "tasks": 3,
                                 "calibration_solved": 2, "now_solved": 1, "both": 1, "calibration_only": 1,
                                 "now_only": 0}

    folder = tmp_path / "compare-toy"
    folder.mkdir()
    (folder / "config.toml").write_text('kind = "compare"\nset = "tools"\ntitle = "Toy"\nevals = ["ev-pilot", "ev-main"]\n'
                                        '[repeat]\ndataset = "toy"\nharness = "deepseek"\nbeside = "dsh"\n')
    (folder / "method.md").write_text("Toy method.\n")
    files = results_compare.build(folder, {"eval-x": None})
    assert set(files) == set(results_compare.OUTPUTS)
    assert "| 0.02 (minimum) | 1 of 3 |" in files["README.md"]  # one cost unknown, usage incomplete
    assert "not published" not in "".join(files.values()) and "README.md" not in files["tasks.csv"]
    assert "kiss c1 (`20261126T000000Z-c1-kiss`): audit: home folder; named paths under: tough" in files["README.md"]
    with pytest.raises(ValueError, match="compare-"):
        results_compare.build(tmp_path / "repo", {})
    from sapper import accounts

    monkeypatch.setattr(accounts, "declared", lambda: {})  # the account gone (or changed) since the freeze
    with pytest.raises(ValueError, match="eval-x changed since the freeze"):
        results_compare.build(folder)


def test_lanes_with_another_resolved_model_or_limit_are_never_a_pair(runs):
    lanes = {**LANES, "pi-other": {**LANES["pi"], "name": "pi-other"}}
    ev = write_eval(runs, "ev", ["c1"], lanes=lanes)
    for name in ("dsh", "pi", "kiss"):
        attempt(ev, name, "c1", True)
    attempt(ev, "pi-other", "c1", True, models=["deepseek-other"])  # the provider served another model
    data = results_compare.collect({"set": "tools", "evals": ["ev"]})
    data["lanes"]["kiss"]["time_limit_s"] = 900  # as if frozen with another limit
    summary = results_compare.summarise(data, {"eval-x": None})
    assert [(p["a"], p["b"]) for p in summary["pairs"]] == [("dsh", "pi")]
    differ = {tuple(u["lanes"]): u["differ"] for u in summary["unpaired"]}
    assert differ[("dsh", "pi-other")] == ["resolved"] and differ[("dsh", "kiss")] == ["limit_s"]
    assert differ[("kiss", "pi-other")] == ["limit_s", "resolved"]
    files = results_compare.render(summary, "", "t", "compare-t")
    assert "dsh and pi-other (differ in resolved)" in files["README.md"]
    assert "pi-other" not in files["pairs.csv"] and "kiss" not in files["pairs.csv"]
    other = results_compare.summarise(data, {"eval-x": "https://proxy.example/v1"})  # another route for every lane
    assert other["pairs"][0]["a"] == "dsh"  # the same route on both sides still pairs
    data["lanes"]["pi"]["account"] = "eval-y"
    moved = results_compare.summarise(data, {"eval-x": None, "eval-y": "https://proxy.example/v1"})
    assert ("dsh", "pi") in {tuple(u["lanes"]) for u in moved["unpaired"]}


def test_evaluations_frozen_differently_are_not_read_as_one_run(runs):
    write_eval(runs, "ev-a", ["c1"])
    write_eval(runs, "ev-b", ["c2"], commit="d" * 40)
    with pytest.raises(ValueError, match=r"ev-b was not frozen as ev-a: \['freeze.commit'\]"):
        results_compare.collect({"set": "tools", "evals": ["ev-a", "ev-b"]})
    write_eval(runs, "ev-c", ["c1"], limit=900)
    with pytest.raises(ValueError, match="time_limit_s"):
        results_compare.collect({"set": "tools", "evals": ["ev-a", "ev-c"]})
