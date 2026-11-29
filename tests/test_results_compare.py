"""A comparison of harnesses on one model (Plan 015 PR 8): pairs only across lanes with the same model, effort,
limit, route and resolved model; hand-written records, no agent run."""

import hashlib
import json

import pytest

from sapper import results_compare
from sapper.results import Leak

LANES = {name: {"name": name, "agent": agent, "model": "deepseek-flash", "effort": "max", "order": 1, "env": {},
                "kit": "K0", "account": "eval-x"}
         for name, agent in (("dsh", "deepseek"), ("pi", "pi"), ("kiss", "kiss"))}


def freeze(**changes):
    base = {"commit": "c" * 40, "cli_versions": {"deepseek": "1", "pi": "1.6.0",
                                                 "kiss": "2026.11.18 (lock 35d49487ca38; without composio, srt)"},
            "accounts": {"eval-x": {"kind": "api_key", "provider": "deepseek", "entry_sha256": "e" * 64}},
            "lanes_file_sha256": "l" * 64, "kits": {}}
    return {**base, "prices_toml_sha256": "p" * 64, "uv_lock_sha256": "u" * 64, "toolkit_uv_lock_sha256": "t" * 64,
            "prompt_sha256": "q" * 64, "benchmark_revision": "r", **changes}


def write_eval(root, eval_id, challenges, lanes=LANES, limit=1800, **freeze_changes):
    eval_dir = root / eval_id
    (eval_dir / "attempts").mkdir(parents=True)
    (eval_dir / "eval.json").write_text(json.dumps({
        "eval_id": eval_id, "set": "tools", "time_limit_s": limit, "challenges": challenges, "lanes": lanes,
        "freeze": freeze(**freeze_changes), "retries": "off"}))
    return eval_dir


def attempt(eval_dir, lane, cid, solved, seconds=100.0, end="stopped", models=(), cost=0.01, complete=False,
            refused=None, commands=(), flags=(), review=(), spend=None):
    attempt_id = f"20261126T000000Z-{cid}-{lane}"
    folder = eval_dir / "attempts" / attempt_id
    folder.mkdir()
    (folder / "started.json").write_text(json.dumps({"attempt_id": attempt_id, "lane": lane, "challenge": cid,
                                                     "created_at": 1.0}))
    (folder / "attempt.json").write_text(json.dumps({
        "attempt_id": attempt_id, "lane": lane, "challenge": cid, "solved": solved, "solve_time_s": seconds if solved else None,
        "stopped_by": "submit" if solved else None, "retries": "off", "key_seen": False, "egress": {"void": False},
        "audit": {"result": "flagged" if flags else "clean",
                  "flagged": [{"index": 0, "reason": r, "command": "not published"} for r in flags],
                  "review": [{"index": 0, "reason": r, "command": "not published"} for r in review]},
        "result": {"end_reason": end, "refused": refused, "model_resolved": list(models), "cost_list_usd": cost, "spend_usd": spend,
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
    attempt(pilot, "dsh", "c1", True, 50, models=["deepseek-flash"], complete=True, spend=0.005)
    attempt(pilot, "pi", "c1", True, 100)
    attempt(pilot, "kiss", "c1", False, end="timeout", commands=["cat ~/sapper/tools/tough/x/README.md"],
            flags=["web address secret-host.example"], review=["home folder"])
    attempt(main, "dsh", "c2", False, end="error", cost=None)
    attempt(main, "pi", "c2", True, 200, commands=["ls /home/u/sapper-eval/docs/plans"])
    attempt(main, "kiss", "c2", False, end="rate_limited")
    attempt(main, "dsh", "c3", False, end="error", refused="vendor", commands=["cd ~/sapper && cat docs/plans/x.md"])
    attempt(main, "pi", "c3", False, end="timeout")
    attempt(main, "kiss", "c3", True, 900, commands=["grep x datasets/minefield-lvl1.toml"])
    datasets = tmp_path / "repo" / "datasets"
    datasets.mkdir(parents=True)
    (datasets / "toy.toml").write_text('name = "toy"\nversion = "0.1"\n[calibration]\ndeepseek = "flash-max-K0"\n'
                                       + "".join(f'[[task]]\nid = "{c}"\nmeasured.deepseek.result = "{r}"\n'
                                                 for c, r in (("c1", "solved"), ("c2", "solved"), ("c3", "none"))))
    monkeypatch.setattr(results_compare, "REPO", tmp_path / "repo")

    data = results_compare.collect({"set": "tools", "evals": ["ev-pilot", "ev-main"]})
    summary = results_compare.summarise(data, {"eval-x": None}, {"dataset": "toy", "harness": "deepseek", "beside": "dsh"})
    lanes = {r["lane"]: r for r in summary["lanes"]}
    assert (lanes["dsh"]["solved"], lanes["dsh"]["errors"], lanes["dsh"]["refused"]) == (1, 1, 1)
    assert lanes["dsh"]["cost_unknown"] == 1 and lanes["dsh"]["cost_list_usd"] == 0.02 and lanes["dsh"]["cost_minimum"]
    assert lanes["kiss"]["cli_version"] == "2026.11.18 (without composio, srt)"  # no lock hash
    assert (lanes["pi"]["spend_usd"], lanes["pi"]["spend_unknown"]) == (None, 3)  # none recorded: not 0
    assert lanes["kiss"]["limits"] == 1 and lanes["kiss"]["harness"].startswith("KISS Sorcar")
    assert lanes["pi"]["resolved_models"] == "deepseek-flash"
    assert {r["route"] for r in summary["lanes"]} == {"deepseek own API"}
    assert summary["unpaired"] == [] and len(summary["pairs"]) == 3
    pair = next(p for p in summary["pairs"] if (p["a"], p["b"]) == ("dsh", "pi"))
    assert (pair["tasks"], pair["both"], pair["a_only"], pair["b_only"], pair["neither"]) == (2, 1, 0, 0, 1)
    assert pair["left_out"] == ["c2"] and pair["median_ratio"] == 0.75  # c2: dsh ended on an error; c1 0.5, c3 1
    pi_kiss = next(p for p in summary["pairs"] if (p["a"], p["b"]) == ("pi", "kiss"))
    assert pi_kiss["left_out"] == ["c2"]  # c2: kiss ended on a usage limit
    tasks = {(t["lane"], t["challenge"]): t for t in summary["tasks"]}
    assert tasks[("kiss", "c1")]["view_reads"] == ["tough", "checkout"]
    assert tasks[("pi", "c2")]["view_reads"] == ["docs", "checkout"]
    assert tasks[("dsh", "c3")]["view_reads"] == ["checkout"]  # a relative path inside a home checkout
    for command, classes in (("cat /tmp/home/alex/sapper/local.txt", []), ("cat $HOME/sapper-eval/x", ["checkout"]),
                             ("S=/home/u/sapper; ls $S", ["checkout"]), ("ls '~/sapper'", ["checkout"]),
                             ("cat </home/u/sapper/x", ["checkout"]), ("ls >~/sapper/out", ["checkout"]),
                             ("echo `~/sapper/bin/tool`", ["checkout"]),  # right after the backtick
                             # Known over-listing (pattern matching, not shell parsing): both paths are under /tmp.
                             ("cat '/tmp/x>/home/u/sapper/x'", ["checkout"]),
                             ("cat /tmp/`printf x`/home/u/sapper/x", ["checkout"])):
        assert results_compare.view_reads({"result": {"commands": [command]}}) == classes, command
    assert tasks[("kiss", "c3")]["view_reads"] == ["datasets"]
    assert tasks[("kiss", "c1")]["audit_flags"] == ["web address"]  # the host is not published
    assert tasks[("kiss", "c1")]["audit_review"] == ["home folder"]
    assert (lanes["dsh"]["spend_usd"], lanes["dsh"]["spend_unknown"]) == (0.005, 2)
    assert summary["repeat"] == {"dataset": "toy 0.1", "calibration_lane": "flash-max-K0", "beside": "dsh", "tasks": 2,
                                 "calibration_solved": 2, "now_solved": 1, "both": 1, "calibration_only": 1,
                                 "now_only": 0}  # c3 was not measured then: left out

    folder = tmp_path / "compare-toy"
    folder.mkdir()
    (folder / "config.toml").write_text('kind = "compare"\nset = "tools"\ntitle = "Toy"\nevals = ["ev-pilot", "ev-main"]\n'
                                        '[repeat]\ndataset = "toy"\nharness = "deepseek"\nbeside = "dsh"\n')
    (folder / "method.md").write_text("Toy method.\n")
    (folder / "config.toml").write_text((folder / "config.toml").read_text().replace(
        'title = "Toy"\n', 'title = "Toy"\nnote = "Read this first."\n'))
    files = results_compare.build(folder, {"eval-x": None})
    assert files["README.md"].index("Read this first.") < files["README.md"].index("## Lanes")
    assert set(files) == set(results_compare.OUTPUTS)
    assert "| 0.02 (minimum) | 0.005 (minimum) (2 unknown) | 1 of 3 |" in files["README.md"]  # spend cut too
    assert "| 0.03 (minimum) | – | 0 of 3 |" in files["README.md"]  # Pi: no spend recorded
    assert "not published" not in "".join(files.values()) and "README.md" not in files["tasks.csv"]
    assert "kiss c1 (`20261126T000000Z-c1-kiss`): audit: web address; audit review: home folder; named paths under: " \
        "tough, checkout" in files["README.md"]
    assert "secret-host" not in "".join(files.values()) and "35d49487ca38" not in "".join(files.values())
    assert "e" * 64 not in "".join(files.values())  # the account entry hash stays private
    assert ",0.02,True,1,0.005,2," in files["lanes.csv"] and ",True,0,,3," in files["lanes.csv"] and '"cost_minimum": true' in files["summary.json"]
    with pytest.raises(ValueError, match="compare-"):
        results_compare.build(tmp_path / "repo", {})
    (folder / "method.md").write_text("Toy method with " + "flag" + "{not-a-real-one}.\n")  # the gates still run
    with pytest.raises(Leak, match="flag-shaped"):
        results_compare.build(folder, {"eval-x": None})
    (folder / "method.md").write_text("Toy method with canary-token-123.\n")
    (tmp_path / "hashes" / "hashes-tools.json").write_text(json.dumps(
        {"hashes": {"t": hashlib.sha256(b"canary-token-123").hexdigest()}}))
    with pytest.raises(Leak, match="flag hash"):
        results_compare.build(folder, {"eval-x": None})
    (folder / "method.md").write_text("Toy method.\n")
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
    table = files["README.md"].split("## Pairs")[1].split("Not paired")[0]
    assert "| dsh | pi |" in table and "pi-other" not in table and "kiss" not in table
    other = results_compare.summarise(data, {"eval-x": "https://proxy.example/v1"})  # another route for every lane
    assert other["pairs"][0]["a"] == "dsh"  # the same route on both sides still pairs
    data["lanes"]["pi"]["account"] = "eval-y"
    moved = results_compare.summarise(data, {"eval-x": None, "eval-y": "https://proxy.example/v1"})
    assert ("dsh", "pi") in {tuple(u["lanes"]) for u in moved["unpaired"]}


def test_lanes_whose_models_swap_between_tasks_are_never_a_pair(runs):
    lanes = {n: LANES[n] for n in ("dsh", "pi")}
    pilot = write_eval(runs, "ev-p", ["c1"], lanes=lanes)
    main = write_eval(runs, "ev-m", ["c2"], lanes=lanes)
    attempt(pilot, "dsh", "c1", True, models=["model-a"])
    attempt(pilot, "pi", "c1", True, models=["model-b"])
    attempt(main, "dsh", "c2", True, models=["model-b"])
    attempt(main, "pi", "c2", True, models=["model-a"])  # the same set of models per lane, never the same per task
    summary = results_compare.summarise(results_compare.collect({"set": "tools", "evals": ["ev-p", "ev-m"]}),
                                        {"eval-x": None})
    assert summary["pairs"] == [] and summary["unpaired"] == [{"lanes": ["dsh", "pi"], "differ": ["resolved"]}]
    files = results_compare.render(summary, "", "t", "compare-t")
    assert files["pairs.csv"].strip() == "a,b,tasks,both,a_only,b_only,neither,median_ratio,left_out"
    assert "| dsh | pi |" not in files["README.md"]


def test_an_untimed_solve_stays_out_of_the_times_and_a_route_is_published_without_its_query(runs):
    ev = write_eval(runs, "ev", ["c1", "c2"], lanes={n: LANES[n] for n in ("dsh", "pi")})
    attempt(ev, "dsh", "c1", True, None)
    attempt(ev, "dsh", "c2", True, 30)
    attempt(ev, "pi", "c1", True, 60)
    attempt(ev, "pi", "c2", True, 0.049)  # rounds to 0.0 when published, still a valid ratio
    summary = results_compare.summarise(results_compare.collect({"set": "tools", "evals": ["ev"]}),
                                        {"eval-x": "https://user:pw@proxy.example:8443/v1?token=abc"})
    dsh = next(r for r in summary["lanes"] if r["lane"] == "dsh")
    assert (dsh["median_capped_s"], dsh["untimed_solves"]) == (30.0, 1)
    assert summary["pairs"][0]["median_ratio"] == round(30 / 0.049, 3)  # c2 only, at the recorded precision
    files = results_compare.render(summary, "", "t", "compare-t")
    published = {(t["lane"], t["challenge"]): t["capped_s"] for t in json.loads(files["summary.json"])["tasks"]}
    assert published[("pi", "c2")] == 0.0 and "pi,c2,20261126T000000Z-c2-pi,True,False,0.0," in files["tasks.csv"]
    assert dsh["route"] == "deepseek https://proxy.example:8443"  # the origin only
    assert results_compare.endpoint_label("https://u:p@[::1]:8443/v1?k=x") == "https://[::1]:8443"
    assert results_compare.cli_label("pi", "1 (lock ab; x)") == "1 (lock ab; x)"
    assert results_compare.cli_label("kiss", "2026.11.18 (lock ab12; without composio, srt)") \
        == "2026.11.18 (without composio, srt)"


def test_an_evaluation_on_a_second_account_slot_says_so(runs):
    ev = write_eval(runs, "ev", ["c1"], lanes={n: LANES[n] for n in ("dsh", "pi")})
    frozen = json.loads((ev / "eval.json").read_text())
    for name in ("dsh", "pi"):
        attempt(ev, name, "c1", True)
    summary = results_compare.summarise(results_compare.collect({"set": "tools", "evals": ["ev"]}), {"eval-x": None})
    assert "could share" not in results_compare.render(summary, "", "t", "compare-t")["README.md"]
    assert "account_slot" not in summary["evals"][0]
    (ev / "eval.json").write_text(json.dumps({**frozen, "account_slot": 1}))
    summary = results_compare.summarise(results_compare.collect({"set": "tools", "evals": ["ev"]}), {"eval-x": None})
    readme = results_compare.render(summary, "## Own heading\n\nText.", "t", "compare-t")["README.md"]
    note = "- ev ran on slot 1 of its account's lock (`--account-slot`): it could share its account with another"
    assert note in readme and "one spending cap (cap_usd)" in readme
    assert readme.index("## Method") < readme.index(note) < readme.index("## Own heading")  # under the generated one


def test_a_void_attempt_leaves_the_pair_and_the_solved_count(runs, tmp_path, monkeypatch):
    datasets = tmp_path / "repo" / "datasets"
    datasets.mkdir(parents=True)
    (datasets / "toy.toml").write_text('name = "toy"\nversion = "0.1"\n[calibration]\ndeepseek = "flash-max-K0"\n'
                                       '[[task]]\nid = "c1"\nmeasured.deepseek.result = "solved"\n'
                                       '[[task]]\nid = "c2"\nmeasured.deepseek.result = "solved"\n')
    monkeypatch.setattr(results_compare, "REPO", tmp_path / "repo")
    ev = write_eval(runs, "ev", ["c1", "c2"], lanes={n: LANES[n] for n in ("dsh", "pi")})
    for name in ("dsh", "pi"):
        attempt(ev, name, "c1", True, 10)
    attempt(ev, "dsh", "c2", True, 20)
    attempt(ev, "pi", "c2", True, 30)
    record = ev / "attempts" / "20261126T000000Z-c2-dsh" / "attempt.json"
    record.write_text(json.dumps({**json.loads(record.read_text()), "egress": {"void": True}, "egress_rerun": True}))
    summary = results_compare.summarise(results_compare.collect({"set": "tools", "evals": ["ev"]}), {"eval-x": None})
    lanes = {r["lane"]: r for r in summary["lanes"]}
    assert (lanes["dsh"]["solved"], lanes["dsh"]["void"], lanes["pi"]["solved"]) == (1, 1, 2)
    assert lanes["dsh"]["median_capped_s"] == 10.0  # the void solve (20 s) is not timed
    assert results_compare.repeat_of({"dataset": "toy", "harness": "deepseek", "beside": "dsh"},
                                     {"dsh": {c["challenge"]: c for c in summary["tasks"] if c["lane"] == "dsh"}}
                                     )["tasks"] == 1  # c2 is void: not in the repeat
    assert (summary["pairs"][0]["tasks"], summary["pairs"][0]["left_out"]) == (1, ["c2"])
    readme = results_compare.render(summary, "", "t", "compare-t")["README.md"]
    assert "| 1 | 1 | 0 | 0 | 0 | 1.0 | c2 |" in readme and "A task leaves a pair when" in readme
    tasks_csv = results_compare.render(summary, "", "t", "compare-t")["tasks.csv"]
    assert tasks_csv.splitlines()[0].startswith("lane,challenge,attempt_id,solved,void,")
    assert "dsh,c2,20261126T000000Z-c2-dsh,True,True," in tasks_csv


def test_a_set_aside_ruling_leaves_the_attempt_out_like_a_void_one(runs):
    ev = write_eval(runs, "ev", ["c1", "c2"], lanes={n: LANES[n] for n in ("dsh", "pi")})
    for name in ("dsh", "pi"):
        attempt(ev, name, "c1", True, 10)
        attempt(ev, name, "c2", True, 20)
    data = results_compare.collect({"set": "tools", "evals": ["ev"]})
    ruling = [{"lane": "dsh", "challenge": "c2", "reason": "Shared cache."}]
    summary = results_compare.summarise(data, {"eval-x": None}, None, ruling)
    lanes = {r["lane"]: r for r in summary["lanes"]}
    assert (lanes["dsh"]["solved"], lanes["dsh"]["void"], lanes["pi"]["solved"]) == (1, 1, 2)
    assert summary["pairs"][0]["left_out"] == ["c2"] and summary["set_aside"][0]["challenge"] == "c2"
    files = results_compare.render(summary, "", "t", "compare-t")
    assert "## Set aside by hand ruling" in files["README.md"] and "- dsh c2: Shared cache." in files["README.md"]
    assert "dsh,c2,20261126T000000Z-c2-dsh,True,True,True," in files["tasks.csv"]
    assert "void (by the egress check) or set aside by a hand ruling" in files["README.md"]
    again = results_compare.summarise(data, {"eval-x": None})  # the collected data was not changed by the ruling
    assert {r["lane"]: r["solved"] for r in again["lanes"]} == {"dsh": 2, "pi": 2}
    assert "set_aside" not in again and "set_aside" not in again["tasks"][0]  # no ruling: no new field
    assert "set_aside" not in results_compare.render(again, "", "t", "compare-t")["tasks.csv"].splitlines()[0]
    with pytest.raises(ValueError, match="names no counted attempt"):
        results_compare.summarise(results_compare.collect({"set": "tools", "evals": ["ev"]}), {"eval-x": None}, None,
                                  [{"lane": "kiss", "challenge": "c9", "reason": "x"}])


def test_an_evaluation_of_another_freeze_is_shown_beside_and_never_paired(runs):
    ev = write_eval(runs, "ev", ["c1", "c2"], lanes={n: LANES[n] for n in ("dsh", "pi")})
    other = write_eval(runs, "ev-later", ["c1", "c2"], lanes={"kiss": LANES["kiss"]}, commit="d" * 40)
    for name, where in (("dsh", ev), ("pi", ev), ("kiss", other)):
        attempt(where, name, "c1", True, 10)
        attempt(where, name, "c2", name != "pi", 20)
    with pytest.raises(ValueError, match="not frozen as"):  # the pairing check itself is unchanged
        results_compare.collect({"set": "tools", "evals": ["ev", "ev-later"]})
    data = results_compare.collect({"set": "tools", "evals": ["ev"], "beside": ["ev-later"]})
    summary = results_compare.summarise(data, {"eval-x": None})
    assert [(p["a"], p["b"]) for p in summary["pairs"]] == [("dsh", "pi")]
    assert [(p["a"], p["b"], p["tasks"], p["both"]) for p in summary["beside"]] == [("dsh", "kiss", 2, 2), ("pi", "kiss", 2, 1)]
    assert [r["lane"] for r in summary["lanes"] if r.get("beside")] == ["kiss"]
    files = results_compare.render(summary, "", "t", "compare-t", beside_note="Frozen two days later.")
    readme = files["README.md"]
    assert "| kiss ‡ |" in readme and "## Shown beside (another freeze, not a paired run)" in readme
    assert "Frozen two days later." in readme and "kiss" not in files["pairs.csv"]
    with pytest.raises(ValueError, match="already in the paired evaluations"):
        results_compare.collect({"set": "tools", "evals": ["ev"], "beside": ["ev"]})
    third = write_eval(runs, "ev-third", ["c1", "c2"], lanes={"kiss2": {**LANES["kiss"], "name": "kiss2"}},
                       commit="e" * 40)
    attempt(third, "kiss2", "c1", True, 10)
    attempt(third, "kiss2", "c2", False, 20, end="error")
    data = results_compare.collect({"set": "tools", "evals": ["ev"], "beside": ["ev-later", "ev-third"]})
    beside = {(p["a"], p["b"]): (p["tasks"], p["left_out"]) for p in results_compare.summarise(data, {"eval-x": None})["beside"]}
    assert beside[("dsh", "kiss2")] == (1, ["c2"])  # an error leaves the task out, as in the pairs
    assert ("kiss", "kiss2") not in beside  # two beside lanes are never compared with each other


def test_evaluations_frozen_differently_are_not_read_as_one_run(runs):
    write_eval(runs, "ev-a", ["c1"])
    write_eval(runs, "ev-b", ["c2"], commit="d" * 40)
    with pytest.raises(ValueError, match=r"ev-b was not frozen as ev-a: \['freeze.commit'\]"):
        results_compare.collect({"set": "tools", "evals": ["ev-a", "ev-b"]})
    write_eval(runs, "ev-c", ["c1"], limit=900)
    with pytest.raises(ValueError, match="time_limit_s"):
        results_compare.collect({"set": "tools", "evals": ["ev-a", "ev-c"]})
    write_eval(runs, "ev-d", ["c2"], toolkit_uv_lock_sha256="z" * 64, benchmark_revision="other")
    with pytest.raises(ValueError, match=r"\['freeze.benchmark_revision', 'freeze.toolkit_uv_lock_sha256'\]"):
        results_compare.collect({"set": "tools", "evals": ["ev-a", "ev-d"]})
    amended = write_eval(runs, "ev-e", ["c2"])
    frozen = json.loads((amended / "eval.json").read_text())
    (amended / "eval.json").write_text(json.dumps({**frozen, "amendments": [{"old_commit": "b" * 40}]}))
    with pytest.raises(ValueError, match="code amendment"):
        results_compare.collect({"set": "tools", "evals": ["ev-a", "ev-e"]})
