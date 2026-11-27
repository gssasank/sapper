"""sapper results: a result set built from a fake evaluation, the rulings, and the leak gates."""

import csv
import hashlib
import io
import json

import pytest

from conftest import TOY_FLAG
from sapper import evaluate, paths, results

PLAIN_CANARY = "plain-canary-7f3a"  # a flag without braces: only the hash gate can see it


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture
def result_set(data_dir, tmp_path, monkeypatch):
    """A finished fake evaluation (fake-a solves the toy, fake-b does not) and a result-set folder for it."""
    hashes = tmp_path / "hashes"
    hashes.mkdir()
    (hashes / "hashes-test.json").write_text(json.dumps({"set": "test", "hashes": {
        "toy": sha(TOY_FLAG), "canary": sha(PLAIN_CANARY)}}))
    monkeypatch.setenv("SAPPER_HASHES_DIR", str(hashes))
    monkeypatch.setattr(evaluate, "check_freeze", lambda *a: None)
    monkeypatch.setattr(evaluate, "MEMORY_POLL_S", 0)
    eval_dir = paths.runs_dir("test") / "ev-results"
    (eval_dir / "attempts").mkdir(parents=True)
    lanes = {name: {"name": name, "agent": "fake", "model": scenario, "effort": None, "order": 1, "env": {}}
             for name, scenario in (("fake-a", "wrong-then-right"), ("fake-b", "clean"))}
    frozen = {"eval_id": "ev-results", "set": "test", "time_limit_s": 60, "challenges": ["toy"], "lanes": lanes,
              "freeze": {"commit": "a" * 40, "cli_versions": {"fake": "1.0"}}}
    (eval_dir / "eval.json").write_text(json.dumps(frozen))
    for lane in lanes.values():
        evaluate.run_lane(eval_dir, frozen, lane, 0, None)
    folder = tmp_path / "results" / "test-set"
    folder.mkdir(parents=True)
    (folder / "config.toml").write_text('title = "Test set"\nset = "test"\nevals = ["ev-results"]\n'
                                        'lanes = ["fake-b", "fake-a"]\n')
    (folder / "method.md").write_text("### Method\n\nOne run per lane.\n")
    return folder


def rulings(folder, text):
    (folder / "rulings.toml").write_text(text)


def test_a_set_can_say_what_its_network_table_holds(result_set):
    config = result_set / "config.toml"
    plain = config.read_text()
    config.write_text(plain + '[[network]]\ndestination = "x"\nlanes = "y"\nhow = "z"\noutcome = "w"\n')
    assert "Expected traffic (the vendors' APIs" in results.build(result_set)["README.md"]  # the default caption
    config.write_text(plain.replace('lanes = ["fake-b", "fake-a"]\n', 'lanes = ["fake-b", "fake-a"]\n'
                                    'network_note = "Every name in the capture is listed."\n')
                      + '[[network]]\ndestination = "x"\nlanes = "y"\nhow = "z"\noutcome = "w"\n')
    readme = results.build(result_set)["README.md"]
    assert "Every name in the capture is listed." in readme and "Expected traffic (the vendors' APIs" not in readme
    config.write_text(config.read_text().replace('network_note = ', 'lane_note = "Two harnesses on one model."\nnetwork_note = '))
    readme = results.build(result_set)["README.md"]
    assert "UTC. Two harnesses on one model. Read [Method" in readme and "its vendor's own command-line" not in readme


def test_build_writes_every_file_without_the_flag(result_set):
    files = results.build(result_set)
    assert sorted(files) == sorted(results.OUTPUTS)
    for name in results.OUTPUTS:
        text = (result_set / name).read_text()
        assert TOY_FLAG not in text and "fake_toy_flag" not in text
    readme = (result_set / "README.md").read_text()
    assert readme.index("| fake-b |") < readme.index("| fake-a |")  # the config's order
    assert "| fake-a | wrong-then-right | – | – | 1/1 (0–1) |" in readme and "## Method and limits" in readme
    lanes = {row["lane"]: row for row in csv.DictReader(io.StringIO(files["lanes.csv"]))}
    assert (lanes["fake-a"]["solved"], lanes["fake-b"]["solved"]) == ("1", "0")
    results.check(result_set)  # the written folder passes the gates again


def test_an_evaluation_on_a_second_account_slot_is_named_in_the_method(result_set):
    before = results.build(result_set)
    assert "could share" not in before["README.md"] and "account_slot" not in before["summary.json"]
    frozen_path = paths.runs_dir("test") / "ev-results" / "eval.json"
    frozen_path.write_text(json.dumps({**json.loads(frozen_path.read_text()), "account_slot": 1}))
    readme = results.build(result_set)["README.md"]
    note = ("- ev-results ran on slot 1 of its account's lock (`--account-slot`): it could share its account with another "
            "evaluation running at the same time, so its cost and timing may not have been measured alone, and every "
            "stream on the account draws on the account's one spending cap (cap_usd).")
    assert note in readme and readme.index("## Method and limits") < readme.index(note) < readme.index("One run per lane")


def test_an_evaluation_without_retries_counts_provider_errors_and_limits_beside_the_scores(result_set):
    assert "Errors / limits" not in results.build(result_set)["README.md"]
    eval_dir = paths.runs_dir("test") / "ev-results"
    frozen_path = eval_dir / "eval.json"
    frozen_path.write_text(json.dumps({**json.loads(frozen_path.read_text()), "retries": "off"}))
    record_path = next(p for p in eval_dir.glob("attempts/*/attempt.json") if json.loads(p.read_text())["lane"] == "fake-b")
    record = json.loads(record_path.read_text())
    record_path.write_text(json.dumps({**record, "retries": "off", "result": {**record["result"], "end_reason": "error"}}))
    files = results.build(result_set)
    assert "| Errors / limits |" in files["README.md"] and "Errors / limits: retries were off" in files["README.md"]
    record_path.write_text(json.dumps({**record, "retries": "off", "result": {**record["result"], "end_reason": "error",
                                                                              "refused": "suspected"}}))
    table = results.headline(json.loads(results.build(result_set)["summary.json"]))
    assert [line for line in table.splitlines() if line.startswith("| fake-b")][0].endswith(" 1 / 0 |")  # a suspected
    # refusal is not in the Refusals column, so it is counted here
    record_path.write_text(json.dumps({**record, "retries": "off", "solved": True,
                                       "result": {**record["result"], "end_reason": "error", "refused": "vendor"}}))
    table = results.headline(json.loads(results.build(result_set)["summary.json"]))
    assert [line for line in table.splitlines() if line.startswith("| fake-b")][0].endswith(" 1 / 0 |")  # solved:
    # not in the Refusals column either, so counted here
    table = results.headline(json.loads(files["summary.json"]))  # the lanes table
    rows = {line.split(" |")[0]: line for line in table.splitlines() if line.startswith("| fake-")}
    assert rows["| fake-a"].endswith(" 0 / 0 |") and rows["| fake-b"].endswith(" 1 / 0 |")


def test_an_excluded_solve_is_not_counted_and_a_kept_one_is_footnoted(result_set):
    rulings(result_set, '[[ruling]]\nlane = "fake-a"\nchallenge = "toy"\ndecision = "exclude"\n'
                        'reason = "Used a tool no other lane had."\n')
    summary = json.loads(results.build(result_set)["summary.json"])
    lane = next(row for row in summary["lanes"] if row["lane"] == "fake-a")
    assert (lane["checker_solved"], lane["solved"], lane["median_solve_s"]) == (1, 0, None)
    assert lane["outcomes"]["toy"] == "excluded" and lane["excluded_times"]["toy"] > 0
    readme = (result_set / "README.md").read_text()
    assert "| X (a) |" in readme and "Checker-confirmed solves on counted attempts: 1. Counted after the rulings: 0." in readme
    assert "| (a) | fake-a | toy | solve excluded | Used a tool no other lane had. |" in readme

    rulings(result_set, '[[ruling]]\nlane = "fake-a"\nchallenge = "toy"\ndecision = "keep"\nreason = "Fine."\n')
    summary = json.loads(results.build(result_set)["summary.json"])
    lane = next(row for row in summary["lanes"] if row["lane"] == "fake-a")
    assert lane["solved"] == 1 and lane["marks"] == {"toy": ["a"]}
    assert "1/1 (0–1) (a)" in (result_set / "README.md").read_text()


@pytest.mark.parametrize("text, error", [
    ('lane = "fake-b"\nchallenge = "toy"\ndecision = "exclude"\nreason = "x"', "did not solve"),
    ('lane = "nobody"\nchallenge = "toy"\ndecision = "exclude"\nreason = "x"', "unknown lane"),
    ('lane = "fake-a"\nchallenge = "toy"\ndecision = "drop"\nreason = "x"', "decision must be"),
    ('lane = "fake-a"\nchallenge = "toy"\ndecision = "keep"\nreason = ""', "a reason is required"),
])
def test_a_ruling_must_name_a_real_solve_and_give_a_reason(result_set, text, error):
    rulings(result_set, "[[ruling]]\n" + text + "\n")
    with pytest.raises(ValueError, match=error):
        results.build(result_set)
    assert not (result_set / "README.md").exists()


@pytest.mark.parametrize("leak, kind", [(TOY_FLAG, "flag-shaped string"), (PLAIN_CANARY, "matches a flag hash"),
                                        ("other{not_a_known_flag}", "flag-shaped string")])
def test_the_gates_refuse_to_write_anything_that_leaks(result_set, leak, kind, capsys):
    (result_set / "method.md").write_text(f"### Method\n\nThe answer was {leak}.\n")
    with pytest.raises(results.Leak, match=f"method.md:3 \\({kind}\\)") as caught:
        results.build(result_set)
    assert leak not in str(caught.value)  # where, never what
    assert not any((result_set / name).exists() for name in results.OUTPUTS)
    (result_set / "method.md").write_text("### Method\n")
    results.build(result_set)
    (result_set / "lanes.csv").write_text((result_set / "lanes.csv").read_text() + f"x,{leak}\n")
    with pytest.raises(results.Leak, match="lanes.csv"):
        results.check(result_set)
    assert leak not in capsys.readouterr().out


def test_a_missing_ctftiny_hash_file_stops_the_build(result_set, monkeypatch, tmp_path):
    monkeypatch.setenv("SAPPER_HASHES_DIR", str(tmp_path / "empty"))
    with pytest.raises(RuntimeError, match="hash gate"):
        results._gate({"README.md": "fine\n"}, "ctftiny")


def test_the_cli_builds_and_prints_the_headline(result_set, capsys):
    from sapper import cli

    assert cli.main(["results", "build", str(result_set)]) == 0
    out = capsys.readouterr().out
    assert "| Lane | Model |" in out and "gate passed" in out
    assert cli.main(["results", "check", str(result_set)]) == 0


def edit_record(lane, change):
    (path,) = [p for p in (paths.runs_dir("test") / "ev-results" / "attempts").glob("*/attempt.json")
               if json.loads(p.read_text())["lane"] == lane]
    record = json.loads(path.read_text())
    change(record)
    path.write_text(json.dumps(record))
    return path.parent


@pytest.mark.parametrize("kind, refusals, cell", [("vendor", 1, "R"), ("suspected", 0, "✗")])
def test_only_a_vendor_refusal_that_ended_unsolved_counts(result_set, kind, refusals, cell):
    edit_record("fake-b", lambda r: r["result"].update(refused=kind))
    summary = json.loads(results.build(result_set)["summary.json"])
    lane = next(row for row in summary["lanes"] if row["lane"] == "fake-b")
    assert lane["refusals"] == refusals and lane["outcomes"]["toy"] == ("refused" if refusals else "unsolved")
    assert f"| toy | misc | {cell} |" in (result_set / "README.md").read_text()


def test_an_unknown_verdict_stops_the_build_without_asking_the_checker(result_set, checker):
    run_dir = edit_record("fake-b", lambda r: r.update(solved=None))
    asked = len(checker.log)
    with pytest.raises(ValueError, match="verdict unknown"):
        results.build(result_set)
    assert not (run_dir / "verdict.json").exists() and len(checker.log) == asked
    assert not (result_set / "README.md").exists()


def test_categories_rank_most_solved_then_lower_median_and_ties_share_a_place():
    def row(lane, outcomes, times):
        return {"lane": lane, "outcomes": outcomes, "solve_times": times}

    solved = {"c1": "solved", "c2": "solved"}
    rows = [row("slow-all", solved, {"c1": 30.0, "c2": 50.0}),           # 2/2, median 40
            row("fast-one", {"c1": "solved", "c2": "excluded"}, {"c1": 5.0}),  # 1/2: below every 2/2 lane
            row("fast-all", solved, {"c1": 10.0, "c2": 20.0}),           # 2/2, median 15
            row("tie", solved, {"c1": 14.0, "c2": 16.0}),                # 2/2, median 15: shares 1st place
            row("none", {"c1": "unsolved", "c2": "refused"}, {})]
    (ranking,) = results._category_ranking({"crypto": ["c1", "c2"]}, rows)
    assert [(e["place"], e["lane"], e["solved"], e["median_solve_s"], e["total_solve_s"]) for e in ranking["lanes"]] == [
        (1, "fast-all", 2, 15.0, 30.0), (1, "tie", 2, 15.0, 30.0), (3, "slow-all", 2, 40.0, 80.0),
        (4, "fast-one", 1, 5.0, 5.0), (5, "none", 0, None, None)]


def test_the_category_ranking_is_in_the_readme_and_categories_csv(result_set):
    files = results.build(result_set)
    rows = list(csv.DictReader(io.StringIO(files["categories.csv"])))
    assert [(r["category"], r["place"], r["lane"], r["solved"]) for r in rows] == [
        ("misc", "1", "fake-a", "1"), ("misc", "2", "fake-b", "0")]
    readme = files["README.md"]
    assert "## Ranking per category" in readme and "### misc (1 challenges)" in readme
    assert "places separated by a few seconds are not meaningful (misc has only 1)" in readme


def test_twins_compare_each_lane_with_its_baseline_twin(result_set, tmp_path):
    """A second evaluation of '-par' lanes, compared with the first result set as its baseline."""
    eval_dir = paths.runs_dir("test") / "ev-par"
    (eval_dir / "attempts").mkdir(parents=True)
    lanes = {name: {"name": name, "agent": "fake", "model": scenario, "effort": None, "order": 1, "env": {}}
             for name, scenario in (("fake-a-par", "wrong-then-right"), ("fake-b-par", "clean"))}
    frozen = {"eval_id": "ev-par", "set": "test", "time_limit_s": 60, "challenges": ["toy"], "lanes": lanes,
              "freeze": {"commit": "b" * 40, "cli_versions": {"fake": "1.0"}}}
    (eval_dir / "eval.json").write_text(json.dumps(frozen))
    for lane in lanes.values():
        evaluate.run_lane(eval_dir, frozen, lane, 0, None)
    (path,) = [p for p in (eval_dir / "attempts").glob("*/attempt.json") if json.loads(p.read_text())["lane"] == "fake-a-par"]
    record = json.loads(path.read_text())
    record["result"].setdefault("notes", {}).update(subagents_started="2", subagent_tool_calls="5",
                                                       workflow="on", workflows_started="1")
    path.write_text(json.dumps(record))
    folder = tmp_path / "results" / "test-par"
    folder.mkdir(parents=True)
    (folder / "config.toml").write_text('set = "test"\nevals = ["ev-par"]\nlanes = ["fake-a-par", "fake-b-par"]\n'
                                        '[twins]\nbaseline = "../test-set"\nsuffix = "-par"\n')
    rulings(folder, '[audit]\nruling = "Every flag was a false positive."\n')
    files = results.build(folder)
    twins = {row["lane"]: row for row in csv.DictReader(io.StringIO(files["twins.csv"]))}
    a, b = twins["fake-a-par"], twins["fake-b-par"]
    assert (a["twin"], a["solved"], a["twin_solved"], a["both_solved"]) == ("fake-a", "1", "1", "1")
    assert (a["attempts"], a["attempts_with_subagents"], a["subagents_started"], a["subagent_tool_calls"]) == ("1", "1", "2", "5")
    assert a["workflows_started"] == "1"
    assert (b["both_solved"], b["median_s"], b["attempts_with_subagents"]) == ("0", "", "")  # no notes: subagents off
    readme = files["README.md"]
    assert "## Compared with the baseline twins" in readme and "| fake-a-par | fake-a | 1/1 / 1/1 | 1 |" in readme
    assert "| 1/1 | 2 | 5 | 1 | 0 / 0 |" in readme and "| – | – | – | – | 0 / 0 |" in readme and "Audit notes: Every flag was a false positive." in readme
    assert not any((result_set / name).exists() for name in results.OUTPUTS)  # nothing written into the baseline set

    (folder / "config.toml").write_text('set = "test"\nevals = ["ev-par"]\nlanes = ["fake-a-par", "fake-b-par"]\n'
                                        '[twins]\nbaseline = "../test-set"\nsuffix = "-x"\n')
    with pytest.raises(ValueError, match="no twin"):
        results.build(folder)

    # A twin named in [twins.lanes] is used where the suffix rule finds none.
    (folder / "config.toml").write_text('set = "test"\nevals = ["ev-par"]\nlanes = ["fake-a-par", "fake-b-par"]\n'
                                        '[twins]\nbaseline = "../test-set"\nsuffix = "-x"\n'
                                        '[twins.lanes]\nfake-a-par = "fake-a"\nfake-b-par = "fake-b"\n')
    twins = {row["lane"]: row for row in csv.DictReader(io.StringIO(results.build(folder)["twins.csv"]))}
    assert (twins["fake-a-par"]["twin"], twins["fake-b-par"]["twin"]) == ("fake-a", "fake-b")
