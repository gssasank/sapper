"""The lane key `account`, unknown lane keys refused, and the account in records (Plan 015 PR 4)."""

import json
import sys
import threading
import types
from pathlib import Path

import pytest

from sapper import accounts, evaluate, kitcheck, uptake
from sapper.agents import registry
from sapper.agents.base import Account, AttemptResult
from sapper.htb import config
from sapper.runner import run_attempt

FILES = (evaluate.LANES_FILE, evaluate.TOOLS_LANES_FILE)


def _with_key(source, tmp_path, line):
    """A copy of a lane file with ``line`` added to its first lane."""
    text = source.read_text()
    first = text.index("\n[[lane]]\n") + len("\n[[lane]]\n")
    copy = tmp_path / source.name
    copy.write_text(text[:first] + line + "\n" + text[first:])
    return copy


@pytest.mark.parametrize("source", FILES, ids=["lanes", "tools-lanes"])
def test_an_unknown_lane_key_is_refused_in_each_lane_file(source, tmp_path):
    assert evaluate.load_lanes(source)  # the file as it is loads
    with pytest.raises(ValueError, match=r"unknown keys \['acount'\]"):
        evaluate.load_lanes(_with_key(source, tmp_path, 'acount = "claude"'))


def test_htb_toml_still_loads_and_refuses_unknown_keys_and_accounts(tmp_path):
    assert config.load().lanes and evaluate.load_lanes(config.HTB_FILE)  # display is an event key
    with pytest.raises(config.ConfigError, match=r"unknown keys \['acount'\]"):
        config.load(_with_key(config.HTB_FILE, tmp_path, 'acount = "claude"'))
    with pytest.raises(config.ConfigError, match=r"unknown keys \['account'\]"):  # events get accounts in M2
        config.load(_with_key(config.HTB_FILE, tmp_path, 'account = "claude"'))


def test_display_is_an_event_key_only(tmp_path):
    with pytest.raises(ValueError, match=r"unknown keys \['display'\]"):
        evaluate.load_lanes(_with_key(evaluate.LANES_FILE, tmp_path, 'display = "x"'))


def _lanes(tmp_path, *rows):
    path = tmp_path / "lanes.toml"
    path.write_text("".join(f'[[lane]]\nname = "l{n}"\nmodel = "m"\n{row}\n' for n, row in enumerate(rows)))
    return evaluate.load_lanes(path)


def test_a_lane_names_only_an_account_its_harness_can_use(tmp_path):
    lanes = _lanes(tmp_path, 'agent = "claude"\naccount = "claude"', 'agent = "codex"')
    assert lanes["l0"]["account"] == "claude" and "account" not in lanes["l1"]  # stored as the file gives it
    assert accounts.for_lane(lanes["l1"]) == Account("codex", "subscription", "openai")
    for row, why in (('agent = "claude"\naccount = "codex"', "cannot use"), ('agent = "claude"\naccount = "mine"',
                     "no account named"), ('agent = "claude"\naccount = "Bad_Name"', "bad account name")):
        with pytest.raises(ValueError, match=why):
            _lanes(tmp_path, row)


def test_a_harness_without_a_built_in_account_needs_one_named(tmp_path, monkeypatch, data_dir):
    module = types.ModuleType("keyed_harness_for_tests")
    module.make_adapter, module.INFO = (lambda: None), registry.Harness(name="keyed", account=None)
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(registry, "_registered", {})
    registry.register(module)
    with pytest.raises(ValueError, match="no built-in account"):
        _lanes(tmp_path, 'agent = "keyed"')
    with pytest.raises(ValueError, match="no built-in account"):
        run_attempt(challenge="toy", agent="keyed", set_name="test")


def test_old_records_read_as_the_agents_built_in_account():
    assert accounts.of_record({"agent": "deepseek"}) == {"name": "deepseek", "kind": "api_key", "provider": "deepseek"}
    new = {"agent": "fake", "account": {"name": "fake", "kind": "none", "provider": None}}
    assert accounts.of_record(new) == new["account"]


def test_a_follow_up_takes_a_lane_that_now_names_its_built_in_account():
    old = {"name": "opus-high", "agent": "claude", "model": "m", "effort": "high", "order": 1, "env": {}}
    assert evaluate.with_account({**old, "account": "claude"}) == evaluate.with_account(old)
    assert evaluate.with_account({**old, "model": "n"}) != evaluate.with_account(old)


class Recording:
    """An adapter that only notes the spec it was given."""
    name = "fake"

    def __init__(self):
        self.specs = []

    def run(self, spec, stop: threading.Event):
        self.specs.append(spec)
        return AttemptResult("finished", 0.0, 0.0, None, [])


def test_every_attempt_record_and_spec_carries_its_account(data_dir):
    adapter = Recording()
    record = run_attempt(challenge="toy", agent="fake", model="clean", set_name="test", time_limit_s=30, adapter=adapter)
    shown = {"name": "fake", "kind": "none", "provider": None}
    assert record["account"] == shown
    started = json.loads((Path(record["run_dir"]) / "started.json").read_text())
    assert started["account"] == shown
    assert adapter.specs[0].account == Account("fake", "none", None)


def test_the_freeze_records_each_account_and_a_changed_entry_stops_the_lane(tmp_path, monkeypatch):
    lanes_file = tmp_path / "lanes.toml"
    lanes_file.write_text('[[lane]]\nname = "a"\nagent = "fake"\nmodel = "clean"\n'
                          '[[lane]]\nname = "b"\nagent = "fake"\nmodel = "clean"\naccount = "fake"\n')
    monkeypatch.setattr(evaluate, "git", lambda _repo, *args: "x" * 40 if args[0] == "rev-parse" else "")
    monkeypatch.setattr(evaluate, "sync_venv", lambda code: None)
    monkeypatch.setattr(evaluate, "global_freeze", lambda code, set_name: {"commit": "x" * 40})
    monkeypatch.setattr(evaluate, "challenge_freeze", lambda set_name, cid: {})
    eval_dir = tmp_path / "ev"
    eval_dir.mkdir()
    frozen = evaluate.create(eval_dir, set_name="test", eval_id="ev-acct", challenges=["toy"], time_limit_s=60,
                             lanes_file=lanes_file)
    assert frozen["freeze"]["accounts"] == {"fake": {"kind": "none", "provider": None, "entry_sha256": None}}
    assert "account" not in frozen["lanes"]["a"] and frozen["lanes"]["b"]["account"] == "fake"
    monkeypatch.setattr(evaluate, "freeze_drift", lambda frozen_part, now: [])
    evaluate.check_freeze(eval_dir, frozen, frozen["lanes"]["a"], "toy")  # unchanged: passes
    frozen["freeze"]["accounts"]["fake"]["entry_sha256"] = "0" * 64
    with pytest.raises(evaluate.FreezeMismatch, match="account fake"):
        evaluate.check_freeze(eval_dir, frozen, frozen["lanes"]["a"], "toy")
    del frozen["freeze"]["accounts"]  # an evaluation frozen before accounts: nothing to compare
    evaluate.check_freeze(eval_dir, frozen, frozen["lanes"]["a"], "toy")


def test_kits_check_and_the_uptake_study_refuse_a_named_account(tmp_path, monkeypatch):
    lanes_file = tmp_path / "lanes.toml"
    lanes_file.write_text('[[lane]]\nname = "k"\nagent = "codex"\nmodel = "m"\naccount = "codex"\n')
    monkeypatch.setattr(evaluate, "TOOLS_LANES_FILE", lanes_file)
    with pytest.raises(ValueError, match="name an account"):
        kitcheck.targets_for(None, ["k"], None, None)
    study = tmp_path / "study.toml"
    study.write_text('[harness.codex]\nagent = "codex"\nmodel = "m"\naccount = "codex"\n')
    with pytest.raises(ValueError, match="name an account"):
        uptake.load_study(study)


def test_an_attempt_refuses_another_harness_account_and_extra_cannot_replace_it(data_dir):
    with pytest.raises(ValueError, match="cannot use"):
        run_attempt(challenge="toy", agent="fake", set_name="test", account=Account("claude", "subscription", "anthropic"))
    record = run_attempt(challenge="toy", agent="fake", model="clean", set_name="test", time_limit_s=30,
                         adapter=Recording(), extra={"account": "forged"})
    started = json.loads((Path(record["run_dir"]) / "started.json").read_text())
    assert record["account"]["name"] == started["account"]["name"] == "fake"
