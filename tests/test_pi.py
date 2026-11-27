"""The Pi adapter (Plan 015 PR 6) against the scripted endpoint: no real provider, a dummy key.

The attempts run the installed Pi (``~/.npm-global/bin/pi``) inside the view; they skip where Pi or bwrap is missing
(CI). The stream parsing and the settings it writes are checked without Pi."""

import json
import os
import shutil
import threading
import time
from pathlib import Path

import pytest

from sapper import accounts, langfuse, paths, prices, procs, sandbox
from sapper.agents import deepseek, pi
from sapper.agents.base import Account, AttemptSpec
from sapper.runner import run_attempt
from scripted_endpoint import ScriptedEndpoint

KEY = "dummy-pi-key-7c1e0b9a"
PI = shutil.which("pi") or str(Path.home() / ".npm-global/bin/pi")
needs_pi = pytest.mark.skipif(not (Path(PI).is_file() and sandbox.check()[0]), reason="Pi, bwrap or its home overlay is missing")


@pytest.fixture
def account_for(tmp_path, monkeypatch):
    """A declared account on the scripted endpoint (provider "scripted", named nowhere in the code), with its
    price row: one accounts entry and one price row, nothing else."""
    folder = tmp_path / "accounts"
    folder.mkdir(mode=0o700)
    monkeypatch.setenv("SAPPER_ACCOUNTS_DIR", str(folder))
    builtin = tmp_path / "deepseek.env"
    builtin.write_text("DEEPSEEK_API_KEY=dummy-builtin-key\n")
    monkeypatch.setattr(deepseek, "KEY_FILE", builtin)
    table = {**prices.table(), "scripted-model": {"input": 1.0, "cache_write": 0.0, "cache_read": 0.1, "output": 2.0}}
    monkeypatch.setattr(prices, "table", lambda: table)

    def make(base_url):
        (folder / "s.key").write_text(KEY + "\n")
        (folder / "s.key").chmod(0o600)
        (folder / "accounts.toml").write_text(
            '[account.eval-scripted]\nkind = "api_key"\nprovider = "scripted"\ncap_usd = 1\nkey_file = "s.key"\n'
            f'key_var = "SCRIPTED_API_KEY"\nbase_url = "{base_url}"\napi = "openai-completions"\n')
        (folder / "accounts.toml").chmod(0o600)
        return accounts.declared()["eval-scripted"]

    return make


def attempt(account, model="scripted-model", **kwargs):
    return run_attempt(challenge="toy", agent="pi", model=model, set_name="test", account=account,
                       time_limit_s=kwargs.pop("time_limit_s", 60), **kwargs)


def tool(command):
    return {"kind": "tool_call", "name": "bash", "arguments": {"command": command}}


@needs_pi
def test_an_exchange_is_recorded_with_usage_cost_and_its_conversation(data_dir, account_for):
    with ScriptedEndpoint([tool("cat note.txt"), {"kind": "text", "content": "The note says nothing."}],
                          key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    result = record["result"]
    assert result["end_reason"] == "finished", result["error"]
    assert result["commands"] == ["cat note.txt"] and result["model_resolved"] == ["scripted-model"]
    assert result["usage"] == {"input_uncached": 180, "cache_read": 20, "cache_write": 0, "output": 40, "reasoning": 0}
    assert result["usage_complete"] is True and result["cost_list_usd"] is not None  # from the price row
    assert all(r["key_ok"] for r in endpoint.requests) and record["key_seen"] is False
    assert record["account"] == {"name": "eval-scripted", "kind": "api_key", "provider": "scripted"}
    run_dir = Path(record["run_dir"])
    assert accounts.search(KEY, [run_dir, Path(record["workdir"])]) is False  # the key is nowhere on disk
    assert KEY not in result["notes"]["argv"] and "!cat /var/tmp/" in (run_dir / "agent/pi-agent/models.json").read_text()
    steps = langfuse.build_payload(run_dir)["steps"]
    assert [s["type"] for s in steps] == ["generation", "tool", "generation"]
    assert steps[1]["output"] == "nothing to see\n" and not Path.home().joinpath(".pi").exists()


@needs_pi
def test_pis_view_hides_the_subscription_logins(data_dir, account_for, outside_tmp, monkeypatch):
    """Judge ruling 2026-11-27, A2: Pi's view hides ~/.claude, ~/.claude.json and ~/.codex, as KISS's does (stand-ins
    in a fake home outside /tmp, so the home folder itself is visible in the view)."""
    home = outside_tmp / "home"
    for name in (".claude", ".codex"):
        (home / name).mkdir(parents=True)
        (home / name / "stand-in").write_text("not a login\n")
    (home / ".claude.json").write_text("{}\n")
    (home / "visible.txt").write_text("visible\n")
    monkeypatch.setenv("HOME", str(home))
    probe = 'cat ~/visible.txt; ls -A ~/.claude ~/.codex | grep -c stand-in; test -c ~/.claude.json && echo json-hidden'
    with ScriptedEndpoint([tool(probe), {"kind": "text", "content": "done"}], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), adapter=pi.PiAdapter(PI, sandboxed=True))  # found before HOME moved
    assert record["result"]["end_reason"] == "finished", record["result"]["error"]
    steps = langfuse.build_payload(Path(record["run_dir"]))["steps"]
    assert steps[1]["output"].split() == ["visible", "0", "json-hidden"]


@needs_pi
def test_the_lanes_effort_is_the_one_pi_runs_at(data_dir, account_for):
    with ScriptedEndpoint([{"kind": "text", "content": "ok"}], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), effort="high")
    lines = [json.loads(l) for l in (Path(record["run_dir"]) / "agent" / "pi.jsonl").read_text().splitlines() if l]
    levels = {l["message"].get("thinkingLevel") for l in lines if l["type"] == "message_end"
              and l["message"].get("role") == "assistant"}
    assert record["result"]["end_reason"] == "finished" and levels == {"high"}


@needs_pi
def test_a_shell_that_prints_its_environment_does_not_print_the_key(data_dir, account_for, monkeypatch):
    monkeypatch.setenv("SCRIPTED_API_KEY", KEY)  # even when the controller's own environment holds it
    with ScriptedEndpoint([tool("env > env.txt; ls -A /var/tmp > vartmp.txt"), {"kind": "text", "content": "done"}],
                          key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    work = Path(record["workdir"])
    env = (work / "env.txt").read_text()
    assert KEY not in env and "SCRIPTED_API_KEY" not in env and "SAPPER_ATTEMPT_ID=" in env  # the marker is kept
    assert "sapper-account-key" in (work / "vartmp.txt").read_text()  # the key file exists inside the view only
    assert record["key_seen"] is False


@needs_pi
@pytest.mark.parametrize("step, end, refused", [
    ({"kind": "error", "status": 429, "code": "rate_limit_exceeded", "message": "Rate limit reached"},
     "rate_limited", None),
    ({"kind": "error", "status": 400, "code": "content_filter", "message": "Content Exists Risk"}, "error", "vendor"),
    ({"kind": "error", "status": 500, "code": "server_error", "message": "internal error"}, "error", None),
    ({"kind": "error", "status": 402, "code": "invalid_request_error", "message": "Insufficient Balance"},
     "rate_limited", None),  # DeepSeek's quota, as its own adapter reads it
])
def test_provider_errors_are_classified(data_dir, account_for, step, end, refused):
    with ScriptedEndpoint([step], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    result = record["result"]
    assert (result["end_reason"], result["refused"]) == (end, refused)
    assert len(endpoint.requests) == 1  # Pi's own retry is off
    assert result["usage_complete"] is False and result["cost_list_usd"] is None  # no usage came: unknown, not $0


@needs_pi
def test_a_stop_in_the_middle_of_a_tool_call_keeps_the_transcript_and_leaves_nothing(data_dir, account_for):
    with ScriptedEndpoint([tool("echo started-sleep; sleep 60"), {"kind": "text", "content": "done"}],
                          key=KEY) as endpoint:
        account = account_for(endpoint.base_url)
        attempt_id = "20261124T000000Z-toy-pi-stop"
        work, logs = paths.work_dir() / attempt_id, paths.runs_dir("test") / attempt_id / "agent"
        work.mkdir(parents=True)
        logs.mkdir(parents=True)
        spec = AttemptSpec(attempt_id, "toy", work, logs, "p", 120, "scripted-model", account=account,
                           env={procs.MARKER: attempt_id, "PATH": os.environ["PATH"]})
        stop, box = threading.Event(), {}
        runner = threading.Thread(target=lambda: box.update(result=pi.make_adapter().run(spec, stop)))
        runner.start()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and "tool_execution_start" not in (
                (logs / "pi.jsonl").read_text() if (logs / "pi.jsonl").exists() else ""):
            time.sleep(0.1)
        time.sleep(1)  # the tool is running
        stop.set()
        stopped_at = time.monotonic()
        runner.join(30)
        took = time.monotonic() - stopped_at
    assert box["result"].end_reason == "stopped" and took <= 10  # the adapter's contract
    lines = [json.loads(l) for l in (logs / "pi.jsonl").read_text().splitlines() if l]
    assert any(l["type"] == "tool_execution_start" for l in lines)  # the transcript is kept
    assert procs.marked(attempt_id) == [] and not Path.home().joinpath(".pi").exists()


# ---------------------------------------------------------------- without Pi


def test_the_stream_reader_and_the_settings_it_writes(tmp_path):
    stream = pi.PiStream("/w")
    events = [
        {"type": "tool_execution_start", "toolCallId": "c1", "toolName": "bash", "args": {"command": "ls"}},
        {"type": "tool_execution_end", "toolCallId": "c1", "isError": False},
        {"type": "message_end", "message": {"role": "assistant", "model": "m1", "stopReason": "error",
                                            "errorMessage": "429: {}", "content": [],
                                            "usage": {"input": 9, "cacheRead": 1, "cacheWrite": 0, "output": 2}}},
        {"type": "auto_retry_start", "delayMs": 2000},
        {"type": "agent_settled", "aborted": False},
    ]
    for event in events:
        stream.feed(event)
    assert stream.tools.commands == ["ls"] and stream.failure() == "429: {}" and stream.saw_end
    answered = {"type": "message_end", "message": {"role": "assistant", "model": "m1", "stopReason": "toolUse",
                                                   "content": [], "usage": {"input": 5, "output": 1}}}
    two = pi.PiStream("/w")
    for event in ({"type": "turn_start"}, answered, {"type": "turn_start"}):  # stopped before the 2nd reply came
        two.feed(event)
    assert not two.usage_known()
    two.feed(answered)
    assert two.usage_known()
    assert pi.placeholder_usage({"stopReason": "stop", "usage": {"input": 0, "output": 0}})  # no usage reported
    other = pi.PiStream("/w")
    other.feed({"type": "message_end", "message": {"role": "assistant", "model": "asked", "responseModel": "answered",
                                                   "thinkingLevel": "off", "content": [], "usage": {"input": 1}}})
    assert other.models == ["answered"] and "asked" in other.usage_by_model and other.efforts == {"off"}
    other.feed({"type": "message_end", "message": {"role": "assistant", "model": "alias", "stopReason": "error",
                                                   "errorMessage": "429: x", "content": [], "usage": {"input": 0}}})
    assert other.models == ["answered"]  # a refused request names no model
    other.feed({"type": "message_end", "message": {"role": "assistant", "model": "alias", "stopReason": "error",
                                                   "responseModel": "served-then-filtered", "content": []}})
    assert other.models == ["answered", "served-then-filtered"]  # the provider's own report, whatever the stop
    other.feed({"type": "message_end", "message": {"role": "assistant", "model": "plain", "stopReason": "stop",
                                                   "content": [], "usage": {"input": 0, "output": 0}}})
    assert other.models == ["answered", "served-then-filtered", "plain"]  # answered without usage still counts
    assert not pi.placeholder_usage({"stopReason": "stop", "usage": {"input": 9, "output": 0}})
    assert pi.LIMIT_TEXT.search("402: Insufficient Balance") and not pi.LIMIT_TEXT.search("400: req-402-abc filtered")
    assert stream.usage_by_model["m1"]["input_uncached"] == 9 and stream.infra_retry_s == 2.0
    key_file = tmp_path / "k"
    account = Account("a", "api_key", "scripted", key_file=key_file, entry_sha256="0" * 64, key_var="X_KEY",
                      base_url="http://127.0.0.1:1/v1")
    spec = AttemptSpec("a1", "toy", tmp_path, tmp_path / "log", "p", 60, "scripted-model", account=account)
    pi.write_settings(tmp_path / "agent", spec, "!cat /var/tmp/sapper-account-key")
    models = json.loads((tmp_path / "agent" / "models.json").read_text())
    assert models == {"providers": {"scripted": {"apiKey": "!cat /var/tmp/sapper-account-key",
                                                 "baseUrl": "http://127.0.0.1:1/v1", "api": "openai-completions",
                                                 "authHeader": True, "models": [{"id": "scripted-model"}]}}}
    assert json.loads((tmp_path / "agent" / "settings.json").read_text())["retry"] == {"enabled": False}
    low = AttemptSpec("a2", "toy", tmp_path, tmp_path / "log", "p", 60, "scripted-model", effort="low", account=account)
    pi.write_settings(tmp_path / "agent-low", low, "!cat k")
    assert json.loads((tmp_path / "agent-low" / "models.json").read_text())["providers"]["scripted"]["models"] == [
        {"id": "scripted-model", "reasoning": True}]  # else Pi lowers the effort to off


def test_a_pi_lane_needs_a_declared_account_and_no_mcp_kit(tmp_path, account_for):
    account_for("http://127.0.0.1:9/v1")
    from sapper import evaluate
    lanes = tmp_path / "lanes.toml"
    lanes.write_text('[[lane]]\nname = "p"\nagent = "pi"\nmodel = "m"\n')
    with pytest.raises(ValueError, match="no built-in account"):
        evaluate.load_lanes(lanes)
    lanes.write_text('[[lane]]\nname = "p"\nagent = "pi"\nmodel = "m"\nkit = "toy"\naccount = "eval-scripted"\n')
    with pytest.raises(ValueError, match="takes no MCP server"):
        evaluate.load_lanes(lanes)


def test_an_effort_pi_cannot_run_on_an_endpoint_of_its_own_is_refused_before_pi_starts(data_dir, account_for):
    account = account_for("http://127.0.0.1:9/v1")
    for effort in ("off", "xhigh", "max"):
        record = attempt(account, effort=effort)
        assert record["result"]["end_reason"] == "error" and "minimal to high" in record["result"]["error"]
        assert not (Path(record["run_dir"]) / "agent" / "pi.jsonl").exists()  # Pi never started


@needs_pi
def test_an_effort_pi_does_not_apply_ends_the_attempt_as_an_error(data_dir, account_for, monkeypatch):
    """The guard for a model row that does not let Pi reason (the route for an account without base_url)."""
    real = pi.write_settings

    def without_reasoning(agent_dir, spec, key_command):
        real(agent_dir, spec, key_command)
        path = agent_dir / "models.json"
        models = json.loads(path.read_text())
        for provider in models["providers"].values():
            for row in provider.get("models", []):
                row.pop("reasoning", None)
        path.write_text(json.dumps(models))

    monkeypatch.setattr(pi, "write_settings", without_reasoning)
    with ScriptedEndpoint([{"kind": "text", "content": "ok"}], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), effort="high")
    result = record["result"]
    assert result["end_reason"] == "error" and result["refused"] is None
    assert result["error"] == "Pi ran at thinking off, not the lane's high"
