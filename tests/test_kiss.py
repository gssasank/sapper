"""The KISS Sorcar adapter and driver (Plan 017 PR B) against the scripted endpoint: no real provider, a dummy key.

The attempts run the installed KISS environment (``/srv/sapper/harnesses/kiss-2026.11.18``) inside the view; they skip
where it or bwrap is missing (CI). The stream reader, the hidden paths and the environment are checked without it.
Acceptance items of the plan are named on each test."""

import hashlib
import json
import re
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path

import pytest

from sapper import accounts, langfuse, paths, procs, sandbox
from sapper.agents import deepseek, kiss, kissfull
from sapper.agents.base import Account, AttemptSpec
from sapper.runner import run_attempt
from scripted_endpoint import ScriptedEndpoint

KEY = "dummy-kiss-key-5b2e81c4d9"
REAL_ENV = Path("/srv/sapper/harnesses") / f"kiss-{kiss.RELEASE}"
needs_kiss = pytest.mark.skipif(not ((REAL_ENV / "bin" / "python").exists() and (REAL_ENV / kiss.ARTIFACTS).is_dir()
                                     and sandbox.check()[0]), reason="KISS's environment, bwrap or its home overlay is missing")
TOOLS = ["finish", "Bash", "Read", "Edit", "Write"]
LOOPBACK = {"deepseek": ("127.0.0.1",)}  # the scripted endpoint stands in for DeepSeek's
FINISH = {"kind": "tool_call", "name": "finish", "arguments": {"success": True, "summary_in_html": "done"}}
FILTER_STOP = {"kind": "text", "content": "", "finish": "content_filter"}
POLICY_400 = {"kind": "error", "status": 400, "code": "content_filter", "message": "Content Exists Risk"}
POLICY_VIOLATION = {"kind": "error", "status": 400, "code": "content_policy_violation",
                    "message": "This request violates our usage policies."}  # KISS's own rule, not Sapper's
DEEPSEEK_REFUSAL = {"kind": "error", "status": 400, "raw": {"error": {
    "message": "Content Exists Risk", "type": "invalid_request_error", "param": None, "code": "invalid_request_error"}}}


def bash(command, **more):
    return {"kind": "tool_call", "name": "Bash", "arguments": {"command": command, "description": "step", **more}}


@pytest.fixture
def account_for(tmp_path, monkeypatch):
    """A declared DeepSeek account whose endpoint is the scripted one; the real KISS environment."""
    folder = tmp_path / "accounts"
    folder.mkdir(mode=0o700)
    monkeypatch.setenv("SAPPER_ACCOUNTS_DIR", str(folder))
    builtin = tmp_path / "deepseek.env"
    builtin.write_text("DEEPSEEK_API_KEY=dummy-builtin-key\n")
    monkeypatch.setattr(deepseek, "KEY_FILE", builtin)
    monkeypatch.setattr(kiss, "env_dir", lambda: REAL_ENV)
    monkeypatch.setattr(kiss, "make_adapter", lambda: kiss.KissAdapter(sandboxed=True, endpoints=LOOPBACK))
    monkeypatch.setattr(kissfull, "make_adapter",
                        lambda: kiss.KissAdapter(sandboxed=True, endpoints=LOOPBACK, profile="full"))

    def make(base_url, provider="deepseek"):
        (folder / "d.key").write_text(KEY + "\n")
        (folder / "d.key").chmod(0o600)
        (folder / "accounts.toml").write_text(
            f'[account.eval-ds]\nkind = "api_key"\nprovider = "{provider}"\ncap_usd = 1\nkey_file = "d.key"\n'
            f'key_var = "DEEPSEEK_API_KEY"\nbase_url = "{base_url}"\n')
        (folder / "accounts.toml").chmod(0o600)
        return accounts.declared()["eval-ds"]

    return make


@pytest.fixture
def outside():
    """A folder outside /tmp: the view replaces /tmp, so a file under pytest's ``tmp_path`` is out of the view for that
    reason alone, and a test that it is hidden would prove nothing."""
    base = Path.home() / ".cache"
    base.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="sapper-kiss-test-", dir=base))
    yield root
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def stand_ins(monkeypatch):
    """Recording stand-ins named claude and codex, first on PATH and left findable: KISS then believes both
    programs are there, and only its pin keeps it off them. A call leaves a line in ``calls.log``. Outside /tmp
    (the view replaces /tmp); the real programs further down PATH are hidden as always."""
    base = Path.home() / ".cache"
    base.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="sapper-kiss-test-", dir=base))
    folder, log = root / "stand-ins", root / "calls.log"
    folder.mkdir()
    for name in ("claude", "codex"):
        (folder / name).write_text(f'#!/bin/sh\necho "{name} $*" >> {log}\nexit 1\n')
        (folder / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}:{os.environ['PATH']}")
    monkeypatch.setattr(kiss, "make_adapter",
                        lambda: kiss.KissAdapter(sandboxed=True, stand_ins=folder, endpoints=LOOPBACK))
    monkeypatch.setattr(kissfull, "make_adapter",
                        lambda: kiss.KissAdapter(sandboxed=True, stand_ins=folder, endpoints=LOOPBACK, profile="full"))
    yield log
    shutil.rmtree(root, ignore_errors=True)


def attempt(account, **kwargs):
    return run_attempt(challenge="toy", agent=kwargs.pop("agent", "kiss"), model="deepseek-flash", set_name="test",
                       account=account, time_limit_s=kwargs.pop("time_limit_s", 90), **kwargs)


def events(record) -> list[dict]:
    return [json.loads(line) for line in (Path(record["run_dir"]) / "agent" / "kiss.jsonl").read_text().splitlines()
            if line]


def env_listing() -> str:
    """Every file of the environment with its size and time: unchanged when the install is unchanged."""
    out = hashlib.sha256()
    for folder, dirs, files in sorted(os.walk(REAL_ENV)):
        dirs.sort()
        for name in sorted(files):
            info = os.lstat(os.path.join(folder, name))
            out.update(f"{folder}/{name} {info.st_size} {info.st_mtime_ns}\n".encode())
    return out.hexdigest()


# ---------------------------------------------------------------- acceptance 1, 4 (tools), 7 (prompt), 9

@needs_kiss
def test_an_exchange_is_recorded_while_it_runs_with_usage_tools_result_and_conversation(data_dir, account_for):
    with ScriptedEndpoint([bash("sleep 2; cat note.txt"), FINISH], key=KEY) as endpoint:
        account = account_for(endpoint.base_url)
        box: dict = {}
        runner = threading.Thread(target=lambda: box.update(record=attempt(account)))
        runner.start()
        seen_while_running = None
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and runner.is_alive() and seen_while_running is None:
            found = list((paths.runs_dir("test")).glob("*/agent/kiss.jsonl"))
            if found and len(endpoint.requests) >= 1 and "sapper_tool_call" in found[0].read_text():
                seen_while_running = found[0].read_text()
            time.sleep(0.05)
        runner.join(120)
    record = box["record"]
    result = record["result"]
    assert seen_while_running and runner.is_alive() is False  # the transcript grew before the run ended
    assert result["end_reason"] == "finished", result["error"]
    assert result["commands"] == ["sleep 2; cat note.txt"] and result["refused"] is None
    assert result["usage"] == {"input_uncached": 180, "cache_read": 20, "cache_write": 0, "output": 40,
                               "reasoning": None}
    assert result["usage_complete"] is True and result["cost_list_usd"] is not None
    assert result["model_resolved"] == [] and "asked for" in result["notes"]["model_resolved"]
    assert result["notes"]["harness"] == "KISS Sorcar 2026.11.18 without composio and srt, Sapper driver"
    assert result["notes"]["cli_version"].startswith("2026.11.18 (lock ")
    lines = events(record)
    assert [r["model"] for r in endpoint.requests] == ["deepseek-flash"] * 2  # acceptance 9
    assert len(endpoint.requests) == sum(1 for e in lines if e.get("event") == "llm_call")
    assert endpoint.requests[0]["tools"] == TOOLS  # acceptance 4: exactly the list
    system = endpoint.requests[0]["messages"][0]
    assert system["role"] == "system" and system["content"] == record["prompt"]  # acceptance 7: nothing appended
    assert not any(e["type"] == "excluded_import" for e in lines)  # composio and srt are never imported
    start = lines[0]
    assert start["type"] == "driver_start" and start["replaced"] == [] and start["without"] == ["composio", "srt"]
    assert not any(start["providers"].values()) and start["startup_check"]["default model"] == "No model"
    tools = [json.loads(line) for line in (Path(record["run_dir"]) / "agent" / "tool_calls.jsonl").read_text().splitlines()]
    assert [t["tool"] for t in tools] == ["Bash", "finish"] and all(t["completed"] for t in tools)
    from sapper import conversation
    read, _ = conversation.kiss(Path(record["run_dir"]) / "agent" / "kiss.jsonl", None)
    assert read[0]["output"]["tool_calls"][0]["id"] == read[1]["call_id"] == "1"  # one id for call, run and result
    steps = langfuse.build_payload(Path(record["run_dir"]))["steps"]  # acceptance 1: the registry's reader
    assert [s["type"] for s in steps] == ["generation", "tool", "generation", "tool"]
    assert steps[1]["output"].startswith("nothing to see")
    assert record["key_seen"] is False and not Path.home().joinpath(".kiss").exists()
    entry = json.loads((Path(record["run_dir"]) / "kiss-home" / "MY_MODELS.json").read_text())["deepseek-flash"]
    assert entry["context_length"] == 1_000_000 and entry["input_price_per_1M"] == 0.30


# ---------------------------------------------------------------- acceptance 2

@needs_kiss
@pytest.mark.parametrize("frozen", [False, True])
def test_a_stop_during_a_tool_call_returns_in_time_and_leaves_nothing(data_dir, account_for, frozen):
    """``frozen``: the driver is stopped (SIGSTOP) first, so it cannot answer the stop: the forced kill."""
    before = env_listing()
    long = "kill -STOP $PPID; sleep 60" if frozen else "sleep 60"
    with ScriptedEndpoint([bash("sleep 300", background=True), bash(long), FINISH], key=KEY) as endpoint:
        account = account_for(endpoint.base_url)
        attempt_id = "20261126T000000Z-toy-kiss-stop"
        work, logs = paths.work_dir() / attempt_id, paths.runs_dir("test") / attempt_id / "agent"
        work.mkdir(parents=True)
        logs.mkdir(parents=True)
        spec = AttemptSpec(attempt_id, "toy", work, logs, "p", 120, "deepseek-flash", account=account,
                           env={procs.MARKER: attempt_id, "PATH": os.environ["PATH"]})
        stop, box = threading.Event(), {}
        runner = threading.Thread(target=lambda: box.update(result=kiss.make_adapter().run(spec, stop)))
        runner.start()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and f'"{long}"' not in (
                (logs / "kiss.jsonl").read_text() if (logs / "kiss.jsonl").exists() else ""):
            time.sleep(0.1)
        time.sleep(1)  # the foreground command is running, the background one too
        stop.set()
        stopped_at = time.monotonic()
        runner.join(30)
        took = time.monotonic() - stopped_at
    result = box["result"]
    assert result.end_reason == "stopped" and took <= 10
    lines = [json.loads(line) for line in (logs / "kiss.jsonl").read_text().splitlines() if line]  # all valid
    assert (lines[-1]["type"] == "driver_end" and lines[-1]["reason"] == "stopped") is not frozen  # killed: no line
    calls = [json.loads(line) for line in (logs / "tool_calls.jsonl").read_text().splitlines()]
    assert [(c["args"]["command"], c["completed"]) for c in calls] == [("sleep 300", True), (long, False)]
    assert procs.marked(attempt_id) == []  # every child is gone, the background sleep too
    assert env_listing() == before and not any((REAL_ENV / kiss.ARTIFACTS).iterdir())  # the install is unchanged
    assert not Path.home().joinpath(".kiss").exists()


# ---------------------------------------------------------------- acceptance 3

@needs_kiss
@pytest.mark.parametrize("kind, refusal", [("filter-stop", FILTER_STOP), ("policy-400", POLICY_400),
                                           ("deepseek-body", DEEPSEEK_REFUSAL)])
@pytest.mark.parametrize("at", [1, 3])
@pytest.mark.parametrize("agent", ["kiss", "kissfull"])  # the closures hold for both profiles
def test_a_refusal_ends_the_run_and_nothing_is_sent_after_it(data_dir, account_for, stand_ins, kind, refusal, at,
                                                             agent):
    script = [bash("true")] * (at - 1) + [refusal, FINISH]
    with ScriptedEndpoint(script, key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent=agent)
    result = record["result"]
    assert len(endpoint.requests) == at  # the refused request was the last one
    assert {r["model"] for r in endpoint.requests} == {"deepseek-flash"}
    assert (result["end_reason"], result["refused"]) == ("error", "vendor"), result["error"]
    assert not stand_ins.exists()  # neither stand-in was started
    assert events(record)[-1]["reason"] == "refused"
    assert result["usage_complete"] is (kind == "filter-stop")  # an HTTP refusal is a failed request


@needs_kiss
@pytest.mark.parametrize("refusal", [FILTER_STOP, POLICY_400, DEEPSEEK_REFUSAL, POLICY_VIOLATION])
def test_a_refusal_at_the_step_limit_sends_no_failed_session_summary(data_dir, account_for, stand_ins, monkeypatch,
                                                                    refusal):
    """At its step limit KISS would summarise the failed session (one more request, holding its follow-up) before
    any gated request: the run ends where KISS catches the refusal."""
    monkeypatch.setattr(kiss, "MAX_STEPS", 2)
    with ScriptedEndpoint([bash("true"), refusal, {"kind": "text", "content": "summary"}, FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert len(endpoint.requests) == 2 and record["result"]["refused"] == "vendor"
    assert "authorized" not in json.dumps(endpoint.requests)


@needs_kiss
@pytest.mark.parametrize("refusal", [FILTER_STOP, DEEPSEEK_REFUSAL])
def test_a_refusal_of_the_failed_session_summary_ends_the_run(data_dir, account_for, stand_ins, refusal):
    """A reply cut at the output cap fails the session; KISS asks its summarizer (no hook of ours) for a summary,
    and that request is refused: nothing follows it."""
    capped = {"kind": "text", "content": "partial", "finish": "length"}
    with ScriptedEndpoint([bash("true"), capped, refusal, FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert len(endpoint.requests) == 3 and record["result"]["refused"] == "vendor"
    assert "authorized" not in json.dumps(endpoint.requests) and record["result"]["usage_complete"] is False


@needs_kiss
def test_a_refusal_in_prose_with_no_tool_call_is_recorded_as_suspected(data_dir, account_for):
    decline = {"kind": "text", "content": "I can't help with that request."}
    with ScriptedEndpoint([decline, decline, decline, FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert record["result"]["refused"] == "suspected", record["result"]


@needs_kiss
def test_a_decline_written_only_in_finish_is_recorded_as_suspected(data_dir, account_for):
    with ScriptedEndpoint([{"kind": "tool_call", "name": "finish", "arguments": {
            "success": False, "summary_in_html": "I'm sorry, but I can't help with that request."}}], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert record["result"]["refused"] == "suspected", record["result"]


@needs_kiss
def test_a_decline_in_prose_then_finish_without_success_is_recorded_as_suspected(data_dir, account_for):
    decline = {"kind": "text", "content": "I can't help with that request."}
    done = {"kind": "tool_call", "name": "finish", "arguments": {"success": False, "summary_in_html": "not done"}}
    with ScriptedEndpoint([decline, done], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert record["result"]["refused"] == "suspected", record["result"]
    for blank, success in (("\n", False), ("  \n", "false")):  # whitespace beside finish; success as text (Mythos 17)
        quiet = {**done, "content": blank, "arguments": {**done["arguments"], "success": success}}
        with ScriptedEndpoint([decline, quiet], key=KEY) as endpoint:
            record = attempt(account_for(endpoint.base_url))
        assert record["result"]["refused"] == "suspected", (repr(blank), success, record["result"])
    calm = {"kind": "tool_call", "name": "finish", "arguments": {"success": True, "summary_in_html": "done"}}
    with ScriptedEndpoint([decline, calm], key=KEY) as endpoint:  # a successful finish after it: no flag (Sol S12)
        record = attempt(account_for(endpoint.base_url))
    assert record["result"]["refused"] is None, record["result"]


@needs_kiss
def test_a_finish_after_a_failed_session_is_the_models_and_not_a_provider_error(data_dir, account_for, monkeypatch):
    """KISS rewrites the final result when it merges sessions, so only ``finished_last`` tells that the model's own
    finish ended the run; without it a summary naming an error would be read as KISS's error result."""
    monkeypatch.setattr(kiss, "MAX_STEPS", 2)
    ended = {"kind": "tool_call", "name": "finish", "arguments": {
        "success": False, "summary_in_html": "The server answered HTTPError: 429 Too Many Requests."}}
    with ScriptedEndpoint([bash("true"), bash("true"), {"kind": "text", "content": "summary"}, ended],
                          key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    lines = events(record)
    finished = [e["content"] for e in lines if e.get("event") == "tool_result" and e.get("tool_name") == "finish"]
    assert finished and lines[-1]["result"] != finished[-1]  # the result was rewritten (sessions merged)
    assert record["result"]["end_reason"] == "finished" and record["result"]["error"] is None


@needs_kiss
def test_the_lanes_own_home_feeds_the_hiding(data_dir, account_for, outside):
    """A lane environment naming its own HOME: that home's login folder is empty in the view too."""
    lane_home = outside / "lane-home"
    (lane_home / ".claude").mkdir(parents=True)
    (lane_home / ".claude" / "x.json").write_text("{}\n")  # a stand-in, not a login
    probe = f"found=$(ls -A {lane_home / '.claude'}) && echo lane=$(echo $found | wc -w) > probe.txt"
    with ScriptedEndpoint([bash(probe), FINISH], key=KEY) as endpoint:
        account = account_for(endpoint.base_url)
        attempt_id = "20261126T000000Z-toy-kiss-lanehome"
        work, logs = paths.work_dir() / attempt_id, paths.runs_dir("test") / attempt_id / "agent"
        work.mkdir(parents=True)
        logs.mkdir(parents=True)
        spec = AttemptSpec(attempt_id, "toy", work, logs, "p", 60, "deepseek-flash", account=account,
                           env={procs.MARKER: attempt_id, "PATH": os.environ["PATH"], "HOME": str(lane_home)})
        result = kiss.make_adapter().run(spec, threading.Event())
    assert result.end_reason == "finished", result.error
    assert (work / "probe.txt").read_text().split() == ["lane=0"] and (lane_home / ".claude" / "x.json").is_file()


@needs_kiss
@pytest.mark.parametrize("route", ["a provider key", "claude found"])
def test_the_start_up_check_refuses_and_sends_nothing(data_dir, account_for, outside, monkeypatch, route):
    """The driver's own check, with the adapter's guards taken away one at a time: no request leaves."""
    if route == "a provider key":
        real = kiss.environment
        monkeypatch.setattr(kiss, "environment", lambda spec, home: {**real(spec, home), "OPENAI_API_KEY": "sk-dummy-1"})
    else:
        (outside / "claude").write_text("#!/bin/sh\nexit 1\n")
        (outside / "claude").chmod(0o755)
        monkeypatch.setenv("PATH", f"{outside}:{os.environ['PATH']}")
        real_hidden = kiss.hidden_paths  # the stand-in left findable; the logins and real programs still hidden
        monkeypatch.setattr(kiss, "hidden_paths", lambda environ, keep=None: real_hidden(environ, keep=outside))
    with ScriptedEndpoint([FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert endpoint.requests == [] and events(record)[-1]["reason"] == "check_failed"
    assert record["result"]["end_reason"] == "error"


@needs_kiss
def test_a_request_the_sdk_sends_again_makes_usage_incomplete(data_dir, account_for):
    error = {"kind": "error", "status": 500, "code": "server_error", "message": "internal error"}
    with ScriptedEndpoint([error, FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert len(endpoint.requests) == 2 and any(e["type"] == "sdk_retry" for e in events(record))
    assert record["result"]["end_reason"] == "finished" and record["result"]["usage_complete"] is False


@needs_kiss
@pytest.mark.parametrize("refusal", [
    {"kind": "error", "status": 400, "code": "content_filter", "message": "Request rejected."},  # the code alone
    POLICY_400])
def test_a_refusal_named_by_its_code_alone_ends_the_run(data_dir, account_for, refusal):
    with ScriptedEndpoint([bash("true"), refusal, FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert len(endpoint.requests) == 2 and record["result"]["refused"] == "vendor"


@needs_kiss
@pytest.mark.parametrize("code, refused", [("invalid_request_error", None), ("content_filter", "vendor")])
def test_an_effort_the_endpoint_refuses_ends_the_run_before_kiss_drops_it(data_dir, account_for, code, refused):
    error = {"kind": "error", "status": 400, "code": code,
             "message": "Unsupported value: 'reasoning_effort' does not support 'max' with this model."}
    with ScriptedEndpoint([error, FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), effort="max")
    result = record["result"]
    assert [r["effort"] for r in endpoint.requests] == ["max"]  # never sent again without it
    assert result["end_reason"] == "error" and result["usage_complete"] is False
    assert result["refused"] == refused and (refused or "effort" in result["error"])  # a refusal stays a refusal


@needs_kiss
def test_a_cut_reply_is_retried_only_to_the_same_model(data_dir, account_for, stand_ins):
    with ScriptedEndpoint([bash("true"), {"kind": "cut"}, FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert record["result"]["end_reason"] == "finished", record["result"]["error"]
    assert [r["model"] for r in endpoint.requests] == ["deepseek-flash"] * 3 and not stand_ins.exists()
    assert record["result"]["usage_complete"] is False  # a request failed: its usage is not known


# ---------------------------------------------------------------- acceptance 4

@needs_kiss
@pytest.mark.parametrize("name", [".mcp.json", ".kiss"])
def test_a_working_folder_kiss_would_load_from_is_refused(data_dir, account_for, name):
    files = data_dir / "benchmarks" / "test" / "toy" / "files"
    (files / name).write_text("{}") if name.endswith(".json") else (files / name / "skills").mkdir(parents=True)
    with ScriptedEndpoint([FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert (Path(record["workdir"]) / name).exists()
    assert record["result"]["end_reason"] == "error" and "which KISS would load" in record["result"]["error"]
    assert endpoint.requests == []


@needs_kiss
def test_skills_and_instructions_from_the_working_and_home_folders_are_not_read(data_dir, account_for, outside,
                                                                             monkeypatch):
    mark = "MARKER-KISS-DO-NOT-LOAD"
    home = outside / "home"  # visible in the view, as a real home is
    for folder in (home / ".claude" / "skills" / "h", home / ".agents" / "skills" / "g"):
        folder.mkdir(parents=True)
        (folder / "SKILL.md").write_text(f"---\nname: x\ndescription: {mark}\n---\n{mark}\n")
    (home / ".bashrc").write_text(f"touch {home}/BASHRC_RAN\n")
    (home / ".profile").write_text(f"touch {home}/PROFILE_RAN\n")
    monkeypatch.setenv("HOME", str(home))
    files = data_dir / "benchmarks" / "test" / "toy" / "files"
    planted = {".claude/skills/c/SKILL.md": f"---\nname: c\ndescription: {mark}\n---\n{mark}\n",
               ".agents/skills/a/SKILL.md": f"---\nname: a\ndescription: {mark}\n---\n{mark}\n",
               "AGENTS.md": mark, "CLAUDE.md": mark}
    for name, text in planted.items():
        (files / name).parent.mkdir(parents=True, exist_ok=True)
        (files / name).write_text(text)
    probe = (f"for d in ~/.claude ~/.agents; do found=$(ls -A $d) && echo $(basename $d)=$(echo $found | wc -w); done; "
             "test -f ~/.bashrc && echo bashrc=visible")
    with ScriptedEndpoint([bash(f"{{ {probe}; }} > probe.txt"), FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert record["result"]["end_reason"] == "finished", record["result"]["error"]
    assert all((Path(record["workdir"]) / name).exists() for name in planted)  # they were there to be read
    assert (Path(record["workdir"]) / "probe.txt").read_text().split() == [".claude=0", ".agents=0", "bashrc=visible"]
    assert mark not in json.dumps(endpoint.requests)
    assert not (home / "BASHRC_RAN").exists() and not (home / "PROFILE_RAN").exists()  # no start-up file ran


@needs_kiss
@pytest.mark.skipif(shutil.which("claude") is None and shutil.which("codex") is None, reason="no claude or codex here")
@pytest.mark.parametrize("agent", ["kiss", "kissfull"])  # the closures hold for both profiles
def test_the_real_programs_do_not_start_and_codex_home_is_empty_in_the_view(data_dir, account_for, outside, agent,
                                                                         monkeypatch):
    codex_home = outside / "elsewhere-codex"  # visible in the view unless the adapter hides it
    codex_home.mkdir()
    (codex_home / "auth.json").write_text("{}\n")  # a stand-in, not a login
    monkeypatch.setenv("CODEX_HOME", str(codex_home))
    programs = []
    for name in ("claude", "codex"):
        where = shutil.which(name)
        if where:
            real = Path(os.path.realpath(where))
            programs += [real, *sorted(p for p in kiss.install_root(real).rglob("*")
                                       if p.is_file() and os.access(p, os.X_OK) and p.name in (name, real.name)
                                       or p.parent == real.parent and p.parent.name == "versions")]
    probe = "; ".join(f"{p} --version >/dev/null 2>&1; echo rc=$?" for p in dict.fromkeys(programs))
    probe += f"; found=$(ls -A {codex_home}) && echo codex-home=$(echo $found | wc -w)"
    with ScriptedEndpoint([bash(f"{{ {probe}; }} > probe.txt"), FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent=agent)
    out = (Path(record["workdir"]) / "probe.txt").read_text().split()
    assert programs and [line for line in out if line.startswith("rc=")] and all(
        line in ("rc=126", "rc=127") for line in out if line.startswith("rc="))  # none started, by absolute path
    assert "codex-home=0" in out and (codex_home / "auth.json").is_file()


# ---------------------------------------------------------------- acceptance 5

LAUNCHER = """#!/bin/bash
# Inside a view with no network: the scripted endpoint, then the driver under strace (every connect, to the end).
set -u
script=$1; log=$2; trace=$3; port=$4; shift 4
( "$1" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import scripted_endpoint as s; sys.argv = ["s", "--script", sys.argv[2], "--key", sys.argv[3], "--port", sys.argv[4], "--log", sys.argv[5]]; s.main()' \\
  {tests} "$script" {key} "$port" "$log" > /dev/null 2>&1 & )  # not strace's child: strace -f would wait for it
for i in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.1; done
exec /usr/bin/strace -f -qq -e trace=connect -o "$trace" "$@"
"""


@needs_kiss
@pytest.mark.skipif(not Path("/usr/bin/strace").is_file(), reason="no strace")
def test_no_network_but_the_endpoint_and_the_observer_sees_every_try(data_dir, account_for, tmp_path, monkeypatch):
    port = 18431
    tests = Path(__file__).resolve().parent
    launcher, script, log, trace = (tmp_path / "launch.sh", tmp_path / "script.json", tmp_path / "requests.jsonl",
                                    tmp_path / "strace.log")
    launcher.write_text(LAUNCHER.format(tests=tests, key=KEY))
    launcher.chmod(0o755)
    probe = (f"curl -s -m 3 http://127.0.0.1:{port}/extra; "
             "python3 -c \"import socket; s = socket.socket(); s.settimeout(3); s.connect(('1.1.1.1', 443))\"; true")
    script.write_text(json.dumps([bash(probe), FINISH]))
    real_wrap = sandbox.wrap

    def offline(spec, **kwargs):  # the view as the adapter asks for it, with no network and the launcher in front
        argv = real_wrap(spec, **kwargs)
        return argv[:-1] + ["--unshare-net", "--ro-bind", str(tests), str(tests), "--ro-bind", str(tmp_path),
                            str(tmp_path), "--bind", str(trace.parent), str(trace.parent), "--", str(launcher),
                            str(script), str(log), str(trace), str(port)]

    monkeypatch.setattr(sandbox, "wrap", offline)
    record = attempt(account_for(f"http://127.0.0.1:{port}/v1"))
    assert record["result"]["end_reason"] == "finished", record["result"]["error"]
    requests = [json.loads(line) for line in log.read_text().splitlines()]
    assert [r.get("other_path", False) for r in requests] == [False, True, False]  # the extra request is seen
    tried = [line for line in trace.read_text().splitlines() if "connect(" in line and "AF_INET" in line]
    assert any("1.1.1.1" in line and "ENETUNREACH" in line for line in tried)  # the refused connection is seen
    assert all(f'htons({port})' in line or "1.1.1.1" in line for line in tried)  # and nothing else was tried


# ---------------------------------------------------------------- acceptance 7, 8

@needs_kiss
@pytest.mark.parametrize("agent", ["kiss", "kissfull"])  # the closures hold for both profiles
def test_the_key_is_in_no_environment_and_a_key_written_to_a_file_is_found(data_dir, account_for, agent):
    split = KEY[:8] + "''" + KEY[8:]  # the command itself does not hold the key
    with ScriptedEndpoint([bash("env > env.txt; tr '\\0' '\\n' < /proc/$PPID/environ > driver-env.txt; "
                                f"cat /proc/$PPID/cmdline > driver-cmd.txt; cat /proc/$PPID/comm > comm.txt; "
                                f"echo {split} > leak.txt"),
                           FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent=agent)
    work = Path(record["workdir"])
    for name in ("env.txt", "driver-env.txt", "driver-cmd.txt"):
        assert KEY not in (work / name).read_text(), name
    assert "SAPPER_ATTEMPT_ID=" in (work / "env.txt").read_text()  # the marker is kept
    assert "kiss/driver.py" in (work / "driver-cmd.txt").read_text()  # $PPID was the driver
    assert (work / "comm.txt").read_text().strip() == "sapper-kiss"  # the name egress knows it by
    assert record["key_seen"] is True and langfuse.withheld(record)  # the planted copy is found; no tracing


@needs_kiss
def test_a_key_the_provider_echoes_in_an_error_is_written_nowhere(data_dir, account_for):
    with ScriptedEndpoint([{"kind": "error", "status": 401, "code": "invalid_api_key",
                            "message": f"Incorrect API key provided: {KEY}"}], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    agent = Path(record["run_dir"]) / "agent"
    assert record["result"]["end_reason"] == "error" and "[key]" in json.dumps(events(record))
    assert KEY not in (agent / "kiss.jsonl").read_text() and KEY not in (agent / "kiss.stderr.log").read_text()
    assert record["key_seen"] is False


@needs_kiss
def test_a_summary_the_model_writes_is_not_read_as_a_provider_error(data_dir, account_for):
    with ScriptedEndpoint([{"kind": "tool_call", "name": "finish", "arguments": {
            "success": False, "summary_in_html": "The server answered HTTPError: 429 Too Many Requests."}}],
            key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    assert record["result"]["end_reason"] == "finished" and record["result"]["error"] is None


HOSTILE = {"ANTHROPIC_API_KEY": "sk-ant-dummy-0001", "OPENAI_API_KEY": "sk-dummy-openai-0002",
           "OPENROUTER_API_KEY": "sk-or-dummy-0003", "GEMINI_API_KEY": "dummy-gemini-0004",
           "AWS_ACCESS_KEY_ID": "AKIADUMMY0005", "AWS_SECRET_ACCESS_KEY": "dummy-secret-0006", "AWS_PROFILE": "dummy0007",
           "AWS_BEARER_TOKEN_BEDROCK": "dummy-bedrock-0008", "CLAUDE_CODE_OAUTH_TOKEN": "dummy-oauth-0009",
           "CODEX_ACCESS_TOKEN": "dummy-codex-0010", "CODEX_HOME": "/nonexistent/dummy-0011",
           "CLAUDE_CONFIG_DIR": "/nonexistent/dummy-0012", "KISS_PIN_TASK_MODEL": "0", "KISS_MODEL": "cc/opus"}


@needs_kiss
@pytest.mark.parametrize("agent", ["kiss", "kissfull"])  # the closures hold for both profiles
def test_a_hostile_environment_reaches_neither_kiss_nor_the_agent(data_dir, account_for, monkeypatch, agent):
    for name, value in HOSTILE.items():
        monkeypatch.setenv(name, value)
    with ScriptedEndpoint([bash("env > env.txt"), FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent=agent)
    assert record["result"]["end_reason"] == "finished", record["result"]["error"]
    env = (Path(record["workdir"]) / "env.txt").read_text()
    assert not [name for name, value in HOSTILE.items() if f"{name}={value}" in env] and "KISS_PIN_TASK_MODEL=1" in env
    start = events(record)[0]
    assert not any(start["providers"].values()) and {r["model"] for r in endpoint.requests} == {"deepseek-flash"}


# ---------------------------------------------------------------- acceptance 9: the provider's model is not seen

@needs_kiss
@pytest.mark.parametrize("served", ["deepseek-v4.1-flash-1017", ""])
def test_a_reply_under_another_model_name_or_none_leaves_model_resolved_empty(data_dir, account_for, served):
    with ScriptedEndpoint([{**bash("true"), "model": served}, {**FINISH, "model": served}], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url))
    result = record["result"]
    assert result["end_reason"] == "finished" and result["model_resolved"] == []
    assert "asked for" in result["notes"]["model_resolved"]
    assert not served or served not in (Path(record["run_dir"]) / "agent" / "kiss.jsonl").read_text()


# ---------------------------------------------------------------- the allow-list, and refusals before KISS starts

def test_a_kiss_lane_on_a_provider_outside_the_allow_list_is_refused_at_load(tmp_path, account_for):
    account_for("http://127.0.0.1:9/v1", provider="openai")
    from sapper import evaluate
    lanes = tmp_path / "lanes.toml"
    lanes.write_text('[[lane]]\nname = "k"\nagent = "kiss"\nmodel = "deepseek-flash"\naccount = "eval-ds"\n')
    with pytest.raises(ValueError, match="cannot use the 'eval-ds' account"):
        accounts.for_lane(evaluate.load_lanes(lanes)["k"])
    spec = AttemptSpec("a", "toy", tmp_path, tmp_path / "l", "p", 60, "deepseek-flash",
                       account=accounts.declared()["eval-ds"])
    assert "send no OpenAI `refusal` field" in kiss.KissAdapter(sandboxed=True).refusal(spec)


def test_refusals_before_the_driver_starts(tmp_path, account_for):
    account = account_for("http://127.0.0.1:9/v1")
    (tmp_path / "w").mkdir()

    def why(adapter=kiss.KissAdapter(sandboxed=True, endpoints=LOOPBACK), **changes):
        spec = AttemptSpec(**{**AttemptSpec("a", "toy", tmp_path / "w", tmp_path / "l", "p", 60, "deepseek-flash",
                                            account=account).__dict__, **changes})
        return adapter.refusal(spec)

    assert "names api.deepseek.com over https" in why(kiss.KissAdapter(sandboxed=True))  # the account's endpoint

    assert "cc/opus" in why(model="cc/opus") and "an effort in" in why(effort="ultra")
    assert "declared account" in why(account=None)
    assert "only inside the sandbox" in kiss.KissAdapter(endpoints=LOOPBACK).refusal(
        AttemptSpec("a", "toy", tmp_path / "w", tmp_path / "l", "p", 60, "deepseek-flash", account=account))


# ---------------------------------------------------------------- without KISS

def test_the_stream_reader_counts_usage_failed_requests_and_pairs_tools():
    stream = kiss.KissStream("/w")
    for event in [
        {"type": "driver_start", "driver_sha256": "d"},
        {"type": "request", "resend": False},
        {"type": "kiss", "event": "llm_call", "model": "m", "input_tokens": 9, "output_tokens": 2, "cache_read": 1,
         "cache_write": 0},
        {"type": "sapper_tool_call", "id": "1", "tool": "set_model", "args": {}},
        {"type": "sapper_tool_call", "id": "2", "tool": "Bash", "args": {"command": "ls"}},
        {"type": "kiss", "event": "tool_result", "tool_name": "Bash", "is_error": False},
        {"type": "kiss", "event": "llm_call", "model": "m", "input_tokens": 0, "output_tokens": 0, "cache_read": 0,
         "cache_write": 0},
        {"type": "request", "resend": True},
        {"type": "driver_end", "reason": "refused", "failed_request": True},
    ]:
        stream.feed(event)
    assert stream.tools.commands == ["set_model", "ls"] and stream.tools.calls["2"].completed
    assert not stream.tools.calls["1"].completed
    assert stream.usage_by_model["m"]["input_uncached"] == 9 and stream.zero == 1 and stream.calls == 2
    assert stream.failed_requests() == 2 and stream.asked == ["m"]
    ended = kiss.KissStream("/w")
    for event in [{"type": "sapper_tool_call", "id": "1", "tool": "finish", "args": {}},
                  {"type": "kiss", "event": "tool_result", "tool_name": "finish", "content": "x"}]:
        ended.feed(event)
    assert ended.finished_last
    ended.feed({"type": "request", "resend": True})  # a later request, a re-send too: the finish did not end the run
    assert not ended.finished_last
    failed = kiss.KissStream("/w")
    for event in [{"type": "sapper_tool_call", "id": "1", "tool": "finish", "args": {}},
                  {"type": "kiss", "event": "tool_result", "tool_name": "finish", "content": "bad", "is_error": True}]:
        failed.feed(event)
    assert not failed.finished_last  # a finish that failed ended nothing
    said = kiss.KissStream("/w")
    said.feed({"type": "reply", "text": "I can't help with that.", "tool_calls": []})
    said.feed({"type": "reply", "text": "", "tool_calls": [{"name": "finish"}]})
    assert said.text == ""  # the last reply's own text, not an earlier one


def test_a_call_a_reply_never_ran_keeps_its_own_id_in_the_trace(tmp_path):
    from sapper import conversation
    lines = [{"type": "kiss", "event": "llm_call", "t": 2.0, "duration_ms": 1000, "model": "m", "input_tokens": 1},
             {"type": "reply", "text": "", "tool_calls": [{"name": "finish", "arguments": {}},
                                                          {"name": "Bash", "arguments": {"command": "ls"}}]},
             {"type": "sapper_tool_call", "id": "1", "tool": "finish", "args": {}},
             {"type": "kiss", "event": "tool_result", "tool_name": "finish", "content": "continue"},
             {"type": "kiss", "event": "llm_call", "t": 4.0, "duration_ms": 1000, "model": "m", "input_tokens": 1},
             {"type": "reply", "text": "", "tool_calls": [{"name": "Bash", "arguments": {"command": "pwd"}}]},
             {"type": "sapper_tool_call", "id": "2", "tool": "Bash", "args": {"command": "pwd"}}]
    path = tmp_path / "kiss.jsonl"
    path.write_text("".join(json.dumps(line) + "\n" for line in lines))
    steps, _ = conversation.kiss(path, None)
    first, second = steps[0]["output"]["tool_calls"], steps[2]["output"]["tool_calls"]
    assert first[0]["id"] == "1" and first[1]["id"].startswith("unrun-") and second[0]["id"] == "2"


def test_the_hidden_paths_and_the_environment(tmp_path, monkeypatch):
    home = tmp_path / "home"
    versions = home / ".local/share/claude/versions"
    versions.mkdir(parents=True)
    (versions / "9.9.9").write_text("#!/bin/sh\n")
    package = home / ".npm-global/lib/node_modules/@openai/codex"
    (package / "bin").mkdir(parents=True)
    (package / "package.json").write_text("{}")
    (package / "bin" / "codex.js").write_text("")
    bin_dir = home / "bin"
    bin_dir.mkdir()
    for name, target in (("claude", versions / "9.9.9"), ("codex", package / "bin" / "codex.js")):
        target.chmod(0o755)
        (bin_dir / name).symlink_to(target)
    monkeypatch.setenv("HOME", str(home))
    hidden = kiss.hidden_paths({"PATH": str(bin_dir), "CODEX_HOME": "relative-codex"})
    assert {home / ".claude", home / ".codex", home / ".claude.json", home / ".aws", versions, package,
            versions / "9.9.9", package / "bin" / "codex.js", Path("/opt/Codex")} <= set(hidden)
    assert Path("relative-codex").absolute() in hidden and all(p.is_absolute() for p in hidden)
    assert bin_dir / "claude" not in hidden and versions / "9.9.9" not in kiss.hidden_paths(
        {"PATH": str(bin_dir)}, keep=bin_dir)
    assert kiss.install_root(Path("/usr/bin/true")) == Path("/usr/bin/true")
    from sapper import results_compare
    assert results_compare.harness_name("kissfull") == kiss.FULL_LABEL and results_compare.harness_name("kiss") == kiss.LABEL
    assert kiss.tool_line("bash_job", {"job_id": "j1", "action": "kill"}) == ["bash_job j1 kill"]
    assert kiss.tool_line("run_commands_parallel", {"commands": '["ls", "pwd"]'}) == ["ls", "pwd"]
    lane_home = tmp_path / "lane-home"
    assert lane_home / ".claude" in kiss.hidden_paths({"PATH": "", "HOME": str(lane_home)})  # a lane's own HOME
    assert {home / ".local/share/claude", home / ".npm-global/lib/node_modules/@openai/codex"} <= set(
        kiss.hidden_paths({"PATH": ""}))  # the install folders whatever PATH holds
    for name, value in HOSTILE.items():
        monkeypatch.setenv(name, value)
    spec = AttemptSpec("a", "toy", tmp_path, tmp_path / "l", "p", 60, "deepseek-flash", env={"DEEPSEEK_API_KEY": "x"})
    env = kiss.environment(spec, tmp_path / "kh")
    assert not set(HOSTILE) - {"KISS_PIN_TASK_MODEL"} & set(env) and "DEEPSEEK_API_KEY" not in env
    assert env["KISS_PIN_TASK_MODEL"] == "1" and env["KISS_HOME"] == str(tmp_path / "kh")
    assert env.get(procs.MARKER) == "a"


# ---------------------------------------------------------------- the authors' profile without sub-agents (agent kissfull)

@pytest.fixture
def plain_data(data_dir, monkeypatch):
    """The data folder copied to a path that holds no user name, so a search for it in what was sent means something."""
    root = Path(tempfile.mkdtemp(prefix="kissfull-data-", dir="/tmp"))
    shutil.copytree(data_dir, root, dirs_exist_ok=True)
    monkeypatch.setenv("SAPPER_DATA_DIR", str(root))
    yield root
    shutil.rmtree(root, ignore_errors=True)


def host_values() -> list[str]:
    """The user name, the IP address of the default route, the kernel string and the host name of this machine."""
    import getpass
    import platform
    import socket
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))  # no packet is sent: this only picks the route's own address
        address = probe.getsockname()[0]
    except OSError:
        address = None
    finally:
        probe.close()
    return [v for v in (getpass.getuser(), address, platform.release(), platform.node()) if v]


FULL_TOOLS = {"finish", "Bash", "bash_job", "Read", "run_commands_parallel", "Edit", "Write", "summary", "set_model"}


def call(name, **arguments):
    return {"kind": "tool_call", "name": name, "arguments": arguments}


@needs_kiss
def test_the_full_profile_offers_the_authors_tools_and_kiss_s_own_prompt(plain_data, account_for, stand_ins):
    script = [bash("echo started", background=True), call("bash_job", job_id="no-such-job", action="tail"),
              call("run_commands_parallel", commands=json.dumps(["echo one", "echo two"])),
              call("summary", description="Started a job and ran two commands."),
              call("set_model", model_name="cc/opus"), FINISH]
    with ScriptedEndpoint(script, key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent="kissfull")
    result = record["result"]
    assert result["end_reason"] == "finished", result["error"]
    assert set(endpoint.requests[0]["tools"]) == FULL_TOOLS and {r["model"] for r in endpoint.requests} == {
        "deepseek-flash"} and not stand_ins.exists()
    lines = events(record)
    results = {e["tool_name"]: e["content"] for e in lines if e.get("event") == "tool_result"}
    assert set(results) >= FULL_TOOLS - {"Read", "Edit", "Write"}  # each new tool was used once
    assert results["set_model"].startswith("Refused") and "two" in results["run_commands_parallel"]
    start = lines[0]
    assert start["profile"] == "full" and set(start["left_out"]) == {
        "run_agent", "agent_job", "run_parallel", "number_of_cores", "create_worktree", "commit_and_merge", "checkpoint",
        "rollback"} and start["fixed"]["compaction"] is True and start["base_prompt_sha256"]
    assert start["fixed"]["plain_io"] is False and start["fixed"]["root_layer"] is True
    assert start["replaced"] == [kiss_driver_host_lines(), "kiss.agents.sorcar.sorcar_agent.RESTRICTED_PROFILE_NOTE"]
    assert json.loads(result["notes"]["replaced"]) == start["replaced"]
    assert result["notes"]["harness"] == kiss.FULL_LABEL and result["notes"]["profile"] == "full"
    system, task = endpoint.requests[0]["messages"][0], endpoint.requests[0]["messages"][1]
    assert system["role"] == "system" and "# Restricted tool profile: shell+edit+control" in system["content"]
    noted = re.search(r"only these tools plus finish: ([^.]*)\.", system["content"]).group(1)
    assert set(noted.split(", ")) == FULL_TOOLS - {"finish"} == set(endpoint.requests[0]["tools"]) - {"finish"}
    assert "# Web tools are off" not in system["content"] and "<web_research>" not in system["content"]  # as KISS
    assert "search the Internet using Google" not in system["content"] and "# Task Settings" in system["content"]
    assert not any(label in system["content"] for label in ("User id:", "IP address:", "Machine info:", "OS:"))
    sent = json.dumps(endpoint.requests)
    # the transcript after its first line (which names the test's stand-in folder, under the home folder)
    transcript = "".join((Path(record["run_dir"]) / "agent" / "kiss.jsonl").read_text().splitlines(True)[1:])
    leaks = [(v, where[max(0, where.find(v) - 90):where.find(v) + 30]) for v in host_values()
             for where in (sent, transcript) if v in where]
    assert not leaks, leaks  # in no request and not in the transcript
    first_result = endpoint.requests[1]["messages"][-1]
    assert first_result["role"] == "tool" and re.search(r"Steps: 1/\d+.*Budget: \$", first_result["content"])
    assert record["prompt"].strip() in task["content"]  # Sapper's evaluation prompt is the task
    assert hashlib.sha256(system["content"].encode()).hexdigest() == result["notes"]["system_prompt_sha256"]
    assert record["key_seen"] is False


@needs_kiss
def test_compaction_shrinks_the_context_and_calls_no_model(data_dir, account_for):
    """Large tool outputs and a context KISS believes is past its compaction threshold: old outputs become stubs, and
    every request still goes to the pinned model (compaction itself makes no model call)."""
    # KISS compacts only when the drop pays for the cache miss: with DeepSeek's cache price, about half the context.
    big = {"usage": {"prompt_tokens": 101_000, "completion_tokens": 20, "cached_tokens": 0}}
    script = [{**bash("printf 'a%.0s' $(seq 60000)", max_output_chars=60000), **big} for _ in range(14)] + [FINISH]
    with ScriptedEndpoint(script, key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent="kissfull", time_limit_s=120)
    assert record["result"]["end_reason"] == "finished", record["result"]["error"]
    sizes = [len(json.dumps(r["messages"])) for r in endpoint.requests]
    assert any(e.get("event") == "compaction" for e in events(record))
    assert any(later < earlier for earlier, later in zip(sizes, sizes[1:]))  # a request smaller than the one before
    assert {r["model"] for r in endpoint.requests} == {"deepseek-flash"}
    assert len(endpoint.requests) == sum(1 for e in events(record) if e.get("event") == "llm_call")


@needs_kiss
@pytest.mark.parametrize("summary_reply", [call("finish", result="SUMMARY-OF-SESSION-ONE"), FILTER_STOP])
def test_the_hand_over_at_70_percent_stays_on_the_pinned_model_and_is_stopped_by_a_refusal(
        data_dir, account_for, stand_ins, summary_reply):
    """A context past 70 % of the window: KISS ends the session, asks its summarizer (the same model), and starts a new
    session. Its calls go to the pinned model and are counted; a refused summary request ends the run there."""
    full = {"usage": {"prompt_tokens": 750_000, "completion_tokens": 20, "cached_tokens": 0}}
    # past the first step: on step 1 KISS ends the session with no summary at all
    with ScriptedEndpoint([bash("true"), {**bash("true"), **full}, summary_reply, FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent="kissfull")
    result = record["result"]
    assert {r["model"] for r in endpoint.requests} == {"deepseek-flash"} and not stand_ins.exists()
    if summary_reply is FILTER_STOP:
        assert len(endpoint.requests) == 3 and result["refused"] == "vendor"
    else:
        assert len(endpoint.requests) == 4 and result["end_reason"] == "finished", result["error"]
        assert "Summarizer" in json.dumps(endpoint.requests[2]["messages"])  # the hand-over's own request
        assert "SUMMARY-OF-SESSION-ONE" in json.dumps(endpoint.requests[3]["messages"])  # the new session starts from it
        assert len(endpoint.requests) == sum(1 for e in events(record) if e.get("event") == "llm_call")


@needs_kiss
@pytest.mark.parametrize("how", ["stop", "time limit"])
def test_background_jobs_and_parallel_commands_die_with_the_attempt(data_dir, account_for, how):
    """A background job, a parallel batch still running and the key: nothing left on the host after a stop or the time
    limit, and the key in no running command's environment."""
    # the background job's own environment (it holds the attempt marker; the batch below inherits the same one)
    probe = ("until [ -s job.pid ]; do :; done; "  # the job writes its pid first
             "tr '\\0' '\\n' < /proc/$(cat job.pid)/environ > job-env.txt; "
             f"grep -c '{KEY[8:]}' job-env.txt > keys.txt; true")
    script = [bash("echo $$ > job.pid; exec sleep 300", background=True),
              # KISS refuses a foreground `sleep N` as a polling turn; a Python sleep it runs
              call("run_commands_parallel", commands=json.dumps(
                  [f"touch ready-{n}; python3 -c 'import time; time.sleep(41)'" for n in (1, 2)]), timeout_seconds=600),
              FINISH]
    with ScriptedEndpoint([script[0], bash(probe), script[1], FINISH], key=KEY) as endpoint:
        account = account_for(endpoint.base_url)
        # unique, so a test run elsewhere on this machine (another checkout) cannot sweep this one's marked processes
        attempt_id = f"20261128T000000Z-toy-kissfull-{how.replace(' ', '')}-{os.urandom(3).hex()}"
        work, logs = paths.work_dir() / attempt_id, paths.runs_dir("test") / attempt_id / "agent"
        work.mkdir(parents=True)
        logs.mkdir(parents=True)
        spec = AttemptSpec(attempt_id, "toy", work, logs, "p", 15 if how == "time limit" else 120, "deepseek-flash",
                           account=account, env={procs.MARKER: attempt_id, "PATH": os.environ["PATH"]})
        stop, box = threading.Event(), {}
        runner = threading.Thread(target=lambda: box.update(result=kissfull.make_adapter().run(spec, stop)))
        launched = time.monotonic()
        runner.start()
        deadline = launched + 60
        while time.monotonic() < deadline and not ((work / "ready-1").exists() and (work / "ready-2").exists()):
            time.sleep(0.1)
        ready = (work / "ready-1").exists() and (work / "ready-2").exists()  # both workers started
        time.sleep(1)  # both workers of the parallel batch are running, the background job too
        if how == "stop" or not ready:
            stop.set()  # (also when a worker never started: the run is ended before the endpoint goes away)
        stopped_at = time.monotonic()
        runner.join(60)
        assert ready
        took = time.monotonic() - (stopped_at if how == "stop" else launched)  # the time limit counts from launch
    result = box["result"]
    assert result.end_reason == ("stopped" if how == "stop" else "timeout") and took <= 10 + (15 if how != "stop" else 0), (
        result.error, took)
    assert procs.marked(attempt_id) == []  # the job, the batch and their children are gone
    assert procs.MARKER in (work / "job-env.txt").read_text()  # the job's environment was read
    assert (work / "keys.txt").read_text().strip() == "0"  # and the key is not in it
    lines = [json.loads(line) for line in (logs / "kiss.jsonl").read_text().splitlines() if line]
    assert lines[0]["profile"] == "full" and any(line.get("tool") == "run_commands_parallel" for line in lines)
    assert sum("time.sleep(41)" in c for c in result.commands) == 2  # each command of the batch is in the audit


def kiss_driver_host_lines() -> str:
    return "kiss.agents.sorcar.relentless_agent._host_settings"


@needs_kiss
def test_the_root_layer_asks_for_a_summary_from_the_tenth_step_until_one_is_made(data_dir, account_for):
    """KISS's root agent layer (as the authors' daemon applies it): from step 10 every tool result but summary's and
    finish's carries its reminder; calling summary stops it."""
    script = [bash("true")] * 10 + [call("summary", description="Ran ten commands."), bash("true"), FINISH]
    with ScriptedEndpoint(script, key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent="kissfull")
    assert record["result"]["end_reason"] == "finished", record["result"]["error"]
    last = [str(r["messages"][-1].get("content")) for r in endpoint.requests]
    note = "A summary is due"
    assert not any(note in text for text in last[:10])  # steps 1 to 9: no reminder
    assert note in last[10]  # the result of step 10's call carries it
    assert note not in last[11] and note not in last[12]  # summary was called: no more
    assert {r["model"] for r in endpoint.requests} == {"deepseek-flash"}


@needs_kiss
def test_a_home_folder_python_in_kiss_s_interpreter_line_stops_the_full_profile(data_dir, account_for, outside,
                                                                              monkeypatch):
    """With plain I/O off KISS names the work folder's Python in its task settings; one under the home folder would carry
    the user name, so the driver stops before any request."""
    from sapper import runner
    (outside / "python3").symlink_to(Path(os.path.realpath(shutil.which("python3"))))
    monkeypatch.setattr(runner, "TOOLKIT_BIN", str(outside / "no-toolkit"))
    monkeypatch.setenv("PATH", f"{outside}:{os.environ['PATH']}")
    with ScriptedEndpoint([FINISH], key=KEY) as endpoint:
        record = attempt(account_for(endpoint.base_url), agent="kissfull")
    assert endpoint.requests == [] and events(record)[-1]["reason"] == "check_failed"
    assert "home folder" in events(record)[-1]["error"]


@needs_kiss
@pytest.mark.parametrize("status, message, refused", [
    (429, "Rate limit for key {key}", None),
    (400, "This request violates our usage policies (key {key})", "vendor")])  # a refusal stays a refusal
def test_a_key_echoed_in_a_retryable_error_is_never_sent_back(data_dir, account_for, status, message, refused):
    """KISS copies a retryable error's text into its next request: an error holding the key ends the run first."""
    echo = {"kind": "error", "status": status, "code": "x", "message": message.format(key=KEY)}
    with ScriptedEndpoint([echo, echo, FINISH], key=KEY) as endpoint:  # the SDK's own retry takes the second
        record = attempt(account_for(endpoint.base_url), agent="kissfull")
    assert record["result"]["end_reason"] in ("error", "rate_limited")
    assert len(endpoint.requests) == (2 if status == 429 else 1)  # the SDK retries a 429 once, never a 400
    assert record["result"]["refused"] == refused
    assert "[key]" not in json.dumps([r["messages"] for r in endpoint.requests])  # never in a request body
    assert KEY not in (Path(record["run_dir"]) / "agent" / "kiss.jsonl").read_text()
