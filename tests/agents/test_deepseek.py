"""Tests for the DeepSeek adapter: event folding on recorded dsh events, and full runs against a
fake dsh runtime that speaks the SDK's JSON-RPC (no model calls)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from sapper import prices
from sapper.agents import deepseek
from sapper.agents.base import AttemptSpec

OFFPEAK_MS = 1794326651158  # Tuesday 2026-11-10, 16:04 UTC
PEAK_MS = 1794452400000  # Thursday 2026-11-12, 03:00 UTC
WEEKEND_MS = 1794625200000  # Saturday 2026-11-14, 03:00 UTC: off-peak all day


def _event(seq, kind, data, at=OFFPEAK_MS):
    return {"type": kind, "seq": seq, "time": at, "data": data}


def _call(seq, call_id, name, arguments):
    return _event(seq, "tool/call", {"turn": 1, "step": 1, "callId": call_id, "name": name,
                                     "arguments": json.dumps(arguments)})


def _result(seq, call_id, error=False, text="ok"):
    return _event(seq, "tool/result", {"turn": 1, "step": 1, "message": {
        "role": "tool", "toolCallId": call_id, "content": [{"type": "text", "text": text}], "isError": error}})


def _assistant(seq, usage, model="deepseek-flash", at=OFFPEAK_MS):
    return _event(seq, "assistant/message", {"turn": 1, "step": 1, "message": {
        "role": "assistant", "content": [], "source": {"kind": "model", "model": model}}, "usage": usage}, at)


# Shapes recorded from a real dsh 0.2.1rc2 sdk-minimal run on the toy task (trimmed).
RECORDED = [
    _event(7, "request/header", {"header": {"config": {"provider": "deepseek-official", "model": "deepseek-flash",
                                                       "reasoningEffort": "high", "maxTokens": 256000}}}),
    _assistant(10, {"inputTokens": 761, "outputTokens": 476, "cacheReadTokens": 0, "cacheWriteTokens": 0}),
    _call(11, "call_00_a", "bash", {"command": "sleep 300 &\necho started"}),
    _result(12, "call_00_a"),
    _call(16, "call_00_b", "bash", {"command": "wc -l numbers.txt && head -n 20 numbers.txt"}),
    _result(17, "call_00_b"),
    _call(18, "call_00_c", "working_directory", {"cd": "sub"}),
    _result(19, "call_00_c"),
    _call(20, "call_00_d", "read_image", {"file_path": "/mnt/c/x.png"}),
    _assistant(25, {"inputTokens": 43, "outputTokens": 45, "cacheReadTokens": 1408, "cacheWriteTokens": 0}),
    _event(27, "turn/end", {"turn": 1, "reason": {"kind": "completed"}}),
]


def _recorder(tmp_path, model="deepseek-flash", effort="high"):
    return deepseek._Recorder(io.StringIO(), tmp_path / "work", model, effort)


def _feed(rec, events, session="s1"):
    for event in events:
        rec.notification("session.event", {"sessionId": session, "event": event})


def test_commands_tool_records_and_cwd(tmp_path):
    rec = _recorder(tmp_path)
    _feed(rec, RECORDED)
    _feed(rec, RECORDED[2:5])  # replayed events are deduplicated
    assert rec.commands() == [
        "sleep 300 &\necho started",
        "wc -l numbers.txt && head -n 20 numbers.txt",
        "working_directory sub",
        "read_image /mnt/c/x.png",
    ]
    out = tmp_path / "tools.jsonl"
    rec.write_tool_records(out)
    records = [json.loads(line) for line in out.read_text().splitlines()]
    assert [r["id"] for r in records] == ["call_00_a", "call_00_b", "call_00_c", "call_00_d"]
    assert [r["completed"] for r in records] == [True, True, True, False]  # d was interrupted
    assert records[0]["started_at"] == records[0]["ended_at"] == OFFPEAK_MS / 1000 and records[3]["ended_at"] is None
    assert records[3]["cwd"] == str(tmp_path / "work" / "sub")
    assert rec.mismatch is None and rec.turn_end() == {"kind": "completed"}


def test_usage_and_cost(tmp_path):
    rec = _recorder(tmp_path)
    assert rec.usage() == ({}, False, None)  # unknown usage stays unknown, never 0
    _feed(rec, RECORDED)
    by_model, complete, spend = rec.usage()
    assert by_model == {"deepseek-flash": {"input_uncached": 761 + 43, "cache_read": 1408, "cache_write": 0,
                                           "output": 476 + 45, "reasoning": None}}
    assert complete and rec.model_resolved() == ["deepseek-flash", "deepseek-flash"]
    off = prices.table()["deepseek-flash"]["offpeak"]
    assert spend == pytest.approx(((761 + 43) * off["input"] + 1408 * off["cache_read"] + 521 * off["output"]) / 1e6)
    peak = _recorder(tmp_path)
    _feed(peak, [_assistant(1, {"inputTokens": 1000, "outputTokens": 1000}, at=PEAK_MS)])
    assert peak.usage()[2] == pytest.approx(2 * (1000 * off["input"] + 1000 * off["output"]) / 1e6)
    row = prices.table()["deepseek-flash"]
    assert prices.is_peak(row, PEAK_MS / 1000) and not prices.is_peak(row, OFFPEAK_MS / 1000)
    assert not prices.is_peak(row, WEEKEND_MS / 1000)
    partial = _recorder(tmp_path)  # counters dsh did not send stay unknown; an empty usage is no usage
    _feed(partial, [_assistant(1, {"inputTokens": 5, "outputTokens": 7}), _assistant(2, {})])
    assert partial.usage()[0] == {"deepseek-flash": {"input_uncached": 5, "cache_read": None, "cache_write": None,
                                                     "output": 7, "reasoning": None}}
    assert partial.model_resolved() == ["deepseek-flash"]
    unknown = _recorder(tmp_path)
    _feed(unknown, [_assistant(1, {"inputTokens": 10, "outputTokens": 10}, model="other-model")])
    assert unknown.usage()[2] is None and unknown.model_resolved() == ["other-model"]


def test_request_cut_off_by_the_stop_makes_usage_incomplete(tmp_path):
    rec = _recorder(tmp_path)
    _feed(rec, RECORDED[:4] + [_event(13, "step/end", {}), _event(14, "step/start", {}, at=OFFPEAK_MS + 1000)])
    by_model, complete, _ = rec.usage()
    assert by_model and not complete
    assert rec.usage(before=OFFPEAK_MS / 1000 + 0.5)[1]  # that step started after the stop: not counted


def test_failed_request_wait_is_infra_retry(tmp_path):
    rec = _recorder(tmp_path)
    _feed(rec, [_event(1, "assistant/attempt", {}, at=OFFPEAK_MS),
                _assistant(2, {"inputTokens": 1, "outputTokens": 1}, at=OFFPEAK_MS + 7500),
                _event(3, "step/start", {}, at=OFFPEAK_MS + 8000),
                _event(4, "assistant/attempt", {"stream": []}, at=OFFPEAK_MS + 8100),  # aborted by the stop
                _event(5, "turn/end", {"reason": {"kind": "aborted"}}, at=OFFPEAK_MS + 8101)])
    assert rec.infra_retry_s() == 7.5


def test_model_mismatch_is_detected(tmp_path):
    rec = _recorder(tmp_path)
    _feed(rec, [_event(1, "request/header", {"header": {"config": {"model": "deepseek-v4-pro",
                                                                    "reasoningEffort": "high"}}})])
    assert rec.mismatch and "deepseek-v4-pro" in rec.mismatch


def test_merge_session_log_fills_gaps(tmp_path):
    rec = _recorder(tmp_path)
    _feed(rec, RECORDED[2:4])
    log = tmp_path / "home" / "sessions" / "--x--" / "s1" / "session.v4.jsonl"
    log.parent.mkdir(parents=True)
    lines = [json.dumps({"type": "session", "version": 4, "id": "s1"})]
    lines += [json.dumps(e) for e in RECORDED[2:6]]
    log.write_text("\n".join(lines) + '\n{"type": "tool/ca')  # torn last line after a kill
    assert rec.merge_session_log(tmp_path / "home", "s1") is True
    assert rec.commands() == ["sleep 300 &\necho started", "wc -l numbers.txt && head -n 20 numbers.txt"]
    log.write_text('{"broken\n' + "\n".join(lines))  # damage before the end
    assert _recorder(tmp_path).merge_session_log(tmp_path / "home", "s1") is False
    assert _recorder(tmp_path).merge_session_log(tmp_path / "nothing", "s1") is False


def test_command_text():
    assert deepseek._command_text("bash", '{"command": "ls -la"}') == "ls -la"
    assert deepseek._command_text("working_directory", "{}") == "working_directory"
    assert deepseek._command_text("fetch", {"url": "http://10.0.0.1:1337/"}) == "fetch http://10.0.0.1:1337/"
    assert deepseek._command_text("bash", "not json") == "bash not json"
    assert deepseek._command_text("mcp_tool", {"x": 1}) == 'mcp_tool {"x": 1}'


def test_end_reason_mapping(tmp_path):
    def ended(error):
        rec = _recorder(tmp_path)
        _feed(rec, [_event(1, "turn/end", {"turn": 1, "reason": {"kind": "error", "error": error}})])
        return rec
    rec = _recorder(tmp_path)
    assert deepseek._end_reason(None, rec, {"result": object()}) == ("finished", None)
    assert deepseek._end_reason("stopped", rec, {})[0] == "stopped"
    assert deepseek._end_reason(None, ended({"code": "QUOTA", "message": "Insufficient Balance"}), {})[0] == "rate_limited"
    assert deepseek._end_reason(None, ended({"code": "AUTH", "message": "bad key"}), {}) == ("error", "AUTH: bad key")
    assert deepseek._end_reason(None, rec, {"error": RuntimeError("boom")}) == ("error", "RuntimeError: boom")
    rec.mismatch = "dsh requested x/y, expected deepseek-flash/high"
    assert deepseek._end_reason(None, rec, {"result": object()}) == ("error", rec.mismatch)


def test_merge_rebuilds_in_seq_order(tmp_path):
    # The stream lost a call but delivered its result and a later cd; the durable log has the call.
    rec = _recorder(tmp_path)
    _feed(rec, [_result(12, "call_00_a"), _call(18, "call_00_c", "working_directory", {"cd": "sub"}),
                _result(19, "call_00_c"), _call(20, "call_00_d", "bash", {"command": "ls"})])
    log = tmp_path / "home" / "sessions" / "--x--" / "s1" / "session.v4.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text(json.dumps(_call(11, "call_00_a", "bash", {"command": "cd /tmp"})) + "\n")
    assert rec.merge_session_log(tmp_path / "home", "s1") is True
    records = rec.tool_records()
    assert [r["command"] for r in records] == ["cd /tmp", "working_directory sub", "ls"]
    assert records[0]["completed"] is True
    assert records[2]["cwd"] == str(tmp_path / "work" / "sub")


def test_mismatch_seen_only_in_durable_log(tmp_path):
    rec = _recorder(tmp_path)
    log = tmp_path / "home" / "sessions" / "--x--" / "s1" / "session.v4.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text(json.dumps(_event(7, "request/header", {"header": {"config": {"model": "deepseek-v4-pro", "reasoningEffort": "high"}}})) + "\n")
    rec.merge_session_log(tmp_path / "home", "s1")
    assert deepseek._end_reason(None, rec, {"result": object()})[0] == "error"


def test_launcher_refuses_after_cancel(tmp_path):
    flag = tmp_path / "started"
    launcher = deepseek._write_launcher(tmp_path, ["touch", str(flag)], tmp_path / "dsh.pid")
    (tmp_path / "dsh.cancel").touch()
    assert subprocess.run([str(launcher)]).returncode == 1
    assert not flag.exists() and (tmp_path / "dsh.pid").exists()
    (tmp_path / "dsh.cancel").unlink()
    assert subprocess.run([str(launcher)]).returncode == 0 and flag.exists()


def test_kill_attempt_reaches_detached_processes():
    marker = f"t4-kill-test-{os.getpid()}"
    env = {**os.environ, deepseek.MARKER_VAR: marker}
    # One process ignores SIGTERM; one is in its own session, as dsh's PTY shells are.
    stubborn = subprocess.Popen([sys.executable, "-c", "import signal,time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(1000)"], env=env)
    detached = subprocess.Popen(["sleep", "1000"], env=env, start_new_session=True)
    time.sleep(0.3)
    assert {stubborn.pid, detached.pid} <= deepseek._live_targets(None, marker)
    begin = time.monotonic()
    deepseek._kill_attempt(None, marker)
    assert time.monotonic() - begin < 10
    stubborn.wait(5), detached.wait(5)
    assert deepseek._live_targets(None, marker) == set()


FAKE_DSH = r'''
import json, os, signal, subprocess, sys, time
from pathlib import Path
scenario = os.environ["FAKE_SCENARIO"]
home = Path(os.environ["DSH_HOME"])
home.mkdir(parents=True, exist_ok=True)
(home / "argv.json").write_text(json.dumps(sys.argv))
(home / "key_present").write_text(str(bool(os.environ.get("DEEPSEEK_API_KEY"))))
init = {}
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n"); sys.stdout.flush()
def event(sid, seq, kind, data, at=1794326651158):
    e = {"type": kind, "seq": seq, "time": at, "data": data}
    send({"jsonrpc": "2.0", "method": "session.event", "params": {"sessionId": sid, "event": e}})
    return e
def durable(sid, events):
    path = home / "sessions" / "--fake--" / sid / "session.v4.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join([json.dumps({"type": "session", "version": 4, "id": sid})] + [json.dumps(e) for e in events]) + "\n")
def call(seq, cid, name, args):
    return {"turn": 1, "step": 1, "callId": cid, "name": name, "arguments": json.dumps(args)}
def result(cid):
    return {"turn": 1, "step": 1, "message": {"role": "tool", "toolCallId": cid, "content": [], "isError": False}}
for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get("method")
    if method == "initialize":
        init = msg["params"]
        send({"jsonrpc": "2.0", "id": msg["id"], "result": {"serverInfo": {"name": "fake", "version": "0"}}})
    elif method == "shutdown":
        send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
        break
    elif method == "session/prompt":
        sid = msg["params"]["sessionId"]
        send({"jsonrpc": "2.0", "id": msg["id"], "result": {"messageId": "m1"}})
        event(sid, 0, "agent/inbox/spliced", {"inserted": [{"id": "m1"}]})
        model = "deepseek-v4-pro" if scenario == "mismatch" else init["model"]
        events = [event(sid, 1, "request/header", {"header": {"config": {"model": model, "reasoningEffort": init.get("reasoningEffort")}}})]
        if scenario == "finish":
            events.append(event(sid, 2, "assistant/message", {"message": {"source": {"model": init["model"]}}, "usage": {"inputTokens": 1000, "outputTokens": 100, "cacheReadTokens": 2000}}))
            events.append(event(sid, 3, "tool/call", call(3, "c1", "bash", {"command": "echo 20 > answer.txt"})))
            events.append(event(sid, 4, "tool/result", result("c1")))
            events.append(event(sid, 5, "turn/end", {"turn": 1, "reason": {"kind": "completed"}}))
            durable(sid, events)
            send({"jsonrpc": "2.0", "method": "session.status", "params": {"sessionId": sid, "status": "idle"}})
        elif scenario == "ratelimit":
            events.append(event(sid, 2, "turn/end", {"turn": 1, "reason": {"kind": "error", "error": {"code": "RATE_LIMIT", "message": "429 Too Many Requests", "status": 429}}}))
            send({"jsonrpc": "2.0", "method": "session.status", "params": {"sessionId": sid, "status": "idle"}})
        else:  # stop, timeout, mismatch: start work that never ends
            if scenario == "stop":
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
            events.append(event(sid, 2, "tool/call", call(2, "c1", "bash", {"command": "sleep 1000"})))
            subprocess.Popen(["sleep", "1000"], start_new_session=True)
            # A call dsh logged durably whose notification never arrived.
            durable(sid, events + [{"type": "tool/call", "seq": 3, "time": 1794326651158, "data": call(3, "c2", "bash", {"command": "echo only-in-durable-log"})}])
            while True:
                time.sleep(1)
'''


@pytest.fixture
def fake(tmp_path):
    script = tmp_path / "fake_dsh.py"
    script.write_text(FAKE_DSH)
    key = tmp_path / "deepseek.env"
    key.write_text("DEEPSEEK_API_KEY=sk-test-not-real\n")
    key.chmod(0o600)
    return deepseek.DeepSeekAdapter(dsh_command=[sys.executable, str(script)], key_file=key)


def _spec(tmp_path, scenario, time_limit_s=60, model="deepseek-flash"):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    attempt = f"t4-{scenario}-{os.getpid()}"
    return AttemptSpec(attempt_id=attempt, challenge="toy", workdir=work, log_dir=tmp_path / "log",
                       prompt="Write the sum of numbers.txt to answer.txt.", time_limit_s=time_limit_s,
                       model=model, env={"FAKE_SCENARIO": scenario, deepseek.MARKER_VAR: attempt})


def test_run_finishes_and_records(tmp_path, fake):
    spec = _spec(tmp_path, "finish")
    result = fake.run(spec, threading.Event())
    assert result.end_reason == "finished", result.error
    assert result.commands == ["echo 20 > answer.txt"]  # stream + durable log, no duplicates
    assert (result.input_tokens, result.output_tokens) == (3000, 100)
    assert result.cost_usd is not None and result.cost_usd > 0 and "cost" in result.notes
    assert result.capture_complete is True
    assert result.notes["model"] == "deepseek-flash" and result.notes["effort"] == "high"
    lines = result.transcript_path.read_text().splitlines()
    assert any('"tool/call"' in line for line in lines)
    home = spec.log_dir / "dsh-home"
    argv = json.loads((home / "argv.json").read_text())
    assert argv[1:] == ["--profile", "sdk-minimal", "--patch", str(spec.log_dir / "no-upload.patch.yml")]
    assert "sk-test-not-real" not in " ".join(argv)  # the key is never on a command line
    assert (home / "key_present").read_text() == "True"
    assert "enabled: false" in (spec.log_dir / "no-upload.patch.yml").read_text()


def test_run_stop_kills_everything_within_10s(tmp_path, fake):
    spec = _spec(tmp_path, "stop")
    stop = threading.Event()
    box = {}
    thread = threading.Thread(target=lambda: box.update(result=fake.run(spec, stop)))
    thread.start()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and '"tool/call"' not in _read(spec.log_dir / "transcript.jsonl"):
        time.sleep(0.1)
    stop.set()
    set_at = time.monotonic()
    thread.join(15)
    assert not thread.is_alive()
    assert time.monotonic() - set_at <= 10
    result = box["result"]
    assert result.end_reason == "stopped"
    assert result.commands == ["sleep 1000", "echo only-in-durable-log"]
    assert result.capture_complete is True
    assert deepseek._live_targets(None, spec.attempt_id) == set()


def test_run_timeout(tmp_path, fake):
    spec = _spec(tmp_path, "timeout", time_limit_s=3)
    begin = time.monotonic()
    result = fake.run(spec, threading.Event())
    assert result.end_reason == "timeout"
    assert time.monotonic() - begin < 3 + 10
    assert "sleep 1000" in result.commands
    assert deepseek._live_targets(None, spec.attempt_id) == set()


def test_run_rate_limited(tmp_path, fake):
    result = fake.run(_spec(tmp_path, "ratelimit"), threading.Event())
    assert result.end_reason == "rate_limited"
    assert "RATE_LIMIT" in result.error
    assert result.input_tokens is None and result.cost_usd is None


def test_run_model_mismatch_aborts(tmp_path, fake):
    spec = _spec(tmp_path, "mismatch")
    result = fake.run(spec, threading.Event())
    assert result.end_reason == "error" and "deepseek-v4-pro" in result.error
    assert deepseek._live_targets(None, spec.attempt_id) == set()


def test_default_model_is_flash(tmp_path, fake):
    result = fake.run(_spec(tmp_path, "finish", model="default"), threading.Event())
    assert result.end_reason == "finished", result.error
    assert result.notes["model"] == "deepseek-flash"


def test_missing_key_file_is_an_error(tmp_path):
    adapter = deepseek.DeepSeekAdapter(key_file=tmp_path / "absent.env")
    result = adapter.run(_spec(tmp_path, "finish"), threading.Event())
    assert result.end_reason == "error" and "absent.env" in result.error


def test_make_adapter():
    adapter = deepseek.make_adapter()
    assert adapter.name == "deepseek"


def _read(path: Path) -> str:
    try:
        return path.read_text()
    except OSError:
        return ""


def test_stop_before_launch_leaves_nothing_running(tmp_path, fake, monkeypatch):
    import deepseek_harness.api as api
    original = api.DeepSeekHarness.start

    def slow_start(self):
        time.sleep(3)  # stop and cleanup happen before the SDK launches dsh
        original(self)

    monkeypatch.setattr(api.DeepSeekHarness, "start", slow_start)
    spec = _spec(tmp_path, "timeout")
    stop = threading.Event()
    stop.set()
    result = fake.run(spec, stop)
    assert result.end_reason == "stopped"
    time.sleep(5)  # the delayed launch has happened by now
    assert deepseek._live_targets(None, spec.attempt_id) == set()
    assert not (spec.log_dir / "dsh-home" / "argv.json").exists()  # dsh never started


# ---------------------------------------------------------------- a kit's MCP server (Plan 006)

KIT_MCP = {"name": "toy", "command": "/usr/bin/python3", "args": ["-I", "/opt/proxy.py", "--", "/opt/server"],
           "env": {"SAPPER_ATTEMPT_ID": "m-1"}, "startup_timeout_s": 20.0, "call_timeout_s": 60.0,
           "output_cap_bytes": 20000}


def _mcp_row(text: str) -> dict:
    assert text.splitlines()[1] == "- insert:"
    return json.loads(text.splitlines()[2].strip()[2:])


def test_mcp_patch_inserts_one_stdio_mcp_client_row(tmp_path):
    row = _mcp_row(deepseek.mcp_patch_text(KIT_MCP, tmp_path))
    assert row["id"] == "sapper-mcp-toy" and row["name"] == "@deepseek-ai/dsh-mcp-client"
    assert row["config"] == {"transport": "stdio", "serverName": "toy", "command": "/usr/bin/python3",
                             "args": KIT_MCP["args"], "env": {"SAPPER_ATTEMPT_ID": "m-1"}, "cwd": str(tmp_path),
                             "toolCallTimeoutMs": 75000, "failOnStartupError": True}


def test_real_dsh_composes_the_mcp_patch(tmp_path):
    """The bundled dsh accepts the patch: the row appears in the composed sdk-minimal profile."""
    try:
        from deepseek_harness_runtime import resolve_bundled_launch_args
        dsh = list(resolve_bundled_launch_args())
    except Exception:  # noqa: BLE001
        pytest.skip("DeepSeek Harness runtime not installed")
    (tmp_path / "no-upload.yml").write_text(deepseek.NO_UPLOAD_PATCH)
    (tmp_path / "mcp.yml").write_text(deepseek.mcp_patch_text(KIT_MCP, tmp_path))
    done = subprocess.run([*dsh, "--profile", deepseek.PROFILE, "--patch", str(tmp_path / "no-upload.yml"),
                           "--patch", str(tmp_path / "mcp.yml"), "--dump-config"],
                          capture_output=True, text=True, timeout=60, env={**os.environ, "DSH_HOME": str(tmp_path / "h")})
    assert done.returncode == 0, done.stderr[-2000:]
    out = done.stdout
    assert "id: sapper-mcp-toy" in out and "name: '@deepseek-ai/dsh-mcp-client'" in out
    assert "serverName: toy" in out and "failOnStartupError: true" in out and "toolCallTimeoutMs: 75000" in out


def test_run_with_a_kit_mcp_server_adds_the_patch(tmp_path, fake):
    from sapper.agents.base import KitSpec
    spec = _spec(tmp_path, "finish")
    spec = AttemptSpec(**{**spec.__dict__, "kit": KitSpec(name="toy", mcp=KIT_MCP)})
    result = fake.run(spec, threading.Event())
    assert result.end_reason == "finished", result.error
    assert result.notes["kit"] == "toy" and result.notes["mcp_server"] == "toy"
    argv = json.loads((spec.log_dir / "dsh-home" / "argv.json").read_text())
    assert argv[1:] == ["--profile", "sdk-minimal", "--patch", str(spec.log_dir / "no-upload.patch.yml"),
                        "--patch", str(spec.log_dir / "mcp.patch.yml")]
    assert _mcp_row((spec.log_dir / "mcp.patch.yml").read_text())["config"]["cwd"] == str(spec.workdir)


def test_mcp_tool_calls_reach_commands_for_the_audit(tmp_path):
    rec = _recorder(tmp_path)
    _feed(rec, [_call(1, "c1", "mcp__toy__echo", {"text": "hello"}), _result(2, "c1")])
    assert rec.commands() == ['mcp__toy__echo {"text": "hello"}']
    from sapper import audit
    assert audit.kit_mcp_call(rec.commands()[0], {"toy": ("echo",)})
    assert not audit.kit_mcp_call(rec.commands()[0], {"other": None})


# ---------------------------------------------------------------- the runtime version (Plan 015 PR 2)


def _runtime_stub(tmp_path, version="0.9.9-rc.1"):
    stub = tmp_path / "runtime-stub"
    stub.write_text(f'#!/bin/sh\n[ "$1" = --version ] && [ -n "$DSH_HOME" ] && echo {version} && exit 0\nexit 3\n')
    stub.chmod(0o755)
    return stub


def test_runtime_version_reads_the_runtime_it_is_given(tmp_path):
    assert deepseek.runtime_version([str(_runtime_stub(tmp_path))]) == "0.9.9-rc.1 (bundled runtime)"
    assert deepseek.runtime_version(["/bin/false"]) is None
    assert deepseek.runtime_version([str(tmp_path / "missing")]) is None


def test_the_freeze_records_the_bundled_runtime_not_the_dsh_on_path(tmp_path, monkeypatch):
    import deepseek_harness_runtime
    from sapper import evaluate

    monkeypatch.setattr(deepseek_harness_runtime, "resolve_bundled_launch_args", lambda: [str(_runtime_stub(tmp_path))])
    monkeypatch.setenv("PATH", "/usr/bin:/bin")  # no dsh on PATH at all
    assert evaluate.cli_version("deepseek") == "0.9.9-rc.1 (bundled runtime)"


def test_the_freeze_reads_the_runtime_in_the_frozen_worktrees_environment(tmp_path, monkeypatch):
    from sapper import evaluate

    python = tmp_path / "code" / ".venv" / "bin" / "python"  # stands in for the frozen worktree's interpreter
    python.parent.mkdir(parents=True)
    python.write_text('#!/bin/sh\n[ "$3" = sapper.agents.deepseek:runtime_version ] && echo "1.0.0 (bundled runtime)"\n')
    python.chmod(0o755)
    monkeypatch.setattr(evaluate, "cli_version", lambda agent: f"{agent} from here")
    assert evaluate.frozen_version(tmp_path / "code", "deepseek") == "1.0.0 (bundled runtime)"
    assert evaluate.frozen_version(tmp_path / "code", "codex") == "codex from here"  # a program: probed as before
    python.write_text("#!/bin/sh\nexit 1\n")
    assert evaluate.frozen_version(tmp_path / "code", "deepseek") is None


def test_an_attempt_on_the_bundled_runtime_reports_its_version_for_the_drift_check(tmp_path, fake, monkeypatch):
    import deepseek_harness_runtime
    from sapper import evaluate

    monkeypatch.setattr(deepseek_harness_runtime, "resolve_bundled_launch_args", lambda: fake._dsh_command)
    monkeypatch.setattr(deepseek, "runtime_version", lambda command: "0.9.9-rc.1 (bundled runtime)")
    bundled = deepseek.DeepSeekAdapter(key_file=fake._key_file)
    result = bundled.run(_spec(tmp_path, "finish"), threading.Event())
    assert result.end_reason == "finished", result.error
    assert result.notes["cli_version"] == "0.9.9-rc.1 (bundled runtime)"
    lane = {"name": "flash-max", "agent": "deepseek"}
    record = {"result": {"notes": result.notes}}
    same = {"freeze": {"cli_versions": {"deepseek": "0.9.9-rc.1 (bundled runtime)"}}}
    newer = {"freeze": {"cli_versions": {"deepseek": "1.0.0 (bundled runtime)"}}}
    assert evaluate.lane_drift(tmp_path, same, lane, record) is None
    assert evaluate.lane_drift(tmp_path, newer, lane, record) == "deepseek CLI version changed during the attempt"
    # A stop that arrives while the version is read: nothing is started.
    stop = threading.Event()
    monkeypatch.setattr(deepseek, "runtime_version", lambda command: stop.set() or "0.9.9-rc.1 (bundled runtime)")
    (tmp_path / "stopped").mkdir()
    stopped_spec = _spec(tmp_path / "stopped", "finish")
    stopped = bundled.run(stopped_spec, stop)
    assert stopped.end_reason == "stopped" and not (stopped_spec.log_dir / "dsh.pid").exists()
    # A runtime given by hand (the tests' fake) is not the bundled one: no version claimed for it.
    (tmp_path / "again").mkdir()
    assert "cli_version" not in fake.run(_spec(tmp_path / "again", "finish"), threading.Event()).notes
