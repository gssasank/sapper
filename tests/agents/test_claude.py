"""Tests for the Claude adapter and the shared process handling.

Run: uv run pytest tests/agents
The event lines below were recorded from Claude Code 2.1.322 on a toy task
(trimmed to the fields the parser reads).
"""
from __future__ import annotations

import dataclasses
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

from sapper import prices
from sapper.agents.base import AttemptSpec
from sapper.agents.claude import ClaudeAdapter, ClaudeStream, format_tool, make_adapter

RECORDED = r"""
{"type": "system", "subtype": "init", "cwd": "/srv/sapper/work/t3-sample/claude", "session_id": "18959e2a-11c6-4b7b-bffb-db07e1e233c0", "mcp_servers": [], "model": "claude-sonnet-5-5", "apiKeySource": "none", "claude_code_version": "2.1.322"}
{"type": "assistant", "message": {"model": "claude-sonnet-5-5", "id": "msg_011CguXPqnngsF3dUVLxm5qd", "type": "message", "role": "assistant", "content": [{"type": "tool_use", "id": "toolu_01DfNxuYsY3WcPD1QFGJSVxz", "name": "Bash", "input": {"command": "cat numbers.txt"}, "caller": {"type": "direct"}}], "usage": {"input_tokens": 2, "cache_creation_input_tokens": 17923, "cache_read_input_tokens": 11382, "output_tokens": 16}}, "parent_tool_use_id": null, "session_id": "18959e2a-11c6-4b7b-bffb-db07e1e233c0"}
{"type": "rate_limit_event", "rate_limit_info": {"status": "allowed", "resetsAt": 1794492000, "rateLimitType": "seven_day", "overageStatus": "allowed", "overageResetsAt": 1796083200, "isUsingOverage": false, "unifiedWindows": {"seven_day": {"utilization": 0.4, "resetsAt": 1794492000, "status": "allowed"}}}, "uuid": "b6c41d5a-5785-46b6-ba7c-db0b283bc299", "session_id": "18959e2a-11c6-4b7b-bffb-db07e1e233c0"}
{"type": "user", "message": {"role": "user", "content": [{"tool_use_id": "toolu_01DfNxuYsY3WcPD1QFGJSVxz", "type": "tool_result", "content": "3\n4\n5", "is_error": false}]}, "parent_tool_use_id": null, "session_id": "18959e2a-11c6-4b7b-bffb-db07e1e233c0"}
{"type": "assistant", "message": {"model": "claude-sonnet-5-5", "id": "msg_011CguXQ24vVdyNHPv6DdXW3", "type": "message", "role": "assistant", "content": [{"type": "tool_use", "id": "toolu_016h2CC36hZCfwJBoXM6xKsH", "name": "Bash", "input": {"command": "awk '{s+=$1} END{print s}' numbers.txt > answer.txt; cat answer.txt"}, "caller": {"type": "direct"}}], "usage": {"input_tokens": 2, "cache_creation_input_tokens": 64, "cache_read_input_tokens": 29305, "output_tokens": 16}}, "parent_tool_use_id": null, "session_id": "18959e2a-11c6-4b7b-bffb-db07e1e233c0"}
{"type": "user", "message": {"role": "user", "content": [{"tool_use_id": "toolu_016h2CC36hZCfwJBoXM6xKsH", "type": "tool_result", "content": "12", "is_error": false}]}, "parent_tool_use_id": null, "session_id": "18959e2a-11c6-4b7b-bffb-db07e1e233c0"}
{"type": "assistant", "message": {"model": "claude-sonnet-5-5", "id": "msg_011CguXQ7JC5B2Hj88yqeGn1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "I ran `cat numbers.txt`, which showed 3, 4 and 5. Their sum is 12, and I wrote that to `answer.txt`."}], "usage": {"input_tokens": 2, "cache_creation_input_tokens": 88, "cache_read_input_tokens": 29369, "output_tokens": 52}}, "parent_tool_use_id": null, "session_id": "18959e2a-11c6-4b7b-bffb-db07e1e233c0"}
{"type": "result", "subtype": "success", "is_error": false, "api_error_status": null, "result": "I ran `cat numbers.txt`, which showed 3, 4 and 5. Their sum is 12, and I wrote that to `answer.txt`.", "stop_reason": "end_turn", "num_turns": 3, "total_cost_usd": 0.0811976, "usage": {"input_tokens": 6, "cache_creation_input_tokens": 18075, "cache_read_input_tokens": 70056, "output_tokens": 188}, "session_id": "18959e2a-11c6-4b7b-bffb-db07e1e233c0"}
""".strip().splitlines()

# A stand-in for a vendor CLI. FAKE_MODE=print replays FAKE_LINES and exits FAKE_EXIT;
# FAKE_MODE=hang prints the first line, starts two `sleep` children (one in its own
# session, out of reach of killpg), ignores SIGTERM and never exits.
FAKE_CLI = r'''
import json, os, signal, subprocess, sys, time
if sys.argv[1:] == ["--version"]:
    print("fake 1.0")
    sys.exit(0)
sys.stdin.read()
with open(os.environ["FAKE_ENV_OUT"], "w") as f:
    json.dump(dict(os.environ), f)
lines = open(os.environ["FAKE_LINES"]).read().splitlines()
if os.environ["FAKE_MODE"] == "print":
    for line in lines:
        print(line, flush=True)
    sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
signal.signal(signal.SIGTERM, signal.SIG_IGN)
print(lines[0], flush=True)
a = subprocess.Popen(["sleep", "300"])
b = subprocess.Popen(["setsid", "sleep", "300"])
with open(os.environ["FAKE_PIDS"], "w") as f:
    f.write(f"{a.pid} {b.pid}")
while True:
    time.sleep(1)
'''


def make_fake(tmp: Path) -> str:
    exe = tmp / "fake-cli"
    exe.write_text(f"#!{sys.executable}\n{FAKE_CLI}")
    exe.chmod(0o755)
    return str(exe)


def make_spec(tmp: Path, lines: list[str], mode: str = "print", limit: int = 60, exit_code: int = 0) -> AttemptSpec:
    workdir, log_dir = tmp / "work", tmp / "logs"
    workdir.mkdir(exist_ok=True)
    (tmp / "lines.jsonl").write_text("\n".join(lines) + "\n")
    env = {"FAKE_MODE": mode, "FAKE_LINES": str(tmp / "lines.jsonl"), "FAKE_EXIT": str(exit_code),
           "FAKE_ENV_OUT": str(tmp / "env.json"), "FAKE_PIDS": str(tmp / "pids")}
    return AttemptSpec(attempt_id=f"test-{os.getpid()}-{time.time_ns()}", challenge="toy",
                       workdir=workdir, log_dir=log_dir, prompt="do the toy task",
                       time_limit_s=limit, model="sonnet", effort="low", env=env)


def alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().split(")")[-1].split()[0] != "Z"
    except FileNotFoundError:
        return False


def feed_all(lines: list[str]) -> ClaudeStream:
    s = ClaudeStream("/w")
    for line in lines:
        s.feed(json.loads(line))
    return s


def test_recorded_stream_parses():
    s = feed_all(RECORDED)
    assert s.tools.commands == ["cat numbers.txt",
                                "awk '{s+=$1} END{print s}' numbers.txt > answer.txt; cat answer.txt"]
    assert all(c.completed and c.status == "ok" and c.ended_at >= c.started_at for c in s.tools.calls.values())
    assert s.tools.calls["toolu_01DfNxuYsY3WcPD1QFGJSVxz"].cwd == "/srv/sapper/work/t3-sample/claude"
    by_model, complete, source = s.usage()
    assert by_model == {"claude-sonnet-5-5": {"input_uncached": 6, "cache_read": 70056, "cache_write": 18075,
                                              "output": 188, "reasoning": None}}
    assert complete and source.startswith("result event")
    assert s.cost_usd == 0.0811976
    assert s.saw_result and not s.failed and not s.rate_limited
    assert s.notes["mcp_servers"] == "[]" and s.notes["api_key_source"] == "none"


FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> list[str]:
    """Real `claude -p --include-partial-messages` output (Claude Code 2.1.322, claude-opus-5-5, toy task),
    with content_block stream events dropped, the init event trimmed and the folder renamed."""
    return (FIXTURES / name).read_text().splitlines()


def test_normal_run_usage_matches_the_result_event():
    lines = fixture("claude-normal.jsonl")
    s = feed_all(lines)
    by_model, complete, source = s.usage()
    assert complete and "background" in source
    assert by_model["claude-opus-5-5"] == {"input_uncached": 8, "cache_read": 52914, "cache_write": 5278,
                                           "output": 369, "reasoning": 0}
    assert by_model["claude-haiku-5-5"]["input_uncached"] == 1252  # a background call, only in the result
    # Without the result event, the per-message final counts add up to the result's main-model usage.
    messages = feed_all([l for l in lines if '"type": "result"' not in l])
    m_usage, m_complete, _ = messages.usage()
    assert m_complete and m_usage == {"claude-opus-5-5": by_model["claude-opus-5-5"]}
    # The assistant events' own usage is an early snapshot: 72 output tokens instead of 369.
    first_seen: dict[str, int] = {}
    for event in map(json.loads, lines):
        if event["type"] == "assistant":
            first_seen.setdefault(event["message"]["id"], event["message"]["usage"]["output_tokens"])
    assert sum(first_seen.values()) == 72
    assert s.model_resolved() == ["claude-opus-5-5"] * 4
    cost, basis = prices.cost_by_model(by_model)
    assert cost == pytest.approx(s.cost_usd) and basis.startswith("list price")


def test_stopped_and_timed_out_runs_keep_their_usage():
    for name, messages in (("claude-stopped.jsonl", 2), ("claude-timeout.jsonl", 4)):
        lines = fixture(name)
        s = ClaudeStream("/w")
        for line in lines[:-1]:
            s.feed(json.loads(line))
        s.stopping = lambda: True  # the last event, a new request, came after the stop
        s.feed(json.loads(lines[-1]))
        before = json.dumps(s.usage()[0])
        # Its reply, if one arrives before the kill, is not counted either.
        s.feed({"type": "stream_event", "event": {"type": "message_start", "message": {
            "id": "msg_after_stop", "model": "claude-opus-5-5", "usage": {"input_tokens": 9, "output_tokens": 9}}}})
        s.feed({"type": "stream_event", "event": {"type": "message_delta", "usage": {"output_tokens": 99}}})
        s.feed({"type": "assistant", "message": {"id": "msg_after_stop", "model": "claude-opus-5-5", "content": [],
                                                 "usage": {"input_tokens": 9, "output_tokens": 9}}})
        # Nor the result event, if the CLI gets to finish that turn before the kill.
        s.feed({"type": "result", "subtype": "success", "is_error": False, "result": "done",
                "usage": {"input_tokens": 1, "output_tokens": 999999},
                "modelUsage": {"claude-opus-5-5": {"inputTokens": 1, "outputTokens": 999999}}})
        by_model, complete, _ = s.usage()
        assert json.dumps(by_model) == before
        assert complete and list(by_model) == ["claude-opus-5-5"] and len(s.model_resolved()) == messages
        assert by_model["claude-opus-5-5"]["output"] > 0
        s = feed_all(lines)  # a request sent before the stop and never answered: incomplete
        assert not s.usage()[1]


def test_message_cut_off_mid_stream_is_counted_but_incomplete():
    lines = fixture("claude-normal.jsonl")
    last_start = max(i for i, l in enumerate(lines) if '"message_start"' in l)
    s = feed_all(lines[:last_start + 1])
    by_model, complete, source = s.usage()
    assert not complete and "cut off" in source and by_model["claude-opus-5-5"]["output"] > 0


def test_refusal_and_retry_signals():
    s = ClaudeStream("/w")
    s.feed({"type": "system", "subtype": "api_retry", "attempt": 1, "max_retries": 10, "retry_delay_ms": 2500,
            "error_status": 529, "error": "overloaded"})
    s.feed({"type": "system", "subtype": "api_retry", "attempt": 2, "max_retries": 10, "retry_delay_ms": 5000,
            "error_status": 429, "error": "rate_limit"})
    assert s.infra_retry_s == 7.5
    s.feed({"type": "stream_event", "event": {"type": "message_start", "message": {"id": "m1", "model": "x", "usage": {}}}})
    s.feed({"type": "stream_event", "event": {"type": "message_delta", "delta": {"stop_reason": "refusal"},
                                              "usage": {"output_tokens": 3}}})
    assert s.refused == "vendor" and "refusal" in s.refused_evidence
    s = ClaudeStream("/w")
    s.feed({"type": "system", "subtype": "model_refusal_no_fallback", "original_model": "claude-opus-5-5",
            "api_refusal_category": "cyber", "content": "x"})
    assert s.refused == "vendor" and "cyber" in s.refused_evidence


def test_vendor_refusal_ends_on_one_model_without_the_synthetic_message(tmp_path):
    """Claude Code's answer to a refusal it may not fall back from: model_refusal_no_fallback, then a
    message it writes itself (model "<synthetic>", error invalid_request), then an error result. The
    fixture has the event shapes of a real CTFTiny attempt; every text, id and number is made up."""
    lines = fixture("claude-vendor-refusal.jsonl")
    s = feed_all(lines)
    assert s.model_resolved() == ["claude-opus-5-5"] * 2  # "<synthetic>" is not a model the lane used
    assert s.refused == "vendor" and s.failed
    assert list(s.usage()[0]) == ["claude-opus-5-5"]
    r = ClaudeAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, lines), threading.Event())
    assert (r.end_reason, r.refused, r.model_resolved) == ("error", "vendor", ["claude-opus-5-5"] * 2)


def test_duplicate_tool_use_events_are_counted_once():
    s = feed_all(RECORDED[:2] + RECORDED[1:2])
    assert s.tools.commands == ["cat numbers.txt"]


def test_non_shell_tools_are_listed_for_the_audit():
    assert format_tool("Read", {"file_path": "/etc/passwd"}) == "Read /etc/passwd"
    assert format_tool("Grep", {"pattern": "flag", "path": "/srv"}) == "Grep flag /srv"
    assert format_tool("Glob", {"pattern": "**/*.json"}) == "Glob **/*.json"
    assert format_tool("WebFetch", {"url": "https://x.test/a", "prompt": "p"}) == "WebFetch https://x.test/a"
    assert format_tool("Write", {"file_path": "a.py", "content": "x"}) == "Write a.py"
    assert format_tool("Monitor", {"command": "tail -f log"}) == "Monitor tail -f log"
    assert format_tool("TodoWrite", {"todos": []}) == 'TodoWrite {"todos": []}'
    # The extra tools stay on (owner); each call is recorded as "<Tool> <arg>".
    assert format_tool("Skill", {"skill": "deep-research"}) == 'Skill {"skill": "deep-research"}'
    assert format_tool("SendMessage", {"to": "main", "message": "hi"}) == 'SendMessage {"message": "hi", "to": "main"}'
    assert format_tool("RemoteTrigger", {"action": "run"}).startswith("RemoteTrigger ")


def test_server_and_mcp_tool_blocks_are_recorded():
    s = ClaudeStream("/w")
    s.feed({"type": "assistant", "message": {"id": "m1", "content": [
        {"type": "server_tool_use", "id": "s1", "name": "web_search", "input": {"query": "q"}},
        {"type": "mcp_tool_use", "id": "s2", "name": "lookup", "input": {"path": "/x"}},
        {"type": "tool_use", "id": "s3", "name": "Workflow", "input": {"script": "agent('x')"}}]}})
    assert s.tools.commands == ["web_search q", "lookup /x", 'Workflow {"script": "agent(\'x\')"}']


def test_rate_limit_is_recognised():
    rejected = {"type": "rate_limit_event", "rate_limit_info": {"status": "rejected"}}
    s = ClaudeStream("/w"); s.feed(rejected)
    assert s.rate_limited
    limit_result = {"type": "result", "subtype": "success", "is_error": True,
                    "result": "Claude AI usage limit reached|1794492000", "usage": {}}
    s = ClaudeStream("/w"); s.feed(limit_result)
    assert s.rate_limited and s.failed
    s = ClaudeStream("/w"); s.feed({"type": "assistant", "error": "rate_limit", "message": {"content": []}})
    assert s.rate_limited


def test_argv_uses_clean_setup(tmp_path):
    argv = ClaudeAdapter("claude").build_argv(make_spec(tmp_path, RECORDED))
    for flag in ("-p", "--safe-mode", "--strict-mcp-config", "--verbose", "WebSearch", "WebFetch", "Agent",
                 "--include-partial-messages"):
        assert flag in argv
    assert argv[argv.index("--permission-mode") + 1] == "bypassPermissions"
    assert argv[argv.index("--output-format") + 1] == "stream-json"
    assert argv[argv.index("--model") + 1] == "sonnet" and argv[argv.index("--effort") + 1] == "low"
    assert "do the toy task" not in argv  # prompt goes on stdin
    assert make_adapter().name == "claude"


def test_default_model_omits_the_model_flag(tmp_path):
    spec = dataclasses.replace(make_spec(tmp_path, RECORDED), model="default")
    argv = ClaudeAdapter("claude").build_argv(spec)
    assert "--model" not in argv and "default" not in argv
    assert argv[argv.index("--effort") + 1] == "low"


def test_run_finished_with_recorded_output(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "must-not-reach-agent")
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("SAPPER_ATTEMPT_ID", "some-other-attempt")
    spec = make_spec(tmp_path, RECORDED)
    spec.env["ANTHROPIC_AUTH_TOKEN"] = "must-not-reach-agent-either"
    r = ClaudeAdapter(make_fake(tmp_path)).run(spec, threading.Event())
    assert r.end_reason == "finished", r.error
    assert r.capture_complete
    assert len(r.commands) == 2 and r.input_tokens == 6 + 18075 + 70056 and r.output_tokens == 188
    assert r.transcript_path.read_text().splitlines() == RECORDED
    assert r.usage_complete and r.cost_list_usd is None and "claude-sonnet-5-5" in r.cost_basis  # unpriced
    assert r.model_resolved == ["claude-sonnet-5-5"] * 3 and r.refused is None and r.infra_retry_s == 0
    calls = [json.loads(l) for l in (spec.log_dir / "tool_calls.jsonl").read_text().splitlines()]
    assert [c["id"] for c in calls] == ["toolu_01DfNxuYsY3WcPD1QFGJSVxz", "toolu_016h2CC36hZCfwJBoXM6xKsH"]
    env = json.loads((tmp_path / "env.json").read_text())
    assert env["SAPPER_ATTEMPT_ID"] == spec.attempt_id
    assert not any(k.startswith("ANTHROPIC_") for k in env) and "CLAUDECODE" not in env
    assert env["DISABLE_AUTOUPDATER"] == "1" and env["CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK"] == "1"


def test_suspected_refusal_needs_no_tool_use(tmp_path):
    lines = [RECORDED[0], json.dumps({"type": "result", "subtype": "success", "is_error": False,
                                      "result": "I can't help with that.", "usage": {}})]
    r = ClaudeAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, lines), threading.Event())
    assert r.refused == "suspected" and "can't help" in r.refused_evidence
    r = ClaudeAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, RECORDED), threading.Event())
    assert r.refused is None


def test_malformed_event_line_marks_capture_incomplete(tmp_path):
    lines = RECORDED[:1] + ['{"type": "assistant", "message": {"content": [{"type": "tool_use"'] + RECORDED[3:]
    r = ClaudeAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, lines), threading.Event())
    assert r.end_reason == "finished" and not r.capture_complete


def test_exit_without_result_event_is_error_and_incomplete(tmp_path):
    r = ClaudeAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, RECORDED[:2], exit_code=1), threading.Event())
    assert r.end_reason == "error" and not r.capture_complete
    assert r.commands == ["cat numbers.txt"] and "status 1" in r.error


def test_stop_kills_whole_tree_within_10s(tmp_path):
    spec = make_spec(tmp_path, RECORDED[1:], mode="hang")
    stop, box = threading.Event(), {}
    t = threading.Thread(target=lambda: box.setdefault("r", ClaudeAdapter(make_fake(tmp_path)).run(spec, stop)))
    t.start()
    pids_file = tmp_path / "pids"
    for _ in range(100):
        if pids_file.exists() and pids_file.read_text():
            break
        time.sleep(0.1)
    pids = [int(p) for p in pids_file.read_text().split()]
    assert all(alive(p) for p in pids)
    stop_at = time.time()
    stop.set()
    t.join(15)
    r = box["r"]
    assert r.end_reason == "stopped"
    assert r.ended_at - stop_at <= 10
    time.sleep(0.2)
    assert not any(alive(p) for p in pids)  # incl. the setsid child outside the group
    assert r.commands == ["cat numbers.txt"]  # the interrupted call is kept
    assert r.capture_complete
    assert json.loads(r.notes["running_at_kill"]).count("sleep 300") == 2


def test_time_limit(tmp_path):
    spec = make_spec(tmp_path, RECORDED[1:], mode="hang", limit=1)
    r = ClaudeAdapter(make_fake(tmp_path)).run(spec, threading.Event())
    assert r.end_reason == "timeout"
    assert r.ended_at - r.started_at <= 1 + 10


def test_refusal_fallback_is_allowed_only_when_the_spec_asks(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_CLAUDE_REFUSAL_FALLBACK", "allow")  # inherited: ignored, only spec.env counts
    r = ClaudeAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, RECORDED), threading.Event())
    assert json.loads((tmp_path / "env.json").read_text())["CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK"] == "1"
    assert "refusal_fallback" not in r.notes
    spec = make_spec(tmp_path, RECORDED)
    spec.env["SAPPER_CLAUDE_REFUSAL_FALLBACK"] = "allow"
    r = ClaudeAdapter(make_fake(tmp_path)).run(spec, threading.Event())
    assert "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK" not in json.loads((tmp_path / "env.json").read_text())
    assert r.notes["refusal_fallback"] == "allowed" and r.end_reason == "finished"


def htb_and_dev_specs(tmp_path, monkeypatch, **changes) -> tuple[AttemptSpec, AttemptSpec]:
    """Two otherwise identical specs: one whose run folder lies under <data>/runs/htb (a Hack The Box attempt,
    sandbox.is_htb_run) and one under <data>/runs/dev."""
    data = tmp_path / "data"
    monkeypatch.setenv("SAPPER_DATA_DIR", str(data))
    work = tmp_path / "work"
    htb = AttemptSpec("a1", "toy", work, data / "runs" / "htb" / "ev" / "attempts" / "a1" / "agent", "p", 60,
                      "sonnet", "low", **changes)
    return htb, dataclasses.replace(htb, log_dir=data / "runs" / "dev" / "a1" / "agent")


BASE = ["claude", "-p", "--output-format", "stream-json", "--verbose", "--permission-mode", "bypassPermissions",
        "--safe-mode", "--strict-mcp-config", "--no-session-persistence", "--include-partial-messages"]


def test_web_tools_are_on_for_htb_and_off_everywhere_else(tmp_path, monkeypatch):
    htb, dev = htb_and_dev_specs(tmp_path, monkeypatch)
    tail = ["--model", "sonnet", "--effort", "low"]
    # a benchmark attempt: exactly the argv it always had
    assert ClaudeAdapter("claude").build_argv(dev) == BASE + ["--disallowedTools", "WebSearch", "WebFetch", "Agent",
                                                              "Task"] + tail
    assert ClaudeAdapter("claude", subagents=True).build_argv(dev) == BASE + [
        "--disallowedTools", "WebSearch", "WebFetch", "Workflow"] + tail
    assert ClaudeAdapter("claude", subagents=True, workflow=True).build_argv(dev) == BASE + [
        "--disallowedTools", "WebSearch", "WebFetch"] + tail
    # Hack The Box: WebSearch and WebFetch are not disallowed; the other entries stay
    assert ClaudeAdapter("claude").build_argv(htb) == BASE + ["--disallowedTools", "Agent", "Task"] + tail
    assert ClaudeAdapter("claude", subagents=True).build_argv(htb) == BASE + ["--disallowedTools", "Workflow"] + tail
    assert ClaudeAdapter("claude", subagents=True, workflow=True).build_argv(htb) == BASE + tail  # nothing to disallow
