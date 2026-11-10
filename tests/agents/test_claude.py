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
    assert all(c.completed and c.status == "ok" for c in s.tools.calls.values())
    assert s.tools.calls["toolu_01DfNxuYsY3WcPD1QFGJSVxz"].cwd == "/srv/sapper/work/t3-sample/claude"
    assert s.tokens() == (6 + 18075 + 70056, 188, "result event")
    assert s.cost_usd == 0.0811976
    assert s.saw_result and not s.failed and not s.rate_limited
    assert s.notes["mcp_servers"] == "[]" and s.notes["api_key_source"] == "none"


def test_tokens_without_result_event_sum_messages():
    s = feed_all(RECORDED[:-1])
    assert s.tokens()[:2] == (2 + 17923 + 11382 + 2 + 64 + 29305 + 2 + 88 + 29369, 16 + 16 + 52)
    assert feed_all(RECORDED[:1]).tokens() == (None, None, "not reported")


def test_empty_result_usage_keeps_message_counts():
    s = feed_all(RECORDED[:-1])
    s.feed({"type": "result", "subtype": "success", "is_error": False, "usage": {}})
    assert s.tokens()[2].startswith("sum of assistant messages")
    s = ClaudeStream("/w")
    s.feed({"type": "result", "subtype": "success", "is_error": False, "usage": {}})
    assert s.tokens() == (None, None, "not reported")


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
    for flag in ("-p", "--safe-mode", "--strict-mcp-config", "--verbose", "WebSearch", "WebFetch", "Agent"):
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
    assert "estimate" in r.notes["cost_basis"]
    calls = [json.loads(l) for l in (spec.log_dir / "tool_calls.jsonl").read_text().splitlines()]
    assert [c["id"] for c in calls] == ["toolu_01DfNxuYsY3WcPD1QFGJSVxz", "toolu_016h2CC36hZCfwJBoXM6xKsH"]
    env = json.loads((tmp_path / "env.json").read_text())
    assert env["SAPPER_ATTEMPT_ID"] == spec.attempt_id
    assert not any(k.startswith("ANTHROPIC_") for k in env) and "CLAUDECODE" not in env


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
