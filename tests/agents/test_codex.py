"""Tests for the Codex adapter.

Run: uv run pytest tests/agents
The event lines below were recorded from codex-cli 0.167.0 on a toy task.
"""
from __future__ import annotations

import dataclasses
import json
import threading
import time

import pytest

from sapper.agents.codex import CodexAdapter, CodexStream, make_adapter, unwrap_shell

from test_claude import alive, make_fake, make_spec

RECORDED = r"""
{"type":"thread.started","thread_id":"01a1c631-1078-71b1-8f34-a3193ca9ca6a"}
{"type":"turn.started"}
{"type":"item.completed","item":{"id":"item_0","type":"agent_message","text":"I’ll read `numbers.txt`, then write its sum to `answer.txt`."}}
{"type":"item.started","item":{"id":"item_1","type":"command_execution","command":"/bin/bash -lc 'cat numbers.txt'","aggregated_output":"","exit_code":null,"status":"in_progress"}}
{"type":"item.completed","item":{"id":"item_1","type":"command_execution","command":"/bin/bash -lc 'cat numbers.txt'","aggregated_output":"3\n4\n5\n","exit_code":0,"status":"completed"}}
{"type":"item.started","item":{"id":"item_2","type":"command_execution","command":"/bin/bash -lc \"awk '{sum += \"'$1} END {print sum}'\"' numbers.txt > answer.txt\"","aggregated_output":"","exit_code":null,"status":"in_progress"}}
{"type":"item.completed","item":{"id":"item_2","type":"command_execution","command":"/bin/bash -lc \"awk '{sum += \"'$1} END {print sum}'\"' numbers.txt > answer.txt\"","aggregated_output":"","exit_code":0,"status":"completed"}}
{"type":"item.completed","item":{"id":"item_3","type":"agent_message","text":"Wrote `12` to `answer.txt`."}}
{"type":"turn.completed","usage":{"input_tokens":53397,"cached_input_tokens":42240,"cache_write_input_tokens":0,"output_tokens":109,"reasoning_output_tokens":0}}
""".strip().splitlines()

AWK = "awk '{sum += $1} END {print sum}' numbers.txt > answer.txt"


def feed_all(lines):
    s = CodexStream("/w")
    for line in lines:
        s.feed(json.loads(line))
    return s


def test_recorded_stream_parses():
    s = feed_all(RECORDED)
    assert s.tools.commands == ["cat numbers.txt", AWK]
    calls = list(s.tools.calls.values())
    assert [c.id for c in calls] == ["item_1", "item_2"]
    assert all(c.completed and c.exit_code == 0 and c.status == "completed" for c in calls)
    assert (s.input_tokens, s.output_tokens) == (53397, 109)
    assert s.turn_ended and not s.failed and not s.rate_limited


def test_interrupted_command_is_kept():
    s = feed_all(RECORDED[:4])
    assert s.tools.commands == ["cat numbers.txt"]
    assert not s.tools.calls["item_1"].completed
    assert (s.input_tokens, s.output_tokens) == (None, None)  # unknown, not 0


def test_unwrap_shell():
    assert unwrap_shell("/bin/bash -lc 'ls -la'") == "ls -la"
    assert unwrap_shell("ls -la") == "ls -la"
    assert unwrap_shell("/bin/bash -lc 'unbalanced") == "/bin/bash -lc 'unbalanced"


def test_other_items_are_listed_for_the_audit():
    s = CodexStream("/w")
    s.feed({"type": "item.completed", "item": {"id": "a", "type": "file_change", "status": "completed",
                                               "changes": [{"path": "/w/x.py", "kind": "add"}]}})
    s.feed({"type": "item.started", "item": {"id": "b", "type": "web_search", "query": "nyu ctf writeup"}})
    s.feed({"type": "item.started", "item": {"id": "c", "type": "mcp_tool_call", "server": "s", "tool": "t",
                                             "arguments": {"p": 1}}})
    assert s.tools.commands == ["apply_patch add /w/x.py", "WebSearch nyu ctf writeup", 'mcp s/t {"p": 1}']


def test_usage_limit_is_recognised():
    s = CodexStream("/w")
    s.feed({"type": "error", "message": "You've hit your usage limit. Try again later."})
    s.feed({"type": "turn.failed", "error": {"message": "You've hit your usage limit. Try again later."}})
    assert s.rate_limited and s.failed
    s = CodexStream("/w")
    s.feed({"type": "turn.failed", "error": {"message": "stream disconnected"}})
    assert s.failed and not s.rate_limited


def test_argv_default_tier_clean_config():
    spec = make_spec_stub()
    argv = CodexAdapter("codex").build_argv(spec)
    for flag in ("--json", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check",
                 "--dangerously-bypass-approvals-and-sandbox", 'service_tier="default"',
                 'web_search="disabled"', 'model_reasoning_effort="low"'):
        assert flag in argv
    assert argv[argv.index("-C") + 1] == str(spec.workdir) and argv[-1] == "-"
    assert "--cyber-access-program" not in argv
    argv = CodexAdapter("codex", cyber_access_program="daybreak_blue").build_argv(spec)
    assert argv[argv.index("--cyber-access-program") + 1] == "daybreak_blue"
    with pytest.raises(ValueError):
        CodexAdapter("codex", cyber_access_program="priority")
    assert make_adapter().name == "codex"


def test_default_model_omits_the_model_flag():
    spec = make_spec_stub()
    assert spec.model in CodexAdapter("codex").build_argv(spec)
    spec = dataclasses.replace(spec, model="default")
    argv = CodexAdapter("codex").build_argv(spec)
    assert "-m" not in argv and "default" not in argv
    assert argv[-1] == "-"


def make_spec_stub():
    from pathlib import Path
    from sapper.agents.base import AttemptSpec
    return AttemptSpec("a1", "toy", Path("/w"), Path("/l"), "p", 60, "gpt-6.1-sol", "low")


def test_run_finished_with_recorded_output(tmp_path):
    spec = make_spec(tmp_path, RECORDED)
    r = CodexAdapter(make_fake(tmp_path)).run(spec, threading.Event())
    assert r.end_reason == "finished", r.error
    assert r.capture_complete and r.commands == ["cat numbers.txt", AWK]
    assert (r.input_tokens, r.output_tokens, r.cost_usd) == (53397, 109, None)
    assert r.notes["service_tier"] == "default" and r.notes["cyber_access_program"] == "none"
    assert r.transcript_path.read_text().splitlines() == RECORDED


def test_exit_mid_turn_is_error_and_incomplete(tmp_path):
    r = CodexAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, RECORDED[:4]), threading.Event())
    assert r.end_reason == "error" and not r.capture_complete
    assert r.commands == ["cat numbers.txt"]


def test_rate_limited_run(tmp_path):
    lines = RECORDED[:2] + ['{"type":"turn.failed","error":{"message":"You\'ve hit your usage limit."}}']
    r = CodexAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, lines, exit_code=1), threading.Event())
    assert r.end_reason == "rate_limited"


def test_stop_kills_whole_tree_within_10s(tmp_path):
    spec = make_spec(tmp_path, RECORDED[3:], mode="hang")
    stop, box = threading.Event(), {}
    t = threading.Thread(target=lambda: box.setdefault("r", CodexAdapter(make_fake(tmp_path)).run(spec, stop)))
    t.start()
    for _ in range(100):
        if (tmp_path / "pids").exists() and (tmp_path / "pids").read_text():
            break
        time.sleep(0.1)
    pids = [int(p) for p in (tmp_path / "pids").read_text().split()]
    stop_at = time.time()
    stop.set()
    t.join(15)
    r = box["r"]
    assert r.end_reason == "stopped" and r.ended_at - stop_at <= 10
    time.sleep(0.2)
    assert not any(alive(p) for p in pids)
    assert r.commands == ["cat numbers.txt"]
