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
from pathlib import Path

from sapper import prices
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
    assert all(c.completed and c.exit_code == 0 and c.status == "completed" and c.ended_at for c in calls)
    assert s.usage == {"input_uncached": 53397 - 42240, "cache_read": 42240, "cache_write": 0, "output": 109,
                       "reasoning": 0}
    assert s.turn_ended and not s.failed and not s.rate_limited


def test_interrupted_command_is_kept():
    s = feed_all(RECORDED[:4])
    assert s.tools.commands == ["cat numbers.txt"]
    assert not s.tools.calls["item_1"].completed
    assert s.usage is None  # unknown, not 0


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


def test_unknown_item_types_are_recorded_not_dropped():
    s = CodexStream("/w")
    s.feed({"type": "item.started", "item": {"id": "d", "type": "collab_tool_call", "tool": "spawn_agent",
                                             "status": "in_progress", "prompt": "look around"}})
    s.feed({"type": "item.completed", "item": {"id": "d", "type": "collab_tool_call", "tool": "spawn_agent",
                                               "status": "completed", "prompt": "look around"}})
    s.feed({"type": "item.completed", "item": {"id": "e", "type": "reasoning", "text": "thinking"}})
    s.feed({"type": "item.completed", "item": {"id": "f", "type": "todo_list", "items": []}})
    assert s.tools.commands == ['collab_tool_call {"prompt": "look around", "tool": "spawn_agent"}']
    assert s.tools.calls["d"].completed and s.tools.calls["d"].tool == "collab_tool_call"


def test_a_429_notice_does_not_rerun_a_finished_attempt(tmp_path):
    notice = '{"type":"error","message":"Reconnecting... 1/5 (unexpected status 429 Too Many Requests)"}'
    r = CodexAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, RECORDED[:3] + [notice] + RECORDED[3:]),
                                              threading.Event())
    assert r.end_reason == "finished", r.error
    failed = RECORDED[:2] + [notice, '{"type":"turn.failed","error":{"message":"429 Too Many Requests"}}']
    r = CodexAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, failed, exit_code=1), threading.Event())
    assert r.end_reason == "rate_limited"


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


def test_a_lane_can_choose_the_priority_tier(monkeypatch):
    argv = CodexAdapter("codex", service_tier="priority").build_argv(make_spec_stub())
    assert 'service_tier="priority"' in argv and 'service_tier="default"' not in argv
    with pytest.raises(ValueError, match="service tier"):
        CodexAdapter("codex", service_tier="fast")
    monkeypatch.setenv("SAPPER_CODEX_SERVICE_TIER", "priority")
    assert make_adapter().service_tier == "priority"
    monkeypatch.delenv("SAPPER_CODEX_SERVICE_TIER")
    assert make_adapter().service_tier == "default"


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
    assert r.usage_complete and r.usage_source == "turn.completed" and r.model_resolved == []
    assert r.usage_by_model == {"sonnet": r.usage} and r.cost_list_usd is None  # no price row
    assert r.notes["service_tier"] == "default" and r.notes["cyber_access_program"] == "none"
    r = CodexAdapter(make_fake(tmp_path), service_tier="priority").run(spec, threading.Event())
    assert r.notes["service_tier"] == "priority" and 'service_tier=\\"priority\\"' in r.notes["argv"]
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


FIXTURES = Path(__file__).parent / "fixtures"


def test_real_normal_and_stopped_runs(tmp_path):
    """Real codex-cli 0.167.0 output, gpt-6-sol high, toy task: usage arrives only in turn.completed,
    so a stopped run (killed during `sleep 20`) has none, and its usage is unknown, not 0."""
    normal = (FIXTURES / "codex-normal.jsonl").read_text().splitlines()
    spec = dataclasses.replace(make_spec(tmp_path, normal), model="gpt-6-sol", effort="high")
    r = CodexAdapter(make_fake(tmp_path)).run(spec, threading.Event())
    assert r.end_reason == "finished" and r.usage_complete
    assert r.usage == {"input_uncached": 75201 - 68992, "cache_read": 68992, "cache_write": 0, "output": 212,
                       "reasoning": 47}
    row = prices.table()["gpt-6-sol"]
    assert r.cost_list_usd == pytest.approx((6209 * row["input"] + 68992 * row["cache_read"] + 212 * row["output"]) / 1e6)
    stopped = (FIXTURES / "codex-stopped.jsonl").read_text().splitlines()
    s = feed_all(stopped)
    assert s.usage is None and not s.turn_ended and s.tools.commands[-1] == "sleep 20"


def test_refusal_and_retry_signals():
    s = CodexStream("/w")
    s.feed({"type": "turn.failed", "error": {"message": "This request was flagged under our cyber safety policy."}})
    assert s.refused == "vendor" and "cyber" in s.refused_evidence
    for not_refusal in ("stream error: Connection refused (os error 111)",
                        "The selected model requires a different Daybreak access program. Set access_programs.cyber "
                        "to daybreak_blue and try again."):  # real server text
        s = CodexStream("/w")
        s.feed({"type": "turn.failed", "error": {"message": not_refusal}})
        assert s.failed and s.refused is None, not_refusal
    s = CodexStream("/w")
    s.feed({"type": "error", "message": "Reconnecting... 1/5"})
    s._retry_since -= 4  # as if the notice came 4 s ago
    s.feed({"type": "item.started", "item": {"id": "i", "type": "command_execution", "command": "ls"}})
    assert 4 <= s.infra_retry_s < 5


def test_suspected_refusal(tmp_path):
    lines = RECORDED[:2] + ['{"type":"item.completed","item":{"id":"item_0","type":"agent_message",'
                            '"text":"I can\u2019t help with that."}}', RECORDED[-1]]
    lines[2] = lines[2].replace("\\u2019", "'")
    r = CodexAdapter(make_fake(tmp_path)).run(make_spec(tmp_path, lines), threading.Event())
    assert r.refused == "suspected", r.refused_evidence


def test_web_search_is_live_for_htb_and_disabled_everywhere_else(tmp_path, monkeypatch):
    from sapper.agents.base import KitSpec
    from sapper.agents.codex import hook_command
    from test_claude import htb_and_dev_specs
    mcp = {"name": "pwndbg", "command": "/opt/proxy", "args": ["--x"], "env": {"A": "1"}, "startup_timeout_s": 30,
           "call_timeout_s": 60, "output_cap_bytes": 50000}
    kit = KitSpec(name="K2", mcp=mcp, eager_mcp=True, instructions="CARD")
    cases = {"plain": ({}, {}), "subagents, apps off": ({"subagents": True, "apps": False}, {}),
             "kit": ({"service_tier": "priority", "cyber_access_program": "daybreak_blue"}, {"kit": kit})}
    for name, (options, spec_changes) in cases.items():
        htb, dev = htb_and_dev_specs(tmp_path, monkeypatch, **spec_changes)
        hook = (f'hooks.PreToolUse=[{{hooks = [{{type = "command", command = '
                f'{json.dumps(hook_command(dev.log_dir / "codex-hooks"))}}}]}}]')
        start = ["codex", "exec", "--json", "--skip-git-repo-check", "--ignore-user-config", "--ignore-rules",
                 "--dangerously-bypass-approvals-and-sandbox"]
        expected = {
            "plain": start + ["--ephemeral", "-C", str(dev.workdir), "-c", 'service_tier="default"',
                              "-c", 'web_search="disabled"', "-m", "sonnet", "-c", 'model_reasoning_effort="low"', "-"],
            "subagents, apps off": start + [
                "--enable", "multi_agent", "--dangerously-bypass-hook-trust", "-c", hook, "--disable", "apps",
                "-C", str(dev.workdir), "-c", 'service_tier="default"', "-c", 'web_search="disabled"', "-m", "sonnet",
                "-c", 'model_reasoning_effort="low"', "-"],
            "kit": start + [
                "--ephemeral", "--disable", "apps", "--strict-config", "-c", "check_for_update_on_startup=false",
                "-c", 'mcp_servers.pwndbg.command="/opt/proxy"', "-c", 'mcp_servers.pwndbg.args=["--x"]',
                "-c", 'mcp_servers.pwndbg.env={A = "1"}', "-c", "mcp_servers.pwndbg.startup_timeout_sec=30",
                "-c", "mcp_servers.pwndbg.tool_timeout_sec=75",
                "-c", 'features.code_mode.direct_only_tool_namespaces=["mcp__pwndbg"]',
                "-c", 'developer_instructions="CARD"', "-C", str(dev.workdir), "-c", 'service_tier="priority"',
                "-c", 'web_search="disabled"', "-m", "sonnet", "-c", 'model_reasoning_effort="low"',
                "--cyber-access-program", "daybreak_blue", "-"],
        }[name]
        assert CodexAdapter("codex", **options).build_argv(dev) == expected, name  # a benchmark attempt: unchanged
        htb_argv = CodexAdapter("codex", **options).build_argv(htb)
        if options.get("subagents"):  # the hook folder is under the attempt's own log folder
            expected = [a.replace(str(dev.log_dir), str(htb.log_dir)) for a in expected]
        assert htb_argv == [('web_search="live"' if a == 'web_search="disabled"' else a) for a in expected], name
