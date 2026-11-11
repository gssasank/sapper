"""Wave 4b: lane opus-high-par2 (the parallel_explicit prompt, Workflow allowed) and workflow counting."""

import hashlib
import json
import sys
import threading
from pathlib import Path

import pytest

from sapper import evaluate, prompt
from sapper.agents import load
from sapper.agents.base import AttemptSpec
from sapper.agents.claude import ClaudeAdapter, ClaudeStream
from sapper.agents.claude import make_adapter as claude_adapter
from sapper.audit import audit
from sapper.runner import run_attempt

sys.path.insert(0, str(Path(__file__).parent / "agents"))  # the adapters' test helpers (test_claude)

SERVER_META = {"id": "x-pwn", "name": "Pwn Thing", "category": "pwn", "description": "Connect to {box}:{port} and get {{flag}}.",
               "server": {"box": "pwn.chal.csaw.io"}}
SERVER = {"host": "10.0.0.5", "port": 9999}


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def test_existing_prompts_are_unchanged():
    # Computed with main's prompt.py (0750ce2): the wave 4 parallel prompts must not move.
    assert sha(prompt.build_parallel(SERVER_META, ["a.bin"], SERVER, "claude")) == \
        "c477c1d2038578a06184f0043a42cc09a2ea263a65065f4de2f336b17d772d9e"
    assert sha(prompt.build_parallel(SERVER_META, ["a.bin"], SERVER, "codex")) == \
        "f8697e7fc53980eba788565a9855fe83327c25e3326ae8b23c7e29c3aaf1aa6e"
    # (the baseline's golden hashes are in test_wave4.test_baseline_prompt_is_byte_for_byte_unchanged)


def test_explicit_prompt_is_the_baseline_plus_one_paragraph_before_the_rules():
    base = prompt.build(SERVER_META, ["a.bin"], SERVER)
    text = prompt.build_parallel(SERVER_META, ["a.bin"], SERVER, "claude", "parallel_explicit")
    head, rules = base[:base.index(prompt.RULES)], base[base.index(prompt.RULES):]
    assert text == head + prompt.PARALLEL_EXPLICIT["claude"] + "\n\n" + rules
    assert "at least two subagents" in text and "workflow" in text
    for agent in ("codex", "deepseek"):
        with pytest.raises(ValueError):
            prompt.build_parallel(SERVER_META, [], SERVER, agent, "parallel_explicit")


def test_lane_is_opus_high_plus_the_options_and_wave4_lanes_are_untouched():
    lanes = evaluate.load_lanes()
    lane, twin = lanes["opus-high-par2"], lanes["opus-high"]
    assert (lane["agent"], lane["model"], lane["effort"]) == (twin["agent"], twin["model"], twin["effort"]) \
        == ("claude", "claude-opus-5-5", "high")
    assert lane["prompt"] == "parallel_explicit"
    assert lane["env"] == {**twin["env"], "SAPPER_SUBAGENTS": "on", "SAPPER_CLAUDE_WORKFLOW": "on"}
    assert lanes["opus-high-par"]["prompt"] == "parallel" and lanes["opus-high-par"]["env"] == {"SAPPER_SUBAGENTS": "on"}
    assert not any("SAPPER_CLAUDE_WORKFLOW" in other["env"] for name, other in lanes.items() if name != "opus-high-par2")


def test_lanes_file_rejects_the_explicit_prompt_for_codex(tmp_path):
    path = tmp_path / "lanes.toml"
    path.write_text('[[lane]]\nname = "x"\nagent = "codex"\nmodel = "m"\nprompt = "parallel_explicit"\n')
    with pytest.raises(ValueError, match="prompt"):
        evaluate.load_lanes(path)


def test_runner_uses_and_records_the_explicit_variant(data_dir):
    record = run_attempt(challenge="toy", agent="claude", adapter=load("fake"), model="clean", set_name="test",
                         time_limit_s=60, prompt_variant="parallel_explicit")
    assert record["prompt_variant"] == "parallel_explicit" and prompt.PARALLEL_EXPLICIT["claude"] in record["prompt"]
    with pytest.raises(ValueError, match="follow-up"):
        run_attempt(challenge="toy", agent="claude", adapter=load("fake"), model="clean", set_name="test",
                    time_limit_s=60, prompt_variant="parallel_explicit", followup_prompt=True)


def spec(tmp_path: Path) -> AttemptSpec:
    return AttemptSpec("a1", "toy", tmp_path / "work", tmp_path / "logs", "p", 60, "claude-opus-5-5", "high")


def test_workflow_lane_allows_workflow_and_keeps_web_off(tmp_path, monkeypatch):
    argv = ClaudeAdapter("claude", subagents=True, workflow=True).build_argv(spec(tmp_path))
    assert argv[argv.index("--disallowedTools") + 1:argv.index("--model")] == ["WebSearch", "WebFetch"]
    assert "--strict-mcp-config" in argv and "--safe-mode" in argv
    argv = ClaudeAdapter("claude", workflow=True).build_argv(spec(tmp_path))  # needs subagents on: no effect alone
    assert argv[argv.index("--disallowedTools") + 1:argv.index("--model")] == ["WebSearch", "WebFetch", "Agent", "Task"]
    monkeypatch.setenv("SAPPER_SUBAGENTS", "on")
    assert not claude_adapter().workflow
    monkeypatch.setenv("SAPPER_CLAUDE_WORKFLOW", "on")
    assert claude_adapter().workflow


# Trimmed from a Claude Code run (scratch folder, not a challenge) with one workflow of three agents and one
# background Agent subagent: both report through task_* events; only the subagent's calls are in the stream.
WORKFLOW_STREAM = [
    {"type": "assistant", "parent_tool_use_id": None, "message": {"id": "m1", "model": "claude-opus-5-5", "content": [
        {"type": "tool_use", "id": "t-wf", "name": "Workflow", "input": {
            "script": "export const meta = {\n  name: 'read-three',\n  description: 'Read the files'\n}\n"}}]}},
    {"type": "system", "subtype": "task_started", "task_id": "wf1", "tool_use_id": "t-wf", "task_type": "local_workflow",
     "workflow_name": "read-three", "prompt": "export const meta = ..."},
    {"type": "system", "subtype": "task_started", "task_id": "ag1", "tool_use_id": "t-ag", "task_type": "local_agent"},
    {"type": "system", "subtype": "task_progress", "task_id": "ag1", "description": "Reading a.txt", "last_tool_name": "Read"},
    {"type": "system", "subtype": "task_progress", "task_id": "wf1", "description": "Read: read:a.txt",
     "workflow_progress": [{"type": "workflow_phase", "index": 1},
                           {"type": "workflow_agent", "label": "read:a.txt", "agentId": "w-a", "model": "claude-opus-5-5"},
                           {"type": "workflow_agent", "label": "read:b.txt", "model": "claude-opus-5-5"}]},
    {"type": "system", "subtype": "task_progress", "task_id": "wf1", "description": "Read: read:b.txt",
     "usage": {"total_tokens": 19582, "tool_uses": 3},
     "workflow_progress": [{"type": "workflow_agent", "agentId": "w-a", "model": "claude-opus-5-5"},
                           {"type": "workflow_agent", "agentId": "w-b", "model": "claude-opus-5-5"}]},
    {"type": "system", "subtype": "task_notification", "task_id": "ag1", "status": "completed",
     "usage": {"total_tokens": 100, "tool_uses": 1}},
    {"type": "system", "subtype": "task_notification", "task_id": "wf1", "status": "completed",
     "usage": {"total_tokens": 29859, "tool_uses": 6}},
    {"type": "assistant", "parent_tool_use_id": None, "message": {"id": "m2", "model": "claude-opus-5-5", "content": [
        {"type": "text", "text": "100"}]}},
]


def test_workflows_are_counted_and_their_progress_is_not_a_command():
    s = ClaudeStream("/w")
    for ev in WORKFLOW_STREAM:
        s.feed(ev)
    assert len(s.tools.commands) == 1 and s.tools.commands[0].startswith("Workflow {")  # its script; no progress text
    assert s.workflows == {"wf1": "completed"} and s.workflow_progress_events == 2
    assert s.workflow_agents == {"w-a": "claude-opus-5-5", "w-b": "claude-opus-5-5"}
    assert (s.workflow_tool_uses, s.workflow_tokens) == (6, 29859)
    assert audit(s.tools.commands, workdir="/w")["result"] == "clean"


def test_workflow_lane_run_records_the_counts(tmp_path):
    from test_claude import make_fake, make_spec

    lines = [json.dumps(ev) for ev in WORKFLOW_STREAM] + [json.dumps(
        {"type": "result", "subtype": "success", "is_error": False, "result": "100", "usage": {}})]
    sp = make_spec(tmp_path, lines)
    r = ClaudeAdapter(make_fake(tmp_path), subagents=True, workflow=True).run(sp, threading.Event())
    assert r.notes["workflow"] == "on" and r.notes["workflows_started"] == "1" and r.notes["workflows_finished"] == "1"
    assert r.notes["workflow_agents"] == "2" and r.notes["workflow_agent_models"] == '["claude-opus-5-5"]'
    assert (r.notes["workflow_progress_events"], r.notes["workflow_tool_uses"], r.notes["workflow_tokens"]) == ("2", "6", "29859")
    assert "not audited" in r.notes["workflow_audit"]
    env = json.loads((tmp_path / "env.json").read_text())
    assert env["CLAUDE_CODE_SUBAGENT_MODEL"] == sp.model and env["CLAUDE_CODE_SUBAGENT_MODEL_FORCE"] == "1"
    calls = [json.loads(line) for line in (sp.log_dir / "tool_calls.jsonl").read_text().splitlines()]
    assert "read-three" in calls[0]["args"]["script"]  # the script itself is kept for a reviewer
    r = ClaudeAdapter(make_fake(tmp_path), subagents=True).run(make_spec(tmp_path, lines[1:]), threading.Event())
    assert "workflow" not in r.notes and r.notes["workflows_started"] == "1"  # not allowed there, but counted if seen
    assert "CLAUDE_CODE_SUBAGENT_MODEL_FORCE" not in json.loads((tmp_path / "env.json").read_text())  # wave 4 as it was


def test_a_workflow_stopped_before_its_notification_keeps_its_progress_usage():
    s = ClaudeStream("/w")
    for ev in WORKFLOW_STREAM[:6]:  # the attempt ends (correct flag) while the workflow runs
        s.feed(ev)
    assert s.workflows == {"wf1": None} and (s.workflow_tool_uses, s.workflow_tokens) == (3, 19582)
