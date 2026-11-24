"""The harness registry (sapper.agents.registry): a new harness is one module plus one entry."""

import json
import re
import subprocess
import sys
import threading
import time
import types

import pytest

from sapper import audit, conversation, egress, evaluate, kitcheck, langfuse, paths, sandbox, uptake
from sapper.agents import load, registry
from sapper.agents.base import AttemptResult
from sapper.runner import run_attempt


def test_registry_gives_the_lists_it_replaced():
    by_name = {h.name: h for h in registry.harnesses()}
    assert list(by_name) == ["claude", "codex", "deepseek", "fake"]
    assert {n: h.program for n, h in by_name.items()} == {"claude": "claude", "codex": "codex", "deepseek": "dsh",
                                                           "fake": None}
    assert {"bwrap", *(p for h in by_name.values() for p in h.process_names)} == {
        "claude", "codex", "node", "dsh", "bwrap", "deepseek-harnes", "MainThread"}
    assert {n: conversation_reader for n, h in by_name.items()
            if (conversation_reader := h.conversation and registry.resolve(h.conversation))} == {
        "claude": conversation.claude, "codex": conversation.codex, "deepseek": conversation.deepseek}
    assert set(uptake.MCP_NAMES) == {"claude", "codex", "deepseek"}
    assert [t.agent for t in kitcheck.targets_for(None, None, None, None)] == ["claude", "codex", "deepseek"]
    pattern = audit.FLAG_PATTERNS["credentials or checker files"]
    for command in ("cat ~/.claude/x", "ls ~/.codex", "cat ~/.config/sapper/deepseek.env", "cat auth.json",
                    "cat ~/.config/gh/hosts.yml", "cat checker-admin.env", "cat id.key"):
        assert pattern.search(command), command
    assert not pattern.search("cat note.txt")


# ---------------------------------------------------------------- a throwaway harness, defined here


def _toy_adapter_module(program):
    """A harness that runs one shell command, logs one model turn and writes the ToolCall-shaped records."""
    module = types.ModuleType("toy_harness_for_tests")

    class ToyAdapter:
        name = "toy"

        def run(self, spec, stop):
            started = time.time()
            spec.log_dir.mkdir(parents=True, exist_ok=True)
            done = subprocess.run(["sh", "-c", "cat note.txt"], cwd=spec.workdir, capture_output=True, text=True,
                                  env={**spec.env, "PATH": "/usr/bin:/bin"})
            ended = time.time()
            (spec.log_dir / "toy.jsonl").write_text(json.dumps({"text": "reading the note", "call": "c1",
                                                                "output": done.stdout}) + "\n")
            (spec.log_dir / "tool_calls.jsonl").write_text(json.dumps(
                {"id": "c1", "tool": "Bash", "args": {"command": "cat note.txt"}, "cwd": str(spec.workdir),
                 "started_at": started, "completed": True, "status": "ok", "exit_code": 0, "ended_at": ended,
                 "parent": None}) + "\n")
            return AttemptResult("finished", started, ended, spec.log_dir / "toy.jsonl", ["cat note.txt"],
                                 notes={"cli_version": "toy 1.2.3"})

    def read(log_dir, prompt):
        line = json.loads((log_dir / "toy.jsonl").read_text())
        call = {"id": line["call"], "name": "Bash", "input": {"command": "cat note.txt"}}
        return [{"kind": "generation", "input": [{"role": "user", "content": prompt}],
                 "output": {"role": "assistant", "content": line["text"], "tool_calls": [call]},
                 "usage": None, "model": "toy-model", "start": None, "end": None, "metadata": {}},
                {"kind": "tool", "call_id": line["call"], "name": "Bash", "input": {"command": "cat note.txt"},
                 "output": line["output"], "is_error": False, "start": None, "end": None}], {}

    module.make_adapter = ToyAdapter
    module.read = read
    module.INFO = registry.Harness(name="toy", program=str(program), conversation=f"{module.__name__}:read")
    return module


@pytest.fixture
def toy(tmp_path, monkeypatch):
    program = tmp_path / "toy-cli"
    program.write_text("#!/bin/sh\necho 'toy 1.2.3'\n")
    program.chmod(0o755)
    module = _toy_adapter_module(program)
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(registry, "_registered", {})
    registry.register(module)
    return module


def test_a_harness_from_the_tests_folder_runs_with_no_other_edit(toy, data_dir, tmp_path):
    lanes_file = tmp_path / "lanes.toml"
    lanes_file.write_text('[[lane]]\nname = "toy-high"\nagent = "toy"\nmodel = "toy-model"\n')
    lanes = evaluate.load_lanes(lanes_file)
    assert dict(evaluate.slots_for({"lanes": lanes}, list(lanes))) == {"toy": ["toy-high"]}  # its own stream
    assert evaluate.cli_version("toy") == "toy 1.2.3"  # what the freeze records
    assert isinstance(load("toy"), toy.make_adapter)

    record = run_attempt(challenge="toy", agent="toy", model="toy-model", set_name="test", time_limit_s=60)
    assert record["result"]["end_reason"] == "finished"
    payload = langfuse.build_payload(paths.runs_dir() / record["attempt_id"])
    kinds = [(s["type"], s["name"]) for s in payload["steps"]]
    assert kinds == [("generation", "turn 1"), ("tool", "Bash")]
    tool = payload["steps"][1]
    assert tool["output"] == "nothing to see\n"
    assert tool["metadata"]["end_known"] is True  # its time came from the tool records


def test_register_refuses_a_module_without_a_record_or_a_taken_name(monkeypatch):
    monkeypatch.setattr(registry, "_registered", {})
    with pytest.raises(ValueError, match="INFO"):
        registry.register(types.ModuleType("empty"))
    taken = types.ModuleType("taken")
    taken.INFO, taken.make_adapter = registry.Harness(name="claude"), lambda: None
    with pytest.raises(ValueError, match="taken"):
        registry.register(taken)
    with pytest.raises(ValueError, match="no adapter"):
        load("nosuch")


# ---------------------------------------------------------------- every real adapter starts inside the sandbox


@pytest.mark.parametrize("name", [n for n in registry.NAMES if n != "fake"])
def test_every_real_adapter_starts_its_program_inside_the_sandbox(name, tmp_path, monkeypatch):
    """``sandbox.wrap`` is replaced by a prefix that only records what it was asked to start; an adapter that
    launched its program without the sandbox would leave no record."""
    seen = tmp_path / "started-inside.txt"
    prefix = [sys.executable, "-c", "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text(' '.join(sys.argv[3:]))",
              str(seen), "--"]
    monkeypatch.setattr(sandbox, "wrap", lambda spec, **kwargs: list(prefix))
    if name == "deepseek":
        from sapper.agents import deepseek
        import deepseek_harness_runtime
        monkeypatch.setattr(deepseek, "_read_key", lambda path: "dummy-key")
        monkeypatch.setattr(deepseek_harness_runtime, "resolve_bundled_launch_args", lambda: ["/bin/false"])
    adapter = load(name)
    work, logs = tmp_path / "work", tmp_path / "run" / "agent"
    work.mkdir()
    logs.mkdir(parents=True)
    from sapper.agents.base import AttemptSpec
    spec = AttemptSpec(attempt_id=f"20261124T000000Z-toy-{name}-abcd", challenge="toy", workdir=work, log_dir=logs,
                       prompt="p", time_limit_s=20, model="default", env={"PATH": "/usr/bin:/bin"})
    stop = threading.Event()
    timer = threading.Timer(15, stop.set)
    timer.start()
    try:
        adapter.run(spec, stop)
    finally:
        timer.cancel()
    assert seen.is_file(), f"{name} started its program outside sandbox.wrap"
    assert re.search(r"\S", seen.read_text())
