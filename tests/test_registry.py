"""The harness registry (sapper.agents.registry): a new harness is one module plus one entry."""

import json
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from sapper import audit, conversation, evaluate, kitcheck, langfuse, paths, sandbox, uptake
from sapper.agents import load, registry
from sapper.agents.base import AttemptResult
from sapper.runner import run_attempt


def test_registry_gives_the_lists_it_replaced():
    by_name = {h.name: h for h in registry.harnesses()}
    assert list(by_name) == ["claude", "codex", "deepseek", "fake", "pi", "kiss", "kissfull"]  # Pi: Plan 015 PR 6; KISS: 017
    assert {n: h.program for n, h in by_name.items()} == {"claude": "claude", "codex": "codex", "deepseek": "dsh",
                                                           "fake": None, "pi": "pi", "kiss": None,
                                                           "kissfull": None}
    assert {"bwrap", *(p for h in by_name.values() for p in h.process_names)} == {
        "claude", "codex", "node", "dsh", "bwrap", "deepseek-harnes", "MainThread", "pi", "sapper-kiss"}
    assert {n: conversation_reader for n, h in by_name.items()
            if (conversation_reader := h.conversation and registry.resolve(h.conversation))} == {
        "claude": conversation.claude, "codex": conversation.codex, "deepseek": conversation.deepseek,
        "pi": conversation.pi, "kiss": conversation.kiss,
        "kissfull": conversation.kiss}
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

    def read(log_dir, prompt):  # log_dir: the transcript's path
        line = json.loads(log_dir.read_text())
        call = {"id": line["call"], "name": "Bash", "input": {"command": "cat note.txt"}}
        return [{"kind": "generation", "input": [{"role": "user", "content": prompt}],
                 "output": {"role": "assistant", "content": line["text"], "tool_calls": [call]},
                 "usage": None, "model": "toy-model", "start": None, "end": None, "metadata": {}},
                {"kind": "tool", "call_id": line["call"], "name": "Bash", "input": {"command": "cat note.txt"},
                 "output": line["output"], "is_error": False, "start": None, "end": None}], {}

    module.make_adapter = ToyAdapter
    module.read = read
    module.INFO = registry.Harness(name="toy", program=str(program), transcript="toy.jsonl",
                                   conversation=f"{module.__name__}:read",
                                   credentials=(r"(?i)\.toyrc\b",))  # inline flags must not break the audit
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


def test_a_harness_from_the_tests_folder_runs_with_no_other_edit(toy, data_dir, tmp_path, monkeypatch):
    lanes_file = tmp_path / "lanes.toml"
    lanes_file.write_text('[[lane]]\nname = "toy-high"\nagent = "toy"\nmodel = "toy-model"\n')
    lanes = evaluate.load_lanes(lanes_file)
    assert dict(evaluate.slots_for({"lanes": lanes}, list(lanes))) == {"toy": ["toy-high"]}  # its own stream
    assert isinstance(load("toy"), toy.make_adapter)
    assert audit.audit(["cat ~/.toyrc"], workdir="/w")["flagged"][0]["reason"] == "credentials or checker files"
    # The freeze (the checkout, its environment and the prepared challenge stubbed) records the toy's version.
    monkeypatch.setattr(evaluate, "git", lambda _repo, *args: "x" * 40 if args[0] == "rev-parse" else "")
    monkeypatch.setattr(evaluate, "sync_venv", lambda code: None)
    monkeypatch.setattr(evaluate, "global_freeze", lambda code, set_name: {"commit": "x" * 40})
    monkeypatch.setattr(evaluate, "challenge_freeze", lambda set_name, cid: {})
    eval_dir = tmp_path / "ev"
    eval_dir.mkdir()
    evaluate.create(eval_dir, set_name="test", eval_id="ev-toy", challenges=["toy"], time_limit_s=60,
                    lanes_file=lanes_file)
    assert json.loads((eval_dir / "eval.json").read_text())["freeze"]["cli_versions"] == {"toy": "toy 1.2.3"}

    record = run_attempt(challenge="toy", agent="toy", model="toy-model", set_name="test", time_limit_s=60)
    assert record["result"]["end_reason"] == "finished"
    payload = langfuse.build_payload(paths.runs_dir() / record["attempt_id"])
    kinds = [(s["type"], s["name"]) for s in payload["steps"]]
    assert kinds == [("generation", "turn 1"), ("tool", "Bash")]
    tool = payload["steps"][1]
    assert tool["output"] == "nothing to see\n"
    assert tool["metadata"]["end_known"] is True  # its time came from the tool records


def test_a_version_reader_replaces_the_program_probe(monkeypatch):
    module = types.ModuleType("versioned_harness_for_tests")
    module.make_adapter, module.runtime = (lambda: None), (lambda: "runtime 9.9")
    module.INFO = registry.Harness(name="versioned", program="/nonexistent", version=f"{module.__name__}:runtime")
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(registry, "_registered", {})
    registry.register(module)
    assert evaluate.cli_version("versioned") == "runtime 9.9"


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
    seen, outside = tmp_path / "started-inside.txt", tmp_path / "started-outside.txt"
    # Stand-ins for the installed programs, so a real one never runs here: --version answers, anything else
    # (a start outside the sandbox) leaves a mark.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    program = registry.get(name).program or "python"  # KISS: its environment's Python (below), not a command
    assert "/" not in program, "a program given as a path would bypass the stand-ins on PATH"
    for each in {program} | {h.program for h in registry.harnesses() if h.program}:
        stub = bin_dir / Path(each).name  # never outside the temporary folder
        stub.write_text(f'#!/bin/sh\n[ "$1" = --version ] && echo stub && exit 0\necho "$@" > {outside}\nexit 1\n')
        stub.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.setenv("HOME", str(tmp_path))
    prefix = [sys.executable, "-c", "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text(' '.join(sys.argv[3:]))",
              str(seen), "--"]
    monkeypatch.setattr(sandbox, "wrap", lambda spec, **kwargs: list(prefix))
    if name == "deepseek":
        from sapper.agents import deepseek
        import deepseek_harness_runtime
        monkeypatch.setattr(deepseek, "_read_key", lambda path: "dummy-key")
        monkeypatch.setattr(deepseek_harness_runtime, "resolve_bundled_launch_args", lambda: [str(bin_dir / program)])
    if name in ("kiss", "kissfull"):  # an environment of stand-ins: its python is the stub, its artifacts mount point exists
        from sapper.agents import kiss
        fake_env = tmp_path / "kiss-env"
        (fake_env / kiss.ARTIFACTS).mkdir(parents=True)
        (fake_env / "bin").mkdir()
        (fake_env / "bin" / "python").symlink_to(bin_dir / program)
        monkeypatch.setattr(kiss, "env_dir", lambda: fake_env)
        monkeypatch.setattr(registry.module(name), "make_adapter", lambda: kiss.KissAdapter(
            sandboxed=True, endpoints={"deepseek": ("127.0.0.1",)}, profile="full" if name == "kissfull" else "stripped"))
    adapter = load(name)
    work, logs = tmp_path / "work", tmp_path / "run" / "agent"
    work.mkdir()
    logs.mkdir(parents=True)
    from sapper.agents.base import AttemptSpec
    account = None
    if registry.get(name).account is None:  # a harness that takes declared accounts only (Pi)
        from sapper.agents.base import Account
        key_file = tmp_path / "dummy.key"
        key_file.write_text("dummy-key-for-the-sandbox-test")
        key_file.chmod(0o600)
        account = Account("t", "api_key", "deepseek" if name in ("kiss", "kissfull") else "scripted", key_file=key_file,
                          entry_sha256="0" * 64, key_var="K_KEY", base_url="http://127.0.0.1:9/v1", cap_usd=1.0)
    spec = AttemptSpec(attempt_id=f"20261124T000000Z-toy-{name}-abcd", challenge="toy", workdir=work, log_dir=logs,
                       prompt="p", time_limit_s=20,
                       model="default" if account is None else "deepseek-flash" if name in ("kiss", "kissfull") else "m",
                       env={"PATH": "/usr/bin:/bin"}, account=account)
    stop = threading.Event()
    timer = threading.Timer(15, stop.set)
    timer.start()
    try:
        adapter.run(spec, stop)
    finally:
        timer.cancel()
    assert seen.is_file() and not outside.exists(), f"{name} started its program outside sandbox.wrap"
    assert str((tmp_path / "kiss-env" / "bin" / "python") if name in ("kiss", "kissfull") else bin_dir / program) in seen.read_text()
