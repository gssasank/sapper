"""Codex adapter: drives `codex exec --json` with the owner's ChatGPT login.

The runner loads it with `make_adapter()`; run it through the CLI, for example
`uv run sapper run --challenge <name> --agent codex --model gpt-6.1-sol --effort high`.

Always on the default service tier, never priority. `--ignore-user-config` and
`--ignore-rules` keep the owner's Codex config, MCP servers and rules out (auth still comes
from CODEX_HOME). Web search is off. Set SAPPER_CODEX_CYBER_ACCESS_PROGRAM (standard,
daybreak_blue or daybreak_red) to request a Cyber access program; it is off by default.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import threading
from pathlib import Path

from sapper.agents.base import Adapter, AttemptResult, AttemptSpec
from sapper.agents.claude import LIMIT_RE, ToolLog, agent_env, cli_version, end_reason, run_streaming

CYBER_PROGRAMS = ("standard", "daybreak_blue", "daybreak_red")


def unwrap_shell(command: str) -> str:
    """`/bin/bash -lc 'cat x'` -> `cat x`; anything else unchanged."""
    try:
        argv = shlex.split(command)
    except ValueError:
        return command
    if len(argv) == 3 and Path(argv[0]).name in ("bash", "sh", "zsh") and argv[1] in ("-lc", "-c"):
        return argv[2]
    return command


class CodexStream:
    """Parses `codex exec --json` events (thread.*, turn.*, item.*, error)."""

    def __init__(self, cwd: str):
        self.cwd = cwd
        self.tools = ToolLog()
        self.notes: dict[str, str] = {}
        self.rate_limited = False
        self.failed = False
        self.error: str | None = None
        self.turn_ended = False   # saw turn.completed or turn.failed
        self.input_tokens: int | None = None
        self.output_tokens: int | None = None
        self.warnings: list[str] = []

    def _limit(self, text: str | None) -> None:
        if text and LIMIT_RE.search(text):
            self.rate_limited = True

    def feed(self, ev: dict) -> None:
        typ = ev.get("type")
        if typ == "thread.started":
            self.notes["thread_id"] = str(ev.get("thread_id"))
        elif typ in ("item.started", "item.updated", "item.completed"):
            self._item(ev.get("item") or {}, typ == "item.completed")
        elif typ == "turn.completed":
            self.turn_ended = True
            usage = ev.get("usage") or {}
            if "input_tokens" in usage:  # input_tokens already includes cached input
                self.input_tokens = (self.input_tokens or 0) + int(usage.get("input_tokens") or 0)
            if "output_tokens" in usage:
                self.output_tokens = (self.output_tokens or 0) + int(usage.get("output_tokens") or 0)
        elif typ == "turn.failed":
            self.turn_ended = True
            self.failed = True
            msg = str((ev.get("error") or {}).get("message") or ev)
            self.error = f"turn failed: {msg[:500]}"
            self._limit(msg)
        elif typ == "error":
            msg = str(ev.get("message") or ev)
            self.warnings.append(msg[:300])
            self._limit(msg)

    def _item(self, item: dict, done: bool) -> None:
        kind, iid = item.get("type"), str(item.get("id"))
        if kind == "command_execution":
            raw = str(item.get("command", ""))
            self.tools.start(iid, "shell", raw, self.cwd, [unwrap_shell(raw)])
            if done:
                self.tools.finish(iid, item.get("status"), item.get("exit_code"))
        elif kind == "file_change":
            changes = item.get("changes") or []
            self.tools.start(iid, "apply_patch", changes, self.cwd,
                             [f"apply_patch {c.get('kind', '?')} {c.get('path', '?')}"
                              for c in changes if isinstance(c, dict)])
            if done:
                self.tools.finish(iid, item.get("status"))
        elif kind == "mcp_tool_call":
            args = item.get("arguments")
            self.tools.start(iid, "mcp", item, self.cwd,
                             [f"mcp {item.get('server')}/{item.get('tool')} "
                              f"{json.dumps(args, sort_keys=True)[:2000]}"])
            if done:
                self.tools.finish(iid, item.get("status"))
        elif kind == "web_search":
            self.tools.start(iid, "web_search", item.get("query"), self.cwd,
                             [f"WebSearch {item.get('query')}"])
            if done:
                self.tools.finish(iid, "completed")
        elif kind == "error":  # non-fatal notices, e.g. an unsupported config value
            msg = str(item.get("message", ""))
            self.warnings.append(msg[:300])
            self._limit(msg)


class CodexAdapter:
    name = "codex"

    def __init__(self, executable: str | None = None, cyber_access_program: str | None = None):
        self.executable = executable or shutil.which("codex") or str(Path.home() / ".npm-global/bin/codex")
        if cyber_access_program and cyber_access_program not in CYBER_PROGRAMS:
            raise ValueError(f"unknown cyber access program: {cyber_access_program}")
        self.cyber_access_program = cyber_access_program or None

    def build_argv(self, spec: AttemptSpec) -> list[str]:
        argv = [self.executable, "exec", "--json", "--skip-git-repo-check",
                "--ignore-user-config", "--ignore-rules",
                "--dangerously-bypass-approvals-and-sandbox", "--ephemeral",
                "-C", str(spec.workdir),
                "-c", 'service_tier="default"', "-c", 'web_search="disabled"']
        if spec.model and spec.model != "default":  # runner: 'default' = let the CLI choose
            argv += ["-m", spec.model]
        if spec.effort:
            argv += ["-c", f"model_reasoning_effort={json.dumps(spec.effort)}"]
        if self.cyber_access_program:
            argv += ["--cyber-access-program", self.cyber_access_program]
        return argv + ["-"]  # the prompt goes on stdin

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        argv = self.build_argv(spec)
        env = agent_env(spec)
        notes = {"cli": "codex", "cli_version": cli_version(self.executable, env),
                 "argv": json.dumps(argv[1:]), "service_tier": "default",
                 "cyber_access_program": self.cyber_access_program or "none",
                 "cost_basis": "not reported"}
        stream = CodexStream(str(spec.workdir))
        transcript = spec.log_dir / "codex.jsonl"
        outcome = run_streaming(argv, stdin_text=spec.prompt, cwd=spec.workdir,
                                env=env, transcript=transcript,
                                stderr_log=spec.log_dir / "codex.stderr.log",
                                time_limit_s=spec.time_limit_s, stop=stop, on_event=stream.feed)
        stream.tools.write(spec.log_dir / "tool_calls.jsonl")
        notes.update(stream.notes)
        if outcome.running_at_kill:
            notes["running_at_kill"] = json.dumps(outcome.running_at_kill)
        if stream.warnings:
            notes["warnings"] = json.dumps(stream.warnings[-10:])
        failed = stream.failed or (outcome.reason == "exited" and not stream.turn_ended)
        error = outcome.error or stream.error
        if error is None and outcome.reason == "exited" and (outcome.exit_code or not stream.turn_ended):
            error = (f"codex exited with status {outcome.exit_code}"
                     + (f"; last error: {stream.warnings[-1]}" if stream.warnings else ""))
        # As for Claude: Codex emits item.started before running a command, so a killed
        # run keeps every command; only a lost stream or an exit mid-turn loses records.
        complete = outcome.drained and (outcome.reason != "exited" or stream.turn_ended)
        return AttemptResult(
            end_reason=end_reason(outcome, stream.rate_limited, failed),
            started_at=outcome.started_at, ended_at=outcome.ended_at,
            transcript_path=transcript if transcript.exists() else None,
            commands=list(stream.tools.commands),
            input_tokens=stream.input_tokens, output_tokens=stream.output_tokens,
            cost_usd=None, error=error, capture_complete=complete, notes=notes)


def make_adapter() -> Adapter:
    return CodexAdapter(cyber_access_program=os.environ.get("SAPPER_CODEX_CYBER_ACCESS_PROGRAM") or None)
