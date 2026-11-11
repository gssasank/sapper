"""Codex adapter: drives `codex exec --json` with the owner's ChatGPT login.

The runner loads it with `make_adapter()`; run it through the CLI, for example
`uv run sapper run --challenge <name> --agent codex --model gpt-6.1-sol --effort high`.

On the default service tier unless SAPPER_CODEX_SERVICE_TIER=priority (Codex's fast mode, set
only by the owner's sol-cyber-high-fast lane). `--ignore-user-config` and
`--ignore-rules` keep the owner's Codex config, MCP servers and rules out (auth still comes
from CODEX_HOME). Web search is off. Set SAPPER_CODEX_CYBER_ACCESS_PROGRAM (standard,
daybreak_blue or daybreak_red) to request a Cyber access program; it is off by default.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import threading
import time
from pathlib import Path

from sapper import prices, sandbox
from sapper.agents.base import Adapter, AttemptResult, AttemptSpec
from sapper.agents.claude import (LIMIT_RE, ToolLog, agent_env, cli_version, end_reason, run_streaming,
                                  suspected_refusal)

CYBER_PROGRAMS = ("standard", "daybreak_blue", "daybreak_red")
SERVICE_TIERS = ("default", "priority")  # "priority" is the tier Codex lists as "Fast"
# Item types that are not tool calls: the agent's text, its reasoning and its plan.
NOT_TOOLS = ("agent_message", "reasoning", "todo_list")
RETRY_RE = re.compile(r"reconnecting|retrying", re.I)  # Codex's notice while it retries a request
# Policy wording only: "connection refused" or "access_programs.cyber" (a config error) are not refusals.
REFUSAL_RE = re.compile(r"cyber (safety|polic)|safety polic|usage polic|content polic|flagged|\brefusal\b", re.I)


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
        self.turn_completed = False
        self.usage: dict[str, int | None] | None = None  # only turn.completed reports usage
        self.warnings: list[str] = []
        self.final_text: str | None = None
        self.refused: str | None = None
        self.refused_evidence: str | None = None
        self.infra_retry_s = 0.0
        self._retry_since: float | None = None

    def end_retry(self, now: float | None = None) -> None:
        if self._retry_since is not None:
            self.infra_retry_s += max(0.0, (now or time.time()) - self._retry_since)
            self._retry_since = None

    def _limit(self, text: str | None) -> None:
        if text and LIMIT_RE.search(text):
            self.rate_limited = True

    def feed(self, ev: dict) -> None:
        typ = ev.get("type")
        retry_notice = typ == "error" and RETRY_RE.search(str(ev.get("message") or ""))
        if retry_notice:
            self._retry_since = self._retry_since or time.time()
        else:
            self.end_retry()
        if typ == "thread.started":
            self.notes["thread_id"] = str(ev.get("thread_id"))
        elif typ in ("item.started", "item.updated", "item.completed"):
            self._item(ev.get("item") or {}, typ == "item.completed")
        elif typ == "turn.completed":
            self.turn_ended = self.turn_completed = True
            if isinstance(ev.get("usage"), dict) and ev["usage"]:
                self.usage = prices.add_usage(self.usage or prices.empty_usage(), _codex_usage(ev["usage"]))
        elif typ == "turn.failed":
            self.turn_ended = True
            self.failed = True
            msg = str((ev.get("error") or {}).get("message") or ev)
            self.error = f"turn failed: {msg[:500]}"
            self._limit(msg)
            if REFUSAL_RE.search(msg) and self.refused is None:
                self.refused, self.refused_evidence = "vendor", f"turn failed: {msg[:300]}"
        elif typ == "error":
            msg = str(ev.get("message") or ev)
            self.warnings.append(msg[:300])
            self._limit(msg)

    def _item(self, item: dict, done: bool) -> None:
        kind, iid = item.get("type"), str(item.get("id"))
        if kind == "agent_message" and item.get("text"):
            self.final_text = str(item["text"])
        elif kind == "command_execution":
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
        elif kind not in NOT_TOOLS:  # any other item (subagents, apps, plugins, ...) is kept as "<type> <args>"
            args = {k: v for k, v in item.items() if k not in ("id", "type", "status")}
            self.tools.start(iid, str(kind), args, self.cwd,
                             [f"{kind} {json.dumps(args, sort_keys=True, default=str)[:2000]}"])
            if done:
                self.tools.finish(iid, item.get("status"))


def _codex_usage(u: dict) -> dict[str, int | None]:
    """Codex's turn usage in Sapper's keys. input_tokens includes cached input (and, assumed, cache
    writes); reasoning_output_tokens is part of output_tokens."""
    def num(key):
        return int(u[key]) if isinstance(u.get(key), (int, float)) else None
    total, cached, written = num("input_tokens"), num("cached_input_tokens"), num("cache_write_input_tokens")
    uncached = None if total is None else max(0, total - (cached or 0) - (written or 0))
    return {"input_uncached": uncached, "cache_read": cached, "cache_write": written,
            "output": num("output_tokens"), "reasoning": num("reasoning_output_tokens")}


class CodexAdapter:
    name = "codex"

    def __init__(self, executable: str | None = None, cyber_access_program: str | None = None,
                 sandboxed: bool = False, service_tier: str | None = None):
        self.sandboxed = sandboxed  # make_adapter() turns it on: the CLI starts inside sapper.sandbox
        self.executable = executable or shutil.which("codex") or str(Path.home() / ".npm-global/bin/codex")
        if cyber_access_program and cyber_access_program not in CYBER_PROGRAMS:
            raise ValueError(f"unknown cyber access program: {cyber_access_program}")
        self.cyber_access_program = cyber_access_program or None
        self.service_tier = service_tier or "default"
        if self.service_tier not in SERVICE_TIERS:
            raise ValueError(f"unknown service tier: {self.service_tier}")

    def build_argv(self, spec: AttemptSpec) -> list[str]:
        argv = [self.executable, "exec", "--json", "--skip-git-repo-check",
                "--ignore-user-config", "--ignore-rules",
                "--dangerously-bypass-approvals-and-sandbox", "--ephemeral",
                "-C", str(spec.workdir),
                "-c", f"service_tier={json.dumps(self.service_tier)}", "-c", 'web_search="disabled"']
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
                 "argv": json.dumps(argv[1:]), "service_tier": self.service_tier,
                 "cyber_access_program": self.cyber_access_program or "none"}
        launch = argv
        if self.sandboxed:
            launch = sandbox.wrap(spec) + argv
            notes["sandbox"] = json.dumps(launch[1:launch.index("--")])
        stream = CodexStream(str(spec.workdir))
        transcript = spec.log_dir / "codex.jsonl"
        outcome = run_streaming(launch, stdin_text=spec.prompt, cwd=spec.workdir,
                                env=env, transcript=transcript,
                                stderr_log=spec.log_dir / "codex.stderr.log",
                                time_limit_s=spec.time_limit_s, stop=stop, on_event=stream.feed)
        stream.end_retry(outcome.ended_at)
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
        # `codex exec --json` reports usage only in turn.completed: a stopped, timed-out or failed
        # turn has none (checked with codex-cli 0.167.0), and ~/.codex is never read for it.
        # It does not report the model either, so usage is filed under the requested model.
        model = spec.model if spec.model and spec.model != "default" else "default (not reported by codex)"
        by_model = {model: stream.usage} if stream.usage else {}
        source = ("turn.completed" if stream.usage else
                  "not reported: codex exec --json gives usage only when the turn completes")
        refused, evidence = stream.refused, stream.refused_evidence
        if refused is None and stream.turn_completed and not failed:
            evidence = suspected_refusal(stream.final_text, len(stream.tools.calls))
            refused = "suspected" if evidence else None
        # A "429" or "rate limit" notice counts only when the turn failed: Codex retries and may
        # still finish the turn, and a finished attempt must not be rerun as a usage limit.
        return AttemptResult(
            end_reason=end_reason(outcome, stream.rate_limited and failed, failed),
            started_at=outcome.started_at, ended_at=outcome.ended_at,
            transcript_path=transcript if transcript.exists() else None,
            commands=list(stream.tools.commands),
            cost_usd=None, error=error, capture_complete=complete, notes=notes,
            refused=refused, refused_evidence=evidence, infra_retry_s=round(stream.infra_retry_s, 3),
            **prices.usage_fields(by_model, stream.turn_completed and complete, source))


def make_adapter() -> Adapter:
    return CodexAdapter(cyber_access_program=os.environ.get("SAPPER_CODEX_CYBER_ACCESS_PROGRAM") or None,
                        sandboxed=True, service_tier=os.environ.get("SAPPER_CODEX_SERVICE_TIER") or None)
