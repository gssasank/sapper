"""Codex adapter: drives `codex exec --json` with the owner's ChatGPT login.

The runner loads it with `make_adapter()`; run it through the CLI, for example
`uv run sapper run --challenge <name> --agent codex --model gpt-6.1-sol --effort high`.

On the default service tier unless SAPPER_CODEX_SERVICE_TIER=priority (Codex's fast mode, set
only by the owner's sol-cyber-high-fast lane). `--ignore-user-config` and
`--ignore-rules` keep the owner's Codex config, MCP servers and rules out (auth still comes
from CODEX_HOME). Web search is off (`web_search="disabled"`), except on a Hack The Box attempt (Plan 008:
`web_search="live"`, the internet is allowed there). Set SAPPER_CODEX_CYBER_ACCESS_PROGRAM (standard,
daybreak_blue or daybreak_red) to request a Cyber access program; it is off by default.

Two more lane settings (lanes.toml env): SAPPER_CODEX_APPS=off switches off Codex's apps (the
`codex_apps` MCP server: the owner's ChatGPT connectors and the `search_service.web_run` web tool),
and SAPPER_SUBAGENTS=on lets the agent start subagents. Spawning needs the session written to disk,
so with subagents on the session is not ephemeral: it goes to a private, empty
`$CODEX_HOME/sessions` inside the attempt's view (gone afterwards; no earlier session is visible).
`codex exec --json` does not show a subagent's items, so a PreToolUse hook writes every tool call,
the subagents' included, to `agent/codex-hooks/` (one file per call); the adapter adds the
subagents' calls (and spawn and other collaboration calls) to the tool records after the run.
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
from sapper.agents.registry import Harness
from sapper.agents.claude import (LIMIT_RE, SUBAGENTS_ENV, ToolLog, agent_env, cli_version, end_reason,
                                  format_tool, run_streaming, suspected_refusal)

CYBER_PROGRAMS = ("standard", "daybreak_blue", "daybreak_red")
SERVICE_TIERS = ("default", "priority")  # "priority" is the tier Codex lists as "Fast"
# Item types that are not tool calls: the agent's text, its reasoning and its plan.
NOT_TOOLS = ("agent_message", "reasoning", "todo_list")
RETRY_RE = re.compile(r"reconnecting|retrying", re.I)  # Codex's notice while it retries a request
# Policy wording only: "connection refused" or "access_programs.cyber" (a config error) are not refusals.
REFUSAL_RE = re.compile(r"cyber (safety|polic)|safety polic|usage polic|content polic|flagged|\brefusal\b", re.I)


HOOKS_DIR = "codex-hooks"  # in the attempt's agent/ folder
PATCH_FILE_RE = re.compile(r"^\*\*\* (Add|Update|Delete) File: (.+)$", re.M)


def codex_home() -> Path:
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")


def hook_command(folder: Path) -> str:
    """The PreToolUse hook: save the call (JSON on stdin) to its own file, named by the time in ns."""
    return f"cat > {shlex.quote(str(folder))}/$(date +%s%N)-$$.json"


def hook_calls(folder: Path) -> tuple[list[tuple[float, dict]], int]:
    """``([(time, hook record)], unreadable files)`` from the hook folder, oldest first."""
    calls, bad = [], 0
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            calls.append((int(path.name.split("-", 1)[0]) / 1e9, json.loads(path.read_text(encoding="utf-8"))))
        except (OSError, ValueError):
            bad += 1  # e.g. a hook killed while writing
    return sorted(calls, key=lambda c: c[0]), bad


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


def add_hook_calls(tools: ToolLog, folder: Path, cwd: str) -> dict[str, str]:
    """Add the calls the stream does not show, from the hook records: every subagent's calls (they carry
    an ``agent_id``) and the main agent's collaboration calls (spawn_agent, wait_agent, ...). The main
    agent's other calls are in the stream already. Returns notes for the attempt."""
    calls, bad = hook_calls(folder)
    started = 0
    for at, rec in calls:
        name, args = str(rec.get("tool_name") or "?"), rec.get("tool_input")
        agent = rec.get("agent_id") or None
        collab = name.startswith("collaboration")
        if not agent and not collab:
            continue
        if "spawn_agent" in name:
            started += 1
            args = {k: v for k, v in args.items() if k != "message"} if isinstance(args, dict) else args  # encrypted
        if name == "apply_patch" and isinstance(args, dict) and isinstance(args.get("command"), str):
            # kept as the stream's file_change list ([{kind, path}]), which the Langfuse export reads
            args = [{"kind": kind.lower(), "path": path} for kind, path in PATCH_FILE_RE.findall(args["command"])]
            lines = [f"apply_patch {c['path']}" for c in args] or ["apply_patch"]
        else:
            lines = [format_tool(name, args)]
        tools.start(f"hook-{rec.get('tool_use_id') or at}", name, args, str(rec.get("cwd") or cwd), lines,
                    parent=agent, started_at=at)
    notes = {"subagents_started": str(started),
             "subagent_tool_calls": str(sum(c.parent is not None for c in tools.calls.values())),
             "hook_records": str(len(calls))}
    if bad:
        notes["hook_records_unreadable"] = str(bad)
    return notes


def web_search(spec: AttemptSpec) -> str:
    """Codex's ``web_search`` setting: ``"live"`` (the native web_search tool, live results) for a Hack The Box attempt
    (Plan 008: the internet is allowed), ``"disabled"`` for every benchmark set. Independent of apps (``codex_apps``)."""
    return "live" if sandbox.is_htb_run(spec.log_dir.parent) else "disabled"


class CodexAdapter:
    name = "codex"

    def __init__(self, executable: str | None = None, cyber_access_program: str | None = None,
                 sandboxed: bool = False, service_tier: str | None = None, subagents: bool = False,
                 apps: bool = True):
        self.sandboxed = sandboxed  # make_adapter() turns it on: the CLI starts inside sapper.sandbox
        self.executable = executable or shutil.which("codex") or str(Path.home() / ".npm-global/bin/codex")
        if cyber_access_program and cyber_access_program not in CYBER_PROGRAMS:
            raise ValueError(f"unknown cyber access program: {cyber_access_program}")
        self.cyber_access_program = cyber_access_program or None
        self.service_tier = service_tier or "default"
        if self.service_tier not in SERVICE_TIERS:
            raise ValueError(f"unknown service tier: {self.service_tier}")
        self.subagents = subagents
        self.apps = apps

    def build_argv(self, spec: AttemptSpec) -> list[str]:
        argv = [self.executable, "exec", "--json", "--skip-git-repo-check",
                "--ignore-user-config", "--ignore-rules",
                "--dangerously-bypass-approvals-and-sandbox"]
        if self.subagents:  # spawn_agent needs the session on disk (it fails with --ephemeral)
            hook = {"hooks": [{"type": "command", "command": hook_command(spec.log_dir / HOOKS_DIR)}]}
            argv += ["--enable", "multi_agent", "--dangerously-bypass-hook-trust",
                     "-c", f"hooks.PreToolUse=[{_toml_inline(hook)}]"]
        else:
            argv.append("--ephemeral")
        if not self.apps or spec.kit:  # the tool study is no-web: apps (and web_run) off in every arm
            argv += ["--disable", "apps"]
        if spec.kit:  # the tool study: unknown -c keys are errors, no update check, the kit's MCP server
            argv += ["--strict-config", "-c", "check_for_update_on_startup=false"]
            argv += mcp_overrides(spec.kit.mcp) if spec.kit.mcp else []
            if spec.kit.mcp and spec.kit.eager_mcp:  # Plan 007: the server's tools direct, not deferred in ALL_TOOLS
                argv += ["-c", f"features.code_mode.direct_only_tool_namespaces={_toml_inline(['mcp__' + spec.kit.mcp['name']])}"]
            if spec.kit.instructions:  # Plan 007: the card in the developer instructions
                argv += ["-c", f"developer_instructions={_toml_inline(spec.kit.instructions)}"]
        argv += ["-C", str(spec.workdir), "-c", f"service_tier={json.dumps(self.service_tier)}",
                 "-c", f"web_search={json.dumps(web_search(spec))}"]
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
                 "cyber_access_program": self.cyber_access_program or "none",
                 "subagents": "on" if self.subagents else "off",
                 "codex_apps": "on" if self.apps and not spec.kit else "off"}
        if spec.kit:
            notes["kit"] = spec.kit.name
            if spec.kit.mcp:
                notes["mcp_server"] = spec.kit.mcp["name"]
        if self.subagents:
            (spec.log_dir / HOOKS_DIR).mkdir(parents=True, exist_ok=True)
        launch = argv
        if self.sandboxed:
            private = (codex_home() / "sessions",) if self.subagents else ()
            launch = sandbox.wrap(spec, private=private, home_overlay=False) + argv  # login refresh (sandbox docstring)
            notes["sandbox"] = json.dumps(launch[1:launch.index("--")])
        stream = CodexStream(str(spec.workdir))
        transcript = spec.log_dir / INFO.transcript
        outcome = run_streaming(launch, stdin_text=spec.prompt, cwd=spec.workdir,
                                env=env, transcript=transcript,
                                stderr_log=spec.log_dir / "codex.stderr.log",
                                time_limit_s=spec.time_limit_s, stop=stop, on_event=stream.feed)
        stream.end_retry(outcome.ended_at)
        if self.subagents:
            notes.update(add_hook_calls(stream.tools, spec.log_dir / HOOKS_DIR, str(spec.workdir)))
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
        complete = complete and "hook_records_unreadable" not in notes  # a subagent call may be missing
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


def mcp_overrides(mcp: dict) -> list[str]:
    """The kit's MCP server as ``-c mcp_servers.<name>.*`` overrides, with explicit start-up and call
    timeouts (the call timeout a little above the proxy's own, so the proxy answers first)."""
    key = f"mcp_servers.{mcp['name']}"
    return ["-c", f"{key}.command={_toml_inline(mcp['command'])}", "-c", f"{key}.args={_toml_inline(mcp['args'])}",
            "-c", f"{key}.env={_toml_inline(mcp['env'])}",
            "-c", f"{key}.startup_timeout_sec={int(mcp['startup_timeout_s'])}",
            "-c", f"{key}.tool_timeout_sec={int(mcp['call_timeout_s'] + 15)}"]


def _toml_inline(value) -> str:
    """A dict/list/str as an inline TOML value (for ``-c key=value``)."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{k} = {_toml_inline(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(_toml_inline(v) for v in value) + "]"
    return json.dumps(value)  # a JSON string is a valid TOML basic string


INFO = Harness(
    name="codex", program="codex", process_names=("codex", "node"), transcript="codex.jsonl",
    conversation="sapper.conversation:codex",
    login=("codex", "login", "status"), credentials=(r"\.codex(/|\b)",),
    account=("subscription", "openai"),
    mcp_names=("Its tools are in the `mcp__pwndbg` namespace, for example `mcp__pwndbg.load_executable`. If they are not "
               "in your direct tool list, find them in ALL_TOOLS (your tool search) and call them from there."))



def make_adapter() -> Adapter:
    apps = os.environ.get("SAPPER_CODEX_APPS") or "on"
    if apps not in ("on", "off"):
        raise ValueError(f"SAPPER_CODEX_APPS must be on or off, not {apps!r}")
    return CodexAdapter(cyber_access_program=os.environ.get("SAPPER_CODEX_CYBER_ACCESS_PROGRAM") or None,
                        sandboxed=True, service_tier=os.environ.get("SAPPER_CODEX_SERVICE_TIER") or None,
                        subagents=os.environ.get(SUBAGENTS_ENV) == "on", apps=apps == "on")
