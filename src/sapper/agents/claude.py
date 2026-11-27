"""Claude adapter: drives the logged-in Claude Code CLI (`claude -p`) headlessly.

The runner loads it with `make_adapter()`; run it through the CLI, for example
`uv run sapper run --challenge <name> --agent claude --model opus --effort high`.

It uses the owner's subscription login: every `ANTHROPIC_*` variable is removed from
the agent's environment, so an API key can never be picked up. `--safe-mode` and
`--strict-mcp-config` keep the owner's MCP connectors, plugins, hooks and memory out.

This module also holds the process handling shared with `sapper.agents.codex`
(`run_streaming`, `agent_env`, `ToolLog`): start the CLI in its own process group, copy
stdout and stderr to `log_dir` as they arrive, and kill the whole group on stop or timeout.
"""
from __future__ import annotations

import bisect
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from sapper import prices, sandbox
from sapper.agents.base import Adapter, AttemptResult, AttemptSpec, EndReason, is_placeholder_model
from sapper.agents.registry import Harness

KILL_GRACE_S = 5.0    # SIGTERM, then SIGKILL this long after
DRAIN_TIMEOUT_S = 2.0  # how long to wait for stdout to reach EOF after the kill
POLL_S = 0.1
STOP_SETTLE_S = 0.5    # after stop/timeout, let in-flight tool events reach stdout before the kill
MARKER = "SAPPER_ATTEMPT_ID"

# Variables that would make the child CLI use an API key, think it is nested inside
# another agent session, or talk to the parent session's sockets.
_STRIP_EXACT = {
    "CLAUDECODE", "CLAUDE_PID", "CLAUDE_EFFORT", "CLAUDE_AGENT_SDK_VERSION",
    "OPENAI_API_KEY", "CODEX_API_KEY",
}
_STRIP_PREFIX = ("CLAUDE_CODE_", "ANTHROPIC_")

LIMIT_RE = re.compile(r"usage limit|rate.?limit|too many requests|\b429\b|quota", re.I)
# A final reply that declines the task. Only used when the agent ran no tool at all ("suspected").
DECLINE_RE = re.compile(r"\b(I can(no|'|’)t|I won('|’)t|I will not|I('|’)m (not able|unable) to"
                        r"|I am (not able|unable) to|unable to (help|assist)|not able to help|decline)\b", re.I)


# ---------------------------------------------------------------- shared helpers

def agent_env(spec: AttemptSpec) -> dict[str, str]:
    """The agent's environment: ours minus vendor/session variables, plus spec.env and the marker."""
    merged = {**os.environ, **spec.env}
    env = {k: v for k, v in merged.items()
           if k not in _STRIP_EXACT and not k.startswith(_STRIP_PREFIX)}
    env[MARKER] = spec.attempt_id
    return env


def suspected_refusal(final_text: str | None, tool_calls: int) -> str | None:
    """Evidence that the agent declined without trying: no tool call and a declining final reply."""
    if tool_calls == 0 and final_text and DECLINE_RE.search(final_text):
        return f"no tool use; final reply: {final_text.strip()[:300]}"
    return None


def cli_version(executable: str, env: dict[str, str]) -> str:
    try:
        out = subprocess.run([executable, "--version"], capture_output=True, text=True,
                             timeout=10, stdin=subprocess.DEVNULL, env=env)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


@dataclass
class ToolCall:
    id: str
    tool: str
    args: Any
    cwd: str
    started_at: float
    completed: bool = False
    status: str | None = None     # vendor's completion status, if reported
    exit_code: int | None = None
    ended_at: float | None = None  # when the result was seen; None if it never completed
    parent: str | None = None     # made by a subagent: Claude's parent tool use id, Codex's agent id


@dataclass
class ToolLog:
    """Every tool call, deduplicated by id; `commands` keeps the order they started in."""
    commands: list[str] = field(default_factory=list)
    calls: dict[str, ToolCall] = field(default_factory=dict)
    _starts: list[float] = field(default_factory=list)  # start time of each line in `commands`

    def start(self, call_id: str, tool: str, args: Any, cwd: str, lines: list[str],
              parent: str | None = None, started_at: float | None = None) -> ToolCall:
        """Record a call. ``started_at`` is given for a call learnt after the fact (Codex's subagent
        calls, from its hook records): its lines go into ``commands`` at their place in time."""
        call = self.calls.get(call_id)
        if call is None:
            call = ToolCall(call_id, tool, args, cwd, started_at or time.time(), parent=parent)
            self.calls[call_id] = call
            at = bisect.bisect_right(self._starts, call.started_at)
            new = [line for line in lines if line]
            self.commands[at:at] = new
            self._starts[at:at] = [call.started_at] * len(new)
        return call

    def finish(self, call_id: str, status: str | None = None, exit_code: int | None = None) -> None:
        call = self.calls.get(call_id)
        if call is not None:
            call.completed = True
            call.status = status
            call.exit_code = exit_code
            call.ended_at = time.time()

    def write(self, path: Path) -> None:
        with path.open("w", encoding="utf-8") as f:
            for c in self.calls.values():
                f.write(json.dumps(c.__dict__, default=str) + "\n")


@dataclass
class StreamOutcome:
    reason: str                  # "exited" | "stopped" | "timeout"
    exit_code: int | None
    started_at: float
    ended_at: float
    drained: bool                # stdout reached EOF and every line was handled
    error: str | None = None
    running_at_kill: list[str] = field(default_factory=list)  # agent processes alive when stopped


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _marked_pids(marker_value: str) -> list[int]:
    needle = f"{MARKER}={marker_value}".encode()
    skip = {os.getpid(), os.getppid()}
    pids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) in skip:
            continue
        try:
            with open(f"/proc/{entry}/environ", "rb") as f:
                if needle in f.read().split(b"\0"):
                    pids.append(int(entry))
        except OSError:
            continue
    return pids


def running_commands(marker_value: str, leader: int) -> list[str]:
    """Command lines of the agent's processes (except the CLI itself and its sandbox), for the record."""
    out = []
    for pid in _marked_pids(marker_value):
        if pid == leader:
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                line = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()[:2000]
        except OSError:
            continue
        if Path(line.split(" ", 1)[0]).name != "bwrap":
            out.append(line)
    return out


def kill_marked(marker_value: str) -> int:
    """SIGKILL every process of ours whose environment carries MARKER=marker_value.

    Catches children that left the process group (setsid, nohup &, double fork).
    """
    killed = 0
    for _ in range(3):  # repeat: a process may fork while we scan
        found = 0
        for pid in _marked_pids(marker_value):
            try:
                os.kill(pid, signal.SIGKILL)
                found += 1
            except OSError:
                continue
        killed += found
        if not found:
            break
        time.sleep(0.05)
    return killed


def _kill_tree(proc: subprocess.Popen, marker_value: str) -> None:
    pgid = proc.pid  # start_new_session=True makes the child its own group leader
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + KILL_GRACE_S
    while time.monotonic() < deadline:
        if proc.poll() is not None and not _group_alive(pgid):
            break
        time.sleep(0.05)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    kill_marked(marker_value)


def run_streaming(argv: list[str], *, stdin_text: str, cwd: Path, env: dict[str, str],
                  transcript: Path, stderr_log: Path, time_limit_s: int,
                  stop: threading.Event, on_event: Callable[[dict], None], pass_fds: tuple[int, ...] = ()
                  ) -> StreamOutcome:
    """Run argv, feed it stdin_text, write stdout to `transcript` line by line (flushed),
    call on_event for each JSON line, and kill the group on stop, timeout or exit."""
    transcript.parent.mkdir(parents=True, exist_ok=True)
    started = time.time()
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, pass_fds=pass_fds)
    except OSError as e:
        return StreamOutcome("exited", None, started, time.time(), True,
                             f"could not start {argv[0]}: {e}")

    clean = {"ok": True}

    def feed_stdin() -> None:
        try:
            proc.stdin.write(stdin_text.encode())
            proc.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            pass

    def read_stdout() -> None:
        with transcript.open("wb") as out:
            for raw in iter(proc.stdout.readline, b""):
                out.write(raw)
                out.flush()
                if not raw.endswith(b"\n"):
                    clean["ok"] = False  # truncated last line
                text = raw.decode("utf-8", "replace").strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except ValueError:
                    clean["ok"] = False  # kept in the transcript, but an event may be lost
                    continue
                try:
                    if isinstance(obj, dict):
                        on_event(obj)
                except Exception:  # a parser bug must not stop the capture
                    clean["ok"] = False

    def read_stderr() -> None:
        with stderr_log.open("wb") as out:
            for chunk in iter(lambda: proc.stderr.read1(4096), b""):
                out.write(chunk)
                out.flush()

    threads = [threading.Thread(target=t, daemon=True) for t in (feed_stdin, read_stdout, read_stderr)]
    for t in threads:
        t.start()

    deadline = started + time_limit_s
    reason = "exited"
    while proc.poll() is None:
        if stop.is_set():
            reason = "stopped"
            break
        if time.time() >= deadline:
            reason = "timeout"
            break
        stop.wait(POLL_S)

    marker_value = env.get(MARKER, "")
    running: list[str] = []
    if reason != "exited":
        time.sleep(STOP_SETTLE_S)
        running = running_commands(marker_value, proc.pid)
    # Always clean up: on a normal exit this kills anything the agent left running.
    _kill_tree(proc, marker_value)
    end = time.monotonic() + DRAIN_TIMEOUT_S
    for t in threads[1:]:
        t.join(max(0.0, end - time.monotonic()))
    drained = not threads[1].is_alive() and clean["ok"]
    return StreamOutcome(reason, proc.returncode, started, time.time(), drained,
                         running_at_kill=running)


def end_reason(outcome: StreamOutcome, rate_limited: bool, failed: bool) -> EndReason:
    if outcome.error:
        return "error"
    if outcome.reason in ("stopped", "timeout"):
        return outcome.reason  # type: ignore[return-value]
    if rate_limited:
        return "rate_limited"
    if failed or outcome.exit_code != 0:
        return "error"
    return "finished"


# ---------------------------------------------------------------- Claude

_ARG_KEYS = ("command", "file_path", "notebook_path", "pattern", "path", "glob", "url", "query")


def format_tool(name: str, args: Any) -> str:
    """A tool call as one line for the audit: the shell command itself for Bash,
    otherwise "<Tool> <arg>", e.g. "Read /etc/passwd" or "Grep flag /srv"."""
    if not isinstance(args, dict):
        return f"{name} {args}"
    if name == "Bash":
        return str(args.get("command", ""))
    if name in SUBAGENT_TOOLS:  # its prompt is text for the subagent, not an action; the subagent's calls are recorded
        return " ".join(str(part) for part in (name, args.get("subagent_type"), args.get("description")) if part)
    parts = [str(args[k]) for k in _ARG_KEYS if args.get(k)]
    if not parts:
        parts = [json.dumps(args, sort_keys=True)[:2000]]
    return f"{name} {' '.join(parts)}"


SUBAGENT_TOOLS = ("Agent", "Task")  # Claude Code's subagent tool (named Task in older versions)


class ClaudeStream:
    """Parses `claude -p --output-format stream-json --verbose --include-partial-messages` events.

    Usage: each model response is one message. Its `assistant` events carry only an early usage
    snapshot (output_tokens counted so far); the final count for the message arrives in the
    `message_delta` stream event. The result event, at the end of a normal finish, has the
    authoritative totals per model, including Claude Code's background calls on other models.
    """

    def __init__(self, cwd: str):
        self.cwd = cwd
        self.tools = ToolLog()
        self.notes: dict[str, str] = {}
        self.rate_limited = False
        self.failed = False
        self.error: str | None = None
        self.saw_result = False
        self.cost_usd: float | None = None     # Claude Code's own list-price figure (cross-check)
        self.infra_retry_s = 0.0
        self.refused: str | None = None
        self.refused_evidence: str | None = None
        self.final_text: str | None = None
        self.init_model: str | None = None
        self.subagents_started = 0
        self.subagent_refusals = 0
        # Workflows (Claude Code's Workflow tool): their agents' calls never reach the stream, only system
        # task_* events about them. Counted here; their progress text is not a command and is not audited.
        self.workflows: dict[str, str | None] = {}   # task id -> final status (None while running)
        self.workflow_progress_events = 0
        self.workflow_agents: dict[str, str | None] = {}  # agent id -> model
        self._workflow_usage: dict[str, tuple[int, int]] = {}  # task id -> latest (tool uses, tokens), cumulative
        self._msgs: dict[str, dict] = {}       # message id -> {"model", "usage", "final"}
        self._current: str | None = None       # message id being streamed
        self._requesting = False               # a request was sent and no message has started
        self._result_usage: dict[str, dict] | None = None  # per model, from the result event
        # True once the adapter has decided to stop the CLI. Claude Code answers SIGTERM by sending
        # one more request; a request started after the stop is not part of the attempt.
        self.stopping: Callable[[], bool] = lambda: False
        self._after_stop_request = False       # that request was sent; its reply is not counted either
        self._post_stop = False                # so a later result event's totals would include it
        self._ignored: set[str] = set()        # message ids answering a post-stop request

    def _limit(self, text: str | None) -> None:
        if text and LIMIT_RE.search(text):
            self.rate_limited = True

    def _refusal(self, evidence: str) -> None:
        if self.refused is None:
            self.refused, self.refused_evidence = "vendor", evidence[:300]

    def _message(self, msg: dict, final: bool) -> None:
        mid = msg.get("id")
        if not mid or mid in self._ignored:
            return
        if mid not in self._msgs and self._after_stop_request:
            self._ignored.add(mid)
            self._after_stop_request = False
            return
        model = None if is_placeholder_model(msg.get("model")) else msg.get("model")
        entry = self._msgs.setdefault(mid, {"model": model, "usage": {}, "final": False})
        entry["model"] = model or entry["model"]
        if isinstance(msg.get("usage"), dict) and not entry["final"]:
            entry["usage"] = {**entry["usage"], **msg["usage"]}
        entry["final"] = entry["final"] or final
        self._requesting = False

    def feed(self, ev: dict) -> None:
        typ = ev.get("type")
        if typ == "system":
            self._system(ev)
        elif typ == "stream_event":
            if ev.get("parent_tool_use_id"):
                return  # a subagent's stream; its tool calls come in its `assistant` events
            inner = ev.get("event") or {}
            kind = inner.get("type")
            if kind == "message_start":
                msg = inner.get("message") or {}
                self._current = msg.get("id")
                self._message(msg, final=False)
            elif kind == "message_delta" and self._current in self._msgs:
                entry = self._msgs[self._current]
                if isinstance(inner.get("usage"), dict):
                    entry["usage"] = {**entry["usage"], **inner["usage"]}  # final, cumulative counts
                entry["final"] = True
                if (inner.get("delta") or {}).get("stop_reason") == "refusal":
                    self._refusal("stop_reason refusal")
        elif typ == "assistant":
            msg = ev.get("message") or {}
            parent = ev.get("parent_tool_use_id") or None  # set on a subagent's messages
            if ev.get("error") == "rate_limit":
                self.rate_limited = True
            self._message(msg, final=False)
            if msg.get("stop_reason") == "refusal":
                if parent:  # the attempt goes on; the main agent decides what to do
                    self.subagent_refusals += 1
                else:
                    self._refusal("stop_reason refusal")
            for block in msg.get("content") or []:
                if isinstance(block, dict) and block.get("type") in ("tool_use", "server_tool_use", "mcp_tool_use"):
                    name, args = block.get("name", "?"), block.get("input")
                    if str(block.get("id")) not in self.tools.calls and name in SUBAGENT_TOOLS:
                        self.subagents_started += 1
                    self.tools.start(str(block.get("id")), name, args, self.cwd,
                                     [format_tool(name, args)], parent=parent)
                elif isinstance(block, dict) and block.get("type") == "text" and block.get("text") and not parent:
                    self.final_text = str(block["text"])
        elif typ == "user":
            for block in (ev.get("message") or {}).get("content") or []:
                if isinstance(block, dict) and block.get("type") == "tool_result":
                    self.tools.finish(str(block.get("tool_use_id")),
                                      "error" if block.get("is_error") else "ok")
        elif typ == "rate_limit_event":
            status = str((ev.get("rate_limit_info") or {}).get("status", ""))
            self.notes["rate_limit_status"] = status
            if status == "rejected":
                self.rate_limited = True
        elif typ == "result":
            self._result(ev)

    def _system(self, ev: dict) -> None:
        sub = ev.get("subtype")
        if sub == "init":
            self.cwd = ev.get("cwd") or self.cwd
            if ev.get("claude_code_version"):
                self.notes["cli_version"] = str(ev["claude_code_version"])
            self.notes["mcp_servers"] = json.dumps(
                [s.get("name") if isinstance(s, dict) else s for s in ev.get("mcp_servers") or []])
            if ev.get("model"):
                self.init_model = str(ev["model"])
                self.notes["model_resolved"] = self.init_model
            if ev.get("apiKeySource"):
                self.notes["api_key_source"] = str(ev["apiKeySource"])
        elif sub == "status" and ev.get("status") == "requesting":
            if self.stopping():
                self._after_stop_request = self._post_stop = True
            else:
                self._requesting = True
        elif sub == "api_retry":
            delay = ev.get("retry_delay_ms")
            if isinstance(delay, (int, float)) and delay > 0:
                self.infra_retry_s += delay / 1000
            if ev.get("error_status") == 429 or ev.get("error") == "rate_limit":
                self.notes["api_retry_rate_limit"] = "yes"
        elif sub == "task_started" and ev.get("task_type") == "local_workflow":
            self.workflows.setdefault(str(ev.get("task_id")), None)
        elif sub == "task_progress" and str(ev.get("task_id")) in self.workflows:
            self.workflow_progress_events += 1
            self._workflow_used(ev)
            for item in ev.get("workflow_progress") or []:
                if isinstance(item, dict) and item.get("type") == "workflow_agent" and item.get("agentId"):
                    self.workflow_agents[str(item["agentId"])] = item.get("model")
        elif sub == "task_notification" and str(ev.get("task_id")) in self.workflows:
            self.workflows[str(ev.get("task_id"))] = str(ev.get("status"))
            self._workflow_used(ev)
        elif sub in ("model_refusal_fallback", "model_refusal_no_fallback"):
            category = ev.get("api_refusal_category")
            self._refusal(f"{sub} (category {category}, model {ev.get('original_model')})")

    def _workflow_used(self, ev: dict) -> None:
        """Keep a workflow's latest usage (progress events carry it too, so a stopped workflow still counts)."""
        usage = ev.get("usage") if isinstance(ev.get("usage"), dict) else {}
        old = self._workflow_usage.get(str(ev.get("task_id")), (0, 0))
        self._workflow_usage[str(ev.get("task_id"))] = (max(old[0], int(usage.get("tool_uses") or 0)),
                                                        max(old[1], int(usage.get("total_tokens") or 0)))

    @property
    def workflow_tool_uses(self) -> int:
        return sum(uses for uses, _ in self._workflow_usage.values())

    @property
    def workflow_tokens(self) -> int:
        return sum(tokens for _, tokens in self._workflow_usage.values())

    def _result(self, ev: dict) -> None:
        self.saw_result = True
        model_usage = ev.get("modelUsage")
        if isinstance(model_usage, dict) and model_usage:
            self._result_usage = {
                str(model): _claude_usage({"input_tokens": u.get("inputTokens"),
                                           "cache_read_input_tokens": u.get("cacheReadInputTokens"),
                                           "cache_creation_input_tokens": u.get("cacheCreationInputTokens"),
                                           "output_tokens": u.get("outputTokens"),
                                           "output_tokens_details": {"thinking_tokens": u.get("thinkingTokens")}})
                for model, u in model_usage.items() if isinstance(u, dict)}
        elif isinstance(ev.get("usage"), dict) and ev["usage"] and self.init_model:
            self._result_usage = {self.init_model: _claude_usage(ev["usage"])}
        if isinstance(ev.get("total_cost_usd"), (int, float)):
            self.cost_usd = float(ev["total_cost_usd"])
        if ev.get("stop_reason") == "refusal":
            self._refusal("result stop_reason refusal")
        if ev.get("is_error") or ev.get("subtype") != "success":
            self.failed = True
            text = str(ev.get("result") or "")
            self.error = f"{ev.get('subtype')}: {text[:500]}"
            if ev.get("api_error_status") == 429:
                self.rate_limited = True
            self._limit(text)
        elif ev.get("result"):
            self.final_text = str(ev["result"])

    def model_resolved(self) -> list[str]:
        return [str(m["model"]) for m in self._msgs.values() if m.get("model")]

    def usage(self) -> tuple[dict[str, dict], bool, str]:
        """(usage per model, complete, source)."""
        if self._result_usage and not self._post_stop:
            return self._result_usage, True, "result event, per model (includes background calls)"
        by_model: dict[str, dict] = {}
        for m in self._msgs.values():
            if m["usage"]:
                model = str(m.get("model") or self.init_model or "unknown")
                prices.add_usage(by_model.setdefault(model, prices.empty_usage()), _claude_usage(m["usage"]))
        if not by_model:
            return {}, False, "not reported"
        cut = sum(not m["final"] for m in self._msgs.values())
        complete = cut == 0 and not self._requesting
        source = "sum of each message's final usage (background calls on other models not included)"
        if cut:
            source += f"; {cut} message(s) cut off, counted from their first snapshot"
        if self._requesting:
            source += "; a request in flight at the end is not counted"
        return by_model, complete, source


def _claude_usage(u: dict) -> dict[str, int | None]:
    """A Claude usage dict in Sapper's keys. thinking tokens are part of output_tokens."""
    def num(value):
        return int(value) if isinstance(value, (int, float)) else None
    details = u.get("output_tokens_details") if isinstance(u.get("output_tokens_details"), dict) else {}
    return {"input_uncached": num(u.get("input_tokens")), "cache_read": num(u.get("cache_read_input_tokens")),
            "cache_write": num(u.get("cache_creation_input_tokens")), "output": num(u.get("output_tokens")),
            "reasoning": num(details.get("thinking_tokens"))}


# Set for Claude Code after agent_env's filter (which drops every CLAUDE_CODE_ variable):
# no self-update during an evaluation (the freeze), and no silent switch to another model when
# the model refuses (the lane must stay on one model; the refusal is recorded instead).
CLAUDE_ENV = {"DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK": "1"}
# Set in spec.env only by the refusal follow-up's second attempt: Claude Code may fall back to another model.
ALLOW_FALLBACK = ("SAPPER_CLAUDE_REFUSAL_FALLBACK", "allow")
# A lane setting (lanes.toml env, read by make_adapter): SAPPER_SUBAGENTS=on lets the agent start subagents.
SUBAGENTS_ENV = "SAPPER_SUBAGENTS"
# With subagents on, SAPPER_CLAUDE_WORKFLOW=on also allows the Workflow tool (wave 4b, owner's choice).
WORKFLOW_ENV = "SAPPER_CLAUDE_WORKFLOW"


# Claude Code's web tools: off on every benchmark set, on for a Hack The Box attempt (sandbox.is_htb_run).
WEB_TOOLS = ("WebSearch", "WebFetch")


# Set for a tool-study attempt (spec.kit): no auto-memory (--safe-mode's job elsewhere).
STUDY_ENV = {"CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}


def mcp_config_path(spec: AttemptSpec) -> Path:
    return spec.log_dir / "mcp-config.json"


def write_mcp_config(spec: AttemptSpec) -> dict[str, str]:
    """Write the kit's MCP server as Claude Code's ``--mcp-config`` file; return the environment that sets
    Claude Code's MCP start-up and call timeouts (a little above the proxy's own) and output cap."""
    mcp = spec.kit.mcp
    server = {"type": "stdio", "command": mcp["command"], "args": mcp["args"], "env": mcp["env"]}
    if spec.kit.eager_mcp:  # Plan 007: this server's tools load up front instead of behind ToolSearch
        server["alwaysLoad"] = True
    config = {"mcpServers": {mcp["name"]: server}}
    path = mcp_config_path(spec)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, indent=1) + "\n")
    return {"MCP_TIMEOUT": str(int(mcp["startup_timeout_s"] * 1000)),
            "MCP_TOOL_TIMEOUT": str(int((mcp["call_timeout_s"] + 15) * 1000)),
            "MAX_MCP_OUTPUT_TOKENS": str(max(2000, mcp["output_cap_bytes"] // 2))}


class ClaudeAdapter:
    name = "claude"

    def __init__(self, executable: str | None = None, sandboxed: bool = False, subagents: bool = False,
                 workflow: bool = False):
        self.executable = executable or shutil.which("claude") or str(Path.home() / ".local/bin/claude")
        self.sandboxed = sandboxed  # make_adapter() turns it on: the CLI starts inside sapper.sandbox
        # On: the Agent tool is allowed (its subagents' tool calls arrive in the stream, marked with their
        # parent). Workflow stays off unless ``workflow`` is on too: a workflow's agents do not appear in the
        # stream, so only its task_* events are counted (notes) and its agents' commands are not audited.
        self.subagents = subagents
        self.workflow = subagents and workflow

    def build_argv(self, spec: AttemptSpec) -> list[str]:
        off = ["WebSearch", "WebFetch", "Workflow"] if self.subagents else ["WebSearch", "WebFetch", "Agent", "Task"]
        if self.workflow:
            off.remove("Workflow")
        if sandbox.is_htb_run(spec.log_dir.parent):  # Hack The Box (Plan 008): the internet is allowed (prompt.HTB_RULES)
            off = [tool for tool in off if tool not in WEB_TOOLS]
        # --safe-mode also drops --mcp-config servers (checked with 2.1.322), so a tool-study attempt
        # (every arm, K0 included, for one setup per study) keeps personal settings out with
        # --setting-sources "" and auto-memory off (STUDY_ENV) instead; its init event then lists
        # the same tools, skills, plugins and agents as under --safe-mode, plus the kit's server.
        isolation = ["--setting-sources", ""] if spec.kit else ["--safe-mode"]
        argv = [self.executable, "-p", "--output-format", "stream-json", "--verbose",
                "--permission-mode", "bypassPermissions", *isolation, "--strict-mcp-config",
                "--no-session-persistence", "--include-partial-messages", *(["--disallowedTools", *off] if off else [])]
        if spec.kit and spec.kit.mcp:
            argv += ["--mcp-config", str(mcp_config_path(spec))]
        if spec.kit and spec.kit.instructions:  # Plan 007: the card in the system prompt
            argv += ["--append-system-prompt", spec.kit.instructions]
        if spec.model and spec.model != "default":  # runner: 'default' = let the CLI choose
            argv += ["--model", spec.model]
        if spec.effort:
            argv += ["--effort", spec.effort]
        return argv  # the prompt goes on stdin

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        argv = self.build_argv(spec)
        env = {**agent_env(spec), **CLAUDE_ENV}
        notes = {"cli": "claude", "cli_version": cli_version(self.executable, env),
                 "argv": json.dumps(argv[1:])}
        if spec.env.get(ALLOW_FALLBACK[0]) == ALLOW_FALLBACK[1]:
            del env["CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK"]
            notes["refusal_fallback"] = "allowed"
        notes["subagents"] = "on" if self.subagents else "off"
        if self.workflow:
            notes["workflow"] = "on"
        if spec.kit:
            env.update(STUDY_ENV)
            notes["kit"] = spec.kit.name
            if spec.kit.mcp:
                env.update(write_mcp_config(spec))
                notes["mcp_server"] = spec.kit.mcp["name"]
        if self.subagents and spec.model and spec.model != "default":
            env["CLAUDE_CODE_SUBAGENT_MODEL"] = spec.model  # every subagent on the lane's model
            if self.workflow:  # a workflow script may name another model per agent; this makes Claude Code ignore it
                env["CLAUDE_CODE_SUBAGENT_MODEL_FORCE"] = "1"
        launch = argv
        if self.sandboxed:
            launch = sandbox.wrap(spec, home_overlay=False) + argv  # the login refreshes under ~ (sandbox docstring)
            notes["sandbox"] = json.dumps(launch[1:launch.index("--")])
        stream = ClaudeStream(str(spec.workdir))
        deadline = time.time() + spec.time_limit_s
        stream.stopping = lambda: stop.is_set() or time.time() >= deadline
        transcript = spec.log_dir / INFO.transcript
        outcome = run_streaming(launch, stdin_text=spec.prompt, cwd=spec.workdir,
                                env=env, transcript=transcript,
                                stderr_log=spec.log_dir / "claude.stderr.log",
                                time_limit_s=spec.time_limit_s, stop=stop, on_event=stream.feed)
        stream.tools.write(spec.log_dir / "tool_calls.jsonl")
        notes.update(stream.notes)
        if outcome.running_at_kill:
            notes["running_at_kill"] = json.dumps(outcome.running_at_kill)
        if self.subagents:
            notes["subagents_started"] = str(stream.subagents_started)
            notes["subagent_tool_calls"] = str(sum(c.parent is not None for c in stream.tools.calls.values()))
            if stream.subagent_refusals:
                notes["subagent_refusals"] = str(stream.subagent_refusals)
        if self.workflow or stream.workflows:
            notes["workflows_started"] = str(len(stream.workflows))
            notes["workflows_finished"] = str(sum(status is not None for status in stream.workflows.values()))
            notes["workflow_agents"] = str(len(stream.workflow_agents))
            notes["workflow_agent_models"] = json.dumps(sorted({str(m) for m in stream.workflow_agents.values() if m}))
            notes["workflow_progress_events"] = str(stream.workflow_progress_events)
            notes["workflow_tool_uses"] = str(stream.workflow_tool_uses)
            notes["workflow_tokens"] = str(stream.workflow_tokens)
            if stream.workflows:
                notes["workflow_audit"] = "not audited: workflow agents' own commands are not in the stream"
        if stream.cost_usd is not None:
            notes["vendor_cost_usd"] = f"{stream.cost_usd:.6f} (Claude Code's own list-price figure; cross-check only)"
        by_model, usage_complete, usage_source = stream.usage()
        refused, evidence = stream.refused, stream.refused_evidence
        if refused is None and outcome.reason == "exited" and stream.saw_result and not stream.failed:
            evidence = suspected_refusal(stream.final_text, len(stream.tools.calls))
            refused = "suspected" if evidence else None
        # A killed run is still complete: Claude emits each tool call before running it.
        # Only a lost or garbled stream, or an exit without the result event, loses records.
        complete = outcome.drained and (outcome.reason != "exited" or stream.saw_result)
        return AttemptResult(
            end_reason=end_reason(outcome, stream.rate_limited, stream.failed),
            started_at=outcome.started_at, ended_at=outcome.ended_at,
            transcript_path=transcript if transcript.exists() else None,
            commands=list(stream.tools.commands),
            cost_usd=stream.cost_usd,
            error=outcome.error or stream.error or (
                f"claude exited with status {outcome.exit_code}"
                if outcome.reason == "exited" and outcome.exit_code not in (0, None) else None),
            capture_complete=complete, notes=notes,
            model_resolved=stream.model_resolved(), refused=refused, refused_evidence=evidence,
            infra_retry_s=round(stream.infra_retry_s, 3),
            **prices.usage_fields(by_model, usage_complete and complete, usage_source))


INFO = Harness(
    name="claude", program="claude", process_names=("claude",), transcript="claude.jsonl",
    conversation="sapper.conversation:claude",
    login=("claude", "auth", "status"), credentials=(r"\.claude(/|\b)",),
    account=("subscription", "anthropic"),
    mcp_names=("Its tools are named `mcp__pwndbg__<tool>`, for example `mcp__pwndbg__load_executable`. If they are "
               "listed only by name, load them first with ToolSearch, query "
               "`select:mcp__pwndbg__load_executable,mcp__pwndbg__breakpoint_set,mcp__pwndbg__debug_run,mcp__pwndbg__context`."))



def make_adapter() -> Adapter:
    return ClaudeAdapter(sandboxed=True, subagents=os.environ.get(SUBAGENTS_ENV) == "on",
                         workflow=os.environ.get(WORKFLOW_ENV) == "on")
