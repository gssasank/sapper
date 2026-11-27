"""Pi (``@earendil-works/pi-coding-agent``, pinned 1.6.0, ``docs/tools/kali-installed.md``) as a Sapper harness.

``pi --mode json -p`` with sessions, context files, skills, prompt templates, extensions, themes, project settings
and MCP off; the prompt on stdin; one JSON event per line into ``pi.jsonl``. Experiments: ``docs/tools/pi-spike.md``.

**Account.** Pi has no built-in account: a lane names a declared one (``sapper.accounts``), of any provider. Pi's
settings folder (``PI_CODING_AGENT_DIR``) is made per attempt in the run folder: ``settings.json`` (automatic retry,
install telemetry and analytics off) and ``models.json``, which names the account's provider, its ``base_url`` and
``api`` when given, and takes the key with ``"apiKey": "!cat <file>"``. That file exists inside the view only
(``bwrap --ro-bind-data`` from a pipe), so the key is never written under the data folder, never on a command line
and never in Pi's environment: a bash call that prints its environment does not print it (the spike checked).
``PI_OFFLINE=1``. A kit with an MCP server is refused (Pi takes no MCP here).

**View.** The subscription logins ``~/.claude``, ``~/.claude.json`` and ``~/.codex`` are hidden, as KISS's view hides
them (``LOGINS``; judge ruling 2026-11-27, A2).

**Outcome.** Pi exits 0 after a provider error too, so the outcome comes from the stream: the last assistant
message's ``stopReason`` and ``errorMessage``. A 429 or a usage-limit text is ``rate_limited``; a content-filter
error is a vendor refusal, as the DeepSeek adapter classifies it; anything else is an ``error``. Usage per assistant
message (Pi's ``input`` excludes cached tokens); Pi's own cost figure is ignored (``prices.toml`` is the source).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from sapper import accounts, prices, sandbox
from sapper.agents.base import Adapter, AttemptResult, AttemptSpec
from sapper.agents.claude import LIMIT_RE, ToolLog, agent_env, end_reason, run_streaming, suspected_refusal
from sapper.agents.deepseek import REFUSAL_RE
from sapper.agents.registry import Harness

PACKAGE = "@earendil-works/pi-coding-agent"
LIMIT_TEXT = re.compile(r"^402\b|insufficient.?balance", re.I)  # DeepSeek's quota (its own adapter: QUOTA)
KEY_IN_VIEW = "/var/tmp/sapper-account-key"  # inside the view's private /var/tmp (a tmpfs), from a pipe
FLAGS = ["--mode", "json", "-p", "--no-session", "--no-context-files", "--no-skills", "--no-prompt-templates",
         "--no-extensions", "--no-mcp", "--no-themes", "-na"]
SETTINGS = {"enableInstallTelemetry": False, "enableAnalytics": False, "retry": {"enabled": False}}
EFFORTS = ("off", "minimal", "low", "medium", "high", "xhigh", "max")
LOGINS = (".claude", ".claude.json", ".codex")  # under the home folder, hidden in Pi's view


def placeholder_usage(message: dict) -> bool:
    """True for an assistant message whose token counts are all zero: Pi fills the counters before the provider
    answers and keeps them when it never reports usage, so these are unknown, not zero (a real answer has tokens)."""
    usage = message.get("usage")
    return isinstance(usage, dict) and not any(
        usage.get(k) for k in ("input", "output", "cacheRead", "cacheWrite", "reasoning"))


def installed_version(executable: str | None = None) -> str | None:
    """Pi's version from its installed package.json, without starting Pi (whose start writes a compile cache)."""
    executable = executable or shutil.which("pi") or str(Path.home() / ".npm-global/bin/pi")
    try:
        start = Path(os.path.realpath(executable))
    except OSError:
        return None
    for folder in start.parents:
        manifest = folder / "package.json"
        if manifest.is_file():
            try:
                data = json.loads(manifest.read_text())
            except (OSError, ValueError):
                return None
            return str(data.get("version")) if data.get("name") == PACKAGE else None
    return None


def tool_line(name: str, args: Any) -> str:
    """One tool call as one line for the audit: a bash call's command, else "<tool> <path>"."""
    if not isinstance(args, dict):
        return f"{name} {args}"
    if name == "bash":
        return str(args.get("command", ""))
    target = args.get("path") or args.get("file_path") or args.get("pattern") or ""
    return f"{name} {target}".strip()


class PiStream:
    """Reads Pi's JSON events as they arrive."""

    def __init__(self, cwd: str):
        self.cwd = cwd
        self.tools = ToolLog()
        self.usage_by_model: dict[str, dict] = {}
        self.models: list[str] = []        # as the provider reported them (responseModel), else as asked
        self.efforts: set[str] = set()     # the thinking level Pi says it ran each message at
        self.messages = 0
        self.turns = 0                     # turns begun (Pi starts one before it sends the request)
        self.with_usage = 0
        self.last: dict | None = None      # the last assistant message
        self.infra_retry_s = 0.0
        self.saw_end = False

    def feed(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "turn_start":
            self.turns += 1
        if kind == "message_end" and isinstance(ev.get("message"), dict) and ev["message"].get("role") == "assistant":
            message = ev["message"]
            self.last = message
            self.messages += 1
            model = message.get("model")  # the id asked for: usage and its price row are keyed by it
            # The provider's model: a reported responseModel counts whatever the stop reason (it comes only from the
            # provider's own stream, and Pi sets it only when it differs from the id asked for); the id asked for
            # counts only for a message that did not end in an error or abort (there it would be a guess).
            answered = message.get("responseModel") or (model if message.get("stopReason") not in ("error", "aborted")
                                                        else None)
            if isinstance(answered, str) and answered and answered not in self.models:
                self.models.append(answered)
            if isinstance(message.get("thinkingLevel"), str):
                self.efforts.add(message["thinkingLevel"])
            usage = message.get("usage")
            if placeholder_usage(message):  # Pi's zero-filled counters on a message the provider never answered
                usage = None
            if isinstance(usage, dict) and isinstance(model, str):
                self.with_usage += 1
                part = {"input_uncached": usage.get("input"), "cache_read": usage.get("cacheRead"),
                        "cache_write": usage.get("cacheWrite"), "output": usage.get("output"),
                        "reasoning": usage.get("reasoning")}
                self.usage_by_model[model] = prices.add_usage(self.usage_by_model.get(model) or prices.empty_usage(),
                                                              part)
        elif kind == "tool_execution_start":
            call_id, name, args = str(ev.get("toolCallId")), str(ev.get("toolName")), ev.get("args")
            self.tools.start(call_id, name, args, self.cwd, [tool_line(name, args)])
        elif kind == "tool_execution_end":
            self.tools.finish(str(ev.get("toolCallId")), status="error" if ev.get("isError") else "ok")
        elif kind == "auto_retry_start" and isinstance(ev.get("delayMs"), (int, float)):
            self.infra_retry_s += ev["delayMs"] / 1000
        elif kind == "agent_settled":
            self.saw_end = True

    def usage_known(self) -> bool:
        """Every turn begun has its assistant message, and every assistant message its usage."""
        return self.messages > 0 and self.with_usage == self.messages and self.turns <= self.messages

    def final_text(self) -> str | None:
        content = (self.last or {}).get("content")
        texts = [c.get("text", "") for c in content or [] if isinstance(c, dict) and c.get("type") == "text"]
        return "\n".join(t for t in texts if t) or None

    def failure(self) -> str | None:
        if (self.last or {}).get("stopReason") == "error":
            return str(self.last.get("errorMessage") or "error")
        return None


def write_settings(agent_dir: Path, spec: AttemptSpec, key_command: str) -> None:
    """Pi's per-attempt settings folder: ``settings.json`` and ``models.json`` (the key's command, never its value)."""
    account = spec.account
    agent_dir.mkdir(parents=True, exist_ok=True)
    (agent_dir / "settings.json").write_text(json.dumps(SETTINGS, indent=1))
    provider: dict[str, Any] = {"apiKey": key_command}
    if account.base_url:  # an endpoint of its own: Pi needs its API and the model
        provider.update(baseUrl=account.base_url, api=account.api or "openai-completions", authHeader=True,
                        models=[{"id": spec.model, **({"reasoning": True} if spec.effort else {})}])  # else: off
    (agent_dir / "models.json").write_text(json.dumps({"providers": {account.provider: provider}}, indent=1))


class PiAdapter:
    name = "pi"

    def __init__(self, executable: str | None = None, sandboxed: bool = False):
        self.executable = executable or shutil.which("pi") or str(Path.home() / ".npm-global/bin/pi")
        self.sandboxed = sandboxed  # make_adapter() turns it on: Pi starts inside sapper.sandbox

    def build_argv(self, spec: AttemptSpec) -> list[str]:
        argv = [self.executable, *FLAGS, "--provider", spec.account.provider, "--model", spec.model]
        if spec.effort:
            argv += ["--thinking", spec.effort]
        return argv  # the prompt goes on stdin

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        started = time.time()

        def failed(message: str) -> AttemptResult:
            return AttemptResult("error", started, time.time(), None, [], error=message, capture_complete=False,
                                 notes={"cli": "pi"})

        account = spec.account
        if account is None or account.key_file is None:
            return failed("Pi needs a declared account (sapper.accounts)")
        if spec.kit and spec.kit.mcp:
            return failed("Pi takes no MCP server here")
        if not self.sandboxed:  # its key file exists only inside the view
            return failed("Pi runs only inside the sandbox")
        if account.base_url and spec.effort in ("off", "xhigh", "max"):
            # On a model row of ours Pi clamps xhigh and max to high, and cannot send an explicit off.
            return failed(f"Pi runs an endpoint of its own at efforts minimal to high (or none), not {spec.effort}")
        if not spec.model or spec.model == "default" or (spec.effort and spec.effort not in EFFORTS):
            return failed(f"Pi needs a model, and an effort in {EFFORTS}")
        try:
            key = accounts.read_key(account)
        except ValueError as error:
            return failed(str(error))
        spec.log_dir.mkdir(parents=True, exist_ok=True)
        agent_dir = spec.log_dir / "pi-agent"
        write_settings(agent_dir, spec, f"!cat {KEY_IN_VIEW}")
        argv = self.build_argv(spec)
        env = {**agent_env(spec), "PI_CODING_AGENT_DIR": str(agent_dir), "PI_OFFLINE": "1"}
        env.pop(account.key_var or "", None)  # the key reaches Pi only through the file in the view
        notes = {"cli": "pi", "cli_version": installed_version(self.executable) or "unknown",
                 "argv": json.dumps(argv[1:]), "account": account.name}
        read_end, write_end = os.pipe()
        os.write(write_end, key.encode())
        os.close(write_end)
        launch = sandbox.wrap(spec, data=((read_end, KEY_IN_VIEW),), hide=tuple(Path.home() / n for n in LOGINS)) + argv
        notes["sandbox"] = json.dumps(launch[1:launch.index("--")])
        stream = PiStream(str(spec.workdir))
        transcript = spec.log_dir / INFO.transcript
        try:
            outcome = run_streaming(launch, stdin_text=spec.prompt, cwd=spec.workdir, env=env, transcript=transcript,
                                    stderr_log=spec.log_dir / "pi.stderr.log", time_limit_s=spec.time_limit_s,
                                    stop=stop, on_event=stream.feed, pass_fds=(read_end,))
        finally:
            os.close(read_end)
        stream.tools.write(spec.log_dir / INFO.tool_records)
        failure = stream.failure()
        if failure:  # the key out before any cut (the runner replaces it again in the whole result)
            failure = failure.replace(key, accounts.REDACTED)
        rate_limited = bool(failure and (failure.startswith("429") or LIMIT_RE.search(failure)
                                         or LIMIT_TEXT.search(failure)))
        refused = evidence = None
        if failure and not rate_limited and REFUSAL_RE.search(failure):
            refused, evidence = "vendor", failure[:300]
        elif not failure and outcome.reason == "exited":
            final = stream.final_text()
            evidence = suspected_refusal(final.replace(key, accounts.REDACTED) if final else final,
                                         len(stream.tools.calls))
            refused = "suspected" if evidence else None
        other = sorted(stream.efforts - {spec.effort}) if spec.effort else []
        end = end_reason(outcome, rate_limited, failure is not None)
        if other:  # the lane's effort not applied: not the setting the lane names, whatever else happened
            failure = f"Pi ran at thinking {', '.join(other)}, not the lane's {spec.effort}"
            end, refused, evidence = "error", None, None
        complete = outcome.drained and (outcome.reason != "exited" or stream.saw_end)
        usage_complete = complete and stream.usage_known()
        return AttemptResult(
            end_reason=end, started_at=outcome.started_at,
            ended_at=outcome.ended_at, transcript_path=transcript if transcript.exists() else None,
            commands=list(stream.tools.commands),
            error=(failure[:500] if other else None) or outcome.error or (failure[:500] if failure else None)
            or (f"pi exited with status {outcome.exit_code}" if outcome.reason == "exited"
                and outcome.exit_code not in (0, None) else None),
            capture_complete=complete, notes=notes, model_resolved=list(stream.models), refused=refused,
            refused_evidence=evidence, infra_retry_s=round(stream.infra_retry_s, 3),
            **prices.usage_fields(stream.usage_by_model, usage_complete, "per message (Pi's usage)"))


INFO = Harness(
    name="pi", program="pi", version="sapper.agents.pi:installed_version", process_names=("pi", "node"),
    transcript="pi.jsonl",
    conversation="sapper.conversation:pi", credentials=(r"/\.pi(/|\b)",), account=None, key_providers=("*",))


def make_adapter() -> Adapter:
    return PiAdapter(sandboxed=True)
