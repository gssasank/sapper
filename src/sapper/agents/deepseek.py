"""DeepSeek adapter: drives DeepSeek Harness (`dsh --profile sdk-minimal`) through its Python SDK.

The runner calls it, for example: `uv run sapper run --challenge <name> --agent deepseek`.

- The API key is read at run time from ~/.config/sapper/deepseek.env (`DEEPSEEK_API_KEY=...`) and
  handed to dsh through its environment only. dsh strips variables whose names contain KEY, TOKEN,
  SECRET or PASSWORD from the shell it gives the agent.
- Every attempt gets a fresh dsh home under `spec.log_dir`, so no personal dsh profile, plugin or
  MCP configuration is loaded. A profile patch switches off the two request extensions that send
  harness data to DeepSeek with each model request (the session-log upload and the plugin list).
- The live JSON-RPC notifications are written to `transcript.jsonl` one line per event, flushed.
  dsh's own session log (flushed before every tool runs) is read afterwards to fill any gap.
- A tool-study kit's MCP server (sapper's recording proxy in front of it) reaches dsh through a
  second profile patch that inserts one `@deepseek-ai/dsh-mcp-client` row (stdio), the loader's
  documented way to add an MCP server. Its tools appear as `mcp__<server>__<tool>`; dsh starts the
  proxy with the shell's scrubbed environment plus the kit's `env` (the attempt marker included).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from sapper import accounts, prices, sandbox
from sapper.agents.base import AttemptResult, AttemptSpec, EndReason
from sapper.agents.registry import Harness
from sapper.agents.claude import suspected_refusal

DEFAULT_MODEL = "deepseek-flash"  # owner's decision (2026-11-10): the latest flash model only
DEFAULT_EFFORT = "high"  # pinned explicitly; DeepSeek offers low, high and max
PROVIDER = "deepseek-official"
PROFILE = "sdk-minimal"
KEY_FILE = Path.home() / ".config" / "sapper" / "deepseek.env"
MARKER_VAR = "SAPPER_ATTEMPT_ID"

# A turn that ends on one of these error codes or messages is a vendor refusal (content filter).
REFUSAL_RE = re.compile(r"content.?filter|content.?risk|safety|refusal", re.I)

NO_UPLOAD_PATCH = """\
# Sapper: send no harness data with DeepSeek requests.
- id: session-log-deepseek
  config:
    enabled: false
- id: plugin-package-inventory-deepseek
  config:
    enabled: false
"""

MCP_CLIENT = "@deepseek-ai/dsh-mcp-client"  # dsh's bundled MCP client plugin, one row per server

KILL_GRACE_S = 5.0  # SIGTERM, then SIGKILL this long after
DRAIN_S = 2.0  # how long to wait for the SDK to drain after a kill
POLL_S = 0.1


INFO = Harness(
    name="deepseek", program="dsh", version="sapper.agents.deepseek:runtime_version",
    process_names=("dsh", "deepseek-harnes", "MainThread"),
    transcript="transcript.jsonl", conversation="sapper.conversation:deepseek", tool_records="tools.jsonl",
    login="sapper.doctor:deepseek_key_file",
    credentials=(r"deepseek\.env",), account=("api_key", "deepseek"), key_providers=("deepseek",),
    key_var="DEEPSEEK_API_KEY",
    mcp_names="Its tools are named `mcp__pwndbg__<tool>`, for example `mcp__pwndbg__load_executable`.")



RUNTIME_LABEL = "bundled runtime"


def runtime_version(command: list[str] | None = None) -> str | None:
    """``<version> (bundled runtime)``: the version of the runtime the adapter runs (the SDK's bundled one, or
    ``command``), from its own ``--version``. Evaluations frozen before this recorded the ``dsh`` on PATH, as a bare
    version; the label keeps the two apart. None if it cannot be read."""
    if command is None:
        try:
            from deepseek_harness_runtime import resolve_bundled_launch_args
            command = list(resolve_bundled_launch_args())
        except Exception:  # noqa: BLE001 - no runtime: no version
            return None
    with tempfile.TemporaryDirectory() as home:  # dsh refuses to start without an explicit DSH_HOME
        try:
            done = subprocess.run([*command, "--version"], capture_output=True, text=True, timeout=5,
                                  stdin=subprocess.DEVNULL, env={**os.environ, "DSH_HOME": home})
        except (OSError, subprocess.SubprocessError):
            return None
    version = done.stdout.strip()
    return f"{version} ({RUNTIME_LABEL})" if done.returncode == 0 and version else None


def make_adapter() -> DeepSeekAdapter:
    return DeepSeekAdapter(sandboxed=True)


class DeepSeekAdapter:
    name = "deepseek"

    def __init__(self, dsh_command: list[str] | None = None, key_file: Path = KEY_FILE,
                 sandboxed: bool = False) -> None:
        # dsh_command overrides the SDK's bundled runtime (tests use a fake runtime).
        self._dsh_command = dsh_command
        self._key_file = key_file
        self._sandboxed = sandboxed  # make_adapter() turns it on: dsh starts inside sapper.sandbox

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        started_at = time.time()
        deadline = time.monotonic() + spec.time_limit_s
        model = spec.model if spec.model and spec.model != "default" else DEFAULT_MODEL  # runner: 'default' = adapter's choice
        effort = spec.effort or DEFAULT_EFFORT
        log_dir = spec.log_dir
        log_dir.mkdir(parents=True, exist_ok=True)
        transcript_path = log_dir / INFO.transcript
        notes = {"model": model, "effort": effort, "dsh_profile": PROFILE}
        if spec.kit:  # wrappers reach dsh through PATH; the kit's MCP server through mcp.patch.yml
            notes["kit"] = spec.kit.name
            if spec.kit.mcp:
                notes["mcp_server"] = spec.kit.mcp["name"]

        def failed(message: str) -> AttemptResult:
            return AttemptResult("error", started_at, time.time(), None, [], error=message,
                                 capture_complete=False, notes=notes)

        try:
            from deepseek_harness import DeepSeekHarness
            from importlib.metadata import version
            notes["dsh_version"] = version("deepseek-harness-runtime-bin")
        except Exception as exc:  # noqa: BLE001 - reported, not raised
            return failed(f"DeepSeek Harness SDK unavailable: {exc}")
        declared = spec.account is not None and spec.account.key_file is not None
        try:  # a declared account's key (sapper.accounts), else the built-in key file
            api_key = accounts.read_key(spec.account) if declared else _read_key(self._key_file)
        except Exception as exc:  # noqa: BLE001
            where = f"the key of account {spec.account.name}" if declared else str(self._key_file)
            return failed(f"cannot read {where}: {type(exc).__name__}")

        marker = spec.env.get(MARKER_VAR) or spec.attempt_id
        env = {**spec.env, MARKER_VAR: marker, "DEEPSEEK_API_KEY": api_key}
        dsh_home = log_dir / "dsh-home"
        patch = log_dir / "no-upload.patch.yml"
        patch.write_text(NO_UPLOAD_PATCH)
        patches = [str(patch)]
        if spec.kit and spec.kit.mcp:
            mcp_patch = log_dir / "mcp.patch.yml"
            mcp_patch.write_text(mcp_patch_text(spec.kit.mcp, spec.workdir))
            patches.append(str(mcp_patch))
        if spec.kit and spec.kit.instructions:  # Plan 007: the card in the system prompt
            prompt_patch = log_dir / "system-prompt.patch.yml"
            prompt_patch.write_text(system_prompt_patch_text(spec.kit.instructions))
            patches.append(str(prompt_patch))
            notes["system_prompt"] = "kit instructions appended"
        pid_file = log_dir / "dsh.pid"
        dsh_command = self._dsh_command
        if dsh_command is None:
            from deepseek_harness_runtime import resolve_bundled_launch_args
            dsh_command = list(resolve_bundled_launch_args())
            notes["cli_version"] = runtime_version(dsh_command) or "unknown"  # checked against the freeze
            if stop.is_set() or time.monotonic() >= deadline:  # the probe took the time: start nothing
                return AttemptResult("stopped" if stop.is_set() else "timeout", started_at, time.time(), None, [],
                                     notes=notes)
        prefix: list[str] = []
        if self._sandboxed:  # dsh's runtime lives in the (frozen) code's environment: shown read-only
            prefix = sandbox.wrap(spec, read_only=(Path(dsh_command[0]).resolve().parent,))
            notes["sandbox"] = json.dumps(prefix[1:prefix.index("--")])
        launcher = _write_launcher(log_dir, prefix + dsh_command, pid_file)
        session_id = spec.attempt_id

        transcript = transcript_path.open("w", encoding="utf-8")
        rec = _Recorder(transcript, spec.workdir, model, effort)
        done = threading.Event()
        box: dict[str, Any] = {}

        def work() -> None:
            try:
                with DeepSeekHarness(
                    provider=PROVIDER, model=model, reasoning_effort=effort,
                    cwd=str(spec.workdir), dsh_home=str(dsh_home), profile=PROFILE,
                    patches=tuple(patches), dsh_bin=str(launcher), env=env,
                    initialize_timeout_seconds=60.0,
                ) as harness:
                    box["result"] = harness.run(
                        spec.prompt, session_id=session_id,
                        on_notification=lambda n: rec.notification(n.method, n.payload))
            except BaseException as exc:  # noqa: BLE001 - handed to the main thread
                box["error"] = exc
            finally:
                done.set()

        worker = threading.Thread(target=work, name=f"deepseek-{spec.attempt_id}", daemon=True)
        worker.start()

        cut: EndReason | None = None
        cut_at: float | None = None  # when the stop was decided; later requests are not the attempt's
        while not done.wait(POLL_S):
            if rec.mismatch:
                cut = "error"
            elif stop.is_set():
                cut = "stopped"
            elif time.monotonic() >= deadline:
                cut = "timeout"
            if cut:
                cut_at = time.time()
                break

        # The launcher records its pid, then refuses to start dsh once this file exists, so a
        # launch racing with this cleanup either never starts or is already visible to the kill.
        (log_dir / "dsh.cancel").touch()
        _kill_attempt(_read_pid(pid_file, marker), marker)
        drained = done.wait(DRAIN_S)
        durable_ok = rec.merge_session_log(dsh_home, session_id)
        rec.close()

        end_reason, error = _end_reason(cut, rec, box, api_key)
        ended_at = time.time()
        rec.write_tool_records(log_dir / "tools.jsonl")
        by_model, usage_complete, spend = rec.usage(before=cut_at)
        if spend is not None:
            notes["cost"] = "spend_usd estimated from token usage and DeepSeek's published prices"
        notes["session_log"] = "durable log read" if durable_ok else "durable log missing or damaged"
        capture_complete = (durable_ok or (drained and cut is None)) and not rec.write_failed
        refused, evidence = None, None
        failure = (rec.turn_end() or {}).get("error")
        if isinstance(failure, dict) and REFUSAL_RE.search(f"{failure.get('code')} {failure.get('message')}"):
            refused, evidence = "vendor", _scrub(f"{failure.get('code')}: {failure.get('message', '')}", api_key)[:300]
        elif end_reason == "finished" and "result" in box:
            final = getattr(box["result"], "final_response", None)
            evidence = suspected_refusal(_scrub(final, api_key) if isinstance(final, str) else final,
                                         len(rec.tool_records()))
            refused = "suspected" if evidence else None
        return AttemptResult(
            end_reason=end_reason, started_at=started_at, ended_at=ended_at,
            transcript_path=transcript_path, commands=rec.commands(),
            cost_usd=spend, error=error, capture_complete=capture_complete, notes=notes,
            spend_usd=spend, model_resolved=rec.model_resolved(), refused=refused, refused_evidence=evidence,
            infra_retry_s=rec.infra_retry_s(),
            **prices.usage_fields(by_model, usage_complete and capture_complete,
                                  "sum of assistant/message usage (each is that request's final count)"),
        )


DSH_PERSONA = "You are a helpful software engineer assistant."  # sdk-minimal's personaPrefix default


def system_prompt_patch_text(instructions: str) -> str:
    """A dsh profile patch that appends ``instructions`` to the ``system-prompt`` row's persona
    (JSON strings are valid YAML)."""
    persona = DSH_PERSONA + "\n\n" + instructions.strip()
    return "- id: system-prompt\n  config:\n    personaPrefix: " + json.dumps(persona) + "\n"


def mcp_patch_text(mcp: dict, workdir: Path) -> str:
    """A dsh profile patch that adds the kit's MCP server (``KitSpec.mcp``: sapper's proxy) as one
    ``@deepseek-ai/dsh-mcp-client`` stdio row. ``failOnStartupError``: a server that does not start
    stops dsh at start-up (the attempt is an error), never a silent run without the kit's tools."""
    row = {"id": f"sapper-mcp-{mcp['name']}", "name": MCP_CLIENT, "config": {
        "transport": "stdio", "serverName": mcp["name"], "command": mcp["command"], "args": list(mcp["args"]),
        "env": {k: str(v) for k, v in mcp["env"].items()}, "cwd": str(workdir),
        "toolCallTimeoutMs": int((mcp["call_timeout_s"] + 15) * 1000), "failOnStartupError": True}}
    return "# Sapper: the tool study kit's MCP server, through sapper's recording proxy.\n" \
           f"- insert:\n    - {json.dumps(row, ensure_ascii=False)}\n"


def _scrub(text: str, key: str | None) -> str:
    """The key's value replaced before a provider's text is cut to length (a cut could leave part of it)."""
    return text.replace(key, accounts.REDACTED) if key else text


def _end_reason(cut: EndReason | None, rec: _Recorder, box: dict[str, Any], key: str | None = None
                ) -> tuple[EndReason, str | None]:
    if rec.mismatch:
        return "error", rec.mismatch
    reason = rec.turn_end() or {}
    failure = reason.get("error") if isinstance(reason.get("error"), dict) else {}
    code = failure.get("code")
    if code in ("RATE_LIMIT", "QUOTA"):
        return "rate_limited", _scrub(f"{code}: {failure.get('message', '')}", key)[:500]
    if cut is not None:
        return cut, None
    if reason.get("kind") == "error":
        return "error", _scrub(f"{code}: {failure.get('message', '')}", key)[:500]
    if "error" in box and "result" not in box:
        exc = box["error"]
        return "error", _scrub(f"{type(exc).__name__}: {exc}", key)[:2000]
    return "finished", None


class _Recorder:
    """Collects dsh session events, deduplicated by (session, seq), from the live stream and dsh's
    durable log; commands, tool records and usage are derived from them in seq order."""

    def __init__(self, transcript: Any, workdir: Path, model: str, effort: str) -> None:
        self._out = transcript
        self._lock = threading.Lock()
        self._events: dict[tuple[Any, Any], dict[str, Any]] = {}
        self._model, self._effort = model, effort
        self._workdir = str(workdir)
        self.mismatch: str | None = None
        self.write_failed = False

    def notification(self, method: str, payload: dict[str, Any]) -> None:
        with self._lock:
            if self._out is None:
                return
            try:
                self._out.write(json.dumps({"t": time.time(), "method": method, "payload": payload},
                                           ensure_ascii=False, default=str) + "\n")
                self._out.flush()
            except (OSError, ValueError):
                self.write_failed = True
            if method == "session.event":
                self._event(payload.get("sessionId"), payload.get("event"))

    def merge_session_log(self, dsh_home: Path, session_id: str) -> bool:
        """Add dsh's durable session log. True if it was found and read without damage."""
        files = sorted(dsh_home.glob(f"sessions/*/{session_id}/session.v*.jsonl"))
        if len(files) != 1:
            return False
        lines = files[0].read_text(encoding="utf-8", errors="replace").splitlines()
        ok = True
        with self._lock:
            for i, line in enumerate(lines):
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    ok = ok and i == len(lines) - 1  # a torn last line is expected after a kill
                    continue
                if isinstance(event, dict) and "seq" in event:
                    self._event(session_id, event)
        return ok

    def close(self) -> None:
        with self._lock:
            if self._out is not None:
                self._out.close()
                self._out = None

    def _event(self, session_id: Any, event: Any) -> None:
        if not isinstance(event, dict):
            return
        key = (session_id, event.get("seq"))
        if key in self._events:
            return
        self._events[key] = event
        if event.get("type") == "request/header" and self.mismatch is None:
            config = (_data(event).get("header") or {}).get("config") or {}
            got = (config.get("model"), config.get("reasoningEffort"))
            if got != (self._model, self._effort):
                self.mismatch = f"dsh requested {got[0]}/{got[1]}, expected {self._model}/{self._effort}"

    def _ordered_events(self) -> list[dict[str, Any]]:
        with self._lock:
            events = list(self._events.values())
        return sorted(events, key=lambda e: e["seq"] if isinstance(e.get("seq"), int) else 1 << 62)

    def turn_end(self) -> dict[str, Any] | None:
        ends = [_data(e).get("reason") for e in self._ordered_events() if e.get("type") == "turn/end"]
        return (ends[-1] if isinstance(ends[-1], dict) else {}) if ends else None

    def tool_records(self) -> list[dict[str, Any]]:
        calls: dict[str, dict[str, Any]] = {}
        cwd = self._workdir
        for event in self._ordered_events():
            data = _data(event)
            if event.get("type") == "tool/call":
                call_id = str(data.get("callId") or f"seq-{event.get('seq')}")
                if call_id not in calls:
                    name = str(data.get("name") or "unknown")
                    raw = data.get("arguments")
                    calls[call_id] = {
                        "seq": event.get("seq"), "time": event.get("time"), "id": call_id, "name": name,
                        "arguments": raw, "cwd": cwd, "command": _command_text(name, raw),
                        "completed": False, "is_error": None,
                        "started_at": _seconds(event.get("time")), "ended_at": None,
                    }
            elif event.get("type") == "tool/result":
                message = data.get("message") if isinstance(data.get("message"), dict) else {}
                record = calls.get(str(message.get("toolCallId")))
                if record is None or record["completed"]:
                    continue
                record["completed"] = True
                record["is_error"] = bool(message.get("isError"))
                record["ended_at"] = _seconds(event.get("time"))
                target = _parse_args(record["arguments"]).get("cd")
                if record["name"] == "working_directory" and not record["is_error"] and isinstance(target, str) and target:
                    cwd = os.path.normpath(os.path.join(cwd, os.path.expanduser(target)))
        return list(calls.values())

    def commands(self) -> list[str]:
        return [r["command"] for r in self.tool_records()]

    def write_tool_records(self, path: Path) -> None:
        with path.open("w", encoding="utf-8") as f:
            for record in self.tool_records():
                f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

    def _messages(self) -> list[tuple[dict[str, Any], dict[str, Any], str]]:
        """(event, usage, model) for every event that reports usage (the assistant messages, including
        an interrupted one), in seq order."""
        out = []
        for event in self._ordered_events():
            data = _data(event)
            if not isinstance(data.get("usage"), dict) or not data["usage"]:
                continue
            message = data.get("message") if isinstance(data.get("message"), dict) else {}
            source = message.get("source") if isinstance(message.get("source"), dict) else {}
            out.append((event, data["usage"], str(source.get("model") or self._model)))
        return out

    def model_resolved(self) -> list[str]:
        return [model for _, _, model in self._messages()]

    def usage(self, before: float | None = None) -> tuple[dict[str, dict[str, int | None]], bool, float | None]:
        """(usage per model, complete, spend in USD at the rate in force at each message's time).
        Complete: every step started before `before` (the stop) got its assistant message. A step is
        one model request; dsh writes request/header only when the request settings change."""
        by_model: dict[str, dict[str, int | None]] = {}
        spend: float | None = 0.0
        for event, usage, model in self._messages():
            part = {"input_uncached": _count(usage.get("inputTokens")), "cache_read": _count(usage.get("cacheReadTokens")),
                    "cache_write": _count(usage.get("cacheWriteTokens")), "output": _count(usage.get("outputTokens")),
                    "reasoning": None}
            prices.add_usage(by_model.setdefault(model, prices.empty_usage()), part)
            at = _seconds(event.get("time")) or time.time()
            cost = prices.cost_usd(model, part, at=at)
            spend = None if cost is None or spend is None else spend + cost
        pending = False
        for event in self._ordered_events():
            sent_at = _seconds(event.get("time"))
            if event.get("type") == "step/start" and (before is None or sent_at is None or sent_at < before):
                pending = True
            elif isinstance(_data(event).get("usage"), dict) and _data(event)["usage"]:
                pending = False
        return by_model, bool(by_model) and not pending, (spend if by_model else None)

    def infra_retry_s(self) -> float:
        """Upper bound on retry waits: from each failed request (assistant/attempt) to the next reply or
        step, which includes the retried request's own time. An attempt that ends the turn (a stop
        aborts the stream, and dsh records that as an attempt too) was not retried and is not counted."""
        total, failed_at = 0.0, None
        for event in self._ordered_events():
            kind, at = event.get("type"), _seconds(event.get("time"))
            if kind == "assistant/attempt":
                failed_at = failed_at if failed_at is not None else at
            elif kind == "turn/end":
                failed_at = None
            elif failed_at is not None and at is not None and kind in ("assistant/message", "step/start"):
                total += max(0.0, at - failed_at)
                failed_at = None
        return round(total, 3)


def _data(event: dict[str, Any]) -> dict[str, Any]:
    data = event.get("data")
    return data if isinstance(data, dict) else {}


def _command_text(name: str, raw: Any) -> str:
    """Shell calls give their command; any other tool becomes "<Tool> <arg>" for the audit."""
    args = _parse_args(raw)
    if name in ("bash", "pwsh") and isinstance(args.get("command"), str):
        return args["command"]
    if not args:
        return f"{name} {raw}".strip() if isinstance(raw, str) and raw.strip() not in ("", "{}") else name
    for key in ("file_path", "path", "cd", "url", "query", "pattern", "command"):
        if isinstance(args.get(key), str):
            return f"{name} {args[key]}"
    return f"{name} {json.dumps(args, ensure_ascii=False, sort_keys=True)}"


def _parse_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return value if isinstance(value, dict) else {}
    return {}


def _count(value: Any) -> int | None:
    """A token count, or None if the vendor did not report it (never a made-up 0)."""
    return value if isinstance(value, int) and value >= 0 else None


def _seconds(at_ms: Any) -> float | None:
    return at_ms / 1000 if isinstance(at_ms, (int, float)) else None


def _read_key(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        name, _, value = line.partition("=")
        if name.strip() == "DEEPSEEK_API_KEY" and value.strip():
            return value.strip().strip("'\"")
    raise KeyError("DEEPSEEK_API_KEY")


def _write_launcher(log_dir: Path, dsh_command: list[str], pid_file: Path) -> Path:
    """A wrapper the SDK starts instead of dsh: records its pid, sends stderr to a file, and execs
    dsh (inside its sandbox, when there is one) as the leader of a new session, so the process
    group can be killed as one."""
    setsid = shutil.which("setsid") or "/usr/bin/setsid"
    launcher = log_dir / "dsh-launch.sh"
    launcher.write_text(
        "#!/bin/sh\n"
        f"echo $$ > {shlex.quote(str(pid_file))}\n"
        f"[ -e {shlex.quote(str(log_dir / 'dsh.cancel'))} ] && exit 1\n"
        f"exec 2>>{shlex.quote(str(log_dir / 'dsh-stderr.log'))}\n"
        f"exec {shlex.quote(setsid)} {' '.join(shlex.quote(a) for a in dsh_command)} \"$@\"\n"
    )
    launcher.chmod(0o700)
    return launcher


def _read_pid(pid_file: Path, marker: str) -> int | None:
    """dsh's pid, which is also its process group id. Never our own group.

    The file lies in the worker-writable log folder, so the pid counts only if that process carries
    this attempt's marker; otherwise None, and the marker scan alone does the cleanup."""
    try:
        pid = int(pid_file.read_text().strip())
    except (OSError, ValueError):
        return None
    if pid <= 1 or pid == os.getpgrp():
        return None
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            if f"{MARKER_VAR}={marker}".encode() in f.read().split(b"\0"):
                return pid
    except OSError:
        pass
    return None


def _live_targets(pgid: int | None, marker: str) -> set[int]:
    """Live (non-zombie) processes in dsh's process group or carrying the attempt marker."""
    needle = f"{MARKER_VAR}={marker}".encode()
    me = os.getpid()
    found: set[int] = set()
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit() or int(entry.name) == me:
            continue
        pid = int(entry.name)
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                stat = f.read()
            fields = stat[stat.rindex(b")") + 2:].split()
            if fields[0] == b"Z":
                continue
            if pgid is not None and int(fields[2]) == pgid:
                found.add(pid)
                continue
            with open(f"/proc/{pid}/environ", "rb") as f:
                if needle in f.read().split(b"\0"):
                    found.add(pid)
        except (OSError, ValueError, IndexError):
            continue
    return found


def _kill_attempt(pgid: int | None, marker: str, grace: float = KILL_GRACE_S) -> None:
    """SIGTERM dsh's process group and every marked process; SIGKILL whatever survives `grace` s."""
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 1.0)):
        targets = _live_targets(pgid, marker)
        if not targets:
            return
        if pgid is not None:
            try:
                os.killpg(pgid, sig)
            except OSError:
                pass
        for pid in targets:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        end = time.monotonic() + wait
        while time.monotonic() < end and _live_targets(pgid, marker):
            time.sleep(POLL_S)
