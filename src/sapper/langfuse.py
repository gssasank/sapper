"""``sapper langfuse-export``: send finished attempts to Langfuse, one trace per attempt.

A trace holds the whole attempt, read from the raw vendor logs (``sapper.conversation``):
the task prompt (and the system prompt where the log has it), then in order one
generation per model turn (input: the messages since the previous turn; output: the
assistant text, visible reasoning and tool-call requests; the turn's token usage when the
vendor reports it) and one tool span per tool call with its input and output. Tags,
numbers, timings and scores are as before. ``notes.running_at_kill``, ``notes.argv`` and
refusal evidence are still never sent.

Every string in the payload is redacted (each ``word{...}`` and every ``sapper-submit``
argument become ``[flag]``: to the end of a shell command, to the end of the line in any
other text) and then passes the hash gate: each token is hashed the way the checker
hashes flags and compared with the hash files in ``~/.config/sapper`` (``hashes-<set>.json``;
the files are loaded, never printed). A hit is redacted and the string scanned again;
anything still matching blocks that attempt's send. Only after the gate is each text cut
to ``MAX_TEXT`` characters (with a ``[truncated: ...]`` marker).

Ids are derived from the attempt id, so running the command again replaces a trace
instead of adding a second one. Times come from the record; a tool call without an
end time is sent with zero length rather than an invented one. A failed export never
writes to the attempt folder.

Run it as ``uv run sapper langfuse-export <eval_id | attempt folder | eval folder>``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import accounts, conversation, paths, submit

ASCII_WHITESPACE = " \t\n\r\x0b\x0c"  # what the checker strips before hashing (checker/upload.py)
BRACED = re.compile(r"\w{1,30}\{([^}]{1,300})\}")
SUBMIT_ARGS = re.compile(r"(sapper-submit)[\s\S]*")  # everything after it: quoting and continuations vary
SUBMIT_LINE = re.compile(r"(sapper-submit)(?:[^\n]*\\\n)*[^\n]*")  # in other text: to the end of the line
DANGLING = re.compile(r"\w{1,30}\{[^}]*\Z")  # a braced value cut open at the end of a pre-cut text
SEPARATORS = re.compile(r"[\s'\"`=()\[\],;|&<>]+")
QUOTED = (re.compile(r'"([^"]*)"'), re.compile(r"'([^']*)'"), re.compile(r"`([^`]*)`"))
QUOTES = re.compile(r"[\"'`]")
TRIM = ".,:;!?*\"'`()[]<>" + ASCII_WHITESPACE
ESCAPES = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[nrtvfabe0'\"\\])|\\")  # escapes in JSON or reprs
SHELL_TOOLS = ("Bash", "bash", "pwsh")
ARG_KEYS = ("file_path", "notebook_path", "path", "pattern", "glob", "url", "query", "cd",  # never prompts or text
            # which skill, subagent, recipient or action a non-shell tool called (names, not text)
            "skill", "subagent_type", "to", "action", "name", "tool", "server")
FLAG = "[flag]"
FLUSH_TIMEOUT_S = 60
VERIFY_TIMEOUT_S = 120
MAX_TEXT = 20_000       # characters kept of each text after the gate (tool outputs, inputs, messages)
PRECUT_TEXT = 500_000   # texts are cut to this before the gate, so the gate's cost stays bounded
FLUSH_AT = 16           # spans per OTLP request: 16 x a few 20 KB texts stays far below request limits
EXPORT_FORMAT = "v2"    # tag ``format:v2`` on every trace; seeds every id and digest


class Command(str):
    """A shell command: ``sapper-submit`` redaction runs to the end of the string, not the line."""


class Blocked(Exception):
    """A string still matched a flag hash after redaction."""


# ---------------------------------------------------------------- redaction and the hash gate

def env_path() -> Path:
    return Path(os.environ.get("SAPPER_LANGFUSE_ENV", paths.config_dir() / "langfuse.env"))


def load_hashes(set_names: set[str]) -> set[str]:
    """Every flag hash in ``hashes-<set>.json`` for ``ctftiny``, ``dev``, ``test`` and ``set_names``.

    A CTFTiny attempt cannot be exported without the CTFTiny file. The values are never printed.
    """
    found: set[str] = set()
    for name in sorted({"ctftiny", "dev", "test"} | set_names):
        path = paths.hashes_file(name)
        if not path.is_file():
            if name == "ctftiny" and "ctftiny" in set_names:
                raise RuntimeError(f"{path} missing: CTFTiny attempts are not exported without the hash gate")
            continue
        found |= _hex_digests(json.loads(path.read_text()))
    return found


def _hex_digests(value: Any) -> set[str]:
    if isinstance(value, str):
        return {value.lower()} if re.fullmatch(r"[0-9a-fA-F]{64}", value) else set()
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return set().union(*(_hex_digests(v) for v in value)) if value else set()
    return set()


def _sha(token: str) -> str:
    return hashlib.sha256(token.strip(ASCII_WHITESPACE).encode("utf-8")).hexdigest()


def _candidates(text: str) -> set[str]:
    out = {text, *text.split(), *SEPARATORS.split(text)}
    for match in BRACED.finditer(text):
        out.update((match.group(0), match.group(1)))
    # Quoted values may hold spaces or separators: each quote style on its own, and every piece
    # between two quote characters of any style (so a value quoted inside other quotes is seen too).
    for pattern in QUOTED:
        out.update(match.group(1) for match in pattern.finditer(text))
    out.update(QUOTES.split(text))
    # Prose and tool output: whole lines, and every candidate with punctuation trimmed from its ends
    # ("the flag is X." or "**X**"); braces stay, so a braced value keeps its closing brace.
    out.update(text.splitlines())
    out.update(piece for c in list(out) if "\\" in c for piece in ESCAPES.split(c))  # b'X\n', JSON "a\nX\n"
    out.update({c.strip(TRIM) for c in out})
    return {c for c in out if c.strip(ASCII_WHITESPACE)}


def hits(text: str, hashes: set[str]) -> set[str]:
    """Tokens of ``text`` whose hash is a known flag hash."""
    return {c for c in _candidates(text) if _sha(c) in hashes} if hashes else set()


def clean(text: str, hashes: set[str], command: bool = True) -> str:
    """Redact flag-shaped strings and ``sapper-submit`` arguments, then apply the hash gate.

    In a command everything after ``sapper-submit`` goes; in other text (``command=False``)
    the rest of that line, and of any lines it continues with a trailing backslash."""
    text = (SUBMIT_ARGS if command else SUBMIT_LINE).sub(rf"\1 {FLAG}", text)
    text = BRACED.sub(FLAG, text)
    for token in sorted(hits(text, hashes), key=len, reverse=True):
        text = text.replace(token, FLAG)
    if hits(text, hashes):
        raise Blocked("a string still matches a flag hash after redaction")
    return text


def gate(value: Any, hashes: set[str]) -> Any:
    """``clean`` every string in a payload (keys are checked too, and must not change).

    ``Command`` strings get the to-the-end ``sapper-submit`` rule, all other text the line rule."""
    if isinstance(value, str):
        return clean(value, hashes, command=isinstance(value, Command))
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if clean(str(key), hashes, command=False) != str(key):
                raise Blocked("a payload key matched")
            out[key] = gate(item, hashes)
        return out
    if isinstance(value, list):
        return [gate(item, hashes) for item in value]
    return value


def _cut(text: str, limit: int) -> str:
    return f"{text[:limit]}\n[truncated: {limit} of {len(text)} characters shown]"


def precut(value: Any) -> Any:
    """Before the gate: cut very long texts to ``PRECUT_TEXT``; a braced value left open at the
    cut becomes ``[flag]`` (the pattern could no longer see its closing brace)."""
    if isinstance(value, str):
        if len(value) <= PRECUT_TEXT:
            return value
        cut = DANGLING.sub(FLAG, value[:PRECUT_TEXT])
        out = f"{cut}\n[truncated before export: {len(value)} characters in the log]"
        return Command(out) if isinstance(value, Command) else out
    if isinstance(value, dict):
        return {k: precut(v) for k, v in value.items()}
    if isinstance(value, list):
        return [precut(v) for v in value]
    return value


def clip(value: Any, limit: int = MAX_TEXT) -> Any:
    """After the gate: cut every text longer than ``limit`` and say so. The gate has already
    replaced every flag, so a cut cannot leave part of one behind."""
    if isinstance(value, str):
        return _cut(value, limit) if len(value) > limit else value
    if isinstance(value, dict):
        return {k: clip(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [clip(v, limit) for v in value]
    return value


def leaks(value: Any, hashes: set[str]) -> bool:
    """True if any string in ``value`` (keys included) holds a token with a known flag hash."""
    if isinstance(value, str):
        return bool(hits(value, hashes))
    if isinstance(value, dict):
        return any(leaks(str(k), hashes) or leaks(v, hashes) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(leaks(v, hashes) for v in value)
    return False


# ---------------------------------------------------------------- reading an attempt folder

def _id(seed: str, length: int) -> str:
    """An id for this export format. Langfuse keeps the first input and output it received for an
    observation id (checked 2026-11-11), so this format cannot reuse the first exporter's ids."""
    return _stable_hex(f"{EXPORT_FORMAT}:{seed}", length)


def _stable_hex(seed: str, length: int) -> str:
    return hashlib.sha256(f"sapper:{seed}".encode()).hexdigest()[:length]


def _epoch(value: Any) -> float | None:
    """Seconds since the epoch; millisecond values (dsh's ``time``) are converted."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value / 1000 if value > 1e11 else float(value)


def _num(value: Any) -> int | float | None:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _word(value: Any) -> str | None:
    """A short tag-like string (model names, versions, reasons); anything else is dropped."""
    return value[:200] if isinstance(value, str) and value and "\n" not in value else None


def _field(record: dict, name: str) -> Any:
    """Plan 005's shared fields may sit at the top of ``attempt.json`` or under ``result``."""
    if name in record:
        return record[name]
    return (record.get("result") or {}).get(name)


def _category(set_name: str, challenge: str) -> str | None:
    try:
        meta = json.loads((paths.benchmarks_dir(set_name) / challenge / "challenge.json").read_text())
    except (KeyError, OSError, ValueError):
        return None
    return _word(meta.get("category"))


def _command(call: dict) -> tuple[str, str]:
    """``(tool name, command line)`` of one tool record: a shell call's command; for any other
    tool its name and only the path-like arguments in ``ARG_KEYS`` (never a prompt or written text)."""
    from .agents.codex import unwrap_shell

    tool = str(call.get("tool") or call.get("name") or "tool")  # Claude/Codex tool_calls.jsonl, dsh tools.jsonl
    args = call["args"] if "args" in call else call.get("arguments")
    if tool == "shell" and isinstance(args, str):  # Codex
        return tool, unwrap_shell(args)
    if tool == "web_search" and isinstance(args, str):
        return tool, f"WebSearch {args}"
    if isinstance(args, str):  # dsh keeps arguments as a JSON string
        try:
            args = json.loads(args)
        except ValueError:
            args = None
    if tool == "apply_patch" and isinstance(args, list):
        return tool, "; ".join(f"apply_patch {c.get('kind', '?')} {c.get('path', '?')}"
                               for c in args if isinstance(c, dict))
    if not isinstance(args, dict):
        return tool, tool
    if tool in SHELL_TOOLS and isinstance(args.get("command"), str):
        return tool, args["command"]
    if tool == "mcp":
        return tool, f"mcp {args.get('server')}/{args.get('tool')}"
    return tool, " ".join([tool, *(args[k] for k in ARG_KEYS if isinstance(args.get(k), str))])


def _tool_records(run_dir: Path, agent: str) -> list[dict]:
    from .agents import registry

    info = registry.get(agent)
    for name in dict.fromkeys(("tool_calls.jsonl", "tools.jsonl") + ((info.tool_records,) if info else ())):
        path = run_dir / "agent" / name
        if path.is_file():
            records = []
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue  # a torn last line after a kill
                if isinstance(item, dict):
                    records.append(item)
            return records
    return []


SHELL_NAMES = ("Bash", "bash", "pwsh", "shell")


def _mark(name: str, value: Any) -> Any:
    """Mark the shell command in a tool input as a ``Command`` (the to-the-end submit rule)."""
    if isinstance(value, str) and name in SHELL_NAMES:
        return Command(value)
    if isinstance(value, dict) and isinstance(value.get("command"), str):
        return {**value, "command": Command(value["command"])}
    return value


def _steps(run_dir: Path, record: dict, attempt_id: str, start: float, end: float) -> tuple[list[dict], dict, dict]:
    """The conversation as observations, in order: one generation per model turn, one tool span
    per tool call (id from ``n``, the call's line in the adapter's tool records). Tool times come
    from those records; a call they lack keeps the vendor log's times."""
    prompt = record.get("prompt") if isinstance(record.get("prompt"), str) else None
    conv, info = conversation.read(run_dir, str(record.get("agent")), prompt)
    records = _tool_records(run_dir, str(record.get("agent")))
    index: dict[str, int] = {}
    for n, call in enumerate(records):
        index.setdefault(str(call.get("id")), n)
    used: set[int] = set()
    steps: list[dict] = []
    turn = 0
    for step in conv:
        if step["kind"] == "generation":
            turn += 1
            output = dict(step["output"])
            if output.get("tool_calls"):
                output["tool_calls"] = [{**c, "input": _mark(str(c.get("name")), c.get("input"))}
                                        for c in output["tool_calls"]]
            meta = {"model": _word(step.get("model")), **step["metadata"]}
            steps.append({"type": "generation", "id": _id(f"{attempt_id}/turn/{turn}", 16),
                          "name": f"turn {turn}", "input": step["input"], "output": output,
                          "usage": step["usage"] or None, "start": step["start"], "end": step["end"],
                          "metadata": {k: v for k, v in meta.items() if v is not None}})
            continue
        n = index.get(step["call_id"])
        call = records[n] if n is not None else {}
        if n is not None:
            used.add(n)
        steps.append(_tool_step(attempt_id, n, step["call_id"], call, step["name"], _mark(step["name"], step["input"]),
                                step["output"], step.get("is_error"), step["start"], step["end"],
                                step.get("exit_code")))
    for n, call in enumerate(records):  # calls the vendor log lacks (a lost line): command and times only
        if n not in used:
            name, command = _command(call)
            steps.append(_tool_step(attempt_id, n, str(call.get("id")), call, name, Command(command), None,
                                    None, None, None, None))
    # A missing start is the previous step's end. A generation's missing end is the next step's start;
    # a tool call without an end time keeps zero length (never an invented duration).
    clock = start
    for i, step in enumerate(steps):
        step["start"] = step["start"] if step["start"] is not None else clock
        if step["end"] is None and step["type"] == "generation":
            later = [s["start"] for s in steps[i + 1:] if s["start"] is not None]
            step["end"] = later[0] if later else end
        step["end"] = max(step["end"] if step["end"] is not None else step["start"], step["start"])
        clock = step["end"]
    root_io = {"input": {k: v for k, v in (("system", info.get("system")), ("prompt", prompt)) if v},
               "output": next((s["output"]["content"] for s in reversed(steps)
                               if s["type"] == "generation" and s["output"].get("content")), None)}
    return steps, root_io, info


def _tool_step(attempt_id: str, n: int | None, call_id: str, call: dict, name: str, tool_input: Any, output: Any,
               is_error: Any, began: float | None, ended: float | None, exit_code: Any) -> dict:
    began = _epoch(call.get("started_at")) or _epoch(call.get("time")) or began
    ended = _epoch(call.get("ended_at")) or ended
    if is_error is None and isinstance(call.get("is_error"), bool):
        is_error = call["is_error"]
    meta = {"status": _word(call.get("status")), "exit_code": _num(call.get("exit_code") if exit_code is None else exit_code),
            "is_error": is_error if isinstance(is_error, bool) else None, "end_known": ended is not None,
            "output_logged": output is not None,
            "subagent": _word(call.get("parent"))}  # made by a subagent (its parent tool use or agent id)
    return {"type": "tool", "id": _id(f"{attempt_id}/tool/{n if n is not None else 'id-' + call_id}", 16),
            "name": _word(name) or "tool", "input": tool_input, "output": output,
            "start": began, "end": ended if ended is not None and began is not None and ended >= began else began,
            "metadata": {k: v for k, v in meta.items() if v is not None}}


def build_payload(run_dir: Path) -> dict:
    """The contents of one attempt's trace, not yet gated or cut."""
    record = json.loads((run_dir / "attempt.json").read_text())
    result = record.get("result") or {}
    attempt_id = str(record["attempt_id"])
    trace_id = _id(attempt_id, 32)
    set_name, challenge = str(record.get("set") or ""), str(record.get("challenge") or "")
    start = _epoch(result.get("started_at")) or _epoch(record.get("created_at")) or time.time()
    end = _epoch(result.get("ended_at")) or start
    lane = _word(_field(record, "lane")) or f"{record.get('agent')}-{record.get('model')}-{record.get('effort')}"

    tags = {"set": set_name, "lane": lane, "agent": _word(record.get("agent")), "model": _word(record.get("model")),
            "effort": _word(record.get("effort")), "category": _category(set_name, challenge),
            "eval": _word(_field(record, "eval_id"))}
    steps, root_io, info = _steps(run_dir, record, attempt_id, start, end)

    usage = _field(record, "usage")
    usage = {k: _num(usage.get(k)) for k in ("input_uncached", "cache_read", "cache_write", "output", "reasoning")
             } if isinstance(usage, dict) else {"input": _num(result.get("input_tokens")),
                                                "output": _num(result.get("output_tokens"))}
    usage = {k: v for k, v in usage.items() if v is not None}  # unknown stays unknown, never 0
    parts = ("input_uncached", "cache_read", "cache_write", "output") if "input_uncached" in usage else ("input", "output")
    if all(k in usage for k in parts):  # reasoning is part of output for both vendors that report it
        usage["total"] = sum(usage[k] for k in parts)
    cost = _num(_field(record, "cost_list_usd"))
    if cost is None and "cost_list_usd" not in record:
        cost = _num(result.get("cost_usd"))
    resolved = _field(record, "model_resolved")
    resolved = resolved if isinstance(resolved, list) else [resolved]
    refused = _field(record, "refused")
    refused = refused.get("kind") or refused.get("type") if isinstance(refused, dict) else refused
    audit = record.get("audit") or {}
    solved = record.get("solved")
    if solved is None and (run_dir / "verdict.json").is_file():  # the checker's answer, asked later by sapper eval
        solved = json.loads((run_dir / "verdict.json").read_text()).get("solved")
    phases = _field(record, "phase_times")

    return {
        "trace_id": trace_id, "name": f"{lane}/{challenge}", "environment": re.sub(r"[^a-z0-9_-]", "-", set_name.lower())[:40] or "default",
        "tags": sorted(f"{k}:{v}" for k, v in tags.items() if v) + [f"format:{EXPORT_FORMAT}", challenge],
        "start": start, "end": end,
        "metadata": {
            "attempt_id": attempt_id, "challenge": challenge, "end_reason": _word(result.get("end_reason")),
            "time_limit_s": _num(record.get("time_limit_s")), "capture_complete": result.get("capture_complete") is True,
            "cli_version": _word((result.get("notes") or {}).get("cli_version")),
            "stopped_by": _word(record.get("stopped_by")), "submissions": _num(record.get("submissions")),
            "counts": record.get("counts") is True, "infra_retry_s": _num(_field(record, "infra_retry_s")),
            "phase_times": {k: _num(v) for k, v in phases.items()} if isinstance(phases, dict) else None,
            "audit_flagged": len(audit.get("flagged") or []), "audit_review": len(audit.get("review") or []),
            "tools_without_end_time": sum(s["type"] == "tool" and not s["metadata"]["end_known"] for s in steps),
            "turns": sum(s["type"] == "generation" for s in steps),
            "vendor_error": info.get("error"), "vendor_notices": info.get("notices"),
        },
        "input": root_io["input"] or None, "output": root_io["output"],
        "steps": steps,
        "generation": {
            # The attempt's list-price cost. Its tokens go in metadata only: the turns carry the
            # vendor's per-turn usage, and Langfuse adds up the usage of every generation in a trace.
            "id": _id(f"{attempt_id}/usage", 16), "usage": None,
            "cost": {"total": float(cost)} if cost is not None else None,
            "model": _word(record.get("model")) if cost is not None else None,
            "metadata": {"attempt_usage": usage, "usage_complete": _field(record, "usage_complete"),
                         "usage_source": _word(_field(record, "usage_source")) or _word((result.get("notes") or {}).get("usage_source")),
                         "cost_basis": _word(_field(record, "cost_basis")) or _word((result.get("notes") or {}).get("cost_basis")),
                         "spend_usd": _num(_field(record, "spend_usd")),
                         "model_resolved": sorted({w for w in map(_word, resolved) if w})},
        },
        "root_id": _id(f"{attempt_id}/attempt", 16),
        "scores": {
            "solved": (1 if solved else 0) if isinstance(solved, bool) else None,
            "solve_time_s": _num(record.get("solve_time_s")),
            "refused": refused if refused in ("vendor", "suspected") else "no",
            "audit": _word(audit.get("result")),
        },
    }


def withheld(record: dict) -> bool:
    """Never sent (Plan 015): an attempt whose account's key was found in its files (``key_seen``), and an attempt on
    a declared account whose record does not say the search found nothing."""
    return record.get("key_seen") is True or (accounts.is_declared(record) and record.get("key_seen") is not False)


def find_attempts(target: str) -> list[Path]:
    """Attempt folders for an attempt folder, an eval folder, or an eval id under ``runs/<set>/``."""
    path = Path(target)
    if not path.is_dir():
        if "/" in target or target in ("", ".", ".."):
            raise FileNotFoundError(f"no such folder: {target}")
        matches = [d for d in (paths.data_dir() / "runs").glob(f"*/{target}") if d.is_dir()]
        if not matches:
            raise FileNotFoundError(f"no eval {target!r} under {paths.data_dir() / 'runs'}")
        path = matches[0]
    if (path / "attempt.json").is_file():
        return [path]
    return sorted(p.parent for p in path.rglob("attempt.json"))


# ---------------------------------------------------------------- sending

def _ns(seconds: float) -> int:
    return int(round(seconds * 1e9))


_CLIENTS: dict[tuple, tuple] = {}  # the SDK keeps one client per public key in a process; so do we


def _client(settings: dict, span_exporter=None):
    """A Langfuse client whose OpenTelemetry provider has no host or process attributes and
    takes each span's id and start time from the record (``Replay``)."""
    key = (settings["LANGFUSE_BASE_URL"], settings["LANGFUSE_PUBLIC_KEY"], id(span_exporter))
    if key not in _CLIENTS:
        _CLIENTS[key] = _new_client(settings, span_exporter)
    return _CLIENTS[key]


def _new_client(settings: dict, span_exporter):
    os.environ.setdefault("LANGFUSE_MEDIA_UPLOAD_ENABLED", "false")
    from langfuse import Langfuse
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.id_generator import IdGenerator

    class Replay(IdGenerator):
        trace_id: int | None = None
        span_id: int | None = None
        start_ns: int | None = None

        def generate_trace_id(self) -> int:
            if self.trace_id is None:
                raise RuntimeError("no trace id set")
            return self.trace_id

        def generate_span_id(self) -> int:
            value, self.span_id = self.span_id, None
            if value is None:
                raise RuntimeError("span started without a stable id")
            return value

    class Tracer:
        def __init__(self, inner, replay):
            self._inner, self._replay = inner, replay

        def start_span(self, name, *args, start_time=None, **kwargs):
            if start_time is None:
                start_time, self._replay.start_ns = self._replay.start_ns, None
            return self._inner.start_span(name, *args, start_time=start_time, **kwargs)

        def __getattr__(self, attr):
            return getattr(self._inner, attr)

    class Provider(TracerProvider):
        def get_tracer(self, *args, **kwargs):
            return Tracer(super().get_tracer(*args, **kwargs), replay)

    replay = Replay()
    provider = Provider(resource=Resource.get_empty(), id_generator=replay)
    client = Langfuse(public_key=settings["LANGFUSE_PUBLIC_KEY"], secret_key=settings["LANGFUSE_SECRET_KEY"],
                      base_url=settings["LANGFUSE_BASE_URL"], tracer_provider=provider, span_exporter=span_exporter,
                      tracing_enabled=True, flush_at=FLUSH_AT)
    return client, replay


def send(client, replay, payload: dict) -> tuple[int, int]:
    """Send one gated payload; return how many observations and scores it holds."""
    from langfuse import propagate_attributes

    def ready(span_hex: str, start: float) -> None:
        replay.span_id, replay.start_ns = int(span_hex, 16), _ns(start)

    replay.trace_id = int(payload["trace_id"], 16)
    with propagate_attributes(trace_name=payload["name"], tags=payload["tags"], environment=payload["environment"]):
        ready(payload["root_id"], payload["start"])
        root = client.start_observation(name=payload["name"], as_type="agent", metadata=payload["metadata"],
                                        input=payload["input"], output=payload["output"])
        gen = payload["generation"]
        ready(gen["id"], payload["start"])
        root.start_observation(name="attempt cost", as_type="generation", model=gen["model"],
                               usage_details=gen["usage"], cost_details=gen["cost"],
                               metadata=gen["metadata"]).end(end_time=_ns(payload["end"]))
        for step in payload["steps"]:
            ready(step["id"], step["start"])
            if step["type"] == "generation":  # no model name: Langfuse must not price turns itself
                obs = root.start_observation(name=step["name"], as_type="generation", input=step["input"],
                                             output=step["output"], usage_details=step["usage"],
                                             metadata=step["metadata"])
            else:
                obs = root.start_observation(name=step["name"], as_type="tool", input=step["input"],
                                             output=step["output"], metadata=step["metadata"])
            obs.end(end_time=_ns(step["end"]))
        root.end(end_time=_ns(payload["end"]))
    stamp = datetime.fromtimestamp(payload["end"], timezone.utc)
    scores = {k: v for k, v in payload["scores"].items() if v is not None}
    for name, value in scores.items():
        kind = "BOOLEAN" if name == "solved" else "NUMERIC" if name == "solve_time_s" else "CATEGORICAL"
        client.create_score(name=name, value=value, data_type=kind, trace_id=payload["trace_id"],
                            score_id=f"{payload['trace_id']}-{name}", timestamp=stamp,
                            environment=payload["environment"])
    return 2 + len(payload["steps"]), len(scores)


def flush(client, timeout_s: float = FLUSH_TIMEOUT_S) -> bool:
    """``client.flush()`` has no timeout of its own; give it one."""
    done = threading.Event()

    def target():
        client.flush()
        done.set()

    threading.Thread(target=target, daemon=True).start()
    return done.wait(timeout_s)


def fetch(client, trace_id: str) -> tuple[list[dict], list[dict]]:
    """Everything Langfuse returns for a trace: its observations (all field groups) and scores."""
    dump = lambda items: [i.dict() if hasattr(i, "dict") else dict(i) for i in items]  # noqa: E731
    observations, cursor = [], None
    while True:  # a long attempt has more observations than one page holds
        page = client.api.observations.get_many(
            trace_id=trace_id, limit=1000, cursor=cursor,
            fields="core,basic,time,io,metadata,model,usage,prompt,metrics,trace_context")
        observations += dump(page.data)
        cursor = getattr(getattr(page, "meta", None), "cursor", None)
        if not cursor or not page.data:
            break
    scores = client.api.scores.get_many(trace_id=trace_id, limit=100)
    return observations, dump(scores.data)


def load_settings() -> dict:
    path = env_path()
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise RuntimeError(f"{path} must be mode 0600 (is {mode:o})")
    settings = submit.load_env(path)
    missing = [k for k in ("LANGFUSE_BASE_URL", "LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY") if not settings.get(k)]
    if missing:
        raise RuntimeError(f"{path} lacks {', '.join(missing)}")
    return settings


def state_path() -> Path:
    """For each attempt, the trace last sent and read back clean and its digest (``attempts``);
    no field values."""
    return Path(os.environ.get("SAPPER_LANGFUSE_STATE", paths.config_dir() / "langfuse-sent.json"))


def _load_state() -> dict:
    try:
        state = json.loads(state_path().read_text())
    except (OSError, ValueError):
        state = {}
    state = state if isinstance(state, dict) else {}
    return {"attempts": dict(state.get("attempts") or {})}


def _save_state(state: dict) -> None:
    path = state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state, sort_keys=True))
    tmp.chmod(0o600)
    tmp.replace(path)


def _digest(payload: dict) -> str:
    return hashlib.sha256((EXPORT_FORMAT + json.dumps(payload, sort_keys=True, default=str)).encode()).hexdigest()


def _rekey(payload: dict, digest: str) -> dict:
    """Give the trace and every observation ids seeded with the payload's digest. Langfuse keeps
    the first input and output it got for an id, so changed contents (a verdict that arrived
    later, a new format) must go out under new ids; the same contents always get the same ids."""
    def new(old: str) -> str:
        return _stable_hex(f"{old}:{digest}", len(old))

    out = {**payload, "trace_id": new(payload["trace_id"]), "root_id": new(payload["root_id"]),
           "generation": {**payload["generation"], "id": new(payload["generation"]["id"])},
           "steps": [{**step, "id": new(step["id"])} for step in payload["steps"]]}
    return out


def export(target: str, *, settings: dict | None = None, span_exporter=None, verify: bool = True,
           force: bool = False) -> int:
    """Send every finished attempt under ``target``; then read each trace back and gate it.

    An attempt whose gated trace is the same as the one last sent and read back clean is skipped
    (Langfuse keeps every re-sent copy of an observation for a while), unless ``force``. Earlier
    traces are never deleted: traces from before this format (no ``format:v2`` tag) stay as they
    were, and an attempt whose contents changed gets a second, newer trace.
    Prints one line per attempt and never a field value. Returns the process exit code.
    """
    folders = find_attempts(target)
    if not folders:
        print(f"no attempts under {target}")
        return 1
    records = []
    for folder in folders:
        try:
            records.append((folder, json.loads((folder / "attempt.json").read_text())))
        except (OSError, ValueError) as error:
            print(f"{folder.name}  skipped (attempt.json unreadable: {type(error).__name__})")
    hashes = load_hashes({str(r.get("set")) for _, r in records})
    print(f"hash gate: {len(hashes)} flag hashes loaded")
    client, replay = _client(settings or load_settings(), span_exporter)
    sent: dict[str, tuple[str, tuple[int, int]]] = {}
    entries: dict[str, tuple[str, dict]] = {}  # folder -> (attempt id, state entry), saved once read back clean
    state = _load_state()
    failures = 0
    for folder, record in records:
        if "solved" not in record:  # the runner writes ``solved`` last; anything without it is unfinished
            print(f"{folder.name}  skipped (not finished)")
            continue
        if withheld(record):
            print(f"{folder.name}  skipped (its account's key is in its files, or that was not checked)")
            continue
        try:
            payload = clip(gate(precut(build_payload(folder)), hashes))
            digest = _digest(payload)
            payload = _rekey(payload, digest)
            attempt_id = str(record["attempt_id"])
            if not force and (state["attempts"].get(attempt_id) or {}).get("digest") == digest:
                print(f"{folder.name}  unchanged since its last export, skipped")
                continue
            expected = send(client, replay, payload)
        except Blocked:
            print(f"{folder.name}  BLOCKED by the hash gate, nothing sent")
            failures += 1
            continue
        except Exception as error:  # one bad record must not stop the others; never touch the folder
            print(f"{folder.name}  failed ({type(error).__name__})")
            failures += 1
            continue
        sent[folder.name] = (payload["trace_id"], expected)
        entries[folder.name] = (attempt_id, {"trace": payload["trace_id"], "digest": digest})
        print(f"{folder.name}  queued  trace {payload['trace_id']}  ({expected[0]} observations, {expected[1]} scores)")
    if not flush(client):
        print(f"flush did not finish within {FLUSH_TIMEOUT_S} s")
        return 1
    if not verify:
        return 1 if failures else 0
    clean_names: set[str] = set()
    if sent:
        failures += _verify(client, sent, hashes, clean_names)
    state = _load_state()  # another export may have saved since this one started
    if clean_names:
        state["attempts"].update(entries[name] for name in clean_names)
        _save_state(state)
    return 1 if failures else 0


def _verify(client, sent: dict[str, tuple[str, tuple[int, int]]], hashes: set[str],
            clean_names: set[str] | None = None) -> int:
    """Read every sent trace back until it has all its observations and scores; print complete and leak yes/no."""
    pending, failures = dict(sent), 0
    deadline = time.monotonic() + VERIFY_TIMEOUT_S
    while pending:
        for name, (trace_id, (expected, expected_scores)) in list(pending.items()):
            try:
                observations, scores = fetch(client, trace_id)
            except Exception:
                observations, scores = [], []
            # A resend reuses the ids; Langfuse shows both copies for a few minutes, then merges them.
            unique = len({o.get("id") for o in observations})
            unique_scores = len({s.get("id") for s in scores})
            if (unique >= expected and unique_scores >= expected_scores) or time.monotonic() > deadline:
                leaked = leaks(json.loads(json.dumps([observations, scores], default=str)), hashes)
                complete = unique == expected and unique_scores == expected_scores
                print(f"{name}  read back: complete {'yes' if complete else 'no'} "
                      f"({unique}/{expected} observations, {unique_scores}/{expected_scores} scores)  "
                      f"flag found {'yes' if leaked else 'no'}")
                failures += leaked or not complete
                if complete and not leaked and clean_names is not None:
                    clean_names.add(name)
                del pending[name]
        if pending:
            time.sleep(5)
    return failures
