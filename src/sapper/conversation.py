"""Read an attempt's conversation from the raw vendor logs in its ``agent/`` folder, in order.

Used only by the Langfuse export (``sapper.langfuse``); nothing here is redacted or
truncated, and nothing is written. The result is a list of steps, each one of:

- ``{"kind": "generation", "input": [messages], "output": {...}, "usage": {...} | None,
  "model": str | None, "start": float | None, "end": float | None, "metadata": {...}}``:
  one model turn. ``input`` holds the messages the model received since its previous
  turn (the task prompt, then tool results); ``output`` its text, visible reasoning and
  tool-call requests.
- ``{"kind": "tool", "call_id", "name", "input", "output", "is_error", "start", "end"}``:
  one tool call and what it returned.

Logs read: Claude ``claude.jsonl`` (``claude -p --output-format stream-json``), Codex
``codex.jsonl`` (``codex exec --json``), DeepSeek ``transcript.jsonl`` (dsh session
events), Pi ``pi.jsonl`` (``pi --mode json``), KISS Sorcar ``kiss.jsonl`` (Sapper's driver). A line that does
not parse (a torn last line after a kill) is skipped.

Times are taken from the records only: Claude's per-event timestamps, dsh's event times,
and the adapters' tool records (``tool_calls.jsonl``/``tools.jsonl``, filled in later by
the caller). Codex's log has no times, and its log does not mark where one model
response ends, so a Codex turn is taken to end at each tool result.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .agents.claude import _claude_usage
from .agents.codex import NOT_TOOLS, _codex_usage


def _lines(path: Path) -> list[dict]:
    out = []
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def _iso(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _gen(inputs: list, start: float | None) -> dict:
    return {"kind": "generation", "input": inputs, "text": [], "reasoning": [], "tool_calls": [],
            "usage": None, "model": None, "start": start, "end": None, "metadata": {}}


def _finish(steps: list[dict]) -> list[dict]:
    """Turn each generation's collected parts into its ``output``."""
    for step in steps:
        if step["kind"] != "generation":
            continue
        output: dict[str, Any] = {"role": "assistant"}
        if step["reasoning"]:
            output["reasoning"] = "\n\n".join(step["reasoning"])
        output["content"] = "\n\n".join(step["text"])
        if step["tool_calls"]:
            output["tool_calls"] = step["tool_calls"]
        for key in ("error", "plan"):
            if key in step:
                output[key] = step.pop(key)
        step["output"] = output
        for key in ("text", "reasoning", "tool_calls"):
            del step[key]
    return steps


def _parse_json(raw: Any) -> Any:
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return raw
    return raw


def _block_text(content: Any) -> str:
    """A tool result's content: a string, or a list of text and image blocks."""
    if isinstance(content, str):
        return content
    parts = []
    for block in content if isinstance(content, list) else []:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text":
            parts.append(str(block.get("text") or ""))
        elif block.get("type") == "image":
            parts.append(f"[image: {(block.get('source') or {}).get('media_type', 'unknown type')}, not exported]")
        else:
            parts.append(f"[{block.get('type')} block, not exported]")
    return "\n".join(parts)


# ---------------------------------------------------------------- Claude Code

def claude(transcript: Path, prompt: str | None) -> tuple[list[dict], dict]:
    steps: list[dict] = []
    info: dict[str, Any] = {}
    pending: list[dict] = [{"role": "user", "content": prompt}] if prompt else []
    gen: dict | None = None
    by_message: dict[str, dict] = {}   # message id -> its generation
    usage: dict[str, dict] = {}        # message id -> merged usage (message_start, then message_delta)
    tools: dict[str, dict] = {}
    current: str | None = None
    last_time: float | None = None
    for ev in _lines(transcript):
        if ev.get("parent_tool_use_id"):
            continue  # a subagent's events: its tool calls are exported from the adapter's tool records
        typ = ev.get("type")
        at = _iso(ev.get("timestamp"))
        if typ == "system" and ev.get("subtype") == "init":
            info["model"] = ev.get("model")
        elif typ == "stream_event":
            inner = ev.get("event") or {}
            if inner.get("type") == "message_start":
                msg = inner.get("message") or {}
                current = msg.get("id")
                if current and isinstance(msg.get("usage"), dict):
                    usage[current] = dict(msg["usage"])
            elif inner.get("type") == "message_delta" and current and isinstance(inner.get("usage"), dict):
                usage[current] = {**usage.get(current, {}), **inner["usage"]}
        elif typ == "assistant":
            msg = ev.get("message") or {}
            mid = str(msg.get("id") or f"line-{len(steps)}")
            if mid not in by_message:
                gen = _gen(pending, last_time)
                pending = []
                gen["model"] = msg.get("model")
                gen["metadata"]["message_id"] = mid
                by_message[mid] = gen
                steps.append(gen)
                if mid not in usage and isinstance(msg.get("usage"), dict):
                    usage[mid] = dict(msg["usage"])
            gen = by_message[mid]
            gen["end"] = at or gen["end"]
            if isinstance(ev.get("thinking_duration_ms"), (int, float)):
                gen["metadata"]["thinking_ms"] = gen["metadata"].get("thinking_ms", 0) + ev["thinking_duration_ms"]
            for block in msg.get("content") or []:
                if not isinstance(block, dict):
                    continue
                kind = block.get("type")
                if kind == "text" and block.get("text"):
                    gen["text"].append(str(block["text"]))
                elif kind == "thinking":
                    if block.get("thinking"):
                        gen["reasoning"].append(str(block["thinking"]))
                    else:  # the CLI shows no thinking text (display "omitted"); only its signature is logged
                        gen["metadata"]["thinking_hidden"] = gen["metadata"].get("thinking_hidden", 0) + 1
                elif kind == "redacted_thinking":
                    gen["metadata"]["thinking_hidden"] = gen["metadata"].get("thinking_hidden", 0) + 1
                elif kind in ("tool_use", "server_tool_use", "mcp_tool_use"):
                    call_id = str(block.get("id"))
                    gen["tool_calls"].append({"id": call_id, "name": block.get("name"), "input": block.get("input")})
                    if call_id not in tools:
                        tools[call_id] = {"kind": "tool", "call_id": call_id, "name": str(block.get("name") or "tool"),
                                          "input": block.get("input"), "output": None, "is_error": None,
                                          "start": at, "end": None}
                        steps.append(tools[call_id])
            last_time = at or last_time
        elif typ == "user":
            content = (ev.get("message") or {}).get("content")
            if isinstance(content, str):
                pending.append({"role": "user", "content": content})
            for block in content if isinstance(content, list) else []:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_result":
                    call_id = str(block.get("tool_use_id"))
                    text = _block_text(block.get("content"))
                    is_error = block.get("is_error") if isinstance(block.get("is_error"), bool) else None
                    pending.append({"role": "tool", "tool_call_id": call_id, "content": text})
                    if call_id in tools:
                        tools[call_id].update(output=text, is_error=is_error, end=at)
                elif block.get("type") == "text":
                    pending.append({"role": "user", "content": str(block.get("text") or "")})
            last_time = at or last_time
        elif typ == "result":
            info["result_subtype"] = ev.get("subtype")
            if ev.get("is_error") or ev.get("subtype") != "success":
                info["error"] = str(ev.get("result") or ev.get("subtype"))
    for mid, gen in by_message.items():
        if usage.get(mid):
            gen["usage"] = {k: v for k, v in _claude_usage(usage[mid]).items() if v is not None}
    if pending and steps:
        info["unanswered"] = pending  # tool results the model never got to read (the attempt stopped)
    return _finish(steps), info


# ---------------------------------------------------------------- Codex

def _codex_output(item: dict) -> Any:
    kind = item.get("type")
    if kind == "command_execution":
        return str(item.get("aggregated_output") or "")
    if kind == "file_change":
        return "\n".join(f"{c.get('kind', '?')} {c.get('path', '?')}" for c in item.get("changes") or []
                         if isinstance(c, dict))
    # Structured results stay structured: the gate must see each string, not JSON text with escapes.
    if kind == "mcp_tool_call":
        return {k: item.get(k) for k in ("result", "error") if item.get(k) is not None}
    return {k: v for k, v in item.items() if k not in ("id", "type", "status")}


def _codex_input(item: dict) -> Any:
    kind = item.get("type")
    if kind == "command_execution":
        return item.get("command")
    if kind == "file_change":
        return item.get("changes")
    if kind == "mcp_tool_call":
        return {k: item.get(k) for k in ("server", "tool", "arguments")}
    if kind == "web_search":
        return item.get("query")
    return {k: v for k, v in item.items() if k not in ("id", "type", "status", "aggregated_output")}


CODEX_TOOL_NAMES = {"command_execution": "shell", "file_change": "apply_patch", "mcp_tool_call": "mcp"}


def codex(transcript: Path, prompt: str | None) -> tuple[list[dict], dict]:
    steps: list[dict] = []
    info: dict[str, Any] = {}
    pending: list[dict] = [{"role": "user", "content": prompt}] if prompt else []
    gen: dict | None = None
    tools: dict[str, dict] = {}

    def turn() -> dict:
        nonlocal gen, pending
        if gen is None or pending:  # a tool result (or the prompt) arrived since the last model output
            gen = _gen(pending, None)
            pending = []
            steps.append(gen)
        return gen

    for ev in _lines(transcript):
        typ = ev.get("type")
        if typ in ("item.started", "item.updated", "item.completed"):
            item = ev.get("item") or {}
            kind, iid = item.get("type"), str(item.get("id"))
            done = typ == "item.completed"
            if kind == "agent_message" and done and item.get("text"):
                turn()["text"].append(str(item["text"]))
            elif kind == "reasoning" and done:
                text = item.get("text") or item.get("summary")
                if isinstance(text, list):  # a summary as a list of parts
                    text = "\n".join(p if isinstance(p, str) else str((p or {}).get("text") or "") for p in text)
                if isinstance(text, str) and text:
                    turn()["reasoning"].append(text)
            elif kind == "todo_list" and done:
                turn()["plan"] = item.get("items")
            elif kind == "error":
                info.setdefault("notices", []).append(str(item.get("message") or ""))
            elif kind not in NOT_TOOLS and kind is not None:
                if iid not in tools:
                    name = CODEX_TOOL_NAMES.get(kind, str(kind))
                    turn()["tool_calls"].append({"id": iid, "name": name, "input": _codex_input(item)})
                    tools[iid] = {"kind": "tool", "call_id": iid, "name": name, "input": _codex_input(item),
                                  "output": None, "is_error": None, "start": None, "end": None}
                    steps.append(tools[iid])
                if done:
                    text = _codex_output(item)
                    status = item.get("status")
                    tools[iid].update(output=text, is_error=status == "failed" if isinstance(status, str) else None,
                                      exit_code=item.get("exit_code"))
                    pending.append({"role": "tool", "tool_call_id": iid, "content": text})
        elif typ == "turn.completed" and gen is not None and isinstance(ev.get("usage"), dict):
            gen["usage"] = {k: v for k, v in _codex_usage(ev["usage"]).items() if v is not None}
            gen["metadata"]["usage_scope"] = "whole codex turn (Codex reports usage once, at the end)"
        elif typ == "turn.failed":
            info["error"] = str((ev.get("error") or {}).get("message") or "turn failed")
        elif typ == "error":
            info.setdefault("notices", []).append(str(ev.get("message") or ""))
    if pending and steps:
        info["unanswered"] = pending
    return _finish(steps), info


# ---------------------------------------------------------------- DeepSeek (dsh)

def _ms(value: Any) -> float | None:
    return value / 1000 if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _texts(content: Any, kind: str = "text") -> list[str]:
    return [str(c.get("text") or "") for c in content or [] if isinstance(c, dict) and c.get("type") == kind]


def deepseek(transcript: Path, prompt: str | None) -> tuple[list[dict], dict]:
    events: dict[tuple, dict] = {}
    for line in _lines(transcript):
        payload = line.get("payload") or {}
        event = payload.get("event")
        if line.get("method") == "session.event" and isinstance(event, dict) and "seq" in event:
            events[(str(payload.get("sessionId")), event["seq"])] = event  # notifications may repeat
    steps: list[dict] = []
    info: dict[str, Any] = {}
    pending: list[dict] = []
    tools: dict[str, dict] = {}
    step_start: float | None = None
    for _, event in sorted(events.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        kind, at = event.get("type"), _ms(event.get("time"))
        message = data.get("message") if isinstance(data.get("message"), dict) else {}
        if kind == "system/message":
            text = "\n".join(_texts(message.get("content")))
            info["system"] = text
            pending.append({"role": "system", "content": text})
        elif kind == "user/message":
            source = (data.get("source") or {}).get("kind")
            entry = {"role": "user", "content": "\n".join(_texts(data.get("content")))}
            if source and source != "user":
                entry["source"] = source  # e.g. runtime-context: dsh's note on the working folder and date
            pending.append(entry)
        elif kind == "step/start":
            step_start = at
        elif kind == "assistant/message":
            gen = _gen(pending, step_start)
            pending = []
            gen["end"] = at
            gen["model"] = (message.get("source") or {}).get("model")
            for block in message.get("content") or []:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "reasoning" and block.get("text"):
                    gen["reasoning"].append(str(block["text"]))
                elif block.get("type") == "text" and block.get("text"):
                    gen["text"].append(str(block["text"]))
                elif block.get("type") == "tool-call":
                    gen["tool_calls"].append({"id": str(block.get("id")), "name": block.get("name"),
                                              "input": _parse_json(block.get("arguments"))})
            usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
            mapped = {"input_uncached": usage.get("inputTokens"), "cache_read": usage.get("cacheReadTokens"),
                      "cache_write": usage.get("cacheWriteTokens"), "output": usage.get("outputTokens")}
            mapped = {k: v for k, v in mapped.items() if isinstance(v, int) and v >= 0}
            gen["usage"] = mapped or None
            steps.append(gen)
        elif kind == "tool/call":
            call_id = str(data.get("callId") or f"seq-{event.get('seq')}")
            if call_id not in tools:
                tools[call_id] = {"kind": "tool", "call_id": call_id, "name": str(data.get("name") or "tool"),
                                  "input": _parse_json(data.get("arguments")), "output": None, "is_error": None,
                                  "start": at, "end": None}
                steps.append(tools[call_id])
        elif kind == "tool/result":
            call_id = str(message.get("toolCallId") or (message.get("source") or {}).get("callId"))
            text = "\n".join(_texts(message.get("content")))
            pending.append({"role": "tool", "tool_call_id": call_id, "content": text})
            if call_id in tools:
                is_error = message.get("isError")
                tools[call_id].update(output=text, is_error=is_error if isinstance(is_error, bool) else None, end=at)
        elif kind == "turn/end":
            info["turn_end"] = data.get("reason")
    if pending and steps:
        info["unanswered"] = pending
    return _finish(steps), info


def read(run_dir: Path, agent: str, prompt: str | None) -> tuple[list[dict], dict]:
    """``(steps, info)`` for one attempt, from the harness's reader (``INFO.conversation``, e.g. ``claude`` above);
    ``([], {})`` for an agent without one (e.g. ``fake``)."""
    from .agents import registry

    info = registry.get(agent)
    if not (info and info.conversation and info.transcript):
        return [], {}
    return registry.resolve(info.conversation)(run_dir / "agent" / info.transcript, prompt)


def pi(transcript: Path, prompt: str | None) -> tuple[list[dict], dict]:
    """Pi's ``--mode json`` events (``pi.jsonl``): a generation per assistant message, a tool step per call."""
    steps: list[dict] = []
    info: dict[str, Any] = {}
    pending: list[dict] = []
    tools: dict[str, dict] = {}
    start: float | None = None
    for line in _lines(transcript):
        kind = line.get("type")
        message = line.get("message") if isinstance(line.get("message"), dict) else {}
        if kind == "message_end" and message.get("role") == "system":
            text = "\n".join(_texts(message.get("content"))) or str(message.get("content") or "")
            info["system"] = text
        elif kind == "message_end" and message.get("role") == "user":
            pending.append({"role": "user", "content": "\n".join(_texts(message.get("content")))})
            start = _ms(message.get("timestamp"))
        elif kind == "message_end" and message.get("role") == "assistant":
            began = _ms(message.get("timestamp"))  # Pi stamps an assistant message when it starts
            gen = _gen(pending, began if began is not None else start)
            pending = []
            took = message.get("durationMs")
            gen["end"] = began + took / 1000 if began is not None and isinstance(took, (int, float)) else None
            gen["model"] = message.get("responseModel") or message.get("model")  # the provider's answer, if it differs
            for block in message.get("content") or []:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "thinking" and block.get("thinking"):
                    gen["reasoning"].append(str(block["thinking"]))
                elif block.get("type") == "text" and block.get("text"):
                    gen["text"].append(str(block["text"]))
                elif block.get("type") == "toolCall":
                    gen["tool_calls"].append({"id": str(block.get("id")), "name": block.get("name"),
                                              "input": block.get("arguments")})
            usage = message.get("usage") if isinstance(message.get("usage"), dict) else {}
            from .agents.pi import placeholder_usage

            if placeholder_usage(message):
                usage = {}  # Pi's zero-filled counters when the provider reported no usage: unknown
            mapped = {"input_uncached": usage.get("input"), "cache_read": usage.get("cacheRead"),
                      "cache_write": usage.get("cacheWrite"), "output": usage.get("output")}
            mapped = {k: v for k, v in mapped.items() if isinstance(v, int) and v >= 0}
            gen["usage"] = mapped or None
            if message.get("stopReason") == "error":
                gen["error"] = message.get("errorMessage")
            steps.append(gen)
        elif kind == "tool_execution_start":
            call_id = str(line.get("toolCallId"))
            if call_id not in tools:
                tools[call_id] = {"kind": "tool", "call_id": call_id, "name": str(line.get("toolName") or "tool"),
                                  "input": line.get("args"), "output": None, "is_error": None, "start": None,
                                  "end": None}
                steps.append(tools[call_id])
        elif kind == "message_end" and message.get("role") == "toolResult":
            call_id = str(message.get("toolCallId"))
            text = "\n".join(_texts(message.get("content")))
            pending.append({"role": "tool", "tool_call_id": call_id, "content": text})
            start = _ms(message.get("timestamp"))
            if call_id in tools:
                is_error = message.get("isError")
                tools[call_id].update(output=text, is_error=is_error if isinstance(is_error, bool) else None,
                                      end=start)
        elif kind == "agent_settled":
            info["aborted"] = line.get("aborted")
    if pending and steps:
        info["unanswered"] = pending
    return _finish(steps), info


def kiss(transcript: Path, prompt: str | None) -> tuple[list[dict], dict]:
    """KISS Sorcar's driver events (``kiss.jsonl``): a generation per ``llm_call`` (its reply text and calls from the
    ``reply`` event after it), a tool step per ``sapper_tool_call`` with its ``tool_result``."""
    steps: list[dict] = []
    info: dict[str, Any] = {}
    pending: list[dict] = []
    open_tools: list[dict] = []
    asked: list[dict] = []  # the reply's tool calls not yet run: each takes the id of the run that follows it
    last: dict | None = None
    for line in _lines(transcript):
        kind, event = line.get("type"), line.get("event")
        at = line.get("t") if isinstance(line.get("t"), (int, float)) else None
        if kind == "kiss" and event == "system_prompt":
            info["system"] = str(line.get("content") or "")
        elif kind == "kiss" and event == "prompt":
            pending.append({"role": "user", "content": str(line.get("content") or "")})
        elif kind == "kiss" and event == "llm_call":
            took = line.get("duration_ms")
            last = _gen(pending, at - took / 1000 if at is not None and isinstance(took, (int, float)) else None)
            pending = []
            last["end"], last["model"] = at, line.get("model")
            usage = {"input_uncached": line.get("input_tokens"), "cache_read": line.get("cache_read"),
                     "cache_write": line.get("cache_write"), "output": line.get("output_tokens")}
            usage = {k: v for k, v in usage.items() if isinstance(v, int) and v >= 0}
            gen_usage = usage if any(usage.values()) else None  # all zero: KISS's filler for no usage
            last["usage"] = gen_usage
            steps.append(last)
        elif kind == "reply" and last is not None:
            for entry in asked:  # an earlier reply's call that never ran: it keeps its own id, nothing takes it
                entry["id"] = f"unrun-{len(steps)}-{asked.index(entry)}"
            asked = []
            if line.get("text"):
                last["text"].append(str(line["text"]))
            for call in line.get("tool_calls") or []:
                if isinstance(call, dict):
                    entry = {"id": None, "name": call.get("name"), "input": call.get("arguments")}
                    last["tool_calls"].append(entry)
                    asked.append(entry)
        elif kind == "sapper_tool_call":
            step = {"kind": "tool", "call_id": str(line.get("id")), "name": str(line.get("tool") or "tool"),
                    "input": line.get("args"), "output": None, "is_error": None, "start": at, "end": None}
            for i, entry in enumerate(asked):
                if entry["name"] == step["name"]:
                    asked.pop(i)["id"] = step["call_id"]  # one id for the call, its run and its result
                    break
            steps.append(step)
            open_tools.append(step)
        elif kind == "kiss" and event == "tool_result":
            for i, step in enumerate(open_tools):
                if step["name"] == line.get("tool_name"):
                    step = open_tools.pop(i)
                    error = line.get("is_error")
                    step.update(output=str(line.get("content") or ""), end=at,
                                is_error=error if isinstance(error, bool) else None)
                    pending.append({"role": "tool", "tool_call_id": step["call_id"], "content": step["output"]})
                    break
        elif kind == "driver_end":
            info["end"] = line.get("reason")
    for n, entry in enumerate(asked):  # asked for and never run
        entry["id"] = f"unrun-{n}"
    if pending and steps:
        info["unanswered"] = pending
    return _finish(steps), info
