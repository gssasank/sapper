"""The Langfuse export: conversation reading, redaction, hash gate, truncation, stable ids,
historical times. No network."""

import hashlib
import json

import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from sapper import langfuse as lf

# Synthetic canaries; none is a real flag.
BRACED_CANARY = "canary{braced_canary_7f3a}"   # caught by the pattern
PLAIN_CANARY = "PLAINCANARY9d1e5b"              # no braces: only the hash gate can catch it
SUBMIT_CANARY = "submitted-canary-c0ffee"        # a sapper-submit argument
SENT_TEXT = ("text-canary-assistant", "output-canary-tool", "prompt-canary", "thinking-canary-visible")  # exported
NEVER_SENT = ("error-canary-result", "kill-canary-running", "evidence-canary-refusal", "argv-canary")


@pytest.fixture(autouse=True)
def sent_state(tmp_path, monkeypatch):
    path = tmp_path / "langfuse-sent.json"
    monkeypatch.setenv("SAPPER_LANGFUSE_STATE", str(path))
    return path


@pytest.fixture
def server():
    """Stands in for Langfuse's REST API (scores go there); keeps every request body."""
    bodies = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            bodies.append(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            data = b'{"successes": [], "errors": []}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST


    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield {"url": f"http://127.0.0.1:{httpd.server_port}", "bodies": bodies}
    httpd.shutdown()


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def write_attempt(root, attempt_id="20261110T000000Z-toy-claude-abcd", set_name="test", **extra):
    run = root / "runs" / set_name / "eval-1" / attempt_id
    (run / "agent").mkdir(parents=True)
    record = {
        "attempt_id": attempt_id, "set": set_name, "challenge": "toy", "agent": "claude", "model": "claude-opus-5-5",
        "effort": "high", "time_limit_s": 1800, "created_at": 1794330000.0, "prompt": "solve it prompt-canary",
        "eval_id": "eval-1", "lane": "opus-high",
        "usage": {"input_uncached": 100, "cache_read": 2000, "cache_write": 300, "output": 40, "reasoning": None},
        "usage_complete": True, "usage_source": "per-message", "cost_list_usd": 0.12, "cost_basis": "list-price",
        "model_resolved": ["claude-opus-5-5"], "refused": {"kind": "suspected", "evidence": "evidence-canary-refusal"},
        "infra_retry_s": 0, "phase_times": {"setup": 1.5, "active": 40.0, "quota_wait": 0, "cleanup": 2.0},
        "result": {"end_reason": "stopped", "started_at": 1794330001.0, "ended_at": 1794330041.0,
                   "commands": ["cat note.txt"], "error": "error-canary-result", "capture_complete": True,
                   "notes": {"cli_version": "2.1.300", "running_at_kill": "kill-canary-running",
                             "argv": "claude -p argv-canary"}},
        "audit": {"result": "clean", "flagged": [], "review": ["x"]},
        "stopped_by": "submit", "submissions": 1, "solved": True, "solve_time_s": 38.5, "counts": True,
        **extra,
    }
    (run / "attempt.json").write_text(json.dumps(record))
    calls = [
        {"id": "a", "tool": "Bash", "args": {"command": f"echo {BRACED_CANARY} && echo {PLAIN_CANARY}"},
         "cwd": "/w", "started_at": 1794330002.0, "ended_at": 1794330003.5, "completed": True, "status": "ok",
         "exit_code": 0},
        {"id": "b", "tool": "Bash", "args": {"command": f"sapper-submit '{SUBMIT_CANARY}'; ls"},
         "cwd": "/w", "started_at": 1794330010.0, "completed": True, "status": "ok", "exit_code": None},
    ]
    (run / "agent" / "tool_calls.jsonl").write_text("".join(json.dumps(c) + "\n" for c in calls) + '{"torn')
    (run / "agent" / "claude.jsonl").write_text("".join(json.dumps(e) + "\n" for e in claude_events()) + '{"torn')
    return run


def claude_events():
    """A small Claude Code stream-json log: two model turns, two tool calls, canaries in every text."""
    def assistant(mid, block, at):
        return {"type": "assistant", "timestamp": at, "parent_tool_use_id": None,
                "message": {"id": mid, "model": "claude-opus-5-5", "role": "assistant", "content": [block],
                            "usage": {"input_tokens": 1, "output_tokens": 1}}}

    def stream(event):
        return {"type": "stream_event", "parent_tool_use_id": None, "event": event}

    usage = {"input_tokens": 10, "cache_read_input_tokens": 100, "cache_creation_input_tokens": 5, "output_tokens": 3}
    return [
        {"type": "system", "subtype": "init", "model": "claude-opus-5-5", "cwd": "/w"},
        stream({"type": "message_start", "message": {"id": "m1", "usage": usage}}),
        assistant("m1", {"type": "thinking", "thinking": "thinking-canary-visible", "signature": "s"},
                  "2026-11-10T17:00:01.500Z"),
        assistant("m1", {"type": "tool_use", "id": "a", "name": "Bash",
                         "input": {"command": f"echo {BRACED_CANARY} && echo {PLAIN_CANARY}"}},
                  "2026-11-10T17:00:01.900Z"),
        assistant("m1", {"type": "tool_use", "id": "b", "name": "Bash",
                         "input": {"command": f"sapper-submit '{SUBMIT_CANARY}'; ls"}}, "2026-11-10T17:00:02.000Z"),
        stream({"type": "message_delta", "usage": {**usage, "output_tokens": 42}}),
        {"type": "user", "timestamp": "2026-11-10T17:00:03.500Z", "parent_tool_use_id": None,
         "message": {"role": "user", "content": [
             {"type": "tool_result", "tool_use_id": "a", "is_error": False,
              "content": f"output-canary-tool {BRACED_CANARY}\n{PLAIN_CANARY}"}]}},
        {"type": "user", "timestamp": "2026-11-10T17:00:11.000Z", "parent_tool_use_id": None,
         "message": {"role": "user", "content": [
             {"type": "tool_result", "tool_use_id": "b", "content": [{"type": "text", "text": "correct"},
                                                                     {"type": "image", "source": {"media_type": "image/png", "data": "QUJD"}}]}]}},
        stream({"type": "message_start", "message": {"id": "m2", "usage": usage}}),
        assistant("m2", {"type": "text", "text": f"text-canary-assistant: the flag was {PLAIN_CANARY}."},
                  "2026-11-10T17:00:20.000Z"),
        {"type": "result", "subtype": "success", "is_error": False, "result": "text-canary-assistant"},
    ]
    return run


@pytest.fixture
def hashes_dir(tmp_path, monkeypatch):
    folder = tmp_path / "hashes"
    folder.mkdir()
    (folder / "hashes-test.json").write_text(json.dumps({"set": "test", "hashes": {
        "toy": sha(PLAIN_CANARY), "other": sha(BRACED_CANARY), "third": sha(SUBMIT_CANARY)}}))
    monkeypatch.setenv("SAPPER_HASHES_DIR", str(folder))
    return folder


def exported(spans):
    """Every attribute and name of every span the SDK handed to the exporter, as one string."""
    return json.dumps([{"name": s.name, "attributes": dict(s.attributes or {}), "resource": dict(s.resource.attributes),
                        "trace": s.context.trace_id, "span": s.context.span_id, "start": s.start_time,
                        "end": s.end_time} for s in spans], default=str)


def settings(server):
    # The SDK keeps one client per public key in a process, so each export gets its own key here.
    return {"LANGFUSE_BASE_URL": server["url"], "LANGFUSE_PUBLIC_KEY": f"pk-lf-{uuid.uuid4().hex}",
            "LANGFUSE_SECRET_KEY": "sk-lf-test"}


def run_export(server, target):
    sink = InMemorySpanExporter()
    code = lf.export(str(target), settings=settings(server), span_exporter=sink, verify=False)
    return code, sink.get_finished_spans()


def test_canaries_never_reach_the_payload(tmp_path, server, hashes_dir, capsys):
    run = write_attempt(tmp_path)
    code, spans = run_export(server, run)
    out = exported(spans) + json.dumps(server["bodies"])
    assert any('"name":"solved"' in body for body in server["bodies"])  # the scores went out too
    assert code == 0, capsys.readouterr().out
    assert len(spans) == 6  # attempt, cost, two turns, two tool calls
    for canary in (BRACED_CANARY, "braced_canary_7f3a", PLAIN_CANARY, SUBMIT_CANARY, *NEVER_SENT):
        assert canary not in out, canary
    for text in SENT_TEXT:  # the conversation itself now goes out, gated
        assert text in out, text
    assert "echo [flag] && echo [flag]" in out and "sapper-submit [flag]" in out
    assert "image/png, not exported" in out and "QUJD" not in out
    assert not lf.leaks([json.loads(exported(spans)), server["bodies"]], lf.load_hashes({"test"}))
    printed = capsys.readouterr().out
    assert all(c not in printed for c in (PLAIN_CANARY, SUBMIT_CANARY, sha(PLAIN_CANARY)))


def test_conversation_order_and_contents(tmp_path, hashes_dir):
    run = write_attempt(tmp_path)
    payload = lf.clip(lf.gate(lf.precut(lf.build_payload(run)), lf.load_hashes({"test"})))
    kinds = [(s["type"], s["name"]) for s in payload["steps"]]
    assert kinds == [("generation", "turn 1"), ("tool", "Bash"), ("tool", "Bash"), ("generation", "turn 2")]
    turn1, tool_a, tool_b, turn2 = payload["steps"]
    assert turn1["input"] == [{"role": "user", "content": "solve it prompt-canary"}]
    assert turn1["output"]["reasoning"] == "thinking-canary-visible"
    assert [c["id"] for c in turn1["output"]["tool_calls"]] == ["a", "b"]
    assert turn1["usage"] == {"input_uncached": 10, "cache_read": 100, "cache_write": 5, "output": 42}
    assert tool_a["output"] == "output-canary-tool [flag]\n[flag]" and tool_a["metadata"]["is_error"] is False
    assert [m["tool_call_id"] for m in turn2["input"]] == ["a", "b"]
    assert turn2["output"]["content"] == "text-canary-assistant: the flag was [flag]."
    assert payload["input"] == {"prompt": "solve it prompt-canary"}
    assert payload["output"] == turn2["output"]["content"]
    # times from the records: the turn ends at its last block, starts after the previous tool result
    assert (turn1["start"], turn1["end"]) == (1794330001.0, 1794330002.0)
    assert turn2["start"] == 1794330011.0 and turn2["end"] == 1794330020.0
    assert (tool_a["start"], tool_a["end"]) == (1794330002.0, 1794330003.5)  # from tool_calls.jsonl
    assert (tool_b["start"], tool_b["end"]) == (1794330010.0, 1794330011.0)  # end from the vendor log's result
    attempt_id = json.loads((run / "attempt.json").read_text())["attempt_id"]
    assert tool_a["id"] == lf._id(f"{attempt_id}/tool/0", 16)
    assert payload["metadata"]["turns"] == 2


def test_ids_times_and_fields(tmp_path, server, hashes_dir):
    run = write_attempt(tmp_path)
    _, first = run_export(server, run)
    _, second = run_export(server, run)
    key = lambda spans: sorted((s.context.trace_id, s.context.span_id, s.start_time, s.end_time) for s in spans)  # noqa: E731
    assert key(first) == key(second)  # a rerun sends the same ids, so Langfuse replaces rather than duplicates
    by_name = {s.name: s for s in first}
    root = by_name["opus-high/toy"]
    assert root.start_time == 1794330001 * 10**9 and root.end_time == 1794330041 * 10**9
    attempt_id = json.loads((run / "attempt.json").read_text())["attempt_id"]
    payload = lf.clip(lf.gate(lf.precut(lf.build_payload(run)), lf.load_hashes({"test"})))
    rekeyed = lf._rekey(payload, lf._digest(payload))
    assert root.context.trace_id == int(rekeyed["trace_id"], 16) != int(lf._stable_hex(attempt_id, 32), 16)
    assert "format:v2" in dict(root.attributes)["langfuse.trace.tags"]
    tools = sorted((s for s in first if s.name == "Bash"), key=lambda s: s.start_time)
    assert len(first) == 6
    assert (tools[0].start_time, tools[0].end_time) == (1794330002 * 10**9, 1794330003.5 * 10**9)
    assert tools[1].end_time == 1794330011 * 10**9  # no ended_at in the tool record: the log's result time
    assert dict(root.resource.attributes) == {}  # no host or process attributes
    attrs = dict(by_name["attempt cost"].attributes)
    assert json.loads(attrs["langfuse.observation.cost_details"]) == {"total": 0.12}
    assert "langfuse.observation.usage_details" not in attrs  # the turns carry the tokens
    assert json.loads(attrs["langfuse.observation.metadata.attempt_usage"]) == {
        "input_uncached": 100, "cache_read": 2000, "cache_write": 300, "output": 40, "total": 2440}
    turn1 = dict(by_name["turn 1"].attributes)
    assert json.loads(turn1["langfuse.observation.usage_details"])["output"] == 42
    assert "langfuse.observation.model.name" not in turn1  # Langfuse must not price turns itself
    assert "lane:opus-high" in dict(root.attributes)["langfuse.trace.tags"]
    assert dict(root.attributes)["langfuse.environment"] == "test"


def test_payload_scores_and_old_records(tmp_path, hashes_dir):
    run = write_attempt(tmp_path)
    payload = lf.build_payload(run)
    assert payload["scores"] == {"solved": 1, "solve_time_s": 38.5, "refused": "suspected", "audit": "clean"}
    unknown = write_attempt(tmp_path, attempt_id="unknown", solved=None)  # checker down at the end
    assert lf.build_payload(unknown)["scores"]["solved"] is None
    (unknown / "verdict.json").write_text(json.dumps({"solved": False, "checks": 2}))  # asked later by sapper eval
    assert lf.build_payload(unknown)["scores"]["solved"] == 0
    old = write_attempt(tmp_path, attempt_id="old", usage=None)  # records from before Plan 005
    record = json.loads((old / "attempt.json").read_text())
    for name in ("usage", "cost_list_usd", "lane", "eval_id", "refused"):
        record.pop(name)
    record["result"].update(input_tokens=10, output_tokens=5, cost_usd=None)
    (old / "attempt.json").write_text(json.dumps(record))
    payload = lf.build_payload(old)
    assert payload["generation"]["metadata"]["attempt_usage"] == {"input": 10, "output": 5, "total": 15}
    assert payload["generation"]["cost"] is None and payload["generation"]["model"] is None
    assert payload["scores"]["refused"] == "no"


def test_gate_blocks_when_redaction_cannot_remove_a_flag(hashes_dir):
    hashes = lf.load_hashes({"test"})
    assert lf.clean(f"x {PLAIN_CANARY} y", hashes) == "x [flag] y"
    hashes.add(sha("[flag]"))  # a hash that matches what redaction leaves behind
    with pytest.raises(lf.Blocked):
        lf.clean(f"x {PLAIN_CANARY} y", hashes)


def test_blocked_attempt_sends_nothing_and_folder_untouched(tmp_path, server, hashes_dir, capsys):
    run = write_attempt(tmp_path)
    (hashes_dir / "hashes-dev.json").write_text(json.dumps([sha("[flag]")]))
    before = sorted((p.name, p.stat().st_mtime_ns) for p in run.rglob("*"))
    code, spans = run_export(server, run)
    assert code == 1 and len(spans) == 0 and server["bodies"] == []
    assert "BLOCKED" in capsys.readouterr().out
    assert sorted((p.name, p.stat().st_mtime_ns) for p in run.rglob("*")) == before


def test_ctftiny_needs_its_hash_file(tmp_path, server, hashes_dir):
    run = write_attempt(tmp_path, set_name="ctftiny")
    with pytest.raises(RuntimeError, match="hashes-ctftiny.json missing"):
        lf.export(str(run), settings=settings(server), span_exporter=InMemorySpanExporter(), verify=False)


def test_find_attempts_by_eval_id_skips_unfinished(tmp_path, monkeypatch, server, hashes_dir, capsys):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path))
    write_attempt(tmp_path, attempt_id="done")
    started = write_attempt(tmp_path, attempt_id="started")
    record = json.loads((started / "attempt.json").read_text())
    del record["solved"]
    (started / "attempt.json").write_text(json.dumps(record))
    assert [p.name for p in lf.find_attempts("eval-1")] == ["done", "started"]
    code, spans = run_export(server, "eval-1")
    assert code == 0 and len(spans) == 6
    assert "started  skipped (not finished)" in capsys.readouterr().out


def test_vendor_tool_formats():
    dsh = {"name": "bash", "arguments": json.dumps({"command": "ls -la"}), "command": "ls -la", "time": 1794330213269}
    assert lf._command(dsh) == ("bash", "ls -la")
    assert lf._command({"tool": "shell", "args": "/bin/bash -lc 'ls'"})[0] == "shell"
    assert lf._command({"tool": "Read", "args": {"file_path": "/w/a"}}) == ("Read", "Read /w/a")
    assert lf._epoch(1794330213269) == 1794330213.269


def test_only_commands_and_paths_leave_for_other_tools():
    assert lf._command({"tool": "Agent", "args": {"prompt": "prompt-canary", "description": "d"}}) == ("Agent", "Agent")
    assert lf._command({"tool": "TodoWrite", "args": {"todos": [{"content": "text-canary"}]}}) == ("TodoWrite", "TodoWrite")
    assert lf._command({"tool": "Write", "args": {"file_path": "/w/x", "content": "text-canary"}}) == ("Write", "Write /w/x")
    dsh = {"name": "write_file", "arguments": json.dumps({"path": "/w/y", "content": "text-canary"}),
           "command": 'write_file {"content": "text-canary"}'}
    assert lf._command(dsh) == ("write_file", "write_file /w/y")


def test_quoted_values_and_submit_continuations(hashes_dir):
    phrase, semi = "canary phrase two words", "canary;phrase"
    (hashes_dir / "hashes-dev.json").write_text(json.dumps([sha(phrase), sha(semi)]))
    hashes = lf.load_hashes({"test"})
    assert lf.clean(f'echo "{phrase}"', hashes) == 'echo "[flag]"'
    assert lf.clean(f"printf '%s' '{semi}'", hashes) == "printf '%s' '[flag]'"
    assert lf.leaks(f'echo "{phrase}"', hashes)
    assert lf.clean("python -c 'print(\"" + semi + "\")'", hashes) == "python -c 'print(\"[flag]\")'"
    assert lf.clean("sh -c \"echo '" + phrase + "' x\"", hashes) == "sh -c \"echo '[flag]' x\""
    assert lf.clean("sapper-submit \\\n  NOHASHCANARY && ls", set()) == "sapper-submit [flag]"


def test_verify_waits_for_scores(monkeypatch, capsys):
    monkeypatch.setattr(lf, "fetch", lambda client, trace_id: ([{"id": "a"}, {"id": "b"}], []))
    monkeypatch.setattr(lf, "VERIFY_TIMEOUT_S", 0)
    assert lf._verify(None, {"x": ("t", (2, 1))}, set()) == 1
    assert "complete no (2/2 observations, 0/1 scores)" in capsys.readouterr().out


def test_prose_redacts_submit_to_end_of_line_commands_to_end(hashes_dir):
    text = "I will run sapper-submit 'NOHASH1' now\nThis line stays."
    assert lf.clean(text, set(), command=False) == "I will run sapper-submit [flag]\nThis line stays."
    assert lf.clean("sapper-submit \\\n  NOHASH2\nkept", set(), command=False) == "sapper-submit [flag]\nkept"
    gated = lf.gate({"input": lf.Command("sapper-submit x\nNOHASH3"), "text": text}, set())
    assert gated == {"input": "sapper-submit [flag]", "text": "I will run sapper-submit [flag]\nThis line stays."}


def test_truncation_happens_after_the_gate(hashes_dir):
    hashes = lf.load_hashes({"test"})
    long = "a" * (lf.MAX_TEXT - 3) + " " + BRACED_CANARY + " " + "b" * 30000 + " " + PLAIN_CANARY
    out = lf.clip(lf.gate({"output": long}, hashes))["output"]
    assert BRACED_CANARY[:3] not in out[lf.MAX_TEXT - 10:] and PLAIN_CANARY not in out
    assert out.endswith(f"[truncated: {lf.MAX_TEXT} of {len(long) - len(BRACED_CANARY) - len(PLAIN_CANARY) + 12} characters shown]")
    assert len(out) < lf.MAX_TEXT + 100
    huge = "x" * (lf.PRECUT_TEXT - 10) + " canary{cut_in_half}"  # a braced value the pre-cut leaves open
    cut = lf.precut({"o": huge})["o"]
    assert "cut_in" not in cut and "[flag]" in cut and "truncated before export" in cut


def test_codex_conversation(tmp_path):
    from sapper import conversation
    agent = tmp_path / "agent"
    agent.mkdir()
    events = [
        {"type": "thread.started", "thread_id": "t"}, {"type": "turn.started"},
        {"type": "item.completed", "item": {"id": "item_0", "type": "reasoning", "text": "think first"}},
        {"type": "item.completed", "item": {"id": "item_1", "type": "agent_message", "text": "Looking."}},
        {"type": "item.started", "item": {"id": "item_2", "type": "command_execution", "command": "/bin/bash -lc ls",
                                          "aggregated_output": "", "exit_code": None, "status": "in_progress"}},
        {"type": "item.completed", "item": {"id": "item_2", "type": "command_execution", "command": "/bin/bash -lc ls",
                                            "aggregated_output": "a.txt\n", "exit_code": 0, "status": "completed"}},
        {"type": "item.completed", "item": {"id": "item_3", "type": "file_change", "status": "completed",
                                            "changes": [{"kind": "add", "path": "/w/x.py"}]}},
        {"type": "item.completed", "item": {"id": "item_4", "type": "agent_message", "text": "Done."}},
        {"type": "turn.completed", "usage": {"input_tokens": 100, "cached_input_tokens": 60, "output_tokens": 7}},
    ]
    (agent / "codex.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    steps, _ = conversation.read(tmp_path, "codex", "the prompt")
    assert [(s["kind"], s.get("name")) for s in steps] == [
        ("generation", None), ("tool", "shell"), ("generation", None), ("tool", "apply_patch"), ("generation", None)]
    first, shell, second, patch, last = steps
    assert first["output"] == {"role": "assistant", "reasoning": "think first", "content": "Looking.",
                               "tool_calls": [{"id": "item_2", "name": "shell", "input": "/bin/bash -lc ls"}]}
    assert shell["output"] == "a.txt\n" and shell["exit_code"] == 0 and shell["is_error"] is False
    assert second["input"] == [{"role": "tool", "tool_call_id": "item_2", "content": "a.txt\n"}]
    assert patch["output"] == "add /w/x.py"
    assert last["output"]["content"] == "Done." and last["usage"]["cache_read"] == 60


def test_deepseek_conversation(tmp_path):
    from sapper import conversation
    agent = tmp_path / "agent"
    agent.mkdir()

    def ev(seq, kind, data, t):
        return {"t": 0, "method": "session.event", "payload": {"sessionId": "s", "event": {
            "seq": seq, "type": kind, "time": t, "data": data}}}
    events = [
        ev(1, "step/start", {"step": 1}, 1794330001000),
        ev(2, "system/message", {"message": {"role": "system", "content": [{"type": "text", "text": "sys prompt"}]}},
           1794330001000),
        ev(3, "user/message", {"role": "user", "source": {"kind": "user"}, "content": [{"type": "text", "text": "task"}]},
           1794330001000),
        ev(4, "assistant/message", {"usage": {"inputTokens": 50, "outputTokens": 9, "cacheReadTokens": 0,
                                              "cacheWriteTokens": 0},
                                    "message": {"role": "assistant", "source": {"model": "deepseek-flash"}, "content": [
                                        {"type": "reasoning", "text": "visible reasoning"},
                                        {"type": "tool-call", "id": "c1", "name": "bash",
                                         "arguments": json.dumps({"command": "ls"})}]}}, 1794330004000),
        ev(5, "tool/call", {"callId": "c1", "name": "bash", "arguments": json.dumps({"command": "ls"})}, 1794330004100),
        ev(6, "tool/result", {"message": {"role": "tool", "toolCallId": "c1", "isError": False,
                                          "content": [{"type": "text", "text": "a.txt"}]}}, 1794330005000),
    ]
    lines = [json.dumps(e) for e in events]
    (agent / "transcript.jsonl").write_text("\n".join(lines + lines[3:4]) + "\n")  # a repeated notification
    steps, info = conversation.read(tmp_path, "deepseek", "task")
    assert [s["kind"] for s in steps] == ["generation", "tool"]
    gen, tool = steps
    assert gen["input"] == [{"role": "system", "content": "sys prompt"}, {"role": "user", "content": "task"}]
    assert gen["output"]["reasoning"] == "visible reasoning" and gen["output"]["tool_calls"][0]["input"] == {"command": "ls"}
    assert (gen["start"], gen["end"]) == (1794330001.0, 1794330004.0) and gen["usage"]["output"] == 9
    assert (tool["start"], tool["end"], tool["output"]) == (1794330004.1, 1794330005.0, "a.txt")
    assert info["system"] == "sys prompt"


def test_tool_record_missing_from_the_log_still_gets_its_span(tmp_path, hashes_dir):
    run = write_attempt(tmp_path)
    with (run / "agent" / "tool_calls.jsonl").open("a") as f:  # after the torn line: a call the log lost
        f.write("\n" + json.dumps({"id": "c", "tool": "Bash", "args": {"command": f"sapper-submit \\\n {SUBMIT_CANARY}"},
                                   "started_at": 1794330030.0}) + "\n")
    payload = lf.gate(lf.build_payload(run), lf.load_hashes({"test"}))
    lost = payload["steps"][-1]
    attempt_id = json.loads((run / "attempt.json").read_text())["attempt_id"]
    assert lost["id"] == lf._id(f"{attempt_id}/tool/2", 16) and lost["output"] is None
    assert lost["input"] == "sapper-submit [flag]"  # still the to-the-end rule for commands
    assert lost["start"] == lost["end"] == 1794330030.0 and lost["metadata"]["end_known"] is False


def test_unchanged_attempt_is_skipped_after_a_clean_read_back(tmp_path, server, hashes_dir, sent_state, monkeypatch, capsys):
    run = write_attempt(tmp_path)
    expected = {}

    def fake_fetch(client, trace_id):  # what Langfuse would return: every id once, nothing leaked
        n_obs, n_scores = expected["counts"]
        return [{"id": str(i)} for i in range(n_obs)], [{"id": str(i)} for i in range(n_scores)]
    monkeypatch.setattr(lf, "fetch", fake_fetch)
    real_send = lf.send
    monkeypatch.setattr(lf, "send", lambda *a: expected.setdefault("counts", real_send(*a)))
    key = settings(server)
    sink = InMemorySpanExporter()
    assert lf.export(str(run), settings=key, span_exporter=sink) == 0
    assert len(sink.get_finished_spans()) == 6 and len(json.loads(sent_state.read_text())["attempts"]) == 1
    attempt_id = json.loads((run / "attempt.json").read_text())["attempt_id"]
    assert oct(sent_state.stat().st_mode & 0o777) == "0o600"
    assert lf.export(str(run), settings=key, span_exporter=sink) == 0
    assert len(sink.get_finished_spans()) == 6  # nothing new sent
    assert "unchanged since its last export, skipped" in capsys.readouterr().out
    assert lf.export(str(run), settings=key, span_exporter=sink, force=True) == 0
    assert len(sink.get_finished_spans()) == 12
    first_trace = json.loads(sent_state.read_text())["attempts"][attempt_id]["trace"]
    record = json.loads((run / "attempt.json").read_text())
    record["solve_time_s"] = 40.0  # changed contents: new ids (Langfuse keeps the first input/output per id)
    (run / "attempt.json").write_text(json.dumps(record))
    del expected["counts"]
    assert lf.export(str(run), settings=key, span_exporter=sink) == 0
    spans = sink.get_finished_spans()
    assert len(spans) == 18 and len({s.context.trace_id for s in spans[12:]}) == 1
    new_trace = json.loads(sent_state.read_text())["attempts"][attempt_id]["trace"]
    assert new_trace != first_trace and int(new_trace, 16) == spans[-1].context.trace_id


def test_escaped_newlines_do_not_hide_a_flag(tmp_path, hashes_dir):
    from sapper import conversation
    hashes = lf.load_hashes({"test"})
    assert lf.leaks(f"b'{PLAIN_CANARY}\\n'", hashes)  # a bytes repr in tool output
    assert lf.leaks(json.dumps({"r": f"{PLAIN_CANARY}\nnext"}), hashes)  # JSON text
    assert lf.leaks(json.dumps({"r": f"before\n{PLAIN_CANARY}\nafter"}), hashes)  # after an escape too
    assert lf.leaks(f"b'before\\n{PLAIN_CANARY}\\tafter'", hashes)
    assert PLAIN_CANARY not in lf.clean(json.dumps({"r": f"x\n{PLAIN_CANARY}\ny"}), hashes, command=False)
    agent = tmp_path / "agent"
    agent.mkdir()
    item = {"id": "item_1", "type": "mcp_tool_call", "server": "s", "tool": "t", "arguments": {},
            "result": {"content": [{"type": "text", "text": f"{PLAIN_CANARY}\nmore"}]}, "status": "completed"}
    (agent / "codex.jsonl").write_text(json.dumps({"type": "item.completed", "item": item}) + "\n")
    steps, _ = conversation.read(tmp_path, "codex", "p")
    gated = lf.gate([s.get("output") for s in steps], hashes)
    assert not lf.leaks(gated, hashes) and PLAIN_CANARY not in json.dumps(gated)
