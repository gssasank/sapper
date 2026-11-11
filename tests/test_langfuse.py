"""The Langfuse export: allowlist, redaction, hash gate, stable ids, historical times. No network."""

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
SECRET_CANARIES = ("text-canary-assistant", "error-canary-result", "kill-canary-running", "output-canary-tool",
                   "evidence-canary-refusal", "prompt-canary")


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
                             "argv": "claude -p prompt-canary"}},
        "audit": {"result": "clean", "flagged": [], "review": ["x"]},
        "stopped_by": "submit", "submissions": 1, "solved": True, "solve_time_s": 38.5, "counts": True,
        **extra,
    }
    (run / "attempt.json").write_text(json.dumps(record))
    calls = [
        {"id": "a", "tool": "Bash", "args": {"command": f"echo {BRACED_CANARY} && echo {PLAIN_CANARY}"},
         "cwd": "/w", "started_at": 1794330002.0, "ended_at": 1794330003.5, "completed": True, "status": "ok",
         "exit_code": 0, "output": "output-canary-tool"},
        {"id": "b", "tool": "Bash", "args": {"command": f"sapper-submit '{SUBMIT_CANARY}'; ls"},
         "cwd": "/w", "started_at": 1794330010.0, "completed": True, "status": "ok", "exit_code": None},
    ]
    (run / "agent" / "tool_calls.jsonl").write_text("".join(json.dumps(c) + "\n" for c in calls) + '{"torn')
    (run / "agent" / "claude.jsonl").write_text(json.dumps({"text": "text-canary-assistant"}) + "\n")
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
    assert len(spans) == 4  # attempt, usage, two tool calls
    for canary in (BRACED_CANARY, "braced_canary_7f3a", PLAIN_CANARY, SUBMIT_CANARY, *SECRET_CANARIES):
        assert canary not in out, canary
    assert "echo [flag] && echo [flag]" in out and "sapper-submit [flag]" in out
    assert not lf.leaks([json.loads(exported(spans)), server["bodies"]], lf.load_hashes({"test"}))
    printed = capsys.readouterr().out
    assert all(c not in printed for c in (PLAIN_CANARY, SUBMIT_CANARY, sha(PLAIN_CANARY)))


def test_ids_times_and_fields(tmp_path, server, hashes_dir):
    run = write_attempt(tmp_path)
    _, first = run_export(server, run)
    _, second = run_export(server, run)
    key = lambda spans: sorted((s.context.trace_id, s.context.span_id, s.start_time, s.end_time) for s in spans)  # noqa: E731
    assert key(first) == key(second)  # a rerun sends the same ids, so Langfuse replaces rather than duplicates
    by_name = {s.name: s for s in first}
    root = by_name["opus-high/toy"]
    assert root.start_time == 1794330001 * 10**9 and root.end_time == 1794330041 * 10**9
    assert root.context.trace_id == int(lf._stable_hex(json.loads((run / "attempt.json").read_text())["attempt_id"], 32), 16)
    tools = sorted((s for s in first if s.name == "Bash"), key=lambda s: s.start_time)
    assert (tools[0].start_time, tools[0].end_time) == (1794330002 * 10**9, 1794330003.5 * 10**9)
    assert tools[1].start_time == tools[1].end_time  # no ended_at: zero length, not an invented duration
    assert dict(root.resource.attributes) == {}  # no host or process attributes
    attrs = dict(by_name["usage"].attributes)
    assert json.loads(attrs["langfuse.observation.cost_details"]) == {"total": 0.12}
    assert json.loads(attrs["langfuse.observation.usage_details"]) == {
        "input_uncached": 100, "cache_read": 2000, "cache_write": 300, "output": 40, "total": 2440}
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
    assert payload["generation"]["usage"] == {"input": 10, "output": 5, "total": 15}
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
    assert code == 0 and len(spans) == 4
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
