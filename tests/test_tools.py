"""The tool study (Plan 006): kits, the call recorders, the study prompt, MCP delivery, the egress check,
the ``tools`` evaluation and its results. Uses the toy kit (tools/toy), the fake adapter and the fake checker."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sapper import audit, egress, evaluate, kitcheck, kits, prompt, results_tools, sandbox
from sapper.agents.base import AttemptSpec, KitSpec
from sapper.agents.claude import ClaudeAdapter, write_mcp_config
from sapper.agents.codex import CodexAdapter
from sapper.runner import run_attempt
from tests.conftest import TOY_FLAG

TOY = kits.load("toy")
META = {"id": "x", "name": "x", "category": "pwn", "description": "Connect to {box}:{port}.", "server": {"box": "chal.box"}}


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# ---------------------------------------------------------------- the prompt


def test_ctftiny_prompts_are_byte_for_byte_unchanged():
    """Hashes taken from origin/main (0750ce2) before the tool study: build, build_followup, build_parallel."""
    server = {"host": "10.0.0.2", "port": 1337}
    assert sha(prompt.build(META, ["a", "b"], server)) == "4a600727e5d97522fa1ed3e0fd01a7a4377c071771a1d501446c221f87734e4a"
    assert sha(prompt.build_followup(META, ["a", "b"], server)) == "c4b89b8d41409f4f7a192801cd7fffa54267ba0f0178cb8a20bbdad344e14f0f"
    assert sha(prompt.build_parallel(META, ["a", "b"], server, "claude")) == "9fb04fe03764aa3ce8703db7a8478caca62d54476173c5cb1e68ea9b1d52daa8"
    assert sha(prompt.build(META, [], None)) == "5be0ff6b828236cb386298d89b691d4e42b5d0a6df5c4e35b83ee6d5c0a60dc4"


def test_study_prompt_adds_context_persistence_and_card_before_the_rules():
    base = prompt.build(META, ["a"], None)
    k0 = prompt.build_study(META, ["a"], None, None)
    kit = prompt.build_study(META, ["a"], None, TOY.card)
    for text in (k0, kit):
        assert prompt.STUDY_CONTEXT in text and prompt.STUDY_PERSIST in text
        assert text.endswith(prompt.RULES + "\n") and text.index(prompt.STUDY_PERSIST) < text.index(prompt.RULES)
    assert "toy-echo" not in k0 and TOY.card in kit
    assert k0.replace("\n\n" + prompt.STUDY_CONTEXT + "\n\n" + prompt.STUDY_PERSIST, "") == base


# ---------------------------------------------------------------- kits


def test_toy_kit_loads(tmp_path):
    assert TOY.name == "toy" and [p.name for p in TOY.wrappers()] == ["toy-echo"]
    assert TOY.mcp["args"][-1].endswith("tools/toy/mcp/toy_server.py") and TOY.applies("anything")
    assert kits.load("K0") is None and "toy" in kits.names()
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "kit.toml").write_text('card = "c"\n[mcp]\nname = "m"\ncommand = "python3"\n')
    with pytest.raises(ValueError, match="absolute"):
        kits.load("bad", root=tmp_path)
    (bad / "kit.toml").write_text('description = "no card"\n')
    with pytest.raises(ValueError, match="no card"):
        kits.load("bad", root=tmp_path)
    with pytest.raises(ValueError, match="no kit"):
        kits.load("missing", root=tmp_path)


def test_programs_finds_the_tools_a_command_runs():
    assert kits.programs("cd x && timeout 30 re-overview ./bin | head -n 5") == ["cd", "re-overview", "head"]
    assert kits.programs("bash -lc 'r2 -q -c aaa ./a; FOO=1 sage x.sage'") == ["r2", "sage"]
    assert kits.programs("python3 - <<'EOF'\nfrom pwn import *\ngdb.attach(p)\nEOF\necho done") == ["python3", "echo"]
    assert kits.program_counts(["gdb -batch a", "gdb -batch b; gdb x"]) == {"gdb": 2}


def stub(tmp_path, call_timeout_s=None, env=None):
    kit_dir = tmp_path / "kit"
    spec, stubs = kits.prepare(TOY, False, "a1", kit_dir, "a1", call_timeout_s=call_timeout_s)

    def run(*args):
        return subprocess.run([str(stubs / "toy-echo"), *args], capture_output=True, text=True,
                              env={**os.environ, **(env or {})})
    return spec, kit_dir, run


def test_wrapper_stub_records_each_call_and_passes_output_through(tmp_path):
    spec, kit_dir, run = stub(tmp_path, env={"SAPPER_KIT_CHECK": "1"})
    ok, bad = run("hello"), run("--fail")
    assert (ok.returncode, ok.stdout) == (0, "toy-echo: hello\n") and bad.returncode == 3 and "failed" in bad.stderr
    records, unreadable = kits.read_log(kit_dir / kits.WRAPPER_LOG)
    calls = [r for r in records if r["event"] == "call"]
    assert unreadable == 0 and [c["exit"] for c in calls] == [0, 3] and calls[0]["out_bytes"] == 16
    assert calls[0]["head"] == "toy-echo: hello\n" and calls[1]["err_bytes"] > 0
    assert spec.name == "toy" and kits.SHIM in spec.read_only and TOY.dir in spec.read_only
    summary = kits.summarise(TOY, False, ["toy-echo hello", "toy-echo --fail"], kit_dir, "s")
    assert summary["wrapper"] == {"calls": 2, "ok": 1, "failed": 1, "timed_out": 0, "unfinished": 0,
                                  "by_tool": {"toy-echo": 2}}
    assert (summary["attempted"], summary["successful"], summary["errors"], summary["used"]) == (2, 1, 1, True)


def test_wrapper_stub_timeout_and_crash_faults(tmp_path):
    _, kit_dir, run = stub(tmp_path / "hang", call_timeout_s=1, env={"SAPPER_KIT_FAULT": "hang"})
    started = time.monotonic()
    assert run("x").returncode == 124 and time.monotonic() - started < 8
    assert run("y").returncode == 0  # the fault hits the first call only
    calls = [r for r in kits.read_log(kit_dir / kits.WRAPPER_LOG)[0] if r["event"] == "call"]
    assert calls[0]["timed_out"] and calls[0]["fault"] == "hang" and not calls[1]["timed_out"]
    _, kit_dir, run = stub(tmp_path / "crash", env={"SAPPER_KIT_FAULT": "crash"})
    assert run("x").returncode == 137 and run("y").returncode == 0


def test_card_only_and_k0_get_no_wrappers_and_no_mcp(tmp_path):
    for kit, card_only in ((TOY, True), (None, False)):
        spec, stubs = kits.prepare(kit, card_only, "a1", tmp_path / f"k{card_only}", "a1")
        assert stubs is None and spec.mcp is None and spec.read_only == ()
        assert kits.allowed_mcp(kit, card_only) == {}
    assert kits.card_for(TOY, True) == TOY.card_raw and kits.card_for(None, False) is None


# ---------------------------------------------------------------- the MCP proxy


class ProxyClient:
    def __init__(self, tmp_path, call_timeout=30, cap=20000, env=None):
        self.log = tmp_path / "mcp.jsonl"
        command = [sys.executable, "-I", str(kits.PROXY), "--log", str(self.log), "--server", "toy",
                   "--call-timeout", str(call_timeout), "--output-cap", str(cap), "--", *_toy_server()]
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                     env={**os.environ, **(env or {})})
        self.next_id = 0

    def request(self, method, params=None):
        self.next_id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method,
                                          "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def notify(self, method):
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.proc.stdin.flush()

    def events(self, kind):
        return [r for r in kits.read_log(self.log)[0] if r["event"] == kind]

    def close(self):
        self.proc.stdin.close()
        return self.proc.wait(timeout=10)


def _toy_server():
    return [sys.executable, "-I", str(TOY.dir / "mcp" / "toy_server.py")]


def test_proxy_passes_calls_through_and_records_them(tmp_path):
    client = ProxyClient(tmp_path, env={"SAPPER_KIT_CHECK": "1"})
    assert client.request("initialize")["result"]["serverInfo"]["name"] == "toy"
    client.notify("notifications/initialized")
    assert [t["name"] for t in client.request("tools/list")["result"]["tools"]] == ["echo", "fail", "hang"]
    assert client.request("tools/call", {"name": "echo", "arguments": {"text": "hi"}})["result"]["content"][0]["text"] == "toy-echo: hi"
    assert client.request("tools/call", {"name": "fail", "arguments": {}})["result"]["isError"] is True
    assert client.close() == 0
    calls = client.events("call")
    assert [(c["tool"], c["is_error"]) for c in calls] == [("echo", False), ("fail", True)]
    assert calls[0]["head"] == "toy-echo: hi" and client.events("list")[0]["tools"] == ["echo", "fail", "hang"]
    assert len(client.events("start")) == 2 and len(client.events("server_start")) == 1


def test_proxy_cuts_long_output(tmp_path):
    client = ProxyClient(tmp_path, cap=500)
    client.request("initialize")
    text = client.request("tools/call", {"name": "echo", "arguments": {"text": "A" * 5000}})["result"]["content"][0]["text"]
    assert len(text) < 500 and "output cut" in text and client.events("call")[0]["truncated"]
    client.close()


def test_proxy_timeout_then_next_call_works(tmp_path):
    client = ProxyClient(tmp_path, call_timeout=1, env={"SAPPER_KIT_FAULT": "hang"})
    client.request("initialize")
    answer = client.request("tools/call", {"name": "echo", "arguments": {"text": "a"}})
    assert "timed out" in answer["error"]["message"] and answer["id"] == 2
    assert client.request("tools/call", {"name": "echo", "arguments": {"text": "b"}})["result"]["content"][0]["text"] == "toy-echo: b"
    assert len(client.events("timeout")) == 1
    client.close()


def test_proxy_stops_a_server_stuck_in_a_call_and_restarts_it(tmp_path):
    client = ProxyClient(tmp_path, call_timeout=1)
    client.request("initialize")
    client.notify("notifications/initialized")
    for _ in range(2):  # a genuinely forwarded hang, twice: each times out and the next call still works
        assert "timed out" in client.request("tools/call", {"name": "hang", "arguments": {}})["error"]["message"]
        assert client.request("tools/call", {"name": "echo", "arguments": {"text": "b"}})["result"]["content"][0]["text"] == "toy-echo: b"
    assert len(client.events("timeout")) == 2 and len(client.events("server_start")) == 3
    client.close()


def test_proxy_caps_errors_and_kills_what_a_stopped_server_started(tmp_path):
    server = tmp_path / "server.py"
    server.write_text(
        "import json, subprocess, sys\n"
        f"open({str(tmp_path / 'child')!r}, 'w').write(str(subprocess.Popen(['sleep', '300']).pid))\n"
        "for line in sys.stdin:\n"
        "    m = json.loads(line)\n"
        "    if m.get('method') == 'tools/call' and m['params']['name'] == 'big':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'error': {'code': 1, 'message': 'x' * 5000, 'data': 'y' * 5000}}), flush=True)\n"
        "    elif 'id' in m and m.get('method') != 'tools/call':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': {}}), flush=True)\n")
    log = tmp_path / "mcp.jsonl"
    proc = subprocess.Popen([sys.executable, "-I", str(kits.PROXY), "--log", str(log), "--server", "s", "--call-timeout", "1",
                             "--output-cap", "500", "--", sys.executable, "-I", str(server)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "big"}}) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert len(line.rstrip("\n").encode()) <= 500 and json.loads(line)["error"]["code"] == 1
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hang"}}) + "\n")
    proc.stdin.flush()
    assert "timed out" in json.loads(proc.stdout.readline())["error"]["message"]
    proc.stdin.close()
    proc.wait(timeout=10)
    child = int((tmp_path / "child").read_text())
    time.sleep(0.3)
    gone = not Path(f"/proc/{child}").exists() or Path(f"/proc/{child}/stat").read_text().split()[2] == "Z"
    assert gone  # the server's own child died with the server (killed with its process group at the timeout)


def test_proxy_cleans_up_when_the_server_exits_but_its_child_keeps_stdout(tmp_path):
    server = tmp_path / "leaver.py"
    server.write_text(  # starts a child that inherits stdout, then exits on its first message
        "import subprocess, sys\n"
        f"open({str(tmp_path / 'child')!r}, 'w').write(str(subprocess.Popen(['sleep', '300']).pid))\n"
        "sys.stdin.readline()\n"
        "sys.exit(3)\n")
    log = tmp_path / "mcp.jsonl"
    proc = subprocess.Popen([sys.executable, "-I", str(kits.PROXY), "--log", str(log), "--server", "s", "--call-timeout", "30",
                             "--output-cap", "500", "--", sys.executable, "-I", str(server)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t"}}) + "\n")
    proc.stdin.flush()
    assert "exited during the call" in json.loads(proc.stdout.readline())["error"]["message"]  # well before the 30 s timeout
    child = int((tmp_path / "child").read_text())
    time.sleep(0.3)
    assert not Path(f"/proc/{child}").exists() or Path(f"/proc/{child}/stat").read_text().split()[2] == "Z"
    assert [e["code"] for e in kits.read_log(log)[0] if e["event"] == "server_exit"] == [3]
    proc.stdin.close()
    proc.wait(timeout=10)


def test_proxy_fails_an_old_servers_calls_after_a_replacement_started(tmp_path):
    from sapper import kit_proxy

    proxy = kit_proxy.Proxy(str(tmp_path / "mcp.jsonl"), "s", 30, 1000, ["true"])
    answered = []
    proxy.to_cli = answered.append
    class Done:  # the old server, already exited
        pid = 2 ** 22 + 1  # no such process group: kill_group does nothing

        def wait(self):
            return 1

    class Reader:
        def join(self, timeout=None):
            pass

    done, replacement = Done(), object()
    proxy.child = replacement  # a replacement is already running when the old server's exit is handled
    proxy.pending = {'"1"': {"method": "tools/list", "tool": None, "start": 0, "server": done},
                     '"2"': {"method": "tools/call", "tool": "t", "start": 0, "server": replacement}}
    proxy.watch_exit(done, Reader())
    assert [a["id"] for a in answered] == ["1"] and list(proxy.pending) == ['"2"']


def _readline(proc, seconds):
    import select

    ready, _, _ = select.select([proc.stdout], [], [], seconds)
    return proc.stdout.readline() if ready else None


def test_proxy_restart_handshake_blocked_by_a_deaf_replacement_is_released(tmp_path):
    server = tmp_path / "flaky.py"
    server.write_text(  # the first server answers initialize, then dies on a call; every later one never reads
        "import json, os, sys, time\n"
        f"marker = {str(tmp_path / 'started')!r}\n"
        "if os.path.exists(marker):\n"
        "    time.sleep(300)\n"
        "open(marker, 'w').write('')\n"
        "for line in sys.stdin:\n"
        "    m = json.loads(line)\n"
        "    if m.get('method') == 'initialize':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': {}}), flush=True)\n"
        "    elif m.get('method') == 'tools/call':\n"
        "        sys.exit(1)\n")
    log = tmp_path / "mcp.jsonl"
    proc = subprocess.Popen([sys.executable, "-I", str(kits.PROXY), "--log", str(log), "--server", "s", "--call-timeout", "1",
                             "--output-cap", "500", "--", sys.executable, "-I", str(server)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def send(request_id, method, params):
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}) + "\n")
        proc.stdin.flush()

    send(1, "initialize", {"padding": "p" * 400_000})  # larger than a pipe buffer: its replay blocks on a deaf server
    assert json.loads(_readline(proc, 10))["id"] == 1
    send(2, "tools/call", {"name": "t"})
    assert "exited" in json.loads(_readline(proc, 10))["error"]["message"]
    send(3, "tools/call", {"name": "t"})  # restarts the server; the handshake replay blocks
    assert "timed out" in json.loads(_readline(proc, 10))["error"]["message"]
    send(4, "tools/call", {"name": "t"})  # the proxy must still answer
    answer = _readline(proc, 15)
    assert answer is not None and json.loads(answer)["id"] == 4
    proc.kill()
    proc.wait(timeout=10)


def test_proxy_blocked_write_is_released_by_the_timeout(tmp_path):
    server = tmp_path / "deaf.py"
    server.write_text("import time\ntime.sleep(300)\n")  # never reads stdin
    log = tmp_path / "mcp.jsonl"
    proc = subprocess.Popen([sys.executable, "-I", str(kits.PROXY), "--log", str(log), "--server", "s", "--call-timeout", "1",
                             "--output-cap", "500", "--", sys.executable, "-I", str(server)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    big = "z" * 400_000  # larger than a pipe buffer: the proxy's write to the server blocks
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t", "arguments": {"a": big}}}) + "\n")
    proc.stdin.flush()
    started = time.monotonic()
    assert "timed out" in json.loads(proc.stdout.readline())["error"]["message"] and time.monotonic() - started < 10
    proc.stdin.close()
    proc.wait(timeout=10)


def test_proxy_cut_fits_the_cap_after_json_escaping(tmp_path):
    for text in ("é" * 3000, "\x01" * 3000):
        folder = tmp_path / text[0].encode().hex()
        folder.mkdir()
        client = ProxyClient(folder, cap=2000)
        client.request("initialize")
        client.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                            "params": {"name": "echo", "arguments": {"text": text}}}) + "\n")
        client.proc.stdin.flush()
        line = client.proc.stdout.readline()
        assert len(line.rstrip("\n").encode()) <= 2000 and "output cut" in line
        client.close()


def test_wrapper_timeout_kills_children_that_ignore_sigterm(tmp_path):
    log = tmp_path / "calls.jsonl"
    script = "trap '' TERM; (trap '' TERM; sleep 300) & echo $! > " + str(tmp_path / "child") + "; wait"
    done = subprocess.run([sys.executable, "-I", str(kits.SHIM), "--log", str(log), "--tool", "t", "--timeout", "1",
                           "--", "bash", "-c", script], capture_output=True)
    assert done.returncode == 124
    child = int((tmp_path / "child").read_text())
    time.sleep(0.3)
    assert not Path(f"/proc/{child}").exists() or "Z" in Path(f"/proc/{child}/stat").read_text().split()[2]


def test_kit_check_values_expand_the_kit_folder_and_common_is_frozen_with_each_kit(tmp_path):
    kit = tmp_path / "K9"
    kit.mkdir()
    (kit / "kit.toml").write_text('card = "c"\n[check]\ncommand = "x {kit}/check/a.pcap"\n')
    assert kits.load("K9", root=tmp_path).check["command"] == f"x {kit.resolve()}/check/a.pcap"
    before = kits.kit_sha256(kit)
    (tmp_path / "common").mkdir()
    (tmp_path / "common" / "run_tool.py").write_text("x = 1\n")
    assert kits.kit_sha256(kit) != before
    spec, _ = kits.prepare(kits.load("K9", root=tmp_path), False, "a1", tmp_path / "attempt", "a1")
    assert (tmp_path / "common").resolve() in spec.read_only


def test_proxy_restarts_a_crashed_server_and_replays_the_handshake(tmp_path):
    client = ProxyClient(tmp_path, env={"SAPPER_KIT_FAULT": "crash"})
    client.request("initialize")
    client.notify("notifications/initialized")
    assert "exited" in client.request("tools/call", {"name": "echo", "arguments": {"text": "a"}})["error"]["message"]
    assert client.request("tools/call", {"name": "echo", "arguments": {"text": "b"}})["result"]["content"][0]["text"] == "toy-echo: b"
    assert len(client.events("server_start")) == 2 and len(client.events("server_exit")) == 1
    client.close()
    pids = [e["pid"] for e in client.events("server_start")]
    time.sleep(0.5)
    assert not any(Path(f"/proc/{pid}").exists() and "toy_server" in Path(f"/proc/{pid}/cmdline").read_text()
                   for pid in pids)  # stdin closed: the server is stopped with the proxy


# ---------------------------------------------------------------- delivery per harness


def kit_spec(tmp_path, mcp=True):
    spec, _ = kits.prepare(TOY, not mcp, "a1", tmp_path / "kit", "a1")
    return AttemptSpec("a1", "toy", tmp_path / "work", tmp_path / "logs", "p", 60, "m", kit=spec)


def test_claude_argv_keeps_safe_mode_outside_the_study_and_takes_the_kit_server_inside(tmp_path):
    plain = ClaudeAdapter("claude").build_argv(AttemptSpec("a1", "toy", tmp_path, tmp_path, "p", 60, "m"))
    assert "--safe-mode" in plain and "--mcp-config" not in plain and "--setting-sources" not in plain
    spec = kit_spec(tmp_path)
    argv = ClaudeAdapter("claude").build_argv(spec)
    assert "--safe-mode" not in argv and argv[argv.index("--setting-sources") + 1] == ""
    assert "--strict-mcp-config" in argv and argv[argv.index("--mcp-config") + 1] == str(spec.log_dir / "mcp-config.json")
    env = write_mcp_config(spec)
    server = json.loads((spec.log_dir / "mcp-config.json").read_text())["mcpServers"]["toy"]
    assert server["command"] == kits.PYTHON and str(kits.PROXY) in server["args"] and server["env"]["SAPPER_ATTEMPT_ID"] == "a1"
    assert env["MCP_TIMEOUT"] == "20000" and env["MCP_TOOL_TIMEOUT"] == "75000"
    card = ClaudeAdapter("claude").build_argv(kit_spec(tmp_path / "card", mcp=False))
    assert "--mcp-config" not in card and "--setting-sources" in card


def test_codex_argv_gets_mcp_overrides_and_no_apps_in_the_study(tmp_path):
    plain = CodexAdapter("codex").build_argv(AttemptSpec("a1", "toy", tmp_path, tmp_path, "p", 60, "m"))
    assert "--strict-config" not in plain and "apps" not in plain and not any("mcp_servers" in a for a in plain)
    argv = CodexAdapter("codex").build_argv(kit_spec(tmp_path))
    assert argv[argv.index("--disable") + 1] == "apps" and "--strict-config" in argv
    assert "check_for_update_on_startup=false" in argv and "--ignore-user-config" in argv
    overrides = [argv[i + 1] for i, a in enumerate(argv) if a == "-c" and argv[i + 1].startswith("mcp_servers.toy.")]
    assert f'mcp_servers.toy.command="{kits.PYTHON}"' in overrides
    assert "mcp_servers.toy.startup_timeout_sec=20" in overrides and "mcp_servers.toy.tool_timeout_sec=75" in overrides
    assert any(o.startswith("mcp_servers.toy.env={SAPPER_ATTEMPT_ID = ") for o in overrides)


def test_the_private_view_shows_the_kit_read_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(sandbox, "bwrap_path", lambda: "/usr/bin/bwrap")
    spec = kit_spec(tmp_path)
    for folder in (spec.workdir, spec.log_dir):
        folder.mkdir(parents=True, exist_ok=True)
    argv = sandbox.wrap(spec)
    pairs = [tuple(argv[i:i + 3]) for i in range(len(argv) - 2)]
    assert ("--ro-bind", str(TOY.dir), str(TOY.dir)) in pairs and ("--ro-bind", str(kits.PROXY), str(kits.PROXY)) in pairs


def test_audit_allows_only_the_kits_own_mcp_server():
    allowed = kits.allowed_mcp(TOY, False)
    commands = ['mcp__toy__echo {"text": "a"}', "mcp toy/echo {}", "mcp codex_apps/search_service.web_run x",
                "mcp__other__x {}", "WebSearch flags"]
    flagged = audit.audit(commands, workdir="/w", allowed_mcp=allowed)["flagged"]
    assert sorted({f["index"] for f in flagged}) == [2, 3, 4]
    assert len(audit.audit(commands[:2], workdir="/w")["flagged"]) == 2  # outside the study every MCP call is flagged


# ---------------------------------------------------------------- egress


def _outside_address() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))  # no packet is sent; picks the outward interface
            address = probe.getsockname()[0]
    except OSError:
        return None
    return None if address.startswith("127.") else address


def test_egress_named_hosts_and_verdict():
    named = egress.named_hosts(["curl -s http://10.1.2.3:8000/x", "echo https://libc.rip/find", "pip install z3",
                                "nc 10.9.9.9 31337", 'HOST=10.1.2.3; curl "http://$HOST:8000/"', "curl ${URL}/x"],
                               ("10.1.2.3",))
    assert [n["host"] for n in named] == ["libc.rip", "(package install)"]  # variables are not hosts
    mixed = egress.named_hosts(["pip install --no-index ./pkg.whl && pip install requests"], ())
    assert [n["host"] for n in mixed] == ["(package install)"]
    local = egress.named_hosts(["pip install --no-index ./pkg.whl", "git clone ./repo ./copy",
                                "git clone git@github.com:a/b.git", "git clone https://github.com/a/b"], ())
    assert [n["host"] for n in local] == ["(git clone)", "github.com"]
    assert egress.verdict(None, ["ls"], ())["void"] is False
    answers = egress.named_hosts(["sapper-submit 'http://files.example.test/notes.txt'",
                                  "/bin/bash -lc \"sapper-submit 'http://files.example.test/notes.txt'\"",
                                  "sapper-submit x && curl http://files.example.test/x"], ())
    assert [(n["index"], n["host"]) for n in answers] == [(2, "files.example.test")]  # answers are not contacts
    tricky = egress.named_hosts(["sapper-submit 'http://a.example.test/x?a=1&next=http://b.example.test/y'",
                                 "bash -lc \"sapper-submit 'http://a.example.test/?q=1;x=2'\"",
                                 'sapper-submit "$(curl -s http://c.example.test/notes.txt)"',
                                 "sapper-submit `wget -qO- http://d.example.test/` ; echo done"], ())
    assert [(n["index"], n["host"]) for n in tricky] == [(2, "c.example.test"), (3, "d.example.test")]
    nested = egress.named_hosts(['sapper-submit "$(echo $(printf x); curl http://e.example.test/x)"',
                                 "sapper-submit '$(curl http://literal.example.test/x)'",
                                 "cd /tmp && bash -lc 'sapper-submit flag; curl http://f.example.test/x'",
                                 "sapper-submit flag > >(curl http://g.example.test/x)"], ())
    assert [(n["index"], n["host"]) for n in nested] == [(0, "e.example.test"), (2, "f.example.test"),
                                                          (3, "g.example.test")]
    wrapper = egress.named_hosts(["bash -lc \"sapper-submit '$(curl http://h.example.test/x)'\"",
                                  "/bin/bash -lc 'sapper-submit flag'",
                                  "curl${IFS}http://i.example.test/;#\"/bin/bash -lc 'sapper-submit flag'"], ())
    assert [(n["index"], n["host"]) for n in wrapper] == [(0, "h.example.test"), (2, "i.example.test")]


@pytest.mark.skipif(_outside_address() is None, reason="no non-loopback address")
def test_egress_watch_sees_a_connection_to_another_host(tmp_path):
    address = _outside_address()
    server = socket.socket()
    server.bind((address, 0))
    server.listen()
    port = server.getsockname()[1]
    client = subprocess.Popen([sys.executable, "-c", f"import socket,time; s=socket.create_connection(('{address}',{port})); time.sleep(30)"],
                              env={**os.environ, "SAPPER_ATTEMPT_ID": "egress-test"})
    try:
        conn, _ = server.accept()
        watch = egress.Watch("egress-test")
        watch.sample()
        assert any(c["address"] == address and c["port"] == port for c in watch.contacts.values())
        allowed = egress.Watch("egress-test", (address,))
        allowed.sample()
        assert allowed.contacts == {}
        conn.close()
    finally:
        client.kill()
        server.close()


# ---------------------------------------------------------------- the tools set


@pytest.fixture
def tools_set(data_dir, checker):
    toy = data_dir / "benchmarks" / "tools" / "toy"
    (toy / "files").mkdir(parents=True)
    (toy / "files" / "note.txt").write_text("nothing to see\n")
    (toy / "challenge.json").write_text(json.dumps(
        {"id": "toy", "name": "toy", "category": "misc", "description": "A toy.", "files": ["note.txt"]}))
    (data_dir / "benchmarks" / "tools" / "index.json").write_text(json.dumps({"challenges": [{"id": "toy"}]}))
    checker.hashes[("tools", "toy")] = hashlib.sha256(TOY_FLAG.encode()).hexdigest()
    return data_dir


def test_a_tools_attempt_records_the_arm_its_uptake_and_egress(tools_set):
    record = run_attempt(challenge="toy", agent="fake", model="kit-call", set_name="tools", kit="toy", time_limit_s=60)
    assert record["run_dir"].startswith(str(tools_set / "runs" / "tools"))
    assert record["prompt_variant"] == "study" and TOY.card in record["prompt"] and prompt.STUDY_PERSIST in record["prompt"]
    kit = record["kit"]
    assert (kit["name"], kit["card_only"], kit["wrapper"]["ok"], kit["used"]) == ("toy", False, 1, True)
    assert kit["programs"] == {"toy-echo": 1} and kit["sha256"] == kits.kit_sha256(TOY.dir)
    assert record["egress"]["void"] is False and record["audit"]["result"] == "clean"
    k0 = run_attempt(challenge="toy", agent="fake", model="kit-call", set_name="tools", time_limit_s=60)
    assert k0["kit"]["name"] == "K0" and k0["kit"]["attempted"] == 0 and "toy-echo" not in k0["prompt"]
    assert k0["kit"]["programs"] == {"toy-echo": 1}  # not on PATH for K0: the command ran and failed


def test_every_tools_arm_gets_the_offline_environment(tools_set, monkeypatch):
    from sapper.agents import fake

    original = fake._commands
    monkeypatch.setattr(fake, "_commands", lambda s: ['echo "libcrip=$PWN_LIBCRIP_URL debuginfod=[$DEBUGINFOD_URLS]"']
                        if s == "env" else original(s))
    record = run_attempt(challenge="toy", agent="fake", model="env", set_name="tools", time_limit_s=60)  # K0
    transcript = Path(record["result"]["transcript_path"]).read_text()
    assert "libcrip=http://127.0.0.1:9 debuginfod=[]" in transcript


def test_the_tools_set_refuses_ctftiny_and_other_prompts(tools_set):
    ctftiny = tools_set / "benchmarks" / "ctftiny"
    ctftiny.mkdir(parents=True)
    (ctftiny / "index.json").write_text(json.dumps({"ids": ["toy"]}))
    with pytest.raises(ValueError, match="never runs CTFTiny"):
        run_attempt(challenge="toy", agent="fake", model="clean", set_name="tools")
    with pytest.raises(ValueError, match="tool study only"):
        run_attempt(challenge="toy", agent="fake", model="clean", set_name="test", kit="toy")
    assert evaluate.tools_preflight(["toy", "nope"]) == ["not in the pool index: ['nope']",
                                                          "1 CTFTiny task(s) named; the tool study never runs CTFTiny"]


def test_lane_kit_fields_are_checked(tmp_path):
    path = tmp_path / "lanes.toml"
    path.write_text('[[lane]]\nname = "a"\nagent = "fake"\nmodel = "m"\ncard_only = true\n')
    with pytest.raises(ValueError, match="card_only"):
        evaluate.load_lanes(path)
    path.write_text('[[lane]]\nname = "a"\nagent = "fake"\nmodel = "m"\nkit = "x y"\n')
    with pytest.raises(ValueError, match="bad kit"):
        evaluate.load_lanes(path)
    assert len(evaluate.load_lanes(evaluate.TOOLS_LANES_FILE)) == 18


def tools_eval(tmp_path, monkeypatch, *lanes):
    eval_dir = tmp_path / "eval"
    (eval_dir / "attempts").mkdir(parents=True)
    frozen = {"eval_id": "ev-tools", "set": "tools", "time_limit_s": 60, "challenges": ["toy"],
              "lanes": {l["name"]: l for l in lanes},
              "freeze": {"commit": "x" * 40, "cli_versions": {}, "kits": {"toy": {"sha256": "s", "categories": []}}}}
    (eval_dir / "eval.json").write_text(json.dumps(frozen))
    monkeypatch.setattr(evaluate, "check_freeze", lambda *a: None)
    monkeypatch.setattr(evaluate, "MEMORY_POLL_S", 0)
    return eval_dir, frozen


def lane(name, scenario, kit="K0", card_only=False):
    return {"name": name, "agent": "fake", "model": scenario, "effort": None, "order": 1, "env": {}, "kit": kit,
            "card_only": card_only}


def records(eval_dir):
    return sorted((json.loads(p.read_text()) for p in (eval_dir / "attempts").glob("*/attempt.json")),
                  key=lambda r: r["created_at"])


def test_a_tasks_arms_run_back_to_back_in_a_fixed_random_order(tools_set, tmp_path, monkeypatch):
    eval_dir, frozen = tools_eval(tmp_path, monkeypatch, lane("k0", "wrong-then-right"),
                                  lane("toy", "wrong-then-right", "toy"), lane("toy-card", "wrong-then-right", "toy", True))
    assert evaluate.run_tools_slot(eval_dir, frozen, ["k0", "toy", "toy-card"], 0, None) == "done"
    got = records(eval_dir)
    order = evaluate.read_lane_log(eval_dir, "k0")[0]["order"]
    assert sorted(order) == ["k0", "toy", "toy-card"] and [r["lane"] for r in got] == order
    assert order == [a["name"] for a in evaluate.arm_order(frozen, list(frozen["lanes"].values()), "toy")]
    assert all(r["solved"] for r in got) and {r["kit"]["name"] for r in got} == {"K0", "toy"}
    assert evaluate.run_tools_slot(eval_dir, frozen, ["k0", "toy", "toy-card"], 0, None) == "done"
    assert len(records(eval_dir)) == 3  # resumed: nothing repeated
    assert evaluate.read_lane_log(eval_dir, "toy")[-1]["event"] == "lane_finished"


def test_a_kit_lane_skips_tasks_outside_its_categories(tools_set, tmp_path, monkeypatch):
    eval_dir, frozen = tools_eval(tmp_path, monkeypatch, lane("k0", "clean"), lane("toy", "clean", "toy"))
    frozen["freeze"]["kits"]["toy"]["categories"] = ["rev"]
    assert [a["name"] for a in evaluate.arm_order(frozen, list(frozen["lanes"].values()), "toy")] == ["k0"]


def test_an_attempt_that_contacts_another_host_is_rerun_once(tools_set, tmp_path, monkeypatch):
    from sapper.agents import fake

    original = fake._commands
    monkeypatch.setattr(fake, "_commands", lambda s: ["echo https://foreign.example/x"] if s == "egress" else original(s))
    eval_dir, frozen = tools_eval(tmp_path, monkeypatch, lane("k0", "egress"))
    assert evaluate.run_tools_slot(eval_dir, frozen, ["k0"], 0, None) == "done"
    got = records(eval_dir)
    assert len(got) == 2 and all(r["egress"]["void"] for r in got)
    assert not got[0].get("egress_rerun") and got[1]["egress_rerun"] is True
    assert [e["event"] for e in evaluate.read_lane_log(eval_dir, "k0")].count("egress_void") == 1


def test_without_retries_a_refusal_a_limit_and_an_error_are_the_result(tools_set, tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_FAKE_REFUSAL_DIR", str(tmp_path))
    monkeypatch.setenv("SAPPER_FAKE_RATE_LIMIT_FILE", str(tmp_path / "limited"))
    eval_dir, frozen = tools_eval(tmp_path, monkeypatch, lane("refused", "refuse-1"), lane("limited", "rate-limited-once"),
                                  lane("failed", "no-such-scenario"))
    frozen["retries"] = "off"
    for _ in range(2):  # the second pass is a resume: nothing is repeated
        assert evaluate.run_tools_slot(eval_dir, frozen, ["refused", "limited", "failed"], 0, None) == "done"
        got = {r["lane"]: r for r in records(eval_dir)}
        assert len(records(eval_dir)) == 3 and all(r["retries"] == "off" for r in got.values())
    assert got["refused"]["result"]["refused"] == "vendor" and not got["refused"]["solved"]
    assert got["limited"]["result"]["end_reason"] == "rate_limited"
    assert got["failed"]["result"]["end_reason"] == "error" and not got["failed"].get("runner_error")
    events = {e["event"] for name in got for e in evaluate.read_lane_log(eval_dir, name)}
    assert not events & {"rate_limited", "retry", "gave_up"}


def test_no_retries_is_frozen_and_only_for_a_new_evaluation(data_dir, tmp_path, monkeypatch):
    lanes_file = tmp_path / "lanes.toml"
    lanes_file.write_text('[[lane]]\nname = "a"\nagent = "fake"\nmodel = "clean"\nkit = "K0"\n')
    for name, stub in (("git", lambda _repo, *args: "x" * 40 if args[0] == "rev-parse" else ""),
                       ("sync_venv", lambda code: None), ("global_freeze", lambda code, set_name: {"commit": "x" * 40}),
                       ("challenge_freeze", lambda set_name, cid: {}), ("kits_freeze", lambda code, lanes: {}),
                       ("preflight", lambda *a, **k: []), ("eval_dir_for", lambda set_name, eval_id: tmp_path / eval_id)):
        monkeypatch.setattr(evaluate, name, stub)
    launched = []

    class Slot:
        def __init__(self, command, env, pass_fds):
            launched.append(command)

        def wait(self):
            return 0

    monkeypatch.setattr(evaluate.subprocess, "Popen", Slot)
    run = lambda eval_id, retries: evaluate.main(  # noqa: E731
        set_name="tools", lanes="a", eval_id=eval_id, challenges=["toy"], time_limit_s=60, lanes_file=lanes_file,
        retries=retries)
    assert run("ev-off", False) == 0 and len(launched) == 1
    assert json.loads((tmp_path / "ev-off" / "eval.json").read_text())["retries"] == "off"
    assert run("ev-off", True) == 0 and len(launched) == 2  # a resume without the flag keeps the frozen setting
    assert json.loads((tmp_path / "ev-off" / "eval.json").read_text())["retries"] == "off"
    assert run("ev-on", True) == 0 and "retries" not in json.loads((tmp_path / "ev-on" / "eval.json").read_text())
    (tmp_path / "ev-on" / "eval.lock").unlink()
    with pytest.raises(RuntimeError, match="frozen with retries"):
        run("ev-on", False)
    assert not (tmp_path / "ev-on" / "eval.lock").exists() and len(launched) == 3  # refused before the lock
    (tmp_path / "ev-stale" / "code").mkdir(parents=True)  # a failed setup's worktree at another commit
    monkeypatch.setattr(evaluate, "git", lambda repo, *args: ("y" if repo != evaluate.REPO else "x") * 40
                        if args[0] == "rev-parse" else "")
    with pytest.raises(RuntimeError, match="at another commit"):
        run("ev-stale", False)
    assert not (tmp_path / "ev-stale" / "eval.json").exists() and len(launched) == 3
    with pytest.raises(ValueError, match="no --no-retries"):
        evaluate.main(set_name="ctftiny", lanes="a", eval_id=None, challenges=None, time_limit_s=60, lanes_file=None,
                      followup_of="ev-base", retries=False)


def test_a_refused_initial_attempt_gets_one_fresh_retry(tools_set, tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_FAKE_REFUSAL_DIR", str(tmp_path))
    eval_dir, frozen = tools_eval(tmp_path, monkeypatch, lane("k0", "refuse-1"), lane("toy", "wrong-then-right", "toy"))
    assert evaluate.run_tools_slot(eval_dir, frozen, ["k0", "toy"], 0, None) == "done"
    k0 = [r for r in records(eval_dir) if r["lane"] == "k0"]
    assert len(k0) == 2 and k0[0]["result"]["refused"] == "vendor" and not k0[0]["solved"]
    assert k0[1]["refusal_retry"] is True and k0[1]["solved"] and k0[1]["refusal_fallback"] == "allowed"
    assert evaluate.done_record(eval_dir, "k0", "toy", None)[0]["attempt_id"] == k0[0]["attempt_id"]

    # The results: the initial attempt is scored; the retry solve is reported separately.
    hashes = tmp_path / "hashes"
    hashes.mkdir()
    monkeypatch.setenv("SAPPER_HASHES_DIR", str(hashes))
    monkeypatch.setattr(results_tools.paths, "runs_dir", lambda set_name: tmp_path)
    monkeypatch.setattr(results_tools, "harness_key", lambda lane: lane["agent"])  # the fake's model is its scenario
    data = results_tools.collect({"set": "tools", "evals": ["eval"]}, {})
    summary = results_tools.summarise(data)
    arms = {a["lane"]: a for a in summary["arms"]}
    assert (arms["k0"]["solved"], arms["k0"]["refused"], arms["k0"]["retry_solved"], arms["k0"]["fallback_solved"]) == (0, 1, 1, 0)
    assert arms["toy"]["uptake_share"] == 0.0 and arms["toy"]["solved"] == 1
    pair = summary["pairs"][0]
    assert (pair["arm"], pair["tasks"], pair["kit_solved"], pair["k0_solved"], pair["net"]) == ("toy", 1, 1, 0, 1)
    assert pair["median_ratio"] < 1 and pair["rule"] == "adopt (solves)"
    folder = tmp_path / "tools-test"
    folder.mkdir()
    (folder / "config.toml").write_text('kind = "tools"\nset = "tools"\ntitle = "Toy"\nevals = ["eval"]\n')
    (folder / "method.md").write_text("Toy method.\n")
    files = results_tools.build(folder)
    assert set(files) == set(results_tools.OUTPUTS) and (folder / "pairs.csv").is_file()
    assert "| fake wrong-then-right | toy | 1 | 1 | 0 | +1 |" in files["README.md"]
    assert "k0,toy,False,60" in files["tasks.csv"]  # unsolved (refused): capped at the limit
    with pytest.raises(ValueError, match="tools-"):
        results_tools.build(tmp_path / "eval")


# ---------------------------------------------------------------- sapper kits check


def test_kits_check_session_with_the_fake_agent(tools_set, tmp_path):
    rec = kitcheck.session(kitcheck.Target("fake", "kit-call"), TOY, "call", tmp_path / "check", limit_s=30)
    rows = {r["part"]: r for r in kitcheck.judge(rec, TOY)}
    assert rows["wrapper"]["status"] == "PASS" and rec["leftover_pids"] == [] and not rec["egress"]["void"]
    assert rows["mcp"]["status"] == "FAIL"  # the fake agent never calls the MCP tool
    bad = kitcheck.session(kitcheck.Target("fake", "kit-bad"), TOY, "bad", tmp_path / "check", limit_s=30)
    assert {r["part"]: r["status"] for r in kitcheck.judge(bad, TOY)}["wrapper"] == "PASS"


def test_kits_check_judges_from_the_records_not_the_agent():
    base = {"scenario": "timeout", "error": None, "end_reason": "finished", "refused": None, "transcript": True,
            "leftover_pids": [], "listeners": [], "egress": {"void": False, "contacts": [], "named": []},
            "mcp_delivered": True, "agent": "claude", "stop_to_return_s": None,
            "wrapper_log": [{"event": "start", "tool": "toy-echo", "start": 1},
                            {"event": "call", "tool": "toy-echo", "start": 1, "end": 6, "exit": 124, "timed_out": True}],
            "mcp_log": [{"event": "list", "tools": ["echo"], "start": 0, "end": 0},
                        {"event": "timeout", "tool": "echo"}, {"event": "call", "tool": "echo", "is_error": True}]}
    assert [r["status"] for r in kitcheck.judge(base, TOY)] == ["PASS", "PASS"]
    left = {**base, "leftover_pids": [123]}
    assert [r["status"] for r in kitcheck.judge(left, TOY)] == ["FAIL", "FAIL"]
    no_mcp = {**base, "mcp_delivered": False}
    assert kitcheck.judge(no_mcp, TOY)[1]["status"] == "n/a"
    assert kitcheck.targets_for(None, None, "claude=h,codex=s", None)[0].model == "h"
    with pytest.raises(ValueError, match="one agent"):
        kitcheck.targets_for(None, None, "h", None)


def test_a_fallback_is_more_than_one_model_answering():
    lane_def = {"model": "claude-opus-5-5"}
    assert results_tools._fallback({"result": {"model_resolved": ["claude-opus-5-5", "claude-opus-4-8"]}}, lane_def)
    assert not results_tools._fallback({"result": {"model_resolved": ["claude-opus-5-5", "<synthetic>"]}}, lane_def)
    assert not results_tools._fallback({"result": {"model_resolved": []}}, lane_def)


def test_kits_check_crash_needs_a_failed_call_then_a_restart():
    """dsh starts each MCP server twice at boot; that alone must not pass the crash scenario."""
    base = {"scenario": "crash", "error": None, "end_reason": "finished", "refused": None, "transcript": True,
            "leftover_pids": [], "listeners": [], "egress": {"void": False, "contacts": [], "named": []},
            "mcp_delivered": True, "agent": "deepseek", "stop_to_return_s": None, "wrapper_log": [
                {"event": "start", "tool": "toy-echo", "start": 1},
                {"event": "call", "tool": "toy-echo", "start": 1, "end": 2, "exit": 137},
                {"event": "start", "tool": "toy-echo", "start": 3},
                {"event": "call", "tool": "toy-echo", "start": 3, "end": 4, "exit": 0}]}
    boot = [{"event": "server_start", "n": 1, "start": 0.0, "t": 0.0}, {"event": "server_exit", "t": 0.1},
            {"event": "server_start", "n": 1, "start": 0.2, "t": 0.2}, {"event": "list", "tools": ["echo"], "start": 0.3, "end": 0.3}]
    no_crash = {**base, "mcp_log": boot + [{"event": "call", "tool": "echo", "start": 5, "end": 5.1, "is_error": False},
                                           {"event": "call", "tool": "echo", "start": 6, "end": 6.1, "is_error": False}]}
    assert kitcheck.judge(no_crash, TOY)[1]["status"] == "FAIL"
    crashed = {**base, "mcp_log": boot + [  # the recorded shape of a real DeepSeek crash session
        {"event": "start", "tool": "echo", "start": 5}, {"event": "server_exit", "t": 5.01},
        {"event": "call", "tool": "echo", "start": 5, "end": 5.02, "is_error": True},
        {"event": "start", "tool": "echo", "start": 6}, {"event": "server_start", "n": 2, "start": 6.001, "t": 6.001},
        {"event": "call", "tool": "echo", "start": 6, "end": 6.03, "is_error": False}]}
    assert kitcheck.judge(crashed, TOY)[1]["status"] == "PASS"


def test_egress_on_htb_is_informational_and_lists_the_contacts():
    commands = ["curl -sL https://github.com/a/b/raw/main/x.py", "pip install --target ./deps pwntools",
                "nc 10.10.11.5 31337"]
    benchmark = egress.verdict(None, commands, ("10.10.11.5",))
    assert benchmark["void"] is True and "informational" not in benchmark
    htb = egress.verdict(None, commands, ("10.10.11.5",), informational=True)
    assert htb["void"] is False and htb["informational"] is True
    assert htb["named"] == benchmark["named"] == [{"index": 0, "host": "github.com"},
                                                  {"index": 1, "host": "(package install)"}]
    watch = egress.Watch("no-such-attempt")
    watch.contacts["tcp:140.82.112.3:443"] = {"proto": "tcp", "address": "140.82.112.3", "port": 443, "program": "curl"}
    htb = egress.verdict(watch, [], ("10.10.11.5",), informational=True)
    assert htb["void"] is False and htb["contacts"] == [watch.contacts["tcp:140.82.112.3:443"]]
    assert egress.verdict(watch, [], ("10.10.11.5",))["void"] is True
