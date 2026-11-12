"""The tool-uptake study (Plan 007): variant plumbing (proxy instructions, eager MCP, system placement),
the local receipt, the early stop, the schedule and the per-attempt analysis. Fake adapter, toy kit."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from sapper import kits, paths, uptake
from sapper.agents.base import AttemptSpec
from sapper.agents.claude import ClaudeAdapter, write_mcp_config
from sapper.agents.codex import CodexAdapter
from sapper.agents.deepseek import system_prompt_patch_text
from sapper.runner import run_attempt
from tests.test_tools import TOY, ProxyClient, tools_set  # noqa: F401  (tools_set is a fixture)

STUDY = uptake.load_study()


def spec_for(tmp_path, **options):
    spec, _ = kits.prepare(TOY, False, "a1", tmp_path / "kit", "a1", **options)
    return AttemptSpec("a1", "toy", tmp_path / "work", tmp_path / "logs", "p", 60, "m", kit=spec)


def test_proxy_adds_server_instructions_to_the_initialize_answer(tmp_path):
    text = tmp_path / "i.txt"
    text.write_text("Use load_executable first.\n")
    client = ProxyClient(tmp_path)
    client.proc.kill()
    client.proc.wait()
    command = [sys.executable, "-I", str(kits.PROXY), "--log", str(client.log), "--server", "toy", "--call-timeout", "30",
               "--output-cap", "20000", "--instructions", str(text), "--",
               sys.executable, "-I", str(TOY.dir / "mcp" / "toy_server.py")]
    client.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert client.request("initialize")["result"]["instructions"] == "Use load_executable first."
    client.notify("notifications/initialized")
    assert client.request("tools/call", {"name": "echo", "arguments": {"text": "hi"}})["result"]["content"][0]["text"] == "toy-echo: hi"
    assert client.close() == 0
    assert client.events("instructions")[0]["server_own"] is False


def test_without_the_option_the_initialize_answer_is_unchanged(tmp_path):
    client = ProxyClient(tmp_path)
    assert "instructions" not in client.request("initialize")["result"]
    assert client.close() == 0 and client.events("instructions") == []


def test_prepare_passes_the_variant_options_through(tmp_path):
    spec = spec_for(tmp_path, instructions="SYS", eager_mcp=True, mcp_instructions="MCP TEXT", record_programs=("sh",))
    assert spec.kit.instructions == "SYS" and spec.kit.eager_mcp is True
    args = spec.kit.mcp["args"]
    assert args[args.index("--instructions") + 1] == str(tmp_path / "kit" / "mcp-instructions.txt")
    assert args.index("--instructions") < args.index("--")
    assert (tmp_path / "kit" / "mcp-instructions.txt").read_text() == "MCP TEXT\n"
    stub = tmp_path / "kit" / "bin" / "sh"  # a recording stub for an installed program
    assert stub.is_file() and "--tool sh" in stub.read_text()
    out = subprocess.run([str(stub), "-c", "echo hi"], capture_output=True, text=True)
    assert out.stdout == "hi\n"
    rows = kits.read_log(tmp_path / "kit" / kits.WRAPPER_LOG)[0]
    assert [(r["event"], r["tool"]) for r in rows] == [("start", "sh"), ("call", "sh")] and rows[0]["help"] is False
    plain = spec_for(tmp_path / "plain")
    assert plain.kit.instructions is None and plain.kit.eager_mcp is False and "--instructions" not in plain.kit.mcp["args"]


def test_claude_eager_mcp_and_system_placement(tmp_path):
    spec = spec_for(tmp_path, instructions="CARD TEXT", eager_mcp=True)
    argv = ClaudeAdapter("claude").build_argv(spec)
    assert argv[argv.index("--append-system-prompt") + 1] == "CARD TEXT"
    write_mcp_config(spec)
    assert json.loads((spec.log_dir / "mcp-config.json").read_text())["mcpServers"]["toy"]["alwaysLoad"] is True
    plain = spec_for(tmp_path / "plain")
    assert "--append-system-prompt" not in ClaudeAdapter("claude").build_argv(plain)
    write_mcp_config(plain)
    assert "alwaysLoad" not in json.loads((plain.log_dir / "mcp-config.json").read_text())["mcpServers"]["toy"]


def test_codex_eager_mcp_and_developer_instructions(tmp_path):
    argv = CodexAdapter("codex").build_argv(spec_for(tmp_path, instructions='say "hi"\nnow', eager_mcp=True))
    values = [argv[i + 1] for i, a in enumerate(argv) if a == "-c"]
    assert 'features.code_mode.direct_only_tool_namespaces=["mcp__toy"]' in values
    assert 'developer_instructions="say \\"hi\\"\\nnow"' in values
    plain = CodexAdapter("codex").build_argv(spec_for(tmp_path / "plain"))
    assert not any(v.startswith(("features.code_mode", "developer_instructions")) for v in plain)


def test_deepseek_system_prompt_patch_is_yaml_with_the_default_persona():
    import yaml
    rows = yaml.safe_load(system_prompt_patch_text('Use "rsa-try" first.\nThen sage.'))
    assert rows == [{"id": "system-prompt", "config": {"personaPrefix":
                     'You are a helpful software engineer assistant.\n\nUse "rsa-try" first.\nThen sage.'}}]


@pytest.fixture
def uptake_set(tools_set):  # noqa: F811
    toy = tools_set / "benchmarks" / "uptake" / "toy"
    (toy / "files").mkdir(parents=True)
    (toy / "files" / "note.txt").write_text("nothing\n")
    (toy / "host").mkdir()
    (toy / "host" / "flag.sha256").write_text(hashlib.sha256(b"flag{this_is_not_the_flag}").hexdigest() + "\n")
    (toy / "challenge.json").write_text(json.dumps({"id": "toy", "name": "toy", "category": "misc", "description": "A toy."}))
    return tools_set


def test_the_uptake_set_gives_a_local_receipt_and_never_asks_the_checker(uptake_set, checker):
    before = len(checker.requests) if hasattr(checker, "requests") else None
    record = run_attempt(challenge="toy", agent="fake", model="wrong-then-right", set_name="uptake", kit="toy",
                         time_limit_s=8)
    rows = [json.loads(x) for x in Path(record["run_dir"], "submissions.jsonl").read_text().splitlines()]
    assert len(rows) == 2 and all(r["receipt"] == "local" and r["correct"] is None for r in rows)
    assert record["solved"] is None and record["stopped_by"] is None  # a receipt never stops or grades
    assert uptake.receipt_correct(record) is True  # the first receipt matches the host's hash
    if before is not None:
        assert len(checker.requests) == before


def test_stop_when_stops_the_attempt_at_the_first_target_call(uptake_set):
    def first_toy_call(run_dir):
        return "toy call" if uptake._wrapper_functional(run_dir, ("toy-echo",)) else None
    record = run_attempt(challenge="toy", agent="fake", model="kit-call-idle", set_name="uptake", kit="toy",
                         time_limit_s=60, stop_when=first_toy_call)
    assert record["stop_when"]["reason"] == "toy call" and record["result"]["end_reason"] == "stopped"
    assert record["phase_times"]["active"] < 30


def test_kits_off_the_kit_sets_and_on_ctftiny_are_refused(uptake_set):
    with pytest.raises(ValueError, match="tool study only"):
        run_attempt(challenge="toy", agent="fake", model="clean", set_name="test", stop_when=lambda d: None)
    ctftiny = uptake_set / "benchmarks" / "ctftiny"
    ctftiny.mkdir(parents=True)
    (ctftiny / "index.json").write_text(json.dumps({"ids": ["toy"]}))
    with pytest.raises(ValueError, match="never run on CTFTiny"):
        run_attempt(challenge="toy", agent="fake", model="clean", set_name="uptake", kit="toy")


def test_variant_settings_follow_the_plan():
    a = uptake.variant_settings(STUDY, "codex", "pwn", "A")
    assert a["card_override"] is None and "eager_mcp" not in a["kit_options"]
    b = uptake.variant_settings(STUDY, "claude", "pwn", "B")
    assert "mcp__pwndbg__load_executable" in b["card_override"] and "{mcp_names}" not in b["card_override"]
    c = uptake.variant_settings(STUDY, "codex", "pwn", "C")
    assert "mcp__pwndbg.load_executable" in c["card_override"] and c["kit_options"]["eager_mcp"] is True
    assert c["kit_options"]["mcp_instructions"].startswith("Live gdb+pwndbg session")
    d = uptake.variant_settings(STUDY, "deepseek", "pwn", "D")
    assert d["card_override"] == "" and "mcp__pwndbg__load_executable" in d["kit_options"]["instructions"]
    assert d["kit_options"]["eager_mcp"] is True
    cd = uptake.variant_settings(STUDY, "codex", "crypto", "D")  # K3 has no MCP server: placement only
    assert "rsa-try" in cd["kit_options"]["instructions"] and "eager_mcp" not in cd["kit_options"]
    assert cd["kit_options"]["record_programs"] == ("sage",)
    with pytest.raises(ValueError):
        uptake.variant_settings(STUDY, "codex", "crypto", "C")


def test_plan_interleaves_cells_and_shuffles_variants_per_task_block():
    cells = [uptake.parse_cell("codex:pwn:A,B,C,D:screen:4", STUDY), uptake.parse_cell("claude:crypto:B,D:screen:2", STUDY)]
    jobs = uptake.plan_jobs(cells, "seed", full_window=False)
    assert len(jobs) == 16 + 4 and [j["job"] for j in jobs] == list(range(20))
    codex = [j for j in jobs if j["harness"] == "codex"]
    for i in range(4):
        block = codex[4 * i:4 * i + 4]
        assert sorted(j["variant"] for j in block) == ["A", "B", "C", "D"] and len({j["task"] for j in block}) == 1
    assert jobs[0]["harness"] == "codex" and jobs[1]["harness"] == "claude"  # round-robin
    assert uptake.plan_jobs(cells, "seed", False) == jobs  # seeded
    with pytest.raises(ValueError):
        uptake.parse_cell("codex:pwn:A:nope:4", STUDY)


def test_analyse_reads_endpoints_from_the_recorders(tmp_path):
    run_dir = tmp_path / "run"
    (run_dir / "kit").mkdir(parents=True)
    t0 = 1000.0
    rows = [{"event": "start", "tool": "rsa-try", "start": t0 + 5, "help": True},
            {"event": "call", "tool": "rsa-try", "start": t0 + 5, "end": t0 + 6, "exit": 0},
            {"event": "start", "tool": "rsa-try", "start": t0 + 20, "help": False},
            {"event": "call", "tool": "rsa-try", "start": t0 + 20, "end": t0 + 50, "exit": 1}]
    (run_dir / "kit" / kits.WRAPPER_LOG).write_text("".join(json.dumps(r) + "\n" for r in rows))
    record = {"run_dir": str(run_dir), "deadline_at": t0 + 300, "time_limit_s": 300, "set": "dev",
              "kit": {"programs": {}, "mcp": {"calls": 0}}}
    out = uptake.analyse(record, "crypto")
    assert (out["started_s"], out["functional_s"], out["started"], out["functional"]) == (20.0, 50.0, True, True)
    rows = [{"event": "list", "tools": ["load_executable"]},
            {"event": "start", "tool": "load_executable", "start": t0 + 40},
            {"event": "call", "tool": "load_executable", "start": t0 + 40, "end": t0 + 41, "is_error": True},
            {"event": "start", "tool": "load_executable", "start": t0 + 60},
            {"event": "call", "tool": "load_executable", "start": t0 + 60, "end": t0 + 62, "is_error": False},
            {"event": "start", "tool": "context", "start": t0 + 70}]
    (run_dir / "kit" / kits.MCP_LOG).write_text("".join(json.dumps(r) + "\n" for r in rows))
    (run_dir / "kit" / kits.WRAPPER_LOG).write_text("")
    record["kit"] = {"programs": {"gdb": 2}, "mcp": {"calls": 3}}
    out = uptake.analyse(record, "pwn")
    assert (out["started_s"], out["functional_s"], out["mcp_calls_after_first"]) == (40.0, 62.0, 1)
    assert out["mcp_listed"] is True and out["raw_gdb_commands"] == 2 and out["dbg_calls"] == 0
    assert uptake.stop_condition("pwn")(run_dir) == "mcp call completed"


def test_summary_and_wilson(tmp_path):
    lines = [{"job": i, "harness": "codex", "category": "pwn", "variant": "C", "started": i < 9, "functional": i < 8,
              "started_s": 30 + i, "dbg_calls": 0, "raw_gdb_commands": 0, "mcp_calls_after_first": 2} for i in range(10)]
    (tmp_path / "results.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    text = uptake.summary(tmp_path)
    assert "| codex | pwn | C | 10 | 9/10 | 8/10 (49%–94%) | 34 |" in text
    lo, hi = uptake.wilson(8, 10)
    assert round(lo, 2) == 0.49 and round(hi, 2) == 0.94


def test_synthetic_instances_never_store_the_flag(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path))
    made = uptake.make_tasks()
    assert len(made) == 14
    folder = paths.benchmarks_dir("uptake") / "uptake-cry-s3"
    meta = json.loads((folder / "challenge.json").read_text())
    assert meta["category"] == "crypto" and set(meta["files"]) == {"key1.pem", "key2.pem", "message.enc.hex"}
    assert "shared" not in meta["name"] and (folder / "host" / "kind").read_text() == "shared\n"
    assert not list(folder.rglob("*flag{*")) and all("flag{" not in p.read_text() for p in (folder / "files").iterdir())
    assert uptake.make_tasks() == []  # existing tasks are kept unless --force


def test_public_pem_round_trips_through_the_toolkits_crypto():
    pem = uptake.public_pem(3233, 17)
    assert pem.startswith("-----BEGIN PUBLIC KEY-----")
    try:
        from Crypto.PublicKey import RSA
    except ImportError:
        pytest.skip("pycryptodome is not in the controller's environment")
    key = RSA.import_key(pem)
    assert (key.n, key.e) == (3233, 17)


def _write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


def test_success_exit_codes_are_per_tool_and_discovery_is_not_uptake(tmp_path):  # Sol r1 S1, S2
    rows = [{"event": "start", "tool": "sage", "start": 1.0, "help": False},
            {"event": "call", "tool": "sage", "start": 1.0, "end": 2.0, "exit": 1},       # a Sage exception
            {"event": "start", "tool": "rsa-try", "start": 3.0, "help": True},
            {"event": "call", "tool": "rsa-try", "start": 3.0, "end": 4.0, "exit": 0}]    # rsa-try --list
    _write(tmp_path / "kit" / kits.WRAPPER_LOG, rows)
    assert uptake._wrapper_functional(tmp_path, uptake.CRYPTO_TARGETS) == []
    _write(tmp_path / "kit" / kits.WRAPPER_LOG, rows + [
        {"event": "start", "tool": "rsa-try", "start": 5.0, "help": False},
        {"event": "call", "tool": "rsa-try", "start": 5.0, "end": 6.0, "exit": 1}])         # ran, found nothing
    assert [r["start"] for r in uptake._wrapper_functional(tmp_path, uptake.CRYPTO_TARGETS)] == [5.0]


def test_a_stdin_call_is_not_help_and_list_is(tmp_path):  # Sol r1 S2
    kits.prepare(TOY, False, "a1", tmp_path / "kit", "a1", record_programs=("sh",))
    subprocess.run([str(tmp_path / "kit" / "bin" / "sh")], input="true\n", text=True, check=True)
    subprocess.run([str(tmp_path / "kit" / "bin" / "toy-echo"), "--list"], capture_output=True)
    starts = [r for r in kits.read_log(tmp_path / "kit" / kits.WRAPPER_LOG)[0] if r["event"] == "start"]
    assert [(r["tool"], r["help"]) for r in starts] == [("sh", False), ("toy-echo", True)]


def test_a_debugger_error_in_normal_text_is_not_functional(tmp_path):  # Sol r1 S3
    _write(tmp_path / "kit" / kits.MCP_LOG, [
        {"event": "call", "tool": "load_executable", "start": 1, "end": 2, "is_error": False,
         "head": "/nope: No such file or directory."}])
    assert uptake.stop_condition("pwn")(tmp_path) is None
    _write(tmp_path / "kit" / kits.MCP_LOG, [  # Sol r2: a non-executable file (real server's answer text)
        {"event": "call", "tool": "load_executable", "start": 1, "end": 2, "is_error": False,
         "head": '"/etc/hostname": not in executable format: file format not recognized\nThere is no file loaded.'}])
    assert uptake.stop_condition("pwn")(tmp_path) is None
    _write(tmp_path / "kit" / kits.MCP_LOG, [
        {"event": "call", "tool": "load_executable", "start": 1, "end": 2, "is_error": False, "head": "Arch: amd64"}])
    assert uptake.stop_condition("pwn")(tmp_path) == "mcp call completed"
    spec = spec_for(tmp_path / "s", record_heads=True)
    assert spec.kit.mcp["env"]["SAPPER_KIT_CHECK"] == "1"
    assert uptake.variant_settings(STUDY, "codex", "pwn", "A")["kit_options"]["record_heads"] is True


def test_cancelling_stops_every_attempt_through_its_stop_check(tmp_path):  # Sol r1 S4
    import threading
    cancel = threading.Event()
    full = uptake._stop_when(None, cancel)
    screen = uptake._stop_when(lambda d: None, cancel)
    assert full(tmp_path) is None and screen(tmp_path) is None
    cancel.set()
    assert full(tmp_path) == "cancelled" and screen(tmp_path) == "cancelled"


def test_the_scheduler_cancels_and_resumes(uptake_set, tmp_path, monkeypatch):  # Sol r1 S4
    import threading
    study = {"time_limit_s": 30, "harness": {"h": {"agent": "fake", "model": "kit-call-idle", "max_parallel": 1}},
             "category": {"misc": {"kit": "toy", "set": "uptake", "screen": ["toy"], "variants": ["A"]}},
             "card": {"misc": "x"}, "mcp_instructions": {"misc": "y"}}
    monkeypatch.setattr(uptake, "load_study", lambda path=None: study)
    from sapper.agents.fake import FakeAdapter
    monkeypatch.setattr(uptake, "make_adapter", lambda spec: FakeAdapter())
    out = tmp_path / "study"
    timer = threading.Timer(4, lambda: __import__("_thread").interrupt_main())
    timer.start()
    assert uptake.run(out, ["h:misc:A:screen:1"], full_window=True, concurrency=1) == 130
    timer.cancel()
    assert not (out / "results.jsonl").exists() or (out / "results.jsonl").read_text() == ""
    attempts = list((out / "attempts").glob("*/attempt.json"))
    assert len(attempts) == 1 and json.loads(attempts[0].read_text())["stop_when"]["reason"] == "cancelled"


def test_a_claude_usage_limit_stops_every_claude_harness(uptake_set, tmp_path, monkeypatch):  # Sol r2 S5
    study = {"time_limit_s": 30, "harness": {"opus": {"agent": "claude", "model": "m", "max_parallel": 1},
                                             "mythos": {"agent": "claude", "model": "m", "max_parallel": 1}},
             "category": {"misc": {"kit": "toy", "set": "uptake", "screen": ["toy"], "variants": ["A"]}},
             "card": {"misc": "x"}, "mcp_instructions": {"misc": "y"}}
    monkeypatch.setattr(uptake, "load_study", lambda path=None: study)
    ran = []

    def fake_job(study, job, out, cancel=None):
        ran.append(job["harness"])
        return {**job, "end_reason": "rate_limited"}
    monkeypatch.setattr(uptake, "run_job", fake_job)
    out = tmp_path / "study"
    assert uptake.run(out, ["opus:misc:A:screen:2", "mythos:misc:A:screen:2"], full_window=True, concurrency=1) == 0
    lines = [json.loads(x) for x in (out / "results.jsonl").read_text().splitlines()]
    assert ran == ["opus"] and sum(bool(x.get("skipped")) for x in lines) == 3
