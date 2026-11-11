"""The kits' shared wrapper runner (tools/common/run_tool.py) and the libc build-ID reader."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
RUN_TOOL = TOOLS / "common" / "run_tool.py"


def run_tool(tmp_path, *args, cap=100, timeout=5):
    env = {"PATH": "/usr/bin:/bin", "SAPPER_TOOL_CACHE": str(tmp_path / "cache"), "SAPPER_TOOL_LOG": str(tmp_path / "log")}
    return subprocess.run([sys.executable, "-I", str(RUN_TOOL), "--name", "t", "--timeout", str(timeout), "--cap", str(cap),
                           "--", *args], capture_output=True, text=True, env=env, timeout=60)


def test_output_is_capped_and_kept(tmp_path):
    done = run_tool(tmp_path, sys.executable, "-c", "print('x' * 1000); raise SystemExit(3)")
    assert done.returncode == 3
    assert "output shown 100 of 1001 bytes" in done.stdout
    full = done.stdout.split("full output: ")[1].strip().rstrip("]")
    assert Path(full).read_text().startswith("x" * 1000)
    record = json.loads((tmp_path / "log").read_text())
    assert record["exit"] == 3 and record["truncated"] and record["out_bytes"] == 1001


def test_output_held_back_after_the_deadline_is_kept(tmp_path):
    """A reader that stalls past the deadline: what was not shown stays in the file, and the path is printed."""
    import time
    env = {"PATH": "/usr/bin:/bin", "SAPPER_TOOL_CACHE": str(tmp_path / "cache")}
    proc = subprocess.Popen([sys.executable, "-I", str(RUN_TOOL), "--name", "t", "--timeout", "0.5", "--cap",
                             "10000000", "--", sys.executable, "-c",
                             "import sys,time; sys.stdout.write('x'*300000); sys.stdout.flush(); time.sleep(30)"],
                            stdout=subprocess.PIPE, env=env)
    time.sleep(2)  # the wrapper is blocked on this full pipe while its deadline passes
    out = proc.communicate(timeout=60)[0].decode()
    assert proc.returncode == 124
    note = out.split("full output: ")[1].split("]")[0].strip()
    assert Path(note).stat().st_size > out.count("x") > 0  # kept, and holds more than was shown


def test_timeout_kills_the_process_group(tmp_path):
    done = run_tool(tmp_path, "sh", "-c", "sleep 30 & sleep 30", timeout=1)
    assert done.returncode == 124 and "timeout" in done.stdout
    assert json.loads((tmp_path / "log").read_text())["timed_out"]


def test_missing_program(tmp_path):
    assert run_tool(tmp_path, "/nonexistent/tool").returncode == 127


def test_build_id_reader():
    spec = importlib.util.spec_from_file_location("libcdb", TOOLS / "K2" / "lib" / "libcdb.py")
    libcdb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(libcdb)
    readelf = subprocess.run(["readelf", "-n", "/bin/sh"], capture_output=True, text=True).stdout
    expected = next((line.split()[-1] for line in readelf.splitlines() if "Build ID" in line), None)
    assert libcdb.build_id(Path("/bin/sh")) == expected
    assert libcdb.build_id_bytes(b"not an elf") is None


def test_kit_files_parse():
    import tomllib
    for kit in ("K1", "K2", "K3", "K4"):
        data = tomllib.loads((TOOLS / kit / "kit.toml").read_text())
        assert data["name"] == kit and data["card"].strip() and data["check"]["command"].split()[0] in {
            p.name for p in (TOOLS / kit / "bin").iterdir()}
