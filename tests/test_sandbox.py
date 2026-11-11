"""The private view each vendor CLI runs in (sapper.sandbox)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from sapper import sandbox
from sapper.agents.base import AttemptSpec


def spec_in(root: Path) -> AttemptSpec:
    work, logs = root / "work" / "a1", root / "runs" / "dev" / "a1" / "agent"
    work.mkdir(parents=True)
    logs.mkdir(parents=True)
    return AttemptSpec("a1", "toy", work, logs, "p", 60, "m")


def test_wrap_hides_the_data_folder_but_its_own_folders(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(sandbox, "bwrap_path", lambda: "/usr/bin/bwrap")
    spec = spec_in(tmp_path)
    argv = sandbox.wrap(spec, read_only=(Path("/opt/runtime"),))
    pairs = [tuple(argv[i:i + 3]) for i in range(len(argv) - 2)]
    assert ("--bind", str(tmp_path / "work" / "a1.tmp"), "/tmp") in pairs and (tmp_path / "work" / "a1.tmp").is_dir()
    assert argv[argv.index("--tmpfs", argv.index("/tmp")) + 1] == "/var/tmp" and "/dev/shm" in argv
    hide = argv.index(str(tmp_path))
    assert argv[hide - 1] == "--tmpfs"
    assert ("--bind", str(spec.workdir), str(spec.workdir)) in pairs
    assert ("--bind", str(spec.log_dir.parent), str(spec.log_dir.parent)) in pairs
    assert min(pairs.index(("--bind", str(spec.workdir), str(spec.workdir))),
               pairs.index(("--bind", str(spec.log_dir.parent), str(spec.log_dir.parent)))) > hide
    assert ("--ro-bind", "/opt/runtime", "/opt/runtime") in pairs
    assert "--unshare-pid" in argv and "--unshare-net" not in argv and "/mnt" not in argv
    assert argv[-3:] == ["--chdir", str(spec.workdir), "--"]


@pytest.mark.skipif(shutil.which("bwrap") is None or not sandbox.check()[0], reason="bwrap cannot run here")
def test_inside_the_view(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    spec = spec_in(tmp_path / "data")
    (tmp_path / "data" / "work" / "other").mkdir()
    (tmp_path / "data" / "benchmarks").mkdir()
    out = subprocess.run(sandbox.wrap(spec) + ["bash", "-c", f"""
        touch /tmp/mine; ls -A {tmp_path / 'data' / 'work'}; ls {tmp_path / 'data' / 'benchmarks'} 2>/dev/null || echo no-benchmarks
        pwd; ls /proc | grep -c '^[0-9]'"""], capture_output=True, text=True, check=True).stdout.split()
    assert out[0] == "a1" and out[1] == "no-benchmarks" and out[2] == str(spec.workdir) and int(out[3]) < 10
    assert (tmp_path / "data" / "work" / "a1.tmp" / "mine").is_file()
