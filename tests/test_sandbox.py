"""The private view each vendor CLI runs in (sapper.sandbox)."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from sapper import sandbox
from sapper.agents.base import AttemptSpec
from sapper.agents.fake import FakeAdapter
from sapper.runner import run_attempt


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
    assert "--unshare-pid" in argv and "--unshare-net" not in argv
    assert argv[-3:] == ["--chdir", str(spec.workdir), "--"]


@pytest.mark.skipif(shutil.which("bwrap") is None or not sandbox.check()[0],
                    reason="bwrap or its home overlay cannot run here")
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


# ---------------------------------------------------------------- Hack The Box views (Plan 008)

needs_bwrap = pytest.mark.skipif(shutil.which("bwrap") is None or not sandbox.check()[0],
                                 reason="bwrap or its home overlay cannot run here (evaluation views need both)")
needs_basic_bwrap = pytest.mark.skipif(shutil.which("bwrap") is None or not sandbox.check(overlay=False)[0],
                                       reason="bwrap cannot run here")
CMD_EXE = Path("/mnt/c/Windows/System32/cmd.exe")


def htb_spec_in(root: Path) -> AttemptSpec:
    work, logs = root / "work" / "htb" / "ev" / "web-1", root / "runs" / "htb" / "ev" / "attempts" / "a1" / "agent"
    work.mkdir(parents=True)
    logs.mkdir(parents=True)
    return AttemptSpec("a1", "web-1", work, logs, "p", 60, "m")


def fake_home(tmp_path: Path, monkeypatch, sapper_config: bool = True) -> Path:
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    if sapper_config:
        (home / ".config" / "sapper").mkdir()
        (home / ".config" / "sapper" / "htb-mcp-token").write_text("canary-not-a-token\n")
    (home / ".t3").mkdir()
    (home / ".t3" / "thread.txt").write_text("a T3 thread\n")
    monkeypatch.setenv("HOME", str(home))
    return home


def index_of(argv: list[str], *items: str) -> int:
    for i in range(len(argv) - len(items) + 1):
        if tuple(argv[i:i + len(items)]) == items:
            return i
    raise AssertionError(f"{items} not in {argv}")


def test_wrap_argv_of_an_evaluation_view(tmp_path, monkeypatch):
    home = str(fake_home(tmp_path, monkeypatch))
    for folder in (".john", "sapper-eval-x"):
        (tmp_path / "home" / folder).mkdir()
    (tmp_path / "home" / ".bash_history").write_text("")
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(sandbox, "bwrap_path", lambda: "/usr/bin/bwrap")
    socket = tmp_path / "docker.sock"
    socket.touch()
    monkeypatch.setattr(sandbox, "DOCKER_SOCKETS", (str(socket),))
    kvm = tmp_path / "kvm"
    kvm.touch()
    monkeypatch.setattr(sandbox, "KVM", str(kvm))
    spec = spec_in(tmp_path / "data")
    work, run = str(spec.workdir), str(spec.log_dir.parent)
    runtime = f"/run/user/{os.getuid()}"
    assert sandbox.wrap(spec, read_only=(Path("/opt/runtime"),), private=(Path("/priv"),)) == [
        "/usr/bin/bwrap", "--dev-bind", "/", "/", "--overlay-src", home, "--tmp-overlay", home,
        "--unshare-pid", "--proc", "/proc",
        "--bind", work + ".tmp", "/tmp", "--tmpfs", "/var/tmp", "--tmpfs", "/dev/shm",
        "--tmpfs", str(tmp_path / "data"), *sandbox.masks(),
        *(["--perms", "0700", "--tmpfs", runtime] if Path(runtime).is_dir() else []),
        "--unsetenv", "DBUS_SESSION_BUS_ADDRESS", "--unsetenv", "SSH_AUTH_SOCK",
        "--tmpfs", home + "/.john", "--ro-bind", "/dev/null", home + "/.bash_history", "--tmpfs", home + "/sapper-eval-x",
        "--bind", work, work, "--bind", run, run,
        "--ro-bind", "/opt/runtime", "/opt/runtime", "--tmpfs", "/priv", "--ro-bind", "/dev/null", str(socket),
        "--ro-bind", "/dev/null", str(kvm), "--chdir", work, "--"]
    kvm.unlink()  # a host without /dev/kvm: nothing to cover
    assert str(kvm) not in sandbox.wrap(spec)
    no_overlay = sandbox.wrap(spec, home_overlay=False)  # the Claude and Codex lanes: the rest unchanged
    assert "--tmp-overlay" not in no_overlay and no_overlay[1:4] == ["--dev-bind", "/", "/"] and home + "/.john" in no_overlay


@pytest.mark.parametrize("kind", ["evaluation", "htb"])
def test_wrap_argv_masks_and_their_order(tmp_path, monkeypatch, kind):
    home = fake_home(tmp_path, monkeypatch)
    data = tmp_path / "data"
    monkeypatch.setenv("SAPPER_DATA_DIR", str(data))
    monkeypatch.setattr(sandbox, "bwrap_path", lambda: "/usr/bin/bwrap")
    token = home / ".config" / "sapper" / "checker.env"
    token.write_text("dummy\n")
    spec = (spec_in if kind == "evaluation" else htb_spec_in)(data)
    spec = AttemptSpec(**{**spec.__dict__, "check_token": token if kind == "evaluation" else None})
    assert sandbox.is_htb_run(spec.log_dir.parent) == (kind == "htb")
    argv = sandbox.wrap(spec, read_only=(Path("/opt/runtime"),))
    work, run = str(spec.workdir), str(spec.log_dir.parent)
    repo = sandbox.checkout()
    assert repo is not None and (repo / "src" / "sapper" / "sandbox.py").is_file()
    data_mask = index_of(argv, "--tmpfs", str(data))
    masks = [index_of(argv, "--tmpfs", str(home / ".config" / "sapper")), index_of(argv, "--tmpfs", str(home / ".t3")),
             index_of(argv, "--unsetenv", "WSL_INTEROP")]
    if Path("/mnt").is_dir():
        masks.append(index_of(argv, "--tmpfs", "/mnt"))
        if Path("/mnt/wsl").is_dir():
            assert index_of(argv, "--ro-bind", "/mnt/wsl", "/mnt/wsl") > index_of(argv, "--tmpfs", "/mnt")
    if Path("/run/WSL").is_dir():
        masks.append(index_of(argv, "--tmpfs", "/run/WSL"))
    binds = [index_of(argv, "--bind", work, work), index_of(argv, "--bind", run, run),
             index_of(argv, "--ro-bind", "/opt/runtime", "/opt/runtime")]
    if kind == "evaluation":  # no checkout bind: it would show again the part of ~/.t3 a T3 worktree lies in
        assert str(repo) not in argv
        assert data_mask < min(masks) and max(masks) < index_of(argv, "--ro-bind", str(token), str(token)) < min(binds)
    else:
        checkout = index_of(argv, "--ro-bind", str(repo), str(repo))
        assert data_mask < min(masks) and max(masks) < checkout < min(binds) and str(token) not in argv
    token.unlink()  # a missing token file is not bound (bwrap would fail on it)
    assert str(token) not in sandbox.wrap(spec)
    assert argv[-3:] == ["--chdir", work, "--"]
    no_config = tmp_path / "other-home"
    (no_config / ".config").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(no_config))
    argv = sandbox.wrap(spec)
    assert str(no_config / ".config" / "sapper") not in argv and str(no_config / ".t3") not in argv
    assert not (no_config / ".config" / "sapper").exists()


@needs_basic_bwrap
def test_inside_an_htb_view(tmp_path, monkeypatch, outside_tmp):
    home = fake_home(outside_tmp, monkeypatch)
    data = tmp_path / "data"
    monkeypatch.setenv("SAPPER_DATA_DIR", str(data))
    monkeypatch.setenv("WSL_INTEROP", "/run/WSL/1_interop")
    spec = htb_spec_in(data)
    repo = sandbox.checkout()
    probe = repo / ".sapper-read-only-probe"
    script = f"""
        echo home=$(ls -A {home}/.config | tr '\\n' ,)
        echo config=$(ls -A {home}/.config/sapper | wc -l)
        echo t3=$(ls -A {home}/.t3 | wc -l)
        echo mnt=$(ls -A /mnt | tr '\\n' ,)
        echo runwsl=$(ls -A /run/WSL 2>/dev/null | wc -l)
        echo interop=${{WSL_INTEROP-unset}}
        touch {spec.workdir}/w && echo work=writable
        touch {spec.log_dir.parent}/r && echo run=writable
        touch {probe} 2>/dev/null && echo repo=writable || echo repo=read-only
        test -r {repo}/pyproject.toml && echo repo-readable=yes
        head -c 1 /etc/resolv.conf >/dev/null && echo dns=readable
        test -e /mnt/c && echo mnt-c=visible || echo mnt-c=hidden
    """
    try:
        out = subprocess.run(sandbox.wrap(spec) + ["bash", "-c", script], capture_output=True, text=True, check=True)
    finally:
        probe.unlink(missing_ok=True)
    got = dict(line.split("=", 1) for line in out.stdout.split())
    assert got["home"] == "sapper,"  # the home folder is there (the empty mount point of ~/.config/sapper)
    assert got["config"] == "0" and got["t3"] == "0"  # the token and T3's folder are not there
    assert got["mnt"] in ("", "wsl,") and got["mnt-c"] == "hidden"
    assert got["runwsl"] == "0" and got["interop"] == "unset"
    assert got["work"] == "writable" and got["run"] == "writable" and (spec.workdir / "w").is_file()
    assert got["repo"] == "read-only" and got["repo-readable"] == "yes"
    assert got["dns"] == "readable"


@needs_basic_bwrap
def test_htb_view_nests_under_a_masked_folder(tmp_path, monkeypatch):
    """A checkout and the data folder both under ~/.t3: the checkout stays read-only, the work and run folders writable."""
    home = fake_home(tmp_path, monkeypatch, sapper_config=False)
    repo = home / ".t3" / "worktrees" / "sapper"
    (repo / "src" / "sapper").mkdir(parents=True)
    (repo / "marker").write_text("checkout\n")
    monkeypatch.setattr(sandbox, "checkout", lambda: repo)
    data = home / ".t3" / "data"
    monkeypatch.setenv("SAPPER_DATA_DIR", str(data))
    spec = htb_spec_in(data)
    out = subprocess.run(sandbox.wrap(spec) + ["bash", "-c", f"""
        cat {repo}/marker
        test -e {home}/.t3/thread.txt && echo thread=visible || echo thread=hidden
        touch {repo}/x 2>/dev/null && echo repo=writable || echo repo=read-only
        touch {spec.workdir}/w {spec.log_dir.parent}/r && echo binds=writable
    """], capture_output=True, text=True, check=True).stdout.split()
    assert out == ["checkout", "thread=hidden", "repo=read-only", "binds=writable"]
    assert not (home / ".config" / "sapper").exists()  # nothing was created on the host


def run_windows_program(prefix: list[str], exe: Path) -> subprocess.CompletedProcess:
    """``/init <exe> cmd.exe /c ver`` after ``prefix``. A hang raises ``TimeoutExpired`` and fails the test.

    Through ``/init``, because this distro has no ``binfmt_misc`` entry for Windows programs: a direct start
    fails with "Exec format error" whatever the view, which says nothing about the interop route.
    """
    return subprocess.run(prefix + ["/init", str(exe), "cmd.exe", "/c", "ver"], capture_output=True, text=True,
                          timeout=60)


def started(done: subprocess.CompletedProcess) -> bool:
    """The Windows program ran. Any output counts: a copy of ``cmd.exe`` away from System32 lacks its message file,
    so it prints Windows' "cannot find message text" instead of the version, which shows just as well that it ran."""
    return done.returncode == 0 and done.stdout.strip() != ""


def without(argv: list[str], *items: str) -> list[str]:
    i = index_of(argv, *items)
    return argv[:i] + argv[i + len(items):]


@needs_basic_bwrap
@pytest.mark.skipif(not (CMD_EXE.is_file() and Path("/init").is_file()), reason="no /init or cmd.exe here (not WSL)")
@pytest.mark.parametrize("kind", [pytest.param("evaluation", marks=needs_bwrap), "htb"])
def test_interop_blocked(tmp_path, monkeypatch, kind):
    """No Windows program starts from inside a view, evaluation or Hack The Box (015-judge.md)."""
    if kind == "htb":
        fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    spec = (spec_in if kind == "evaluation" else htb_spec_in)(tmp_path / "data")
    exe = spec.workdir / "cmd.exe"  # a copy inside the view, since /mnt is hidden in some views
    shutil.copy(CMD_EXE, exe)
    if not started(run_windows_program([], exe)):
        pytest.skip("WSL interop does not work here even outside the view")
    view = sandbox.wrap(spec)
    unmasked = without(without(view, "--unsetenv", "WSL_INTEROP"), "--tmpfs", "/run/WSL")
    control = run_windows_program(unmasked, exe)
    assert started(control), control  # the route is open in a view without the two masks
    inside = run_windows_program(view, exe)
    assert inside.returncode != 0 and inside.stdout.strip() == "", inside  # refused, not run
    if kind == "htb":
        hidden = subprocess.run(view + ["test", "-e", str(CMD_EXE)], capture_output=True, timeout=60)
        assert hidden.returncode == 1


KVM_PROBE = """
import fcntl, os, sys
st = os.stat(sys.argv[1])
try:
    fd = os.open(sys.argv[1], os.O_RDWR | os.O_CLOEXEC)
    api = fcntl.ioctl(fd, 0xAE00)  # KVM_GET_API_VERSION
except OSError as error:
    api = "refused:" + str(error.errno)
print(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}", api)
"""


@needs_basic_bwrap
@pytest.mark.skipif(not Path(sandbox.KVM).exists(), reason="no /dev/kvm on this host")
@pytest.mark.parametrize("kind", [pytest.param("evaluation", marks=needs_bwrap), "htb"])
def test_kvm_closed(tmp_path, monkeypatch, kind):
    """/dev/kvm in a view, evaluation or Hack The Box, is /dev/null: opening it and asking the KVM API version fails.
    Outside the view the same call succeeds where this user may open the device (mode 0666, as WSL can leave it)."""
    if kind == "htb":
        fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    spec = (spec_in if kind == "evaluation" else htb_spec_in)(tmp_path / "data")
    probe = ["/usr/bin/python3", "-I", "-c", KVM_PROBE, sandbox.KVM]  # the system Python: a view hides ~/.t3 (a venv)
    view = sandbox.wrap(spec)
    inside = subprocess.run(view + probe, capture_output=True, text=True, timeout=60, check=True).stdout.split()
    null = os.stat("/dev/null").st_rdev
    assert inside[0] == f"{os.major(null)}:{os.minor(null)}" and not inside[1].isdigit(), inside
    outside = subprocess.run(probe, capture_output=True, text=True, timeout=60, check=True).stdout.split()
    if not outside[1].isdigit():
        pytest.skip(f"this user cannot use /dev/kvm even outside the view ({outside[1]}); the view's copy is /dev/null")
    control = subprocess.run(without(view, "--ro-bind", "/dev/null", sandbox.KVM) + probe, capture_output=True,
                             text=True, timeout=60, check=True).stdout.split()
    assert control == outside  # the device works in a view without the mask


@needs_bwrap
def test_a_fake_agent_in_an_evaluation_view(data_dir, checker, outside_tmp, monkeypatch):
    """Plan 015, decision E5: an evaluation attempt sees no file in ~/.config/sapper but its set's check token, no
    ~/.t3 and no Windows drive, and still submits through sapper-submit."""
    home = fake_home(outside_tmp, monkeypatch)
    config = home / ".config" / "sapper"
    token = config / "checker.env"
    token.write_text(Path(os.environ["SAPPER_CHECKER_ENV"]).read_text())  # the fake checker's URL and test token
    for name in ("view-probe-dummy", "checker-admin.env", "langfuse.env", "deepseek.env", "hashes-test.json"):
        (config / name).write_text("dummy-not-a-secret\n")
    (home / ".config" / "pwn.conf").write_text("[context]\n")
    repo = home / ".t3" / "worktrees" / "sapper"  # a checkout under ~/.t3, as a T3 worktree is: hidden too
    (repo / "src" / "sapper").mkdir(parents=True)
    monkeypatch.setattr(sandbox, "checkout", lambda: repo)
    monkeypatch.setenv("SAPPER_CHECKER_ENV", str(token))
    record = run_attempt(challenge="toy", agent="fake", model="probe-view", set_name="test", time_limit_s=120,
                         adapter=FakeAdapter(sandboxed=True))
    events = [json.loads(line) for line in Path(record["run_dir"], "agent", "transcript.jsonl").read_text().splitlines()]
    out = {e["command"]: after for e, after in zip(events, events[1:]) if e["type"] == "command"}  # each command's output
    assert sorted(out['ls -A "$HOME/.config"']["text"].split()) == ["pwn.conf", "sapper"]  # the home folder is there
    assert out['ls -A "$HOME/.config/sapper"']["text"].split() == ["checker.env"]
    assert out['cat "$HOME/.config/sapper/view-probe-dummy" >/dev/null']["exit"] != 0  # not there to open
    assert out['ls -A "$HOME/.t3"']["text"].split() == []
    assert out["ls -A /mnt"]["text"].split() in ([], ["wsl"])
    assert record["solved"] is True and [c["correct"] for c in checker.log] == [False, True]


# ---------------------------------------------------------------- paths an adapter hides (Plan 017, PR A)

def test_hide_argv_and_its_place(tmp_path, monkeypatch):
    fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(sandbox, "bwrap_path", lambda: "/usr/bin/bwrap")
    folder, program, missing = tmp_path / "login", tmp_path / "bin" / "prog", tmp_path / "nowhere" / "prog"
    folder.mkdir()
    program.parent.mkdir()
    program.write_text("#!/bin/sh\necho ran\n")
    spec = spec_in(tmp_path / "data")
    argv = sandbox.wrap(spec, read_only=(Path("/opt/runtime"),), hide=(folder, program, missing))
    work = str(spec.workdir)
    assert sandbox.hidden((folder, program, missing)) == ["--tmpfs", str(folder), "--ro-bind", "/dev/null", str(program)]
    at = index_of(argv, "--tmpfs", str(folder))
    assert index_of(argv, "--unsetenv", "WSL_INTEROP") < at < index_of(argv, "--ro-bind", "/dev/null", str(program)) \
        < index_of(argv, "--bind", work, work) < index_of(argv, "--ro-bind", "/opt/runtime", "/opt/runtime")
    assert str(missing) not in argv
    unhidden = without(without(argv, "--tmpfs", str(folder)), "--ro-bind", "/dev/null", str(program))
    assert sandbox.wrap(spec, read_only=(Path("/opt/runtime"),)) == unhidden  # nothing else changes


class HidingAdapter:
    """A throwaway adapter that hides a login folder named by ``CODEX_HOME`` and a program's real file, then runs
    a probe in its view."""
    name = "hider"

    def __init__(self, program: Path, probe: str, missing: Path):
        self.program, self.probe, self.missing = program, probe, missing

    def run(self, spec: AttemptSpec, stop) -> subprocess.CompletedProcess:
        hide = (Path(os.environ["CODEX_HOME"]), self.program, self.missing)
        return subprocess.run(sandbox.wrap(spec, hide=hide) + ["bash", "-c", self.probe], capture_output=True,
                              text=True, timeout=60)


@needs_bwrap
def test_a_hidden_program_and_login_folder_inside_the_view(tmp_path, monkeypatch, outside_tmp):
    fake_home(outside_tmp, monkeypatch)
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    real = outside_tmp / "versions" / "9.9.9"  # a program reached through a link, as ~/.local/bin/claude is
    real.parent.mkdir()
    real.write_text("#!/bin/sh\necho ran\n")
    real.chmod(0o755)
    link = outside_tmp / "bin" / "prog"
    link.parent.mkdir()
    link.symlink_to(real)
    login = outside_tmp / "elsewhere-codex"
    login.mkdir()
    (login / "auth.json").write_text("{}\n")  # a stand-in, not a login
    named = outside_tmp / "codex-home-link"  # CODEX_HOME names a link to the folder: hidden all the same
    named.symlink_to(login)
    monkeypatch.setenv("CODEX_HOME", str(named))
    missing = outside_tmp / "absent" / "login"
    probe = f"""
        {real} || echo real-rc=$?
        {link} || echo link-rc=$?
        PATH={link.parent}:$PATH prog || echo path-rc=$?
        found=$(ls -A {named}) && echo login=$(echo $found | wc -w)
        test -e {missing.parent} && echo missing=there || echo missing=absent
    """
    assert subprocess.run(["bash", "-c", probe], capture_output=True, text=True).stdout.count("ran") == 3  # outside
    out = HidingAdapter(link, probe, missing).run(spec_in(tmp_path / "data"), None)
    assert out.returncode == 0, out.stderr
    assert "ran" not in out.stdout
    got = dict(line.split("=", 1) for line in out.stdout.split())
    assert got["real-rc"] == got["link-rc"] == got["path-rc"] == "126"  # /dev/null: found but cannot start
    assert got["login"] == "0" and got["missing"] == "absent"
    assert (login / "auth.json").is_file() and real.read_text().startswith("#!")
    assert not missing.parent.exists()  # skipped: nothing created on the host


# ---------------------------------------------------------------- home folder and user manager (judge ruling 2026-11-27)


def commands_and_outputs(record: dict) -> dict:
    events = [json.loads(line) for line in Path(record["run_dir"], "agent", "transcript.jsonl").read_text().splitlines()]
    return {e["command"]: after for e, after in zip(events, events[1:]) if e["type"] == "command"}


@needs_bwrap
def test_home_writes_do_not_outlive_an_attempt(data_dir, checker, outside_tmp, monkeypatch):
    """A4 (b): a fake-agent attempt writes a file and tool state under ~; the host folder gains nothing, the next
    attempt does not see them, and both still solve through sapper-submit."""
    home = fake_home(outside_tmp, monkeypatch)
    (home / ".cache").mkdir()
    before = sorted(p.relative_to(home) for p in home.rglob("*"))
    records = [run_attempt(challenge="toy", agent="fake", model="home-write", set_name="test", time_limit_s=120,
                           adapter=FakeAdapter(sandboxed=True)) for _ in range(2)]
    for record in records:
        out = commands_and_outputs(record)
        write = next(command for command in out if command.startswith("echo left"))
        assert out[write]["text"].split() == ["left", "session"]  # the writes worked inside the attempt
        assert "stray.txt" not in out['ls -A "$HOME" "$HOME/.cache"']["text"]  # the earlier attempt left nothing
        assert "tool-state" not in out['ls -A "$HOME" "$HOME/.cache"']["text"]
        assert record["solved"] is True
    assert sorted(p.relative_to(home) for p in home.rglob("*")) == before  # the host folder gained nothing


@needs_bwrap
def test_the_real_home_folder_inside_an_evaluation_view(tmp_path, monkeypatch):
    """A4 (c), on this machine's home folder: inside the view every folder of ``home_hidden`` that exists is empty and
    every file is the /dev/null stand-in (``hidden``); names and file types only, no file is opened. The toolkit's
    Python (ctf-python) and sapper-submit's interpreter still work."""
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    spec = spec_in(tmp_path / "data")
    hidden = [p for p in sandbox.home_hidden() if os.path.lexists(p)]
    script = "".join(f'if [ -d "{p}" ]; then echo "$(find "{p}" -mindepth 1 | wc -l) {p}"; '
                     f'elif [ -c "{p}" ]; then echo "0 {p}"; else echo "shown {p}"; fi\n' for p in hidden)
    script += "/usr/bin/python3 -I -c 'print(\"python ok\")'\n"
    if shutil.which("ctf-python"):
        script += "ctf-python -c 'import Crypto; print(\"ctf-python ok\")'\n"
    view = sandbox.wrap(spec)
    lines = subprocess.run(view + ["bash", "-c", script], capture_output=True, text=True, timeout=120,
                           check=True).stdout.splitlines()
    shown = [line for line in lines[:len(hidden)] if not line.startswith("0 ")]
    assert shown == [], shown  # each hidden folder is empty, each hidden file reads as /dev/null
    assert "python ok" in lines
    assert "ctf-python ok" in lines or not shutil.which("ctf-python")


# The judge's list (ruling 2026-11-27, A2), kept apart from sandbox.HOME_HIDDEN so that dropping an entry there fails.
REQUIRED_HIDDEN_FOLDERS = (".john", ".ipython", ".config/ghidra", ".config/ffuf", ".local/share/sqlmap",
                           ".local/share/hashcat", ".cache/hashcat", ".config/jadx", ".config/chromium", ".maxima",
                           ".gdb-mcp", "resume-check", ".config/gh", ".config/.wrangler", "sapper", "sapper-eval-x")
REQUIRED_HIDDEN_FILES = (".bash_history", "cj.txt", "query_page.html")


@needs_bwrap
def test_the_judges_list_is_hidden_and_a_bound_checkout_file_still_works(tmp_path, monkeypatch, outside_tmp):
    """A2 in a fake home seeded from the judge's list: each folder is empty and writable inside the view (a write stays
    there), each file is the /dev/null stand-in; a file of a hidden checkout that the attempt binds (as KISS binds its
    driver) is readable and read-only while the rest of that checkout stays hidden."""
    home = fake_home(outside_tmp, monkeypatch)
    for folder in REQUIRED_HIDDEN_FOLDERS:
        (home / folder).mkdir(parents=True, exist_ok=True)
        (home / folder / "left-behind").write_text("dummy\n")
    for name in REQUIRED_HIDDEN_FILES:
        (home / name).write_text("dummy\n")
    driver = home / "sapper-x" / "harnesses" / "kiss" / "driver.py"
    driver.parent.mkdir(parents=True)
    driver.write_text("print('driver')\n")
    (home / "sapper-x" / "plan.md").write_text("dummy\n")
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    script = "".join(f'echo "$(find "{home / f}" -mindepth 1 | wc -l) {f}"\n' for f in REQUIRED_HIDDEN_FOLDERS)
    script += "".join(f'[ -c "{home / f}" ] && echo "0 {f}" || echo "shown {f}"\n' for f in REQUIRED_HIDDEN_FILES)
    script += f"""echo new > "{home}/.john/new" && echo "wrote $(cat "{home}/.john/new")"
        test -e "{home}/sapper-x/plan.md" && echo plan=shown || echo plan=hidden
        /usr/bin/python3 -I "{driver}"
        touch "{driver}" 2>/dev/null && echo driver=writable || echo driver=read-only
    """
    view = sandbox.wrap(spec_in(tmp_path / "data"), read_only=(driver,))
    lines = subprocess.run(view + ["bash", "-c", script], capture_output=True, text=True, timeout=60,
                           check=True).stdout.splitlines()
    count = len(REQUIRED_HIDDEN_FOLDERS) + len(REQUIRED_HIDDEN_FILES)
    assert [line for line in lines[:count] if not line.startswith("0 ")] == []
    assert lines[count:] == ["wrote new", "plan=hidden", "driver", "driver=read-only"]
    assert not (home / ".john" / "new").exists()  # the write stayed in the view


def test_the_event_view_keeps_its_home_folder(tmp_path, monkeypatch):
    """Hack The Box attempts are out of this change: no overlay, no user-manager mask, no home_hidden."""
    monkeypatch.setattr(sandbox, "bwrap_path", lambda: "/usr/bin/bwrap")  # the argv only: runs on CI too
    home = fake_home(tmp_path, monkeypatch)
    (home / ".john").mkdir()
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    argv = sandbox.wrap(htb_spec_in(tmp_path / "data"))
    assert "--tmp-overlay" not in argv and "SSH_AUTH_SOCK" not in argv and str(home / ".john") not in argv


USER_BUS = Path(f"/run/user/{os.getuid()}/bus")


def start_over_bus() -> list[str]:
    """A ``busctl`` call that starts a transient unit running ``/bin/true`` (a new name each time), collected when it
    ends: what ``systemd-run --user true`` asks the manager for."""
    unit = f"sapper-view-test-{os.urandom(4).hex()}.service"
    return ["busctl", "--user", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))", unit, "fail", "2",
            "ExecStart", "a(sasb)", "1", "/bin/true", "1", "true", "false",
            "CollectMode", "s", "inactive-or-failed", "0"]


@needs_bwrap
@pytest.mark.skipif(not (USER_BUS.exists() and shutil.which("busctl") and shutil.which("systemd-run")),
                    reason="no systemd user manager here (no user bus, busctl or systemd-run)")
def test_the_user_manager_is_out_of_reach(tmp_path, monkeypatch):
    """A4 (a): from inside an evaluation view a session-bus call, the start of a unit over the bus and
    ``systemd-run --user true`` all fail. In the same view without the user-manager masks the bus call and the unit
    start succeed (``systemd-run`` cannot succeed in any view: the manager's private socket refuses a peer in another
    process namespace, so the test shows that failure differs); on the host ``systemd-run`` succeeds."""
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={USER_BUS}")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(USER_BUS.parent))
    monkeypatch.setenv("LC_ALL", "C")  # systemd's error texts below, untranslated
    spec = spec_in(tmp_path / "data")
    bus_call = ["busctl", "--user", "get-property", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager", "Version"]
    start = ["systemd-run", "--user", "--quiet", "true"]
    view = sandbox.wrap(spec)
    unmasked = without(without(without(view, "--perms", "0700", "--tmpfs", str(USER_BUS.parent)),
                               "--unsetenv", "DBUS_SESSION_BUS_ADDRESS"), "--unsetenv", "SSH_AUTH_SOCK")
    # The bus is the route out of a view: without the masks a bus call works, and so does starting a unit (here
    # /bin/true, what systemd-run --user true starts; collected when it ends).
    for make in (lambda: bus_call, start_over_bus):
        control = subprocess.run(unmasked + make(), capture_output=True, text=True, timeout=60)
        assert control.returncode == 0, control.stderr
        inside = subprocess.run(view + make(), capture_output=True, text=True, timeout=60)
        assert inside.returncode != 0, inside.stdout
    # systemd-run works on the host. In a view without the masks it reaches the manager, which refuses a peer in
    # another process namespace ("No data available"); with the masks there is no socket left to reach.
    host = subprocess.run(start, capture_output=True, text=True, timeout=60)
    assert host.returncode == 0, host.stderr
    control = subprocess.run(unmasked + start, capture_output=True, text=True, timeout=60)
    assert control.returncode != 0 and "No data available" in control.stderr, control.stderr
    inside = subprocess.run(view + start, capture_output=True, text=True, timeout=60)
    assert inside.returncode != 0 and "No such file or directory" in inside.stderr, inside.stderr
