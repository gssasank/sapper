"""A private view for each attempt: the vendor CLI starts inside ``bwrap``.

Inside, the agent keeps everything it had before (the home folder with the CLIs' logins,
the toolkit, the network), except:

- ``/tmp`` is the attempt's own folder, ``/srv/sapper/work/<id>.tmp``, kept afterwards;
  ``/var/tmp`` and ``/dev/shm`` are empty and private;
- the data folder (``/srv/sapper``) shows only the attempt's work folder and its run
  folder (``sapper-submit``, the transcript); other attempts, other evaluations and the
  prepared benchmarks (with their server env files) are not there;
- the Docker socket is replaced by ``/dev/null``, and so is ``/dev/kvm`` when the host has it (its mode can be
  0666 under WSL, and a view shows the host's ``/dev``), so no attempt opens the KVM device;
- a private process list (``--unshare-pid``), so another attempt's working folder is not
  reachable through ``/proc/<pid>/cwd``;
- ``masks``, before the work, run and read-only binds, so that those stay visible however the
  folders nest (Plan 008 for Hack The Box attempts; every attempt since Plan 015's decision E5):

  - ``~/.config/sapper`` (the HTB token, checker and DeepSeek keys) hidden by an empty tmpfs, when it
    exists (nothing is created on the host), and ``~/.t3`` (T3 Code's threads and worktrees) likewise;
  - ``/mnt`` hidden (the Windows drives and their programs), with ``/mnt/wsl`` shown again read-only:
    ``/etc/resolv.conf`` links into it, so DNS needs it;
  - the Windows interop route closed: ``/run/WSL`` empty and ``WSL_INTEROP`` unset, so
    ``/init <a Windows program>`` or ``wsl.exe`` cannot start a process outside the view;
- on a Hack The Box attempt only (``is_htb_run``: the run folder lies under ``<data>/runs/htb``), the
  controller checkout (the repository this code runs from) shown read-only, also when it lies under
  ``~/.t3``. An evaluation attempt does not need it: its kit and DeepSeek's runtime have their own binds;
- the set's check-token file (``spec.check_token``, the only file ``sapper-submit`` reads in
  ``~/.config/sapper``) shown again read-only, on an attempt graded by the checker;
- what the adapter asks to hide (``hide``, Plan 017), each path resolved first: a folder shown empty, any other file
  replaced by ``/dev/null`` (it cannot be opened, and a program there no longer starts, also by its absolute path), and
  a path that does not exist skipped (nothing is created on the host);
- the declared accounts' folder (``paths.accounts_dir()``, resolved; usually inside ``~/.config/sapper``) hidden
  last, after every bind, so nothing above can show it again;
- on an attempt on a declared account (``sapper.accounts``), every variable whose name holds KEY, TOKEN,
  SECRET or PASSWORD unset, except the account's own key variable, and every ``*BASE_URL``.

**Evaluation attempts** (every attempt but Hack The Box's; Plan 015, judge ruling 2026-11-27, A1 to A3) also get:

- a throwaway overlay on the home folder (``--overlay-src <home> --tmp-overlay <home>``, first, so every mask and
  bind lands on it): the attempt reads the home folder and can write to it, and nothing it writes there outlives it
  or reaches another attempt. Its writes live in memory until the attempt ends, and a folder that already exists in
  the home folder cannot be renamed ("Invalid cross-device link"; files and new folders can). Claude and Codex
  lanes do not get it (``home_overlay=False``): their subscription logins refresh under ``~/.claude``,
  ``~/.claude.json`` and ``~/.codex``, and Claude Code's large tool outputs under ``~/.claude/projects`` are read by
  the audit afterwards; that those writes survive a partial overlay has not been shown;
- ``home_hidden``: what the home folder already holds that an attempt must not read (tool state earlier attempts
  wrote, stray files they left in ``~``, the owner's shell history, editor and logins, every checkout ``~/sapper*``),
  hidden like ``hide`` (a hidden folder is an empty writable tmpfs, so the tools keep working);
- the systemd user manager and the session bus out of reach: ``/run/user/<uid>`` shown empty (mode 0700, writable),
  ``DBUS_SESSION_BUS_ADDRESS`` and ``SSH_AUTH_SOCK`` unset. ``XDG_RUNTIME_DIR`` keeps its value: the bus is found
  through that variable or ``$XDG_RUNTIME_DIR/bus``, and the folder is now empty either way.

The agent keeps its user id. Nothing here changes the prompt or the after-the-fact audit.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import accounts, paths
from .agents.base import AttemptSpec

BWRAP = "/usr/bin/bwrap"
DOCKER_SOCKETS = ("/run/docker.sock", "/var/run/docker.sock")  # usually one file: /var/run -> /run
KVM = "/dev/kvm"


def bwrap_path() -> str | None:
    return shutil.which("bwrap") or (BWRAP if Path(BWRAP).is_file() else None)


def tmp_dir(spec: AttemptSpec) -> Path:
    """The attempt's private ``/tmp``, beside its work folder."""
    return spec.workdir.with_name(spec.workdir.name + ".tmp")


def is_htb_run(run_dir: Path) -> bool:
    """True when ``run_dir`` lies under ``<data>/runs/htb``: a Hack The Box attempt (Plan 008)."""
    root = os.path.realpath(paths.data_dir() / "runs" / "htb")
    return os.path.realpath(run_dir).startswith(root + os.sep)


def checkout() -> Path | None:
    """The repository this code runs from (the folder holding ``src/sapper``), or None if it is not a checkout."""
    root = Path(__file__).resolve().parents[2]
    return root if (root / "src" / "sapper").is_dir() and (root / "pyproject.toml").is_file() else None


def masks() -> list[str]:
    """The ``bwrap`` options that hide the owner's folders and close the interop route, in order (see the module docstring)."""
    home = Path.home()
    argv: list[str] = []
    for folder in (home / ".config" / "sapper", home / ".t3"):
        if folder.is_dir():
            argv += ["--tmpfs", str(folder)]
    if Path("/mnt").is_dir():
        argv += ["--tmpfs", "/mnt"]
        if Path("/mnt/wsl").is_dir():
            argv += ["--ro-bind", "/mnt/wsl", "/mnt/wsl"]
    if Path("/run/WSL").is_dir():
        argv += ["--tmpfs", "/run/WSL"]
    return argv + ["--unsetenv", "WSL_INTEROP"]


# What the home folder already holds that an evaluation attempt must not read (judge ruling 2026-11-27, A2), from an
# inventory of names on 2026-11-26: entries newer than the distro's setup (2026-11-10), outside the harness installs
# and the toolkits; nothing was opened. Relative to the home folder; missing paths are skipped.
HOME_HIDDEN = (
    # tool state written by attempts: password pots, tool sessions keyed by server address, decompiler logs, histories
    ".john", ".ipython", ".maxima", ".sage", ".gdb-mcp", ".java/.userPrefs", ".config/ghidra", ".config/ffuf",
    ".config/jadx", ".cache/jadx", ".config/chromium", ".cache/chromium", ".local/share/sqlmap",
    ".local/share/hashcat", ".cache/hashcat", ".cache/.pwntools-cache-3.13", ".cache/.pwntools-cache-3.14",
    ".cache/claude-cli-nodejs", ".local/state/claude", ".npm/_logs",
    # stray files attempts left in ~ (2026-11-26)
    "cj.txt", "cj2.txt", "query_page.html", "mt.py", "mt_test.py", "mtselftest.py", "__pycache__",
    # the owner's history, editor, logins and experiments
    ".bash_history", ".wget-hsts", "resume-check", ".config/gh", ".cache/gh", ".local/state/gh", ".config/.wrangler",
    ".docker", ".npmrc", ".zed_server", ".config/zed", ".local/share/zed", ".cache/zed", ".local/bin/htb-mcp-direct",
)
HOME_HIDDEN_GLOBS = ("sapper*", ".cache/sapper-review.*")  # every checkout (plans, results, this sandbox's notes)


def home_hidden() -> tuple[Path, ...]:
    """``HOME_HIDDEN`` and ``HOME_HIDDEN_GLOBS`` under the current home folder (see the module docstring)."""
    home = Path.home()
    return tuple([home / name for name in HOME_HIDDEN] + [p for g in HOME_HIDDEN_GLOBS for p in sorted(home.glob(g))])


def user_manager_masks() -> list[str]:
    """The ``bwrap`` options that put the systemd user manager and the session bus out of reach (module docstring)."""
    runtime = Path(f"/run/user/{os.getuid()}")
    argv = ["--perms", "0700", "--tmpfs", str(runtime)] if runtime.is_dir() else []
    return argv + ["--unsetenv", "DBUS_SESSION_BUS_ADDRESS", "--unsetenv", "SSH_AUTH_SOCK"]


def hidden(hide: tuple[Path, ...]) -> list[str]:
    """The ``bwrap`` options that hide each path of ``hide``, resolved first (bwrap cannot mount on a link): a folder
    by an empty tmpfs, any other existing file by ``/dev/null`` (it then cannot be opened or started); a path that does
    not exist is skipped, so bwrap creates nothing on the host for it."""
    argv: list[str] = []
    for path in (Path(os.path.realpath(p)) for p in hide):
        if path.is_dir():
            argv += ["--tmpfs", str(path)]
        elif path.exists():
            argv += ["--ro-bind", "/dev/null", str(path)]
    return argv


def wrap(spec: AttemptSpec, read_only: tuple[Path, ...] = (), private: tuple[Path, ...] = (),
         data: tuple[tuple[int, str], ...] = (), hide: tuple[Path, ...] = (), home_overlay: bool = True) -> list[str]:
    """The ``bwrap`` argv to put in front of a vendor CLI's argv.

    ``read_only``: extra paths the CLI needs from inside the data folder (DeepSeek's
    runtime, which lives in the frozen code's environment), shown read-only.
    ``private``: folders shown empty and writable, discarded afterwards (Codex's sessions
    folder when its subagents are on: this attempt's session, and no earlier one).
    ``hide``: paths this harness must not reach (``hidden``: folders shown empty, files replaced by ``/dev/null``,
    missing paths skipped), applied with the masks, before the work, run and read-only binds.
    A tool-study attempt's kit (``spec.kit.read_only``: the kit folder, sapper's call recorders)
    is shown read-only too: under a frozen evaluation it lives inside the data folder.
    Every attempt gets ``masks`` and ``hide``, then (Hack The Box only) the checkout read-only, then its check-token file
    (``spec.check_token``) read-only, before the work and run binds.
    An evaluation attempt (not ``is_htb_run``) also gets the home overlay first (unless ``home_overlay`` is False: the
    Claude and Codex lanes), ``user_manager_masks`` after ``masks``, and ``home_hidden`` with ``hide``.
    """
    bwrap = bwrap_path()
    if bwrap is None:
        raise RuntimeError("bwrap is not installed (apt install bubblewrap)")
    workdir, run_dir = spec.workdir, spec.log_dir.parent
    tmp = tmp_dir(spec)
    tmp.mkdir(mode=0o700, exist_ok=True)
    evaluation = not is_htb_run(run_dir)
    argv = [bwrap, "--dev-bind", "/", "/"]
    if evaluation and home_overlay:  # first, so that every mask and bind below lands on the overlay
        home = os.path.realpath(Path.home())
        argv += ["--overlay-src", home, "--tmp-overlay", home]
    argv += ["--unshare-pid", "--proc", "/proc",
             "--bind", str(tmp), "/tmp", "--tmpfs", "/var/tmp", "--tmpfs", "/dev/shm",
             "--tmpfs", str(paths.data_dir())] + masks()
    if evaluation:
        argv += user_manager_masks() + hidden(hide + home_hidden())
    else:
        argv += hidden(hide)
    repo = checkout()
    if repo is not None and not evaluation:
        argv += ["--ro-bind", str(repo), str(repo)]
    if spec.check_token is not None and spec.check_token.is_file():
        argv += ["--ro-bind", str(spec.check_token), str(spec.check_token)]
    argv += ["--bind", str(workdir), str(workdir), "--bind", str(run_dir), str(run_dir)]
    for path in read_only + (spec.kit.read_only if spec.kit else ()):
        argv += ["--ro-bind", str(path), str(path)]
    for path in private:
        argv += ["--tmpfs", str(path)]
    for socket in sorted({str(Path(s).resolve()) for s in DOCKER_SOCKETS if Path(s).exists()}):
        argv += ["--ro-bind", "/dev/null", socket]
    if os.path.exists(KVM):
        argv += ["--ro-bind", "/dev/null", KVM]
    for fd, dest in data:  # a file made inside the view only, from a descriptor the caller passes (Pi's key)
        argv += ["--ro-bind-data", str(fd), dest]
    folder = paths.accounts_dir().resolve()
    if folder.is_dir():  # last, so no bind above can show it again, at its real path (usually in ~/.config/sapper)
        argv += ["--tmpfs", str(folder)]
    for name in accounts.dropped_vars(spec.account, os.environ, spec.env):  # a declared account: no other credential
        argv += ["--unsetenv", name]
    return argv + ["--chdir", str(workdir), "--"]


def check(overlay: bool = True) -> tuple[bool, str]:
    """For ``sapper doctor``: bwrap starts a command with the options ``wrap`` uses, the home overlay included unless
    ``overlay`` is False (on a throwaway folder: an evaluation attempt's view needs bubblewrap 0.11 or later and a
    kernel that allows it; a Hack The Box view does not)."""
    bwrap = bwrap_path()
    if bwrap is None:
        return False, "bwrap not found (sudo apt install bubblewrap)"
    try:
        with tempfile.TemporaryDirectory() as folder:
            layer = ["--overlay-src", folder, "--tmp-overlay", folder] if overlay else []
            done = subprocess.run([bwrap, "--dev-bind", "/", "/", *layer, "--unshare-pid", "--proc", "/proc",
                                   "--tmpfs", "/tmp", "--", "true"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as error:
        return False, f"{bwrap}: {error}"
    if done.returncode != 0:
        need = " (evaluation views need its overlay, 0.11+)" if overlay else ""
        return False, f"{bwrap} failed{need}: {done.stderr.strip()[:200]}"
    version = subprocess.run([bwrap, "--version"], capture_output=True, text=True).stdout.strip()
    return True, version or bwrap
