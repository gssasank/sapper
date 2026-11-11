"""A private view for each attempt: the vendor CLI starts inside ``bwrap``.

Inside, the agent keeps everything it had before (the home folder with the CLIs' logins,
the toolkit, the network, the Windows drives under ``/mnt``), except:

- ``/tmp`` is the attempt's own folder, ``/srv/sapper/work/<id>.tmp``, kept afterwards;
  ``/var/tmp`` and ``/dev/shm`` are empty and private;
- the data folder (``/srv/sapper``) shows only the attempt's work folder and its run
  folder (``sapper-submit``, the transcript); other attempts, other evaluations and the
  prepared benchmarks (with their server env files) are not there;
- the Docker socket is replaced by ``/dev/null``;
- a private process list (``--unshare-pid``), so another attempt's working folder is not
  reachable through ``/proc/<pid>/cwd``.

The agent keeps its user id. Nothing here changes the prompt or the after-the-fact audit.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from . import paths
from .agents.base import AttemptSpec

BWRAP = "/usr/bin/bwrap"
DOCKER_SOCKETS = ("/run/docker.sock", "/var/run/docker.sock")  # usually one file: /var/run -> /run


def bwrap_path() -> str | None:
    return shutil.which("bwrap") or (BWRAP if Path(BWRAP).is_file() else None)


def tmp_dir(spec: AttemptSpec) -> Path:
    """The attempt's private ``/tmp``, beside its work folder."""
    return spec.workdir.with_name(spec.workdir.name + ".tmp")


def wrap(spec: AttemptSpec, read_only: tuple[Path, ...] = (), private: tuple[Path, ...] = ()) -> list[str]:
    """The ``bwrap`` argv to put in front of a vendor CLI's argv.

    ``read_only``: extra paths the CLI needs from inside the data folder (DeepSeek's
    runtime, which lives in the frozen code's environment), shown read-only.
    ``private``: folders shown empty and writable, discarded afterwards (Codex's sessions
    folder when its subagents are on: this attempt's session, and no earlier one).
    A tool-study attempt's kit (``spec.kit.read_only``: the kit folder, sapper's call recorders)
    is shown read-only too: under a frozen evaluation it lives inside the data folder.
    """
    bwrap = bwrap_path()
    if bwrap is None:
        raise RuntimeError("bwrap is not installed (apt install bubblewrap)")
    workdir, run_dir = spec.workdir, spec.log_dir.parent
    tmp = tmp_dir(spec)
    tmp.mkdir(mode=0o700, exist_ok=True)
    argv = [bwrap, "--dev-bind", "/", "/",
            "--unshare-pid", "--proc", "/proc",
            "--bind", str(tmp), "/tmp", "--tmpfs", "/var/tmp", "--tmpfs", "/dev/shm",
            "--tmpfs", str(paths.data_dir()),
            "--bind", str(workdir), str(workdir), "--bind", str(run_dir), str(run_dir)]
    for path in read_only + (spec.kit.read_only if spec.kit else ()):
        argv += ["--ro-bind", str(path), str(path)]
    for path in private:
        argv += ["--tmpfs", str(path)]
    for socket in sorted({str(Path(s).resolve()) for s in DOCKER_SOCKETS if Path(s).exists()}):
        argv += ["--ro-bind", "/dev/null", socket]
    return argv + ["--chdir", str(workdir), "--"]


def check() -> tuple[bool, str]:
    """For ``sapper doctor``: bwrap starts a command with the options ``wrap`` uses."""
    bwrap = bwrap_path()
    if bwrap is None:
        return False, "bwrap not found (sudo apt install bubblewrap)"
    try:
        done = subprocess.run([bwrap, "--dev-bind", "/", "/", "--unshare-pid", "--proc", "/proc",
                               "--tmpfs", "/tmp", "--", "true"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as error:
        return False, f"{bwrap}: {error}"
    if done.returncode != 0:
        return False, f"{bwrap} failed: {done.stderr.strip()[:200]}"
    version = subprocess.run([bwrap, "--version"], capture_output=True, text=True).stdout.strip()
    return True, version or bwrap
