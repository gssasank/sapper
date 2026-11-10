"""Stopping an agent's processes, including ones that left its process group."""

from __future__ import annotations

import os
import signal
import subprocess
from pathlib import Path

MARKER = "SAPPER_ATTEMPT_ID"
GRACE_S = 5


def stop_group(proc: subprocess.Popen, grace_s: float = GRACE_S) -> None:
    """SIGTERM the process group led by ``proc``, then SIGKILL it after ``grace_s``.

    ``proc`` must have been started with ``start_new_session=True``.
    """
    for sig, wait in ((signal.SIGTERM, grace_s), (signal.SIGKILL, 2)):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=wait)
            break
        except subprocess.TimeoutExpired:
            continue
    try:  # The leader may be gone while children of the group remain.
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def marked(attempt_id: str) -> list[int]:
    """PIDs whose environment carries this attempt's marker (own processes only)."""
    needle = f"{MARKER}={attempt_id}\0".encode()
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            environ = (entry / "environ").read_bytes()
        except OSError:
            continue
        if needle in environ or environ.endswith(needle[:-1]):
            found.append(int(entry.name))
    return found


def kill_marked(attempt_id: str) -> list[int]:
    """SIGKILL every process carrying the marker; return their PIDs."""
    pids = marked(attempt_id)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    return pids
