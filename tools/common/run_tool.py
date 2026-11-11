"""Run one kit tool with a deadline and a cap on what reaches the agent, and log the call.

Every kit wrapper ends in ``exec python3 -I run_tool.py --name <tool> --timeout <s> -- <argv>``.
This script runs ``argv`` in the caller's process group (so whoever kills that group, the framework's
recorder or the attempt's end, reaches every process the tool started), kills the tool and all its
descendants at the deadline, passes on (as it comes) at
most ``--cap`` bytes of the combined output (the rest goes to a file whose path is printed),
and appends one JSON line per call to ``$SAPPER_TOOL_LOG`` when that variable is set:

    {"tool", "argv", "cwd", "start", "end", "exit", "timed_out", "out_bytes", "truncated", "error"}

Standard library only; runs on the system Python. Exit status: the tool's, or 124 on timeout.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def cache_dir() -> Path:
    root = os.environ.get("SAPPER_TOOL_CACHE") or os.path.join(tempfile.gettempdir(), "sapper-tools")
    path = Path(root)
    path.mkdir(parents=True, exist_ok=True)
    return path


def descendants(pid: int) -> list[int]:
    """Every live descendant of ``pid``, from /proc (children before their parent's later siblings)."""
    found, todo = [], [pid]
    while todo:
        current = todo.pop()
        for task in Path(f"/proc/{current}/task").glob("*"):
            try:
                kids = [int(k) for k in (task / "children").read_text().split()]
            except OSError:
                continue
            found += kids
            todo += kids
    return found


def kill_tree(pid: int) -> None:
    """SIGKILL ``pid`` and everything under it; the parent is stopped first so it cannot start more."""
    try:
        os.kill(pid, signal.SIGSTOP)
    except ProcessLookupError:
        return
    for target in [pid, *descendants(pid)]:
        try:
            os.kill(target, signal.SIGKILL)
        except ProcessLookupError:
            pass


def emit(data: bytes) -> bool:
    """Write to stdout; False once the reader has gone (e.g. `| head`): the tool still runs to its end."""
    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return True
    except BrokenPipeError:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())  # no second error when Python flushes stdout at exit
        return False


def log_call(record: dict) -> None:
    target = os.environ.get("SAPPER_TOOL_LOG")
    if not target:
        return
    try:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
    except OSError:
        pass  # logging must never break the tool


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--name", required=True)
    parser.add_argument("--timeout", type=float, required=True)
    parser.add_argument("--cap", type=int, default=16000)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    record = {"tool": args.name, "argv": command, "cwd": os.getcwd(), "start": time.time(), "end": None,
              "exit": None, "timed_out": False, "out_bytes": 0, "truncated": False, "error": None}
    out_dir = cache_dir() / "out"
    out_dir.mkdir(exist_ok=True)
    fd, out_name = tempfile.mkstemp(prefix=f"{args.name}-", suffix=".txt", dir=out_dir)
    code = 1
    try:
        with os.fdopen(fd, "wb") as out:
            try:
                proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL)
            except OSError as error:
                record["error"] = f"could not start: {error}"
                print(f"{args.name}: {record['error']}", file=sys.stderr)
                return 127
            # Output is passed on as it comes (up to the cap), so a slow tool shows progress at once; all of it
            # also goes to the file.
            deadline = time.monotonic() + args.timeout
            shown, last, reader_gone = 0, b"", False
            try:
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise subprocess.TimeoutExpired(command, args.timeout)
                    ready, _, _ = select.select([proc.stdout], [], [], min(left, 1.0))
                    if not ready:
                        continue
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    out.write(chunk)
                    if shown < args.cap and not reader_gone:
                        part = chunk[: args.cap - shown]
                        reader_gone = not emit(part)
                        shown += len(part)
                        last = part[-1:]
                code = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                record["timed_out"] = True
                kill_tree(proc.pid)
                proc.wait()
                code = 124
            except KeyboardInterrupt:
                kill_tree(proc.pid)
                proc.wait()
                record["error"] = "interrupted"
                code = 130
            finally:
                if proc.poll() is None:
                    kill_tree(proc.pid)
                    proc.wait()
                proc.stdout.close()
        data = Path(out_name).read_bytes()
        record["out_bytes"] = len(data)
        if shown and last != b"\n":
            emit(b"\n")
        if len(data) > args.cap:
            record["truncated"] = True
            emit(f"[{args.name}: output cut at {args.cap} of {len(data)} bytes; full output: {out_name}]\n".encode())
        else:
            os.unlink(out_name)
        if record["timed_out"]:
            emit(f"[{args.name}: stopped after {args.timeout:g} s (timeout)]\n".encode())
        if code and not record["error"]:
            record["error"] = "timeout" if record["timed_out"] else f"exit {code}"
        return code
    finally:
        record["exit"], record["end"] = code, time.time()
        log_call(record)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
