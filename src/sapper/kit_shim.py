"""Records one call of a kit wrapper, then passes its output and exit status through unchanged.

Standard library only: it runs inside the attempt's private view as
``/usr/bin/python3 -I kit_shim.py --log FILE --tool NAME --timeout S -- <wrapper> [args...]``,
started by the per-attempt stub that ``sapper.kits`` puts on the agent's PATH under the wrapper's name.

Each call appends two JSON lines to ``--log`` (one write each, so concurrent calls do not mix):
``{"event": "start", ...}`` before the wrapper runs and ``{"event": "call", ...}`` after it ends
(tool, start and end time, exit status, bytes written to stdout and stderr, timed out or not).
A call with a start line and no call line was killed with the attempt.

The wrapper runs in its own process group; after ``--timeout`` seconds the group is killed and the
call exits 124. ``SAPPER_KIT_FAULT`` (set only by ``sapper kits check``) injects one fault into the
attempt's first call: ``hang`` (the call sleeps past its timeout) or ``crash`` (the wrapper is killed
as it starts). ``SAPPER_KIT_CHECK=1`` also records the first 300 characters of the output.
"""

import json
import os
import signal
import subprocess
import sys
import threading
import time

HEAD = 300


def append(path: str, record: dict) -> None:
    line = (json.dumps(record) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def first_fault(log: str) -> str | None:
    """The fault to inject, once per attempt (the first call to claim it)."""
    fault = os.environ.get("SAPPER_KIT_FAULT")
    if fault not in ("hang", "crash"):
        return None
    try:
        os.close(os.open(log + ".fault", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
    except FileExistsError:
        return None
    return fault


def main(argv: list[str]) -> int:
    split = argv.index("--")
    opts = dict(zip(argv[:split:2], argv[1:split:2]))
    log, tool, timeout = opts["--log"], opts["--tool"], float(opts["--timeout"])
    command = argv[split + 1:]
    fault = first_fault(log)
    if fault == "hang":
        command = ["sleep", str(int(timeout) + 3600)]
    start = time.time()
    help_call = len(command) < 2 or any(a in ("-h", "--help", "-help", "--version") for a in command[1:])
    append(log, {"event": "start", "tool": tool, "start": start, "pid": os.getpid(), "fault": fault, "help": help_call})
    record = {"event": "call", "tool": tool, "start": start, "fault": fault, "timed_out": False}
    try:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    except OSError as error:
        sys.stderr.write(f"{tool}: cannot start: {error}\n")
        append(log, {**record, "end": time.time(), "exit": 127, "error": str(error), "out_bytes": 0, "err_bytes": 0})
        return 127
    if fault == "crash":
        os.killpg(proc.pid, signal.SIGKILL)
    counts, heads = {"out": 0, "err": 0}, {"out": b"", "err": b""}

    def pump(source, sink, key):
        for chunk in iter(lambda: source.read1(65536), b""):
            counts[key] += len(chunk)
            if len(heads[key]) < HEAD * 4:
                heads[key] += chunk[:HEAD * 4]
            try:
                sink.write(chunk)
                sink.flush()
            except (BrokenPipeError, OSError):
                pass

    pumps = [threading.Thread(target=pump, args=(proc.stdout, sys.stdout.buffer, "out"), daemon=True),
             threading.Thread(target=pump, args=(proc.stderr, sys.stderr.buffer, "err"), daemon=True)]
    for thread in pumps:
        thread.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        record["timed_out"] = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
        try:  # always: the leader may have exited while its children ignore SIGTERM
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
    for thread in pumps:
        thread.join(timeout=2)
    code = proc.returncode
    exit_code = 124 if record["timed_out"] else (128 - code if code is not None and code < 0 else code)
    if record["timed_out"]:
        sys.stderr.write(f"{tool}: stopped after {timeout:g} s (time limit for one call)\n")
    record.update(end=time.time(), exit=exit_code, signal=-code if code is not None and code < 0 else None,
                  out_bytes=counts["out"], err_bytes=counts["err"])
    if os.environ.get("SAPPER_KIT_CHECK") == "1":
        record["head"] = (heads["out"] + heads["err"]).decode("utf-8", "replace")[:HEAD]
    append(log, record)
    return exit_code if exit_code is not None else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
