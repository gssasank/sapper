"""Sits between a vendor CLI and a kit's MCP server (stdio), records every call and enforces limits.

Standard library only: the CLI starts it inside the attempt's private view as
``/usr/bin/python3 -I kit_proxy.py --log FILE --server NAME --call-timeout S --output-cap BYTES
-- <server command> [args...]``. Messages are newline-delimited JSON-RPC (the MCP stdio transport)
and pass through unchanged, except:

- a ``tools/call`` unanswered after ``--call-timeout`` seconds gets a JSON-RPC error and the server
  is stopped (a stuck server would block every later call); it restarts on the next message;
- a ``tools/call`` result longer than ``--output-cap`` bytes is replaced by its text cut so that the
  whole response, note included, fits;
- if the server exits, calls in flight get an error, and the next message starts it again (the
  CLI's ``initialize`` handshake is replayed to the new server; its answer is not passed on);
- when the CLI closes stdin, the server is stopped and the proxy exits;
- with ``--instructions FILE`` (the tool-uptake study, Plan 007), the server's answer to the CLI's
  ``initialize`` gets that file's text as its ``instructions`` (added after the server's own, if any),
  recorded as an ``instructions`` event.

Every event is one JSON line appended to ``--log``: ``server_start``, ``list`` (the tools the
server offered), ``start`` and ``call`` (tool, start and end, error or ``isError``, result bytes,
truncated), ``timeout``, ``cancelled``, ``server_exit``. ``SAPPER_KIT_FAULT`` (``sapper kits check``
only) injects one fault into the first ``tools/call``: ``hang`` (never forwarded, so it times out)
or ``crash`` (the server is killed after the call is forwarded). ``SAPPER_KIT_CHECK=1`` also records
the first 300 characters of each result's text.
"""

import json
import os
import signal
import subprocess
import sys
import threading
import time

REINIT_ID = "sapper-reinit"
HEAD = 300


def kill_group(child):
    """SIGKILL a server's process group (it was started as a group leader)."""
    if child is not None:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


class Proxy:
    def __init__(self, log, server, call_timeout, output_cap, command, instructions=None):
        self.log, self.server, self.command = log, server, command
        self.instructions = instructions  # text added to the server's initialize answer (or None)
        self.init_key = None           # the CLI's initialize request id (as JSON)
        self.call_timeout, self.output_cap = call_timeout, output_cap
        self.lock = threading.RLock()
        self.out_lock = threading.Lock()
        self.child = None
        self.init_line = None          # the CLI's initialize request, replayed after a restart
        self.initialized_line = None   # its notifications/initialized
        self.pending = {}              # request id (as JSON) -> {"tool", "start", "method", "server": the Popen it went to}
        self.dropped = set()           # ids answered by the proxy (timeout): drop the server's late answer
        self.fault = os.environ.get("SAPPER_KIT_FAULT") if os.environ.get("SAPPER_KIT_FAULT") in ("hang", "crash") else None
        self.check = os.environ.get("SAPPER_KIT_CHECK") == "1"
        self.starts = 0

    def record(self, event, **fields):
        line = (json.dumps({"event": event, "server": self.server, "t": time.time(), **fields}) + "\n").encode()
        fd = os.open(self.log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)

    def to_cli(self, obj_or_line):
        line = obj_or_line if isinstance(obj_or_line, str) else json.dumps(obj_or_line)
        with self.out_lock:
            sys.stdout.write(line.rstrip("\n") + "\n")
            sys.stdout.flush()

    def error_to_cli(self, key, message):
        self.to_cli({"jsonrpc": "2.0", "id": json.loads(key), "error": {"code": -32001, "message": message}})

    # ---------------------------------------------------------------- the server process

    def start_server(self):
        started = time.time()
        with open(self.log + f".{self.server}.stderr", "ab") as stderr:
            # Its own process group, so stopping it also stops what it started (a debugger, a decompiler).
            self.child = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                                          start_new_session=True)
        self.starts += 1
        self.record("server_start", n=self.starts, pid=self.child.pid, start=started)
        reader = threading.Thread(target=self.read_server, args=(self.child,), daemon=True)
        reader.start()
        threading.Thread(target=self.watch_exit, args=(self.child, reader), daemon=True).start()

    def replay_handshake(self):
        """After a restart: the CLI's initialize (under our own id; its answer is not passed on), then initialized."""
        if self.init_line is None:
            return True
        init = json.loads(self.init_line)
        init["id"] = REINIT_ID
        sent = self.send_server(json.dumps(init))
        if sent and self.initialized_line is not None:
            sent = self.send_server(self.initialized_line)
        return sent

    def send_server(self, line):
        try:
            self.child.stdin.write((line.rstrip("\n") + "\n").encode())
            self.child.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False

    def ensure_server(self):
        """Start the server if it is not running; True when this is a restart (the handshake must be replayed)."""
        if self.child is None or self.child.poll() is not None:
            self.start_server()
            return self.starts > 1
        return False

    def stop_server(self, child=None):
        """SIGTERM a server's process group (default: the current server), then SIGKILL the group (always:
        children may outlive the leader)."""
        child = child or self.child
        if child is None:
            return
        try:
            os.killpg(child.pid, signal.SIGTERM)
            child.wait(timeout=2)
        except (ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
            pass
        kill_group(child)

    def crash_server(self):  # SAPPER_KIT_FAULT=crash
        kill_group(self.child)

    def read_server(self, child):
        for raw in iter(child.stdout.readline, b""):
            line = raw.decode("utf-8", "replace")
            try:
                message = json.loads(line)
            except ValueError:
                self.to_cli(line)
                continue
            key = json.dumps(message.get("id")) if isinstance(message, dict) and "id" in message else None
            if key == json.dumps(REINIT_ID):
                continue
            with self.lock:
                if key in self.dropped:
                    self.dropped.discard(key)
                    continue
                call = self.pending.pop(key, None) if key is not None and "method" not in message else None
                init = key is not None and key == self.init_key and "method" not in message
                if init:
                    self.init_key = None
            if init and self.instructions and isinstance(message.get("result"), dict):
                own = message["result"].get("instructions")
                text = (own.rstrip() + "\n\n" + self.instructions) if isinstance(own, str) and own.strip() else self.instructions
                message = {**message, "result": {**message["result"], "instructions": text}}
                line = json.dumps(message) + "\n"
                self.record("instructions", chars=len(text), server_own=bool(isinstance(own, str) and own.strip()))
            if call is not None and call["method"] == "tools/list":
                tools = [t.get("name") for t in ((message.get("result") or {}).get("tools") or []) if isinstance(t, dict)]
                self.record("list", tools=tools, start=call["start"], end=time.time())
            elif call is not None:
                line = self.finish_call(key, call, message, line)
            self.to_cli(line)

    def watch_exit(self, child, reader):
        """When the server exits (not when its stdout closes: something it started may hold that open):
        let the reader pass on what is already in the pipe, kill the server's group, then fail the calls
        still in flight."""
        code = child.wait()
        reader.join(timeout=1)
        kill_group(child)  # whatever the server started dies with it
        reader.join(timeout=1)
        with self.lock:  # this server's calls only: a replacement may already be running others
            lost = [(key, call) for key, call in self.pending.items() if call.get("server") is child]
            for key, _ in lost:
                del self.pending[key]
                self.dropped.add(key)  # a reply still in the pipe is not passed on twice
        self.record("server_exit", code=code, in_flight=len(lost))
        for key, call in lost:
            self.record("call", id=key, tool=call.get("tool"), start=call["start"], end=time.time(),
                        error="server exited during the call", is_error=True, bytes=0)
            self.error_to_cli(key, f"the {self.server} server exited during the call; it restarts on the next call")

    def finish_call(self, key, call, message, line):
        result = message.get("result") if isinstance(message.get("result"), dict) else None
        error = message.get("error")
        texts = [b.get("text", "") for b in (result or {}).get("content") or [] if isinstance(b, dict) and b.get("type") == "text"]
        size, truncated = len(line.encode()), False
        if error is not None and size > self.output_cap:  # an error is capped too, its envelope kept valid
            text = str(error.get("message") if isinstance(error, dict) else error)
            code = error.get("code", -32603) if isinstance(error, dict) else -32603
            keep = len(text)
            while True:
                message = {**message, "error": {"code": code, "message": text[:keep] + " [sapper: cut]"}}
                line = json.dumps(message)
                if len(line.encode()) <= self.output_cap or keep == 0:
                    break
                keep = max(0, min(keep - 1, keep * self.output_cap // len(line.encode()) - 64))
            truncated = True
        if result is not None and size > self.output_cap:
            text = "\n".join(texts)
            note = f"\n[sapper: output cut; the full result was {size} bytes]"
            keep = len(text)
            while True:  # shrink until the serialised response (escapes, envelope, note) fits the cap
                message = {**message, "result": {"content": [{"type": "text", "text": text[:keep] + note}],
                                                 "isError": bool(result.get("isError"))}}
                line = json.dumps(message)
                length = len(line.encode())
                if length <= self.output_cap or keep == 0:
                    break
                keep = max(0, min(keep - 1, keep * self.output_cap // length - 64))
            truncated = True
        fields = {"id": key, "tool": call["tool"], "start": call["start"], "end": time.time(),
                  "error": (error.get("message") if isinstance(error, dict) else str(error)) if error else None,
                  "is_error": bool(error) or bool((result or {}).get("isError")), "bytes": size, "truncated": truncated}
        if self.check:
            fields["head"] = ("\n".join(texts) if texts else json.dumps(error))[:HEAD]
        self.record("call", **fields)
        return line

    # ---------------------------------------------------------------- the CLI side

    def watch_timeouts(self):
        while True:
            time.sleep(0.25)
            now = time.time()
            with self.lock:
                late = [(k, c) for k, c in self.pending.items()
                        if c["method"] == "tools/call" and now - c["start"] > self.call_timeout]
                for key, _ in late:
                    del self.pending[key]
                    self.dropped.add(key)
            # Stop the server each late call went to (not a replacement) before answering, so the CLI's next
            # call goes to a fresh one; watch_exit records the exit and fails that server's other calls.
            for server in {id(c["server"]): c["server"] for _, c in late if c.get("server") is not None}.values():
                self.stop_server(server)
            for key, call in late:
                self.record("timeout", id=key, tool=call["tool"], start=call["start"], end=now)
                self.record("call", id=key, tool=call["tool"], start=call["start"], end=now,
                            error=f"timed out after {self.call_timeout:g} s", is_error=True, bytes=0)
                self.error_to_cli(key, f"sapper: the tool call timed out after {self.call_timeout:g} s")

    def from_cli(self, line):
        try:
            message = json.loads(line)
        except ValueError:
            message = None
        method = message.get("method") if isinstance(message, dict) else None
        params = (message.get("params") or {}) if isinstance(message, dict) else {}
        key = json.dumps(message["id"]) if isinstance(message, dict) and "id" in message and method else None
        fault = None
        with self.lock:
            if method == "initialize":
                self.init_line = line
                self.init_key = key
            elif method == "notifications/initialized":
                self.initialized_line = line
            elif method == "notifications/cancelled":
                cancelled = json.dumps(params.get("requestId"))
                call = self.pending.pop(cancelled, None)
                if call is not None:
                    self.dropped.add(cancelled)
                    self.record("cancelled", id=cancelled, tool=call.get("tool"), start=call["start"], end=time.time())
                    self.record("call", id=cancelled, tool=call.get("tool"), start=call["start"], end=time.time(),
                                error="cancelled by the client", is_error=True, bytes=0)
            if key is not None and method in ("tools/call", "tools/list"):
                self.pending[key] = {"method": method, "tool": params.get("name"), "start": time.time()}
                if method == "tools/call":
                    self.record("start", id=key, tool=params.get("name"), start=self.pending[key]["start"])
                    fault, self.fault = self.fault, None
        if fault == "hang":
            return  # never forwarded: the timeout answers it
        # Outside the lock: a write to a server that stopped reading blocks until the timeout watchdog
        # stops that server, and the watchdog needs the lock to find the late call.
        try:
            restarted = self.ensure_server()
            with self.lock:
                if key in self.pending:
                    self.pending[key]["server"] = self.child  # before any write to it (each may block)
            sent = (self.replay_handshake() if restarted else True) and self.send_server(line)
        except OSError as error:
            self.record("server_start_failed", error=str(error))
            sent = False
        if fault == "crash" and sent:
            self.crash_server()
        if not sent and key is not None:
            with self.lock:
                call = self.pending.pop(key, None)
            if call is not None:
                self.error_to_cli(key, f"the {self.server} server is not running")

    def run(self):
        threading.Thread(target=self.watch_timeouts, daemon=True).start()
        for raw in iter(sys.stdin.buffer.readline, b""):
            line = raw.decode("utf-8", "replace").strip()
            if line:
                self.from_cli(line)
        self.stop_server()
        return 0


def main(argv):
    split = argv.index("--")
    opts = dict(zip(argv[:split:2], argv[1:split:2]))
    instructions = None
    if opts.get("--instructions"):
        with open(opts["--instructions"], encoding="utf-8") as handle:
            instructions = handle.read().strip() or None
    proxy = Proxy(opts["--log"], opts["--server"], float(opts["--call-timeout"]), int(opts["--output-cap"]),
                  argv[split + 1:], instructions)
    return proxy.run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
