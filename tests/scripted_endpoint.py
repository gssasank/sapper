"""A scripted model endpoint for tests: an OpenAI chat-completions server that plays a fixed script, no model.

Each ``POST /v1/chat/completions`` (``/chat/completions`` too) answers with the script's next step; after the
last step, the last step repeats. Streamed (``"stream": true``, server-sent events) or not. Steps:

- ``{"kind": "text", "content": "...", "finish": "stop"}``: a reply. ``finish`` may be ``"content_filter"``.
- ``{"kind": "tool_call", "name": "bash", "arguments": {...}}``: one tool call, finish ``tool_calls``.
- ``{"kind": "cut"}``: a streamed reply that stops in the middle: one event in one chunk of a chunked body, then
  the connection drops before the body's end (no finish reason, no ``[DONE]``).
- ``{"kind": "hang"}``: one chunk, then nothing but keep-alive comments until the client goes away (a cancel),
  at most ``HANG_MAX_S`` or until the endpoint closes. A client that goes away leaves ``cancelled: true`` in
  the request's record. ``cut`` and ``hang`` answer a request that is not streamed with a 400.
- ``{"kind": "error", "status": 429, "code": "...", "message": "...", "retry_after": 1}``: an HTTP error; with
  ``"raw": {...}`` instead of ``code`` and ``message``, that body as it is (a provider's own error body).

A ``text`` or ``tool_call`` step may also set ``"model"`` (the model the reply names; ``""`` names none: by default it
echoes the request's) and ``"no_usage": true`` (the reply carries no usage); a ``tool_call`` step may set ``"content"``
(text sent beside the call).

A reply carries ``usage`` (``prompt_tokens``, ``completion_tokens``, ``total_tokens``,
``prompt_tokens_details.cached_tokens``): always when not streamed, and as a last event with empty ``choices``
when the request asks for it (``stream_options.include_usage``); a step may set its own ``usage``. With ``key``
set, a request without ``Authorization: Bearer <key>`` gets 401 and does not use up a step. Each request is
recorded (path, model, whether the key matched, the messages, the tool names, ``stream``, ``reasoning_effort`` as
``effort``), a request to another path or a GET too (``other_path``), with the endpoint's key
and any key sent replaced by ``[key]`` wherever they appear (a tool result that echoes the key, for example).

From the shell: ``uv run python tests/scripted_endpoint.py --script exchange [--key K] [--log requests.jsonl]``
prints the base URL and serves until stopped.
"""
from __future__ import annotations

import argparse
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MODEL = "scripted-model"
HANG_MAX_S = 120
USAGE = {"prompt_tokens": 100, "completion_tokens": 20, "cached_tokens": 10}
SCRIPTS = {
    "exchange": [{"kind": "tool_call", "name": "bash", "arguments": {"command": "cat note.txt"}},
                 {"kind": "text", "content": "The note says nothing."}],
    "cut": [{"kind": "cut"}],
    "cancel": [{"kind": "hang"}],
    "usage": [{"kind": "text", "content": "ok", "usage": {"prompt_tokens": 1234, "completion_tokens": 56,
                                                          "cached_tokens": 1000}}],
    "rate-limit": [{"kind": "error", "status": 429, "code": "rate_limit_exceeded",
                    "message": "Rate limit reached for requests", "retry_after": 1}],
    "content-filter": [{"kind": "error", "status": 400, "code": "content_filter",
                        "message": "Content Exists Risk"}],
    "content-filter-finish": [{"kind": "text", "content": "", "finish": "content_filter"}],
    "server-error": [{"kind": "error", "status": 500, "code": "server_error", "message": "internal error"}],
}
KINDS = {"text", "tool_call", "cut", "hang", "error"}


def _usage(step: dict) -> dict:
    u = {**USAGE, **(step.get("usage") or {})}
    return {"prompt_tokens": u["prompt_tokens"], "completion_tokens": u["completion_tokens"],
            "total_tokens": u["prompt_tokens"] + u["completion_tokens"],
            "prompt_tokens_details": {"cached_tokens": u["cached_tokens"]}}


class ScriptedEndpoint:
    """``with ScriptedEndpoint("exchange") as ep: ...`` serves on 127.0.0.1; ``ep.base_url`` ends in ``/v1``."""

    def __init__(self, script: str | list[dict], key: str | None = None, port: int = 0, log: Path | None = None):
        steps = SCRIPTS[script] if isinstance(script, str) else script
        if not steps or any(s.get("kind") not in KINDS for s in steps):
            raise ValueError(f"a script is a non-empty list of steps of kinds {sorted(KINDS)}")
        self.steps, self.key, self.log = list(steps), key, log
        self.requests: list[dict] = []
        self._position = 0                  # the next step; a refused request does not use one up
        self._lock = threading.Lock()
        self._closing = threading.Event()   # tells a hanging reply to stop
        self._open: list[threading.Event] = []  # one per request being answered, set when its record is written
        self._server = ThreadingHTTPServer(("127.0.0.1", port), self._handler())
        self._server.daemon_threads = True
        self.base_url = f"http://127.0.0.1:{self._server.server_port}/v1"

    def __enter__(self) -> ScriptedEndpoint:
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self._closing.set()
        self._server.shutdown()
        for done in list(self._open):
            done.wait(5)
        self._server.server_close()

    def _next_step(self) -> tuple[int, dict]:
        with self._lock:
            n = self._position
            self._position += 1
            return n, self.steps[min(n, len(self.steps) - 1)]

    def _store(self, entry: dict, secrets: set[str]) -> dict:
        """Record a request with every key it carried (the endpoint's and the one sent) replaced by ``[key]`` in each
        string that came from the request."""
        def clean(value):
            if isinstance(value, str):
                for secret in sorted(secrets, key=len, reverse=True):
                    value = value.replace(secret, "[key]")
                return value
            if isinstance(value, list):
                return [clean(v) for v in value]
            if isinstance(value, dict):
                return {clean(k): clean(v) for k, v in value.items()}
            return value

        entry = {**entry, **{k: clean(entry[k]) for k in ("path", "model", "messages", "tools")}}
        with self._lock:
            self.requests.append(entry)
        return entry

    def _save(self, entry: dict) -> None:
        if self.log:
            with self._lock, self.log.open("a") as out:
                out.write(json.dumps(entry) + "\n")

    def _handler(self):
        endpoint = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _json(self, status: int, body: dict, headers: dict | None = None) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def _other(self, model=None):
                endpoint._save(endpoint._store({"path": self.path, "method": self.command, "model": model,
                                                "key_ok": None, "other_path": True, "messages": None, "tools": None},
                                               set()))
                return self._json(404, {"error": {"message": "not found", "type": "invalid_request_error"}})

            def do_GET(self):
                self._other()

            def do_POST(self):
                done = threading.Event()
                endpoint._open.append(done)
                try:
                    self._post()
                finally:
                    done.set()
                    endpoint._open.remove(done)

            def _post(self):
                raw = b"" if endpoint._closing.is_set() else self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if endpoint._closing.is_set():  # closed: no answer and no record, even on a kept-alive connection
                    self.close_connection = True
                    return self._json(503, {"error": {"message": "the scripted endpoint is closed",
                                                      "type": "server_error", "code": "closed"}},
                                      {"Connection": "close"})
                body = json.loads(raw or b"{}")
                if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
                    return self._other(body.get("model"))
                sent = self.headers.get("Authorization") or ""
                key_ok = endpoint.key is None or sent == f"Bearer {endpoint.key}"
                secrets = {s for s in (endpoint.key, sent.removeprefix("Bearer "), sent) if s}
                entry = endpoint._store({"path": self.path, "model": body.get("model"), "key_ok": key_ok,
                                         "stream": bool(body.get("stream")), "messages": body.get("messages"),
                                         "effort": body.get("reasoning_effort"),
                                         "tools": [t.get("function", {}).get("name") for t in body.get("tools") or []]},
                                        secrets)
                try:
                    if not key_ok:
                        return self._json(401, {"error": {"message": "Incorrect API key provided",
                                                          "type": "invalid_request_error", "code": "invalid_api_key"}})
                    n, step = endpoint._next_step()
                    self._answer(n, step, body, entry)
                finally:
                    endpoint._save(entry)

            def _answer(self, n: int, step: dict, body: dict, entry: dict) -> None:
                kind, model = step["kind"], step.get("model", body.get("model") or MODEL)
                if kind == "error" and "raw" in step:
                    return self._json(step["status"], step["raw"])
                if kind == "error":
                    headers = {"Retry-After": str(step["retry_after"])} if "retry_after" in step else {}
                    return self._json(step["status"], {"error": {"message": step["message"], "type": step["code"],
                                                                 "code": step["code"]}}, headers)
                if kind in ("cut", "hang") and not body.get("stream"):
                    return self._json(400, {"error": {"message": f"the scripted step {kind!r} needs a streamed request",
                                                      "type": "invalid_request_error", "code": "stream_required"}})
                base = {"id": f"chatcmpl-scripted-{n}", "created": int(time.time()), **({"model": model} if model else {})}
                if kind == "tool_call":
                    call = {"id": f"call_{n}", "type": "function",
                            "function": {"name": step["name"], "arguments": json.dumps(step["arguments"])}}
                    message = {"role": "assistant", "content": step.get("content"), "tool_calls": [call]}
                    finish = "tool_calls"
                else:
                    message, finish = {"role": "assistant", "content": step.get("content", "")}, step.get("finish", "stop")
                if not body.get("stream"):
                    return self._json(200, {**base, "object": "chat.completion", **({} if step.get("no_usage") else {"usage": _usage(step)}),
                                            "choices": [{"index": 0, "message": message, "finish_reason": finish}]})
                usage = bool((body.get("stream_options") or {}).get("include_usage"))
                self.close_connection = True

                def event(data: dict) -> bytes:
                    return f"data: {json.dumps(data)}\n\n".encode()

                def chunk(delta: dict, finish_reason: str | None = None) -> bytes:
                    return event({**base, "object": "chat.completion.chunk", **({"usage": None} if usage else {}),
                                  "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}]})

                first = chunk({"role": "assistant", "content": "Let me look"})
                if kind == "cut":  # one chunk of a chunked body, then the connection drops before its end
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.write(f"{len(first):x}\r\n".encode() + first + b"\r\n")
                    self.wfile.flush()
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return

                def send(data: bytes) -> None:
                    self.wfile.write(data)
                    self.wfile.flush()

                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if kind == "hang":
                        send(first)
                        deadline = time.monotonic() + HANG_MAX_S
                        while time.monotonic() < deadline and not endpoint._closing.wait(0.2):
                            send(b": keep-alive\n\n")
                        send(b": closing\n\n")  # a client that already left is still seen as a cancel
                        time.sleep(0.05)
                        send(b": closing\n\n")
                        return
                except OSError:  # the client went away
                    if kind == "hang":
                        entry["cancelled"] = True
                        return
                    raise
                if kind == "tool_call":
                    call = message["tool_calls"][0]
                    if step.get("content"):
                        send(chunk({"role": "assistant", "content": step["content"]}))
                    send(chunk({"role": "assistant", "content": None, "tool_calls": [
                        {"index": 0, "id": call["id"], "type": "function",
                         "function": {"name": call["function"]["name"], "arguments": ""}}]}))
                    send(chunk({"tool_calls": [{"index": 0, "function": {"arguments": call["function"]["arguments"]}}]}))
                else:
                    send(chunk({"role": "assistant", "content": message["content"]}))
                send(chunk({}, finish))
                if usage and not step.get("no_usage"):
                    send(event({**base, "object": "chat.completion.chunk", "choices": [], "usage": _usage(step)}))
                send(b"data: [DONE]\n\n")

        return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve a scripted OpenAI chat-completions endpoint.")
    parser.add_argument("--script", default="exchange", help=f"one of {sorted(SCRIPTS)}, or a JSON file of steps")
    parser.add_argument("--key", default=None, help="require this bearer key (a dummy, never a real one)")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--log", type=Path, default=None, help="append each request as a JSON line")
    args = parser.parse_args()
    script = args.script if args.script in SCRIPTS else json.loads(Path(args.script).read_text())
    with ScriptedEndpoint(script, key=args.key, port=args.port, log=args.log) as endpoint:
        print(endpoint.base_url, flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
