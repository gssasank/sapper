"""The HTB client (Plan 008 §4): real adapter against a loopback MCP stub, mapping, token, redaction, downloads, fake.

Offline: the stub is the SDK's own MCPServer over Streamable HTTP on 127.0.0.1, the download host a loopback HTTP
server. The token is a synthetic canary in a temp file.
"""

import asyncio
import json
import logging
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TypedDict

import pytest
import uvicorn
from mcp.server.mcpserver import MCPServer

from sapper import cli
from sapper.htb import client as hc, fake, mapping, redact
from sapper.htb.token import Secret, TokenError, read_token

CANARY_TOKEN = "canary-tok-7f3e9a1c55d04b2e"
CANARY_FLAG = "HTB{canary_flag_d41d8cd98f}"
CANARY_SIG = "canarysig0b1c2d3e4f5a"
MCP_PATH = "/v1/ctf/mcp/"


class Verdict(TypedDict):
    status: str
    message: str


@pytest.fixture(autouse=True)
def _never_htb(monkeypatch):
    """Belt and braces: a client built without an explicit URL points at a closed loopback port, never at HTB."""
    monkeypatch.setenv("SAPPER_HTB_MCP_URL", f"http://127.0.0.1:{free_port()}{MCP_PATH}")
    monkeypatch.delenv("SAPPER_HTB_CLIENT", raising=False)


# --- loopback stubs ---

class Stub:
    """An MCPServer with the given tools behind an ASGI wrapper that records requests and injects HTTP faults."""

    def __init__(self, tools: dict, descriptions: dict | None = None):
        server = MCPServer("htb-stub")
        for name, fn in tools.items():
            server.tool(name=name, description=(descriptions or {}).get(name, f"stub {name}"))(fn)
        app = server.streamable_http_app(streamable_http_path=MCP_PATH, json_response=True, stateless_http=True)
        self.fault = None      # None | 500 | 429 | "slow" | "reject" (401 on everything)
        self.retry_header = b"7"  # the Retry-After header a 429 fault sends
        self.auth, self.calls = [], []
        stub = self

        async def wrapper(scope, receive, send):
            if scope["type"] != "http":
                return await app(scope, receive, send)
            headers = dict(scope["headers"])
            stub.auth.append(headers.get(b"authorization", b"").decode())
            messages, body, more = [], b"", True
            while more:
                message = await receive()
                messages.append(message)
                body += message.get("body", b"")
                more = message.get("more_body", False)
            try:
                rpc = json.loads(body or b"null")
            except ValueError:
                rpc = None
            is_call = isinstance(rpc, dict) and rpc.get("method") == "tools/call"
            if is_call:
                stub.calls.append(rpc["params"])
            if stub.fault == "reject":
                return await _plain(send, 401, b"unauthorised")
            if is_call and stub.fault in (500, 429):
                extra = [(b"retry-after", stub.retry_header)] if stub.fault == 429 else []
                return await _plain(send, stub.fault, b"boom " + CANARY_TOKEN.encode(), extra)
            if is_call and stub.fault == "slow":
                await asyncio.sleep(2)
            replay = iter(messages)

            async def again():
                try:
                    return next(replay)
                except StopIteration:
                    return await receive()
            return await app(scope, again, send)

        self.port = free_port()
        config = uvicorn.Config(wrapper, host="127.0.0.1", port=self.port, log_level="warning", lifespan="on",
                                timeout_graceful_shutdown=1)
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.time() + 10
        while not self.server.started:
            assert time.time() < deadline, "stub did not start"
            time.sleep(0.02)
        self.url = f"http://127.0.0.1:{self.port}{MCP_PATH}"

    def called(self, name):
        return [c for c in self.calls if c.get("name") == name]

    def close(self):
        self.server.should_exit = True
        self.thread.join(timeout=5)


async def _plain(send, status, body, extra=()):
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/plain"), *extra]})
    await send({"type": "http.response.body", "body": body})


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Downloads:
    """A loopback file host: records request headers; serves, redirects, refuses and over-serves."""

    def __init__(self):
        self.headers = []
        host = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                host.headers.append(dict(self.headers))
                path = self.path.split("?")[0]
                if path.startswith("/hop/"):  # /hop/<n>/<name>: redirect n more times, then serve
                    n, name = path.split("/")[2], path.split("/")[3]
                    nxt = f"/hop/{int(n) - 1}/{name}?sig={CANARY_SIG}" if int(n) > 1 else f"/file/{name}?sig={CANARY_SIG}"
                    return self._redirect(nxt)
                if path == "/to-http":
                    return self._redirect(f"http://example.invalid/x?sig={CANARY_SIG}")
                if path.startswith("/file/"):
                    return self._send(200, b"PK\x03\x04 challenge files")
                if path == "/disposition":
                    return self._send(200, b"data", [("Content-Disposition", 'attachment; filename="../../.evil name.zip"')])
                if path == "/big":
                    return self._send(200, b"x" * 5000)
                if path == "/short":  # advertises 12 bytes, delivers 3, then hangs up
                    self.send_response(200)
                    self.send_header("Content-Length", "12")
                    self.end_headers()
                    self.wfile.write(b"abc")
                    self.close_connection = True
                    return None
                if path == "/big-chunked":  # no Content-Length: the cap must hold while streaming
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"y" * 5000)
                    self.close_connection = True
                    return None
                return self._send(404, b"nope")

            def _redirect(self, location):
                self.send_response(302)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def _send(self, code, body, headers=()):
                self.send_response(code)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.thread.join(timeout=5)


REPLIES = Path(__file__).parent / "fixtures" / "htb" / "replies"


def recorded(name):
    """HTB's raw reply to one method, recorded read-only from the live event on 2026-11-17 (keys, nesting, value types
    and nulls as HTB sent them; other teams' and users' names and avatar URLs replaced by placeholders)."""
    return json.loads((REPLIES / f"{name}.json").read_text())


def default_tools(dl_url="http://127.0.0.1:9", extra=None):
    """Tools with HTB's real names and arguments (tools/list) that answer with HTB's recorded replies as JSON text and
    no structuredContent (a tool with no return annotation), as HTB's server does. A container start says only its
    message, the status is ready (one port), a stop finds nothing running (HTB's 403 for that), a correct flag gets
    the text "Correct flag!". get_download_link's reply is not seen yet: a guess."""

    def list_ctf_events():
        return json.dumps(recorded("events"))

    def retrieve_ctf(ctf_id: int):
        return json.dumps(recorded("details"))

    def retrieve_ctf_solves_for_challenge(challenge_id: int):
        return json.dumps(recorded("challenge_solves"))

    def retrieve_ctf_solves_for_team(ctf_id: int, team_id: int):
        return json.dumps(recorded("team_solves"))

    def retrieve_ctf_solves(ctf_id: int):
        return json.dumps(recorded("all_solves"))

    def retrieve_ctf_scores(ctf_id: int):
        return json.dumps(recorded("scores"))

    def retrieve_my_teams():
        return json.dumps(recorded("my_teams"))

    def get_download_link(challenge_id: int) -> dict:
        return {"url": f"{dl_url}/hop/2/web1.zip?sig={CANARY_SIG}", "filename": "../web 1.zip"}

    def start_container(challenge_id: int):
        return json.dumps(recorded("container_start"))

    def stop_container(challenge_id: int):
        return json.dumps(recorded("container_stop_not_started"))

    def container_status(challenge_id: int):
        return json.dumps(recorded("container_status_ready"))

    def submit_flag(challenge_id: int, flag: str):
        return recorded("submit_correct") if flag == "HTB{right}" else "Incorrect flag"

    tools = {f.__name__: f for f in (list_ctf_events, retrieve_ctf, retrieve_ctf_solves_for_challenge,
                                     retrieve_ctf_solves_for_team, retrieve_ctf_solves, retrieve_ctf_scores,
                                     retrieve_my_teams, get_download_link, start_container, stop_container,
                                     container_status, submit_flag)}
    tools.update(extra or {})
    return tools


@pytest.fixture
def stubs():
    made = []

    def make(tools, **kwargs):
        stub = Stub(tools, **kwargs)
        made.append(stub)
        return stub
    yield make
    for stub in made:
        stub.close()


@pytest.fixture
def downloads():
    host = Downloads()
    yield host
    host.close()


def real(url, **kwargs):
    kwargs.setdefault("event_id", 1)
    return hc.RealClient(Secret(CANARY_TOKEN), url=url, **kwargs)


def custom_mapping(tmp_path, **submit):
    """The packaged mapping with the submit row's keys replaced."""
    import tomllib
    data = tomllib.loads(mapping.MAPPING_FILE.read_text())
    data["submit"].update(submit)
    data["submit"] = {k: v for k, v in data["submit"].items() if v is not None}
    lines = []
    for method, row in data.items():
        lines.append(f"[{method}]")
        for key, value in row.items():
            if isinstance(value, dict):
                value = "{ " + ", ".join(f"{k} = {json.dumps(v)}" for k, v in value.items()) + " }"
            else:
                value = json.dumps(value)
            lines.append(f"{key} = {value}")
    path = tmp_path / "mapping.toml"
    path.write_text("\n".join(lines) + "\n")
    return mapping.load(path)


# --- tests ---

def test_real_client_against_stub(stubs, downloads, tmp_path):
    stub = stubs(default_tools(downloads.url), descriptions={"submit_flag": f"Submit a flag (key {CANARY_TOKEN})"})
    client = real(stub.url, event_id=980001)
    assert repr(client).count("<htb token>") == 1 and CANARY_TOKEN not in repr(client)
    tools = client.tools()
    assert {t["name"] for t in tools} >= {"submit_flag", "retrieve_ctf"}
    submit_tool = next(t for t in tools if t["name"] == "submit_flag")
    assert CANARY_TOKEN not in json.dumps(tools) and "[redacted]" in submit_tool["description"]
    assert set(submit_tool["input_schema"]["properties"]) == {"challenge_id", "flag"}
    assert client.state == "ok" and all(v is None for v in client.checks.values())
    assert stub.auth and all(a == f"Bearer {CANARY_TOKEN}" for a in stub.auth)

    events = client.events()
    assert len(events) == 32 and [e.id for e in events][:5] == [980007, 980009, 980010, 980011, 980001]  # the whole recording
    assert events[4] == hc.Event(980001, "example-value-8", "2026-03-02T12:00:00.000000Z", "2026-03-02T12:00:00.000000Z",
                                 "Ongoing", "both", True)  # hasJoined is the int 1
    # team solves before any details: the team is Get My Teams' only one (a bare list)
    solved = client.team_solves(980001)
    assert solved == {980005} and isinstance(solved, hc.TeamSolves)
    assert solved.categories == {2: "Web"} and solved.named == {980005: (2, "Web")}
    assert stub.called("retrieve_ctf_solves_for_team")[-1]["arguments"] == {"ctf_id": 980001, "team_id": 980002}
    assert len(stub.called("retrieve_my_teams")) == 1
    details = client.details(980001)
    assert stub.called("retrieve_ctf")[-1]["arguments"] == {"ctf_id": 980001}
    assert (details.name, details.flag_format, details.team_id, details.team_name, details.ai_usage_policy,
            details.starts_at, details.ends_at, details.status) == (
        "example-value-8", None, 980002, "[AI] ai-agent-of-sapper", "agentic_ai", "2026-03-02T12:00:00.000000Z",
        "2026-03-02T12:00:00.000000Z", "Ongoing")
    challenge = details.challenges[0]
    assert challenge == hc.Challenge(980005, "example-value-1", None, challenge.description, 825, 3, True, False, "easy",
                                     2, True, "2026-03-02T12:00:00.000000Z")
    assert challenge.description.startswith("Need a handy DNS lookup tool?")
    client._my_team = None  # from now on the team id comes from the details' participating_team
    client.team_solves(980001)
    assert stub.called("retrieve_ctf_solves_for_team")[-1]["arguments"] == {"ctf_id": 980001, "team_id": 980002}
    assert len(stub.called("retrieve_my_teams")) == 1
    assert client.challenge_solves(980005) == 3
    assert client.all_solves(980001) == [
        {"team_id": 980002, "team_name": "[AI] ai-agent-of-sapper", "challenge_id": None, "challenge_name": "example-value-1",
         "challenge_category": "Web", "at": "2026-03-02T12:00:00.000000Z"},
        {"team_id": 980003, "team_name": "rival-b", "challenge_id": None, "challenge_name": "example-value-1",
         "challenge_category": "Web", "at": "2026-03-02T12:00:00.000000Z"},
        {"team_id": 980004, "team_name": "[AI] ai-agent-of-rival-a", "challenge_id": None,
         "challenge_name": "example-value-1", "challenge_category": "Web", "at": "2026-03-02T12:00:00.000000Z"}]
    scores = client.scores(980001)
    assert isinstance(scores, hc.Scores) and len(scores) == 12 and [r.rank for r in scores] == list(range(1, 13))
    assert scores[2] == hc.ScoreRow("[AI] ai-agent-of-sapper", 825, 3, 980002, 1, None)  # latestOwn is an id, not a time
    assert (scores.team_count, scores.our_team, scores.our_position) == (12, hc.Team(980002, "[AI] ai-agent-of-sapper"), 3)
    assert client.my_teams() == [hc.Team(980002, "[AI] ai-agent-of-sapper")]
    assert client.container_start(980005) == hc.ContainerStatus(None, None)  # success: no key is read
    assert client.container_status(980005) == hc.ContainerStatus("ready", "198.51.100.10:31540")
    stopped = client.container_stop(980005)  # nothing ran: HTB's 403 "You haven't started this container yet."
    assert stopped.state == "stopped" and stopped.target is None and "haven't started" in stopped.message
    assert client.download(101, tmp_path / "files") == ["web_1.zip"]
    assert (tmp_path / "files" / "web_1.zip").read_bytes().startswith(b"PK")

    wrong = client.submit(980005, "HTB{wrong}")
    # No incorrect reply has been recorded: an unseen wording is unknown, never "incorrect" (mapping.toml, submit).
    assert (wrong.outcome, wrong.kind, wrong.text) == ("unknown", "unparsed_reply", "no clear verdict: Incorrect flag")
    right = client.submit(980005, "HTB{right}")  # the live reply to a correct flag, seen 2026-11-17
    assert (right.outcome, right.kind, right.text) == ("correct", None, "Correct flag!")
    assert stub.called("submit_flag")[-1]["arguments"] == {"challenge_id": 980005, "flag": "HTB{right}"}
    eventless = real(stub.url, event_id=None).submit(980005, "HTB{right}")  # submit needs no event id
    assert (eventless.outcome, eventless.kind) == ("correct", None)


def test_mapping_fits_the_recorded_tool_list():
    """mapping.toml against HTB's real tools/list (recorded 2026-11-17): every method fits; only download's reply is
    still unseen; join_ctf_event is offered and never mapped."""
    tools = recorded("tools")
    rows = mapping.load()
    assert "join_ctf_event" in {t["name"] for t in tools}
    assert mapping.check(rows, tools) == {method: None for method in mapping.PARAMS}
    assert [m for m, row in rows.rows.items() if not row["verified"]] == ["download"]
    assert rows.categories[2] == "Web" and rows.verified_categories == {2}


def test_yes_no_fields_are_strict(stubs):
    """HTB's yes/no types differ between tools: only a bool or the ints 0/1 answer; null, a missing key, another
    number or a string is unknown (None), never "no". filename: "" = no file, null or missing = unknown."""
    assert [hc._yes_no(v) for v in (True, False, 1, 0)] == [True, False, True, False]
    assert all(hc._yes_no(v) is None for v in (None, 2, -1, "1", "true", "yes", 1.0, [], {}))
    assert [hc._nonempty(v) for v in ("", "app.zip", None, 0, [], ["a"])] == [False, True, None, None, None, None]
    details = recorded("details")
    base = details["challenges"][0]
    variants = [dict(base, hasDocker=None, filename=None, solved=None),
                {k: v for k, v in base.items() if k not in ("hasDocker", "filename", "solved")},
                dict(base, hasDocker="1", filename=0, solved=1)]

    def retrieve_ctf(ctf_id: int):
        return json.dumps(dict(details, challenges=variants))

    client = real(stubs(default_tools(extra={"retrieve_ctf": retrieve_ctf})).url)
    got = [(c.has_container, c.has_files, c.solved) for c in client.details(1).challenges]
    assert got == [(None, None, None), (None, None, None), (None, None, True)]


def test_container_stop_already_stopped_only_for_that_refusal(stubs):
    """A stop with nothing running answers HTB's 403 "You haven't started this container yet." (seen 2026-11-17):
    that is success ("stopped"). Any other 403, or another code with that wording, is still an error."""
    box = {"body": recorded("container_stop_not_started")}

    def stop_container(challenge_id: int):
        return json.dumps(box["body"])

    client = real(stubs(default_tools(extra={"stop_container": stop_container})).url)
    assert client.container_stop(980005).state == "stopped"
    box["body"] = {"error": "You have not started this container yet", "status_code": 403}  # tolerant wording
    assert client.container_stop(980005).state == "stopped"
    for body in (HTB_403, {"error": "You haven't started this container yet.", "status_code": 404}):
        box["body"] = body
        with pytest.raises(hc.ErrorReply):
            client.container_stop(980005)


def test_container_status_404_means_not_running(stubs):
    """No container runs for the challenge: HTB's 404 error object (seen 2026-11-17) is "stopped", not a failure;
    a status other than ready has no target."""
    box = {"body": recorded("container_status_404")}

    def container_status(challenge_id: int):
        return json.dumps(box["body"])

    client = real(stubs(default_tools(extra={"container_status": container_status})).url)
    status = client.container_status(980005)
    assert (status.state, status.target, status.running) == ("stopped", None, False)
    box["body"] = {"status": "starting", "hostname": "198.51.100.10", "ports": [31540]}
    status = client.container_status(980005)
    assert (status.state, status.target, status.running) == ("starting", None, True)
    box["body"] = {"status": "ready", "hostname": "198.51.100.10", "ports": [31540, 31541]}
    assert client.container_status(980005).target == "198.51.100.10:31540\n198.51.100.10:31541"
    box["body"] = HTB_403
    with pytest.raises(hc.ErrorReply):
        client.container_status(980005)


def test_scoreboard_from_the_recorded_replies(tmp_path, monkeypatch):
    """scoreboard.json from HTB's recorded scores and all solves (it said "no list at 'data'" before the fix): ok,
    our team by its id, ranks from the list order, team_count from ctf_teams, a solve mapped to our challenge by
    name."""
    from sapper.htb import scoreboard
    from sapper.htb.state import Store
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    store = Store("sb", htb_event_id=980001)
    store.add_challenge("sample-challenge", category="web", name="example-value-1", htb_id=980005, source="htb")

    class Recorded(fake.FakeClient):
        """The real parsing over the recorded replies; my_teams fails, so our team comes from the scores reply."""
        def __init__(self):
            self.mapping, self.redactor, self._event_team = mapping.load(), redact.Redactor(), {}
            self.kind, self.state, self.reason = "fake", "ok", None

        def scores(self, event_id):
            return self._parse_scores(recorded("scores"))

        def all_solves(self, event_id):
            return self._parse_all_solves(recorded("all_solves"))

        def my_teams(self):
            raise hc.HTBError("not asked")

    doc = scoreboard.build(store, Recorded(), None, 100.0, 180)
    assert doc["ok"] and doc["error"] is None and doc["team_count"] == 12
    assert doc["our_team"] == {"id": 980002, "name": "[AI] ai-agent-of-sapper"}
    assert [t["rank"] for t in doc["teams"]] == list(range(1, 11))
    assert doc["teams"][2]["id"] == 980002 and doc["teams"][2]["solves"] == 1
    assert [s["challenge_id"] for s in doc["solves"]] == ["sample-challenge"] * 3
    assert doc["solves"][0]["team_id"] == 980002  # newest first


def test_outcome_phases(stubs, tmp_path):
    # Unreachable: nothing left, so not_sent.
    result = real(f"http://127.0.0.1:{free_port()}{MCP_PATH}", connect_s=2).submit(101, "HTB{x}")
    assert (result.outcome, result.kind) == ("not_sent", None) and "ConnectError" in result.text

    state = {"reply": None, "raise": False}

    def submit_flag(challenge_id: int, flag: str) -> dict:
        if state["raise"]:
            raise RuntimeError("database on fire")
        return state["reply"] or {"status": "incorrect", "message": "Incorrect flag"}

    stub = stubs(default_tools(extra={"submit_flag": submit_flag}))
    stub.fault = "reject"  # 401 on the handshake
    assert real(stub.url).submit(101, "HTB{x}").outcome == "not_sent"
    stub.fault = None

    client = real(stub.url, read_s=0.5, deadline_s=10)
    client.tools()
    for fault, retry in ((500, None), (429, 7.0), ("slow", None)):
        stub.fault = fault
        before = len(stub.called("submit_flag"))
        result = client.submit(101, "HTB{x}")
        assert (result.outcome, result.kind) == ("unknown", "no_reply"), (fault, result)
        assert result.retry_after == retry
        assert len(stub.called("submit_flag")) == before + 1
    stub.fault = None
    time.sleep(2)  # let the slow call drain

    state["raise"] = True
    result = client.submit(101, "HTB{x}")
    assert (result.outcome, result.kind) == ("unknown", "unparsed_reply") and "reported an error" in result.text
    state["raise"] = False

    # Regex rules only (no status key in the reply): neither, then both.
    overlapping = custom_mapping(tmp_path, correct_when=r"^ok(?: no)?$", incorrect_when=r"^(?:ok )?no$",
                                 correct_examples=["ok"], incorrect_examples=["no"], message_key="message")
    client = real(stub.url, mapping=overlapping)
    state["reply"] = {"message": "Something happened"}
    assert (client.submit(101, "HTB{x}").kind) == "unparsed_reply"
    state["reply"] = {"message": "ok no"}
    assert (client.submit(101, "HTB{x}").kind) == "unparsed_reply"
    state["reply"] = {"message": "ok"}
    assert client.submit(101, "HTB{x}").outcome == "correct"
    state["reply"] = {"status": "pending"}  # a typed key with an unknown value
    assert client.submit(101, "HTB{x}").kind == "unparsed_reply"


def test_mapping_mismatch(stubs, tmp_path):
    def submit_flag(challenge_id: int, value: str) -> dict:   # no flag argument
        return {"status": "correct"}

    def container_status(challenge_id: int, region: str) -> dict:   # requires an argument we do not send
        return {"status": "running"}

    tools = default_tools(extra={"submit_flag": submit_flag, "container_status": container_status})
    del tools["retrieve_ctf_scores"]
    stub = stubs(tools)
    client = real(stub.url)
    with pytest.raises(hc.MappingMismatch, match="^mapping mismatch: scores → retrieve_ctf_scores: not offered"):
        client.scores(1)
    with pytest.raises(hc.MappingMismatch, match="^mapping mismatch: container_status → container_status: it requires argument 'region'"):
        client.container_status(101)
    result = client.submit(101, "HTB{right}")
    assert result.outcome == "not_sent"
    assert result.text.startswith("mapping mismatch: submit → submit_flag: argument 'flag' is not in its input schema")
    assert not stub.called("submit_flag") and not stub.called("container_status")
    assert client.state == "mapping_mismatch" and "scores" in client.reason
    assert client.events()[4].name == "example-value-8"  # the others still work
    assert client.container_start(101) == hc.ContainerStatus(None, None)

    # A bad verdict rule disables submit at load, before any call.
    examples = dict(correct_examples=["Correct flag!", "Congratulations! Challenge solved."])
    both = dict(incorrect_when=r"^Incorrect flag$", incorrect_examples=["Incorrect flag"],
                unknown_examples=["Challenge not solved"])
    for rules, why in ((dict(correct_when=r"correct"), "not anchored"),
                       (dict(correct_when=r"(?is)^.*(correct|solved).*$"), "has a wildcard"),
                       (dict(correct_when=r"(?i)^(?:correct flag!|congratulations! challenge solved\.|incorrect flag)$",
                             **both), "also matches the other rule's example"),
                       (dict(correct_when=r"(?i)^(?:correct flag!|congratulations! challenge solved\.|challenge not solved)$"),
                        "matches the unknown example"),
                       (dict(correct_when=r"^(unclosed$"), "does not compile"),
                       (dict(correct_when=None), "no verdict rule"),
                       (dict(incorrect_when=r"^Incorrect flag$"), "incorrect_examples exactly when incorrect_when")):
        bad = custom_mapping(tmp_path, **{**examples, **rules})
        assert why in bad.disabled["submit"] and bad.disabled["submit"].startswith("mapping mismatch: submit → submit_flag:")
        offline = real(f"http://127.0.0.1:{free_port()}{MCP_PATH}", mapping=bad)
        result = offline.submit(101, "HTB{x}")
        assert result.outcome == "not_sent" and why in result.text
    assert not mapping.load().disabled  # the packaged mapping's own rules pass


def test_verdict_rules_refuse_ambiguous():
    rows = mapping.load()
    assert not rows.disabled
    probes = ("Challenge not solved", "Submission queued: HTB{correct}", "Invalid API token")
    assert set(probes) <= set(rows.rows["submit"]["unknown_examples"])
    for probe in probes:  # no wildcard verdict: negations, errors and queued replies stay unknown
        assert hc.verdict(rows, {"message": probe}, probe, "HTB{x}") is None, probe
        assert hc.verdict(rows, probe, probe, "HTB{x}") is None, probe
    for flag in ("Correct flag!", "HTB{correct}", "incorrect", "HTB{incorrect}"):  # the flag's own words never decide
        for reply in (flag, f"Correct flag! {flag}", f"Incorrect flag {flag}", f"Flag {flag} received"):
            assert hc.verdict(rows, {"message": reply}, reply, flag) is None, (flag, reply)
        assert hc.verdict(rows, {"status": flag}, "", flag) is None, flag
    assert hc.verdict(rows, "Correct flag!", "Correct flag!", "HTB{correct}") == "correct"


def test_verdict_rules_match_whole_message(tmp_path):
    rows = mapping.load()
    multi = "Correct flag!\nSubmission pending"
    assert multi in rows.rows["submit"]["unknown_examples"] and hc.verdict(rows, multi, multi) is None
    flagged = {"correct_when": "(?m)" + rows.rows["submit"]["correct_when"]}
    loose = custom_mapping(tmp_path, **flagged)  # per-line ^…$ still match only the whole message
    assert not loose.disabled and hc.verdict(loose, multi, multi) is None
    assert hc.verdict(loose, "Correct flag!", "Correct flag!") == "correct"
    own = custom_mapping(tmp_path, **flagged, correct_examples=[multi])  # an example the rule cannot fully match
    assert "does not match its own example" in own.disabled["submit"]


def test_submit_verdict_only_the_recorded_reply():
    """Only the recorded reply to a correct flag is adjudicated; every other form, structured or not, is unknown."""
    rows = mapping.load()
    assert not rows.disabled and rows.incorrect_re is None  # no incorrect wording recorded yet
    recorded_reply = recorded("submit_correct")
    assert recorded_reply == "Correct flag!"
    for text in (recorded_reply, json.dumps(recorded_reply), f"  {recorded_reply}\n"):
        assert hc.verdict(rows, recorded_reply if text.startswith('"') else text, text, "HTB{x}") == "correct", text
    for payload in ({"status": True}, {"status": "correct", "message": "Submission pending"}, "correct",
                    "Incorrect flag!", {"status": False}, {"status": "incorrect"}, {"message": "Correct flag!"},
                    "Incorrect flag", "Wrong flag, try again", "correct flag!", "Correct flag"):
        text = payload if isinstance(payload, str) else json.dumps(payload)
        assert hc.verdict(rows, payload, text, "HTB{x}") is None, payload


def test_library_client_redacts_sdk_logs(stubs, tmp_path, monkeypatch, caplog):
    token, flag = "canary-tok-s2-91b7d3e0aa", "HTB{s2_flag_6c1e0f7d}"  # known to no earlier redactor
    token_file = _token_dir(tmp_path, "config") / "htb-mcp-token"
    token_file.write_text(token + "\n")
    token_file.chmod(0o600)
    stub = stubs(default_tools())
    monkeypatch.setenv("SAPPER_HTB_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("SAPPER_HTB_MCP_URL", stub.url)
    loggers = {name: logging.getLogger(name).level for name in ("mcp", "client", "httpx2")}
    caplog.set_level(logging.DEBUG)
    try:
        for name in loggers:  # an embedding program with the whole SDK at DEBUG, and no redact.install() call
            logging.getLogger(name).setLevel(logging.DEBUG)
        client = hc.make_client(event_id=1)
        assert client.submit(101, flag).kind == "unparsed_reply"  # HTB answered (an unseen wording: unknown)
    finally:
        for name, level in loggers.items():
            logging.getLogger(name).setLevel(level)
    assert caplog.records
    logged = "".join(r.getMessage() + (r.exc_text or "") for r in caplog.records)
    assert token not in logged and flag not in logged


def test_submit_sent_at_transport_boundary(stubs, monkeypatch):
    import httpx2

    stub = stubs(default_tools())
    client = real(stub.url, read_s=2, deadline_s=10)
    client.tools()
    original = httpx2.AsyncHTTPTransport.handle_async_request
    fail = {"how": None}

    async def injected(self, request):
        is_call = request.method == "POST" and json.loads(request.content).get("method") == "tools/call"
        if is_call and fail["how"] == "connect":  # refused before any byte of the submission could leave
            raise httpx2.ConnectError("connection refused (injected)")
        response = await original(self, request)
        if is_call and fail["how"] == "after_write":  # the request reached HTB; the reply is lost
            await response.aclose()
            raise httpx2.ReadError("connection reset (injected)")
        return response

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", injected)
    fail["how"] = "connect"
    result = client.submit(101, "HTB{x}")
    assert (result.outcome, result.kind) == ("not_sent", None) and "ConnectError" in result.text
    assert not stub.called("submit_flag")
    fail["how"] = "after_write"
    result = client.submit(101, "HTB{x}")
    assert (result.outcome, result.kind) == ("unknown", "no_reply")
    assert len(stub.called("submit_flag")) == 1


def test_arguments_checked_against_input_schema(stubs):
    def submit_flag(challenge_id: bool, flag: bool) -> dict:   # the names fit, the types do not
        return {"status": "correct"}

    def container_status(challenge_id: bool) -> dict:
        return {"status": "running"}

    stub = stubs(default_tools(extra={"submit_flag": submit_flag, "container_status": container_status}))
    client = real(stub.url)
    result = client.submit(101, CANARY_FLAG)
    assert (result.outcome, result.kind) == ("not_sent", None)
    assert result.text.startswith("mapping mismatch: submit → submit_flag: argument ") and "boolean" in result.text
    assert CANARY_FLAG not in result.text
    with pytest.raises(hc.MappingMismatch, match="^mapping mismatch: container_status → container_status: argument 'challenge_id'"):
        client.container_status(101)
    assert not stub.called("submit_flag") and not stub.called("container_status")
    assert client.container_start(101) == hc.ContainerStatus(None, None)  # a fitting schema still works


def test_input_schema_ref_never_fetched(stubs, monkeypatch):
    import socket
    import urllib.request

    fetched = []

    def no_network(*args, **kwargs):  # recorded, not just raised: referencing would wrap the error as Unresolvable
        fetched.append(args)
        raise OSError("schema validation tried to fetch a $ref")

    stub = stubs(default_tools())
    client = real(stub.url)
    client.tools()
    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    submit_tool = next(t for t in client._tools if t["name"] == "submit_flag")
    for ref in ("#/$defs/missing", "http://schemas.example.invalid/flag.json"):
        submit_tool["input_schema"] = {"type": "object", "properties": {
            "challenge_id": {"type": "integer"}, "flag": {"$ref": ref}}}
        result = client.submit(101, CANARY_FLAG)
        assert (result.outcome, result.kind) == ("not_sent", None), ref
        assert result.text == "mapping mismatch: submit → submit_flag: its input schema has an unresolvable $ref"
    assert not fetched and not stub.called("submit_flag")


def test_tools_strip_url_queries(stubs):
    signed = f"https://files.example.invalid/web1.zip?sig={CANARY_SIG}&exp=1"
    stub = stubs(default_tools(), descriptions={"get_download_link": f"Returns a link such as {signed}"})
    text = json.dumps(real(stub.url).tools())
    assert CANARY_SIG not in text and "https://files.example.invalid/web1.zip?[redacted]" in text


def _leaks(value) -> list[str]:
    text = repr(value)
    return [c for c in (CANARY_TOKEN, CANARY_FLAG) if c in text]


def test_returned_fields_redacted(stubs):
    """Every string a method returns (ids, names, times, statuses) goes through the redactor, string ids included."""
    tok, flag = CANARY_TOKEN, CANARY_FLAG

    def list_ctf_events():
        return json.dumps([{"id": f"ev-{tok}", "name": f"Drill {flag}", "starts_at": f"t-{tok}", "ends_at": f"t-{flag}",
                            "status": f"Ongoing {tok}", "mcp_access_mode": f"allowed {flag}", "hasJoined": 1}])

    def retrieve_ctf(ctf_id: int):
        details = recorded("details")
        details.update(name=f"Drill {tok}", ai_usage_policy=f"agentic {flag}",
                       participating_team=dict(details["participating_team"], name=f"sapper {tok}"))
        details["challenges"][0].update(id=f"ch-{flag}", name=f"Web {tok}", description=f"d {tok}")
        return json.dumps(details)

    def retrieve_ctf_solves_for_team(ctf_id: int, team_id: int):
        solves = recorded("team_solves")
        category = solves["challenge_categories"][0]
        category.update(name=f"Web {flag}")
        category["solved_challenges"][0].update(id=f"ch-{tok}", category=f"Web {tok}")
        return json.dumps(solves)

    def retrieve_ctf_solves(ctf_id: int):
        return json.dumps([dict(s, team_id=f"team-{tok}", team_name=f"rival {flag}", challenge_name=f"Web {tok}",
                                challenge_category=f"Web {flag}", created_at=f"2026-11-20T10:05:00Z {flag}")
                           for s in recorded("all_solves")])

    def retrieve_ctf_scores(ctf_id: int):
        scores = recorded("scores")
        scores["scores"] = [dict(r, name=f"rival {tok}") for r in scores["scores"]]
        return json.dumps(scores)

    def retrieve_my_teams():
        return json.dumps([dict(t, id=f"team-{flag}", name=f"sapper {tok}") for t in recorded("my_teams")])

    def container_status(challenge_id: int):
        return json.dumps({"status": "ready", "hostname": f"10.10.0.5-{tok}", "ports": [31337]})

    def submit_flag(challenge_id: int, flag: str):
        return "Incorrect flag"

    extra = {f.__name__: f for f in (list_ctf_events, retrieve_ctf, retrieve_ctf_solves_for_team, retrieve_ctf_solves,
                                     retrieve_ctf_scores, retrieve_my_teams, container_status, submit_flag)}
    client = real(stubs(default_tools(extra=extra)).url, team_id=7)
    assert client.submit(101, flag).kind == "unparsed_reply"  # the flag is now a registered secret
    solved = client.team_solves(1)
    results = {"all_solves": client.all_solves(1), "events": client.events(), "details": client.details(1),
               "team_solves": (set(solved), solved.categories, solved.named), "scores": client.scores(1),
               "my_teams": client.my_teams(), "container_status": client.container_status(101)}
    for name, value in results.items():
        assert not _leaks(value) and "[redacted]" in repr(value), (name, value)
    assert results["all_solves"][0]["team_id"] == "team-[redacted]"


def test_fake_returned_fields_redacted(tmp_path):
    tok, flag = CANARY_TOKEN, CANARY_FLAG
    path = fake.write_state(tmp_path / "htb-fake.json", {
        "event": {"id": f"ev-{tok}", "name": f"Drill {flag}", "starts_at": f"t-{tok}", "ends_at": f"t-{flag}",
                  "status": f"Ongoing {tok}", "mcp_access_mode": f"allowed {flag}"},
        "teams": [{"id": f"team-{flag}", "name": f"sapper {tok}"}], "scores": [{"team": f"rival {tok}", "points": 1}],
        "challenges": [{"htb_id": 101, "name": f"Web {tok}", "category": f"web {flag}", "description": f"d {tok}",
                        "solves": 2, "has_container": True, "flag": "HTB{web}"}],
        "solved": [101], "target_host": f"host-{flag}",
        "all_solves": [{"team_id": f"team-{tok}", "team_name": f"rival {flag}", "challenge_id": f"ch-{flag}",
                        "challenge_name": f"Web {tok}", "at": f"2026-11-20T10:05:00Z {flag}"}]})
    client = fake.FakeClient(path, token=Secret(tok))
    assert client.submit(101, flag).outcome == "incorrect"  # the flag is now a registered secret
    client.container_start(101)
    solved = client.team_solves(1)
    results = {"all_solves": client.all_solves(f"ev-{tok}"), "events": client.events(),
               "details": client.details(f"ev-{tok}"), "team_solves": (solved.categories, solved.named),
               "scores": client.scores(1), "my_teams": client.my_teams(),
               "container_status": client.container_status(101)}
    results["details"].event_id = None  # the caller's own argument, not HTB's text
    for name, value in results.items():
        assert not _leaks(value) and "[redacted]" in repr(value), (name, value)
    assert client.challenge_solves(101) == 2 and not _leaks(client.container_start(101))


def test_join_not_exposed(stubs, tmp_path):
    def join_ctf_event(ctf_id: int) -> dict:
        return {"joined": True}

    stub = stubs(default_tools(extra={"join_ctf_event": join_ctf_event}))
    client = real(stub.url)
    client.tools()
    for call in (client.events, client.my_teams, lambda: client.details(1), lambda: client.team_solves(1),
                 lambda: client.all_solves(1), lambda: client.scores(1), lambda: client.submit(101, "HTB{x}")):
        call()
    assert not stub.called("join_ctf_event")
    assert not [name for name in dir(client) if "join" in name.lower()]
    for method in ("join", "join_ctf_event", "raw"):
        with pytest.raises(hc.HTBError, match="not an HTB client method"):
            client._call(method)
    assert not stub.called("join_ctf_event")
    text = mapping.MAPPING_FILE.read_text().replace('tool = "list_ctf_events"', 'tool = "join_ctf_event"')
    (tmp_path / "join.toml").write_text(text)
    with pytest.raises(ValueError, match="Join CTF Event is never mapped"):
        mapping.load(tmp_path / "join.toml")
    (tmp_path / "extra.toml").write_text(mapping.MAPPING_FILE.read_text() + '\n[join]\ntool = "x"\nverified = false\n')
    with pytest.raises(ValueError, match="unknown method"):
        mapping.load(tmp_path / "extra.toml")


def _token_dir(tmp_path, name="cfg", mode=0o700):
    folder = tmp_path / name
    folder.mkdir()
    folder.chmod(mode)
    return folder


def test_token_file_checks(tmp_path, monkeypatch):
    secret = "tok-should-never-appear-123"
    good = _token_dir(tmp_path) / "htb-mcp-token"
    good.write_text(secret + "\n")
    good.chmod(0o600)
    token = read_token(good)
    assert token.reveal() == secret and repr(token) == str(token) == "<htb token>"

    loose = _token_dir(tmp_path, "loose") / "htb-mcp-token"
    loose.write_text(secret)
    loose.chmod(0o644)
    link = _token_dir(tmp_path, "link") / "htb-mcp-token"
    link.symlink_to(good)
    open_folder = _token_dir(tmp_path, "open", 0o750) / "htb-mcp-token"
    open_folder.write_text(secret)
    open_folder.chmod(0o600)
    linked_folder = tmp_path / "linked"
    linked_folder.symlink_to(good.parent)
    cases = {loose: "chmod 600", link: "symbolic link", open_folder: "chmod 700",
             linked_folder / "htb-mcp-token": "not a link", tmp_path / "cfg" / "absent": "no token file"}
    for path, fix in cases.items():
        with pytest.raises(TokenError) as caught:
            read_token(path)
        assert fix in str(caught.value) and str(path.parent) in str(caught.value)
        assert secret not in str(caught.value)

    monkeypatch.setenv("SAPPER_HTB_TOKEN_FILE", str(loose))
    client = hc.make_client("real")
    assert client.state == "down" and "chmod 600" in client.reason and secret not in client.reason
    with pytest.raises(hc.Unavailable):
        client.submit(1, "HTB{x}")
    monkeypatch.setenv("SAPPER_HTB_TOKEN_FILE", str(good))
    client = hc.make_client("real")
    assert client.state == "ok" and secret not in repr(client) and secret not in json.dumps(dict(os.environ))
    with pytest.raises(TypeError):
        import pickle
        pickle.dumps(token)


def test_canary_never_leaks(stubs, downloads, tmp_path, monkeypatch, capfd, caplog):
    caplog.set_level(logging.DEBUG)
    data = tmp_path / "data"
    token_file = _token_dir(tmp_path, "config") / "htb-mcp-token"
    token_file.write_text(CANARY_TOKEN + "\n")
    token_file.chmod(0o600)
    reflect = {"on": True}

    def submit_flag(challenge_id: int, flag: str) -> dict:
        if reflect["on"]:
            return {"message": f"Incorrect flag {flag} for {CANARY_TOKEN}"}
        return {"status": "incorrect", "message": "no"}

    def retrieve_ctf_scores(ctf_id: int) -> dict:
        raise RuntimeError(f"library broke near {CANARY_TOKEN}")  # (the flag is not known to Sapper yet here)

    stub = stubs(default_tools(downloads.url, {"submit_flag": submit_flag, "retrieve_ctf_scores": retrieve_ctf_scores}),
                 descriptions={"retrieve_ctf": f"Details (auth {CANARY_TOKEN})"})
    monkeypatch.setenv("SAPPER_DATA_DIR", str(data))
    monkeypatch.setenv("SAPPER_HTB_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("SAPPER_HTB_MCP_URL", stub.url)
    texts = []

    assert cli.main(["htb", "tools", "--refresh"]) == 0
    saved = data / "runs" / "htb" / "htb-tools.json"
    assert saved.stat().st_mode & 0o777 == 0o600
    assert cli.main(["htb", "tools"]) == 0
    assert cli.main(["htb", "info", "details", "--id", "1"]) == 0
    assert cli.main(["htb", "info", "scores", "--id", "1"]) == 2  # the tool's error, redacted

    client = hc.make_client()
    redact.install(client.redactor)
    client.event_id = 1
    first = client.submit(101, CANARY_FLAG)  # the reply echoes the flag and the token: no clear verdict
    assert (first.outcome, first.kind) == ("unknown", "unparsed_reply")
    texts.append(first.text)
    stub.fault = 500
    texts.append(client.submit(101, CANARY_FLAG).text)
    stub.fault = None
    reflect["on"] = False
    with pytest.raises(hc.HTBError) as caught:
        client.scores(1)
    texts.append(str(caught.value))
    assert client.download(101, tmp_path / "files") == ["web_1.zip"]  # a signed URL with two redirects
    with pytest.raises(hc.HTBError) as caught:
        hc.fetch(f"{downloads.url}/missing?sig={CANARY_SIG}", tmp_path / "files", None, client.redactor)
    texts.append(str(caught.value))
    assert "127.0.0.1" in texts[-1] and "missing" not in texts[-1]
    # SDK-level log lines, and an uncaught exception's traceback.
    logging.getLogger("client").warning("session error: token %s flag %s", CANARY_TOKEN, CANARY_FLAG)
    logging.getLogger("httpx2").error(f"GET {downloads.url}/file/x?sig={CANARY_SIG}")
    try:
        raise ValueError(f"inner {CANARY_TOKEN}")
    except ValueError:
        logging.getLogger("mcp.client.streamable_http").exception("transport failed for %s", CANARY_FLAG)
        sys.excepthook(*sys.exc_info())
    texts.append(repr(client))

    out, err = capfd.readouterr()
    assert "Incorrect flag" in out or "Incorrect flag" in "".join(texts)
    canaries = (CANARY_TOKEN, CANARY_FLAG, CANARY_SIG)
    logged = caplog.text + "".join(r.getMessage() + (r.exc_text or "") for r in caplog.records)
    assert "transport failed" in logged and "inner" in err
    for name, text in (("stdout", out), ("stderr", err), ("logs", logged), ("texts", "\n".join(texts))):
        for canary in canaries:
            assert canary not in text, (name, canary)
    for path in tmp_path.rglob("*"):
        if path.is_file() and path != token_file:
            body = path.read_bytes()
            assert not any(c.encode() in body for c in canaries), path


def test_downloads(downloads, tmp_path):
    r = redact.Redactor()
    dest = tmp_path / "dl"
    with pytest.raises(hc.HTBError, match="only https"):
        hc.fetch(f"http://example.com/file?sig={CANARY_SIG}", dest, None, r)  # refused before any connection
    with pytest.raises(hc.HTBError, match="only https") as caught:
        hc.fetch(f"{downloads.url}/to-http?sig={CANARY_SIG}", dest, None, r)
    assert "example.invalid" in str(caught.value) and CANARY_SIG not in str(caught.value)
    with pytest.raises(hc.HTBError, match="more than 3 redirects"):
        hc.fetch(f"{downloads.url}/hop/4/a.bin?sig={CANARY_SIG}", dest, None, r)
    assert hc.fetch(f"{downloads.url}/hop/3/a.bin?sig={CANARY_SIG}", dest, None, r) == "a.bin"
    assert not any("Authorization" in h or "authorization" in h for h in downloads.headers)
    for path in ("/big", "/big-chunked"):
        with pytest.raises(hc.HTBError, match="cap"):
            hc.fetch(f"{downloads.url}{path}", dest, "big.bin", r, cap_bytes=1000)
    assert sorted(p.name for p in dest.iterdir()) == ["a.bin"]  # no partial or temp file left
    with pytest.raises(hc.HTBError) as caught:
        hc.fetch(f"{downloads.url}/missing/secret-path?sig={CANARY_SIG}", dest, None, r)
    assert str(caught.value) == "download from 127.0.0.1 failed: HTTP 404"
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert hc.fetch(f"{downloads.url}/disposition", dest, None, r) == "evil_name.zip"
    assert hc.fetch(f"{downloads.url}/file/x", dest, "../../.hidden;rm -rf.zip", r) == "hidden_rm_-rf.zip"
    assert hc.safe_name("..", "fallback") == "fallback" and len(hc.safe_name("a" * 300, "f")) == 100


def test_download_short_body_refused(downloads, tmp_path):
    dest = tmp_path / "dl"
    with pytest.raises(hc.HTBError, match=r"^download from 127\.0\.0\.1 failed: incomplete \(3 of 12 bytes\)$"):
        hc.fetch(f"{downloads.url}/short?sig={CANARY_SIG}", dest, "short.bin", redact.Redactor())
    assert not list(dest.iterdir())  # neither the truncated file nor its temp file


@pytest.fixture
def fake_state(tmp_path, monkeypatch):
    files = tmp_path / "files" / "web1"
    files.mkdir(parents=True)
    (files / "app source.py").write_text("print('hi')\n")
    (files / "link").symlink_to(files / "app source.py")
    path = fake.write_state(tmp_path / "htb-fake.json", {
        "event": {"id": 1, "name": "Drill", "flag_format": "HTB{...}"},
        "teams": [{"id": 7, "name": "sapper"}], "scores": [{"team": "sapper", "points": 0, "rank": 1}],
        "challenges": [
            {"htb_id": 101, "name": "Web 1", "category": "web", "description": "d", "points": 100, "solves": 3,
             "has_container": True, "files": "files/web1", "flag": "HTB{web}"},
            {"htb_id": 102, "name": "Pwn 1", "category": "pwn", "description": "d", "points": 200, "solves": 1,
             "has_container": True, "flag": "HTB{pwn}"}],
        "all_solves": [{"team_id": 9, "team_name": "rival", "challenge_id": 102, "challenge_name": "Pwn 1",
                        "at": "2026-11-20T10:05:00Z"}]})
    monkeypatch.setenv("SAPPER_HTB_FAKE", str(path))
    monkeypatch.setenv("SAPPER_HTB_CLIENT", "fake")
    return path


def test_fake_client(fake_state, tmp_path, capsys):
    client = hc.make_client(token=Secret(CANARY_TOKEN))
    assert client.kind == "fake" and client.tools() and client.state == "ok"
    assert client.events()[0].name == "Drill"
    details = client.details(1)
    assert details.flag_format is None and [c.htb_id for c in details.challenges] == [101, 102]
    assert details.challenges[0].has_files and not details.challenges[1].has_files
    assert (details.team_id, details.team_name, details.ai_usage_policy) == (7, "sapper", "agentic_ai")
    assert client.my_teams()[0].id == 7 and client.scores(1)[0].team == "sapper"
    assert client.download(101, tmp_path / "dl") == ["app_source.py"]  # links are not copied

    # One container at a time; HTB's start names no target, the status does once ready; an instance that dies.
    assert client.container_status(101).state == "stopped"  # HTB's 404: nothing runs
    assert client.container_start(101) == hc.ContainerStatus(None, None)
    with pytest.raises(hc.HTBError, match="another container"):
        client.container_start(102)
    assert client.container_stop(101).state is None  # stopped
    assert client.container_stop(101).state == "stopped"  # HTB's 403 "You haven't started this container yet."
    fake.set_knob(fake_state, "ready_after", 2)
    client.container_start(102)
    assert [client.container_status(102).target for _ in range(2)] == [None, None]
    status = client.container_status(102)
    assert status.state == "ready" and status.target.startswith("127.0.0.1:")
    fake.set_knob(fake_state, "ready_after", None)
    fake.set_knob(fake_state, "instance_dies", 1)
    assert client.container_status(102).state == "stopped"

    assert client.submit(101, "HTB{nope}").outcome == "incorrect"
    assert client.submit(101, "HTB{web}").outcome == "correct"
    assert client.team_solves(1) == {101} and client.challenge_solves(101) == 4
    assert client.details(1).challenges[0].solved is True and client.details(1).challenges[1].solved is False
    rival, ours = client.all_solves(1)  # HTB names the challenge and its category, not its id
    assert rival["team_name"] == "rival" and rival["challenge_id"] is None and rival["challenge_category"] == "pwn"
    assert {k: ours[k] for k in ("team_id", "team_name", "challenge_id", "challenge_name")} == {
        "team_id": 7, "team_name": "sapper", "challenge_id": None, "challenge_name": "Web 1"} and ours["at"]
    capsys.readouterr()
    assert cli.main(["htb", "info", "all_solves", "--id", "1"]) == 0
    assert json.loads(capsys.readouterr().out) == [rival, ours]  # plain dicts, not strings

    def submits():
        return len(fake.calls(fake_state, "submit"))

    n = submits()
    fake.set_knob(fake_state, "fail_before_send", 1)
    assert client.submit(102, "HTB{pwn}").outcome == "not_sent" and submits() == n  # never received
    result = client.submit(102, "HTB{x}")
    assert result.outcome == "incorrect" and submits() == n + 1  # exactly one received
    fake.set_knob(fake_state, "timeout_after_send", 1)
    result = client.submit(102, "HTB{pwn}")
    assert (result.outcome, result.kind) == ("unknown", "no_reply") and 102 in client.team_solves(1)  # judged, reply lost
    fake.set_knob(fake_state, "unparsed_reply", 1)
    assert client.submit(102, "HTB{x}").kind == "unparsed_reply"
    fake.set_knob(fake_state, "rate_limited", {"retry_after": 9, "times": 1})
    result = client.submit(102, "HTB{x}")
    assert (result.outcome, result.kind, result.retry_after) == ("unknown", "no_reply", 9.0)
    fake.set_knob(fake_state, "rate_limited", {"retry_after": 4, "times": 1})
    with pytest.raises(hc.HTBError) as caught:
        client.events()
    assert caught.value.retry_after == 4.0
    fake.set_knob(fake_state, "reflect_secrets", 1)
    result = client.submit(102, "HTB{reflected_secret}")
    assert "HTB{reflected_secret}" not in result.text and CANARY_TOKEN not in result.text and "[redacted]" in result.text
    fake.set_knob(fake_state, "down", 1)
    with pytest.raises(hc.Unavailable):
        client.events()
    assert client.events()  # a count of 1: it came back
    fake.set_knob(fake_state, "down", True)
    assert client.submit(101, "HTB{web}").outcome == "not_sent"
    fake.set_knob(fake_state, "down", None)
    calls = fake.calls(fake_state)
    assert all("HTB{" not in json.dumps(c) for c in calls)  # flags only as hashes
    assert [c["method"] for c in calls].count("submit") == submits()
    with pytest.raises(ValueError):
        fake.set_knob(fake_state, "explode")

    none = hc.make_client("none")
    assert none.state == "down"
    with pytest.raises(hc.Unavailable, match="disabled"):
        none.details(1)
    with pytest.raises(hc.Unavailable, match="disabled"):
        none.all_solves(1)


# --- HTB's error objects (a successful tool result whose body is {"error": ..., "status_code": ...}) ---

HTB_403 = {"error": "Error retrieving CTF resources: Client error '403 Forbidden' for url "
                    "'https://ctf.hackthebox.com/api/ctfs/980001'\n"
                    "For more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/403",
           "status_code": 403}  # the exact body seen on 2026-11-16


def refusing_tools(box, structured=False):
    """Every tool the tests call answers ``box["body"]``: as JSON text only (no return annotation), or also as
    structuredContent (``-> dict``)."""
    if structured:
        def retrieve_ctf(ctf_id: int) -> dict:
            return box["body"]

        def submit_flag(challenge_id: int, flag: str) -> dict:
            return box["body"]
        return default_tools(extra={"retrieve_ctf": retrieve_ctf, "submit_flag": submit_flag})

    def reply():
        return json.dumps(box["body"])

    def list_ctf_events():
        return reply()

    def retrieve_ctf(ctf_id: int):
        return reply()

    def retrieve_ctf_scores(ctf_id: int):
        return reply()

    def retrieve_my_teams():
        return reply()

    def get_download_link(challenge_id: int):
        return reply()

    def start_container(challenge_id: int):
        return reply()

    def stop_container(challenge_id: int):
        return reply()

    def container_status(challenge_id: int):
        return reply()

    def submit_flag(challenge_id: int, flag: str):
        return reply()

    return default_tools(extra={f.__name__: f for f in (
        list_ctf_events, retrieve_ctf, retrieve_ctf_scores, retrieve_my_teams, get_download_link, start_container,
        stop_container, container_status, submit_flag)})


def _calls(client, tmp_path):
    return {"events": client.events, "details": lambda: client.details(1), "scores": lambda: client.scores(1),
            "my_teams": client.my_teams, "download": lambda: client.download(101, tmp_path / "files"),
            "container_start": lambda: client.container_start(101), "container_stop": lambda: client.container_stop(101),
            "container_status": lambda: client.container_status(101)}


def test_error_object_raises_for_every_method(stubs, tmp_path):
    box = {"body": HTB_403}
    client = real(stubs(refusing_tools(box)).url, team_id=7)
    for method, call in _calls(client, tmp_path).items():
        with pytest.raises(hc.ErrorReply) as caught:
            call()
        error = caught.value
        assert isinstance(error, hc.HTBError) and error.status_code == 403 and error.retry_after is None, method
        assert str(error).startswith(f"{method}: HTB refused (403 Forbidden): not joined, not started, or not allowed"), str(error)
        assert "Error retrieving CTF resources" in str(error) and "http" not in str(error), str(error)
        assert error.__cause__ is None and error.__context__ is None
    assert not (tmp_path / "files").exists()  # no link, so nothing fetched

    # Secrets HTB reflects in the error text are redacted; the cap holds.
    assert client.submit(101, CANARY_FLAG).outcome == "unknown"  # the flag is now a registered secret
    box["body"] = {"error": f"denied {CANARY_TOKEN} {CANARY_FLAG} at https://ctf.hackthebox.com/x?sig={CANARY_SIG} "
                            + "x" * 400, "status_code": 401}
    with pytest.raises(hc.ErrorReply) as caught:
        client.details(1)
    text = str(caught.value)
    assert caught.value.status_code == 401 and text.startswith("details: HTB refused (401 Unauthorized)")
    assert not _leaks(text) and CANARY_SIG not in text and "http" not in text and "[redacted]" in text
    assert len(text) <= redact.CAP


def test_error_object_status_codes(stubs, tmp_path):
    box = {}
    client = real(stubs(refusing_tools(box)).url, team_id=7)
    cases = [({"error": "Too many requests", "status_code": 429}, "details: HTB rate limited (429 Too Many Requests); HTB said: Too many requests", None),
             ({"error": "Too many requests, retry after 30 seconds", "status_code": 429},
              "details: HTB rate limited (429 Too Many Requests), retry after 30 s;", 30.0),
             ({"error": "slow down", "status_code": 429, "retry_after": 12}, "details: HTB rate limited", 12.0),
             ({"error": "Client error '404 Not Found' for url 'https://ctf.hackthebox.com/api/ctfs/9'", "status_code": 404},
              "details: HTB says not found (404 Not Found); HTB said: Client error '404 Not Found' for url '[url]'", None),
             ({"error": "Server error '500 Internal Server Error'", "status_code": 500, "detail": "upstream"},
              "details: HTB upstream error 500; HTB said: Server error '500 Internal Server Error' upstream", None),
             ({"error": "teapot", "status_code": 418}, "details: HTB upstream error 418; HTB said: teapot", None)]
    for body, starts, retry in cases:
        box["body"] = body
        with pytest.raises(hc.ErrorReply) as caught:
            client.details(1)
        assert str(caught.value).startswith(starts), (body, str(caught.value))
        assert caught.value.status_code == body["status_code"] and caught.value.retry_after == retry, body

    # Structured content (a tool with an output schema) is recognised the same way.
    structured = real(stubs(refusing_tools(box, structured=True)).url)
    box["body"] = HTB_403
    with pytest.raises(hc.ErrorReply) as caught:
        structured.details(1)
    assert caught.value.status_code == 403
    result = structured.submit(101, "HTB{x}")
    assert (result.outcome, result.kind) == ("unknown", "unparsed_reply") and result.text.startswith("submit: HTB refused (403")


def test_error_object_submit(stubs):
    box = {}
    stub = stubs(refusing_tools(box))
    client = real(stub.url)
    cases = [(HTB_403, "unparsed_reply", None, "submit: HTB refused (403 Forbidden)"),
             ({"error": "no", "status_code": 401}, "unparsed_reply", None, "submit: HTB refused (401 Unauthorized)"),
             ({"error": "Too many requests, retry after 20", "status_code": 429}, "no_reply", 20.0, "submit: HTB rate limited"),
             ({"error": "Too many requests", "status_code": 429}, "no_reply", None, "submit: HTB rate limited"),
             ({"error": "Server error '502 Bad Gateway'", "status_code": 502}, "no_reply", None, "submit: HTB upstream error 502"),
             ({"error": "Server error '500'", "status_code": 500}, "no_reply", None, "submit: HTB upstream error 500"),
             ({"error": "Correct flag!", "status_code": 404}, "unparsed_reply", None, "submit: HTB says not found")]
    for body, kind, retry, starts in cases:
        box["body"] = body
        before = len(stub.called("submit_flag"))
        result = client.submit(101, CANARY_FLAG)
        assert (result.outcome, result.kind, result.retry_after) == ("unknown", kind, retry), (body, result)
        assert result.text.startswith(starts) and "http" not in result.text, result.text
        assert len(stub.called("submit_flag")) == before + 1
    box["body"] = {"error": f"Correct flag! {CANARY_FLAG} {CANARY_TOKEN}", "status_code": 403}  # never a verdict
    result = client.submit(101, CANARY_FLAG)
    assert (result.outcome, result.kind) == ("unknown", "unparsed_reply") and not _leaks(result.text)


def test_error_key_in_data_is_data(stubs):
    """A reply that carries an ``error`` field among its own data, or an empty error, or a 2xx code, is still data."""
    def retrieve_ctf(ctf_id: int) -> dict:
        return {"name": "Drill", "flag_format": "HTB{...}", "error": "none", "status_code": 403, "challenges": [
            {"id": 101, "name": "Web 1", "category": "Web", "points": 100, "error": "x", "status_code": 500}]}

    def retrieve_ctf_scores(ctf_id: int) -> dict:
        return {"scores": [{"id": 7, "name": "sapper", "points": 100}], "error": "stale cache", "status_code": 429}

    def retrieve_my_teams():
        return json.dumps([{"id": 7, "name": "sapper", "error": None, "status_code": 200}])

    def submit_flag(challenge_id: int, flag: str) -> dict:
        return {"status": "incorrect", "message": "Incorrect flag", "error": "wrong flag", "status_code": 400}

    client = real(stubs(default_tools(extra={f.__name__: f for f in (
        retrieve_ctf, retrieve_ctf_scores, retrieve_my_teams, submit_flag)})).url)
    assert client.details(1).challenges[0].name == "Web 1"
    assert client.scores(1) == [hc.ScoreRow("sapper", 100, 1, 7)]
    assert client.my_teams() == [hc.Team(7, "sapper")]
    result = client.submit(101, "HTB{x}")  # data (no verdict: an unrecorded wording), not HTB's refusal
    assert (result.outcome, result.kind) == ("unknown", "unparsed_reply") and "no clear verdict" in result.text
    for body in ({"error": "", "status_code": 403}, {"error": "x", "status_code": 200}, {"error": "x"},
                 {"error": "x", "status_code": True}, {"error": "x", "status_code": "403"},
                 {"error": "x", "status_code": 403, "data": []}, [HTB_403], "error"):
        assert hc.error_object(body) is None, body
    assert hc.error_object(HTB_403) is HTB_403
    assert hc.error_object({"error": "x", "status_code": 429, "message": "m", "detail": "d", "retry_after": "5"})
    # An optional field with an unusable value is ignored, never a reason to treat the object as data.
    for body in ({"error": "x", "status_code": 403, "message": 5}, {"error": "x", "status_code": 403, "detail": None},
                 {"error": "x", "status_code": 403, "message": None, "detail": ["d"]},
                 {"error": "x", "status_code": 429, "retry_after": "soon"},
                 {"error": "x", "status_code": 429, "retry_after": None}, {"error": "x", "status_code": 429, "retry_after": True},
                 {"error": "x", "status_code": 429, "retry_after": {"s": 5}}, {"error": "x", "status_code": 429, "retry_after": "Infinity"}):
        assert hc.error_object(body) is body, body


def test_error_object_unusable_optional_fields(stubs, tmp_path):
    """HTB's refusal with a null detail and a message that reads like a verdict is still an error: never incorrect,
    and a container stop raises rather than looking successful."""
    body = {"error": "upstream refused", "status_code": 403, "message": "Incorrect flag", "detail": None}
    box = {"body": body}
    stub = stubs(refusing_tools(box))
    client = real(stub.url, team_id=7)
    result = client.submit(101, "HTB{x}")
    assert (result.outcome, result.kind, result.retry_after) == ("unknown", "unparsed_reply", None), result
    assert result.text.startswith("submit: HTB refused (403 Forbidden)") and "upstream refused Incorrect flag" in result.text
    with pytest.raises(hc.ErrorReply) as caught:
        client.container_stop(101)
    assert caught.value.status_code == 403 and "upstream refused Incorrect flag" in str(caught.value)
    box["body"] = {"error": "slow down", "status_code": 429, "message": 5, "retry_after": "soon"}
    with pytest.raises(hc.ErrorReply) as caught:
        client.container_status(101)
    assert caught.value.retry_after is None and str(caught.value) == (
        "container_status: HTB rate limited (429 Too Many Requests); HTB said: slow down")
    box["body"] = {"error": "slow down, retry after 9", "status_code": 429, "retry_after": None}  # falls back to the text
    assert client.submit(101, "HTB{x}").retry_after == 9.0


# Retry hints: (value, what the client returns). Negative or non-finite is no hint; anything huge is capped.
RETRY_HINTS = [("Infinity", None), ("1e309", None), ("nan", None), ("-5", None), ("999999999", hc.MAX_RETRY_AFTER),
               ("12", 12.0)]


def test_retry_hint_capped_from_error_object(stubs):
    assert hc.MAX_RETRY_AFTER == 300.0
    box = {}
    client = real(stubs(refusing_tools(box)).url, team_id=7)
    numbers = [(float("inf"), None), (float("nan"), None), (-5, None), (999999999, hc.MAX_RETRY_AFTER), (12, 12.0)]
    for value, expected in RETRY_HINTS + numbers:
        assert hc.retry_after_seconds(value) == expected, value
        box["body"] = {"error": "slow down", "status_code": 429, "retry_after": value}
        result = client.submit(101, "HTB{x}")
        assert (result.outcome, result.kind) == ("unknown", "no_reply") and result.retry_after == expected, (value, result)
        with pytest.raises(hc.ErrorReply) as caught:
            client.details(1)
        assert caught.value.retry_after == expected, value
    # The same hint in the error text.
    for text, expected in (("retry after 999999999", hc.MAX_RETRY_AFTER), ("try again in 45 seconds", 45.0)):
        box["body"] = {"error": text, "status_code": 429}
        assert client.submit(101, "HTB{x}").retry_after == expected, text
        with pytest.raises(hc.ErrorReply) as caught:
            client.details(1)
        assert caught.value.retry_after == expected, text
    # An HTTP date far in the future is capped too; one in the past means now.
    assert hc.retry_after_seconds("Fri, 31 Dec 9999 23:59:59 GMT") == hc.MAX_RETRY_AFTER
    assert hc.retry_after_seconds("Thu, 01 Jan 1970 00:00:00 GMT") == 0.0


def test_retry_hint_capped_from_header(stubs):
    def submit_flag(challenge_id: int, flag: str) -> dict:
        return {"status": "incorrect", "message": "Incorrect flag"}

    stub = stubs(default_tools(extra={"submit_flag": submit_flag}))
    client = real(stub.url)
    client.tools()
    stub.fault = 429
    for value, expected in RETRY_HINTS:
        stub.retry_header = value.encode()
        result = client.submit(101, "HTB{x}")
        assert (result.outcome, result.kind) == ("unknown", "no_reply") and result.retry_after == expected, (value, result)


# Hints no client method may raise on: none is usable. A number too large for a float is no hint, as infinity is.
ODD_HINTS = [10**400, "1" + "0" * 400, -10**400, [7], {"s": 7}, b"7", "", "   "]


def test_odd_retry_hint_never_raises(stubs):
    for value in ODD_HINTS:
        assert hc.retry_after_seconds(value) is None, value
    # In a 429 error object (bytes cannot travel in JSON, so only the call above sees b"7").
    box = {}
    client = real(stubs(refusing_tools(box)).url, team_id=7)
    for value in ODD_HINTS:
        if isinstance(value, bytes):
            continue
        box["body"] = {"error": "slow down", "status_code": 429, "retry_after": value}
        result = client.submit(101, "HTB{x}")
        assert (result.outcome, result.kind, result.retry_after) == ("unknown", "no_reply", None), (value, result)
        with pytest.raises(hc.ErrorReply) as caught:
            client.details(1)
        assert caught.value.retry_after is None, value
    # In the Retry-After header of a 429 (a header is text: the number's digits, an empty or blank value).
    def submit_flag(challenge_id: int, flag: str) -> dict:
        return {"status": "incorrect", "message": "Incorrect flag"}

    stub = stubs(default_tools(extra={"submit_flag": submit_flag}))
    client = real(stub.url, team_id=7)
    client.tools()
    stub.fault = 429
    for value in (str(10**400), str(-10**400), "", "   "):
        stub.retry_header = value.encode()
        result = client.submit(101, "HTB{x}")
        assert (result.outcome, result.kind, result.retry_after) == ("unknown", "no_reply", None), (value, result)
        with pytest.raises(hc.HTBError) as caught:
            client.details(1)
        assert caught.value.retry_after is None, value
