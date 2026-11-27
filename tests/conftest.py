"""Shared fixtures: a temporary data folder, a fake flag checker, and a toy challenge."""

import hashlib
import json
import shutil
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

TOY_FLAG = "flag{fake_toy_flag_for_tests}"
TOKEN = "test-token"


class FakeChecker:
    """Implements the plan's checker API in memory: /health, POST /check, GET /checks."""

    def __init__(self):
        self.hashes = {("test", "toy"): hashlib.sha256(TOY_FLAG.encode()).hexdigest()}
        self.log = []
        self.fail_with = None  # an HTTP status to answer every /check with
        checker = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, body, headers=()):
                data = json.dumps(body).encode()
                self.send_response(code)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _authorised(self):
                return self.headers.get("Authorization") == f"Bearer {TOKEN}"

            def do_GET(self):
                url = urlsplit(self.path)
                if url.path == "/health":
                    return self._send(200, {"ok": True})
                if not self._authorised():
                    return self._send(401, {"error": "unauthorised"})
                if url.path == "/checks":
                    attempt = parse_qs(url.query).get("attempt_id", [""])[0]
                    return self._send(200, {"checks": [c for c in checker.log if c["attempt_id"] == attempt]})
                self._send(404, {})

            def do_POST(self):
                if not self._authorised():
                    return self._send(401, {"error": "unauthorised"})
                if checker.fail_with:
                    return self._send(checker.fail_with, {"retry_after": 0}, [("Retry-After", "0")])
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                stored = checker.hashes.get((body["set"], body["challenge"]))
                if stored is None:
                    return self._send(404, {"error": "unknown challenge"})
                correct = hashlib.sha256(body["flag"].strip().encode()).hexdigest() == stored
                checked_at = datetime.now(timezone.utc).isoformat()
                checker.log.append({"attempt_id": body["attempt_id"], "set": body["set"],
                                    "challenge": body["challenge"], "correct": correct, "checked_at": checked_at})
                self._send(200, {"correct": correct, "checked_at": checked_at})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def checker():
    fake = FakeChecker()
    yield fake
    fake.server.shutdown()


@pytest.fixture
def data_dir(tmp_path, monkeypatch, checker):
    """A data folder with a toy challenge in the test set and a checker.env for the fake checker."""
    root = tmp_path / "data"
    toy = root / "benchmarks" / "test" / "toy"
    (toy / "files").mkdir(parents=True)
    (toy / "files" / "note.txt").write_text("nothing to see\n")
    (toy / "challenge.json").write_text(json.dumps(
        {"id": "toy", "name": "toy", "category": "misc", "description": "A toy.", "files": ["note.txt"]}))
    env = tmp_path / "checker.env"
    env.write_text(f"SAPPER_CHECK_URL={checker.url}\nSAPPER_CHECK_TOKEN={TOKEN}\n")
    env.chmod(0o600)
    monkeypatch.setenv("SAPPER_DATA_DIR", str(root))
    monkeypatch.setenv("SAPPER_CHECKER_ENV", str(env))
    monkeypatch.setenv("SAPPER_FAKE_FLAG", TOY_FLAG)
    return root


@pytest.fixture
def outside_tmp():
    """A folder outside /tmp: a view replaces /tmp, so a fake home under pytest's ``tmp_path`` would be hidden
    inside it for that reason alone, and a test that it is hidden would prove nothing."""
    base = Path.home() / ".cache"
    base.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="sapper-view-test-", dir=base))
    yield root
    shutil.rmtree(root, ignore_errors=True)
