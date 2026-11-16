"""The flag checker client and the ``sapper-submit`` command.

Standard library only: the runner copies this file into each attempt as
``<run dir>/bin/sapper-submit`` (run by ``/usr/bin/python3``) with the attempt's
settings written in, so nothing depends on environment variables (Codex strips
variables named like ``*TOKEN*`` from its shell). The runner also imports it.

``sapper-submit <flag>`` prints exactly one of ``correct``, ``incorrect`` or
``error: <reason>, retry`` (or ``recorded (not graded)`` for a set with a local receipt and no checker). It appends one complete, locked and flushed JSON line
to the attempt's ``submissions.jsonl`` before printing. The line holds the flag's
SHA-256, never the flag. A rate limit, a server error or a network failure is an
error, never ``incorrect``.

**Hack The Box mode** (Plan 008; the config has an ``htb`` entry: ``{"candidates": <path>,
"verdicts": <path>, "wait_s": <seconds>}``, both paths in ``<run dir>/htb/``). Nothing is checked
here; the controller's flag gate decides.

- ``sapper-submit '<flag>'``: an empty value, more than one line, or more than 512 bytes is refused
  with ``error: <reason>, retry`` (surrounding whitespace is stripped first). Otherwise one locked,
  fsynced line ``{"request_id": <32 hex>, "flag": <value>, "at": <unix time>}`` is appended to the
  candidates file (mode 0600); this file is the only place the value is written. Then the verdicts
  file is read every 0.2 s for up to ``wait_s`` seconds for an entry under this ``request_id``.
- **Verdicts file contract** (written by the controller, never by this script): one JSON object
  keyed by request id::

      {"<request_id>": {"flag_id": "F7", "status": "<status>", "final": true|false,
                        "message": "<one line to print>"}}

  An entry with ``"final": true`` → its ``message`` is printed and the script exits 0 at once. When
  the wait runs out → the message of the non-final entry if there is one, else ``pending: recorded,
  not checked yet; run: sapper-submit --check``; exit 0. A missing, unreadable or garbled verdicts
  file (or an entry that is not an object) counts as "no entry yet". Only the first line of a
  message is printed (cut at 500 characters; the ``status`` when the message is empty).
- ``sapper-submit --check [FLAG_ID]``: the current ``message`` of that flag id, or, with no id, one
  line ``<flag_id>: <message>`` per flag id in the file (this attempt's); ``no verdict yet`` when
  there is none. Exit 0.

No flag value is ever printed.
"""

import fcntl
import hashlib
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

HTTP_TIMEOUT_S = 10
ATTEMPTS = 3          # tries per check, all with the same request id
MAX_WAIT_S = 10       # longest Retry-After honoured between tries
HTB_MAX_FLAG_BYTES = 512
HTB_POLL_S = 0.2
HTB_MAX_VERDICTS_BYTES = 1 << 20
HTB_MAX_MESSAGE = 500
HTB_PENDING = "pending: recorded, not checked yet; run: sapper-submit --check"


class Unavailable(Exception):
    """The checker gave no answer (network, 5xx, 429, auth, unknown challenge)."""


def load_env(path):
    """``KEY=VALUE`` lines of an env file, as a dict. The values are never printed."""
    values = {}
    with open(path) as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip().removeprefix("export ").strip()] = value.strip().strip("'\"")
    return values


def flag_sha256(flag):
    return hashlib.sha256(flag.strip().encode()).hexdigest()


def _request(method, url, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("User-Agent", "sapper")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_S) as response:
        return json.loads(response.read() or b"null")


def _retry_after(error):
    try:
        return min(float(error.headers.get("Retry-After", "")), MAX_WAIT_S)
    except (TypeError, ValueError):
        return 2.0


def check(url, token, set_name, challenge, flag, attempt_id, request_id):
    """``{"correct": bool, "checked_at": str}`` from ``POST /check``, or raise Unavailable."""
    body = {"set": set_name, "challenge": challenge, "flag": flag.strip(),
            "attempt_id": attempt_id, "request_id": request_id}
    reason = "no answer"
    for attempt in range(ATTEMPTS):
        wait = 1.0 * (attempt + 1)
        try:
            answer = _request("POST", url.rstrip("/") + "/check", token, body)
            if not isinstance(answer, dict) or not isinstance(answer.get("correct"), bool):
                raise Unavailable("checker sent an unexpected answer")
            return answer
        except urllib.error.HTTPError as error:
            if error.code in (400, 401, 403, 404, 409):
                raise Unavailable(f"checker said HTTP {error.code}") from None
            reason = "rate limited" if error.code == 429 else f"checker said HTTP {error.code}"
            wait = _retry_after(error) if error.code == 429 else wait
        except (urllib.error.URLError, OSError, ValueError) as error:
            reason = f"checker unreachable ({type(error).__name__})"
        if attempt + 1 < ATTEMPTS:
            time.sleep(wait)
    raise Unavailable(reason)


def list_checks(url, token, attempt_id):
    """The checker's logged checks for one attempt (``GET /checks``), or raise Unavailable."""
    query = urllib.parse.urlencode({"attempt_id": attempt_id})
    try:
        answer = _request("GET", f"{url.rstrip('/')}/checks?{query}", token)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise Unavailable(f"checker unreachable ({type(error).__name__})") from None
    checks = answer.get("checks") if isinstance(answer, dict) else answer
    if not isinstance(checks, list):
        raise Unavailable("checker sent an unexpected answer")
    return checks


def append_record(path, record):
    """Append one complete JSON line under an exclusive lock, flushed to disk."""
    line = (json.dumps(record, sort_keys=True) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


def _htb_verdicts(path):
    """The verdicts file as a dict; ``{}`` when it is missing, unreadable, too large or garbled."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return {}
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return {}
        data = os.read(fd, HTB_MAX_VERDICTS_BYTES + 1)
    except OSError:
        return {}
    finally:
        os.close(fd)
    if len(data) > HTB_MAX_VERDICTS_BYTES:
        return {}
    try:
        verdicts = json.loads(data)
    except ValueError:
        return {}
    return verdicts if isinstance(verdicts, dict) else {}


def _htb_message(entry):
    lines = str(entry.get("message") or entry.get("status") or "").splitlines()
    return (lines[0] if lines else "")[:HTB_MAX_MESSAGE]


def _htb_check(htb, flag_id):
    latest = {}  # flag id -> message, the last entry in the file winning
    for request_id, entry in _htb_verdicts(htb["verdicts"]).items():
        if isinstance(entry, dict):
            latest[str(entry.get("flag_id") or request_id[:8])] = _htb_message(entry)
    if flag_id is not None:
        print(latest.get(flag_id, "no verdict yet"))
    elif latest:
        for key, message in latest.items():
            print(f"{key}: {message}")
    else:
        print("no verdict yet")
    return 0


def htb_main(config, argv):
    """``sapper-submit`` for a Hack The Box attempt; see the module docstring."""
    htb = config["htb"]
    if len(argv) in (2, 3) and argv[1] == "--check":
        return _htb_check(htb, argv[2] if len(argv) == 3 else None)
    if len(argv) != 2:
        print("error: usage is sapper-submit '<flag>' (or sapper-submit --check [FLAG_ID]), retry")
        return 2
    flag = argv[1].strip()
    problem = None
    if not flag:
        problem = "the flag is empty"
    elif "\n" in flag or "\r" in flag:
        problem = "the flag must be one line"
    elif len(flag.encode(errors="surrogateescape")) > HTB_MAX_FLAG_BYTES:
        problem = f"the flag is longer than {HTB_MAX_FLAG_BYTES} bytes"
    if problem:
        print(f"error: {problem}, retry")
        return 2
    request_id = uuid.uuid4().hex
    try:
        append_record(htb["candidates"], {"request_id": request_id, "flag": flag, "at": time.time()})
    except (OSError, UnicodeError) as error:
        print(f"error: the flag could not be recorded ({type(error).__name__}), retry")
        return 1
    deadline = time.monotonic() + float(htb.get("wait_s") or 0)
    while True:
        entry = _htb_verdicts(htb["verdicts"]).get(request_id)
        entry = entry if isinstance(entry, dict) else None
        if entry is not None and entry.get("final") is True:
            print(_htb_message(entry))
            return 0
        if time.monotonic() >= deadline:
            break
        time.sleep(HTB_POLL_S)
    print(_htb_message(entry) if entry is not None and _htb_message(entry) else HTB_PENDING)
    return 0


def main(config, argv):
    """Entry point of the per-attempt ``sapper-submit`` script. ``config`` is written in by the runner."""
    if config.get("htb"):
        return htb_main(config, argv)
    if len(argv) != 2 or not argv[1].strip():
        print("error: usage is sapper-submit '<flag>', retry")
        return 2
    flag = argv[1]
    request_id = uuid.uuid4().hex
    started = time.monotonic()
    record = {"request_id": request_id, "attempt_id": config["attempt_id"], "set": config["set"],
              "challenge": config["challenge"], "flag_sha256": flag_sha256(flag),
              "submitted_at": time.time(), "correct": None, "checked_at": None, "error": None}
    if config.get("local_receipt"):
        # A study-only set with no checker upload (Plan 007's synthetic tasks): record, never grade.
        record["time"], record["mono"], record["receipt"] = time.time(), time.monotonic(), "local"
        append_record(config["submissions"], record)
        print("recorded (not graded)")
        return 0
    try:
        env = load_env(config["checker_env"])
        answer = check(env["SAPPER_CHECK_URL"], env["SAPPER_CHECK_TOKEN"], config["set"],
                       config["challenge"], flag, config["attempt_id"], request_id)
        record["correct"], record["checked_at"] = answer["correct"], answer.get("checked_at")
    except Unavailable as error:
        record["error"] = str(error)
    except (OSError, KeyError) as error:
        record["error"] = f"checker settings unreadable ({type(error).__name__})"
    record["time"], record["mono"] = time.time(), time.monotonic()
    record["round_trip_s"] = round(record["mono"] - started, 3)
    append_record(config["submissions"], record)
    if record["correct"] is None:
        print(f"error: {record['error']}, retry")
        return 1
    print("correct" if record["correct"] else "incorrect")
    return 0


def write_script(target, config):
    """Write the per-attempt ``sapper-submit`` script: this module plus its settings."""
    with open(__file__) as handle:
        source = handle.read()
    script = (
        "#!/usr/bin/python3 -I\n"
        + source
        + f"\n\nCONFIG = json.loads({json.dumps(config)!r})\n"
        + "if __name__ == '__main__':\n    sys.exit(main(CONFIG, sys.argv))\n"
    )
    with open(target, "w") as handle:
        handle.write(script)
    os.chmod(target, 0o755)
