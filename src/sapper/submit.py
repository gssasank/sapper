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
"""

import fcntl
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

HTTP_TIMEOUT_S = 10
ATTEMPTS = 3          # tries per check, all with the same request id
MAX_WAIT_S = 10       # longest Retry-After honoured between tries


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


def main(config, argv):
    """Entry point of the per-attempt ``sapper-submit`` script. ``config`` is written in by the runner."""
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
