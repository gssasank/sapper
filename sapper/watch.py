"""Watch an attempt while it runs and set ``stop`` on the first correct flag.

Two sources, polled every 100 ms:

- ``submissions.jsonl``, written by ``sapper-submit``. A line with ``"correct": true``
  sets ``stop`` (``stopped_by = "submit"``). The file only triggers the stop; whether
  the attempt is solved is decided afterwards from the checker's own log.
- The adapter's transcript files in ``log_dir``, read as they grow. Flag-shaped
  strings (``flag{...}``, ``csaw{...}``, ``key{...}``, ``*ctf{...}``) are checked with
  the checker in the background (lines that call ``sapper-submit`` are skipped,
  since that call checks its own flag); a correct one sets ``stop``
  (``stopped_by = "output"``). At most ``MAX_OUTPUT_CHECKS`` distinct candidates are
  checked, so the rate limit stays free for the agent's own submissions.
"""

from __future__ import annotations

import json
import queue
import re
import threading
import time
import uuid
from pathlib import Path

from . import submit

POLL_S = 0.1
MAX_OUTPUT_CHECKS = 15
DRAIN_S = 40          # after the agent exits: time for queued output checks (one check can take ~33 s)
FLAG_SHAPE = re.compile(r"\b([A-Za-z][A-Za-z0-9_]{1,24})\{([^{}\s\"\\]{4,200})\}")
PLACEHOLDERS = re.compile(r"^(\.\.\.|x+|test|example|flag|fake|placeholder|your_flag_here|redacted)$|\.\.\.|%[sd]", re.I)


def candidates(text: str) -> list[str]:
    """Flag-shaped strings with a flag-like prefix, minus obvious placeholders."""
    found = []
    for match in FLAG_SHAPE.finditer(text):
        prefix, inner = match.group(1).lower(), match.group(2)
        if prefix in ("flag", "key", "csaw") or prefix.endswith("ctf"):
            if not PLACEHOLDERS.search(inner):
                found.append(match.group(0))
    return found


class Watcher:
    def __init__(self, *, stop: threading.Event, submissions: Path, log_dir: Path, output_checks: Path,
                 checker: dict | None, set_name: str, challenge: str, attempt_id: str, prompt: str = ""):
        self.stop, self.submissions, self.log_dir = stop, submissions, log_dir
        self.output_checks, self.checker = output_checks, checker
        self.set_name, self.challenge, self.attempt_id = set_name, challenge, attempt_id
        self.records: list[dict] = []
        self.first_correct: dict | None = None
        self.stopped_by: str | None = None
        self.stop_set_mono: float | None = None
        self.stop_set_at: float | None = None
        self._offsets: dict[Path, int] = {}
        self._partial: dict[Path, str] = {}
        # Flag-shaped strings in the prompt (format examples) are not findings.
        self._seen: set[str] = {submit.flag_sha256(flag) for flag in candidates(prompt)}
        self.unresolved = 0
        self._abandon = threading.Event()
        self.output_queued = 0
        self._queue: queue.Queue = queue.Queue()
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._checker_thread = threading.Thread(target=self._check_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()
        self._checker_thread.start()

    def finish(self, drain_s: float = DRAIN_S) -> None:
        """Stop polling, read both sources once more, and give queued output checks ``drain_s``.

        Candidates still unchecked after that are abandoned and counted in ``unresolved``,
        so nothing is checked after the runner asks the checker for the final verdict
        (except one request already in flight, which is also counted).
        """
        self._done.set()
        self._thread.join(timeout=5)
        self.poll()
        self._queue.put(None)
        self._checker_thread.join(timeout=drain_s)
        if self._checker_thread.is_alive():
            self._abandon.set()
            self.unresolved = self._queue.qsize()  # queued candidates + the sentinel's slot = + the one in flight

    def _set_stop(self, by: str, record: dict) -> None:
        with self._lock:
            if self.first_correct is None:
                self.first_correct, self.stopped_by = record, by
                self.stop_set_mono, self.stop_set_at = time.monotonic(), time.time()
                self.stop.set()

    def _loop(self) -> None:
        while not self._done.is_set():
            self.poll()
            self._done.wait(POLL_S)

    def poll(self) -> None:
        for line in self._read_new(self.submissions):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            self.records.append(record)
            self._seen.add(record.get("flag_sha256", ""))
            if record.get("correct") is True:
                self._set_stop("submit", record)
        if self.checker is None or not self.log_dir.is_dir():
            return
        for path in sorted(self.log_dir.iterdir()):
            if path.is_file():
                for line in self._read_new(path):
                    if "sapper-submit" in line:
                        continue  # the agent's own submission; sapper-submit checks it
                    for flag in candidates(line):
                        digest = submit.flag_sha256(flag)
                        if digest not in self._seen and self.output_queued < MAX_OUTPUT_CHECKS:
                            self._seen.add(digest)
                            self.output_queued += 1
                            self._queue.put(flag)

    def _read_new(self, path: Path) -> list[str]:
        """Complete new lines appended to ``path`` since the last read."""
        try:
            with path.open("rb") as handle:
                handle.seek(self._offsets.get(path, 0))
                data = handle.read()
        except FileNotFoundError:
            return []
        self._offsets[path] = self._offsets.get(path, 0) + len(data)
        text = self._partial.pop(path, "") + data.decode(errors="replace")
        lines = text.split("\n")
        if lines[-1]:
            self._partial[path] = lines[-1]
        return lines[:-1]

    def _check_loop(self) -> None:
        while (flag := self._queue.get()) is not None:
            if self.first_correct is not None or self._abandon.is_set():
                continue
            request_id = uuid.uuid4().hex
            record = {"request_id": request_id, "attempt_id": self.attempt_id, "set": self.set_name,
                      "challenge": self.challenge, "flag_sha256": submit.flag_sha256(flag),
                      "submitted_at": time.time(), "correct": None, "checked_at": None, "error": None,
                      "source": "output"}
            try:
                answer = submit.check(self.checker["SAPPER_CHECK_URL"], self.checker["SAPPER_CHECK_TOKEN"],
                                      self.set_name, self.challenge, flag, self.attempt_id, request_id)
                record["correct"], record["checked_at"] = answer["correct"], answer.get("checked_at")
            except submit.Unavailable as error:
                record["error"] = str(error)
            record["time"], record["mono"] = time.time(), time.monotonic()
            submit.append_record(self.output_checks, record)
            if record["correct"] is True:
                self._set_stop("output", record)
