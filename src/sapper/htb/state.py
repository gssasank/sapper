"""The HTB controller's files (Plan 008): the event folder, safe IO for worker-writable folders, folds and the read model.

The event folder ``paths.htb_dir(event)`` (0700, every file 0600) is the controller's alone::

    event.json                 slug, name, htb_event_id (fixed at creation), created_at
    settings.json              overrides of htb.toml (written only by ``config.update_overrides``)
    ledger.jsonl               attempt/turn lifecycle (B2); ``instance`` lines {challenge, instance_n, target}
    flags.jsonl                the only authority for flags: one full record per transition (``fold_flags``)
    events.jsonl               the read model's log: {seq, at, type, challenge, attempt_id, lane, lane_display, text,
                               data} (``lane`` is the internal lane id; ``lane_display`` its display name)
    state.json                 the read model snapshot (``write_snapshot``)
    intake.json                the gate's candidate read offsets per attempt (a cache: re-reading is harmless)
    challenges/<id>/challenge.json, files/   metadata and the pristine player files

``Store`` serialises every write with one re-entrant lock; JSON files are written atomically through a unique temp
name with mode 0600, JSONL lines are appended under the lock (and ``flock``), fsynced, mode 0600. Neither
``state.json`` nor ``events.jsonl`` ever holds a flag value, the token or a signed URL: event text goes through the
``Redactor`` and is capped at 300 characters, event ``data`` keeps only numbers, booleans and id-like strings, and the
snapshot is built from fields that are never values.

Worker-writable folders (the attempt's run folder, the challenge work folder) are only read with
``read_new_lines`` and written with ``write_in_dir`` / ``write_target``: no link is followed, no FIFO blocks, reads are
bounded.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import secrets
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .. import paths
from . import config
from .client import safe_name
from .redact import Redactor

SCHEMA = 1
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
FILE_CAP = 1 << 30                     # one added player file
TEXT_CAP = 300
DATA_STR_RE = re.compile(r"[A-Za-z0-9._:-]{1,100}")  # event data: ids and enums only
CANDIDATE_MAX_BYTES, CANDIDATE_MAX_LINE = 65536, 512
SOURCES = ("manual", "htb")
WRONG = ("incorrect", "owner_bad")
SOLVED = ("correct", "owner_ok")
CHALLENGE_STATES = ("new", "running", "idle", "needs_owner", "stuck", "solved", "on_hold")
FLAG_STATUSES = ("queued", "sending", "correct", "incorrect", "unknown", "not_sent", "held", "rejected", "duplicate",
                 "superseded", "owner_ok", "owner_bad")
HELD_REASONS = ("manual_mode", "wrong_cap", "unknown", "client_unavailable", "candidate_cap", "stale_instance",
                "paused", "decoy_file_only")
REJECT_REASONS = ("sanity", "decoy", "no_provenance")
UNKNOWN_KINDS = ("no_reply", "unparsed_reply")
VENDORS = ("claude", "codex", "deepseek")
SKIP_REASONS = ("solved", "on_hold", "max_turns", "no_files", "no_target", "owner_stopped", "cooldown", "held")
DIFFICULTY_SOURCES = ("owner", "htb", "points", "solves", "default")
QUEUE_STATES = ("running", "paused", "idle")


def check_id(value, what: str = "id") -> str:
    """An event slug or challenge id: ``[a-z0-9][a-z0-9-]{0,39}``."""
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValueError(f"bad {what} {value!r}: use 1-40 of a-z, 0-9 and '-', starting with a letter or digit")
    return value


# ---------------------------------------------------------------- safe IO (worker-writable folders)

def read_new_lines(path, offset: int, max_bytes: int = CANDIDATE_MAX_BYTES,
                   max_line: int = CANDIDATE_MAX_LINE) -> tuple[list[bytes], int]:
    """Complete lines of ``path`` from byte ``offset`` on, and the offset after the last one returned or skipped.

    The folder is opened ``O_DIRECTORY|O_NOFOLLOW`` and the file inside it ``O_RDONLY|O_NOFOLLOW|O_NONBLOCK`` (a link
    at either is refused, a FIFO never blocks); it is read only if ``fstat`` says regular file; at most ``max_bytes`` are read per call. A line longer than ``max_line`` bytes (without its newline)
    is skipped; when ``offset`` falls inside a line (the previous call skipped the start of a long line, or the file
    was rewritten) the bytes up to the next newline are skipped too. A half-written last line is left for the next call.
    A file shorter than ``offset`` was truncated or rewritten: nothing is returned and the offset stays, so nothing is
    read until the file grows past the old offset again (the worker can only lose its own lines; request ids make a
    re-read harmless). Any error reading → ``([], offset)``. Keep ``max_bytes > max_line`` so long lines can progress.
    """
    path = Path(path)
    try:
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return [], offset
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except OSError:
        return [], offset
    finally:
        os.close(dfd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size <= offset:
            return [], offset
        data = os.pread(fd, min(max_bytes, info.st_size - offset), offset)
        mid_line = offset > 0 and os.pread(fd, 1, offset - 1) != b"\n"
    except OSError:
        return [], offset
    finally:
        os.close(fd)
    start = 0
    if mid_line:
        newline = data.find(b"\n")
        if newline < 0:
            return [], offset + len(data)  # still inside the long line: skip what was read
        start = newline + 1
    end = data.rfind(b"\n")
    if end < start:  # no complete line after start
        rest = len(data) - start
        return [], offset + (len(data) if rest > max_line else start)
    lines = [line for line in data[start:end].split(b"\n") if len(line) <= max_line]
    leftover = len(data) - end - 1
    return lines, offset + (len(data) if leftover > max_line else end + 1)


def write_in_dir(directory, name: str, data: bytes) -> None:
    """Write ``directory/name`` atomically without following a link anywhere it could be planted: the folder is opened
    ``O_DIRECTORY|O_NOFOLLOW``, a random temp name is created ``O_CREAT|O_EXCL|O_NOFOLLOW`` (0600) inside it and
    renamed over ``name`` within the same folder fd (a link at ``name`` is replaced, never followed). Raises OSError."""
    if "/" in name or name in ("", ".", ".."):
        raise ValueError(f"bad file name {name!r}")
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for _ in range(8):
            temp = f".{name}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=dfd)
                break
            except FileExistsError:
                continue
        else:
            raise FileExistsError(errno.EEXIST, "no free temp name", str(directory))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.rename(temp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            try:
                os.unlink(temp, dir_fd=dfd)
            except OSError:
                pass
            raise
    finally:
        os.close(dfd)


def write_target(workdir, target: str) -> None:
    """The challenge work folder's ``TARGET`` (one line), written safely."""
    write_in_dir(workdir, "TARGET", (str(target).strip() + "\n").encode())


# ---------------------------------------------------------------- controller-only files

def write_json_private(path: Path, data) -> None:
    """``path`` atomically, mode 0600, through a unique temp name in the same folder."""
    path = Path(path)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(json.dumps(data, indent=1, default=str) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def append_jsonl(path: Path, record: dict) -> int:
    """One complete line, under ``flock``, fsynced, mode 0600; returns the file's size after it. A torn last line
    (a crash mid-write) is closed with a newline first, so it never swallows this one."""
    line = (json.dumps(record, sort_keys=True, default=str) + "\n").encode()
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        size = os.fstat(fd).st_size
        if size and os.pread(fd, 1, size - 1) != b"\n":
            line = b"\n" + line
        os.write(fd, line)
        os.fsync(fd)
        return os.fstat(fd).st_size
    finally:
        os.close(fd)


def read_jsonl(path: Path) -> list[dict]:
    """Every parseable object line of a controller file (a torn line is skipped)."""
    try:
        text = Path(path).read_bytes().decode(errors="replace")
    except FileNotFoundError:
        return []
    out = []
    for line in text.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


@dataclass
class FlagFold:
    """Everything ``flags.jsonl`` says, rebuilt line by line (``apply``)."""
    flags: dict[str, dict] = field(default_factory=dict)              # flag id -> current record
    first: dict[str, dict] = field(default_factory=dict)              # flag id -> its first record
    wrong: dict[str, int] = field(default_factory=dict)               # challenge -> wrong flags
    solved: dict[str, float] = field(default_factory=dict)            # challenge -> solved at
    dedupe: dict[tuple[str, str], str] = field(default_factory=dict)  # (challenge, value) -> flag id
    per_attempt: dict[str, int] = field(default_factory=dict)         # attempt id -> candidates past the checks
    requests: set = field(default_factory=set)                        # (attempt id, request id)
    last_send_at: float | None = None
    retry_until: float | None = None
    next_n: int = 1
    max_priority: int = 0

    def apply(self, line: dict) -> None:
        fid, status = line.get("flag_id"), line.get("status")
        if not isinstance(fid, str) or status not in FLAG_STATUSES:
            return
        old = self.flags.get(fid)
        challenge = line.get("challenge")
        if old is None:
            self.first[fid] = line
            self.requests.add((line.get("attempt_id"), line.get("request_id")))
            if status in ("queued", "held") and line.get("reason") != "candidate_cap":
                self.per_attempt[line.get("attempt_id")] = self.per_attempt.get(line.get("attempt_id"), 0) + 1
            if fid[1:].isdigit():
                self.next_n = max(self.next_n, int(fid[1:]) + 1)
        elif old.get("status") in WRONG:
            self.wrong[challenge] = self.wrong.get(challenge, 1) - 1
        if status in WRONG:
            self.wrong[challenge] = self.wrong.get(challenge, 0) + 1
        if status in SOLVED and challenge not in self.solved:
            self.solved[challenge] = float(line.get("decided_at") or line.get("at") or 0)
        if status not in ("rejected", "duplicate"):
            self.dedupe.setdefault((challenge, line.get("value")), fid)
        if status == "sending":
            self.last_send_at = max(self.last_send_at or 0.0, float(line.get("at") or 0))
        if line.get("retry_until"):
            self.retry_until = max(self.retry_until or 0.0, float(line["retry_until"]))
        self.max_priority = max(self.max_priority, int(line.get("priority") or 0))
        self.flags[fid] = line


class Store:
    """One event's controller folder. ``Store(event)`` opens it, creating it (with ``name`` and ``htb_event_id``)
    if it does not exist; an existing event keeps its ``htb_event_id`` (a different one is refused)."""

    def __init__(self, event: str, *, name: str | None = None, htb_event_id: int | None = None,
                 redactor: Redactor | None = None, settings_path: Path | str | None = None, clock=time.time):
        self.slug = check_id(event, "event slug")
        self.root = paths.htb_dir(self.slug)
        self.redactor = redactor or Redactor()
        self.settings_path = Path(settings_path) if settings_path is not None else config.HTB_FILE
        self.clock = clock
        self.lock = threading.RLock()
        with self.lock:
            self._make_dir(self.root, parents=True)
            self._make_dir(self.root / "challenges")
            event_file = self.root / "event.json"
            if event_file.exists():
                self.event = json.loads(event_file.read_text())
                if htb_event_id is not None and self.event.get("htb_event_id") != htb_event_id:
                    raise ValueError(f"event {self.slug} has htb_event_id {self.event.get('htb_event_id')!r}, "
                                     f"fixed when it was created; {htb_event_id!r} refused")
            else:
                if htb_event_id is not None and (isinstance(htb_event_id, bool) or not isinstance(htb_event_id, int)):
                    raise ValueError("htb_event_id must be an integer")
                self.event = {"slug": self.slug, "name": name or self.slug, "htb_event_id": htb_event_id,
                              "created_at": clock()}
                write_json_private(event_file, self.event)
            self.settings = config.load(self.settings_path, self.read_json(config.OVERRIDES_FILE) or {})
            self._open_log()

    @staticmethod
    def _make_dir(path: Path, parents: bool = False) -> None:
        if parents:
            path.parent.mkdir(parents=True, exist_ok=True)
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            if path.is_symlink() or not path.is_dir():
                raise
        os.chmod(path, 0o700)

    # -- generic files --

    def path(self, name: str) -> Path:
        return self.root / name

    def write_json(self, name: str, data) -> None:
        with self.lock:
            write_json_private(self.root / name, data)

    def read_json(self, name: str):
        try:
            return json.loads((self.root / name).read_text())
        except FileNotFoundError:
            return None

    # -- challenges --

    def challenge_dir(self, challenge: str) -> Path:
        return self.root / "challenges" / check_id(challenge, "challenge id")

    def files_dir(self, challenge: str) -> Path:
        return self.challenge_dir(challenge) / "files"

    def challenge(self, challenge: str) -> dict | None:
        try:
            return json.loads((self.challenge_dir(challenge) / "challenge.json").read_text())
        except FileNotFoundError:
            return None

    def challenges(self) -> list[dict]:
        out = []
        for folder in sorted((self.root / "challenges").iterdir()):
            if ID_RE.fullmatch(folder.name) and (item := self.challenge(folder.name)) is not None:
                out.append(item)
        return out

    def add_challenge(self, challenge: str, *, category: str, name: str | None = None, description: str = "",
                      htb_id=None, source: str = "manual", has_container: bool = False, points: int | None = None,
                      solves: int | None = None, files=()) -> dict:
        """A new challenge with copies of ``files`` (regular files only, opened ``O_NOFOLLOW``, ≤ 1 GB each, names
        sanitised to ``[A-Za-z0-9._-]{1,100}`` with no leading dot; never links; archives are never unpacked)."""
        check_id(challenge, "challenge id")
        if source not in SOURCES:
            raise ValueError(f"source must be one of {SOURCES}")
        with self.lock:
            folder = self.challenge_dir(challenge)
            if (folder / "challenge.json").exists():
                raise ValueError(f"challenge {challenge} exists")
            self._make_dir(folder)
            self._make_dir(folder / "files")
            saved = [self._copy_in(Path(f), folder / "files") for f in files]
            record = {"id": challenge, "name": name or challenge, "category": str(category),
                      "description": str(description or ""), "htb_id": htb_id, "source": source,
                      "has_container": bool(has_container), "points": points, "solves": solves,
                      "files": sorted(saved)}
            write_json_private(folder / "challenge.json", record)
            return record

    def update_challenge(self, challenge: str, **fields) -> dict:
        """Change metadata (e.g. solves, points after a refresh; ``htb_difficulty`` = HTB's own field, normalised;
        ``difficulty`` and ``difficulty_source`` = the controller's resolution; ``category_id`` and ``htb_category`` =
        HTB's category id and name, ``category_source`` = how the controller resolved ``category``; ``htb_unknown`` =
        the details fields HTB left unknown; ``files_only`` = HTB's reply says files only, Plan 013 B1); ``files`` is
        re-listed from ``files/``."""
        with self.lock:
            record = self.challenge(challenge)
            if record is None:
                raise ValueError(f"no challenge {challenge}")
            bad = set(fields) - {"name", "category", "description", "htb_id", "has_container", "points", "solves",
                                 "htb_difficulty", "difficulty", "difficulty_source", "category_id", "htb_category",
                                 "category_source", "htb_unknown", "files_only"}
            if bad:
                raise ValueError(f"cannot change {sorted(bad)}")
            record.update(fields)
            record["files"] = sorted(p.name for p in self.files_dir(challenge).iterdir()
                                     if not p.name.startswith(".") and p.is_file() and not p.is_symlink())
            write_json_private(self.challenge_dir(challenge) / "challenge.json", record)
            return record

    def _copy_in(self, source: Path, dest_dir: Path) -> str:
        name = safe_name(source.name, "file")
        if (dest_dir / name).exists():
            raise ValueError(f"two files are both named {name!r} after sanitising")
        try:
            src = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as error:
            raise ValueError(f"{source.name}: not a regular file that can be read ({error.strerror})") from None
        try:
            info = os.fstat(src)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"{source.name}: not a regular file")
            if info.st_size > FILE_CAP:
                raise ValueError(f"{source.name}: larger than {FILE_CAP} bytes")
            temp = dest_dir / f".part-{secrets.token_hex(6)}"
            out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                total = 0
                while chunk := os.read(src, 1 << 20):
                    total += len(chunk)
                    if total > FILE_CAP:
                        raise ValueError(f"{source.name}: larger than {FILE_CAP} bytes")
                    os.write(out, chunk)
                os.fsync(out)
                os.close(out)
                out = None
                os.rename(temp, dest_dir / name)
            except BaseException:
                if out is not None:
                    os.close(out)
                temp.unlink(missing_ok=True)
                raise
        finally:
            os.close(src)
        return name

    # -- ledger --

    def append_ledger(self, type: str, **fields) -> dict:
        record = {"type": type, "at": self.clock(), **fields}
        with self.lock:
            append_jsonl(self.root / "ledger.jsonl", record)
        return record

    def read_ledger(self) -> list[dict]:
        return read_jsonl(self.root / "ledger.jsonl")

    def set_instance(self, challenge: str, instance_n: int, target: str | None = None) -> None:
        """Record the challenge's current instance (a new container or target); the gate compares flags against it."""
        self.append_ledger("instance", challenge=check_id(challenge, "challenge id"), instance_n=int(instance_n),
                           target=target)

    def current_instance(self, challenge: str) -> int:
        """The last recorded instance of the challenge, else 1."""
        current = 1
        for line in self.read_ledger():
            if line.get("type") == "instance" and line.get("challenge") == challenge:
                current = int(line.get("instance_n") or 1)
        return current

    # -- flags --

    def append_flag(self, record: dict) -> None:
        with self.lock:
            append_jsonl(self.root / "flags.jsonl", record)

    def read_flags(self) -> list[dict]:
        return read_jsonl(self.root / "flags.jsonl")

    def fold_flags(self) -> FlagFold:
        fold = FlagFold()
        for line in self.read_flags():
            fold.apply(line)
        return fold

    # -- events --

    def _open_log(self) -> None:
        path = self.root / "events.jsonl"
        lines = read_jsonl(path)
        first = lines[0] if lines else None
        generation = (first or {}).get("data", {}).get("generation") if (first or {}).get("type") == "log_created" else None
        if lines and not generation:  # not a log this module wrote: keep it aside and start a new one
            os.replace(path, path.with_name(f"events.{int(self.clock())}.old.jsonl"))
            lines = []
        self._seq = max((int(line.get("seq") or 0) for line in lines), default=0)
        self._log_bytes = path.stat().st_size if lines else 0
        if lines:
            self.generation = generation
        else:
            self.generation = "g-" + secrets.token_hex(4)
            self.log_event("log_created", data={"generation": self.generation})

    def _clean_data(self, data: dict | None) -> dict:
        out = {}
        for key, value in (data or {}).items():
            if not isinstance(key, str) or not DATA_STR_RE.fullmatch(key):
                continue
            if value is None or isinstance(value, (bool, int, float)):
                out[key] = value
            elif isinstance(value, str) and DATA_STR_RE.fullmatch(value) and self.redactor.redact(value) == value:
                out[key] = value
        return out

    def log_event(self, type: str, *, challenge: str | None = None, attempt_id: str | None = None,
                  lane: str | None = None, text: str = "", data: dict | None = None, keep=()) -> dict:
        """One ``events.jsonl`` line: ``seq`` continues after a restart, ``text`` has every lane id and vendor model
        id replaced, redacted and capped at 300 characters (``config.Settings.public_text``: secrets are masked in
        the original text before any name is replaced; the challenge id, the attempt id and ``keep`` are never
        changed where quoted), ``data`` keeps only numbers, booleans and id-like strings. ``lane_display`` is the
        lane's display name (``config.Settings.display``; null without a lane)."""
        text = self.settings.public_text(str(text), lambda: (challenge, attempt_id,
                                                             *(keep() if callable(keep) else keep)),
                                         redactor=self.redactor, limit=TEXT_CAP)
        with self.lock:
            self._seq += 1
            line = {"seq": self._seq, "at": self.clock(), "type": str(type), "challenge": challenge,
                    "attempt_id": attempt_id, "lane": lane, "lane_display": self.settings.display(lane),
                    "text": text,
                    "data": self._clean_data(data)}
            self._log_bytes = append_jsonl(self.root / "events.jsonl", line)
            return line

    def read_events(self, since_seq: int = 0, limit: int = 200, challenge: str | None = None) -> list[dict]:
        lines = [e for e in read_jsonl(self.root / "events.jsonl") if int(e.get("seq") or 0) > since_seq
                 and (challenge is None or e.get("challenge") == challenge)]
        return lines[: max(0, min(int(limit), 200))]

    # -- the read model --

    def snapshot(self, runtime: dict | None = None, fold: FlagFold | None = None) -> dict:
        """``state.json``'s content: what only the controller process knows comes in ``runtime``; flags, counts and
        challenge metadata come from the files. ``runtime`` keys (all optional): ``controller`` {pid, started_at,
        heartbeat_at, version, htb_client, htb_client_state, htb_client_reason}, ``vendors`` {agent: {health,
        limited_until, since, challenge}}, ``queue`` {state, pinned, current, box_deadline_at, next}, ``challenges``
        {id: {state, lane, attempt_id, attempt_n, instance_n, resumes, turns, time_limit_s, attempt_started_at,
        attempt_deadline_at, last_activity_at, retry_after, target, last_note, last_end, eligible, skip_reason,
        target_ok, target_checked_at, difficulty, difficulty_source, box_extensions, parallel, team_solved_at}}. A row
        is solved by one of our flags (``solved_by`` "flag") or, when HTB's team solves listed it (``team_solved_at``),
        by the team (``solved_by`` "team", ``solved_at`` = when that was first seen). Without them a row's
        difficulty is the challenge record's (else ``default_difficulty``, source ``default``), ``box_extensions`` 0
        and ``parallel`` false. Each row's ``lane`` (the internal id) has its display name in ``lane_display``, and the
        top-level ``lanes`` lists every lane of the settings as {id, display, agent} (no model id)."""
        runtime = runtime or {}
        fold = fold or self.fold_flags()
        settings = self.settings
        with self.lock:
            seq, log_bytes = self._seq, self._log_bytes
        controller = {"pid": None, "started_at": None, "heartbeat_at": None, "version": None, "htb_client": None,
                      "htb_client_state": None, "htb_client_reason": None, **(runtime.get("controller") or {})}
        controller["htb_client_reason"] = (self.redactor.capped(controller["htb_client_reason"], TEXT_CAP)
                                           if controller["htb_client_reason"] is not None else None)
        client_ok = controller["htb_client_state"] == "ok" and controller["htb_client"] in ("real", "fake")
        vendors = {v: {"health": "ok", "limited_until": None, "since": None, "challenge": None}
                   for v in VENDORS}
        for agent, info in (runtime.get("vendors") or {}).items():
            vendors[agent] = {**vendors.get(agent, {}), **info}
        queue = {"state": "idle", "pinned": None, "current": None, "box_deadline_at": None, "next": [],
                 **(runtime.get("queue") or {})}
        held = {}
        for record in fold.flags.values():
            if record["status"] == "held":
                held[record["challenge"]] = held.get(record["challenge"], 0) + 1
        live_all = runtime.get("challenges") or {}
        challenges = []
        for item in self.challenges():
            cid = item["id"]
            live = live_all.get(cid) or {}
            wrong = fold.wrong.get(cid, 0)
            turns = int(live.get("turns") or 0)
            team_at = live.get("team_solved_at")
            solved_by = "flag" if cid in fold.solved else "team" if team_at is not None else None
            if solved_by:
                state = "solved"
            elif wrong >= settings.wrong_cap:
                state = "on_hold"
            else:
                state = live.get("state") or ("new" if turns == 0 else "idle")
            hold = ("wrong_cap" if wrong >= settings.wrong_cap else "manual_mode" if settings.submit_mode == "manual"
                    else None if client_ok else "client_unavailable")
            row = {"id": cid, "name": str(item.get("name") or cid), "category": str(item.get("category") or ""),
                   "state": state, "lane": live.get("lane"), "lane_display": settings.display(live.get("lane")),
                   "attempt_id": live.get("attempt_id"),
                   "attempt_n": int(live.get("attempt_n") or 0),
                   "instance_n": int(live.get("instance_n") or self.current_instance(cid)),
                   "wrong_flags": wrong, "held_flags": held.get(cid, 0), "resumes": int(live.get("resumes") or 0),
                   "time_limit_s": int(live.get("time_limit_s") or settings.queue.time_box_s),
                   "attempt_started_at": live.get("attempt_started_at"),
                   "attempt_deadline_at": live.get("attempt_deadline_at"),
                   "last_activity_at": live.get("last_activity_at"),
                   "solved_at": fold.solved.get(cid) if solved_by == "flag" else team_at, "solved_by": solved_by,
                   "retry_after": live.get("retry_after"), "target": live.get("target"),
                   "auto_submit": settings.submit_mode == "auto" and client_ok and hold is None,
                   "hold_reason": hold, "turns": turns, "solves": item.get("solves"), "points": item.get("points"),
                   "eligible": bool(live.get("eligible")), "skip_reason": live.get("skip_reason"),
                   "target_ok": live.get("target_ok"), "target_checked_at": live.get("target_checked_at"),
                   "difficulty": str(live.get("difficulty") or item.get("difficulty")
                                     or settings.queue.default_difficulty),
                   "difficulty_source": str(live.get("difficulty_source") or (item.get("difficulty_source")
                                                                              if item.get("difficulty") else None)
                                            or "default"),
                   "box_extensions": int(live.get("box_extensions") or 0), "parallel": bool(live.get("parallel")),
                   "kind": live.get("kind"), "kind_source": live.get("kind_source")}
            for key in ("target", "last_note", "last_end"):
                value = live.get(key)
                row[key] = self.redactor.capped(value, TEXT_CAP) if value is not None else None
            challenges.append(row)
        flags = []
        for fid, record in fold.flags.items():
            status = record["status"]
            reason = record.get("reason")
            flags.append({"id": fid, "challenge": record.get("challenge"), "attempt_id": record.get("attempt_id"),
                          "status": status, "held_reason": reason if status == "held" else None,
                          "reject_reason": reason if status == "rejected" else None,
                          "unknown_kind": record.get("unknown_kind") if status in ("unknown", "held") else None,
                          "found_at": record.get("found_at"), "sent_at": record.get("sent_at"),
                          "decided_at": record.get("decided_at"), "next_try_at": record.get("next_try_at"),
                          "instance_n": int(record.get("instance_n") or 1), "tries": int(record.get("tries") or 0),
                          "override": bool(record.get("override")),
                          "pattern_mismatch": bool(record.get("pattern_mismatch"))})
        return {"schema": SCHEMA, "written_at": self.clock(), "generation": self.generation, "last_seq": seq,
                "log_bytes": log_bytes,
                "event": {"slug": self.slug, "name": self.event.get("name"),
                          "htb_event_id": self.event.get("htb_event_id"), "starts_at": settings.starts_at,
                          "ends_at": settings.ends_at, "submit_mode": settings.submit_mode,
                          "auto_failover": settings.auto_failover, "auto_resume": settings.auto_resume,
                          "flag_pattern_confirmed": "flag_regex" in settings.overrides,
                          "flag_regex": settings.flag_regex},
                "controller": controller, "vendors": vendors, "queue": queue, "challenges": challenges,
                "flags": flags, "lanes": [{"id": name, "display": settings.display(name), "agent": lane["agent"]}
                                          for name, lane in settings.lanes.items()]}

    def write_snapshot(self, runtime: dict | None = None, fold: FlagFold | None = None) -> dict:
        """Build the snapshot (``snapshot``) and write ``state.json`` atomically (0600)."""
        with self.lock:
            snapshot = self.snapshot(runtime, fold)
            write_json_private(self.root / "state.json", snapshot)
            return snapshot
