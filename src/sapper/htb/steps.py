"""Safe, bounded reads of worker-writable files for the monitoring page (Plan 009 §4.5), and the live steps of an attempt.

**Safe opens.** ``open_file(root, parts)`` opens ``root`` (a trusted folder: ``paths.htb_dir(event)`` or
``paths.work_dir()``; its last component must not be a link) and then **every** component of ``parts`` through the
previous folder's descriptor (``os.open(name, O_DIRECTORY | O_NOFOLLOW, dir_fd=parent)``), and the file itself with
``O_NOFOLLOW | O_NONBLOCK``; ``fstat`` must say a regular file with exactly one link. A link anywhere below the root, a
FIFO, a device, a folder or a hard-linked file is refused (``Refused``); a missing one is ``FileNotFoundError``. No
descriptor is kept between reads: each read opens again and compares the file's identity (device, inode).
``read_capped`` reads a whole small file (``state.json``, ``NOTES.md``) up to a byte cap and says whether it was cut.

``state.read_new_lines`` (the controller's reader) is not reused here: it guards only the last folder, accepts
hard-linked files and keeps its offset when a file shrinks; the page needs every component checked, one-link files
and a restart when a file is truncated or replaced. It is left unchanged.

**Incremental lines.** ``LineReader`` follows one append-only file: a byte offset, the file's identity, a cap per call
(``cycle_cap``, read in ``chunk``-sized pieces) and a cap on how much of a file found already large is read at all
(``total_cap``: a file larger than that at first sight is read from ``size - total_cap`` and marked ``partial``). A
line longer than ``max_line`` (default: one chunk) is skipped up to the next newline; a half-written last line is left
for the next call; a file that is shorter than the offset, or has another identity, starts again from 0
(``restarted``). ``limit`` stops reading at a byte offset (the event log is read only up to the ``log_bytes`` of the
``state.json`` just read). Each line comes with its byte offset, which is stable and serves as an id.

**Steps.** ``StepReader(root, attempt_id)`` reads ``attempts/<attempt_id>/agent/<log>`` and keeps at most 300 steps of
the main agent (calls made inside subagents are not in these logs). The parser is chosen by the agent field of the
attempt id (``runner.new_attempt_id``: ``<UTC stamp>-<challenge>-<agent>-<hex>``) and confirmed by which log file
exists (a fake adapter under a real agent's name writes ``transcript.jsonl``):

- Claude ``claude.jsonl``: ``tool_use`` blocks of ``assistant`` lines start a step (the line's ``timestamp``), the
  ``tool_result`` blocks of ``user`` lines end it (``is_error``); lines starting ``{"type":"stream_event"`` are skipped
  before any JSON parse; lines with a ``parent_tool_use_id`` (subagents) are skipped.
- Codex ``codex.jsonl``: ``item.started`` / ``item.completed`` of tool items (``command_execution``, ``file_change``,
  ``mcp_tool_call``, ``web_search``, ...); ``status == "failed"`` or a non-zero ``exit_code`` is an error. No times.
- DeepSeek ``transcript.jsonl`` (``{"t", "method": "session.event", "payload": {"sessionId", "event"}}``):
  ``tool/call`` (``callId``, ``name``, ``arguments``, ``time`` in ms) and ``tool/result`` (``message.toolCallId``,
  ``isError``). Repeated notifications carry the same call id, so they merge.
- fake ``transcript.jsonl`` (``{"time", "type": "prompt" | "command" | "output"}``): a ``command`` starts a step (id
  ``b<byte offset>``), the next ``output`` ends it (``exit`` 0 is ok).

A step is ``{id, at, inferred, tool, text, status, end}``: ``id`` is the vendor's call id (else the line's offset), so
a start and its result merge into one step and nothing is counted twice; ``status`` is ``running | ok | err`` (the
view turns a step still running after its attempt ended into ``interrupted``). ``text`` comes only from a short list
of argument fields (command, file path, path, pattern, url, query), never from output, and is kept up to 4000
characters (the view masks flags, then cuts). Where the log gives no time, a step seen live takes the time the reader
first saw it (``inferred``); a step that was already in the file when the reader first opened it (``backfill``) gets
no time, so old work never shows as fresh activity.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import shlex
import stat
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

CHUNK = 1 << 20              # one read; also the longest line a step parser accepts
CYCLE_CAP = 16 << 20         # bytes read from one file per call
TOTAL_CAP = 64 << 20         # a file larger than this at first sight is read from its last 64 MB
KEEP_STEPS = 300
RAW_TEXT_CAP = 4000          # step text kept for masking; the view cuts it after masking
TEXT_FIELDS = ("command", "cmd", "file_path", "notebook_path", "path", "pattern", "url", "query", "cd")
STREAM_PREFIXES = (b'{"type":"stream_event"', b'{"type": "stream_event"')
ATTEMPT_ID_RE = re.compile(r"(\d{8}T\d{6}Z)-([a-z0-9][a-z0-9-]{0,39})-(claude|codex|deepseek|fake)-([0-9a-f]{4,16})")
LOGS = {"claude": "claude.jsonl", "codex": "codex.jsonl", "deepseek": "transcript.jsonl", "fake": "transcript.jsonl"}
CODEX_NOT_TOOLS = ("agent_message", "reasoning", "todo_list", "error")
CODEX_TOOL_NAMES = {"command_execution": "shell", "file_change": "apply_patch", "mcp_tool_call": "mcp",
                    "web_search": "web_search"}

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class Refused(OSError):
    """A path below a trusted root that is not a plain folder chain ending in a one-link regular file."""


# ---------------------------------------------------------------- safe opens

def _check_name(name) -> str:
    if not isinstance(name, str) or not name or name in (".", "..") or "/" in name or "\0" in name:
        raise Refused(f"bad path component {name!r}")
    return name


def _open_dirs(root, parts) -> int:
    """A descriptor of ``root/parts...``: the root's last component and every part opened without following links."""
    try:
        fd = os.open(root, _DIR_FLAGS)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):  # a link, or a file where a folder should be
            raise Refused(f"{Path(root).name}: not a plain folder") from None
        raise
    try:
        for part in parts:
            try:
                child = os.open(_check_name(part), _DIR_FLAGS, dir_fd=fd)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise Refused(f"{part}: not a plain folder") from None
                raise
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_file(root, parts) -> tuple[int, os.stat_result]:
    """``(fd, stat)`` of ``root/parts...`` opened safely (module docstring); the caller closes ``fd``."""
    parts = list(parts)
    if not parts:
        raise Refused("no file name")
    dfd = _open_dirs(root, parts[:-1])
    try:
        try:
            fd = os.open(_check_name(parts[-1]), _FILE_FLAGS, dir_fd=dfd)
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise Refused(f"{parts[-1]}: a link") from None
            raise
    finally:
        os.close(dfd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"{parts[-1]}: not a regular file")
        if info.st_nlink != 1:
            raise Refused(f"{parts[-1]}: has {info.st_nlink} links")
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def read_capped(root, parts, cap: int) -> tuple[bytes, bool]:
    """``(bytes, partial)``: at most ``cap`` bytes of a small file opened safely; ``partial`` when it is longer."""
    fd, info = open_file(root, parts)
    try:
        want = min(info.st_size, cap)
        chunks, got = [], 0
        while got < want:
            data = os.pread(fd, min(CHUNK, want - got), got)
            if not data:
                break
            chunks.append(data)
            got += len(data)
        return b"".join(chunks), info.st_size > cap
    finally:
        os.close(fd)


# ---------------------------------------------------------------- incremental lines

class LineReader:
    """Complete lines of one append-only, worker-writable file, read a bounded amount per ``poll`` (module docstring)."""

    def __init__(self, root, parts, *, chunk: int = CHUNK, cycle_cap: int = CYCLE_CAP, total_cap: int = TOTAL_CAP,
                 max_line: int | None = None):
        self.root, self.parts = root, tuple(parts)
        self.chunk, self.cycle_cap, self.total_cap = chunk, cycle_cap, total_cap
        self.max_line = chunk if max_line is None else max_line
        self.offset, self.ident, self.size = 0, None, 0
        self.initial_size = 0     # bytes in the file when it was first seen (lines below it are backfill)
        self.skipping = False     # inside a line that is too long: skip to the next newline
        self.partial = False      # the start of the file was not read (larger than total_cap at first sight)
        self.error: str | None = None

    @property
    def behind(self) -> bool:
        """More complete data is waiting than this poll read."""
        return self.offset < self.size

    def poll(self, limit: int | None = None) -> tuple[list[tuple[int, bytes]], bool]:
        """``(lines, restarted)``: new complete lines as ``(offset, bytes)`` (newline stripped), and whether the file
        was truncated or replaced (the caller drops what it built from the old one). A missing file gives nothing;
        a refused or unreadable one sets ``error`` and gives nothing."""
        try:
            fd, info = open_file(self.root, self.parts)
        except FileNotFoundError:
            self.error = None
            return [], False
        except OSError as error:
            self.error = "refused" if isinstance(error, Refused) else f"unreadable ({type(error).__name__})"
            return [], False
        self.error = None
        try:
            restarted = self._sync(fd, info)
            end = info.st_size if limit is None else min(info.st_size, max(0, int(limit)))
            self.size = end
            return self._read(fd, end), restarted
        except OSError as error:
            self.error = f"unreadable ({type(error).__name__})"
            return [], False
        finally:
            os.close(fd)

    def _sync(self, fd: int, info: os.stat_result) -> bool:
        ident = (info.st_dev, info.st_ino)
        if self.ident is not None and ident == self.ident and info.st_size >= self.offset:
            return False
        restarted = self.ident is not None
        self.ident, self.offset, self.skipping, self.partial = ident, 0, False, False
        self.initial_size = info.st_size
        if info.st_size > self.total_cap:
            self.offset, self.partial = info.st_size - self.total_cap, True
            self.skipping = os.pread(fd, 1, self.offset - 1) != b"\n"
        return restarted

    def _read(self, fd: int, end: int) -> list[tuple[int, bytes]]:
        out: list[tuple[int, bytes]] = []
        budget = self.cycle_cap
        while self.offset < end and budget > 0:
            data = os.pread(fd, min(self.chunk, end - self.offset, budget), self.offset)
            if not data:
                break
            budget -= len(data)
            base = self.offset
            if self.skipping:
                newline = data.find(b"\n")
                if newline < 0:
                    self.offset += len(data)
                    continue
                self.skipping = False
                self.offset = base + newline + 1
                continue  # read again from the start of the next line
            last = data.rfind(b"\n")
            if last < 0:
                if len(data) >= self.chunk:  # one line longer than a chunk: skip it
                    self.skipping = True
                    self.offset += len(data)
                    continue
                break  # a half-written last line: retried next time
            position = base
            for line in data[:last].split(b"\n"):
                if len(line) <= self.max_line:
                    out.append((position, line))
                position += len(line) + 1
            self.offset = base + last + 1
        return out


# ---------------------------------------------------------------- steps

def _seconds_iso(value) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _finite(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) else None


def _clip(text) -> str:
    text = " ".join(str(text).split())
    return text[:RAW_TEXT_CAP]


def _args(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}
    return {}


def arg_text(raw) -> str:
    """The step text from a tool call's arguments: only the fields in ``TEXT_FIELDS`` (a pattern with its path)."""
    args = _args(raw)
    for key in TEXT_FIELDS:
        value = args.get(key)
        if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
            value = " ".join(value)
        if isinstance(value, str) and value:
            if key == "pattern" and isinstance(args.get("path"), str):
                return _clip(f"{value} in {args['path']}")
            return _clip(value)
    return ""


def _unwrap_shell(command: str) -> str:
    """Codex logs ``/bin/bash -lc '<command>'``; show the command."""
    for prefix in ("/bin/bash -lc ", "bash -lc ", "/bin/sh -c ", "sh -c "):
        if command.startswith(prefix):
            try:
                words = shlex.split(command[len(prefix):])
            except ValueError:
                return command
            return words[0] if len(words) == 1 else command
    return command


class Steps:
    """At most ``keep`` steps in order of first sight; ``starts`` counts every unique start ever seen."""

    def __init__(self, keep: int = KEEP_STEPS):
        self.items: OrderedDict[str, dict] = OrderedDict()
        self.keep = keep
        self.starts = 0
        self.fresh: list[dict] = []  # steps started since the last ``take_fresh`` (for the timeline)

    def start(self, sid: str, at: float | None, inferred: bool, tool: str, text: str) -> None:
        if sid in self.items:
            return
        step = {"id": sid, "at": at, "inferred": inferred and at is not None, "tool": _clip(tool or "tool")[:80],
                "text": text, "status": "running", "end": None}
        self.items[sid] = step
        self.starts += 1
        self.fresh.append(step)
        while len(self.items) > self.keep:
            self.items.popitem(last=False)

    def finish(self, sid: str, at: float | None, status: str) -> None:
        step = self.items.get(sid)
        if step is not None and step["status"] == "running":
            step["status"], step["end"] = status, at

    def take_fresh(self) -> list[dict]:
        fresh, self.fresh = self.fresh, []
        return fresh

    def last_running(self) -> str | None:
        for sid in reversed(self.items):
            if self.items[sid]["status"] == "running":
                return sid
        return None


class _Parser:
    """One vendor log's lines into ``Steps``. ``when(real, seen_at, backfill)`` picks a step's time."""

    def __init__(self, steps: Steps):
        self.steps = steps

    @staticmethod
    def when(real: float | None, seen_at: float, backfill: bool) -> tuple[float | None, bool]:
        if real is not None:
            return real, False
        return (None, False) if backfill else (seen_at, True)

    def feed(self, offset: int, line: bytes, seen_at: float, backfill: bool) -> None:
        raise NotImplementedError

    @staticmethod
    def load(line: bytes) -> dict | None:
        try:
            value = json.loads(line.decode("utf-8", errors="replace"))
        except ValueError:
            return None
        return value if isinstance(value, dict) else None


class ClaudeParser(_Parser):
    def feed(self, offset, line, seen_at, backfill):
        if line.startswith(STREAM_PREFIXES):
            return
        event = self.load(line)
        if event is None or event.get("parent_tool_use_id"):
            return
        kind = event.get("type")
        message = event.get("message") if isinstance(event.get("message"), dict) else {}
        content = message.get("content") if isinstance(message.get("content"), list) else []
        real = _seconds_iso(event.get("timestamp"))
        if kind == "assistant":
            at, inferred = self.when(real, seen_at, backfill)
            for block in content:
                if isinstance(block, dict) and block.get("type") in ("tool_use", "server_tool_use", "mcp_tool_use"):
                    sid = block.get("id")
                    if isinstance(sid, str) and sid:
                        self.steps.start(sid[:120], at, inferred, str(block.get("name") or "tool"),
                                         arg_text(block.get("input")))
        elif kind == "user":
            at, _ = self.when(real, seen_at, backfill)
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_result":
                    sid = block.get("tool_use_id")
                    if isinstance(sid, str):
                        self.steps.finish(sid[:120], at, "err" if block.get("is_error") is True else "ok")


class CodexParser(_Parser):
    def feed(self, offset, line, seen_at, backfill):
        event = self.load(line)
        if event is None or event.get("type") not in ("item.started", "item.updated", "item.completed"):
            return
        item = event.get("item") if isinstance(event.get("item"), dict) else {}
        kind, sid = item.get("type"), item.get("id")
        if not isinstance(kind, str) or kind in CODEX_NOT_TOOLS or not isinstance(sid, (str, int)):
            return
        sid = str(sid)[:120]
        at, inferred = self.when(None, seen_at, backfill)
        self.steps.start(sid, at, inferred, CODEX_TOOL_NAMES.get(kind, kind), self.text(kind, item))
        if event["type"] == "item.completed":
            exit_code = item.get("exit_code")
            failed = item.get("status") in ("failed", "declined") or (isinstance(exit_code, int) and exit_code != 0)
            self.steps.finish(sid, at, "err" if failed else "ok")

    @staticmethod
    def text(kind: str, item: dict) -> str:
        if kind == "command_execution" and isinstance(item.get("command"), str):
            return _clip(_unwrap_shell(item["command"]))
        if kind == "file_change":
            paths = [c.get("path") for c in item.get("changes") or [] if isinstance(c, dict)]
            return _clip(" ".join(p for p in paths if isinstance(p, str)))
        if kind == "mcp_tool_call":
            parts = [item.get(k) for k in ("server", "tool")]
            return _clip(".".join(p for p in parts if isinstance(p, str)))
        if kind == "web_search" and isinstance(item.get("query"), str):
            return _clip(item["query"])
        return ""


class TranscriptParser(_Parser):
    """DeepSeek's live notifications and the fake adapter's events share ``transcript.jsonl``; each line says which."""

    def feed(self, offset, line, seen_at, backfill):
        event = self.load(line)
        if event is None:
            return
        if "method" in event:
            self._deepseek(event, seen_at, backfill)
        elif event.get("type") in ("command", "output"):
            self._fake(offset, event, seen_at, backfill)

    def _deepseek(self, line: dict, seen_at: float, backfill: bool) -> None:
        payload = line.get("payload") if isinstance(line.get("payload"), dict) else {}
        event = payload.get("event")
        if line.get("method") != "session.event" or not isinstance(event, dict):
            return
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        ms = _finite(event.get("time"))
        at, inferred = self.when(ms / 1000 if ms is not None else None, seen_at, backfill)
        if event.get("type") == "tool/call":
            sid = data.get("callId") or f"seq-{event.get('seq')}"
            name = str(data.get("name") or "tool")
            self.steps.start(str(sid)[:120], at, inferred, name, arg_text(data.get("arguments")))
        elif event.get("type") == "tool/result":
            message = data.get("message") if isinstance(data.get("message"), dict) else {}
            sid = message.get("toolCallId")
            if isinstance(sid, (str, int)):
                self.steps.finish(str(sid)[:120], at, "err" if message.get("isError") is True else "ok")

    def _fake(self, offset: int, event: dict, seen_at: float, backfill: bool) -> None:
        at, inferred = self.when(_finite(event.get("time")), seen_at, backfill)
        if event["type"] == "command":
            command = event.get("command")
            self.steps.start(f"b{offset}", at, inferred, "shell", _clip(command) if isinstance(command, str) else "")
        else:
            sid = self.steps.last_running()
            if sid is not None:
                self.steps.finish(sid, at, "ok" if event.get("exit") == 0 else "err")


PARSERS = {"claude.jsonl": ClaudeParser, "codex.jsonl": CodexParser, "transcript.jsonl": TranscriptParser}


def attempt_agent(attempt_id) -> str | None:
    """The agent named in an attempt id, or None when the id does not have the runner's shape."""
    match = ATTEMPT_ID_RE.fullmatch(attempt_id) if isinstance(attempt_id, str) else None
    return match.group(3) if match else None


def attempt_challenge(attempt_id) -> str | None:
    match = ATTEMPT_ID_RE.fullmatch(attempt_id) if isinstance(attempt_id, str) else None
    return match.group(2) if match else None


class StepReader:
    """The live steps of one attempt (module docstring). ``poll(seen_at, live)`` reads what is new; ``view()`` gives
    plain data for the page. ``live`` false on the first poll means everything already there is backfill."""

    def __init__(self, root, attempt_id: str, *, keep: int = KEEP_STEPS, cycle_cap: int = CYCLE_CAP,
                 total_cap: int = TOTAL_CAP, chunk: int = CHUNK):
        self.agent = attempt_agent(attempt_id)
        if self.agent is None:
            raise ValueError("not an attempt id")
        self.root, self.attempt_id = root, attempt_id
        self.keep, self.caps = keep, {"cycle_cap": cycle_cap, "total_cap": total_cap, "chunk": chunk}
        self.log: str | None = None
        self.reader: LineReader | None = None
        self.parser: _Parser | None = None
        self.steps = Steps(keep)
        self.live_from: int | None = None  # byte offset from which lines are live (decided at the log's first sight)

    def _choose(self) -> bool:
        """Pick the log: the agent's own file, else whichever known log exists (a fake adapter under a real name)."""
        preferred = LOGS[self.agent]
        for name in (preferred, *[n for n in PARSERS if n != preferred]):
            try:
                fd, _ = open_file(self.root, ("attempts", self.attempt_id, "agent", name))
            except FileNotFoundError:
                continue
            except OSError:
                continue  # refused or unreadable: the next one, or nothing
            os.close(fd)
            self.log = name
            self.reader = LineReader(self.root, ("attempts", self.attempt_id, "agent", name), **self.caps)
            self.parser = PARSERS[name](self.steps)
            return True
        return False

    def poll(self, seen_at: float, live: bool) -> None:
        """Read what is new. ``live``: the attempt runs and started after the page server did, so even the lines
        found at the log's first sight are fresh; otherwise those lines are backfill (no inferred time)."""
        if self.reader is None and not self._choose():
            return
        lines, restarted = self.reader.poll()
        if restarted:
            self.steps = Steps(self.keep)
            self.parser = PARSERS[self.log](self.steps)
            self.live_from = None
        if self.live_from is None and self.reader.ident is not None:
            self.live_from = 0 if live else self.reader.initial_size
        live_from = self.live_from or 0
        for offset, line in lines:
            self.parser.feed(offset, line, seen_at, offset < live_from)

    def take_fresh(self) -> list[dict]:
        return self.steps.take_fresh()

    def view(self) -> dict:
        """``{agent, log, steps, starts, partial, unavailable}``; ``steps`` oldest first, each ``{id, at, inferred,
        tool, text, status, dur_s}``."""
        unavailable = None
        if self.reader is None:
            unavailable = "no log yet"
        elif self.reader.error:
            unavailable = f"log {self.reader.error}"
        steps = []
        for step in self.steps.items.values():
            at, end = step["at"], step["end"]
            dur = round(end - at, 3) if at is not None and end is not None and end >= at else None
            if step["inferred"] and dur == 0:
                dur = None  # start and end first seen in the same read: the length is unknown, not zero
            steps.append({"id": step["id"], "at": at, "inferred": step["inferred"], "tool": step["tool"],
                          "text": step["text"], "status": step["status"], "dur_s": dur})
        return {"agent": self.agent, "log": self.log, "steps": steps, "starts": self.steps.starts,
                "partial": bool(self.reader and (self.reader.partial or self.reader.behind)),
                "unavailable": unavailable}
