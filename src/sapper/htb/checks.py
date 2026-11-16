"""The flag gate's false-flag checks (Plan 008, owner's item 3a): pure functions, no state, no network.

- ``sanity(value)``: ``None`` when the value could be a flag, else the reason it cannot (printable, one line, 4-200
  characters, not a placeholder as the whole value or as the whole text inside the braces).
- ``decoy(value, files_dir)``: ``found`` | ``clean`` | ``incomplete``: is the exact string inside the pristine player
  files? Raw bytes of every file, plus members of zip (no password, then ``hackthebox``), tar (plain, gz, bz2, xz)
  and gz archives, read in memory with caps (``MEMBER_CAP`` per member, ``TOTAL_CAP`` per check, ``MEMBER_COUNT_CAP``
  members per check), one level of nesting. A tar is decompressed by bounded readers and fed to ``tarfile`` in stream
  mode through ``_CappedStream``, so its metadata (PAX, long names) counts toward the caps too; zip members other than
  stored or deflated are not read. Nothing is written to disk and no member name is used as a path. An archive that cannot be read fully
  (encrypted with another password or AES, corrupt, over a cap) makes the result ``incomplete`` unless found.
- ``provenance(value, log_dirs)``: did the exact string appear in a tool output of these transcripts, in an output
  whose own command or tool input does not contain it? ``(input, output)`` pairs come from the fake agent's and
  DeepSeek's ``transcript.jsonl``, Claude's ``claude.jsonl`` and Codex's ``codex.jsonl``. The log folders are
  worker-writable, so they are read only with ``state.read_new_lines`` (no links, no FIFOs), the last
  ``FILE_SCAN_CAP`` bytes of each file, at most ``TOTAL_SCAN_CAP`` bytes per check and lines up to ``LINE_CAP``
  bytes (longer lines are skipped); a half-written last line is ignored. Only lines whose raw bytes contain the value
  (plain or JSON-escaped) are parsed, plus every tool-call line (Claude ``tool_use``, DeepSeek ``tool/call``) and the
  fake agent's command lines: an output counts only when its own call or command is in the scanned window and lacks
  the value (an output whose call lies before the window does not count).
- ``new_commands(path, offset)``: the commands (tool-call inputs) in the complete lines a transcript gained since byte
  ``offset``, for the controller's progress check: the fake agent's command lines, Claude's ``tool_use`` inputs,
  Codex's tool items and DeepSeek's ``tool/call`` arguments, each as a short digest. Read like ``provenance``: no links,
  no FIFOs, at most ``COMMAND_SCAN_CAP`` bytes per call (a file that grew by more is skipped ahead to its last
  ``COMMAND_SCAN_CAP`` bytes) and lines up to ``COMMAND_LINE_CAP`` bytes.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import stat
import tarfile
import zipfile
from pathlib import Path

from ..agents.codex import NOT_TOOLS
from ..conversation import _block_text, _codex_input, _codex_output, _parse_json, _texts
from .state import read_new_lines

MIN_LEN, MAX_LEN = 4, 200
PLACEHOLDERS = frozenset({
    "fake", "test", "example", "redacted", "placeholder", "dummy", "yourflaghere", "flag", "sample", "todo",
    "fakeflag", "testflag", "exampleflag", "dummyflag", "sampleflag", "placeholderflag", "redactedflag", "flaghere",
    "insertflaghere", "putflaghere", "yourflag", "theflag", "realflag", "flaggoeshere", "notaflag", "notflag",
    "null", "none", "nil", "undefined", "changeme", "foo", "bar", "foobar", "lorem", "loremipsum", "fakeflaghere",
    "testing", "flagplaceholder", "yourflaggoeshere", "flagformat", "examplevalue", "somethinghere"})
FILLER = frozenset("x*?.#0")
INNER = re.compile(r"^[^{}]*\{(.*)\}$", re.S)

MEMBER_CAP = 64 << 20      # one archive member, decompressed
TOTAL_CAP = 256 << 20      # all archive members of one decoy check, decompressed (tar: every byte of the stream)
MEMBER_COUNT_CAP = 20000   # archive members looked at per decoy check, all archives together
ZIP_PASSWORDS = (None, b"hackthebox")
CHUNK = 1 << 20

FILE_SCAN_CAP = 32 << 20   # provenance: the last 32 MB of each transcript
TOTAL_SCAN_CAP = 128 << 20  # provenance: per check, across all transcripts
LINE_CAP = 8 << 20         # provenance: longer transcript lines are skipped
TRANSCRIPTS = ("transcript.jsonl", "claude.jsonl", "codex.jsonl")
COMMAND_SCAN_CAP = 4 << 20  # new_commands: bytes read per call and file
COMMAND_LINE_CAP = 1 << 20  # new_commands: longer lines are skipped (below COMMAND_SCAN_CAP, so a long line passes)


# ---------------------------------------------------------------- sanity

def _placeholder(text: str) -> bool:
    core = re.sub(r"[^a-z0-9]", "", text.lower())
    if not core:
        return True  # "...", "HTB{}", "{___}"
    if core in PLACEHOLDERS:
        return True
    compact = re.sub(r"\s", "", text.lower())
    return len(set(compact)) == 1 and compact[0] in FILLER or (len(set(core)) == 1 and core[0] in FILLER)


def sanity(value: str) -> str | None:
    """``None`` if ``value`` passes, else why not (for the agent's message)."""
    if "\n" in value or "\r" in value:
        return "the flag must be one line"
    if not value.isprintable():
        return "the flag has characters that are not printable"
    if len(value) < MIN_LEN:
        return f"too short to be a flag (under {MIN_LEN} characters)"
    if len(value) > MAX_LEN:
        return f"too long to be a flag (over {MAX_LEN} characters)"
    inner = INNER.match(value)
    if _placeholder(value) or (inner is not None and _placeholder(inner.group(1))):
        return "this is a placeholder, not a recovered flag"
    return None


# ---------------------------------------------------------------- decoy

class _Incomplete(Exception):
    pass


class _Budget:
    def __init__(self):
        self.left = TOTAL_CAP
        self.members = 0

    def take(self, n: int) -> None:
        self.left -= n
        if self.left < 0:
            raise _Incomplete("total cap")

    def member(self) -> None:
        self.members += 1
        if self.members > MEMBER_COUNT_CAP:
            raise _Incomplete("member count cap")


class _CappedStream:
    """The decompressed tar stream as ``tarfile`` sees it: every byte read (headers, PAX and long-name metadata,
    padding, skipped data) is taken from the check's budget, and at most ``MEMBER_CAP`` plus one chunk between two
    ``reset`` calls, so a metadata bomb is cut off before ``tarfile`` can hold it (``_Incomplete``)."""

    def __init__(self, raw, budget: _Budget):
        self.raw, self.budget, self.segment = raw, budget, 0

    def reset(self) -> None:
        self.segment = 0

    def read(self, n: int = -1) -> bytes:
        n = CHUNK if n is None or n < 0 else min(n, CHUNK)
        data = self.raw.read(n)
        self.segment += len(data)
        if self.segment > MEMBER_CAP + CHUNK:
            raise _Incomplete("tar metadata or skipped data over the cap")
        self.budget.take(len(data))
        return data


def _contains_stream(read, needle: bytes, cap: int | None = None) -> bool:
    """Read chunks from ``read(n)`` and look for ``needle`` across chunk edges; at most ``cap`` bytes (else
    ``_Incomplete``)."""
    tail, total = b"", 0
    while chunk := read(CHUNK):
        total += len(chunk)
        if cap is not None and total > cap:
            raise _Incomplete("member cap")
        if needle in tail + chunk:
            return True
        tail = (tail + chunk)[-(len(needle) - 1):] if len(needle) > 1 else b""
    return False


def _kind(head: bytes) -> str | None:
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gz"
    if head.startswith(b"BZh") or head.startswith(b"\xfd7zXZ\x00"):
        return "tar"  # only tarred bz2/xz are looked into
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    return None


def _read_capped(handle, budget: _Budget | None) -> bytes:
    """One member, at most ``MEMBER_CAP`` bytes, taken from ``budget`` (``None``: the stream already counts them)."""
    data = handle.read(MEMBER_CAP + 1)
    if len(data) > MEMBER_CAP:
        raise _Incomplete("member cap")
    if budget is not None:
        budget.take(len(data))
    return data


def _member(data: bytes, needle: bytes, level: int, budget: _Budget) -> bool:
    if needle in data:
        return True
    kind = _kind(data[:512])
    return kind is not None and level == 0 and _archive(io.BytesIO(data), kind, needle, 1, budget)


def _zip(handle, needle: bytes, level: int, budget: _Budget) -> bool:
    incomplete = False
    with zipfile.ZipFile(handle) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            budget.member()
            if info.file_size > MEMBER_CAP or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                incomplete = True  # zipfile inflates bz2/lzma members without an output bound: never read them
                continue
            data = None
            for password in ZIP_PASSWORDS:
                try:
                    with archive.open(info, pwd=password) as member:
                        data = _read_capped(member, budget)
                    break
                except RuntimeError:  # encrypted: no or wrong password
                    continue
                except NotImplementedError:  # AES or an unsupported compression method
                    break
            if data is None:
                incomplete = True
                continue
            try:
                if _member(data, needle, level, budget):
                    return True
            except _Incomplete:
                raise
            except Exception:  # a nested archive that does not open
                incomplete = True
    if incomplete:
        raise _Incomplete("zip member unreadable")
    return False


def _decompressed(handle):
    """The tar stream decompressed by a reader that never returns more than asked (gz, bz2, xz, else plain)."""
    head = handle.read(6)
    handle.seek(0)
    if head.startswith(b"\x1f\x8b"):
        return gzip.GzipFile(fileobj=handle)
    if head.startswith(b"BZh"):
        return bz2.BZ2File(handle)
    if head.startswith(b"\xfd7zXZ\x00"):
        return lzma.LZMAFile(handle)
    return handle


def _tar(handle, needle: bytes, level: int, budget: _Budget) -> bool:
    incomplete = False
    stream = _CappedStream(_decompressed(handle), budget)
    with tarfile.open(fileobj=stream, mode="r|") as archive:  # stream mode: reads only through the capped stream
        for info in archive:  # sequential: never reads the whole archive to list it
            stream.reset()  # the headers before this member were within the cap
            budget.member()
            if not info.isreg():
                continue
            if info.size > MEMBER_CAP:
                raise _Incomplete("tar member over the cap")  # skipping it would mean decompressing it
            member = archive.extractfile(info)
            if member is None:
                continue
            try:
                data = _read_capped(member, None)  # the capped stream has counted these bytes
                stream.reset()
                if _member(data, needle, level, budget):
                    return True
            except _Incomplete:
                raise
            except Exception:
                incomplete = True
    if incomplete:
        raise _Incomplete("tar member unreadable")
    return False


def _gz(handle, needle: bytes, level: int, budget: _Budget) -> bool:
    try:  # a .tar.gz first
        handle.seek(0)
        return _tar(handle, needle, level, budget)
    except tarfile.TarError:
        pass
    handle.seek(0)
    with gzip.GzipFile(fileobj=handle) as stream:
        data = _read_capped(stream, budget)
    return _member(data, needle, level, budget)


def _archive(handle, kind: str, needle: bytes, level: int, budget: _Budget) -> bool:
    handle.seek(0)
    if kind == "zip":
        return _zip(handle, needle, level, budget)
    if kind == "gz":
        return _gz(handle, needle, level, budget)
    return _tar(handle, needle, level, budget)


def decoy(value: str, files_dir) -> str:
    """``found`` if the exact string (UTF-8) is inside the player files, ``incomplete`` if not found but some archive
    could not be read fully, else ``clean``."""
    needle = value.encode()
    folder = Path(files_dir)
    if not needle or not folder.is_dir():
        return "clean"
    budget, incomplete = _Budget(), False
    for path in sorted(folder.iterdir()):
        if path.name.startswith("."):
            continue
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            continue
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                continue
            head = handle.read(512)
            handle.seek(0)
            if _contains_stream(handle.read, needle):
                return "found"
            kind = _kind(head)
            if kind is None:
                continue
            try:
                if _archive(handle, kind, needle, 0, budget):
                    return "found"
            except Exception:  # _Incomplete, BadZipFile, TarError, OSError, EOFError, zlib/lzma errors, ...
                incomplete = True
    return "incomplete" if incomplete else "clean"


# ---------------------------------------------------------------- provenance

def _strings(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() for s in _strings(k) + _strings(v)]
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in _strings(v)]
    return [] if obj is None else [str(obj)]


def _has(value: str, obj) -> bool:
    return any(value in s for s in _strings(obj))


def _scan_file(path: Path, value: str, needles: tuple[bytes, ...], budget: list[int]) -> bool:
    """True if ``path`` shows ``value`` in a tool output whose input lacks it."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode):
        return False
    offset = max(0, info.st_size - FILE_SCAN_CAP)
    inputs: dict[str, bool] = {}  # tool call id -> its input contains the value (every call seen in the window)
    last_command: str | None = None  # the fake agent's last command in the window (None: outside it)
    while budget[0] > 0:
        lines, new_offset = read_new_lines(path, offset, max_bytes=LINE_CAP + 1, max_line=LINE_CAP)
        if new_offset == offset:
            return False
        budget[0] -= new_offset - offset
        offset = new_offset
        for raw in lines:
            fake_command = raw.startswith(b'{"time"') and b'"type": "command"' in raw
            tool_call = (b'tool_use"' in raw and b'"assistant"' in raw) or b'"tool/call"' in raw
            if not any(n in raw for n in needles) and not fake_command and not tool_call:
                continue
            try:
                event = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            if event.get("type") == "command":  # the fake agent: a command line, then its output line
                last_command = str(event.get("command") or "")
                continue
            if _pair_found(event, value, inputs, last_command):
                return True
    return False


def _pair_found(event: dict, value: str, inputs: dict, last_command: str | None) -> bool:
    kind = event.get("type")
    if kind == "output" and "text" in event:  # fake agent
        return value in str(event.get("text") or "") and last_command is not None and value not in last_command
    if kind == "assistant":  # Claude: tool calls (inputs)
        for block in (event.get("message") or {}).get("content") or []:
            if isinstance(block, dict) and block.get("type") in ("tool_use", "server_tool_use", "mcp_tool_use"):
                inputs[str(block.get("id"))] = _has(value, block.get("input"))
        return False
    if kind == "user":  # Claude: tool results (outputs)
        content = (event.get("message") or {}).get("content")
        for block in content if isinstance(content, list) else []:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                if value in _block_text(block.get("content")) and inputs.get(str(block.get("tool_use_id"))) is False:
                    return True  # the call is known (in the window) and its input lacks the value
        return False
    if kind == "item.completed":  # Codex: input and output in one item
        item = event.get("item") or {}
        if item.get("type") in NOT_TOOLS or item.get("type") in (None, "file_change", "error"):
            return False
        return _has(value, _codex_output(item)) and not _has(value, _codex_input(item))
    if event.get("method") == "session.event":  # DeepSeek (dsh)
        inner = (event.get("payload") or {}).get("event") or {}
        data = inner.get("data") if isinstance(inner.get("data"), dict) else {}
        if inner.get("type") == "tool/call":
            inputs[str(data.get("callId"))] = _has(value, _parse_json(data.get("arguments")))
        elif inner.get("type") == "tool/result":
            message = data.get("message") if isinstance(data.get("message"), dict) else {}
            call_id = str(message.get("toolCallId") or (message.get("source") or {}).get("callId"))
            return value in "\n".join(_texts(message.get("content"))) and inputs.get(call_id) is False
    return False


def provenance(value: str, log_dirs) -> bool:
    """True if ``value`` was printed by a tool whose own input did not contain it, in any of ``log_dirs`` (searched in
    the order given: the current attempt first)."""
    if not value:
        return False
    needles = tuple({value.encode(), json.dumps(value)[1:-1].encode(),
                     json.dumps(value, ensure_ascii=False)[1:-1].encode()})
    budget = [TOTAL_SCAN_CAP]
    for folder in log_dirs:
        for name in TRANSCRIPTS:
            if budget[0] <= 0:
                return False
            if _scan_file(Path(folder) / name, value, needles, budget):
                return True
    return False


# ---------------------------------------------------------------- commands (the controller's progress check)

def _digest(value) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(text.encode(errors="replace")).hexdigest()[:24]


def _line_commands(event: dict) -> list:
    """The tool-call inputs one transcript line holds (the four formats ``provenance`` reads)."""
    kind = event.get("type")
    if kind == "command":  # the fake agent
        return [str(event.get("command") or "")]
    if kind == "assistant":  # Claude
        return [{"tool": block.get("name"), "input": block.get("input")}
                for block in (event.get("message") or {}).get("content") or []
                if isinstance(block, dict) and block.get("type") in ("tool_use", "server_tool_use", "mcp_tool_use")]
    if kind in ("item.started", "item.completed"):  # Codex (both carry the same input: one digest)
        item = event.get("item") or {}
        if not isinstance(item, dict) or item.get("type") in NOT_TOOLS or item.get("type") in (None, "error"):
            return []
        return [{"type": item.get("type"), "input": _codex_input(item)}]
    if event.get("method") == "session.event":  # DeepSeek (dsh)
        inner = (event.get("payload") or {}).get("event") or {}
        data = inner.get("data") if isinstance(inner.get("data"), dict) else {}
        if inner.get("type") == "tool/call":
            return [{"tool": data.get("name") or data.get("toolName"), "input": _parse_json(data.get("arguments"))}]
    return []


def new_commands(path, offset: int) -> tuple[list[str], int]:
    """Digests of the commands in the complete lines ``path`` gained after byte ``offset``, and the new offset (see
    the module docstring). Any error reading → ``([], offset)``."""
    path = Path(path)
    try:
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return [], offset
    try:
        info = os.stat(path.name, dir_fd=dfd, follow_symlinks=False)
    except OSError:
        return [], offset
    finally:
        os.close(dfd)
    if not stat.S_ISREG(info.st_mode) or info.st_size <= offset:
        return [], offset
    offset = max(offset, info.st_size - COMMAND_SCAN_CAP)  # far behind: skip ahead (read_new_lines skips a part line)
    lines, new_offset = read_new_lines(path, offset, max_bytes=COMMAND_SCAN_CAP, max_line=COMMAND_LINE_CAP)
    out = []
    for raw in lines:
        if not (b'"command"' in raw or b"tool_use" in raw or b'"item.' in raw or b"tool/call" in raw):
            continue
        try:
            event = json.loads(raw)
        except ValueError:
            continue
        if isinstance(event, dict):
            out += [_digest(command) for command in _line_commands(event)]
    return out, new_offset
