"""The HTB API token file: checked strictly, read once, never shown.

``~/.config/sapper/htb-mcp-token`` (one line, mode 600, saved by the owner), or ``SAPPER_HTB_TOKEN_FILE`` (tests use a
synthetic canary). Every error names the path and the ``chmod`` fix, never the contents. The token is returned wrapped
in ``Secret``, whose ``str`` and ``repr`` are ``<htb token>``; it is never put in ``os.environ`` or written anywhere.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

MAX_BYTES = 4096


class TokenError(RuntimeError):
    pass


class Secret:
    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "<htb token>"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("the HTB token cannot be pickled")


def token_file() -> Path:
    return Path(os.environ.get("SAPPER_HTB_TOKEN_FILE") or Path.home() / ".config" / "sapper" / "htb-mcp-token")


def _check_folder(folder: Path) -> None:
    try:
        info = os.lstat(folder)
    except OSError as error:
        raise TokenError(f"{folder}: cannot inspect the token's folder ({error.strerror})") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise TokenError(f"{folder}: the token's folder must be a real directory, not a link")
    if info.st_uid != os.getuid():
        raise TokenError(f"{folder}: the token's folder is owned by uid {info.st_uid}, not you")
    if info.st_mode & 0o077:
        raise TokenError(f"{folder}: the token's folder is open to group or others; fix: chmod 700 {folder}")


def read_token(path: Path | None = None) -> Secret:
    path = Path(path) if path is not None else token_file()
    folder = path.parent
    _check_folder(folder)
    if path == Path.home() / ".config" / "sapper" / "htb-mcp-token":  # the owner's default location
        for parent in (folder.parent, folder.parent.parent):  # ~/.config and ~
            try:
                if os.stat(parent).st_mode & 0o022:
                    raise TokenError(f"{parent}: writable by group or others; fix: chmod go-w {parent}")
            except OSError as error:
                raise TokenError(f"{parent}: cannot inspect ({error.strerror})") from None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        raise TokenError(f"{path}: no token file; save the HTB API token there, then chmod 600 {path}") from None
    except OSError as error:
        if os.path.islink(path):
            raise TokenError(f"{path}: is a symbolic link; put the token file itself there (chmod 600 {path})") from None
        raise TokenError(f"{path}: cannot open the token file ({error.strerror})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise TokenError(f"{path}: not a regular file")
        if info.st_uid != os.getuid():
            raise TokenError(f"{path}: owned by uid {info.st_uid}, not you")
        if info.st_mode & 0o077:
            raise TokenError(f"{path}: readable by group or others; fix: chmod 600 {path}")
        if info.st_size > MAX_BYTES:
            raise TokenError(f"{path}: larger than {MAX_BYTES} bytes; it should hold one line, the token")
        raw = os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        lines = raw.decode().strip().splitlines()
    except UnicodeDecodeError:
        raise TokenError(f"{path}: not text; it should hold one line, the token") from None
    if not lines or not lines[0].strip():
        raise TokenError(f"{path}: empty; save the HTB API token there")
    return Secret(lines[0].strip())
