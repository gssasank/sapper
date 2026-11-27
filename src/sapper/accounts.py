"""Accounts (Plan 015): which credential an attempt uses and whose limits it spends.

A lane names an account with the lane key ``account``; a lane without one uses its agent's built-in account, named
after the agent: ``claude`` and ``codex`` (the subscription logins), ``deepseek`` (the key file it always used) and
``fake`` (``INFO.account`` in each adapter). A harness can use its own built-in account, and a declared account
whose provider it takes (``INFO.key_providers``).

**Declared accounts** live in ``accounts.toml`` in the accounts folder (``paths.accounts_dir()``,
``~/.config/sapper/accounts``, machine-local, never in git; mode 0700, key files 0600), one table each::

    [account.eval-deepseek]
    kind = "api_key"                 # the only kind: a declared subscription login is refused
    provider = "deepseek"
    cap_usd = 5                      # the spending limit or prepaid balance set at the provider; required
    key_file = "eval-deepseek.key"   # inside the folder; the file holds the key and nothing else
    key_var = "DEEPSEEK_API_KEY"     # the variable the harness reads the key from
    # base_url = "https://..."; api = "openai-completions"   (optional, for harnesses that take an endpoint)

Every declared key is made for Sapper evaluations only (never an event lane's key), with ``cap_usd`` set at the
provider. Two declared accounts may not hold the same key, and none may hold the key in DeepSeek's built-in key file:
the files are compared in memory. A lane whose harness cannot use its account is refused before any key is read.
The folder is hidden from every attempt (``sandbox.masks``); that guards against mistakes and plain reads, not an
agent that sets out to get round it (Plan 015, "Keys").

What records hold: ``eval.json`` gets ``freeze.accounts`` (by name: ``kind``, ``provider``, ``entry_sha256``, null
for a built-in account); every new ``started.json`` and ``attempt.json`` gets ``account: {name, kind, provider}``,
and an attempt on a declared account ``key_seen`` (``search``). Never a key, never a path. A lane's dictionary is
stored as the lane file gives it. A record without an account reads as its agent's built-in account (``of_record``).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import time
import tomllib
from pathlib import Path

from . import paths
from .agents import registry
from .agents.base import Account

NAME_RE = re.compile(r"[a-z][a-z0-9-]*")


class AccountError(ValueError):
    """An attempt's account cannot be used at launch: a lane stops on it, as on a changed freeze."""
VAR_RE = re.compile(r"[A-Z_][A-Z0-9_]*")
FIELDS = {"kind", "provider", "cap_usd", "key_file", "key_var", "base_url", "api"}
REQUIRED = {"kind", "provider", "cap_usd", "key_file", "key_var"}
CREDENTIAL_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD", re.I)  # variables an attempt on a declared account loses
ENDPOINT_NAME = re.compile(r"BASE_URL", re.I)  # also lost: an inherited endpoint could send the key elsewhere
REDACTED = "[key]"
REDACTED_IN_COMMAND = "REDACTED-KEY"  # in a command: a placeholder the audit's URL parsing still accepts
MAX_KEY_BYTES = 4096
OUTSIDE_READ_BYTES = 256 << 20  # the most read of a linked file outside the attempt's folders (a venv's python)


def builtin(agent: str) -> Account | None:
    """The agent's built-in account, or None when its harness has none. A name the registry does not know (a test
    double standing in for an adapter; a misspelt agent still fails when its adapter is loaded, as before) gets an
    account of kind ``none``, like ``fake``."""
    info = registry.get(agent)
    if info is None:
        return Account(name=agent, kind="none", provider=None)
    if info.account is None:
        return None
    kind, provider = info.account
    return Account(name=agent, kind=kind, provider=provider)


def accounts_file() -> Path:
    return paths.accounts_dir() / "accounts.toml"


def _private(path: Path) -> bool:
    return stat.S_IMODE(path.stat().st_mode) & 0o077 == 0


def declared() -> dict[str, Account]:
    """The declared accounts, from ``accounts.toml`` alone (no key is read). ValueError for a bad file or entry."""
    folder, path = paths.accounts_dir(), accounts_file()
    try:
        try:
            if not stat.S_ISREG(path.stat().st_mode):
                raise ValueError(f"{path}: not a regular file")
        except FileNotFoundError:
            return {}
        if not _private(folder) or not _private(path):
            raise ValueError(f"{folder}: the accounts folder and accounts.toml must be private (chmod 700 / 600)")
        data = tomllib.loads(path.read_text())
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"{path}: {error}") from None
    except (OSError, UnicodeDecodeError) as error:  # a lane that cannot be checked stops, as on a changed entry
        raise ValueError(f"{path}: cannot read it ({type(error).__name__})") from None
    if set(data) - {"account"} or not isinstance(data.get("account", {}), dict):
        raise ValueError(f"{path}: only [account.<name>] tables are allowed")
    out = {}
    for name, entry in (data.get("account") or {}).items():
        where = f"{path}: account {name!r}"
        if not NAME_RE.fullmatch(name) or registry.get(name) is not None:
            raise ValueError(f"{where}: a declared account needs a label [a-z][a-z0-9-]* that names no harness")
        if not isinstance(entry, dict) or set(entry) - FIELDS or REQUIRED - set(entry):
            raise ValueError(f"{where}: needs {sorted(REQUIRED)}, may have {sorted(FIELDS - REQUIRED)}, nothing else")
        if entry["kind"] != "api_key":
            raise ValueError(f"{where}: kind must be api_key (a declared subscription login is not allowed)")
        cap = entry["cap_usd"]
        if isinstance(cap, bool) or not isinstance(cap, (int, float)) or not math.isfinite(cap) or cap <= 0:
            raise ValueError(f"{where}: cap_usd must be the positive limit set at the provider")
        if not isinstance(entry["provider"], str) or not NAME_RE.fullmatch(entry["provider"]):
            raise ValueError(f"{where}: bad provider")
        if not isinstance(entry["key_var"], str) or not VAR_RE.fullmatch(entry["key_var"]) \
                or not CREDENTIAL_NAME.search(entry["key_var"]):
            raise ValueError(f"{where}: key_var must be a variable name holding KEY, TOKEN, SECRET or PASSWORD")
        if any(not isinstance(entry.get(k, ""), str) for k in ("base_url", "api", "key_file")):
            raise ValueError(f"{where}: base_url, api and key_file are strings")
        relative = Path(entry["key_file"])
        key_file = folder / relative
        if relative.is_absolute() or ".." in relative.parts or not entry["key_file"] \
                or not key_file.resolve().is_relative_to(folder.resolve()):
            raise ValueError(f"{where}: key_file must name a file inside the accounts folder")
        digest = hashlib.sha256(json.dumps({"name": name, **entry}, sort_keys=True).encode()).hexdigest()
        out[name] = Account(name=name, kind="api_key", provider=entry["provider"], key_file=key_file,
                            entry_sha256=digest, key_var=entry["key_var"], base_url=entry.get("base_url"),
                            api=entry.get("api"), cap_usd=float(cap))
    return out


def read_key(account: Account) -> str:
    """A declared account's key (the whole key file, stripped). Never print or record it."""
    if account.key_file is None:
        raise ValueError(f"account {account.name!r} has no key file")
    try:
        fd = os.open(account.key_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"account {account.name!r}: its key file is not a regular file")
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError(f"account {account.name!r}: its key file must be private (chmod 600)")
            raw = b""
            while len(raw) <= MAX_KEY_BYTES and (chunk := os.read(fd, MAX_KEY_BYTES + 1 - len(raw))):
                raw += chunk
            if len(raw) > MAX_KEY_BYTES:
                raise ValueError(f"account {account.name!r}: its key file is too large to be one key")
            key = raw.decode("utf-8").strip()
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError) as error:  # the account, never the path or the content
        raise ValueError(f"account {account.name!r}: cannot read its key file ({type(error).__name__})") from None
    if len(key) < 8 or "\n" in key or key in REDACTED or key in REDACTED_IN_COMMAND:
        raise ValueError(f"account {account.name!r}: its key file must hold one key of 8 characters or more")
    return key


def check_keys(accounts: dict[str, Account]) -> None:
    """ValueError when two declared accounts hold the same key, or one holds DeepSeek's built-in key."""
    seen: dict[str, str] = {}
    for name, account in sorted(accounts.items()):
        key = read_key(account)
        if key in seen:
            raise ValueError(f"accounts {seen[key]!r} and {name!r} hold the same key: one credential is one account")
        seen[key] = name
    from .agents.deepseek import KEY_FILE, _read_key

    try:
        builtin_key = _read_key(KEY_FILE)
    except (OSError, KeyError):
        return
    if builtin_key in seen:
        raise ValueError(f"account {seen[builtin_key]!r} holds the key of the built-in deepseek account; "
                         "a declared key is made for evaluations only")


def usable(agent: str, account: Account) -> str | None:
    """Why ``agent``'s harness cannot use ``account``, or None when it can (no key is read)."""
    if account.entry_sha256 is None:
        return None if account == builtin(agent) else f"harness {agent!r} cannot use the {account.name!r} account"
    info = registry.get(agent)
    providers = info.key_providers if info else ()
    if "*" not in providers and account.provider not in providers:
        return f"harness {agent!r} cannot use the {account.name!r} account (provider {account.provider!r})"
    if info and info.key_var and account.key_var != info.key_var:
        return f"harness {agent!r} reads its key from {info.key_var}; account {account.name!r} names {account.key_var}"
    if info and info.key_var and (account.base_url or account.api):
        return f"harness {agent!r} takes no endpoint; account {account.name!r} names one"
    if declared().get(account.name) != account:
        return f"account {account.name!r} is not in {accounts_file()} as given"
    return None


def for_lane(lane: dict) -> Account:
    """The account a lane uses. ValueError for a bad or unknown name, or one the lane's harness cannot use; for a
    declared account, also when its keys break the same-key rule (read only after the harness check passes)."""
    name = lane.get("account")
    if name is None:
        account = builtin(lane["agent"])
        if account is None:
            raise ValueError(f"lane {lane.get('name')!r}: harness {lane['agent']!r} has no built-in account; name one")
        return account
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError(f"lane {lane.get('name')!r}: bad account name {name!r}")
    info = registry.get(name)
    if info is not None and info.account is not None:
        account = builtin(name)
    else:
        accounts = declared()
        if name not in accounts:
            raise ValueError(f"lane {lane.get('name')!r}: no account named {name!r}")
        account = accounts[name]
    why = usable(lane["agent"], account)
    if why:
        raise ValueError(f"lane {lane.get('name')!r}: {why}")
    if account.entry_sha256 is not None:
        check_keys(declared())
    return account


def freeze(account: Account) -> dict:
    """An account's entry in ``eval.json``'s ``freeze.accounts``."""
    return {"kind": account.kind, "provider": account.provider, "entry_sha256": account.entry_sha256}


def of_record(record: dict) -> dict | None:
    """``{name, kind, provider}`` of an attempt record; an old record without one reads as its agent's built-in."""
    if isinstance(record.get("account"), dict):
        return record["account"]
    account = builtin(str(record.get("agent")))
    return account.record() if account else None


def of_lane(frozen: dict, lane: dict) -> dict:
    """``{name, kind, provider}`` of a frozen lane's account, from ``eval.json`` alone (no accounts file is read);
    a lane frozen before accounts reads as its agent's built-in account."""
    name = lane.get("account") or lane["agent"]
    entry = ((frozen.get("freeze") or {}).get("accounts") or {}).get(name)
    if isinstance(entry, dict):
        return {"name": name, "kind": entry.get("kind"), "provider": entry.get("provider")}
    own = builtin(lane["agent"])
    return own.record() if own else {"name": name, "kind": None, "provider": None}


def only_builtin(frozen: dict, names=None) -> bool:
    """True when every lane (of ``names``) runs on its agent's own built-in account, as every evaluation before
    declared accounts did: the reports then keep their wording."""
    return all(of_lane(frozen, lane)["name"] == lane["agent"]
               for name, lane in frozen["lanes"].items() if names is None or name in names)


def is_declared(record: dict) -> bool:
    """True for an attempt record on a declared account (one that is not its agent's built-in account)."""
    account = of_record(record) or {}
    own = builtin(str(record.get("agent")))
    return bool(account) and (own is None or account.get("name") != own.name)


def dropped_vars(account: Account | None, *environments: dict) -> list[str]:
    """The variables an attempt on a declared account loses: every name holding KEY, TOKEN, SECRET or PASSWORD
    in the given environments, except the account's own ``key_var``, and every ``*BASE_URL`` (an inherited endpoint
    could send the key elsewhere). None for a built-in account."""
    if account is None or account.entry_sha256 is None:
        return []
    names = {name for env in environments for name in env}
    return sorted(n for n in names if (CREDENTIAL_NAME.search(n) or ENDPOINT_NAME.search(n)) and n != account.key_var)


def redact(value, key: str, placeholder: str = REDACTED):
    """``value`` (a string, or lists and dicts of them) with ``key`` replaced by ``[key]`` everywhere."""
    if isinstance(value, str):
        return value.replace(key, placeholder)
    if isinstance(value, list):
        return [redact(v, key, placeholder) for v in value]
    if isinstance(value, dict):  # keys too: some are provider-reported (a model name in usage_by_model)
        return {redact(k, key, placeholder): redact(v, key, placeholder) for k, v in value.items()}
    return value


def search(key: str, folders: list[Path]) -> bool | None:
    """True when ``key``'s exact bytes appear in a file under ``folders`` (not an encoded or split key); None when the
    search is incomplete (never a clean false). It stays inside the folders: a link to a folder elsewhere is not
    followed and makes the result incomplete; a link to a file is read as a reader after it would read it (a link to
    the key file is found), at most ``OUTSIDE_READ_BYTES`` (256 MiB) of a file outside the folders."""
    needle, unread = key.encode(), False
    roots = [os.path.realpath(f) for f in folders]

    def inside(path: Path) -> bool:
        real = os.path.realpath(path)
        return any(real == root or real.startswith(root + os.sep) for root in roots)

    def failed(error):  # os.walk calls it for a folder it cannot list
        nonlocal unread
        unread = True

    for folder in folders:
        try:
            if not stat.S_ISDIR(folder.stat().st_mode):
                continue
        except FileNotFoundError:
            continue
        except OSError:
            unread = True
            continue
        for root, dirs, files in os.walk(folder, onerror=failed):  # never into a linked folder
            for name in dirs:
                if os.path.islink(os.path.join(root, name)) and not inside(Path(root) / name):
                    unread = True  # a folder elsewhere: not searched, so the result is incomplete
            for name in files:
                path = Path(root) / name
                try:
                    try:
                        mode = path.stat().st_mode  # follows a link, as a reader would
                    except FileNotFoundError:  # a broken link: nothing a reader can open
                        continue
                    if not stat.S_ISREG(mode):  # a pipe or a device: nothing a reader takes as a file
                        continue
                    limit = None if inside(path) else OUTSIDE_READ_BYTES
                    read = 0
                    with path.open("rb", buffering=-1 if limit is None else 0) as handle:  # capped: unbuffered
                        tail = b""
                        while chunk := handle.read(1 << 20 if limit is None else min(1 << 20, limit - read)):
                            if needle in tail + chunk:
                                return True
                            tail = chunk[-(len(needle) - 1):] if len(needle) > 1 else b""
                            read += len(chunk)
                            if limit is not None and read >= limit:
                                if handle.read(1):  # more than the cap: a large file elsewhere, not read to its end
                                    unread = True
                                break
                except OSError:
                    unread = True
    return None if unread else False


class AccountLock:
    """One declared account, one attempt at a time across every evaluation and ``sapper run`` (Plan 015).

    ``fcntl.flock`` on ``<data>/locks/account-<name>.lock``, held by a stream for its whole life (so a usage-limit
    sleep keeps the account paused everywhere) and released by the kernel when the holder dies. The file holds the
    attempt id now running; a new holder kills that attempt's marked processes before its first launch, so what a
    dead stream left behind cannot share the account. The descriptor is close-on-exec: no agent inherits it.

    ``slot`` N > 0 (``sapper eval --account-slot N``, chosen by hand) is a second, independent lock on the same account,
    ``account-<name>.slot<N>.lock``, with the same rules; it never reads or writes slot 0's file, so a stream on it runs
    beside one holding slot 0 and kills only what its own slot noted. Slot 0 is the lock as it always was."""

    WAIT_S = 30
    CLEANUP_S = 10

    def __init__(self, name: str, slot: int = 0):
        self.name = name
        self.path = paths.data_dir() / "locks" / (f"account-{name}.lock" if not slot else f"account-{name}.slot{slot}.lock")
        self.fd: int | None = None

    def acquire(self, on_wait=None, wait_s: float | None = None) -> list[int]:
        """Block until the lock is held (``on_wait()`` before each wait); return the pids of a dead holder's
        attempt that were killed."""
        import fcntl

        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if on_wait:
                    on_wait()
                time.sleep(self.WAIT_S if wait_s is None else wait_s)
        self.fd = fd
        try:
            return self.running("")
        except RuntimeError:
            self.release()  # the id stays in the file; the next holder tries again
            raise

    def _clear(self) -> list[int]:
        """Kill the noted attempt's marked processes, again until none is left (one may fork meanwhile); RuntimeError
        after ``CLEANUP_S``, with the id kept."""
        from . import procs

        left = os.pread(self.fd, 4096, 0).decode(errors="replace").strip()
        killed: list[int] = []
        deadline = time.monotonic() + self.CLEANUP_S
        while left and (pids := procs.kill_marked(left)):
            killed += [pid for pid in pids if pid not in killed]
            if time.monotonic() > deadline:
                raise RuntimeError(f"account {self.name}: processes of attempt {left} survive; nothing launched")
            time.sleep(0.1)
        return killed

    def running(self, attempt_id: str) -> list[int]:
        """Note the attempt now running on the account (empty: none), once nothing of the one noted before is
        left; return the pids killed for that."""
        if self.fd is None:
            return []
        killed = self._clear()
        os.ftruncate(self.fd, 0)
        os.pwrite(self.fd, attempt_id.encode(), 0)
        os.fsync(self.fd)
        return killed

    def release(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def lock_for(account: Account, slot: int = 0) -> AccountLock | None:
    """The lock of a declared account (``slot``: see ``AccountLock``); None for a built-in one (built-in accounts take
    no lock)."""
    return AccountLock(account.name, slot) if account.entry_sha256 is not None else None
