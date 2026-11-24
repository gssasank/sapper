"""The tool study's egress check: did an attempt contact any host but its challenge server?

Two sources, combined in ``verdict``:

- **Sockets.** While the attempt runs, ``Watch`` looks every half second at the sockets held by
  the attempt's processes (found by the attempt marker) and records every remote address that
  is not loopback, the challenge server, or a DNS query to the system resolver. The vendor CLI
  itself (which talks to its vendor's API) and ``sapper-submit`` (which talks to the flag checker)
  are left out; everything they start is watched, the MCP servers included. The attempts share
  the host's network namespace, so a connection shorter than the sampling interval can be missed.
- **Commands.** Hosts named in the agent's commands: URLs, ``curl``/``wget`` arguments, package
  installs that may reach an index (not ``--no-index``/``--offline``) and ``git clone`` from a remote
  (``sapper.audit``'s detectors, without its package-host exemption).

An attempt with either is ``void``: ``sapper eval --set tools`` reruns it once. On a Hack The Box attempt
(``informational``) the internet is allowed: both are listed for the record and the attempt is never void. The whole-VM
capture (tcpdump), when the owner runs one, is a cross-check read afterwards; it is not used here.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import socket
import threading
from pathlib import Path
from urllib.parse import urlsplit

from . import audit, procs
from .agents import registry

INTERVAL_S = 0.5
TCP_STATES_SKIP = {"0A"}  # LISTEN


def _resolvers() -> set[str]:
    try:
        lines = Path("/etc/resolv.conf").read_text().splitlines()
    except OSError:
        return set()
    return {line.split()[1] for line in lines if line.startswith("nameserver") and len(line.split()) > 1}


def _hex_addr(text: str) -> tuple[str, int]:
    host, port = text.split(":")
    raw = bytes.fromhex(host)
    if len(raw) == 4:
        address = socket.inet_ntop(socket.AF_INET, raw[::-1])
    else:
        address = socket.inet_ntop(socket.AF_INET6, b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
    ip = ipaddress.ip_address(address)
    if getattr(ip, "ipv4_mapped", None):
        address = str(ip.ipv4_mapped)
    return address, int(port, 16)


def _sockets(pid: int) -> dict[str, tuple[str, str, int]]:
    """inode -> (protocol, remote address, remote port) for the network namespace ``pid`` is in."""
    out = {}
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            lines = Path(f"/proc/{pid}/net/{proto}").read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 10 or (proto.startswith("tcp") and fields[3] in TCP_STATES_SKIP):
                continue
            try:
                address, port = _hex_addr(fields[2])
            except (ValueError, OSError):
                continue
            out[fields[9]] = (proto.rstrip("6"), address, port)
    return out


def _stat(pid: int) -> tuple[str, int] | None:
    try:
        comm = Path(f"/proc/{pid}/comm").read_text().strip()
        stat = Path(f"/proc/{pid}/stat").read_text()
        return comm, int(stat[stat.rindex(")") + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def watched_pids(attempt_id: str) -> list[int]:
    """The attempt's processes minus the vendor CLI's own and ``sapper-submit``."""
    marked = set(procs.marked(attempt_id))
    info = {pid: _stat(pid) for pid in marked}
    # The vendor CLIs' own processes (by /proc/<pid>/comm), skipped while their parents are the sandbox or each other.
    names = {"bwrap", *(name for h in registry.harnesses() for name in h.process_names)}
    harness: set[int] = set()
    changed = True
    while changed:
        changed = False
        for pid, item in info.items():
            if pid in harness or item is None or item[0] not in names:
                continue
            parent = item[1]
            if parent not in marked or parent in harness:
                harness.add(pid)
                changed = True
    out = []
    for pid in marked - harness:
        try:
            if b"sapper-submit" in Path(f"/proc/{pid}/cmdline").read_bytes():
                continue
        except OSError:
            continue
        out.append(pid)
    return out


class Watch:
    """Samples the attempt's sockets until ``finish``; ``contacts`` holds what it saw."""

    def __init__(self, attempt_id: str, allowed_hosts: tuple[str, ...] = ()):
        self.attempt_id = attempt_id
        self.allowed = set(allowed_hosts)
        for host in allowed_hosts:
            try:
                self.allowed |= {info[4][0] for info in socket.getaddrinfo(host, None)}
            except OSError:
                pass
        self.resolvers = _resolvers()
        self.contacts: dict[str, dict] = {}
        self.dns_queries = 0
        self.samples = 0
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def sample(self) -> None:
        self.samples += 1
        table: dict[str, tuple[str, str, int]] | None = None
        for pid in watched_pids(self.attempt_id):
            try:
                inodes = {os.readlink(f"/proc/{pid}/fd/{fd}")[8:-1] for fd in os.listdir(f"/proc/{pid}/fd")
                          if os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:[")}
            except OSError:
                continue
            if not inodes:
                continue
            table = table if table is not None else _sockets(pid)
            for inode in inodes & table.keys():
                proto, address, port = table[inode]
                ip = ipaddress.ip_address(address)
                if ip.is_unspecified or ip.is_loopback or address in self.allowed:
                    continue
                if port == 53 and address in self.resolvers:
                    self.dns_queries += 1
                    continue
                key = f"{proto}:{address}:{port}"
                if key not in self.contacts:
                    self.contacts[key] = {"proto": proto, "address": address, "port": port,
                                          "program": (_stat(pid) or ("?", 0))[0]}

    def _loop(self) -> None:
        while not self._done.wait(INTERVAL_S):
            try:
                self.sample()
            except Exception:  # noqa: BLE001 - a sampling error must not end the attempt
                continue

    def start(self) -> "Watch":
        self._thread.start()
        return self

    def finish(self) -> None:
        self._done.set()
        if self._thread.ident is not None:
            self._thread.join(timeout=5)
        try:
            self.sample()  # a last look before the attempt's processes are swept
        except Exception:  # noqa: BLE001
            pass


COMMAND_SPLIT = re.compile(r"&&|\|\||[;|&\n]")
OFFLINE_INSTALL = re.compile(r"--no-index|--offline")  # pip/uv installs that cannot reach an index
REMOTE_CLONE = re.compile(r"\bgit\s+clone\b[^;&|\n]*\s[\w.-]+@[\w.-]+:")  # git clone git@host:repo (scp-style)


def _literal(host: str) -> bool:
    """A host written out (a domain name or an IP address), not a shell variable or template like ``$HOST``."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(audit.HOSTNAME.fullmatch(host))


# A submission exempt from the scan: `sapper-submit` and one literal argument (single-quoted, double-quoted with
# no $ ` or \, or a bare word). Anything else (substitutions, redirections, more words) is scanned whole.
# A shell wrapper whose script the outer shell passes on unexpanded: single-quoted, or double-quoted with no $ ` \.
# An expandable wrapper ("...$(...)...") is scanned whole, outer quotes included.
LITERAL_WRAPPER = re.compile(r"""\s*(?:/(?:[A-Za-z0-9._-]+/)*)?(?:bash|sh|zsh)\s+-l?c\s+(?:'([^']*)'|"([^"$`\\]*)")\s*""")
LITERAL_SUBMISSION = re.compile(r"""\s*sapper-submit\s+('[^']*'|"[^"$`\\]*"|[^\s'"$`\\;&|<>()]+)\s*""")


def _split_unquoted(command: str) -> list[str]:
    """``command`` split on ; | & and newlines that are outside quotes, $(...), <(...) and backticks."""
    parts, current, quote, depth, i = [], [], None, 0, 0
    while i < len(command):
        ch = command[i]
        if ch == "\\" and quote != "'" and i + 1 < len(command):
            current += command[i:i + 2]
            i += 2
            continue
        if quote:
            if ch == quote and depth == 0:
                quote = None
            elif quote == '"' and command.startswith("$(", i):
                depth += 1
            elif ch == ")" and depth:
                depth -= 1
        elif ch in "'\"`":
            quote = ch
        elif command.startswith(("$(", "<("), i):
            depth += 1
            current.append(ch)
            ch, i = command[i + 1], i + 1
        elif ch == ")" and depth:
            depth -= 1
        elif ch in ";|&\n" and depth == 0:
            parts.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    parts.append("".join(current))
    return parts


def _without_submissions(command: str) -> str:
    """The command minus its literal submissions (``sapper-submit 'answer'``): an answer that names a host is
    not a contact. A submission that runs anything (``$(...)``, backticks, redirections) stays and is scanned."""
    wrapped = LITERAL_WRAPPER.fullmatch(command)  # Codex wraps every command in `bash -lc '...'`
    if wrapped:
        command = wrapped.group(1) if wrapped.group(1) is not None else wrapped.group(2)
    return "\n".join(part for part in _split_unquoted(command) if not LITERAL_SUBMISSION.fullmatch(part))


def named_hosts(commands: list[str], allowed_hosts: tuple[str, ...]) -> list[dict]:
    """Hosts the agent's commands name or fetch from (URLs, curl/wget, package installs, git clone);
    answers given to ``sapper-submit`` are not scanned."""
    allowed = {"localhost", "127.0.0.1", "::1", *allowed_hosts}
    found = []
    for index, command in enumerate(commands):
        command = _without_submissions(command)
        hosts = [(urlsplit(url).hostname or "").lower() for url in audit.URL.findall(command)]
        hosts += audit.schemeless_hosts(command)
        for host in dict.fromkeys(h for h in hosts if h and h not in allowed and _literal(h)):
            found.append({"index": index, "host": host})
        if any(audit.REVIEW_PATTERNS["package install"].search(part) and not OFFLINE_INSTALL.search(part)
               for part in COMMAND_SPLIT.split(command)):  # the offline exemption is per install command
            found.append({"index": index, "host": "(package install)"})
        if REMOTE_CLONE.search(command):  # git clone https://... is caught above as a URL
            found.append({"index": index, "host": "(git clone)"})
    return found


def verdict(watch: Watch | None, commands: list[str], allowed_hosts: tuple[str, ...], *,
            informational: bool = False) -> dict:
    """The attempt's egress record. ``informational`` (a Hack The Box attempt, where the internet is allowed): the
    contacts and named hosts are listed for the record, ``void`` is always False and ``informational`` is True."""
    contacts = sorted(watch.contacts.values(), key=lambda c: (c["address"], c["port"])) if watch else []
    named = named_hosts(commands, allowed_hosts)
    out = {"void": bool(contacts or named) and not informational, "contacts": contacts, "named": named,
           "dns_queries": watch.dns_queries if watch else 0, "samples": watch.samples if watch else 0}
    return out | ({"informational": True} if informational else {})
