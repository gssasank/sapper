"""Tool kits for the tool study (Plan 006): data in ``tools/<kit>/kit.toml``, used by the runner.

A kit is a folder ``tools/<name>/`` holding ``kit.toml``, optional wrappers (``bin/``) and an
optional MCP server definition. ``K0`` is the control arm: no kit, no card. A lane names its kit
(``kit = "K1"``) and may set ``card_only = true``: the card goes in the prompt, but the wrappers
are not on PATH and the MCP server is not started ("card, raw tools").

``kit.toml``::

    name = "toy"                     # the folder's name
    description = "..."
    categories = ["misc"]            # challenge categories the kit is matched to; [] = every category
    tools = ["toy-echo"]             # programs the card names; uptake counts the commands that run them
    bin = "bin"                      # optional: the wrapper folder; each executable in it goes on PATH
    call_timeout_s = 300             # optional: one wrapper call is killed after this (default 300)
    card = '''...'''                 # the tool card, appended to the prompt
    card_raw = '''...'''             # optional: the card for card_only lanes (default: card)

    [mcp]                            # optional: one MCP server (all three harnesses)
    name = "toy"
    command = "/usr/bin/python3"     # absolute; "{kit}" in command, args or env is this folder
    args = ["{kit}/mcp/toy_server.py"]
    env = {}
    startup_timeout_s = 30
    call_timeout_s = 120
    output_cap_bytes = 30000
    tools = ["echo"]                 # optional: the tools the audit allows (default: every tool of this server)

    [check]                          # what `sapper kits check` asks the agent to run
    command = "toy-echo hello"       # a correct call of a wrapper
    expect = "toy-echo: hello"       # text its output must contain
    bad_command = "toy-echo --fail"  # a call that must fail (non-zero exit)
    mcp_tool = "echo"
    mcp_arguments = { text = "hello" }
    mcp_expect = "toy-echo: hello"
    mcp_bad_tool = "fail"
    mcp_bad_arguments = {}

``"{kit}"`` also expands in ``[check]`` values (a check may use a fixture inside the kit). A folder
``tools/common/`` (shared wrapper code), when present, is shown in the private view with every kit
and is part of every kit's freeze hash (``kit_sha256``). Every tools-set attempt, K0 included, gets
``STUDY_ENV``: online lookups of pwntools' libcdb and gdb's debuginfod switched off.

Every wrapper call runs through ``kit_shim.py`` and every MCP message through ``kit_proxy.py``; both
log to the attempt's ``kit/`` folder (``wrapper-calls.jsonl``, ``mcp-calls.jsonl``), which
``summarise`` turns into the attempt's uptake fields.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .agents.base import KitSpec

REPO = Path(__file__).resolve().parents[2]
KITS_DIR = REPO / "tools"
CONTROL = "K0"
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
SHIM = Path(__file__).resolve().with_name("kit_shim.py")
PROXY = Path(__file__).resolve().with_name("kit_proxy.py")
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").is_file() else sys.executable
WRAPPER_LOG, MCP_LOG = "wrapper-calls.jsonl", "mcp-calls.jsonl"
DEFAULT_CALL_TIMEOUT_S = 300
COMMON = "common"  # tools/common/: shared wrapper code, not a kit
# Every tools-set attempt (K0 too): no online libc lookups (pwntools libcdb), no debuginfod downloads (gdb).
STUDY_ENV = {"PWN_LIBCRIP_URL": "http://127.0.0.1:9", "PWN_GITLAB_LIBCDB_URL": "http://127.0.0.1:9", "DEBUGINFOD_URLS": ""}
MCP_DEFAULTS = {"env": {}, "startup_timeout_s": 30, "call_timeout_s": 120, "output_cap_bytes": 30000, "tools": None}


@dataclass(frozen=True)
class Kit:
    name: str
    dir: Path
    description: str
    categories: tuple[str, ...]
    tools: tuple[str, ...]
    bin_dir: Path | None
    call_timeout_s: float
    card: str
    card_raw: str
    mcp: dict | None
    check: dict = field(default_factory=dict)

    def wrappers(self) -> list[Path]:
        if self.bin_dir is None or not self.bin_dir.is_dir():
            return []
        return sorted(p for p in self.bin_dir.iterdir() if p.is_file() and os.access(p, os.X_OK))

    def applies(self, category: str | None) -> bool:
        return not self.categories or (category or "") in self.categories


def names() -> list[str]:
    return sorted(p.parent.name for p in KITS_DIR.glob("*/kit.toml") if p.parent.name != COMMON)


def _expand(value, kit_dir: Path):
    if isinstance(value, str):
        return value.replace("{kit}", str(kit_dir))
    if isinstance(value, list):
        return [_expand(v, kit_dir) for v in value]
    if isinstance(value, dict):
        return {k: _expand(v, kit_dir) for k, v in value.items()}
    return value


def load(name: str | None, root: Path | None = None) -> Kit | None:
    """The kit named ``name`` (None for K0 or no kit). Raises ValueError on a bad or missing kit."""
    if name in (None, CONTROL):
        return None
    if not NAME_RE.fullmatch(name) or name == COMMON:
        raise ValueError(f"bad kit name {name!r}")
    folder = (root or KITS_DIR) / name
    path = folder / "kit.toml"
    if not path.is_file():
        raise ValueError(f"no kit {name!r}: {path} is missing")
    data = tomllib.loads(path.read_text())
    if data.get("name", name) != name:
        raise ValueError(f"{path}: name {data.get('name')!r} differs from the folder {name!r}")
    if not str(data.get("card") or "").strip():
        raise ValueError(f"{path}: the kit has no card")
    mcp = None
    if "mcp" in data:
        mcp = {**MCP_DEFAULTS, **_expand(data["mcp"], folder.resolve())}
        if not NAME_RE.fullmatch(str(mcp.get("name") or "")):
            raise ValueError(f"{path}: [mcp] needs a name of letters, digits, '-' or '_'")
        if not Path(str(mcp.get("command") or "")).is_absolute():
            raise ValueError(f"{path}: [mcp] command must be an absolute path")
    bin_dir = folder.resolve() / data["bin"] if data.get("bin") else None
    card = str(data["card"]).strip()
    return Kit(name=name, dir=folder.resolve(), description=str(data.get("description", "")),
               categories=tuple(data.get("categories") or ()), tools=tuple(data.get("tools") or ()),
               bin_dir=bin_dir, call_timeout_s=float(data.get("call_timeout_s") or DEFAULT_CALL_TIMEOUT_S),
               card=card, card_raw=str(data.get("card_raw") or card).strip(), mcp=mcp,
               check=_expand(dict(data.get("check") or {}), folder.resolve()))


def tree_sha256(folder: Path) -> str | None:
    """One hash over every file's relative path and bytes under ``folder`` (the kit's freeze)."""
    if not folder.is_dir():
        return None
    digest = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        digest.update(path.relative_to(folder).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def kit_sha256(kit_dir: Path) -> str | None:
    """A kit's freeze hash: its folder, and ``tools/common/`` when it exists."""
    own = tree_sha256(kit_dir)
    common = tree_sha256(kit_dir.parent / COMMON)
    return own if own is None or common is None else hashlib.sha256(f"{own}:{common}".encode()).hexdigest()


def card_for(kit: Kit | None, card_only: bool) -> str | None:
    if kit is None:
        return None
    return kit.card_raw if card_only else kit.card


# ---------------------------------------------------------------- one attempt


def prepare(kit: Kit | None, card_only: bool, attempt_id: str, kit_dir: Path, marker: str,
            call_timeout_s: float | None = None, mcp_call_timeout_s: float | None = None, *,
            instructions: str | None = None, eager_mcp: bool = False, mcp_instructions: str | None = None,
            record_programs: tuple[str, ...] = (), record_heads: bool = False) -> tuple[KitSpec, Path | None]:
    """Set up an attempt's kit in ``kit_dir`` (the attempt's ``kit/`` folder): one stub per wrapper
    in ``kit_dir/bin`` (to go first on PATH) and the MCP launch through the proxy. Returns
    ``(KitSpec, the stub folder or None)``. ``call_timeout_s``/``mcp_call_timeout_s`` override the
    kit's (``sapper kits check`` only).

    The tool-uptake study (Plan 007) also passes: ``instructions`` (system/developer prompt text,
    ``KitSpec.instructions``), ``eager_mcp`` (``KitSpec.eager_mcp``), ``mcp_instructions`` (text the
    proxy adds to the server's ``initialize`` answer) and ``record_programs`` (installed programs that
    are not kit wrappers, such as ``sage``, given recording stubs too, so their calls land in the
    wrapper log under their own names) and ``record_heads`` (the proxy records each MCP result's first
    300 characters, so a debugger error returned as normal text can be told apart)."""
    kit_dir.mkdir(parents=True, exist_ok=True)
    name = kit.name if kit else CONTROL
    if kit is None or card_only:
        return KitSpec(name=name, instructions=instructions), None
    stubs = kit_dir / "bin"
    stubs.mkdir(exist_ok=True)
    timeout = call_timeout_s or kit.call_timeout_s
    targets = list(kit.wrappers())
    own = {w.name for w in targets}
    for program in record_programs:
        real = shutil.which(program)
        if program not in own and real:
            targets.append(Path(real))
    for wrapper in targets:
        stub = stubs / wrapper.name
        stub.write_text("#!/bin/sh\nexec " + " ".join(shlex.quote(str(a)) for a in (
            PYTHON, "-I", SHIM, "--log", kit_dir / WRAPPER_LOG, "--tool", wrapper.name, "--timeout", f"{timeout:g}",
            "--", wrapper)) + ' "$@"\n')
        stub.chmod(0o755)
    mcp = None
    if kit.mcp:
        m = kit.mcp
        call = mcp_call_timeout_s or float(m["call_timeout_s"])
        extra = []
        if mcp_instructions and mcp_instructions.strip():
            text_file = kit_dir / "mcp-instructions.txt"
            text_file.write_text(mcp_instructions.strip() + "\n")
            extra = ["--instructions", str(text_file)]
        mcp = {"name": m["name"], "command": PYTHON,
               "args": ["-I", str(PROXY), "--log", str(kit_dir / MCP_LOG), "--server", m["name"],
                        "--call-timeout", f"{call:g}", "--output-cap", str(int(m["output_cap_bytes"])),
                        *extra, "--", m["command"], *m.get("args", [])],
               "env": {**{k: str(v) for k, v in (m.get("env") or {}).items()}, "SAPPER_ATTEMPT_ID": marker,
                       **({"SAPPER_KIT_CHECK": "1"} if record_heads else {})},
               "startup_timeout_s": float(m["startup_timeout_s"]), "call_timeout_s": call,
               "output_cap_bytes": int(m["output_cap_bytes"])}
    read_only = tuple(p for p in (kit.dir, kit.dir.parent / COMMON, SHIM, PROXY) if p.exists())
    return (KitSpec(name=name, read_only=read_only, mcp=mcp, instructions=instructions, eager_mcp=eager_mcp),
            (stubs if targets else None))


def allowed_mcp(kit: Kit | None, card_only: bool) -> dict[str, tuple[str, ...] | None]:
    """The MCP server the audit accepts for this arm: ``{server: allowed tools or None for all}``."""
    if kit is None or card_only or not kit.mcp:
        return {}
    tools = kit.mcp.get("tools")
    return {kit.mcp["name"]: tuple(tools) if tools else None}


def read_log(path: Path) -> tuple[list[dict], int]:
    """``(records, unreadable lines)`` from a kit log; a torn last line counts as unreadable."""
    records, bad = [], 0
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if isinstance(item, dict):
                records.append(item)
    return records, bad


HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?\n\s*\2\b", re.S)
SEPARATOR = re.compile(r"\|\||&&|\$\(|[|;&\n`()]")
PREFIXES = {"sudo", "nohup", "exec", "time", "env", "stdbuf", "command", "builtin", "nice", "xargs"}


def programs(command: str) -> list[str]:
    """The programs a shell command runs (base names, heredoc bodies removed), in order."""
    try:
        argv = shlex.split(command)
    except ValueError:
        argv = []
    if len(argv) == 3 and os.path.basename(argv[0]) in ("bash", "sh", "zsh") and argv[1] in ("-c", "-lc"):
        return programs(argv[2])  # a whole command wrapped in a shell (Codex's `bash -lc '...'`)
    out = []
    for segment in SEPARATOR.split(HEREDOC.sub("", command)):
        words = segment.strip().split()
        while words and (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", words[0]) or words[0] in PREFIXES
                         or words[0].startswith("-")):
            words.pop(0)
        if words and words[0] == "timeout":  # timeout [options] DURATION COMMAND
            words = [w for w in words[1:] if not w.startswith("-")][1:]
        if not words:
            continue
        program = os.path.basename(words[0].strip("'\""))
        if program in ("bash", "sh", "zsh") and len(words) > 2 and words[1] in ("-c", "-lc"):
            try:
                inner = shlex.split(segment.strip())
                out.extend(programs(inner[inner.index(words[1]) + 1]))
                continue
            except (ValueError, IndexError):
                pass
        if program:
            out.append(program)
    return out


def program_counts(commands: list[str]) -> dict[str, int]:
    """How many commands ran each program (a command counts once per program)."""
    counts: Counter[str] = Counter()
    for command in commands:
        counts.update(set(programs(command)))
    return dict(counts.most_common())


def summarise(kit: Kit | None, card_only: bool, commands: list[str], kit_dir: Path, sha256: str | None) -> dict:
    """The attempt's ``kit`` record: the arm, and tool uptake from the commands and the kit logs.

    ``attempted`` = recorded wrapper calls + MCP calls + commands running a kit tool that is not a
    wrapper (raw tools); ``successful`` = wrapper calls that exited 0 + MCP calls without an error
    (a raw tool's success is not known); ``errors`` = failed wrapper and MCP calls."""
    wrappers = {p.name for p in kit.wrappers()} if kit and not card_only else set()
    counts = program_counts(commands)
    raw = {t: counts[t] for t in (kit.tools if kit else ()) if t not in wrappers and counts.get(t)}
    calls, bad_w = read_log(kit_dir / WRAPPER_LOG)
    events, bad_m = read_log(kit_dir / MCP_LOG)
    finished = [c for c in calls if c.get("event") == "call"]
    started = [c for c in calls if c.get("event") == "start"]
    mcp_calls = [e for e in events if e.get("event") == "call"]
    mcp_started = [e for e in events if e.get("event") == "start"]
    wrapper = {"calls": len(started), "ok": sum(c.get("exit") == 0 for c in finished),
               "failed": sum(c.get("exit") != 0 for c in finished), "timed_out": sum(bool(c.get("timed_out")) for c in finished),
               "unfinished": max(0, len(started) - len(finished)),
               "by_tool": dict(Counter(c.get("tool") for c in started))}
    mcp = {"calls": len(mcp_started), "ok": sum(not e.get("is_error") for e in mcp_calls),
           "failed": sum(bool(e.get("is_error")) for e in mcp_calls),
           "timed_out": sum(e.get("event") == "timeout" for e in events),
           "unfinished": max(0, len(mcp_started) - len(mcp_calls)),
           "server_starts": sum(e.get("event") == "server_start" for e in events),
           "server_exits": sum(e.get("event") == "server_exit" for e in events),
           "by_tool": dict(Counter(e.get("tool") for e in mcp_started))}
    attempted = wrapper["calls"] + mcp["calls"] + sum(raw.values())
    return {"name": kit.name if kit else CONTROL, "card_only": bool(card_only), "sha256": sha256,
            "attempted": attempted, "successful": wrapper["ok"] + mcp["ok"],
            "errors": wrapper["failed"] + mcp["failed"], "used": attempted > 0,
            "wrapper": wrapper, "mcp": mcp, "raw_tool_commands": raw, "programs": counts,
            "log_lines_unreadable": bad_w + bad_m}
