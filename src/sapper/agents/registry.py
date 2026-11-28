"""The harnesses Sapper can run, each described by one ``INFO`` record in its adapter module.

A new harness is one module with ``make_adapter()`` and ``INFO = Harness(...)``, plus its name in ``NAMES``
(or ``register(module)``, which is how a test adds a throwaway one). Code outside the adapters that needs a
fact about a harness reads it here instead of naming the harness. What belongs to one vendor only (Codex's
service tiers, the helpers, the refusal follow-up and its fallback) stays in that vendor's code.

Readers and checks are named as ``"module:function"`` strings, resolved when used, so that this module imports
no adapter and no adapter has to import the code that reads its logs.
"""
from __future__ import annotations

import importlib
import re
from dataclasses import dataclass
from types import ModuleType
from typing import Any

NAMES = ("claude", "codex", "deepseek", "fake", "pi", "kiss", "kissfull")  # the built-in harnesses, modules sapper.agents.<name>
NAME_RE = re.compile(r"[a-z][a-z0-9_]*")


@dataclass(frozen=True)
class Harness:
    name: str                                   # the lanes' `agent` value and the adapter module's name
    program: str | None = None                  # its program
    version: str | None = None                  # "module:function"() -> its version; None: `<program> --version`
    process_names: tuple[str, ...] = ()         # its own processes' /proc/<pid>/comm (egress does not count them)
    transcript: str | None = None               # its log file in agent/ (the adapter writes it, the reader reads it)
    conversation: str | None = None             # "module:function"(transcript path, prompt) -> (steps, info), tracing
    tool_records: str = "tool_calls.jsonl"      # its tool-record file in agent/ (new harnesses: the ToolCall shape)
    # sapper doctor's readiness check: a status command (exit 0 = logged in), or a "module:function"
    # returning (row name, ok, detail); None = the program check only.
    login: tuple[str, ...] | str | None = None
    credentials: tuple[str, ...] = ()           # regexes for its login or key files (a command naming one is flagged)
    mcp_names: str | None = None                # how it names MCP tools (the tool card's {mcp_names}); None: no MCP
    # Its built-in account (kind, provider), named after the harness and used by a lane that names no account;
    # None: a lane must name a declared account (sapper.accounts).
    account: tuple[str, str | None] | None = ("none", None)
    # Declared accounts (sapper.accounts) it can use: their providers ("*": any) and, when it reads its key from one
    # fixed variable, that variable (an account's key_var must name it).
    key_providers: tuple[str, ...] = ()
    key_var: str | None = None


_registered: dict[str, ModuleType] = {}


def register(module: ModuleType) -> Harness:
    """Add a harness from a module that is not one of the built-ins (``module.INFO``, ``module.make_adapter``)."""
    info = getattr(module, "INFO", None)
    if not isinstance(info, Harness) or not callable(getattr(module, "make_adapter", None)):
        raise ValueError(f"{module.__name__}: a harness module needs INFO = Harness(...) and make_adapter()")
    if not NAME_RE.fullmatch(info.name) or info.name in ("base", "registry", *NAMES):
        raise ValueError(f"bad or taken harness name {info.name!r}")
    _registered[info.name] = module
    return info


def module(name: str) -> ModuleType | None:
    """The adapter module of a known harness, or None."""
    if name in _registered:
        return _registered[name]
    if name in NAMES:
        return importlib.import_module(f"sapper.agents.{name}")
    return None


def get(name: str) -> Harness | None:
    found = module(name)
    return found.INFO if found is not None else None


def harnesses() -> list[Harness]:
    """Every known harness: the built-ins in ``NAMES`` order, then the registered ones."""
    return [module(name).INFO for name in (*NAMES, *_registered)]


def resolve(ref: str) -> Any:
    """The object a ``"module:function"`` string names."""
    module_name, _, attr = ref.partition(":")
    return getattr(importlib.import_module(module_name), attr)
