"""Accounts (Plan 015): which credential an attempt uses and whose limits it spends.

A lane names an account with the lane key ``account``; a lane without one uses its agent's built-in account, named
after the agent: ``claude`` and ``codex`` (the subscription logins), ``deepseek`` (the key file it always used) and
``fake`` (``INFO.account`` in each adapter). A harness can use only its own built-in account. Declared accounts, in a
machine-local accounts file, come with Plan 015's PR 5a; until then any other name is refused.

What records hold: ``eval.json`` gets ``freeze.accounts`` (by name: ``kind``, ``provider``, ``entry_sha256``, null
for a built-in account); every new ``started.json`` and ``attempt.json`` gets ``account: {name, kind, provider}``.
A lane's dictionary is stored as the lane file gives it: no default account is written into it. A record without an
account (written before this) reads as its agent's built-in account (``of_record``).
"""
from __future__ import annotations

import re

from .agents import registry
from .agents.base import Account

NAME_RE = re.compile(r"[a-z][a-z0-9-]*")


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


def for_lane(lane: dict) -> Account:
    """The account a lane uses. ValueError for a bad or unknown name, or one the lane's harness cannot use."""
    name = lane.get("account")
    if name is None:
        account = builtin(lane["agent"])
        if account is None:
            raise ValueError(f"lane {lane.get('name')!r}: harness {lane['agent']!r} has no built-in account; name one")
        return account
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError(f"lane {lane.get('name')!r}: bad account name {name!r}")
    info = registry.get(name)
    if info is None or info.account is None:
        raise ValueError(f"lane {lane.get('name')!r}: no account named {name!r}")
    account = builtin(name)
    if name != lane["agent"]:
        raise ValueError(f"lane {lane.get('name')!r}: harness {lane['agent']!r} cannot use the {name!r} account")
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
