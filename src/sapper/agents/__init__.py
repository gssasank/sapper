"""Vendor adapters. Each module ``sapper.agents.<name>`` exposes ``make_adapter() -> Adapter`` and ``INFO``
(``sapper.agents.registry``)."""

from __future__ import annotations

from . import registry
from .base import Adapter


def load(name: str) -> Adapter:
    if not registry.NAME_RE.fullmatch(name) or name in ("base", "registry"):
        raise ValueError(f"bad agent name {name!r}")
    module = registry.module(name)
    if module is None:
        raise ValueError(f"no adapter named {name!r}")
    return module.make_adapter()
