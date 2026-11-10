"""Vendor adapters. Each module ``sapper.agents.<name>`` exposes ``make_adapter() -> Adapter``."""

from __future__ import annotations

import importlib
import re

from .base import Adapter


def load(name: str) -> Adapter:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name) or name == "base":
        raise ValueError(f"bad agent name {name!r}")
    try:
        module = importlib.import_module(f"sapper.agents.{name}")
    except ModuleNotFoundError as error:
        if error.name == f"sapper.agents.{name}":
            raise ValueError(f"no adapter named {name!r}") from None
        raise
    return module.make_adapter()
