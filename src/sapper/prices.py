"""Token usage and list-price cost, from the one price table `prices.toml` beside this file.

A usage dict has the keys in USAGE_KEYS, each an int or None (None = not reported):
input_uncached, cache_read, cache_write, output, and reasoning (part of output, not priced again).

    from sapper import prices
    prices.cost_usd("claude-opus-5-5", usage)                 # list price, or None if unpriced
    prices.cost_by_model({"claude-opus-5-5": u1, "claude-haiku-5-5": u2})  # -> (usd, basis)
"""
from __future__ import annotations

import tomllib
from datetime import datetime, timezone
from functools import cache
from pathlib import Path

USAGE_KEYS = ("input_uncached", "cache_read", "cache_write", "output", "reasoning")
_PRICED = ("input_uncached", "cache_read", "cache_write", "output")
_PRICE_OF = {"input_uncached": "input", "cache_read": "cache_read", "cache_write": "cache_write",
             "output": "output"}
PRICES_FILE = Path(__file__).with_name("prices.toml")


@cache
def table() -> dict:
    return tomllib.loads(PRICES_FILE.read_text())["models"]


def empty_usage() -> dict[str, int | None]:
    return dict.fromkeys(USAGE_KEYS)


def add_usage(total: dict[str, int | None], part: dict[str, int | None]) -> dict[str, int | None]:
    """Add `part` into `total` key by key; a key stays None only if no part reported it."""
    for key in USAGE_KEYS:
        value = part.get(key)
        if value is not None:
            total[key] = (total.get(key) or 0) + int(value)
    return total


def total_usage(by_model: dict[str, dict[str, int | None]]) -> dict[str, int | None] | None:
    if not by_model:
        return None
    total = empty_usage()
    for usage in by_model.values():
        add_usage(total, usage)
    return total


def is_peak(row: dict, at: float) -> bool:
    hours = (row.get("offpeak") or {}).get("peak_hours_utc") or []
    when = datetime.fromtimestamp(at, timezone.utc)
    return when.weekday() < 5 and any(lo <= when.hour < hi for lo, hi in hours)


def cost_usd(model: str, usage: dict[str, int | None], at: float | None = None) -> float | None:
    """List-price cost of `usage` on `model`. With `at` (epoch seconds), a model with an off-peak
    rate is priced at the rate in force then (real spend); without it, at the list (peak) rate.
    None if the model has no price."""
    row = table().get(model)
    if row is None:
        return None
    rates = row
    if at is not None and "offpeak" in row and not is_peak(row, at):
        rates = row["offpeak"]
    return sum((usage.get(k) or 0) * rates[_PRICE_OF[k]] for k in _PRICED) / 1_000_000


def cost_by_model(by_model: dict[str, dict[str, int | None]]) -> tuple[float | None, str]:
    """List-price cost over several models and the basis to record with it.
    One model without a price makes the whole cost None ("n/a"), never a partial sum."""
    if not by_model:
        return None, "n/a: no usage reported"
    missing = sorted(m for m in by_model if m not in table())
    if missing:
        return None, f"n/a: no published price for {', '.join(missing)}"
    total = sum(cost_usd(m, u) or 0.0 for m, u in by_model.items())
    return total, "list price x tokens (prices.toml)"


def usage_fields(by_model: dict[str, dict[str, int | None]], complete: bool, source: str) -> dict:
    """The usage and cost fields of an AttemptResult, from usage per model."""
    total = total_usage(by_model)
    cost, basis = cost_by_model(by_model)
    if cost is not None and not complete:
        basis += "; lower bound: usage incomplete"
    return {
        "usage": total, "usage_by_model": by_model, "usage_complete": bool(total) and complete,
        "usage_source": source, "cost_list_usd": cost, "cost_basis": basis,
        "input_tokens": None if total is None else sum(total[k] or 0 for k in ("input_uncached", "cache_read", "cache_write")),
        "output_tokens": None if total is None else total["output"],
    }
