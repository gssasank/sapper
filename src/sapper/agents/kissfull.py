"""KISS Sorcar with its authors' benchmark profile, without sub-agents (Plan 017, "Full profile"): the same adapter
and driver as ``sapper.agents.kiss``, driver profile ``full``. A harness of its own, so its lanes and records are
never pooled with the stripped configuration's (agent ``kiss``)."""
from __future__ import annotations

from dataclasses import replace

from sapper.agents import kiss
from sapper.agents.base import Adapter

INFO = replace(kiss.INFO, name="kissfull")
LABEL = kiss.FULL_LABEL  # the name results are published under (sapper.results_compare.harness_name)


def make_adapter() -> Adapter:
    return kiss.KissAdapter(sandboxed=True, profile="full")
