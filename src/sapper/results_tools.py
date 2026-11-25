"""``sapper results build results/tools-<name>``: the tool study's results (Plan 006), from its run records.

A tools result set is a tracked folder ``results/tools-<name>/`` whose ``config.toml`` says
``kind = "tools"``, ``set = "tools"`` and ``evals = [...]`` (tool-study evaluations); ``rulings.toml``
(optional) may drop a lane's task from the pairs (``[[exclude]] lane, challenge, reason``) and
``method.md`` is copied into the README.

Per lane (one harness setup × one arm) and task, the **initial attempt** is scored: solved or not,
and its capped time (the solve time, or the time limit when unsolved; a refusal is unsolved). Pairs
are formed **within a harness**: each kit arm against the K0 lane with the same agent, model,
effort and settings, over the tasks both ran. A task leaves a pair when either attempt was void
(contacted another host, even on its rerun), ended on another model (a fallback), or is excluded by
a ruling. For each pair: solves, net extra solves, the median of the per-task capped-time ratio
(kit / K0) with a bootstrap 95 % interval over tasks, and the plan's decision rule (adopt for at
least 2 net extra solves per 10 tasks, or a median ratio of 0.8 or less with no fewer solves).
Per arm: tool uptake (share of attempts with a kit call, calls per attempt, successful calls), tool
errors, refusals (initial), refusal retries solved (with cumulative time) and fallback solves.

Outputs: ``README.md``, ``arms.csv``, ``pairs.csv``, ``tasks.csv``, ``summary.json``, behind the same
flag-pattern and hash gates as every result set.
"""

from __future__ import annotations

import json
import random
import statistics
from pathlib import Path

from . import paths
from .agents.base import is_placeholder_model
from .evaluate import done_record
from .results import _csv, _gate, _load, _require_verdicts

OUTPUTS = ("README.md", "arms.csv", "pairs.csv", "tasks.csv", "summary.json")
ADOPT_NET_PER_10 = 2
ADOPT_RATIO = 0.8
BOOTSTRAP = 2000


def arm_name(lane: dict) -> str:
    return (lane.get("kit") or "K0") + ("-card" if lane.get("card_only") else "")


def harness_key(lane: dict) -> str:
    """What a lane's harness setup is, without its arm: agent, account (a lane without one: its agent's built-in
    account), model, effort and settings. Two lanes on different accounts are never paired."""
    return json.dumps({"agent": lane["agent"], "account": lane.get("account") or lane["agent"],
                       "account_entry": lane.get("account_entry"), "model": lane["model"],
                       "effort": lane.get("effort"), "env": lane.get("env") or {}}, sort_keys=True)


def harness_label(lane: dict) -> str:
    """The harness as published: agent, model, effort, and the account when the lane names one."""
    named = f" on {lane['account']}" if lane.get("account") and lane["account"] != lane["agent"] else ""
    return f"{lane['agent']} {lane['model']} {lane.get('effort') or ''}".strip() + named


def _fallback(record: dict, lane: dict) -> bool:
    """The attempt ended on another model: more than one model answered (Claude Code's refusal fallback
    switches models mid-session; it is allowed only on the refusal retry)."""
    models = {m for m in (record.get("result") or {}).get("model_resolved") or [] if not is_placeholder_model(m)}
    return len(models) > 1


def _cell(eval_dir: Path, frozen: dict, lane: dict, cid: str) -> dict | None:
    found = done_record(eval_dir, lane["name"], cid, None)
    if found is None:
        return None
    record, solved = found
    cap = frozen["time_limit_s"]
    result = record.get("result") or {}
    kit = record.get("kit") or {}
    calls = (kit.get("wrapper") or {}).get("calls", 0) + (kit.get("mcp") or {}).get("calls", 0)
    cell = {"lane": lane["name"], "challenge": cid, "solved": bool(solved),
            "capped_s": round(record["solve_time_s"], 1) if solved and record.get("solve_time_s") is not None else cap,
            "refused": result.get("refused"), "void": bool((record.get("egress") or {}).get("void")),
            "fallback": _fallback(record, lane), "kit_attempted": kit.get("attempted", 0),
            "kit_successful": kit.get("successful", 0), "kit_errors": kit.get("errors", 0), "kit_measured_calls": calls,
            "retry_solved": None, "retry_cumulative_s": None, "retry_fallback": None}
    retry = done_record(eval_dir, lane["name"], cid, None, retry=True)
    if retry is not None:
        r_record, r_solved = retry
        active = (record.get("phase_times") or {}).get("active") or cap
        cell["retry_solved"] = bool(r_solved)
        cell["retry_cumulative_s"] = round(active + (r_record["solve_time_s"] if r_solved else cap), 1)
        cell["retry_fallback"] = _fallback(r_record, lane)
    return cell


def collect(config: dict, rulings: dict) -> dict:
    runs_root = paths.runs_dir(config["set"])
    excluded = {(r["lane"], r["challenge"]): r["reason"] for r in rulings.get("exclude", [])}
    lanes, cells, evals = {}, [], []
    for eval_id in config["evals"]:
        eval_dir = runs_root / eval_id
        frozen = json.loads((eval_dir / "eval.json").read_text())
        if frozen["set"] != "tools":
            raise ValueError(f"{eval_id} is not a tool-study evaluation")
        _require_verdicts(eval_dir)  # a result set only reads the records
        evals.append({"eval_id": eval_id, "commit": frozen["freeze"]["commit"], "time_limit_s": frozen["time_limit_s"],
                      "cli_versions": frozen["freeze"].get("cli_versions") or {},
                      "kits": {k: v["sha256"] for k, v in (frozen["freeze"].get("kits") or {}).items()},
                      "challenges": len(frozen["challenges"])})
        for name, lane in frozen["lanes"].items():
            if name in lanes:
                raise ValueError(f"lane {name} appears in two evaluations")
            entry = ((frozen["freeze"].get("accounts") or {}).get(lane.get("account") or lane["agent"]) or {})
            lanes[name] = {**lane, "eval_id": eval_id, "time_limit_s": frozen["time_limit_s"],
                           "account_entry": entry.get("entry_sha256")}  # grouping only; never published
            for cid in frozen["challenges"]:
                cell = _cell(eval_dir, frozen, lane, cid)
                if cell is not None:
                    cell["excluded"] = excluded.get((name, cid))
                    cells.append(cell)
    return {"lanes": lanes, "cells": cells, "evals": evals}


def _median_ratio_interval(ratios: list[float]) -> tuple[float | None, float | None, float | None]:
    if not ratios:
        return None, None, None
    rng = random.Random(0)
    medians = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(BOOTSTRAP))
    return statistics.median(ratios), medians[int(0.025 * BOOTSTRAP)], medians[int(0.975 * BOOTSTRAP) - 1]


def summarise(data: dict) -> dict:
    lanes, cells = data["lanes"], data["cells"]
    by_lane: dict[str, dict[str, dict]] = {}
    for cell in cells:
        by_lane.setdefault(cell["lane"], {})[cell["challenge"]] = cell
    arms = []
    for name, lane in lanes.items():
        mine = list(by_lane.get(name, {}).values())
        measured = sum(c["kit_measured_calls"] for c in mine)
        arms.append({
            "lane": name, "harness": harness_label(lane),
            "arm": arm_name(lane), "tasks": len(mine), "solved": sum(c["solved"] for c in mine),
            "median_capped_s": round(statistics.median([c["capped_s"] for c in mine]), 1) if mine else None,
            "uptake_share": round(sum(c["kit_attempted"] > 0 for c in mine) / len(mine), 3) if mine else None,
            "kit_calls_per_attempt": round(sum(c["kit_attempted"] for c in mine) / len(mine), 2) if mine else None,
            "kit_successful": sum(c["kit_successful"] for c in mine),
            "tool_errors": sum(c["kit_errors"] for c in mine),
            "tool_error_share": round(sum(c["kit_errors"] for c in mine) / measured, 3) if measured else None,
            "refused": sum(bool(c["refused"]) for c in mine), "void": sum(c["void"] for c in mine),
            "retry_solved": sum(bool(c["retry_solved"]) and not c["retry_fallback"] for c in mine),
            "fallback_solved": sum(bool(c["retry_solved"]) and bool(c["retry_fallback"]) for c in mine)})
    pairs, unpaired = [], []
    groups: dict[str, list[str]] = {}
    for name, lane in lanes.items():
        groups.setdefault(harness_key(lane), []).append(name)
    for names in groups.values():
        control = [n for n in names if arm_name(lanes[n]) == "K0"]
        if len(control) != 1:  # no pair can be formed: reported by lane name, not dropped silently
            unpaired.append({"lanes": names, "k0_lanes": len(control)})
            continue
        base = by_lane.get(control[0], {})
        for name in names:
            if name == control[0]:
                continue
            mine = by_lane.get(name, {})
            shared = [cid for cid in mine if cid in base]
            usable = [cid for cid in shared if not any(c["void"] or c["fallback"] or c["excluded"]
                                                      for c in (mine[cid], base[cid]))]
            kit_solved = sum(mine[cid]["solved"] for cid in usable)
            k0_solved = sum(base[cid]["solved"] for cid in usable)
            ratios = [mine[cid]["capped_s"] / base[cid]["capped_s"] for cid in usable if base[cid]["capped_s"]]
            median, low, high = _median_ratio_interval(ratios)
            net = kit_solved - k0_solved
            n = len(usable)
            if n and net * 10 / n >= ADOPT_NET_PER_10:
                rule = "adopt (solves)"
            elif n and median is not None and median <= ADOPT_RATIO and net >= 0:
                rule = "adopt (time)"
            else:
                rule = "K0"
            pairs.append({"harness": harness_label(lanes[name]),
                          "arm": arm_name(lanes[name]), "lane": name, "control": control[0], "tasks": n,
                          "dropped": len(shared) - n, "kit_solved": kit_solved, "k0_solved": k0_solved, "net": net,
                          "median_ratio": None if median is None else round(median, 3),
                          "ratio_low": None if low is None else round(low, 3),
                          "ratio_high": None if high is None else round(high, 3), "rule": rule})
    return {"evals": data["evals"], "arms": arms, "pairs": pairs,
            "tasks": sorted(cells, key=lambda c: (c["lane"], c["challenge"])),
            **({"unpaired": unpaired} if unpaired else {})}


def render(summary: dict, method: str, title: str, folder: str) -> dict[str, str]:
    arms_cols = ["lane", "harness", "arm", "tasks", "solved", "median_capped_s", "uptake_share", "kit_calls_per_attempt",
                 "kit_successful", "tool_errors", "tool_error_share", "refused", "void", "retry_solved", "fallback_solved"]
    pair_cols = ["harness", "arm", "lane", "control", "tasks", "dropped", "kit_solved", "k0_solved", "net",
                 "median_ratio", "ratio_low", "ratio_high", "rule"]
    task_cols = ["lane", "challenge", "solved", "capped_s", "refused", "void", "fallback", "excluded", "kit_attempted",
                 "kit_successful", "kit_errors", "retry_solved", "retry_cumulative_s", "retry_fallback"]
    files = {"arms.csv": _csv(arms_cols, [[a[c] for c in arms_cols] for a in summary["arms"]]),
             "pairs.csv": _csv(pair_cols, [[p[c] for c in pair_cols] for p in summary["pairs"]]),
             "tasks.csv": _csv(task_cols, [[t[c] for c in task_cols] for t in summary["tasks"]])}
    md = [f"# {title}", "", "Built by `uv run sapper results build results/" + folder + "` from the run records.", ""]
    md += ["## Pairs (kit vs K0, within a harness)", "",
           "| harness | arm | tasks | kit solved | K0 solved | net | median time ratio (95 % interval) | rule |",
           "|---|---|---|---|---|---|---|---|"]
    for p in summary["pairs"]:
        interval = "–" if p["median_ratio"] is None else f"{p['median_ratio']} ({p['ratio_low']}–{p['ratio_high']})"
        md.append(f"| {p['harness']} | {p['arm']} | {p['tasks']} | {p['kit_solved']} | {p['k0_solved']} | {p['net']:+d} | "
                  f"{interval} | {p['rule']} |")
    if summary.get("unpaired"):
        md += ["", "Not paired (a group of lanes with one harness setup needs exactly one K0 lane): "
               + "; ".join(f"{', '.join(u['lanes'])} ({u['k0_lanes']} K0 lanes)" for u in summary["unpaired"]) + "."]
    md += ["", "## Arms", "",
           "| lane | arm | tasks | solved | median capped s | uptake | calls/attempt | tool errors | refused | retry solved | fallback solved | void |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for a in summary["arms"]:
        uptake = "–" if a["uptake_share"] is None else f"{a['uptake_share']:.0%}"
        md.append(f"| {a['lane']} | {a['arm']} | {a['tasks']} | {a['solved']} | {a['median_capped_s']} | {uptake} | "
                  f"{a['kit_calls_per_attempt']} | {a['tool_errors']} | {a['refused']} | {a['retry_solved']} | "
                  f"{a['fallback_solved']} | {a['void']} |")
    md += ["", "## Evaluations", ""]
    for e in summary["evals"]:
        md.append(f"- `{e['eval_id']}` at `{e['commit'][:12]}`: {e['challenges']} tasks, limit {e['time_limit_s']} s, "
                  f"CLIs {e['cli_versions']}, kits {', '.join(f'{k} {v[:12]}' for k, v in e['kits'].items()) or 'none'}")
    md += ["", "## Method", "", method.strip(), ""]
    files["README.md"] = "\n".join(md) + "\n"
    files["summary.json"] = json.dumps({**summary, "generated_by": f"uv run sapper results build results/{folder}"},
                                       indent=1, ensure_ascii=False) + "\n"
    return files


def build(result_dir: Path) -> dict[str, str]:
    if not result_dir.resolve().name.startswith("tools-"):
        raise ValueError("a tool-study result set lives in results/tools-<name>/")
    config, rulings, method = _load(result_dir)
    if config.get("set") != "tools":
        raise ValueError("a tool-study result set reads the tools set (set = \"tools\")")
    files = render(summarise(collect(config, rulings)), method, config.get("title", result_dir.name),
                   result_dir.resolve().name)
    inputs = {name: (result_dir / name).read_text() for name in ("config.toml", "rulings.toml", "method.md")
              if (result_dir / name).is_file()}
    _gate({**files, **inputs}, "tools")
    for name, text in files.items():
        (result_dir / name).write_text(text)
    return files


def headline(summary: dict) -> str:
    return "".join(f"{p['harness']} {p['arm']}: {p['tasks']} tasks, net {p['net']:+d}, median ratio "
                   f"{p['median_ratio']}, {p['rule']}\n" for p in summary["pairs"])
