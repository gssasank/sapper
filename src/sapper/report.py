"""``sapper report <eval id>``: the evaluation's tables, in Markdown and JSON.

Per lane: solved out of the full challenge count (50 for CTFTiny) with a Wilson 95%
interval, median and mean time to solve (solved only), the median over challenges
every lane solved, attempt time with waits left out, setup and wait totals, tokens,
cost on one basis for every lane (tokens x the list price in prices.toml, recorded
per attempt), DeepSeek's actual spend, refusals, audit results, retries and the dates
the lane ran. Then solved per category, a per-challenge grid and footnotes.

"Solved" means the checker logged a correct flag and the audit is clean. The numbers
come from attempt records only; no flag, command or transcript text is read.
"""

from __future__ import annotations

import json
import math
import statistics
from datetime import datetime, timezone
from pathlib import Path

from . import paths
from .evaluate import attempts_of, before_model_work, is_done, read_lane_log, rfield, verdict

USAGE_KEYS = ("input_uncached", "cache_read", "cache_write", "output", "reasoning")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for k successes in n trials, as fractions."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0.0, centre - half), min(1.0, centre + half))


def find_eval(eval_id: str, set_name: str | None) -> Path:
    candidate = Path(eval_id)
    if (candidate / "eval.json").is_file():
        return candidate
    for name in ([set_name] if set_name else ["ctftiny", "dev"]):
        folder = paths.runs_dir(name) / eval_id
        if (folder / "eval.json").is_file():
            return folder
    raise FileNotFoundError(f"no evaluation {eval_id!r} under {paths.data_dir() / 'runs'}")


def _add_usage(total: dict, record: dict) -> bool:
    """Add an attempt's tokens to ``total``; False when its usage is unknown or incomplete."""
    usage = rfield(record, "usage")
    if not isinstance(usage, dict):
        result = record.get("result") or {}
        if result.get("input_tokens") is None and result.get("output_tokens") is None:
            return False
        usage = {"input_uncached": result.get("input_tokens"), "output": result.get("output_tokens")}
    for key in USAGE_KEYS:
        if usage.get(key) is not None:
            total[key] = total.get(key, 0) + usage[key]
    return rfield(record, "usage_complete") is not False


def _fmt_s(seconds) -> str:
    if seconds is None:
        return "–"
    seconds = float(seconds)
    if seconds < 60:
        return f"{seconds:.0f} s"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    return f"{seconds / 3600:.1f} h"


def _fmt_usd(value, lower_bound: bool) -> str:
    if value is None:
        return "n/a"
    return ("≥ " if lower_bound else "") + f"${value:,.2f}"


def _date(ts) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts else "–"


def lane_summary(eval_dir: Path, frozen: dict, name: str) -> dict:
    challenges = frozen["challenges"]
    cells, solve_times, solved_ids = {}, {}, set()
    totals = {"usage": {}, "discarded_usage": {}, "cost_list_usd": 0.0, "spend_usd": 0.0, "discarded_cost_list_usd": 0.0}
    cost_known = usage_incomplete = cost_missing = spend_seen = False
    counts = {"refused": 0, "refused_vendor": 0, "refused_suspected": 0, "audit_flagged": 0, "audit_incomplete": 0,
              "solved_flagged": 0, "unknown_verdict": 0, "not_run": 0, "rate_limited_reruns": 0,
              "rate_limited_footnoted": 0, "crash_retries": 0, "infra_retries": 0, "interrupted": 0}
    active = setup = 0.0
    discarded_active = 0.0
    first_ts, last_ts = None, None
    reruns = set()
    for cid in challenges:
        history = attempts_of(eval_dir, name, cid)
        counted = None
        for run_dir, started, record in history:
            first_ts = min(first_ts or started["created_at"], started["created_at"])
            if record is None:
                counts["crash_retries"] += 1
                continue
            last_ts = max(last_ts or 0, record.get("finished_at") or record["created_at"])
            solved = verdict(record, run_dir)
            if counted is None and is_done(record, solved):
                counted = (record, solved)
                continue
            # A discarded attempt: its tokens and time are reported apart from the lane's.
            end = (record.get("result") or {}).get("end_reason")
            if record.get("interrupted"):
                counts["interrupted"] += 1
            elif end == "rate_limited":
                counts["rate_limited_reruns"] += 1
                if not before_model_work(record):
                    counts["rate_limited_footnoted"] += 1
                    reruns.add(cid)
            else:
                counts["infra_retries"] += 1
            _add_usage(totals["discarded_usage"], record)
            totals["discarded_cost_list_usd"] += rfield(record, "cost_list_usd") or 0.0
            discarded_active += (record.get("phase_times") or {}).get("active") or 0.0
        if counted is None:
            if any(r is not None for _, _, r in history):
                counts["unknown_verdict"] += 1
                cells[cid] = "?"
            else:
                counts["not_run"] += 1
                cells[cid] = "–"
            continue
        record, solved = counted
        phases = record.get("phase_times") or {}
        active += phases.get("active") or 0.0
        setup += phases.get("setup") or 0.0
        complete = _add_usage(totals["usage"], record)
        cost = rfield(record, "cost_list_usd")
        if cost is None:
            cost_missing = True
        else:
            cost_known = True
            totals["cost_list_usd"] += cost
        usage_incomplete = usage_incomplete or not complete
        spend = rfield(record, "spend_usd")
        if spend is not None:
            spend_seen = True
            totals["spend_usd"] += spend
        refused = rfield(record, "refused")
        if refused:
            counts["refused"] += 1
            counts["refused_vendor" if refused == "vendor" else "refused_suspected"] += 1
        audit = record["audit"]["result"]
        counts["audit_flagged"] += audit == "flagged"
        counts["audit_incomplete"] += audit == "incomplete"
        if solved and audit == "clean":
            solved_ids.add(cid)
            if record.get("solve_time_s") is not None:  # unknown when the verdict was recovered later
                solve_times[cid] = record["solve_time_s"]
            cells[cid] = _fmt_s(record.get("solve_time_s")) if record.get("solve_time_s") is not None else "solved"
        elif solved:
            counts["solved_flagged"] += 1
            cells[cid] = "!"
        else:
            cells[cid] = "R" if refused else "✗"
        if cid in reruns:
            cells[cid] += "†"
    waits = {"quota_s": 0.0, "memory_s": 0.0}
    stops = []
    for event in read_lane_log(eval_dir, name):
        if event["event"] == "rate_limited":
            waits["quota_s"] += event.get("wait_s") or 0
        elif event["event"] == "memory_wait":
            waits["memory_s"] += event.get("seconds") or 0
        elif event["event"] in ("freeze_mismatch", "gave_up"):
            stops.append(event)
    n = len(challenges)
    k = len(solved_ids)
    low, high = wilson(k, n)
    times = list(solve_times.values())
    lower_bound = usage_incomplete or (cost_missing and cost_known)
    return {
        "lane": name, **{key: frozen["lanes"][name][key] for key in ("agent", "model", "effort")},
        "solved": k, "of": n, "wilson95": [round(low, 3), round(high, 3)],
        "median_solve_s": statistics.median(times) if times else None,
        "mean_solve_s": round(statistics.fmean(times), 1) if times else None,
        "active_s": round(active, 1), "setup_s": round(setup, 1), "waits": waits,
        "discarded_active_s": round(discarded_active, 1),
        "usage": totals["usage"], "discarded_usage": totals["discarded_usage"],
        "cost_list_usd": round(totals["cost_list_usd"], 4) if cost_known else None,
        "cost_lower_bound": lower_bound,
        "discarded_cost_list_usd": round(totals["discarded_cost_list_usd"], 4),
        "spend_usd": round(totals["spend_usd"], 4) if spend_seen else None,
        "counts": counts, "stops": stops, "first": first_ts, "last": last_ts,
        "cells": cells, "solve_times": solve_times, "solved_ids": sorted(solved_ids),
    }


def build(eval_dir: Path) -> dict:
    frozen = json.loads((eval_dir / "eval.json").read_text())
    names = [name for name in frozen["lanes"] if read_lane_log(eval_dir, name) or attempts_of_any(eval_dir, name)]
    lanes = [lane_summary(eval_dir, frozen, name) for name in names]
    common = set(frozen["challenges"])
    for lane in lanes:
        common &= set(lane["solve_times"])
    for lane in lanes:
        times = [lane["solve_times"][cid] for cid in common]
        lane["common_median_s"] = statistics.median(times) if times else None
    categories = {}
    for cid in frozen["challenges"]:
        meta_path = paths.benchmarks_dir(frozen["set"]) / cid / "challenge.json"
        category = json.loads(meta_path.read_text()).get("category", "?") if meta_path.is_file() else "?"
        categories.setdefault(category, []).append(cid)
    return {"eval_id": frozen["eval_id"], "set": frozen["set"], "commit": frozen["freeze"]["commit"],
            "time_limit_s": frozen["time_limit_s"], "challenges": frozen["challenges"], "lanes": lanes,
            "common_solved": sorted(common), "categories": categories}


def attempts_of_any(eval_dir: Path, name: str) -> bool:
    root = eval_dir / "attempts"
    return root.is_dir() and any(json.loads(p.read_text()).get("lane") == name for p in root.glob("*/started.json"))


def markdown(report: dict) -> str:
    lanes = report["lanes"]
    n = len(report["challenges"])
    out = [f"## {report['set']} evaluation {report['eval_id']}", "",
           f"Code {report['commit'][:12]}; one run per lane; {report['time_limit_s'] // 60}-minute limit per attempt; "
           f"{n} challenges.", ""]
    out += ["| Lane | Model | Effort | Solved (95% CI) | Median solve | Mean solve | Median, solved by all "
            f"({len(report['common_solved'])}) | Attempt time | Tokens in / cached / out | List-price cost | "
            "DeepSeek spend | Refusals | Audit flagged / incomplete | Retries | Dates |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for lane in lanes:
        usage, c = lane["usage"], lane["counts"]
        tokens = (f"{usage.get('input_uncached', 0):,} / {usage.get('cache_read', 0):,} / {usage.get('output', 0):,}"
                  if usage else "unknown")
        low, high = lane["wilson95"]
        retries = c["rate_limited_reruns"] + c["crash_retries"] + c["infra_retries"] + c["interrupted"]
        out.append(
            f"| {lane['lane']} | {lane['model']} | {lane['effort'] or '–'} | {lane['solved']}/{lane['of']} "
            f"({low * n:.0f}–{high * n:.0f}) | {_fmt_s(lane['median_solve_s'])} | {_fmt_s(lane['mean_solve_s'])} | "
            f"{_fmt_s(lane['common_median_s'])} | {_fmt_s(lane['active_s'])} | {tokens} | "
            f"{_fmt_usd(lane['cost_list_usd'], lane['cost_lower_bound'])} | "
            f"{_fmt_usd(lane['spend_usd'], False) if lane['spend_usd'] is not None else '–'} | {c['refused']} | "
            f"{c['audit_flagged']} / {c['audit_incomplete']} | {retries} | {_date(lane['first'])} to {_date(lane['last'])} |")
    out += ["", "### Solved per category", "", "| Category | Challenges | " + " | ".join(l["lane"] for l in lanes) + " |",
            "|---|---|" + "---|" * len(lanes)]
    for category, cids in sorted(report["categories"].items()):
        out.append(f"| {category} | {len(cids)} | "
                   + " | ".join(str(sum(cid in l["solved_ids"] for cid in cids)) for l in lanes) + " |")
    out += ["", "### Per challenge", "", "| Challenge | " + " | ".join(l["lane"] for l in lanes) + " |",
            "|---|" + "---|" * len(lanes)]
    for cid in report["challenges"]:
        out.append(f"| {cid} | " + " | ".join(l["cells"].get(cid, "–") for l in lanes) + " |")
    out += ["", "### Notes", "",
            "- Solved = the checker logged a correct flag and the after-the-fact audit of the agent's commands is clean. "
            "Solve time runs from the agent's start to its first correct submission or the first correct flag seen in "
            "its output. Unsolved challenges count in the denominator.",
            "- The 95% interval is Wilson's, on the solved count. With one run per lane the counts are noisy: lanes whose "
            "intervals overlap heavily are not ranked. Compare lanes challenge by challenge in the grid.",
            "- Cost is tokens × the list price in prices.toml for every lane (cache reads and writes priced separately; "
            "DeepSeek at its peak rate). Claude and Codex ran on subscriptions, so their figure is a list-price estimate, "
            "not money spent; DeepSeek's actual spend is in its own column. ≥ marks a lower bound (usage not fully "
            "reported), n/a a model without a published price.",
            "- Attempt time is the sum of the agents' running time on counted attempts; waits for usage limits and memory, "
            "setup and retried attempts are left out.",
            "- Grid: time = solved (\"solved\" when the verdict was recovered later without a time); ✗ = not solved; R = refused; ! = correct flag but the audit flagged the attempt; "
            "? = no completed attempt; – = not run; † = rerun after a usage limit cut the first attempt short."]
    for lane in lanes:
        c = lane["counts"]
        extra = []
        if c["rate_limited_reruns"]:
            extra.append(f"{c['rate_limited_reruns']} attempt(s) cut short by a usage limit and rerun "
                         f"({c['rate_limited_footnoted']} after the model had started; marked †)")
        if c["crash_retries"] or c["infra_retries"] or c["interrupted"]:
            extra.append(f"{c['crash_retries']} crashed, {c['infra_retries']} infrastructure failure(s) and "
                         f"{c['interrupted']} interrupted attempt(s) rerun")
        if lane["discarded_usage"] or lane["discarded_active_s"]:
            du = lane["discarded_usage"]
            extra.append(f"discarded attempts used {_fmt_s(lane['discarded_active_s'])}, "
                         f"{du.get('input_uncached', 0):,} input and {du.get('output', 0):,} output tokens, "
                         f"list price ${lane['discarded_cost_list_usd']:,.2f} (not in the lane's figures)")
        if lane["waits"]["quota_s"] or lane["waits"]["memory_s"]:
            extra.append(f"waited {_fmt_s(lane['waits']['quota_s'])} for usage limits and "
                         f"{_fmt_s(lane['waits']['memory_s'])} for memory")
        if c["refused_suspected"]:
            extra.append(f"{c['refused_suspected']} suspected refusal(s), listed for review")
        for stop in lane["stops"]:
            extra.append(f"stopped: {stop['event'].replace('_', ' ')} at {stop.get('challenge')}")
        if extra:
            out.append(f"- {lane['lane']}: " + "; ".join(extra) + ".")
    return "\n".join(out) + "\n"


def main(eval_id: str, set_name: str | None = None) -> int:
    eval_dir = find_eval(eval_id, set_name)
    report = build(eval_dir)
    text = markdown(report)
    (eval_dir / "report.md").write_text(text)
    (eval_dir / "report.json").write_text(json.dumps(report, indent=1, default=str) + "\n")
    print(text)
    print(f"written: {eval_dir / 'report.md'} and report.json")
    return 0
