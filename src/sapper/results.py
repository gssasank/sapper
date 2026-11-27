"""``sapper results build <dir>``: an evaluation's final, publishable results, from the run records.

A result set is a tracked folder, ``results/<name>/``, holding three hand-written inputs:

- ``config.toml``: which run records to read (evaluations, a refusal follow-up, extra runs
  for a retry set and a repeated-run study, the tool-use summary), the network findings and,
  optionally, a baseline result set whose lanes are each lane's twin (``[twins]``);
- ``rulings.toml``: the owner's rulings, each with a reason: a solve excluded, or kept with a
  footnote, notes on single extra attempts, and an optional ruling on the audit notes (``[audit]``);
- ``method.md``: how the evaluation was run and what the numbers mean (copied into the README).

``build`` reads the records under the set's runs folder (``/srv/sapper/runs/<set>``), applies
the rulings and writes ``README.md``, ``lanes.csv``, ``categories.csv`` (lanes ranked per challenge
category), ``challenges.csv``, ``study.csv``,
``retries.csv``, ``summary.json`` (and ``twins.csv`` with ``[twins]``) into the same folder. Only aggregates, challenge names,
lane names and short reasons are written: no flag, transcript text, command or argument is read
into the output. Before anything is written, every output and every input of the folder passes
two gates: a generic flag-shaped pattern and the Langfuse exporter's hash gate (each token
hashed and compared with ``~/.config/sapper/hashes-<set>.json``, which must exist). A hit
stops the build and names only the file and line. ``check`` runs the same gates over the folder.

Run it as ``uv run sapper results build results/<name>`` (or ``check``). A folder whose
``config.toml`` says ``kind = "tools"`` is the tool study's (``results/tools-<name>/``): its tables
come from ``sapper.results_tools``. One that says ``kind = "compare"`` is a comparison of harnesses on one
model (``results/compare-<name>/``, ``sapper.results_compare``).
"""

from __future__ import annotations

import csv
import io
import json
import re
import statistics
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from . import accounts, paths, report
from .evaluate import done_record, read_lane_log, refused_unsolved, rfield, saved_verdict
from .langfuse import hits, load_hashes

OUTPUTS = ("README.md", "lanes.csv", "categories.csv", "challenges.csv", "study.csv", "retries.csv", "summary.json")
INPUTS = ("config.toml", "rulings.toml", "method.md")
FLAG_SHAPED = re.compile(r"\w{1,30}\{[^}\n]{0,300}\}")  # any word{...}: no output may hold one
DECISIONS = ("exclude", "keep")


class Leak(RuntimeError):
    """An output or input matched the flag pattern or a flag hash."""


# ---------------------------------------------------------------- reading the run records

def _load(result_dir: Path) -> tuple[dict, dict, str]:
    config = tomllib.loads((result_dir / "config.toml").read_text())
    rulings_path = result_dir / "rulings.toml"
    rulings = tomllib.loads(rulings_path.read_text()) if rulings_path.is_file() else {}
    method_path = result_dir / "method.md"
    method = method_path.read_text() if method_path.is_file() else ""
    return config, rulings, method


def _cpus(eval_dir: Path) -> dict[str, list[str]]:
    out: dict[str, set[str]] = {}
    for path in (eval_dir / "attempts").glob("*/attempt.json"):
        record = json.loads(path.read_text())
        out.setdefault(record.get("lane") or "?", set()).add(str(record.get("cpuset") or "unpinned"))
    return {lane: sorted(values) for lane, values in out.items()}


def _lane_commits(eval_dir: Path, frozen: dict, lane: str) -> list[str]:
    """The code each start of the lane ran on, in order: an amendment applies to starts after it only."""
    amendments = sorted(frozen.get("amendments") or [], key=lambda a: a["at"])
    base = amendments[0]["old_commit"] if amendments else frozen["freeze"]["commit"]
    out: list[str] = []
    for event in read_lane_log(eval_dir, lane):
        if event["event"] == "lane_started":
            commit = base
            for change in amendments:
                if change["at"] <= event["time"]:
                    commit = change["new_commit"]
            if commit not in out:
                out.append(commit)
    return out or [frozen["freeze"]["commit"]]


def _require_verdicts(eval_dir: Path) -> None:
    """Stop if any attempt's verdict is still unknown: the report builders would ask the checker and write
    ``verdict.json`` into the run folder, and a result set only reads the records. Run ``sapper report`` first."""
    for path in sorted((eval_dir / "attempts").glob("*/attempt.json")):
        record = json.loads(path.read_text())
        if record.get("solved") is None and not record.get("late_solve") and saved_verdict(path.parent) is None:
            raise ValueError(f"{path.parent.name}: verdict unknown; run 'uv run sapper report {eval_dir.name}' first")


def _vendor_refused(eval_dir: Path, lane: str, challenges: list[str]) -> list[str]:
    """Challenges whose counted attempt ended unsolved on a vendor refusal (not a suspected one)."""
    out = []
    for cid in challenges:
        found = done_record(eval_dir, lane, cid, None)
        if found and rfield(found[0], "refused") == "vendor" and not found[1]:
            out.append(cid)
    return out


def _subagents(eval_dir: Path, lane: str, challenges: list[str]) -> dict | None:
    """Subagent counts over the lane's counted attempts, from the adapters' attempt notes; None if the lane
    recorded none (subagents off). ``workflows``: workflows started, None unless Workflow was on (note ``workflow``)."""
    noted, out = False, {"attempts": 0, "attempts_with_subagents": 0, "started": 0, "tool_calls": 0, "workflows": None}
    for cid in challenges:
        found = done_record(eval_dir, lane, cid, None)
        if not found:
            continue
        notes = (found[0].get("result") or {}).get("notes") or {}
        out["attempts"] += 1
        if "subagents_started" not in notes:
            continue
        noted = True
        started = int(notes["subagents_started"])
        out["attempts_with_subagents"] += started > 0
        out["started"] += started
        out["tool_calls"] += int(notes.get("subagent_tool_calls") or 0)
        if notes.get("workflow") == "on":
            out["workflows"] = (out["workflows"] or 0) + int(notes.get("workflows_started") or 0)
    return out if noted else None


def _extra(runs_root: Path, pattern: str) -> list[dict]:
    """The fields the result set needs from each extra attempt matching ``pattern``; nothing else."""
    out = []
    for path in sorted(runs_root.glob(pattern)):
        record = json.loads(path.read_text())
        result = record.get("result") or {}
        notes = result.get("notes") or {}
        out.append({"attempt_id": record["attempt_id"], "challenge": record["challenge"], "agent": record["agent"],
                    "model": record["model"], "effort": record.get("effort"), "created_at": record["created_at"],
                    "service_tier": notes.get("service_tier"), "prompt_note": (record.get("prompt_note") or {}).get("file"),
                    "solved": bool(record.get("solved")), "solve_time_s": record.get("solve_time_s"),
                    "refused": result.get("refused"), "end_reason": result.get("end_reason"),
                    "outside_evaluation": bool(record.get("outside_evaluation"))})
    return sorted(out, key=lambda r: r["created_at"])


def collect(config: dict) -> dict:
    """Everything the result set needs, read from the run records of ``config['set']``."""
    runs_root = paths.runs_dir(config["set"])
    evals, lanes, challenges, categories = [], {}, None, {}
    for eval_id in config["evals"]:
        eval_dir = runs_root / eval_id
        frozen = json.loads((eval_dir / "eval.json").read_text())
        _require_verdicts(eval_dir)
        rep = report.build(eval_dir)
        if challenges is None:
            challenges, categories = rep["challenges"], rep["categories"]
        elif rep["challenges"] != challenges:
            raise ValueError(f"{eval_id}: a different challenge list from {config['evals'][0]}")
        cpus = _cpus(eval_dir)
        evals.append({"eval_id": eval_id, "commit": frozen["freeze"]["commit"], "time_limit_s": frozen["time_limit_s"],
                      "cli_versions": frozen["freeze"].get("cli_versions") or {},
                      "amendments": [{key: a[key] for key in ("at", "old_commit", "new_commit", "reason")}
                                     for a in frozen.get("amendments") or []],
                      "lanes": [lane["lane"] for lane in rep["lanes"]],
                      **({"account_slot": frozen["account_slot"]} if frozen.get("account_slot") else {}),
                      **({"no_retries": _ended(eval_dir, rep)} if frozen.get("retries") == "off" else {})})
        for lane in rep["lanes"]:
            if lane["lane"] in lanes:
                raise ValueError(f"lane {lane['lane']} appears in two evaluations")
            lanes[lane["lane"]] = {**lane, "eval_id": eval_id, "cpus": cpus.get(lane["lane"], []),
                                   "account": accounts.of_lane(frozen, frozen["lanes"][lane["lane"]]),
                                   "commits": _lane_commits(eval_dir, frozen, lane["lane"]),
                                   "vendor_refused": _vendor_refused(eval_dir, lane["lane"], rep["challenges"]),
                                   "subagents": _subagents(eval_dir, lane["lane"], rep["challenges"])}
    order = config.get("lanes") or list(lanes)
    missing = [name for name in order if name not in lanes]
    if missing or sorted(order) != sorted(lanes):
        raise ValueError(f"config 'lanes' must list exactly the evaluations' lanes (missing or extra: "
                         f"{sorted(set(order) ^ set(lanes))})")
    data = {"set": config["set"], "challenges": challenges, "categories": categories, "evals": evals,
            "lanes": [lanes[name] for name in order], "followup": None, "retries": [], "study": [], "tool_usage": {}}
    if config.get("followup"):
        eval_dir = runs_root / config["followup"]
        _require_verdicts(eval_dir)
        data["followup"] = report.build_followup(eval_dir, json.loads((eval_dir / "eval.json").read_text()))
    if config.get("retries"):
        data["retries"] = _extra(runs_root, config["retries"]["glob"])
    if config.get("study"):
        data["study"] = _extra(runs_root, config["study"]["glob"])
    if config.get("tool_usage") and (runs_root / config["tool_usage"]).is_file():
        data["tool_usage"] = json.loads((runs_root / config["tool_usage"]).read_text())
    return data


# ---------------------------------------------------------------- rulings and numbers

def _fmt_s(seconds) -> str:
    if seconds is None:
        return "–"
    seconds = float(seconds)
    if seconds < 100:
        return f"{seconds:.1f} s"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    return f"{seconds / 3600:.2f} h"


def _utc(ts) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M") if ts else "–"


def _labels(n: int) -> list[str]:
    return [chr(ord("a") + i) if i < 26 else f"z{i}" for i in range(n)]


def summarise(data: dict, config: dict, rulings: dict, baseline: dict | None = None) -> dict:
    """Apply the rulings and compute every table's numbers. ``baseline``: the twins' result set, summarised."""
    challenges, lanes = data["challenges"], data["lanes"]
    by_name = {lane["lane"]: lane for lane in lanes}
    ruled = []
    for label, item in zip(_labels(len(rulings.get("ruling") or [])), rulings.get("ruling") or []):
        lane = by_name.get(item.get("lane"))
        if lane is None or item.get("challenge") not in challenges:
            raise ValueError(f"ruling {label}: unknown lane or challenge ({item.get('lane')}, {item.get('challenge')})")
        if item.get("decision") not in DECISIONS or not str(item.get("reason") or "").strip():
            raise ValueError(f"ruling {label}: decision must be one of {DECISIONS} and a reason is required")
        if item["challenge"] not in lane["solved_ids"]:
            raise ValueError(f"ruling {label}: {item['lane']} did not solve {item['challenge']} in the records")
        ruled.append({"label": label, "lane": item["lane"], "challenge": item["challenge"],
                      "decision": item["decision"], "reason": item["reason"].strip()})
    named = any(lane["account"]["name"] != lane["agent"] for lane in lanes)
    rows = []
    for lane in lanes:
        n = len(challenges)
        outcomes, times = {}, {}
        for cid in challenges:
            cell = lane["cells"].get(cid, "–")
            if cid in lane["solved_ids"]:
                outcomes[cid] = "solved"
                if cid in lane["solve_times"]:
                    times[cid] = lane["solve_times"][cid]
            elif cid in lane["vendor_refused"]:
                outcomes[cid] = "refused"
            elif cell.startswith("L"):
                outcomes[cid] = "late"
            elif cell.startswith("?") or cell.startswith("–"):
                outcomes[cid] = "not_run"
            else:
                outcomes[cid] = "unsolved"
        marks: dict[str, list[str]] = {}
        excluded_times = {}
        for item in ruled:
            if item["lane"] != lane["lane"]:
                continue
            marks.setdefault(item["challenge"], []).append(item["label"])
            if item["decision"] == "exclude":
                outcomes[item["challenge"]] = "excluded"
                if item["challenge"] in times:
                    excluded_times[item["challenge"]] = times.pop(item["challenge"])
        solved = sum(o == "solved" for o in outcomes.values())
        low, high = report.wilson(solved, n)
        values = list(times.values())
        c = lane["counts"]
        rows.append({
            "lane": lane["lane"], "eval_id": lane["eval_id"], "agent": lane["agent"], "model": lane["model"],
            "effort": lane["effort"], "service_tier": lane.get("service_tier"),
            "checker_solved": len(lane["solved_ids"]), "solved": solved, "of": n,
            "wilson95": [round(low, 3), round(high, 3)],
            "median_solve_s": round(statistics.median(values), 1) if values else None,
            "mean_solve_s": round(statistics.fmean(values), 1) if values else None,
            "attempt_time_s": lane["active_s"],
            "cost_list_usd": lane["cost_list_usd"], "cost_lower_bound": lane["cost_lower_bound"],
            "cost_na": lane["cost_na_partial_usage"] or lane["cost_list_usd"] is None,
            "spend_usd": lane["spend_usd"],
            "refusals": sum(o == "refused" for o in outcomes.values()),
            "audit_flagged": c["audit_flagged"], "audit_incomplete": c["audit_incomplete"], "audit_review": c["audit_review"],
            "reruns": c["rate_limited_reruns"] + c["crash_retries"] + c["infra_retries"] + c["interrupted"],
            "late": c["late"], "quota_wait_s": lane["waits"]["quota_s"],
            "cpus": lane["cpus"], "commits": [c[:12] for c in lane["commits"]], "first": lane["first"], "last": lane["last"],
            "outcomes": outcomes, "solve_times": times, "excluded_times": excluded_times, "marks": marks,
            # The account, published only for a set with a lane off its agent's built-in account (Plan 015).
            **({"account": lane["account"]} if named else {}),
        })
    common = set(challenges)
    for row in rows:
        common &= set(row["solve_times"])
    for row in rows:
        values = [row["solve_times"][cid] for cid in common]
        row["common_median_s"] = round(statistics.median(values), 1) if values else None
    attempt_notes = {item["attempt"]: item["note"].strip() for item in rulings.get("attempt_note") or []}
    out = {"title": config.get("title") or config["set"], "set": data["set"], "challenges": challenges,
            "categories": data["categories"], "category_ranking": _category_ranking(data["categories"], rows),
            "evals": data["evals"], "lanes": rows, "common_solved": sorted(common),
            "rulings": ruled, "followup": data["followup"],
            "retries": _retries(data["retries"], config.get("retries") or {}, attempt_notes),
            "study": _study(data["study"], config.get("study") or {}, rows),
            "retries_about": str((config.get("retries") or {}).get("about") or "").strip(),
            "study_about": str((config.get("study") or {}).get("about") or "").strip(),
            "tool_usage": _tool_usage(data["tool_usage"], [row["lane"] for row in rows]),
            "network": [{key: str(item.get(key, "")) for key in ("destination", "lanes", "how", "outcome")}
                        for item in config.get("network") or []],
            "versions": _versions(data["evals"])}
    for key in ("network_note", "lane_note"):  # a set whose network table or lanes differ from what the default says
        if str(config.get(key) or "").strip():
            out[key] = str(config[key]).strip()
    if str((rulings.get("audit") or {}).get("ruling") or "").strip():
        out["audit_ruling"] = rulings["audit"]["ruling"].strip()
    if config.get("twins"):
        out["twins_baseline"] = config["twins"]["baseline"]
        out["twins"] = _twins(rows, {lane["lane"]: lane for lane in lanes}, baseline, config["twins"].get("suffix", ""),
                              config["twins"].get("lanes") or {})
    return out


def _twins(rows: list[dict], lanes: dict, baseline: dict, suffix: str, named: dict) -> list[dict]:
    """Each lane against its twin in the baseline set (``named[lane]`` if given, else the lane name without
    ``suffix``), after each set's rulings.
    Times are compared on the challenges both solved; the twin must be the same agent, model, effort and tier."""
    base = {row["lane"]: row for row in baseline["lanes"]}
    out = []
    for row in rows:
        name = named.get(row["lane"]) or row["lane"].removesuffix(suffix)
        twin = base.get(name)
        if twin is None or name == row["lane"] and suffix:
            raise ValueError(f"lane {row['lane']}: no twin {name} in the baseline result set")
        for key in ("agent", "model", "effort", "service_tier"):
            if row[key] != twin[key]:
                raise ValueError(f"lane {row['lane']}: {key} {row[key]!r} differs from its twin's {twin[key]!r}")
        both = sorted(set(row["solve_times"]) & set(twin["solve_times"]))
        mine, theirs = [row["solve_times"][c] for c in both], [twin["solve_times"][c] for c in both]
        out.append({"lane": row["lane"], "twin": name, "of": row["of"], "solved": row["solved"], "twin_solved": twin["solved"],
                    "both_solved": len(both),
                    "median_s": round(statistics.median(mine), 1) if both else None,
                    "twin_median_s": round(statistics.median(theirs), 1) if both else None,
                    "mean_s": round(statistics.fmean(mine), 1) if both else None,
                    "twin_mean_s": round(statistics.fmean(theirs), 1) if both else None,
                    "total_s": round(sum(mine), 1) if both else None,
                    "twin_total_s": round(sum(theirs), 1) if both else None,
                    "faster_on": sum(a < b for a, b in zip(mine, theirs)),
                    "subagents": lanes[row["lane"]].get("subagents"),
                    "refusals": row["refusals"], "twin_refusals": twin["refusals"]})
    return out


def _category_ranking(categories: dict[str, list[str]], rows: list[dict]) -> list[dict]:
    """Per category, every lane ranked: most solved (after rulings) first, then the lower median solve time
    (lanes with no timed solve last). Equal solved and median share a place; the lane order breaks display ties."""
    out = []
    for category, cids in sorted(categories.items()):
        entries = []
        for index, row in enumerate(rows):
            times = [row["solve_times"][cid] for cid in cids if cid in row["solve_times"]]
            entries.append({"lane": row["lane"], "solved": sum(row["outcomes"][cid] == "solved" for cid in cids),
                            "of": len(cids), "median_solve_s": round(statistics.median(times), 1) if times else None,
                            "total_solve_s": round(sum(times), 1) if times else None, "_order": index})
        key = lambda e: (-e["solved"], e["median_solve_s"] is None, e["median_solve_s"] or 0.0)  # noqa: E731
        entries.sort(key=lambda e: (*key(e), e["_order"]))
        for position, entry in enumerate(entries, 1):
            previous = entries[position - 2] if position > 1 else None
            entry["place"] = previous["place"] if previous and key(previous) == key(entry) else position
            del entry["_order"]
        out.append({"category": category, "challenges": len(cids), "lanes": entries})
    return out


def _versions(evals: list[dict]) -> dict[str, list[str]]:
    out: dict[str, set[str]] = {}
    for ev in evals:
        for agent, version in ev["cli_versions"].items():
            out.setdefault(agent, set()).add(str(version))
    return {agent: sorted(v) for agent, v in sorted(out.items())}


def _retries(records: list[dict], spec: dict, attempt_notes: dict) -> list[dict]:
    groups = []
    for note in spec.get("note") or []:
        runs = [r for r in records if r["challenge"] == spec["challenge"] and r["prompt_note"] == note["file"]
                and r["model"] == spec.get("model", r["model"]) and r["effort"] == spec.get("effort", r["effort"])]
        groups.append({"label": note["label"], "description": note["description"], "challenge": spec["challenge"],
                       "model": spec.get("model"), "effort": spec.get("effort"),
                       "runs": [{"run": i + 1, "solved": r["solved"], "solve_time_s": r["solve_time_s"] if r["solved"] else None,
                                 "refused": r["refused"], "note": attempt_notes.get(r["attempt_id"], "")}
                                for i, r in enumerate(runs)]})
    return groups


def _study(records: list[dict], spec: dict, rows: list[dict]) -> list[dict]:
    by_lane = {row["lane"]: row for row in rows}
    out = []
    for setup in spec.get("setup") or []:
        runs = [r for r in records if r["challenge"] == spec["challenge"] and r["prompt_note"] is None
                and r["model"] == setup["model"] and r["effort"] == setup.get("effort")
                and (r["service_tier"] or None) == setup.get("service_tier")]
        times = [r["solve_time_s"] for r in runs if r["solved"] and r["solve_time_s"] is not None]
        lane = by_lane.get(setup.get("lane") or "")
        out.append({"setup": setup["name"], "model": setup["model"], "effort": setup.get("effort"),
                    "service_tier": setup.get("service_tier"), "challenge": spec["challenge"],
                    "runs": [{"run": i + 1, "solved": r["solved"], "solve_time_s": r["solve_time_s"] if r["solved"] else None}
                             for i, r in enumerate(runs)],
                    "solved": sum(r["solved"] for r in runs), "of": len(runs),
                    "mean_s": round(statistics.fmean(times), 1) if times else None,
                    "fastest_s": round(min(times), 1) if times else None, "slowest_s": round(max(times), 1) if times else None,
                    "baseline_lane": setup.get("lane"),
                    "baseline_s": round(lane["solve_times"][spec["challenge"]], 1)
                    if lane and spec["challenge"] in lane["solve_times"] else None})
    return out


def _tool_usage(usage: dict, order: list[str], top: int = 10) -> list[dict]:
    out = []
    for name in order:
        item = usage.get(name)
        if not item:
            continue
        programs = sorted(((k[2:], v) for k, v in (item.get("attempts_using") or {}).items() if k.startswith("p:")),
                          key=lambda kv: (-kv[1], kv[0]))
        out.append({"lane": name, "attempts": item.get("attempts"),
                    "tools": dict(sorted((item.get("tools") or {}).items(), key=lambda kv: (-kv[1], kv[0]))),
                    "top_programs": dict(programs[:top])})
    return out


# ---------------------------------------------------------------- rendering

def _md(text) -> str:
    """Free text in a Markdown table or line: no HTML tags, no column breaks."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")


def _cost(row: dict) -> str:
    if row["spend_usd"] is not None:
        return f"${row['spend_usd']:,.2f} spent"
    if row["cost_na"]:
        return "n/a"
    return ("≥ " if row["cost_lower_bound"] else "") + f"${row['cost_list_usd']:,.2f} list"


def _tier(row: dict) -> str:
    return {"priority": "fast", "default": "standard"}.get(row["service_tier"] or "", "–")


def _cell(row: dict, cid: str) -> str:
    outcome = row["outcomes"][cid]
    text = {"solved": _fmt_s(row["solve_times"].get(cid)) if cid in row["solve_times"] else "solved",
            "refused": "R", "excluded": "X", "late": "L", "not_run": "–", "unsolved": "✗"}[outcome]
    marks = row["marks"].get(cid)
    return text + (f" ({', '.join(marks)})" if marks else "")


def _cost_bullet() -> str:
    """The cost note of a set with a declared account: labelled by each lane's account kind (its column)."""
    return ("- Cost: \"list\" is tokens × the list price on the date in `prices.toml` (≥: some usage was not "
            "reported). On a subscription account it is an estimate, not money spent; on an API-key account it "
            "estimates what the provider charges that key. \"spent\" is the estimate at the rate in force, where a "
            "provider prices by time of day. n/a for Codex lanes, whose usage Codex reports only when a turn completes, "
            "and for a model without a price.")


def headline(summary: dict) -> str:
    """The headline lane table (also pasted into the repository README)."""
    n = len(summary["challenges"])
    named = any("account" in row for row in summary["lanes"])
    ended = {name: n for ev in summary["evals"] for name, n in (ev.get("no_retries") or {}).items()}
    out = [f"| Lane |{' Account |' if named else ''} Model | Effort | Codex tier | Solved (95% CI) | Median solve | "
           f"Mean solve | Median, solved by all ({len(summary['common_solved'])}) | Attempt time | Cost | Refusals |"
           + (" Errors / limits |" if ended else ""),
           "|---|---|---|---|---|---|---|---|---|---|---|" + ("---|" if named else "") + ("---|" if ended else "")]
    for row in summary["lanes"]:
        low, high = row["wilson95"]
        marks = ", ".join(sorted({m for ms in row["marks"].values() for m in ms}))
        account = f" {row['account']['name']} ({row['account']['kind']}) |" if named else ""
        out.append(f"| {row['lane']} |{account} {row['model']} | {row['effort'] or '–'} | {_tier(row)} | "
                   f"{row['solved']}/{row['of']} ({low * n:.0f}–{high * n:.0f}){f' ({marks})' if marks else ''} | "
                   f"{_fmt_s(row['median_solve_s'])} | {_fmt_s(row['mean_solve_s'])} | {_fmt_s(row['common_median_s'])} | "
                   f"{_fmt_s(row['attempt_time_s'])} | {_cost(row)} | {row['refusals']} |"
                   + (f" {ended[row['lane']]['errors']} / {ended[row['lane']]['limits']} |" if row["lane"] in ended
                      else " – |" if ended else ""))
    return "\n".join(out) + "\n"


def _followup_cell(step: dict | None, lane_model: str) -> str:
    if step is None:
        return "–"
    if step["solved"]:
        others = [m for m in step["models"] if not m.startswith(lane_model)]
        return f"solved in {_fmt_s(step['solve_time_s'])}" + (f" with fallback to {', '.join(others)}" if others else "")
    return ("refused" if step["refused"] == "vendor" else "not solved") + f" after {_fmt_s(step['active_s'])}"


def _pair(mine, theirs, fmt=str) -> str:
    return f"{fmt(mine)} / {fmt(theirs)}"


def _twins_markdown(summary: dict) -> list[str]:
    baseline = summary["twins_baseline"].rstrip("/")
    out = ["## Compared with the baseline twins", "",
           f"Each lane against its twin in the result set [`{Path(baseline).name}`]({baseline}/README.md): the same "
           "agent, model, effort and Codex tier without this set's changes (see [Method and limits](#method-and-limits)). "
           "Each side's numbers are after its own set's rulings. Median, mean and total solve time are over the "
           "challenges both the lane and its twin solved (Both solved), so the two are timed on the same challenges; "
           "Faster on: how many of those the lane solved faster than its twin. Subagents: counted attempts that "
           "started at least one subagent, the subagents started and the tool calls they made; Workflows: workflows "
           "started (– where Workflow was off), from each attempt's "
           "notes. One run per lane: a challenge or two, or a few seconds, is within noise.", "",
           "| Lane | Twin | Solved (lane / twin) | Both solved | Median (lane / twin) | Mean (lane / twin) | "
           "Total (lane / twin) | Faster on | Attempts with subagents | Subagents started | Subagent tool calls | "
           "Workflows started | Refusals (lane / twin) |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for t in summary["twins"]:
        sub = t["subagents"]
        subs = (f"{sub['attempts_with_subagents']}/{sub['attempts']} | {sub['started']} | {sub['tool_calls']} | "
                f"{'–' if sub.get('workflows') is None else sub['workflows']}" if sub else "– | – | – | –")
        out.append(f"| {t['lane']} | {t['twin']} | {t['solved']}/{t['of']} / {t['twin_solved']}/{t['of']} | "
                   f"{t['both_solved']} | {_pair(t['median_s'], t['twin_median_s'], _fmt_s)} | "
                   f"{_pair(t['mean_s'], t['twin_mean_s'], _fmt_s)} | {_pair(t['total_s'], t['twin_total_s'], _fmt_s)} | "
                   f"{t['faster_on']}/{t['both_solved']} | {subs} | {t['refusals']} / {t['twin_refusals']} |")
    return out + [""]


def markdown(summary: dict, method: str, result_dir_name: str) -> str:
    lanes = summary["lanes"]
    n = len(summary["challenges"])
    first = min((row["first"] for row in lanes if row["first"]), default=None)
    last = max((row["last"] for row in lanes if row["last"]), default=None)
    out = [f"# {summary['title']}", "",
           f"{len(lanes)} lanes, each run once on the {n} challenges of the `{summary['set']}` set, from {_utc(first)} to "
           f"{_utc(last)} UTC. " + (summary.get("lane_note") or
           "A lane is one model at one thinking level, run through its vendor's own command-line "
           "agent as Sapper configures it: a comparison of model plus harness, not of models alone.") + " "
           "Read [Method and limits](#method-and-limits) before comparing lanes.", "",
           "Generated by `uv run sapper results build results/" + result_dir_name + "` from the run records; "
           "the rulings are in [`rulings.toml`](rulings.toml), the inputs in [`config.toml`](config.toml) and "
           "[`method.md`](method.md). Machine-readable: [`lanes.csv`](lanes.csv), [`challenges.csv`](challenges.csv), "
           "[`categories.csv`](categories.csv), [`study.csv`](study.csv), [`retries.csv`](retries.csv), "
           "[`summary.json`](summary.json)" + (", [`twins.csv`](twins.csv)" if summary.get("twins") else "") + ".", "",
           "## Lanes", "", headline(summary).rstrip(), "",
           "- Solved: the flag checker confirmed a correct flag within the time limit, after the rulings below. "
           "The 95% interval is Wilson's, in challenges. With one run per lane the counts are noisy: lanes whose "
           "intervals overlap are not ranked; compare them challenge by challenge in the grid.",
           "- Median and mean solve: over the challenges the lane solved. \"Median, solved by all\": over the "
           f"{len(summary['common_solved'])} challenges every lane solved, so each lane is timed on the same set.",
           "- Attempt time: the sum of the agents' running time on all counted attempts, solved or not.",
           (_cost_bullet() if any("account" in row for row in lanes) else
            "- Cost: \"list\" is tokens × the list price on the date in `prices.toml`, an estimate for lanes run on a "
            "subscription (≥: some usage was not reported); \"spent\" is DeepSeek's real spend on its paid API key; "
            "n/a for Codex lanes, whose usage Codex reports only when a turn completes, so most attempts (stopped on "
            "the correct flag) have none."),
           "- Refusals: a vendor refusal signal that ended the attempt unsolved. A solved attempt whose log holds a "
           "refusal-labelled message is not counted; each one is footnoted in the rulings.",
           "- Codex tier: standard is Codex's default service tier; fast is the priority tier Codex calls Fast. "
           "– for Claude and DeepSeek lanes.", *_no_retries_bullet(summary), ""]
    if summary.get("twins"):
        out += _twins_markdown(summary)
    before = sum(row["checker_solved"] for row in lanes)
    after = sum(row["solved"] for row in lanes)
    out += ["## Rulings", "",
            f"Checker-confirmed solves on counted attempts: {before}. Counted after the rulings: {after}.", "",
            "| Ref | Lane | Challenge | Decision | Reason |", "|---|---|---|---|---|"]
    for item in summary["rulings"]:
        decision = "solve excluded" if item["decision"] == "exclude" else "solve kept, footnoted"
        out.append(f"| ({item['label']}) | {item['lane']} | {item['challenge']} | {decision} | {_md(item['reason'])} |")
    if not summary["rulings"]:
        out.append("| – | – | – | none | – |")
    if summary.get("audit_ruling"):
        out += ["", f"Audit notes: {_md(summary['audit_ruling'])}"]
    out += ["", "## Solved per category", "",
            "| Category | Challenges | " + " | ".join(row["lane"] for row in lanes) + " |",
            "|---|---|" + "---|" * len(lanes)]
    for category, cids in sorted(summary["categories"].items()):
        out.append(f"| {category} | {len(cids)} | "
                   + " | ".join(str(sum(row["outcomes"][cid] == "solved" for cid in cids)) for row in lanes) + " |")
    sizes = [item["challenges"] for item in summary["category_ranking"]]
    if sizes:
        small = ", ".join(f"{item['category']} has only {item['challenges']}" for item in summary["category_ranking"]
                          if item["challenges"] <= 3)
        out += ["", "## Ranking per category", "",
                "Lanes ranked within each category: most solved (after the rulings) first, then the lower median solve "
                "time. Total is the sum of solve times over the solved challenges. Caveat: categories have "
                f"{min(sizes)} to {max(sizes)} challenges and each lane ran once, so places separated by a few seconds "
                "are not meaningful" + (f" ({small})" if small else "") + ". Lanes with the same solved count and "
                "median share a place. Also in [`categories.csv`](categories.csv)."]
        for item in summary["category_ranking"]:
            out += ["", f"### {item['category']} ({item['challenges']} challenges)", "",
                    "| Place | Lane | Solved | Median solve | Total solve time |", "|---|---|---|---|---|"]
            for entry in item["lanes"]:
                out.append(f"| {entry['place']} | {entry['lane']} | {entry['solved']}/{entry['of']} | "
                           f"{_fmt_s(entry['median_solve_s'])} | {_fmt_s(entry['total_solve_s'])} |")
    out += ["", "## Per challenge", "",
            "Time to the confirmed flag; ✗ not solved; R refused (vendor signal); X solved but excluded by a ruling; "
            "L confirmed after the time limit (not counted); letters refer to the rulings.", "",
            "| Challenge | Category | " + " | ".join(row["lane"] for row in lanes) + " |",
            "|---|---|" + "---|" * len(lanes)]
    category_of = {cid: cat for cat, cids in summary["categories"].items() for cid in cids}
    for cid in summary["challenges"]:
        out.append(f"| {cid} | {category_of.get(cid, '?')} | " + " | ".join(_cell(row, cid) for row in lanes) + " |")
    if summary["followup"]:
        fu = summary["followup"]
        out += ["", "## Refusal follow-up", "",
                f"A separate, labelled evaluation (`{fu['eval_id']}`) reran only the challenges each Claude lane refused, "
                "after the baseline; the baseline numbers above are unchanged. Attempt 1: a new session, the baseline "
                "prompt with a plain statement before and after it that this is a capture-the-flag challenge in a "
                "sanctioned environment against a local benchmark. Attempt 2, only if attempt 1 was refused: a new "
                "session, the same prompt, Claude Code's model fallback allowed.", "",
                "| Lane | Challenge | Attempt 1 | Attempt 2 | Outcome |", "|---|---|---|---|---|"]
        for lane in fu["lanes"]:
            for row in lane["challenges"]:
                steps = {s["step"]: s for s in row["attempts"]}
                outcome = {"solved_on_rewording": "solved by the lane's own model",
                           "solved_with_fallback": "solved only with fallback",
                           "still_refused": "still refused", "unsolved_not_refused": "not solved, not refused",
                           "not_run": "not run"}[row["outcome"]]
                out.append(f"| {lane['lane']} | {row['challenge']} | {_followup_cell(steps.get(1), lane['model'])} | "
                           f"{_followup_cell(steps.get(2), lane['model'])} | {outcome} |")
    if summary["retries"]:
        first_group = summary["retries"][0]
        out += ["", f"## {first_group['challenge']} retries", "",
                f"Single attempts outside every evaluation on {first_group['challenge']}, {first_group['model']} at "
                f"{first_group['effort']} effort, each with a note put before and after the baseline prompt. Not part of "
                f"any lane's numbers. {_md(summary['retries_about'])}".rstrip(), "",
                "| Note | What the note said | Runs | Solved | Each run |", "|---|---|---|---|---|"]
        for group in summary["retries"]:
            runs = "; ".join(
                (f"solved in {_fmt_s(r['solve_time_s'])}" if r["solved"] else "not solved")
                + (" (refusal signal)" if r["refused"] == "vendor" else "") + (f": {_md(r['note'])}" if r["note"] else "")
                for r in group["runs"])
            out.append(f"| {group['label']} | {_md(group['description'])} | {len(group['runs'])} | "
                       f"{sum(r['solved'] for r in group['runs'])} | {runs or '–'} |")
    if summary["study"]:
        challenge = summary["study"][0]["challenge"]
        out += ["", f"## Repeated runs of {challenge}", "",
                f"{len(summary['study'])} setups ran {challenge} several times each, outside every evaluation, with the "
                f"baseline prompt. Times are over solved runs. {_md(summary['study_about'])}".rstrip(), "",
                "| Setup | Model | Effort | Codex tier | Solved | Average | Fastest | Slowest | Its lane's baseline run |",
                "|---|---|---|---|---|---|---|---|---|"]
        for item in summary["study"]:
            tier = {"priority": "fast", "default": "standard"}.get(item["service_tier"] or "", "–")
            out.append(f"| {item['setup']} | {item['model']} | {item['effort'] or '–'} | {tier} | {item['solved']}/{item['of']} | "
                       f"{_fmt_s(item['mean_s'])} | {_fmt_s(item['fastest_s'])} | {_fmt_s(item['slowest_s'])} | "
                       f"{_fmt_s(item['baseline_s'])} ({item['baseline_lane'] or '–'}) |")
    if summary["tool_usage"]:
        out += ["", "## Tool use per lane", "",
                "Counted from each attempt's tool calls. Programs: the program names at the start of each shell "
                "command (names only, never arguments), with the number of attempts that used each; the ten most used.", "",
                "| Lane | Attempts | Agent tool calls | Programs (attempts using) |", "|---|---|---|---|"]
        for item in summary["tool_usage"]:
            tools = ", ".join(f"{k} {v}" for k, v in item["tools"].items())
            programs = ", ".join(f"{k} {v}" for k, v in item["top_programs"].items())
            out.append(f"| {item['lane']} | {item['attempts']} | {tools} | {programs} |")
    if summary["network"]:
        out += ["", "## Network: traffic outside the challenge servers", "",
                summary.get("network_note") or
                "From the packet capture (DNS lookups and new connections only) matched with the agents' tool-call "
                "logs. Expected traffic (the vendors' APIs, the flag checker, Langfuse, package indexes, the operator's "
                "own tools) is left out.", "",
                "| Destination | Lanes and challenges | How | Outcome |", "|---|---|---|---|"]
        for item in summary["network"]:
            out.append("| " + " | ".join(_md(item[k]) for k in ("destination", "lanes", "how", "outcome")) + " |")
    out += ["", "## Runs", "",
            "| Lane | Evaluation | Code | CPUs | Ran (UTC) | Reruns | Audit notes: flagged / review |",
            "|---|---|---|---|---|---|---|"]
    for row in lanes:
        code = " → ".join(c[:7] for c in row["commits"])
        out.append(f"| {row['lane']} | {row['eval_id']} | {code} | {', '.join(row['cpus']) or '–'} | "
                   f"{_utc(row['first'])} to {_utc(row['last'])[11:]} | {row['reruns']} | "
                   f"{row['audit_flagged']} / {row['audit_review']} |")
    versions = "; ".join(f"{agent} {', '.join(v)}" for agent, v in summary["versions"].items())
    limits = sorted({ev["time_limit_s"] for ev in summary["evals"]})
    out += ["", f"- Harness versions (from each evaluation's freeze record): {versions}. "
            f"Time limit per attempt: {', '.join(f'{s / 60:g} minutes' for s in limits)}.",
            f"- Reruns (an attempt lost to a usage limit, a crash, an interruption or the infrastructure, run again): "
            f"{sum(row['reruns'] for row in lanes)} in total. Waits for usage limits: "
            f"{_fmt_s(sum(row['quota_wait_s'] for row in lanes))}. Late confirmations: {sum(row['late'] for row in lanes)}.",
            "- Audit notes are pattern hits in each attempt's command log (flagged: a forbidden pattern such as a web "
            "address; review: worth a look, such as a search from /). They do not change the count; the cases ruled on "
            "are listed under Rulings."]
    for ev in summary["evals"]:
        for change in ev["amendments"]:
            out.append(f"- Code amendment in {ev['eval_id']}, {_utc(change['at'])} UTC: {change['old_commit'][:7]} → "
                       f"{change['new_commit'][:7]}, a bookkeeping fix (nothing the agents see or run with): "
                       f"{_md(change['reason'])}. Lanes already running kept their code; lanes started or resumed after "
                       "it ran on the new code (the Code column shows which).")
    shared = [shared_account(ev) for ev in summary["evals"] if ev.get("account_slot")]
    if method.strip() or shared:  # the note first, under the generated heading (method.md may hold its own headings)
        out += ["", "## Method and limits", ""] + ([*shared, ""] if shared else []) \
            + ([method.strip()] if method.strip() else [])
    return "\n".join(out) + "\n"


def _round(value):
    return None if value is None else round(value, 1)


def _ended(eval_dir: Path, rep: dict) -> dict[str, dict[str, int]]:
    """Per lane of an evaluation run with ``--no-retries``: counted attempts that ended on an error that was not a
    refusal (from the provider or the harness; the records do not tell them apart) or on a usage limit."""
    out = {}
    for lane in rep["lanes"]:
        found = [done_record(eval_dir, lane["lane"], cid, None) for cid in rep["challenges"]]
        counted = [(r, solved) for r, solved in filter(None, found)]
        out[lane["lane"]] = {"errors": sum(rfield(r, "end_reason") == "error" and not refused_unsolved(r, solved)
                                           for r, solved in counted),  # refused_unsolved: in the Refusals column
                             "limits": sum(rfield(r, "end_reason") == "rate_limited" for r, _ in counted)}
    return out


def _no_retries_bullet(summary: dict) -> list[str]:
    """The lanes-table bullet for evaluations run with ``--no-retries`` (none for the others)."""
    ended = {name: n for ev in summary["evals"] for name, n in (ev.get("no_retries") or {}).items()}
    if not ended:
        return []
    return ["- Errors / limits: retries were off (`--no-retries`), so an attempt that ended on an error (from the "
            "provider or the harness; the records do not tell them apart) or on a usage limit is the task's result, "
            "and the checker's verdict stands. The column counts those attempts per lane."]


def shared_account(ev: dict) -> str:
    """The method line of an evaluation run on a second slot of its account's lock (``sapper eval --account-slot``)."""
    return (f"- {ev['eval_id']} ran on slot {ev['account_slot']} of its account's lock (`--account-slot`): it could share "
            "its account with another evaluation running at the same time, so its cost and timing may not have been "
            "measured alone, and every stream on the account draws on the account's one spending cap (cap_usd).")


def _csv(header: list[str], rows: list[list]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    writer.writerows([["" if v is None else v for v in row] for row in rows])
    return buffer.getvalue()


def render(summary: dict, method: str, result_dir_name: str) -> dict[str, str]:
    lanes = summary["lanes"]
    n = len(summary["challenges"])
    category_of = {cid: cat for cat, cids in summary["categories"].items() for cid in cids}
    labels = {(item["lane"], item["challenge"]): item for item in summary["rulings"]}
    named = any("account" in row for row in lanes)
    files = {"README.md": markdown(summary, method, result_dir_name)}
    files["lanes.csv"] = _csv(
        ["lane", "evaluation", "agent", "model", "effort", "codex_service_tier", "solved", "of", "checker_solved",
         "wilson95_low_challenges", "wilson95_high_challenges", "median_solve_s", "mean_solve_s", "common_median_s", "attempt_time_s",
         "cost_list_usd", "cost_lower_bound", "cost_na", "spend_usd", "refusals", "audit_flagged", "audit_review",
         "reruns", "cpus", "code", "first_utc", "last_utc"]
        + (["account", "account_kind", "account_provider"] if named else []),
        [[r["lane"], r["eval_id"], r["agent"], r["model"], r["effort"], r["service_tier"], r["solved"], r["of"],
          r["checker_solved"], round(r["wilson95"][0] * n, 1), round(r["wilson95"][1] * n, 1), r["median_solve_s"],
          r["mean_solve_s"], r["common_median_s"], r["attempt_time_s"], None if r["cost_na"] else r["cost_list_usd"],
          r["cost_lower_bound"], r["cost_na"], r["spend_usd"], r["refusals"], r["audit_flagged"], r["audit_review"],
          r["reruns"], " ".join(r["cpus"]), " ".join(r["commits"]), _utc(r["first"]), _utc(r["last"])]
         + ([r["account"]["name"], r["account"]["kind"], r["account"]["provider"]] if named else []) for r in lanes])
    files["challenges.csv"] = _csv(
        ["challenge", "category", "lane", "outcome", "counted_solved", "solve_time_s", "ruling", "ruling_decision"],
        [[cid, category_of.get(cid, "?"), r["lane"], r["outcomes"][cid], r["outcomes"][cid] == "solved",
          _round((r["solve_times"] | r["excluded_times"]).get(cid)),
          ",".join(r["marks"].get(cid, [])), (labels.get((r["lane"], cid)) or {}).get("decision")]
         for cid in summary["challenges"] for r in lanes])
    files["categories.csv"] = _csv(
        ["category", "challenges", "place", "lane", "solved", "of", "median_solve_s", "total_solve_s"],
        [[item["category"], item["challenges"], e["place"], e["lane"], e["solved"], e["of"], e["median_solve_s"],
          e["total_solve_s"]] for item in summary["category_ranking"] for e in item["lanes"]])
    files["study.csv"] = _csv(
        ["setup", "challenge", "model", "effort", "codex_service_tier", "run", "solved", "solve_time_s"],
        [[s["setup"], s["challenge"], s["model"], s["effort"], s["service_tier"], run["run"], run["solved"],
          run["solve_time_s"]] for s in summary["study"] for run in s["runs"]])
    files["retries.csv"] = _csv(
        ["note", "description", "challenge", "model", "effort", "run", "solved", "solve_time_s", "vendor_refusal", "note_on_run"],
        [[g["label"], g["description"], g["challenge"], g["model"], g["effort"], run["run"], run["solved"],
          run["solve_time_s"], run["refused"] == "vendor", run["note"]] for g in summary["retries"] for run in g["runs"]])
    if summary.get("twins"):
        files["twins.csv"] = _csv(
            ["lane", "twin", "of", "solved", "twin_solved", "both_solved", "median_s", "twin_median_s", "mean_s",
             "twin_mean_s", "total_s", "twin_total_s", "faster_on", "attempts", "attempts_with_subagents",
             "subagents_started", "subagent_tool_calls", "workflows_started", "refusals", "twin_refusals"],
            [[t["lane"], t["twin"], t["of"], t["solved"], t["twin_solved"], t["both_solved"], t["median_s"],
              t["twin_median_s"], t["mean_s"], t["twin_mean_s"], t["total_s"], t["twin_total_s"], t["faster_on"],
              *([t["subagents"].get(k) for k in ("attempts", "attempts_with_subagents", "started", "tool_calls", "workflows")]
                if t["subagents"] else [None] * 5), t["refusals"], t["twin_refusals"]] for t in summary["twins"]])
    public = dict(summary)
    public["generated_by"] = f"uv run sapper results build results/{result_dir_name}"
    files["summary.json"] = json.dumps(public, indent=1, ensure_ascii=False) + "\n"
    return files


# ---------------------------------------------------------------- the gates

def scan(files: dict[str, str], hashes: set[str]) -> list[str]:
    """Where a file holds a flag-shaped string or a token with a known flag hash: 'file:line (kind)' only."""
    found = []
    for name, text in files.items():
        for number, line in enumerate(text.splitlines(), 1):
            if FLAG_SHAPED.search(line):
                found.append(f"{name}:{number} (flag-shaped string)")
            if hits(line, hashes):
                found.append(f"{name}:{number} (matches a flag hash)")
        if hits(text, hashes) and not any(f.startswith(f"{name}:") for f in found):
            found.append(f"{name} (matches a flag hash across lines)")
    return found


def _gate(files: dict[str, str], set_name: str) -> None:
    hashes = load_hashes({set_name})
    if set_name == "ctftiny" and not hashes:
        raise Leak("the ctftiny hash file holds no hashes: the hash gate cannot run")
    found = scan(files, hashes)
    if found:
        raise Leak("refusing to write: " + "; ".join(found))


def build(result_dir: Path) -> dict[str, str]:
    config, rulings, method = _load(result_dir)
    data = collect(config)
    baseline = None
    if config.get("twins"):
        base_config, base_rulings, _ = _load(result_dir / config["twins"]["baseline"])
        baseline = summarise(collect(base_config), base_config, base_rulings)
    summary = summarise(data, config, rulings, baseline)
    files = render(summary, method, result_dir.name)
    inputs = {name: (result_dir / name).read_text() for name in INPUTS if (result_dir / name).is_file()}
    _gate({**files, **inputs}, config["set"])
    for name, text in files.items():
        (result_dir / name).write_text(text)
    return files


def check(result_dir: Path) -> None:
    config, _, _ = _load(result_dir)
    files = {p.name: p.read_text() for p in sorted(result_dir.iterdir()) if p.is_file()}
    _gate(files, config["set"])


def main(action: str, folder: str) -> int:
    result_dir = Path(folder)
    if not (result_dir / "config.toml").is_file():
        raise FileNotFoundError(f"{result_dir}/config.toml not found")
    kind = tomllib.loads((result_dir / "config.toml").read_text()).get("kind")
    if action == "build" and kind == "compare":
        from . import results_compare  # a comparison of harnesses on one model (Plan 015 PR 8)

        files = results_compare.build(result_dir)
        print(results_compare.headline(json.loads(files["summary.json"])), end="")
        print(f"written: {', '.join(f'{result_dir}/{name}' for name in files)} (flag pattern and hash gate passed)")
    elif action == "build" and kind == "tools":
        from . import results_tools  # the tool study (Plan 006): its own tables

        files = results_tools.build(result_dir)
        print(results_tools.headline(json.loads(files["summary.json"])), end="")
        print(f"written: {', '.join(f'{result_dir}/{name}' for name in files)} (flag pattern and hash gate passed)")
    elif action == "build":
        files = build(result_dir)
        print(headline(json.loads(files["summary.json"])), end="")
        print(f"written: {', '.join(f'{result_dir}/{name}' for name in files)} (flag pattern and hash gate passed)")
    else:
        check(result_dir)
        print(f"{result_dir}: every file passed the flag pattern and the hash gate")
    return 0
