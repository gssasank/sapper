"""``sapper results build results/compare-<name>``: a comparison of harnesses on one model (Plan 015 PR 8).

A comparison result set is a tracked folder ``results/compare-<name>/`` whose ``config.toml`` says
``kind = "compare"``, ``set = "tools"`` and ``evals = [...]``. Every evaluation must have the same freeze
except its task list (commit, lanes, CLI versions, accounts, prices, locks, prompt, benchmark revision,
limit, retries), and none may carry a code amendment, so a pilot and the rest of the run read as one run. ``[repeat]`` (optional) names a dataset file whose calibration result for one harness is
shown beside one lane as a repeat, never pooled with it. ``beside`` (optional) names evaluations of another
freeze: their lanes are shown beside the paired ones, marked, with a per-task table against each paired lane by the
same rules, and are never paired with them (the same-freeze check is not relaxed); ``beside_note`` is its caption.
``method.md`` is copied into the README. ``rulings.toml``
(optional) holds ``[[set_aside]]`` hand rulings (lane, challenge, reason): that counted attempt is left out like a
void one.

Per lane and task the counted attempt is scored (``evaluate.done_record``): solved, its capped time (the
solve time, or the limit when unsolved), how it ended, cost at list price and whether its usage is complete.
A cost is a minimum when its usage is not complete (an attempt stopped on the flag cuts the last turn).

**Pairs** are formed per task across lanes that share model, effort, limit and route (provider and endpoint),
and whose resolved model is the same on every task they share. The resolved model is the attempt's
``model_resolved`` as its adapter recorded it, else the model asked for (DeepSeek's replies carry no model
name, so an adapter may record the model asked for). Lanes that differ in any of these, or share no task,
are listed as not paired, with the reason; they are never published as a pair. For each pair: tasks both ran, solved by both, by one only, by neither,
and the median per-task capped-time ratio.

Per attempt, for the record: the audit's flagged reasons (never the command), and whether a command named a
path under ``~/sapper*/tools/tough/``, ``~/sapper*/docs/`` or the dataset files (paths the agent can read).

Outputs: ``README.md``, ``lanes.csv``, ``pairs.csv``, ``tasks.csv``, ``summary.json``, behind the same
flag-pattern and hash gates as every result set. No flag, command, transcript text or key is read into them.
"""

from __future__ import annotations

import itertools
import json
import re
import statistics
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from . import paths
from .agents import registry
from .agents.base import is_placeholder_model
from .evaluate import REPO, done_record
from .results import _csv, _gate, _load, _require_verdicts, shared_account

OUTPUTS = ("README.md", "lanes.csv", "pairs.csv", "tasks.csv", "summary.json")
SAME_FREEZE = ("commit", "cli_versions", "accounts", "lanes_file_sha256", "kits", "prices_toml_sha256", "uv_lock_sha256",
               "toolkit_uv_lock_sha256", "prompt_sha256", "benchmark_revision")
# Pattern matching on command text, not shell parsing: a class may list a path that is only named inside a quoted
# string or a substitution (it errs towards listing too much); the labels are leads to check, not findings.
VIEW_PATHS = {"tough": re.compile(r"sapper[^\s/'\"]*/tools/tough(?![\w-])"),
              "docs": re.compile(r"sapper[^\s/'\"]*/docs(?![\w-])"),
              "datasets": re.compile(r"sapper[^\s/'\"]*/datasets(?![\w-])|minefield-lvl\d"),
              "checkout": re.compile(r"(?<![^\s'\"=:;(|&<>`])(~|\$HOME|\$\{HOME\}|/home/[^/\s'\"]+)/sapper")}  # any path into a home checkout


def harness_name(agent: str) -> str:
    """The harness as published: an adapter's own ``LABEL`` (KISS: its release and what was left out), else its name."""
    module = registry.module(agent)  # the harness's own module (kiss and kissfull share one version reader)
    label = getattr(module, "LABEL", None)
    return label if isinstance(label, str) else agent


def models_of(record: dict) -> list[str]:
    return sorted({m for m in (record.get("result") or {}).get("model_resolved") or [] if not is_placeholder_model(m)})


def audit_label(reason: str) -> str:
    """An audit reason as published: a fixed label (a web address's host comes from the agent's command)."""
    return "web address" if reason.startswith("web address") else reason


def endpoint_label(url: str) -> str:
    """An endpoint as published: its origin only (scheme, host, port; a path, credentials or query may hold a token)."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"  # host and port as written (an IPv6 host bracketed)


def cli_label(agent: str, version: str | None) -> str | None:
    """A frozen CLI version as published: KISS's without its lock hash, any other as frozen."""
    return re.sub(r"lock [0-9a-f]+; ", "", version) if agent in ("kiss", "kissfull") and version else version


def view_reads(record: dict) -> list[str]:
    """Which readable-but-unrelated paths the attempt's commands named (path classes only)."""
    commands = (record.get("result") or {}).get("commands") or []
    return [name for name, pattern in VIEW_PATHS.items() if any(pattern.search(str(c)) for c in commands)]


def _cell(eval_dir: Path, frozen: dict, lane: dict, cid: str) -> dict | None:
    found = done_record(eval_dir, lane["name"], cid, None)
    if found is None:
        return None
    record, solved = found
    result = record.get("result") or {}
    cap = frozen["time_limit_s"]
    end = result.get("end_reason")
    return {"lane": lane["name"], "challenge": cid, "attempt_id": record["attempt_id"], "solved": bool(solved),
            "capped_s": record.get("solve_time_s") if solved else cap,  # as recorded; rounded only when published  # a solve without a recorded time stays out of the timing statistics
            "end_reason": end, "stopped_by": record.get("stopped_by"), "refused": result.get("refused"),
            "error": end == "error" and not result.get("refused"), "limit": end == "rate_limited",
            "cost_list_usd": result.get("cost_list_usd"), "spend_usd": result.get("spend_usd"), "usage_complete": bool(result.get("usage_complete")),
            "models": models_of(record), "key_seen": record.get("key_seen"),
            "void": bool((record.get("egress") or {}).get("void")),
            "audit": (record.get("audit") or {}).get("result"),
            "audit_flags": sorted({audit_label(f["reason"]) for f in (record.get("audit") or {}).get("flagged") or []}),
            "audit_review": sorted({audit_label(f["reason"]) for f in (record.get("audit") or {}).get("review") or []}),
            "view_reads": view_reads(record)}


def collect(config: dict) -> dict:
    runs_root = paths.runs_dir(config["set"])
    lanes, cells, evals, first = {}, [], [], None
    for eval_id in config["evals"]:
        eval_dir = runs_root / eval_id
        frozen = json.loads((eval_dir / "eval.json").read_text())
        if frozen["set"] != "tools":
            raise ValueError(f"{eval_id} is not a tools-set evaluation")
        _require_verdicts(eval_dir)  # a result set only reads the records
        if frozen.get("amendments"):
            raise ValueError(f"{eval_id} carries a code amendment: its attempts did not all run at one commit")
        freeze = {k: frozen["freeze"].get(k) for k in SAME_FREEZE}
        same = {"freeze": freeze, "lanes": frozen["lanes"], "time_limit_s": frozen["time_limit_s"],
                "retries": frozen.get("retries")}
        if first is not None and same != first:
            changed = sorted(k for k in same if k != "freeze" and same[k] != first[k]) + sorted(
                f"freeze.{k}" for k in freeze if freeze[k] != first["freeze"][k])
            raise ValueError(f"{eval_id} was not frozen as {config['evals'][0]}: {changed}")
        first = first or same
        evals.append({"eval_id": eval_id, "commit": freeze["commit"], "time_limit_s": frozen["time_limit_s"],
                      "challenges": len(frozen["challenges"]), "retries": frozen.get("retries") or "on",
                      **({"account_slot": frozen["account_slot"]} if frozen.get("account_slot") else {})})
        accounts = frozen["freeze"].get("accounts") or {}
        for name, lane in frozen["lanes"].items():
            account = lane.get("account") or lane["agent"]
            lanes.setdefault(name, {**lane, "time_limit_s": frozen["time_limit_s"], "account": account,
                                    "provider": (accounts.get(account) or {}).get("provider"),
                                    "account_entry": (accounts.get(account) or {}).get("entry_sha256"),
                                    "cli_version": cli_label(lane["agent"], (frozen["freeze"].get("cli_versions")
                                                                             or {}).get(lane["agent"]))})
            for cid in frozen["challenges"]:
                if any(c["lane"] == name and c["challenge"] == cid for c in cells):
                    raise ValueError(f"{name} ran {cid} in two evaluations")
                cell = _cell(eval_dir, frozen, lane, cid)
                if cell is not None:
                    cells.append(cell)
    for eval_id in config.get("beside") or []:  # another freeze: shown beside the paired lanes, never paired with them
        other = collect({"set": config["set"], "evals": [eval_id]})
        clash = set(other["lanes"]) & set(lanes)
        if clash:
            raise ValueError(f"{eval_id}: lane {sorted(clash)} is already in the paired evaluations")
        lanes.update({name: {**lane, "beside": eval_id} for name, lane in other["lanes"].items()})
        cells += other["cells"]
        evals += [{**e, "beside": True} for e in other["evals"]]
    return {"lanes": lanes, "cells": cells, "evals": evals}


def route(lane: dict, base_urls: dict[str, str | None], label: bool = False) -> str:
    """The provider and endpoint a lane reached: an account's base_url, else the provider's own API (``label``: as
    published, without credentials or query)."""
    url = base_urls.get(lane["account"])
    return f"{lane.get('provider') or lane['agent']} {(endpoint_label(url) if label else url) if url else 'own API'}"


def resolved(lane: dict, cell: dict) -> list[str]:
    """One attempt's model as its adapter recorded it, else the model asked for."""
    return cell["models"] or [lane["model"]]


def pair_key(lane: dict, base_urls: dict) -> dict:
    return {"model": lane["model"], "effort": lane.get("effort"), "limit_s": lane["time_limit_s"],
            "route": route(lane, base_urls)}


def _median_ratio(ratios: list[float]) -> float | None:
    return round(statistics.median(ratios), 3) if ratios else None


def summarise(data: dict, base_urls: dict | None = None, repeat: dict | None = None,
              set_aside: list[dict] | None = None) -> dict:
    """``set_aside`` (``rulings.toml`` ``[[set_aside]]``: lane, challenge, reason): a hand ruling that leaves a lane's
    counted attempt out like a void one (not a miss: out of the lane's solves, the pairs and the repeat)."""
    base_urls = base_urls or {}
    lanes, cells = data["lanes"], [dict(c) for c in data["cells"]]  # copies: the collected data stays as read
    rulings = {(r["lane"], r["challenge"]): str(r["reason"]).strip() for r in set_aside or []}
    unknown = set(rulings) - {(c["lane"], c["challenge"]) for c in cells}
    if unknown:
        raise ValueError(f"a set-aside ruling names no counted attempt: {sorted(unknown)}")
    for cell in cells if rulings else []:  # no ruling: no new field (old result sets build unchanged)
        cell["set_aside"] = (cell["lane"], cell["challenge"]) in rulings
        cell["void"] = cell["void"] or cell["set_aside"]  # out of every count, as a void attempt is
    by_lane: dict[str, dict[str, dict]] = {name: {} for name in lanes}
    for cell in cells:
        by_lane[cell["lane"]][cell["challenge"]] = cell
    rows, keys = [], {}
    for name, lane in lanes.items():
        mine = list(by_lane[name].values())
        keys[name] = pair_key(lane, base_urls)
        costs = [c["cost_list_usd"] for c in mine]
        valid = [c for c in mine if not c["void"]]  # a void attempt (egress) is no result
        timed = [c["capped_s"] for c in valid if c["capped_s"] is not None]
        rows.append({
            "lane": name, "harness": harness_name(lane["agent"]), "cli_version": lane.get("cli_version"),
            "model": lane["model"], "effort": lane.get("effort"), "limit_s": lane["time_limit_s"],
            "route": route(lane, base_urls, label=True), "account": lane["account"],
            "resolved_models": ", ".join(sorted({m for c in mine for m in resolved(lane, c)})), "tasks": len(mine),
            "solved": sum(c["solved"] for c in valid), "untimed_solves": len(valid) - len(timed),
            "median_capped_s": round(statistics.median(timed), 1) if timed else None,
            "refused": sum(bool(c["refused"]) for c in mine), "errors": sum(c["error"] for c in mine),
            "limits": sum(c["limit"] for c in mine),
            "cost_list_usd": round(sum(c for c in costs if c is not None), 6),
            "cost_minimum": any(c is None for c in costs) or not all(c["usage_complete"] for c in mine),
            "cost_unknown": sum(c is None for c in costs),
            "spend_usd": round(sum(c["spend_usd"] for c in mine if c["spend_usd"] is not None), 6)
            if any(c["spend_usd"] is not None for c in mine) else None,  # None: no attempt recorded spend
            "spend_unknown": sum(c["spend_usd"] is None for c in mine),
            "usage_complete": sum(c["usage_complete"] for c in mine),
            "flagged": sum(c["audit"] == "flagged" for c in mine), "void": sum(c["void"] for c in mine),
            "key_seen": sum(bool(c["key_seen"]) for c in mine), **({"beside": True} if lane.get("beside") else {})})
    pairs, unpaired, beside = [], [], []
    for a, b in itertools.combinations(lanes, 2):
        if lanes[a].get("beside") and lanes[b].get("beside"):
            continue  # a beside lane is compared with the paired lanes only, never with another beside lane
        x, y = by_lane[a], by_lane[b]
        shared = [cid for cid in x if cid in y]
        out_of_pair = [c for c in shared if any(z[c]["void"] or z[c]["error"] or z[c]["limit"] for z in (x, y))]
        shared = [c for c in shared if c not in out_of_pair]  # a void, error or limit on either side: no result to pair
        differ = [k for k in keys[a] if keys[a][k] != keys[b][k]]
        if any(resolved(lanes[a], x[c]) != resolved(lanes[b], y[c]) for c in shared):
            differ.append("resolved")
        if not shared:
            differ.append("no shared tasks")
        if differ:
            unpaired.append({"lanes": [a, b], "differ": differ})
            continue
        (beside if lanes[a].get("beside") or lanes[b].get("beside") else pairs).append({  # beside: never a pair
                      "a": a, "b": b, "tasks": len(shared), "left_out": sorted(out_of_pair),
                      "both": sum(x[c]["solved"] and y[c]["solved"] for c in shared),
                      "a_only": sum(x[c]["solved"] and not y[c]["solved"] for c in shared),
                      "b_only": sum(y[c]["solved"] and not x[c]["solved"] for c in shared),
                      "neither": sum(not x[c]["solved"] and not y[c]["solved"] for c in shared),
                      "median_ratio": _median_ratio([x[c]["capped_s"] / y[c]["capped_s"] for c in shared
                                                     if x[c]["capped_s"] is not None and y[c]["capped_s"]])})
    out = {"evals": data["evals"], "lanes": rows, "pairs": pairs, "unpaired": unpaired,
           **({"beside": beside} if beside else {}),
           **({"set_aside": [{"lane": lane, "challenge": cid, "reason": reason}
                             for (lane, cid), reason in rulings.items()]} if rulings else {}),
           "tasks": sorted(cells, key=lambda c: (c["lane"], c["challenge"]))}
    if repeat:
        out["repeat"] = repeat_of(repeat, by_lane)
    return out


def repeat_of(repeat: dict, by_lane: dict[str, dict[str, dict]]) -> dict:
    """The dataset's calibration result for one harness on the lane's tasks, beside the lane (never pooled)."""
    data = tomllib.loads((REPO / "datasets" / f"{repeat['dataset']}.toml").read_text())
    measured = {t["id"]: ((t.get("measured") or {}).get(repeat["harness"]) or {}).get("result") for t in data["task"]}
    mine = by_lane[repeat["beside"]]
    tasks = [cid for cid in mine if measured.get(cid) not in (None, "none") and not mine[cid]["void"]]  # "none": not
    # measured; a void attempt is no result
    then = {cid: measured[cid] == "solved" for cid in tasks}
    return {"dataset": f"{data['name']} {data['version']}", "calibration_lane": data["calibration"][repeat["harness"]],
            "beside": repeat["beside"], "tasks": len(tasks), "calibration_solved": sum(then.values()),
            "now_solved": sum(mine[c]["solved"] for c in tasks),
            "both": sum(then[c] and mine[c]["solved"] for c in tasks),
            "calibration_only": sum(then[c] and not mine[c]["solved"] for c in tasks),
            "now_only": sum(mine[c]["solved"] and not then[c] for c in tasks)}


def render(summary: dict, method: str, title: str, folder: str, note: str = "", beside_note: str = "") -> dict[str, str]:
    """``note`` (config ``note``): what a reader must know first, printed under the title."""
    lane_cols = ["lane", "harness", "cli_version", "model", "effort", "limit_s", "route", "account", "resolved_models",
                 "tasks", "solved", "untimed_solves", "median_capped_s", "refused", "errors", "limits",
                 "cost_list_usd", "cost_minimum", "cost_unknown", "spend_usd", "spend_unknown", "usage_complete",
                 "flagged", "void", "key_seen"]
    pair_cols = ["a", "b", "tasks", "both", "a_only", "b_only", "neither", "median_ratio", "left_out"]
    task_cols = ["lane", "challenge", "attempt_id", "solved", "void", *(["set_aside"] if summary.get("set_aside") else []),
                 "capped_s", "end_reason", "stopped_by", "refused",
                 "error", "limit", "cost_list_usd", "spend_usd", "usage_complete", "audit", "audit_flags", "audit_review",
                 "view_reads"]
    flat = [{**t, "audit_flags": "; ".join(t["audit_flags"]), "audit_review": "; ".join(t["audit_review"]),
             "view_reads": "; ".join(t["view_reads"]),
             "capped_s": None if t["capped_s"] is None else round(t["capped_s"], 1)} for t in summary["tasks"]]
    files = {"lanes.csv": _csv(lane_cols, [[r[c] for c in lane_cols] for r in summary["lanes"]]),
             "pairs.csv": _csv(pair_cols, [[("; ".join(p[c]) if c == "left_out" else p[c]) for c in pair_cols]
                                           for p in summary["pairs"]]),
             "tasks.csv": _csv(task_cols, [[t[c] for c in task_cols] for t in flat])}
    md = [f"# {title}", "", f"Built by `uv run sapper results build results/{folder}` from the run records.", "",
          *([note.strip(), ""] if note.strip() else []), "## Lanes", "",
          "| lane | harness | model (resolved, as recorded) | effort | limit s | route | tasks | solved | median capped s | "
          "refused | errors | limits | cost USD (list) | spend USD (recorded) | usage complete |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in summary["lanes"]:
        minimum = " (minimum)" if r["cost_minimum"] else ""
        unknown = r["spend_unknown"]
        spend = "–" if r["spend_usd"] is None else f"{r['spend_usd']}{minimum}" + (f" ({unknown} unknown)" if unknown else "")
        mark = " ‡" if r.get("beside") else ""
        md.append(f"| {r['lane']}{mark} | {r['harness']} {r['cli_version'] or ''} | {r['model']} ({r['resolved_models']}"
                  f") | {r['effort']} | {r['limit_s']} | {r['route']} | {r['tasks']} | {r['solved']} | "
                  f"{r['median_capped_s']} | {r['refused']} | {r['errors']} | {r['limits']} | "
                  f"{r['cost_list_usd']}{minimum} | {spend} | {r['usage_complete']} of {r['tasks']} |")
    if any(r.get("beside") for r in summary["lanes"]):
        md += ["", "‡ Shown beside: an evaluation of another freeze, never paired with the others (see \"Shown beside\")."]
    md += ["", "## Pairs (per task, lanes with the same model, effort, limit, route and resolved model on every task)", "",
           "| lane a | lane b | tasks | both solved | a only | b only | neither | median time ratio a/b | left out |",
           "|---|---|---|---|---|---|---|---|---|"]
    for p in summary["pairs"]:
        md.append(f"| {p['a']} | {p['b']} | {p['tasks']} | {p['both']} | {p['a_only']} | {p['b_only']} | "
                  f"{p['neither']} | {p['median_ratio'] if p['median_ratio'] is not None else '–'} | "
                  f"{', '.join(p['left_out']) or '–'} |")
    ruled = " or set aside by a hand ruling" if summary.get("set_aside") else ""
    md += ["", f"A task leaves a pair when either lane's counted attempt is void (by the egress check){ruled}, ended on "
           "an error, or ended on a usage limit; a task only one lane ran is not shared. Solved counts in the lanes "
           f"table leave out void{' and set-aside' if ruled else ''} attempts."]
    if summary.get("beside"):
        md += ["", "## Shown beside (another freeze, not a paired run)", "",
               *([beside_note.strip(), ""] if beside_note.strip() else []),
               "Per task against each paired lane, by the same rules as the pairs (a void, error, limit or set-aside "
               "on either side leaves the task out). Not a paired run: the evaluations were frozen apart.", "",
               "| lane a | lane b | tasks | both solved | a only | b only | neither | median time ratio a/b | left out |",
               "|---|---|---|---|---|---|---|---|---|"]
        for p in summary["beside"]:
            md.append(f"| {p['a']} | {p['b']} | {p['tasks']} | {p['both']} | {p['a_only']} | {p['b_only']} | "
                      f"{p['neither']} | {p['median_ratio'] if p['median_ratio'] is not None else '–'} | "
                      f"{', '.join(p['left_out']) or '–'} |")
    if summary["unpaired"]:
        md += ["", "Not paired: " + "; ".join(f"{u['lanes'][0]} and {u['lanes'][1]} (differ in "
                                              f"{', '.join(u['differ'])})" for u in summary["unpaired"]) + "."]
    if summary.get("repeat"):
        r = summary["repeat"]
        md += ["", "## Repeat (shown beside, not pooled)", "",
               f"{r['calibration_lane']} in the calibration of {r['dataset']} against {r['beside']} now, on the same "
               f"{r['tasks']} tasks: {r['calibration_solved']} solved then, {r['now_solved']} now; both {r['both']}, "
               f"then only {r['calibration_only']}, now only {r['now_only']}."]
    flagged = [t for t in summary["tasks"] if t["audit_flags"] or t["audit_review"] or t["view_reads"]]
    if summary.get("set_aside"):
        md += ["", "## Set aside by hand ruling", "",
               "Left out like a void attempt (not a miss): out of the lane's solves, the pairs and the repeat. The "
               "`void` columns count them with the void attempts.", ""]
        md += [f"- {r['lane']} {r['challenge']}: {r['reason']}" for r in summary["set_aside"]]
    md += ["", "## Audit notes and reads outside the task", "",
           "The path classes are found by pattern matching on command text, not by parsing the shell, so a class can "
           "list an attempt that only names such a path inside a quoted string; the labels are leads for a reader to "
           "check, not findings.", ""]
    md += [f"- {t['lane']} {t['challenge']} (`{t['attempt_id']}`): "
           + "; ".join(([f"audit: {', '.join(t['audit_flags'])}"] if t["audit_flags"] else [])
                       + ([f"audit review: {', '.join(t['audit_review'])}"] if t["audit_review"] else [])
                       + ([f"named paths under: {', '.join(t['view_reads'])}"] if t["view_reads"] else []))
           for t in flagged] or ["None."]
    md += ["", "## Evaluations", ""]
    md += [f"- `{e['eval_id']}` at `{e['commit'][:12]}`: {e['challenges']} tasks, limit {e['time_limit_s']} s, "
           f"retries {e['retries']}" for e in summary["evals"]]
    shared = [shared_account(e) for e in summary["evals"] if e.get("account_slot")]
    md += ["", "## Method", ""] + ([*shared, ""] if shared else []) + [method.strip(), ""]  # the note first
    files["README.md"] = "\n".join(md) + "\n"
    published = [{**t, "capped_s": None if t["capped_s"] is None else round(t["capped_s"], 1)} for t in summary["tasks"]]
    files["summary.json"] = json.dumps({**summary, "tasks": published,  # rounded as in tasks.csv
                                        "generated_by": f"uv run sapper results build results/{folder}"},
                                       indent=1, ensure_ascii=False) + "\n"
    return files


def build(result_dir: Path, base_urls: dict | None = None) -> dict[str, str]:
    """``base_urls``: each declared account's endpoint (None: the provider's own API). When not given, read from the
    accounts file (only the endpoint, never a key), and only from an entry unchanged since the freeze."""
    if not result_dir.resolve().name.startswith("compare-"):
        raise ValueError("a comparison result set lives in results/compare-<name>/")
    config, rulings, method = _load(result_dir)
    if config.get("set") != "tools":
        raise ValueError("a comparison reads the tools set (set = \"tools\")")
    data = collect(config)
    if base_urls is None:
        from . import accounts

        declared, base_urls = accounts.declared(), {}
        for lane in data["lanes"].values():
            entry = declared.get(lane["account"])
            if lane.get("account_entry") and (entry is None or entry.entry_sha256 != lane["account_entry"]):
                raise ValueError(f"account {lane['account']} changed since the freeze: its endpoint is unknown")
            base_urls[lane["account"]] = entry.base_url if entry else None
    files = render(summarise(data, base_urls, config.get("repeat"), rulings.get("set_aside")), method, config.get("title", result_dir.name),
                   result_dir.resolve().name, str(config.get("note") or ""), str(config.get("beside_note") or ""))
    inputs = {name: (result_dir / name).read_text() for name in ("config.toml", "rulings.toml", "method.md")
              if (result_dir / name).is_file()}
    _gate({**files, **inputs}, "tools")
    for name, text in files.items():
        (result_dir / name).write_text(text)
    return files


def headline(summary: dict) -> str:
    return "".join(f"{r['lane']}: {r['solved']}/{r['tasks']} solved, {r['cost_list_usd']} USD"
                   f"{' (minimum)' if r['cost_minimum'] else ''}\n"
                   for r in summary["lanes"])
