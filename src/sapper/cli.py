"""The ``sapper`` command: ``prepare``, ``list``, ``run``, ``eval``, ``watch``, ``report``, ``results``, ``langfuse-export``,
``doctor``.
Run it as ``uv run sapper ...``."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import doctor, paths, prepare


def _list(_args) -> int:
    index_path = paths.benchmarks_dir("dev") / "index.json"
    if index_path.is_file():
        index = json.loads(index_path.read_text())
        print(f"NYU CTF Bench development split at {index['revision'][:12]} "
              f"(CTFTiny overlaps excluded: {index['ctftiny_overlap']})")
        for item in index["challenges"]:
            ready = (paths.benchmarks_dir("dev") / item["id"] / "challenge.json").is_file()
            print(f"  {item['id']:42} {item['category'] or '':10} {'server' if item['server'] else '      '}"
                  f"  {'prepared' if ready else ''}")
    else:
        print("No development index yet; run: uv run sapper prepare")
    test_dir = paths.benchmarks_dir("test")
    toys = sorted(p.parent.name for p in test_dir.glob("*/challenge.json")) if test_dir.is_dir() else []
    if toys:
        print("Test set: " + ", ".join(toys))
    return 0


def _prepare(args) -> int:
    names = ["--all"] if args.all else args.names
    if args.set == "ctftiny" and not names:
        raise ValueError("name CTFTiny challenges or use --all")
    prepare.prepare(names, pull_images=not args.no_pull, set_name=args.set)
    if args.set == "ctftiny":
        return 1 if _not_ready() else 0
    return 0


def _not_ready() -> int:
    index = json.loads((paths.benchmarks_dir("ctftiny") / "index.json").read_text())
    return sum(not (index["challenges"].get(cid) or {}).get("ready") for cid in index["ids"])


def _eval(args) -> int:
    from . import evaluate

    challenges = [c.strip() for c in args.challenges.split(",") if c.strip()] if args.challenges else None
    return evaluate.main(set_name=args.set, lanes=args.lanes, eval_id=args.eval_id, challenges=challenges,
                         time_limit_s=args.time_limit, lanes_file=Path(args.lanes_file) if args.lanes_file else None,
                         accept_code_change_reason=args.accept_code_change, followup_of=args.followup_of)


def _eval_slot(args) -> int:
    from . import evaluate

    return evaluate.slot_main(Path(args.eval_dir), args.lanes.split(","), args.offset, args.cpuset)


def _report(args) -> int:
    from . import report

    return report.main(args.eval_id, args.set)


def _results(args) -> int:
    from . import results

    return results.main(args.action, args.folder)


def _watch(args) -> int:
    from . import status

    return status.main(args.eval_id, args.set, args.interval, args.once)


def _run(args) -> int:
    from .runner import run_attempt

    if args.set == "ctftiny" and not args.extra:
        raise ValueError("a CTFTiny attempt in 'sapper run' needs --extra (outside every evaluation); "
                         "evaluations run through 'sapper eval'")
    extra, note = None, None
    if args.extra:
        extra = {"outside_evaluation": True}
    if args.prompt_note:
        raw = Path(args.prompt_note).read_bytes()
        note = raw.decode().strip()
        if not note:
            raise ValueError(f"{args.prompt_note}: the prompt note is empty")
        extra = {**(extra or {}), "prompt_note": {"file": Path(args.prompt_note).name,
                                                 "sha256": hashlib.sha256(raw).hexdigest()}}
    agent, model, effort, variant = args.agent, args.model, args.effort, None
    if args.lane:  # the lane's agent, model, effort, settings and prompt variant, as 'sapper eval' runs them
        import os

        from .evaluate import load_lanes, service_tier

        lane = load_lanes().get(args.lane)
        if lane is None:
            raise ValueError(f"no lane {args.lane!r} in lanes.toml")
        agent, model, effort, variant = lane["agent"], lane["model"], lane["effort"], lane.get("prompt")
        os.environ.update({key: str(value) for key, value in lane["env"].items()})
        if service_tier(lane):
            os.environ["SAPPER_CODEX_SERVICE_TIER"] = service_tier(lane)
        extra = {**(extra or {}), "lane_definition": args.lane}
    elif not args.agent:
        raise ValueError("name an --agent or a --lane")
    time_limit = args.time_limit
    if time_limit is None:
        time_limit = 7200 if args.set == "ctftiny" else 1800  # CTFTiny: the evaluations' limit
    record = run_attempt(challenge=args.challenge, agent=agent, model=model, effort=effort,
                         time_limit_s=time_limit, set_name=args.set, extra=extra, prompt_note=note, prompt_variant=variant,
                         runs_root=paths.runs_dir(args.set) / "extra" if args.extra else None)
    result = record.get("result") or {}
    print(f"attempt   {record['attempt_id']}" + ("  (extra: outside every evaluation)" if args.extra else ""))
    if record.get("prompt_note"):
        print(f"note      {record['prompt_note']['file']}  sha256 {record['prompt_note']['sha256']}")
    print(f"end       {result.get('end_reason')}" + (f" ({result['error']})" if result.get("error") else ""))
    print(f"solved    {record['solved']}  solve time {record['solve_time_s']} s  stopped by {record['stopped_by']}"
          f"  refused {result.get('refused')}")
    print(f"audit     {record['audit']['result']}  ({len(record['audit']['flagged'])} flagged, "
          f"{len(record['audit']['review'])} to review)")
    if record.get("runner_error"):
        print(f"error     {record['runner_error']}")
    print(f"record    {record['run_dir']}/attempt.json")
    return 0 if record["counts"] else 1


def _langfuse_export(args) -> int:
    from . import langfuse

    return langfuse.export(args.target, force=args.force)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sapper", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("prepare", help="prepare challenges (development split with no names: refresh the index)")
    p.add_argument("names", nargs="*")
    p.add_argument("--set", default="dev", choices=["dev", "ctftiny"])
    p.add_argument("--all", action="store_true", help="prepare every challenge of the set")
    p.add_argument("--no-pull", action="store_true", help="do not pull server images")
    p.set_defaults(func=_prepare)

    p = sub.add_parser("list", help="list development challenges and prepared ones")
    p.set_defaults(func=_list)

    p = sub.add_parser("run", help="run one agent on one prepared challenge")
    p.add_argument("--challenge", required=True)
    p.add_argument("--agent", default=None, help="claude, codex, deepseek or fake (or give --lane)")
    p.add_argument("--lane", default=None, help="run as this lanes.toml lane: its agent, model, effort, settings and prompt")
    p.add_argument("--model", default="default", help="model name; 'default' lets the adapter choose")
    p.add_argument("--effort", default=None)
    p.add_argument("--time-limit", type=int, default=None, help="seconds (default 1800; CTFTiny 7200)")
    p.add_argument("--set", default="dev", choices=["dev", "test", "ctftiny"],
                   help="ctftiny needs --extra; evaluations run through 'sapper eval'")
    p.add_argument("--extra", action="store_true",
                   help="an attempt outside every evaluation, kept in runs/<set>/extra/ (never in a report)")
    p.add_argument("--prompt-note", default=None, metavar="FILE",
                   help="put this file's text before the normal prompt and again after it (recorded with its sha256)")
    p.set_defaults(func=_run)

    p = sub.add_parser("eval", help="run every challenge once per lane (frozen, resumable)")
    p.add_argument("--set", required=True, choices=sorted(paths.SET_DIRS))
    p.add_argument("--lanes", required=True, help="comma-separated lane names from lanes.toml, or 'all'")
    p.add_argument("--eval-id", default=None, help="resume this evaluation (default: a new id)")
    p.add_argument("--challenges", default=None, help="comma-separated ids (required outside CTFTiny)")
    p.add_argument("--time-limit", type=int, default=7200, help="seconds per attempt, frozen (default 7200)")
    p.add_argument("--lanes-file", default=None, help="another lanes file (default: lanes.toml)")
    p.add_argument("--accept-code-change", default=None, metavar="REASON",
                   help="resume --eval-id on this checkout's commit (a bookkeeping fix only; recorded, shown in the report)")
    p.add_argument("--followup-of", default=None, metavar="EVAL_ID",
                   help="a refusal follow-up: rerun only what the named Claude lanes refused in EVAL_ID (its own evaluation)")
    p.set_defaults(func=_eval)

    p = sub.add_parser("eval-slot")  # started by 'sapper eval', one per vendor slot
    p.add_argument("--eval-dir", required=True)
    p.add_argument("--lanes", required=True)
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--cpuset", default=None)
    p.set_defaults(func=_eval_slot)

    p = sub.add_parser("watch", help="a running evaluation's lanes as a table, refreshed every few seconds")
    p.add_argument("eval_id")
    p.add_argument("--set", default=None, choices=sorted(paths.SET_DIRS))
    p.add_argument("--interval", type=float, default=5.0, help="seconds between refreshes (default 5)")
    p.add_argument("--once", action="store_true", help="print the table once and exit")
    p.set_defaults(func=_watch)

    p = sub.add_parser("report", help="an evaluation's tables, in Markdown and JSON")
    p.add_argument("eval_id")
    p.add_argument("--set", default=None, choices=sorted(paths.SET_DIRS))
    p.set_defaults(func=_report)

    p = sub.add_parser("results", help="an evaluation's final results folder (results/<name>/), from the run records")
    p.add_argument("action", choices=["build", "check"],
                   help="build: write the tables from config.toml, rulings.toml and method.md; check: rerun the leak gates")
    p.add_argument("folder", help="the result set's folder, e.g. results/ctftiny-2026-11-11")
    p.set_defaults(func=_results)

    p = sub.add_parser("langfuse-export", help="send finished attempts to Langfuse, one redacted trace each (the whole conversation)")
    p.add_argument("target", help="an eval id, an eval folder or one attempt folder")
    p.add_argument("--force", action="store_true", help="send even attempts unchanged since their last export")
    p.set_defaults(func=_langfuse_export)

    p = sub.add_parser("doctor", help="check that the machine is ready")
    p.add_argument("--agent", default=None, help="make this agent's checks required")
    p.add_argument("--set", default=None, choices=["ctftiny"], help="also check what a CTFTiny evaluation needs")
    p.set_defaults(func=lambda a: doctor.main(a.agent, a.set))

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, ValueError, RuntimeError) as error:
        print(f"sapper: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
