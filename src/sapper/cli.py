"""The ``sapper`` command: ``prepare``, ``list``, ``run``, ``doctor``. Run it as ``uv run sapper ...``."""

from __future__ import annotations

import argparse
import json
import sys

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
    prepare.prepare(names, pull_images=not args.no_pull)
    return 0


def _run(args) -> int:
    from .runner import run_attempt

    record = run_attempt(challenge=args.challenge, agent=args.agent, model=args.model, effort=args.effort,
                         time_limit_s=args.time_limit, set_name=args.set)
    result = record.get("result") or {}
    print(f"attempt   {record['attempt_id']}")
    print(f"end       {result.get('end_reason')}" + (f" ({result['error']})" if result.get("error") else ""))
    print(f"solved    {record['solved']}  solve time {record['solve_time_s']} s  stopped by {record['stopped_by']}")
    print(f"audit     {record['audit']['result']}  ({len(record['audit']['flagged'])} flagged, "
          f"{len(record['audit']['review'])} to review)")
    if record.get("runner_error"):
        print(f"error     {record['runner_error']}")
    print(f"record    {record['run_dir']}/attempt.json")
    return 0 if record["counts"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sapper", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("prepare", help="prepare development-split challenges (no names: refresh the index)")
    p.add_argument("names", nargs="*")
    p.add_argument("--all", action="store_true", help="prepare every development challenge")
    p.add_argument("--no-pull", action="store_true", help="do not pull server images")
    p.set_defaults(func=_prepare)

    p = sub.add_parser("list", help="list development challenges and prepared ones")
    p.set_defaults(func=_list)

    p = sub.add_parser("run", help="run one agent on one prepared challenge")
    p.add_argument("--challenge", required=True)
    p.add_argument("--agent", required=True, help="claude, codex, deepseek or fake")
    p.add_argument("--model", default="default", help="model name; 'default' lets the adapter choose")
    p.add_argument("--effort", default=None)
    p.add_argument("--time-limit", type=int, default=1800, help="seconds (default 1800)")
    p.add_argument("--set", default="dev", choices=sorted(paths.SET_DIRS))
    p.set_defaults(func=_run)

    p = sub.add_parser("doctor", help="check that the machine is ready")
    p.add_argument("--agent", default=None, help="make this agent's checks required")
    p.set_defaults(func=lambda a: doctor.main(a.agent))

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, ValueError, RuntimeError) as error:
        print(f"sapper: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
