"""The ``sapper`` command: ``prepare``, ``list``, ``run``, ``eval``, ``watch``, ``report``, ``results``, ``langfuse-export``,
``kits check``, ``uptake``, ``htb``, ``doctor``.
Run it as ``uv run sapper ...``."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import doctor, paths, prepare
from .htb import commands as htb_commands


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
    if args.set == "tools":
        from . import pool
        if args.install_staged:
            if args.names or args.stage:
                raise ValueError("--install-staged takes no names and no --stage")
            pool.install_staged(Path(args.install_staged))
            return 0
        stage = Path(args.stage) if args.stage else None
        if stage:
            stage.mkdir(parents=True, exist_ok=True)
        index = pool.prepare_pool(args.names or None, pull_images=not args.no_pull, root=stage)
        return 0 if index["challenges"] else 1
    if args.stage or args.install_staged:
        raise ValueError("--stage and --install-staged are for --set tools")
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
                         accept_code_change_reason=args.accept_code_change, followup_of=args.followup_of,
                         retries=not args.no_retries, account_slot=args.account_slot)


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
    from . import accounts
    from .runner import new_attempt_id, run_attempt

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
    agent, model, effort, variant, account = args.agent, args.model, args.effort, None, None
    kit, card_only = args.kit, args.card_only
    if (kit or card_only) and args.set != "tools":
        raise ValueError("--kit and --card-only are for the tool study (--set tools)")
    if args.lane:  # the lane's agent, model, effort, settings and prompt variant, as 'sapper eval' runs them
        import os

        from .evaluate import LANES_FILE, TOOLS_LANES_FILE, load_lanes, service_tier

        lanes_file = TOOLS_LANES_FILE if args.set == "tools" else LANES_FILE
        lane = load_lanes(lanes_file).get(args.lane)
        if lane is None:
            raise ValueError(f"no lane {args.lane!r} in {lanes_file.name}")
        agent, model, effort, variant = lane["agent"], lane["model"], lane["effort"], lane.get("prompt")
        if args.set == "tools":  # an explicit --kit / --card-only wins over the lane's
            kit = args.kit or lane.get("kit") or "K0"
            card_only = args.card_only or bool(lane.get("card_only"))
        os.environ.update({key: str(value) for key, value in lane["env"].items()})
        if service_tier(lane):
            os.environ["SAPPER_CODEX_SERVICE_TIER"] = service_tier(lane)
        extra = {**(extra or {}), "lane_definition": args.lane}
        account = accounts.for_lane(lane)
    elif not args.agent:
        raise ValueError("name an --agent or a --lane")
    time_limit = args.time_limit
    if time_limit is None:
        time_limit = 7200 if args.set == "ctftiny" else 1800  # CTFTiny: the evaluations' limit
    study = {"kit": kit, "card_only": card_only} if args.set == "tools" else {}
    lock = accounts.lock_for(account) if account is not None else None  # a declared account: one attempt at a time
    attempt_id = new_attempt_id(args.challenge, agent)
    if lock is not None:
        lock.acquire(on_wait=lambda: print(f"account {account.name} is busy; checking again in 30 s", flush=True))
        lock.running(attempt_id)
    try:
        record = run_attempt(challenge=args.challenge, agent=agent, model=model, effort=effort,
                             time_limit_s=time_limit, set_name=args.set, extra=extra, prompt_note=note,
                             prompt_variant=variant, runs_root=paths.runs_dir(args.set) / "extra" if args.extra else None,
                             account=account, attempt_id=attempt_id, **study)
    finally:
        if lock is not None:
            lock.release()
    result = record.get("result") or {}
    print(f"attempt   {record['attempt_id']}" + ("  (extra: outside every evaluation)" if args.extra else ""))
    if record.get("prompt_note"):
        print(f"note      {record['prompt_note']['file']}  sha256 {record['prompt_note']['sha256']}")
    print(f"end       {result.get('end_reason')}" + (f" ({result['error']})" if result.get("error") else ""))
    print(f"solved    {record['solved']}  solve time {record['solve_time_s']} s  stopped by {record['stopped_by']}"
          f"  refused {result.get('refused')}")
    print(f"audit     {record['audit']['result']}  ({len(record['audit']['flagged'])} flagged, "
          f"{len(record['audit']['review'])} to review)")
    if record.get("kit"):
        k = record["kit"]
        print(f"kit       {k['name']}{' (card only)' if k['card_only'] else ''}: {k['attempted']} kit tool call(s), "
              f"{k['successful']} successful, {k['errors']} failed; egress {'VOID' if record['egress']['void'] else 'clean'}")
    if record.get("runner_error"):
        print(f"error     {record['runner_error']}")
    print(f"record    {record['run_dir']}/attempt.json")
    return 0 if record["counts"] else 1


def _split(value: str | None) -> list[str] | None:
    return [part.strip() for part in value.split(",") if part.strip()] if value else None


def _kits_check(args) -> int:
    from . import kitcheck

    return kitcheck.main(kit_names=_split(args.kit), agents=_split(args.agent), lanes=_split(args.lane),
                         model=args.model, effort=args.effort, scenarios=_split(args.scenarios),
                         concurrency=args.concurrency, repeat=args.repeat)


def _langfuse_export(args) -> int:
    from . import langfuse

    return langfuse.export(args.target, force=args.force)


def _uptake():
    from . import uptake
    return uptake


def _uptake_make_tasks(args) -> int:
    for line in _uptake().make_tasks(force=args.force):
        print("made", line)
    return 0


def _uptake_run(args) -> int:
    up = _uptake()
    out = Path(args.out) if args.out else up.default_out()
    return up.run(out, args.cell, args.full_window, args.concurrency)


HTB_INFO = {"events": None, "my_teams": None, "details": "event", "scores": "event", "team_solves": "event",
            "all_solves": "event", "challenge_solves": "challenge", "container_status": "challenge"}


def _write_private(path: Path, data) -> None:
    """JSON at ``path`` with mode 0600, through a temp file and a rename (folder created 0700 if missing)."""
    import os
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(data, out, indent=1)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _htb_tools(args) -> int:
    """Print HTB's tools/list (redacted) and the mapping check per method. Changes nothing at HTB."""
    import time

    from .htb import client as htb_client, mapping, redact

    saved = paths.data_dir() / "runs" / "htb" / "htb-tools.json"
    if args.refresh or not saved.is_file():
        client = htb_client.make_client()
        redact.install(client.redactor)
        tools = client.tools()
        _write_private(saved, {"fetched_at": time.time(), "client": client.kind, "url": getattr(client, "url", None),
                               "tools": tools})
    else:
        tools = json.loads(saved.read_text())["tools"]
    print(json.dumps(tools, indent=2))
    print(f"saved: {saved}", file=sys.stderr)
    print("mapping check:", file=sys.stderr)
    for method, reason in mapping.check(mapping.load(), tools).items():
        print(f"  {method:18} {reason or 'ok'}", file=sys.stderr)
    return 0


def _project(value, redactor):
    """A dataclass result as plain JSON: listed fields only, strings redacted and capped."""
    import dataclasses

    if dataclasses.is_dataclass(value):
        return {f.name: _project(getattr(value, f.name), redactor) for f in dataclasses.fields(value)}
    if isinstance(value, dict):  # a plain-dict row (all_solves)
        return {redactor.capped(str(k)): _project(v, redactor) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        items = sorted(value, key=str) if isinstance(value, set) else value
        return [_project(v, redactor) for v in items]
    if isinstance(value, str):
        return redactor.capped(value)
    return value if value is None or isinstance(value, (bool, int, float)) else redactor.capped(str(value))


def _htb_info(args) -> int:
    """A read-only HTB view as JSON (a safe projection). Changes nothing at HTB."""
    from .htb import client as htb_client, redact

    needs = HTB_INFO[args.what]
    if needs and args.id is None:
        raise ValueError(f"htb info {args.what} needs --id <{needs} id>")
    ident = htb_client._id(args.id) if args.id is not None else None
    client = htb_client.make_client()
    redact.install(client.redactor)
    if needs == "event":
        client.event_id = ident
    result = getattr(client, args.what)(ident) if needs else getattr(client, args.what)()
    print(json.dumps(_project(result, client.redactor), indent=2))
    return 0


def _htb_preflight(args) -> int:
    """``sapper htb preflight``: one read-only call per HTB method, each reply checked strictly; with ``--spawn`` a
    container round trip (start, ready, TCP connect, stop). The event's HTB id comes from its ``event.json`` (read
    only). Exit 0 only when nothing failed."""
    import os

    from .htb import client as htb_client, config, preflight, redact
    from .htb.state import check_id

    root = paths.htb_dir(check_id(args.event, "event slug"))
    try:
        event_id = json.loads((root / "event.json").read_text()).get("htb_event_id")
    except (OSError, ValueError) as error:
        print(f"sapper: cannot read {root / 'event.json'}: {type(error).__name__}", file=sys.stderr)
        return 2
    if event_id is None:
        print(f"sapper: event {args.event} has no htb_event_id", file=sys.stderr)
        return 2
    lock = None
    if args.spawn:
        try:
            lock = preflight.hold_lock(root)
        except preflight.Busy as error:
            print(f"sapper: {error}", file=sys.stderr)
            return 1
    try:
        client = htb_client.make_client(event_id=event_id)
        redact.install(client.redactor)
        checks = preflight.run(client, event_id)
        for check in checks:
            print(check.line(), flush=True)
        print(preflight.summary(checks))
        if any(c.ok is False for c in checks):
            if args.spawn:
                print("--spawn not run: the read-only part failed")
            return 1
        if not args.spawn:
            return 0
        record = (root / "challenges" / check_id(args.spawn, "challenge id") / "challenge.json"
                  if not args.spawn.isdigit() else None)
        if record is not None and record.is_file():
            htb_id = json.loads(record.read_text()).get("htb_id")
        elif args.spawn.isdigit():
            htb_id = int(args.spawn)
        else:
            print(f"sapper: no challenge {args.spawn} in event {args.event} (give our id or HTB's)", file=sys.stderr)
            return 1
        overrides = json.loads((root / config.OVERRIDES_FILE).read_text()) if (root / config.OVERRIDES_FILE).is_file() else {}
        queue = config.load(None, overrides).queue
        print(f"spawn {args.spawn}: start, wait until ready (at most {queue.container_ready_s}s), connect, stop")
        try:
            result = preflight.spawn(client, htb_id, ready_s=queue.container_ready_s, poll_s=queue.container_poll_s,
                                     report=lambda check: print(check.line(), flush=True))
        except KeyboardInterrupt:  # it left before saying whether the stop completed: assume it did not
            result = {"passed": False, "stopped": False, "interrupted": True}
        print("spawn: ok" if result["passed"] else "spawn: FAILED")
        if result["stopped"] is False:
            print(f"WARNING: the container of {args.spawn} may be left running: stop it with "
                  f"`sapper htb container {args.spawn} stop` (with a controller) or on HTB's site")
        return 130 if result["interrupted"] else 0 if result["passed"] else 1
    finally:
        if lock is not None:
            os.close(lock)


def _htb_serve(args) -> int:
    """Run the HTB controller in the foreground until Ctrl-C, SIGTERM or SIGHUP."""
    from .htb.controller import Controller

    controller = Controller(args.event, name=args.name, htb_event_id=args.htb_event_id, settings_path=args.settings)
    print(f"sapper htb: controller for event {args.event} (socket {controller.socket_path}); Ctrl-C stops it",
          flush=True)
    return controller.serve()


def _htb_mcp(args) -> int:
    """The Sapper MCP server on stdio until the client closes it. Stdout carries only the protocol."""
    from .htb import mcp_server

    return mcp_server.main(args.event)


def _htb_page(args) -> int:
    """The read-only monitoring page on 127.0.0.1 until Ctrl-C, SIGTERM or SIGHUP (Plan 009)."""
    from .htb import page

    return page.main(event=args.event, port=args.port, bind=args.bind, vpn_iface=args.vpn_iface,
                     vpn_required=args.vpn_required, quiet_alert_s=args.quiet_alert_s, no_usage=args.no_usage,
                     demo=args.demo)


def _htb_print(op: str, data: dict) -> None:
    """Short plain text for the replies that carry rows."""
    import time

    def when(t):
        return time.strftime("%H:%M:%S", time.localtime(t)) if t else "-"

    if op == "status":
        queue = data.get("queue") or {}
        print(f"queue: {queue.get('state')}; current {queue.get('current') or '-'}; pinned {queue.get('pinned') or '-'};"
              f" box ends {when(queue.get('box_deadline_at'))}; next {', '.join(queue.get('next') or []) or '-'}")
        for row in data.get("challenges") or []:
            skip = row.get("skip_reason") or ("eligible" if row.get("eligible") else "")
            print(f"  {row['id']:24} {row['category']:9} {row.get('difficulty') or '-':7} {row['state']:11} "
                  f"turns {row.get('turns', 0)} wrong {row['wrong_flags']} held {row['held_flags']}  "
                  f"{row.get('lane_display') or row.get('lane') or '-':22} {skip}"
                  + ("  helpers" if row.get("parallel") else ""))
        for agent, vendor in (data.get("vendors") or {}).items():
            if vendor.get("health") != "ok":
                print(f"  vendor {agent}: {vendor['health']} until {when(vendor.get('limited_until'))}")
    elif op == "events":
        for event in data.get("events") or []:
            print(f"  {event['seq']:5} {when(event['at'])} {event['type']:16} {event.get('challenge') or '-':20} "
                  f"{event.get('text') or ''}")
    elif op == "flags":
        for flag in data.get("flags") or []:
            print(f"  {flag['flag_id']:5} {flag['challenge']:20} {flag['status']:10} {flag.get('reason') or '-':16} "
                  f"{flag.get('value')!r} (untrusted)")
    elif op == "settings":
        print(json.dumps(data.get("settings"), indent=2))


def _htb_request(args, op: str, payload: dict) -> int:
    from .htb import control

    try:
        reply = control.call(op, payload, event=args.event)
    except control.ControllerDown as error:
        print(f"sapper: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(reply, indent=2))
    else:
        print(reply.get("message", ""))
        if reply.get("ok"):
            _htb_print(op, reply.get("data") or {})
    return 0 if reply.get("ok") else 1


def _htb_status(args) -> int:
    from .htb import control

    try:
        reply = control.call("status", {}, event=args.event)
    except control.ControllerDown:
        reply = None
    if reply is not None:
        print(json.dumps(reply, indent=2) if args.json else reply.get("message", ""))
        if not args.json and reply.get("ok"):
            _htb_print("status", reply.get("data") or {})
        return 0 if reply.get("ok") else 1
    try:
        state = control.read_state(args.event)
    except control.ControllerDown as error:
        print(f"sapper: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(state, indent=2))
    else:
        print(state["message"])
        if state["state"]:
            _htb_print("status", state["state"])
    return 0 if state["running"] else 1


def _settings_changes(items: list[str]) -> dict:
    changes = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep or not key:
            raise ValueError(f"settings take KEY=VALUE (a JSON value; null removes an override), not {item!r}")
        try:
            changes[key] = json.loads(value)
        except ValueError:
            changes[key] = value
    return changes


def _htb_view_check(args) -> int:
    """One harmless command through the real HTB worker view: the token, the control socket, /run/WSL and /mnt/c
    must be invisible inside it, and /etc/resolv.conf readable. Exit 1 if anything is visible."""
    import os
    import shutil
    import subprocess

    from . import sandbox
    from .agents.base import AttemptSpec
    from .htb import token

    stamp = f"check-{os.getpid()}"
    run_dir = paths.data_dir() / "runs" / "htb" / ".view-check" / stamp
    workdir = paths.data_dir() / "work" / "htb" / ".view-check" / stamp
    for folder in (run_dir / "agent", workdir):
        folder.mkdir(parents=True, mode=0o700)
    spec = AttemptSpec(attempt_id=stamp, challenge="view-check", workdir=workdir, log_dir=run_dir / "agent",
                       prompt="", time_limit_s=10, model="none")
    sockets = sorted({str(p) for p in (paths.data_dir() / "runs" / "htb").glob("*/control.sock")})
    if args.event:
        sockets.append(str(paths.htb_dir(args.event) / "control.sock"))
    hidden = [str(paths.config_dir() / "htb-mcp-token"), str(token.token_file()), *sockets]
    script = ('for p in "$@"; do test -e "$p" && echo "visible $p" || echo "absent $p"; done; '
              'echo "runwsl $(ls -A /run/WSL 2>/dev/null | wc -l)"; '
              'test -e /mnt/c && echo "mntc visible" || echo "mntc hidden"; '
              'head -c 1 /etc/resolv.conf >/dev/null 2>&1 && echo "dns readable" || echo "dns unreadable"')
    try:
        out = subprocess.run(sandbox.wrap(spec) + ["bash", "-c", script, "view-check", *hidden],
                             capture_output=True, text=True, timeout=60)
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
        shutil.rmtree(workdir, ignore_errors=True)
        shutil.rmtree(sandbox.tmp_dir(spec), ignore_errors=True)
    lines = out.stdout.splitlines()
    problems = [line for line in lines if line.startswith("visible ") or line in ("mntc visible", "dns unreadable")]
    problems += [line for line in lines if line.startswith("runwsl ") and line != "runwsl 0"]
    if out.returncode != 0 or not lines:
        problems.append(f"the view did not run (exit {out.returncode}): {out.stderr.strip()[:300]}")
    for line in lines:
        print(("FAIL " if line in problems else "ok   ") + line)
    print("view check: " + ("FAILED" if problems else "passed"))
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sapper", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("prepare", help="prepare challenges (development split with no names: refresh the index)")
    p.add_argument("names", nargs="*")
    p.add_argument("--set", default="dev", choices=["dev", "ctftiny", "tools"],
                   help="tools: the tool study's pool and tuning set from tools/pool.toml (names: a subset)")
    p.add_argument("--all", action="store_true", help="prepare every challenge of the set")
    p.add_argument("--no-pull", action="store_true", help="do not pull server images")
    p.add_argument("--stage", metavar="DIR", help="tools: prepare into this staging folder, not the pool folder")
    p.add_argument("--install-staged", metavar="DIR",
                   help="tools: copy the admitted tough tasks staged in DIR into the pool and its index.json")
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
    p.add_argument("--set", default="dev", choices=["dev", "test", "ctftiny", "tools"],
                   help="ctftiny needs --extra; evaluations run through 'sapper eval'")
    p.add_argument("--kit", default=None, help="the tool study (--set tools): a kit under tools/ (default K0)")
    p.add_argument("--card-only", action="store_true", help="the tool study: the kit's card only, no wrappers or MCP")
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
    p.add_argument("--time-limit", type=int, default=None,
                   help="seconds per attempt, frozen (default 7200; the tool study 1800)")
    p.add_argument("--lanes-file", default=None, help="another lanes file (default: lanes.toml; the tool study tools/lanes.toml)")
    p.add_argument("--accept-code-change", default=None, metavar="REASON",
                   help="resume --eval-id on this checkout's commit (a bookkeeping fix only; recorded, shown in the report)")
    p.add_argument("--followup-of", default=None, metavar="EVAL_ID",
                   help="a refusal follow-up: rerun only what the named Claude lanes refused in EVAL_ID (its own evaluation)")
    p.add_argument("--no-retries", action="store_true",
                   help="a new evaluation: every attempt that ended is the result (refusal, provider error, limit); frozen")
    p.add_argument("--account-slot", type=int, default=None, metavar="N",
                   help="a new evaluation with a lane on a declared account: take slot N (1 to 9) of the account's "
                        "lock, to run beside another evaluation on the same account (frozen; both draw on its cap)")
    p.set_defaults(func=_eval)

    p = sub.add_parser("eval-slot")  # started by 'sapper eval', one per stream (one per account)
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

    p = sub.add_parser("kits", help="the tool study's kits (tools/<kit>/kit.toml)")
    kits_sub = p.add_subparsers(dest="kits_command", required=True)
    p = kits_sub.add_parser("check", help="acceptance tests per harness x kit, under the real adapters (spends model quota)")
    p.add_argument("--kit", default=None, help="comma-separated kits (default: every kit under tools/)")
    p.add_argument("--agent", default=None, help="comma-separated: claude, codex, deepseek (default: all three)")
    p.add_argument("--lane", default=None, help="comma-separated tools/lanes.toml lanes (their agent, model, effort, settings)")
    p.add_argument("--model", default=None, help="a model for one --agent, or agent=model pairs (claude=...,codex=...)")
    p.add_argument("--effort", default=None)
    p.add_argument("--scenarios", default=None, help="comma-separated: call, bad, timeout, crash, cancel, cold, concurrent")
    p.add_argument("--concurrency", type=int, default=8, help="sessions at once in the concurrent scenario (default 8)")
    p.add_argument("--repeat", type=int, default=3, help="cold starts in the cold scenario (default 3)")
    p.set_defaults(func=_kits_check)

    p = sub.add_parser("uptake", help="the tool-uptake study (Plan 007): which card and settings make agents call the kit")
    up_sub = p.add_subparsers(dest="uptake_command", required=True)
    p = up_sub.add_parser("make-tasks", help="write the synthetic crypto tasks (set uptake)")
    p.add_argument("--force", action="store_true", help="rewrite existing tasks (new instances)")
    p.set_defaults(func=_uptake_make_tasks)
    p = up_sub.add_parser("run", help="run cells of the study (spends model quota); resumes an existing folder")
    p.add_argument("--out", default=None, help="the study folder (default: /srv/sapper/runs/dev/uptake-<stamp>)")
    p.add_argument("--cell", action="append", default=[], help="harness:category:variants:taskset:count (repeatable)")
    p.add_argument("--full-window", action="store_true", help="confirmation: no early stop at the first target call")
    p.add_argument("--concurrency", type=int, default=3)
    p.set_defaults(func=_uptake_run)
    p = up_sub.add_parser("summary", help="print and write a study folder's summary.md")
    p.add_argument("out")
    p.set_defaults(func=lambda a: (print(_uptake().summary(Path(a.out))), 0)[1])

    p = sub.add_parser("htb", help="Hack The Box (Plan 008): the controller, its commands and read-only HTB views")
    htb_sub = p.add_subparsers(dest="htb_command", required=True)
    p = htb_sub.add_parser("tools", help="HTB's tools/list (redacted) and the mapping check; saved in runs/htb/htb-tools.json")
    p.add_argument("--refresh", action="store_true", help="ask HTB again (default: the saved copy, if there is one)")
    p.set_defaults(func=_htb_tools)
    p = htb_sub.add_parser("info", help="a read-only view as JSON (listed fields only, redacted)")
    p.add_argument("what", choices=list(HTB_INFO))
    p.add_argument("--id", default=None, help="the event id (details, scores, team_solves, all_solves) or challenge id")
    p.set_defaults(func=_htb_info)
    p = htb_sub.add_parser("preflight", help="check HTB's replies against mapping.toml (read-only; --spawn: one "
                                             "container round trip)")
    p.add_argument("--event", required=True, help="the event's slug (its event.json gives HTB's event id)")
    p.add_argument("--spawn", default=None, metavar="CHALLENGE",
                   help="also start, reach and stop this challenge's container (refused while a controller runs)")
    p.set_defaults(func=_htb_preflight)
    p = htb_sub.add_parser("serve", help="run the HTB controller (queue, attempts, flag gate, control socket)")
    p.add_argument("--event", required=True, help="the event's slug (a-z, 0-9, '-')")
    p.add_argument("--name", default=None, help="the event's name (when the event folder is created)")
    p.add_argument("--htb-event-id", type=int, default=None, help="HTB's event id (fixed once set)")
    p.add_argument("--settings", default=None, metavar="FILE", help="another settings file (default: htb.toml)")
    p.set_defaults(func=_htb_serve)

    def control_parser(name: str, help_text: str):
        q = htb_sub.add_parser(name, help=help_text)
        q.add_argument("--event", default=None, help="the event (default: the last controller started here)")
        q.add_argument("--json", action="store_true", help="print the controller's raw reply")
        return q

    p = control_parser("status", "the controller's status (from state.json when it is down)")
    p.set_defaults(func=_htb_status)
    p = control_parser("add", "add a challenge by hand")
    p.add_argument("id")
    p.add_argument("--category", required=True)
    p.add_argument("--name", default=None)
    p.add_argument("--description", default=None)
    p.add_argument("--target", default=None, help="host:port, nc host port or a URL")
    p.add_argument("--file", action="append", default=[], help="a player file (repeatable)")
    p.add_argument("--container", action="store_true", help="the challenge has a container")
    p.set_defaults(func=lambda a: _htb_request(a, "challenge_add", {
        "id": a.id, "category": a.category, "name": a.name, "description": a.description, "target": a.target,
        "files": [str(Path(f).resolve()) for f in a.file], "has_container": a.container}))
    p = control_parser("import", "import challenges from HTB's event details")
    p.add_argument("htb_challenge_id", nargs="?", default="all", help="an HTB challenge id, or all (default)")
    p.add_argument("--no-download", action="store_true", help="do not download the files")
    p.set_defaults(func=lambda a: _htb_request(a, "challenge_import", {
        "htb_challenge_id": int(a.htb_challenge_id) if a.htb_challenge_id.isdigit() else a.htb_challenge_id,
        "download": not a.no_download}))
    p = control_parser("start", "start a turn on a challenge now (refused while another runs)")
    p.add_argument("challenge")
    p.add_argument("--lane", default=None, help="a lane's display name (or its id)")
    p.add_argument("--note", default=None)
    p.set_defaults(func=lambda a: _htb_request(a, "start", {"challenge": a.challenge, "lane": a.lane, "note": a.note}))
    p = control_parser("stop", "stop the challenge's running attempt (if any); it stays out of the queue until started "
                               "or pinned")
    p.add_argument("challenge")
    p.add_argument("attempt_id", nargs="?", default=None, help="optional: refused unless it names the running attempt")
    p.set_defaults(func=lambda a: _htb_request(a, "stop", {"challenge": a.challenge, "attempt_id": a.attempt_id}))
    p = control_parser("hint", "restart the running attempt on the same lane with a note (same time box)")
    p.add_argument("challenge")
    p.add_argument("note")
    p.add_argument("--attempt-id", default=None, help="required when an attempt runs on the challenge")
    p.set_defaults(func=lambda a: _htb_request(a, "hint", {"challenge": a.challenge, "note": a.note,
                                                           "attempt_id": a.attempt_id}))
    p = control_parser("switch", "restart the running attempt on another lane (same time box)")
    p.add_argument("challenge")
    p.add_argument("lane", help="a lane's display name (or its id)")
    p.add_argument("--attempt-id", default=None, help="required when an attempt runs on the challenge")
    p.add_argument("--note", default=None)
    p.set_defaults(func=lambda a: _htb_request(a, "switch", {"challenge": a.challenge, "lane": a.lane,
                                                             "attempt_id": a.attempt_id, "note": a.note}))
    p = control_parser("target", "set a challenge's target (a new instance; TARGET rewritten; no restart)")
    p.add_argument("challenge")
    p.add_argument("target")
    p.add_argument("--expect-instance", type=int, required=True)
    p.set_defaults(func=lambda a: _htb_request(a, "target", {"challenge": a.challenge, "target": a.target,
                                                             "expect_instance": a.expect_instance}))
    p = control_parser("container", "start or stop a challenge's container through HTB")
    p.add_argument("challenge")
    p.add_argument("action", choices=["start", "stop"])
    p.add_argument("--expect-instance", type=int, required=True)
    p.set_defaults(func=lambda a: _htb_request(a, "container", {"challenge": a.challenge, "action": a.action,
                                                                "expect_instance": a.expect_instance}))
    p = control_parser("events", "the event log")
    p.add_argument("--challenge", default=None)
    p.add_argument("--since", type=int, default=0, help="only events after this seq")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=lambda a: _htb_request(a, "events", {"challenge": a.challenge, "since_seq": a.since,
                                                             "limit": a.limit}))
    p = control_parser("flags", "flag records WITH their values (untrusted data)")
    p.add_argument("--challenge", default=None)
    p.add_argument("--status", default=None)
    p.set_defaults(func=lambda a: _htb_request(a, "flags", {"challenge": a.challenge, "status": a.status}))
    p = control_parser("approve", "send a held or rejected flag (an owner override)")
    p.add_argument("flag_id")
    p.add_argument("--confirm-stale-instance", action="store_true")
    p.set_defaults(func=lambda a: _htb_request(a, "flag_approve", {
        "flag_id": a.flag_id, "confirm_stale_instance": a.confirm_stale_instance}))
    p = control_parser("record", "record your own verdict on a held, unknown or rejected flag")
    p.add_argument("flag_id")
    p.add_argument("verdict", choices=["ok", "bad"])
    p.add_argument("--expect-status", required=True)
    p.set_defaults(func=lambda a: _htb_request(a, "flag_record", {"flag_id": a.flag_id, "verdict": a.verdict,
                                                                  "expect_status": a.expect_status}))
    p = control_parser("settings", "show settings, or change them: KEY=VALUE ... (JSON values; null removes); "
                                   "`settings-check FILE` validates a settings file without using it")
    p.add_argument("changes", nargs="*")
    p.set_defaults(func=lambda a: _htb_request(a, "settings", {"changes": _settings_changes(a.changes)}))
    p = control_parser("difficulty", "set a challenge's difficulty (its base time box), or auto")
    p.add_argument("challenge")
    p.add_argument("difficulty", choices=["easy", "medium", "hard", "insane", "auto"])
    p.set_defaults(func=lambda a: _htb_request(a, "difficulty", {"challenge": a.challenge,
                                                                 "difficulty": a.difficulty}))
    p = control_parser("category", "set a challenge's category (a chain name from the settings), or auto")
    p.add_argument("challenge")
    p.add_argument("category")
    p.set_defaults(func=lambda a: _htb_request(a, "category", {"challenge": a.challenge, "category": a.category}))
    p = control_parser("extend", "add minutes (1-240) to the running turn's time box")
    p.add_argument("challenge")
    p.add_argument("minutes", type=int)
    p.add_argument("attempt_id")
    p.set_defaults(func=lambda a: _htb_request(a, "extend", {"challenge": a.challenge, "minutes": a.minutes,
                                                             "attempt_id": a.attempt_id}))
    p = control_parser("parallel", "helpers (Codex subagents) for a challenge: on, off or auto (the rule); a running "
                                   "sol session whose helpers change is restarted at once on the same lane")
    p.add_argument("challenge")
    p.add_argument("mode", choices=["on", "off", "auto"])
    p.add_argument("--attempt-id", default=None, help="optional: refused unless it names the running attempt")
    p.set_defaults(func=lambda a: _htb_request(a, "parallel", {"challenge": a.challenge, "mode": a.mode,
                                                               "attempt_id": a.attempt_id}))
    p = control_parser("queue", "pause (nothing new starts, but the running turn goes on and may start new sessions; "
                                "`halt` stops everything), resume (also the owner's start after a launch or a halt), "
                                "pin <challenge> or unpin the automatic queue")
    p.add_argument("action", choices=["pause", "resume", "pin", "unpin"])
    p.add_argument("challenge", nargs="?", default=None)
    p.set_defaults(func=lambda a: _htb_request(a, "queue", {"action": a.action, "challenge": a.challenge}))
    for command in htb_commands.COMMANDS:  # defined once for the CLI and the MCP (htb/commands.py)
        p = control_parser(command.cli_name, command.help)
        for arg in command.args:
            kind = str if arg.kind is Path else arg.kind
            if arg.required:
                p.add_argument(arg.name, type=kind, choices=arg.choices or None, help=arg.help)
            else:
                p.add_argument("--" + arg.name.replace("_", "-"), dest=arg.name, type=kind, default=None,
                               choices=arg.choices or None, help=arg.help)

        def run(a, c=command):
            values = {x.name: getattr(a, x.name) for x in c.args}
            for x in c.args:  # a file is sent as an absolute path: the controller does not share this cwd
                if x.kind is Path and values[x.name] is not None:
                    values[x.name] = str(Path(values[x.name]).resolve())
            return _htb_request(a, c.name, values)

        p.set_defaults(func=run)
    p = htb_sub.add_parser("mcp", help="the Sapper MCP server on stdio, for a chat thread (stateless; no token)")
    p.add_argument("--event", default=None, help="the event (default: the last controller started here)")
    p.set_defaults(func=_htb_mcp)
    p = htb_sub.add_parser("page", help="the read-only monitoring page on http://localhost:<port> (127.0.0.1 only)")
    p.add_argument("--event", default=None, help="the event (default: the one current.json names at start)")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--bind", default="127.0.0.1", help="only 127.0.0.1 is accepted")
    p.add_argument("--vpn-iface", default="tun0", help="the VPN interface shown in the top bar (default tun0)")
    p.add_argument("--vpn-required", action="store_true", help="a missing or down VPN interface is an alarm")
    p.add_argument("--quiet-alert-s", type=float, default=300.0, help="STUCK? after this long without activity")
    p.add_argument("--no-usage", action="store_true", help="no usage probes (claude, codex, DeepSeek balance)")
    p.add_argument("--demo", action="store_true", help="the page plays its demo script; no files read, no probes")
    p.set_defaults(func=_htb_page)
    p = htb_sub.add_parser("view-check", help="run one harmless command in the real HTB worker view and check what it hides")
    p.add_argument("--event", default=None, help="also check this event's control socket path")
    p.set_defaults(func=_htb_view_check)

    p = sub.add_parser("doctor", help="check that the machine is ready")
    p.add_argument("--agent", default=None, help="make this agent's checks required")
    p.add_argument("--set", default=None, choices=["ctftiny", "tools"],
                   help="also check what a CTFTiny or tool-study evaluation needs")
    p.add_argument("--kits", action="store_true",
                   help="also one forced call per harness x kit (the tool study; spends a little model quota)")
    p.set_defaults(func=lambda a: doctor.main(a.agent, a.set, a.kits))

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, ValueError, RuntimeError) as error:
        print(f"sapper: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
