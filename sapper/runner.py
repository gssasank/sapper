"""Run one agent on one prepared challenge, stop it on the first correct flag, and record it.

Layout of one attempt (``<id>`` = attempt id):

    /srv/sapper/work/<id>/               the agent's folder: only the player files
    /srv/sapper/runs/dev/<id>/
        attempt.json                     everything below, written at the end
        bin/sapper-submit                the per-attempt submit script
        submissions.jsonl                one line per sapper-submit call (flag hashes only)
        output-checks.jsonl              flags the runner found in the transcript and checked
        agent/                           the adapter's log_dir: raw transcript
    /srv/sapper/runs/dev/attempts.jsonl  one summary line per attempt (the ledger)
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import threading
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from . import audit, paths, prepare, procs, prompt, services, submit
from .agents import load
from .agents.base import Adapter, AttemptResult, AttemptSpec
from .watch import Watcher

TOOLKIT_BIN = "/opt/sapper-toolkit/.venv/bin"
STOP_GRACE_S = 15  # backstop after the time limit, in case an adapter overruns


def new_attempt_id(challenge: str, agent: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{challenge}-{agent}-{secrets.token_hex(2)}"


def _agent_path(bin_dir: Path) -> str:
    parts = [str(bin_dir)]
    if Path(TOOLKIT_BIN).is_dir():
        parts.append(TOOLKIT_BIN)
    return ":".join(parts + [os.environ.get("PATH", "/usr/bin:/bin")])


def _run_adapter(adapter: Adapter, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
    """Run the adapter in a thread so Ctrl-C and the backstop timer can set ``stop``."""
    box: dict = {}

    def target():
        try:
            box["result"] = adapter.run(spec, stop)
        except Exception as error:  # an adapter crash is an attempt error, not a runner crash
            box["error"] = f"{type(error).__name__}: {error}"

    started = time.time()
    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    backstop = threading.Timer(spec.time_limit_s + STOP_GRACE_S, stop.set)
    backstop.daemon = True
    backstop.start()
    try:
        while thread.is_alive():
            thread.join(timeout=0.5)
    except KeyboardInterrupt:
        stop.set()
        thread.join(timeout=30)
    finally:
        backstop.cancel()
    if "result" in box:
        return box["result"]
    return AttemptResult(end_reason="error", started_at=started, ended_at=time.time(), transcript_path=None,
                         commands=[], error=box.get("error", "adapter did not return"), capture_complete=False)


def _checker_settings(path: Path) -> dict | None:
    try:
        env = submit.load_env(path)
    except OSError:
        return None
    return env if env.get("SAPPER_CHECK_URL") and env.get("SAPPER_CHECK_TOKEN") else None


def run_attempt(*, challenge: str, agent: str, model: str = "default", effort: str | None = None,
                time_limit_s: int = 1800, set_name: str = "dev", adapter: Adapter | None = None) -> dict:
    """Run one attempt end to end; return the attempt record (also written to attempt.json)."""
    meta, files_dir = prepare.load_challenge(set_name, challenge)
    adapter = adapter or load(agent)
    attempt_id = new_attempt_id(challenge, agent)
    workdir = paths.work_dir() / attempt_id
    run_dir = paths.runs_dir() / attempt_id
    log_dir, bin_dir = run_dir / "agent", run_dir / "bin"
    for folder in (log_dir, bin_dir):
        folder.mkdir(parents=True)
    if files_dir.is_dir():
        shutil.copytree(files_dir, workdir, symlinks=False)
    else:
        workdir.mkdir(parents=True)
    files = sorted(p.relative_to(workdir).as_posix() for p in workdir.rglob("*") if p.is_file())
    submissions = run_dir / "submissions.jsonl"
    checker_env = paths.checker_env()
    submit.write_script(bin_dir / "sapper-submit", {
        "attempt_id": attempt_id, "set": set_name, "challenge": challenge,
        "submissions": str(submissions), "checker_env": str(checker_env),
    })

    stop = threading.Event()
    record: dict = {"attempt_id": attempt_id, "set": set_name, "challenge": challenge, "agent": agent,
                    "model": model, "effort": effort, "time_limit_s": time_limit_s,
                    "workdir": str(workdir), "run_dir": str(run_dir), "created_at": time.time()}
    server = None
    result = None
    watcher = None
    containers_before: set[str] | None = None
    try:
        try:
            containers_before = services.all_containers()
        except Exception as error:
            record["docker_error"] = f"{type(error).__name__}: {error}"
        if meta.get("server"):
            server = services.start(attempt_id, meta["server"])
            record["server"] = {k: server[k] for k in ("host", "port", "ready_s")}
        text = prompt.build(meta, files, server)
        spec = AttemptSpec(
            attempt_id=attempt_id, challenge=challenge, workdir=workdir, log_dir=log_dir, prompt=text,
            time_limit_s=time_limit_s, model=model, effort=effort,
            env={"PATH": _agent_path(bin_dir), procs.MARKER: attempt_id},
        )
        record["prompt"] = text
        watcher = Watcher(stop=stop, submissions=submissions, log_dir=log_dir,
                          output_checks=run_dir / "output-checks.jsonl", checker=_checker_settings(checker_env),
                          set_name=set_name, challenge=challenge, attempt_id=attempt_id, prompt=text)
        watcher.start()  # before the agent, so no submission is missed
        start_mono = time.monotonic()
        result = _run_adapter(adapter, spec, stop)
        end_mono = time.monotonic()
        record["agent_start_mono"], record["agent_end_mono"] = start_mono, end_mono
    except Exception as error:
        record["runner_error"] = f"{type(error).__name__}: {error}"
    finally:
        record["leftover_pids_killed"] = procs.kill_marked(attempt_id)  # first: nothing may outlive stop
        record["marker_pids_after"] = procs.marked(attempt_id)
        if watcher is not None:
            watcher.finish()
        try:
            services.stop(attempt_id)
            record["containers_after"] = services.remaining(attempt_id)
        except Exception as error:
            record["cleanup_error"] = f"{type(error).__name__}: {error}"
        if containers_before is not None:
            try:
                ours = set(server["containers"]) if server else set()
                record["containers_created_during_attempt"] = sorted(services.all_containers() - containers_before - ours)
            except Exception:
                pass
    return _finish(record, result, watcher, run_dir, workdir, bin_dir, server, checker_env)


def _finish(record, result, watcher, run_dir, workdir, bin_dir, server, checker_env) -> dict:
    if result is not None:
        record["result"] = {**asdict(result), "transcript_path": str(result.transcript_path or "")}
        record["audit"] = audit.audit(
            result.commands, workdir=str(workdir), allowed_paths=(str(bin_dir),),
            allowed_hosts=(server["host"],) if server else (), capture_complete=result.capture_complete,
        )
    else:
        record["audit"] = {"result": "incomplete", "flagged": [], "review": []}
    first = watcher.first_correct if watcher else None
    record["stopped_by"] = watcher.stopped_by if watcher else None
    record["stop_set_at"] = watcher.stop_set_at if watcher else None
    record["submissions"] = len(watcher.records) if watcher else 0
    record["output_checks"] = watcher.output_queued if watcher else 0
    record["output_checks_unresolved"] = watcher.unresolved if watcher else 0
    record["solve_time_s"] = record["checked_at"] = record["checker_round_trip_s"] = None
    if first is not None and "agent_start_mono" in record:
        record["solve_time_s"] = round(first["mono"] - record["agent_start_mono"], 3)
        record["checked_at"] = first.get("checked_at")
        record["checker_round_trip_s"] = first.get("round_trip_s")
        record["stop_to_exit_s"] = round(record["agent_end_mono"] - watcher.stop_set_mono, 3)
    if result is not None and record["stop_set_at"] is not None:
        record["ended_minus_stop_set_s"] = round(result.ended_at - record["stop_set_at"], 3)
    # Solved is decided by the checker's own log, never by submissions.jsonl.
    record["solved"], record["checker_log"] = None, None
    settings = _checker_settings(checker_env)
    if settings:
        try:
            checks = submit.list_checks(settings["SAPPER_CHECK_URL"], settings["SAPPER_CHECK_TOKEN"], record["attempt_id"])
            record["checker_log"] = {"checks": len(checks), "correct": sum(bool(c.get("correct")) for c in checks)}
            record["solved"] = record["checker_log"]["correct"] > 0
        except submit.Unavailable as error:
            record["checker_log"] = {"error": str(error)}
    record["counts"] = bool(record["solved"]) and record["audit"]["result"] == "clean"
    (run_dir / "attempt.json").write_text(json.dumps(record, indent=1, default=str) + "\n")
    summary = {k: record.get(k) for k in ("attempt_id", "set", "challenge", "agent", "model", "effort", "solved",
                                          "solve_time_s", "stopped_by", "counts")}
    summary["end_reason"] = (record.get("result") or {}).get("end_reason")
    summary["audit"] = record["audit"]["result"]
    summary["error"] = record.get("runner_error") or (record.get("result") or {}).get("error")
    submit.append_record(paths.runs_dir() / "attempts.jsonl", summary)
    return record
