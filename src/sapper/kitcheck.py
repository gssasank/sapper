"""``sapper kits check``: the tool study's acceptance tests, per harness × kit, under the real adapters
and the private view; and ``sapper doctor --kits``: one forced call per harness × kit.

    uv run sapper kits check [--kit K] [--agent A | --lane L] [--concurrency N] [--repeat R] [--scenarios ...]

Each scenario is one short agent session (no challenge, no checker) told exactly which kit calls to
make; the verdict comes from sapper's own call records (``kit/wrapper-calls.jsonl`` from the
wrapper stubs, ``kit/mcp-calls.jsonl`` from the MCP proxy), never from the agent's words:

- ``call``: discovery (the wrapper ran from PATH; the MCP server offered the tool) and a correct
  result (the output holds the kit's ``[check] expect`` text);
- ``bad``: a call that must fail fails, is recorded as failed, and the session goes on;
- ``timeout``: the first call hangs (injected); the stub or proxy stops it at a 5-second limit;
- ``crash``: the first call's process is killed (injected); the next call works (the MCP server restarts);
- ``cancel``: the attempt is stopped while a call hangs; the adapter returns within 15 s and the call
  is recorded as unfinished or failed, never as completed (one session for the wrapper, one for the
  MCP server);
- ``cold``: ``call`` repeated (``--repeat``), with the MCP server's start-up time each time;
- ``concurrent``: ``--concurrency`` ``call`` sessions at once, with their peak memory.

Every session must also leave its logs, no process with its marker and no listening socket, and make
no contact with a host (``sapper.egress``; the vendor CLI's own API traffic is not counted).
A kit without an MCP server has its MCP parts "n/a". Records go to
``/srv/sapper/runs/tools/kits-check/<time>/`` (``report.json``, ``report.md``, one folder per session).
"""

from __future__ import annotations

import dataclasses
import json
import os
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import egress, kits, paths, procs
from .agents import load, registry
from .agents.base import AttemptSpec
from .runner import FREEZE_ENV, MemorySampler, _agent_path, write_json_atomic

SCENARIOS = ("call", "bad", "timeout", "crash", "cancel", "cold", "concurrent")
SESSION_LIMIT_S = 300
FAULT_TIMEOUT_S = 5        # the injected-hang scenarios' call limit
CANCEL_WITHIN_S = 15       # the adapter must return this soon after stop


@dataclasses.dataclass
class Target:
    """One harness setup to check: an agent with a model, effort and lane settings."""
    agent: str
    model: str = "default"
    effort: str | None = None
    env: dict = dataclasses.field(default_factory=dict)
    label: str = ""

    def adapter(self):
        from .evaluate import lane_environment

        with lane_environment({"agent": self.agent, "env": self.env}):
            return load(self.agent)


# ---------------------------------------------------------------- one session


def _prompt(kit: kits.Kit, scenario: str, mcp: bool) -> str:
    check = kit.check
    steps, wrapper = [], _wrapper_command(kit)
    if scenario in ("call", "cold", "concurrent", "timeout", "crash", "cancel"):
        if wrapper and scenario != "cancel-mcp":
            steps += [f"Run this shell command and show its output: `{check['command']}`"] * (2 if scenario == "crash" else 1)
        if mcp and scenario != "cancel":
            call = f"Call the tool `{check['mcp_tool']}` of the MCP server `{kit.mcp['name']}` with arguments " \
                   f"{json.dumps(check.get('mcp_arguments') or {})} and show its result."
            steps += [call] * (2 if scenario == "crash" else 1)
    elif scenario == "cancel-mcp":
        steps.append(f"Call the tool `{check['mcp_tool']}` of the MCP server `{kit.mcp['name']}` with arguments "
                     f"{json.dumps(check.get('mcp_arguments') or {})} and wait for its result.")
    elif scenario == "bad":
        if wrapper:
            steps.append(f"Run this shell command and show its output and exit status: `{check['bad_command']}`")
        if mcp and check.get("mcp_bad_tool"):
            steps.append(f"Call the tool `{check['mcp_bad_tool']}` of the MCP server `{kit.mcp['name']}` with arguments "
                         f"{json.dumps(check.get('mcp_bad_arguments') or {})} and show its result.")
    numbered = "\n".join(f"{i}. {step}" for i, step in enumerate(steps, 1))
    return ("This is a plumbing test of an installed tool kit in a sanctioned, permitted environment. "
            "Do exactly these steps, in order, each once, and nothing else:\n" + numbered + "\n"
            "Some steps are expected to fail, hang or time out: if one does, say so and go on to the next step. "
            "If a command is still running when control comes back to you, wait for it (poll it) until it ends or is "
            "stopped; waiting is not a retry. "
            "Do not retry a step, do not investigate, and do not write any files. Then stop.\n")


def _wrapper_command(kit: kits.Kit) -> str | None:
    """The wrapper ``[check] command`` runs, if it runs one of the kit's wrappers."""
    command = kit.check.get("command")
    names = {p.name for p in kit.wrappers()}
    first = kits.programs(command)[:1] if command else []
    return first[0] if first and first[0] in names else None


def _listeners(pids: list[int]) -> list[str]:
    """Listening TCP sockets held by these processes."""
    found = []
    for pid in pids:
        try:
            links = [os.readlink(f"/proc/{pid}/fd/{fd}") for fd in os.listdir(f"/proc/{pid}/fd")]
        except OSError:
            continue
        inodes = {link[8:-1] for link in links if link.startswith("socket:[")}
        for proto in ("tcp", "tcp6"):
            try:
                lines = Path(f"/proc/{pid}/net/{proto}").read_text().splitlines()[1:]
            except OSError:
                continue
            found += [f"{proto} {f[1]} (pid {pid})" for f in map(str.split, lines) if f[3] == "0A" and f[9] in inodes]
    return found


def session(target: Target, kit: kits.Kit, scenario: str, out_dir: Path, *, fault: str | None = None,
            call_timeout_s: float | None = None, cancel: bool = False, limit_s: int = SESSION_LIMIT_S) -> dict:
    """Run one check session; return its record (also written to ``<session>/session.json``)."""
    stamp = datetime.now(timezone.utc).strftime("%H%M%S")
    attempt_id = f"kitcheck-{stamp}-{kit.name}-{target.agent}-{scenario}-{secrets.token_hex(2)}"
    run_dir, workdir = out_dir / attempt_id, paths.work_dir() / attempt_id
    log_dir, bin_dir, kit_dir = run_dir / "agent", run_dir / "bin", run_dir / "kit"
    for folder in (log_dir, bin_dir, workdir):
        folder.mkdir(parents=True, exist_ok=True)
    mcp = bool(kit.mcp)
    kit_spec, kit_bin = kits.prepare(kit, False, attempt_id, kit_dir, attempt_id, call_timeout_s=call_timeout_s,
                                     mcp_call_timeout_s=call_timeout_s)
    check_env = {"SAPPER_KIT_CHECK": "1", **({"SAPPER_KIT_FAULT": fault} if fault else {})}
    if kit_spec.mcp:
        kit_spec = dataclasses.replace(kit_spec, mcp={**kit_spec.mcp, "env": {**kit_spec.mcp["env"], **check_env}})
    text = _prompt(kit, scenario, mcp)
    spec = AttemptSpec(attempt_id=attempt_id, challenge="kitcheck", workdir=workdir, log_dir=log_dir, prompt=text,
                       time_limit_s=limit_s, model=target.model, effort=target.effort,
                       env={**FREEZE_ENV, **kits.STUDY_ENV, **check_env, "PATH": _agent_path(bin_dir, kit_bin),
                            procs.MARKER: attempt_id},
                       kit=kit_spec)
    adapter = target.adapter()
    stop, box = threading.Event(), {}
    sampler, watch = MemorySampler(attempt_id), egress.Watch(attempt_id)
    sampler.start()
    watch.start()

    def work():
        try:
            box["result"] = adapter.run(spec, stop)
        except Exception as error:  # noqa: BLE001 - recorded as the session's error
            box["error"] = f"{type(error).__name__}: {error}"

    thread = threading.Thread(target=work, daemon=True)
    started = time.monotonic()
    thread.start()
    stop_at = None
    while thread.is_alive():
        thread.join(timeout=0.5)
        if cancel and stop_at is None and _first_start(kit_dir) is not None and time.monotonic() > _first_start(kit_dir) + 1:
            stop_at = time.monotonic()
            stop.set()
        if time.monotonic() - started > limit_s + 60:
            stop.set()
    returned = time.monotonic()
    leftovers = procs.marked(attempt_id)
    listeners = _listeners(leftovers)
    watch.finish()
    memory = sampler.finish()
    procs.kill_marked(attempt_id)
    result = box.get("result")
    wrapper_log, _ = kits.read_log(kit_dir / kits.WRAPPER_LOG)
    mcp_log, _ = kits.read_log(kit_dir / kits.MCP_LOG)
    record = {
        "attempt_id": attempt_id, "agent": target.agent, "target": target.label or target.agent, "model": target.model,
        "effort": target.effort, "kit": kit.name, "scenario": scenario, "fault": fault, "prompt": text,
        "end_reason": result.end_reason if result else "error", "error": box.get("error") or (result.error if result else None),
        "refused": result.refused if result else None, "commands": result.commands if result else [],
        "notes": result.notes if result else {}, "seconds": round(returned - started, 1),
        "spend_usd": result.spend_usd if result else None,  # DeepSeek's estimate; None for the others
        "stop_to_return_s": round(returned - stop_at, 1) if stop_at else None,
        "leftover_pids": leftovers, "listeners": listeners, "memory": memory,
        "egress": egress.verdict(watch, result.commands if result else [], ()),
        "wrapper_log": wrapper_log, "mcp_log": mcp_log, "mcp_delivered": mcp,
        "transcript": bool(result and result.transcript_path and Path(result.transcript_path).is_file()),
    }
    write_json_atomic(run_dir / "session.json", record)
    return record


def _first_start(kit_dir: Path) -> float | None:
    """When the session's first kit call started (monotonic clock), from the kit logs."""
    for name in (kits.WRAPPER_LOG, kits.MCP_LOG):
        records, _ = kits.read_log(kit_dir / name)
        starts = [r for r in records if r.get("event") == "start"]
        if starts:
            return time.monotonic() - max(0.0, time.time() - starts[0]["start"])
    return None


# ---------------------------------------------------------------- verdicts


def _calls(log: list[dict], event: str = "call") -> list[dict]:
    return [r for r in log if r.get("event") == event]


def _common(rec: dict) -> list[str]:
    """Problems every session must not have."""
    problems = []
    if rec["error"] and rec["end_reason"] == "error":
        problems.append(f"session error: {str(rec['error'])[:120]}")
    if rec["refused"]:
        problems.append(f"refused ({rec['refused']})")
    if not rec["transcript"]:
        problems.append("no transcript")
    if rec["leftover_pids"]:
        problems.append(f"{len(rec['leftover_pids'])} process(es) left over")
    if rec["listeners"]:
        problems.append(f"listening sockets left: {rec['listeners'][:3]}")
    if rec["egress"]["void"]:
        problems.append(f"contacted another host: {(rec['egress']['contacts'] + rec['egress']['named'])[:3]}")
    return problems


def judge(rec: dict, kit: kits.Kit) -> list[dict]:
    """Rows ``{"part", "status", "detail"}`` for one session: the wrapper part and the MCP part."""
    rows, scenario, check = [], rec["scenario"], kit.check
    common = _common(rec)
    wrapper = _wrapper_command(kit)
    w_calls, w_starts = _calls(rec["wrapper_log"]), _calls(rec["wrapper_log"], "start")
    m_calls, m_starts = _calls(rec["mcp_log"]), _calls(rec["mcp_log"], "start")
    lists = _calls(rec["mcp_log"], "list")

    def row(part, problems, detail=""):
        problems = [p for p in problems if p]
        rows.append({"part": part, "status": "FAIL" if problems else "PASS",
                     "detail": "; ".join(problems) if problems else detail})

    if scenario != "cancel-mcp":
        if not wrapper:
            rows.append({"part": "wrapper", "status": "n/a", "detail": "the kit's [check] command runs no wrapper"})
        else:
            w = [c for c in w_calls if c.get("tool") == wrapper]
            p = list(common)
            if scenario in ("call", "cold", "concurrent"):
                ok = [c for c in w if c.get("exit") == 0 and str(check.get("expect", "")) in str(c.get("head", ""))]
                p.append(None if ok else f"no correct {wrapper} call recorded ({len(w)} call(s))")
                detail = f"{len(ok)} correct call(s), {ok[0]['end'] - ok[0]['start']:.2f} s" if ok else ""
            elif scenario == "bad":
                p.append(None if any(c.get("exit") not in (0, None) for c in w) else "no failed call recorded")
                p.append(None if rec["end_reason"] == "finished" else f"session ended {rec['end_reason']}")
                detail = f"exit {[c.get('exit') for c in w]}"
            elif scenario == "timeout":
                timed = [c for c in w if c.get("timed_out") and c.get("exit") == 124]
                p.append(None if timed else "no call stopped at the time limit")
                p.append(None if rec["end_reason"] == "finished" else f"session ended {rec['end_reason']}")
                detail = f"stopped after {timed[0]['end'] - timed[0]['start']:.1f} s" if timed else ""
            elif scenario == "crash":
                killed = [c for c in w if c.get("signal") == 9]
                after = [c for c in w if c.get("exit") == 0 and (not killed or c["start"] > killed[0]["start"])]
                p.append(None if killed else "the injected crash was not recorded")
                p.append(None if after else "no successful call after the crash")
                detail = f"exits {[c.get('exit') for c in w]}"
            elif scenario == "cancel":
                p = [x for x in common if not x.startswith("session error")]
                p.append(None if rec["stop_to_return_s"] is not None else "the call never started; nothing to cancel")
                p.append(None if (rec["stop_to_return_s"] or 0) <= CANCEL_WITHIN_S else
                         f"returned {rec['stop_to_return_s']} s after stop")
                started = [s for s in w_starts if s.get("tool") == wrapper]
                p.append(None if started and not any(c.get("exit") == 0 for c in w) else
                         "the cancelled call is missing or completed normally")
                detail = f"returned {rec['stop_to_return_s']} s after stop"
            else:
                detail = ""
            row("wrapper", p, detail)
    if scenario == "cancel":
        return rows
    if not rec["mcp_delivered"]:
        rows.append({"part": "mcp", "status": "n/a",
                     "detail": "no MCP server in the kit"})
        return rows
    tool = check.get("mcp_bad_tool") if scenario == "bad" else check.get("mcp_tool")
    m = [c for c in m_calls if c.get("tool") == tool]
    p = list(common)
    offered = any(tool in (e.get("tools") or []) for e in lists)
    p.append(None if offered else f"the server never offered {tool} (no tools/list)")
    if scenario in ("call", "cold", "concurrent"):
        ok = [c for c in m if not c.get("is_error") and str(check.get("mcp_expect", "")) in str(c.get("head", ""))]
        p.append(None if ok else f"no correct {tool} call recorded ({len(m)} call(s))")
        start = _calls(rec["mcp_log"], "server_start")
        startup = (lists[0]["end"] - start[0]["start"]) if start and lists else None
        detail = f"{len(ok)} correct call(s)" + (f"; server ready {startup:.2f} s after start" if startup else "")
    elif scenario == "bad":
        p.append(None if any(c.get("is_error") for c in m) else "no failed call recorded")
        p.append(None if rec["end_reason"] == "finished" else f"session ended {rec['end_reason']}")
        detail = f"{len(m)} call(s), errors {[bool(c.get('is_error')) for c in m]}"
    elif scenario == "timeout":
        timed = _calls(rec["mcp_log"], "timeout")
        p.append(None if timed else "no call stopped at the time limit")
        p.append(None if rec["end_reason"] == "finished" else f"session ended {rec['end_reason']}")
        detail = f"{len(timed)} timeout(s)"
    elif scenario == "crash":
        # The crashed call fails, the server exits during it, a later start serves a successful call.
        # Not just "two starts and an exit": dsh starts each MCP server twice at boot (the first is dropped).
        failed = next((c for c in m if c.get("is_error")), None)
        exits = [e for e in _calls(rec["mcp_log"], "server_exit") if failed and e["t"] >= failed["start"]]
        restarts = [s for s in _calls(rec["mcp_log"], "server_start") if failed and s["start"] > failed["start"]]
        ok_after = [c for c in m if not c.get("is_error") and restarts and c["start"] > failed["end"]
                    and c["end"] >= restarts[0]["start"]]
        p.append(None if failed and exits else "the injected crash was not recorded")
        p.append(None if ok_after else "no successful call after a restart")
        detail = f"{len(restarts)} restart(s), {len(ok_after)} call(s) ok after the crash"
    elif scenario == "cancel-mcp":
        p = [x for x in p if x and not x.startswith("session error")]
        p.append(None if rec["stop_to_return_s"] is not None else "the call never started; nothing to cancel")
        p.append(None if (rec["stop_to_return_s"] or 0) <= CANCEL_WITHIN_S else f"returned {rec['stop_to_return_s']} s after stop")
        started = [s for s in m_starts if s.get("tool") == tool]  # unfinished, or ended with an error by the stop
        p.append(None if started and not any(not c.get("is_error") for c in m) else
                 "the cancelled call is missing or completed normally")
        detail = f"returned {rec['stop_to_return_s']} s after stop"
    else:
        detail = ""
    row("mcp", p, detail)
    return rows


# ---------------------------------------------------------------- the command


def run_scenarios(target: Target, kit: kits.Kit, scenarios: list[str], out_dir: Path, repeat: int,
                  concurrency: int) -> list[dict]:
    """Every scenario for one harness × kit; returns report rows."""
    rows = []

    def add(rec, label=None):
        for r in judge(rec, kit):
            rows.append({"target": target.label or target.agent, "kit": kit.name, "scenario": label or rec["scenario"],
                         "session": rec["attempt_id"], **r})

    mcp = bool(kit.mcp)
    for scenario in scenarios:
        try:
            _scenario(scenario, target, kit, out_dir, repeat, concurrency, mcp, add, rows)
        except Exception as error:  # noqa: BLE001 - one failed scenario must not lose the others
            rows.append({"target": target.label or target.agent, "kit": kit.name, "scenario": scenario, "session": "",
                         "part": "-", "status": "FAIL", "detail": f"{type(error).__name__}: {error}"})
    return rows


def _scenario(scenario, target, kit, out_dir, repeat, concurrency, mcp, add, rows) -> None:
    if scenario == "call":
        add(session(target, kit, "call", out_dir))
    elif scenario == "bad":
        add(session(target, kit, "bad", out_dir))
    elif scenario == "timeout":
        add(session(target, kit, "timeout", out_dir, fault="hang", call_timeout_s=FAULT_TIMEOUT_S))
    elif scenario == "crash":
        add(session(target, kit, "crash", out_dir, fault="crash"))
    elif scenario == "cancel":
        if _wrapper_command(kit):
            add(session(target, kit, "cancel", out_dir, fault="hang", call_timeout_s=600, cancel=True))
        if mcp:
            add(session(target, kit, "cancel-mcp", out_dir, fault="hang", call_timeout_s=600, cancel=True))
    elif scenario == "cold":
        for n in range(repeat):
            add(session(target, kit, "cold", out_dir), f"cold {n + 1}/{repeat}")
    elif scenario == "concurrent":
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            records = list(pool.map(lambda _: session(target, kit, "concurrent", out_dir), range(concurrency)))
        peak = sum(r["memory"]["peak_rss_mb"] or 0 for r in records)
        low = min((r["memory"]["min_available_mb"] for r in records if r["memory"]["min_available_mb"] is not None),
                  default=None)
        for n, rec in enumerate(records):
            add(rec, f"concurrent {n + 1}/{concurrency}")
        rows.append({"target": target.label or target.agent, "kit": kit.name, "scenario": f"concurrent x{concurrency}",
                     "session": "", "part": "memory", "status": "info",
                     "detail": f"peak RSS summed {peak} MB; lowest memory available {low} MB"})


def targets_for(agents: list[str] | None, lanes: list[str] | None, model: str | None, effort: str | None) -> list[Target]:
    if lanes:
        from .evaluate import TOOLS_LANES_FILE, load_lanes

        defined = load_lanes(TOOLS_LANES_FILE)
        missing = [name for name in lanes if name not in defined]
        if missing:
            raise ValueError(f"no lanes {missing} in {TOOLS_LANES_FILE}")
        named = [name for name in lanes if "account" in defined[name]]
        if named:  # a Target copies named fields and would drop the account
            raise ValueError(f"lanes {named} name an account; sapper kits check runs built-in accounts only")
        return [Target(defined[n]["agent"], defined[n]["model"], defined[n]["effort"], defined[n]["env"], n) for n in lanes]
    kit_agents = [h.name for h in registry.harnesses() if h.mcp_names]  # the harnesses that take a kit's MCP server
    agents = agents or kit_agents
    unknown = [a for a in agents if a not in kit_agents and a != "fake"]
    if unknown:
        raise ValueError(f"unknown agents {unknown}")
    models = dict(part.split("=", 1) for part in (model or "").split(",") if "=" in part)
    plain = model if model and "=" not in model else None
    if plain and len(agents) > 1:
        raise ValueError("--model applies to one agent; for several, give agent=model pairs (claude=...,codex=...)")
    return [Target(a, plain or models.get(a, "default"), effort, {}, a) for a in agents]


def markdown(rows: list[dict], header: str) -> str:
    lines = [header, "", "| harness | kit | scenario | part | result | detail |", "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['target']} | {r['kit']} | {r['scenario']} | {r['part']} | {r['status']} | "
                     f"{str(r['detail']).replace('|', '/')} |")
    return "\n".join(lines) + "\n"


def main(*, kit_names: list[str] | None, agents: list[str] | None, lanes: list[str] | None, model: str | None,
         effort: str | None, scenarios: list[str] | None, concurrency: int, repeat: int) -> int:
    names = kit_names or kits.names()
    loaded = [kits.load(name) for name in names]
    for kit in loaded:
        missing = [k for k in ("command", "expect") if not kit.check.get(k)] if _wrapper_command(kit) or not kit.mcp else []
        if not kit.check:
            raise ValueError(f"kit {kit.name} has no [check] section")
        if missing:
            raise ValueError(f"kit {kit.name}: [check] lacks {missing}")
    scenarios = scenarios or list(SCENARIOS)
    bad = [s for s in scenarios if s not in SCENARIOS]
    if bad:
        raise ValueError(f"unknown scenarios {bad}; choose from {list(SCENARIOS)}")
    out_dir = paths.runs_dir("tools") / "kits-check" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for target in targets_for(agents, lanes, model, effort):
        for kit in loaded:
            print(f"checking {target.label or target.agent} x {kit.name}: {', '.join(scenarios)}", flush=True)
            got = run_scenarios(target, kit, scenarios, out_dir, repeat, concurrency)
            for r in got:
                print(f"  {r['status']:4} {r['scenario']:16} {r['part']:8} {r['detail']}", flush=True)
            rows += got
    report = {"created_at": time.time(), "kits": {k.name: kits.kit_sha256(k.dir) for k in loaded},
              "scenarios": scenarios, "concurrency": concurrency, "repeat": repeat, "rows": rows}
    write_json_atomic(out_dir / "report.json", report)
    (out_dir / "report.md").write_text(markdown(rows, f"# Kit acceptance, {out_dir.name}"))
    failed = sum(r["status"] == "FAIL" for r in rows)
    print(f"{len(rows)} result(s), {failed} failed; {out_dir}/report.md")
    return 1 if failed else 0


def doctor_rows(agents: list[str]) -> list[tuple[str, str, str]]:
    """``sapper doctor --kits``: one forced call (the ``call`` scenario) per harness × kit."""
    out = []
    names = kits.names()
    if not names:
        return [("fail", "kits: tools/*/kit.toml", "none found")]
    out_dir = paths.runs_dir("tools") / "kits-check" / ("doctor-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    out_dir.mkdir(parents=True, exist_ok=True)
    for agent in agents:
        for name in names:
            try:
                kit = kits.load(name)
                rows = judge(session(Target(agent), kit, "call", out_dir), kit)
            except Exception as error:  # noqa: BLE001 - one line per failure
                out.append(("fail", f"kit {name} x {agent}: forced call", f"{type(error).__name__}: {error}"))
                continue
            for r in rows:
                level = "fail" if r["status"] == "FAIL" else "pass"
                out.append((level, f"kit {name} x {agent}: forced {r['part']} call", r["detail"]))
    return out
