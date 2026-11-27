"""``sapper eval``: run every challenge of a set once per lane, frozen, resumable.

    uv run sapper eval --set ctftiny --lanes opus-high,sol-cyber-high,flash-max [--eval-id ID]

Layout of one evaluation, ``/srv/sapper/runs/<ctftiny|dev>/<eval id>/``:

    eval.json            the freeze record and settings, written once
    eval.lock            held by the running ``sapper eval``; a second one is refused
    code/                a clean, detached git worktree at the frozen commit; the slots run from it
    lanes/<lane>.jsonl   what happened in the lane: launches, waits, retries, stops
    attempts/<id>/       one folder per attempt (see ``runner``); attempts/attempts.jsonl is the ledger

How it runs:

- One subprocess per stream: one stream per account (Plan 015; a lane without an account uses its agent's
  built-in one, so today's lanes give one stream per vendor), its lanes one after another. The layout is
  fixed at the freeze and stored in ``eval.json`` (``streams``): ``size = min(8, cores // streams)`` CPUs
  each, pinned with ``taskset`` only when ``size`` is at least 4, stream *i* starting at challenge offset
  ``i*N // streams``; every resume reuses it. The challenge's server containers get the stream's CPUs. An
  evaluation frozen before streams keeps one slot per vendor on its fixed 8-CPU sets. A declared account's
  stream holds that account's lock for its whole life (``accounts.AccountLock``).
- Before every launch the freeze is checked again (code, locks, lanes, prices, CLI
  version, the prepared challenge and its images, checker membership). A mismatch stops
  the lane. So does a CLI version or model that changes during the lane.
- A launch waits while less than 4 GB of memory is available.
- An attempt is done only if it ended ``finished``, ``timeout`` or ``stopped`` (not
  interrupted), the checker's verdict is known, there was no runner or Docker error and
  vendor retries took under 120 s; a refusal is done too (never retried). Anything else
  is retried, and every retry is in the lane log and the report.
- A vendor usage limit (``rate_limited``) keeps the attempt on record, pauses the lane
  until the vendor's reset time (15 minutes if unknown) and reruns the challenge fresh.
- Resuming the same eval id skips done attempts. An attempt that was started but never
  completed (a crash) is reconciled first: leftover processes and containers are removed
  and its checker log is recorded.
- ``--no-retries`` (frozen as ``"retries": "off"``, written into every attempt record): an attempt that ended
  is the result, whatever ended it: a refusal, a provider error, a usage limit (no pause, no rerun) or the
  tool study's refusal (no retry). Still rerun: an interrupted attempt, a runner or Docker error, an unknown
  verdict, and the tool study's egress rerun.
- ``--account-slot N`` (1 to 9, frozen as ``account_slot``; at least one lane on a declared account): the streams take
  slot N of their declared account's lock
  (``accounts.AccountLock``), so this evaluation runs beside another one using the account on slot 0. Both draw on the
  account's one ``cap_usd``, and neither's cost or time is measured alone.

The tool study (Plan 006) is the ``tools`` set, records under ``/srv/sapper/runs/tools/<eval id>/``:

    uv run sapper eval --set tools --lanes sol-medium-fast-K0,sol-medium-fast-K1 --challenges a,b,c

Its lanes (``tools/lanes.toml`` by default) each name a kit (``kit``, ``K0`` for the control) and may
set ``card_only``. Each stream takes the tasks one by one and runs that task's arms (its lanes
whose kit matches the task's category; K0 always) back to back in a random order seeded by the
evaluation id and the task, on the stream's CPU set. The default time limit is 30 minutes. The kits'
folders are frozen with the evaluation. An attempt that contacted a host other than the challenge
server (``sapper.egress``) is void and rerun once; the rerun counts, void or not. An initial attempt
that ended in a vendor refusal, unsolved, gets one fresh-session retry (Claude's model fallback
allowed), recorded separately (``refusal_retry``); the initial attempt is the one scored.

A refusal follow-up is its own evaluation, labelled as one and kept apart from the baseline:

    uv run sapper eval --set ctftiny --followup-of <eval id> --lanes opus-high

For each named Claude lane, after it finished in the baseline, it runs only the challenges
that lane refused there (a vendor refusal, not solved). Attempt 1: a new session with the
follow-up prompt (``prompt.build_followup``). Only if attempt 1 is refused too, attempt 2: a
new session, same prompt, with Claude Code's model fallback allowed. Same lane definitions,
time limit and private view as the baseline; the baseline's folder is only read.
"""

from __future__ import annotations

import ast
import contextlib
import fcntl
import hashlib
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from . import accounts, kits, paths, prepare, procs, prompt, services, submit
from .agents import registry
from .agents.base import is_placeholder_model
from .agents.codex import SERVICE_TIERS
from .runner import mem_available_bytes, new_attempt_id, only_late, run_attempt, write_json_atomic

REPO = Path(__file__).resolve().parents[2]
LANES_FILE = REPO / "lanes.toml"
TOOLS_LANES_FILE = REPO / "tools" / "lanes.toml"  # the tool study's lanes (sapper eval --set tools)
EVENT_LANES_FILE = REPO / "htb.toml"  # the event's lanes: `display` (sapper.htb.config) and no `account`
TOOLS_TIME_LIMIT_S = 1800  # the tool study's default: the pilot's 30 minutes (owner, D4)
DONE_END_REASONS = ("finished", "timeout", "stopped")
INFRA_RETRY_LIMIT_S = 120
MAX_INFRA_RETRIES = 3            # per lane and challenge; then the lane moves on and the report shows it
DEFAULT_RATE_WAIT_S = 15 * 60
MAX_RATE_WAIT_S = 8 * 24 * 3600  # a weekly limit can pause a lane for days
LAUNCH_MIN_AVAILABLE = 4 * 2**30
MEMORY_POLL_S = 30
PROGRESS_EVERY_S = 30 * 60       # sapper eval prints "<lane> <challenge>: 30 min, still running" at each mark
SLOT_CPUS = {"claude": "0-7", "codex": "8-15", "deepseek": "16-23"}
RESET_KEYS = ("rate_limit_reset_at", "resets_at", "reset_at")
TOOLKIT_LOCK = Path("/opt/sapper-toolkit/uv.lock")
# --accept-code-change takes a bookkeeping fix only. Free to change: tests and these files. In the adapters and the
# runner: only the stream parsers' classes, and new top-level functions or imports (nothing unchanged calls them).
# Any other change (the prompt, lanes.toml, prices.toml, uv.lock, the sandbox, a command line...) is refused.
BOOKKEEPING_FILES = ("README.md", "src/sapper/evaluate.py", "src/sapper/report.py", "src/sapper/status.py",
                     "src/sapper/langfuse.py", "src/sapper/audit.py", "src/sapper/cli.py", "src/sapper/doctor.py")
PARSER_CLASSES = ("ClaudeStream", "CodexStream", "_Recorder", "ToolLog", "ToolCall")
STOPPED_EVENTS = ("freeze_mismatch", "lane_finished", "interrupted", "cleanup_failed")  # a lane log ending so: no slot runs it
LANE_KEYS = ("name", "agent", "model", "effort", "order", "env", "prompt", "kit", "card_only", "account")
ACCOUNT_LOCK: accounts.AccountLock | None = None  # the stream's account lock (slot_main), held for its whole life
FOLLOWUP_AGENTS = ("claude", "fake")  # agents whose lanes a refusal follow-up may run (fake: for tests and proofs)
MAX_ACCOUNT_SLOT = 9  # --account-slot: one digit, so an attempt id grows by 3 characters at most
CHECKER_ID_MAX = 128  # the flag checker's longest attempt id (checker/src/index.ts)
FALLBACK_ENV = {"SAPPER_CLAUDE_REFUSAL_FALLBACK": "allow"}  # attempt 2 of a follow-up (agents/claude.py reads it)


class FreezeMismatch(Exception):
    pass


# ---------------------------------------------------------------- lanes and the freeze


def load_lanes(path: Path = LANES_FILE, event: bool | None = None) -> dict[str, dict]:
    """Lane name -> definition, in the file's order (then by ``order``). A key outside ``LANE_KEYS`` is refused.
    An event's lanes (``event``; by default the repository's ``htb.toml``) also take ``display`` and refuse
    ``account`` until events get accounts."""
    if event is None:
        event = path.resolve() == EVENT_LANES_FILE.resolve()
    data = tomllib.loads(path.read_text())
    lanes = {}
    for lane in data.get("lane", []):
        missing = {"name", "agent", "model"} - set(lane)
        if missing:
            raise ValueError(f"{path}: a lane lacks {sorted(missing)}")
        known = (set(LANE_KEYS) - {"account"}) | {"display"} if event else set(LANE_KEYS)
        unknown = set(lane) - known
        if unknown:
            raise ValueError(f"{path}: lane {lane['name']!r} has unknown keys {sorted(unknown)}")
        bad_env = [name for name in lane.get("env") or {} if accounts.CREDENTIAL_NAME.search(name)
                   or name in ("SAPPER_ACCOUNTS_DIR", "HOME")]
        if bad_env:  # the freeze writes a lane's env into eval.json; HOME would move the folders the view hides
            raise ValueError(f"{path}: lane {lane['name']!r}: env may not hold {sorted(bad_env)} (a credential, "
                             "the accounts folder or the home folder)")
        try:
            accounts.for_lane(lane)
        except ValueError as error:
            raise ValueError(f"{path}: {error}") from None
        if lane["name"] in lanes:
            raise ValueError(f"{path}: lane {lane['name']!r} is defined twice")
        lanes[lane["name"]] = {"effort": None, "order": 1, "env": {}, **lane}
        if service_tier(lanes[lane["name"]]) not in (None, *SERVICE_TIERS):
            raise ValueError(f"{path}: lane {lane['name']!r} has an unknown service tier")
        variant = lane.get("prompt")
        if variant not in (None, *prompt.PROMPT_VARIANTS) or lane["agent"] not in prompt.PARAGRAPHS.get(variant, {lane["agent"]: ""}):
            raise ValueError(f"{path}: lane {lane['name']!r} has prompt {variant!r}, not available for {lane['agent']}")
        kit = lane.get("kit")
        if kit is not None and (not isinstance(kit, str) or not kits.NAME_RE.fullmatch(kit) or variant):
            raise ValueError(f"{path}: lane {lane['name']!r} has a bad kit {kit!r} (a kit lane takes no prompt variant)")
        info = registry.get(lane["agent"])
        if kit not in (None, kits.CONTROL) and info is not None and info.mcp_names is None and info.name != "fake" \
                and kits.load(kit).mcp:  # the fake agent runs a kit's wrappers and ignores its server (tests)
            raise ValueError(f"{path}: lane {lane['name']!r}: {lane['agent']} takes no MCP server; kit {kit} has one")
        if lane.get("card_only") not in (None, False, True) or (lane.get("card_only") and kit in (None, kits.CONTROL)):
            raise ValueError(f"{path}: lane {lane['name']!r}: card_only needs a kit other than K0")
    return dict(sorted(lanes.items(), key=lambda item: item[1]["order"]))


def service_tier(lane: dict) -> str | None:
    """A Codex lane's service tier (lane env SAPPER_CODEX_SERVICE_TIER, else "default"); None for other agents."""
    return (lane["env"].get("SAPPER_CODEX_SERVICE_TIER") or "default") if lane["agent"] == "codex" else None


def sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def tree_sha256(folder: Path) -> str:
    """One hash over every file's relative path and bytes under ``folder``."""
    digest = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        digest.update(path.relative_to(folder).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def git(code: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(code), *args], check=True, capture_output=True, text=True).stdout.strip()


def cli_version(agent: str) -> str | None:
    info = registry.get(agent)
    if info and info.version:
        return registry.resolve(info.version)()
    cli = info.program if info else None
    if cli is None or shutil.which(cli) is None:
        return None
    with tempfile.TemporaryDirectory() as home:  # dsh refuses to start without an explicit DSH_HOME
        try:
            done = subprocess.run([cli, "--version"], capture_output=True, text=True, timeout=60,
                                  env={**os.environ, "DSH_HOME": home})
        except (OSError, subprocess.TimeoutExpired):
            return None
    return done.stdout.strip() or None


def frozen_version(code: Path, agent: str) -> str | None:
    """``cli_version`` as the slots will see it. A harness's version reader (``INFO.version``) reads a runtime that
    lives in the Python environment, so it runs in the frozen worktree's environment, where ``sapper eval-slot``
    runs and checks it again before each launch; a program's ``--version`` is the same from anywhere."""
    info = registry.get(agent)
    if not (info and info.version):
        return cli_version(agent)
    code_env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    try:
        done = subprocess.run([str(code / ".venv" / "bin" / "python"), "-c",
                               "import sys; from sapper.agents import registry; "
                               "print(registry.resolve(sys.argv[1])() or '')", info.version],
                              capture_output=True, text=True, timeout=120, env=code_env, cwd=code)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() or None if done.returncode == 0 else None


def challenge_freeze(set_name: str, cid: str) -> dict:
    folder = paths.benchmarks_dir(set_name) / cid
    meta, _ = prepare.load_challenge(set_name, cid)
    images = {}
    for service in (meta.get("server") or {}).get("services", []):
        try:
            images[service["name"]] = prepare.image_id(service["image"])
        except subprocess.SubprocessError:
            images[service["name"]] = None
    return {"prepared_sha256": tree_sha256(folder), "images": images}


def kits_freeze(code: Path, lanes: dict) -> dict:
    """The tool study's kits, as frozen: per kit used by a lane, its folder's hash and categories."""
    out = {}
    for name in sorted({lane.get("kit") or kits.CONTROL for lane in lanes.values()} - {kits.CONTROL}):
        kit = kits.load(name, root=code / "tools")
        out[name] = {"sha256": kits.kit_sha256(kit.dir), "categories": list(kit.categories)}
    return out


def global_freeze(code: Path, set_name: str) -> dict:
    index_path = paths.benchmarks_dir(set_name) / "index.json"
    index = json.loads(index_path.read_text()) if index_path.is_file() else {}
    ids = prepare.checker_ids(set_name)
    return {
        "commit": git(code, "rev-parse", "HEAD"),
        "lanes_toml_sha256": sha256_file(code / "lanes.toml"),
        "prices_toml_sha256": sha256_file(code / "src/sapper/prices.toml"),
        "uv_lock_sha256": sha256_file(code / "uv.lock"),
        "toolkit_uv_lock_sha256": sha256_file(TOOLKIT_LOCK),
        "prompt_sha256": sha256_file(code / "src/sapper/prompt.py"),
        "benchmark_revision": index.get("revision"),
        "checker_ids": ids,
    }


def freeze_drift(frozen: dict, now: dict, *, skip: tuple[str, ...] = ()) -> list[str]:
    """The keys of ``global_freeze`` that changed since ``frozen``. The checker's ids may grow (tasks added
    for later evaluations); they count as changed only when a frozen id is gone or the list is unreadable."""
    changed = []
    for key, value in now.items():
        if key in skip:
            continue
        old = frozen.get(key)
        if key == "checker_ids" and isinstance(old, list) and isinstance(value, list):
            if not set(old) <= set(value):
                changed.append(key)
        elif old != value:
            changed.append(key)
    return changed


def code_dir(eval_dir: Path, frozen: dict) -> Path:
    """The worktree the slots run from: the frozen one, or the last accepted code change's."""
    amendments = frozen.get("amendments") or []
    return Path(amendments[-1]["code_dir"]) if amendments else eval_dir / "code"


def check_freeze(eval_dir: Path, frozen: dict, lane: dict, cid: str) -> accounts.Account:
    """Raise FreezeMismatch naming what changed since the evaluation was frozen; return the lane's account."""
    code = code_dir(eval_dir, frozen)
    if git(code, "status", "--porcelain"):
        raise FreezeMismatch("the frozen worktree has local changes")
    changed = freeze_drift(frozen["freeze"], global_freeze(code, frozen["set"]))
    if sha256_file(Path(frozen["freeze"]["lanes_file"])) != frozen["freeze"]["lanes_file_sha256"]:
        changed.append("the lanes file")
    version = cli_version(lane["agent"])
    if version != frozen["freeze"]["cli_versions"].get(lane["agent"]):
        changed.append(f"{lane['agent']} CLI version")
    if challenge_freeze(frozen["set"], cid) != frozen["freeze"]["challenges"].get(cid):
        changed.append(f"prepared challenge {cid}")
    try:
        account = accounts.for_lane(lane)
    except ValueError as error:  # an entry removed or broken since the freeze: the lane stops, the slot goes on
        changed.append(f"account: {error}")
    else:
        if "accounts" in frozen["freeze"] and frozen["freeze"]["accounts"].get(account.name) != accounts.freeze(account):
            changed.append(f"account {account.name}")
    kit = lane.get("kit")
    if kit and kit != kits.CONTROL and kits.kit_sha256(code / "tools" / kit) != frozen["freeze"]["kits"][kit]["sha256"]:
        changed.append(f"kit {kit}")
    if changed:
        raise FreezeMismatch("changed since the freeze: " + ", ".join(changed))
    return account


# ---------------------------------------------------------------- attempts on record


def rfield(record: dict, name: str):
    """A field from the attempt record, or from its adapter result."""
    if name in record:
        return record[name]
    return (record.get("result") or {}).get(name)


def verdict(record: dict, run_dir: Path) -> bool | None:
    """The checker's verdict for an attempt; asks the checker again when it was unknown at the end."""
    if record.get("solved") is not None:
        return record["solved"]
    if record.get("late_solve"):
        return False  # a flag confirmed after the time limit never counts
    saved = saved_verdict(run_dir)
    if saved is not None:
        return saved["solved"]
    try:
        settings = submit.load_env(paths.checker_env(record["set"]))
        checks = submit.list_checks(settings["SAPPER_CHECK_URL"], settings["SAPPER_CHECK_TOKEN"], record["attempt_id"])
    except (OSError, KeyError, submit.Unavailable):
        return None
    late = only_late(checks, record.get("deadline_at"))
    solved = any(bool(c.get("correct")) for c in checks) and not late
    write_json_atomic(run_dir / "verdict.json", {"solved": solved, "late": late, "checks": len(checks),
                                                 "asked_at": time.time()})
    return solved


def saved_verdict(run_dir: Path) -> dict | None:
    """A verdict recovered from the checker after the attempt ended (``verdict.json``), if any."""
    saved = run_dir / "verdict.json"
    return json.loads(saved.read_text()) if saved.is_file() else None


def is_done(record: dict, solved: bool | None) -> bool:
    end = (record.get("result") or {}).get("end_reason")
    if record.get("interrupted"):
        return False
    if (record.get("egress") or {}).get("void") and not record.get("egress_rerun"):
        return False  # the tool study: contacted another host; rerun once (the rerun counts, void or not)
    if record.get("retries") == "off":  # --no-retries: the attempt is the result, whatever the provider did
        return end is not None and solved is not None and not any(record.get(k) for k in ("runner_error", "docker_error"))
    if end == "rate_limited":
        return False
    if rfield(record, "refused") and end is not None:
        return True  # a refusal is a result; it is never retried automatically
    return (end in DONE_END_REASONS and solved is not None
            and not any(record.get(k) for k in ("runner_error", "docker_error"))
            and (rfield(record, "infra_retry_s") or 0) < INFRA_RETRY_LIMIT_S)


def attempts_of(eval_dir: Path, lane: str, cid: str, step: int | None = None,
                retry: bool = False) -> list[tuple[Path, dict, dict | None]]:
    """``(run dir, started record, attempt record or None)`` for one lane and challenge, oldest first
    (in a refusal follow-up: of one attempt step, 1 or 2; in the tool study, ``retry``: of the
    refusal retry instead of the initial attempt)."""
    found = []
    root = eval_dir / "attempts"
    if not root.is_dir():
        return found
    for started_path in root.glob("*/started.json"):
        started = json.loads(started_path.read_text())
        if (started.get("lane") == lane and started.get("challenge") == cid and started.get("followup_step") == step
                and bool(started.get("refusal_retry")) == retry):
            record_path = started_path.parent / "attempt.json"
            record = json.loads(record_path.read_text()) if record_path.is_file() else None
            found.append((started_path.parent, started, record))
    return sorted(found, key=lambda item: item[1]["created_at"])


def reconcile(run_dir: Path, started: dict) -> dict:
    """A started attempt that never completed: remove what it left behind and keep its checker log."""
    note = {"attempt_id": started["attempt_id"], "reconciled_at": time.time(),
            "pids_killed": procs.kill_marked(started["attempt_id"])}
    try:
        services.stop(started["attempt_id"])
    except Exception as error:  # noqa: BLE001 - recorded, not fatal
        note["cleanup_error"] = f"{type(error).__name__}: {error}"
    try:
        settings = submit.load_env(paths.checker_env(started["set"]))
        checks = submit.list_checks(settings["SAPPER_CHECK_URL"], settings["SAPPER_CHECK_TOKEN"], started["attempt_id"])
        note["checker_log"] = {"checks": len(checks), "correct": sum(bool(c.get("correct")) for c in checks)}
    except (OSError, KeyError, submit.Unavailable) as error:
        note["checker_log"] = {"error": str(error)}
    write_json_atomic(run_dir / "reconciled.json", note)
    return note


def reset_wait_s(record: dict) -> float:
    """Seconds until the vendor's usage limit resets, from the adapter's notes; 15 minutes if unknown."""
    notes = (record.get("result") or {}).get("notes") or {}
    for key in RESET_KEYS:
        value = rfield(record, key) or notes.get(key)
        if value in (None, ""):
            continue
        try:
            at = float(value)
        except (TypeError, ValueError):
            try:
                at = datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
            except ValueError:
                continue
        return min(max(at - time.time(), 0) + 5, MAX_RATE_WAIT_S)
    return DEFAULT_RATE_WAIT_S


def before_model_work(record: dict) -> bool:
    """True when the vendor turned the request away before the model did anything."""
    result = record.get("result") or {}
    usage = rfield(record, "usage") or {}
    output = usage.get("output") if isinstance(usage, dict) else None
    if output is None:
        output = result.get("output_tokens")
    return not result.get("commands") and not output


# ---------------------------------------------------------------- one slot


def log_event(eval_dir: Path, lane: str, event: str, **fields) -> None:
    folder = eval_dir / "lanes"
    folder.mkdir(exist_ok=True)
    submit.append_record(folder / f"{lane}.jsonl", {"time": time.time(), "event": event, **fields})


def say(lane: str, text: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {lane}: {text}", flush=True)


class Progress:
    """While an attempt runs, print one line at every ``PROGRESS_EVERY_S`` of its run time."""

    def __init__(self, lane: str, cid: str):
        self.lane, self.cid, self._done = lane, cid, threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        marks = 0
        while not self._done.wait(PROGRESS_EVERY_S):
            marks += 1
            minutes = round(marks * PROGRESS_EVERY_S / 60, 3)
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {self.lane} {self.cid}: {minutes:g} min, still running",
                  flush=True)

    def __enter__(self) -> "Progress":
        self._thread.start()
        return self

    def __exit__(self, *_) -> None:
        self._done.set()
        self._thread.join(timeout=5)


def wait_for_memory(eval_dir: Path, lane: str) -> None:
    started = time.monotonic()
    while (mem_available_bytes() or LAUNCH_MIN_AVAILABLE) < LAUNCH_MIN_AVAILABLE:
        time.sleep(MEMORY_POLL_S)
    waited = time.monotonic() - started
    if waited > 1:
        log_event(eval_dir, lane, "memory_wait", seconds=round(waited, 1))


def challenge_order(challenges: list[str], offset: int) -> list[str]:
    offset %= max(len(challenges), 1)
    return challenges[offset:] + challenges[:offset]


@contextlib.contextmanager
def lane_environment(lane: dict):
    """The lane's settings in os.environ (the adapters read them when they start), restored afterwards."""
    env = dict(lane["env"])
    if service_tier(lane):  # set for every Codex lane, so an inherited value cannot change the frozen tier
        env["SAPPER_CODEX_SERVICE_TIER"] = service_tier(lane)
    saved_env = {key: os.environ.get(key) for key in env}
    os.environ.update({key: str(value) for key, value in env.items()})
    try:
        yield
    finally:
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def run_lane(eval_dir: Path, frozen: dict, lane: dict, offset: int, cpuset: str | None) -> str:
    """Run one lane to the end; return ``"done"`` or why it stopped."""
    name = lane["name"]
    followup = frozen.get("followup")
    with lane_environment(lane):
        for cid in challenge_order(followup["lanes"][name] if followup else frozen["challenges"], offset):
            if followup:
                outcome = run_followup(eval_dir, frozen, lane, cid, cpuset)
            else:
                outcome = run_challenge(eval_dir, frozen, lane, cid, cpuset)
            if outcome != "done":
                return outcome
        log_event(eval_dir, name, "lane_finished")
        return "done"


def arm_applies(frozen: dict, lane: dict, category: str | None) -> bool:
    """A tool-study lane runs on a task when its kit is matched to the task's category (K0: always)."""
    kit = lane.get("kit") or kits.CONTROL
    categories = [] if kit == kits.CONTROL else frozen["freeze"]["kits"][kit]["categories"]
    return not categories or (category or "") in categories


def arm_order(frozen: dict, lanes: list[dict], cid: str) -> list[dict]:
    """A task's arms in a random order, the same on every resume (seeded by the evaluation and the task)."""
    category = prepare.load_challenge(frozen["set"], cid)[0].get("category")
    arms = [lane for lane in lanes if arm_applies(frozen, lane, category)]
    random.Random(f"{frozen['eval_id']}:{cid}:{','.join(sorted(l['name'] for l in arms))}").shuffle(arms)
    return arms


def run_tools_slot(eval_dir: Path, frozen: dict, names: list[str], offset: int, cpuset: str | None) -> str:
    """One stream of the tool study: task by task, that task's arms back to back in random order."""
    lanes = [frozen["lanes"][name] for name in names]
    for cid in challenge_order(frozen["challenges"], offset):
        arms = arm_order(frozen, lanes, cid)
        for lane in arms:
            log_event(eval_dir, lane["name"], "arm_order", challenge=cid, order=[a["name"] for a in arms])
            with lane_environment(lane):
                outcome = run_challenge(eval_dir, frozen, lane, cid, cpuset)
                initial = done_record(eval_dir, lane["name"], cid, None) if outcome == "done" else None
                if initial is not None and refused_unsolved(*initial) and frozen.get("retries") != "off":
                    say(lane["name"], f"{cid}: refused; one fresh-session retry")
                    outcome = run_challenge(eval_dir, frozen, lane, cid, cpuset, retry=True)
            if outcome != "done":
                return f"{lane['name']}: {outcome}"
    for name in names:
        log_event(eval_dir, name, "lane_finished")
    return "done"


def containers_removed(eval_dir: Path, name: str, cid: str, record: dict) -> bool:
    """For an attempt whose cleanup failed: remove its containers now. False if they still cannot be removed."""
    if not record.get("cleanup_error"):
        return True
    try:  # the result stands; its containers must not
        services.stop(record["attempt_id"])
        log_event(eval_dir, name, "cleanup_retried", challenge=cid, attempt_id=record["attempt_id"])
        return True
    except Exception as error:  # noqa: BLE001 - recorded
        log_event(eval_dir, name, "cleanup_failed", challenge=cid, attempt_id=record["attempt_id"],
                  reason=f"{type(error).__name__}: {error}")
        say(name, f"STOPPED: containers of {record['attempt_id']} could not be removed")
        return False


def run_followup(eval_dir: Path, frozen: dict, lane: dict, cid: str, cpuset: str | None) -> str:
    """A challenge the lane refused in the baseline: attempt 1, then attempt 2 only if attempt 1 was refused too."""
    outcome = run_challenge(eval_dir, frozen, lane, cid, cpuset, step=1)
    first = done_record(eval_dir, lane["name"], cid, 1)
    if outcome != "done" or first is None or not refused_unsolved(*first):
        return outcome
    return run_challenge(eval_dir, frozen, lane, cid, cpuset, step=2)


def done_record(eval_dir: Path, name: str, cid: str, step: int | None,
                retry: bool = False) -> tuple[dict, bool | None] | None:
    """``(record, verdict)`` of the attempt that counts for this lane, challenge and step, if any."""
    for run_dir, _, record in attempts_of(eval_dir, name, cid, step, retry):
        if record is not None:
            solved = verdict(record, run_dir)
            if is_done(record, solved):
                return record, solved
    return None


def refused_unsolved(record: dict, solved: bool | None) -> bool:
    return rfield(record, "refused") == "vendor" and not solved


def run_challenge(eval_dir: Path, frozen: dict, lane: dict, cid: str, cpuset: str | None,
                  step: int | None = None, retry: bool = False) -> str:
    """Run the lane on one challenge until an attempt is done. ``step``: the attempt step of a refusal follow-up;
    ``retry``: the tool study's refusal retry (a fresh session, Claude's model fallback allowed)."""
    name = lane["name"]
    infra_retries = 0
    followup = {} if step is None else {"followup_of": frozen["followup"]["of"], "followup_step": step,
                                        "refusal_fallback": "allowed" if step == 2 else "off"}
    if retry:
        followup = {"refusal_retry": True, "refusal_fallback": "allowed"}
    fallback = step == 2 or retry
    while True:
        history = attempts_of(eval_dir, name, cid, step, retry)
        if any(r and (r.get("egress") or {}).get("void") for _, _, r in history):
            followup = {**followup, "egress_rerun": True}
        for run_dir, started, record in history:
            if record is None and not (run_dir / "reconciled.json").is_file():
                note = reconcile(run_dir, started)
                log_event(eval_dir, name, "crash_reconciled", challenge=cid, **note)
            elif record is not None and is_done(record, verdict(record, run_dir)):
                if not containers_removed(eval_dir, name, cid, record):
                    return f"cleanup failed for {record['attempt_id']}"
                return "done"
        wait_for_memory(eval_dir, name)
        try:  # the account checked against the freeze is the one launched
            account = check_freeze(eval_dir, frozen, lane, cid) or accounts.for_lane(lane)
        except (FreezeMismatch, ValueError) as error:
            log_event(eval_dir, name, "freeze_mismatch", challenge=cid, reason=str(error))
            say(name, f"STOPPED: {error}")
            return f"freeze mismatch: {error}"
        slot = frozen.get("account_slot")  # "s<N>-" first: unique beside another evaluation on the same account
        attempt_id = (f"s{slot}-" if slot else "") + new_attempt_id(cid, name)
        if ACCOUNT_LOCK is not None:
            try:  # the previous attempt's leftovers gone first, then this attempt noted
                ACCOUNT_LOCK.running(attempt_id)
            except RuntimeError as error:
                log_event(eval_dir, name, "cleanup_failed", challenge=cid, reason=str(error))
                say(name, f"STOPPED: {error}")
                return f"cleanup failed: {error}"
        log_event(eval_dir, name, "launch", challenge=cid, attempt_id=attempt_id, **followup)
        with Progress(name, cid), _account_stops(eval_dir, name, cid) as stopped:
            record = run_attempt(
                challenge=cid, agent=lane["agent"], model=lane["model"], effort=lane["effort"],
                time_limit_s=frozen["time_limit_s"], set_name=frozen["set"], runs_root=eval_dir / "attempts",
                account=account,
                extra={"eval_id": frozen["eval_id"], "lane": name, **followup,
                       **({"retries": "off"} if frozen.get("retries") == "off" else {})}, cpuset=cpuset, attempt_id=attempt_id,
                followup_prompt=step is not None, agent_env=FALLBACK_ENV if fallback else None,
                prompt_variant=lane.get("prompt"),
                **({"kit": lane.get("kit") or kits.CONTROL, "card_only": bool(lane.get("card_only"))}
                   if frozen["set"] == "tools" else {}),
            )
        if stopped:
            return f"freeze mismatch: {stopped[0]}"
        if record.get("key_seen"):
            log_event(eval_dir, name, "key_seen", challenge=cid, attempt_id=attempt_id)
            say(name, f"{cid}: the key of account {record['account']['name']} is in the attempt's files; replace it")
        elif "key_seen" in record and record["key_seen"] is None:  # not sent to tracing; worth a look
            log_event(eval_dir, name, "key_search_incomplete", challenge=cid, attempt_id=attempt_id)
        if record.get("interrupted"):
            log_event(eval_dir, name, "interrupted", challenge=cid, attempt_id=attempt_id)
            raise KeyboardInterrupt
        solved = verdict(record, Path(record["run_dir"]))
        end = (record.get("result") or {}).get("end_reason")
        late = ", confirmed after the time limit (not counted)" if record.get("late_solve") else ""
        label = f" (follow-up attempt {step}, refused {rfield(record, 'refused')})" if step else ""
        say(name, f"{cid}{label}: {end}, solved {solved}, {record.get('solve_time_s')} s{late}, "
                  f"audit {record['audit']['result']}")
        drift = lane_drift(eval_dir, frozen, lane, record, fallback_allowed=fallback)
        if drift:
            log_event(eval_dir, name, "freeze_mismatch", challenge=cid, attempt_id=attempt_id, reason=drift)
            say(name, f"STOPPED: {drift}")
            return f"freeze mismatch: {drift}"
        if not containers_removed(eval_dir, name, cid, record):
            return f"cleanup failed for {attempt_id}"
        if is_done(record, solved):
            return "done"
        if (record.get("egress") or {}).get("void") and not record.get("egress_rerun"):
            log_event(eval_dir, name, "egress_void", challenge=cid, attempt_id=attempt_id,
                      contacts=record["egress"]["contacts"][:10], named=record["egress"]["named"][:10])
            say(name, f"{cid}: contacted another host; void, rerunning once")
            continue
        if end == "rate_limited" and frozen.get("retries") != "off":  # no retries: only the bounded retries below
            wait = reset_wait_s(record)
            log_event(eval_dir, name, "rate_limited", challenge=cid, attempt_id=attempt_id, wait_s=round(wait),
                      before_model_work=before_model_work(record))
            say(name, f"usage limit; pausing {round(wait)} s, then rerunning {cid} fresh")
            time.sleep(wait)
            continue
        infra_retries += 1
        reason = record.get("runner_error") or record.get("docker_error") or (record.get("result") or {}).get("error") \
            or f"end {end}, verdict {solved}, vendor retries {rfield(record, 'infra_retry_s')} s"
        log_event(eval_dir, name, "retry", challenge=cid, attempt_id=attempt_id, reason=str(reason)[:300],
                  infra_retries=infra_retries)
        if infra_retries >= MAX_INFRA_RETRIES:
            log_event(eval_dir, name, "gave_up", challenge=cid)
            say(name, f"{cid}: gave up after {infra_retries} failed attempts; see the lane log")
            return "done"


def lane_drift(eval_dir: Path, frozen: dict, lane: dict, record: dict, fallback_allowed: bool = False) -> str | None:
    """A CLI version or model that differs from the freeze or from earlier attempts in the lane.
    With the refusal fallback allowed, another model is expected: only the CLI version is checked."""
    notes = (record.get("result") or {}).get("notes") or {}
    expected = frozen["freeze"]["cli_versions"].get(lane["agent"])
    version = notes.get("cli_version")
    if version and expected and version not in expected and expected not in version:
        return f"{lane['agent']} CLI version changed during the attempt"
    models = {m for m in rfield(record, "model_resolved") or [] if not is_placeholder_model(m)}
    if not models or fallback_allowed:
        return None
    first = next((e for e in read_lane_log(eval_dir, lane["name"]) if e["event"] == "models"), None)
    if first is None:
        log_event(eval_dir, lane["name"], "models", models=sorted(models))
        return None if len(models) == 1 else f"several models in one attempt: {sorted(models)}"
    return None if models <= set(first["models"]) else f"model changed: {sorted(models)} after {first['models']}"


def read_lane_log(eval_dir: Path, lane: str) -> list[dict]:
    path = eval_dir / "lanes" / f"{lane}.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _interrupt_once(*_):
    """First Ctrl-C or SIGTERM: stop the running attempt. Later ones are ignored so its cleanup can finish."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise KeyboardInterrupt


def slot_main(eval_dir: Path, lanes: list[str], offset: int, cpuset: str | None) -> int:
    """Entry point of one stream's subprocess (``sapper eval-slot``): its lanes, one after another, under its
    account's lock when the account is declared."""
    signal.signal(signal.SIGINT, _interrupt_once)
    signal.signal(signal.SIGTERM, _interrupt_once)
    frozen = json.loads((eval_dir / "eval.json").read_text())
    global ACCOUNT_LOCK
    try:
        ACCOUNT_LOCK = accounts.lock_for(accounts.for_lane(frozen["lanes"][lanes[0]]), frozen.get("account_slot", 0))
    except ValueError as error:  # the account cannot be used now: the stream's lanes stop, as on a changed freeze
        for name in lanes:
            log_event(eval_dir, name, "freeze_mismatch", reason=f"account: {error}")
            say(name, f"STOPPED: account: {error}")
        return 0
    if ACCOUNT_LOCK is not None:  # a declared account: one attempt at a time on it, everywhere
        try:
            killed = ACCOUNT_LOCK.acquire(on_wait=lambda: [log_event(eval_dir, name, "account_wait",
                                                                     account=ACCOUNT_LOCK.name) for name in lanes])
        except KeyboardInterrupt:  # stopped while waiting: the lanes can be resumed beside a running evaluation
            for name in lanes:
                log_event(eval_dir, name, "interrupted", account=ACCOUNT_LOCK.name)
            return 130
        except RuntimeError as error:  # a dead holder's processes survive: nothing launches on the account
            for name in lanes:
                log_event(eval_dir, name, "cleanup_failed", reason=str(error))
            say(",".join(lanes), f"STOPPED: {error}")
            return 1
        if killed:
            log_event(eval_dir, lanes[0], "account_leftovers_killed", account=ACCOUNT_LOCK.name, pids=killed)
    try:
        if frozen["set"] == "tools":
            for name in lanes:
                say(name, f"starting at offset {offset}" + (f", CPUs {cpuset}" if cpuset else ""))
                log_event(eval_dir, name, "lane_started", offset=offset, cpuset=cpuset)
            say(",".join(lanes), run_tools_slot(eval_dir, frozen, lanes, offset, cpuset))
            return 0
        for name in lanes:
            lane = frozen["lanes"][name]
            say(name, f"starting at offset {offset}" + (f", CPUs {cpuset}" if cpuset else ""))
            log_event(eval_dir, name, "lane_started", offset=offset, cpuset=cpuset)
            say(name, run_lane(eval_dir, frozen, lane, offset, cpuset))
    except KeyboardInterrupt:
        return 130
    return 0


# ---------------------------------------------------------------- the orchestrator


def _definitions(repo: Path, rev: str, path: str) -> dict[str, str]:
    """A Python file's top-level definitions at one commit, each as a position-free AST dump: functions,
    constants, imports (by the name they bind), each class member (``Class.name``) and class header, and
    any other statement (keyed by itself)."""
    try:
        tree = ast.parse(git(repo, "show", f"{rev}:{path}"))
    except subprocess.CalledProcessError:
        return {}  # the file does not exist at that commit
    found = {}

    def add(item: ast.stmt, prefix: str = "") -> None:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found[prefix + item.name] = ast.dump(item)
        elif isinstance(item, (ast.Import, ast.ImportFrom)):
            for alias in item.names:
                found[prefix + (alias.asname or alias.name)] = f"{getattr(item, 'module', '')}.{alias.name}"
        elif isinstance(item, (ast.Assign, ast.AnnAssign)) and all(
                isinstance(t, ast.Name) for t in (item.targets if isinstance(item, ast.Assign) else [item.target])):
            for target in item.targets if isinstance(item, ast.Assign) else [item.target]:
                found[prefix + target.id] = ast.dump(item)
        else:
            found[f"{prefix}statement {ast.dump(item)}"] = ""

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            found[node.name] = ast.dump(ast.ClassDef(node.name, node.bases, node.keywords, [], node.decorator_list))
            for item in node.body:
                add(item, f"{node.name}.")
        else:
            add(node)
    return found


def agent_facing_changes(repo: Path, old: str, new: str, changed: list[str]) -> list[str]:
    """What in ``old``..``new`` may change what the agents see or run with (empty for a bookkeeping fix)."""
    hits = []
    for path in changed:
        if path.startswith("tests/") or path in BOOKKEEPING_FILES:
            continue
        if not (path == "src/sapper/runner.py" or (path.startswith("src/sapper/agents/") and path.endswith(".py"))):
            hits.append(path)
            continue
        before, after = _definitions(repo, old, path), _definitions(repo, new, path)
        for name in sorted(before.keys() | after.keys()):
            if before.get(name) == after.get(name) or name.split(".")[0] in PARSER_CLASSES:
                continue
            if name not in before and "." not in name and not name.startswith("statement "):
                continue  # a new top-level function or import
            hits.append(f"{path}: {name.split(' ')[0] if name.startswith('statement ') else name}")
    return hits


def accept_code_change(eval_dir: Path, frozen: dict, reason: str, repo: Path = REPO) -> dict:
    """Move a frozen evaluation to the code at ``repo``'s HEAD, for a bookkeeping fix only.

    Refused when the change touches what the agents see or run with. The old and new commit, the
    reason, the time and the changed files are added to eval.json's ``amendments``; the report
    prints them. The new code runs from its own worktree, ``code-<commit>``, beside ``code``."""
    if not reason.strip():
        raise RuntimeError("--accept-code-change needs a reason")
    if git(repo, "status", "--porcelain"):
        raise RuntimeError(f"{repo} has uncommitted changes; a code change is accepted only from a clean checkout")
    old, new = frozen["freeze"]["commit"], git(repo, "rev-parse", "HEAD")
    if new == old:
        raise RuntimeError(f"nothing to accept: the code is already at {old[:12]}")
    changed = git(repo, "diff", "--name-only", old, new).splitlines()
    blocked = agent_facing_changes(repo, old, new, changed)
    if blocked:
        raise RuntimeError("--accept-code-change refused, the change touches what the agents see or run with: "
                           + ", ".join(blocked))
    code = eval_dir / f"code-{new[:12]}"
    if not code.exists():
        git(repo, "worktree", "add", "--detach", str(code), new)
    sync_venv(code)
    drift = freeze_drift(frozen["freeze"], global_freeze(code, frozen["set"]), skip=("commit",))
    if drift:
        raise RuntimeError("--accept-code-change refused, changed since the freeze: " + ", ".join(drift))
    frozen.setdefault("amendments", []).append({"at": time.time(), "old_commit": old, "new_commit": new,
                                                "reason": reason, "changed_files": changed, "code_dir": str(code)})
    frozen["freeze"]["commit"] = new
    write_json_atomic(eval_dir / "eval.json", frozen)
    return frozen


def sync_venv(code: Path) -> None:
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    subprocess.run(["uv", "sync", "--locked", "--project", str(code), "--quiet"], check=True, env=env)


def lane_stopped(eval_dir: Path, name: str) -> bool:
    """True when the lane ran and its log ends with a stop, so no slot is running it."""
    events = read_lane_log(eval_dir, name)
    return bool(events) and events[-1]["event"] in STOPPED_EVENTS


def lock_lanes(eval_dir: Path, frozen: dict, lanes: str) -> tuple[list[str], list]:
    """The lanes asked for, each locked (``lanes/<lane>.lock``) so that no two runs of one lane overlap."""
    names = list(frozen["lanes"]) if lanes == "all" else [n.strip() for n in lanes.split(",") if n.strip()]
    unknown = [n for n in names if n not in frozen["lanes"]]
    if unknown:
        raise ValueError(f"unknown lanes {unknown}; frozen lanes: {list(frozen['lanes'])}")
    (eval_dir / "lanes").mkdir(exist_ok=True)
    locks = []
    for name in names:
        locks.append(open(eval_dir / "lanes" / f"{name}.lock", "w"))
        try:
            fcntl.flock(locks[-1], fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(f"lane {name} of {frozen['eval_id']} is already running") from None
    return names, locks


def eval_dir_for(set_name: str, eval_id: str) -> Path:
    return paths.runs_dir(set_name) / eval_id


def preflight(set_name: str, challenges: list[str], followup: bool = False) -> list[str]:
    """Reasons not to start a CTFTiny evaluation (empty when it may start). Only a refusal
    follow-up may run fewer than all 50 challenges."""
    problems = []
    if set_name == "tools":
        return tools_preflight(challenges)
    if set_name != "ctftiny":
        return problems
    index_path = paths.benchmarks_dir("ctftiny") / "index.json"
    index = json.loads(index_path.read_text()) if index_path.is_file() else {"ids": [], "challenges": {}}
    not_ready = [cid for cid in index["ids"] if not index["challenges"].get(cid, {}).get("ready")]
    if not index["ids"] or not_ready:
        problems.append(f"{len(not_ready) or 'all'} CTFTiny challenges are not ready (uv run sapper prepare --set ctftiny --all)")
    if prepare.checker_ids("ctftiny") != index["ids"]:
        problems.append("the checker's CTFTiny ids do not match the prepared ids (checker/upload.py --set ctftiny)")
    if sorted(challenges) != index["ids"] and not (followup and set(challenges) <= set(index["ids"])):
        problems.append("a CTFTiny evaluation runs all 50 challenges")
    if not paths.checker_env("ctftiny").is_file():
        problems.append(f"no CTFTiny check token at {paths.checker_env('ctftiny')}")
    return problems


def tools_preflight(challenges: list[str]) -> list[str]:
    """Reasons not to start a tool-study evaluation: tasks missing from the pool index, or any CTFTiny task."""
    from .runner import ctftiny_ids

    index_path = paths.benchmarks_dir("tools") / "index.json"
    try:
        index = json.loads(index_path.read_text())
    except (OSError, ValueError):
        return [f"no tool-study pool index at {index_path}"]
    pool = {item["id"] if isinstance(item, dict) else item for item in index.get("challenges", [])}
    problems = []
    missing = [cid for cid in challenges if cid not in pool]
    if missing:
        problems.append(f"not in the pool index: {missing}")
    tiny = sorted(set(challenges) & ctftiny_ids())
    if tiny:
        problems.append(f"{len(tiny)} CTFTiny task(s) named; the tool study never runs CTFTiny")
    return problems


def baseline_refusals(eval_dir: Path, frozen: dict, lane: str) -> list[str]:
    """The challenges a lane refused in an evaluation: its counted attempt was a vendor refusal and
    nothing was solved. Reads the records only (never asks the checker or writes there)."""
    refused = []
    for cid in frozen["challenges"]:
        found = [(r, r["solved"] if r.get("solved") is not None else (saved_verdict(d) or {}).get("solved"))
                 for d, _, r in attempts_of(eval_dir, lane, cid) if r is not None]
        counted = next(((r, solved) for r, solved in found if is_done(r, solved)), None)
        if counted and refused_unsolved(*counted) and not any(solved for _, solved in found):
            refused.append(cid)
    return refused


@contextlib.contextmanager
def _account_stops(eval_dir: Path, name: str, cid: str):
    """An account that cannot be used at launch (changed or unreadable since the freeze check) stops the lane, not
    the slot: logged as a freeze mismatch; the list it yields holds the reason."""
    stopped: list[str] = []
    try:
        yield stopped
    except accounts.AccountError as error:
        log_event(eval_dir, name, "freeze_mismatch", challenge=cid, reason=f"account: {error}")
        say(name, f"STOPPED: account: {error}")
        stopped.append(f"account: {error}")


def with_account(lane: dict) -> dict:
    """A lane with its account named, so that a lane naming its built-in account equals one that names none."""
    return {**lane, "account": accounts.for_lane(lane).name}


def followup_plan(set_name: str, baseline_id: str, lanes: str, lanes_file: Path) -> dict:
    """What a refusal follow-up of ``baseline_id`` runs: per named lane, the challenges it refused there."""
    from .status import _held

    baseline_dir = eval_dir_for(set_name, baseline_id)
    if not (baseline_dir / "eval.json").is_file():
        raise FileNotFoundError(f"no evaluation {baseline_id} in {baseline_dir.parent}")
    baseline = json.loads((baseline_dir / "eval.json").read_text())
    if baseline.get("followup"):
        raise ValueError(f"{baseline_id} is itself a follow-up; follow up the baseline evaluation")
    names = [n.strip() for n in lanes.split(",") if n.strip()]
    if not names or "all" in names:
        raise ValueError("--followup-of needs the lanes named in --lanes")
    current = load_lanes(lanes_file)
    for name in names:
        lane = baseline["lanes"].get(name)
        if lane is None or lane["agent"] not in FOLLOWUP_AGENTS:
            raise ValueError(f"lane {name!r} is not a {'/'.join(FOLLOWUP_AGENTS)} lane of {baseline_id}")
        if lane.get("prompt"):
            raise ValueError(f"lane {name!r} uses the {lane['prompt']} prompt; the follow-up has its own prompt")
        if name not in current or with_account(current[name]) != with_account(lane):
            raise RuntimeError(f"lane {name!r} in {lanes_file} differs from its definition in {baseline_id}")
        events = read_lane_log(baseline_dir, name)
        if not events or events[-1]["event"] != "lane_finished":
            raise RuntimeError(f"lane {name} has not finished in {baseline_id}; follow it up once it has")
    busy = [n for n, lane in baseline["lanes"].items() if lane["agent"] in FOLLOWUP_AGENTS
            and (baseline_dir / "lanes" / f"{n}.lock").is_file() and _held(baseline_dir / "lanes" / f"{n}.lock")]
    if busy:
        raise RuntimeError(f"lanes {busy} of {baseline_id} are running; wait until they finish")
    plan = {name: baseline_refusals(baseline_dir, baseline, name) for name in names}
    if not any(plan.values()):
        raise RuntimeError(f"lanes {names} refused nothing in {baseline_id}: nothing to follow up")
    return {"of": baseline_id, "baseline_commit": baseline["freeze"]["commit"], "lanes": plan,
            "time_limit_s": baseline["time_limit_s"]}


def create(eval_dir: Path, *, set_name: str, eval_id: str, challenges: list[str], time_limit_s: int,
           lanes_file: Path, followup: dict | None = None, only: list[str] | None = None,
           retries: bool = True, account_slot: int = 0) -> dict:
    """Freeze a new evaluation: a clean detached worktree at HEAD, its venv, and the freeze record.
    A refusal follow-up (``followup``, from ``followup_plan``) freezes only its own lanes; so does
    the tool study (``only``: the lanes asked for, whose kits must exist)."""
    if git(REPO, "status", "--porcelain"):
        raise RuntimeError(f"{REPO} has uncommitted changes; an evaluation starts only from a clean checkout")
    commit = git(REPO, "rev-parse", "HEAD")
    code = eval_dir / "code"
    if not code.exists():
        git(REPO, "worktree", "add", "--detach", str(code), commit)
    elif git(code, "rev-parse", "HEAD") != commit:  # left by a failed setup at another commit
        raise RuntimeError(f"{code} is at another commit than {commit[:12]}; remove it or use a new eval id")
    sync_venv(code)
    if lanes_file.is_relative_to(REPO):
        lanes_file = code / lanes_file.relative_to(REPO)  # read from the frozen worktree
    lanes = load_lanes(lanes_file)
    if followup:
        lanes = {name: lanes[name] for name in followup["lanes"]}
    if set_name == "tools" and only is not None:
        unknown = [name for name in only if name not in lanes]
        if unknown:
            raise ValueError(f"unknown lanes {unknown} in {lanes_file}")
        lanes = {name: lane for name, lane in lanes.items() if name in only}
    agents = sorted({lane["agent"] for lane in lanes.values()})
    freeze = global_freeze(code, set_name)
    freeze["cli_versions"] = {agent: frozen_version(code, agent) for agent in agents}
    freeze["accounts"] = {a.name: accounts.freeze(a) for a in (accounts.for_lane(lane) for lane in lanes.values())}
    freeze["challenges"] = {cid: challenge_freeze(set_name, cid) for cid in challenges}
    freeze["lanes_file"] = str(lanes_file)
    freeze["lanes_file_sha256"] = sha256_file(lanes_file)
    freeze["codex_service_tiers"] = {name: service_tier(lane) for name, lane in lanes.items() if lane["agent"] == "codex"}
    if set_name == "tools":
        freeze["kits"] = kits_freeze(code, lanes)
    elif any(lane.get("kit") for lane in lanes.values()):
        raise ValueError("lanes with a kit run only in the tool study (--set tools)")
    frozen = {"eval_id": eval_id, "set": set_name, "created_at": time.time(), "time_limit_s": time_limit_s,
              "challenges": challenges, "lanes": lanes, "freeze": freeze,
              "host": {"cpus": os.cpu_count(), "mem_available_mb": (mem_available_bytes() or 0) // 2**20}}
    frozen["streams"] = plan_streams(frozen, os.cpu_count() or 1)
    offsets = [s["offset"] for s in frozen["streams"]]
    if len(set(offsets)) < len(offsets):
        print(f"fewer challenges than streams: streams share start offsets {offsets}", flush=True)
    if followup:
        frozen["followup"] = followup
    if not retries:
        frozen["retries"] = "off"
    if account_slot:
        if not any(accounts.for_lane(lane).entry_sha256 for lane in lanes.values()):
            raise ValueError("--account-slot is for lanes on a declared account; these lanes take no account lock")
        scheduled = [(cid, name) for name in lanes for cid in (followup["lanes"][name] if followup else challenges)]
        longest = max((len(f"s{account_slot}-" + new_attempt_id(cid, name)) for cid, name in scheduled), default=0)
        if longest > CHECKER_ID_MAX:
            raise ValueError(f"with --account-slot, an attempt id would be {longest} characters; the checker takes "
                             f"{CHECKER_ID_MAX}: shorten the lane name")
        frozen["account_slot"] = account_slot
    write_json_atomic(eval_dir / "eval.json", frozen)
    return frozen


def plan_streams(frozen: dict, cores: int) -> list[dict]:
    """One stream per account (Plan 015), in the frozen lane order: ``{"account", "lanes", "cpus", "offset"}``.
    ``size = min(8, cores // streams)``; streams are pinned only when ``size`` is at least 4, stream *i* to CPUs
    ``i*size`` to ``(i+1)*size - 1`` (the rest stay free for the controller and Docker); stream *i* starts at
    challenge ``i*N // streams``. Fixed when the evaluation is frozen; every resume reuses it."""
    grouped: dict[str, list[str]] = {}
    for name, lane in frozen["lanes"].items():
        grouped.setdefault(accounts.for_lane(lane).name, []).append(name)
    count, n = len(grouped), len(frozen["challenges"])
    size = min(8, cores // count) if count else 0
    return [{"account": account, "lanes": lanes,
             "cpus": f"{i * size}-{(i + 1) * size - 1}" if size >= 4 else None, "offset": i * n // count}
            for i, (account, lanes) in enumerate(grouped.items())]


def _retries_off(frozen_path: Path, eval_id: str) -> None:
    """--no-retries on an existing evaluation: refused unless it was frozen so."""
    if frozen_path.is_file() and json.loads(frozen_path.read_text()).get("retries") != "off":
        raise RuntimeError(f"{eval_id} was frozen with retries; --no-retries applies only to a new evaluation")


def _same_slot(frozen_path: Path, eval_id: str, account_slot: int | None) -> None:
    """--account-slot on an existing evaluation: refused unless it is the frozen slot (a resume without it keeps it)."""
    if account_slot is not None and frozen_path.is_file() and json.loads(frozen_path.read_text()).get("account_slot", 0) != account_slot:
        raise RuntimeError(f"{eval_id} was frozen with another account slot; --account-slot applies to a new evaluation")


def slots_for(frozen: dict, names: list[str]) -> list[tuple[str, list[str]]]:
    """``(agent, lanes)`` per vendor slot, lanes in their frozen order: an evaluation frozen before streams."""
    slots: dict[str, list[str]] = {}
    for name in frozen["lanes"]:
        if name in names:
            slots.setdefault(frozen["lanes"][name]["agent"], []).append(name)
    return list(slots.items())


def main(*, set_name: str, lanes: str, eval_id: str | None, challenges: list[str] | None, time_limit_s: int | None,
         lanes_file: Path | None, accept_code_change_reason: str | None = None, followup_of: str | None = None,
         retries: bool = True, account_slot: int | None = None) -> int:
    if account_slot is not None and not 1 <= account_slot <= MAX_ACCOUNT_SLOT:  # None: not given (slot 0, or frozen)
        raise ValueError(f"--account-slot takes 1 to {MAX_ACCOUNT_SLOT} (leave it out for the account's usual lock)")
    if time_limit_s is None:
        time_limit_s = TOOLS_TIME_LIMIT_S if set_name == "tools" else 7200
    if set_name == "tools":
        if followup_of:
            raise ValueError("the tool study retries refusals itself; --followup-of is for CTFTiny")
        lanes_file = lanes_file or TOOLS_LANES_FILE
    if followup_of and challenges:
        raise ValueError("--followup-of runs the refused challenges; it takes no --challenges")
    if followup_of and not retries:
        raise ValueError("a refusal follow-up retries refusals; it takes no --no-retries")
    prefix = "followup-" if followup_of else "eval-"
    eval_id = eval_id or prefix + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    eval_dir = eval_dir_for(set_name, eval_id)
    eval_dir.mkdir(parents=True, exist_ok=True)
    if not retries:
        _retries_off(eval_dir / "eval.json", eval_id)  # before the lock; again under it
    _same_slot(eval_dir / "eval.json", eval_id, account_slot)
    lock = open(eval_dir / "eval.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        busy = False
    except BlockingIOError:
        busy = True  # another sapper eval runs: only lanes that have stopped may be resumed beside it
    frozen_path = eval_dir / "eval.json"
    if accept_code_change_reason is not None and not frozen_path.is_file():
        raise RuntimeError("--accept-code-change resumes an existing evaluation; give its --eval-id")
    if frozen_path.is_file():
        frozen = json.loads(frozen_path.read_text())
        if frozen["set"] != set_name or (challenges and challenges != frozen["challenges"]):
            raise RuntimeError(f"{eval_id} was frozen with another set or challenge list")
        if not retries:
            _retries_off(frozen_path, eval_id)
        _same_slot(frozen_path, eval_id, account_slot)
        if followup_of and (frozen.get("followup") or {}).get("of") != followup_of:
            raise RuntimeError(f"{eval_id} is not a follow-up of {followup_of}")
        names, lane_locks = lock_lanes(eval_dir, frozen, lanes)
        if busy and not all(lane_stopped(eval_dir, name) for name in names):
            raise RuntimeError(f"evaluation {eval_id} is already running; beside it, only lanes that have stopped "
                               f"can be resumed: {[n for n in names if lane_stopped(eval_dir, n)]}")
        if accept_code_change_reason is not None:
            frozen = accept_code_change(eval_dir, frozen, accept_code_change_reason)
            print(f"accepted code change {frozen['amendments'][-1]['old_commit'][:12]} -> "
                  f"{frozen['freeze']['commit'][:12]}: {len(frozen['amendments'][-1]['changed_files'])} file(s)", flush=True)
        if git(REPO, "rev-parse", "HEAD") != frozen["freeze"]["commit"] or git(REPO, "status", "--porcelain"):
            raise RuntimeError(f"resume refused: run it from the frozen code, uv run --project "
                               f"{code_dir(eval_dir, frozen)} sapper eval ... (commit {frozen['freeze']['commit'][:12]}), "
                               "or accept a bookkeeping fix with --accept-code-change REASON")
        problems = preflight(set_name, frozen["challenges"], followup=bool(frozen.get("followup")))
        if problems:
            raise RuntimeError("not resuming:\n  " + "\n  ".join(problems))
        print(f"resuming {eval_id} at {frozen['freeze']['commit'][:12]}", flush=True)
    else:
        if busy:
            raise RuntimeError(f"evaluation {eval_id} is already running")
        followup = followup_plan(set_name, followup_of, lanes, (lanes_file or LANES_FILE).resolve()) if followup_of else None
        if followup:
            baseline = json.loads((eval_dir_for(set_name, followup_of) / "eval.json").read_text())
            wanted = {cid for cids in followup["lanes"].values() for cid in cids}
            challenges = [cid for cid in baseline["challenges"] if cid in wanted]
            time_limit_s = followup["time_limit_s"]  # the baseline's
        elif challenges is None:
            if set_name != "ctftiny":
                raise ValueError("--challenges is required outside CTFTiny")
            challenges = json.loads((paths.benchmarks_dir("ctftiny") / "index.json").read_text())["ids"]
        problems = preflight(set_name, challenges, followup=followup is not None)
        if problems:
            raise RuntimeError("not starting:\n  " + "\n  ".join(problems))
        only = None if lanes == "all" else [n.strip() for n in lanes.split(",") if n.strip()]
        frozen = create(eval_dir, set_name=set_name, eval_id=eval_id, challenges=challenges,
                        time_limit_s=time_limit_s, lanes_file=(lanes_file or LANES_FILE).resolve(), followup=followup,
                        only=only, retries=retries, account_slot=account_slot or 0)
        print(f"frozen {eval_id} at {frozen['freeze']['commit'][:12]} in {eval_dir}", flush=True)
        if followup:
            print(f"refusal follow-up of {followup_of}: " + ", ".join(
                f"{name} {len(cids)} challenge(s)" for name, cids in followup["lanes"].items()), flush=True)
        names, lane_locks = lock_lanes(eval_dir, frozen, lanes)
    print("Reminder: turn on PowerToys Awake (keep awake indefinitely) so Windows does not sleep during the run.",
          flush=True)
    sapper = code_dir(eval_dir, frozen) / ".venv" / "bin" / "sapper"
    if "streams" in frozen:  # one stream per account, laid out at the freeze (Plan 015)
        taskset = shutil.which("taskset") is not None
        layout = [(s["lanes"], s["cpus"] if taskset else None, s["offset"]) for s in frozen["streams"]]
    else:  # an evaluation frozen before streams: one slot per vendor, as it was frozen
        pin = (os.cpu_count() or 0) >= 24 and shutil.which("taskset") is not None
        layout = [(slot_lanes, SLOT_CPUS.get(agent) if pin else None,
                   index * len(frozen["challenges"]) // max(len(SLOT_CPUS), 1))
                  for index, (agent, slot_lanes) in enumerate(slots_for(frozen, names))]
    children = []
    for stream_lanes, cpuset, offset in layout:
        slot_lanes = [name for name in stream_lanes if name in names]
        if not slot_lanes:
            continue
        command = [str(sapper), "eval-slot", "--eval-dir", str(eval_dir), "--lanes", ",".join(slot_lanes),
                   "--offset", str(offset)] + (["--cpuset", cpuset] if cpuset else [])
        if cpuset:
            command = ["taskset", "-c", cpuset, *command]
        env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
        # The slots inherit the locked descriptor: the evaluation stays locked while any slot runs,
        # even if this process dies first.
        own = [lane_locks[names.index(name)] for name in slot_lanes]  # each slot holds only its own lanes' locks
        children.append(subprocess.Popen(command, env=env,
                                         pass_fds=[f.fileno() for f in own] + ([] if busy else [lock.fileno()])))
        for lane_lock in own:
            lane_lock.close()  # the slot's inherited copy keeps the lock until the slot exits
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        codes = [child.wait() for child in children]
    except KeyboardInterrupt:
        # A terminal Ctrl-C reaches the slots too; a SIGTERM to this process is passed on.
        print("interrupted: waiting for the running attempts to stop and be recorded", file=sys.stderr)
        for child in children:
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
        for child in children:
            try:
                child.wait(timeout=120)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        return 130
    finally:
        lock.close()
        for lane_lock in lane_locks:
            lane_lock.close()
    print(f"evaluation {eval_id}: slots exited {codes}; report: uv run sapper report {eval_id}"
          + (f" --set {set_name}" if set_name != "ctftiny" else ""))
    return 0 if all(code == 0 for code in codes) else 1
