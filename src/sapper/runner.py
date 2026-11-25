"""Run one agent on one prepared challenge, stop it on the first correct flag, and record it.

Layout of one attempt (``<id>`` = attempt id; ``<root>`` = ``/srv/sapper/runs/dev`` for a
single run, or the evaluation's ``attempts/`` folder):

    /srv/sapper/work/<id>/               the agent's folder: only the player files
    <root>/<id>/
        started.json                     written before the agent starts
        attempt.json                     everything below, written at the end, atomically
        bin/sapper-submit                the per-attempt submit script
        submissions.jsonl                one line per sapper-submit call (flag hashes only)
        output-checks.jsonl              flags the runner found in the transcript and checked
        agent/                           the adapter's log_dir: raw transcript
    <root>/attempts.jsonl                one summary line per attempt (the ledger)

An attempt outside every evaluation (``sapper run --extra``, the only way to run a CTFTiny
challenge outside ``sapper eval``) uses ``<root>`` = ``/srv/sapper/runs/<ctftiny|dev>/extra``.

A Hack The Box attempt (``set_name="htb"``, ``htb=HtbAttempt(...)``, Plan 008) works in its
challenge's persistent folder ``/srv/sapper/work/htb/<event>/<challenge>/`` instead of a fresh
copy, ``<root>`` is the controller's attempts folder under ``/srv/sapper/runs/htb/``, and the run
folder also holds ``htb/candidates.jsonl`` and ``htb/verdicts.json`` (``sapper.submit``).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import resource
import secrets
import shutil
import stat
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import accounts, audit, egress, kits, paths, prepare, procs, prompt, sandbox, services, submit
from .agents import load
from .agents.base import Account, Adapter, AttemptResult, AttemptSpec
from .watch import Watcher

TOOLKIT_BIN = "/opt/sapper-toolkit/.venv/bin"
STOP_GRACE_S = 15  # backstop after the time limit, in case an adapter overruns
MEMORY_SAMPLE_S = 2
# Added to every agent's environment: keeps Claude Code from updating itself mid-evaluation.
FREEZE_ENV = {"DISABLE_AUTOUPDATER": "1"}
# Sets a kit may run on: the tool study's pool, the uptake study's dev-split and synthetic tasks (Plan 007),
# and Hack The Box attempts (Plan 008).
KIT_SETS = ("tools", "dev", "uptake", "htb")
TARGET_MAX_BYTES = 4096


@dataclass(frozen=True, kw_only=True)
class HtbAttempt:
    """What the HTB controller (Plan 008) gives ``run_attempt`` for one attempt (``set_name="htb"``)."""
    meta: dict                  # id, name, category, description
    files: tuple[str, ...]      # the original player-file names, for the prompt
    workdir: Path               # the challenge's persistent folder: files, TARGET, NOTES.md (prepared by the controller)
    event_name: str             # the event's name, for the prompt
    context: str | None = None  # the prompt's context statement; None = prompt.HTB_CONTEXT for event_name
    wait_s: float = 25          # how long sapper-submit waits for a verdict
    submissions: Path           # a controller-only path the Watcher reads; nobody writes it
    parallel: str | None = None  # the parallel-mode paragraph (prompt.PARALLEL[agent]) placed before the rules, or None


def read_target(workdir: Path) -> str | None:
    """The text of ``workdir/TARGET`` (worker-writable: no links, no FIFOs, bounded), or None."""
    try:
        fd = os.open(workdir / "TARGET", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, TARGET_MAX_BYTES).decode(errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def target_host(text: str | None) -> str | None:
    """The host named in a TARGET file's text (``host:port``, ``host port``, ``nc host port`` or a URL)."""
    for word in (text or "").split():
        try:
            host = urlsplit(word).hostname if "://" in word else (word.rsplit(":", 1)[0] if word.count(":") == 1 else word)
        except ValueError:  # a malformed URL (e.g. "http://[") in the worker-writable file names no host
            continue
        if host and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}|[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", host):
            return host
    return None


def with_note(note: str, text: str) -> str:
    """A prompt note (``sapper run --prompt-note``): the note, then the prompt unchanged, then the note again."""
    return note + "\n\n" + text + "\n" + note + "\n"


def new_attempt_id(challenge: str, agent: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{challenge}-{agent}-{secrets.token_hex(2)}"


def _agent_path(bin_dir: Path, kit_bin: Path | None = None) -> str:
    parts = [str(bin_dir)] + ([str(kit_bin)] if kit_bin else [])
    if Path(TOOLKIT_BIN).is_dir():
        parts.append(TOOLKIT_BIN)
    return ":".join(parts + [os.environ.get("PATH", "/usr/bin:/bin")])


def write_json_atomic(path: Path, data: dict) -> None:
    """Write ``path`` so that it is either absent or complete, never half written."""
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("w") as handle:
        handle.write(json.dumps(data, indent=1, default=str) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def mem_available_bytes() -> int | None:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError):
        pass
    return None


class MemorySampler:
    """Peak summed resident memory of the attempt's processes (by marker), and the lowest MemAvailable."""

    def __init__(self, attempt_id: str):
        self.attempt_id, self.peak_rss, self.min_available = attempt_id, 0, mem_available_bytes()
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _sample(self) -> None:
        total = 0
        for pid in procs.marked(self.attempt_id):
            try:
                for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                    if line.startswith("VmRSS:"):
                        total += int(line.split()[1]) * 1024
            except (OSError, ValueError):
                continue
        self.peak_rss = max(self.peak_rss, total)
        available = mem_available_bytes()
        if available is not None:
            self.min_available = available if self.min_available is None else min(self.min_available, available)

    def _loop(self) -> None:
        while not self._done.wait(MEMORY_SAMPLE_S):
            self._sample()

    def start(self) -> None:
        self._thread.start()

    def finish(self) -> dict:
        self._done.set()
        if self._thread.ident is not None:  # setup may fail before the sampler starts
            self._thread.join(timeout=5)
        mb = lambda n: None if n is None else round(n / 2**20)  # noqa: E731
        return {"peak_rss_mb": mb(self.peak_rss), "min_available_mb": mb(self.min_available),
                "children_max_rss_mb": round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024)}


def _run_adapter(adapter: Adapter, spec: AttemptSpec, stop: threading.Event,
                 interrupted: threading.Event | None = None) -> AttemptResult:
    """Run the adapter in a thread so Ctrl-C and the backstop timer can set ``stop``.

    A Ctrl-C (or SIGTERM turned into one) also sets ``interrupted``: the attempt was cut
    short by the operator, so it can never count as a finished attempt.
    """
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
        if interrupted is not None:
            interrupted.set()
        stop.set()
        thread.join(timeout=30)
    finally:
        backstop.cancel()
    if "result" in box:
        return box["result"]
    return AttemptResult(end_reason="error", started_at=started, ended_at=time.time(), transcript_path=None,
                         commands=[], error=box.get("error", "adapter did not return"), capture_complete=False)


def only_late(checks: list[dict], deadline_at: float | None) -> bool:
    """True when the checker logged correct flags but every one of them after ``deadline_at``
    (the checker's own ``checked_at``). Unknown times or no deadline count as on time."""
    correct = [c for c in checks if c.get("correct")]
    if not correct or deadline_at is None:
        return False
    for check in correct:
        try:
            at = datetime.fromisoformat(str(check.get("checked_at")).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return False
        if at <= deadline_at:
            return False
    return True


def _checker_settings(path: Path) -> dict | None:
    try:
        env = submit.load_env(path)
    except OSError:
        return None
    return env if env.get("SAPPER_CHECK_URL") and env.get("SAPPER_CHECK_TOKEN") else None


def run_attempt(*, challenge: str, agent: str, model: str = "default", effort: str | None = None,
                time_limit_s: int = 1800, set_name: str = "dev", adapter: Adapter | None = None,
                runs_root: Path | None = None, extra: dict | None = None, cpuset: str | None = None,
                attempt_id: str | None = None, followup_prompt: bool = False, agent_env: dict | None = None,
                prompt_note: str | None = None, prompt_variant: str | None = None,
                kit: str | None = None, card_only: bool = False, card_override: str | None = None,
                kit_options: dict | None = None, stop_when=None, htb: HtbAttempt | None = None,
                account: Account | None = None) -> dict:
    """Run one attempt end to end; return the attempt record (also written to attempt.json).

    ``sapper eval`` passes ``runs_root`` (its attempts folder), ``extra`` (eval id, lane and
    other fields copied into the record), ``cpuset`` (the CPUs its slot is pinned to, also
    given to the server containers) and the ``attempt_id`` it recorded as started. A refusal
    follow-up also passes ``followup_prompt`` (use ``prompt.build_followup``) and ``agent_env``
    (added to the agent's environment). ``sapper run --extra`` passes ``extra`` with
    ``outside_evaluation`` (the only way a CTFTiny attempt runs outside ``sapper eval``) and may
    pass ``prompt_note`` (``with_note``). ``prompt_variant`` (a lane's ``prompt``): ``"parallel"`` or
    ``"parallel_explicit"`` uses ``prompt.build_parallel``; ``None`` or ``"baseline"`` the baseline prompt.

    The tool study (``set_name="tools"``) always runs with a kit: ``kit`` (a lane's, default ``K0``)
    and ``card_only``. Its prompt is ``prompt.build_study`` with the kit's card; the kit's wrappers go
    on PATH through recording stubs and its MCP server through the recording proxy (``sapper.kits``);
    the record gains ``kit`` (the arm and its tool uptake) and ``egress`` (``sapper.egress``).

    The tool-uptake study (Plan 007, ``sapper.uptake``) runs kits on the ``dev`` and ``uptake`` sets too
    and may pass: ``card_override`` (the card text to use instead of the kit's; ``""`` = no card in the
    prompt), ``kit_options`` (``sapper.kits.prepare``'s ``instructions``, ``eager_mcp``,
    ``mcp_instructions``, ``record_programs``) and ``stop_when`` (called with the run folder about every
    0.5 s while the agent runs; a non-empty string it returns stops the attempt and is recorded as
    ``stop_when``). The ``uptake`` set has no checker upload: ``sapper-submit`` records a local receipt.

    A Hack The Box attempt (Plan 008) is ``set_name="htb"`` with ``htb`` (an ``HtbAttempt``); each
    requires the other, and ``runs_root`` must lie under ``<data>/runs/htb`` (so the worker gets the
    HTB view, ``sandbox.is_htb_run``). The challenge is not loaded from a prepared set and nothing is
    copied: the agent works in ``htb.workdir``, the folder the controller prepared and keeps across
    attempts. No local server is started. There is **no checker**: ``paths.checker_env`` is never
    called, no output is checked, no checker log is read, and ``solved`` stays None (the controller's
    flag gate decides). The Watcher reads ``htb.submissions``, a controller-only file, so nothing the
    worker writes can stop the attempt. ``sapper-submit`` gets the HTB config (``sapper.submit``):
    candidates and verdicts in ``<run dir>/htb/``, waiting up to ``htb.wait_s`` for a verdict. The
    prompt is ``prompt.build_htb`` (with the kit's card and ``htb.parallel``, if any); ``prompt_note`` still applies;
    ``prompt_variant`` and ``followup_prompt`` are refused. Kits and ``stop_when`` work as on the
    study sets, except that ``kits.STUDY_ENV`` is not applied and the egress check allows the host
    in ``./TARGET`` and is informational (``record["egress"]["informational"]``, never ``void``). The internet is
    allowed (``prompt.HTB_RULES``; the adapters turn their web tools on, ``sandbox.is_htb_run``): the audit lists web
    use and hosts other than the target under ``record["audit"]["internet"]`` and does not flag them.
    """
    if htb is not None and set_name != "htb":
        raise ValueError("htb= is for Hack The Box attempts only (set_name='htb')")
    if set_name == "htb":
        if htb is None:
            raise ValueError("a Hack The Box attempt (set_name='htb') needs htb= (an HtbAttempt)")
        if prompt_variant not in (None, "baseline") or followup_prompt:
            raise ValueError("a Hack The Box attempt uses its own prompt (prompt.build_htb) only")
        if runs_root is None or not sandbox.is_htb_run(Path(runs_root) / "_"):
            raise ValueError(f"a Hack The Box attempt's runs_root must lie under {paths.data_dir() / 'runs' / 'htb'}")
        if not htb.workdir.is_dir():
            raise FileNotFoundError(f"the challenge folder {htb.workdir} does not exist (the controller prepares it)")
    if prompt_variant not in (None, *prompt.PROMPT_VARIANTS):
        raise ValueError(f"unknown prompt variant {prompt_variant!r}")
    if prompt_variant in prompt.PARAGRAPHS and followup_prompt:
        raise ValueError(f"the refusal follow-up uses its own prompt, not the {prompt_variant} variant")
    if set_name == "ctftiny" and not ((extra or {}).get("eval_id") or (extra or {}).get("outside_evaluation")):
        raise ValueError("CTFTiny attempts run only inside an evaluation (uv run sapper eval --set ctftiny ...) "
                         "or as an extra attempt (uv run sapper run --set ctftiny --extra ...)")
    if (kit is not None or card_override is not None or kit_options or stop_when) and set_name not in KIT_SETS:
        raise ValueError("kits are for the tool study only (--set tools), the uptake study (--set dev or uptake) "
                         "or Hack The Box attempts (htb)")
    if set_name not in ("tools", "htb") and kit is not None and challenge in ctftiny_ids():
        raise ValueError(f"{challenge} is a CTFTiny challenge; kits never run on CTFTiny")
    if set_name == "tools":
        if prompt_variant not in (None, "baseline") or followup_prompt or prompt_note is not None:
            raise ValueError("the tool study uses its own prompt (prompt.build_study) only")
        if challenge in ctftiny_ids():
            raise ValueError(f"{challenge} is a CTFTiny challenge; the tool study never runs CTFTiny")
        kit = kit or kits.CONTROL
    kit_def = kits.load(kit) if kit else None  # raises on a missing kit before anything starts
    meta, files_dir = (htb.meta, None) if htb else prepare.load_challenge(set_name, challenge)
    if account is None:
        account = accounts.builtin(agent)
        if account is None:
            raise ValueError(f"harness {agent!r} has no built-in account; give the attempt one")
    launch_key = None
    try:
        if account is not None and (why := accounts.usable(agent, account)):
            raise accounts.AccountError(why)
        if account.entry_sha256 is not None:  # a declared account: the same-key rule, and its key as launched
            accounts.check_keys(accounts.declared())
            launch_key = accounts.read_key(account)
    except ValueError as error:  # AccountError included: every account problem at launch stops the lane
        raise accounts.AccountError(str(error)) from None
    adapter = adapter or load(agent)
    attempt_id = attempt_id or new_attempt_id(challenge, agent)
    runs_root = runs_root or paths.runs_dir(set_name)
    workdir = htb.workdir if htb else paths.work_dir() / attempt_id
    run_dir = runs_root / attempt_id
    log_dir, bin_dir = run_dir / "agent", run_dir / "bin"
    for folder in (log_dir, bin_dir):
        folder.mkdir(parents=True)
    if htb:
        files = list(htb.files)
        target_text = read_target(workdir)
        allowed_hosts = tuple(h for h in [target_host(target_text)] if h)
        submissions, checker_env, no_checker = htb.submissions, None, True
        (run_dir / "htb").mkdir(mode=0o700)
        submit.write_script(bin_dir / "sapper-submit", {
            "attempt_id": attempt_id, "set": set_name, "challenge": challenge,
            "htb": {"candidates": str(run_dir / "htb" / "candidates.jsonl"),
                    "verdicts": str(run_dir / "htb" / "verdicts.json"), "wait_s": htb.wait_s},
        })
    else:
        if files_dir.is_dir():
            shutil.copytree(files_dir, workdir, symlinks=False)
        else:
            workdir.mkdir(parents=True)
        files = sorted(p.relative_to(workdir).as_posix() for p in workdir.rglob("*") if p.is_file())
        submissions = run_dir / "submissions.jsonl"
        checker_env = paths.checker_env(set_name)
        local = set_name in paths.LOCAL_RECEIPT_SETS  # no checker: a local receipt, never a grade
        no_checker = local
        submit.write_script(bin_dir / "sapper-submit", {
            "attempt_id": attempt_id, "set": set_name, "challenge": challenge,
            "submissions": str(submissions), "checker_env": str(checker_env), **({"local_receipt": True} if local else {}),
        })

    kit_spec, kit_bin, kit_dir = None, None, run_dir / "kit"
    if kit:
        kit_spec, kit_bin = kits.prepare(kit_def, card_only, attempt_id, kit_dir, attempt_id, **(kit_options or {}))

    stop, interrupted, poll_done = threading.Event(), threading.Event(), threading.Event()
    poller = None
    record: dict = {"attempt_id": attempt_id, "set": set_name, "challenge": challenge, "agent": agent,
                    "model": model, "effort": effort, "time_limit_s": time_limit_s,
                    "prompt_variant": "htb" if htb else ("study" if kit else prompt_variant) or "baseline",
                    **(extra or {}), "account": account.record(),
                    "workdir": str(workdir), "run_dir": str(run_dir), "created_at": time.time(),
                    "created_mono": time.monotonic(), "cpuset": cpuset, "load_avg_start": os.getloadavg()}
    write_json_atomic(run_dir / "started.json", {k: record[k] for k in (
        "attempt_id", "set", "challenge", "agent", "model", "effort", "created_at")} | (extra or {})
                      | {"account": record["account"]})
    server = None
    result = None
    watcher = None
    sampler = MemorySampler(attempt_id)
    net_watch = None
    containers_before: set[str] | None = None
    try:
        try:
            containers_before = services.all_containers()
        except Exception as error:
            record["docker_error"] = f"{type(error).__name__}: {error}"
        if not htb and meta.get("server"):
            server = services.start(attempt_id, meta["server"], env_dir=files_dir.parent / "server-env",
                                    cpuset=cpuset)
            record["server"] = {k: server.get(k) for k in ("host", "port", "gateway", "ready_s")}
        card = (kits.card_for(kit_def, card_only) if card_override is None else card_override) if kit else None
        if htb:
            text = prompt.build_htb(meta, files, htb.event_name, card, htb.context,
                                    target=bool((target_text or "").strip()), parallel=htb.parallel)
        elif kit:
            text = prompt.build_study(meta, files, server, card)
        elif prompt_variant in prompt.PARAGRAPHS:
            text = prompt.build_parallel(meta, files, server, agent, prompt_variant)
        else:
            text = (prompt.build_followup if followup_prompt else prompt.build)(meta, files, server)
        if prompt_note is not None:
            text = with_note(prompt_note, text)
        spec = AttemptSpec(
            attempt_id=attempt_id, challenge=challenge, workdir=workdir, log_dir=log_dir, prompt=text,
            time_limit_s=time_limit_s, model=model, effort=effort,
            env={**FREEZE_ENV, **(kits.STUDY_ENV if kit and not htb else {}), **(agent_env or {}),
                 "PATH": _agent_path(bin_dir, kit_bin), procs.MARKER: attempt_id},
            kit=kit_spec, check_token=None if no_checker else checker_env, account=account,
        )
        record["prompt"] = text
        record["prompt_sha256"] = hashlib.sha256(text.encode()).hexdigest()
        watcher = Watcher(stop=stop, submissions=submissions, log_dir=log_dir,
                          output_checks=run_dir / "output-checks.jsonl",
                          checker=None if no_checker else _checker_settings(checker_env),
                          set_name=set_name, challenge=challenge, attempt_id=attempt_id, prompt=text)
        watcher.start()  # before the agent, so no submission is missed
        sampler.start()
        if kit:
            net_watch = egress.Watch(attempt_id, allowed_hosts if htb else services.allowed_hosts(server)).start()
        start_mono = time.monotonic()
        record["deadline_at"] = time.time() + time_limit_s  # a correct flag checked after this does not count
        if stop_when is not None:
            poller = threading.Thread(target=_poll_stop_when, args=(stop_when, run_dir, stop, record),
                                      kwargs={"done": poll_done}, daemon=True)
            poller.start()
        result = _run_adapter(adapter, spec, stop, interrupted)
        end_mono = time.monotonic()
        record["agent_start_mono"], record["agent_end_mono"] = start_mono, end_mono
    except KeyboardInterrupt:
        interrupted.set()
    except Exception as error:
        record["runner_error"] = f"{type(error).__name__}: {error}"
    finally:
        poll_done.set()  # the stop_when poller never outlives the adapter (a late call could act on a finished attempt)
        if poller is not None:
            poller.join(timeout=STOP_GRACE_S)
        record["memory"] = sampler.finish()
        if net_watch is not None:
            net_watch.finish()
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
    record["interrupted"] = interrupted.is_set()
    keys: list[str] = []
    if account.entry_sha256 is not None:  # a declared account: its key out of the result, and was it seen?
        result, keys = _guard_key(record, result, launch_key, account,
                                  [run_dir, workdir, workdir.with_name(workdir.name + ".tmp")])
    if kit:
        commands = result.commands if result is not None else []
        record["kit"] = kits.summarise(kit_def, card_only, commands, kit_dir,
                                       kits.kit_sha256(kit_def.dir) if kit_def else None)
        # On HTB the internet is allowed: the contacts are recorded for the owner and never void or rerun the attempt.
        record["egress"] = egress.verdict(net_watch, commands, allowed_hosts if htb else services.allowed_hosts(server),
                                          informational=htb is not None)
        for key in keys:  # tool names in the kit's logs come from the agent's own output
            record["kit"], record["egress"] = accounts.redact(record["kit"], key), accounts.redact(record["egress"], key)
    allowed_mcp = kits.allowed_mcp(kit_def, card_only) if kit else {}
    return _finish(record, result, watcher, run_dir, workdir, bin_dir, server, None if no_checker else checker_env,
                   runs_root, allowed_mcp, allowed_hosts if htb else None, internet=htb is not None)


def _guard_key(record: dict, result: AttemptResult | None, launched: str, account: Account, folders: list[Path]
               ) -> tuple[AttemptResult | None, list[str]]:
    """An attempt on a declared account: the key's value as launched replaced by ``[key]`` in every string of the
    adapter's result (it reaches attempts.jsonl and the lane log), and ``record["key_seen"]``: whether the exact key
    is in a file of the attempt's run, work or /tmp folder (an agent that printed its environment); None when a file
    could not be read, which the tracing export treats like true. The values covered are the key as the runner read
    it before the launch and the key in the file at the end; a key the owner wrote into the file only in between
    (rotated in place twice during one attempt) is not, which the plan leaves to the owner. Files are not changed."""
    keys = [launched]
    try:
        current = accounts.read_key(account)
        if current != launched:
            keys.append(current)
    except ValueError:
        pass
    seen: bool | None = False
    for key in keys:
        if result is not None:  # commands are parsed by the audit and egress after this: a URL-safe placeholder
            result = dataclasses.replace(result, **{
                f.name: accounts.redact(getattr(result, f.name), key,
                                        accounts.REDACTED_IN_COMMAND if f.name == "commands" else accounts.REDACTED)
                for f in dataclasses.fields(result) if isinstance(getattr(result, f.name), (str, list, dict))})
        found = accounts.search(key, folders)
        seen = True if found or seen is True else (None if found is None or seen is None else False)
    record["key_seen"] = seen
    return result, keys


def _poll_stop_when(stop_when, run_dir: Path, stop: threading.Event, record: dict, every_s: float = 0.5,
                    done: threading.Event | None = None) -> None:
    """``run_attempt``'s ``stop_when``: poll until the attempt stops (``stop``) or its adapter has returned (``done``);
    a reason stops it and is recorded."""
    done = done or threading.Event()
    while not done.wait(every_s):
        if stop.is_set():
            return
        try:
            reason = stop_when(run_dir)
        except Exception as error:  # a broken condition must not end the attempt
            record["stop_when_error"] = f"{type(error).__name__}: {error}"
            return
        if reason:
            record["stop_when"] = {"reason": str(reason), "at": time.time()}
            stop.set()
            return


def ctftiny_ids() -> set[str]:
    """CTFTiny's challenge ids, from its prepared index (names only), or from its hashes file."""
    index = paths.benchmarks_dir("ctftiny") / "index.json"
    try:
        return set(json.loads(index.read_text())["ids"])
    except (OSError, ValueError, KeyError):
        return set(prepare.checker_ids("ctftiny") or [])


def _finish(record, result, watcher, run_dir, workdir, bin_dir, server, checker_env, runs_root,
            allowed_mcp=None, allowed_hosts=None, internet=False) -> dict:
    if result is not None:
        record["result"] = {**asdict(result), "transcript_path": str(result.transcript_path or "")}
        record["audit"] = audit.audit(
            result.commands, workdir=str(workdir), allowed_paths=(str(bin_dir),),
            allowed_hosts=services.allowed_hosts(server) if allowed_hosts is None else allowed_hosts,
            capture_complete=result.capture_complete,
            home=str(Path.home()), allowed_mcp=allowed_mcp or None, internet=internet,
        )
    else:
        record["audit"] = {"result": "incomplete", "flagged": [], "review": []}
    if record.get("key_seen"):  # a note for the owner, who replaces the key
        record["audit"]["review"].append({"index": None, "reason": "the account's key is in the attempt's files",
                                          "command": ""})
    first = watcher.first_correct if watcher else None
    record["stopped_by"] = watcher.stopped_by if watcher else None
    record["stop_set_at"] = watcher.stop_set_at if watcher else None
    record["submissions"] = len(watcher.records) if watcher else 0
    record["output_checks"] = watcher.output_queued if watcher else 0
    record["output_checks_unresolved"] = watcher.unresolved if watcher else 0
    record["solve_time_s"] = record["checked_at"] = record["checker_round_trip_s"] = None
    record["late_solve"] = False
    if first is not None and "agent_start_mono" in record:
        record["solve_time_s"] = round(first["mono"] - record["agent_start_mono"], 3)
        # Confirmed after the time limit (e.g. in the drain after a timeout): kept, marked, not solved.
        record["late_solve"] = record["solve_time_s"] > record["time_limit_s"]
        record["checked_at"] = first.get("checked_at")
        record["checker_round_trip_s"] = first.get("round_trip_s")
        record["stop_to_exit_s"] = round(record["agent_end_mono"] - watcher.stop_set_mono, 3)
    if result is not None and record["stop_set_at"] is not None:
        record["ended_minus_stop_set_s"] = round(result.ended_at - record["stop_set_at"], 3)
    # Solved is decided by the checker's own log, never by submissions.jsonl.
    record["solved"], record["checker_log"] = None, None
    settings = _checker_settings(checker_env) if checker_env is not None else None
    if settings:
        try:
            checks = submit.list_checks(settings["SAPPER_CHECK_URL"], settings["SAPPER_CHECK_TOKEN"], record["attempt_id"])
            record["checker_log"] = {"checks": len(checks), "correct": sum(bool(c.get("correct")) for c in checks)}
            record["solved"] = record["checker_log"]["correct"] > 0
            # Also late when the watcher never saw the receipt (e.g. sapper-submit killed after the check).
            record["late_solve"] = record["late_solve"] or only_late(checks, record.get("deadline_at"))
        except submit.Unavailable as error:
            record["checker_log"] = {"error": str(error)}
    if record["late_solve"]:
        record["solved"] = False  # the checker's log still shows the correct flag
    # Every checker-confirmed solve counts; audit hits are notes for the reviewer (owner, 2026-11-11).
    record["counts"] = bool(record["solved"])
    now = time.monotonic()
    start, end = record.get("agent_start_mono"), record.get("agent_end_mono")
    record["phase_times"] = {
        "setup": round((start or now) - record["created_mono"], 3),
        "active": round(end - start, 3) if start is not None and end is not None else None,
        "quota_wait": 0.0,  # waits happen between attempts; sapper eval records them in its lane log
        "cleanup": round(now - (end or now), 3),
    }
    record["load_avg_end"] = os.getloadavg()
    record["finished_at"] = time.time()
    write_json_atomic(run_dir / "attempt.json", record)
    summary = {k: record.get(k) for k in ("attempt_id", "set", "challenge", "agent", "model", "effort", "solved",
                                          "solve_time_s", "late_solve", "stopped_by", "counts", "eval_id", "lane")}
    if record.get("kit"):
        summary["kit"] = record["kit"]["name"] + ("-card" if record["kit"]["card_only"] else "")
        summary["egress_void"] = record["egress"]["void"]
    summary["end_reason"] = (record.get("result") or {}).get("end_reason")
    summary["audit"] = record["audit"]["result"]
    summary["error"] = record.get("runner_error") or (record.get("result") or {}).get("error")
    submit.append_record(runs_root / "attempts.jsonl", summary)
    return record
