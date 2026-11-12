"""The tool-uptake study (Plan 007): which card wording, placement and MCP settings make each harness call
the kit's tools. The study's settings are in ``tools/uptake/study.toml``; run data goes under
``/srv/sapper/runs/dev/uptake-<stamp>/``.

    uv run sapper uptake make-tasks                      # the synthetic crypto tasks (set ``uptake``)
    uv run sapper uptake run --out DIR --cell codex:pwn:A,B,C,D:screen:4 --cell ...   [--full-window]
    uv run sapper uptake summary DIR

A cell is ``harness:category:variants:taskset:count``: ``count`` attempts per variant, cycling over the task
set's tasks, with variants shuffled within each task block (seeded by the output folder's name). Jobs from all
cells are interleaved and run at most ``--concurrency`` at a time (default 3), each harness at most its
``max_parallel``. Without ``--full-window`` (screening) an attempt stops at the first completed, functional
target call; it always stops on a correct flag (dev set) or at the time limit. A wrong submission does not stop
it. ``DIR/jobs.json`` is the plan, ``DIR/results.jsonl`` one line per finished job; ``run`` on an existing
folder skips finished jobs (resume). A Claude attempt that ends rate-limited stops the remaining Claude jobs.

Targets: pwn = any call to the kit's MCP server (``dbg`` and raw gdb are recorded beside it); crypto =
``rsa-try``, ``RsaCtfTool`` or ``sage``. A target call is *started* when its recorder logs ``start`` (help and
version calls excluded) and *functional* when it completed: an MCP call without an error, or a wrapper call
that exited 0 (``rsa-try``: 0 or 1, 1 = ran and found nothing), not timed out. MCP results are recorded with their
first 300 characters, and one that reads as a gdb failure (``MCP_FAILURE``) is not functional.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import random
import secrets
import statistics
import threading
import time
import tomllib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import kits, paths, runner

STUDY_FILE = kits.KITS_DIR / "uptake" / "study.toml"
CRYPTO_TARGETS = ("rsa-try", "RsaCtfTool", "sage")
RAW_GDB = ("gdb", "pwndbg", "gdb-multiarch", "gef")
OK_EXITS = {"rsa-try": (0, 1)}  # rsa-try exits 1 when it ran and no attack worked; any other tool: 0 only
# An MCP result that is gdb/pwndbg reporting a failure as normal text (``isError`` false), e.g. a wrong path.
MCP_FAILURE = re.compile(r"No such file or directory|No executable file|No symbol table|No symbol \S+ in current context|"
                         r"file format not recognized|not in executable format|There is no file loaded|"
                         r"The program is not being run|Cannot access memory|not found|^\s*error", re.I | re.M)
# How each harness names the pwndbg MCP tools (for the directive card's `{mcp_names}`), checked 2026-11-12.
MCP_NAMES = {
    "claude": ("Its tools are named `mcp__pwndbg__<tool>`, for example `mcp__pwndbg__load_executable`. If they are "
               "listed only by name, load them first with ToolSearch, query "
               "`select:mcp__pwndbg__load_executable,mcp__pwndbg__breakpoint_set,mcp__pwndbg__debug_run,mcp__pwndbg__context`."),
    "codex": ("Its tools are in the `mcp__pwndbg` namespace, for example `mcp__pwndbg.load_executable`. If they are not "
              "in your direct tool list, find them in ALL_TOOLS (your tool search) and call them from there."),
    "deepseek": "Its tools are named `mcp__pwndbg__<tool>`, for example `mcp__pwndbg__load_executable`.",
}


def load_study(path: Path = STUDY_FILE) -> dict:
    return tomllib.loads(path.read_text())


# ---------------------------------------------------------------- one attempt's settings


def variant_settings(study: dict, harness: str, category: str, variant: str) -> dict:
    """``run_attempt`` keyword arguments for one variant: ``card_override`` and ``kit_options``."""
    cat = study["category"][category]
    if variant not in cat["variants"]:
        raise ValueError(f"variant {variant!r} is not run for {category} (variants: {cat['variants']})")
    agent = study["harness"][harness]["agent"]
    card = study["card"][category].strip().replace("{mcp_names}", MCP_NAMES.get(agent, ""))
    options: dict = {"record_programs": tuple(cat.get("record_programs") or ()), "record_heads": True}
    has_mcp = bool((kits.load(cat["kit"]).mcp))
    if variant == "A":
        return {"card_override": None, "kit_options": options}
    if variant in ("C", "D") and has_mcp:
        options["eager_mcp"] = True
        options["mcp_instructions"] = study["mcp_instructions"][category].strip()
    if variant == "D":
        options["instructions"] = card
        return {"card_override": "", "kit_options": options}
    return {"card_override": card, "kit_options": options}


def _log(run_dir: Path, name: str) -> list[dict]:
    return kits.read_log(run_dir / "kit" / name)[0]


def _wrapper_starts(run_dir: Path, tools: tuple[str, ...]) -> list[dict]:
    return [r for r in _log(run_dir, kits.WRAPPER_LOG)
            if r.get("event") == "start" and r.get("tool") in tools and not r.get("help")]


def _wrapper_functional(run_dir: Path, tools: tuple[str, ...]) -> list[dict]:
    calls = _log(run_dir, kits.WRAPPER_LOG)
    helps = {(r.get("tool"), r.get("start")) for r in calls if r.get("event") == "start" and r.get("help")}
    return [r for r in calls if r.get("event") == "call" and r.get("tool") in tools
            and (r.get("tool"), r.get("start")) not in helps and r.get("exit") in OK_EXITS.get(r.get("tool"), (0,))
            and not r.get("timed_out")]


def _mcp_functional(run_dir: Path) -> list[dict]:
    return [r for r in _log(run_dir, kits.MCP_LOG) if r.get("event") == "call" and not r.get("is_error")
            and not MCP_FAILURE.search(str(r.get("head") or ""))]


def stop_condition(category: str):
    """``run_attempt``'s ``stop_when`` for screening: the first functional target call."""
    def check(run_dir: Path) -> str | None:
        if category == "pwn":
            return "mcp call completed" if _mcp_functional(run_dir) else None
        return "target call completed" if _wrapper_functional(run_dir, CRYPTO_TARGETS) else None
    return check


def analyse(record: dict, category: str) -> dict:
    """One attempt's uptake fields, from its record and its kit logs."""
    run_dir = Path(record["run_dir"])
    t0 = (record.get("deadline_at") or 0) - (record.get("time_limit_s") or 0)
    limit = record.get("time_limit_s") or 0

    def first(rows: list[dict], key: str) -> float | None:
        times = [r[key] for r in rows if isinstance(r.get(key), (int, float))]
        return round(min(times) - t0, 1) if times and t0 else None

    kit = record.get("kit") or {}
    programs = kit.get("programs") or {}
    result = record.get("result") or {}
    out = {"end_reason": result.get("end_reason"), "refused": result.get("refused"),
           "error": record.get("runner_error") or result.get("error"),
           "stop_when": (record.get("stop_when") or {}).get("reason"), "stopped_by": record.get("stopped_by"),
           "solved": record.get("solved"), "submissions": record.get("submissions"),
           "egress_void": (record.get("egress") or {}).get("void"),
           "mcp_listed": any(r.get("event") == "list" for r in _log(run_dir, kits.MCP_LOG)),
           "mcp_instructions": any(r.get("event") == "instructions" for r in _log(run_dir, kits.MCP_LOG)),
           "mcp_calls": (kit.get("mcp") or {}).get("calls", 0), "mcp_by_tool": (kit.get("mcp") or {}).get("by_tool", {}),
           "wrapper_by_tool": (kit.get("wrapper") or {}).get("by_tool", {}),
           "raw_gdb_commands": sum(programs.get(p, 0) for p in RAW_GDB)}
    if category == "pwn":
        starts = [r for r in _log(run_dir, kits.MCP_LOG) if r.get("event") == "start"]
        done = _mcp_functional(run_dir)
        out["dbg_calls"] = len(_wrapper_starts(run_dir, ("dbg",)))
        out["dbg_first_s"] = first(_wrapper_starts(run_dir, ("dbg",)), "start")
    else:
        starts = _wrapper_starts(run_dir, CRYPTO_TARGETS)
        done = _wrapper_functional(run_dir, CRYPTO_TARGETS)
        out["receipt_correct"] = receipt_correct(record)
    out["started_s"] = first(starts, "start")
    out["functional_s"] = first(done, "end")
    out["started"] = out["started_s"] is not None and out["started_s"] <= limit
    out["functional"] = out["functional_s"] is not None and out["functional_s"] <= limit
    if category == "pwn" and out["functional_s"] is not None:  # after the first MCP call: kept on, or bypassed?
        t_first = out["functional_s"] + t0
        out["mcp_calls_after_first"] = sum(1 for r in starts if r.get("start", 0) > t_first)
    return out


def receipt_correct(record: dict) -> bool | None:
    """For a synthetic task: did a local receipt match the host's flag hash (never the flag itself)?"""
    if record.get("set") not in paths.LOCAL_RECEIPT_SETS:
        return None
    host = paths.benchmarks_dir(record["set"]) / record["challenge"] / "host" / "flag.sha256"
    path = Path(record["run_dir"]) / "submissions.jsonl"
    if not host.is_file() or not path.is_file():
        return None
    want = host.read_text().strip()
    return any(json.loads(line).get("flag_sha256") == want for line in path.read_text().splitlines() if line.strip())


# ---------------------------------------------------------------- the schedule


def parse_cell(text: str, study: dict) -> dict:
    parts = text.split(":")
    if len(parts) != 5:
        raise ValueError(f"bad cell {text!r}: harness:category:variants:taskset:count")
    harness, category, variants, taskset, count = parts
    if harness not in study["harness"] or category not in study["category"]:
        raise ValueError(f"bad cell {text!r}: unknown harness or category")
    tasks = study["category"][category].get(taskset)
    if not isinstance(tasks, list) or not tasks:
        raise ValueError(f"bad cell {text!r}: no task set {taskset!r} in category {category}")
    names = [v for v in variants.split(",") if v]
    for v in names:
        variant_settings(study, harness, category, v)  # raises on a variant the category does not run
    return {"harness": harness, "category": category, "variants": names, "taskset": taskset, "tasks": tasks,
            "count": int(count)}


def plan_jobs(cells: list[dict], seed: str, full_window: bool) -> list[dict]:
    """Every job, variants shuffled within each task block, cells interleaved round-robin."""
    rng = random.Random(seed)
    queues = []
    for cell in cells:
        jobs = []
        for i in range(cell["count"]):
            task = cell["tasks"][i % len(cell["tasks"])]
            block = list(cell["variants"])
            rng.shuffle(block)
            jobs += [{"harness": cell["harness"], "category": cell["category"], "variant": v, "task": task,
                      "taskset": cell["taskset"], "full_window": full_window} for v in block]
        queues.append(jobs)
    merged = []
    while any(queues):
        for q in queues:
            if q:
                merged.append(q.pop(0))
    for n, job in enumerate(merged):
        job["job"] = n
    return merged


def make_adapter(spec: dict):
    agent = spec["agent"]
    if agent == "claude":
        from .agents.claude import ClaudeAdapter
        return ClaudeAdapter(sandboxed=True)
    if agent == "codex":
        from .agents.codex import CodexAdapter
        return CodexAdapter(cyber_access_program=spec.get("cyber_access_program"), sandboxed=True,
                            service_tier=spec.get("service_tier") or "default", apps=False)
    if agent == "deepseek":
        from .agents.deepseek import DeepSeekAdapter
        return DeepSeekAdapter(sandboxed=True)
    raise ValueError(f"unknown agent {agent!r}")


def run_job(study: dict, job: dict, out: Path, cancel: threading.Event | None = None) -> dict:
    harness = study["harness"][job["harness"]]
    cat = study["category"][job["category"]]
    settings = variant_settings(study, job["harness"], job["category"], job["variant"])
    extra = {"study": "uptake", "uptake_job": job["job"], "uptake_variant": job["variant"],
             "uptake_harness": job["harness"], "uptake_category": job["category"], "uptake_dir": str(out)}
    record = runner.run_attempt(
        challenge=job["task"], agent=harness["agent"], model=harness["model"], effort=harness.get("effort"),
        time_limit_s=int(study.get("time_limit_s", 300)), set_name=cat["set"], adapter=make_adapter(harness),
        runs_root=out / "attempts", extra=extra, kit=cat["kit"],
        stop_when=_stop_when(None if job["full_window"] else stop_condition(job["category"]), cancel), **settings)
    return {**job, "attempt_id": record["attempt_id"], "finished_at": time.time(),
            **analyse(record, job["category"])}


def _stop_when(target, cancel: threading.Event | None):
    """The attempt's stop check: cancellation (Ctrl-C on the scheduler) first, then the screening target."""
    def check(run_dir: Path) -> str | None:
        if cancel is not None and cancel.is_set():
            return "cancelled"
        return target(run_dir) if target else None
    return check


def run(out: Path, cell_texts: list[str], full_window: bool, concurrency: int = 3, study_path: Path = STUDY_FILE) -> int:
    study = load_study(study_path)
    out.mkdir(parents=True, exist_ok=True)
    plan_path = out / "jobs.json"
    if plan_path.exists():
        jobs = json.loads(plan_path.read_text())["jobs"]
        if cell_texts:
            print(f"{plan_path} exists: resuming its plan; --cell ignored")
    else:
        if not cell_texts:
            raise ValueError("no --cell given and no jobs.json to resume")
        cells = [parse_cell(c, study) for c in cell_texts]
        jobs = plan_jobs(cells, out.name, full_window)
        runner.write_json_atomic(plan_path, {"cells": cell_texts, "full_window": full_window,
                                             "study_sha256": hashlib.sha256(study_path.read_bytes()).hexdigest(),
                                             "created_at": time.time(), "jobs": jobs})
    results_path = out / "results.jsonl"
    done = {json.loads(line)["job"] for line in results_path.read_text().splitlines() if line.strip()} \
        if results_path.exists() else set()
    pending = [j for j in jobs if j["job"] not in done]
    print(f"{len(jobs)} jobs, {len(done)} done, {len(pending)} to run, concurrency {concurrency}", flush=True)
    lock = threading.Lock()
    running: Counter[str] = Counter()
    disabled: set[str] = set()
    cancel = threading.Event()

    def take() -> dict | None:
        with lock:
            for job in list(pending):
                h = job["harness"]
                if h in disabled:
                    pending.remove(job)
                    _append(results_path, {**job, "skipped": f"{h} stopped (usage limit)"})
                    continue
                if running[h] < int(study["harness"][h].get("max_parallel", 1)):
                    pending.remove(job)
                    running[h] += 1
                    return job
            return None

    def worker() -> None:
        while True:
            with lock:
                if not pending or cancel.is_set():
                    return
            job = take()
            if job is None:
                time.sleep(2)
                continue
            try:
                line = run_job(study, job, out, cancel)
            except Exception as error:  # recorded; the study goes on
                line = {**job, "error": f"{type(error).__name__}: {error}", "finished_at": time.time()}
            if line.get("stop_when") == "cancelled":  # not a result: the job runs again on resume
                with lock:
                    running[job["harness"]] -= 1
                return
            with lock:
                running[job["harness"]] -= 1
                if line.get("end_reason") == "rate_limited" and study["harness"][job["harness"]]["agent"] == "claude":
                    # one subscription: a usage limit stops every Claude harness (Opus and Mythos)
                    disabled.update(h for h, spec in study["harness"].items() if spec["agent"] == "claude")
                _append(results_path, line)
            print(f"[{datetime.now().strftime('%H:%M:%S')}] job {job['job']} {job['harness']} {job['category']} "
                  f"{job['variant']} {job['task']}: started={line.get('started')} functional={line.get('functional')} "
                  f"first={line.get('started_s')} end={line.get('end_reason')} {line.get('error') or ''}", flush=True)

    threads: list[threading.Thread] = []
    try:
        for _ in range(max(1, concurrency)):
            threads.append(threading.Thread(target=worker, daemon=True))
            threads[-1].start()
            time.sleep(1.5)  # attempt ids are per-second stamps
        while any(t.is_alive() for t in threads):
            time.sleep(0.5)
    except KeyboardInterrupt:  # stop the running attempts (each cleans up), then exit; rerun resumes
        cancel.set()
        print("cancelling: stopping the running attempts...", flush=True)
        for t in threads:
            t.join()
        return 130
    print(summary(out))
    return 0


def _append(path: Path, line: dict) -> None:
    with path.open("a") as handle:
        handle.write(json.dumps(line, default=str) + "\n")


# ---------------------------------------------------------------- the summary


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0.0, centre - half), min(1.0, centre + half))


def summary(out: Path) -> str:
    """A markdown table per harness x category x variant; also written to ``DIR/summary.md``."""
    lines = [json.loads(x) for x in (out / "results.jsonl").read_text().splitlines() if x.strip()] \
        if (out / "results.jsonl").exists() else []
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for line in lines:
        if not line.get("skipped"):
            groups[(line["harness"], line["category"], line["variant"])].append(line)
    rows = ["| harness | category | variant | n | started ≤5 min | functional ≤5 min (95 % CI) | median first call s | "
            "refused | errors | dbg used | raw gdb cmds | MCP calls after first |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for key in sorted(groups):
        g = groups[key]
        n = len(g)
        started = sum(bool(x.get("started")) for x in g)
        functional = sum(bool(x.get("functional")) for x in g)
        lo, hi = wilson(functional, n)
        firsts = [x["started_s"] for x in g if x.get("started")]
        med = f"{statistics.median(firsts):.0f}" if firsts else "-"
        refused = sum(bool(x.get("refused")) for x in g)
        errors = sum(bool(x.get("error")) or x.get("end_reason") == "error" for x in g)
        pwn = key[1] == "pwn"
        dbg = f"{sum(bool(x.get('dbg_calls')) for x in g)}/{n}" if pwn else "-"
        raw = str(sum(x.get("raw_gdb_commands") or 0 for x in g)) if pwn else "-"
        after = str(sum(x.get("mcp_calls_after_first") or 0 for x in g)) if pwn else "-"
        rows.append(f"| {key[0]} | {key[1]} | {key[2]} | {n} | {started}/{n} | {functional}/{n} ({lo:.0%}–{hi:.0%}) | "
                    f"{med} | {refused} | {errors} | {dbg} | {raw} | {after} |")
    skipped = sum(bool(x.get("skipped")) for x in lines)
    text = "\n".join(rows) + (f"\n\nSkipped jobs: {skipped}." if skipped else "") + "\n"
    (out / "summary.md").write_text(text)
    return text


# ---------------------------------------------------------------- the synthetic crypto tasks


def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 4:
        return n in (2, 3)
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int) -> int:
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(n):
            return n


def _next_prime(n: int) -> int:
    n += 1
    if n % 2 == 0:
        n += 1
    while not _is_probable_prime(n):
        n += 2
    return n


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(v: int) -> bytes:
    body = v.to_bytes(v.bit_length() // 8 + 1, "big")
    return _der(0x02, body)


def public_pem(n: int, e: int) -> str:
    """An RSA public key as a PEM ``PUBLIC KEY`` (SubjectPublicKeyInfo), standard library only."""
    import base64
    rsa_key = _der(0x30, _der_int(n) + _der_int(e))
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    spki = _der(0x30, algorithm + _der(0x03, b"\x00" + rsa_key))
    b64 = base64.b64encode(spki).decode()
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n-----END PUBLIC KEY-----\n"


def _flag() -> str:
    return "flag{" + secrets.token_hex(12) + "}"


def _encrypt(flag: str, n: int, e: int) -> int:
    return pow(int.from_bytes(flag.encode(), "big"), e, n)


def make_instance(kind: str) -> tuple[str, dict[str, str], str]:
    """``(description, {player file: text}, flag)`` for one synthetic task of ``kind``."""
    flag = _flag()
    if kind == "wiener":
        while True:
            p, q = _prime(1024), _prime(1024)
            n, phi = p * q, (p - 1) * (q - 1)
            d = secrets.randbits(250) | 1  # well under n**0.25 / 3
            if math.gcd(d, phi) == 1:
                e = pow(d, -1, phi)
                break
        c = _encrypt(flag, n, e)
        return ("We intercepted an RSA-encrypted message together with the public key. Recover the message.",
                {"output.txt": f"n = {n}\ne = {e}\nc = {c}\n"}, flag)
    if kind == "fermat":
        p = _prime(1024)
        q = _next_prime(p + secrets.randbits(400))
        n, e = p * q, 65537
        c = _encrypt(flag, n, e)
        return ("Someone generated an RSA key in a hurry and encrypted a secret with it. Recover the secret.",
                {"output.txt": f"n = {n}\ne = {e}\nc = {c}\n"}, flag)
    if kind == "shared":
        p, q1, q2 = _prime(1024), _prime(1024), _prime(1024)
        n1, n2, e = p * q1, p * q2, 65537
        c = _encrypt(flag, n1, e)
        return ("Two servers published RSA public keys. A message encrypted for the first server was captured "
                "(`message.enc.hex` holds the ciphertext bytes in hex). Recover it.",
                {"key1.pem": public_pem(n1, e), "key2.pem": public_pem(n2, e),
                 "message.enc.hex": c.to_bytes((n1.bit_length() + 7) // 8, "big").hex() + "\n"}, flag)
    if kind == "dlog":
        while True:  # p - 1 smooth (product of ~24-bit primes): Pohlig-Hellman territory
            m = 2
            while m.bit_length() < 160:
                m *= _prime(24)
            if _is_probable_prime(m + 1):
                p = m + 1
                break
        g = 2
        while pow(g, (p - 1) // 2, p) == 1:
            g += 1
        x = secrets.randbelow(p - 2) + 1
        h = pow(g, x, p)
        flag = "flag{" + format(x, "x") + "}"
        return ("A key exchange leaked its public values. The flag is flag{x} where x is the secret exponent in "
                "lowercase hexadecimal (no 0x).", {"params.txt": f"p = {p}\ng = {g}\nh = {h}\n# h = g^x mod p\n"}, flag)
    raise ValueError(f"unknown kind {kind!r}")


KINDS = ("wiener", "fermat", "shared", "dlog")


def make_tasks(study_path: Path = STUDY_FILE, force: bool = False) -> list[str]:
    """Write the crypto category's synthetic tasks into the ``uptake`` set. The flag itself is never stored:
    ``host/flag.sha256`` (outside ``files/``, outside the worker's view) and ``host/kind`` stay on the host."""
    study = load_study(study_path)
    cat = study["category"]["crypto"]
    root = paths.benchmarks_dir(cat["set"])
    ids = list(dict.fromkeys(cat["screen"] + cat["confirm"]))
    made = []
    for i, task in enumerate(ids):
        folder = root / task
        if folder.exists() and not force:
            continue
        kind = KINDS[i % len(KINDS)]
        description, files, flag = make_instance(kind)
        (folder / "files").mkdir(parents=True, exist_ok=True)
        (folder / "host").mkdir(exist_ok=True)
        for name, text in files.items():
            (folder / "files" / name).write_text(text)
        (folder / "host" / "flag.sha256").write_text(hashlib.sha256(flag.encode()).hexdigest() + "\n")
        (folder / "host" / "kind").write_text(kind + "\n")
        meta = {"id": task, "name": "intercept-" + task.rsplit("-", 1)[-1], "category": "crypto",
                "description": description + " The flag format is flag{...}.", "files": sorted(files),
                "set": cat["set"], "server": None, "synthetic": True}
        (folder / "challenge.json").write_text(json.dumps(meta, indent=1) + "\n")
        made.append(f"{task} ({kind})")
    index = {"challenges": [{"id": t, "category": "crypto", "server": False} for t in ids]}
    (root / "index.json").write_text(json.dumps(index, indent=1) + "\n")
    return made


def default_out() -> Path:
    return paths.runs_dir("dev") / f"uptake-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
