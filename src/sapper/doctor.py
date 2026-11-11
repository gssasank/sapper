"""``sapper doctor``: one line per check, pass / warn / fail.

Logins are checked by exit status only; their output is discarded, never stored.
Key and token files are checked with ``stat`` (presence and mode), never read,
except ``checker.env``, whose URL is needed for the health check (the token in it
is not printed), ``checker-ctftiny.env``, checked for its two keys only, and
``langfuse.env``, whose URL and keys the Langfuse check needs (nothing printed).

Compute: at least 8 GB of memory available, at least 30 GB free on the Windows C:
drive that holds the WSL disk, and Windows' sleep timeout on mains power (read with
``powercfg /query``; never changed here). Sleep must be off ("Never") while an
evaluation runs, so ``--set ctftiny`` makes that check, the CTFTiny token, the
uploaded hashes and the 50/50 readiness required.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from . import paths, submit
from .evaluate import windows_sleep_ac_s
from .runner import mem_available_bytes

VENDORS = {  # agent -> (CLI, login status command)
    "claude": ("claude", ["claude", "auth", "status"]),
    "codex": ("codex", ["codex", "login", "status"]),
    "deepseek": ("dsh", None),
}
DEEPSEEK_KEY = Path(os.environ.get("SAPPER_DEEPSEEK_KEY_FILE", Path.home() / ".config/sapper/deepseek.env"))
MIN_AVAILABLE_GB = 8
MIN_HOST_FREE_GB = 30
HOST_DRIVE = "/mnt/c"


def _run(command: list[str], timeout: float = 30, env: dict | None = None) -> tuple[int, str]:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, type(error).__name__
    lines = (done.stdout.strip() or done.stderr.strip()).splitlines()
    return done.returncode, lines[0][:80] if lines else ""


def _status_only(command: list[str]) -> int:
    try:
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 127


def compute_checks(add, evaluating: bool) -> None:
    available = mem_available_bytes()
    gb = None if available is None else available / 2**30
    add("pass" if gb is not None and gb >= MIN_AVAILABLE_GB else "fail", f"memory available >= {MIN_AVAILABLE_GB} GB",
        "unknown" if gb is None else f"{gb:.1f} GB")
    try:
        usage = shutil.disk_usage(HOST_DRIVE)
        free = usage.free / 2**30
        add("pass" if free >= MIN_HOST_FREE_GB else "fail", f"host C: free >= {MIN_HOST_FREE_GB} GB", f"{free:.0f} GB")
    except OSError as error:
        add("fail", f"host C: free >= {MIN_HOST_FREE_GB} GB", type(error).__name__)
    sleep = windows_sleep_ac_s()
    detail = "unknown" if sleep is None else ("never" if sleep == 0 else f"after {sleep // 60} min")
    add("pass" if sleep == 0 else ("fail" if evaluating else "warn"), "Windows sleep on mains power off", detail)


def ctftiny_checks(add) -> None:
    env_path = paths.checker_env("ctftiny")
    try:
        mode = stat.S_IMODE(env_path.stat().st_mode)
        settings = submit.load_env(env_path)
        complete = bool(settings.get("SAPPER_CHECK_URL") and settings.get("SAPPER_CHECK_TOKEN"))
        add("pass" if complete and mode == 0o600 else "fail", "CTFTiny check token present, mode 0600", f"mode {mode:o}")
    except OSError:
        add("fail", "CTFTiny check token present", f"{env_path} missing")
    from .prepare import checker_ids
    index_path = paths.benchmarks_dir("ctftiny") / "index.json"
    try:
        index = json.loads(index_path.read_text())
    except (OSError, ValueError):
        add("fail", "CTFTiny prepared", f"{index_path} missing")
        return
    ready = sum(bool((index["challenges"].get(cid) or {}).get("ready")) for cid in index["ids"])
    add("pass" if ready == len(index["ids"]) == 50 else "fail", "CTFTiny ready", f"{ready}/{len(index['ids'])}")
    ids = checker_ids("ctftiny")
    add("pass" if ids == index["ids"] else "fail", "CTFTiny checker ids match the prepared ids",
        "no hashes file" if ids is None else f"{len(ids)} uploaded")


def checks(selected: str | None = None, set_name: str | None = None) -> list[tuple[str, str, str]]:
    """``(level, name, detail)`` for every check. ``selected`` makes that vendor required."""
    out = []
    add = lambda level, name, detail="": out.append((level, name, detail))  # noqa: E731

    code, text = _run(["uv", "--version"])
    add("pass" if code == 0 else "fail", "uv", text)
    code, text = _run(["docker", "info", "--format", "{{.ServerVersion}}"])
    add("pass" if code == 0 else "fail", "docker reachable", text if code == 0 else "docker info failed")
    code, _ = _run(["ctf-python", "-c", "import Crypto, pwn"], timeout=60, env={**os.environ, "PWNLIB_NOTERM": "1"})
    add("pass" if code == 0 else "fail", "ctf-python imports Crypto and pwn")
    try:
        paths.work_dir().mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=paths.work_dir()):
            pass
        paths.runs_dir().mkdir(parents=True, exist_ok=True)
        add("pass", f"{paths.data_dir()} writable")
    except OSError as error:
        add("fail", f"{paths.data_dir()} writable", type(error).__name__)

    working = []
    for agent, (cli, login) in VENDORS.items():
        required = agent == selected
        missing = "fail" if required else "warn"
        if shutil.which(cli) is None:
            add(missing, f"{agent}: {cli} present", "not on PATH")
            continue
        with tempfile.TemporaryDirectory() as home:  # dsh refuses to start without an explicit DSH_HOME
            code, version = _run([cli, "--version"], env={**os.environ, "DSH_HOME": home})
        add("pass" if code == 0 else missing, f"{agent}: {cli} present", version)
        ok = code == 0
        if login:
            status = _status_only(login)
            add("pass" if status == 0 else missing, f"{agent}: logged in", f"exit {status}")
            ok = ok and status == 0
        else:
            try:
                mode = stat.S_IMODE(DEEPSEEK_KEY.stat().st_mode)
                good = mode == 0o600
                add("pass" if good else missing, f"{agent}: key file mode 0600", f"{DEEPSEEK_KEY} mode {mode:o}")
                ok = ok and good
            except OSError:
                add(missing, f"{agent}: key file present", f"{DEEPSEEK_KEY} missing")
                ok = False
        if ok:
            working.append(agent)
    if not working:
        add("fail", "at least one agent ready", "none")

    env_path = paths.checker_env()
    try:
        mode = stat.S_IMODE(env_path.stat().st_mode)
        settings = submit.load_env(env_path)
        complete = bool(settings.get("SAPPER_CHECK_URL") and settings.get("SAPPER_CHECK_TOKEN"))
        add("pass" if complete and mode == 0o600 else "fail", "checker.env present, mode 0600",
            f"mode {mode:o}" + ("" if complete else ", missing SAPPER_CHECK_URL or SAPPER_CHECK_TOKEN"))
    except OSError:
        add("fail", "checker.env present", f"{env_path} missing")
        settings = {}
    url = settings.get("SAPPER_CHECK_URL")
    if url:
        try:
            # Cloudflare's edge rejects the default Python-urllib User-Agent (error 1010).
            health = urllib.request.Request(url.rstrip("/") + "/health", headers={"User-Agent": "sapper"})
            with urllib.request.urlopen(health, timeout=10) as response:
                add("pass" if response.status == 200 else "fail", "checker /health", f"HTTP {response.status}")
        except Exception as error:
            add("fail", "checker /health", type(error).__name__)
    else:
        add("fail", "checker /health", "no URL")
    compute_checks(add, evaluating=set_name == "ctftiny")
    if set_name == "ctftiny":
        ctftiny_checks(add)
    add(*_langfuse())
    return out


def _langfuse() -> tuple[str, str, str]:
    """Langfuse reachable with the stored keys (an authenticated read of the project list)."""
    from . import langfuse

    try:
        settings = langfuse.load_settings()
    except (OSError, RuntimeError) as error:
        return "fail", "langfuse reachable", type(error).__name__ if isinstance(error, OSError) else str(error)
    auth = base64.b64encode(f"{settings['LANGFUSE_PUBLIC_KEY']}:{settings['LANGFUSE_SECRET_KEY']}".encode()).decode()
    request = urllib.request.Request(settings["LANGFUSE_BASE_URL"].rstrip("/") + "/api/public/projects",
                                     headers={"Authorization": f"Basic {auth}", "User-Agent": "sapper"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return ("pass" if response.status == 200 else "fail"), "langfuse reachable", f"HTTP {response.status}"
    except Exception as error:
        return "fail", "langfuse reachable", type(error).__name__


def main(selected: str | None = None, set_name: str | None = None) -> int:
    results = checks(selected, set_name)
    for level, name, detail in results:
        print(f"{level.upper():5} {name}" + (f"  ({detail})" if detail else ""))
    return 1 if any(level == "fail" for level, _, _ in results) else 0
