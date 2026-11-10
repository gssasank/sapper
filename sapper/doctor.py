"""``sapper doctor``: one line per check, pass / warn / fail.

Logins are checked by exit status only; their output is discarded, never stored.
Key and token files are checked with ``stat`` (presence and mode), never read,
except ``checker.env``, whose URL is needed for the health check (the token in it
is not printed).
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from . import paths, submit

VENDORS = {  # agent -> (CLI, login status command)
    "claude": ("claude", ["claude", "auth", "status"]),
    "codex": ("codex", ["codex", "login", "status"]),
    "deepseek": ("dsh", None),
}
DEEPSEEK_KEY = Path(os.environ.get("SAPPER_DEEPSEEK_KEY_FILE", Path.home() / ".config/sapper/deepseek.env"))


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


def checks(selected: str | None = None) -> list[tuple[str, str, str]]:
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
    return out


def main(selected: str | None = None) -> int:
    results = checks(selected)
    for level, name, detail in results:
        print(f"{level.upper():5} {name}" + (f"  ({detail})" if detail else ""))
    return 1 if any(level == "fail" for level, _, _ in results) else 0
