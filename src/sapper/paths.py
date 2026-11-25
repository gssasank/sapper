"""Where Sapper keeps its data. Everything lives under ``SAPPER_DATA_DIR`` (default ``/srv/sapper``)."""

import os
from pathlib import Path

# Prepared challenge sets: the name used with the checker -> folder under benchmarks/.
# "tools": the tool study's task pool (Plan 006), prepared by the kits work; never CTFTiny.
# "uptake": the tool-uptake study's synthetic tasks (Plan 007); no checker upload, a local submit receipt.
SET_DIRS = {"dev": "nyu-dev", "test": "test", "ctftiny": "ctftiny", "tools": "tools", "uptake": "uptake"}
LOCAL_RECEIPT_SETS = ("uptake",)


def data_dir() -> Path:
    return Path(os.environ.get("SAPPER_DATA_DIR", "/srv/sapper"))


def benchmarks_dir(set_name: str) -> Path:
    return data_dir() / "benchmarks" / SET_DIRS[set_name]


def work_dir() -> Path:
    return data_dir() / "work"


def runs_dir(set_name: str = "dev") -> Path:
    """Run records: ``runs/ctftiny`` for CTFTiny, ``runs/tools`` for the tool study, ``runs/dev`` for everything else."""
    return data_dir() / "runs" / (set_name if set_name in ("ctftiny", "tools") else "dev")


def htb_dir(event: str) -> Path:
    """One Hack The Box event's controller folder (Plan 008): ``runs/htb/<event>``."""
    return data_dir() / "runs" / "htb" / event


def htb_work_dir(event: str, challenge: str) -> Path:
    """An HTB challenge's work folder, kept across its attempts: ``work/htb/<event>/<challenge>``."""
    return data_dir() / "work" / "htb" / event / challenge


def config_dir() -> Path:
    return Path.home() / ".config" / "sapper"


def accounts_dir() -> Path:
    """Declared accounts (``sapper.accounts``): ``accounts.toml`` and the key files. Hidden from every attempt."""
    return Path(os.environ.get("SAPPER_ACCOUNTS_DIR") or config_dir() / "accounts")  # empty: the default


def checker_env(set_name: str = "dev") -> Path:
    """The check token for a set. CTFTiny has its own token, valid for ``ctftiny`` only."""
    if set_name == "ctftiny":
        return Path(os.environ.get("SAPPER_CHECKER_ENV_CTFTINY", config_dir() / "checker-ctftiny.env"))
    if set_name == "tools" and os.environ.get("SAPPER_CHECKER_ENV_TOOLS"):
        return Path(os.environ["SAPPER_CHECKER_ENV_TOOLS"])  # else the development token (it must allow "tools")
    return Path(os.environ.get("SAPPER_CHECKER_ENV", config_dir() / "checker.env"))


def hashes_file(set_name: str) -> Path:
    """Flag hashes only (written by ``checker/upload.py``), for set membership and the export gate."""
    return Path(os.environ.get("SAPPER_HASHES_DIR", config_dir())) / f"hashes-{set_name}.json"
