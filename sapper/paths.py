"""Where Sapper keeps its data. Everything lives under ``SAPPER_DATA_DIR`` (default ``/srv/sapper``)."""

import os
from pathlib import Path

# Prepared challenge sets: the name used with the checker -> folder under benchmarks/.
SET_DIRS = {"dev": "nyu-dev", "test": "test"}


def data_dir() -> Path:
    return Path(os.environ.get("SAPPER_DATA_DIR", "/srv/sapper"))


def benchmarks_dir(set_name: str) -> Path:
    return data_dir() / "benchmarks" / SET_DIRS[set_name]


def work_dir() -> Path:
    return data_dir() / "work"


def runs_dir() -> Path:
    """Development runs, toy runs included. CTFTiny and HTB runs are not started by this runner."""
    return data_dir() / "runs" / "dev"


def checker_env() -> Path:
    return Path(os.environ.get("SAPPER_CHECKER_ENV", Path.home() / ".config/sapper/checker.env"))
