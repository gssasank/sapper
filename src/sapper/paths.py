"""Where Sapper keeps its data. Everything lives under ``SAPPER_DATA_DIR`` (default ``/srv/sapper``)."""

import os
from pathlib import Path

# Prepared challenge sets: the name used with the checker -> folder under benchmarks/.
SET_DIRS = {"dev": "nyu-dev", "test": "test", "ctftiny": "ctftiny"}


def data_dir() -> Path:
    return Path(os.environ.get("SAPPER_DATA_DIR", "/srv/sapper"))


def benchmarks_dir(set_name: str) -> Path:
    return data_dir() / "benchmarks" / SET_DIRS[set_name]


def work_dir() -> Path:
    return data_dir() / "work"


def runs_dir(set_name: str = "dev") -> Path:
    """Run records: ``runs/ctftiny`` for CTFTiny evaluations, ``runs/dev`` for everything else."""
    return data_dir() / "runs" / ("ctftiny" if set_name == "ctftiny" else "dev")


def config_dir() -> Path:
    return Path.home() / ".config" / "sapper"


def checker_env(set_name: str = "dev") -> Path:
    """The check token for a set. CTFTiny has its own token, valid for ``ctftiny`` only."""
    if set_name == "ctftiny":
        return Path(os.environ.get("SAPPER_CHECKER_ENV_CTFTINY", config_dir() / "checker-ctftiny.env"))
    return Path(os.environ.get("SAPPER_CHECKER_ENV", config_dir() / "checker.env"))


def hashes_file(set_name: str) -> Path:
    """Flag hashes only (written by ``checker/upload.py``), for set membership and the export gate."""
    return Path(os.environ.get("SAPPER_HASHES_DIR", config_dir())) / f"hashes-{set_name}.json"
