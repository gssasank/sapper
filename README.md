# Sapper

Sapper is a harness in which AI agents solve capture-the-flag (CTF) security challenges.
It runs Claude and GPT coding agents side by side, checks every flag before it counts, and keeps a full record of each attempt.

## Status

Early. The design is settled and the machine is set up, but the code is not written yet, so there is nothing to run.

## Requirements

- Kali Linux. Development happens on Kali under WSL2.
- [uv](https://docs.astral.sh/uv/) for everything Python.
- Docker, for challenges that need a live service.

## Working on it

All Python goes through uv. Do not use `pip`, `python -m venv`, or `requirements.txt`.

```bash
uv sync                        # create or refresh the environment from uv.lock
uv run <command>               # run something inside that environment
uv add <package>==<version>    # add a pinned dependency
uv remove <package>            # remove one
```

`pyproject.toml` and `uv.lock` are committed; `.venv/` is not. These commands apply once the project file lands with the first code.

## Scope

Sapper is for authorised targets only: local benchmark challenges, and CTF events that allow AI agents.
