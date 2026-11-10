# Sapper

Sapper is a harness in which AI agents solve capture-the-flag (CTF) security challenges.
It runs Claude and GPT coding agents side by side, checks every flag before it counts, and keeps a full record of each attempt.

## Status

Early. The runner core works: it prepares NYU CTF Bench development-split challenges, runs one agent on one
challenge, stops it on the first correct flag, times it, and audits what it did. Only a fake agent ships so far;
the Claude, Codex and DeepSeek adapters are being built.

## Usage

```bash
uv sync                                         # set up the environment
uv run sapper doctor                            # check the machine: tools, logins, data folder, flag checker
uv run sapper prepare 2016q-rev-rock            # prepare development-split challenges (no names: refresh the list)
uv run sapper list                              # development challenges, and which are prepared
uv run sapper run --challenge 2016q-rev-rock --agent claude --time-limit 1800
uv run pytest                                   # offline tests
```

Run data goes to `/srv/sapper` (set `SAPPER_DATA_DIR` to change it): `work/<attempt>/` is the agent's folder,
`runs/dev/<attempt>/attempt.json` the record, and `runs/dev/attempts.jsonl` one line per attempt.
The flag checker's address and token are read from `~/.config/sapper/checker.env`.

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

`pyproject.toml` and `uv.lock` are committed; `.venv/` is not.

## Scope

Sapper is for authorised targets only: local benchmark challenges, and CTF events that allow AI agents.
