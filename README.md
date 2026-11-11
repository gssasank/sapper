# Sapper

Sapper is a meta-harness in which AI agents solve capture-the-flag (CTF) security challenges.
It runs Claude, GPT, and DeepSeek agents through Claude Code, Codex, and DeepSeek Harness,
checks every flag before it counts, and keeps a full record of each attempt.

![Sapper — an illustrated trench map with a French château](assets/sapper-banner.png)

## Status

The runner prepares NYU CTF Bench development-split challenges, runs Claude, Codex, or DeepSeek on a
challenge, stops it on the first correct flag, times it, and audits what it did.

## Usage

```bash
uv sync                                         # set up the environment
uv run sapper doctor                            # check the machine: tools, logins, data folder, flag checker
uv run sapper prepare 2016q-rev-rock            # prepare development-split challenges (no names: refresh the list)
uv run sapper list                              # development challenges, and which are prepared
uv run sapper run --challenge 2016q-rev-rock --agent claude --time-limit 1800
uv run sapper eval --set ctftiny --followup-of <eval id> --lanes opus-high   # refusal follow-up, its own evaluation
uv run sapper report <eval id>                  # an evaluation's tables (a follow-up: its own short table)
uv run pytest                                   # offline tests
```

Run data goes to `/srv/sapper` (set `SAPPER_DATA_DIR` to change it): `work/<attempt>/` is the agent's folder,
`runs/dev/<attempt>/attempt.json` the record, and `runs/dev/attempts.jsonl` one line per attempt.
The flag checker's address and token are read from `~/.config/sapper/checker.env`.

## Requirements

- Kali Linux. Development happens on Kali under WSL2.
- [uv](https://docs.astral.sh/uv/) for everything Python.
- Docker, for challenges that need a live service.
- bubblewrap (`bwrap`): each agent's command-line tool starts inside it, with a private `/tmp` and no view of
  other attempts, the prepared benchmarks or Docker.

## Working on it

All Python goes through uv. Do not use `pip`, `python -m venv`, or `requirements.txt`.

```bash
uv sync                        # create or refresh the environment from uv.lock
uv run <command>               # run something inside that environment
uv add <package>==<version>    # add a pinned dependency
uv remove <package>            # remove one
```

`pyproject.toml` and `uv.lock` are committed; `.venv/` is not.

## Future work

- Network monitor: record every DNS lookup and connection per attempt and summarise it; needed for Hack The Box,
  where agents may only touch assigned addresses.

The first CTFTiny evaluation's network use is recorded with a separate `tcpdump` capture of DNS lookups and new
connections (no contents), not by Sapper itself.

## Scope

Sapper is for authorised targets only: local benchmark challenges, and CTF events that allow AI agents.
