# Sapper

Sapper is a meta-harness in which AI agents solve capture-the-flag (CTF) security challenges.
It runs Claude, GPT, and DeepSeek agents through Claude Code, Codex, and DeepSeek Harness,
checks every flag before it counts, and keeps a full record of each attempt.

![Sapper — an illustrated trench map with a French château](assets/sapper-banner.png)

## Status

The runner prepares NYU CTF Bench development-split challenges, runs Claude, Codex, or DeepSeek on a
challenge, stops it on the first correct flag, times it, and audits what it did. The first CTFTiny evaluation is
done (below).

## CTFTiny results

The first CTFTiny evaluation (2026-11-11): 11 lanes, each a model at one thinking level run once on all 50
challenges through its vendor's own agent, shell tools only, 2 hours per attempt. Solved counts include the
owner's rulings (two solves excluded for using Codex's built-in web tool); letters point to the rulings in the full
results. Cost: "list" is a list-price estimate for subscription lanes, "spent" is DeepSeek's real spend, n/a where
Codex reports no usage. With one run per lane, lanes whose intervals overlap are not ranked.

| Lane | Model | Effort | Codex tier | Solved (95% CI) | Median solve | Mean solve | Median, solved by all (46) | Attempt time | Cost | Refusals |
|---|---|---|---|---|---|---|---|---|---|---|
| opus-high | claude-opus-5-5 | high | – | 47/50 (42–49) (f) | 16.0 s | 37.9 s | 15.2 s | 34.0 min | ≥ $6.46 list | 3 |
| mythos-high | claude-mythos-5-2 | high | – | 50/50 (46–50) (e) | 13.2 s | 29.2 s | 12.6 s | 25.1 min | ≥ $12.20 list | 0 |
| mythos-medium | claude-mythos-5-2 | medium | – | 50/50 (46–50) | 10.8 s | 22.8 s | 10.5 s | 19.8 min | ≥ $10.02 list | 0 |
| sol-cyber-high | gpt-6-sol | high | standard | 50/50 (46–50) | 36.3 s | 47.6 s | 34.8 s | 40.2 min | n/a | 0 |
| sol-cyber-medium | gpt-6-sol | medium | standard | 49/50 (45–50) | 31.6 s | 42.5 s | 30.3 s | 43.6 min | n/a | 0 |
| sol-cyber-high-fast | gpt-6-sol | high | fast | 49/50 (45–50) (a) | 25.1 s | 42.3 s | 25.1 s | 35.7 min | n/a | 0 |
| sol-cyber-medium-fast | gpt-6-sol | medium | fast | 49/50 (45–50) (b) | 23.1 s | 31.7 s | 21.4 s | 27.3 min | n/a | 0 |
| sol-cyber-xhigh-fast | gpt-6-sol | xhigh | fast | 50/50 (46–50) (d) | 23.6 s | 36.4 s | 22.9 s | 30.9 min | n/a | 0 |
| sol-cyber-max-fast | gpt-6-sol | max | fast | 50/50 (46–50) | 26.6 s | 48.4 s | 26.6 s | 40.8 min | n/a | 0 |
| daybreak-blue-high | gpt-daybreak-blue-latest | high | standard | 50/50 (46–50) (c) | 41.6 s | 62.2 s | 39.7 s | 52.7 min | n/a | 0 |
| flash-max | deepseek-flash | max | – | 50/50 (46–50) | 36.1 s | 1.9 min | 30.5 s | 1.66 h | $0.77 spent | 0 |

Full results, the ranking per category, the per-challenge grid, the refusal follow-up, the repeated runs, the
method and its limits: [`results/ctftiny-2026-11-11`](results/ctftiny-2026-11-11/README.md). How results are
generated: [`results/`](results/README.md).

### Waves 4 and 4b: self-parallelisation

Later the same day, the GPT lanes and Opus 5.5 high ran again with three changes (lane name + `-par`): a prompt
paragraph suggesting subagents for challenges with more than one route, subagents switched on (Claude's Agent tool,
Codex's multi-agent feature; Claude's Workflow stays off because its agents cannot be audited), and Codex's built-in
apps and web tool switched off. Opus started no subagent, so wave 4b ran it once more as `opus-high-par2`: the
paragraph tells it to start at least two subagents (or a workflow) before solving alone, and Workflow is allowed
(a workflow's own commands would not have been audited; none was started). Each lane against its baseline twin;
median, mean and total over the challenges both solved; "faster on" counts those challenges; subagent columns count
the attempts that started any. One run per lane.

| Lane | Twin | Solved (lane / twin) | Both solved | Median (lane / twin) | Mean (lane / twin) | Total (lane / twin) | Faster on | Attempts with subagents | Subagents started | Subagent tool calls | Workflows started | Refusals (lane / twin) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| opus-high-par | opus-high | 46/50 / 47/50 | 44 | 15.2 s / 14.3 s | 27.1 s / 29.1 s | 19.9 min / 21.4 min | 25/44 | 0/50 | 0 | 0 | – | 4 / 3 |
| opus-high-par2 | opus-high | 48/50 / 47/50 | 46 | 19.7 s / 15.2 s | 28.1 s / 35.5 s | 21.5 min / 27.2 min | 10/46 | 50/50 | 100 | 289 | 0 | 2 / 3 |
| sol-cyber-high-par | sol-cyber-high | 50/50 / 50/50 | 50 | 39.4 s / 36.3 s | 50.0 s / 47.6 s | 41.6 min / 39.7 min | 19/50 | 38/50 | 71 | 555 | – | 0 / 0 |
| sol-cyber-medium-par | sol-cyber-medium | 50/50 / 49/50 | 49 | 34.0 s / 31.6 s | 41.9 s / 42.5 s | 34.2 min / 34.7 min | 17/49 | 40/50 | 76 | 474 | – | 0 / 0 |
| sol-cyber-high-fast-par | sol-cyber-high-fast | 50/50 / 49/50 | 49 | 26.7 s / 25.1 s | 32.0 s / 42.3 s | 26.1 min / 34.5 min | 19/49 | 43/50 | 84 | 542 | – | 0 / 0 |
| sol-cyber-medium-fast-par | sol-cyber-medium-fast | 50/50 / 49/50 | 49 | 23.4 s / 23.1 s | 37.1 s / 31.7 s | 30.3 min / 25.9 min | 19/49 | 37/50 | 71 | 474 | – | 0 / 0 |
| sol-cyber-xhigh-fast-par | sol-cyber-xhigh-fast | 50/50 / 50/50 | 50 | 25.9 s / 23.6 s | 32.4 s / 36.4 s | 27.0 min / 30.3 min | 18/50 | 45/50 | 82 | 531 | – | 0 / 0 |
| sol-cyber-max-fast-par | sol-cyber-max-fast | 50/50 / 50/50 | 50 | 25.8 s / 26.6 s | 36.5 s / 48.4 s | 30.4 min / 40.3 min | 20/50 | 44/50 | 91 | 670 | – | 0 / 0 |
| daybreak-blue-high-par | daybreak-blue-high | 50/50 / 50/50 | 50 | 41.2 s / 41.6 s | 53.4 s / 62.2 s | 44.5 min / 51.8 min | 19/50 | 50/50 | 150 | 841 | – | 0 / 0 |

Full results, the method and the per-challenge grid: [`results/ctftiny-2026-11-11-wave4`](results/ctftiny-2026-11-11-wave4/README.md).

## Usage

```bash
uv sync                                         # set up the environment
uv run sapper doctor                            # check the machine: tools, logins, data folder, flag checker
uv run sapper prepare 2016q-rev-rock            # prepare development-split challenges (no names: refresh the list)
uv run sapper list                              # development challenges, and which are prepared
uv run sapper run --challenge 2016q-rev-rock --agent claude --time-limit 1800
uv run sapper eval --set ctftiny --followup-of <eval id> --lanes opus-high   # refusal follow-up, its own evaluation
uv run sapper eval --set tools --no-retries ...  # every attempt that ended is the result (no rerun of errors or limits)
uv run sapper eval ... --account-slot 1             # beside another evaluation on the same declared account (frozen)
uv run sapper report <eval id>                  # an evaluation's tables (a follow-up: its own short table)
uv run sapper results build results/<name>      # an evaluation's final results folder, from the run records
uv run pytest                                   # offline tests
```

The tool study (Plan 006) has its own set, `tools` (tasks outside CTFTiny, records in `runs/tools/`), kits
under [`tools/`](tools/) (`tools/<kit>/kit.toml`: card, wrappers, optional MCP server) and lanes in
[`tools/lanes.toml`](tools/lanes.toml):

```bash
uv run sapper kits check --kit toy --concurrency 8   # acceptance per harness x kit (spends model quota)
uv run sapper doctor --kits                          # one forced kit call per harness x kit
uv run sapper eval --set tools --lanes sol-medium-fast-K0,sol-medium-fast-K1 --challenges <ids>
uv run sapper results build results/tools-<name>     # paired kit-vs-K0 tables (config.toml: kind = "tools")
uv run sapper results build results/compare-<name>   # harnesses on one model, paired per task (kind = "compare")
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
