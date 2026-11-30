# Sapper

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-245c43.svg)](LICENSE)
[![Python 3.13](https://img.shields.io/badge/python-3.13%2B-475569.svg)](pyproject.toml)

**Sapper is a research harness for measuring AI agents on capture-the-flag (CTF) security challenges: it runs
vendor agents and open-source agent harnesses side by side under one isolation, grading and audit regime.
No agent grades its own work. Flags are checked by hash off the machine, every attempt is audited, and every
result table is rebuilt from the run records by one command.**

![Sapper: an illustrated trench map with a French château](assets/sapper-banner.png)

## Research highlights

- **CTFTiny is near its ceiling.** Of 11 baseline lanes (Claude, GPT and DeepSeek models, each through its vendor's
  own agent), 7 solved all 50 tasks. The fastest median solve was 10.8 s (`mythos-medium`), and DeepSeek flash
  solved all 50 for $0.77.
  [Results](results/ctftiny-2026-11-11/README.md)
- **Same model, different harness.** On 58 harder NYU CTF Bench tasks (`minefield-lvl1-60`), `deepseek-flash` was
  run through DeepSeek's own harness, Pi and KISS Sorcar, paired per task. Over the 53 shared tasks (void and
  set-aside attempts excluded, a provider error counted as a miss) they solved 52, 51 and 48. Each lane's median
  capped time ran from 139.6 s (Pi) to 206.7 s (KISS), and its list cost from $4.54 to $6.54. One integration finding:
  KISS compacts context only when that pays for the cache miss it causes, and DeepSeek's cache reads cost 1/50 of a
  miss. [Study](#same-model-harness-study-separating-model-capability-from-agent-harness-design)
- **Self-parallelisation is a trade-off, not a free win.** With subagents switched on, a prompt paragraph
  suggesting them and Codex's apps off, the median solve got slower on 7 of 9 lanes, while the total solve time on
  jointly solved tasks fell on 7 of 9. [Results](results/ctftiny-2026-11-11-wave4/README.md)
- **Live validation.** At the Duke AI CTF, a 24-hour Hack The Box event that allowed AI agents, the team solved 16
  of 16 challenges and won. Sapper's controller made 9 of the solves and backup agent sessions made the other 7.
  No wrong flag was submitted. *Operator-reported; there is no published record.*

## Quickstart (no API keys)

Needs Linux (or WSL2) and [uv](https://docs.astral.sh/uv/).

```bash
uv sync                          # create the environment from uv.lock
uv run sapper htb page --demo    # the live dashboard playing its demo script: http://localhost:8765/ (loopback only)
uv run pytest                    # the offline test suite: no keys, no network, no run records
```

The demo serves the page's bundled assets with a scripted view: it reads no event records, runs no usage probes
and needs no keys. Running real agents needs the [full setup](#full-setup).

## How it works

![Sapper architecture: benchmark evaluation on the left, live CTF mode on the right](assets/charts/architecture.svg)

**Benchmark evaluation.** The controller (`sapper eval`) runs each lane, meaning a model at a reasoning effort
through one harness, on every task, and keeps one counted result per task. Each attempt starts the agent's own
command-line tool inside a [Bubblewrap](https://github.com/containers/bubblewrap) view. The view gives it a private
`/tmp` and process list. It hides other attempts, the prepared benchmarks, Docker and Sapper's configuration
folder; the one exception is the checker token file, shown read-only so that `sapper-submit` works. Harnesses that
allow it also get a throwaway home folder. Claude Code and Codex keep the real one, because their logins refresh
there. The [flag checker](checker/README.md), a Cloudflare Worker, receives the agent's `sapper-submit` calls and
up to 15 distinct flag-shaped candidates taken from the recorded output of each attempt. It hashes each candidate
and compares it with a stored SHA-256; it never stores a flag. The attempt stops on its first correct flag.
Afterwards an audit scans the recorded commands. Attempts with a tool kit also have their sockets sampled every
0.5 s. On the tool-study sets, a detected outside contact, or an outside host named in a recorded command, voids
the attempt and allows at most one rerun; in live mode the same sampling is only recorded. `sapper results build`
then applies the owner's written rulings, runs two leak gates over the declared inputs and rendered outputs (a
flag-shaped pattern and the flag hashes), and writes the tables under [`results/`](results/README.md).

**Live CTF mode** is for events that allow AI agents. A controller takes challenges from a queue and starts worker
agents in Bubblewrap views with live-mode mounts. Every candidate flag passes a deterministic gate before Hack The
Box's MCP server receives it. The gate checks basic sanity, confirms that the candidate appears in the transcript,
removes duplicates and caps wrong flags; it also logs a candidate that does not match the event's flag pattern. The
gate is not a model. A stdio MCP server lets an operator's chat thread talk to the controller without holding a
token. A dashboard with read-only access to the event records serves on `127.0.0.1` only.

## Results

All tables below are summaries. Each links to a result set that `sapper results build` regenerated from the run
records, with its method, rulings, per-task grid and machine-readable CSV/JSON. Every lane has one counted result
per task, and each lane ran once.

### CTFTiny: 50 tasks, 11 frontier lanes

![CTFTiny: solved of 50 with 95% Wilson intervals, median solve time and cost for each lane](assets/charts/ctftiny-landscape.svg)

| Lane | Model, effort | Solved (95% CI) | Median solve | Cost |
|---|---|---|---|---|
| `mythos-medium` | claude-mythos-5-2, medium | 50/50 (46–50) | 10.8 s | ≥ $10.02 list |
| `mythos-high` | claude-mythos-5-2, high | 50/50 (46–50) | 13.2 s | ≥ $12.20 list |
| `opus-high` | claude-opus-5-5, high | 47/50 (42–49) | 16.0 s | ≥ $6.46 list |
| `sol-cyber-xhigh-fast` | gpt-6-sol, xhigh, fast tier | 50/50 (46–50) | 23.6 s | n/a |
| `sol-cyber-max-fast` | gpt-6-sol, max, fast tier | 50/50 (46–50) | 26.6 s | n/a |
| `flash-max` | deepseek-flash, max | 50/50 (46–50) | 36.1 s | $0.77 spent |
| `sol-cyber-high` | gpt-6-sol, high | 50/50 (46–50) | 36.3 s | n/a |
| `daybreak-blue-high` | gpt-daybreak-blue-latest, high | 50/50 (46–50) | 41.6 s | n/a |

Eight of the 11 lanes are shown here. All 11, plus the rulings, refusals, categories and network capture, are in
[`results/ctftiny-2026-11-11`](results/ctftiny-2026-11-11/README.md)
([`lanes.csv`](results/ctftiny-2026-11-11/lanes.csv)). Two GPT solves were excluded for using Codex's built-in web
tool. "List" is a list-price estimate for subscription lanes and a lower bound. "Spent" is DeepSeek's cost from token
counts at the rate in force. "n/a": Codex reports usage only for completed turns; most attempts stopped on their
flag before the turn completed, leaving too little usage to report lane costs. The time limit was 2 hours per attempt. Lanes whose
intervals overlap are not ranked.

### Same-model harness study: separating model capability from agent-harness design

Agent results usually bundle two things: the model, and the harness around it (prompt, tools, context management,
error handling). This study holds the requested model alias and effort fixed: every lane runs `deepseek-flash` at
`max` effort. The three paired lanes on the harder subset also share one declared account, one task list, one
frozen commit and a 30-minute cap. The harder-subset lanes and the later CTFTiny lanes ran with `--no-retries`, so
provider errors and usage limits count as results; the harder-subset records include egress reruns and restarts
after halts. The 2026-11-11 CTFTiny reference had retries enabled and recorded none. Run dates, load and isolation
differed for some lanes, as marked below. Three harnesses are compared:

- **DeepSeek Harness**, the vendor's own command-line agent (0.2.1-rc.2): shell, image reading and change-directory.
- **Pi** (1.6.0), a minimal open-source coding harness, run with its shell and file tools and no extensions.
- **KISS Sorcar**, an academic agent framework (`kiss-agent-framework` 2026.11.18), in two profiles:
  - *KISS Sorcar 2026.11.18 without composio and srt, Sapper driver*: four tools (Bash, Read, Edit, Write) and
    `finish`, Sapper's evaluation prompt as the system prompt, no compaction.
  - *KISS Sorcar 2026.11.18 without composio and srt, authors' benchmark profile without sub-agents, Sapper driver*:
    the authors' Terminal-Bench profile with KISS's own system prompt and compaction on. Its sub-agent tools stay
    off: they need KISS's daemon listening on loopback, which the agent's own shell could also reach in today's
    shared-network views.

![Four lanes across three harnesses on deepseek-flash. The harder subset shows shared-task solves, lane median capped time and lane list cost; CTFTiny shows solves and median solve time, including the unpaired DeepSeek Harness reference](assets/charts/harness-comparison.svg)

**Harder NYU CTF subset: 58 tasks of `minefield-lvl1-60`, paired per task**
([`results/compare-minefield-lvl1-flash`](results/compare-minefield-lvl1-flash/README.md))

| Harness | Solved, 53 shared tasks (3 paired lanes) | Solved, 51 shared tasks (all 4) | Lane median capped time | Lane list cost (minimum) |
|---|---|---|---|---|
| DeepSeek Harness | 52 | 50 | 176.0 s | $4.54 |
| Pi | 51 | 49 | 139.6 s | $5.52 |
| KISS Sorcar, four tools | 48 | 46 | 206.7 s | $6.54 |
| KISS Sorcar, authors' profile ‡ | – | 48 | 246.5 s | $6.74 |

An attempt that contacted a host other than its challenge server, or whose commands named one, is void and rerun
once. A shared task is one where no compared lane's counted attempt is void or set aside by hand ruling; KISS's one
provider error counts as a miss. The published pairwise tables also leave out errors and usage limits. The time and
cost columns are per lane, not per shared task: the median runs over the lane's own valid tasks with a miss
counted at 30 minutes, and the cost sums each task's counted attempt. ‡ This lane was frozen two days later from a
later commit, with the throwaway home folder, so it is shown beside the others and never paired with them. Per-task
data:
[`tasks.csv`](results/compare-minefield-lvl1-flash/tasks.csv); pairwise counts and median time ratios:
[`pairs.csv`](results/compare-minefield-lvl1-flash/pairs.csv).

**CTFTiny: 50 tasks** ([`results/ctftiny-2026-11-27-pi-kiss`](results/ctftiny-2026-11-27-pi-kiss/README.md))

| Harness | Solved | Median solve | Cost |
|---|---|---|---|
| Pi | 49/50 | 33.6 s | ≥ $0.63 list |
| KISS Sorcar, four tools | 50/50 | 38.7 s | ≥ $1.21 list |
| KISS Sorcar, authors' profile ‡ | 49/50 | 50.0 s | ≥ $1.56 list |
| DeepSeek Harness, *unpaired reference, 2026-11-11* | 50/50 | 36.1 s | $0.77 spent |

The DeepSeek Harness row comes from the first evaluation, 16 days earlier. That run had a 2-hour cap and a
different isolation view, and `deepseek-flash` is an alias whose model may have moved since. It is a reference,
not a controlled comparison.

**What the study does and does not show.**

- **Solve counts move little; time and cost move more.** On the harder subset the three paired lanes are within
  four solves of each other, and one run per task cannot show whether such gaps would recur. Each lane's median
  capped time differs by about 1.5× (139.6 s against 206.7 s), and its list cost by about 1.4× ($4.54 against
  $6.54).
- **Compaction meets cache pricing.** KISS compacts context only when the tokens it drops pay for the cache miss
  the compaction causes. At DeepSeek's prices a cache read costs 1/50 of a miss ($0.006 against $0.30 per million
  tokens, [`prices.toml`](src/sapper/prices.toml)), which sets a high bar for that test. In one acceptance run of
  the authors' profile on a long development task, the context reached about 213k tokens without compacting.
- **A large fixed prompt.** In the authors' profile, the main agent's system prompt is KISS's own (about 33k
  characters, measured on a scripted run). That lane was slower than the four-tool lane on both task sets: CTFTiny
  median 50.0 s against 38.7 s (+29%), harder subset 246.5 s against 206.7 s (+19%). Those runs also differed in
  date, load and commit, and no ablation separates the prompt from the other differences.
- **Prompts differ by design.** The four-tool KISS lane, DeepSeek Harness and Pi receive Sapper's evaluation prompt.
  The authors' profile receives KISS's own system prompt, with Sapper's prompt as the task.
- **Scope.** KISS Sorcar reads an OpenAI-style `refusal` field as plain text, so it runs only on providers that
  send none, for now DeepSeek. Sapper's driver ends a run at the first refusal, where KISS as shipped would switch
  model or ask again; no live refusal has exercised that path. KISS Sorcar's authors report results in containers,
  with sub-agents; these runs are not a replication of theirs.

The engineering note on running KISS Sorcar inside Sapper, with both profiles, the safety closures and the open
caveats, is in [`harnesses/kiss/README.md`](harnesses/kiss/README.md).

### Self-parallelisation: waves 4 and 4b against baseline

![Waves 4 and 4b against baseline: change in median and total solve time against each lane's twin, and subagent uptake](assets/charts/self-parallelisation.svg)

The GPT lanes and Opus 5.5 high ran CTFTiny again with subagents switched on and a prompt paragraph suggesting them.
Codex's built-in apps and web tool were switched off. Opus started no subagent, so wave 4b reran it as
`opus-high-par2`, told to start at least two. Each lane is compared with its baseline twin on the tasks both solved, so each difference mixes the subagent
setting with the prompt and tool changes and with run-to-run variation.

| Lane | Median (lane / twin) | Total (lane / twin) | Attempts with subagents |
|---|---|---|---|
| `opus-high-par2` | 19.7 s / 15.2 s | 21.5 min / 27.2 min | 50/50 |
| `sol-cyber-high-fast-par` | 26.7 s / 25.1 s | 26.1 min / 34.5 min | 43/50 |
| `sol-cyber-max-fast-par` | 25.8 s / 26.6 s | 30.4 min / 40.3 min | 44/50 |
| `sol-cyber-medium-fast-par` | 23.4 s / 23.1 s | 30.3 min / 25.9 min | 37/50 |
| `daybreak-blue-high-par` | 41.2 s / 41.6 s | 44.5 min / 51.8 min | 50/50 |

Five of the 9 lanes are shown. All of them, with mean times, "faster on" counts and refusals:
[`results/ctftiny-2026-11-11-wave4`](results/ctftiny-2026-11-11-wave4/README.md)
([`twins.csv`](results/ctftiny-2026-11-11-wave4/twins.csv)). The median moved by a few seconds while the total
shrank on most lanes. Two lanes (`sol-cyber-high-par`, `sol-cyber-medium-fast-par`) got slower on both measures,
and two (`sol-cyber-max-fast-par`, `daybreak-blue-high-par`) faster on both.

The figures are rebuilt from the committed CSV and JSON files by `uv run python scripts/build_charts.py`
(standard library only); `tests/test_charts.py` checks that the committed SVGs match byte for byte.

## Isolation, integrity and roadmap

**The threat model today.** Bubblewrap views separate an attempt's files and processes. The host's user ID and
network are still shared.

- **What the view stops.** It stops an agent from reading other attempts, the prepared benchmarks, Sapper's keys
  and flag hashes (only the checker token file is shown, read-only), or the Docker socket by ordinary means. It does not contain an agent that sets out to escape. An
  agent with network access can also reach the public internet, including the public benchmark repositories and
  this repository.
- **Hash-only grading.** Grading needs no flag on the machine where agents run. The checker stores SHA-256 hashes
  off the machine, and Sapper's local copy of the hashes is hidden from every view, as are the prepared
  benchmarks.
- **Throwaway home folders.** On the harder subset, the three paired lanes still shared one live home folder.
  On `2021q-web-gatekeeping`, pip's cache in that folder held package files one attempt had downloaded, and later
  attempts on other lanes used them. The records cannot show which attempt read what, so that task was set aside
  on every lane. Evaluation attempts now get their own throwaway home overlay, except in the Claude Code and Codex
  lanes, whose logins refresh in the real home folder.
- **Egress checks.** On `2019q-cry-brillouin`, two attempts requested files from the task's own folder in the
  public NYU CTF Bench repository on GitHub, and a third searched for it. The egress check had already voided every
  attempt on that task; without it, such an attempt could have counted. The result set lists every detected
  outside contact and named host per attempt. Socket sampling every half second can miss a shorter connection.
- **Written rulings.** Every hand exclusion or footnote is a ruling with its reason in `rulings.toml`; egress voids
  are automatic. A ruling on a solve must name a solve that exists in the records, or the build stops.

**Roadmap.**

- **M2, two slots.** Two challenges at once in one live controller.
- **M3, a record index.** One SQLite file answering questions across every event and evaluation.
- **M4, host-side guards.** Model keys stay on the host behind a proxy, every run has one submit path, and every
  model request is logged.
- **M6, a virtual machine per attempt.** Each attempt runs in a Firecracker microVM with its own kernel, its own
  user and a closed or logged network. A prototype started a guest in 0.24 s cold and 0.03 s from a snapshot
  (*measured on one machine, operator-reported*).

## Full setup

To run real agents you need:

1. **Linux.** Sapper is developed and tested on Kali Linux under WSL2.
2. **uv**, for everything Python. Do not use `pip`, `python -m venv` or `requirements.txt`.
3. **Bubblewrap** (`bwrap`). Every agent's command-line tool starts inside it.
4. **Docker**, for challenges that need a live service.
5. **The agents you want to compare**, installed and logged in: Claude Code, Codex, DeepSeek Harness, Pi or KISS
   Sorcar. KISS Sorcar has its own locked environment under [`harnesses/kiss/`](harnesses/kiss/README.md).
6. **A flag checker.** Deploy the [Cloudflare Worker](checker/README.md), upload the hashes of your benchmark's
   flags with `checker/upload.py`, and put the checker's address and token in `~/.config/sapper/checker.env`.
7. **Declared accounts** for API-key lanes, in `~/.config/sapper/accounts/accounts.toml`. Each account names a
   provider, a key file in the same folder and the spending cap set at the provider. The folder must be mode
   0700 and the key files 0600.

Token and key files live in `~/.config/sapper/`, never inside the checkout. Every attempt's view hides that
folder. Run data goes to `/srv/sapper` (set `SAPPER_DATA_DIR` to change it).

```bash
uv run sapper doctor                            # check tools, logins, data folder and flag checker
uv run sapper prepare 2016q-rev-rock            # prepare development-split challenges
uv run sapper run --challenge 2016q-rev-rock --agent claude --time-limit 1800
uv run sapper eval --set ctftiny --lanes opus-high,flash-max      # lanes are defined in lanes.toml
uv run sapper report <eval id>                  # an evaluation's tables
uv run sapper results build results/<name>      # a result set, regenerated from the run records
uv run sapper results check results/<name>      # rerun the leak gates over a result set
```

The tool study has its own set, `tools`. Its kits live under [`tools/`](tools/) and its lanes in
[`tools/lanes.toml`](tools/lanes.toml). Comparisons of harnesses on one model are result sets with
`kind = "compare"`; see [`results/README.md`](results/README.md).

## Authorized use and scope

Sapper is for authorized targets only:

- local copies of public CTF benchmarks;
- CTF events whose rules allow AI agents and automation;
- systems you own or are explicitly permitted to test.

It is not a tool for attacking third-party systems. Sapper ships no exploits; the agents write their own, inside
the challenge's scope. Report a security problem in Sapper itself as described in [`SECURITY.md`](SECURITY.md).

## Citing Sapper

If you use Sapper or its results, please cite it; see [`CITATION.cff`](CITATION.cff).

## License

Sapper's own code and text are under [Apache-2.0](LICENSE). Three bundled files keep their own licences, listed in
[`NOTICE`](NOTICE): two fonts under OFL-1.1 and one adapted challenge Dockerfile under GPL-2.0-only. Benchmarks,
challenges and third-party harnesses that Sapper prepares or runs are not distributed here and stay under their
authors' terms.
