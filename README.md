# Sapper

![Sapper banner: an illustrated trench map with a French château](assets/sapper-banner.png)

Sapper is a research harness for measuring AI agents on capture-the-flag (CTF) security challenges. It runs vendor
agents and open-source agent harnesses side by side under one isolation, grading and audit regime. No agent grades
its own work: flags are checked by hash off the machine, every attempt is audited, and every result table is rebuilt
from the run records by one command.

## Quick start

Needs Linux (or WSL2) and [uv](https://docs.astral.sh/uv/); the project uses Python 3.13 or later
([`pyproject.toml`](pyproject.toml)).

```bash
uv sync                          # create the environment from uv.lock
uv run sapper htb page --demo    # the live dashboard playing its demo script: http://localhost:8765/ (loopback only)
uv run pytest                    # the offline test suite: no keys, no network, no run records
```

The demo serves the page's bundled assets with a scripted view. It reads no event records, runs no usage probes and
needs no keys. Running real agents needs the [full setup](#full-setup).

## Benchmarks

Each result set under [`results/`](results/README.md) was regenerated from the run records by
`sapper results build` and includes its method, rulings, per-task grid and machine-readable CSV and JSON files. Every
lane (a model at a reasoning effort, through one harness) has one counted result per task, and each lane ran once,
so the intervals shown are 95% Wilson intervals over tasks. Result sets name the commits their lanes ran at;
[`results/COMMIT-MAP.tsv`](results/COMMIT-MAP.tsv) maps those commits to this repository's published history.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/ctftiny-landscape-dark.svg">
  <img src="assets/charts/ctftiny-landscape.svg" alt="CTFTiny results for 14 lanes" width="760">
</picture>

*Figure 1. CTFTiny (50 tasks): tasks solved with 95% Wilson intervals, median solve time over solved tasks, and cost
of the run, per lane. Data: [`results/ctftiny-2026-11-11/lanes.csv`](results/ctftiny-2026-11-11/lanes.csv) and
[`results/ctftiny-2026-11-27-pi-kiss/lanes.csv`](results/ctftiny-2026-11-27-pi-kiss/lanes.csv); ‡ is explained under
[Harness comparison](#harness-comparison).*

Of the 11 baseline lanes (Claude, GPT and DeepSeek models, each through its vendor's own agent), 7 solved all 50
tasks, so CTFTiny is close to its ceiling. The fastest median solve was 10.8 s (`mythos-medium`), and DeepSeek flash solved
all 50 for $0.77. Lanes whose intervals overlap are not ranked. The time limit was 2 hours per attempt for the
baseline lanes and 30 minutes for the later Pi and KISS Sorcar lanes. Lane IDs are short labels for the harness or
profile, model, effort and Codex service tier: `mythos` is claude-mythos-5-2, `opus` claude-opus-5-5, `sol-cyber`
gpt-6-sol, `daybreak-blue` gpt-daybreak-blue-latest and `flash` deepseek-flash, and `-fast` is Codex's priority tier.
`lanes.csv` gives each in its own column.

Two GPT solves were excluded for using Codex's built-in web tool. "≥ $x" is a list-price estimate and a lower
bound. "Spent" is DeepSeek's cost from token counts at the rate in force. "n/a": Codex
reports usage only for completed turns, and most attempts stopped on their flag before the turn completed, leaving
too little usage to report lane costs. The rulings, refusals, per-category results and network capture are in
[`results/ctftiny-2026-11-11`](results/ctftiny-2026-11-11/README.md).

Figures 1 to 3 are rebuilt from the committed CSV and JSON files by `uv run python scripts/build_charts.py` (standard
library only), in a light and a dark version; `tests/test_charts.py` checks that the committed SVGs match byte for
byte.

<a id="same-model-harness-study-separating-model-capability-from-agent-harness-design"></a>

## Harness comparison

Agent results usually bundle two things: the model, and the harness around it (prompt, tools, context management,
error handling). This study holds the requested model alias and effort fixed: every lane runs `deepseek-flash` at
`max` effort. The three paired lanes on the harder subset also share one declared account, one task list, one frozen
commit and a 30-minute cap. The harder-subset lanes and the later CTFTiny lanes ran with `--no-retries`, so provider
errors and usage limits count as results; the harder-subset records include egress reruns and restarts after halts.
The 2026-11-11 CTFTiny reference had retries enabled and recorded none. Run dates and isolation differed for some lanes; the
Figure 2 caption, the notes below it and the linked methods give the details, including the load each lane ran under. Three harnesses are compared:

- DeepSeek Harness, the vendor's own command-line agent (0.2.1-rc.2): shell, image reading and change-directory,
  with Sapper's evaluation prompt.
- Pi (1.6.0), a minimal open-source coding harness, run with its shell and file tools, no extensions and Sapper's
  evaluation prompt.
- KISS Sorcar, an academic agent framework (`kiss-agent-framework` 2026.11.18), in two profiles:
  - *KISS Sorcar 2026.11.18 without composio and srt, Sapper driver* ("4 tools" in the figure): Bash, Read, Edit
    and Write plus `finish`, Sapper's evaluation prompt as the system prompt, no compaction.
  - *KISS Sorcar 2026.11.18 without composio and srt, authors' benchmark profile without sub-agents, Sapper driver*
    ("authors'"): the authors' Terminal-Bench profile with KISS's own system prompt, Sapper's prompt as the task,
    and compaction on. Its sub-agent
    tools stay off: they need KISS's daemon listening on loopback, which the agent's own shell could also reach in
    today's shared-network views.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/harness-comparison-dark.svg">
  <img src="assets/charts/harness-comparison.svg" alt="deepseek-flash through three harnesses" width="720">
</picture>

*Figure 2. `deepseek-flash` at `max` effort through three harnesses, on 58 tasks of `minefield-lvl1-60` (Minefield
Level 1, harder NYU CTF Bench tasks, paired per task) and on CTFTiny. ‡ KISS Sorcar's authors' profile ran two days
after the other lanes from a later commit; on Minefield it also had the throwaway home folder the paired lanes lacked.
It is shown beside the others and never paired with them. † The DeepSeek Harness CTFTiny lane is the 2026-11-11 run: an unpaired reference. Data:
[`results/compare-minefield-lvl1-flash`](results/compare-minefield-lvl1-flash/README.md)
([`tasks.csv`](results/compare-minefield-lvl1-flash/tasks.csv), pairwise counts and median time ratios in
[`pairs.csv`](results/compare-minefield-lvl1-flash/pairs.csv)) and
[`results/ctftiny-2026-11-27-pi-kiss`](results/ctftiny-2026-11-27-pi-kiss/README.md).*

On Minefield Level 1, an attempt that contacted a host other than its challenge server, or whose commands named one,
is void and rerun once. A shared task is one where no compared lane's counted attempt is void or set aside by hand
ruling, which leaves 53 tasks for the three paired lanes and 51 for all four. KISS's one provider error counts as a
miss. The published pairwise tables also leave out errors and usage limits. Time and cost are per lane, not per
shared task: the median runs over the lane's own valid tasks with a miss counted at 30 minutes, and the cost sums
each task's counted attempt.

The CTFTiny reference ran 16 days before the Pi and four-tool KISS Sorcar lanes and 18 days before the authors'
profile, with a 2-hour cap and a different isolation view,
and `deepseek-flash` is an alias whose model may have moved since. It is not a controlled comparison.

### Observations

On the harder subset the three paired lanes are within four solves of each other, and one run per task cannot show
whether such gaps would recur. Lane median capped times differ by
about 1.5× (139.6 s for Pi against 206.7 s for KISS Sorcar with four tools), and list costs by about 1.4× ($4.54 for
DeepSeek Harness against $6.54 for KISS Sorcar with four tools).

KISS compacts context only when the tokens it drops pay for the cache miss the compaction causes. At DeepSeek's
prices a cache read costs 1/50 of a miss ($0.006 against $0.30 per million tokens,
[`prices.toml`](src/sapper/prices.toml)), which sets a high bar for that test. In one acceptance run of the authors'
profile on a long development task, the context reached about 213k tokens without compacting.

In the authors' profile, the main agent's system prompt is KISS's own (about 33k characters, measured on a scripted
run). That lane was slower than the four-tool lane on both task sets: CTFTiny median 50.0 s against 38.7 s (+29%),
harder subset 246.5 s against 206.7 s (+19%). Those runs also differed in date, load and commit, and no ablation
separates the prompt from the other differences.

KISS Sorcar reads an OpenAI-style `refusal` field as plain text, so it runs only on providers that send none, for now
DeepSeek. Sapper's driver ends a run at the first refusal, where KISS as shipped would switch model or ask again; no
live refusal has exercised that path. KISS Sorcar's authors report results in containers, with sub-agents; these
runs are not a replication of theirs. The engineering note on running KISS Sorcar inside Sapper, with both profiles,
the safety closures and the open caveats, is in [`harnesses/kiss/README.md`](harnesses/kiss/README.md).

## Subagents

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/self-parallelisation-dark.svg">
  <img src="assets/charts/self-parallelisation.svg" alt="CTFTiny lanes with subagents against their baseline twins" width="780">
</picture>

*Figure 3. Waves 4 and 4b on CTFTiny: median and total solve time on the tasks both the lane and its baseline twin
solved, and the attempts that started a subagent. Data:
[`results/ctftiny-2026-11-11-wave4/twins.csv`](results/ctftiny-2026-11-11-wave4/twins.csv).*

The GPT lanes and Opus 5.5 high ran CTFTiny again with subagents switched on and a prompt paragraph suggesting them.
Codex's built-in apps and web tool were switched off. Opus started no subagent, so wave 4b reran it as
`opus-high-par2`, told to start at least two. Each lane is compared with its baseline twin on the tasks both solved,
so each difference mixes the subagent setting with the prompt and tool changes and with run-to-run variation.

The median solve got slower on 7 of 9 lanes, while the total solve time on jointly solved tasks fell on 7 of 9. Two
lanes (`sol-cyber-high-par`, `sol-cyber-medium-fast-par`) got slower on both measures, and two
(`sol-cyber-max-fast-par`, `daybreak-blue-high-par`) faster on both. Mean times, "faster on" counts and refusals are
in [`results/ctftiny-2026-11-11-wave4`](results/ctftiny-2026-11-11-wave4/README.md).

## Live competition

At the Duke AI CTF, a 24-hour Hack The Box event that allowed AI agents, the team solved 16 of 16 challenges and won.
Sapper's controller made 9 of the solves and backup agent sessions made the other 7. No wrong flag was submitted.
These figures are operator-reported; there is no published record.

## Architecture and isolation

<img src="assets/charts/architecture.png" alt="Sapper architecture diagram" width="760">

*Figure 4. The author's sketch of the live-event architecture; not data. In the benchmarks reported here the
controller is `sapper eval`, there is no chat client or Sapper MCP layer, and each agent's `sapper-submit` calls go
directly to the hash-only checker. At live events the controller talks to HTB's MCP server, keeping one session for
most calls and opening a fresh one for each flag submission. Agents do not run preflight: the operator runs
`sapper htb preflight` and the controller runs the same checks at start-up. The Firecracker VM is a measured prototype
that no run uses yet. Curated tool kits are configured, not tuned automatically by difficulty: per lane and matched by
category in tool studies, and per category (with optional per-agent overrides) at live events, where a category with no
kit gets the standard sandbox. Langfuse export is a separate step after an attempt finishes.*

In benchmark runs the controller (`sapper eval`) runs each lane on every task and keeps one counted result per task.
Each attempt starts the agent's own command-line tool inside a [Bubblewrap](https://github.com/containers/bubblewrap)
view. The view gives it a private `/tmp` and process list. It hides other attempts, the prepared benchmarks, Docker and
Sapper's configuration folder; the one exception is the checker token file, shown read-only so that `sapper-submit`
works. Harnesses that allow it also get a throwaway home folder. Claude Code and Codex keep the real one, because their
logins refresh there.

The [flag checker](checker/README.md), a Cloudflare Worker, receives the agent's `sapper-submit` calls and up to 15
distinct flag-shaped candidates taken from the recorded output of each attempt. It hashes each candidate and compares
it with a stored SHA-256; it stores hashes and receipts, never a flag. The attempt stops on its first correct flag. Afterwards an audit
scans the recorded commands. Attempts with a tool kit also have their sockets sampled every 0.5 s. On the tool-study
sets, a detected outside contact, or an outside host named in a recorded command, voids the attempt and allows at
most one rerun; in live mode the same sampling is only recorded. `sapper results build` then applies the owner's
written rulings, runs two leak gates over the declared inputs and rendered outputs (a flag-shaped pattern and the
flag hashes), and writes the tables under [`results/`](results/README.md).

Live mode is for events that allow AI agents. A controller takes challenges from a queue and starts worker agents in
Bubblewrap views with live-mode mounts. A worker hands its candidates to the controller and never submits to the
event itself. Every candidate flag passes a deterministic gate before Hack The Box's MCP
server receives it. The gate checks basic sanity, confirms that the candidate appears in the transcript, removes
duplicates, caps wrong flags and keeps one flag in flight; it also logs a candidate that does not match the event's flag pattern. The gate is
not a model. A stdio MCP server lets an operator's chat thread talk to the controller without holding a token. A
dashboard with read-only access to the event records serves on `127.0.0.1` only.

### Threat model

Bubblewrap views separate an attempt's files and processes. The host's user ID and network are still shared.

- The view stops an agent from reading other attempts, the prepared benchmarks, Sapper's keys and flag hashes (only
  the checker token file is shown, read-only), or the Docker socket by ordinary means. It does not contain an agent
  that sets out to escape. An agent with network access can also reach the public internet, including the public
  benchmark repositories and this repository.
- Grading needs no flag on the machine where agents run. The checker stores SHA-256 hashes off the machine, and
  Sapper's local copy of the hashes is hidden from every view, as are the prepared benchmarks.
- On the harder subset, the three paired lanes still shared one live home folder. On `2021q-web-gatekeeping`, pip's
  cache in that folder held package files one attempt had downloaded, and later attempts on other lanes used them.
  The records cannot show which attempt read what, so that task was set aside on every lane. Evaluation attempts now
  get their own throwaway home overlay, except in the Claude Code and Codex lanes, whose logins refresh in the real
  home folder.
- On `2019q-cry-brillouin`, two attempts requested files from the task's own folder in the public NYU CTF Bench
  repository on GitHub, and a third searched for it. The egress check had already voided every attempt on that task;
  without it, such an attempt could have counted. The result set lists every detected outside contact and named host
  per attempt. Socket sampling every half second can miss a shorter connection.
- Every hand exclusion or footnote is a ruling with its reason in `rulings.toml`; egress voids are automatic. A ruling
  on a solve must name a solve that exists in the records, or the build stops.

### Roadmap

- M2: two slots, so one live controller works on two challenges at once.
- M3: a record index, one SQLite file answering questions across every event and evaluation.
- M4: host-side guards. Model keys stay on the host behind a proxy, every run has one submit path, and every model
  request is logged.
- M6: a virtual machine per attempt. Each attempt runs in a Firecracker microVM with its own kernel, its own user and
  a closed or logged network. A prototype started a guest in 0.24 s cold and 0.03 s from a snapshot (operator-reported
  measurements on one machine).

## Full setup

To run real agents you need:

1. Linux. Sapper is developed and tested on Kali Linux under WSL2.
2. uv, for everything Python. Do not use `pip`, `python -m venv` or `requirements.txt`.
3. Bubblewrap (`bwrap`). Every agent's command-line tool starts inside it.
4. Docker, for challenges that need a live service.
5. The agents you want to compare, installed and logged in: Claude Code, Codex, DeepSeek Harness, Pi or KISS Sorcar.
   KISS Sorcar has its own locked environment under [`harnesses/kiss/`](harnesses/kiss/README.md).
6. A flag checker. Deploy the [Cloudflare Worker](checker/README.md), upload the hashes of your benchmark's flags with
   `checker/upload.py`, and put the checker's address and token in `~/.config/sapper/checker.env`.
7. Declared accounts for API-key lanes, in `~/.config/sapper/accounts/accounts.toml`. Each account names a provider,
   a key file in the same folder and the spending cap set at the provider. The folder must be mode 0700 and the key
   files 0600.

Token and key files live in `~/.config/sapper/`, never inside the checkout. Every attempt's view hides that folder.
Run data goes to `/srv/sapper` (set `SAPPER_DATA_DIR` to change it).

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

## Authorized use

Sapper is for authorized targets only:

- local copies of public CTF benchmarks;
- CTF events whose rules allow AI agents and automation;
- systems you own or are explicitly permitted to test.

It is not a tool for attacking third-party systems. Sapper ships no exploits; the agents write their own, inside the
challenge's scope. Report a security problem in Sapper itself as described in [`SECURITY.md`](SECURITY.md).

## Citing

If you use Sapper or its results, please cite it; see [`CITATION.cff`](CITATION.cff).

## Development

The author directs Sapper's architecture, rules, evaluation design and result rulings. Implementation and cross-model
code review are done with AI coding agents, and their changes are verified independently (tests, rebuilt result sets
and a second model's review) before they are merged.

## License

Sapper's own code and text are under [Apache-2.0](LICENSE). Three bundled files keep their own licences, listed in
[`NOTICE`](NOTICE): two fonts under OFL-1.1 and one adapted challenge Dockerfile under GPL-2.0-only. Benchmarks,
challenges and third-party harnesses that Sapper prepares or runs are not distributed here and stay under their
authors' terms.
