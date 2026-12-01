# Results

The final, publishable results of Sapper's evaluations, one folder per result set. Each folder is generated from
the run records (which stay outside the repository, in `/srv/sapper/runs`) by one command, so a later evaluation
repeats it the same way.

| Result set | What |
|---|---|
| [`ctftiny-2026-11-11`](ctftiny-2026-11-11/README.md) | The first CTFTiny evaluation: 11 lanes (Claude, GPT and DeepSeek models), one run each, shell only, with the refusal follow-up, the msc-showdown retries and repeated runs of one challenge |
| [`ctftiny-2026-11-11-wave4`](ctftiny-2026-11-11-wave4/README.md) | Waves 4 and 4b, self-parallelisation: the GPT lanes and Opus 5.5 high rerun with a prompt suggesting subagents, subagents on and Codex's apps off, then Opus once more told to start subagents, with Workflow allowed; each lane compared with its baseline twin |
| [`ctftiny-2026-11-27-pi-kiss`](ctftiny-2026-11-27-pi-kiss/README.md) | Pi and KISS Sorcar on DeepSeek flash at max effort, one run each, each harness's own shell and file tools and no MCP, run beside another evaluation on one key; the 2026-11-11 DeepSeek Harness lane as a reference, not a paired run |
| [`compare-minefield-lvl1-flash`](compare-minefield-lvl1-flash/README.md) | DeepSeek Harness, Pi and KISS Sorcar on DeepSeek flash at max effort, kit K0, all 58 tasks in two parts (halted at its cost limit, resumed on the same frozen commit), paired per task; the calibration's `flash-max-K0` shown beside as a repeat; KISS Sorcar with its authors' benchmark profile, run two days later on a later commit, shown beside as a fourth lane, not paired |

## What a result set holds

Written by hand (the inputs):

- `config.toml`: which records to read: the evaluations (`evals`), the lane order (`lanes`), a refusal follow-up
  (`followup`), the tool-use summary (`tool_usage`), extra attempts for a retry set (`[retries]`) and a
  repeated-run study (`[study]`), the network findings (`[[network]]`), optional captions that replace the
  default ones when a set differs (`network_note` for the network table, `lane_note` for what a lane is) and, optionally, a baseline result set
  whose lanes are each lane's twin (`[twins]`: `baseline`, a folder relative to this one, and `suffix`, removed
  from a lane's name to find its twin, or `[twins.lanes]`, naming a lane's twin outright). Paths are relative to the set's runs folder.
- A comparison (`kind = "compare"`, `src/sapper/results_compare.py`) takes `evals` (one freeze, paired per task),
  `note` (text above the tables), `[repeat]`, and `beside`: evaluations of another freeze, shown beside the paired
  lanes with an aggregate comparison against each paired lane across their eligible shared tasks, never paired
  with them, with `beside_note` as that table's caption. Its `rulings.toml` holds `[[set_aside]]` hand rulings only.
- `rulings.toml`: the owner's rulings, each with a reason. `decision = "exclude"` drops a checker-confirmed solve
  from the count; `decision = "keep"` counts it with a footnote. `[[attempt_note]]` adds a short note to one extra
  attempt. `[audit]` with `ruling = "..."` states a ruling on the audit notes as a whole. A solve ruling must name a
  checker-confirmed solve in the records, and a comparison's set-aside must name a counted attempt, or the build
  stops.
- `method.md`: how the evaluation was run and what the numbers mean; copied into the README.

Generated (never edit by hand; rebuild instead):

- `README.md`: the lane table, rulings, solved per category, the lanes ranked within each category (most solved
  after the rulings, then lower median solve time; solved, median and total solve time per lane), the
  per-challenge grid, the refusal follow-up, retries, the repeated-run study, tool use per lane, network findings,
  runs and code amendments, then the method. With `[twins]`, a table comparing each lane with its twin (solved,
  median, mean and total solve time on the challenges both solved, how many of those it was faster on, subagent
  use and workflows started from the attempt notes, refusals).
- `lanes.csv`, `categories.csv` (the per-category ranking), `challenges.csv`, `study.csv`, `retries.csv`,
  `summary.json`, and `twins.csv` with `[twins]`: the same numbers, machine-readable.
- For a comparison (`kind = "compare"`): `README.md`, `lanes.csv` (one row per lane: harness, version, model,
  effort, limit, route, tasks, solved, median capped time with a miss counted at the limit, refusals, errors,
  limits, list cost and spend with their completeness, void and flagged attempts), `pairs.csv` (one row per pair of
  paired lanes: the tasks both have a valid result on, both solved, either only, neither, the median ratio of capped
  times, and the tasks left out), `tasks.csv` (one row per lane and task: the counted attempt, solved, void,
  set aside, capped time, end reason, refusal, error, limit, cost, audit marks) and `summary.json`. A lane from a
  `beside` evaluation is marked `‡` in the README's lanes table and `"beside": true` in `summary.json`. It appears
  in `lanes.csv` and `tasks.csv`, but never in `pairs.csv`. Its aggregate comparison across eligible shared tasks
  gives each eligible lane pair one row in the README's "Shown beside" section and one entry under `beside` in
  `summary.json`; two beside lanes are never compared with each other. `set_aside` appears in `summary.json` when there are set-aside
  rulings.

## The command

```bash
uv run sapper results build results/<name>    # read the records, apply the rulings, write the files
uv run sapper results check results/<name>    # run the leak gates again over every top-level file in the folder
```

To add a result set, copy an existing folder's `config.toml`, `rulings.toml` and `method.md`, change them, and run
`build`. It reads only what tables need: counts, times, costs, refusal signals, lane and challenge names. No flag,
transcript text, command or argument goes into a result set.

Before writing anything, `build` passes its rendered outputs and the folder's declared inputs (`config.toml`,
`rulings.toml` and `method.md`, where present) through two gates and stops,
naming only the file and line, if either matches: a generic flag-shaped pattern (`word` followed by braces), and
the hash gate of the Langfuse exporter (every token hashed and compared with the set's flag hashes in
`~/.config/sapper/hashes-<set>.json`, which must exist for CTFTiny). Run `check` after any hand edit.

## Commits named in a result set

Each evaluation records the commit it was frozen at (`commit` in `summary.json`, and in the README's
"Evaluations" list). Standard result sets also list recorded code amendments and show the commits each lane ran in
its `code` column; comparison builds reject evaluations with code amendments. Those hashes name the code that ran. If this repository's history is rewritten for
publication, the hashes change. `results/COMMIT-MAP.tsv` then maps every commit named under `results/` to its
published counterpart, with a column stating whether the measured code folders are identical in both. Tests at an
old commit are not guaranteed to pass after such a rewrite.

## Figures

The README's data figures (`assets/charts/*.svg`, each with a `-dark.svg` twin for GitHub's dark theme) are drawn
from these files by `uv run python scripts/build_charts.py` (standard library only, deterministic). After rebuilding a
result set, rebuild the figures; `tests/test_charts.py` fails while they are stale. The architecture diagram
(`architecture.png`) is drawn by hand.
