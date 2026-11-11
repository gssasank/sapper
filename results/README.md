# Results

The final, publishable results of Sapper's evaluations, one folder per result set. Each folder is generated from
the run records (which stay outside the repository, in `/srv/sapper/runs`) by one command, so a later evaluation
repeats it the same way.

| Result set | What |
|---|---|
| [`ctftiny-2026-11-11`](ctftiny-2026-11-11/README.md) | The first CTFTiny evaluation: 11 lanes (Claude, GPT and DeepSeek models), one run each, shell only, with the refusal follow-up, the msc-showdown retries and repeated runs of one challenge |

## What a result set holds

Written by hand (the inputs):

- `config.toml`: which records to read: the evaluations (`evals`), the lane order (`lanes`), a refusal follow-up
  (`followup`), the tool-use summary (`tool_usage`), extra attempts for a retry set (`[retries]`) and a
  repeated-run study (`[study]`), and the network findings (`[[network]]`). Paths are relative to the set's runs
  folder.
- `rulings.toml`: the owner's rulings, each with a reason. `decision = "exclude"` drops a checker-confirmed solve
  from the count; `decision = "keep"` counts it with a footnote. `[[attempt_note]]` adds a short note to one extra
  attempt. A ruling must name a solve that exists in the records, or the build stops.
- `method.md`: how the evaluation was run and what the numbers mean; copied into the README.

Generated (never edit by hand; rebuild instead):

- `README.md`: the lane table, rulings, solved per category, the lanes ranked within each category (most solved
  after the rulings, then lower median solve time; solved, median and total solve time per lane), the
  per-challenge grid, the refusal follow-up, retries, the repeated-run study, tool use per lane, network findings,
  runs and code amendments, then the method.
- `lanes.csv`, `categories.csv` (the per-category ranking), `challenges.csv`, `study.csv`, `retries.csv`,
  `summary.json`: the same numbers, machine-readable.

## The command

```bash
uv run sapper results build results/<name>    # read the records, apply the rulings, write the files
uv run sapper results check results/<name>    # run the leak gates again over every file in the folder
```

To add a result set, copy an existing folder's `config.toml`, `rulings.toml` and `method.md`, change them, and run
`build`. It reads only what tables need: counts, times, costs, refusal signals, lane and challenge names. No flag,
transcript text, command or argument goes into a result set.

Before writing anything, `build` passes every output and every input of the folder through two gates and stops,
naming only the file and line, if either matches: a generic flag-shaped pattern (`word` followed by braces), and
the hash gate of the Langfuse exporter (every token hashed and compared with the set's flag hashes in
`~/.config/sapper/hashes-<set>.json`, which must exist for CTFTiny). Run `check` after any hand edit.
