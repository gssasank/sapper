# KISS Sorcar in Sapper

This note covers how Sapper runs [KISS Sorcar](https://pypi.org/project/kiss-agent-framework/)
(`kiss-agent-framework` 2026.11.18), an academic agent framework, as one lane of the same-model harness study. It
sets out what was built, why, what was closed off for safety, and what the runs can and cannot show. The results
are in [`results/ctftiny-2026-11-27-pi-kiss`](../../results/ctftiny-2026-11-27-pi-kiss/README.md) and
[`results/compare-minefield-lvl1-flash`](../../results/compare-minefield-lvl1-flash/README.md).

Every KISS lane is published under one of two exact names:

- **`kiss`**: *KISS Sorcar 2026.11.18 without composio and srt, Sapper driver*
- **`kissfull`**: *KISS Sorcar 2026.11.18 without composio and srt, authors' benchmark profile without sub-agents,
  Sapper driver*

## Files

| File | What |
|---|---|
| [`pyproject.toml`](pyproject.toml), [`uv.lock`](uv.lock) | KISS's own locked environment, separate from Sapper's: the controller never imports KISS |
| [`driver.py`](driver.py) | Sapper's driver, run inside each attempt's view; it imports nothing of Sapper |
| [`../../src/sapper/agents/kiss.py`](../../src/sapper/agents/kiss.py), [`kissfull.py`](../../src/sapper/agents/kissfull.py) | The adapters: start the driver, read its events, write the attempt record |
| [`../../tests/test_kiss.py`](../../tests/test_kiss.py) | The closures below, proven against Sapper's scripted endpoint (no key, no network) |

Install it once, with no source builds, into a folder that each KISS attempt's view shows read-only:

```bash
UV_PROJECT_ENVIRONMENT=/srv/sapper/harnesses/kiss-2026.11.18 uv sync --project harnesses/kiss --frozen --no-build
mkdir /srv/sapper/harnesses/kiss-2026.11.18/lib/python3.13/.kiss.artifacts   # a mount point
```

`composio` and `srt` are published on PyPI only as source archives, so with no builds allowed they cannot be
installed. KISS imports them only in its Google Workspace agents and speech code, which the driver never reaches.
An attempt to import either is written to the transcript (`excluded_import`).

## Why a driver over the Python API, not `sorcar -t`

KISS's own command line does not fit a controlled benchmark run. From Sapper's reading of the pinned release's
source (2026.11.18, the `sorcar` entry point in `kiss/agents/sorcar/sorcar_agent.py`):

- `sorcar -t` picks its starting model itself. No flag keeps the model fixed for the whole run or chooses the tools.
- When its output is a pipe it prints only one final result, not a stream of events. It can also print a question
  and wait on standard input.
- Its flags are `-t`/`-f`, `-m`, `-b` and `--work-dir`; none sets a time limit, step limit, system prompt, effort
  or endpoint.
- Its run record is written into the install folder when the run ends, and a stop signal skips that.

The Python API takes what the driver needs as arguments to `SorcarAgent(...).run()`: `max_steps`, `max_budget`,
`tool_profile`, `compaction`, `base_system_prompt`, `model_config` (endpoint and key, with no file), a `printer`
for structured events, and hooks before each tool call and each model request. KISS has no wall-clock limit of
its own; Sapper enforces the attempt's time limit from outside and stops the process.

So the adapter starts `<kiss environment>/bin/python -I driver.py` inside the attempt's
[Bubblewrap](https://github.com/containers/bubblewrap) view:

- **Input.** One JSON line on standard input: the key, endpoint, model, prompts and limits. The key arrives only
  this way, never in the environment, and reaches KISS only inside the process as `model_config`.
- **Output.** One flushed JSON line per event: the transcript, with the frozen facts first and, on every exit the
  driver handles, `driver_end` last (a forced kill can cut it).
  Anything KISS prints itself goes to standard error. The key is replaced by `[key]` in every line, and in Python's
  own standard output and error.
- **Identity.** The process names itself `sapper-kiss` (threads inherit it), so the egress check can tell the
  driver's model connection from the agent's own Python.

## Two profiles

| | `kiss` (four tools) | `kissfull` (authors' profile without sub-agents) |
|---|---|---|
| KISS tool profile | `shell+edit` | `shell+edit+control` |
| Tools offered | Bash, Read, Edit, Write, `finish` | Bash, `bash_job`, Read, `run_commands_parallel`, Edit, Write, `summary`, `set_model` (refused under the pin), `finish` |
| System prompt | Sapper's evaluation prompt | KISS's own, from its `SYSTEM.md`, without the web-research block; Sapper's evaluation prompt is the task |
| Compaction | off | on |
| KISS's usage line after each step | no | yes |
| KISS's root agent layer (`summary` reminder from step 10) | no | yes, in-process through the hooks |
| Web tools, memory, task classifier | off | off |

The `kissfull` profile follows the authors' Terminal-Bench configuration (`shell+edit+agents+control`, no web tools,
memory or classifier, the model pinned) with these differences:

1. **No `agents` group** (`run_agent`, `agent_job`, `run_parallel`, `number_of_cores`). These tools hand sub-tasks to
   a private KISS daemon over a local WebSocket, with a per-start token in a file. Sapper's views share the host's
   network, so that daemon would listen on the host's loopback. The agent's own shell, as the same user in the same
   view, could read the token and use the daemon's local commands: file saves, settings saves (which can rewrite
   shell start-up files), its API-key store and message dispatch. These tools stay off until each attempt has its
   own VM and network (Sapper's roadmap item M6). For this profile the driver records each tool left out, with
   its reason, in the transcript's `driver_start` event.
2. **No worktree or checkpoint tools** (`create_worktree`, `commit_and_merge`, `checkpoint`, `rollback`). KISS also
   leaves these out when it runs in a task container, as in the authors' runs.
3. **Sapper's view instead of a task container.** The budget KISS shows is the account's limit, not the authors'
   50 USD.
4. **Two KISS items replaced.** `relentless_agent._host_settings` is replaced so that the task settings carry no
   user name, IP address, OS or machine name. The tool list in `RESTRICTED_PROFILE_NOTE` is replaced so that it
   names the tools the run actually has, as KISS writes it in a container.

## Safety closures

`tests/test_kiss.py` exercises these for both profiles against Sapper's scripted endpoint, which listens on
loopback; the stop, timeout and redaction checks cover selected cases, not every path:

- **The model is pinned.** Before any request, the driver checks that KISS's default model, its fast helper and its
  image helper all resolve to none, and that `claude` and `codex` cannot be found on `PATH`; otherwise it exits
  having sent nothing. `set_model` is refused by the pin. KISS's summariser for the 70% hand-over runs on the
  pinned model.
- **A refusal ends the run.** As shipped, KISS would switch to a model of another family, or ask once more saying
  the task is authorised. The driver stops at the first refusal instead, in two places. First, a logging handler
  on KISS's agent loop ends the run on a typed refusal or an error that Sapper counts as one. Second, as a
  backstop before every request, the run ends if the outgoing messages hold KISS's refusal follow-up.
- **The key stays out of the environment and the logs.** The adapter passes the key over standard input and keeps
  it out of the driver's environment. The driver redacts it from its structured events and from Python's standard
  output and error. The runner scans the attempt's files for the exact key bytes.
- **Stop and kill.** The selected stop tests allow 10 s for the run to exit after a stop. The full-profile timeout
  test allows 10 s beyond its 15 s limit, and checks that no marked process is left.
- **Every command is audited**, including each command of a `run_commands_parallel` batch.

## What the runs show

`deepseek-flash` at `max` effort, 30-minute cap, one counted result per task, `--no-retries` (egress reruns and
restarts of attempts cut by a halt still happen). Time and cost are per lane, not per shared task.

| Task set | `kiss` (four tools) | `kissfull` (authors' profile) ‡ | Reference lanes, same set |
|---|---|---|---|
| CTFTiny, 50 tasks: solved | 50/50 | 49/50 | Pi 49/50 |
| CTFTiny: median solve | 38.7 s | 50.0 s | Pi 33.6 s |
| CTFTiny: list cost (minimum) | $1.21 | $1.56 | Pi $0.63 |
| Harder subset, 51 shared tasks (all four lanes): solved | 46 | 48 | DeepSeek Harness 50, Pi 49 |
| Harder subset, 53 shared tasks (three paired lanes): solved | 48 | – | DeepSeek Harness 52, Pi 51 |
| Harder subset: lane median capped time | 206.7 s | 246.5 s | Pi 139.6 s, DeepSeek Harness 176.0 s |
| Harder subset: lane list cost (minimum) | $6.54 | $6.74 | DeepSeek Harness $4.54, Pi $5.52 |

‡ `kissfull` ran two days after the other lanes, from a later commit, with the throwaway home folder, and under
another load. It is shown beside them and never paired with them. On the harder subset, one `kiss` task ended on a
provider connection error (three in a row), which counts as a miss in the shared-task counts. A shared task is one
where no compared lane's counted attempt is void or set aside. These runs do not establish whether gaps of two or
three solves would recur.

## Two engineering findings

**Cost-based compaction meets a 50× cache discount.** KISS's compaction swaps old, large tool outputs for stubs
without calling a model. It compacts only when the tokens dropped would pay for the cache miss that compaction
causes, because a rewritten prefix can no longer be read from the cache. At DeepSeek's prices a cache read costs
$0.006 per million tokens against $0.30 for a miss ([`prices.toml`](../../src/sapper/prices.toml)), a 50× gap, so
a compaction has to drop a large share of the context before it pays. The other bound is KISS's hand-over to a
fresh session at 70% of the context window (about 700k tokens for this model as configured). In one 15-minute
acceptance run of the authors' profile on a long development-split task, the context reached about 213k tokens
without compacting. How often compaction fired over the result sets is not counted here.

**A large fixed prompt.** In the authors' profile the main agent's system prompt is KISS's own (about 33k
characters, measured on a scripted run), and KISS's usage line follows each step. That lane was slower than the
four-tool lane on both sets: a median of 50.0 s against 38.7 s on CTFTiny (+29%), and 246.5 s against 206.7 s on
the harder subset (+19%). It also solved two more of the 51 shared harder tasks (48 against 46); one run cannot
show whether that would recur. Its runs differed in date, load and commit too, so nothing here separates the
prompt from the other differences. That would take an ablation: the authors' tools and compaction with Sapper's
prompt.

## Caveats

- **DeepSeek only.** KISS reads an OpenAI-style `refusal` field as plain text, so KISS lanes run only on providers
  that send none. For now that is DeepSeek.
- **The live refusal path is untested.** DeepSeek refuses with an HTTP 400, which the scripted endpoint covers. No
  run in the result sets met a live refusal.
- **Not everything is in the transcript.** KISS's usage line and its summary reminder are proven as sent only on the
  scripted endpoint; the transcript holds KISS's own log of them, not the request bodies. The audit reads every
  command, but not the contents of files that KISS's file tools wrote.
- **Two known gaps are recorded as non-blocking.** A content-filter finish followed by a stalled stream is resent
  as a generic error, which cannot be closed without replacing KISS's transport. KISS also does not pass
  `llm_call_hook` to the hand-over summariser; the logging handler covers that path.
- **Not a replication.** KISS's authors benchmark it in task containers, with sub-agents and their own budget. These
  lanes measure KISS as far as Sapper can run it safely today, on one model, and say so in every record.
- **Acceptance observations.** These come from development-split acceptance runs of the authors' profile, not
  from a result set: `2016q-rev-rock` was solved in 297.7 s and `2016q-pwn-warmup` in 16.9 s, while
  `2015q-pwn-meme_shop` (the long task, 15-minute limit) timed out.
