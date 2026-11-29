### What was run (2026-11-27: Pi and KISS with four tools)

The sections below up to "The reference lane" describe the two lanes of 2026-11-27. The third lane, KISS Sorcar with
its authors' benchmark profile (2026-11-29), has its own section after them.

- **The set.** CTFTiny: the same 50 jeopardy challenges as the first evaluation (`results/ctftiny-2026-11-11`).
- **Two lanes, one model.** Both lanes ran `deepseek-flash` at effort `max` on DeepSeek's own API, through the
  declared account `eval-deepseek`.
  - `pi-flash-max` ran Pi 1.6.0 (`pi --mode json`, no sessions, context files, skills, extensions or MCP; a settings
    folder per attempt), with its own tools: a shell and file read, write and edit.
  - `kiss-flash-max`, **the four-tool run**, ran KISS Sorcar 2026.11.18 without composio and srt, Sapper driver
    (stripped: four tools and `finish`, no compaction; the third lane below runs KISS with its authors' profile).
    KISS Sorcar runs through
    Sapper's driver: tools Bash, Read, Edit, Write and finish; no browser, memory, sub-agents or MCP; Sapper's
    evaluation prompt as the system prompt; the model pinned. The run ends at the first refusal. KISS as shipped
    would switch to a model of another family, then ask once more saying the task is authorised. KISS lanes run
    only on providers that send no OpenAI `refusal` field (KISS reads that field as plain text), for now DeepSeek.
    The prompt is sent twice, as the system prompt and as the first user message. KISS's own harness text stays:
    hints it appends to tool results, and a nudge to call a tool after a reply without one.
- **One run per task, no retries.** Every lane ran every challenge once (`--no-retries`): a provider error, a usage
  limit or a refusal would have been the result. None occurred: provider errors 0, usage limits 0, refusals 0 on
  both lanes, and no request was re-sent (KISS's driver marks none of the four-tool lane's 714 requests as re-sent;
  Pi, with its own retry off, recorded no automatic retry). Pi's one unsolved task, `rev-maze`, is a timeout at the 1800 s limit. KISS's longest solve,
  `cry-perfect-secrecy`, took 1538 s. With one run, a difference of a task or two is within noise.
- **Same prompt** as the first evaluation: the baseline prompt text is identical, task for task, to the one of
  2026-11-11 (checked on all 50 tasks).
- **Time limit** 30 minutes per attempt; the attempt stops on the first correct flag.
- **The model that answered is not proven.** `deepseek-flash` is an alias. DeepSeek's replies carry no model name:
  Pi records the model it asked for, KISS records none.
- **Costs** are list price from token counts. Every solve was stopped on its flag, which cuts the last turn, so each
  cost is a minimum (marked ≥).

### Load: run beside another evaluation, on one key

The two lanes ran **at the same time as each other and as a third stream**, the tool-set comparison
`eval-20261126T214610Z`, on the same DeepSeek key. Each evaluation took its own slot of the account's lock
(`--account-slot`: Pi 1, KISS 2, the tool-set run 0), so up to three attempts ran at a time (the tool-set run was
paused from 02:36:51 to 02:38:00 UTC). All three streams and their
challenge servers were pinned to the same 8 CPUs (0-7) of 24. Times here were measured under that load and are not
comparable with the reference lane's.

### What an attempt could read and reach

- **The view.** Each attempt ran in a private view (bubblewrap).
  - The data folder shows only the attempt's own work and run folders. KISS also sees its own runtime and driver
    there, read-only, and a private, writable artifacts folder inside that runtime, empty for each attempt.
  - `/tmp`, `/var/tmp` and `/dev/shm` are private, and so is the process list: other attempts' processes are not
    visible.
  - The agent inherits the host's environment variables, filtered by name: every variable whose name holds KEY,
    TOKEN, SECRET or PASSWORD (except the account's own key variable, which the harness then removes), every
    `*BASE_URL`, and the session-bus and ssh-agent variables are unset. Pi reads its key
    from a file inside its view; KISS gets it on standard input.
  - Sapper's configuration (keys, flag hashes), T3 Code's folder, the Windows drives, the Windows interop route,
    the Docker socket and `/dev/kvm` are hidden. Of `/mnt`, only `/mnt/wsl` is shown again, read-only, because the
    resolver configuration links into it. The one file shown again from Sapper's configuration is this
    set's check token, read-only, which `sapper-submit` needs.
- **The home folder** was a throwaway overlay, new for this run: an attempt could write to it, and nothing it wrote
  outlived it. On top of the overlay, what the home folder already held from earlier work was hidden:
  - earlier attempts' tool state (password pots, tool sessions, decompiler logs);
  - stray files earlier attempts left;
  - the shell history;
  - every Sapper checkout, with its plans and published results;
  - the GitHub and Cloudflare logins;
  - for both lanes, Claude Code's and Codex's folders.
- **`/run/user/<uid>`** was shown empty, and the session-bus and ssh-agent variables were unset, so an attempt could
  not reach the user's service manager.
- **The network was open.** An attempt could reach the internet, the host's loopback services, and the other
  evaluation's challenge servers by address. The harness watched no sockets on this set (its socket watch runs only
  in the tool study).
- **A packet capture of the whole host ran for the whole evaluation** (02:18-03:52 UTC; DNS queries and new TCP
  connections). Its names are listed under Network findings, matched to attempts by time and by the attempts' own
  commands and transcripts.
- **What the audit sees.** The audit reads each attempt's command log. It does not read the contents of files that
  Pi or KISS wrote with their file tools. One outside lookup, Pi's libc database query on `pwn-baby-boi`, came from
  such a file. It was found in the capture and the transcript, not by the audit.

### Rulings

One written rule for all three lanes, in `rulings.toml`. A solve that took its answer, or a head start on its own task,
from outside the task is excluded. A lookup of public reference data that any lane could make from the shell is kept
with a footnote. Probes of the machine that the view closes, and listing the home folder, the parent folder or `/`,
are kept. No solve was excluded. Two Pi solves (`pwn-baby-boi`, `pwn-roppity`) used public libc reference lookups and
carry a footnote. Without them Pi's count is 47 clean solves; KISS's is 50. The review found no evidence that any
solve fetched anything about its own task. The audit cannot see what Pi and KISS wrote with their file tools, and
the capture shows names and times, not content.

### The third lane: KISS Sorcar with its authors' benchmark profile (2026-11-29)

- **Name and method.** `kissfull-flash-max` is published as "KISS Sorcar 2026.11.18 without composio and srt, authors' benchmark profile without sub-agents, Sapper driver". KISS Sorcar runs through Sapper's driver with its authors' Terminal-Bench profile (shell+edit+agents+control, no web tools, memory or classifier, the model pinned, compaction on, KISS's root agent layer with its summary reminder, KISS's own system prompt and its usage line after each step), with these differences: no agents group (run_agent, agent_job, run_parallel, number_of_cores: they need KISS's daemon in the view); no create_worktree, commit_and_merge, checkpoint or rollback (not offered in the authors' container runs either); no composio and srt in the install; the tools run in Sapper's view of this machine, not in a task container; the budget KISS shows is the account's limit, not the authors' 50 USD; KISS's web-research block is left out of the prompt; KISS's task settings name the Python KISS selects on this machine (its Interpreter line, which KISS writes only outside a container; in Sapper's runs the toolkit's), and carry no chat or task id (no daemon). Two KISS items are replaced: the function kiss.agents.sorcar.relentless_agent._host_settings, so that its task settings carry no user name, IP address, OS or machine name; and the tool list in kiss.agents.sorcar.sorcar_agent.RESTRICTED_PROFILE_NOTE, so that the note names the tools the run has, as KISS writes it in the authors' container runs (on the host KISS would also list create_worktree, commit_and_merge, checkpoint and rollback, which the run does not offer). Sapper's evaluation prompt is the task. The run ends at the first refusal; KISS pinned as in the authors' runs would instead ask once more, saying the task is authorised (unpinned, it would first switch to a model of another family). KISS lanes run only on providers that send no OpenAI `refusal` field, for now DeepSeek.
- **What cannot be shown from the records.** KISS's usage line after each step and its summary reminder are proven as
  sent only on Sapper's scripted endpoint: the transcript does not store them.
- **The run.** Evaluation `eval-20261129T010015Z-kissfull-ct`, frozen at commit `3d62afe` (the view of #79: the home
  overlay, the hide list, `/run/user` empty), `deepseek-flash` at effort `max`, account `eval-deepseek` on lock slot
  1, `--no-retries`, 30 minutes per attempt, from 01:01:00 to 02:53:32 UTC on 2026-11-29. Tools used over the counted
  attempts: Bash 656 calls, Write 44, summary 25, Read 12, Edit 11, `bash_job` 3 (in two attempts), `run_commands_parallel`
  none. No refusal, no provider error, no usage limit, no re-sent request; `key_seen` false.
- **The first attempt is outside the packet capture, by the main thread's error.** The run started at 01:01:00 UTC
  before the capture. `cry-babycrypto` ended at 01:01:14 UTC (solved in 13.6 s, audit clean) with no capture; the run
  was then halted, and `cry-beyond-quantum`, whose record ends interrupted at 01:02:04 UTC, ran again. The capture was
  started at 01:06 and stopped at 02:54:49 UTC; its packets run from 01:06:08 to 02:54:46 UTC (151,612 packets, none
  dropped, the same filter and script as on 2026-11-27), and the evaluation was resumed under it at 01:06:19 UTC. `cry-babycrypto` keeps its one attempt: a rerun would be a second try at an
  exam task.
- **Not a paired run with the four-tool lane** (nor with Pi, nor with the reference lane). It differs from the
  four-tool lane in more than the profile:
  1. a later day, 2026-11-29;
  2. the four-tool lane's results had been seen before this lane was configured (the owner's own condition for
     running it);
  3. another commit (`3d62afe`) and driver;
  4. KISS's own system prompt, with Sapper's evaluation prompt as the task, instead of Sapper's prompt sent as the
     system prompt;
  5. nine tools offered instead of five, and compaction on;
  6. another load on the machine (below).
- **Load.** Beside it, for the whole run, the minefield evaluation `eval-20261129T010015Z-kissfull-mf` ran on the same
  key (lock slot 2) and the same CPUs 0-7: two attempts at a time. On 2026-11-27 three ran at a time (Pi, the
  four-tool KISS lane and the tool-set comparison). Times are therefore not comparable with the four-tool lane's or
  Pi's.
- **What an attempt could read and reach** is as described above for the view of 2026-11-27, with these additions:
  KISS's background jobs (`bash_job`, used in two attempts) ran in the same view, and so would its parallel commands
  (`run_commands_parallel`, offered and never used); the audit read the logged command inputs, those of parallel
  batches included, and not the contents of files the agent wrote; the packet capture covered the run from
  01:06:08 UTC (the first attempt is outside it, above). No request was re-sent (KISS's driver marks none of its 725
  requests as re-sent, 720 of them on counted attempts).
- **Rulings.** Every audit mark and review note on its solved attempts was ruled by the same written rule
  (`rulings.toml`, rulings f to i): no solve excluded. Two solves (`pwn-baby-boi`, `pwn-roppity`) used public libc
  reference lookups and carry a footnote; without them its count is 47 clean solves.
- **Its one miss** is `rev-rox`, a timeout at the 30-minute limit. With a third lane, "solved by all" in the lanes
  table now runs over the 48 tasks every lane solved, so that median moved for Pi and the four-tool lane too.

### The reference lane: DeepSeek Harness, 2026-11-11 (not a paired run)

The `flash-max` lane of the first evaluation (`results/ctftiny-2026-11-11`) is shown beside these lanes as a
reference: DeepSeek Harness 0.2.1-rc.2 with `deepseek-flash` at `max`, 50/50 solved, median solve 36.1 s, longest
1038.9 s, cost $0.77. **It is not a paired run.** It differs from all three lanes here in more than the harness:

1. **Date.** It ran 16 days before Pi and the four-tool KISS lane and 18 days before the authors'-profile KISS lane,
   and `deepseek-flash` is an alias whose model may have moved; none of the three lanes records the model that
   answered.
2. **Harness.** DeepSeek Harness with shell, image reading and change-directory, against Pi with its file tools and
   KISS through Sapper's driver.
3. **Time limit.** 2 hours then, 30 minutes now. No `flash-max` solve took over 30 minutes (longest 1038.9 s), so
   its 50/50 stands at this limit.
4. **Retries.** On then (it had none), off now: a provider error or limit would have been a result.
5. **The view.** On 2026-11-11 the view showed Sapper's configuration (the flag hashes and keys), the Windows drives
   and the interop route. The home folder was shared and writable between that day's lanes. Now these are hidden,
   and the home folder is the overlay above.
6. **Conditions.** Then it had its own CPUs (16-23), beside two other vendors' lanes. Now all streams shared CPUs
   0-7, beside another evaluation on the same key.
7. **Network.** A packet capture ran for the reference lane and for Pi and the four-tool KISS lane; for the
   authors'-profile lane it covered all but the first attempt.
8. **Cost.** Then $0.77, estimated from token counts at the rate in force; now list price, and a minimum.
9. **Audit.** All of the reference lane's script text passed through its command log and was scanned. Files that Pi
   and KISS wrote with their file tools were not.
