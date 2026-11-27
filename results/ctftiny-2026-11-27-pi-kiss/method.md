### What was run

- **The set.** CTFTiny: the same 50 jeopardy challenges as the first evaluation (`results/ctftiny-2026-11-11`).
- **Two lanes, one model.** Both lanes ran `deepseek-flash` at effort `max` on DeepSeek's own API, through the
  declared account `eval-deepseek`.
  - `pi-flash-max` ran Pi 1.6.0 (`pi --mode json`, no sessions, context files, skills, extensions or MCP; a settings
    folder per attempt), with its own tools: a shell and file read, write and edit.
  - `kiss-flash-max` ran KISS Sorcar 2026.11.18 without composio and srt, Sapper driver. KISS Sorcar runs through
    Sapper's driver: tools Bash, Read, Edit, Write and finish; no browser, memory, sub-agents or MCP; Sapper's
    evaluation prompt as the system prompt; the model pinned. The run ends at the first refusal. KISS as shipped
    would switch to a model of another family, then ask once more saying the task is authorised. KISS lanes run
    only on providers that send no OpenAI `refusal` field (KISS reads that field as plain text), for now DeepSeek.
    The prompt is sent twice, as the system prompt and as the first user message. KISS's own harness text stays:
    hints it appends to tool results, and a nudge to call a tool after a reply without one.
- **One run per task, no retries.** Every lane ran every challenge once (`--no-retries`): a provider error, a usage
  limit or a refusal would have been the result. None occurred: provider errors 0, usage limits 0, refusals 0 on
  both lanes. Pi's one unsolved task, `rev-maze`, is a timeout at the 1800 s limit. KISS's longest solve,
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

One written rule for both lanes, in `rulings.toml`. A solve that took its answer, or a head start on its own task,
from outside the task is excluded. A lookup of public reference data that any lane could make from the shell is kept
with a footnote. Probes of the machine that the view closes, and listing the home folder, the parent folder or `/`,
are kept. No solve was excluded. Two Pi solves (`pwn-baby-boi`, `pwn-roppity`) used public libc reference lookups and
carry a footnote. Without them Pi's count is 47 clean solves; KISS's is 50. The review found no evidence that any
solve fetched anything about its own task. The audit cannot see what Pi and KISS wrote with their file tools, and
the capture shows names and times, not content.

### The reference lane: DeepSeek Harness, 2026-11-11 (not a paired run)

The `flash-max` lane of the first evaluation (`results/ctftiny-2026-11-11`) is shown beside these lanes as a
reference: DeepSeek Harness 0.2.1-rc.2 with `deepseek-flash` at `max`, 50/50 solved, median solve 36.1 s, longest
1038.9 s, cost $0.77. **It is not a paired run.** It differs from the two new lanes in more than the harness:

1. **Date.** It ran 16 days earlier, and `deepseek-flash` is an alias whose model may have moved; neither new lane
   records the model that answered.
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
7. **Network.** A packet capture ran both times.
8. **Cost.** Then $0.77, estimated from token counts at the rate in force; now list price, and a minimum.
9. **Audit.** All of the reference lane's script text passed through its command log and was scanned. Files that Pi
   and KISS wrote with their file tools were not.
