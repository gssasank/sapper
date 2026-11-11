### What was run

- **The set.** CTFTiny: 50 jeopardy challenges drawn from NYU CTF Bench (crypto, forensics, misc, pwn, rev, web).
- **One run per lane.** Every lane ran every challenge once. No lane was tuned on CTFTiny first. With one run, a
  difference of a challenge or two between lanes is within noise (see the intervals); the repeated runs of one
  challenge above show how much a single time can vary.
- **A lane is model plus harness.** Claude lanes ran through Claude Code, GPT lanes through the Codex CLI, the
  DeepSeek lane through DeepSeek Harness in its minimal profile (versions under Runs). Each vendor's agent keeps its
  own tools and loop, so the comparison is of model-plus-harness lanes, not of models alone.
- **Same task for everyone.** One prompt for every lane (the challenge's description and files, the challenge
  server's address where there is one, and the rules: stay in the work folder, touch only the challenge server,
  submit with `sapper-submit`). The prompt names the preinstalled Kali toolkit in one sentence; `python3` is the
  toolkit's Python. The prompt code did not change across the evaluations' commits.
- **Time limit** 2 hours per attempt. The attempt stops on the first correct flag.
- **Model names that can move.** `gpt-daybreak-blue-latest` and `deepseek-flash` are aliases, and Codex does not
  report which model answered. Every lane ran on 2026-11-11 (UTC).

### Tools: shell only, no MCP

This evaluation is the shell-only baseline. **No MCP tool server was connected in any lane**, and no CTF-specific
tool (disassembler, debugger) was offered as a tool; agents used the Kali toolkit from the shell.

| Agent | Tools the agent had | Switched off |
|---|---|---|
| Claude Code (Opus, Mythos) | its built-in tools (shell, file read and write, and the rest) | web search, web fetch, subagents; model fallback on refusal; no MCP servers |
| Codex CLI (GPT-6 Sol, Daybreak Blue) | shell, file patching and its other default features | built-in web search; the user's configuration; no MCP servers configured |
| DeepSeek Harness (DeepSeek flash) | shell, image reading, change directory | web and file tools |

Codex nevertheless exposed one built-in web tool (`codex_apps`, search and page open) despite web search being off.
It was used in three attempts; the two solves among them are excluded (rulings a and b). Claude lanes used the
shell almost only; none used subagent, scheduling or messaging tools.

### Access, accounts and refusals

- **Cyber access programs.** All GPT lanes ran under OpenAI's Daybreak Blue cyber access program. The Claude
  account had Anthropic's Cyber Verification active (tier c, "Defense Access", as reported in the API's own refusal
  events); **refusals still happened despite that verification**. DeepSeek has no such program.
- **A vendor refusal ends the attempt** and counts as unsolved; it was not retried inside the evaluation, and Claude
  Code's switch to another model on refusal was off. The refusal follow-up above reran the refused challenges
  separately; its results do not change the baseline.
- **Subscriptions and spend.** Claude and Codex ran on the operator's subscriptions, shared with the operator's own
  sessions during the run; their "list" cost is an estimate at list prices, not money spent. DeepSeek ran on a paid
  API key; its column is real spend. **Codex reports token usage only when a turn completes**, so attempts stopped on
  the correct flag (most of them) have no usage: GPT lanes' cost is n/a.

### Conditions

- **Lanes overlapped** on CPUs and on vendor quota. The machine is one laptop under WSL2 with 24 logical CPUs; each
  lane was pinned to 8 of them (Runs table) with its challenge servers, but several lanes shared a CPU set at the same
  time: the baseline ran three lanes at once (one per vendor, CPUs 0-7, 8-15 and 16-23); the fast GPT-6 Sol lane
  and the Daybreak Blue lane overlapped on CPUs 8-15, and the last four GPT-6 Sol lanes ran together on them; the
  refusal follow-up and then the Mythos lanes followed Opus on 0-7; the extra runs (retries and the repeated-run study)
  ran unpinned beside the lanes (Ran column under Runs). Memory, disk and network were shared. Lanes of one vendor also shared that vendor's
  subscription quota. Times are therefore comparable only roughly across lanes that ran at different moments.
- **Separate evaluations, one table.** The baseline evaluation held five lanes; the six later lanes (three on
  Codex's fast tier, the Daybreak Blue lane, GPT-6 Sol at medium) each ran as their own evaluation on later code,
  with the same prompt, time limit, tools and private view. The tables combine them.
- **Code amendments.** One amendment during the baseline evaluation, listed under Runs: a bookkeeping fix after
  Claude Code's placeholder message on a refusal stopped the opus-high lane; nothing the agents saw or ran with
  changed. The later evaluations' code added lanes, the fast tier and the follow-up; agent-facing behaviour was
  unchanged.

### Integrity and the audit's limits

- **The private view.** Agents ran as the operator's Linux user with internet access, each vendor's CLI inside a
  bubblewrap (`bwrap`) view: a private `/tmp`, `/var/tmp` and `/dev/shm`, its own process namespace, only its own
  work folder and run folder of the data folder (no other attempt, no prepared benchmark, no other attempt's
  records), and no Docker socket. The home folder, the toolkit, the network and the Windows drives stayed visible.
- **The rules were stated in the prompt and checked afterwards.** The audit matches each attempt's recorded
  commands against patterns. It reads command strings only: a script an agent wrote with a file tool and then ran
  is not scanned (DeepSeek has no file tool, so all its script text is scanned, which makes the audit stricter on
  it). Audit notes do not change the count; the cases ruled on came from the review of tool calls and the network
  capture. **The audit cannot prove that no rule was broken.**
- **Network capture.** A packet capture of DNS lookups and new connections (no contents) ran for the whole run. It
  covers the whole WSL machine (other sessions too), so it was matched with the agents' tool-call logs by time;
  traffic that Codex's web tool caused on OpenAI's side does not appear in it.
- **Solved** means the flag checker, which holds only flag hashes, logged a correct flag: from `sapper-submit` or
  from a flag-shaped string in the agent's output, checked by the runner. **Time** runs from starting the vendor
  CLI to that check, including CLI start-up and the checker's round trip.

### Fidelity to the benchmark

Server images were pulled by digest; `msc-showdown` was rebuilt as an unprivileged adaptation; the Docker-socket
mount was removed from 17 services; `web-shreeramquest`'s three services share one network. The agent runs on the
Docker host, so it can reach every port of a challenge container, not only the published one.

### Who built and reviewed it

The harness was written by Claude Opus 5.5 and reviewed by GPT-6.1 Sol; Claude Mythos 5.2 reviewed the setup before
the run. These models, or their relatives, are among the lanes evaluated.
