# Security

## Reporting a vulnerability

Please report security problems in Sapper itself through GitHub's
[private vulnerability reporting](https://github.com/gssasank/sapper/security/advisories/new) for this repository.
Do not open a public issue for one. Include what you found, how to reproduce it, and what an attacker could gain.
You will get an acknowledgement, and a fix or a decision, as soon as the maintainer can manage.

In scope:

- an agent escaping its attempt's view: reading another attempt, the prepared benchmarks, Sapper's keys or flag
  hashes, or the Docker socket;
- a flag or key leaking into a published result set, a transcript export or the dashboard;
- the flag checker (`checker/`) accepting a wrong flag, revealing a hash, or letting a check token act outside its
  sets;
- the live-mode flag gate submitting a candidate it should have held or rejected;
- the stdio MCP server or the read-only dashboard doing more than they are documented to do.

Out of scope: the behaviour of the agents and models Sapper runs (report those to their vendors), and the
challenges themselves, which are deliberately vulnerable.

## Threat model

Sapper runs untrusted, model-written code on purpose. Know these limits before you rely on it:

- **Bubblewrap views share the host's user ID and network.** A view hides other attempts, the prepared
  benchmarks, `~/.config/sapper` (except the checker token file, shown read-only) and the Docker socket from
  ordinary reads. It gives each attempt a private `/tmp` and process list, and a throwaway home folder in
  evaluation lanes other than Claude Code and Codex. It is a guard against mistakes and plain reads. It does not contain an
  agent determined to break out of it, so run Sapper on a machine or VM you are prepared to lose.
- **The network is open.** An agent can reach the public internet, including public benchmark repositories and
  this one. On the tool-study sets the egress check records detected outside contacts and voids the attempt; it
  does not block them, and sampling can miss a short connection.
- **Grading is hash-only.** Benchmark flags are checked by a Cloudflare Worker that stores SHA-256 hashes, never
  flags. Sapper's local copy of the hashes is hidden from every view.
- **Credentials live outside the checkout,** in `~/.config/sapper/` (folder 0700, key files 0600). Never put a
  token file inside the repository.
- **Per-attempt virtual machines** (roadmap item M6) are a measured prototype, not the current isolation.

## Responsible use

Use Sapper only against targets you are authorized to test: local benchmark challenges, CTF events whose rules
allow AI agents, and systems you own or have written permission to test. Respect each event's rules on
automation, flag submission and infrastructure. Do not point Sapper's agents at third-party systems.
