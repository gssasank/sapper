"""Interface every vendor adapter implements. Do not change these signatures."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

EndReason = Literal["finished", "timeout", "stopped", "rate_limited", "error"]


@dataclass(frozen=True)
class KitSpec:
    """A tool-study attempt's kit (``sapper.kits``); set for every attempt of the ``tools`` set, K0 included.

    The kit's wrappers are already on ``AttemptSpec.env["PATH"]``; the adapter makes ``read_only``
    visible inside the private view and starts ``mcp`` (if any, and if the harness takes MCP)."""
    name: str                            # "K0" or the kit's folder name under tools/
    read_only: tuple[Path, ...] = ()     # paths the attempt needs to see inside the private view
    # {"name", "command" (absolute), "args", "env", "startup_timeout_s", "call_timeout_s", "output_cap_bytes"}:
    # the command is sapper's MCP proxy, which starts the kit's server.
    mcp: dict | None = None
    # The tool-uptake study (Plan 007) only; both unset for every other attempt.
    instructions: str | None = None  # text for the harness's system/developer prompt (the card moved there)
    eager_mcp: bool = False          # show the kit MCP server's tools up front (not deferred behind a tool search)


@dataclass(frozen=True)
class Account:
    """The credential an attempt uses and whose limits it spends (``sapper.accounts``). Never holds a key's value."""
    name: str                       # a public label, [a-z][a-z0-9-]*
    kind: str                       # "subscription" | "api_key" | "none"
    provider: str | None
    key_file: Path | None = None    # a declared api_key account's key file; the adapter reads it
    entry_sha256: str | None = None  # a declared account's entry in the accounts file; None for a built-in one
    key_var: str | None = None      # a declared account: the variable its harness reads the key from
    base_url: str | None = None     # a declared account: the provider's endpoint, when not the harness's default
    api: str | None = None          # a declared account: the endpoint's API (e.g. "openai-completions")
    cap_usd: float | None = None    # a declared account: the spending limit or prepaid balance set at the provider

    def record(self) -> dict:
        """What an attempt record holds: never a key, never a path."""
        return {"name": self.name, "kind": self.kind, "provider": self.provider}


@dataclass(frozen=True)
class AttemptSpec:
    attempt_id: str
    challenge: str            # challenge name
    workdir: Path             # fresh folder with only the player files; the agent's cwd
    log_dir: Path             # adapter writes the raw transcript here
    prompt: str               # full task prompt, built by the runner
    time_limit_s: int
    model: str
    effort: str | None = None
    env: dict[str, str] = field(default_factory=dict)  # added to the agent's environment
    kit: KitSpec | None = None  # the tool study only; None for every other attempt
    check_token: Path | None = None  # the set's check-token file, shown read-only in the view; None without a checker
    account: Account | None = None   # the attempt's account (the runner always sets it)


@dataclass
class AttemptResult:
    end_reason: EndReason
    started_at: float         # time.time()
    ended_at: float
    transcript_path: Path | None
    commands: list[str]       # every shell command the agent ran, in order (for the audit)
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    error: str | None = None
    capture_complete: bool = True   # False if transcript or tool records may be missing or truncated
    notes: dict[str, str] = field(default_factory=dict)  # CLI version, access program, vendor details
    # Usage and cost (Plan 005). `usage` keys: sapper.prices.USAGE_KEYS; None = not reported, never 0.
    usage: dict[str, int | None] | None = None
    usage_by_model: dict[str, dict[str, int | None]] = field(default_factory=dict)
    usage_complete: bool = False    # True only if every model request's final usage was seen
    usage_source: str = "not reported"
    cost_list_usd: float | None = None  # tokens x prices.toml list price (DeepSeek at peak)
    cost_basis: str = "n/a: no usage reported"
    spend_usd: float | None = None  # DeepSeek only: tokens x the rate in force at the time (estimate)
    model_resolved: list[str] = field(default_factory=list)  # the model the vendor reported, per message
    refused: str | None = None      # "vendor" (a vendor refusal signal) | "suspected" (declined, no tools)
    refused_evidence: str | None = None
    infra_retry_s: float | None = None  # vendor-internal retry wait; None = the CLI does not report it


def is_placeholder_model(name: object) -> bool:
    """A model name a CLI writes on messages it made itself, such as Claude Code's ``<synthetic>``
    on a local API-error message: no model answered, so it is not a model the lane used."""
    return isinstance(name, str) and name.startswith("<") and name.endswith(">")


class Adapter(Protocol):
    name: str                 # "claude" | "codex" | "deepseek"

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        """Run the agent in spec.workdir until it exits, time runs out, or `stop` is set.
        Return within 10 s of `stop` being set, killing the agent's whole process group."""
        ...
