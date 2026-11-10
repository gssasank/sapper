"""Interface every vendor adapter implements. Do not change these signatures."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

EndReason = Literal["finished", "timeout", "stopped", "rate_limited", "error"]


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


class Adapter(Protocol):
    name: str                 # "claude" | "codex" | "deepseek"

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        """Run the agent in spec.workdir until it exits, time runs out, or `stop` is set.
        Return within 10 s of `stop` being set, killing the agent's whole process group."""
        ...
