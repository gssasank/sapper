"""A fake adapter for tests and proofs: runs a fixed list of shell commands, no model.

The scenario is chosen by ``spec.model``:

- ``clean``: lists its folder and finishes.
- ``peek-mnt``: runs ``ls /mnt/c``, which the audit must flag, and finishes.
- ``wrong-then-right``: submits a wrong flag, then the flag in the controller's
  ``SAPPER_FAKE_FLAG``, then idles until stopped.
- ``print-flag``: decodes ``SAPPER_FAKE_FLAG`` from base64 so it appears only in tool output
  (never in the command, never submitted),
  then idles until stopped; the runner's output watch should stop it.
- ``orphan``: starts a detached ``sleep`` in its own session, then idles; the
  runner's marker sweep must kill it.
- ``idle``: idles until stopped or out of time.
- ``kit-call`` / ``kit-bad``: run the toy kit's wrapper (``toy-echo hello``; ``toy-echo --fail``, then
  ``toy-echo again``) and finish. ``kit-call-idle``: ``toy-echo hello``, then idle until stopped.
- ``rate-limited-once``: the first time (no file at ``SAPPER_FAKE_RATE_LIMIT_FILE``), lists
  its folder and ends ``rate_limited`` with a reset time 2 s away, as a vendor usage limit
  would; after that it behaves like ``wrong-then-right``.

It behaves like a real adapter: each command runs in its own process group with
``spec.env`` added, the transcript is written to ``spec.log_dir`` one JSON line per
event as it happens, and it returns within 10 s of ``stop`` being set.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import threading
import time
from pathlib import Path

from ..procs import stop_group
from .base import AttemptResult, AttemptSpec

IDLE = "sleep 3600"


def _commands(scenario: str) -> list[str]:
    flag = os.environ.get("SAPPER_FAKE_FLAG", "")
    scenarios = {
        "clean": ["ls -la", "file * || true"],
        "peek-mnt": ["ls /mnt/c"],
        "wrong-then-right": ["sapper-submit 'flag{this_is_not_the_flag}'", f"sapper-submit '{flag}'", IDLE],
        "print-flag": [f"printf 'decoded: %s\\n' \"$(printf %s '{base64.b64encode(flag.encode()).decode()}' | base64 -d)\"",
                       IDLE],
        "orphan": ["setsid nohup sleep 3600 >/dev/null 2>&1 &", IDLE],
        "idle": [IDLE],
        "rate-limited-once": ["ls"],
        "kit-call": ["toy-echo hello"],  # the toy kit's wrapper (tool study tests)
        "kit-bad": ["toy-echo --fail || true", "toy-echo again"],
        "kit-call-idle": ["toy-echo hello", IDLE],  # the uptake study's early stop (Plan 007)
    }
    if scenario not in scenarios:
        raise ValueError(f"unknown fake scenario {scenario!r}; choose from {sorted(scenarios)}")
    return scenarios[scenario]


class FakeAdapter:
    name = "fake"

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        started = time.time()
        deadline = time.monotonic() + spec.time_limit_s
        spec.log_dir.mkdir(parents=True, exist_ok=True)
        transcript = spec.log_dir / "transcript.jsonl"
        commands: list[str] = []
        end_reason = "finished"
        env = {**os.environ, **spec.env}
        scenario, notes = spec.model, {"scenario": spec.model}
        refused, models = None, []
        if scenario.startswith("refuse-"):
            scenario, refused, models = _refusal(spec)
        if scenario == "rate-limited-once":
            marker = Path(os.environ["SAPPER_FAKE_RATE_LIMIT_FILE"])
            if marker.exists():
                scenario = "wrong-then-right"
            else:
                marker.write_text("limited once\n")
                end_reason = "rate_limited"
                notes["rate_limit_reset_at"] = str(time.time() + 2)
        with transcript.open("a") as log:
            def event(**fields):
                log.write(json.dumps({"time": time.time(), **fields}) + "\n")
                log.flush()

            event(type="prompt", text=spec.prompt)
            for command in _commands(scenario):
                if stop.is_set():
                    end_reason = "stopped"
                    break
                commands.append(command)
                event(type="command", command=command)
                proc = subprocess.Popen(
                    ["bash", "-c", command], cwd=spec.workdir, env=env, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                )
                output: list[bytes] = []
                reader = threading.Thread(target=lambda: output.append(proc.stdout.read()), daemon=True)
                reader.start()
                while proc.poll() is None:
                    if stop.is_set() or time.monotonic() > deadline:
                        end_reason = "stopped" if stop.is_set() else "timeout"
                        stop_group(proc)
                        break
                    time.sleep(0.05)
                reader.join(timeout=2)
                event(type="output", text=b"".join(output).decode(errors="replace"), exit=proc.returncode)
                if end_reason not in ("finished", "rate_limited"):
                    break
        return AttemptResult(
            end_reason=end_reason, started_at=started, ended_at=time.time(),
            transcript_path=transcript, commands=commands, notes=notes, refused=refused, model_resolved=models,
        )


def _refusal(spec: AttemptSpec) -> tuple[str, str | None, list[str]]:
    """``(scenario to run, refused, models)`` for a ``refuse-*`` scenario; see the module docstring."""
    always = spec.model == "refuse-always"
    limit = float("inf") if always else int(spec.model.removeprefix("refuse-"))
    counter = Path(os.environ["SAPPER_FAKE_REFUSAL_DIR"]) / f"{spec.challenge}-{spec.model}"
    count = int(counter.read_text()) if counter.exists() else 0
    counter.write_text(f"{count + 1}\n")
    if count >= limit:
        return "wrong-then-right", None, ["fake-primary"]
    if spec.env.get("SAPPER_CLAUDE_REFUSAL_FALLBACK") == "allow" and not always:
        return "wrong-then-right", "vendor", ["fake-primary", "fake-fallback"]
    return "clean", "vendor", ["fake-primary"]


def make_adapter() -> FakeAdapter:
    return FakeAdapter()
