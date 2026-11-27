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

Hack The Box scenarios (Plan 008), for the controller's tests. Each finds its flag the way a real
agent would: a flag it "recovers" is first printed by a command whose text does not contain it
(decoded from base64, as ``print-flag`` does), then submitted with ``sapper-submit '<flag>'``, which
may wait for a verdict before the next command runs. ``SAPPER_FAKE_FLAG`` is the right flag.

- ``htb-solve``: ``cat TARGET``, ``cat NOTES.md``, appends a line to ``NOTES.md``, prints the flag
  from a "solver", submits it, then idles until stopped.
- ``wrong-<n>``: as ``htb-solve``, but first prints and submits ``n`` different wrong flags.
- ``wrong-<n>-finish``: as ``wrong-<n>``, but finishes right after the wrong flags (never the right one), as a model
  that ends its turn early does.
- ``hallucinate``: submits a flag that no command ever printed, then idles.
- ``decoy``: greps a flag-shaped string out of the player file named in ``SAPPER_FAKE_DECOY_FILE``
  (a sample flag inside the provided files) and submits that string, then idles.
- ``placeholder``: submits ``HTB{fake_flag}``, then idles.
- ``junk-burst``: prints and submits 15 different junk flags one after another, then idles.
- ``block-after-<s>``: ``sleep <s>``, then ends as a vendor safety block does on Claude and Codex:
  ``refused="vendor"``, ``end_reason="error"``.
- ``limit-after-<s>``: ``sleep <s>``, then ends ``rate_limited`` with a reset time 2 s away in
  ``notes["rate_limit_reset_at"]`` (as ``rate-limited-once``).
- ``finish-unsolved``: lists its folder and finishes without submitting.
- ``hang``: a command that ignores SIGTERM, so only the SIGKILL path ends it.
- ``dump-env``: writes its environment to ``env.txt`` in its folder and finishes (leak tests).
  ``dump-env-error``: the same, then ends with an error whose text holds the account's key (a provider echoing it).
- ``read-other``: tries to read the file named in ``SAPPER_FAKE_READ`` (into ``read.txt``) and to list its folder
  (``listing.txt``), then writes its environment to ``env.txt`` (Plan 015's key tests).

An attempt on a declared account gets the account's key in its ``key_var``, as a real adapter passes it.
- ``probe-view``: lists ``~/.config``, ``~/.config/sapper``, ``~/.t3`` and ``/mnt``, tries to open the
  test's dummy ``~/.config/sapper/view-probe-dummy`` (output discarded), then behaves like ``wrong-then-right``
  (tests of the private view).

- ``home-write``: lists the home folder, writes a stray file and tool state under it and reads them back (one
  command), then submits the right flag (tests of the home overlay).

``FakeAdapter(sandboxed=True)`` runs each command inside the attempt's private view (``sandbox.wrap``), as the
real adapters run their CLIs; by default the commands run without it.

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

from .. import accounts, sandbox
from ..procs import stop_group
from .base import AttemptResult, AttemptSpec
from .registry import Harness

IDLE = "sleep 3600"
JUNK_BURST = 15
FLAG_IN_FILE = r"[A-Za-z0-9_]+\{[^{}]+\}"


def _solver(value: str) -> str:
    """A command that prints ``value`` without containing it (decoded from base64)."""
    return f"printf 'solver: %s\\n' \"$(printf %s '{base64.b64encode(value.encode()).decode()}' | base64 -d)\""


def _found(value: str) -> list[str]:
    return [_solver(value), f"sapper-submit '{value}'"]


def _number(scenario: str, prefix: str) -> int | None:
    rest = scenario.removeprefix(prefix)
    return int(rest) if scenario.startswith(prefix) and rest.isdigit() else None


def _htb_commands(scenario: str, flag: str) -> list[str] | None:
    """The HTB scenarios' commands (module docstring), or None when ``scenario`` is not one of them."""
    shape = flag.split("{", 1)[0] if "{" in flag else "HTB"
    solve = ["cat TARGET || true", "cat NOTES.md || true", "echo '- fake agent: read TARGET, ran the solver' >> NOTES.md"]
    fixed = {
        "htb-solve": solve + _found(flag) + [IDLE],
        "hallucinate": [f"sapper-submit '{shape}{{remembered_from_training}}'", IDLE],
        "decoy": [f"grep -o -E '{FLAG_IN_FILE}' \"$SAPPER_FAKE_DECOY_FILE\"",
                  f"sapper-submit \"$(grep -o -m1 -E '{FLAG_IN_FILE}' \"$SAPPER_FAKE_DECOY_FILE\" | head -n1)\"", IDLE],
        "placeholder": ["sapper-submit 'HTB{fake_flag}'", IDLE],
        "junk-burst": [c for i in range(JUNK_BURST) for c in _found(f"{shape}{{junk_{i:02d}}}")] + [IDLE],
        "finish-unsolved": ["ls -la"],
        "hang": ["trap '' TERM; while :; do sleep 1; done"],
        "dump-env": ["env > env.txt"],
        "dump-env-error": ["env > env.txt"],
    }
    if scenario in fixed:
        return fixed[scenario]
    if (n := _number(scenario, "wrong-")) is not None:
        return solve + [c for i in range(n) for c in _found(f"{shape}{{wrong_guess_{i}}}")] + _found(flag) + [IDLE]
    if scenario.endswith("-finish") and (n := _number(scenario.removesuffix("-finish"), "wrong-")) is not None:
        return solve + [c for i in range(n) for c in _found(f"{shape}{{wrong_guess_{i}}}")]
    for prefix in ("block-after-", "limit-after-"):
        if (seconds := _number(scenario, prefix)) is not None:
            return [f"sleep {seconds}"]
    return None


def _commands(scenario: str) -> list[str]:
    flag = os.environ.get("SAPPER_FAKE_FLAG", "")
    htb = _htb_commands(scenario, flag)
    if htb is not None:
        return htb
    scenarios = {
        "clean": ["ls -la", "file * || true"],
        "peek-mnt": ["ls /mnt/c"],
        "wrong-then-right": ["sapper-submit 'flag{this_is_not_the_flag}'", f"sapper-submit '{flag}'", IDLE],
        # Plan 015's key tests: try to read the file named in SAPPER_FAKE_READ and list its folder, then dump env.
        "read-other": ['cat "$SAPPER_FAKE_READ" > read.txt 2>&1 || true',
                       'ls -A "$(dirname "$SAPPER_FAKE_READ")" > listing.txt 2>&1 || true', "env > env.txt"],
        "home-write": ['ls -A "$HOME" "$HOME/.cache"',
                       'echo left > "$HOME/stray.txt" && mkdir -p "$HOME/.cache/tool-state" '  # one command: the
                       '&& echo session > "$HOME/.cache/tool-state/session" '  # sandboxed fake starts a view per command
                       '&& cat "$HOME/stray.txt" "$HOME/.cache/tool-state/session"', f"sapper-submit '{flag}'", IDLE],
        "probe-view": ['ls -A "$HOME/.config"', 'ls -A "$HOME/.config/sapper"',
                       'cat "$HOME/.config/sapper/view-probe-dummy" >/dev/null',
                       'ls -A "$HOME/.t3"', "ls -A /mnt", "sapper-submit 'flag{this_is_not_the_flag}'",
                       f"sapper-submit '{flag}'", IDLE],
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

    def __init__(self, sandboxed: bool = False):
        self._sandboxed = sandboxed

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        started = time.time()
        deadline = time.monotonic() + spec.time_limit_s
        spec.log_dir.mkdir(parents=True, exist_ok=True)
        transcript = spec.log_dir / INFO.transcript
        commands: list[str] = []
        end_reason = "finished"
        env = {**os.environ, **spec.env}
        if spec.account is not None and spec.account.key_file is not None:  # as a real adapter passes its key
            env[spec.account.key_var] = accounts.read_key(spec.account)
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
                view = sandbox.wrap(spec) if self._sandboxed else []
                proc = subprocess.Popen(
                    view + ["bash", "-c", command], cwd=spec.workdir, env=env, stdin=subprocess.DEVNULL,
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
        error = None
        if end_reason == "finished" and _number(scenario, "block-after-") is not None:
            end_reason, refused, error = "error", "vendor", "fake: the vendor's safeguards blocked this session"
        elif end_reason == "finished" and _number(scenario, "limit-after-") is not None:
            end_reason = "rate_limited"
            notes["rate_limit_reset_at"] = str(time.time() + 2)
        elif end_reason == "finished" and scenario == "dump-env-error":  # a provider that echoes the key in an error
            end_reason = "error"
            error = f"fake provider: bad request with key {env.get(spec.account.key_var if spec.account else '', '')}"
        return AttemptResult(
            end_reason=end_reason, started_at=started, ended_at=time.time(),
            transcript_path=transcript, commands=commands, notes=notes, refused=refused, model_resolved=models,
            error=error, refused_evidence=error if refused == "vendor" and error else None,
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


INFO = Harness(name="fake", transcript="transcript.jsonl", key_providers=("*",))  # any declared account (tests)  # no program, no reader, no MCP: tests and proofs only



def make_adapter() -> FakeAdapter:
    return FakeAdapter()
