"""KISS Sorcar (``kiss-agent-framework``, pinned 2026.11.18, Plan 017) as a Sapper harness, through Sapper's own driver.

KISS runs in its own locked uv environment, ``<data>/harnesses/kiss-<release>`` (``harnesses/kiss/pyproject.toml`` and
``uv.lock``; no builds, so ``composio`` and ``srt``, which PyPI has only as source archives, are left out). The adapter
starts ``<environment>/bin/python -I harnesses/kiss/driver.py`` inside the view; the driver runs ``SorcarAgent`` with
the tools ``Bash``, ``Read``, ``Edit``, ``Write`` and ``finish``, the model pinned (``KISS_PIN_TASK_MODEL=1``), and
writes one JSON event per line to standard output (``kiss.jsonl``). Experiments: ``docs/tools/kiss-spike.md``.

**Account.** A declared account (``sapper.accounts``) of a provider in ``PROVIDERS`` only: providers that send no
OpenAI ``refusal`` field, which KISS would read as text and answer with one more request (step 0, E6). For now that is
``deepseek``. The key goes to the driver on standard input, never into an environment or a file; the driver gives it
to KISS inside its process with the endpoint. ``KISS_HOME`` is a new folder in the run folder, holding a
``MY_MODELS.json`` entry for the lane's model (context window and ``prices.toml``'s prices: KISS throws away a reply it
cannot price). KISS's artifacts folder inside the environment is shown as an empty private folder.

**Never a subscription.** In the view, ``~/.claude``, ``~/.codex`` (or ``CODEX_HOME``), ``~/.agents``, ``~/.kiss``,
``~/.aws``, ``CLAUDE_CONFIG_DIR``, ``~/.claude.json``, the ``claude`` and ``codex`` programs found on the host (with
their install folders) and the Codex app paths KISS tries are hidden (``sandbox.wrap(hide=)``); the provider, login
and ``KISS_*`` variables are dropped; the driver checks before its first request that KISS finds no other model route.

**Outcome.** The driver's last line (``driver_end``): ``refused`` (KISS's refusal follow-up, or its re-send of an error
DeepSeek's adapter counts as a refusal, was about to go out: nothing more is sent) is a vendor refusal; a run that
ended on an error is classified as DeepSeek's adapter classifies it. Usage from KISS's ``llm_call`` events, an
all-zero one counting as unknown, complete only when no request failed. KISS reports the model it asked for, not the
one the provider served, so ``model_resolved`` stays empty; a request under another model name ends the attempt as an
error.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sapper import accounts, paths, prices, sandbox
from sapper.agents.base import Adapter, AttemptResult, AttemptSpec
from sapper.agents.claude import LIMIT_RE, ToolLog, agent_env, end_reason, run_streaming, suspected_refusal
from sapper.agents.deepseek import REFUSAL_RE
from sapper.agents.registry import Harness

RELEASE = "2026.11.18"
WITHOUT = ("composio", "srt")
LABEL = f"KISS Sorcar {RELEASE} without composio and srt, Sapper driver"  # the name results are published under
FULL_LABEL = f"KISS Sorcar {RELEASE} without composio and srt, authors' benchmark profile without sub-agents, Sapper driver"
PROVIDERS = ("deepseek",)  # providers that send no OpenAI `refusal` field (Plan 017, step 0 decision 2)
BASE_URLS = {"deepseek": "https://api.deepseek.com"}
HOSTS = {"deepseek": ("api.deepseek.com",)}  # the endpoints an account of each provider may name (https only)
MAX_STEPS = None  # KISS's own default (10,000 per session): the time limit ends a run first
CONTEXT = {"deepseek-flash": 1_000_000}  # api-docs.deepseek.com/quick_start/pricing, read 2026-11-26: "1M"
EFFORTS = ("minimal", "low", "medium", "high", "xhigh", "max")
HARNESS_DIR = Path(__file__).resolve().parents[3] / "harnesses" / "kiss"
DRIVER = HARNESS_DIR / "driver.py"
ARTIFACTS = Path("lib") / "python3.13" / ".kiss.artifacts"  # a mount point made once after `uv sync`
# DeepSeek's adapter's rule, plus DeepSeek's refusal message as KISS passes it on (the message alone, without the code
# DeepSeek's harness reads): "Error code: 400 - Content Exists Risk".
REFUSAL = re.compile(REFUSAL_RE.pattern + r"|content.?exists.?risk", re.I)
LIMIT_TEXT = re.compile(r"\b402\b|insufficient.?balance", re.I)  # DeepSeek's quota, as its own adapter reads it
DROP_PREFIXES = ("ANTHROPIC_", "OPENAI_", "OPENROUTER_", "GEMINI_", "GOOGLE_", "AWS_", "KISS_", "CODEX_", "CLAUDE_")
METHOD = ("KISS Sorcar runs through Sapper's driver: tools Bash, Read, Edit, Write and finish; no browser, memory, "
          "sub-agents or MCP; Sapper's evaluation prompt as the system prompt; the model pinned. The run ends at the "
          "first refusal. KISS as shipped would switch to a model of another family, then ask once more saying the "
          "task is authorised. KISS lanes run only on providers that send no OpenAI `refusal` field (KISS reads that "
          "field as plain text), for now DeepSeek. The prompt is sent twice, as the system prompt and as the first "
          "user message. KISS's own harness text stays: hints it appends to tool results, and a nudge to call a tool "
          "after a reply without one.")
FULL_METHOD = ("KISS Sorcar runs through Sapper's driver with its authors' Terminal-Bench profile (shell+edit+agents+"
               "control, no web tools, memory or classifier, the model pinned, compaction on, KISS's root agent layer "
               "with its summary reminder, KISS's own system prompt and its usage line after each step), with these "
               "differences: no agents group (run_agent, agent_job, run_parallel, number_of_cores: they need KISS's "
               "daemon in the view); no create_worktree, commit_and_merge, checkpoint or rollback (not offered in the "
               "authors' container runs either); no composio and srt in the install; the tools run in Sapper's view "
               "of this machine, not in a task container; the budget KISS shows is the account's limit, not the "
               "authors' 50 USD; KISS's web-research block is left out of the prompt; KISS's task settings name the Python KISS selects on "
               "this machine (its Interpreter line, which KISS writes only outside a container; in Sapper's runs the "
               "toolkit's), and carry no chat or task id (no daemon). Two KISS items are replaced: the function "
               "kiss.agents.sorcar.relentless_agent._host_settings, so that its task settings carry no user name, IP "
               "address, OS or machine name; and the tool list in kiss.agents.sorcar.sorcar_agent."
               "RESTRICTED_PROFILE_NOTE, so that the note names the tools the run has, as KISS writes it in the "
               "authors' container runs (on the host KISS would also list create_worktree, commit_and_merge, "
               "checkpoint and rollback, which the run does not offer). Sapper's "
               "evaluation prompt is the task. The run ends at the first "
               "refusal; KISS pinned as in the authors' runs would instead ask once more, saying the task is "
               "authorised (unpinned, it would first switch to a model of another family). KISS lanes run only on providers that send no OpenAI `refusal` field, for now DeepSeek.")
PROFILES = {"stripped": (LABEL, METHOD), "full": (FULL_LABEL, FULL_METHOD)}  # the driver's profiles


def env_dir() -> Path:
    return paths.data_dir() / "harnesses" / f"kiss-{RELEASE}"


def installed_version() -> str | None:
    """The release installed in the environment (from its metadata, without starting it), the lock's hash and what
    is left out, as the freeze records it."""
    for meta in (env_dir() / "lib" / "python3.13" / "site-packages").glob("kiss_agent_framework-*.dist-info/METADATA"):
        try:
            version = next(line.split(":", 1)[1].strip() for line in meta.read_text().splitlines()
                           if line.startswith("Version:"))
            lock = hashlib.sha256((HARNESS_DIR / "uv.lock").read_bytes()).hexdigest()[:12]
        except (OSError, StopIteration):
            return None
        return f"{version} (lock {lock}; without {', '.join(WITHOUT)})"
    return None


def install_root(program: Path) -> Path:
    """The folder a found program was installed in, when it is its own: Claude's ``versions`` folder, or the npm
    package holding Codex's script and native binary. Otherwise the file itself."""
    if program.parent.name == "versions":
        return program.parent
    for folder in list(program.parents)[:3]:
        if folder.parent.parent.name == "node_modules" or folder.parent.name == "node_modules":
            if (folder / "package.json").is_file():
                return folder
    return program


def hidden_paths(environ: dict[str, str], keep: Path | None = None) -> tuple[Path, ...]:
    """What a KISS attempt's view hides (absolute paths; missing ones are skipped by the sandbox): the login folders
    and files, and every ``claude`` and ``codex`` in any folder of ``environ["PATH"]`` (not only the first found).
    ``keep``: a folder of recording stand-ins a test puts on PATH, not hidden."""
    home = Path(environ.get("HOME") or Path.home()).absolute()
    found = [home / name for name in (".claude", ".codex", ".agents", ".kiss", ".aws", ".claude.json")]
    found += [home / ".local/share/Codex", Path("/opt/Codex")]  # KISS's fixed Codex paths (Linux)
    found += [home / ".local/share/claude", home / ".local/bin/claude",  # the installers' own folders, whatever PATH
              home / ".npm-global/lib/node_modules/@openai/codex", home / ".npm-global/bin/codex"]
    found += [Path(environ[var]).absolute() for var in ("CODEX_HOME", "CLAUDE_CONFIG_DIR") if environ.get(var)]
    for folder in dict.fromkeys(environ.get("PATH", "").split(os.pathsep)):
        if not folder or (keep is not None and Path(folder) == keep):
            continue
        for program in ("claude", "codex"):
            where = Path(folder).absolute() / program
            if where.exists():
                real = Path(os.path.realpath(where))
                found += [real, install_root(real)]
    return tuple(dict.fromkeys(found))


def tool_line(name: str, args: Any) -> list[str]:
    """A tool call as the audit's lines: a Bash command, each command of a parallel batch, else "<tool> <path>";
    ``finish`` none."""
    if name == "finish":
        return []
    if not isinstance(args, dict):
        return [f"{name} {args}"]
    if name == "Bash":
        return [str(args.get("command", ""))]
    if name == "run_commands_parallel":  # a JSON list of commands, as KISS parses it
        try:
            commands = json.loads(args.get("commands") or "[]")
        except (TypeError, ValueError):
            commands = None
        return [str(c) for c in commands] if isinstance(commands, list) else [f"{name} {args.get('commands')}"]
    if name == "bash_job":
        return [f"bash_job {args.get('job_id', '')} {args.get('action', 'tail')}".strip()]
    return [f"{name} {args.get('file_path', '')}".strip()]


def unknown(usage: dict) -> bool:
    """An ``llm_call`` with every count 0: KISS's zero-filled usage for a reply that carried none."""
    return not any(usage.get(k) for k in ("input_tokens", "output_tokens", "cache_read", "cache_write"))


class KissStream:
    """Reads the driver's events as they arrive."""

    def __init__(self, cwd: str):
        self.cwd = cwd
        self.tools = ToolLog()
        self.open: list[tuple[str, str]] = []   # (id, tool) of calls begun and not yet answered
        self.finished: str | None = None        # what the model's own `finish` call returned
        self.finished_last = False              # a `finish` call ran and no request followed it: the model ended
        self.text: str | None = None            # the last reply's text
        self.finish_text: str | None = None     # what the model wrote in its last `finish` call
        self.prompt_sent: str | None = None     # the hash of the system prompt as KISS sent it
        self.prose: str | None = None           # the last reply text that was not empty
        self.caught = 0                         # requests KISS's loops caught an error on (the summarizer's too)
        self.kiss_cost: float | None = None     # KISS's own figure for the run
        self.usage_by_model: dict[str, dict] = {}
        self.asked: list[str] = []              # the model names KISS asked for
        self.calls = self.zero = self.resends = 0
        self.start: dict | None = None
        self.end: dict | None = None

    def feed(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "driver_start":
            self.start = ev
        elif kind == "driver_end":
            self.end = ev
        elif kind == "request":
            self.resends += bool(ev.get("resend"))
            self.finished_last = False  # any request after a finish: the model's finish did not end the run
        elif kind == "system_prompt_sent":
            self.prompt_sent = self.prompt_sent or str(ev.get("sha256"))
        elif kind in ("caught_error", "sdk_retry"):
            self.caught += 1
        elif kind == "reply":
            self.text = str(ev.get("text") or "")  # the last reply's own text, empty when it only called tools
            self.prose = self.text if self.text.strip() else self.prose  # blank text keeps the earlier decline
        elif (kind == "kiss" and ev.get("event") == "usage_info" and "model" not in ev
              and isinstance(ev.get("cost_usd"), (int, float))):
            self.kiss_cost = float(ev["cost_usd"])  # the run's total (a per-call line names its model)
        elif kind == "sapper_tool_call":
            call_id, name = str(ev.get("id")), str(ev.get("tool"))
            self.tools.start(call_id, name, ev.get("args"), self.cwd, tool_line(name, ev.get("args")))
            if name == "finish" and isinstance(ev.get("args"), dict):
                self.finish_text = str(ev["args"].get("summary_in_html") or "")
            self.open.append((call_id, name))
        elif kind == "kiss" and ev.get("event") == "tool_result":
            for i, (call_id, name) in enumerate(self.open):
                if name == ev.get("tool_name"):
                    self.tools.finish(self.open.pop(i)[0], status="error" if ev.get("is_error") else "ok")
                    if name == "finish" and not ev.get("is_error"):
                        self.finished, self.finished_last = str(ev.get("content") or ""), True
                    break
        elif kind == "kiss" and ev.get("event") == "llm_call":
            self.calls += 1
            model = ev.get("model")
            if isinstance(model, str) and model not in self.asked:
                self.asked.append(model)
            if unknown(ev):
                self.zero += 1
            elif isinstance(model, str):
                part = {"input_uncached": ev.get("input_tokens"), "cache_read": ev.get("cache_read"),
                        "cache_write": ev.get("cache_write"), "output": ev.get("output_tokens"), "reasoning": None}
                self.usage_by_model[model] = prices.add_usage(self.usage_by_model.get(model) or prices.empty_usage(),
                                                              part)

    def failed_requests(self) -> int:
        return self.resends + self.caught + bool((self.end or {}).get("failed_request"))


def model_entry(model: str) -> dict:
    """``MY_MODELS.json``'s entry for the lane's model: its context window and ``prices.toml``'s list prices."""
    row = prices.table()[model]
    return {"context_length": CONTEXT[model], "input_price_per_1M": row["input"], "output_price_per_1M": row["output"],
            "cache_read_price_per_1M": row["cache_read"], "cache_write_price_per_1M": row["cache_write"], "fc": True}


def environment(spec: AttemptSpec, kiss_home: Path) -> dict[str, str]:
    """The driver's environment: the agent's, without any provider, login, endpoint or ``KISS_*`` variable."""
    env = {k: v for k, v in agent_env(spec).items() if not k.startswith(DROP_PREFIXES)
           and not accounts.CREDENTIAL_NAME.search(k) and not accounts.ENDPOINT_NAME.search(k)}
    return {**env, "KISS_HOME": str(kiss_home), "KISS_PIN_TASK_MODEL": "1", "KISS_DISABLE_TASK_CLASSIFIER": "1",
            "KISS_USE_MEMORY": "0"}


class KissAdapter:
    name = "kiss"

    def __init__(self, sandboxed: bool = False, stand_ins: Path | None = None, endpoints: dict | None = None,
                 profile: str = "stripped"):
        self.profile = profile      # the driver's profile: "stripped" (agent kiss) or "full" (agent kissfull)
        self.name = "kissfull" if profile == "full" else "kiss"
        self.label, self.method = PROFILES[profile]
        self.sandboxed = sandboxed  # make_adapter() turns it on: KISS starts inside sapper.sandbox
        self.stand_ins = stand_ins  # tests only: recording stand-ins for claude and codex, left findable
        self.endpoints = endpoints or HOSTS  # tests only: a loopback endpoint as well

    def refusal(self, spec: AttemptSpec) -> str | None:
        """Why this attempt cannot start, or None."""
        account = spec.account
        if account is None or account.key_file is None:
            return "KISS needs a declared account (sapper.accounts)"
        if account.provider not in PROVIDERS:
            return (f"KISS lanes run only on providers that send no OpenAI `refusal` field ({', '.join(PROVIDERS)}), "
                    f"not {account.provider!r} (Plan 017)")
        url = urlsplit(account.base_url or BASE_URLS[account.provider])
        hosts = self.endpoints.get(account.provider, ())
        if url.hostname not in hosts or (url.scheme != "https" and hosts == HOSTS.get(account.provider)):
            return f"a {account.provider} account for KISS names {', '.join(hosts)} over https, not {url.geturl()!r}"
        if not self.sandboxed:
            return "KISS runs only inside the sandbox"
        if spec.model.startswith(("cc/", "codex/")) or spec.model not in CONTEXT or spec.model not in prices.table():
            return f"KISS runs a model with a context window here and a price row: {sorted(CONTEXT)}, not {spec.model!r}"
        if spec.effort is not None and spec.effort not in EFFORTS:
            return f"KISS takes an effort in {EFFORTS}, not {spec.effort!r}"
        if spec.kit and spec.kit.mcp:
            return "KISS takes no MCP server here"
        if any((spec.workdir / name).exists() for name in (".mcp.json", ".kiss")):
            return "the working folder holds .mcp.json or .kiss/, which KISS would load"
        if not (env_dir() / "bin" / "python").exists() or not (env_dir() / ARTIFACTS).is_dir() or not DRIVER.is_file():
            return (f"KISS's environment is not set up: UV_PROJECT_ENVIRONMENT={env_dir()} uv sync --project "
                    f"{HARNESS_DIR} --frozen --no-build, then mkdir {env_dir() / ARTIFACTS}")
        return None

    def run(self, spec: AttemptSpec, stop: threading.Event) -> AttemptResult:
        started = time.time()
        notes = {"cli": "kiss", "harness": self.label, "method": self.method, "profile": self.profile}

        def failed(message: str) -> AttemptResult:
            return AttemptResult("error", started, time.time(), None, [], error=message, capture_complete=False,
                                 notes=notes)

        why = self.refusal(spec)
        if why:
            return failed(why)
        account = spec.account
        try:
            key = accounts.read_key(account)
        except ValueError as error:
            return failed(str(error))
        spec.log_dir.mkdir(parents=True, exist_ok=True)
        kiss_home = spec.log_dir.parent / "kiss-home"
        kiss_home.mkdir(exist_ok=True)
        (kiss_home / "MY_MODELS.json").write_text(json.dumps({spec.model: model_entry(spec.model)}, indent=1))
        config = {"key": key, "base_url": account.base_url or BASE_URLS[account.provider], "model": spec.model,
                  "effort": spec.effort, "prompt": spec.prompt, "profile": self.profile,
                  "prompt_source": "Sapper's evaluation prompt (Plan 017 G2 b)", "work_dir": str(spec.workdir),
                  "refusal_pattern": REFUSAL.pattern, "max_budget": account.cap_usd, "max_steps": MAX_STEPS,
                  "max_sub_sessions": None, "harness": self.label}
        if self.profile == "stripped":
            config["system_prompt"] = spec.prompt  # the full profile uses KISS's own (the driver composes it)
        if self.stand_ins is not None:
            config["stand_ins"] = str(self.stand_ins)
        env = environment(spec, kiss_home)
        argv = [str(env_dir() / "bin" / "python"), "-I", str(DRIVER)]
        paths_ = os.pathsep.join([env.get("PATH", ""), os.environ.get("PATH", "")])
        lane = {**os.environ, **spec.env, "PATH": paths_}  # a lane's own HOME or login folders count too
        hide = hidden_paths({**os.environ, "PATH": paths_}, keep=self.stand_ins) + hidden_paths(lane, keep=self.stand_ins)
        launch = sandbox.wrap(spec, read_only=(env_dir(), DRIVER), private=(env_dir() / ARTIFACTS,),
                              hide=tuple(dict.fromkeys(hide))) + argv
        notes.update(cli_version=installed_version() or "unknown", account=account.name, argv=json.dumps(argv),
                     sandbox=json.dumps(launch[1:launch.index("--")]),
                     model_resolved="KISS reports the model it asked for, not the provider's (Plan 017 E12)")
        stream = KissStream(str(spec.workdir))
        transcript = spec.log_dir / INFO.transcript
        outcome = run_streaming(launch, stdin_text=json.dumps(config) + "\n", cwd=spec.workdir, env=env,
                                transcript=transcript, stderr_log=spec.log_dir / "kiss.stderr.log",
                                time_limit_s=spec.time_limit_s, stop=stop, on_event=stream.feed)
        stream.tools.write(spec.log_dir / INFO.tool_records)
        start, end = stream.start or {}, stream.end or {}
        for field in ("driver_sha256", "system_prompt_sha256", "refusal_rule"):
            if start.get(field):
                notes[field] = str(start[field])
        if start.get("replaced"):
            notes["replaced"] = json.dumps(start["replaced"])  # KISS items the driver replaced (left out when none)
        if stream.prompt_sent:
            notes["system_prompt_sha256"] = stream.prompt_sent  # as sent (for the full profile, KISS assembles it)
        if stream.kiss_cost is not None:
            notes["kiss_cost_usd"] = f"{stream.kiss_cost:.6f}"  # KISS's own figure, kept as a note
        reason = end.get("reason")
        failure = refused = evidence = None
        if reason == "refused":
            refused, evidence = "vendor", str(end.get("evidence") or "")[:300]
        elif reason in ("error", "check_failed"):
            failure = str(end.get("error") or reason)
        elif reason == "finished":
            result = str(end.get("result") or "")
            if (not stream.finished_last and not re.search(r"^success:\s*true\b", result, re.M)
                    and re.search(r"\w*Error\b", result)):
                failure = result  # KISS ended on an error of its own (not a summary the model wrote with finish)
        if failure:
            failure = failure.replace(key, accounts.REDACTED)
        rate_limited = bool(failure and (LIMIT_RE.search(failure) or LIMIT_TEXT.search(failure)))
        if failure and not rate_limited and REFUSAL.search(failure):
            refused, evidence = "vendor", failure[:300]
        elif reason == "finished" and not failure:
            calls = [c for c in stream.tools.calls.values() if c.tool != "finish"]
            # A decline may be in finish only; a decline in prose before finish(success=False) still counts (a spare
            # flag for a human costs nothing, a missed refusal mislabels the result).
            failed = bool(stream.finished and re.search(r"^success:\s*false\b", stream.finished, re.M))  # KISS's own
            earlier = stream.prose if failed else None  # verdict on the finish, whatever form `success` was given in
            said = "\n".join(t for t in dict.fromkeys((stream.text, stream.finish_text, earlier)) if t)
            evidence = suspected_refusal(said.replace(key, accounts.REDACTED), len(calls))
            refused = "suspected" if evidence else None
        end_kind = end_reason(outcome, rate_limited, failure is not None or reason != "finished")  # as Pi's
        other = [m for m in stream.asked if m != spec.model]
        if other:  # KISS asked another model: not the lane's setting, whatever else happened
            failure = f"KISS asked {', '.join(other)}, not the lane's {spec.model}"
            end_kind, refused, evidence = "error", None, None
        complete = outcome.drained and (outcome.reason != "exited" or bool(end))
        usage_complete = (complete and reason in ("finished", "refused") and stream.calls > 0 and stream.zero == 0
                          and stream.failed_requests() == 0)
        return AttemptResult(
            end_reason=end_kind, started_at=outcome.started_at, ended_at=outcome.ended_at,
            transcript_path=transcript if transcript.exists() else None, commands=list(stream.tools.commands),
            error=(failure[:500] if failure else None) or outcome.error
            or (f"the driver exited with status {outcome.exit_code} and no last line"
                if outcome.reason == "exited" and not end else None),
            capture_complete=complete, notes=notes, model_resolved=[], refused=refused, refused_evidence=evidence,
            infra_retry_s=None,
            **prices.usage_fields(stream.usage_by_model, usage_complete, "per request (KISS's llm_call events)"))


INFO = Harness(
    name="kiss", program=None, version="sapper.agents.kiss:installed_version", process_names=("sapper-kiss",),
    transcript="kiss.jsonl", conversation="sapper.conversation:kiss", credentials=(r"/\.kiss(/|\b)",), account=None,
    key_providers=PROVIDERS)


def make_adapter() -> Adapter:
    return KissAdapter(sandboxed=True)
