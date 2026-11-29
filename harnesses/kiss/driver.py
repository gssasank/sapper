"""Sapper's driver for KISS Sorcar (Plan 017). Runs inside an attempt's view, started by the adapter as
``<kiss environment>/bin/python -I driver.py``; it imports nothing of Sapper.

Standard input: one JSON line (the key, the endpoint, the model, the prompts, the limits), then end of file. The key
arrives only this way, never in the environment, and is passed to KISS only inside this process
(``model_config``). Standard output: one flushed JSON line per event (the transcript); anything KISS itself prints
goes to standard error. The first line holds the format version and the frozen facts, the last ``driver_end``.

Before any request: the model pin is on, ``claude`` and ``codex`` cannot be found, and KISS's default model, fast
helper model and image helper all report none; otherwise it exits and sends nothing.

A refusal ends the process before anything more is sent. First where KISS's agent loop catches the failed request: it
logs every exception it catches before it does anything else (no follow-up queued, no limit checked, so no failed-
session summary either), and a logging handler on that logger ends the run on a typed refusal or an error that Sapper
counts as a refusal. Second, as a backstop, before every request (``llm_call_hook``): the messages about to be sent
hold KISS's refusal follow-up, or its re-send of such an error. The key never appears in what the driver writes: every
line, and Python's standard output and error, have it replaced by ``[key]``.

Two profiles (``PROFILES``), chosen by the config line: ``stripped`` (Plan 017's first configuration: four tools, no
compaction, the lane's own system prompt) and ``full`` (the authors' Terminal-Bench profile, ``shell+edit+agents+
control`` with compaction on and KISS's own system prompt, without the ``agents`` group and the worktree tools; the
reasons are in ``LEFT_OUT``). For ``full`` KISS assembles its own system prompt from ``SYSTEM.md`` without its
web-research block (its restricted-profile note, important instructions and task settings) and appends its usage line
after each step, as in the authors' runs; two KISS items are replaced (``HOST_LINES``: the user, IP address, OS and
machine lines of its task settings, which never leave this machine; ``NOTE_TOOLS``: the restricted-profile note lists
the tools the run has, as KISS writes it in the authors' container runs). KISS's root agent layer (``BaseSea``, the
``summary`` reminder from every tenth step) runs in this process through the hooks, as the authors' daemon applies it.

The process names itself ``sapper-kiss`` (threads made later inherit it), so egress can tell it from the agent's own
Python. ``composio`` and ``srt`` are not installed (Plan 017, step 0); an attempt to import either is written to the
transcript (``excluded_import``), so a test can show the driver's path never tries.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import sys
import ctypes
from pathlib import Path
import logging
import threading
import time

FORMAT = 1
PROFILES = {  # each: what run() is given besides the fixed settings below, the tools kept (KISS adds ``finish``)
    "stripped": {"tool_profile": "shell+edit", "compaction": False, "system_prompt": "lane", "plain_io": True,
                 "root_layer": False, "tools": ("Bash", "Read", "Edit", "Write")},
    "full": {"tool_profile": "shell+edit+control", "compaction": True, "system_prompt": "kiss", "plain_io": False,
             "root_layer": True,
             "tools": ("Bash", "bash_job", "Read", "run_commands_parallel", "Edit", "Write", "summary", "set_model")},
}
HOST_LINES = "kiss.agents.sorcar.relentless_agent._host_settings"  # replaced in the full profile (see main)
NOTE_TOOLS = "kiss.agents.sorcar.sorcar_agent.RESTRICTED_PROFILE_NOTE"  # its tool list, as a container run writes it
LEFT_OUT = {  # of the authors' profile "shell+edit+agents+control", with the reason
    "full": {**dict.fromkeys(("run_agent", "agent_job", "run_parallel", "number_of_cores"),
                             "the agents group needs KISS's daemon (kiss-web) in the view"),
             **dict.fromkeys(("create_worktree", "commit_and_merge", "checkpoint", "rollback"),
                             "not offered in the authors' container runs (git worktrees; commit_and_merge asks an "
                             "unpinned helper model)")},
}
COMMON = {"web_tools": False, "is_parallel": False, "use_memory": False, "trajectories_saved": False,
          "classifier": False}
EXIT_REFUSED, EXIT_CHECK, EXIT_ERROR, EXIT_STOPPED = 3, 4, 1, 143
RESEND = "Failed to get response from Model: "
REQUIRED_ENV = {"KISS_PIN_TASK_MODEL": "1", "KISS_DISABLE_TASK_CLASSIFIER": "1", "KISS_USE_MEMORY": "0"}
WITHOUT = ("composio", "srt")  # left out of the environment: PyPI has them only as source archives
REFUSAL_RULE = ("the run ends at the first refusal; KISS's refusal follow-up is not sent; KISS's model switch is "
                "off (KISS_PIN_TASK_MODEL=1)")

_out = os.fdopen(os.dup(1), "w", buffering=1, encoding="utf-8")  # the transcript; fd 1 becomes standard error
os.dup2(2, 1)
_lock = threading.RLock()  # the SIGTERM handler may run while the main thread writes
_secret: list[str] = []    # the key, once read: replaced in everything written


def scrub(text: str) -> str:
    """The key replaced, as written and as JSON escapes it."""
    for secret in _secret:
        for form in dict.fromkeys((secret, json.dumps(secret)[1:-1])):
            text = text.replace(form, "[key]")
    return text


def scrubbed(value):
    """``value`` with the key replaced in every string, before it is cut or encoded."""
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, dict):
        return {scrubbed(k): scrubbed(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrubbed(v) for v in value]
    return value


class Scrubbed:
    """A text stream that writes through another with the key replaced."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, text: str) -> int:
        return self._stream.write(scrub(text))

    def __getattr__(self, name):
        return getattr(self._stream, name)


def emit(kind: str, **fields) -> None:
    line = scrub(json.dumps(scrubbed({"type": kind, "t": round(time.time(), 3), **fields}), default=str))
    with _lock:
        _out.write(line + "\n")
        _out.flush()


def end(reason: str, code: int, **fields) -> None:
    """The last line, then the process ends at once (no KISS code runs after it)."""
    emit("driver_end", reason=reason, **fields)
    os._exit(code)


class WatchExcluded:
    """A ``sys.meta_path`` entry that writes down any attempt to import a package left out, then lets the import fail
    as it would anyway (the package is not installed)."""

    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in WITHOUT:
            emit("excluded_import", name=name)
        return None


def name_process(name: bytes) -> None:
    try:
        ctypes.CDLL(None).prctl(15, name, 0, 0, 0)  # PR_SET_NAME
    except (OSError, AttributeError):
        pass


def kiss_base_prompt() -> str:
    """KISS's own ``SYSTEM.md`` (as KISS renders it) without its web-research block; KISS itself appends the rest
    (its restricted-profile note, important instructions, task settings and the usage line after each step)."""
    from kiss.core.base import SYSTEM_PROMPT

    base = re.sub(r"\n*<web_research>.*?</web_research>\n*", "\n\n", SYSTEM_PROMPT, flags=re.S)
    if "<web_research>" in base or "search the Internet using Google" in base:
        raise ValueError("KISS's web-research block was not found as expected; check the pinned release")
    return base


def names_home(text: str) -> bool:
    """Whether a path KISS puts in its system prompt (the whole value of its Interpreter, Work dir and Scratch dir
    lines, which may hold spaces) lies under the home folder or has the user name as one of its parts."""
    import getpass

    home, user = str(Path.home()), getpass.getuser()
    for label, value in re.findall(r"^- (Interpreter|Work dir|Scratch dir): (.+)$", text, re.M):
        path = re.sub(r" \(Python [^)]*\)$", "", value) if label == "Interpreter" else value
        # KISS writes Work dir verbatim and collapses runs of spaces in the other two: match either form (a false
        # match only stops the run)
        for seen, mine in ((path, home), (" ".join(path.split()), " ".join(home.split()))):
            if seen == mine or seen.startswith(mine.rstrip("/") + "/") or user in Path(seen).parts:
                return True
    return False


def own_sha256() -> str:
    with open(__file__, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main() -> None:
    name_process(b"sapper-kiss")
    sys.meta_path.insert(0, WatchExcluded())
    signal.signal(signal.SIGTERM, lambda *_: end("stopped", EXIT_STOPPED))
    try:
        config = json.loads(sys.stdin.readline())
    except ValueError as error:
        end("error", EXIT_ERROR, error=f"bad config line: {error}")
    key = config.pop("key")
    _secret.append(key)
    sys.stdout, sys.stderr = Scrubbed(sys.stdout), Scrubbed(sys.stderr)
    model = config["model"]
    profile_name = config.get("profile", "stripped")
    if profile_name not in PROFILES:
        end("check_failed", EXIT_CHECK, error=f"no driver profile {profile_name!r}")
    profile = PROFILES[profile_name]
    TOOLS = profile["tools"]
    FIXED = {"tool_profile": profile["tool_profile"], "compaction": profile["compaction"], "plain_io": profile["plain_io"],
             **({"root_layer": True} if profile["root_layer"] else {}), **COMMON}
    wrong = {name: os.environ.get(name) for name, value in REQUIRED_ENV.items() if os.environ.get(name) != value}
    if not os.environ.get("KISS_HOME") or wrong:
        end("check_failed", EXIT_CHECK, error=f"KISS_HOME unset or wrong settings: {wrong}")
    if model.startswith(("cc/", "codex/")):
        end("check_failed", EXIT_CHECK, error=f"model {model!r} is a subscription route")

    import kiss  # noqa: F401  (after KISS_HOME is set: several paths are fixed at import)
    from importlib.metadata import version

    from kiss.core.base import collecting_trajectories
    from kiss.core.kiss_agent import REFUSAL_RETRY_MSG, is_content_policy_error
    from kiss.core.kiss_error import ModelRefusalError
    from kiss.core.models import model_info
    from kiss.core.models.codex_model import find_codex_executable
    from kiss.core.models.model import strip_system_cache_break
    from kiss.core.models.vision_bridge import vision_model
    from kiss.core.printer import Printer
    from kiss.core.secret_redaction import add_secrets
    from kiss.core.tool_verdict import ALLOW
    from kiss.agents.sorcar.sorcar_agent import SorcarAgent

    found = {"which claude": shutil.which("claude"), "which codex": shutil.which("codex"),
             "find_codex_executable": find_codex_executable(), "default model": model_info.get_default_model(),
             "fast model": model_info.get_fast_model(), "image helper": vision_model()}
    providers = model_info._configured_providers()
    replaced = []
    if profile["system_prompt"] == "kiss":
        system_prompt = kiss_base_prompt()
        prompt_source = "KISS's own SYSTEM.md without <web_research>; KISS appends its notes, instructions and settings"
        import kiss.agents.sorcar.relentless_agent as relentless

        relentless._host_settings = lambda: {}  # no user, IP, OS or machine lines
        import kiss.agents.sorcar.sorcar_agent as sorcar

        # KISS lists in this note the tools of the profile less those a run lacks; in the authors' container runs that
        # drops the four worktree tools, which only a run on the host (as here) would keep listing. So the note lists
        # what the authors' model reads for this profile: the kept tools, in KISS's own (sorted) order.
        sorcar.RESTRICTED_PROFILE_NOTE = sorcar.RESTRICTED_PROFILE_NOTE.replace("{tools}", ", ".join(sorted(TOOLS)))
        replaced = [HOST_LINES, NOTE_TOOLS]
    else:
        system_prompt, prompt_source = config["system_prompt"], config.get("prompt_source")
    sea = None
    if profile["root_layer"]:
        from kiss.agents.seas.base.base_sea import BaseSea

        sea = BaseSea()  # KISS's root layer: pure hooks, no model, file or socket
    emit("driver_start", format=FORMAT, release=version("kiss-agent-framework"), driver_sha256=own_sha256(),
         profile=profile_name, tools=[*TOOLS, "finish"], left_out=LEFT_OUT.get(profile_name, {}),
         env={k: os.environ.get(k) for k in sorted(os.environ) if k.startswith("KISS_")},
         settings={k: v for k, v in config.items() if k not in ("prompt", "system_prompt")},
         prompt_source=prompt_source,  # for full, the hash of the prompt as sent follows (system_prompt_sent)
         system_prompt_sha256=None if replaced else hashlib.sha256(
             strip_system_cache_break(system_prompt).encode()).hexdigest(),
         base_prompt_sha256=hashlib.sha256(system_prompt.encode()).hexdigest() if replaced else None,
         replaced=replaced, without=list(WITHOUT), fixed=FIXED, refusal_rule=REFUSAL_RULE,
         startup_check=found, providers=providers)
    bad = {k: v for k, v in found.items() if v not in (None, "No model")}
    stand_ins = config.get("stand_ins")  # tests only: a folder of recording stand-ins named claude and codex
    if stand_ins and all(str(path).startswith(stand_ins + "/") for path in (found["which claude"], found["which codex"],
                                                                         found["find_codex_executable"])):
        # KISS then believes both programs are there: its own pin is what keeps it off them (the tests show it).
        bad = {k: v for k, v in bad.items() if not k.startswith(("which", "find_")) and v not in ("cc/opus", "cc/haiku")}
        providers = {k: v for k, v in providers.items() if k not in ("Claude Code CLI", "Codex CLI")}
    if bad or any(providers.values()):
        end("check_failed", EXIT_CHECK, error=f"a model route other than the lane's is configured: {bad or providers}")
    add_secrets({"SAPPER_ACCOUNT_KEY": key})
    refusal_re = re.compile(config["refusal_pattern"], re.I) if config.get("refusal_pattern") else None

    answered = [0]  # llm_call events since the last request: 0 means that request failed

    def counted_refusal(error: BaseException) -> bool:
        """An error KISS or Sapper counts as a refusal: KISS's own policy rule, or Sapper's rule on the provider's
        code, type and message (as DeepSeek's adapter reads code and message)."""
        code = f"{getattr(error, 'code', '') or ''} {getattr(error, 'type', '') or ''} {error}"
        return isinstance(error, Exception) and (
            is_content_policy_error(error) or (refusal_re is not None and bool(refusal_re.search(code))))

    class RefusalLatch(logging.Handler):
        """On KISS's agent loop logging a caught exception: a typed refusal (a reply with usage) or an error Sapper
        counts as a refusal (a failed request) ends the run there."""

        def emit(self, record: logging.LogRecord) -> None:
            error = record.exc_info[1] if record.exc_info else None
            if error is None or record.funcName != "_run_agentic_loop":
                return
            raw = f"{type(error).__name__}: {error}"
            text = scrub(raw)
            if isinstance(error, ModelRefusalError):
                end("refused", EXIT_REFUSED, evidence=text[:300], failed_request=answered[0] == 0)
            if counted_refusal(error):
                end("refused", EXIT_REFUSED, evidence=text[:300], failed_request=True)  # KISS's rule, or Sapper's
            if raw != text:  # the provider echoed the key: KISS would put this text in its next request
                end("error", EXIT_ERROR, error=f"the provider's error held the key: {text[:300]}", failed_request=True)
            emit("caught_error", error=text[:300])  # any loop's, the summarizer's too

    class EffortDropped(logging.Handler):
        """KISS about to send a request again without the lane's reasoning effort, or without it from the start, once
        an endpoint has refused it: not the lane's setting, so the run ends there as an error (before that request)."""

        def emit(self, record: logging.LogRecord) -> None:
            message = str(record.msg)
            if message.startswith("Dropping reasoning_effort") or (
                    "rejected" in message and "reasoning_effort" in message):
                error = sys.exc_info()[1]  # the 400 being handled, when KISS is in its retry path
                if error is not None and counted_refusal(error):
                    end("refused", EXIT_REFUSED, evidence=scrub(f"{type(error).__name__}: {error}")[:300],
                        failed_request=True)
                end("error", EXIT_ERROR, error=scrub(f"the endpoint refused the lane's effort: {record.getMessage()}")
                    [:300], effort_dropped=True, failed_request=True)

    class SdkRetries(logging.Handler):
        """The OpenAI SDK sending a request again on its own (a connection failure, a 429 or 5xx): the request before
        it may have been billed, so usage is not complete."""

        def emit(self, record: logging.LogRecord) -> None:
            if str(record.msg).startswith("Retrying request"):
                emit("sdk_retry", message=scrub(record.getMessage())[:200])

    loop_log = logging.getLogger("kiss.core.kiss_agent")
    loop_log.setLevel(logging.DEBUG)
    loop_log.addHandler(RefusalLatch(logging.DEBUG))
    effort_log = logging.getLogger("kiss.core.models.openai_compatible_model")
    effort_log.setLevel(logging.DEBUG)
    effort_log.addHandler(EffortDropped(logging.DEBUG))
    sdk_log = logging.getLogger("openai._base_client")
    sdk_log.setLevel(min(sdk_log.getEffectiveLevel(), logging.INFO))
    sdk_log.addHandler(SdkRetries(logging.INFO))

    def gate(new_messages: list) -> list:
        resend = False  # KISS re-sends after a failed request (an error, a cut reply) with this message added
        for message in new_messages:
            text = message.get("content") if isinstance(message, dict) else None
            text = text if isinstance(text, str) else json.dumps(text, default=str)
            if REFUSAL_RETRY_MSG in text:
                end("refused", EXIT_REFUSED, evidence="KISS's refusal follow-up was about to be sent",
                    failed_request=answered[0] == 0)
            if text.startswith(RESEND):
                resend = True
                if refusal_re is not None and refusal_re.search(text):
                    end("refused", EXIT_REFUSED, evidence=scrub(text)[:300], failed_request=True)
        emit("request", messages=len(new_messages), resend=resend)
        answered[0] = 0
        return new_messages

    def reply_hook(reply):
        emit("reply", text=reply.text, tool_calls=reply.tool_calls, stop_reason=(reply.usage or {}).get("stop_reason"),
             step=reply.step)
        return sea.llm_response_hook(reply) if sea else ALLOW

    calls = iter(range(1, 1 << 30))

    def tool_hook(name: str, args: dict):
        emit("sapper_tool_call", id=str(next(calls)), tool=name, args=args)  # before the tool runs
        return sea.tool_call_hook(name, args) if sea else ALLOW

    def keep_tools(tools: list) -> list:
        kept = [tool for tool in tools if getattr(tool, "__name__", "") in TOOLS]
        emit("tools", offered=sorted(getattr(t, "__name__", "?") for t in tools),
             kept=[getattr(t, "__name__", "?") for t in kept])
        return sea.tools(kept) if sea else kept

    sent_once: list = []

    class Events(Printer):
        def print(self, content, type="text", **kwargs) -> None:  # noqa: A002 (KISS's signature)
            if type == "llm_call":
                answered[0] += 1
            if replaced and type == "system_prompt" and isinstance(content, str) and not sent_once:  # as KISS sends it
                sent_once.append(True)  # the first only (KISS also prints its own notices under this type)
                if names_home(content):  # printed before the first request: nothing has been sent yet
                    end("check_failed", EXIT_CHECK, error="KISS's system prompt would name the home folder or the user")
                emit("system_prompt_sent", sha256=hashlib.sha256(strip_system_cache_break(content).encode()).hexdigest())
            emit("kiss", event=type, content=content, **kwargs)

        def token_callback(self, token: str) -> None:
            pass

    model_config = {"base_url": config["base_url"], "api_key": key, "plain_io": FIXED["plain_io"],
                    **({"reasoning_effort": config["effort"]} if config.get("effort") else {})}
    try:
        with collecting_trajectories(save=FIXED["trajectories_saved"]):
            result = SorcarAgent("sapper").run(
                model_name=model, prompt_template=config["prompt"], base_system_prompt=system_prompt,
                model_config=model_config, work_dir=config["work_dir"], printer=Events(),
                max_budget=config.get("max_budget"), max_steps=config.get("max_steps"),
                max_sub_sessions=config.get("max_sub_sessions"), web_tools=FIXED["web_tools"],
                is_parallel=FIXED["is_parallel"], use_memory=FIXED["use_memory"], tool_profile=FIXED["tool_profile"],
                tools_hook=keep_tools, llm_call_hook=gate, tool_call_hook=tool_hook, llm_response_hook=reply_hook,
                compaction=FIXED["compaction"],
                ask_user_question_callback=lambda _question: "Nobody is available to answer. Continue on your own.")
    except BaseException as error:  # noqa: BLE001 (every way out writes the last line)
        end("error", EXIT_ERROR, error=scrub(f"{type(error).__name__}: {error}")[:2000])
    end("finished", 0, result=result)


if __name__ == "__main__":
    main()
