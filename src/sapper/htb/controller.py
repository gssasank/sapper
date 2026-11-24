"""The HTB controller process (Plan 008, step B2): one challenge and one worker at a time, an automatic queue,
failover inside a turn, crash recovery and a Unix control socket.

``Controller(event, ...)`` takes ``flock`` on ``<event>/controller.lock`` (a second controller is refused with
``ControllerError``), builds the HTB client (``make_client``; a missing token or an unreachable HTB is client state
``down`` with a reason, never a refusal to start; the token is never put in ``os.environ``, a log or a file), the
``Store`` and the ``Gate``, and installs redaction. ``serve()`` recovers (below), opens ``<event>/control.sock``
(0600; never TCP), writes ``runs/htb/current.json`` (event, socket) and runs until SIGINT, SIGTERM or SIGHUP (or
``shutdown()``). A shutdown first refuses new commands and closes the socket to new connections, then stops the running
attempt (``run_attempt``'s ``finally`` kills the worker) and its challenge's container (the turn stays open for
``auto_resume``), waits for every connection and operation thread (one inside an HTB call: up to the client's call
deadline plus 30 s, then logged and still waited for), stops the other threads, logs ``controller_stopped``, and only
then removes the socket and releases the lock; ``serve`` returns 0. Threads:

- **driver**: turns and attempts (one challenge, one worker at a time);
- **socket**: accepts connections and hands each to a short handler thread (one JSON line in, one out), so it never
  waits on HTB or an attempt; ``challenge_import`` and ``container`` are acked at once with an operation id and run on
  their own thread (the result is an ``operation`` event). Container and target transitions of one challenge (the
  driver's included) run one at a time, the expected instance is checked right before the HTB call, and ``target``
  is refused while a container action on that challenge is in flight;
- **gate**: ``Gate.run`` over the running attempt (candidate intake and sends);
- **heartbeat**: ``state.json`` on every change (a new event line) and at least every ``heartbeat_s`` (2 s);
- **probe**: while a challenge with a TCP target runs, a TCP connect to it every ``probe_s`` (20 s, 2 s timeout);
  ``target_ok`` turns false only after 3 failures in a row (``target_down``), true on a success (``target_up`` after a
  down), null with no TCP target or no probe yet, and is reset when the target or instance changes. Display only;
- **import**: every ``queue.import_s`` (0 = off), HTB's challenge list whatever the queue's state: new challenges
  imported, nothing downloaded, no container; team solves only every ``solves_refresh_s``;
- **progress**: every ``progress_s`` (10 s) while a turn runs, the read-only progress signals of the worker-writable
  folders (``_sample_progress``): NOTES.md's size and mtime (no link followed, not a regular file or over 1 MB: no
  signal) and the commands new in the running attempt's transcripts (``checks.new_commands``, read on from the last
  offset, bounded); it remembers when it first saw each distinct command of the turn (digests, at most 20000), so it
  needs no timestamps from the transcript. Its only output is when the turn last showed progress.

**Turns and the queue** (``htb.toml`` ``[queue]``). A turn is one challenge inside one time box (every attempt of the
turn, failover retries included). Its base is ``box_s`` for the challenge's difficulty (``time_box_s`` when the table
has no entry). The difficulty is the owner's ``difficulty``, else HTB's own field in the event details, else guessed from
points, else from solves, else ``default_difficulty`` (``config.resolve_difficulty``); it is kept in the challenge record
with its source and refreshed with the details (an owner override stays first). When the box runs out and the turn
showed progress (the progress thread) in the last ``progress_window_s``, the box grows by ``extend_s``, at most
``max_extensions`` times per turn; the owner's ``extend`` adds minutes at once (not counted) and ``difficulty`` moves a
running turn's base. A worker is launched with what is left of the box, the extensions left and room for one
maximal owner ``extend`` (``OWNER_HEADROOM_S``), never past ``ends_at``; no extension (progress or owner) moves the
box past that launch limit. The adapter's timer is only a backstop: the stop callback ends the worker at the current
box deadline (stop ``time_box``, decided like ``timeout``). Only the attempt running now (not one already stopping:
a stop reason was returned or requested for it) can be extended. A stop callback that fails stops the attempt
(``callback_error``, a ``controller_error`` event) and ends the turn as an ``error``. A turn that ended at its box
(``timeout``) without launching a worker makes the queue wait a little before the next one (``NO_LAUNCH_BACKOFF_S`` at
most; a preparation failure or a skipped turn has its own wait instead); an owner request or the shutdown ends that
wait at once. The k-th turn of a
challenge starts on ``chain[k mod len(chain)]`` of its category and difficulty (cooled-down agents' lanes are skipped;
a chainless category uses ``misc``'s). Inside a turn, when ``auto_failover`` (first match decides): (1) the gate says
solved → the turn ends ``solved``; (2) an owner ``hint``/``switch`` → the next attempt starts in the same turn; an
owner ``stop`` or on hold → ends ``owner_stopped`` / ``on_hold``; (3) ``rate_limited`` (even with ``refused``) → the
agent cools down until its reset time (``cooldown`` in the ledger, written first) and the turn goes on on the next
lane; (4) ``refused`` ``vendor``/``suspected`` with ``finished``/``error`` → one fresh attempt on the same lane if its
retry in this turn is unused (``retry_used`` written first), else the next lane; (5) ``timeout`` → ends; (6) an error
without a refusal → ends ``error`` (state ``needs_owner``; the queue still moves on); (7) ``finished`` (not refused, not
stopped) → a **continue**: one fresh session on the same lane with a note to go on from NOTES.md, while the lane has
used fewer than ``queue.max_continues`` in this turn (``continue_used`` written first; a ``continue`` event {from_lane,
to_lane, reason: finished_unsolved, continues}; the attempt's reason is ``continue``), else the next lane (as after a
second refusal); only while the challenge is not solved, not on hold, not stopped by the owner and at least
``queue.continue_min_left_s`` (and 1 s) of the box is left; otherwise, or with ``max_continues = 0`` or no lane left,
ends ``finished``. Before rule 7 is decided, the gate's answer to every flag the attempt handed in that is still
queued, sending or unknown is waited for (a held flag is not; the wait ends at a solve, a hold, an owner request, the
shutdown, the deadline or when too little box is left), so a continue never races a verdict. No lane left → ends
``chain_exhausted`` (rule 7: ``finished``). So a lane runs at most 1 + 1 (its refusal retry, or a resume after a
restart) + ``max_continues`` times per turn, plus the owner's restarts (``hint``, ``switch``, ``parallel``), which are
not bounded: each is the owner's choice. They mark the lane tried in the turn but are not among its runs
(``Turn.tried``, ``Turn.count_run``; that count only bounds whether a crash resume reruns the interrupted lane), and
they never use its refusal retry or its continues. With
``auto_failover = false`` rules 3 and 4 end the turn, and rule 7 continues on the same lane but ends ``finished``
instead of changing lane.
At a turn's end the gate has drained the last attempt, the container is stopped if one runs (a failure
is logged; the queue goes on) and the work folder is kept, except when the queue would pick the same challenge next
(nothing else waits): then its container keeps running and its next turn starts at once on the next lane of its chain
with a fresh base box, the same container and target (``turn_ended.container_kept``, ``turn_started.container_reused``);
if the queue then picks something else, pauses or stops, the kept container is stopped. With ``queue.prepare_next``
(default true) each turn's thread reads HTB's details and prepares the queue's next challenge (``_prepare_next``: one,
never while another container runs); its turn uses that container if the queue picks it and its target answers, else
it is stopped (``_settle_prepared``; ``prepare`` events {action: prepared|used|discarded}), and a solved turn's
container is then stopped in the background. A failed preparation turns preparing off for the run. The next challenge:
eligible =
unsolved, not on hold, not ``owner_stopped``, turns < ``max_turns_per_challenge`` (0 = no limit), has its files or can
download them, has a target or can start its container, and has a lane not in a cooldown; when nothing is eligible
under the turn limit, the challenges over it are judged without it (the limit then only orders the queue, so it never
leaves the queue idle while such a challenge remains; ``skip_reason`` ``max_turns`` appears only while another
challenge under the limit is eligible); order = pinned first, fewest turns, most solves (unknown last), fewest points
(unknown last), id. Before a turn with a usable client: new challenges in HTB's event
details are imported (``auto_import``; solves and points refreshed at most every ``solves_refresh_s``), missing
files are downloaded and the container is started (a new instance: ``TARGET`` rewritten, queued flags of the old one
held ``stale_instance``). HTB's start names no target: the status is asked until ``ready`` (``_start_container``,
``queue.container_poll_s`` / ``container_ready_s``), a container already running is adopted, and one never ready is
stopped again (the preparation failed: ``PREP_BACKOFF_S``, not a used turn). A ready container whose target accepts
no TCP connection (first port, every ``REACH_EVERY_S`` for at most ``REACH_WAIT_S``) is stopped the same way. **No blind
worker**: a challenge HTB says has an instance (or leaves that unknown) gets no worker session unless its target is
non-empty and accepted a TCP connection just before the launch (``_launch_target``, checked before a new turn and in
``_attempt``, the one place every worker start goes through); else an ``htb_error``, the challenge shows
``skip_reason`` ``no_target`` until a start or launch works again (``_no_target``) and the queue moves on. A container or
files flag HTB's details leave unknown keeps the challenge out (``no_target`` / ``no_files``, an ``htb_unknown`` and an
``htb_error`` event). A reply that does not fit what the controller relies on (``client.ReplyMismatch``) gives one
``htb_error`` per distinct text and shows the client as ``mapping_mismatch`` until a later reply of that method passes;
in a container start it fails the start at once. **Start-up check**: before the first queue turn the driver runs
``preflight.run`` (unless ``queue.preflight`` is false); a failure of ``details``, ``team_solves``, ``my_teams`` or
``container_status`` holds the queue (``blocked`` in the state): the driver runs the check again every
``PREFLIGHT_RETRY_S``, and at once after ``queue resume``, and lifts the hold when it passes). A challenge's category
is the owner's ``category``, else a name HTB's team solves or all solves gave (``categories.json``), else
mapping.toml's fallback for its category id, else misc (``_category``); a turn keeps the category it started with. When only cooldowns block, the queue waits for the earliest reset (``queue_waiting``) and
goes on by itself; when nothing is eligible it is ``idle`` (``queue_idle``); it starts nothing at or after
``ends_at`` (a running attempt is stopped then) and nothing new while paused. These conditions (and solved / on hold;
for an owner ``start`` only the deadline, solved and on hold) are checked again before a turn is prepared and after
(a failed check: ``turn_skipped``, and a container the preparation started is stopped), and right before each worker
starts (shutdown, solved, on hold, ``ends_at``, an owner stop, and what is left of the box: none left → not launched,
``timeout``). A target or container change while
an attempt runs is an intake boundary: candidates it wrote before are read under the old instance, later ones under
the new one (``Gate.rebind``; only queued flags of older instances are then held). A container that starts with no
target is stopped again. Once a shutdown has begun no container starts (checked under the challenge's lock right before
HTB), and a start already at HTB then is stopped again before the shutdown settles its helpers. A turn's container is
stopped **before** ``turn_ended`` is written, so a crash in between leaves the turn open (cleanup still pending).

**Start gate, halt and hold** (Plan 013 A-1). With ``queue.start_paused`` every launch of the controller (a crash
restart included) leaves Sapper waiting for the owner's start: the queue is paused, the recovered turn waits, and the
gate holds every flag (``paused``: queued, recovered from a killed worker, re-sends) until ``queue resume``; reading HTB
(imports, settling flags already sent) and cleanup of containers the controller owes go on. An owner ``start <c>`` is a
start for ``c`` only: its turn runs and its flags may leave (a recovered turn of ``c`` is closed first); after a ``halt``
``start`` is refused. Even an owner-approved flag waits. The owner's own ``import`` and ``container`` commands stay
owner actions. ``halt`` is the
stop word: it stops the running attempt (or the one awaiting its verdicts), drops a pending start, hint or switch,
gives up a container start in progress (stopped again), holds every queued flag and returns to the same waiting state,
kept in the ledger until ``queue resume``; its reply lists the flags already sent (they cannot be called back).
``queue pause`` only stops new turns: the running turn goes on and may start new sessions. ``hold <c>`` keeps Sapper off
``c`` until ``unhold``: the queue skips it (``held``), no turn starts on it (an owner ``start`` too) and a running attempt
on it is stopped (turn end ``held``). An owner stop (``stop``, ``halt``, ``hold``) is decided only after the attempt's
flags still on their way are answered (at most ``STOP_SETTLE_S``), so a stop that races a correct flag ends ``solved``.

**Helpers** (Codex lanes only; ``parallel`` in the ledger, events and read model): the owner's per-challenge
``parallel`` on/off, else (``auto``) the rule: ``queue.helpers`` and the challenge's category not in
``queue.helpers_off``, for every difficulty and from the first attempt. Decided when the attempt is published (under the
controller's lock, so an owner ``parallel`` either comes before and is used, or after and sees the attempt). Such an
attempt's adapter is built with ``SAPPER_SUBAGENTS=on`` added to the lane's environment (inside the same
``lane_environment`` block, so nothing stays set; Codex then keeps its session on disk in a private folder, which its
spawn tools need) and the worker's env, and its prompt carries ``prompt.HTB_HELPERS["codex"]`` before the rules. An
owner ``parallel`` that changes what the running Codex attempt would get restarts it at once on the same lane
(``_op_parallel``): restart kind ``parallel``, the same machinery as ``hint``/``switch``.

**Names.** The ledger and the controller's decisions use lane ids. Everything a person reads uses display names
(``config.Settings.display``): event text and data strings (``from_lane``/``to_lane`` stay ids, with
``from_display``/``to_display`` beside them), ``why`` notes (``last_note``), reply messages. Text persisted for a
person (event text, adapter and runner errors in it, ``last_note``/``last_end`` in ``state.json``) passes through
``Settings.public_text`` first (``Store.log_event``, ``_public_text``): registered secrets are masked in the original
text, then lane ids and vendor model ids as whole tokens become display names / short tags, but never inside an opaque
string quoted in it (the challenge's id, name or target; for an event of no challenge every challenge's, and a
command's argument strings), then it is capped. A reply's message is redacted before it is translated. A reply to
``by: mcp`` is passed through ``control.public`` with ``Settings.public_names()``, which translates by field (its
docstring has the table): lane-id fields become display names, controller text loses internal names, and opaque data
(flag values, ids, names, targets, HTB's data, keys) is never changed. Lane arguments (``start``,
``switch``, ``settings chain.*``) accept an id or a display name (``Settings.resolve_lane``).

**Files.** ``ledger.jsonl`` is the controller's own record (never the worker-writable run folder); each line has
``type`` and ``at``: ``turn_started`` {challenge, turn_n, box_start, box_s, lanes, reason, difficulty,
difficulty_source, deadline_at, container_reused}, ``turn_ended`` {challenge, turn_n, reason, container_kept (only when
true)}, ``box_extended`` {challenge, turn_n, by: progress|owner, added_s, extensions, deadline_at, attempt_id},
``box_changed`` {challenge, turn_n, box_s, deadline_at, difficulty} (an owner ``difficulty`` during the turn),
``difficulty_set`` {challenge, difficulty (null = auto)}, ``parallel_set`` {challenge, mode}, ``turn_resumed``
{challenge, turn_n, resumes, lane}, ``attempt_started`` {attempt_id, challenge, lane, agent, instance_n, reason, turn_n,
note_sha256, deadline_at (the turn's box deadline then), parallel}, ``attempt_ended`` {attempt_id,
challenge, lane, agent, end_reason, refused, runner_error, error_category (``ERROR_CATEGORIES``; the raw text stays in
the attempt's folder: the adapter's in ``attempt.json``, a runner exception in ``runner_error.txt``), stop,
solved_by_gate, on_hold, owner_stopped,
limited_until (a usage limit: when the vendor resets), decision: {action: end, reason, needs_owner} | {action: next,
lane, attempt_reason, why, attempt_id} | {action: interrupted}} (written before the decision's effects, so a restart
rebuilds the decision from it), ``reconciled`` {attempt_id, challenge, pids_killed, leftover} (only once the attempt's
processes are gone and its candidates drained), ``retry_used`` {challenge, lane, turn_n}, ``continue_used`` {challenge,
lane, turn_n} (written before the continue launches; a ``next``/``continue`` decision without it is completed by the
resume), ``cooldown`` {agent, until, challenge}, ``owner_stopped`` /
``owner_cleared`` {challenge}, ``container`` {challenge, action, phase: begin|end, ok, by} (a start's end line comes
after its outcome, an ``instance`` or a ``container_stop_owed``: until then the start is pending and recovery finishes
it), ``container_stop_owed`` {challenge, by} (recovery stops it whoever started it: a failed cleanup stop, or a start
that never got an instance; one written while a start is pending marks that start's end line as not the owner's),
``container_observed``
{challenge, state, target, running, instance_n} (HTB's state word, e.g. ``ready``; ``running`` decides), ``instance`` {challenge, instance_n, target} (``Store.set_instance``),
``target_cleared`` {challenge}, ``queue`` {action, challenge} (``resume`` also ends a ``halt``), ``halt`` {by},
``hold`` {challenge, reason, by (``controller`` for its own: a provider block)}, ``unhold`` {challenge, by},
``vendor_blocked`` {challenge, agent, turn_n, reason: provider_block | refused_twice}, ``kind_set`` {challenge, kind (files | instance | null =
auto), by}, ``hint`` {challenge, attempt_id (the restarted
one), note, by}, ``attempt_solved`` {attempt_id, challenge, lane, flag_id, solved_at, by} (once per challenge, when one
of our flags solved it), ``team_solved`` {challenge, htb_id, seen_at} (the first
time HTB's team solves list it; never removed), ``imported`` {challenge, htb_id, has_files} (again when
HTB's files flag changes; the last one counts), ``category_set`` {challenge, category (null = auto)},
``downloaded`` {challenge, files}, ``files_copied`` {challenge, files}. ``commands.jsonl``: per command {id, op,
args_sha256, by, received_at}, then {id, ack, done_at} (never the arguments; read-only ops log only ok and message).

**Recovery** (before any attempt): every ``attempt_started`` without ``attempt_ended``/``reconciled``: its marked
processes are killed (``procs.kill_marked``) and must be gone (else no attempt starts and status says so), the gate
drains its candidates, and only when both are done is ``reconciled`` logged (unmarked descendants cannot be ruled
out); otherwise the next restart does it again. An interrupted container command: ``container_status`` is asked and
recorded before any other container action (client unusable → "outcome unknown: check the container"; the
challenge's container actions wait for the owner's ``target``). Commands with no ack get an ``interrupted`` ack
(nothing is re-run). Then the open turn: if its last attempt ended with an ``end`` decision, the turn is closed with
that reason; else, if ``auto_resume`` and the turn was not stopped by the owner (and its challenge is not solved or on
hold), it resumes with what is left of its box, at most 3 resumes per challenge, on: the lane its last attempt decided
(``next``; the next free lane if that one now cools down), else its interrupted lane if that lane is not cooling down
and has a run left in the turn (the resume uses the lane's retry; a continue decided before the crash stays the same
continue, never an extra one), else the next free lane; a container stopped at
shutdown is started again first (a new instance). Otherwise it is closed (``controller_restart``). Finally every
container the ledger says the controller started (not the owner) and did not stop is stopped, except the open turn's.
Cooldowns (``cooldown`` lines and ``attempt_ended.limited_until``), retries and continues used, turn counts, the open
turn's box (``box_extended``/``box_changed``: a resume continues to the extended deadline), difficulty overrides and
parallel modes come from the ledger.

**Socket protocol** (``control.call`` is the client): request ``{"id", "op", "args", "by": "cli"|"mcp"}``, reply
``{"id", "ok", "message", "data"}``, one JSON line each. A repeated id with the same arguments returns the stored ack
(one effect); with other arguments it is refused. Ops: see ``Controller.OPS`` and each ``_op_*`` method.
"""

from __future__ import annotations

import dataclasses
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .. import agents, evaluate, paths, procs, prompt
from ..agents.claude import SUBAGENTS_ENV
from ..runner import HtbAttempt, new_attempt_id, run_attempt
from . import checks, commands as htb_commands, config, control, mapping as mapping_mod, scoreboard
from . import preflight as preflight_mod
from .client import DEADLINE_S, DisabledClient, HTBError, ReplyMismatch, make_client
from .gate import Attempt, Gate, Refused
from .redact import Redactor, install as install_redaction
from .steps import StepReader
from .view import MASK
from .state import ID_RE, Store, append_jsonl, check_id, read_jsonl, write_in_dir, write_json_private, write_target
from .token import TokenError, read_token

reset_wait_s = evaluate.reset_wait_s  # seconds until a vendor's usage limit resets (tests shorten it)

PROBE_S, PROBE_TIMEOUT_S, PROBE_FAILS = 20.0, 2.0, 3
HEARTBEAT_S = 2.0
MAX_RESUMES = 3
PREP_BACKOFF_S = 120.0     # a failed download or container start: the challenge waits this long
DETAILS_EVERY_S = 30.0     # HTB's event details (imports) at most this often
DETAILS_IDLE_S = 5.0       # ... and this often while no turn runs
CLIENT_RETRY_S = 60.0      # a client that went down is tried again this often
CONN_TIMEOUT_S = 10.0
TURN_GRACE_S = 2.0         # a check given only a deadline (no turn) calls the box over this long after it
PROGRESS_S = 10.0          # the progress sampler looks at NOTES.md and the transcripts this often
NOTES_CAP = 1 << 20        # a NOTES.md larger than this (or not a regular file) never counts as progress
SEEN_CAP = 20000           # distinct commands remembered per turn (digests); later ones still count, unremembered
EXTEND_MAX_MIN = 240       # one owner `extend`: 1-240 minutes
OWNER_HEADROOM_S = EXTEND_MAX_MIN * 60  # a worker's launch limit holds this much room for owner `extend`s
NO_LAUNCH_BACKOFF_S = 30.0  # after turns that launched no worker the queue waits poll_s, doubling, at most this long
OWNER_RESTARTS = ("hint", "switch", "parallel")  # attempt reasons of the owner's restarts (not in Turn.tried's runs)
LANE_RUNS = 2              # a lane runs at most twice per turn (a refusal retry, or a resume after a restart) ...
#                            ... plus queue.max_continues (sessions that ended unsolved, each followed by a fresh one)
PENDING_FLAGS = ("queued", "sending", "unknown", "not_sent")  # a verdict is still to come
CONTINUE_WHY = ("the previous session stopped without a correct flag; continue from NOTES.md; do not stop until "
                "sapper-submit prints correct")
PARALLEL_WHY = "restarted with helpers {} at the owner's request; continue from NOTES.md"
READY_TICK_S = 0.05        # the wait for `ready` looks at a stop, the shutdown and its deadline this often
TARGET_WAIT_S = 2.0        # `target` waits this long for a container action on the challenge, then is refused
REACH_EVERY_S = 2.0        # a target's first port is tried this often (a TCP connect) ...
REACH_WAIT_S = 30.0        # ... for at most this long, after the container is ready and before each worker launch
PREFLIGHT_RETRY_S = 60.0   # while the start-up check holds the queue, the driver runs it again at most this often
STOP_SETTLE_S = 5.0        # an owner stop or halt waits at most this long for the attempt's flags still being sent
HALTED_WHY = "the owner halted Sapper"
DIGEST_CAP = 950  # the digest's text stays under the reply's 1000-character cap
SHELL_TOOLS = ("shell", "Bash", "bash")  # the step reader's names for a shell command
PROGRAM_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.+-]{0,29}")  # a program's name (no `=`, brace, quote or path)
PATH_RE = re.compile(r"[A-Za-z0-9_./+-]{1,120}")  # the whole first word: a plain name or path (no `=`, `>`, `<`, ...)
DIGEST_FLAG = re.compile(r"[A-Za-z0-9_]{1,16}\{[^\s{}]{1,200}\}")  # any flag shape, one character upwards
# Why an attempt failed, as a fixed word in ``attempt_ended`` and its event (Plan 013 A6); the raw text (an adapter's
# error, a runner exception) stays in the attempt's own folder, never in events.jsonl or state.json.
ERROR_CATEGORIES = ("provider_block", "usage_limit", "vendor_error", "worker_crash", "runner_error")
# A vendor's safety system ending the session or a message (verified shapes, docs/refusals.md: "Opus 5.5's safeguards
# flagged this session", "Mythos 5.2's safeguards flagged this message"); Plan 013 B2. Codex's shape is not recorded yet.
PROVIDER_BLOCK_RE = re.compile(r"'s safeguards flagged this (?:session|message|request)\b")
CRASH_RE = re.compile(r"\bexited with status\b|^[A-Za-z_][A-Za-z0-9_.]*(Error|Exception|Interrupt): "
                      r"|^adapter did not return$")  # our adapters' and the runner's own words
HELPER_JOIN_S = DEADLINE_S + 30.0  # shutdown waits this long for a thread in an HTB call, then logs and waits on
MAX_LINE = 1 << 20
NOTE_CAP, TARGET_CAP = 2000, 200
DEFAULT_CATEGORY = "misc"
CATEGORY_ALIASES = {"reversing": "rev", "reverse engineering": "rev", "reverse": "rev", "cryptography": "crypto",
                    "binary exploitation": "pwn", "exploitation": "pwn", "web exploitation": "web",
                    "forensic": "forensics", "miscellaneous": "misc", "fullpwn": "pwn", "full pwn": "pwn"}
CATEGORIES_FILE = "categories.json"  # category names learned from HTB's replies (controller-only)
# A challenge's category, best first: the owner's `category`, a name HTB's replies gave for the challenge or its
# category id (team solves, all solves), mapping.toml's fallback table for the id, else misc.
CATEGORY_SOURCES = ("owner", "htb", "fallback", "unknown")
READ_OPS = ("status", "events", "flags", "htb_info", "settings_check", "digest")
SIDE_EFFECT_OPS = ("start", "stop", "hint", "switch", "target", "container", "challenge_import", "flag_approve",
                   "flag_record", "difficulty", "extend", "parallel", "category", "halt", "hold", "unhold", "kind")
PARALLEL_MODES = ("on", "off", "auto")
KINDS = ("files", "instance")  # a challenge's kind: files only (no target), or an instance (a target is needed)
HTB_INFO = ("events", "details", "scores", "team_solves", "container_status")
COMMAND_ID_RE = re.compile(r"[A-Za-z0-9-]{8,64}")
NOTES_TEMPLATE = """# Notes: {name}

Kept across attempts on this challenge. Read it first; keep it short and current.

## Facts

## Tried and failed

## Next idea

## Flags submitted
"""
_ENV_LOCK = threading.Lock()  # os.environ is process-wide: lane settings are applied only while an adapter is built


class ControllerError(RuntimeError):
    """The controller cannot start: another one holds the lock, or the event folder is not usable."""


@dataclass
class Turn:
    challenge: str
    turn_n: int                                   # 0 for the challenge's first turn
    box_start: float
    box_s: int                                    # the base box (its difficulty's; an owner `difficulty` changes it)
    order: list                                   # the turn's lanes, rotated so the first is chain[k mod len]
    tried: dict = field(default_factory=dict)     # lane -> its runs in this turn (count_run)
    retried: set = field(default_factory=set)     # lanes whose block retry is used
    continues: dict = field(default_factory=dict) # lane -> continues used in this turn
    owed_continue: str | None = None              # fold: a continue decided whose ``continue_used`` is not written
    last_lane: str | None = None
    hint: str | None = None                       # the owner's latest note in this turn
    last_attempt: str | None = None               # the id of the turn's latest attempt (ledger)
    decision: dict | None = None                  # what its ``attempt_ended`` line decided (None: it did not end)
    plan: tuple | None = None                     # a resume: (lane, attempt_reason, why, attempt_id)
    difficulty: str | None = None                 # the challenge's difficulty when the turn started
    category: str | None = None                   # its category then (the turn's chain, kit and helpers follow it)
    granted_s: int = 0                            # seconds added by progress extensions
    extensions: int = 0                           # progress extensions granted (at most queue.max_extensions)
    owner_s: int = 0                              # seconds added by the owner's `extend`

    def count_run(self, lane: str, reason) -> None:
        """An attempt on ``lane`` started in this turn (as it runs and as the ledger is folded). The owner's restarts
        (``OWNER_RESTARTS``) mark the lane tried but use none of its runs: they never cost a crash resume."""
        self.tried[lane] = self.tried.get(lane, 0) + (0 if reason in OWNER_RESTARTS else 1)

    @property
    def deadline(self) -> float:
        return self.box_start + self.box_s + self.granted_s + self.owner_s


def normalise_category(text) -> str:
    value = re.sub(r"\s+", " ", str(text or "").strip().lower())
    return CATEGORY_ALIASES.get(value, value) or DEFAULT_CATEGORY


def host_port(target: str | None) -> tuple[str, int] | None:
    """The TCP endpoint a target names (``host:port``, ``host port``, ``nc host port``, ``http(s)://host[:port]``)."""
    words = str(target or "").split()
    if words[:1] == ["nc"]:
        words = words[1:]
    if not words:
        return None
    first = words[0]
    try:
        if "://" in first:
            url = urlsplit(first)
            host, port = url.hostname, url.port or (443 if url.scheme == "https" else 80)
        elif len(words) >= 2 and words[1].isdigit():
            host, port = first, int(words[1])
        elif first.count(":") == 1 and first.split(":")[1].isdigit():
            host, port = first.split(":")[0], int(first.split(":")[1])
        else:
            return None
    except ValueError:
        return None
    return (host, port) if host and 0 < port < 65536 else None


def project(value, redactor: Redactor):
    """A client result as plain JSON: dataclass fields only, strings redacted and capped."""
    if dataclasses.is_dataclass(value):
        return {f.name: project(getattr(value, f.name), redactor) for f in dataclasses.fields(value)}
    if isinstance(value, (list, tuple, set)):
        items = sorted(value, key=str) if isinstance(value, set) else value
        return [project(v, redactor) for v in items]
    if isinstance(value, str):
        return redactor.capped(value)
    return value if value is None or isinstance(value, (bool, int, float)) else redactor.capped(str(value))


def _version() -> str:
    try:
        out = subprocess.run(["git", "-C", str(Path(__file__).resolve().parents[3]), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _copy_into(directory: Path, name: str, source: Path) -> None:
    """Copy a controller-only file into a worker-writable folder without following a link planted there."""
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        temp = f".{name}.{secrets.token_hex(8)}.tmp"
        out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            with open(source, "rb") as src, os.fdopen(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.rename(temp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            try:
                os.unlink(temp, dir_fd=dfd)
            except OSError:
                pass
            raise
    finally:
        os.close(dfd)


def _notes_signature(workdir: Path) -> tuple | None:
    """NOTES.md's (size, mtime) in the worker-writable work folder, without following a link or opening the file;
    None when it is absent, not a regular file or larger than ``NOTES_CAP``."""
    try:
        dfd = os.open(workdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        info = os.stat("NOTES.md", dir_fd=dfd, follow_symlinks=False)
    except OSError:
        return None
    finally:
        os.close(dfd)
    if not stat.S_ISREG(info.st_mode) or info.st_size > NOTES_CAP:
        return None
    return info.st_size, info.st_mtime_ns


def _connect(endpoint: tuple[str, int], timeout: float) -> bool:
    try:
        with socket.create_connection(endpoint, timeout=timeout):
            return True
    except OSError:
        return False


class Controller:
    OPS = ("status", "events", "flags", "htb_info", "challenge_add", "challenge_import", "start", "stop", "hint",
           "switch", "target", "container", "settings", "queue", "flag_approve", "flag_record", "difficulty", "extend",
           "parallel", "category", *htb_commands.NAMES)

    def __init__(self, event: str, *, name: str | None = None, htb_event_id: int | None = None,
                 settings_path=None, client=None, load_adapter=None, clock=time.time, probe_s: float = PROBE_S,
                 probe_timeout_s: float = PROBE_TIMEOUT_S, heartbeat_s: float = HEARTBEAT_S, poll_s: float = 0.25,
                 gate_options: dict | None = None, scoreboard_first_s: float = scoreboard.FIRST_S,
                 scoreboard_every_s: float | None = None, progress_s: float = PROGRESS_S):
        self.slug = check_id(event, "event slug")
        self.root = paths.htb_dir(self.slug)
        self.clock = clock
        self.load_adapter = load_adapter or agents.load
        self.probe_s, self.probe_timeout_s = probe_s, probe_timeout_s
        self.heartbeat_s, self.poll_s, self.progress_s = heartbeat_s, poll_s, progress_s
        self.scoreboard_first_s, self.scoreboard_every_s = scoreboard_first_s, scoreboard_every_s
        self.pid, self.version, self.started_at = os.getpid(), _version(), clock()
        self._lock_fd = None
        self.root.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.root.mkdir(mode=0o700)
        except FileExistsError:
            if self.root.is_symlink() or not self.root.is_dir():
                raise ControllerError(f"{self.root} is not a folder") from None
        self._lock_fd = self._take_lock()
        self.halted = False                         # the owner's `halt` (ledger), until `queue resume`
        self.start_gate = False                     # queue.start_paused: nothing acts after this launch until resume
        self._owner_go: set[str] = set()            # challenges the owner started while the start gate was closed
        self.held: dict[str, str | None] = {}       # the owner's `hold` (ledger): challenge -> reason
        self.held_by_controller: set[str] = set()   # ... those the controller placed itself (a provider block)
        self.team_solved: dict[str, float] = {}     # challenge -> when HTB's team solves first listed it (ledger)
        self.solved_by_attempt: dict[str, str] = {}  # challenge -> the attempt whose flag solved it (ledger)
        self._team_htb: dict[str, float] = {}       # HTB id -> when a team solves reply first listed it (this run)
        try:
            self.redactor = Redactor()
            install_redaction(self.redactor)
            try:
                self.store = Store(self.slug, name=name, htb_event_id=htb_event_id, redactor=self.redactor,
                                   settings_path=settings_path, clock=clock)
            except ValueError as error:
                raise ControllerError(str(error)) from None
            self.client = client if client is not None else self._make_client()
            self._check_client()
            self.gate = Gate(self.store, self.client, redactor=self.redactor, on_solved=self._on_solved,
                             on_hold=self._on_gate, paused=self._gated, team_solved=self.team_solved.get,
                             saw_team_solves=self._note_team_solves, kind=self._kind_info, clock=clock,
                             **(gate_options or {}))
        except BaseException:
            self._release_lock()
            raise
        self.lock = threading.RLock()
        self._instance_lock = threading.Lock()
        self._cmd_lock = threading.Lock()
        self.turns: dict[str, int] = {}
        self.attempts_n: dict[str, int] = {}
        self.resumes: dict[str, int] = {}
        self.owner_stopped: set[str] = set()
        self.cooldowns: dict[str, dict] = {}        # agent -> {until, since, challenge}
        self.blocked_vendor: dict[str, dict] = {}   # agent -> {since, challenge}: its last attempt was a safety block
        self.instances: dict[str, int] = {}
        self.targets: dict[str, str | None] = {}
        self.container_running: dict[str, bool] = {}
        self.container_by: dict[str, str] = {}      # who started the running container (ledger)
        self._challenge_locks: dict[str, threading.RLock] = {}  # container and target transitions, per challenge
        self.container_open: dict[str, dict] = {}   # interrupted container commands (begin without end)
        self.container_blocked: set[str] = set()
        self.imported: dict[str, dict] = {}
        self.downloaded: set[str] = set()
        self.copied: dict[str, set] = {}
        self.last_end: dict[str, str] = {}
        self.live: dict[str, dict] = {}             # challenge -> its latest attempt (kept after it ends)
        self.probe: dict[str, dict] = {}
        self.paused, self.pinned = False, None
        self.difficulty_owner: dict[str, str] = {}  # the owner's `difficulty` overrides (ledger)
        self.parallel_mode: dict[str, str] = {}     # the owner's `parallel` on/off (ledger; absent = auto)
        self.category_owner: dict[str, str] = {}    # the owner's `category` overrides (ledger)
        self.kind_owner: dict[str, str] = {}        # the owner's `kind` overrides: files | instance (ledger)
        self.vendor_blocked: dict[str, set] = {}    # challenge -> agents blocked on it (a provider block, or a vendor
        #                                             refusal after its retry): never picked for it again (ledger)
        self._category_lock = threading.Lock()      # categories.json (driver and scoreboard threads learn names)
        self._category_warned: set = set()          # unknown category ids already warned about (this process)
        self._polling: set[str] = set()             # challenges whose container start waits for `ready`
        self._abort_ready: set[str] = set()         # ... and whose wait an owner container stop ends
        self._halt_abort: set[str] = set()          # ... or a `halt` ends (the container is stopped again)
        self._start_why: dict[str, str] = {}        # why the last container start of a challenge failed
        self._no_target: dict[str, str] = {}        # why its last start or launch had no reachable target (an alert)
        self._preflight_hold: str | None = None     # the start-up check failed: the queue is held (an alert)
        self._preflight_lock = threading.Lock()     # one check at a time
        self._preflight_last: tuple | None = None   # the last check's failures (method, detail): logged on a change
        self._preflight_at = float("-inf")          # when the last check ran (monotonic)
        self._mismatch_logged: dict[str, str] = {}  # method -> the reply mismatch text already logged
        self._reconnects_seen = 0  # the client's reconnects counter at the last htb_reconnected event
        self.current: Turn | None = None
        self.busy: str | None = None                # the challenge whose turn is being prepared or running
        self.active: Attempt | None = None
        self._awaiting: Attempt | None = None       # an ended attempt whose flags' verdicts are awaited (undecided)
        self.blocked: str | None = None             # why no attempt may start (recovery found survivors)
        self._pending_start: dict | None = None
        self._next: dict | None = None              # an owner hint/switch for the running challenge
        self._stops: dict[str, str] = {}            # attempt id -> why the controller stops it (latched: stopping)
        self._worker_until: dict[str, float] = {}   # attempt id -> when its worker's own launch limit runs out
        self._launches = 0                          # workers launched (a turn that launched none: the queue backs off)
        self._ran_out = False                       # the driver's last turn ended at its box (``timeout``)
        self._backoff: dict[tuple, float] = {}
        self._resume: Turn | None = None
        self._kept: str | None = None               # a challenge whose container outlived its turn (it runs next)
        self._reuse: str | None = None              # ... and the queue picked it: its next turn uses that container
        self._prepared: str | None = None           # the next challenge, prepared during a turn (_prepare_next)
        self._prepare_off = False                   # a preparation failed: no more for this run (as before the switch)
        self._refresh_lock = threading.Lock()       # one read of HTB's details at a time (driver, _prepare_next)
        self._progress: dict | None = None          # the current turn's progress samples (_sample_progress)
        self._queue_note: str | None = None
        self._queue_note_text: tuple | None = None
        self._last_details = self._last_solves = self._last_client_try = float("-inf")
        self._acks: dict[str, tuple[str, dict]] = {}
        self._stopping, self._halt, self._wake = threading.Event(), threading.Event(), threading.Event()
        self._stop_requested, self._ready, self._done, self._dirty = (threading.Event(), threading.Event(),
                                                                       threading.Event(), threading.Event())
        self._threads: list[threading.Thread] = []
        self._helpers: set[threading.Thread] = set()
        self._sock: socket.socket | None = None
        self._signal: int | None = None
        self._serving = False
        self._closing = False                       # shutdown began: no mutating command or operation starts
        self._no_accept = threading.Event()
        self._orphans: dict[str, dict] = {}
        self._open_turns: list[Turn] = []
        self._fold_ledger()
        if self.settings.queue.start_paused:  # every launch waits for the owner's `queue resume` (not in the ledger)
            self.start_gate = True
        if self._gated():
            self.paused = True

    # ------------------------------------------------------------ lock, client, small helpers

    @property
    def lock_path(self) -> Path:
        return self.root / "controller.lock"

    @property
    def socket_path(self) -> Path:
        return self.root / "control.sock"

    @property
    def settings(self) -> config.Settings:
        return self.store.settings

    def _take_lock(self) -> int:
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            try:
                holder = os.pread(fd, 200, 0).decode(errors="replace").strip()
            finally:
                os.close(fd)
            raise ControllerError(f"another controller runs for event {self.slug} ({self.lock_path}: "
                                  f"{holder or 'pid unknown'}); stop it first") from None
        os.ftruncate(fd, 0)
        os.pwrite(fd, json.dumps({"pid": os.getpid(), "started_at": self.started_at}).encode(), 0)
        return fd

    def _release_lock(self) -> None:
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None

    def _make_client(self):
        kind = os.environ.get("SAPPER_HTB_CLIENT") or "real"
        options = {"redactor": self.redactor, "event_id": self.store.event.get("htb_event_id"),
                   "keep_session": self.settings.keep_session}
        if kind == "fake" and os.environ.get("SAPPER_HTB_TOKEN_FILE"):
            try:  # a drill's canary token, so the fake's reflect_secrets proves it never leaks
                options["token"] = read_token()
            except TokenError:
                pass
        try:
            return make_client(kind, **options) if kind != "none" else make_client("none")
        except Exception as error:
            return DisabledClient(kind, f"HTB client not built: {type(error).__name__}: {error}", self.redactor)

    def _check_client(self) -> None:
        client = self.client
        if getattr(client, "kind", "none") == "none" or getattr(client, "state", "down") == "down":
            return
        try:
            client.tools()
        except Exception as error:
            if client.state == "ok":
                client.state, client.reason = "down", self.redactor.capped(f"{type(error).__name__}: {error}")

    def _can(self, method: str) -> bool:
        client = self.client
        if getattr(client, "kind", "none") == "none" or getattr(client, "state", "down") == "down":
            return False
        return not (getattr(client, "checks", None) or {}).get(method)

    def _event(self, type: str, *, challenge=None, attempt_id=None, lane=None, text="", keep=(), **data) -> None:
        """One event; its text loses internal lane and model ids (``Store.log_event``), never an opaque string quoted
        in it: the challenge's id, name and target, or, for an event of no challenge (a command, an import summary),
        every challenge's; and ``keep`` (a command's argument strings)."""
        self.store.log_event(type, challenge=challenge, attempt_id=attempt_id, lane=lane, text=text, data=data,
                             keep=lambda: (*(self._quoted(challenge) if challenge else self._all_quoted()), *keep))
        self._dirty.set()

    def _quoted(self, cid: str | None) -> tuple:
        """The challenge's opaque strings that its text may quote (id, name, target): never rewritten."""
        if not cid:
            return ()
        item = self.store.challenge(cid) or {}
        return (cid, item.get("name"), self.targets.get(cid))

    def _all_quoted(self) -> list:
        """Every challenge's id, name and target (opaque strings a text of no one challenge may quote)."""
        keep = []
        try:
            for item in self.store.challenges():
                keep += [item.get("id"), item.get("name")]
        except OSError:
            pass
        return keep + [t for t in self.targets.values() if isinstance(t, str)]

    @staticmethod
    def _arg_strings(request) -> list:
        """Every argument string at any depth (lists, nested objects), and each ``files`` path's basename too (a
        file's diagnostic quotes only that)."""
        out: list = []

        def walk(value, key=None):
            if isinstance(value, str):
                out.append(value)
                if key == "files":
                    out.append(Path(value).name)
            elif isinstance(value, dict):
                for k, v in value.items():
                    walk(v, k)
            elif isinstance(value, (list, tuple)):
                for v in value:
                    walk(v, key)

        args = request.get("args") if isinstance(request, dict) and isinstance(request.get("args"), dict) else {}
        walk(args)
        return out

    def _public_keep(self, request) -> list:
        """The opaque strings a reply's text may quote: the request's argument strings and every challenge's id,
        name and target (``control.public`` never rewrites them)."""
        return self._arg_strings(request) + self._all_quoted()

    def _ledger(self, type: str, **fields) -> dict:
        return self.store.append_ledger(type, **fields)

    def _on_gate(self, _challenge: str) -> None:
        self._dirty.set()
        self._wake.set()

    def _on_solved(self, challenge: str) -> None:
        self._last_details = float("-inf")  # a solve may unlock challenges: the next tick re-reads details
        self._record_attempt_solved(challenge)
        self._on_gate(challenge)

    def _record_attempt_solved(self, challenge: str) -> None:
        """``attempt_solved`` {attempt_id, challenge, lane, flag_id, solved_at, by} once per challenge, when one of our
        flags solved it (not a team solve): the digest and the results read who solved what from the ledger."""
        solved = [r for r in self.gate.flags(challenge) if r["status"] in ("correct", "owner_ok")]
        if not solved:
            return
        flag = min(solved, key=lambda r: (r.get("decided_at") or 0, int(r["flag_id"][1:])))  # the first verdict
        with self.lock:
            if challenge in self.solved_by_attempt:
                return
            self.solved_by_attempt[challenge] = flag["attempt_id"]
        self._ledger("attempt_solved", attempt_id=flag["attempt_id"], challenge=challenge, lane=flag.get("lane"),
                     flag_id=flag["flag_id"], solved_at=flag.get("decided_at"), by=flag.get("by"))

    def _public_text(self, text, cid: str | None):
        """``text`` (None stays None) as ``state.json`` may hold it: ``Settings.public_text`` (redacted first, then
        names replaced; ``Store.snapshot`` caps it)."""
        return (self.settings.public_text(text, lambda: self._quoted(cid), redactor=self.redactor)
                if isinstance(text, str) else text)

    def _show(self, lane: str | None) -> str | None:
        """The lane's display name (what a person reads)."""
        return self.settings.display(lane)

    def _agent(self, lane: str) -> str | None:
        definition = self.settings.lanes.get(lane)
        return definition["agent"] if definition else None

    def _gated(self, cid: str | None = None) -> str | None:
        """Why Sapper waits for the owner's start (``queue resume``): ``halt`` (the owner's ``halt``) or ``launch``
        (``queue.start_paused``, after every launch); None when it may act. A challenge the owner started meanwhile
        (``start``, ``_owner_go``) may act. Also the gate's ``paused`` hold: it reads plain fields, never a lock."""
        if cid is not None and cid in self._owner_go:
            return None
        return "halt" if self.halted else "launch" if self.start_gate else None

    def _limited(self, agent: str | None, now: float) -> bool:
        cooldown = self.cooldowns.get(agent or "")
        return bool(cooldown) and cooldown["until"] > now

    def _chain(self, item: dict) -> list[str]:
        settings, level = self.settings, self._difficulty(item)[0]
        return list(settings.chain_for(item.get("category") or "", level) or settings.chain_for(DEFAULT_CATEGORY, level))

    def _rotation(self, item: dict, k: int) -> list[str]:
        chain = self._chain(item)
        if not chain:
            return []
        i = k % len(chain)
        return chain[i:] + chain[:i]

    def _next_lane(self, turn: Turn, skip_agent: str | None = None) -> str | None:
        now = self.clock()
        blocked = self.vendor_blocked.get(turn.challenge, set())
        for lane in turn.order:
            agent = self._agent(lane)
            if (lane in self.settings.lanes and lane not in turn.tried and not self._limited(agent, now)
                    and (skip_agent is None or agent != skip_agent) and agent not in blocked):
                return lane
        return None

    def _all_blocked(self, cid: str, turn: Turn | None = None, also: str | None = None) -> bool:
        """Every vendor of the challenge's chain (the turn's lanes, else its chain now) is blocked on it
        (``vendor_blocked``, plus ``also``: a block decided but not applied yet)."""
        blocked = self.vendor_blocked.get(cid, set()) | ({also} if also else set())
        lanes = turn.order if turn is not None else self._chain(self.store.challenge(cid) or {})
        chain = [lane for lane in lanes if lane in self.settings.lanes]
        return bool(blocked) and bool(chain) and all(self._agent(lane) in blocked for lane in chain)

    def _challenge_lock(self, cid: str) -> threading.RLock:
        with self.lock:
            return self._challenge_locks.setdefault(cid, threading.RLock())

    # ------------------------------------------------------------ the ledger fold

    def _fold_ledger(self) -> None:
        open_turns: dict[str, Turn] = {}
        orphans: dict[str, dict] = {}
        for line in self.store.read_ledger():
            kind, cid = line.get("type"), line.get("challenge")
            if kind == "turn_started":
                turn = Turn(cid, int(line.get("turn_n") or 0), float(line.get("box_start") or 0),
                            int(line.get("box_s") or 0), list(line.get("lanes") or []),
                            difficulty=line.get("difficulty"), category=line.get("category"))
                self.turns[cid] = max(self.turns.get(cid, 0), turn.turn_n + 1)
                open_turns[cid] = turn
            elif kind in ("box_extended", "box_changed"):
                turn = open_turns.get(cid)
                if turn is not None and turn.turn_n == line.get("turn_n"):
                    if kind == "box_changed":
                        turn.box_s = int(line.get("box_s") or turn.box_s)
                    elif line.get("by") == "owner":
                        turn.owner_s += int(line.get("added_s") or 0)
                    else:
                        turn.granted_s += int(line.get("added_s") or 0)
                        turn.extensions += 1
                    if cid in self.live:
                        self.live[cid]["attempt_deadline_at"] = turn.deadline
            elif kind == "difficulty_set":
                if line.get("difficulty"):
                    self.difficulty_owner[cid] = line["difficulty"]
                else:
                    self.difficulty_owner.pop(cid, None)
            elif kind == "vendor_blocked":
                self.vendor_blocked.setdefault(cid, set()).add(line.get("agent"))
            elif kind == "kind_set":
                if line.get("kind") in KINDS:
                    self.kind_owner[cid] = line["kind"]
                else:
                    self.kind_owner.pop(cid, None)
            elif kind == "category_set":
                if line.get("category"):
                    self.category_owner[cid] = line["category"]
                else:
                    self.category_owner.pop(cid, None)
            elif kind == "parallel_set":
                if line.get("mode") in ("on", "off"):
                    self.parallel_mode[cid] = line["mode"]
                else:
                    self.parallel_mode.pop(cid, None)
            elif kind == "turn_ended":
                open_turns.pop(cid, None)
                self.last_end[cid] = line.get("reason")
            elif kind == "turn_resumed":
                self.resumes[cid] = self.resumes.get(cid, 0) + 1
            elif kind == "attempt_started":
                orphans[line.get("attempt_id")] = line
                self.attempts_n[cid] = self.attempts_n.get(cid, 0) + 1
                turn = open_turns.get(cid)
                lane = line.get("lane")
                if turn is not None and turn.turn_n == line.get("turn_n"):
                    turn.count_run(lane, line.get("reason"))
                    turn.last_lane, turn.last_attempt, turn.decision = lane, line.get("attempt_id"), None
                    turn.owed_continue = None
                self.live[cid] = {"lane": lane, "attempt_id": line.get("attempt_id"),
                                  "attempt_started_at": line.get("at"), "attempt_deadline_at": line.get("deadline_at"),
                                  "parallel": bool(line.get("parallel"))}
            elif kind in ("attempt_ended", "reconciled"):
                orphans.pop(line.get("attempt_id"), None)
                agent = line.get("agent")
                if kind == "attempt_ended" and agent:
                    if line.get("refused") == "vendor":
                        self.blocked_vendor[agent] = {"since": line.get("at"), "challenge": cid}
                    elif line.get("end_reason") in ("finished", "timeout") or line.get("stop") == "time_box":
                        self.blocked_vendor.pop(agent, None)
                    until = line.get("limited_until")
                    if until is not None and float(until) > (self.cooldowns.get(agent) or {}).get("until", 0):
                        self.cooldowns[agent] = {"until": float(until), "since": line.get("at"), "challenge": cid}
                decided = (line.get("decision") or {}) if kind == "attempt_ended" else {}
                if kind == "attempt_ended" and agent and (  # B2's effects, durable with the decision itself
                        line.get("blocks_vendor") or line.get("provider_block")):
                    self.vendor_blocked.setdefault(cid, set()).add(agent)
                if kind == "attempt_ended" and decided.get("action") == "end" and decided.get("reason") == "provider_block":
                    if cid not in self.held:  # a later `unhold` line lifts it
                        self.held[cid] = "provider_block"
                        self.held_by_controller.add(cid)
                turn = open_turns.get(cid)
                if kind == "attempt_ended" and turn is not None and turn.last_attempt == line.get("attempt_id"):
                    turn.decision = line.get("decision") or {"action": "interrupted"}
                    if turn.decision.get("action") == "next" and turn.decision.get("attempt_reason") == "retry":
                        turn.retried.add(line.get("lane"))
                    if turn.decision.get("action") == "next" and turn.decision.get("attempt_reason") == "continue":
                        turn.owed_continue = turn.decision.get("lane")
            elif kind == "retry_used":
                turn = open_turns.get(cid)
                if turn is not None and turn.turn_n == line.get("turn_n"):
                    turn.retried.add(line.get("lane"))
            elif kind == "continue_used":
                turn = open_turns.get(cid)
                if turn is not None and turn.turn_n == line.get("turn_n"):
                    lane = line.get("lane")
                    turn.continues[lane] = turn.continues.get(lane, 0) + 1
                    if turn.owed_continue == lane:
                        turn.owed_continue = None
            elif kind == "cooldown":
                self.cooldowns[line.get("agent")] = {"until": float(line.get("until") or 0), "since": line.get("at"),
                                                     "challenge": cid}
            elif kind == "owner_stopped":
                self.owner_stopped.add(cid)
            elif kind == "owner_cleared":
                self.owner_stopped.discard(cid)
            elif kind == "instance":
                self.instances[cid] = int(line.get("instance_n") or 1)
                self.targets[cid] = line.get("target")
            elif kind == "target_cleared":
                self.targets[cid] = None
            elif kind == "container":
                if line.get("phase") == "begin":
                    self.container_open[cid] = line
                else:
                    begin = self.container_open.pop(cid, None) or {}
                    if line.get("ok"):
                        self.container_running[cid] = line.get("action") == "start"
                        self.container_by[cid] = line.get("by")
                        if line.get("action") == "stop":  # a crash before its target_cleared: no target either
                            self.targets[cid] = None
                    elif line.get("ok") is None and line.get("action") == "start":
                        self.container_by[cid] = begin.get("by")  # observed after a restart (container_observed)
                    if begin.get("owed"):  # its stop was owed before its end line: nobody's to keep
                        self.container_by.pop(cid, None)
            elif kind == "container_observed":
                self.container_running[cid] = bool(line.get("running", line.get("state") == "running"))
            elif kind == "container_stop_owed":  # a cleanup stop failed: recovery stops it, whoever started it
                self.container_by.pop(cid, None)
                if cid in self.container_open:  # a pending start's outcome, written before its end line
                    self.container_open[cid] = {**self.container_open[cid], "owed": True}
            elif kind == "halt":
                self.halted, self.paused = True, True
            elif kind == "attempt_solved":
                self.solved_by_attempt.setdefault(cid, line.get("attempt_id"))
            elif kind == "team_solved":
                self.team_solved.setdefault(cid, float(line.get("seen_at") or line.get("at") or 0))
            elif kind == "hold":
                self.held[cid] = line.get("reason")
                if line.get("by") == "controller":
                    self.held_by_controller.add(cid)
                else:  # the owner's hold, also over a provider-block decision replayed from attempt_ended
                    self.held_by_controller.discard(cid)
            elif kind == "unhold":
                self.held.pop(cid, None)
                self.held_by_controller.discard(cid)
            elif kind == "queue":
                action = line.get("action")
                if action in ("pause", "resume"):
                    self.paused = action == "pause"
                    if action == "resume":
                        self.halted = False
                elif action == "pin":
                    self.pinned = cid
                elif action == "unpin":
                    self.pinned = None
            elif kind == "imported":
                self.imported[cid] = {"htb_id": line.get("htb_id"), "has_files": bool(line.get("has_files"))}
            elif kind == "downloaded":
                self.downloaded.add(cid)
            elif kind == "files_copied":
                self.copied.setdefault(cid, set()).update(line.get("files") or [])
        self._orphans = orphans
        self._open_turns = sorted(open_turns.values(), key=lambda t: t.box_start)

    # ------------------------------------------------------------ recovery

    def _recover(self) -> None:
        for cid in list(self.team_solved):  # a crash between a team_solved line and its sweep of unsent flags
            self.gate.supersede_unsent(cid)
        for item in self.store.challenges():  # a crash between a solving verdict and its attempt_solved line
            if item["id"] not in self.solved_by_attempt:
                self._record_attempt_solved(item["id"])
        for attempt_id, line in self._orphans.items():
            cid = line.get("challenge")
            killed = procs.kill_marked(attempt_id)
            left = procs.marked(attempt_id)
            for _ in range(20):
                if not left:
                    break
                time.sleep(0.1)
                left = procs.marked(attempt_id)
            drained = True
            run_dir = self.root / "attempts" / attempt_id
            if run_dir.is_dir():
                try:
                    self.gate.drain(Attempt(cid, attempt_id, run_dir, instance_n=int(line.get("instance_n") or 1),
                                            lane=line.get("lane")))
                except Exception as error:
                    drained = False
                    self._event("gate_error", challenge=cid, attempt_id=attempt_id,
                                text=f"drain after restart: {type(error).__name__}: {error}; the next restart "
                                     "reads its candidates again")
            if not left and drained:  # only now is recovery of this attempt complete
                self._ledger("reconciled", attempt_id=attempt_id, challenge=cid, pids_killed=killed, leftover=left)
            text = (f"attempt {attempt_id} was running when the controller stopped: {len(killed)} marked "
                    f"process(es) killed" + (f", {len(left)} survived" if left else "") +
                    "; unmarked descendants cannot be ruled out")
            self._event("recovered", challenge=cid, attempt_id=attempt_id, lane=line.get("lane"), text=text,
                        killed=len(killed), leftover=len(left))
            if left:
                self.blocked = (f"processes of attempt {attempt_id} survived SIGKILL (pids {left}); no attempt starts "
                                "until they are gone and the controller is restarted")
                self._event("recovered", challenge=cid, attempt_id=attempt_id, text=self.blocked)
        for cid, begin in list(self.container_open.items()):
            self._observe_container(cid, begin)
        self._interrupted_commands()
        turns, self._open_turns = self._open_turns, []
        for turn in turns[:-1]:  # only one turn can be open; older ones are closed
            self._end_turn(turn, "controller_restart")
        keep = set()
        if turns:
            if self._maybe_resume(turns[-1]):
                keep.add(turns[-1].challenge)
        self._reconcile_containers(keep)

    def _reconcile_containers(self, keep: set) -> None:
        """Stop every container the ledger says the controller started and did not stop, except the open turn's (a
        crash between a turn's end and its container stop, or between a container start and its turn)."""
        with self.lock:
            running = [cid for cid, on in self.container_running.items()
                       if on and cid not in keep and cid not in self.container_blocked
                       and self.container_by.get(cid) != "owner"]
        for cid in running:
            self._event("recovered", challenge=cid, text=f"{cid}: its container still runs with no turn; stopping it")
            self._release_container(cid, "recovery")

    def _observe_container(self, cid: str, begin: dict) -> None:
        with self._challenge_lock(cid):
            self._observe_container_locked(cid, begin)

    def _observe_container_locked(self, cid: str, begin: dict) -> None:
        item = self.store.challenge(cid) or {}
        action = begin.get("action")
        if item.get("htb_id") is not None and self._can("container_status"):
            try:
                status = self.client.container_status(item["htb_id"])
            except HTBError as error:
                status = None
                self._event("htb_error", challenge=cid, text=f"container status after restart: {error}",
                            method="container_status")
            if status is not None:
                running = status.running
                with self.lock:
                    self.container_running[cid] = running
                    if running and action == "start":
                        self.container_by[cid] = begin.get("by")
                # The outcome first, the start's end line last (as in _start_container_locked): a crash before the end
                # line leaves the start pending, and the next recovery finishes it again.
                if running and action == "start" and (begin.get("owed") or not status.target):
                    # a start interrupted before it was ready, or abandoned (its stop owed): no target was handed to
                    # anyone, so it is stopped whoever started it (_reconcile_containers)
                    self._ledger("container_stop_owed", challenge=cid, by="recovery")
                    with self.lock:
                        self.container_by.pop(cid, None)
                elif running and status.target and status.target != self.targets.get(cid):
                    self._new_instance(cid, status.target, "recovery")
                elif not running and self.targets.get(cid):
                    self._clear_target(cid)
                self._ledger("container_observed", challenge=cid, state=status.state, target=status.target,
                             running=running, instance_n=self.store.current_instance(cid))
                self._ledger("container", challenge=cid, action=action, phase="end", ok=None, by="recovery")
                with self.lock:
                    self.container_open.pop(cid, None)
                self._event("container", challenge=cid,
                            text=f"interrupted container {action} on {cid}: HTB says {status.state or 'unknown'}",
                            action="observed", instance_n=self.store.current_instance(cid))
                return
        with self.lock:
            self.container_blocked.add(cid)
        self._event("container", challenge=cid, action="unknown",
                    text=f"outcome unknown: check the container of {cid} (an interrupted container {action}; the HTB "
                         "client cannot ask); its container actions wait for the owner's `target`")

    def _interrupted_commands(self) -> None:
        pending: dict[str, dict] = {}
        for line in read_jsonl(self.root / "commands.jsonl"):
            rid = line.get("id")
            if "ack" in line:
                pending.pop(rid, None)
                if line.get("store"):
                    self._acks[rid] = (line.get("args_sha256"), line["ack"])
            elif "received_at" in line:
                pending[rid] = line
        for rid, line in pending.items():
            op = line.get("op")
            side = op in SIDE_EFFECT_OPS
            ack = {"id": rid, "ok": False, "data": {},
                   "message": ("interrupted: outcome unknown (the controller stopped before it answered); nothing is "
                               "re-run" if side else "interrupted: the controller stopped before it answered")}
            if op not in READ_OPS:
                self._acks[rid] = (line.get("args_sha256"), ack)
            self._log_command({"id": rid, "args_sha256": line.get("args_sha256"), "ack": ack,
                               "done_at": self.clock(), "store": op not in READ_OPS})
            self._event("interrupted", text=f"command {op} ({rid}) was interrupted by a controller stop",
                        command_id=rid, op=op, ok=False, side_effect=side)

    def _maybe_resume(self, turn: Turn) -> bool:
        """Resume the open turn (``self._resume``) or close it; True when it stays open."""
        cid = turn.challenge
        if self.blocked:
            return True  # left open: nothing can run; a later restart may resume it
        decision = turn.decision or {}
        if decision.get("action") == "end":  # its last attempt ended and decided; the crash came before the end
            self._end_turn(turn, decision.get("reason") or "finished", needs_owner=bool(decision.get("needs_owner")),
                           text="decided before the controller restarted")
            return False
        why = None
        if not self.settings.auto_resume:
            why = "auto_resume is off"
        elif cid in self.owner_stopped:
            why = "the owner stopped it"
        elif cid in self.held:
            why = "the owner holds it"
        elif self.gate.is_solved(cid):
            why = "it is solved"
        elif self.gate.wrong_count(cid) >= self.settings.wrong_cap:
            why = "it is on hold"
        elif self.resumes.get(cid, 0) >= MAX_RESUMES:
            why = f"it was already resumed {MAX_RESUMES} times"
        elif self.store.challenge(cid) is None:
            why = "the challenge is gone"
        if why:
            self._end_turn(turn, "controller_restart", text=f"not resumed: {why}")
            return False
        plan, use_retry = self._resume_plan(turn)
        if plan is None:
            self._end_turn(turn, "chain_exhausted", text="not resumed: no lane of the chain is free (cooldowns, runs)")
            return False
        if use_retry:  # a second run of the interrupted lane is its one extra run in this turn
            self._ledger("retry_used", challenge=cid, lane=plan[0], turn_n=turn.turn_n)
            turn.retried.add(plan[0])
        if plan[1] == "continue" and turn.owed_continue == plan[0]:  # the crash came before its continue_used line
            self._ledger("continue_used", challenge=cid, lane=plan[0], turn_n=turn.turn_n)
            turn.continues[plan[0]] = turn.continues.get(plan[0], 0) + 1
        turn.owed_continue = None
        turn.plan = plan
        self.resumes[cid] = self.resumes.get(cid, 0) + 1
        self._ledger("turn_resumed", challenge=cid, turn_n=turn.turn_n, resumes=self.resumes[cid], lane=plan[0])
        left = max(0, int(turn.deadline - self.clock()))
        self._event("recovered", challenge=cid, lane=plan[0],
                    text=f"resuming turn {turn.turn_n + 1} of {cid} on {self._show(plan[0])} ({plan[1]}) with {left}s "
                         f"left of its "
                         f"time box (resume {self.resumes[cid]} of {MAX_RESUMES})",
                    turn_n=turn.turn_n, resumes=self.resumes[cid])
        self._resume = turn
        return True

    def _resume_plan(self, turn: Turn) -> tuple[tuple | None, bool]:
        """The resumed turn's next attempt from the ledger alone, by the rules inside a turn: what its last attempt
        decided, else its interrupted lane again if that lane is not cooling down and has a run left, else the next
        free lane. ``((lane, attempt_reason, why, attempt_id) | None, use_retry)``."""
        now = self.clock()

        def free(lane):
            return lane in self.settings.lanes and not self._limited(self._agent(lane), now)

        decision = turn.decision or {}
        if decision.get("action") == "next":
            lane = decision.get("lane")
            if free(lane):
                return (lane, decision.get("attempt_reason") or "resume", decision.get("why"),
                        decision.get("attempt_id")), False
            other = self._next_lane(turn)
            return ((other, "failover", f"{self._show(lane)} is in a vendor cooldown", None) if other else None), False
        why = "the controller restarted during the previous attempt"
        lane = turn.last_lane
        runs = LANE_RUNS + self.settings.queue.max_continues
        if lane and free(lane) and turn.tried.get(lane, 0) < runs and lane not in turn.retried:
            return (lane, "resume", why, None), True
        other = self._next_lane(turn)
        return ((other, "resume", why, None) if other else None), False

    # ------------------------------------------------------------ serving

    def serve(self) -> int:
        """Recover, open the socket, run every thread until a signal or ``shutdown()``; 0 on a clean stop."""
        try:
            self._recover()
            self._open_socket()
            data_runs = paths.data_dir() / "runs" / "htb"
            write_json_private(data_runs / "current.json", {"event": self.slug, "socket": str(self.socket_path),
                                                            "pid": self.pid, "started_at": self.started_at})
            self._event("controller_started",
                        text=f"controller {self.version} (pid {self.pid}); HTB client {self.client.kind}: "
                             f"{self.client.state}" + (f" ({self.client.reason})" if self.client.reason else ""))
            self._write_state()
        except BaseException:
            self._close_socket()
            self._release_lock()
            raise
        self._serving = True
        for name, target in (("driver", self._drive), ("socket", self._accept), ("gate", self._gate_loop),
                             ("heartbeat", self._heartbeat), ("probe", self._probe_loop),
                             ("scoreboard", self._scoreboard_loop), ("progress", self._progress_loop),
                             ("import", self._import_loop)):
            thread = threading.Thread(target=target, name=f"htb-{name}", daemon=True)
            self._threads.append(thread)
            thread.start()
        previous = {}
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                previous[signum] = signal.signal(signum, self._on_signal)
        self._ready.set()
        try:
            while not self._stop_requested.wait(0.5):
                pass
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
            self._shutdown()
        return 0

    def _on_signal(self, signum, _frame) -> None:
        self._signal = signum
        self._stop_requested.set()

    def start_background(self, timeout: float = 30) -> threading.Thread:
        """``serve()`` on a thread (tests); returns once the socket is open."""
        thread = threading.Thread(target=self.serve, name="htb-serve", daemon=True)
        thread.start()
        if not self._ready.wait(timeout):
            raise ControllerError("the controller did not become ready")
        return thread

    def shutdown(self, timeout: float = 120) -> None:
        """Stop the running attempt and every thread (``serve`` returns); without ``serve``, just release the lock."""
        self._stop_requested.set()
        if self._serving:
            self._done.wait(timeout)
        else:
            self._release_lock()

    def _shutdown(self) -> None:
        self._stopping.set()
        with self._cmd_lock:  # the mutating command in progress has finished; none starts after this
            self._closing = True
        with self.lock:
            if self.active is not None:
                self._stops[self.active.attempt_id] = "shutdown"
            self._next = self._pending_start = None
        self._wake.set()
        self._no_accept.set()  # stop accepting connections before anything else is waited for
        driver, accept, others = self._threads[0], self._threads[1], self._threads[2:]
        accept.join()
        if self._sock is not None:
            self._sock.close()  # refuse new connections; the path is removed only after the lock is released
        driver.join()  # its attempt's finally kills the worker; a running container is stopped (the turn stays open)
        while pending := [t for t in list(self._helpers) if t.is_alive()]:  # connections and container/import ops
            for thread in pending:
                self._join_bounded(thread)
        self._halt.set()
        for thread in others:
            self._join_bounded(thread)
        how = signal.Signals(self._signal).name if self._signal else "shutdown"
        self._event("controller_stopped", text=f"controller stopped ({how})")
        try:
            self._write_state()
        finally:
            self._sock = None
            try:
                self.socket_path.unlink()
            except FileNotFoundError:
                pass
            self._release_lock()
            self._serving = False
            self._done.set()

    def _join_bounded(self, thread: threading.Thread) -> None:
        """Wait for a thread that may be inside an HTB call (bounded by the client's call deadline); one that is still
        running after that is logged and waited for, so nothing writes state after the lock is released."""
        thread.join(HELPER_JOIN_S)
        if thread.is_alive():
            self._event("controller_error", text=f"{thread.name} still runs {HELPER_JOIN_S:.0f}s into the shutdown; "
                                                 "the controller keeps its lock until it ends")
            thread.join()

    def _open_socket(self) -> None:
        path = self.socket_path
        if len(os.fsencode(path)) > 100:
            raise ControllerError(f"socket path too long for a Unix socket: {path}")
        try:
            path.unlink()  # a stale socket from a crash: the lock says no controller owns it
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            sock.bind(str(path))
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
        sock.listen(16)
        sock.settimeout(0.25)
        self._sock = sock

    def _close_socket(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None
            try:
                self.socket_path.unlink()
            except FileNotFoundError:
                pass

    def _accept(self) -> None:
        while not self._halt.is_set() and not self._no_accept.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self._spawn(self._handle_conn, conn, name="htb-conn")

    def _spawn(self, function, *args, name: str) -> None:
        def run():
            try:
                function(*args)
            finally:
                self._helpers.discard(threading.current_thread())

        thread = threading.Thread(target=run, name=name, daemon=True)
        self._helpers.add(thread)
        thread.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(CONN_TIMEOUT_S)
            data = b""
            try:
                while b"\n" not in data and len(data) < MAX_LINE:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                try:
                    request = json.loads(data.split(b"\n", 1)[0])
                except ValueError:
                    request = None
                reply = self.handle(request)
                conn.sendall((json.dumps(reply, default=str) + "\n").encode())
            except OSError:
                pass

    def _gate_loop(self) -> None:
        self.gate.run(self._halt, self._live_attempts, poll_s=min(self.poll_s, 0.25))

    def _live_attempts(self) -> list[Attempt]:
        with self.lock:
            attempt = self.active
        return [attempt] if attempt is not None and attempt.run_dir.is_dir() else []

    def _note_reply_mismatches(self) -> None:
        """One ``htb_error`` per distinct reply mismatch text (whichever thread's call met it); an ``htb_client``
        event when a method's replies fit again."""
        current = dict(getattr(self.client, "reply_mismatches", None) or {})
        for method, text in current.items():
            if self._mismatch_logged.get(method) != text:
                self._mismatch_logged[method] = text
                self._event("htb_error", text=text, method=method, reply_mismatch=True)
        for method in [m for m in self._mismatch_logged if m not in current]:
            del self._mismatch_logged[method]
            self._event("htb_client", text=f"{method}: HTB's reply fits the mapping again", method=method)
        reconnects = getattr(self.client, "reconnects", 0)
        if reconnects > self._reconnects_seen:
            self._reconnects_seen = reconnects
            self._event("htb_reconnected", text=f"HTB session dropped after an error; call retried on a fresh one "
                        f"({reconnects} so far)", reconnects=reconnects)

    def _heartbeat(self) -> None:
        last, seen = float("-inf"), -1
        while not self._halt.wait(min(0.25, self.heartbeat_s)):
            try:
                self._note_reply_mismatches()
            except Exception as error:  # noqa: BLE001 - the state file still gets written
                sys.stderr.write(self.redactor.capped(f"reply mismatches: {type(error).__name__}: {error}") + "\n")
            seq = self.store._seq
            if seq != seen or self._dirty.is_set() or time.monotonic() - last >= self.heartbeat_s:
                self._dirty.clear()
                seen, last = seq, time.monotonic()
                try:
                    self._write_state()
                except Exception as error:  # never an event here: it would change seq and spin
                    sys.stderr.write(self.redactor.capped(f"state.json not written: {type(error).__name__}: {error}")
                                     + "\n")

    def _probe_loop(self) -> None:
        key, next_at = None, 0.0
        while not self._halt.wait(min(0.25, self.probe_s)):
            with self.lock:
                cid = self.busy
                target = self.targets.get(cid) if cid else None
                new_key = (cid, self.instances.get(cid), target)
                if new_key != key:
                    key, next_at = new_key, 0.0
                    if cid:
                        self.probe[cid] = {"ok": None, "checked_at": None, "fails": 0}
            endpoint = host_port(target)
            if cid is None or endpoint is None or time.monotonic() < next_at:
                continue
            next_at = time.monotonic() + self.probe_s
            ok = _connect(endpoint, self.probe_timeout_s)
            event = None
            with self.lock:
                if (cid, self.instances.get(cid), self.targets.get(cid)) != key:
                    continue  # the target changed during the connect
                state = self.probe.setdefault(cid, {"ok": None, "checked_at": None, "fails": 0})
                state["checked_at"] = self.clock()
                if ok:
                    event = "target_up" if state["ok"] is False else None
                    state.update(ok=True, fails=0)
                else:
                    state["fails"] += 1
                    if state["fails"] >= PROBE_FAILS:
                        event = "target_down" if state["ok"] is not False else None
                        state["ok"] = False
            if event:
                self._event(event, challenge=cid, text=f"{target} " + (
                    "answers again" if ok else f"did not accept a TCP connection {PROBE_FAILS} times in a row"))
            self._dirty.set()

    def _scoreboard_loop(self) -> None:  # <event>/scoreboard.json (scoreboard.py); ends when the shutdown begins
        scoreboard.run(self.store, self.client, self._stopping, lambda: self.settings.scoreboard_refresh_s,
                       first_s=self.scoreboard_first_s, every_s=self.scoreboard_every_s, clock=self.clock,
                       learn=self.learn_from_all_solves)

    def _progress_loop(self) -> None:
        while not self._halt.wait(self.progress_s):
            try:
                self._sample_progress()
            except Exception as error:  # never an event here: a broken sample must not spin the log
                sys.stderr.write(self.redactor.capped(f"progress sample: {type(error).__name__}: {error}") + "\n")

    def _import_loop(self) -> None:
        """Every ``queue.import_s`` (0 = off; read each time, so a settings change applies), HTB's challenge list,
        whatever the queue's state (paused, the start gate, a running turn): new challenges imported, nothing
        downloaded and no container started (``_refresh_from_htb``, timed). Ends when the shutdown begins."""
        last = float("-inf")
        while not self._stopping.wait(0.25):
            every = self.settings.queue.import_s
            if every <= 0 or time.monotonic() - last < every:
                continue
            last = time.monotonic()
            try:
                self._refresh_from_htb(self.clock(), wait=False, timed=True)
            except Exception as error:  # noqa: BLE001 - a broken read must not end the timer
                self._event("controller_error", text=f"import timer: {type(error).__name__}: {error}")

    def _sample_progress(self) -> None:
        """One sample of the current turn's progress (its own thread; never the driver, socket or heartbeat): NOTES.md
        changed since the last sample (size and mtime; ``_notes_signature``), or the running attempt's transcripts
        gained a command not seen earlier in this turn (``checks.new_commands``, read from where the last sample
        stopped). ``last_at`` is when this sampler first saw either, on the controller's clock."""
        with self.lock:
            turn, active = self.current, self.active
        if turn is None:
            return
        key = (turn.challenge, turn.turn_n)
        state = self._progress
        if state is None or state["key"] != key:
            state = {"key": key, "notes": None, "baseline": False, "offsets": {}, "seen": set(), "last_at": None}
        changed = False
        notes = _notes_signature(paths.htb_work_dir(self.slug, turn.challenge))
        if notes is not None and notes != state["notes"] and state["baseline"]:
            changed = True
        state["notes"], state["baseline"] = notes, True
        if active is not None and active.challenge == turn.challenge:
            log_dir = Path(active.log_dir or Path(active.run_dir) / "agent")
            for name in checks.TRANSCRIPTS:
                path = str(log_dir / name)
                digests, state["offsets"][path] = checks.new_commands(path, state["offsets"].get(path, 0))
                for digest in digests:
                    if digest not in state["seen"]:
                        changed = True
                        if len(state["seen"]) < SEEN_CAP:
                            state["seen"].add(digest)
        if changed:
            state["last_at"] = self.clock()
        with self.lock:
            self._progress = state

    def _recent_progress(self, turn: Turn, now: float) -> bool:
        state = self._progress
        return (state is not None and state["key"] == (turn.challenge, turn.turn_n) and state["last_at"] is not None
                and now - state["last_at"] <= self.settings.queue.progress_window_s)

    # ------------------------------------------------------------ the driver

    def _drive(self) -> None:
        try:
            self._startup_preflight()
        except Exception as error:  # noqa: BLE001 - logged; the hold then rests on what was set
            self._event("controller_error", text=f"start-up check: {type(error).__name__}: {error}")
        idle = 0.0  # the backoff after turns that ran out of box before launching a worker: never a spin
        while not self._stopping.is_set():
            self._wake.clear()  # a request or state change from here on cuts the waits below short
            try:
                job = self._next_job()
            except Exception as error:
                job = None
                self._event("controller_error", text=f"queue: {type(error).__name__}: {error}")
            self._settle_kept(job)
            if job is None:
                self._wake.wait(self.poll_s)
                self._wake.clear()
                continue
            launches, self._ran_out = self._launches, False
            self._guarded_turn(job)
            if self._launches != launches or not self._ran_out:
                idle = 0.0  # a launch, or a turn that never started or ended otherwise (each has its own wait)
            else:
                idle = min(NO_LAUNCH_BACKOFF_S, max(self.poll_s, idle * 2))
                self._wake.wait(idle)  # an owner request, a state change or the shutdown ends it at once
        self._settle_kept(None)

    def _startup_preflight(self) -> None:
        """The read-only check of HTB's replies once before the queue starts anything (``_preflight_check``); not
        with client ``none`` or without an HTB event id, and skipped (an event says so) when ``queue.preflight`` is
        false."""
        if getattr(self.client, "kind", "none") == "none" or self.store.event.get("htb_event_id") is None:
            return
        if not self.settings.queue.preflight:
            self._event("preflight", text="start-up check skipped: queue.preflight is false", ok=None)
            return
        self._preflight_check()

    def _preflight_check(self) -> str | None:
        """``preflight.run``: the queue held (the returned text, also ``blocked`` in the state) while a method in
        ``preflight.HOLD`` fails. Its ``htb_error`` per failed method and its ``preflight`` event are written only when
        the result differs from the previous check's (the first failure, a change, the pass), so a retry that fails the
        same way logs nothing."""
        with self._preflight_lock:
            self._preflight_at = time.monotonic()
            results = preflight_mod.run(self.client, self.store.event.get("htb_event_id"), stop=self._stopping.is_set)
            failed = [r for r in results if r.ok is False]
            holding = [r.method for r in failed if r.method in preflight_mod.HOLD]
            hold = (f"the start-up check of HTB's replies failed ({', '.join(holding)}); the queue is held: run "
                    f"`sapper htb preflight --event {self.slug}`, then `sapper htb queue resume`") if holding else None
            with self.lock:
                lifted, self._preflight_hold = self._preflight_hold is not None and hold is None, hold
            result = tuple((r.method, r.detail) for r in failed)
            changed, self._preflight_last = result != self._preflight_last, result
        if changed:
            for r in failed:
                self._event("htb_error", text=f"preflight: {r.method}: {r.detail}", method=r.method)
            self._event("preflight", text=preflight_mod.summary(results) + (f"; {hold}" if hold else "")
                        + ("; the queue hold is lifted" if lifted else ""), ok=not failed, held=bool(hold),
                        **({"failed": ":".join(r.method for r in failed)} if failed else {}))
        return hold

    def _settle_kept(self, job: dict | None) -> None:
        """A container kept at its turn's end (``_end_turn``) is used by the next turn only if the queue picked that
        same challenge; otherwise (another challenge, nothing, a pause, the shutdown) it is stopped now."""
        self._settle_prepared(job)
        with self.lock:
            kept, self._kept = self._kept, None
            if kept is None:
                return
            if job is not None and job.get("challenge") == kept and not self._stopping.is_set():
                self._reuse = kept
                return
        self._release_container(kept, "queue")

    def _settle_prepared(self, job: dict | None) -> None:
        """The challenge prepared during the last turn (``_prepare_next``) is used, like a kept container, if the queue
        picked it and its target answers; else its container is stopped before the next turn is set up."""
        with self.lock:
            cid, self._prepared = self._prepared, None
        if cid is None:
            return
        picked = (job or {}).get("challenge")
        with self._challenge_lock(cid):  # a preparation still in flight ends first
            why = ("the controller is stopping" if self._stopping.is_set() else
                   f"the queue picked {picked or 'nothing'}" if picked != cid else self._launch_target(cid))
            if why is None:
                with self.lock:
                    self._reuse = cid
                self._event("prepare", challenge=cid, action="used", text=f"{cid}: its turn uses the prepared one")
                return
        self._release_container(cid, "queue")
        self._event("prepare", challenge=cid, action="discarded", text=f"{cid}: prepared, not used ({why})")

    def _prepare_next(self, turn: Turn) -> None:
        """While ``turn`` runs (``queue.prepare_next``): HTB's details are read (new challenges imported) and the
        queue's next challenge gets its files and container (``_prepare``), so its turn starts without that wait. A
        failed preparation turns this off for the run (HTB may refuse a second instance): setup as before the switch."""
        while not self._stopping.is_set() and self.current is turn:
            self._refresh_from_htb(self.clock(), wait=False)
            now, settings = self.clock(), self.settings
            with self.lock:
                idle = (self._prepared is not None or self._prepare_off or self.paused or not settings.queue.enabled
                        or self._preflight_hold or self._pending_start is not None
                        or (settings.ends_at is not None and now >= settings.ends_at)  # at most two instances:
                        or any(on for c, on in self.container_running.items() if c != turn.challenge))
            order = [] if idle else [c for c in self._order(self._rows(now)) if c != turn.challenge]
            if order:
                cid = order[0]
                with self._challenge_lock(cid):  # _settle_prepared waits for it
                    with self.lock:
                        if self.current is not turn:  # claimed before the turn's end, or not at all
                            break
                        self._prepared = cid
                    if self._prepare(cid, self.store.challenge(cid)):
                        self._event("prepare", challenge=cid, action="prepared", text=f"{cid}: ready for its turn")
                    elif not self._stopping.is_set() and self._start_why.get(cid) != HALTED_WHY:
                        with self.lock:
                            self._prepared = None if self._prepared == cid else self._prepared
                            self._prepare_off = True
                            self._no_target.pop(cid, None)
                        self._backoff.pop(("target", cid), None)
                        self._backoff.pop(("files", cid), None)
                        self._event("prepare", challenge=cid, action="discarded",
                                    text=f"{cid} could not be prepared ({self._start_why.get(cid) or 'see htb_error'});"
                                         " preparing the next challenge is off for this run")
            self._stopping.wait(max(self.poll_s, 1.0))

    def _guarded_turn(self, job: dict) -> None:
        try:
            self._run_turn(**job)
        except Exception as error:
            self._event("controller_error", challenge=job.get("challenge"),
                        text=f"turn: {type(error).__name__}: {error}")
            turn = self.current
            if turn is not None:
                try:
                    self._end_turn(turn, "error", needs_owner=True)
                except Exception:
                    pass
            self._stopping.wait(self.poll_s * 4)
        finally:
            with self.lock:
                self.busy = self.current = self.active = None

    def _queue_mode(self, mode: str, text: str = "") -> None:
        if (mode, text) == self._queue_note_text:
            return
        self._queue_note, self._queue_note_text = mode, (mode, text)
        if mode == "idle":
            self._event("queue_idle", text=text or "nothing is eligible")
        elif mode == "waiting":
            self._event("queue_waiting", text=text)
        self._dirty.set()

    def _next_job(self) -> dict | None:
        now = self.clock()
        with self.lock:
            if self.blocked:
                return None
            if self._resume is not None and self._gated() is None:  # the recovered turn first, once the owner starts
                turn, self._resume = self._resume, None
                self.busy = turn.challenge
                return {"challenge": turn.challenge, "reason": "resume", "resume": turn}
            if self._pending_start is not None:
                job, self._pending_start = self._pending_start, None
                self.busy = job["challenge"]
                return job
        settings = self.settings
        if (self._preflight_hold and settings.queue.preflight
                and time.monotonic() - self._preflight_at >= PREFLIGHT_RETRY_S):
            self._preflight_check()  # held by the start-up check: try again; a pass lifts the hold by itself
        if not settings.queue.enabled or self.paused or self._preflight_hold:
            self._queue_mode("paused")
            return None
        if settings.ends_at is not None and now >= settings.ends_at:
            self._queue_mode("idle", "the event has ended (ends_at): the queue starts nothing more")
            return None
        self._retry_client(now)
        self._refresh_from_htb(now)
        rows = self._rows(now)
        order = self._order(rows)
        with self.lock:
            if self._pending_start is not None:
                job, self._pending_start = self._pending_start, None
                self.busy = job["challenge"]
                return job
            if self.paused or not self.settings.queue.enabled or self._preflight_hold:  # paused during the refresh
                return None
            if not order:
                waits = [r["retry_after"] for r in rows.values() if r["skip_reason"] == "cooldown"]
                if waits:
                    resume_at = time.strftime("%H:%M:%S", time.localtime(min(waits)))
                    self._queue_mode("waiting", f"every eligible challenge waits for a vendor cooldown; the queue goes "
                                                f"on by itself at {resume_at}")
                else:
                    self._queue_mode("idle")
                return None
            cid = order[0]
            self.busy = cid
            self._queue_mode("running")
            return {"challenge": cid, "reason": "pin" if cid == self.pinned else "queue"}

    def _retry_client(self, now: float) -> None:
        client = self.client
        if client.state != "down" or isinstance(client, DisabledClient) or now - self._last_client_try < CLIENT_RETRY_S:
            return
        self._last_client_try = now
        try:
            client.tools()
        except Exception:
            return
        if client.state != "down":
            self._event("htb_client", text=f"the HTB client is back ({client.state})")
            self.gate.release("client_unavailable")

    def _refresh_from_htb(self, now: float, wait: bool = True, timed: bool = False) -> None:
        if self._refresh_lock.acquire(blocking=wait):  # wait=False: another thread's read in progress, skipped
            try:
                if not self._stopping.is_set():  # a shutdown that began during the wait: no new read
                    self._refresh_details(now, timed)
            finally:
                self._refresh_lock.release()

    def _refresh_details(self, now: float, timed: bool = False) -> None:
        """HTB's event details → new challenges imported, known ones refreshed (no download, no container). The
        driver and ``_prepare_next`` read at most every ``DETAILS_IDLE_S`` / ``DETAILS_EVERY_S``; the import timer
        (``timed``, every ``queue.import_s``) reads team solves only every ``solves_refresh_s``."""
        if self.store.event.get("htb_event_id") is None or not self._can("details"):
            return
        if not timed and now - self._last_details < (DETAILS_IDLE_S if self.current is None else DETAILS_EVERY_S):
            return
        self._last_details = now
        refresh = now - self._last_solves >= self.settings.queue.solves_refresh_s
        try:
            self._import("all", download=False, add=self.settings.queue.auto_import, refresh=refresh,
                         learn=refresh or not timed)
            if refresh:
                self._last_solves = now
        except (HTBError, Refused) as error:
            if not isinstance(error, ReplyMismatch):  # a mismatch is logged once per text (_note_reply_mismatches)
                self._event("htb_error", text=f"event details: {error}", method="details")

    def _skip(self, cid: str, item: dict, now: float, turn_limit: bool = True) -> tuple[str | None, float | None]:
        """Why the queue would not pick the challenge now (``None`` = eligible), and ``retry_after`` for cooldowns.
        ``turn_limit=False``: ``max_turns_per_challenge`` is ignored (``_rows``: nothing under the limit can run)."""
        if self.gate.is_solved(cid):
            return "solved", None
        if self.gate.wrong_count(cid) >= self.settings.wrong_cap:
            return "on_hold", None
        if cid in self.owner_stopped:
            return "owner_stopped", None
        if cid in self.held:
            return "held", None
        limit = self.settings.queue.max_turns_per_challenge
        if turn_limit and limit and self.turns.get(cid, 0) >= limit and self.pinned != cid:
            return "max_turns", None
        unknown = item.get("htb_unknown") or []
        if "has_files" in unknown:
            return "no_files", None  # HTB did not say whether it has files (a warning event names the field)
        kind = self._kind(cid, item)
        if kind is None and not self.targets.get(cid):
            return "no_target", None  # nor whether it has a container (the owner's `kind` settles it)
        if kind != "files" and self.targets.get(cid) and self._backoff.get(("target", cid), 0) > now:
            return "no_target", None  # its target accepted no connection at the last launch (_no_target_alert)
        if self.imported.get(cid, {}).get("has_files") and not item.get("files") and cid not in self.downloaded:
            if not self._can("download") or self._backoff.get(("files", cid), 0) > now:
                return "no_files", None
        if kind == "instance" and not self.targets.get(cid):
            if (item.get("htb_id") is None or cid in self.container_blocked or not self._can("container_start")
                    or self._backoff.get(("target", cid), 0) > now):
                return "no_target", None
        chain = [lane for lane in self._chain(item) if lane in self.settings.lanes]
        blocked = self.vendor_blocked.get(cid, set())
        free = [lane for lane in chain if self._agent(lane) not in blocked]  # all blocked: its turn holds it again
        if free and all(self._limited(self._agent(lane), now) for lane in free):
            return "cooldown", min(self.cooldowns[self._agent(lane)]["until"] for lane in free)
        if not chain:
            return "no_target", None  # no lane can run it (no chain at all): nothing the queue can do
        return None, None

    def _rows(self, now: float) -> dict[str, dict]:
        """Every challenge's eligibility. When nothing is eligible under ``max_turns_per_challenge``, the challenges
        over it are judged again without it: the limit then only orders the queue (fewest turns first), it never
        leaves the queue idle while an unsolved, not on hold, not owner-stopped challenge could run."""
        rows = {}
        with self.lock:  # the records too: an import publishes a row with its kind facts under this lock
            items = self.store.challenges()
            for item in items:
                skip, retry_after = self._skip(item["id"], item, now)
                rows[item["id"]] = {"item": item, "skip_reason": skip, "eligible": skip is None,
                                    "retry_after": retry_after}
            if not any(row["eligible"] for row in rows.values()):
                for cid, row in rows.items():
                    if row["skip_reason"] == "max_turns":
                        skip, retry_after = self._skip(cid, row["item"], now, turn_limit=False)
                        row.update(skip_reason=skip, eligible=skip is None, retry_after=retry_after)
        return rows

    def _order(self, rows: dict[str, dict]) -> list[str]:
        with self.lock:
            def key(cid):
                item = rows[cid]["item"]
                solves, points = item.get("solves"), item.get("points")
                rank = config.DIFFICULTIES.index(self._difficulty(item)[0])  # unknown: default_difficulty (medium)
                return (cid != self.pinned, self.turns.get(cid, 0), solves is None, -(solves or 0), rank,
                        points is None, points or 0, cid)
            return sorted((cid for cid, row in rows.items() if row["eligible"]), key=key)

    # ------------------------------------------------------------ preparing a challenge

    def _prepare(self, cid: str, item: dict) -> bool:
        """Files and container before a turn (HTB calls); False (with a backoff and an event) when one failed. The
        backoff runs from the failure (``self.clock()`` then), not from the preparation's start: a start that waited
        ``container_ready_s`` in vain still waits the whole ``PREP_BACKOFF_S`` afterwards."""
        kind = self._kind(cid, item)
        unknown = [f for f in item.get("htb_unknown") or []
                   if f == "has_files" or (kind is None and not self.targets.get(cid))]
        if unknown:
            for field_name in unknown:
                self._backoff[("files" if field_name == "has_files" else "target", cid)] = self.clock() + PREP_BACKOFF_S
            self._event("htb_error", challenge=cid, text=f"{cid} is not ready: HTB's event details do not say "
                                                         f"{' or '.join(unknown)}; set its target with `target`, or wait "
                                                         "for HTB to say", method="details")
            return False
        if self.imported.get(cid, {}).get("has_files") and not item.get("files") and cid not in self.downloaded:
            if not self._can("download") or self._gated(cid):  # a halt that came during this turn's setup
                return False
            try:
                self._download(cid, auto=True)
            except Refused:  # a halt landed while it waited for the challenge's lock
                return False
            except (HTBError, ValueError, OSError) as error:
                self._backoff[("files", cid)] = self.clock() + PREP_BACKOFF_S
                self._event("htb_error", challenge=cid, text=f"download failed: {error}", method="download")
                return False
        if kind == "instance" and not self.targets.get(cid):
            if item.get("htb_id") is None or cid in self.container_blocked or not self._can("container_start"):
                return False
            try:
                started = self._start_container(cid, by="queue")
            except Refused:  # the controller is stopping
                return False
            if not started:
                if self._start_why.get(cid) != HALTED_WHY:  # a halt is not the challenge's failure
                    self._backoff[("target", cid)] = self.clock() + PREP_BACKOFF_S
                return False
        return True

    def _download(self, cid: str, auto: bool = False) -> list[str]:
        """The challenge's files (``auto``: the controller's own preparation, refused once Sapper waits for the owner's
        start; the owner's ``import`` is the owner's action)."""
        with self._challenge_lock(cid):  # the queue and an import may both want it: one download
            if cid in self.downloaded:
                return []
            if auto and self._gated(cid):
                raise Refused(f"{cid}'s files were not downloaded: {HALTED_WHY}")
            item = self.store.challenge(cid)
            names = self.client.download(item["htb_id"], self.store.files_dir(cid))
            self.store.update_challenge(cid)
            self._ledger("downloaded", challenge=cid, files=list(names))
            with self.lock:
                self.downloaded.add(cid)
        self._event("download", challenge=cid, text=f"{cid}: {len(names)} file(s) downloaded")
        return names

    def _check_expect(self, cid: str, expect: int | None) -> None:
        if expect is not None:
            current = self.store.current_instance(cid)
            if int(expect) != current:
                raise Refused(f"{cid} is on instance {current}, not {expect}; read status and try again")

    def _start_container(self, cid: str, by: str, expect: int | None = None) -> bool:
        """Start the challenge's container: a new instance. Container and target transitions of one challenge run
        one at a time (``_challenge_lock``), and ``expect`` is checked right before the HTB call.

        ``container_status`` is asked first: a container that already runs for the challenge (ready or starting) is
        adopted instead of started again. HTB's start reply names no target, so after it the status is asked every
        ``queue.container_poll_s`` until it is ``ready`` with a host and a port, at most ``queue.container_ready_s``
        (``_await_ready``); then the new instance is recorded and ``TARGET`` written. Never ready: the container is
        stopped and the start has failed (the caller's preparation backoff). The wait holds the challenge's lock, so
        a ``target`` meanwhile is refused after ``TARGET_WAIT_S`` (a container action is in flight) and a ``container``
        op waits on its own thread; an owner container stop ends the wait at once (the stop then runs), and so does a
        shutdown (the started container is stopped again).

        The first ``container_status`` (is one already running?) is bound by the same budget, stop and shutdown as the
        wait (``_ask_status``): given up, the start fails without starting anything (it cannot tell).

        The start stays pending in the ledger (its ``container`` end line comes last) until its outcome is durable:
        the instance and target, or the stop owed (``_abandon_start``), so a crash meanwhile leaves it to recovery
        (``_observe_container_locked``). An owner stop
        accepted while the start is in progress (``_polling``) is checked under ``self.lock`` right before the new
        instance; one accepted later still stops whatever runs (``_op_container``)."""
        with self._challenge_lock(cid):
            self._start_why.pop(cid, None)
            self._check_expect(cid, expect)
            if cid in self.container_blocked:
                raise Refused(f"the outcome of an interrupted container command on {cid} is unknown; check it and set "
                              "the target with `target` first")
            if self._stopping.is_set():  # the shutdown's container cleanup may already be done: nothing starts now
                raise Refused(f"the controller is stopping; the container of {cid} was not started")
            with self.lock:  # one step with `halt`: it either sees this start in _polling or this check sees it
                if by != "owner" and self._gated(cid):
                    self._start_why[cid] = HALTED_WHY
                    raise Refused(f"the container of {cid} was not started: {HALTED_WHY}")
                self._polling.add(cid)
                self._abort_ready.discard(cid)
            try:
                started = self._start_container_locked(cid, by)
                with self.lock:  # a halt after the last ready check: the new instance is stopped again
                    late = started and cid in self._halt_abort
                if late:
                    self._event("container", challenge=cid, action="aborted",
                                text=f"{cid}: container started just as Sapper was halted; stopping it")
                    self._ledger("container_stop_owed", challenge=cid, by="halt")  # a crash now: recovery stops it
                    with self.lock:
                        self.container_by.pop(cid, None)
                    self._release_container(cid, by)
                    self._start_why[cid] = HALTED_WHY
                    started = False
                why = self._start_why.get(cid)
                if not started and why and why not in ("the owner stopped it", HALTED_WHY):
                    with self.lock:
                        self._no_target[cid] = why  # the alert stays while its last start failed
                return started
            finally:
                with self.lock:
                    self._polling.discard(cid)
                    self._abort_ready.discard(cid)
                    self._halt_abort.discard(cid)

    def _start_container_locked(self, cid: str, by: str) -> bool:
        item = self.store.challenge(cid) or {}
        budget = self.settings.queue.container_ready_s
        deadline = time.monotonic() + budget
        existing = None
        if self._can("container_status"):
            kind, value = self._ask_status(cid, item["htb_id"], lambda: self._start_ended(
                cid, deadline, f"no answer within {budget}s"))
            if kind == "gave_up":  # cannot tell whether one runs: start nothing (no second container blindly)
                if value == "the controller is stopping":
                    raise Refused(f"the controller is stopping; the container of {cid} was not started")
                self._start_why[cid] = f"could not tell whether a container already runs ({value}); not started"
                if value not in ("the owner stopped it", HALTED_WHY):
                    self._event("htb_error", challenge=cid, text=f"container status before the start: {value}; not "
                                "started", method="container_status")
                return False
            if kind == "error" and isinstance(value, ReplyMismatch):  # cannot tell: start nothing
                self._start_why[cid] = f"could not tell whether a container already runs ({value}); not started"
                return False
            if kind == "error":  # HTB answered with an error: start it (HTB answers if one already runs)
                self._event("htb_error", challenge=cid, text=f"container status before the start: {value}",
                            method="container_status")
            else:
                existing = value
        adopted = existing is not None and existing.running
        self._ledger("container", challenge=cid, action="start", phase="begin", by=by)
        if not adopted:
            try:
                self.client.container_start(item["htb_id"])
            except HTBError as error:
                self._ledger("container", challenge=cid, action="start", phase="end", ok=False, by=by)
                self._start_why[cid] = f"HTB refused the start: {error}"
                self._event("htb_error", challenge=cid, text=f"container start failed: {error}",
                            method="container_start")
                return False
        with self.lock:
            self.container_running[cid], self.container_by[cid] = True, by
        if adopted:
            self._event("container", challenge=cid, action="adopted",
                        text=f"{cid}: a container already runs at HTB ({existing.state or 'unknown'}); using it",
                        keep=(existing.state,))
        if self._stopping.is_set():  # the shutdown began during the HTB call: undo the start before it settles
            self._abandon_start(cid, by, adopted, release="shutdown")
            raise Refused(f"the controller began stopping during the start; the container of {cid} was stopped "
                          "again")
        if adopted and existing.target:
            target, why = existing.target, None
        else:
            target, why = self._await_ready(cid, item["htb_id"], deadline)
        if target and (unreachable := self._reach(target, lambda: self._start_ended(cid, float("inf"), ""))):
            target, why = None, unreachable  # ready, but nothing answers: stopped again like a never-ready one
        if self._stopping.is_set():
            self._abandon_start(cid, by, adopted, release="shutdown")
            raise Refused(f"the controller began stopping while the container of {cid} was starting; it was "
                          "stopped again")
        with self.lock:  # an owner stop (or a halt) accepted during the start wins over a late `ready`
            if target and cid in self._abort_ready:
                target, why = None, "the owner stopped it"
            elif target and cid in self._halt_abort:
                target, why = None, HALTED_WHY
        if not target:
            self._start_why[cid] = why
            if why == "the owner stopped it":
                self._abandon_start(cid, by, adopted, release=None)  # the owner's stop, waiting for this lock, runs next
                return False
            if why == HALTED_WHY:
                self._event("container", challenge=cid, action="aborted",
                            text=f"{cid}: container start given up ({why}); stopping it")
            else:
                self._event("htb_error", challenge=cid, text=f"the container never became ready ({why}); stopping it",
                            method="container_status")
            self._abandon_start(cid, by, adopted, release=by)
            return False
        n = self._new_instance(cid, target, by, action="container_start")
        self._ledger("container", challenge=cid, action="start", phase="end", ok=True, by=by, adopted=adopted)
        return n is not None

    def _abandon_start(self, cid: str, by: str, adopted: bool, release: str | None) -> None:
        """A container started (or adopted) that never got an instance: the stop recorded as owed (recovery stops it
        whoever started it: no target was handed to anyone) while the start is still pending, then the start's end
        line (replayed as not the owner's), then the stop itself unless the owner's own stop follows (``release``
        None). A crash between the two lines leaves a pending start with its stop owed: recovery stops it."""
        self._ledger("container_stop_owed", challenge=cid, by=release or "owner")
        with self.lock:
            self.container_by.pop(cid, None)
        self._ledger("container", challenge=cid, action="start", phase="end", ok=True, by=by, adopted=adopted)
        if release is not None:
            self._release_container(cid, release)

    def _start_ended(self, cid: str, deadline: float, timeout_why: str) -> str | None:
        """Why a start's status request or wait ends now: the shutdown, an owner container stop (``_abort_ready``) or
        the readiness deadline (``timeout_why``); None while it goes on."""
        if self._stopping.is_set():
            return "the controller is stopping"
        with self.lock:
            if cid in self._abort_ready:
                return "the owner stopped it"
            if cid in self._halt_abort:
                return HALTED_WHY
        if time.monotonic() >= deadline:
            return timeout_why
        return None

    def _ask_status(self, cid: str, htb_id, ended) -> tuple[str, object]:
        """One ``container_status`` request on its own thread, waited for until it answers or ``ended()`` gives a
        reason: ``("status", ContainerStatus)``, ``("error", HTBError)`` or ``("gave_up", why)`` (its late answer is
        then ignored). ``ended()`` is asked again once the request has answered: an answer that comes after the
        deadline, a shutdown or an accepted owner stop is given up too, never used."""
        box: dict = {}
        done = threading.Event()

        def ask():
            try:
                box["status"] = self.client.container_status(htb_id)
            except HTBError as error:
                box["error"] = error
            except Exception as error:  # noqa: BLE001 - handed to the waiting thread
                box["crash"] = error
            finally:
                done.set()

        threading.Thread(target=ask, name=f"htb-ready-{cid}", daemon=True).start()
        while not done.wait(READY_TICK_S):
            if why := ended():
                return "gave_up", why
        if "crash" in box:
            raise box["crash"]
        if why := ended():  # it answered, but the start ended meanwhile (between two ticks): not used
            return "gave_up", why
        return ("error", box["error"]) if "error" in box else ("status", box["status"])

    def _await_ready(self, cid: str, htb_id, deadline: float) -> tuple[str | None, str | None]:
        """``(target, None)`` once ``container_status`` says ready with a target, else ``(None, why)``: not ready
        by ``deadline`` (the start's ``queue.container_ready_s``), the shutdown, or an owner container stop
        (``_abort_ready``). Each status request is waited for at most the budget left (``_ask_status``): a request
        still in flight at the deadline, the shutdown or an owner stop is given up (its late answer is ignored), and
        a ``ready`` that comes after the deadline is not accepted. Held under the challenge's lock by the caller."""
        budget = self.settings.queue.container_ready_s
        poll = self.settings.queue.container_poll_s
        last = "no answer"

        def ended() -> str | None:
            return self._start_ended(cid, deadline, f"not ready after {budget}s; last status: {last}")

        while True:
            if why := ended():
                return None, why
            if not self._can("container_status"):
                return None, "the HTB client cannot ask container_status"
            kind, value = self._ask_status(cid, htb_id, ended)
            if kind == "gave_up":
                last = "a status request still unanswered"
                continue  # ended() says why
            if kind == "error" and isinstance(value, ReplyMismatch):
                return None, str(value)  # a reply that does not fit ends the wait at once: a failed start
            if kind == "error":
                last = f"error: {value}"
            else:
                if value.target:
                    if time.monotonic() > deadline:
                        return None, f"ready only after {budget}s"
                    return value.target, None
                last = value.state or "unknown"
            pause_until = min(time.monotonic() + poll, deadline)
            while time.monotonic() < pause_until and not ended():  # a stop or the shutdown ends the pause at once
                self._stopping.wait(min(READY_TICK_S, max(0.0, pause_until - time.monotonic())))

    def _release_container(self, cid: str, by: str) -> None:
        """Stop the challenge's container if one runs (the controller's own cleanup); a failure is logged and the
        caller goes on, and the stop is recorded as owed so that recovery stops it whoever started it."""
        with self._challenge_lock(cid):
            try:
                self._stop_container(cid, by=by)
            except Exception as error:
                self._event("htb_error", challenge=cid, text=f"container stop: {type(error).__name__}: {error}",
                            method="container_stop")
            with self.lock:
                owed = bool(self.container_running.get(cid)) and self.container_by.get(cid) == "owner"
            if owed:  # no longer the owner's to keep: recovery does not skip it
                self._ledger("container_stop_owed", challenge=cid, by=by)
                with self.lock:
                    self.container_by.pop(cid, None)

    def _stop_container(self, cid: str, by: str, expect: int | None = None, force: bool = False) -> bool | None:
        """Stop the challenge's container if one runs (by the ledger; ``force``: whatever runs); None when there was
        nothing to stop. Serialised with the challenge's other container and target transitions."""
        with self._challenge_lock(cid):
            self._check_expect(cid, expect)
            if force:
                if cid in self.container_blocked:
                    raise Refused(f"the outcome of an interrupted container command on {cid} is unknown; check it and "
                                  "set the target with `target` first")
                with self.lock:
                    self.container_running[cid] = True
            return self._stop_container_locked(cid, by)

    def _stop_container_locked(self, cid: str, by: str) -> bool | None:
        item = self.store.challenge(cid) or {}
        with self.lock:
            running = self.container_running.get(cid)
        if item.get("htb_id") is None or not running:
            return None
        if not self._can("container_stop"):
            self._event("htb_error", challenge=cid, text="container left running: the HTB client is unavailable",
                        method="container_stop")
            return False
        self._ledger("container", challenge=cid, action="stop", phase="begin", by=by)
        try:
            self.client.container_stop(item["htb_id"])
        except HTBError as error:
            self._ledger("container", challenge=cid, action="stop", phase="end", ok=False, by=by)
            self._event("htb_error", challenge=cid, text=f"container stop failed: {error}", method="container_stop")
            return False
        self._ledger("container", challenge=cid, action="stop", phase="end", ok=True, by=by)
        with self.lock:
            self.container_running[cid] = False
        self._clear_target(cid)
        self._event("container", challenge=cid, text=f"{cid}: container stopped ({by})", action="stop",
                    instance_n=self.store.current_instance(cid))
        return True

    def _new_instance(self, cid: str, target: str, by: str, expect: int | None = None,
                      action: str = "target") -> int | None:
        """A new instance n+1 with ``target``: ledger, ``TARGET``, queued flags of the old instance held."""
        with self._instance_lock:
            current = self.store.current_instance(cid)
            if expect is not None and int(expect) != current:
                raise Refused(f"{cid} is on instance {current}, not {expect}; read status and try again")
            n = current + 1
            self.store.set_instance(cid, n, target)
            with self.lock:
                self.instances[cid], self.targets[cid] = n, target
                self.probe[cid] = {"ok": None, "checked_at": None, "fails": 0}
                self._no_target.pop(cid, None)  # a new target: the next launch checks it
                active = self.active if self.active is not None and self.active.challenge == cid else None
            if active is not None:  # the attempt goes on: what it wrote so far is the old instance's, the rest ours
                try:
                    self.gate.rebind(active, n)
                except Exception as error:
                    self._event("gate_error", challenge=cid, attempt_id=active.attempt_id,
                                text=f"intake boundary at instance {n}: {type(error).__name__}: {error}")
        held = self.gate.hold_queued(cid, "stale_instance", before_instance=n)  # an intake since rebind is on n
        workdir = paths.htb_work_dir(self.slug, cid)
        if workdir.is_dir() and not workdir.is_symlink():
            try:
                with self.lock:  # one step with a launch commit: a files-only worker never gets a target (kept in memory)
                    write_target(workdir, "" if self._withholds_target(cid) else target)
            except OSError as error:
                self._event("controller_error", challenge=cid, text=f"TARGET not written: {type(error).__name__}")
        self._event("target_changed", challenge=cid, text=f"{cid}: instance {n}, target {target} ({by})"
                    + (f"; {held} queued flag(s) held as stale" if held else ""), instance_n=n, action=action)
        return n

    def _clear_target(self, cid: str) -> None:
        self._ledger("target_cleared", challenge=cid)
        with self.lock:
            self.targets[cid] = None
            self.probe[cid] = {"ok": None, "checked_at": None, "fails": 0}
        workdir = paths.htb_work_dir(self.slug, cid)
        if workdir.is_dir() and not workdir.is_symlink():
            try:
                write_target(workdir, "")
            except OSError:
                pass

    def _prepare_workdir(self, cid: str, item: dict) -> Path:
        workdir = paths.htb_work_dir(self.slug, cid)
        workdir.parent.mkdir(parents=True, exist_ok=True)
        try:
            workdir.mkdir(mode=0o700)
        except FileExistsError:
            if workdir.is_symlink() or not workdir.is_dir():
                raise RuntimeError(f"{workdir} is not a folder") from None
        copied = self.copied.setdefault(cid, set())
        new = [name for name in item.get("files") or [] if name not in copied]
        for name in new:
            _copy_into(workdir, name, self.store.files_dir(cid) / name)
        if new:
            self._ledger("files_copied", challenge=cid, files=new)
            copied.update(new)
        write_target(workdir, self.targets.get(cid) or "")
        try:
            os.lstat(workdir / "NOTES.md")
        except FileNotFoundError:
            write_in_dir(workdir, "NOTES.md", NOTES_TEMPLATE.format(name=item.get("name") or cid).encode())
        return workdir

    def _import(self, which="all", *, download: bool, add: bool = True, refresh: bool = True,
                learn: bool = True) -> str:
        """HTB's event details → challenges. New ones are added (``add``); every known one gets HTB's container and
        files flags and category id each time (a challenge imported before the real reply keys were known corrects
        itself here), and solves, points and difficulty when ``refresh``. A container or files flag HTB leaves null
        or out is unknown, never "no": the challenge keeps the field in ``htb_unknown`` (the queue skips it as
        ``no_target`` / ``no_files``) and a warning event names it. Category names are learned from team solves
        first (``_learn_from_team_solves``; not with ``learn`` false), then each challenge's category is resolved
        (``_refresh_category``)."""
        event_id = self.store.event.get("htb_event_id")
        if event_id is None:
            raise Refused("the event has no htb_event_id; set it with `settings` (before any challenge exists)")
        details = self.client.details(event_id)
        if learn:
            self._learn_from_team_solves(event_id)
        existing = {str(c.get("htb_id")): c["id"] for c in self.store.challenges() if c.get("htb_id") is not None}
        taken = {c["id"] for c in self.store.challenges()}
        added, refreshed, fetched = [], 0, 0
        for remote in details.challenges:
            if which != "all" and str(remote.htb_id) != str(which):
                continue
            key = str(remote.htb_id)
            difficulty = config.normalise_difficulty(getattr(remote, "difficulty", None))
            if key in existing:
                cid = existing[key]
                fields = {k: getattr(remote, k) for k in ("solves", "points") if getattr(remote, k) is not None}
                if difficulty is not None:
                    fields["htb_difficulty"] = difficulty
                if refresh and fields:
                    self.store.update_challenge(cid, **fields)
                    self._refresh_difficulty(cid)  # an owner override stays first
                    refreshed += 1
                self._refresh_htb_flags(cid, remote)
            elif add:
                base = re.sub(r"[^a-z0-9]+", "-", str(remote.name or "").lower()).strip("-")[:30].strip("-") or "htb"
                suffix = re.sub(r"[^a-z0-9]", "", key.lower())[:8] or secrets.token_hex(2)
                cid = next(c for c in (base, f"{base}-{suffix}", f"htb-{secrets.token_hex(3)}")
                           if c not in taken and ID_RE.fullmatch(c))
                with self.lock:  # the row with its kind facts and team solve: the queue never sees a partial record
                    self.store.add_challenge(cid, category=DEFAULT_CATEGORY, name=remote.name or cid,
                                             description=remote.description or "", htb_id=remote.htb_id, source="htb",
                                             has_container=bool(remote.has_container), points=remote.points,
                                             solves=remote.solves)
                    seen = self._team_htb.get(str(remote.htb_id))  # any import's reply that listed it
                    if seen is not None:
                        self._note_team_solves([remote.htb_id], seen)  # imported already solved: never queued
                    if difficulty is not None:
                        self.store.update_challenge(cid, htb_difficulty=difficulty)
                    self._refresh_difficulty(cid)
                    self._ledger("imported", challenge=cid, htb_id=remote.htb_id, has_files=bool(remote.has_files))
                    self.imported[cid] = {"htb_id": remote.htb_id, "has_files": bool(remote.has_files)}
                    self._refresh_htb_flags(cid, remote, new=True)
                taken.add(cid)
                added.append(cid)
                item = self.store.challenge(cid) or {}
                self._event("imported", challenge=cid, text=f"imported {cid} ({item.get('category')}"
                                                            f"{', container' if remote.has_container else ''})")
            else:
                continue
            if download and self.imported.get(cid, {}).get("has_files") and cid not in self.downloaded:
                self._download(cid)
                fetched += 1
        return f"{len(added)} imported ({', '.join(added) or 'none new'}), {refreshed} refreshed, {fetched} downloaded"

    def _htb_field(self, ours: str) -> str:
        """HTB's name for one of our details fields (mapping.toml), for messages."""
        rows = getattr(getattr(self.client, "mapping", None), "rows", None) or {}
        return (rows.get("details") or {}).get("fields", {}).get(ours, ours)

    def _refresh_htb_flags(self, cid: str, remote, new: bool = False) -> None:
        """HTB's container and files flags, category id and category name (when the reply has one) on the record;
        an unknown flag goes to ``htb_unknown`` (a warning event when it newly is), a known one replaces it."""
        item = self.store.challenge(cid) or {}
        fields, unknown = {}, []
        if remote.has_container is None:
            unknown.append("has_container")
        elif bool(item.get("has_container")) != remote.has_container:
            fields["has_container"] = remote.has_container
        if remote.has_files is None:
            unknown.append("has_files")
        elif bool(self.imported.get(cid, {}).get("has_files")) != remote.has_files:
            self._ledger("imported", challenge=cid, htb_id=remote.htb_id, has_files=remote.has_files)
            with self.lock:
                self.imported[cid] = {"htb_id": remote.htb_id, "has_files": remote.has_files}
        files_only = bool(getattr(remote, "files_only", False))
        if files_only != bool(item.get("files_only")):
            fields["files_only"] = files_only
        category_id = getattr(remote, "category_id", None)
        if category_id is not None and category_id != item.get("category_id"):
            fields["category_id"] = category_id
        if remote.category and remote.category != item.get("htb_category"):
            fields["htb_category"] = remote.category
        before = item.get("htb_unknown") or []
        if unknown != before:
            fields["htb_unknown"] = unknown
        if fields:  # a kind change is serialised with the launch commit and the gate's send reservation
            with self.lock, self.gate.send_lock:
                self.store.update_challenge(cid, **fields)
        for name in unknown:
            if name not in before and not (name == "has_container" and files_only):  # files only: no warning
                text = (f"{cid}: HTB's event details give no usable {self._htb_field(name)}; it is unknown, not \"no\", "
                        f"so {cid} stays out of the queue until HTB says (or set its target)")
                self._event("htb_unknown", challenge=cid, field=name, text=text)
                self._event("htb_error", challenge=cid, field=name, text=text, method="details")
        changed = [k for k in ("has_container",) if k in fields] + (["htb_unknown"] if "htb_unknown" in fields else [])
        if changed and not new:
            self._event("challenge_updated", challenge=cid, text=f"{cid}: HTB's details changed {', '.join(changed)}"
                        + (f" (container {'yes' if fields.get('has_container') else 'no'})"
                           if "has_container" in fields else ""))
        self._refresh_category(cid)

    # ------------------------------------------------------------ categories

    def _fallback_categories(self) -> tuple[dict, frozenset]:
        """mapping.toml's ``[categories]``: id → HTB name, and the verified ids."""
        table = getattr(self.client, "mapping", None)
        if not isinstance(getattr(table, "categories", None), dict):
            table = mapping_mod.load()
        return table.categories, table.verified_categories

    def _learned(self) -> dict:
        data = self.store.read_json(CATEGORIES_FILE) or {}
        return {"ids": dict(data.get("ids") or {}), "challenges": dict(data.get("challenges") or {})}

    def _learn(self, ids: dict, challenges: dict, source: str) -> None:
        """Remember category names HTB's replies gave (``ids``: category id → name; ``challenges``: HTB challenge id
        → name) in ``categories.json`` and resolve every HTB challenge again when something new was learned."""
        with self._category_lock:
            learned = self._learned()
            new = {str(k): str(v) for k, v in ids.items() if v and learned["ids"].get(str(k)) != str(v)}
            new_c = {str(k): str(v) for k, v in challenges.items() if v and learned["challenges"].get(str(k)) != str(v)}
            if not new and not new_c:
                return
            learned["ids"].update(new)
            learned["challenges"].update(new_c)
            self.store.write_json(CATEGORIES_FILE, learned)
        self._event("categories_learned", text=f"category names from HTB's {source}: "
                    + ", ".join(f"{k} = {v}" for k, v in {**new, **new_c}.items())[:200],
                    keep=(*new.values(), *new_c.values()))
        for item in self.store.challenges():
            if item.get("source") == "htb":
                self._refresh_category(item["id"])

    def _note_team_solves(self, htb_ids, seen_at: float | None = None) -> None:
        """HTB's team solves (any reader: the import, the gate's reconcile): a challenge listed for the first time gets a
        ``team_solved`` ledger line {challenge, htb_id, seen_at}, never removed (a stale reply cannot undo a solve), and
        counts as solved from then on (``Gate.is_solved``): the queue skips it, a running turn on it stops."""
        wanted = {str(x) for x in htb_ids}
        self._observe_team_solves(wanted, self.clock() if seen_at is None else seen_at)
        new = []
        for item in self.store.challenges():
            htb_id = item.get("htb_id")
            if htb_id is None or str(htb_id) not in wanted:
                continue
            # under the gate's send lock (the controller's lock first, the established order): a send reserved after
            # this sees the solve; the ledger line comes before the in-memory record, so a failed append is retried
            with self.lock, self.gate.send_lock:
                if item["id"] in self.team_solved:
                    continue
                seen = self._team_htb[str(htb_id)]  # the first reply that listed it, whichever reader got it
                self._ledger("team_solved", challenge=item["id"], htb_id=htb_id, seen_at=seen)
                self.team_solved[item["id"]] = seen
            new.append(item["id"])
        for cid in new:
            self._event("team_solved", challenge=cid, text=f"{cid}: HTB lists it among our team's solves")
            self.gate.supersede_unsent(cid)
            self._on_solved(cid)

    def _observe_team_solves(self, htb_ids, seen_at: float) -> None:
        """Remember when a team solves reply first listed each HTB id (this run): every ``team_solved`` line and every
        reconcile decision uses that first time, and an import that adds the row later records the solve from it."""
        with self.lock:
            for htb_id in htb_ids:
                self._team_htb.setdefault(str(htb_id), seen_at)

    def _learn_from_team_solves(self, event_id):
        """HTB's team solves: when the reply arrived is cached at once (``_observe_team_solves``), then category names
        are learned, then our solves are recorded with that time (``_note_team_solves``)."""
        if not self._can("team_solves"):
            return
        try:
            solved = self.client.team_solves(event_id)
        except HTBError as error:
            if not isinstance(error, ReplyMismatch):  # a mismatch is logged once per text (_note_reply_mismatches)
                self._event("htb_error", text=f"team solves (category names): {error}", method="team_solves")
            return
        seen_at = self.clock()
        self._observe_team_solves(solved, seen_at)  # at once: the rows are recorded after the categories (below)
        ids = dict(getattr(solved, "categories", {}) or {})
        challenges = {}
        for htb_id, (category_id, name) in (getattr(solved, "named", {}) or {}).items():
            if name:
                challenges[htb_id] = name
                if category_id is not None:
                    ids.setdefault(category_id, name)
        self._learn(ids, challenges, "team solves")
        self._note_team_solves(solved, seen_at)  # the rows that exist already, with the time the reply arrived

    def learn_from_all_solves(self, solves: list) -> None:
        """The scoreboard loop's all-solves reply: each solve names its challenge and category; a name that matches
        exactly one of our HTB challenges teaches that challenge's category (and its category id's)."""
        by_name: dict[str, list] = {}
        for item in self.store.challenges():
            if item.get("source") == "htb" and item.get("htb_id") is not None:
                by_name.setdefault(str(item.get("name")), []).append(item)
        ids, challenges = {}, {}
        for solve in solves or []:
            if not isinstance(solve, dict) or not solve.get("challenge_category"):
                continue
            matches = by_name.get(str(solve.get("challenge_name")), [])
            if len(matches) == 1:
                challenges[matches[0]["htb_id"]] = solve["challenge_category"]
                if matches[0].get("category_id") is not None:
                    ids.setdefault(matches[0]["category_id"], solve["challenge_category"])
        self._learn(ids, challenges, "all solves")

    def _category(self, item: dict) -> tuple[str, str]:
        """``(category, source)`` of an HTB challenge: the owner's ``category``, else a name HTB's replies gave for
        the challenge or for its category id (``htb``), else mapping.toml's fallback for the id (``fallback``), else
        misc (``unknown``; a warning event names the id, once per id per controller run)."""
        owner = self.category_owner.get(item.get("id"))
        if owner:
            return owner, "owner"
        learned = self._learned()
        htb_id, category_id = item.get("htb_id"), item.get("category_id")
        name = (learned["challenges"].get(str(htb_id)) or
                (learned["ids"].get(str(category_id)) if category_id is not None else None) or item.get("htb_category"))
        if name:
            return normalise_category(name), "htb"
        names, _verified = self._fallback_categories()
        if category_id is not None and category_id in names:
            return normalise_category(names[category_id]), "fallback"
        if category_id not in self._category_warned:
            self._category_warned.add(category_id)
            self._event("category_unknown", challenge=item.get("id"),
                        text=f"{item.get('id')}: HTB category id {category_id} has no known name; it runs as "
                             f"{DEFAULT_CATEGORY} (set it with `category`)")
        return DEFAULT_CATEGORY, "unknown"

    def _refresh_category(self, cid: str) -> tuple[str, str] | None:
        """Write the record's ``category``/``category_source`` when the resolution differs: always for the owner's
        override or a record never resolved, otherwise only while the challenge is not solved (event
        ``category_changed``). Manual challenges keep the category they were added with."""
        item = self.store.challenge(cid)
        if item is None or item.get("source") != "htb":
            return None
        category, source = self._category(item)
        old, old_source = item.get("category"), item.get("category_source")
        if (old, old_source) == (category, source):
            return category, source
        if old_source is not None and source != "owner" and old_source != "owner" and self.gate.is_solved(cid):
            return old, old_source
        self.store.update_challenge(cid, category=category, category_source=source)
        if old != category:
            self._event("category_changed", challenge=cid, text=f"{cid}: category {old} → {category} ({source})",
                        keep=(old, category), category=category, source=source)
        return category, source

    # ------------------------------------------------------------ difficulty, box, parallel mode

    def _difficulty(self, item: dict) -> tuple[str, str]:
        """``(difficulty, source)``: the owner's override, else ``config.resolve_difficulty`` (HTB's field, points,
        solves, the default)."""
        owner = self.difficulty_owner.get(item.get("id"))
        if owner in config.DIFFICULTIES:
            return owner, "owner"
        return config.resolve_difficulty(self.settings.queue, item.get("htb_difficulty"), item.get("points"),
                                         item.get("solves"))

    def _refresh_difficulty(self, cid: str) -> tuple[str, str] | None:
        """Write the challenge record's ``difficulty``/``difficulty_source`` when they changed; the resolution."""
        item = self.store.challenge(cid)
        if item is None:
            return None
        resolved = self._difficulty(item)
        if (item.get("difficulty"), item.get("difficulty_source")) != resolved:
            self.store.update_challenge(cid, difficulty=resolved[0], difficulty_source=resolved[1])
        return resolved

    def _parallel_for(self, item: dict, agent: str | None) -> bool:
        """Helpers for an attempt of the challenge on ``agent``: Codex lanes only; the owner's on/off, else (auto) the
        rule: ``queue.helpers`` and the challenge's category not in ``queue.helpers_off``."""
        if agent != "codex":
            return False
        mode = self.parallel_mode.get(item.get("id"), "auto")
        if mode != "auto":
            return mode == "on"
        queue = self.settings.queue
        return queue.helpers and normalise_category(item.get("category")) not in queue.helpers_off

    def _next_parallel(self, item: dict, now: float) -> bool:
        """Whether the challenge's next attempt would have helpers (the first free lane of its next turn)."""
        lane = next((x for x in self._rotation(item, self.turns.get(item["id"], 0))
                     if x in self.settings.lanes and not self._limited(self._agent(x), now)), None)
        return self._parallel_for(item, self._agent(lane) if lane else None)

    def _set_deadline_live(self, turn: Turn) -> None:
        live = self.live.get(turn.challenge)
        if live is not None and turn.last_attempt and live.get("attempt_id") == turn.last_attempt:
            live["attempt_deadline_at"] = turn.deadline

    def _box_over(self, turn: Turn, attempt_id: str) -> bool:
        """At or after the turn's box deadline: True (the attempt ends, ``time_box``) unless the turn has an extension
        left and the attempt showed progress in the last ``progress_window_s`` (``_recent_progress``); then the box
        grows by ``extend_s`` (a ``box_extended`` line, written first, and event) and False."""
        now = self.clock()
        queue = self.settings.queue
        with self.lock:
            if now < turn.deadline:
                return False
            active = self.active
            if (active is None or active.attempt_id != attempt_id or self.current is not turn
                    or attempt_id in self._stops):
                return True  # a finished, replaced or stopping attempt (a late callback) is never extended
            if turn.extensions >= queue.max_extensions or not self._recent_progress(turn, now):
                return True
            added = queue.extend_s
            deadline = turn.deadline + added
            until = self._worker_until.get(attempt_id)
            if until is not None and deadline > until:
                return True  # past the worker's own launch limit: its timer would end it first
            self._ledger("box_extended", challenge=turn.challenge, turn_n=turn.turn_n, by="progress", added_s=added,
                         extensions=turn.extensions + 1, deadline_at=deadline, attempt_id=attempt_id)
            turn.granted_s += added
            turn.extensions += 1
            self._set_deadline_live(turn)
            n = turn.extensions
        self._event("box_extended", challenge=turn.challenge, attempt_id=attempt_id,
                    text=f"{turn.challenge}: progress in the last {queue.progress_window_s}s; time box extended by "
                         f"{added}s (extension {n} of {queue.max_extensions})",
                    by="progress", added_s=added, extensions=n, deadline_at=deadline)
        return False

    # ------------------------------------------------------------ turns and attempts

    def _launch_problem(self, cid: str, reason: str) -> str | None:
        """Why a turn of ``cid`` must not start now (checked before preparing it and again before committing it):
        stopping, blocked, the event ended, solved, on hold; a queue turn also needs the queue running and the challenge
        still eligible. ``None`` = go on."""
        settings, now = self.settings, self.clock()
        if self._stopping.is_set():
            return "the controller is stopping"
        if self.blocked:
            return self.blocked
        if settings.ends_at is not None and now >= settings.ends_at:
            return "the event has ended (ends_at)"
        if self.gate.is_solved(cid):
            return "it is solved"
        if self.gate.wrong_count(cid) >= settings.wrong_cap:
            return "it is on hold"
        if cid in self.held:
            return "the owner holds it (`unhold` it first)"
        if self._gated(cid):
            return "Sapper waits for the owner's start (`queue resume`)"
        if reason in ("queue", "pin"):
            if self.paused or not settings.queue.enabled or self._preflight_hold:
                return "the queue is paused"
            row = self._rows(now).get(cid)
            skip = row["skip_reason"] if row is not None else "the challenge is gone"
            if skip:
                return f"it is no longer eligible ({skip})"
        return None

    def _reach(self, target: str | None, ended=None) -> str | None:
        """None once the target's first port accepts a TCP connection (``_connect``), tried every ``REACH_EVERY_S``
        for at most ``REACH_WAIT_S``; else why not. ``ended()`` may give a reason to stop trying early."""
        if not (target or "").strip():
            return "TARGET is empty"
        endpoint = host_port(target)
        if endpoint is None:
            return "TARGET names no TCP endpoint (host:port)"
        deadline = time.monotonic() + REACH_WAIT_S
        while not _connect(endpoint, self.probe_timeout_s):
            if why := (ended() if ended is not None else None) or (
                    "the controller is stopping" if self._stopping.is_set() else None):
                return why
            left = deadline - time.monotonic()
            if left <= 0:
                return f"{endpoint[0]}:{endpoint[1]} accepted no TCP connection within {REACH_WAIT_S:g}s"
            self._stopping.wait(min(REACH_EVERY_S, left))
        return None

    def _launch_target(self, cid: str, needs: bool | None = None, target: str | None = None) -> str | None:
        """Why no worker may start on ``cid`` now for want of a target (None = go on): a challenge that has an instance
        (or whose kind is unknown) needs a non-empty target that accepts a TCP connection (``_reach``), whoever set it
        (a container start or the owner's ``target``). ``needs`` and ``target`` given: the kind and target captured by
        the caller (the attempt's launch check), never read again here."""
        if needs is None:
            if not self._needs_target(cid):
                return None
            return self._reach(self.targets.get(cid))
        return self._reach(target) if needs else None  # the captured target only (None: no target was set)

    def _target_file(self, cid: str) -> str | None:
        """The work folder's ``TARGET``, stripped (as ``write_target`` writes it); None when it cannot be read (no
        link is followed: the folder is worker-writable)."""
        try:
            fd = os.open(paths.htb_work_dir(self.slug, cid) / "TARGET", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                return os.read(fd, 4096).decode().strip()
            finally:
                os.close(fd)
        except (OSError, UnicodeDecodeError):
            return None

    def _kind_info(self, cid: str, item: dict | None = None) -> tuple[str | None, str | None]:
        """``(kind, source)``: the owner's ``kind`` (``owner``), else files only inferred from HTB's reply (``inferred``:
        hasDocker explicitly null, hasMachine empty, a file name), else HTB's container flag (``htb``: 1 → instance,
        0 → files), else ``(None, None)`` (unknown: the challenge waits for HTB or the owner)."""
        item = item if item is not None else (self.store.challenge(cid) or {})
        if cid in self.kind_owner:
            return self.kind_owner[cid], "owner"
        if item.get("files_only"):
            return "files", "inferred"
        if "has_container" in (item.get("htb_unknown") or []):
            return None, None
        return ("instance" if item.get("has_container") else "files"), "htb"

    def _kind(self, cid: str, item: dict | None = None) -> str | None:
        return self._kind_info(cid, item)[0]

    def _withholds_target(self, cid: str) -> bool:
        """Files only by the owner's word or by inference: the worker gets no target, even one kept in memory. (A
        challenge HTB or the owner's `add` says has no container may still have a target the worker uses, as before.)"""
        kind, source = self._kind_info(cid)
        return kind == "files" and source in ("owner", "inferred")

    def _needs_target(self, cid: str) -> bool:
        """The challenge has an instance, or its kind is unknown (``_kind``)."""
        return self._kind(cid) != "files"

    def _no_target_alert(self, cid: str, why: str) -> None:
        """No worker for want of a reachable target: the alert (``skip_reason`` ``no_target`` while it lasts and an
        ``htb_error``), and the preparation backoff, so the queue moves on to the next challenge."""
        with self.lock:
            self._no_target[cid] = why
        self._backoff[("target", cid)] = self.clock() + PREP_BACKOFF_S
        self._event("htb_error", challenge=cid, text=f"{cid}: no worker started: {why}; the queue moves on",
                    method="target")

    def _skipped(self, cid: str, reason: str, problem: str) -> None:
        self._event("turn_skipped", challenge=cid, text=f"{cid} not started ({reason}): {problem}", reason=reason)

    def _run_turn(self, challenge: str, reason: str, lane: str | None = None, note: str | None = None,
                  attempt_id: str | None = None, resume: Turn | None = None, replaces: Turn | None = None) -> None:
        cid = challenge
        if replaces is not None:  # the owner started the challenge whose recovered turn waited for the start gate
            self._end_turn(replaces, "controller_restart", text="not resumed: the owner started a new turn")
        with self.lock:
            reused, self._reuse = self._reuse == cid, None  # its container outlived its previous turn (_end_turn)
        item = self.store.challenge(cid)
        if item is None:
            return
        if resume is None:
            if problem := self._launch_problem(cid, reason):
                if reused:
                    self._release_container(cid, "queue")
                self._skipped(cid, reason, problem)
                return
            with self.lock:
                had_container = bool(self.container_running.get(cid)) and not reused
            if not self._prepare(cid, item):
                if reused:
                    self._release_container(cid, "queue")
                return
            if problem := self._launch_problem(cid, reason):  # a solve, hold, pause or deadline during preparation
                if not had_container:
                    self._release_container(cid, "queue")
                self._skipped(cid, reason, problem)
                return
            if why := self._launch_target(cid):  # no blind worker: before the turn starts (not a used turn)
                self._no_target_alert(cid, why)
                with self.lock:
                    owners = self.container_by.get(cid) == "owner"
                if not owners:
                    self._release_container(cid, "queue")
                return
            difficulty, difficulty_source = self._refresh_difficulty(cid) or (self.settings.queue.default_difficulty,
                                                                              "default")
            item = self.store.challenge(cid)
            unpin = False
            with self.lock:
                k = self.turns.get(cid, 0)
                order = self._rotation(item, k)
                if lane:
                    order = [lane] + [x for x in order if x != lane]
                turn = Turn(cid, k, self.clock(), self.settings.queue.box_for(difficulty), order, hint=note,
                            difficulty=difficulty, category=item.get("category"))
                self.turns[cid] = k + 1
                self.current = turn
                if self.pinned == cid:
                    self.pinned, unpin = None, True
            if unpin:
                self._ledger("queue", action="unpin", challenge=cid)
            self._ledger("turn_started", challenge=cid, turn_n=k, box_start=turn.box_start, box_s=turn.box_s,
                         lanes=order, reason=reason, difficulty=difficulty, difficulty_source=difficulty_source,
                         deadline_at=turn.deadline, container_reused=reused, category=turn.category)
            self._event("turn_started", challenge=cid, text=f"turn {k + 1} of {cid} ({reason}); time box "
                                                            f"{turn.box_s}s ({difficulty}); lanes "
                                                            f"{', '.join(map(self._show, order))}"
                                                            + ("; same container" if reused else ""),
                        turn_n=k, box_s=turn.box_s, difficulty=difficulty)
            first = lane or self._next_lane(turn)
            why = f"the previous turn on this challenge ended ({self.last_end.get(cid)})" if k else None
            attempt_reason = "start" if reason == "start" else "queue"
            pre_id = attempt_id
        else:
            turn = resume
            with self.lock:
                self.current, self.busy = turn, cid
            if self._stopping.is_set():
                return  # stays open for the next start
            if problem := self._launch_problem(cid, "resume"):
                self._end_turn(turn, "controller_restart", text=f"not resumed: {problem}")
                return
            if not self._prepare(cid, item):  # a container stopped at shutdown: a new instance
                if self._stopping.is_set():
                    return  # a shutdown during the preparation: the turn stays open for the next start
                self._end_turn(turn, "controller_restart", text="not resumed: its files or container could not be "
                                                                "prepared")
                return
            first, attempt_reason, why, pre_id = turn.plan or (self._next_lane(turn), "resume", None, None)
        if self.settings.queue.prepare_next and not self._prepare_off and self._can("details"):
            self._spawn(self._prepare_next, turn, name="htb-prepare-next")
        if first is None:
            if self._all_blocked(cid, turn):  # every vendor of the chain is blocked on it: the owner decides
                self._end_turn(turn, "provider_block", needs_owner=True, text="every vendor of the chain is blocked")
                self._hold_internal(cid, "provider_block")
                return
            self._end_turn(turn, "chain_exhausted", text="no lane of the chain is free (cooldowns)")
            return
        lane = first
        while True:
            if self._stopping.is_set():
                self._park(turn)
                return  # the turn stays open for auto_resume
            if turn.deadline - self.clock() < 1:
                self._end_turn(turn, "timeout", may_keep=True)
                return
            decision = self._attempt(turn, lane, attempt_reason, why, pre_id)
            if decision[0] == "stay":
                self._park(turn)
                return
            if decision[0] == "end":
                self._end_turn(turn, decision[1], needs_owner=decision[2], may_keep=True)
                return
            _, lane, attempt_reason, why, pre_id = decision

    def _park(self, turn: Turn) -> None:
        """A shutdown leaves the turn open (``auto_resume``) and stops its container; a resume starts a new one."""
        self._release_container(turn.challenge, "shutdown")

    def _facts(self, cid: str, record: dict, stop: str | None) -> dict:
        """Everything the decision needs, as written in ``attempt_ended`` (so a restart can rebuild it)."""
        result = record.get("result") or {}
        end_reason = result.get("end_reason") or ("error" if record.get("runner_error") else None)
        refused = result.get("refused")
        limited = self.clock() + float(reset_wait_s(record)) if end_reason == "rate_limited" else None
        return {"end_reason": end_reason, "refused": refused, "runner_error": bool(record.get("runner_error")),
                "stop": stop, "solved_by_gate": self.gate.is_solved(cid),
                "on_hold": self.gate.wrong_count(cid) >= self.settings.wrong_cap, "limited_until": limited,
                "error_category": self._error_category(record, end_reason, refused),
                "provider_block": self._provider_block(record)}

    @staticmethod
    def _provider_block(record: dict) -> bool:
        """The vendor's safety system ended the session (``PROVIDER_BLOCK_RE`` in the adapter's error), Plan 013 B2."""
        return bool(PROVIDER_BLOCK_RE.search(str((record.get("result") or {}).get("error") or "")))

    @staticmethod
    def _error_category(record: dict, end_reason, refused) -> str | None:
        """One of ``ERROR_CATEGORIES`` for an attempt that did not end normally, else None: the runner's own failure,
        a usage limit, a refusal by the vendor (``provider_block``), the worker process dying or raising
        (``worker_crash``, recognised by our adapters' own wording), else an error the vendor returned."""
        if record.get("runner_error"):
            return "runner_error"
        if end_reason == "rate_limited":
            return "usage_limit"
        if refused == "vendor" or PROVIDER_BLOCK_RE.search(str((record.get("result") or {}).get("error") or "")):
            return "provider_block"  # a vendor's refusal signal (a "suspected" decline is a guess: vendor_error)
        if end_reason == "error" or refused:
            error = str((record.get("result") or {}).get("error") or "")
            return "worker_crash" if CRASH_RE.search(error) else "vendor_error"
        return None

    def _decide(self, turn: Turn, lane: str, record: dict, stop: str | None) -> tuple:
        """The precedence list (module docstring) over the controller's own record of the attempt:
        ``("end", reason, needs_owner)``, ``("next", lane, attempt_reason, why, attempt_id)`` or ``("stay",)`` (a
        shutdown: the turn stays open). Its effects (cooldown, retry) are applied."""
        facts = self._facts(turn.challenge, record, stop)
        decision, notes = self._choose(turn, lane, facts)
        self._apply(turn, lane, facts, decision, notes, record.get("attempt_id"))
        return decision

    def _choose(self, turn: Turn, lane: str, facts: dict) -> tuple[tuple, list]:
        """The decision without its effects, and the events to log with it."""
        cid, settings = turn.challenge, self.settings
        end_reason, refused, stop = facts["end_reason"], facts["refused"], facts["stop"]
        agent, shown = self._agent(lane), self._show(lane)
        notes: list = []
        if facts["limited_until"] is not None:
            notes.append(("rate_limited", {"text": f"{agent} usage limit on {shown}; its lanes wait until it resets",
                                           "limited_until": facts["limited_until"]}))
        if self.gate.is_solved(cid):
            return ("end", "solved", False), notes
        if stop == "shutdown":
            return ("stay",), notes
        with self.lock:
            nxt = self._next if self._next is not None and self._next["challenge"] == cid else None
            if nxt is not None:
                self._next = None
        if nxt is not None:
            turn.hint = nxt["note"] or turn.hint
            why = None if nxt["kind"] == "parallel" else f"the operator's {nxt['kind']}"  # parallel: _attempt says
            return ("next", nxt["lane"], nxt["kind"], why, nxt["attempt_id"]), notes
        if stop == "owner_stopped":
            return ("end", "owner_stopped", False), notes
        if stop == "halt":
            return ("end", "halted", False), notes
        if stop == "held":
            return ("end", "held", False), notes
        if stop == "on_hold" or self.gate.wrong_count(cid) >= settings.wrong_cap:
            return ("end", "on_hold", False), notes
        if stop == "event_ended":
            return ("end", "event_ended", False), notes
        if stop in ("timeout", "time_box"):
            return ("end", "timeout", False), notes
        if stop == "callback_error":
            return ("end", "error", True), notes
        if stop == "no_target":  # no worker ran: no reachable target (alerted in _attempt); the queue moves on
            return ("end", "no_target", False), notes
        if end_reason == "rate_limited":
            if not settings.auto_failover:
                return ("end", "rate_limited", False), notes
            return self._failover(turn, lane, "rate_limited", f"{shown} hit its vendor's usage limit", notes, agent)
        if facts.get("provider_block"):  # Plan 013 B2: the vendor is off this challenge at once (no retry)
            mode = settings.queue.block_failover
            notes.append(("provider_block", {"text": f"{shown}: the vendor's safeguards blocked the session; {agent} "
                                                     f"is off this challenge (block_failover {mode})",
                                             "block_failover": mode}))
            target = None if mode == "ask" else self._next_lane(turn, skip_agent=agent)
            if target is None and (mode == "ask" or self._all_blocked(cid, turn, also=agent)):
                return ("end", "provider_block", True), notes  # ask, or every vendor blocked: the owner decides (held)
            if target is None:  # other vendors are only cooling down or tried in this turn: the queue goes on
                return ("end", "chain_exhausted", False), notes
            notes.append(("failover", {"text": f"{shown} was blocked; starting {self._show(target)}",
                                       "from_lane": lane, "to_lane": target, "from_display": shown,
                                       "to_display": self._show(target), "reason": "provider_block"}))
            return ("next", target, "failover", f"{shown} was blocked by its vendor's safeguards", None), notes
        if refused in ("vendor", "suspected") and end_reason in ("finished", "error"):
            notes.append(("refusal", {"text": f"{shown}: refused ({refused}), ended {end_reason}", "refused": refused}))
            if not settings.auto_failover:
                return ("end", f"refused:{refused}", False), notes
            if lane not in turn.retried:
                notes.append(("retry", {"text": f"{shown} refused; one fresh session on it", "from_lane": lane,
                                        "to_lane": lane, "from_display": shown, "to_display": shown,
                                        "reason": f"refused_{refused}"}))
                return ("next", lane, "retry", "the previous session on this lane was refused; this is a fresh one",
                        None), notes
            if refused == "vendor" and settings.queue.block_failover == "ask":  # the same rule as a provider block
                return ("end", "provider_block", True), notes
            decision, notes = self._failover(turn, lane, f"refused_{refused}", f"{shown} refused twice", notes,
                                             skip_agent=agent if refused == "vendor" else None)
            if decision[0] == "end" and refused == "vendor" and self._all_blocked(cid, turn, also=agent):
                return ("end", "provider_block", True), notes  # every vendor of the chain is blocked: held for the owner
            return decision, notes
        if end_reason == "timeout":
            return ("end", "timeout", False), notes
        if end_reason in ("error", None) or facts["runner_error"]:
            return ("end", "error", True), notes
        if end_reason == "finished" and not refused and stop is None:
            return self._continue(turn, lane, notes)
        return ("end", "finished", False), notes

    def _continue_allowed(self, turn: Turn) -> bool:
        """Rule 7's preconditions: continues are on, the owner has not stopped the challenge and enough box is left."""
        queue = self.settings.queue
        return (queue.max_continues > 0 and turn.challenge not in self.owner_stopped
                and turn.deadline - self.clock() >= max(1, queue.continue_min_left_s))

    def _continue(self, turn: Turn, lane: str, notes: list) -> tuple[tuple, list]:
        """Rule 7: a worker that ended its session without a correct flag gets a fresh session on the same lane (a
        ``continue``) while the lane has continues left in this turn, else the next lane; else the turn ends
        ``finished`` (an owner stop that landed after the worker ended: ``owner_stopped``)."""
        if turn.challenge in self.owner_stopped:  # a stop that landed after the worker ended: the owner's stop wins
            return ("end", "owner_stopped", False), notes
        if self._gated(turn.challenge):  # so does a halt or a hold
            return ("end", "halted", False), notes
        if turn.challenge in self.held:
            return ("end", "held", False), notes
        if not self._continue_allowed(turn) or self._unjudged(turn.challenge, turn.last_attempt):
            # flags still unjudged: the wait ended for too little box (``_await_verdicts``); a box grown since (an
            # owner `difficulty`) does not start a continue that would race their verdicts
            return ("end", "finished", False), notes
        used, most = turn.continues.get(lane, 0), self.settings.queue.max_continues
        shown = self._show(lane)
        if used < most:
            notes.append(("continue", {"text": f"{shown} stopped without a correct flag; fresh session {used + 1} of "
                                               f"{most} on it", "from_lane": lane, "to_lane": lane,
                                       "from_display": shown, "to_display": shown,
                                       "reason": "finished_unsolved", "continues": used + 1}))
            return ("next", lane, "continue", CONTINUE_WHY, None), notes
        if not self.settings.auto_failover:
            return ("end", "finished", False), notes
        decision, notes = self._failover(turn, lane, "finished_unsolved",
                                         f"{shown} stopped without a correct flag {used + 1} times", notes)
        return (("end", "finished", False) if decision[0] == "end" else decision), notes

    def _settle_stop(self, cid: str, attempt_id: str) -> None:
        """Before an owner stop (``stop``, ``halt``, ``hold``) is decided: wait at most ``STOP_SETTLE_S`` while a flag
        of the attempt is on its way (``queued``, ``sending``, or ``unknown`` and being reconciled; after a ``halt``
        nothing is queued: the gate holds it), so a stop that raced a correct flag ends the turn ``solved`` (``_choose``
        asks the gate first)."""
        deadline = time.monotonic() + STOP_SETTLE_S
        while (not self._stopping.is_set() and not self.gate.is_solved(cid) and time.monotonic() < deadline
               and any(r.get("attempt_id") == attempt_id and r["status"] in ("queued", "sending", "unknown")
                       for r in self.gate.flags(cid))):
            self._stopping.wait(0.1)

    def _unjudged(self, cid: str, attempt_id: str | None) -> bool:
        """Whether a flag the attempt handed in still awaits its verdict (queued, sending or unknown)."""
        return attempt_id is not None and any(r.get("attempt_id") == attempt_id and r["status"] in PENDING_FLAGS
                                              for r in self.gate.flags(cid))

    def _await_verdicts(self, turn: Turn, attempt: Attempt) -> str | None:
        """Before rule 7 decides: wait until the gate has answered every flag this attempt handed in that is still
        queued, sending or unknown (a held flag is not waited for). The wait ends early at a solve, a hold, an owner
        stop, hint or switch, the shutdown, the event's end or when too little of the box is left for a continue (an
        owner `extend` accepted before that check counts; flags left unjudged mean no continue: ``_continue``). Until
        then the attempt is still the turn's (``_running_on``): the owner's stop, hint, switch and extend name it.
        Returns why it stops after all (``_stop_reason``; a shutdown first), for the decision: what the wait saw."""
        cid, attempt_id = turn.challenge, attempt.attempt_id
        with self.lock:
            self._awaiting = attempt
        requested = None
        try:
            while True:
                # The exit check and the wait's end are one step under the lock: an owner request (an `extend` that
                # restores enough box) lands before the check, which sees it, or after, refused (nothing runs).
                with self.lock:
                    owner_next = self._next is not None and self._next["challenge"] == cid
                    if (not self._unjudged(cid, attempt_id) or owner_next
                            or self._stop_reason(attempt_id, cid, turn.deadline) or not self._continue_allowed(turn)):
                        self._awaiting = None
                        requested = self._stops.pop(attempt_id, None)
                        break
                self._stopping.wait(min(self.poll_s, 0.25))
        finally:
            with self.lock:
                if self._awaiting is attempt:  # an error ended the wait
                    self._awaiting = None
                    requested = self._stops.pop(attempt_id, None)
        if self._stopping.is_set():  # the shutdown wins over a hint or switch it cleared (as for a running worker)
            return "shutdown"
        return requested or self._stop_reason(attempt_id, cid, turn.deadline)

    def _failover(self, turn: Turn, lane: str, reason: str, why: str, notes: list,
                  skip_agent: str | None = None) -> tuple[tuple, list]:
        target = self._next_lane(turn, skip_agent)
        if target is None:
            return ("end", "chain_exhausted", False), notes
        notes.append(("failover", {"text": f"{why}; starting {self._show(target)}", "from_lane": lane,
                                   "to_lane": target, "from_display": self._show(lane),
                                   "to_display": self._show(target), "reason": reason}))
        return ("next", target, "failover", why, None), notes

    @staticmethod
    def _decision_line(decision: tuple) -> dict:
        if decision[0] == "end":
            return {"action": "end", "reason": decision[1], "needs_owner": decision[2]}
        if decision[0] == "next":
            return {"action": "next", "lane": decision[1], "attempt_reason": decision[2], "why": decision[3],
                    "attempt_id": decision[4]}
        return {"action": "interrupted"}

    def _apply(self, turn: Turn, lane: str, facts: dict, decision: tuple, notes: list, attempt_id) -> None:
        """A decision's effects, after its ``attempt_ended`` line (which already holds them for a restart)."""
        cid, agent = turn.challenge, self._agent(lane)
        until = facts["limited_until"]
        if until is not None:
            self._ledger("cooldown", agent=agent, until=until, challenge=cid)
            with self.lock:
                self.cooldowns[agent] = {"until": until, "since": self.clock(), "challenge": cid}
        blocks = facts["blocks_vendor"] if "blocks_vendor" in facts else self._blocks_vendor(turn, lane, facts)
        if blocks:  # B2: never back to this vendor on this challenge (the value written in attempt_ended)
            with self.lock:
                new = agent not in self.vendor_blocked.setdefault(cid, set())
                self.vendor_blocked[cid].add(agent)
            if new:
                self._ledger("vendor_blocked", challenge=cid, agent=agent, turn_n=turn.turn_n,
                             reason="provider_block" if facts.get("provider_block") else "refused_twice")
        if decision[0] == "end" and decision[1] == "provider_block":
            self._hold_internal(cid, "provider_block")
        if decision[0] == "next" and decision[2] == "retry":
            self._ledger("retry_used", challenge=cid, lane=lane, turn_n=turn.turn_n)
            turn.retried.add(lane)
        if decision[0] == "next" and decision[2] == "continue":
            self._ledger("continue_used", challenge=cid, lane=lane, turn_n=turn.turn_n)
            turn.continues[lane] = turn.continues.get(lane, 0) + 1
        for kind, data in notes:
            self._event(kind, challenge=cid, attempt_id=attempt_id, lane=lane, **data)

    def _keeps_container(self, cid: str, reason: str) -> bool:
        """At the end of a driver turn: the queue would pick this same challenge next (nothing else waits, so its next
        turn starts at once), so its running container is kept for that turn."""
        if reason in ("solved", "on_hold", "owner_stopped", "event_ended", "halted", "held", "provider_block") or \
                self._stopping.is_set():
            return False
        settings, now = self.settings, self.clock()
        with self.lock:
            if (self._pending_start is not None or self.paused or not settings.queue.enabled
                    or not self.container_running.get(cid) or not self.targets.get(cid)):
                return False
        if settings.ends_at is not None and now >= settings.ends_at:
            return False
        order = self._order(self._rows(now))
        return bool(order) and order[0] == cid

    def _end_turn(self, turn: Turn, reason: str, needs_owner: bool = False, text: str = "",
                  may_keep: bool = False) -> None:
        cid = turn.challenge
        # the container first: while the turn is open in the ledger its cleanup is pending (a restart closes the turn
        # and stops the container then). Kept (``may_keep``, the driver's own turns) when the same challenge runs next:
        # the driver stops it if the queue then picks something else (``_settle_kept``), recovery after a crash.
        keep = may_keep and self._keeps_container(cid, reason)
        with self.lock:  # a prepared container runs beside it (HTB runs two): the next turn need not wait for the stop
            early = not keep and reason == "solved" and bool(self.container_running.get(self._prepared or ""))
        if early:  # (a crash before it ends: recovery stops it, as for any container with no open turn)
            self._spawn(self._release_container, cid, "queue", name="htb-stop-solved")
        elif not keep:
            self._release_container(cid, "queue")
        self._ledger("turn_ended", challenge=cid, turn_n=turn.turn_n, reason=reason,
                     **({"container_kept": True} if keep else {}))
        with self.lock:
            self.last_end[cid] = reason
            if reason == "timeout":
                self._ran_out = True
            if self.current is turn:
                self.current = None
            if self._next is not None and self._next["challenge"] == cid:
                self._next = None  # a hint or switch the turn's end overtook
            if keep:
                self._kept = cid
        self._event("turn_ended", challenge=cid, text=f"turn {turn.turn_n + 1} of {cid} ended: {reason}"
                    + (f" ({text})" if text else "") + ("; nothing else waits: its container stays for its next turn"
                                                        if keep else ""), turn_n=turn.turn_n, reason=reason)
        if needs_owner:
            self._event("needs_owner", challenge=cid, text=f"{cid}: the attempt ended in an error; the queue moves on")

    def _note(self, cid: str, n: int, why: str | None, hint: str | None) -> str | None:
        parts = []
        if hint:
            parts.append(f"Operator's note: {hint.strip()}")
            parts.append("Act on the operator's note first; do not redo analysis NOTES.md already records.")  # B4
        if why:
            parts.append(f"Why this attempt: {why}.")
        if n > 1:
            parts.append(f"This is attempt {n} on this challenge; read NOTES.md first.")
        bad = [r["value"] for r in self.gate.flags(challenge=cid)
               if r["status"] in ("incorrect", "owner_bad") or (r["status"] == "rejected"
                                                                 and r.get("reason") in ("decoy", "sanity"))]
        if bad:
            parts.append("Flags already found wrong or rejected for this challenge (do not submit them again): "
                         + ", ".join(str(v)[:200] for v in bad[:20]))
        return "\n".join(parts) if parts else None

    def _stop_reason(self, attempt_id: str, cid: str, deadline: float | None = None,
                     turn: Turn | None = None) -> str | None:
        """Why the attempt must stop now, or None. With ``turn`` (the running attempt's stop callback): ``time_box``
        at the turn's current box deadline, after any extension it earns (``_box_over``). With only ``deadline``:
        ``timeout`` ``TURN_GRACE_S`` after it."""
        with self.lock:
            requested = self._stops.get(attempt_id)
        if requested:
            return requested
        if self._stopping.is_set():
            return "shutdown"
        if cid in self.owner_stopped:  # a `stop` that landed between two attempts of the turn
            return "owner_stopped"
        if self._gated(cid):  # a `halt` (or the start gate) that landed between two attempts of the turn
            return "halt"
        if cid in self.held:
            return "held"
        if self.gate.is_solved(cid):
            return "solved"
        if self.gate.wrong_count(cid) >= self.settings.wrong_cap:
            return "on_hold"
        now = self.clock()
        ends_at = self.settings.ends_at
        if ends_at is not None and now >= ends_at:
            return "event_ended"
        if turn is not None:
            return "time_box" if self._box_over(turn, attempt_id) else None
        if deadline is not None and now >= deadline + TURN_GRACE_S:
            return "timeout"  # the turn's box is over, whatever the runner's own timer says
        return None

    def _deadline_stop(self, attempt_id: str, cid: str, turn: Turn) -> str | None:
        """The running attempt's stop callback (the runner polls it): ``_stop_reason`` with the turn. It never raises:
        a failure stops the attempt (``callback_error``: a ``controller_error`` event; the turn ends as an error). A
        reason returned for the attempt running now is latched in ``_stops`` (it is stopping: no extension from then)."""
        try:
            reason = self._stop_reason(attempt_id, cid, turn=turn)
        except Exception as error:
            reason = "callback_error"
            try:
                self._event("controller_error", challenge=cid, attempt_id=attempt_id,
                            text=f"{cid}: the time-box check failed ({type(error).__name__}: {error}); the attempt is "
                                 f"stopped", error_type=type(error).__name__)
            except Exception:
                pass
        if reason:
            with self.lock:
                if self.active is not None and self.active.attempt_id == attempt_id:
                    self._stops.setdefault(attempt_id, reason)
        return reason

    def _attempt(self, turn: Turn, lane_name: str, reason: str, why: str | None,
                 attempt_id: str | None) -> tuple:
        """One attempt of the turn; its decision (``_decide``), written in its ``attempt_ended`` line first.

        The worker's launch limit (its adapter's timer; the runner's backstop is 15 s later) is what is left of the box
        + every progress extension the turn may still earn (``extend_s`` each) + ``OWNER_HEADROOM_S`` (one maximal owner
        ``extend``), and never more than the time left until ``ends_at`` when that is set. So a worker whose stop
        callback no longer works still ends within the box + its extensions + 4 h. No extension moves the box past
        that limit (``_box_over``, ``_op_extend``); an owner ``difficulty`` that raises the running base past it is cut
        there by the worker's own timer (``timeout``)."""
        cid, settings = turn.challenge, self.settings
        item = self.store.challenge(cid)
        if turn.category:  # an owner `category` during the turn applies from the next turn
            item = {**item, "category": turn.category}
        lane = settings.lane(lane_name)
        agent = lane["agent"]
        attempt_id = attempt_id or new_attempt_id(cid, agent)
        deadline = turn.deadline
        run_dir = self.root / "attempts" / attempt_id
        n = self.attempts_n.get(cid, 0) + 1
        now = self.clock()
        with self._instance_lock:  # a new instance either comes before this read or sees this attempt (rebind)
            # Helpers are decided under the lock that publishes the attempt: an owner `parallel` (which holds it)
            # either lands before and is used here, or after and sees this attempt running (and may restart it).
            with self.lock:
                parallel = self._parallel_for(item, agent)
                if reason == "parallel":
                    why = PARALLEL_WHY.format("on" if parallel else "off")
                note = self._note(cid, n, why, turn.hint)
                instance_n = self.store.current_instance(cid)
                attempt = Attempt(cid, attempt_id, run_dir, instance_n=instance_n, lane=lane_name)
                self._ledger("attempt_started", attempt_id=attempt_id, challenge=cid, lane=lane_name, agent=agent,
                             instance_n=instance_n, reason=reason, turn_n=turn.turn_n, deadline_at=deadline,
                             note_sha256=hashlib.sha256(note.encode()).hexdigest() if note else None,
                             parallel=parallel)
                self.attempts_n[cid] = n
                turn.count_run(lane_name, reason)
                turn.last_lane, turn.last_attempt, turn.decision = lane_name, attempt_id, None
                self.live[cid] = {"lane": lane_name, "attempt_id": attempt_id, "attempt_started_at": now,
                                  "attempt_deadline_at": deadline, "last_note": why, "parallel": parallel}
                self.active = attempt
        if parallel:  # Codex's multi-agent feature for this attempt only (the lane's own env stays as it is)
            lane = {**lane, "env": {**dict(lane.get("env") or {}), SUBAGENTS_ENV: "on"}}
        self._event("attempt_started", challenge=cid, attempt_id=attempt_id, lane=lane_name,
                    text=f"attempt {n} on {cid}: {self._show(lane_name)} ({reason}), {max(0, int(deadline - now))}s"
                         + ("; with helpers" if parallel else "") + (f"; {why}" if why else ""),
                    attempt_n=n, instance_n=instance_n, reason=reason, turn_n=turn.turn_n, parallel=parallel)
        try:
            htb = HtbAttempt(meta={k: item.get(k) or "" for k in ("id", "name", "category", "description")},
                             files=tuple(item.get("files") or ()), workdir=self._prepare_workdir(cid, item),
                             event_name=str(self.store.event.get("name") or self.slug),
                             context=settings.context_for(str(self.store.event.get("name") or self.slug)),
                             wait_s=settings.wait_s, submissions=self.root / "controller-submissions.jsonl",
                             parallel=prompt.HTB_HELPERS[agent] if parallel else None)
            with _ENV_LOCK, evaluate.lane_environment(lane):
                adapter = self.load_adapter(agent)
            # right before the worker starts: shutdown, solve, hold, deadline, a reachable target (every launch path
            # comes through here), and what is left of the box now. A stop from the first look is final for this pass;
            # otherwise no worker starts unless the target check completed in this pass.
            stop, checked, needs = self._stop_reason(attempt_id, cid, turn.deadline), None, self._needs_target(cid)
            if stop is None:
                with self.lock:  # the kind, target and instance the check below is about
                    needs = self._needs_target(cid)
                    checked = (self.targets.get(cid), self.instances.get(cid))
                unreachable = self._launch_target(cid, needs, checked[0])
                stop = self._stop_reason(attempt_id, cid, turn.deadline)
                if stop is None and unreachable:
                    stop = "no_target"
                    self._no_target_alert(cid, unreachable)
            left = int(turn.deadline - self.clock())
            if stop is None and left < 1:
                stop = "timeout"
            if stop is None:
                # The adapter's own timer is only a backstop: the stop callback ends the worker at the turn's current
                # (possibly extended) box deadline, so it is launched with all the time the turn could reach.
                queue = settings.queue
                time_limit = left + max(0, queue.max_extensions - turn.extensions) * queue.extend_s + OWNER_HEADROOM_S
                if settings.ends_at is not None:
                    time_limit = max(1, min(time_limit, int(settings.ends_at - self.clock())))
                with self.lock:  # the commit point: the target checked is still the challenge's target, in memory
                    needs_now = self._needs_target(cid)  # an owner `kind` may have changed since the check
                    moved = needs_now and (not needs or checked is None  # no reach check was made for it
                                           or not self.targets.get(cid)  # and in the TARGET file the worker reads
                                           or (self.targets.get(cid), self.instances.get(cid)) != checked
                                           or self._target_file(cid) != str(checked[0]).strip())
                    if not moved and self._withholds_target(cid) and self._target_file(cid):  # files only: no target
                        write_target(paths.htb_work_dir(self.slug, cid), "")
                    if not moved:
                        self._worker_until[attempt_id] = self.clock() + time_limit
                        self._launches += 1
                        self._no_target.pop(cid, None)
                if moved:
                    stop = "no_target"
                    self._no_target_alert(cid, "its target was cleared or changed after the connection test")
            if stop is not None:
                record = {"attempt_id": attempt_id, "not_launched": stop}
                with self.lock:
                    self._stops.setdefault(attempt_id, stop)
            else:
                record = run_attempt(challenge=cid, agent=agent, model=lane["model"], effort=lane.get("effort"),
                                     set_name="htb", adapter=adapter, runs_root=self.root / "attempts",
                                     attempt_id=attempt_id, agent_env=dict(lane.get("env") or {}),
                                     time_limit_s=time_limit, prompt_note=note, htb=htb,
                                     stop_when=lambda _run_dir: self._deadline_stop(attempt_id, cid, turn),
                                     **settings.kit_for(item.get("category") or "", agent))
        except Exception as error:
            record = {"attempt_id": attempt_id, "runner_error": self.redactor.capped(f"{type(error).__name__}: {error}")}
            try:  # the raw text in the attempt's own folder (never in events.jsonl or state.json)
                run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                write_in_dir(run_dir, "runner_error.txt", (record["runner_error"] + "\n").encode())
            except (OSError, ValueError):
                pass
        finally:
            with self.lock:
                self.active = None
                self._worker_until.pop(attempt_id, None)
            if run_dir.is_dir():
                try:
                    self.gate.drain(attempt)
                except Exception as error:
                    self._event("gate_error", challenge=cid, attempt_id=attempt_id,
                                text=f"drain: {type(error).__name__}: {error}")
        with self.lock:
            stop = self._stops.pop(attempt_id, None) or (record.get("stop_when") or {}).get("reason")
        result = record.get("result") or {}
        if (stop is None and result.get("end_reason") == "finished" and not result.get("refused")
                and not record.get("runner_error")):
            stop = self._await_verdicts(turn, attempt)  # a continue (rule 7) may follow: never race a verdict
        if stop in ("owner_stopped", "halt", "held"):
            self._settle_stop(cid, attempt_id)  # a stop that raced a correct flag is decided as solved
        facts = self._facts(cid, record, stop)
        decision, notes = self._choose(turn, lane_name, facts)
        facts["blocks_vendor"] = self._blocks_vendor(turn, lane_name, facts)  # decided once: the line and _apply
        self._ledger("attempt_ended", attempt_id=attempt_id, challenge=cid, lane=lane_name, agent=agent,
                     owner_stopped=stop == "owner_stopped", decision=self._decision_line(decision), **facts)
        with self.lock:
            turn.decision = self._decision_line(decision)
        end_reason, refused = facts["end_reason"], facts["refused"]
        with self.lock:
            if refused == "vendor":
                self.blocked_vendor[agent] = {"since": self.clock(), "challenge": cid}
            elif end_reason in ("finished", "timeout") or stop == "time_box":
                self.blocked_vendor.pop(agent, None)
        result = record.get("result") or {}
        duration = round(float(result.get("ended_at") or 0) - float(result.get("started_at") or 0), 1) if result else 0
        self._event("attempt_ended", challenge=cid, attempt_id=attempt_id, lane=lane_name,
                    text=f"attempt on {cid} ({self._show(lane_name)}) ended: {end_reason}"
                         + (f", refused {refused}" if refused
                                                                                   else "")
                    + (f", stopped ({stop})" if stop else "")
                    + (f" ({facts['error_category']})" if facts["error_category"] else ""),
                    end_reason=end_reason, refused=refused, duration_s=duration, stop=stop, parallel=parallel,
                    error_category=facts["error_category"])
        self._apply(turn, lane_name, facts, decision, notes, attempt_id)
        return decision

    # ------------------------------------------------------------ the read model

    def runtime(self) -> dict:
        """What only this process knows, for ``Store.snapshot`` (``state.json``)."""
        now = self.clock()
        rows = self._rows(now)
        order = self._order(rows)
        with self.lock:
            active = self.active
        activity = None
        if active is not None:
            try:
                activity = max((p.stat().st_mtime for p in (active.run_dir / "agent").iterdir() if p.is_file()),
                               default=None)
            except OSError:
                activity = None
        with self.lock:
            challenges = {}
            for cid, row in rows.items():
                live = self.live.get(cid, {})
                running = self.busy == cid
                if not running and row["skip_reason"] is None and cid in self._no_target:
                    # its last start or launch had no reachable target: shown as not eligible (an owner alert) while
                    # that lasts, even after the backoff lets the queue try it again
                    row = {**row, "eligible": False, "skip_reason": "no_target"}
                if running:
                    state = "running"
                elif row["skip_reason"] == "cooldown":
                    state = "stuck"
                elif self.last_end.get(cid) == "error":
                    state = "needs_owner"
                elif not self.turns.get(cid) and not self.attempts_n.get(cid):
                    state = "new"
                else:
                    state = "idle"
                probe = self.probe.get(cid) or {}
                difficulty, difficulty_source = self._difficulty(row["item"])
                turn = self.current if running and self.current is not None and self.current.challenge == cid else None
                if active is not None and active.challenge == cid:
                    parallel = bool(live.get("parallel"))
                elif row["skip_reason"] in ("solved", "on_hold"):
                    parallel = False
                else:
                    parallel = self._next_parallel({**row["item"], "category": turn.category}
                                                   if turn is not None and turn.category else row["item"], now)
                challenges[cid] = {
                    "state": state, "lane": live.get("lane"), "attempt_id": live.get("attempt_id"),
                    "attempt_n": self.attempts_n.get(cid, 0), "instance_n": self.instances.get(cid, 1),
                    "resumes": self.resumes.get(cid, 0), "turns": self.turns.get(cid, 0),
                    "time_limit_s": turn.box_s if turn else self.settings.queue.box_for(difficulty),
                    "attempt_started_at": live.get("attempt_started_at"),
                    "attempt_deadline_at": live.get("attempt_deadline_at"),
                    "last_activity_at": activity if active is not None and active.challenge == cid else None,
                    "retry_after": row["retry_after"], "target": self.targets.get(cid),
                    "last_note": self._public_text(live.get("last_note"), cid),
                    "last_end": self._public_text(self.last_end.get(cid), cid),
                    "eligible": row["eligible"], "skip_reason": row["skip_reason"],
                    "target_ok": probe.get("ok"), "target_checked_at": probe.get("checked_at"),
                    "difficulty": difficulty, "difficulty_source": difficulty_source,
                    "box_extensions": turn.extensions if turn else 0, "parallel": parallel,
                    "team_solved_at": self.team_solved.get(cid),
                    "kind": self._kind_info(cid, row["item"])[0], "kind_source": self._kind_info(cid, row["item"])[1]}
            vendors = {}
            for agent, cooldown in self.cooldowns.items():
                if cooldown["until"] > now:
                    vendors[agent] = {"health": "limited", "limited_until": cooldown["until"],
                                      "since": cooldown["since"], "challenge": cooldown["challenge"]}
            for agent, block in self.blocked_vendor.items():
                vendors.setdefault(agent, {"health": "blocked", "limited_until": None, "since": block["since"],
                                           "challenge": block["challenge"]})
            settings = self.settings
            if self.paused or not settings.queue.enabled or self._preflight_hold:
                queue_state = "paused"
            elif self.busy is None and self._queue_note == "idle":
                queue_state = "idle"
            else:
                queue_state = "running"
            queue = {"state": queue_state, "pinned": self.pinned, "current": self.busy, "start_gate": self._gated(),
                     "box_deadline_at": self.current.deadline if self.current else None,
                     "next": [cid for cid in order if cid != self.busy][:5]}
            client_state, client_reason = getattr(self.client, "state", "down"), getattr(self.client, "reason", None)
            mismatches = list((getattr(self.client, "reply_mismatches", None) or {}).values())
            if mismatches:  # a reply that does not fit: shown until a later reply of that method passes
                client_state = "mapping_mismatch" if client_state == "ok" else client_state
                client_reason = "; ".join([client_reason, *mismatches] if client_reason else mismatches)
            controller = {"pid": self.pid, "started_at": self.started_at, "heartbeat_at": now,
                          "version": self.version, "htb_client": getattr(self.client, "kind", "none"),
                          "htb_client_state": client_state, "htb_client_reason": client_reason,
                          "blocked": self.blocked or self._preflight_hold}
        return {"controller": controller, "vendors": vendors, "queue": queue, "challenges": challenges}

    def _write_state(self) -> dict:
        return self.gate.write_snapshot(self.runtime())

    # ------------------------------------------------------------ commands

    def _log_command(self, record: dict) -> None:
        with self.store.lock:
            append_jsonl(self.root / "commands.jsonl", record)

    def handle(self, request) -> dict:
        """One request (a decoded JSON object) → its reply. Thread-safe; mutating ops run one at a time. A reply to
        ``by: mcp`` shows display names only (``control.public``; the stored ack keeps the controller's own form)."""
        reply_to = self._handle(request)
        if isinstance(request, dict) and request.get("by") == "mcp":
            return control.public(reply_to, self.settings.public_names(), lambda: self._public_keep(request))
        return reply_to

    def _handle(self, request) -> dict:
        rid = request.get("id") if isinstance(request, dict) else None

        def reply(ok, message, data=None):
            return {"id": rid, "ok": bool(ok), "message": self.redactor.capped(str(message), 1000), "data": data or {}}

        if not isinstance(request, dict):
            return reply(False, "a request is one JSON object on one line")
        if not isinstance(rid, str) or not COMMAND_ID_RE.fullmatch(rid):
            return reply(False, "a request needs an id: 8-64 of A-Z, a-z, 0-9 and '-' (a uuid)")
        op, args, by = request.get("op"), request.get("args") or {}, request.get("by") or "cli"
        if op not in self.OPS:
            return reply(False, f"unknown op {op!r}; ops: {', '.join(self.OPS)}")
        if not isinstance(args, dict):
            return reply(False, "args must be an object")
        if by not in ("cli", "mcp"):
            return reply(False, "by must be cli or mcp")
        sha = hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()
        function = getattr(self, f"_op_{op}")
        if op in READ_OPS:
            self._log_command({"id": rid, "op": op, "args_sha256": sha, "by": by, "received_at": self.clock()})
            ok, message, data = self._run_op(function, args, by)
            self._log_command({"id": rid, "ack": {"ok": ok, "message": self.redactor.capped(message)},
                               "done_at": self.clock()})  # the data (flag values in `flags`) is never logged
            return reply(ok, message, data)
        with self._cmd_lock:
            if self._closing:
                return reply(False, "the controller is stopping; nothing new is accepted")
            stored = self._acks.get(rid)
            if stored is not None:
                if stored[0] == sha:
                    return dict(stored[1], id=rid)
                return reply(False, f"request id {rid} was already used with other arguments; refused")
            self._log_command({"id": rid, "op": op, "args_sha256": sha, "by": by, "received_at": self.clock()})
            ok, message, data = self._run_op(function, args, by)
            ack = self.redactor.redact_obj(reply(ok, message, data))
            self._acks[rid] = (sha, ack)
            self._log_command({"id": rid, "args_sha256": sha, "ack": ack, "done_at": self.clock(), "store": True})
        self._event("command", text=f"{op} by {by}: {'ok' if ok else 'refused'}: {ack['message']}", command_id=rid,
                    op=op, ok=ok, side_effect=op in SIDE_EFFECT_OPS, keep=self._arg_strings(request))
        self._wake.set()
        return ack

    def _run_op(self, function, args: dict, by: str) -> tuple[bool, str, dict]:
        try:
            return function(args, by)
        except (Refused, ValueError, HTBError, KeyError, TypeError) as error:
            text = str(error) if not isinstance(error, KeyError) else f"missing argument {error}"
            return False, text, {}
        except Exception as error:
            return False, f"{type(error).__name__}: {error}", {}

    # -- argument helpers --

    def _cid(self, args: dict, key: str = "challenge") -> str:
        cid = check_id(args.get(key), "challenge id")
        if self.store.challenge(cid) is None:
            raise Refused(f"no challenge {cid}")
        return cid

    @staticmethod
    def _text(args: dict, key: str, cap: int, required: bool = True) -> str | None:
        value = args.get(key)
        if value is None and not required:
            return None
        if not isinstance(value, str) or not value.strip():
            raise Refused(f"{key} must be a non-empty string")
        if len(value) > cap:
            raise Refused(f"{key} is longer than {cap} characters")
        return value.strip()

    @staticmethod
    def _int(args: dict, key: str) -> int:
        value = args.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            raise Refused(f"{key} must be an integer")
        return value

    def _lane_arg(self, args: dict, required: bool) -> str | None:
        """The lane ``args["lane"]`` names (its id or its display name: ``Settings.resolve_lane``)."""
        lane = args.get("lane")
        if lane is None and not required:
            return None
        try:
            return self.settings.resolve_lane(lane)
        except config.ConfigError as error:
            raise Refused(str(error)) from None

    def _drop_pending_start(self, cid: str | None = None) -> None:
        """Drop the pending owner start (of ``cid`` only, if given); a recovered turn it was to replace waits again.
        Hold ``self.lock``."""
        job = self._pending_start
        if job is None or (cid is not None and job["challenge"] != cid):
            return
        self._pending_start = None
        if job.get("replaces") is not None and self._resume is None:
            self._resume = job["replaces"]

    def _busy_message(self) -> str | None:
        if self._pending_start is not None:
            return f"a start of {self._pending_start['challenge']} is pending"
        if self.busy is not None:
            running = f" (attempt {self.active.attempt_id})" if self.active is not None else ""
            return f"{self.busy} is running{running}"
        return None

    # -- read-only ops --

    def _op_status(self, args: dict, by: str):
        snap = self._write_state()
        with self.lock:
            active = None
            if self.active is not None:
                a = self.active
                active = {"challenge": a.challenge, "attempt_id": a.attempt_id, "lane": a.lane,
                          "lane_display": self._show(a.lane),
                          "deadline_at": (self.live.get(a.challenge) or {}).get("attempt_deadline_at"),
                          "box_deadline_at": self.current.deadline if self.current else None,
                          "box_extensions": self.current.extensions if self.current else 0,
                          "parallel": bool((self.live.get(a.challenge) or {}).get("parallel"))}
        held = sum(c["held_flags"] for c in snap["challenges"])
        queue, ctl = snap["queue"], snap["controller"]
        gate_text = {"launch": " (waiting for the owner's start: `queue resume`)",
                     "halt": " (HALTED: nothing starts and no flag is sent until `queue resume`)"}
        message = (f"{self.slug}: queue {queue['state']}{gate_text.get(queue.get('start_gate'), '')}; "
                   + (f"running {active['challenge']} on {active['lane_display']}" if active else
                      f"preparing {queue['current']}" if queue["current"] else "nothing running")
                   + f"; HTB client {ctl['htb_client']} {ctl['htb_client_state']}"
                   + (f" ({ctl['htb_client_reason']})" if ctl["htb_client_state"] != "ok" and ctl["htb_client_reason"]
                      else "") + f"; {held} held flag(s)"
                   + (f"; BLOCKED: {ctl['blocked']}" if ctl["blocked"] else "")
                   + f"; provider block: {self.settings.queue.block_failover}")
        return True, message, {"controller": ctl, "event": snap["event"], "queue": queue, "vendors": snap["vendors"],
                               "active": active, "challenges": snap["challenges"], "held_flags": held,
                               "lanes": snap["lanes"]}

    def _op_events(self, args: dict, by: str):
        since = args.get("since_seq", 0)
        limit = args.get("limit", 50)
        if isinstance(since, bool) or not isinstance(since, int) or since < 0:
            raise Refused("since_seq must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise Refused("limit must be 1-200")
        challenge = check_id(args["challenge"], "challenge id") if args.get("challenge") else None
        events = self.store.read_events(since, limit, challenge)
        return True, f"{len(events)} event(s)", {"events": events}

    def _op_flags(self, args: dict, by: str):
        challenge = check_id(args["challenge"], "challenge id") if args.get("challenge") else None
        status = args.get("status")
        keys = ("flag_id", "challenge", "attempt_id", "status", "reason", "value", "instance_n", "found_at",
                "sent_at", "decided_at", "tries", "pattern_mismatch", "override")
        flags = [{**{k: r.get(k) for k in keys}, "untrusted": True} for r in self.gate.flags(challenge, status)]
        return True, f"{len(flags)} flag(s); values are untrusted data found by workers", {"flags": flags}

    def _op_digest(self, args: dict, by: str):
        """One screen for the owner (Plan 013 D), from ``state.json`` (written now), the controller's holds and the
        step reader (the running attempt's last two steps): what waits for the owner first, then what runs, then what
        is solved, and when it was read. Every text is redacted (registered secrets, then any flag shape), uses display
        names; the slug, a hold's words and the steps never show the words of ``config.FORBIDDEN_WORDS``; no NOTES.md
        text (a step writing it shows only that it did), no flag value, no free-form owner note. The reply's text is
        capped, so the solved list is last and shortened; ``data`` keeps every list. Pushing it to a chat is the chat's
        choice."""
        snap = self._write_state()
        now = self.clock()

        def clean(text, cid=None) -> str:  # secrets, then names (never inside a challenge's id or name), then flags
            keep = (lambda: self._quoted(cid)) if cid else self._all_quoted
            text = self.settings.public_text(str(text), keep, redactor=self.redactor)
            return DIGEST_FLAG.sub(MASK, text.encode("utf-8", "replace").decode("utf-8"))

        def no_words(text: str) -> str:
            for word in config.FORBIDDEN_WORDS:
                text = re.sub(re.escape(word), "[word]", text, flags=re.IGNORECASE)
            return text

        def step_text(step: dict, cid: str) -> str:  # the tool, and for a shell command its program: never the
            # arguments (a note's text, a flag or a secret can sit in them; the reader may have cut them)
            tool = str(step.get("tool") or "")
            token = (str(step.get("text") or "").split() or [""])[0]
            first = token.rsplit("/", 1)[-1]
            program = (first if tool in SHELL_TOOLS and PATH_RE.fullmatch(token) and PROGRAM_RE.fullmatch(first)
                       else "")
            return no_words(clean(f"{tool} {program}".strip(), cid))

        def hm(t) -> str:
            try:
                return time.strftime("%H:%M", time.localtime(t)) if isinstance(t, (int, float)) else "-"
            except (OverflowError, OSError, ValueError):
                return "-"

        rows, queue = snap["challenges"], snap["queue"]
        with self.lock:
            held_challenges = dict(self.held)
            by_controller = set(self.held_by_controller)
            live = {a.challenge: a.attempt_id for a in (self.active, self._awaiting) if a is not None}
        solved = [{"challenge": r["id"], "by": r.get("solved_by") or "flag", "at": r.get("solved_at")}
                  for r in rows if r["state"] == "solved"]
        running = []
        for r in rows:
            if r["state"] != "running":
                continue
            attempt_id = live.get(r["id"])
            if attempt_id is None or attempt_id != r.get("attempt_id"):  # setting up or cleaning up: no attempt yet
                running.append({"challenge": r["id"], "lane": None, "for_s": None, "box_left_s": None, "steps": [],
                                "preparing": True})
                continue
            steps, unavailable = [], False
            try:
                reader = StepReader(self.root, attempt_id)
                for _ in range(8):  # bounded: a long transcript is read in a few pieces, from its tail
                    reader.poll(now, live=False)
                    if reader.reader is None or not reader.reader.behind:
                        break
                view = reader.view()
                unavailable = bool(view.get("unavailable"))
                steps = [{"at": st.get("at") if isinstance(st.get("at"), (int, float)) else None,
                          "text": step_text(st, r["id"])} for st in view["steps"][-2:]]
            except Exception:  # noqa: BLE001 - a transcript the reader cannot parse: the digest goes on without steps
                unavailable = True
            started = r.get("attempt_started_at")
            running.append({"challenge": r["id"], "lane": r.get("lane_display"),
                            "for_s": int(now - started) if isinstance(started, (int, float)) else None,
                            "box_left_s": int(queue["box_deadline_at"] - now)
                            if isinstance(queue.get("box_deadline_at"), (int, float)) else None,
                            "steps": steps, "steps_unavailable": unavailable})
        waiting = []
        if queue.get("start_gate"):
            waiting.append("Sapper waits for your start (`queue resume`)" if queue["start_gate"] == "launch"
                           else "HALTED: nothing starts and no flag is sent until `queue resume`")
        if snap["controller"].get("blocked"):
            waiting.append("the queue is blocked (see `status`)")
        for r in rows:
            cid = r["id"]
            if r.get("held_flags"):
                waiting.append(f"{cid}: {r['held_flags']} held flag(s) (`flags --status held`)")
            if r["state"] == "solved":
                continue
            if cid in held_challenges:
                why = "a provider block" if cid in by_controller else "by you"
                waiting.append(f"{cid}: held ({why}; `unhold {cid}`)")
            elif r["state"] == "needs_owner":
                waiting.append(f"{cid}: its last attempt ended in an error")
            elif r["state"] == "on_hold":
                waiting.append(f"{cid}: on hold after {r.get('wrong_flags')} wrong flags")
            elif r.get("eligible") is False and r.get("skip_reason") in ("no_target", "no_files"):
                waiting.append(f"{cid}: will not run ({r['skip_reason']})")
        header = (f"{no_words(self.slug)} at {time.strftime('%H:%M:%S', time.localtime(now))}: queue {queue['state']}; "
                  f"provider block: {self.settings.queue.block_failover}")
        run_lines = []
        for item in running:
            if item.get("preparing"):
                run_lines.append(f"Setting up {item['challenge']}")
                continue
            run_lines.append(f"Running {item['challenge']} on {item['lane'] or '-'}"
                             + (f" for {item['for_s'] // 60} min" if item["for_s"] is not None else "")
                             + (f", {max(0, item['box_left_s']) // 60} min left in its box"
                                if item["box_left_s"] is not None else ""))
            run_lines += [f"  {hm(step['at'])} {step['text']}" for step in item["steps"]]
            if item.get("steps_unavailable"):
                run_lines.append("  (its steps could not be read)")
        if not running:
            run_lines.append("Nothing running.")

        def fit(head: str, entries: list, sep: str, budget: int, empty: str) -> str:
            """``head`` and as many entries as fit in ``budget`` characters, then "+N more" (the reply is capped)."""
            shown = []
            for entry in entries:
                if len(head) + len(sep.join(shown + [entry])) + 12 > budget:
                    break
                shown.append(entry)
            if not entries:
                return head + empty
            return head + sep.join(shown) + (f"{sep if shown else ''}+{len(entries) - len(shown)} more"
                                             if len(shown) < len(entries) else "")

        solved_entries = [f"{x['challenge']} ({x['by']}, {hm(x['at'])})" for x in solved]
        solved_head = f"Solved {len(solved)} of {len(rows)}: "
        fixed = len(header) + len("\n".join(run_lines)) + len(solved_head) + 40  # what the other sections need
        wait_line = fit("Waiting for you: ", [clean(w) for w in waiting], "; ", (DIGEST_CAP - fixed) * 2 // 3, "nothing")
        lines = [header, wait_line, *run_lines]
        left = DIGEST_CAP - len(clean("\n".join(lines))) - 4
        lines.append(fit(solved_head, solved_entries, ", ", left, "none"))
        message = clean("\n".join(lines))[:DIGEST_CAP]

        def values(value):  # redact every value, never a key (the keys are this reply's fixed schema)
            if isinstance(value, dict):
                return {k: values(v) for k, v in value.items()}
            if isinstance(value, list):
                return [values(v) for v in value]
            return self.redactor.redact(value) if isinstance(value, str) else value

        data = {"read_at": now, "waiting": [clean(w) for w in waiting], "running": running, "solved": solved}
        return True, message, values(data)

    def _op_settings_check(self, args: dict, by: str):
        """Validate a settings file as the controller would load it (``config.load``), without using it: its lanes and
        chains by display name, or the error. Only an absolute path to a regular ``.toml`` file. Every message (the
        file's name included) is redacted and loses the words of ``config.FORBIDDEN_WORDS``."""
        def scrub(text: str) -> str:
            text = self.redactor.redact(text)
            for word in config.FORBIDDEN_WORDS:
                text = re.sub(re.escape(word), "[word]", text, flags=re.IGNORECASE)
            return text

        try:
            ok, message, data = self._settings_check(args)
        except Refused as error:
            raise Refused(scrub(str(error))) from None
        return ok, scrub(message), data

    def _settings_check(self, args: dict):
        file = self._text(args, "file", 4096)
        path = Path(file)
        if not path.is_absolute() or path.suffix != ".toml":
            raise Refused("file must be an absolute path to a .toml settings file")
        try:
            info = os.stat(path)
        except OSError as error:
            raise Refused(f"{path.name} cannot be read: {type(error).__name__}") from None
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_LINE:  # never a FIFO or a device: a read could block
            raise Refused(f"{path.name} is not a regular settings file")
        try:
            checked = config.load(path)
        except config.ConfigError as error:  # a display-name error quotes the forbidden words: scrubbed by the caller
            return False, f"{path.name} is not valid: {error}", {"valid": False}
        chains = {k: [checked.display(x) for x in v] for k, v in sorted(checked.chain.items())}
        lanes = [checked.display(x) for x in checked.lanes]
        return True, (f"{path.name} is valid: {len(lanes)} lanes ({', '.join(lanes)}); chains: "
                      + "; ".join(f"{k} = {', '.join(v)}" for k, v in chains.items())), {
            "valid": True, "lanes": lanes, "chain": chains,
            "chain_difficulty": {k: {d: [checked.display(x) for x in v] for d, v in t.items()}
                                 for k, t in checked.chain_difficulty.items()}}

    def _op_htb_info(self, args: dict, by: str):
        what = args.get("what")
        if what not in HTB_INFO:
            raise Refused(f"what must be one of {', '.join(HTB_INFO)}")
        if not self._can(what):
            raise Refused(f"the HTB client cannot do {what} now ({self.client.state}: {self.client.reason})")
        ident = args.get("id")
        if what == "events":
            result = self.client.events()
        elif what == "container_status":
            if isinstance(ident, str) and ID_RE.fullmatch(ident) and self.store.challenge(ident) is not None:
                ident = self.store.challenge(ident).get("htb_id")
            if ident is None:
                raise Refused("container_status needs id (a challenge id or an HTB challenge id)")
            result = self.client.container_status(ident)
        else:
            ident = ident if ident is not None else self.store.event.get("htb_event_id")
            if ident is None:
                raise Refused(f"{what} needs id (the HTB event id); the event has none")
            result = getattr(self.client, what)(ident)
        return True, what, {"result": project(result, self.redactor)}

    # -- challenges --

    def _op_challenge_add(self, args: dict, by: str):
        cid = check_id(args.get("id"), "challenge id")
        category = normalise_category(self._text(args, "category", 40))
        target = self._text(args, "target", TARGET_CAP, required=False)
        if target is not None and "\n" in target:
            raise Refused("target must be one line")
        files = args.get("files") or []
        if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
            raise Refused("files must be a list of paths")
        has_container = args.get("has_container", False)
        if not isinstance(has_container, bool):
            raise Refused("has_container must be true or false")
        record = self.store.add_challenge(cid, category=category, name=self._text(args, "name", 200, required=False),
                                          description=self._text(args, "description", 20000, required=False) or "",
                                          source="manual", has_container=has_container,
                                          files=[Path(f) for f in files])
        if target:
            self.store.set_instance(cid, 1, target)
            with self.lock:
                self.instances[cid], self.targets[cid] = 1, target
        self._refresh_difficulty(cid)
        self._event("challenge_added", challenge=cid, text=f"added {cid} ({category}, {len(record['files'])} file(s)"
                                                           + (f", target {target}" if target else "") + ")")
        return True, f"added {cid} ({category}, {len(record['files'])} file(s))", {"challenge": cid,
                                                                                    "files": record["files"]}

    def _op_challenge_import(self, args: dict, by: str):
        which = args.get("htb_challenge_id", "all")
        if which != "all" and (isinstance(which, bool) or not isinstance(which, (int, str))):
            raise Refused("htb_challenge_id must be an HTB challenge id or 'all'")
        download = args.get("download", True)
        if not isinstance(download, bool):
            raise Refused("download must be true or false")
        if self.store.event.get("htb_event_id") is None:
            raise Refused("the event has no htb_event_id; set it with `settings` (before any challenge exists)")
        if not self._can("details"):
            raise Refused(f"the HTB client cannot read the event now ({self.client.state}: {self.client.reason})")
        op_id = self._operation("challenge_import", lambda: self._import(which, download=download))
        return True, f"importing {which} (operation {op_id}); the result is an `operation` event", {
            "operation_id": op_id}

    def _operation(self, name: str, function, challenge: str | None = None) -> str:
        op_id = "op-" + secrets.token_hex(6)

        def run():
            try:
                ok, text = True, str(function() or "done")
            except (HTBError, Refused, ValueError, OSError) as error:
                ok, text = False, str(error)
            except Exception as error:
                ok, text = False, f"{type(error).__name__}: {error}"
            self._event("operation", challenge=challenge, text=f"{name} {op_id}: {'ok' if ok else 'failed'}: {text}",
                        operation_id=op_id, op=name, ok=ok)
            self._wake.set()

        self._spawn(run, name=f"htb-op-{name}")
        return op_id

    # -- turns and attempts --

    def _op_start(self, args: dict, by: str):
        cid = self._cid(args)
        lane = self._lane_arg(args, required=False)
        note = self._text(args, "note", NOTE_CAP, required=False)
        cleared = False
        with self.lock:
            busy = self._busy_message()
            if busy:
                raise Refused(f"{busy}; use `queue pin {cid}` to run it next, or `stop` the running attempt first")
            if self.blocked:
                raise Refused(f"no attempt can start: {self.blocked}")
            if self.halted:
                raise Refused("Sapper is halted: nothing starts until `queue resume`")
            if self.gate.is_solved(cid):
                raise Refused(f"{cid} is solved")
            if self.gate.wrong_count(cid) >= self.settings.wrong_cap:
                raise Refused(f"{cid} is on hold ({self.gate.wrong_count(cid)} wrong flags); approve or record its "
                              "held flags instead")
            if cid in self.held:
                raise Refused(f"{cid} is held; `unhold {cid}` first")
            item = self.store.challenge(cid)
            order = self._rotation(item, self.turns.get(cid, 0))
            now = self.clock()
            blocked = self.vendor_blocked.get(cid, set())
            first = lane or next((x for x in order if x in self.settings.lanes and self._agent(x) not in blocked
                                  and not self._limited(self._agent(x), now)), None)
            if first is None:
                raise Refused(f"every lane of {cid}'s chain is in a vendor cooldown or blocked on it; name a lane to start "
                              "anyway")
            attempt_id = new_attempt_id(cid, self._agent(first))
            if cid in self.owner_stopped:
                self.owner_stopped.discard(cid)
                cleared = True
            gated = self._gated()
            if gated:  # the owner's start of this challenge only: its turn runs and its flags may leave
                self._owner_go.add(cid)
            replaces = None
            if self._resume is not None and self._resume.challenge == cid:  # its recovered turn waits: closed first
                replaces, self._resume = self._resume, None
            self._pending_start = {"challenge": cid, "reason": "start", "lane": first, "note": note,
                                   "attempt_id": attempt_id, "replaces": replaces}
        if cleared:
            self._ledger("owner_cleared", challenge=cid)
        if gated:
            self.gate.release("paused", challenge=cid)
        return True, f"starting {cid} on {self._show(first)} (attempt {attempt_id})" + (
            f"; only {cid}: the rest waits for `queue resume`" if gated else ""), {
            "attempt_id": attempt_id, "lane": first, "lane_display": self._show(first)}

    def _running_on(self, cid: str, attempt_id) -> Attempt | None:
        """The attempt running on ``cid`` if ``attempt_id`` names it; refuses a stale or missing id. An attempt whose
        worker ended counts while the controller awaits its flags' verdicts before deciding (``_await_verdicts``)."""
        active = self.active or self._awaiting
        if active is None or active.challenge != cid:
            if attempt_id:
                where = f"; the running attempt is {active.attempt_id} on {active.challenge}" if active else ""
                raise Refused(f"{attempt_id} is not running: nothing runs on {cid}{where}")
            return None
        if not attempt_id:
            raise Refused(f"{cid} is running attempt {active.attempt_id}; name it as attempt_id")
        if attempt_id != active.attempt_id:
            raise Refused(f"{attempt_id} is not the running attempt; the running attempt on {cid} is "
                          f"{active.attempt_id}")
        return active

    def _op_stop(self, args: dict, by: str):
        """Stop the challenge's running attempt (``attempt_id`` optional: refused unless it names it) and keep the
        challenge out of the queue until a ``start`` or ``pin``; with nothing running, only the latter (and a pending
        start of it is dropped)."""
        cid = self._cid(args)
        attempt_id = self._text(args, "attempt_id", 100, required=False)
        with self.lock:
            active = self.active or self._awaiting
            if attempt_id is None and active is not None and active.challenge == cid:
                attempt_id = active.attempt_id
            if attempt_id is not None:
                self._running_on(cid, attempt_id)
                self._stops[attempt_id] = "owner_stopped"
            self.owner_stopped.add(cid)
            if self._next is not None and self._next["challenge"] == cid:
                self._next = None
            self._drop_pending_start(cid)
        self._ledger("owner_stopped", challenge=cid, attempt_id=attempt_id)
        if attempt_id is None:
            return True, f"nothing runs on {cid}; it stays out of the queue until you start or pin it", {
                "attempt_id": None}
        return True, f"stopping {attempt_id}; {cid} stays out of the queue until you start or pin it", {
            "attempt_id": attempt_id}

    def _op_halt(self, args: dict, by: str):
        """The stop word: the running attempt (or the one awaiting its verdicts) is stopped, a pending start, hint or
        switch dropped, a container start in progress given up (its container stopped again), and no flag leaves
        (the gate's ``paused`` hold; queued flags are held now). Kept in the ledger (``halt``) and read back at
        start-up; only ``queue resume`` undoes it. Flags already sent (``sending``, ``unknown``) cannot be called back:
        the reply lists them."""
        with self.lock:
            self.halted = self.paused = True
            self._owner_go.clear()
            stopping = [a.attempt_id for a in (self.active, self._awaiting) if a is not None]
            for attempt_id in stopping:
                self._stops.setdefault(attempt_id, "halt")
            self._drop_pending_start()
            self._next = None
            self._halt_abort |= self._polling
        self._ledger("halt", by=by)
        held = sum(self.gate.hold_queued(item["id"], "paused") for item in self.store.challenges())
        sent = [{"flag_id": r["flag_id"], "challenge": r["challenge"], "status": r["status"]}
                for r in self.gate.flags() if r["status"] in ("sending", "unknown")]
        message = ("halted: " + (f"stopping {', '.join(stopping)}; " if stopping else "nothing was running; ")
                   + f"{held} queued flag(s) held; nothing starts and no flag is sent until `queue resume`"
                   + (f"; already sent, cannot be called back: "
                      + ", ".join(f"{f['flag_id']} ({f['challenge']}, {f['status']})" for f in sent) if sent else ""))
        return True, message, {"stopping": stopping, "held_flags": held, "sent_flags": sent}

    def _op_hold(self, args: dict, by: str):
        """Keep Sapper off one challenge until ``unhold``: the queue skips it (``held``), no turn starts on it (an
        owner ``start`` too) and a running attempt on it is stopped (the turn ends ``held``). Kept in the ledger."""
        cid = self._cid(args)
        reason = self._text(args, "reason", 200, required=False)
        with self.lock:
            if cid in self.held:
                raise Refused(f"{cid} is already held")
            self.held[cid] = reason
            stopping = [a.attempt_id for a in (self.active, self._awaiting) if a is not None and a.challenge == cid]
            for attempt_id in stopping:
                self._stops.setdefault(attempt_id, "held")
            if self._next is not None and self._next["challenge"] == cid:
                self._next = None
            self._drop_pending_start(cid)
        self._ledger("hold", challenge=cid, reason=reason, by=by)
        return True, (f"{cid} held" + (f"; stopping {stopping[0]}" if stopping else "")
                      + f"; Sapper stays off it until `unhold {cid}`"), {"challenge": cid, "stopping": stopping}

    def _op_kind(self, args: dict, by: str):
        """The owner's ``kind``: files (no target is needed: the attempt runs on its files), instance (a reachable
        target is needed), or auto (``_kind_info``: HTB's reply, files only by inference). Kept in the ledger
        (``kind_set``), wins over every refresh, read at the next launch."""
        cid = self._cid(args)
        kind = args.get("kind")
        if kind not in (*KINDS, "auto"):
            raise Refused("kind must be files, instance or auto")
        with self.lock, self.gate.send_lock:  # serialised with the launch commit and the gate's send reservation
            if kind == "auto":
                self.kind_owner.pop(cid, None)
            else:
                self.kind_owner[cid] = kind
        self._ledger("kind_set", challenge=cid, kind=None if kind == "auto" else kind, by=by)
        shown, source = self._kind_info(cid)
        return True, f"{cid}: kind {shown or 'unknown'} ({source or 'HTB has not said'})", {
            "challenge": cid, "kind": shown, "kind_source": source}

    def _blocks_vendor(self, turn: Turn, lane: str, facts: dict) -> bool:
        """Whether this attempt's end puts its vendor in the challenge's blocked set: a provider block, or a vendor
        refusal after the lane's one retry (with ``auto_failover``). Decided before ``attempt_ended`` is written and
        kept in it (``blocks_vendor``), so a crash before the effects cannot lose it."""
        return bool(facts.get("provider_block")) or (
            facts["refused"] == "vendor" and facts["end_reason"] in ("finished", "error") and lane in turn.retried
            and self.settings.auto_failover)

    def _hold_internal(self, cid: str, reason: str) -> None:
        """The controller's own hold (a provider block in ``ask`` mode, or every vendor blocked): the same ledger line
        as the owner's ``hold``; ``unhold`` continues the challenge on a vendor not blocked on it."""
        with self.lock:
            if cid in self.held:
                return
            self.held[cid] = reason
            self.held_by_controller.add(cid)
        self._ledger("hold", challenge=cid, reason=reason, by="controller")
        self._event("needs_owner", challenge=cid, text=f"{cid} is held ({reason}): `unhold {cid}` continues it on a vendor "
                    "not blocked on it", reason=reason)

    def _op_unhold(self, args: dict, by: str):
        cid = self._cid(args)
        with self.lock:
            if cid not in self.held:
                raise Refused(f"{cid} is not held")
            del self.held[cid]
            self.held_by_controller.discard(cid)
        self._ledger("unhold", challenge=cid, by=by)
        return True, f"{cid} is no longer held; the queue may pick it", {"challenge": cid}

    def _restart(self, cid: str, kind: str, lane: str | None, note: str | None, attempt_id, by: str):
        with self.lock:
            active = self._running_on(cid, attempt_id)
            if active is not None:
                if self._next is not None and self._next["challenge"] == cid:
                    raise Refused(f"a hint or switch for {cid} is already pending")
                lane = lane or active.lane
                new_id = new_attempt_id(cid, self._agent(lane))
                self._next = {"challenge": cid, "kind": kind, "lane": lane, "note": note, "attempt_id": new_id}
                self._stops[active.attempt_id] = kind
                return True, f"restarting {cid} on {self._show(lane)} ({kind}; attempt {new_id}, same time box)", {
                    "attempt_id": new_id, "lane": lane, "lane_display": self._show(lane)}
        return self._op_start({"challenge": cid, "lane": lane, "note": note}, by)

    def _op_hint(self, args: dict, by: str):
        cid = self._cid(args)
        note = self._text(args, "note", NOTE_CAP)
        ok, message, data = self._restart(cid, "hint", None, note, args.get("attempt_id"), by)
        if ok:  # the hint's text, kept in the controller's own record (commands.jsonl never holds arguments)
            self._ledger("hint", challenge=cid, attempt_id=data.get("attempt_id"), note=note, by=by)
        return ok, message, data

    def _op_switch(self, args: dict, by: str):
        cid = self._cid(args)
        lane = self._lane_arg(args, required=True)
        note = self._text(args, "note", NOTE_CAP, required=False)
        return self._restart(cid, "switch", lane, note, args.get("attempt_id"), by)

    def _op_target(self, args: dict, by: str):
        cid = self._cid(args)
        target = self._text(args, "target", TARGET_CAP)
        if "\n" in target:
            raise Refused("target must be one line")
        expect = self._int(args, "expect_instance")
        lock = self._challenge_lock(cid)
        if not lock.acquire(timeout=TARGET_WAIT_S):
            raise Refused(f"a container action on {cid} is in flight; read status and try again when it has finished")
        try:
            n = self._new_instance(cid, target, "owner", expect=expect)
            with self.lock:
                self.container_blocked.discard(cid)
        finally:
            lock.release()
        return True, f"{cid}: instance {n}, TARGET rewritten (the attempt goes on)", {"instance_n": n}

    def _op_container(self, args: dict, by: str):
        cid = self._cid(args)
        action = args.get("action")
        if action not in ("start", "stop"):
            raise Refused("action must be start or stop")
        expect = self._int(args, "expect_instance")
        item = self.store.challenge(cid)
        if item.get("htb_id") is None:
            raise Refused(f"{cid} has no HTB id; set its target with `target`")
        if cid in self.container_blocked:
            raise Refused(f"the outcome of an interrupted container command on {cid} is unknown; check it and set the "
                          "target with `target` first")
        if not self._can(f"container_{action}"):
            raise Refused(f"the HTB client cannot do container_{action} now ({self.client.state})")
        starting = False
        with self.lock:  # one step with the start's last check before its new instance (_start_container_locked)
            current = self.store.current_instance(cid)
            if expect != current:
                raise Refused(f"{cid} is on instance {current}, not {expect}; read status and try again")
            if action == "stop" and cid in self._polling:  # a start in progress gives up at once; this stop follows
                self._abort_ready.add(cid)
                starting = True

        def run():  # the instance is checked again right before the HTB call, under the challenge's lock
            if action == "start":
                if self._start_container(cid, by="owner", expect=expect):
                    return f"started: target {' '.join((self.targets.get(cid) or '').split())}"
                return f"not started: {self._start_why.get(cid) or 'see the htb_error event'}"
            # the owner asked: whatever runs. A stop accepted during a start stops that container even if the start
            # reached its new instance first (no instance check then).
            stopped = self._stop_container(cid, "owner", expect=None if starting else expect, force=True)
            return {True: "stopped", False: "not stopped", None: "nothing to stop"}[stopped]

        op_id = self._operation("container", run, challenge=cid)
        return True, f"container {action} for {cid} (operation {op_id})", {"operation_id": op_id}

    # -- settings, queue, flags --

    def _op_settings(self, args: dict, by: str):
        changes = args.get("changes") or {}
        if not isinstance(changes, dict):
            raise Refused("changes must be an object of setting -> value (null removes an override)")
        changes = dict(changes)
        for key, value in changes.items():  # a chain may name lanes by id or display name; settings.json keeps ids
            if key.startswith(("chain.", "chain_difficulty.")) and isinstance(value, list):
                changes[key] = [self._lane_arg({"lane": v}, True) if isinstance(v, str) else v for v in value]
        event_id = changes.pop("htb_event_id", None) if "htb_event_id" in changes else None
        if event_id is not None:
            if isinstance(event_id, bool) or not isinstance(event_id, int):
                raise Refused("htb_event_id must be an integer")
            if self.store.challenges() and event_id != self.store.event.get("htb_event_id"):
                raise Refused("htb_event_id is fixed once a challenge exists")
        if "wrong_ceiling" in changes and by != "cli":
            raise Refused("wrong_ceiling can only be changed from the CLI")
        settings = config.update_overrides(self.store, changes) if changes else self.store.settings
        if event_id is not None:
            with self.store.lock:
                self.store.event["htb_event_id"] = event_id
                self.store.write_json("event.json", self.store.event)
            if hasattr(self.client, "event_id"):
                self.client.event_id = event_id
        keys = sorted(changes) + (["htb_event_id"] if event_id is not None else [])
        if any(k.startswith("queue.") for k in keys):  # the difficulty tables may have changed
            for item in self.store.challenges():
                self._refresh_difficulty(item["id"])
        if keys:
            if settings.submit_mode == "auto":
                self.gate.release("manual_mode")
            self._event("settings_changed", text=f"settings changed: {', '.join(keys)}")
        return True, (f"changed {', '.join(keys)}" if keys else "current settings"), {"settings": settings.as_dict(),
                                                                                     "htb_event_id": self.store.event.get("htb_event_id")}

    def _op_queue(self, args: dict, by: str):
        action = args.get("action")
        if action not in ("pause", "resume", "pin", "unpin"):
            raise Refused("action must be pause, resume, pin or unpin")
        cid, cleared, checking = None, False, False
        if action == "pin":
            cid = self._cid(args)
            if self.gate.is_solved(cid):
                raise Refused(f"{cid} is solved")
            if cid in self.held:
                raise Refused(f"{cid} is held; `unhold {cid}` first")
        if action == "resume" and self._preflight_hold:  # held by the start-up check
            if self.settings.queue.preflight:  # the driver checks again now (never here: HTB may be slow)
                self._preflight_at = float("-inf")  # no lock: a check in progress must not block this command
                checking = True
            else:  # the owner's override: queue.preflight = false
                with self.lock:
                    self._preflight_hold = None
        opened = None
        with self.lock:
            if action in ("pause", "resume"):
                self.paused = action == "pause"
                if action == "resume":  # the owner's start: the start gate and a halt open
                    opened = self._gated()
                    self.halted = self.start_gate = False
                    self._owner_go.clear()
            elif action == "pin":
                self.pinned = cid
                cleared = cid in self.owner_stopped
                self.owner_stopped.discard(cid)
            else:
                self.pinned = None
        self._ledger("queue", action=action, challenge=cid)
        if cleared:
            self._ledger("owner_cleared", challenge=cid)
        if action == "resume":
            self.gate.release("paused")
        message = {"pause": "queue paused: nothing new starts, but the running turn goes on and may start new sessions "
                            "(`halt` stops everything)",
                   "resume": ("queue resumes once the check of HTB's replies, running again now, passes (`status` "
                              "shows the result)" if checking else "queue running")
                             + ("" if self.settings.queue.enabled else " (but queue.enabled is false in settings)"),
                   "pin": f"{cid} runs next", "unpin": "no challenge pinned"}[action]
        if opened:
            message = f"Sapper started ({'after a halt' if opened == 'halt' else 'the start gate is open'}); " + message
        return True, message, {"queue": action, "pinned": self.pinned}

    def _op_flag_approve(self, args: dict, by: str):
        flag_id = self._text(args, "flag_id", 20)
        confirm = args.get("confirm_stale_instance", False)
        if not isinstance(confirm, bool):
            raise Refused("confirm_stale_instance must be true or false")
        result = self.gate.approve(flag_id, confirm_stale_instance=confirm)
        return True, f"{flag_id} approved: queued ahead of the others", result

    def _op_flag_record(self, args: dict, by: str):
        result = self.gate.record(self._text(args, "flag_id", 20), self._text(args, "verdict", 10),
                                  self._text(args, "expect_status", 20))
        return True, f"{result['flag_id']} recorded as {result['status']}", result

    # -- the time box and parallel mode --

    def _op_difficulty(self, args: dict, by: str):
        """The owner's difficulty for a challenge (``auto`` removes the override). The next turn's base box follows it;
        a running turn's deadline becomes its start + the new base + the extensions already granted, never earlier
        than now."""
        cid = self._cid(args)
        value = args.get("difficulty")
        if value not in (*config.DIFFICULTIES, "auto"):
            raise Refused(f"difficulty must be one of {', '.join(config.DIFFICULTIES)} or auto")
        self._ledger("difficulty_set", challenge=cid, difficulty=None if value == "auto" else value)
        with self.lock:
            if value == "auto":
                self.difficulty_owner.pop(cid, None)
            else:
                self.difficulty_owner[cid] = value
        difficulty, source = self._refresh_difficulty(cid)
        changed = None
        with self.lock:
            turn = self.current if self.current is not None and self.current.challenge == cid else None
            if turn is not None:
                extras = turn.granted_s + turn.owner_s
                box_s = max(self.settings.queue.box_for(difficulty), int(self.clock() - turn.box_start - extras) + 1)
                if box_s != turn.box_s:
                    self._ledger("box_changed", challenge=cid, turn_n=turn.turn_n, box_s=box_s,
                                 deadline_at=turn.box_start + box_s + extras, difficulty=difficulty)
                    turn.box_s = box_s
                    self._set_deadline_live(turn)
                    changed = (box_s, turn.deadline)
        if changed:
            self._event("box_changed", challenge=cid, text=f"{cid}: difficulty {difficulty} ({source}); the running "
                                                           f"turn's base box is now {changed[0]}s",
                        box_s=changed[0], deadline_at=changed[1], difficulty=difficulty)
        return True, (f"{cid}: difficulty {difficulty} ({source})"
                      + (f"; the running turn's box is now {changed[0]}s" if changed else
                         "; applies from its next turn")), {
            "difficulty": difficulty, "difficulty_source": source,
            "box_deadline_at": changed[1] if changed else None}

    def _op_extend(self, args: dict, by: str):
        """Add minutes (1-240) to the running turn's box now; not counted against ``max_extensions``, never past
        ``ends_at`` or the worker's launch limit (``_attempt``). Refused unless ``attempt_id`` names the attempt running
        on the challenge and it is not already stopping (a stop reason was returned or requested for it). While the
        verdicts of an ended attempt are awaited (``_await_verdicts``) it extends the turn's box all the same: the
        next attempt of the turn (a continue) gets it."""
        cid = self._cid(args)
        attempt_id = self._text(args, "attempt_id", 100)
        minutes = self._int(args, "minutes")
        if not 1 <= minutes <= EXTEND_MAX_MIN:
            raise Refused(f"minutes must be 1-{EXTEND_MAX_MIN}")
        ends_at = self.settings.ends_at
        with self.lock:
            self._running_on(cid, attempt_id)
            turn = self.current
            if turn is None or turn.challenge != cid:
                raise Refused(f"no turn of {cid} is running")
            if attempt_id in self._stops:
                raise Refused(f"{attempt_id} is already stopping ({self._stops[attempt_id]}); its box can no longer be "
                              f"extended")
            added, reach = minutes * 60, None
            for at, what in ((ends_at, "the event's end (ends_at)"),
                             (self._worker_until.get(attempt_id), "the time its worker was launched with; a longer "
                                                                  "box needs a new turn")):
                if at is not None and int(at - turn.deadline) < added:
                    added, reach = int(at - turn.deadline), what
            if added < 1:
                raise Refused(f"the box of {cid} already reaches {reach}")
            deadline = turn.deadline + added
            self._ledger("box_extended", challenge=cid, turn_n=turn.turn_n, by="owner", added_s=added,
                         extensions=turn.extensions, deadline_at=deadline, attempt_id=attempt_id)
            turn.owner_s += added
            self._set_deadline_live(turn)
        self._event("box_extended", challenge=cid, attempt_id=attempt_id,
                    text=f"{cid}: time box extended by {added}s ({by})", by="owner", added_s=added,
                    extensions=turn.extensions, deadline_at=deadline)
        amount = f"{added // 60} min" + (f" {added % 60} s" if added % 60 else "")
        return True, f"{cid}: time box extended by {amount}", {"added_s": added, "box_deadline_at": deadline}

    def _op_category(self, args: dict, by: str):
        """The owner's category for a challenge (one of the chain names in the settings; ``auto`` removes the
        override): the challenge's chain, kit and helpers follow it from its next turn."""
        cid = self._cid(args)
        value = args.get("category")
        names = sorted(self.settings.chain)
        if value != "auto" and value not in names:
            raise Refused(f"category must be one of {', '.join(names)} or auto")
        item = self.store.challenge(cid)
        self._ledger("category_set", challenge=cid, category=None if value == "auto" else value)
        with self.lock:
            if value == "auto":
                self.category_owner.pop(cid, None)
            else:
                self.category_owner[cid] = value
        if item.get("source") == "htb":
            category, source = self._refresh_category(cid)
        elif value != "auto":
            category, source = value, "owner"
            self.store.update_challenge(cid, category=value, category_source="owner")
        else:
            category, source = item.get("category"), item.get("category_source") or "manual"
        with self.lock:
            running = self.current is not None and self.current.challenge == cid
        return True, (f"{cid}: category {category} ({source}); applies from its next turn (its chain, kit and "
                      "helpers follow it)" + ("; the running turn keeps its category" if running else "")), {
            "category": category, "category_source": source}

    def _op_parallel(self, args: dict, by: str):
        """The owner's helpers mode for a challenge: ``on``, ``off`` or ``auto`` (the rule), stored in the ledger
        (``parallel_set``, only when it changes) and applied at once. Safe to call repeatedly (the page's button):

        - the running attempt (a worker, or an ended one whose flags' verdicts are awaited) is on a Codex lane, not
          already stopping, and would now get the other helpers value: it is stopped and a fresh attempt starts on the
          same lane in the same turn, time box, folder, container and NOTES.md (restart kind ``parallel``, the same
          machinery as ``hint``/``switch``: the new attempt id is in the reply; its note says it was restarted with
          helpers on/off at the owner's request);
        - a restart of the challenge (hint, switch or parallel) is already pending: nothing more is started; the
          pending attempt reads the mode when it starts, so rapid on/off/on calls never leave two attempts;
        - the running attempt is on another vendor's lane, is already stopping (solved, on hold, owner stop, box over),
          the controller is stopping, the challenge is solved or on hold, or nothing runs on it: no restart; the mode
          applies to its next Codex attempt;
        - the mode and the running attempt already agree: nothing changes.

        The reply says which of these happened. ``attempt_id`` is optional; when given it must name the running attempt
        (a stale or missing one is refused). A restart does not use the lane's refusal retry or its continues."""
        cid = self._cid(args)
        mode = args.get("mode")
        if mode not in PARALLEL_MODES:
            raise Refused(f"mode must be one of {', '.join(PARALLEL_MODES)}")
        attempt_id = self._text(args, "attempt_id", 100, required=False)
        item = self.store.challenge(cid)
        restart, agree = None, False
        with self.lock:
            if attempt_id:
                self._running_on(cid, attempt_id)
            if self.current is not None and self.current.challenge == cid and self.current.category:
                item = {**item, "category": self.current.category}  # the running turn's category, as `_attempt` uses
            changed = self.parallel_mode.get(cid, "auto") != mode
            if changed:
                self._ledger("parallel_set", challenge=cid, mode=mode)
                if mode == "auto":
                    self.parallel_mode.pop(cid, None)
                else:
                    self.parallel_mode[cid] = mode
            wanted = self._parallel_for(item, "codex")
            word = "on" if wanted else "off"
            later = f"helpers {word} for {cid} from its next sol session"
            active = self.active if self.active is not None and self.active.challenge == cid else None
            if active is None and self._awaiting is not None and self._awaiting.challenge == cid:
                active = self._awaiting
            pending = self._next if self._next is not None and self._next["challenge"] == cid else None
            if pending is not None:
                shown = self._show(pending["lane"])
                message = (f"a restart of {cid} is already pending (attempt {pending['attempt_id']} on {shown}); it "
                           + (f"starts with helpers {word}" if self._agent(pending["lane"]) == "codex" else
                              f"is not a sol session: {later}"))
            elif self._stopping.is_set():
                message = f"{later}; the controller is stopping"
            elif self.gate.is_solved(cid) or self.gate.wrong_count(cid) >= self.settings.wrong_cap:
                message = f"{cid} is {'solved' if self.gate.is_solved(cid) else 'on hold'}; {later}"
            elif active is None:
                message = f"{later}; nothing runs on it now"
            elif self._agent(active.lane) != "codex":
                message = f"{later}; the current session is on {self._show(active.lane)}"
            elif active.attempt_id in self._stops:
                message = (f"{later}; the current session ({active.attempt_id}) is already stopping "
                           f"({self._stops[active.attempt_id]})")
            elif bool((self.live.get(cid) or {}).get("parallel")) == wanted:
                agree = True
                message = (f"helpers already {word} for {cid}'s session on {self._show(active.lane)}; "
                           + ("mode stored, no restart" if changed else "nothing changed"))
            else:
                new_id = new_attempt_id(cid, "codex")
                self._next = {"challenge": cid, "kind": "parallel", "lane": active.lane, "note": None,
                              "attempt_id": new_id}
                self._stops[active.attempt_id] = "parallel"
                restart = (active, new_id)
                message = (f"restarting {cid} on {self._show(active.lane)} with helpers {word}: attempt {new_id} "
                           "(same time box, folder and container; it continues from NOTES.md)")
        if mode == "auto":
            message += f" (auto: the rule gives helpers {word} for {normalise_category(item.get('category'))})"
        elif not changed and restart is None and not agree:
            message += f" (mode {mode} unchanged)"
        if restart is not None:
            old, new_id = restart
            self._event("parallel_restart", challenge=cid, attempt_id=old.attempt_id, lane=old.lane,
                        text=f"{cid}: restarting on {self._show(old.lane)} with helpers {word} at the owner's request "
                             f"(attempt {new_id})", helpers=wanted, next_attempt_id=new_id)
        data = {"mode": mode, "helpers": wanted, "changed": changed, "restarted": restart is not None,
                "attempt_id": restart[1] if restart else None}
        return True, message, data
