"""The monitoring page's view (Plan 009 §4.5): pure functions from what the page server read to the JSON the browser
draws. No IO and no clock here: ``Model.now`` is the page server's clock (``time.time()``), injected by the caller.

``build_view(model)`` is ``/api/view``; ``build_detail(model, challenge_id)`` is ``/api/challenge/<id>``. Both return
plain data; ``finish(data, Masker(values))`` then masks **every** string in it (known flag values of 6 or more
characters or of brace form, and each match of ``GENERIC_FLAG``, become ``HTB{••••}``), hides "mythos", "opus" and
"cyber" in free text (``SCRUBBED_KEYS``), and only after that cuts strings to length (400 characters;
``notes_md`` 64 KB). The page server publishes only finished data.

Times are Unix seconds (float) from the page server's clock. A timestamp of something that already happened
(heartbeat, activity, solve, step) that is null, not a number, or more than 2 s in the future is **unknown**: it is
null in the view and every duration built on it is null. Planned times (``ends_at``, ``retry_after``, deadlines,
``limited_until``, ``next_try_at``) may lie in the future. Durations (``*_s``) are computed at ``server_now``; the
browser keeps them ticking with ``server_now + (its clock now - its clock when the answer arrived)``.

**/api/view** (``schema`` 1)::

    schema            1 (this view's schema; not state.json's)
    server_now        float: the page server's clock when the view was built
    server_started_at float
    demo              bool: the server runs with --demo (the browser loads demo.js; the rest is the empty view)
    stale             bool: the newest read failed; this is the last good view (``stale_since``: when it began)
    stale_since       float | null
    stale_reason      str (only while stale): why, e.g. "state.json is not JSON"
    partial           [str]: inputs cut by a size limit this cycle: "state", "events", "flags", "steps", "notes"
    event             null (no event yet) | {slug, name, pinned, other_event, starts_at, ends_at, elapsed_s, left_s,
                      over, submit_mode, flag_pattern_confirmed}
                      (``pinned``: the event the server follows; ``other_event``: what current.json names when it is
                      another event, else null)
    controller        {alive, heartbeat_at, age_s, pid, version, htb_client ("real"|"fake"|"none"|null),
                      htb_client_state ("ok"|"down"|"mapping_mismatch"|null), htb_client_reason, blocked}
                      (``alive``: a heartbeat less than 10 s old by the server's clock)
    vpn               {iface, exists, up (bool|null), required}
    counts            {solved, total, in_play, points_solved (int|null), flags: {pending, ok, wrong, held,
                      rejected, reconciling, total}}
                      (pending = queued + sending + not_sent + unknown; ok = correct + owner_ok;
                      wrong = incorrect + owner_bad; a rejected flag is not wrong)
    vendors           [{id, health ("ok"|"limited"|"blocked"|str), limited_until, since, challenge, status_text,
                      usage}]; ``usage`` is null (probes off) or {ok, windows: [{label, kind, left (0..1),
                      resets_at}], balance, currency, available, out_of_balance, note, plan, last_ok_at,
                      last_try_at, error, off, off_reason}
    ambient           {mode: "calm"|"idle"|"attention"|"down", key: display key of the first alarm | null}
    alarm_count       int: alarm tiles in ``strip``
    strip             [tile]: the NEEDS YOU strip, alarms first (system, then challenges, oldest first), then
                      notes; tile = {key, kind ("alarm"|"note"), system (bool), challenge (id|null), title, state,
                      display_key, reason, lane, attempt_n, since, since_s, until}
                      (challenge tiles: ``state`` is the display word, ``display_key`` its key, ``key`` is
                      "challenge:<id>"; system tiles: ``state`` "", ``display_key`` null; ``until`` is a planned
                      time: ALL LANES LIMITED's first reset, COOLING's lane-free time)
                      system tile keys: controller_down, schema_mismatch, client_down, attempts_blocked,
                      vpn_down, queue_idle, all_limited, flags_held, flags_rejected, queue_paused, fake_client,
                      manual_mode, other_event, event_over, all_solved
    board             {rows: [row], new: [chip], solved: [chip]}; rows are the challenges in play (needs owner,
                      live, idle incl. COOLING and NO LANES; a solve stays a row for 20 s), sorted by ``group``;
                      chip = {id, name, category, solved_at, lane}
    running           null | the running attempt (below)
    idle_panel        null (something runs) | {queue_state, text, next: [queue item], since}
    queue             {state ("running"|"paused"|"idle"|null), pinned, current, waiting (bool), paused_after_turn
                      (bool), box_deadline_at, box_left_s, next: [{n, id, name, revisit}], text}
    timeline          {bucket_s: 300, origin, counts: [int], no_data_before, solves: [{at, challenge}]}
                      (``counts[i]`` = unique tool starts the page server saw in [origin + i*300, +300))
    feed              [{seq, at, type, kind, challenge, lane, text}]: the last 80 events, newest first (``lane``:
                      the display name, as in rows)
    feed_total        int: events read since the log began (or the page server started reading it)

``row`` (board rows, tiles' source, the detail's ``row``)::

    id, name, category, state (008's: new|running|idle|needs_owner|stuck|solved|on_hold|other),
    display (the word: SOLVED, ON HOLD, WON'T RUN, ERROR, COOLING, NO LANES, TARGET DOWN, FLAG SUBMITTED,
    FLAG QUEUED, LIMIT, BLOCKED, STUCK?, RUNNING, IDLE, NEW, or 008's state upper-cased when unknown),
    display_key (solved, on_hold, wont_run, error, cooling, no_lanes, target_down, flag_submitted, flag_queued,
    limit, blocked, quiet, running, idle, new, unknown), kind ("alarm"|"note"|null), needs_owner (kind == alarm),
    group (0 needs owner, 1 live, 2 idle, 3 new, 4 solved), reason (line 2 text), note (008's last_note),
    lane (the lane's display name, never its id; null when state.json names none), lane_short, attempt_id, attempt_n, turns, run_s, quiet_s, attempt_started_at, attempt_deadline_at,
    time_limit_s, last_activity_at, solved_at, solved_after_s, last_end, last_step, wrong_flags, held_flags,
    points, solves, target, instance_n, eligible (bool|null), skip_reason, until (COOLING: lane free at),
    since, since_s, extra ({key: scalar} of any other field 008 adds, e.g. a time box or ``parallel``)

``running`` (the NOW RUNNING panel)::

    row (as above), steps: last 150 [step], steps_total (unique starts seen), steps_partial, steps_unavailable
    (str|null), steps_scope ("main-agent tool calls"), activity {bucket_s: 60, end, counts: [30 ints]},
    deadline_at, box_deadline_at, left_s

``step``: {id, at, inferred, tool, text, status ("running"|"ok"|"err"|"interrupted"), dur_s}; ``at`` null =
unknown (seen before the page server started, in a log without times); ``inferred`` = the time is when the page
server first saw it.

**/api/challenge/<id>**: {schema, server_now, stale, id, row, attempt_id, attempt_running, agent, steps (last 300),
steps_total, steps_partial, steps_unavailable, steps_scope, notes_md (str|null), notes_partial, notes_missing,
notes_error, flags: [flag], alerts: [{seq, at, type, kind, text}] (newest first, at most 60)}.

``flag``: {id, challenge, attempt_id, status, word, tone ("ok"|"bad"|"pending"|"warn"|"muted"), held_reason,
reject_reason, unknown_kind, reconciling (unknown with a next_try_at), found_at, sent_at, decided_at, next_try_at,
instance_n, tries, override, pattern_mismatch, masked ("••••••••")}. The value is only in ``/api/flag/<id>``.

**Display states**, first match wins (``display``): solved → SOLVED; on_hold → ON HOLD (alarm); not running and
``eligible`` false with ``skip_reason`` in max_turns, no_files, no_target, owner_stopped, held → WON'T RUN (alarm; skipped
when ``eligible`` is absent); needs_owner → ERROR (alarm when not eligible or ``eligible`` is absent, else a note
"the queue retries it"); stuck with a future ``retry_after`` → COOLING (the queue waits it out by itself);
stuck → NO LANES (note); running with the target down for the current instance (``target_ok`` false and
``target_checked_at`` under 90 s old; without ``target_ok``, the newest target_down / target_up / target_changed event
says) → TARGET DOWN (alarm); running with a flag of the current attempt ``sending`` → FLAG SUBMITTED; ``queued`` or
``not_sent`` → FLAG QUEUED; a ``rate_limited`` event of the challenge in the last 8 s → LIMIT; a ``refusal`` event in
the last 8 s → BLOCKED; running and quiet for ``quiet_s`` (300) → STUCK? (note); running → RUNNING; idle → IDLE;
new → NEW. No behaviour depends on a category name.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field

VIEW_SCHEMA = 1
STATE_SCHEMA = 1
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
FLAG_ID_RE = re.compile(r"F[1-9][0-9]{0,8}")
EXTRA_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,39}")
MASK = "HTB{••••}"
MASKED_VALUE = "••••••••"
GENERIC_FLAG = re.compile(r"[A-Za-z0-9_]{2,16}\{[^\s{}]{3,200}\}")
DOWN_AFTER_S = 10.0
FLASH_S = 8.0
LINGER_S = 20.0
TARGET_FRESH_S = 90.0
CLOCK_SLACK_S = 2.0
BUCKET_S = 300
ACTIVITY_BUCKET_S, ACTIVITY_BUCKETS = 60, 30
FEED_N = 80
RUNNING_STEPS, DETAIL_STEPS = 150, 300
ALERTS_N = 60
MAX_CHALLENGES = 200
TEXT_CAP, NOTES_CAP = 400, 65536
STEPS_SCOPE = "main-agent tool calls"

KNOWN_ROW_KEYS = {
    "id", "name", "category", "state", "lane", "attempt_id", "attempt_n", "instance_n", "wrong_flags", "held_flags",
    "resumes", "time_limit_s", "attempt_started_at", "attempt_deadline_at", "last_activity_at", "solved_at",
    "retry_after", "target", "auto_submit", "hold_reason", "turns", "solves", "points", "eligible", "skip_reason",
    "target_ok", "target_checked_at", "last_note", "last_end", "solved_by", "kind", "kind_source", "lane_display"}
ALARM_SKIPS = {"max_turns": "turn limit reached", "no_files": "no files: the download failed or is not possible",
               "no_target": "no target: the container cannot be started", "owner_stopped":
               "stopped by the owner: start or pin it to run it again", "held": "held by the owner: unhold it to run it"}
# The controller's enum values (state.py) in words for the owner, the same words as static/app.js's maps; an unknown
# value is shown with spaces for underscores (``words``). The machine values stay in their own fields.
HELD_WORDS = {"manual_mode": "manual mode: held for you to send", "wrong_cap": "3 wrong flags reached",
              "unknown": "HTB gave no clear answer", "client_unavailable": "HTB client unavailable",
              "candidate_cap": "too many flag candidates", "stale_instance": "found on an older instance",
              "paused": "held until you start Sapper (queue resume)",
              "decoy_file_only": "also in the challenge files: you decide"}
REJECT_WORDS = {"sanity": "not a real flag", "decoy": "found in the challenge files",
                "no_provenance": "not seen in any command output"}
LAST_END_WORDS = {"solved": "solved", "on_hold": "on hold", "owner_stopped": "stopped by you", "halted": "halted by you",
                  "held": "held by you",
                  "timeout": "time box over", "finished": "finished unsolved", "error": "ended in an error",
                  "chain_exhausted": "every lane tried this turn", "rate_limited": "usage limit",
                  "event_ended": "the event ended", "controller_restart": "closed at a controller restart"}
UNKNOWN_WORDS = {"no_reply": "HTB did not reply", "unparsed_reply": "HTB reply not understood"}
# A flag's current status in words; only ``incorrect`` (HTB said wrong) is red. A rejected flag was never sent.
FLAG_WORDS = {"queued": ("Sending to HTB…", "pending"), "sending": ("Sending to HTB…", "pending"),
              "unknown": ("Sent, waiting for HTB", "warn"), "correct": ("Correct (HTB)", "ok"),
              "incorrect": ("Wrong (HTB said incorrect)", "bad"), "held": ("Held for you, not sent", "warn"),
              "rejected": ("Blocked by Sapper, never sent", "muted"), "duplicate": ("Not sent (duplicate)", "muted"),
              "superseded": ("Not sent (already solved)", "muted"), "not_sent": ("Not sent yet", "pending"),
              "owner_ok": ("Correct (marked by you)", "ok"), "owner_bad": ("Wrong (marked by you)", "warn")}
GATE_REJECT_RE = re.compile(r"^(F[1-9][0-9]{0,8}) rejected \(([^)]*)\)")
PENDING, OK, WRONG = ("queued", "sending", "not_sent", "unknown"), ("correct", "owner_ok"), ("incorrect", "owner_bad")
LIVE_KEYS = ("running", "quiet", "blocked", "limit", "flag_submitted", "flag_queued", "target_down")
# event type -> feed kind; the browser colours by kind. Unknown types are "plain".
FEED_KINDS = {
    "turn_started": "start", "attempt_started": "start", "turn_resumed": "start",
    "attempt_ended": "end", "turn_ended": "end", "turn_skipped": "end",
    "refusal": "refusal", "rate_limited": "limit", "failover": "failover", "retry": "failover",
    "flag_candidate": "flag", "flag_queued": "flag", "flag_sent": "flag", "flag_approved": "flag",
    "flag_correct": "good", "solved": "good", "flag_owner_verdict": "flag",
    "flag_incorrect": "bad", "on_hold": "bad", "needs_owner": "bad", "target_down": "bad",
    "controller_error": "bad", "htb_error": "bad", "gate_error": "bad", "callback_error": "bad",
    "verdicts_unwritable": "bad",
    "flag_held": "warn", "flag_unknown": "warn", "flag_rejected": "warn", "queue_idle": "warn",
    "queue_waiting": "warn", "interrupted": "warn", "recovered": "warn",
    "flag_duplicate": "info", "flag_superseded": "info", "command": "info", "operation": "info",
    "settings_changed": "info", "challenge_added": "info", "imported": "info", "download": "info",
    "target_changed": "info", "target_up": "info", "htb_client": "info", "controller_started": "info",
    "controller_stopped": "info", "container": "info"}
ALERT_TYPES = {"refusal", "rate_limited", "failover", "retry", "needs_owner", "on_hold", "target_down", "target_up",
               "target_changed", "flag_held", "flag_rejected", "flag_unknown", "turn_skipped", "interrupted",
               "controller_error", "htb_error", "gate_error", "recovered"}
SINCE_TYPES = {"on_hold": ("on_hold",), "wont_run": ("turn_ended", "turn_skipped"), "error": ("needs_owner",),
               "cooling": ("rate_limited", "turn_ended"), "no_lanes": ("turn_ended",), "target_down": ("target_down",),
               "flag_submitted": ("flag_sent",), "flag_queued": ("flag_candidate", "flag_queued"),
               "limit": ("rate_limited",), "blocked": ("refusal",), "idle": ("turn_ended",)}


@dataclass
class Model:
    """What the page server read in one cycle. Every field has a harmless default, so tests set only what they need.

    ``events``: the tail of ``events.jsonl`` (oldest first, cleaned dicts); ``latest``: ``(challenge | None, type)``
    → the newest event of that type; ``latest_attempt``: challenge → attempt id of its newest ``attempt_started``;
    ``steps``: attempt id → ``StepReader.view()``; ``notes``: challenge → {text, partial, missing, error};
    ``timeline``: {origin, counts}; ``usage``: vendor → probe result (None: probes off); ``vpn``: {iface, exists,
    up, required}."""
    now: float
    started_at: float = 0.0
    pinned: str | None = None
    current_event: str | None = None
    state: dict | None = None
    events: list = field(default_factory=list)
    latest: dict = field(default_factory=dict)
    latest_attempt: dict = field(default_factory=dict)
    feed_total: int = 0
    steps: dict = field(default_factory=dict)
    notes: dict = field(default_factory=dict)
    timeline: dict = field(default_factory=dict)
    usage: dict | None = None
    vpn: dict = field(default_factory=dict)
    quiet_s: float = 300.0
    partial: list = field(default_factory=list)
    demo: bool = False


# ---------------------------------------------------------------- small typed getters (state.json is data, not code)

def _num(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) else None


def _int(value) -> int | None:
    number = _num(value)
    return int(number) if number is not None and abs(number) < 2 ** 53 else None


def _str(value) -> str | None:
    return value if isinstance(value, str) else None


def _id(value) -> str | None:
    return value if isinstance(value, str) and ID_RE.fullmatch(value) else None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _past(value, now: float) -> float | None:
    """A timestamp of something that happened: null when unknown or in the future (beyond the slack)."""
    number = _num(value)
    return number if number is not None and number <= now + CLOCK_SLACK_S else None


def _age(value, now: float) -> float | None:
    ts = _past(value, now)
    return max(0.0, now - ts) if ts is not None else None


def _left(value, now: float) -> float | None:
    ts = _num(value)
    return max(0.0, ts - now) if ts is not None else None


def words(table: dict, value) -> str:
    """An enum value in words (``table``); ``refused:<kind>`` as "refused (<kind>)"; an unknown value with spaces."""
    if not isinstance(value, str) or not value:
        return ""
    if value in table:
        return table[value]
    if table is LAST_END_WORDS and value.startswith("refused:"):
        return f"refused ({value[len('refused:'):].replace('_', ' ')})"
    return value.replace("_", " ")


def _held_words(flag: dict) -> str:
    """Why a flag waits for the owner: its held reason, or for an unknown verdict the kind of unknown."""
    if flag["held_reason"]:
        return words(HELD_WORDS, flag["held_reason"])
    if flag["unknown_kind"]:
        return words(UNKNOWN_WORDS, flag["unknown_kind"])
    return words(HELD_WORDS, flag["status"])


def short_lane(lane) -> str:
    return lane.split("-")[0] if isinstance(lane, str) and lane else ""


# ---------------------------------------------------------------- masking

class Masker:
    """Replaces known flag values (≥ 6 characters, or of brace form) and generic flag shapes with ``MASK``."""

    def __init__(self, values=()):
        forms = set()
        for value in values:
            if not isinstance(value, str):
                continue
            for form in (value, value.strip(), json.dumps(value)[1:-1]):
                brace = "{" in form and form.endswith("}") and len(form) >= 3
                if len(form) >= 6 or brace:
                    forms.add(form)
        ordered = sorted(forms, key=len, reverse=True)[:5000]
        self.known = re.compile("|".join(re.escape(f) for f in ordered)) if ordered else None

    def __call__(self, text: str) -> str:
        if self.known is not None:
            text = self.known.sub(MASK, text)
        return GENERIC_FLAG.sub(MASK, text)


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


OWNER_WORDS = re.compile(r"mythos|opus|cyber", re.I)  # never on the page (the owner's rule)
# Free text: the agent's tool calls and NOTES.md, event text, and the reasons and notes built from event text.
SCRUBBED_KEYS = {"tool", "text", "last_step", "notes_md", "reason", "note"}


def finish(data, masker: Masker, key: str | None = None):
    """``data`` with every string masked, then cut to length (``notes_md``: 64 KB, others 400 characters). Under a
    ``SCRUBBED_KEYS`` key, ``OWNER_WORDS`` then become ``•••`` (after the flag masking, so a flag holding one is still
    masked whole)."""
    if isinstance(data, str):
        text = masker(data)
        if key in SCRUBBED_KEYS:
            text = OWNER_WORDS.sub("•••", text)
        return _cut(text, NOTES_CAP if key == "notes_md" else TEXT_CAP)
    if isinstance(data, dict):
        return {(finish(k, masker) if isinstance(k, str) else k): finish(v, masker, k) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [finish(v, masker, key) for v in data]
    return data


# ---------------------------------------------------------------- flags

def flag_row(flag: dict, now: float) -> dict | None:
    fid = flag.get("id")
    if not isinstance(fid, str) or not FLAG_ID_RE.fullmatch(fid):
        return None
    status = _str(flag.get("status")) or "unknown"
    next_try = _num(flag.get("next_try_at"))
    reconciling = status == "unknown" and next_try is not None
    word, tone = FLAG_WORDS.get(status, (status, "muted"))
    if status == "held" and flag.get("held_reason") == "unknown":
        word = "Held for you"  # already sent; HTB gave no clear answer
    return {"id": fid, "challenge": _id(flag.get("challenge")), "attempt_id": _str(flag.get("attempt_id")),
            "status": status, "word": word, "tone": tone, "held_reason": _str(flag.get("held_reason")),
            "reject_reason": _str(flag.get("reject_reason")), "unknown_kind": _str(flag.get("unknown_kind")),
            "reconciling": reconciling, "found_at": _past(flag.get("found_at"), now),
            "sent_at": _past(flag.get("sent_at"), now), "decided_at": _past(flag.get("decided_at"), now),
            "next_try_at": next_try, "instance_n": _int(flag.get("instance_n")), "tries": _int(flag.get("tries")),
            "override": bool(flag.get("override")), "pattern_mismatch": bool(flag.get("pattern_mismatch")),
            "masked": MASKED_VALUE}


def is_held(flag: dict) -> bool:
    """Held for the owner: status held, or unknown with no further automatic try."""
    return flag["status"] == "held" or (flag["status"] == "unknown" and flag["next_try_at"] is None)


def flag_counts(flags: list[dict]) -> dict:
    statuses = [f["status"] for f in flags]
    return {"pending": sum(s in PENDING for s in statuses), "ok": sum(s in OK for s in statuses),
            "wrong": sum(s in WRONG for s in statuses), "held": sum(is_held(f) for f in flags),
            "rejected": statuses.count("rejected"), "reconciling": sum(f["reconciling"] for f in flags),
            "total": len(flags)}


# ---------------------------------------------------------------- the parsed state

class _Ctx:
    """``state.json`` read defensively, plus the model, for the rules below."""

    def __init__(self, m: Model):
        self.m, self.now = m, m.now
        s = m.state if isinstance(m.state, dict) else {}
        self.event = _dict(s.get("event"))
        self.controller = _dict(s.get("controller"))
        self.queue = _dict(s.get("queue"))
        vendors = _dict(s.get("vendors"))
        self.vendors = {k: _dict(v) for k, v in vendors.items() if isinstance(k, str) and ID_RE.fullmatch(k)}
        self.challenges = []
        seen = set()
        for item in s.get("challenges") if isinstance(s.get("challenges"), list) else []:
            cid = _id(_dict(item).get("id"))
            if cid and cid not in seen:
                seen.add(cid)
                self.challenges.append(item)
        self.challenges = self.challenges[:MAX_CHALLENGES]
        self.by_id = {c["id"]: c for c in self.challenges}
        raw_flags = s.get("flags") if isinstance(s.get("flags"), list) else []
        self.flags = [f for f in (flag_row(_dict(x), self.now) for x in raw_flags) if f is not None]
        hb = _past(self.controller.get("heartbeat_at"), self.now)
        self.alive = m.state is not None and hb is not None and self.now - hb < DOWN_AFTER_S
        lanes = s.get("lanes") if isinstance(s.get("lanes"), list) else []
        self.names = {lane["id"]: lane["display"] for lane in lanes
                      if isinstance(lane, dict) and _str(lane.get("id")) and _str(lane.get("display"))}

    def lane(self, item: dict) -> str | None:
        """The display name of ``item``'s lane (its ``lane_display``, else state.json's ``lanes`` table); never the
        internal lane id, so None when neither names it."""
        return _str(item.get("lane_display")) or self.names.get(_str(item.get("lane")))

    def latest(self, challenge, *types) -> dict | None:
        found = [self.m.latest.get((challenge, t)) for t in types]
        found = [e for e in found if isinstance(e, dict) and _num(e.get("at")) is not None]
        return max(found, key=lambda e: (e["at"], e.get("seq") or 0)) if found else None

    def recent(self, challenge, kind: str, within: float) -> dict | None:
        event = self.latest(challenge, kind)
        if event is None:
            return None
        age = self.now - event["at"]
        return event if -CLOCK_SLACK_S <= age < within else None

    def latest_any(self, *types) -> dict | None:
        """The newest event of any of ``types``, whatever its challenge."""
        found = [e for (_, t), e in self.m.latest.items() if t in types and isinstance(e, dict)
                 and _num(e.get("at")) is not None]
        return max(found, key=lambda e: (e["at"], e.get("seq") or 0)) if found else None

    def attempt_flags(self, c: dict) -> list[dict]:
        aid = c.get("attempt_id")
        return [f for f in self.flags if aid and f["attempt_id"] == aid and f["challenge"] == c["id"]]


# ---------------------------------------------------------------- display states

def _target_down(ctx: _Ctx, c: dict) -> bool:
    if "target_ok" in c:
        checked = _past(c.get("target_checked_at"), ctx.now)
        return c.get("target_ok") is False and checked is not None and ctx.now - checked < TARGET_FRESH_S
    event = ctx.latest(c["id"], "target_down", "target_up", "target_changed")
    return event is not None and event.get("type") == "target_down"


def _display(ctx: _Ctx, c: dict) -> tuple[str, str, str | None, str]:
    """``(display, key, kind, reason)`` by the first matching rule (module docstring)."""
    state = _str(c.get("state")) or "unknown"
    has_eligible = "eligible" in c
    eligible = bool(c.get("eligible")) if has_eligible else None
    skip = _str(c.get("skip_reason"))
    if state == "solved":
        if c.get("solved_by") == "team":  # HTB's team solves list it; no flag of ours decided it
            return "SOLVED", "solved", None, "solved by the team"
        return "SOLVED", "solved", None, f"solved on {ctx.lane(c)}" if ctx.lane(c) else "solved"
    if state == "on_hold":
        wrong = _int(c.get("wrong_flags")) or 0
        hold = _str(c.get("hold_reason"))
        why = f"{wrong} wrong flags" if hold in (None, "wrong_cap") else f"held: {words(HELD_WORDS, hold)}"
        return "ON HOLD", "on_hold", "alarm", f"{why} · worker stopped, the queue moved on"
    if has_eligible and eligible is False and state != "running" and skip in ALARM_SKIPS:
        return "WON'T RUN", "wont_run", "alarm", ALARM_SKIPS[skip]
    if state == "needs_owner":
        end = words(LAST_END_WORDS, _str(c.get("last_end")) or "error")
        if eligible or skip == "cooldown":
            return "ERROR", "error", "note", f"last attempt: {end} · the queue retries it"
        return "ERROR", "error", "alarm", f"last attempt: {end}"
    if state == "stuck":
        until = _num(c.get("retry_after"))
        if until is not None and until > ctx.now:
            return "COOLING", "cooling", None, "every lane of its chain cools down · the queue goes on by itself"
        return "NO LANES", "no_lanes", "note", "no lane free this turn"
    if state == "running":
        if _target_down(ctx, c):
            target = _str(c.get("target")) or "the target"
            return "TARGET DOWN", "target_down", "alarm", f"{target} refused 3 connections in a row"
        mine = ctx.attempt_flags(c)
        sending = [f for f in mine if f["status"] == "sending"]
        if sending:
            return "FLAG SUBMITTED", "flag_submitted", None, f"flag {sending[-1]['id']} sent · waiting for HTB"
        queued = [f for f in mine if f["status"] in ("queued", "not_sent")]
        if queued:
            return "FLAG QUEUED", "flag_queued", None, f"flag {queued[-1]['id']} queued · not at HTB yet"
    limit = ctx.recent(c["id"], "rate_limited", FLASH_S)
    if limit is not None:
        return "LIMIT", "limit", None, _str(limit.get("text")) or "usage limit"
    refusal = ctx.recent(c["id"], "refusal", FLASH_S)
    if refusal is not None:
        return "BLOCKED", "blocked", None, _str(refusal.get("text")) or "refused"
    if state == "running":
        quiet = _age(c.get("last_activity_at"), ctx.now)
        if quiet is not None and quiet >= ctx.m.quiet_s:
            return "STUCK?", "quiet", "note", f"quiet for {int(quiet // 60)} min"
        return "RUNNING", "running", None, _str(c.get("last_note")) or ""
    if state == "idle":
        return "IDLE", "idle", None, words(LAST_END_WORDS, _str(c.get("last_end")))
    if state == "new":
        return "NEW", "new", None, ""
    return state.upper().replace("_", " ")[:40], "unknown", None, ""


def _group(key: str, kind: str | None) -> int:
    if kind == "alarm":
        return 0
    if key in LIVE_KEYS:
        return 1
    if key == "new":
        return 3
    if key == "solved":
        return 4
    return 2


def _extra(c: dict) -> dict:
    out = {}
    for key, value in c.items():
        if key in KNOWN_ROW_KEYS or not isinstance(key, str) or not EXTRA_KEY_RE.fullmatch(key):
            continue
        if value is None or isinstance(value, (bool, str)) or _num(value) is not None:
            out[key] = value
        if len(out) >= 20:
            break
    return out


def _last_step(m: Model, aid) -> str | None:
    info = m.steps.get(aid) if isinstance(aid, str) else None
    steps = (info or {}).get("steps") or []
    if not steps:
        return None
    last = steps[-1]
    return f"{last['tool']} {last['text']}".strip()


def build_row(ctx: _Ctx, c: dict) -> dict:
    now, m = ctx.now, ctx.m
    display, key, kind, reason = _display(ctx, c)
    state = _str(c.get("state")) or "unknown"
    running = state == "running"
    started = _past(c.get("attempt_started_at"), now)
    solved_at = _past(c.get("solved_at"), now)
    since_event = ctx.latest(c["id"], *SINCE_TYPES.get(key, ()))
    since = since_event["at"] if since_event else None
    if key in ("running", "quiet"):
        since = started
    elif key == "solved":
        since = solved_at
    since = _past(since, now)
    lane = ctx.lane(c)
    return {
        "id": c["id"], "name": _str(c.get("name")) or c["id"], "category": _str(c.get("category")) or "",
        "state": state, "display": display, "display_key": key, "kind": kind, "needs_owner": kind == "alarm",
        "group": _group(key, kind), "reason": reason, "note": _str(c.get("last_note")), "lane": lane,
        "lane_short": short_lane(lane), "attempt_id": _str(c.get("attempt_id")),
        "attempt_n": _int(c.get("attempt_n")), "turns": _int(c.get("turns")),
        "run_s": _age(started, now) if running else None,
        "quiet_s": _age(c.get("last_activity_at"), now) if running else None,
        "attempt_started_at": started, "attempt_deadline_at": _num(c.get("attempt_deadline_at")),
        "time_limit_s": _int(c.get("time_limit_s")), "last_activity_at": _past(c.get("last_activity_at"), now),
        "solved_at": solved_at, "solved_by": _str(c.get("solved_by")),
        "kind_label": "files only (guessed from HTB's reply)" if c.get("kind_source") == "inferred" else None,
        "solved_after_s": (solved_at - started) if solved_at is not None and started is not None
        and solved_at >= started else None,
        "last_end": _str(c.get("last_end")), "last_step": _last_step(m, c.get("attempt_id")) if running else None,
        "wrong_flags": _int(c.get("wrong_flags")), "held_flags": _int(c.get("held_flags")),
        "points": _int(c.get("points")), "solves": _int(c.get("solves")), "target": _str(c.get("target")),
        "instance_n": _int(c.get("instance_n")),
        "eligible": c.get("eligible") if isinstance(c.get("eligible"), bool) else None,
        "skip_reason": _str(c.get("skip_reason")),
        "until": _num(c.get("retry_after")) if key == "cooling" else None,
        "since": since, "since_s": _age(since, now), "extra": _extra(c)}


def _sort_rows(rows: list[dict], queue_next: list[str]) -> list[dict]:
    position = {cid: i for i, cid in enumerate(queue_next)}

    def key(pair):
        i, row = pair
        group = row["group"]
        if group == 0:
            return (0, row["since"] if row["since"] is not None else float("inf"), i)
        if group == 4:
            return (4, -(row["solved_at"] or 0), i)
        return (group, position.get(row["id"], len(position)), i)
    return [row for _, row in sorted(enumerate(rows), key=key)]


# ---------------------------------------------------------------- tiles

def _tile(key, kind, title, reason="", *, since=None, until=None, now=0.0) -> dict:
    since = _past(since, now)
    return {"key": key, "kind": kind, "system": True, "challenge": None, "title": title, "state": "",
            "display_key": None, "reason": reason, "lane": None, "attempt_n": None, "since": since,
            "since_s": _age(since, now), "until": until}


def _vendor_rows(ctx: _Ctx) -> list[dict]:
    now, out = ctx.now, []
    names = ["claude", "codex", "deepseek"] + sorted(k for k in ctx.vendors if k not in ("claude", "codex", "deepseek"))
    for name in names:
        v = ctx.vendors.get(name, {})
        health = _str(v.get("health")) or "ok"
        until = _num(v.get("limited_until"))
        if health == "limited":
            text = "LIMIT"
        elif health == "blocked":
            text = "last run blocked"
        else:
            text = health
        usage = (ctx.m.usage or {}).get(name) if ctx.m.usage is not None else None
        out.append({"id": name, "health": health, "limited_until": until, "since": _past(v.get("since"), now),
                    "challenge": _id(v.get("challenge")), "status_text": text, "usage": usage})
    return out


def _system_tiles(ctx: _Ctx, rows: list[dict]) -> list[dict]:
    m, now = ctx.m, ctx.now
    tiles = []
    controller = ctx.controller
    if not ctx.alive:
        hb = _past(controller.get("heartbeat_at"), now)
        reason = "no state.json yet" if m.state is None else "no heartbeat for 10 s"
        tiles.append(_tile("controller_down", "alarm", "CONTROLLER DOWN", reason, since=hb, now=now))
    client, client_state = _str(controller.get("htb_client")), _str(controller.get("htb_client_state"))
    if ctx.alive and client == "real" and client_state in ("down", "mapping_mismatch"):
        title = "HTB CLIENT DOWN" if client_state == "down" else "MAPPING MISMATCH"
        reason = (_str(controller.get("htb_client_reason")) or "") + " · flags cannot be sent"
        tiles.append(_tile("client_down", "alarm", title, reason.strip(" ·"), now=now,
                           since=(ctx.latest(None, "htb_client") or {}).get("at")))
    if ctx.alive and _str(controller.get("blocked")):
        tiles.append(_tile("attempts_blocked", "alarm", "ATTEMPTS BLOCKED", controller["blocked"], now=now,
                           since=(ctx.latest(None, "recovered") or {}).get("at")))
    vpn = m.vpn or {}
    if vpn.get("required") and vpn.get("up") is not True:
        tiles.append(_tile("vpn_down", "alarm", "VPN INTERFACE DOWN",
                           f"{vpn.get('iface') or 'the interface'} is " + ("down" if vpn.get("exists") else "missing"),
                           now=now))
    unsolved = [r for r in rows if r["state"] != "solved"]
    ends_at = _num(ctx.event.get("ends_at"))
    over = ends_at is not None and now >= ends_at
    all_solved = bool(rows) and not unsolved
    queue_state = _str(ctx.queue.get("state"))
    if ctx.alive and not over and not all_solved:
        if queue_state == "idle" and unsolved:
            event = ctx.latest(None, "queue_idle")
            tiles.append(_tile("queue_idle", "alarm", "QUEUE IDLE", (event or {}).get("text") or
                               "nothing is eligible; unsolved challenges remain", since=(event or {}).get("at"),
                               now=now))
        limited = [v for v in ctx.vendors.values() if (_num(v.get("limited_until")) or 0) > now]
        if ctx.vendors and len(limited) == len(ctx.vendors):
            soonest = min(_num(v.get("limited_until")) for v in limited)
            tiles.append(_tile("all_limited", "alarm", "ALL LANES LIMITED", "every vendor is in a usage limit",
                               until=soonest, now=now,
                               since=max((_num(v.get("since")) or 0 for v in limited), default=None) or None))
    unsolved_ids = {r["id"] for r in unsolved}
    held = [f for f in ctx.flags if is_held(f) and f["challenge"] in unsolved_ids]
    if held:
        names = {r["id"]: r["name"] for r in rows}
        reasons = sorted({f"{_held_words(f)} ({names.get(f['challenge'], f['challenge'])})" for f in held})
        n = len(held)
        tiles.append(_tile("flags_held", "alarm", f"{n} FLAG{'S' if n > 1 else ''} HELD", ", ".join(reasons),
                           since=(ctx.latest_any("flag_held", "flag_unknown") or {}).get("at"), now=now))
    tiles += _note_tiles(ctx, rows, unsolved_ids, over, all_solved, queue_state)
    return tiles


def _note_tiles(ctx: _Ctx, rows, unsolved_ids, over, all_solved, queue_state) -> list[dict]:
    m, now, tiles = ctx.m, ctx.now, []
    ended_unsolved = {r["id"] for r in rows if r["id"] in unsolved_ids and r["state"] != "running"}
    rejected = [f for f in ctx.flags if f["status"] == "rejected" and f["challenge"] in ended_unsolved]
    if rejected:
        n = len(rejected)
        names = {r["id"]: r["name"] for r in rows}
        tiles.append(_tile("flags_rejected", "note", f"{n} FLAG{'S' if n > 1 else ''} BLOCKED, NOT SENT",
                           ", ".join(sorted({f"{words(REJECT_WORDS, f['reject_reason']) or 'blocked'} "
                                             f"({names.get(f['challenge'], f['challenge'])})" for f in rejected})),
                           now=now))
    if ctx.alive and queue_state == "paused" and not over and not all_solved:
        running = any(r["state"] == "running" for r in rows)
        tiles.append(_tile("queue_paused", "note", "QUEUE PAUSED",
                           "paused by the owner; after this turn" if running else "paused by the owner", now=now))
    client = _str(ctx.controller.get("htb_client"))
    if ctx.alive and client == "fake":
        tiles.append(_tile("fake_client", "note", "FAKE CLIENT", "flags go to the fake HTB, not the real one", now=now))
    if ctx.alive and (client == "none" or _str(ctx.event.get("submit_mode")) == "manual"):
        tiles.append(_tile("manual_mode", "note", "MANUAL MODE", "flags are held for you to send", now=now))
    if m.current_event and m.pinned and m.current_event != m.pinned:
        tiles.append(_tile("other_event", "note", "OTHER EVENT",
                           f"the controller now runs {m.current_event}; this page follows {m.pinned}", now=now))
    if over:
        tiles.append(_tile("event_over", "note", "EVENT OVER", "the event's end time has passed", now=now,
                           since=_num(ctx.event.get("ends_at"))))
    elif all_solved:
        tiles.append(_tile("all_solved", "note", "ALL SOLVED", "every challenge is solved", now=now))
    return tiles


def _challenge_tile(row: dict) -> dict:
    return {"key": f"challenge:{row['id']}", "kind": row["kind"], "system": False, "challenge": row["id"],
            "title": row["name"], "state": row["display"], "display_key": row["display_key"],
            "reason": row["reason"], "lane": row["lane_short"] or None, "attempt_n": row["attempt_n"],
            "since": row["since"], "since_s": row["since_s"], "until": row["until"]}


def _strip(system: list[dict], rows: list[dict]) -> list[dict]:
    challenge_alarms = sorted((r for r in rows if r["kind"] == "alarm"),
                              key=lambda r: r["since"] if r["since"] is not None else float("inf"))
    alarms = [t for t in system if t["kind"] == "alarm"] + [_challenge_tile(r) for r in challenge_alarms]
    return alarms + [t for t in system if t["kind"] == "note"]


# ---------------------------------------------------------------- the other blocks

def _event_block(ctx: _Ctx) -> dict | None:
    m, e, now = ctx.m, ctx.event, ctx.now
    slug = _id(e.get("slug")) or m.pinned
    if slug is None:
        return None
    starts, ends = _num(e.get("starts_at")), _num(e.get("ends_at"))
    return {"slug": slug, "name": _str(e.get("name")) or slug, "pinned": m.pinned,
            "other_event": m.current_event if m.current_event and m.current_event != m.pinned else None,
            "starts_at": starts, "ends_at": ends,
            "elapsed_s": max(0.0, now - starts) if starts is not None else None,
            "left_s": _left(ends, now), "over": ends is not None and now >= ends,
            "submit_mode": _str(e.get("submit_mode")), "flag_pattern_confirmed": bool(e.get("flag_pattern_confirmed"))}


def _controller_block(ctx: _Ctx) -> dict:
    c, now = ctx.controller, ctx.now
    hb = _past(c.get("heartbeat_at"), now)
    return {"alive": ctx.alive, "heartbeat_at": hb, "age_s": _age(hb, now), "pid": _int(c.get("pid")),
            "version": _str(c.get("version")), "htb_client": _str(c.get("htb_client")),
            "htb_client_state": _str(c.get("htb_client_state")), "htb_client_reason": _str(c.get("htb_client_reason")),
            "blocked": _str(c.get("blocked"))}


def _queue_block(ctx: _Ctx, rows_by_id: dict) -> dict:
    q, now, m = ctx.queue, ctx.now, ctx.m
    nxt = []
    for cid in q.get("next") if isinstance(q.get("next"), list) else []:
        if _id(cid) and len(nxt) < 10:
            row = rows_by_id.get(cid)
            nxt.append({"n": len(nxt) + 1, "id": cid, "name": row["name"] if row else cid,
                        "revisit": bool(row and (row["turns"] or 0) > 0)})
    state = _str(q.get("state"))
    running = any(r["state"] == "running" for r in rows_by_id.values())
    waiting_event = ctx.latest(None, "queue_waiting")
    started = ctx.latest_any("turn_started", "attempt_started")
    waiting = (state == "running" and not running and waiting_event is not None
               and (started is None or waiting_event["at"] >= started["at"]))
    if state == "paused":
        text = "paused by the owner" + (" (after this turn)" if running else "")
    elif state == "idle":
        text = (ctx.latest(None, "queue_idle") or {}).get("text") or "idle: nothing is eligible"
    elif waiting:
        text = waiting_event.get("text") or "waiting for a lane to come out of its cooldown"
    elif not running and nxt:
        text = f"next: {nxt[0]['name']}"
    else:
        text = ""
    box = _num(q.get("box_deadline_at"))
    return {"state": state, "pinned": _id(q.get("pinned")), "current": _id(q.get("current")), "waiting": waiting,
            "paused_after_turn": state == "paused" and running, "box_deadline_at": box, "box_left_s": _left(box, now),
            "next": nxt, "text": text}


def _activity(steps: list[dict], now: float) -> dict:
    counts = [0] * ACTIVITY_BUCKETS
    start = now - ACTIVITY_BUCKET_S * ACTIVITY_BUCKETS
    for step in steps:
        at = step.get("at")
        if at is not None and start <= at <= now + CLOCK_SLACK_S:
            counts[min(ACTIVITY_BUCKETS - 1, int((at - start) // ACTIVITY_BUCKET_S))] += 1
    return {"bucket_s": ACTIVITY_BUCKET_S, "end": now, "counts": counts}


def _steps_out(info: dict | None, running: bool, n: int, now: float) -> list[dict]:
    """The last ``n`` steps; a step still running after its attempt ended is ``interrupted``; a step time that is not
    a number or lies in the future is unknown, and so is its duration."""
    out = []
    for step in ((info or {}).get("steps") or [])[-n:]:
        step = dict(step)
        if step.get("status") == "running" and not running:
            step["status"] = "interrupted"
        step["at"] = _past(step.get("at"), now)
        if step["at"] is None:
            step["inferred"], step["dur_s"] = False, None
        elif _num(step.get("dur_s")) is None or step["dur_s"] < 0 or step["at"] + step["dur_s"] > now + CLOCK_SLACK_S:
            step["dur_s"] = None
        out.append(step)
    return out


def _running_block(ctx: _Ctx, rows: list[dict]) -> dict | None:
    live = [r for r in rows if r["state"] == "running"]
    if not live:
        return None
    current = _id(ctx.queue.get("current"))
    row = next((r for r in live if r["id"] == current), live[0])
    info = ctx.m.steps.get(row["attempt_id"]) if row["attempt_id"] else None
    steps = _steps_out(info, True, RUNNING_STEPS, ctx.now)
    box = _num(ctx.queue.get("box_deadline_at"))
    deadline = row["attempt_deadline_at"]
    return {"row": row, "steps": steps, "steps_total": (info or {}).get("starts", 0),
            "steps_partial": bool((info or {}).get("partial")),
            "steps_unavailable": (info or {}).get("unavailable") if info else "steps unavailable",
            "steps_scope": STEPS_SCOPE, "activity": _activity((info or {}).get("steps") or [], ctx.now),
            "deadline_at": deadline, "box_deadline_at": box, "left_s": _left(deadline or box, ctx.now)}


def _idle_panel(ctx: _Ctx, queue: dict) -> dict:
    last = ctx.latest_any("attempt_ended", "turn_ended")
    return {"queue_state": queue["state"], "text": queue["text"] or "nothing runs", "next": queue["next"],
            "since": _past((last or {}).get("at"), ctx.now)}


def _timeline(ctx: _Ctx, rows: list[dict]) -> dict:
    t = ctx.m.timeline or {}
    solves = sorted(({"at": r["solved_at"], "challenge": r["id"]} for r in rows if r["solved_at"] is not None),
                    key=lambda s: s["at"])
    started = ctx.m.started_at or None
    origin = _num(t.get("origin"))
    return {"bucket_s": BUCKET_S, "origin": origin, "counts": list(t.get("counts") or []),
            "no_data_before": started if origin is None or (started and started > origin) else None,
            "solves": solves}


def event_text(event: dict) -> str:
    """The event's text; the gate's "F3 rejected (<reason>)" reads as blocked by Sapper, never sent (a known reason
    in words, any other verbatim, so masking still sees it)."""
    text = event.get("text")
    if not isinstance(text, str):
        return ""
    if event.get("type") != "flag_rejected":
        return text
    return GATE_REJECT_RE.sub(lambda g: f"{g[1]} blocked by Sapper, never sent ({REJECT_WORDS.get(g[2], g[2])})",
                              text, count=1)


def _feed(ctx: _Ctx) -> list[dict]:
    m, out = ctx.m, []
    for event in reversed(m.events):
        kind = event.get("type")
        if kind == "log_created":
            continue
        out.append({"seq": event.get("seq"), "at": _past(event.get("at"), m.now), "type": kind,
                    "kind": FEED_KINDS.get(kind, "plain"), "challenge": event.get("challenge"),
                    "lane": ctx.lane(event), "text": event_text(event)})
        if len(out) >= FEED_N:
            break
    return out


def _ambient(ctx: _Ctx, strip: list[dict], running) -> dict:
    if not ctx.alive:
        return {"mode": "down", "key": "controller_down"}
    alarms = [t for t in strip if t["kind"] == "alarm"]
    if alarms:
        return {"mode": "attention", "key": alarms[0]["display_key"] or alarms[0]["key"]}
    return {"mode": "calm" if running else "idle", "key": None}


def _base(m: Model) -> dict:
    return {"schema": VIEW_SCHEMA, "server_now": m.now, "server_started_at": m.started_at, "demo": m.demo,
            "stale": False, "stale_since": None, "partial": sorted(set(m.partial))}


def _schema_mismatch(m: Model, ctx: _Ctx) -> dict:
    got = m.state.get("schema")
    tile = _tile("schema_mismatch", "alarm", "SCHEMA MISMATCH",
                 f"state.json schema {got!r}; this page reads schema {STATE_SCHEMA}", now=m.now)
    return {**_base(m), "event": _event_block(ctx), "controller": _controller_block(ctx), "vpn": dict(m.vpn or {}),
            "counts": None, "vendors": [], "ambient": {"mode": "attention", "key": "schema_mismatch"},
            "alarm_count": 1, "strip": [tile], "board": {"rows": [], "new": [], "solved": []}, "running": None,
            "idle_panel": None, "queue": None, "timeline": None, "feed": [], "feed_total": 0}


def build_view(m: Model) -> dict:
    """``/api/view`` (module docstring), not yet masked."""
    ctx = _Ctx(m)
    if m.state is not None and m.state.get("schema") != STATE_SCHEMA:
        return _schema_mismatch(m, ctx)
    rows = [build_row(ctx, c) for c in ctx.challenges]
    rows_by_id = {r["id"]: r for r in rows}
    queue = _queue_block(ctx, rows_by_id)
    rows_sorted = _sort_rows(rows, [item["id"] for item in queue["next"]])
    in_play = [r for r in rows_sorted if r["group"] <= 2 or (r["group"] == 4 and r["since_s"] is not None
                                                              and r["since_s"] < LINGER_S)]
    play_ids = {r["id"] for r in in_play}
    chip = lambda r: {"id": r["id"], "name": r["name"], "category": r["category"], "solved_at": r["solved_at"],
                      "lane": r["lane"]}
    system = _system_tiles(ctx, rows)
    strip = _strip(system, rows)
    running = _running_block(ctx, rows)
    solved = [r for r in rows if r["state"] == "solved"]
    points = [r["points"] for r in solved]
    flags_c = flag_counts(ctx.flags)
    return {
        **_base(m), "event": _event_block(ctx), "controller": _controller_block(ctx),
        "vpn": {"iface": m.vpn.get("iface"), "exists": m.vpn.get("exists"), "up": m.vpn.get("up"),
                "required": bool(m.vpn.get("required"))},
        "counts": {"solved": len(solved), "total": len(rows), "in_play": len(in_play),
                   "points_solved": sum(points) if solved and all(p is not None for p in points) else None,
                   "flags": flags_c},
        "vendors": _vendor_rows(ctx), "ambient": _ambient(ctx, strip, running),
        "alarm_count": sum(t["kind"] == "alarm" for t in strip), "strip": strip,
        "board": {"rows": in_play,
                  "new": [chip(r) for r in rows_sorted if r["group"] == 3],
                  "solved": [chip(r) for r in rows_sorted if r["group"] == 4 and r["id"] not in play_ids]},
        "running": running, "idle_panel": None if running else _idle_panel(ctx, queue), "queue": queue,
        "timeline": _timeline(ctx, rows), "feed": _feed(ctx), "feed_total": m.feed_total}


def build_detail(m: Model, cid: str) -> dict | None:
    """``/api/challenge/<id>`` (module docstring), not yet masked; None when the challenge is not in the state."""
    ctx = _Ctx(m)
    c = ctx.by_id.get(cid)
    if c is None:
        return None
    row = build_row(ctx, c)
    aid = row["attempt_id"] or m.latest_attempt.get(cid)
    info = m.steps.get(aid) if isinstance(aid, str) else None
    attempt_running = row["state"] == "running" and aid == row["attempt_id"]
    notes = m.notes.get(cid) or {}
    alerts = []
    for event in reversed(m.events):
        if event.get("challenge") == cid and event.get("type") in ALERT_TYPES:
            alerts.append({"seq": event.get("seq"), "at": _past(event.get("at"), m.now), "type": event.get("type"),
                           "kind": FEED_KINDS.get(event.get("type"), "plain"), "text": event_text(event)})
            if len(alerts) >= ALERTS_N:
                break
    return {"schema": VIEW_SCHEMA, "server_now": m.now, "stale": False, "id": cid, "row": row, "attempt_id": aid,
            "attempt_running": attempt_running, "agent": (info or {}).get("agent"),
            "steps": _steps_out(info, attempt_running, DETAIL_STEPS, m.now), "steps_total": (info or {}).get("starts", 0),
            "steps_partial": bool((info or {}).get("partial")),
            "steps_unavailable": None if info and not info.get("unavailable") else
            ((info or {}).get("unavailable") or ("no attempt yet" if aid is None else "steps unavailable")),
            "steps_scope": STEPS_SCOPE, "notes_md": notes.get("text"), "notes_partial": bool(notes.get("partial")),
            "notes_missing": bool(notes.get("missing", True)) if notes.get("text") is None else False,
            "notes_error": notes.get("error"),
            "flags": [f for f in reversed(ctx.flags) if f["challenge"] == cid], "alerts": alerts}
