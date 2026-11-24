"""The flag gate (Plan 008 §5.1 with the owner's go): every candidate a worker hands to ``sapper-submit`` passes here,
and nothing else ever reaches HTB's Submit Flag.

``Gate(store, client, settings=None, redactor=None, on_solved=..., on_hold=...)`` keeps no thread of its own: the
controller calls ``intake(attempt)`` for each live attempt and ``tick()`` from its gate thread (or ``run(stop,
attempts)``), and the owner operations (``approve``, ``record``, ``hold_queued``, ``release``, ``flags``) from its
socket thread. It is thread-safe; no lock is held during an HTB call or a provenance wait.

**Intake.** New lines of ``<run dir>/htb/candidates.jsonl`` are read safely (``state.read_new_lines``; offsets in
``intake.json``; a request id already folded is ignored; the challenge and attempt come from the ``Attempt``, never
from the line). Each value is registered with the redactor and gets the next ``F<n>``; then, in order: **sanity** →
``rejected`` (``sanity``); **decoy** → ``rejected`` (``decoy``) on a challenge with a container (on a file-only
challenge the owner or HTB says is files only it is only logged; on one inferred files only, or of unknown kind, it is
``held`` ``decoy_file_only`` for the owner, before the provenance check, and again at send time if the kind changed); **provenance** (retried for up to ``provenance_wait_s`` after the batch was read, for
transcript flush lag) → ``rejected`` (``no_provenance``); **dedupe** on (challenge, exact value) against every earlier
flag that was not rejected → ``duplicate``; challenge already solved (by a flag, or by the team:
``team_solved(challenge)``, the controller's record of HTB's team solves) →
``superseded`` (reason ``team_solved`` when only the team solved it); the per-attempt cap →
``held`` (``candidate_cap``); wrong count at ``wrong_cap``, the controller's start gate (``paused(challenge)``: after a
launch with ``queue.start_paused`` or a ``halt``, until ``queue resume``), manual mode, or no usable client / no HTB id
→ ``held`` (``wrong_cap`` | ``paused`` | ``manual_mode`` | ``client_unavailable``); else ``queued``. A value that does not match
``flag_regex`` is marked ``pattern_mismatch`` and logged, never held or rejected for it.

**One value, one decision.** The first flag of a (challenge, value) that was not rejected owns it (``FlagFold.dedupe``);
no other flag with that value is ever sent or counted: a later one is a ``duplicate`` at intake, ``approve`` and
``record`` refuse a non-owner (naming the owner), and a non-owner found queued at send time becomes a ``duplicate``.
The owner's own retries (``not_sent``, the one resend after ``no_reply``, an owner re-approval) are unaffected. A
duplicate's verdict names its own flag id (``--check`` reads only its attempt's ``verdicts.json``) and the earlier
flag's state in words; it is rewritten whenever the earlier flag changes, so it ends with the earlier flag's outcome.

**Sending** (``tick``): one send in flight event-wide, at least ``spacing_s`` after the last ``sending`` line and
not before a ``retry_after``; the oldest queued flag (owner-approved ones first) is checked again at send time
(solved → ``superseded``; wrong cap, mode, client → ``held``; an older instance → ``held`` ``stale_instance``), its
``sending`` line is fsynced, then ``client.submit`` runs. ``correct`` solves the challenge (``on_solved``) and
supersedes its other queued flags; ``incorrect`` counts, and at ``wrong_cap`` calls ``on_hold`` and holds its queued
flags; ``not_sent`` goes back to ``queued`` (at most 3 tries, then ``held`` ``client_unavailable``), never counted;
``unknown`` is never counted: ``team_solves`` is asked at once and again ``reconcile_s`` later (in later ticks);
solved → ``correct`` only if that team solve was first seen after the flag was sent and no later flag of the challenge
was sent (else ``superseded``, reason ``team_solved``: the team solved it, this flag is not confirmed; this is safe
only while the controller is the team's only submitter); unsolved after ``no_reply`` → one automatic resend; anything else → ``held`` (``unknown``).
Concurrent ticks are safe: the send is reserved under the lock (``_in_flight`` and the fsynced ``sending`` line are set
in one critical section, so a second tick sees a send in flight and the flag is no longer ``queued``), and the unknown
flags a tick reconciles are reserved too (another tick skips them; an answer is applied only to the exact record it
was asked for, never to one that changed meanwhile).

**Durability.** ``flags.jsonl`` is the only authority: each transition is appended (fsynced) before anything else
sees it, then an event is logged (flag id, never the value) and the attempt's ``htb/verdicts.json`` is rewritten
(safe write) with the message for the agent. A new ``Gate`` on an existing folder folds the file: queued flags resume,
a flag left in ``sending`` becomes ``unknown`` (``no_reply``) and is reconciled before any resend; wrong counts,
dedupe and spacing come from the fold.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import checks
from .client import HTBError, SubmitResult
from .state import FlagFold, Store, check_id, read_new_lines, write_in_dir

INTAKE_FILE = "intake.json"
PROVENANCE_WAIT_S = 3.0
PROVENANCE_POLL_S = 0.25
RECONCILE_S = 30.0
NOT_SENT_TRIES = 3
RECONCILE_CHECKS = 2
DRAIN_READS = 16
REQUEST_ID_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
RELEASABLE = ("client_unavailable", "manual_mode", "paused")
EVENT_TYPES = {"queued": "flag_queued", "sending": "flag_sent", "correct": "flag_correct",
               "incorrect": "flag_incorrect", "unknown": "flag_unknown", "held": "flag_held",
               "rejected": "flag_rejected", "duplicate": "flag_duplicate", "superseded": "flag_superseded",
               "owner_ok": "flag_owner_verdict", "owner_bad": "flag_owner_verdict"}
DECOY_MESSAGE = "rejected: this string is a sample inside the provided challenge files, not the real flag; not sent"
PROVENANCE_MESSAGE = ("rejected: print the flag from the target or your solver's output (so it appears in a command's "
                      "output), then submit exactly that string; not sent")


class Refused(Exception):
    """An owner operation was refused; the text says why."""


@dataclass(frozen=True)
class Attempt:
    """One attempt as the controller knows it (never as the worker describes it)."""
    challenge: str
    attempt_id: str
    run_dir: Path
    log_dir: Path | None = None     # the adapter's transcript folder; default run_dir / "agent"
    instance_n: int = 1             # the challenge's instance when the attempt started
    lane: str | None = None


class Gate:
    def __init__(self, store: Store, client, settings=None, redactor=None, *, on_solved=None, on_hold=None,
                 paused=None, team_solved=None, saw_team_solves=None, kind=None, clock=time.time, sleep=time.sleep,
                 provenance_wait_s: float = PROVENANCE_WAIT_S, reconcile_s: float = RECONCILE_S):
        self.store, self.client = store, client
        self._settings = settings
        self.paused = paused or (lambda challenge: False)  # the controller's start gate: hold, never send
        self.team_solved = team_solved or (lambda challenge: None)  # when HTB's team solves first listed it
        self.saw_team_solves = saw_team_solves or (lambda htb_ids: None)  # a team solves read: the controller notes it
        self.kind = kind or self._record_kind  # (kind, source) of a challenge: files | instance | None
        self.redactor = redactor or store.redactor
        self.on_solved = on_solved or (lambda challenge: None)
        self.on_hold = on_hold or (lambda challenge: None)
        self.clock, self.sleep = clock, sleep
        self.provenance_wait_s, self.reconcile_s = provenance_wait_s, reconcile_s
        self._lock = threading.RLock()
        self._intake_lock = threading.RLock()  # reentrant: ``rebind`` drains under it
        self._in_flight: str | None = None
        self._reconciling: set[str] = set()  # unknown flags a tick is reconciling now (reserved under _lock)
        with self._lock:
            self.fold: FlagFold = store.fold_flags()
            for record in self.fold.flags.values():
                self.redactor.add(record.get("value"))
            self._intake: dict = store.read_json(INTAKE_FILE) or {}
            now = self.clock()
            for record in list(self.fold.flags.values()):
                if record["status"] == "sending":  # the controller died during the HTB call
                    self._transition(record, "unknown", reason="no_reply", unknown_kind="no_reply", checks=0,
                                     transmitted_at=record.get("sent_at"),
                                     next_try_at=now, text="the controller restarted during the send; "
                                                           "reconciling with HTB's team solves before any resend")
            for attempt_id in {r["attempt_id"] for r in self.fold.flags.values()}:
                self._write_verdicts(attempt_id)  # a crash may have come between a flag line and its verdict

    # ------------------------------------------------------------ settings, client, small queries

    @property
    def settings(self):
        return self._settings if self._settings is not None else self.store.settings

    def set_settings(self, settings) -> None:
        """Use these settings from now on (``None``: follow ``store.settings``)."""
        self._settings = settings

    def set_client(self, client) -> None:
        self.client = client

    def _record_kind(self, challenge: str) -> tuple[str | None, str | None]:
        """Without a controller: the challenge record's container flag decides (instance, else files)."""
        record = self.store.challenge(challenge) or {}
        return ("instance" if record.get("has_container") else "files"), "htb"

    def _decoy_rule(self, challenge: str) -> str:
        """What a flag found in the challenge's own files gets: ``reject`` on an instance, ``allow`` on a challenge
        the owner or HTB says is files only, else ``hold`` (files only only by inference, or the kind is unknown: a real
        flag may sit in plain text in the files, a sample may too; the owner decides)."""
        kind, source = self.kind(challenge)
        if kind == "instance":
            return "reject"
        return "allow" if kind == "files" and source != "inferred" else "hold"

    def is_solved(self, challenge: str) -> bool:
        """Solved by one of our flags (``flags.jsonl``) or by the team (HTB's team solves, kept by the controller)."""
        return challenge in self.fold.solved or self.team_solved(challenge) is not None

    @staticmethod
    def _left_at(record: dict) -> float | None:
        """When the flag last may have reached HTB: in flight (``sending``) or a send that was not ``not_sent`` (an
        ``unknown`` flag was sent, even one written before ``transmitted_at`` existed)."""
        if record["status"] == "sending" or (record["status"] == "unknown" and not record.get("transmitted_at")):
            return record.get("sent_at")
        return record.get("transmitted_at")

    @property
    def send_lock(self):
        """The lock under which a send is reserved (``tick``): a team solve recorded under it is seen by the send-time
        check of every send not yet reserved."""
        return self._lock

    def _credited(self, record: dict) -> bool:
        """Whether a team solve may confirm this ``unknown`` flag: the solve was first seen after the flag was sent and
        no later flag of the challenge may have reached HTB. Safe only while the controller is the team's only
        submitter."""
        seen, sent = self.team_solved(record["challenge"]), self._left_at(record)
        if seen is not None and (sent is None or seen < sent):
            return False
        return not any(r["challenge"] == record["challenge"] and r["flag_id"] != record["flag_id"]
                       and (self._left_at(r) or 0) > (sent or 0) for r in self.fold.flags.values())

    def supersede_unsent(self, challenge: str) -> int:
        """The team solved the challenge: every flag of it that never left (queued or held, never transmitted) is
        ``superseded`` (``team_solved``); flags already sent keep their state (their reconcile decides)."""
        with self._lock:
            unsent = [r for r in self.fold.flags.values() if r["challenge"] == challenge
                      and r["status"] in ("queued", "held") and not r.get("transmitted_at")]
            for record in unsent:
                self._transition(record, "superseded", reason="team_solved", text="the team solved it; not sent")
            return len(unsent)

    def wrong_count(self, challenge: str) -> int:
        return self.fold.wrong.get(challenge, 0)

    def _client_problem(self) -> str | None:
        client = self.client
        if client is None or getattr(client, "kind", "none") == "none" or getattr(client, "state", "down") == "down":
            return "client_unavailable"
        if (getattr(client, "checks", None) or {}).get("submit"):
            return "client_unavailable"  # submit's mapping row does not fit HTB's tools/list
        return None

    def _hold_reason(self, challenge: str, override: bool) -> str | None:
        settings, wrong = self.settings, self.fold.wrong.get(challenge, 0)
        if wrong >= (settings.wrong_ceiling if override else settings.wrong_cap):
            return "wrong_cap"
        if self.paused(challenge):  # even an approved flag: nothing leaves before the owner's start
            return "paused"
        if not override and settings.submit_mode == "manual":
            return "manual_mode"
        if self._client_problem():
            return "client_unavailable"
        if (self.store.challenge(challenge) or {}).get("htb_id") is None:
            return "client_unavailable"  # a manual challenge with no HTB id: the owner pastes it and records
        return None

    def _same_value_owner(self, record: dict) -> dict | None:
        """The other flag that owns this flag's (challenge, value), if any: one value is sent or decided at most once
        per challenge, by its owner (the first flag with that value that was not rejected or a duplicate)."""
        owner = self.fold.dedupe.get((record["challenge"], record.get("value")))
        if owner is None or owner == record["flag_id"]:
            return None
        return self.fold.flags.get(owner)

    # ------------------------------------------------------------ messages and verdicts

    def _message(self, record: dict) -> tuple[str, bool]:
        status, fid, cap = record["status"], record["flag_id"], self.settings.wrong_cap
        if status in ("queued", "sending", "unknown"):
            return f"pending {fid}: sent, no answer yet; run: sapper-submit --check {fid}", False
        if status == "held":
            return f"held {fid}: the operator will check it; keep working, do not resubmit", True
        if status in ("correct", "owner_ok"):
            return "correct", True
        if status == "incorrect":
            return (f"incorrect: HTB rejected this flag (the format, decoy and provenance checks passed); "
                    f"{record.get('wrong_n')} of {cap} wrong"), True
        if status == "owner_bad":
            return f"incorrect: the operator marked this flag wrong; {record.get('wrong_n')} of {cap} wrong", True
        if status == "rejected":
            if record.get("reason") == "decoy":
                return DECOY_MESSAGE, True
            if record.get("reason") == "no_provenance":
                return PROVENANCE_MESSAGE, True
            return f"rejected: {record.get('why') or 'not a flag'}; not sent", True
        if status == "duplicate":  # in the duplicate's own words: --check works only on this attempt's flag ids
            earlier = self.fold.flags.get(record.get("reason") or "")
            if earlier is None:
                return "already tried", True
            efid, estatus = earlier["flag_id"], earlier["status"]
            if estatus in ("queued", "sending", "unknown"):
                return (f"pending {fid}: already tried as {efid}, sent, no answer yet; "
                        f"run: sapper-submit --check {fid}"), False
            if estatus == "held":
                return (f"held {fid}: already tried as {efid}; the operator will check it; keep working, "
                        "do not resubmit"), True
            message, final = self._message(earlier)  # decided: no flag id in these messages
            return f"already tried: {message}", final
        if status == "superseded":
            if record.get("reason") == "team_solved":
                return "already solved by the team; this flag is not confirmed", True
            return "already solved: the challenge was solved with another flag; not sent", True
        return status, True

    def _write_verdicts(self, attempt_id: str) -> None:
        records = [r for r in self.fold.flags.values() if r.get("attempt_id") == attempt_id]
        if not records or not records[0].get("run_dir"):
            return
        verdicts = {}
        for record in records:
            message, final = self._message(record)
            verdicts[record["request_id"]] = {"flag_id": record["flag_id"], "status": record["status"],
                                              "final": final, "message": message}
        try:
            write_in_dir(Path(records[0]["run_dir"]) / "htb", "verdicts.json",
                         json.dumps(verdicts, indent=1).encode())
        except (OSError, ValueError) as error:
            self.store.log_event("verdicts_unwritable", challenge=records[0].get("challenge"), attempt_id=attempt_id,
                                 text=f"verdicts.json not written: {type(error).__name__}")

    def _touch(self, record: dict) -> None:
        """Rewrite the verdicts of the flag's attempt and of every attempt holding a duplicate of it."""
        attempts = {record["attempt_id"]}
        attempts |= {r["attempt_id"] for r in self.fold.flags.values()
                     if r["status"] == "duplicate" and r.get("reason") == record["flag_id"]}
        for attempt_id in attempts:
            self._write_verdicts(attempt_id)

    # ------------------------------------------------------------ transitions

    def _transition(self, record: dict, status: str, *, reason: str | None = None, by: str = "gate",
                    event: str | None = None, text: str = "", **changes) -> dict:
        """Append the flag's next record (durable first), fold it, log it, rewrite verdicts. Hold ``_lock``."""
        new = {**record, **changes, "status": status, "reason": reason, "by": by, "at": self.clock()}
        self.store.append_flag(new)
        self.fold.apply(new)
        fid = new["flag_id"]
        summary = f"{fid} {status}" + (f" ({reason})" if reason and status != "duplicate" else "")
        if status == "duplicate":
            summary += f" of {reason}"
        self.store.log_event(event or EVENT_TYPES.get(status, "flag_" + status), challenge=new.get("challenge"),
                             attempt_id=new.get("attempt_id"), lane=new.get("lane"),
                             text=summary + (f"; {text}" if text else ""),
                             data={"flag_id": fid, "status": status,
                                   "wrong_flags": self.fold.wrong.get(new.get("challenge"), 0),
                                   "held_reason": reason if status == "held" else None,
                                   "reject_reason": reason if status == "rejected" else None,
                                   "unknown_kind": new.get("unknown_kind") if status == "unknown" else None,
                                   "duplicate_of": reason if status == "duplicate" else None,
                                   "pattern_mismatch": bool(new.get("pattern_mismatch")),
                                   "decoy": new.get("decoy"), "instance_n": new.get("instance_n"),
                                   "tries": new.get("tries"), "override": bool(new.get("override"))})
        self._touch(new)
        return new

    def _solve(self, record: dict, status: str, by: str, callbacks: list, **changes) -> dict:
        challenge = record["challenge"]
        first = challenge not in self.fold.solved
        new = self._transition(record, status, by=by, decided_at=self.clock(), **changes)
        if first:
            self.store.log_event("solved", challenge=challenge, attempt_id=record.get("attempt_id"),
                                 lane=record.get("lane"), text=f"{challenge} solved by {record['flag_id']} ({status})",
                                 data={"flag_id": record["flag_id"]})
            callbacks.append((self.on_solved, challenge))
        for other in list(self.fold.flags.values()):
            if other["challenge"] == challenge and other["status"] == "queued":
                self._transition(other, "superseded", text=f"{challenge} was solved by {record['flag_id']}")
        return new

    def _wrong(self, record: dict, status: str, by: str, callbacks: list, **changes) -> dict:
        challenge, cap = record["challenge"], self.settings.wrong_cap
        before = self.fold.wrong.get(challenge, 0)
        new = self._transition(record, status, by=by, decided_at=self.clock(), wrong_n=before + 1, **changes)
        after = self.fold.wrong.get(challenge, 0)
        if before < cap <= after:
            self.store.log_event("on_hold", challenge=challenge, attempt_id=record.get("attempt_id"),
                                 lane=record.get("lane"), text=f"{challenge}: {after} wrong flags; on hold",
                                 data={"flag_id": record["flag_id"], "wrong_flags": after})
            callbacks.append((self.on_hold, challenge))
            self.hold_queued(challenge, "wrong_cap")
        return new

    def _run_callbacks(self, callbacks: list) -> None:
        for function, challenge in callbacks:
            try:
                function(challenge)
            except Exception as error:  # a broken callback must not break the gate
                self.store.log_event("callback_error", challenge=challenge,
                                     text=f"{getattr(function, '__name__', 'callback')}: {type(error).__name__}")

    # ------------------------------------------------------------ intake

    def _register(self, attempt: Attempt) -> dict:
        check_id(attempt.challenge, "challenge id")
        entry = self._intake.get(attempt.attempt_id)
        if entry is None:
            entry = {"challenge": attempt.challenge, "run_dir": str(attempt.run_dir),
                     "log_dir": str(attempt.log_dir or Path(attempt.run_dir) / "agent"),
                     "instance_n": int(attempt.instance_n), "lane": attempt.lane, "offset": 0,
                     "n": len(self._intake)}
            self._intake[attempt.attempt_id] = entry
            self.store.write_json(INTAKE_FILE, self._intake)
        elif entry["challenge"] != attempt.challenge:
            raise ValueError(f"attempt {attempt.attempt_id} belongs to {entry['challenge']}, not {attempt.challenge}")
        return entry

    @staticmethod
    def _parse(raw: bytes) -> tuple[str, str] | None:
        try:
            line = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return None
        if not isinstance(line, dict):
            return None
        request_id, flag = line.get("request_id"), line.get("flag")
        if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id) or not isinstance(flag, str):
            return None
        return request_id, flag

    def intake(self, attempt: Attempt) -> int:
        """Read the attempt's new candidate lines (at most 64 KB) and decide each; the number of new flags."""
        with self._intake_lock:
            with self._lock:
                entry = self._register(attempt)
                offset = entry["offset"]
            path = Path(entry["run_dir"]) / "htb" / "candidates.jsonl"
            lines, new_offset = read_new_lines(path, offset)
            read_at = self.clock()
            count = 0
            for raw in lines:
                parsed = self._parse(raw)
                if parsed is None:
                    continue
                with self._lock:
                    if (attempt.attempt_id, parsed[0]) in self.fold.requests:
                        continue  # a request id seen before (a re-read or a reused id): ignored
                count += self._candidate(attempt, entry, parsed[0], parsed[1], read_at)
            if new_offset != offset:
                with self._lock:
                    entry["offset"] = new_offset
                    self.store.write_json(INTAKE_FILE, self._intake)
            return count

    def drain(self, attempt: Attempt) -> int:
        """The final intake of an ended attempt: read until nothing new is left (bounded)."""
        total = 0
        for _ in range(DRAIN_READS):
            before = (self._intake.get(attempt.attempt_id) or {}).get("offset")
            total += self.intake(attempt)
            if self._intake[attempt.attempt_id]["offset"] == before:
                break
        return total

    def rebind(self, attempt: Attempt, instance_n: int) -> int:
        """An intake boundary for a running attempt whose challenge moved to a new instance: the lines it has written
        so far are read under the instance they were written for, every later line is bound to ``instance_n``
        (kept in ``intake.json``, so a restart reads on with it). The number of new flags drained."""
        with self._intake_lock:
            count = self.drain(attempt)
            with self._lock:
                entry = self._register(attempt)
                entry["instance_n"] = int(instance_n)
                self.store.write_json(INTAKE_FILE, self._intake)
            return count

    def _log_dirs(self, attempt: Attempt, entry: dict) -> list[Path]:
        earlier = sorted(((e.get("n", 0), e["log_dir"]) for aid, e in self._intake.items()
                          if e["challenge"] == attempt.challenge and aid != attempt.attempt_id), reverse=True)
        return [Path(entry["log_dir"])] + [Path(d) for _n, d in earlier]

    def _provenance(self, attempt: Attempt, entry: dict, value: str, read_at: float) -> bool:
        with self._lock:
            dirs = self._log_dirs(attempt, entry)
        if checks.provenance(value, dirs):
            return True
        deadline = read_at + self.provenance_wait_s
        for _ in range(int(self.provenance_wait_s / PROVENANCE_POLL_S)):
            if self.clock() >= deadline:
                break
            self.sleep(PROVENANCE_POLL_S)
            if checks.provenance(value, dirs[:1]):  # earlier attempts are complete; only this one may lag
                return True
        return False

    def _candidate(self, attempt: Attempt, entry: dict, request_id: str, raw_value: str, read_at: float) -> int:
        full = raw_value.strip()
        value = full.splitlines()[0].strip() if full else ""
        self.redactor.add(full)
        self.redactor.add(value)
        settings = self.settings
        try:
            mismatch = re.fullmatch(settings.flag_regex, value) is None
        except re.error:
            mismatch = True
        why = checks.sanity(full)
        decoy, reject, hold_decoy, proven = None, None, False, None
        if why:
            reject = "sanity"
        else:
            decoy = checks.decoy(value, self.store.files_dir(attempt.challenge))
            if decoy != "found" or self._decoy_rule(attempt.challenge) == "allow":  # (a hold needs no provenance)
                proven = self._provenance(attempt, entry, value, read_at)
                if not proven:
                    reject = "no_provenance"
        notes = []
        if mismatch:
            notes.append("does not match the flag pattern (logged only)")
        if decoy == "incomplete":
            notes.append("decoy check incomplete: an archive in the provided files could not be read fully")
        with self._lock:
            if (attempt.attempt_id, request_id) in self.fold.requests:
                return 0
            if decoy == "found":  # decided with the kind as it is now (it may have changed during the provenance wait)
                rule = self._decoy_rule(attempt.challenge)
                if rule == "reject":
                    reject = "decoy"
                elif rule == "hold" or proven is None:  # a hold, or allowed now but never checked for provenance
                    hold_decoy, reject = True, None
                    notes.append("decoy check: the string is in the provided files and the challenge is not known to "
                                 "be files only: held for the owner")
                elif not reject:
                    notes.append("decoy check: the string is in the provided files (file-only challenge: allowed)")
            cid, aid = attempt.challenge, attempt.attempt_id
            record = {"flag_id": f"F{self.fold.next_n}", "challenge": cid, "attempt_id": aid,
                      "request_id": request_id, "instance_n": int(entry.get("instance_n") or attempt.instance_n),
                      "sha256": hashlib.sha256(full.encode(errors="surrogateescape")).hexdigest(), "value": value,
                      "run_dir": entry["run_dir"], "lane": entry.get("lane"), "found_at": read_at, "sent_at": None,
                      "decided_at": None, "next_try_at": None, "tries": 0, "not_sent": 0, "override": False,
                      "pattern_mismatch": mismatch, "decoy": decoy, "why": why, "unknown_kind": None, "checks": 0,
                      "unconfirmed": False, "resent": False, "priority": 0, "confirmed_stale": False, "reply": None}
            if reject:
                status, reason = "rejected", reject
            elif (earlier := self.fold.dedupe.get((cid, value))) is not None:
                status, reason = "duplicate", earlier
            elif self.is_solved(cid):
                status, reason = "superseded", None if cid in self.fold.solved else "team_solved"
            elif hold_decoy:
                status, reason = "held", "decoy_file_only"
            elif self.fold.per_attempt.get(aid, 0) >= settings.candidates_per_attempt:
                status, reason = "held", "candidate_cap"
            elif (hold := self._hold_reason(cid, override=False)) is not None:
                status, reason = "held", hold
            else:
                status, reason = "queued", None
            self._transition(record, status, reason=reason, event="flag_candidate" if status == "queued" else None,
                             text="; ".join(notes))
        return 1

    # ------------------------------------------------------------ sending

    def _next_queued(self, now: float) -> dict | None:
        ready = [r for r in self.fold.flags.values() if r["status"] == "queued" and (r.get("next_try_at") or 0) <= now]
        ready.sort(key=lambda r: (0 if r.get("priority") else 1, r.get("priority") or 0, int(r["flag_id"][1:])))
        return ready[0] if ready else None

    def _send_problem(self, record: dict) -> tuple[str, str | None] | None:
        challenge = record["challenge"]
        if (owner := self._same_value_owner(record)) is not None:
            return "duplicate", owner["flag_id"]  # another flag already has this value: never a second send
        if self.is_solved(challenge):
            return "superseded", None if challenge in self.fold.solved else "team_solved"
        hold = self._hold_reason(challenge, override=bool(record.get("override")))
        if hold:
            return "held", hold
        if record.get("decoy") == "found" and not record.get("override") and self._decoy_rule(challenge) != "allow":
            return "held", "decoy_file_only"  # the kind changed since intake: the owner decides
        if int(record.get("instance_n") or 1) != self.store.current_instance(challenge) and not record.get(
                "confirmed_stale"):
            return "held", "stale_instance"
        return None

    def tick(self) -> str | None:
        """Reconcile due unknown flags, then send at most one queued flag if spacing allows; the flag id sent."""
        self._reconcile()
        with self._lock:
            if self._in_flight is not None:
                return None
            now, settings = self.clock(), self.settings
            last = self.fold.last_send_at
            if (last is not None and now < last + settings.spacing_s) or (
                    self.fold.retry_until is not None and now < self.fold.retry_until):
                return None
            while True:
                record = self._next_queued(now)
                if record is None:
                    return None
                problem = self._send_problem(record)
                if problem is None:
                    break
                self._transition(record, problem[0], reason=problem[1], text="send-time check")
            htb_id = self.store.challenge(record["challenge"])["htb_id"]
            sending = self._transition(record, "sending", sent_at=now, tries=int(record.get("tries") or 0) + 1)
            self._in_flight = sending["flag_id"]
        callbacks: list = []
        try:
            try:
                result = self.client.submit(htb_id, sending["value"])
            except HTBError as error:  # e.g. a client that cannot talk to HTB at all: nothing left
                result = SubmitResult("not_sent", None, self.redactor.capped(str(error)), error.retry_after)
            except Exception as error:  # cannot tell whether it left
                result = SubmitResult("unknown", "no_reply", self.redactor.capped(f"{type(error).__name__}: {error}"))
            with self._lock:
                self._apply_result(sending, result, callbacks)
        finally:
            with self._lock:
                self._in_flight = None
        self._run_callbacks(callbacks)
        return sending["flag_id"]

    def _apply_result(self, sending: dict, result: SubmitResult, callbacks: list) -> None:
        now = self.clock()
        reply = self.redactor.capped(result.text or "")
        extra = {"reply": reply}
        if result.outcome != "not_sent":  # it may have reached HTB (a not_sent one keeps its earlier sends' time)
            extra["transmitted_at"] = sending.get("sent_at")
        if result.retry_after:
            extra["retry_until"] = now + float(result.retry_after)
        if result.outcome == "correct":
            self._solve(sending, "correct", "htb", callbacks, **extra)
        elif result.outcome == "incorrect":
            self._wrong(sending, "incorrect", "htb", callbacks, **extra)
        elif result.outcome == "not_sent":
            tries = int(sending.get("not_sent") or 0) + 1
            if self.is_solved(sending["challenge"]) and not sending.get("transmitted_at"):
                self._transition(sending, "superseded", reason="team_solved" if sending["challenge"] not in
                                 self.fold.solved else None, not_sent=tries, text=reply, **extra)
            elif tries >= NOT_SENT_TRIES:
                self._transition(sending, "held", reason="client_unavailable", not_sent=tries, text=reply, **extra)
            else:
                self._transition(sending, "queued", reason="not_sent", not_sent=tries, event="flag_not_sent",
                                 next_try_at=now + self.settings.spacing_s, text=reply, **extra)
        else:
            kind = result.kind if result.kind in ("no_reply", "unparsed_reply") else "no_reply"
            if sending.get("resent"):
                self._transition(sending, "held", reason="unknown", unknown_kind=kind,
                                 text=f"second unknown result: {reply}", **extra)
            else:
                self._transition(sending, "unknown", reason=kind, unknown_kind=kind, checks=0, next_try_at=now,
                                 text=reply, **extra)

    def _reconcile(self) -> None:
        now = self.clock()
        with self._lock:  # reserve the due flags: a concurrent tick skips them and never applies a stale answer
            due = {r["flag_id"]: r for r in self.fold.flags.values() if r["status"] == "unknown"
                   and (r.get("next_try_at") or 0) <= now and r["flag_id"] not in self._reconciling}
            self._reconciling |= set(due)
        if not due:
            return
        try:
            self._reconcile_due(due, now)
        finally:
            with self._lock:
                self._reconciling -= set(due)

    def _reconcile_due(self, due: dict, now: float) -> None:
        event_id = self.store.event.get("htb_event_id")
        try:
            if event_id is None:
                raise HTBError("the event has no HTB event id")
            solved_ids, ok = {str(x) for x in self.client.team_solves(event_id)}, True
            self.saw_team_solves(solved_ids)  # recorded (first seen now) before any flag is credited from it
        except Exception as error:
            solved_ids, ok = set(), False
            self.store.log_event("htb_error", text=f"team solves for reconciling failed: {error}",
                                 data={"method": "team_solves"})
        callbacks: list = []
        with self._lock:
            for fid, seen in due.items():
                record = self.fold.flags[fid]
                if record is not seen:  # changed meanwhile (every transition is a new record): this answer is stale
                    continue
                htb_id = (self.store.challenge(record["challenge"]) or {}).get("htb_id")
                listed = ok and htb_id is not None and str(htb_id) in solved_ids
                if listed or self.team_solved(record["challenge"]) is not None:  # this read, or one recorded earlier
                    if self._credited(record):
                        self._solve(record, "correct", "reconcile", callbacks)
                    else:  # solved by the team before this flag left, or a later flag of ours was sent
                        self._transition(record, "superseded", reason="team_solved",
                                         text="the team solved it; this flag is not confirmed")
                    continue
                n = int(record.get("checks") or 0) + 1
                unconfirmed = bool(record.get("unconfirmed")) or not ok
                kind = record.get("unknown_kind")
                if n < RECONCILE_CHECKS:
                    self._transition(record, "unknown", reason=kind, checks=n, unconfirmed=unconfirmed,
                                     next_try_at=now + self.reconcile_s, text="not in team solves yet; asking again")
                elif kind == "no_reply" and not unconfirmed and not record.get("resent"):
                    self._transition(record, "queued", reason="resend", checks=n, resent=True, next_try_at=now,
                                     text="no reply and not solved: sending once more")
                else:
                    self._transition(record, "held", reason="unknown", checks=n, unconfirmed=unconfirmed,
                                     text="outcome unknown after reconciling; the owner decides")
        self._run_callbacks(callbacks)

    def run(self, stop: threading.Event, attempts=lambda: (), poll_s: float = 0.5) -> None:
        """A gate thread's loop: intake every attempt ``attempts()`` names, then ``tick``, until ``stop`` is set."""
        while not stop.is_set():
            try:
                for attempt in attempts():
                    self.intake(attempt)
                self.tick()
            except Exception as error:  # keep the gate alive; the log says what broke
                self.store.log_event("gate_error", text=f"{type(error).__name__}: {error}")
            stop.wait(poll_s)

    # ------------------------------------------------------------ owner operations

    def _get(self, flag_id: str) -> dict:
        record = self.fold.flags.get(flag_id)
        if record is None:
            raise Refused(f"no flag {flag_id}")
        return record

    def approve(self, flag_id: str, confirm_stale_instance: bool = False) -> dict:
        """Queue a ``held`` or ``rejected`` flag ahead of the automatic ones (an explicit override, logged)."""
        with self._lock:
            record = self._get(flag_id)
            status, challenge = record["status"], record["challenge"]
            if status not in ("held", "rejected"):
                raise Refused(f"{flag_id} is {status}; only held or rejected flags can be approved")
            self._refuse_same_value(record, "approve")
            if self.is_solved(challenge):
                raise Refused(f"{challenge} is already solved")
            wrong, ceiling = self.fold.wrong.get(challenge, 0), self.settings.wrong_ceiling
            if wrong >= ceiling:
                raise Refused(f"{challenge} has {wrong} wrong flags (ceiling {ceiling}); nothing more is sent")
            current = self.store.current_instance(challenge)
            if int(record.get("instance_n") or 1) != current and not confirm_stale_instance:
                raise Refused(f"{flag_id} was found on instance {record.get('instance_n')}, the challenge is on "
                              f"instance {current}; approve with confirm_stale_instance to send it anyway")
            new = self._transition(record, "queued", reason="approved", by="owner", event="flag_approved",
                                   override=True, priority=self.fold.max_priority + 1, next_try_at=None, not_sent=0,
                                   confirmed_stale=bool(record.get("confirmed_stale") or confirm_stale_instance),
                                   text=f"owner override of {status} ({record.get('reason')})")
            return {"flag_id": flag_id, "status": new["status"]}

    def _refuse_same_value(self, record: dict, action: str) -> None:
        owner = self._same_value_owner(record)
        if owner is None:
            return
        ofid, ostatus = owner["flag_id"], owner["status"]
        then = (f"{action} {ofid} instead" if ostatus in ("held", "unknown", "rejected")
                else f"{ofid} decides it" if ostatus in ("queued", "sending") else "it is decided")
        raise Refused(f"{record['flag_id']} has the same value as {ofid}, which is {ostatus}; a value is sent and "
                      f"counted once per challenge: {then}")

    def record(self, flag_id: str, verdict: str, expect_status: str) -> dict:
        """The owner's own verdict (``ok`` | ``bad``) on a ``held``, ``unknown`` or ``rejected`` flag whose status is
        still ``expect_status``: ``ok`` → ``owner_ok`` and solved; ``bad`` → ``owner_bad``, counted as wrong."""
        if verdict not in ("ok", "bad"):
            raise Refused("verdict must be ok or bad")
        callbacks: list = []
        with self._lock:
            record = self._get(flag_id)
            if record["status"] != expect_status:
                raise Refused(f"{flag_id} is {record['status']}, not {expect_status}")
            if record["status"] not in ("held", "unknown", "rejected"):
                raise Refused(f"{flag_id} is {record['status']}; only held, unknown or rejected flags can be recorded")
            self._refuse_same_value(record, "record")
            if verdict == "ok":
                new = self._solve(record, "owner_ok", "owner", callbacks)
            else:
                new = self._wrong(record, "owner_bad", "owner", callbacks)
        self._run_callbacks(callbacks)
        return {"flag_id": flag_id, "status": new["status"]}

    def hold_queued(self, challenge: str, reason: str = "stale_instance", before_instance: int | None = None) -> int:
        """Hold every queued flag of the challenge (e.g. ``stale_instance`` when its target or instance changes); with
        ``before_instance``, only those found on an older instance (a flag already bound to the new one stays)."""
        with self._lock:
            queued = [r for r in self.fold.flags.values() if r["challenge"] == challenge and r["status"] == "queued"
                      and (before_instance is None or int(r.get("instance_n") or 1) < int(before_instance))]
            for record in queued:
                self._transition(record, "held", reason=reason)
            return len(queued)

    def release(self, reason: str, challenge: str | None = None) -> int:
        """Queue again the flags held for ``client_unavailable`` (the client is back), ``manual_mode`` (auto again) or
        ``paused`` (the owner's start); send-time checks still apply."""
        if reason not in RELEASABLE:
            raise Refused(f"only flags held for {RELEASABLE} are released automatically")
        with self._lock:
            held = [r for r in self.fold.flags.values() if r["status"] == "held" and r.get("reason") == reason
                    and (challenge is None or r["challenge"] == challenge)]
            for record in held:
                self._transition(record, "queued", reason="released", not_sent=0, next_try_at=None)
            return len(held)

    def flags(self, challenge: str | None = None, status: str | None = None) -> list[dict]:
        """Flag records **with their values**, for the owner's MCP tool and CLI only; values are untrusted data."""
        with self._lock:
            records = [dict(r, untrusted=True) for r in self.fold.flags.values()
                       if (challenge is None or r["challenge"] == challenge) and (status is None or r["status"] == status)]
        return sorted(records, key=lambda r: int(r["flag_id"][1:]))

    def write_snapshot(self, runtime: dict | None = None) -> dict:
        """``state.json`` from the gate's fold and the controller's ``runtime`` (``Store.snapshot``)."""
        with self._lock:
            return self.store.write_snapshot(runtime, self.fold)
