"""The HTB monitoring page's server (Plan 009 §4.11): display states, flags, clock, system tiles, the collector, no
flag leaks, the HTTP rules, the static files, the usage probes and the contract with the controller's own snapshot
code. Offline: every probe and the key reader are stubbed (no claude, no codex, no network); servers bind port 0 on
127.0.0.1. Scoreboard tests come with PR 2."""

import http.client
import http.server
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sapper import cli, paths
from sapper.htb import page, usage, view
from sapper.htb.page import Collector, PageServer
from sapper.htb.state import Store

NOW = 1_800_000_100.0
FIXTURES = Path(__file__).parent / "fixtures" / "htb"
CANARY = "HTB{fake_canary_page_test_0042}"
PLAIN = "plaincanaryvalue77"
CLAUDE_ID = "20271115T090000Z-web-1-claude-ab12"


# ---------------------------------------------------------------- helpers

def row(cid="web-1", state="new", **fields):
    """A challenge row with the defaults Store.snapshot writes."""
    base = {"id": cid, "name": cid.upper(), "category": "web", "state": state, "lane": None, "attempt_id": None,
            "attempt_n": 0, "instance_n": 1, "wrong_flags": 0, "held_flags": 0, "resumes": 0, "time_limit_s": 2700,
            "attempt_started_at": None, "attempt_deadline_at": None, "last_activity_at": None, "solved_at": None,
            "retry_after": None, "target": None, "auto_submit": True, "hold_reason": None, "turns": 0,
            "solves": None, "points": None, "eligible": True, "skip_reason": None, "target_ok": None,
            "target_checked_at": None, "last_note": None, "last_end": None}
    base.update(fields)
    return base


def running(cid="web-1", **fields):
    base = {"lane": "mythos-medium", "attempt_id": CLAUDE_ID, "attempt_n": 1, "turns": 1,
            "attempt_started_at": NOW - 60, "attempt_deadline_at": NOW + 2640, "last_activity_at": NOW - 5}
    return row(cid, "running", **{**base, **fields})


def flag(fid, status, challenge="web-1", attempt_id=CLAUDE_ID, **fields):
    base = {"id": fid, "challenge": challenge, "attempt_id": attempt_id, "status": status, "held_reason": None,
            "reject_reason": None, "unknown_kind": None, "found_at": NOW - 30, "sent_at": None, "decided_at": None,
            "next_try_at": None, "instance_n": 1, "tries": 0, "override": False, "pattern_mismatch": False}
    base.update(fields)
    return base


def state(challenges=(), flags=(), *, heartbeat=NOW - 1, client="fake", client_state="ok", queue=None, vendors=None,
          **event):
    return {"schema": 1, "written_at": NOW - 1, "generation": "g-1", "last_seq": 0, "log_bytes": 0,
            "event": {"slug": "ev", "name": "Drill", "htb_event_id": 1, "starts_at": NOW - 3600, "ends_at": NOW + 3600,
                      "submit_mode": "auto", "auto_failover": True, "auto_resume": True,
                      "flag_pattern_confirmed": False, "flag_regex": "x", **event},
            "controller": {"pid": 1, "started_at": NOW - 100, "heartbeat_at": heartbeat, "version": "t",
                           "htb_client": client, "htb_client_state": client_state, "htb_client_reason": None,
                           "blocked": None},
            "vendors": vendors or {v: {"health": "ok", "limited_until": None, "since": None, "challenge": None}
                                   for v in ("claude", "codex", "deepseek")},
            "queue": {"state": "running", "pinned": None, "current": None, "box_deadline_at": None, "next": [],
                      **(queue or {})},
            "challenges": list(challenges), "flags": list(flags)}


def ev(kind, challenge=None, at=NOW - 1, text="", seq=1, **data):
    return {"seq": seq, "at": at, "type": kind, "challenge": challenge, "attempt_id": None, "lane": None,
            "text": text, "data": data}


def model(st=None, events=(), now=NOW, **fields):
    latest = {}
    for e in events:
        latest[(e["challenge"], e["type"])] = e
    return view.Model(now=now, started_at=NOW - 50, pinned="ev", state=st, events=list(events), latest=latest,
                      **fields)


def build(st=None, events=(), **fields):
    return view.build_view(model(st, events, **fields))


def the_row(v, cid="web-1"):
    for r in v["board"]["rows"]:
        if r["id"] == cid:
            return r
    raise AssertionError(f"{cid} is not a board row")


def display(challenge, flags=(), events=(), **fields):
    r = view.build_row(view._Ctx(model(state([challenge], flags), events, **fields)), challenge)
    return r["display"], r["kind"]


def tiles(v):
    return {t["key"]: t["kind"] for t in v["strip"]}


# ---------------------------------------------------------------- display states

def test_display_states_every_row_in_first_match_order():
    assert display(row(state="solved", solved_at=NOW - 5, lane="sol")) == ("SOLVED", None)
    assert display(row(state="on_hold", wrong_flags=3, hold_reason="wrong_cap", eligible=False,
                       skip_reason="on_hold")) == ("ON HOLD", "alarm")
    for skip in ("max_turns", "no_files", "no_target", "owner_stopped"):
        assert display(row(state="idle", eligible=False, skip_reason=skip)) == ("WON'T RUN", "alarm")
    # a cooldown is temporary: the queue waits it out; a running challenge past its turn limit still runs
    assert display(row(state="idle", eligible=False, skip_reason="cooldown")) == ("IDLE", None)
    assert display(running(eligible=False, skip_reason="max_turns"))[0] == "RUNNING"
    assert display(row(state="needs_owner", last_end="error", eligible=True)) == ("ERROR", "note")
    assert display(row(state="needs_owner", last_end="error", eligible=False, skip_reason=None)) == ("ERROR", "alarm")
    assert display(row(state="stuck", retry_after=NOW + 600, eligible=False, skip_reason="cooldown")) == ("COOLING",
                                                                                                         None)
    assert display(row(state="stuck", retry_after=NOW - 1)) == ("NO LANES", "note")
    assert display(row(state="stuck")) == ("NO LANES", "note")
    assert display(running(target_ok=False, target_checked_at=NOW - 10)) == ("TARGET DOWN", "alarm")
    assert display(running(target_ok=False, target_checked_at=NOW - 100))[0] == "RUNNING"  # older than 90 s: unknown
    assert display(running(target_ok=None, target_checked_at=None))[0] == "RUNNING"
    assert display(running(), [flag("F1", "sending")]) == ("FLAG SUBMITTED", None)
    assert display(running(), [flag("F1", "sending", attempt_id="20271115T080000Z-web-1-codex-0001")])[0] == "RUNNING"
    assert display(running(), [flag("F1", "queued")])[0] == "FLAG QUEUED"
    assert display(running(), [flag("F1", "not_sent")])[0] == "FLAG QUEUED"
    assert display(running(), events=[ev("rate_limited", "web-1", NOW - 3)])[0] == "LIMIT"
    assert display(running(), events=[ev("rate_limited", "web-1", NOW - 9)])[0] == "RUNNING"
    assert display(running(), events=[ev("refusal", "web-1", NOW - 3)])[0] == "BLOCKED"
    assert display(running(), events=[ev("refusal", "web-1", NOW - 3), ev("rate_limited", "web-1", NOW - 2)])[0] == \
        "LIMIT"
    # the flash lasts 8 s from the event's own time, whatever follows it
    assert display(running(), events=[ev("refusal", "web-1", NOW - 3), ev("failover", "web-1", NOW - 2),
                                      ev("attempt_started", "web-1", NOW - 1)])[0] == "BLOCKED"
    assert display(row(state="idle", last_end="refused:vendor"), events=[ev("refusal", "web-1", NOW - 3)])[0] == \
        "BLOCKED"
    assert display(running(last_activity_at=NOW - 301)) == ("STUCK?", "note")
    assert display(running(last_activity_at=NOW - 30), quiet_s=20.0) == ("STUCK?", "note")
    assert display(running(last_activity_at=None)) == ("RUNNING", None)
    assert display(running(last_activity_at=NOW + 60)) == ("RUNNING", None)  # a future time is unknown
    assert display(row(state="idle", last_end="timeout")) == ("IDLE", None)
    assert display(row(state="new")) == ("NEW", None)
    assert display(row(state="brand_new_state")) == ("BRAND NEW STATE", None)
    # first match wins
    assert display(running(target_ok=False, target_checked_at=NOW - 1), [flag("F1", "sending")])[0] == "TARGET DOWN"
    assert display(running(), [flag("F1", "sending")], [ev("refusal", "web-1", NOW - 1)])[0] == "FLAG SUBMITTED"
    assert display(row(state="solved", solved_at=NOW - 5), events=[ev("refusal", "web-1", NOW - 1)])[0] == "SOLVED"


def test_r6_and_r2a_absent():
    old = running()
    del old["target_ok"], old["target_checked_at"]
    assert display(old, events=[ev("target_down", "web-1", NOW - 30)])[0] == "TARGET DOWN"
    assert display(old, events=[ev("target_down", "web-1", NOW - 30, seq=1),
                                ev("target_up", "web-1", NOW - 20, seq=2)])[0] == "RUNNING"
    assert display(old, events=[ev("target_down", "web-1", NOW - 30, seq=1),
                                ev("target_changed", "web-1", NOW - 20, seq=2)])[0] == "RUNNING"  # a new instance
    no_r6 = row(state="needs_owner", last_end="error")
    del no_r6["eligible"], no_r6["skip_reason"]
    assert display(no_r6) == ("ERROR", "alarm")
    idle = row(state="idle")
    del idle["eligible"]
    assert display(idle) == ("IDLE", None)


def test_rows_sort_and_a_solve_lingers_20_seconds():
    v = build(state([row("a-new"), row("b-idle", "idle"), running("c-run"),
                     row("d-hold", "on_hold", wrong_flags=3), row("e-solved", "solved", solved_at=NOW - 5),
                     row("f-solved", "solved", solved_at=NOW - 30), row("g-cool", "stuck", retry_after=NOW + 60)]))
    assert [r["id"] for r in v["board"]["rows"]] == ["d-hold", "c-run", "b-idle", "g-cool", "e-solved"]
    assert [r["group"] for r in v["board"]["rows"]] == [0, 1, 2, 2, 4]
    assert [c["id"] for c in v["board"]["new"]] == ["a-new"]
    assert [c["id"] for c in v["board"]["solved"]] == ["f-solved"]
    assert v["counts"]["in_play"] == 5 and v["counts"]["total"] == 7 and v["counts"]["solved"] == 2
    assert v["running"]["row"]["id"] == "c-run" and v["idle_panel"] is None
    extra = build(state([row("x", "idle", parallel=True, box_extensions_used=1, junk={"nested": 1})]))
    assert the_row(extra, "x")["extra"] == {"parallel": True, "box_extensions_used": 1}  # passed through, never needed


# ---------------------------------------------------------------- flags

def test_flags_view_words_counts_rejected_and_reconciling():
    statuses = ["queued", "sending", "correct", "incorrect", "unknown", "not_sent", "held", "rejected", "duplicate",
                "superseded", "owner_ok", "owner_bad"]
    flags = [flag(f"F{i + 1}", s, challenge="c1", attempt_id="x", reject_reason="decoy" if s == "rejected" else None)
             for i, s in enumerate(statuses)]
    flags.append(flag("F99", "unknown", challenge="c1", attempt_id="x", next_try_at=NOW + 30))
    rows = [view.flag_row(f, NOW) for f in flags]
    words = {r["status"] + ("+" if r["reconciling"] else ""): r["word"] for r in rows}
    assert words["rejected"] == "Blocked by Sapper, never sent" and words["unknown+"] == "Sent, waiting for HTB"
    counts = view.flag_counts(rows)
    assert counts == {"pending": 5, "ok": 2, "wrong": 2, "held": 2, "rejected": 1, "reconciling": 1, "total": 13}
    v = build(state([row("c1", "idle")], flags))
    assert v["counts"]["flags"]["wrong"] == 2  # a rejected flag is not a wrong answer
    held = next(t for t in v["strip"] if t["key"] == "flags_held")
    assert held["title"] == "2 FLAGS HELD" and held["kind"] == "alarm"  # held, and unknown with no next try
    assert all("value" not in r for r in rows) and all(r["masked"] == view.MASKED_VALUE for r in rows)
    assert view.flag_row({"id": "../x", "status": "held"}, NOW) is None


def test_flag_words_follow_the_current_status():
    table = {"queued": ("Sending to HTB…", "pending"), "sending": ("Sending to HTB…", "pending"),
             "unknown": ("Sent, waiting for HTB", "warn"), "correct": ("Correct (HTB)", "ok"),
             "incorrect": ("Wrong (HTB said incorrect)", "bad"), "held": ("Held for you, not sent", "warn"),
             "rejected": ("Blocked by Sapper, never sent", "muted"), "duplicate": ("Not sent (duplicate)", "muted"),
             "superseded": ("Not sent (already solved)", "muted"), "not_sent": ("Not sent yet", "pending"),
             "owner_ok": ("Correct (marked by you)", "ok"), "owner_bad": ("Wrong (marked by you)", "warn")}
    for status, expected in table.items():
        r = view.flag_row(flag("F1", status, reject_reason="decoy", next_try_at=NOW + 30), NOW)
        assert (r["word"], r["tone"]) == expected
    assert view.flag_row(flag("F1", "held", held_reason="unknown"), NOW)["word"] == "Held for you"  # already sent
    assert view.flag_row(flag("F1", "brand_new"), NOW)["word"] == "brand_new"
    assert [s for s, (_, tone) in view.FLAG_WORDS.items() if tone == "bad"] == ["incorrect"]


def test_gate_rejection_events_read_blocked_never_sent():
    known = ev("flag_rejected", "web-1", text="F3 rejected (no_provenance); rejected: print it")
    odd = ev("flag_rejected", "web-1", text="F4 rejected (brand_new_reason)", seq=2)
    leak = ev("flag_rejected", "web-1", text=f"F5 rejected ({PLAIN})", seq=3)
    feed = view.finish(build(state([running()]), [known, odd, leak]), view.Masker([PLAIN]))["feed"]
    texts = [e["text"] for e in reversed(feed)]
    assert texts[0] == "F3 blocked by Sapper, never sent (not seen in any command output); rejected: print it"
    assert texts[1] == "F4 blocked by Sapper, never sent (brand_new_reason)"
    assert texts[2] == "F5 blocked by Sapper, never sent (HTB{••••})"
    assert view.event_text({"type": "flag_rejected", "text": 5}) == ""
    assert view.event_text({"type": "flag_held", "text": "F1 rejected (decoy)"}) == "F1 rejected (decoy)"


# ---------------------------------------------------------------- clock

def test_clock_and_controller_down():
    st = state([running()], heartbeat=NOW - 11)
    v = build(st)
    assert tiles(v)["controller_down"] == "alarm" and v["ambient"]["mode"] == "down" and not v["controller"]["alive"]
    assert build(state([running()], heartbeat=NOW - 5))["controller"]["alive"]
    assert "controller_down" in tiles(build(state([running()], heartbeat=NOW + 60)))  # a future heartbeat is unknown
    assert "controller_down" in tiles(build(None))
    first = the_row(build(st, now=NOW))
    later = the_row(build(st, now=NOW + 60))  # state.json stands still; the page's clock goes on
    assert later["run_s"] == first["run_s"] + 60 and later["quiet_s"] == first["quiet_s"] + 60
    odd = the_row(build(state([running(attempt_started_at=NOW + 500, last_activity_at=None)])))
    assert odd["run_s"] is None and odd["attempt_started_at"] is None and odd["quiet_s"] is None
    assert the_row(build(state([running(attempt_started_at="soon")])))["run_s"] is None
    v = build(state([running()]))
    assert v["server_now"] == NOW and v["event"]["elapsed_s"] == 3600 and v["event"]["left_s"] == 3600


# ---------------------------------------------------------------- system tiles

def test_system_tiles_and_their_kinds():
    assert tiles(build(state([running()], client="real", client_state="down")))["client_down"] == "alarm"
    mismatch = build(state([running()], client="real", client_state="mapping_mismatch"))
    assert next(t for t in mismatch["strip"] if t["key"] == "client_down")["title"] == "MAPPING MISMATCH"
    fake_down = tiles(build(state([running()], client="fake", client_state="down")))
    assert "client_down" not in fake_down and fake_down["fake_client"] == "note"
    assert tiles(build(state([running()], client="none")))["manual_mode"] == "note"
    assert tiles(build(state([running()], submit_mode="manual")))["manual_mode"] == "note"
    blocked = state([running()])
    blocked["controller"]["blocked"] = "processes of attempt x survived"
    assert tiles(build(blocked))["attempts_blocked"] == "alarm"
    assert "vpn_down" not in tiles(build(state([running()]), vpn={"iface": "tun0", "exists": False, "up": False}))
    assert tiles(build(state([running()]), vpn={"iface": "tun0", "exists": False, "up": False,
                                                "required": True}))["vpn_down"] == "alarm"
    assert "vpn_down" not in tiles(build(state([running()]), vpn={"iface": "tun0", "exists": True, "up": True,
                                                                  "required": True}))
    idle = build(state([row("a", "idle")], queue={"state": "idle"}), [ev("queue_idle", None, text="nothing")])
    assert tiles(idle)["queue_idle"] == "alarm" and idle["ambient"]["mode"] == "attention"
    limited = {v: {"health": "limited", "limited_until": NOW + 60, "since": NOW - 10, "challenge": "a"}
               for v in ("claude", "codex", "deepseek")}
    assert tiles(build(state([row("a", "idle")], vendors=limited)))["all_limited"] == "alarm"
    one = dict(limited, codex={"health": "ok", "limited_until": None, "since": None, "challenge": None})
    assert "all_limited" not in tiles(build(state([row("a", "idle")], vendors=one)))
    paused = build(state([running()], queue={"state": "paused"}))
    tile = next(t for t in paused["strip"] if t["key"] == "queue_paused")
    assert tile["kind"] == "note" and "after this turn" in tile["reason"]
    rejected = build(state([row("a", "idle"), running("b")],
                           [flag("F1", "rejected", "a", "x", reject_reason="sanity"),
                            flag("F2", "rejected", "b", "y", reject_reason="decoy")]))
    tile = next(t for t in rejected["strip"] if t["key"] == "flags_rejected")
    assert tile["kind"] == "note" and tile["title"] == "1 FLAG BLOCKED, NOT SENT"
    assert tile["reason"] == "not a real flag (A)"
    other = build(state([running()]), current_event="other-ev")
    assert tiles(other)["other_event"] == "note" and other["event"]["other_event"] == "other-ev"
    over = build(state([row("a", "idle")], queue={"state": "idle"}, ends_at=NOW - 1))
    assert tiles(over)["event_over"] == "note" and "queue_idle" not in tiles(over)
    done = build(state([row("a", "solved", solved_at=NOW - 100)], queue={"state": "idle"}, vendors=limited))
    assert tiles(done) == {"all_solved": "note", "fake_client": "note"}  # it replaces the queue tiles
    held_on_solved = build(state([row("a", "solved", solved_at=NOW - 100)], [flag("F1", "held", "a", "x")]))
    assert "flags_held" not in tiles(held_on_solved)  # older alarms of a solved challenge are dropped
    mismatch = build({**state([running()]), "schema": 2})
    assert [t["key"] for t in mismatch["strip"]] == ["schema_mismatch"] and mismatch["board"]["rows"] == []
    order = build(state([row("h", "on_hold", wrong_flags=3)], [flag("F1", "held", "h", "x")], heartbeat=NOW - 60))
    assert [t["key"] for t in order["strip"]] == ["controller_down", "flags_held", "challenge:h"]
    assert order["alarm_count"] == 3


def test_owner_text_uses_words_not_enum_values():  # H1
    v = build(state([row("h1", "idle", name="Heapster"), row("c1", "idle", name="LCG Lottery"),
                     row("e1", "needs_owner", name="Err", last_end="chain_exhausted", eligible=False),
                     row("o1", "on_hold", name="Hold", hold_reason="client_unavailable"),
                     row("i1", "idle", name="Idle", last_end="refused:vendor_block"),
                     row("x1", "idle", name="Odd", last_end="brand_new_end")],
                    [flag("F1", "held", "h1", "x", held_reason="wrong_cap"),
                     flag("F2", "unknown", "h1", "x", unknown_kind="no_reply"),
                     flag("F3", "rejected", "c1", "y", reject_reason="no_provenance")]))
    reasons = {t["key"]: t["reason"] for t in v["strip"]}
    assert reasons["flags_held"] == "3 wrong flags reached (Heapster), HTB did not reply (Heapster)"
    assert reasons["flags_rejected"] == "not seen in any command output (LCG Lottery)"
    rows = {r["id"]: r["reason"] for r in v["board"]["rows"]}
    assert rows["e1"] == "last attempt: every lane tried this turn"
    assert rows["o1"].startswith("held: HTB client unavailable")
    assert rows["i1"] == "refused (vendor block)" and rows["x1"] == "brand new end"
    held = next(f for f in view._Ctx(model(state([], [flag("F1", "held", "h1", "x", held_reason="wrong_cap")]))).flags)
    assert held["held_reason"] == "wrong_cap"  # the machine value stays in its own field


def test_tiles_carry_since_from_the_newest_matching_event():
    v = build(state([row("h", "on_hold", wrong_flags=3)]), [ev("on_hold", "h", NOW - 90)])
    tile = next(t for t in v["strip"] if t["challenge"] == "h")
    assert tile["since"] == NOW - 90 and tile["since_s"] == 90 and tile["state"] == "ON HOLD"
    assert next(t for t in build(state([row("h", "on_hold")]))["strip"] if t["challenge"] == "h")["since"] is None


# ---------------------------------------------------------------- the collector, on files the controller's code wrote

@pytest.fixture
def event_root(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    store = Store("ev", name="Drill")
    store.add_challenge("web-1", category="web", name="Web 1")
    store.add_challenge("rev-1", category="rev", name="Rev 1")
    return store


def runtime(heartbeat=None, **challenges):
    return {"controller": {"pid": 1, "started_at": time.time(), "heartbeat_at": heartbeat or time.time(),
                           "version": "t", "htb_client": "fake", "htb_client_state": "ok"},
            "queue": {"state": "running", "current": None, "next": []}, "challenges": challenges}


def feed_texts(collector):
    return [e["text"] for e in json.loads(collector.snapshot.view)["feed"]]


def test_collector_reads_up_to_log_bytes_and_rereads_a_new_generation(event_root):
    store = event_root
    store.log_event("command", text="first")
    store.write_snapshot(runtime())
    c = Collector(event="ev")
    c.cycle()
    assert "first" in feed_texts(c)
    store.log_event("command", text="second")  # the log grows; state.json does not cover it yet
    c.cycle()
    assert "second" not in feed_texts(c)
    store.write_snapshot(runtime())
    c.cycle()
    assert "second" in feed_texts(c)
    with open(store.path("events.jsonl"), "ab") as handle:  # a torn line, covered by a state's log_bytes
        handle.write(b'{"seq": 99, "type": "command", "text": "tor')
    snap = store.snapshot(runtime())
    snap["log_bytes"] = store.path("events.jsonl").stat().st_size
    store.write_json("state.json", snap)
    c.cycle()
    assert not any(t.startswith("tor") for t in feed_texts(c))
    with open(store.path("events.jsonl"), "ab") as handle:
        handle.write(b'n", "at": 1.0}\n')
    snap["log_bytes"] = store.path("events.jsonl").stat().st_size
    store.write_json("state.json", snap)
    c.cycle()
    assert "torn" in feed_texts(c)  # the half-written line, retried once it was complete
    store.log_event("brand_new_type", text="unknown kind")
    store.write_snapshot(runtime())
    c.cycle()
    line = json.loads(c.snapshot.view)["feed"][0]
    assert line["text"] == "unknown kind" and line["kind"] == "plain"
    os.replace(store.path("events.jsonl"), store.path("events.old.jsonl"))
    fresh = Store("ev")  # a new log and a new generation; state.json still names the old one
    fresh.log_event("command", text="after the new log")
    c.cycle()
    assert "after the new log" not in feed_texts(c)  # never newer events under an older state
    assert "events" in json.loads(c.snapshot.view)["partial"]
    fresh.write_snapshot(runtime())
    c.cycle()
    texts = feed_texts(c)
    assert "after the new log" in texts and "first" not in texts


def test_collector_keeps_the_last_good_view_and_marks_it_stale(event_root, monkeypatch):
    store = event_root
    store.log_event("command", text="before")
    store.write_snapshot(runtime())
    c = Collector(event="ev")
    c.cycle()
    good = json.loads(c.snapshot.view)
    assert not good["stale"]
    state_file = store.path("state.json")
    state_file.write_text("{not json")
    c.cycle()
    stale = json.loads(c.snapshot.view)
    assert stale["stale"] and stale["stale_since"] is not None and "before" in [e["text"] for e in stale["feed"]]
    os.unlink(state_file)
    os.symlink(store.path("event.json"), state_file)  # a link in place of state.json is refused
    c.cycle()
    assert json.loads(c.snapshot.view)["stale"]
    os.unlink(state_file)
    store.write_snapshot(runtime())
    monkeypatch.setattr(page, "STATE_CAP", 100)
    c.cycle()
    assert json.loads(c.snapshot.view)["stale"]
    monkeypatch.setattr(page, "STATE_CAP", 4 << 20)
    c.cycle()
    assert not json.loads(c.snapshot.view)["stale"]
    monkeypatch.setattr(view, "build_view", lambda m: 1 / 0)  # a bug in a cycle: last view kept, stale
    c.cycle()
    assert json.loads(c.snapshot.view)["stale"]


def test_a_stale_view_is_masked_with_flags_recorded_after_the_state_broke(event_root):  # Sol r1 S2
    store = event_root
    work = paths.htb_work_dir("ev", "web-1")
    work.mkdir(parents=True)
    (work / "NOTES.md").write_text(f"seen {PLAIN}\n")
    store.write_snapshot(runtime(**{"web-1": {"state": "idle", "last_note": f"note {PLAIN}"}}))
    c = Collector(event="ev")
    c.want("web-1")
    c.cycle()
    assert PLAIN.encode() in c.snapshot.view and PLAIN.encode() in c.snapshot.details["web-1"]
    store.path("state.json").write_text("{not json")
    store.append_flag({"flag_id": "F1", "challenge": "web-1", "attempt_id": "a1", "status": "queued",
                       "value": PLAIN, "at": time.time()})
    c.cycle()
    view_now = json.loads(c.snapshot.view)
    assert view_now["stale"] and json.loads(c.snapshot.details["web-1"])["stale"]
    assert PLAIN.encode() not in c.snapshot.view and PLAIN.encode() not in c.snapshot.details["web-1"]
    assert c.snapshot.flags == {"F1": PLAIN}


def test_collector_size_limits_mark_data_partial(event_root, monkeypatch):
    store = event_root
    for i in range(40):
        store.log_event("command", text=f"event {i:02d} " + "x" * 50)
    store.write_snapshot(runtime())
    monkeypatch.setattr(page, "EVENTS_CYCLE", 600)
    c = Collector(event="ev")
    c.cycle()
    v = json.loads(c.snapshot.view)
    assert "events" in v["partial"] and len(v["feed"]) < 40
    for _ in range(40):
        c.cycle()
    v = json.loads(c.snapshot.view)
    assert "events" not in v["partial"] and len(v["feed"]) == 40
    assert v["feed"][0]["text"].startswith("event 39")


def test_collector_follows_steps_notes_and_flags(event_root):
    store = event_root
    aid = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-web-1-claude-ab12"
    agent = store.root / "attempts" / aid / "agent"
    agent.mkdir(parents=True)
    store.write_snapshot(runtime(**{"web-1": {"state": "running", "attempt_id": aid, "lane": "mythos-medium",
                                              "attempt_started_at": time.time() - 5}}))
    c = Collector(event="ev")
    c.cycle()
    v = json.loads(c.snapshot.view)
    assert v["running"]["row"]["id"] == "web-1" and v["running"]["steps"] == []
    iso = datetime.now(timezone.utc).isoformat()
    with open(agent / "claude.jsonl", "a") as log:
        log.write(json.dumps({"type": "assistant", "timestamp": iso, "message": {"content": [
            {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "ls -la"}}]}}) + "\n")
    c.cycle()
    v = json.loads(c.snapshot.view)
    assert [s["text"] for s in v["running"]["steps"]] == ["ls -la"]
    assert v["board"]["rows"][0]["last_step"] == "Bash ls -la" and sum(v["timeline"]["counts"]) == 1
    c.cycle()
    assert sum(json.loads(c.snapshot.view)["timeline"]["counts"]) == 1  # counted once
    assert json.loads(c.snapshot.view)["timeline"]["no_data_before"] == c.started_at
    work = paths.htb_work_dir("ev", "web-1")
    work.mkdir(parents=True)
    (work / "NOTES.md").write_text("# web-1\n<script>x</script>\n")
    assert "web-1" not in c.snapshot.details
    c.want("web-1")
    c.cycle()
    detail = json.loads(c.snapshot.details["web-1"])
    assert detail["notes_md"] == "# web-1\n<script>x</script>\n" and detail["steps"][0]["text"] == "ls -la"
    assert detail["attempt_running"] and detail["agent"] == "claude"


# ---------------------------------------------------------------- no flag leaks

class Running:
    """A PageServer on 127.0.0.1:0 in a thread."""

    def __init__(self, collector, static=None):
        self.server = PageServer(collector, port=0, static=static if static is not None else {
            "index.html": (b"<!doctype html><p>page</p>", "text/html; charset=utf-8")})
        self.port = self.server.port
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def request(self, method, path, headers=None, host=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            hosts = [f"localhost:{self.port}"] if host is None else host
            for value in hosts:
                conn.putheader("Host", value)
            for key, value in (headers or {}).items():
                conn.putheader(key, value)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            reply = conn.getresponse()
            return reply.status, dict(reply.getheaders()), reply.read()
        finally:
            conn.close()

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def serve():
    started = []

    def start(collector, static=None):
        running_server = Running(collector, static)
        started.append(running_server)
        return running_server
    yield start
    for s in started:
        s.close()


def test_no_flag_leak_anywhere_but_the_flag_route(event_root, serve):
    store = event_root
    store.add_challenge("pwn-9", category="pwn", name=f"Pwn {CANARY}")
    aid = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-web-1-claude-ab12"
    agent = store.root / "attempts" / aid / "agent"
    agent.mkdir(parents=True)
    padding = "p" * 380  # the flag straddles the 400-character cut: masking must come first
    tool = {"type": "tool_use", "id": "toolu_1", "name": "Bash",
            "input": {"command": f"{padding} sapper-submit '{CANARY}' {PLAIN}"}}
    with open(agent / "claude.jsonl", "w") as log:
        log.write(json.dumps({"type": "assistant", "message": {"content": [tool]}}) + "\n")
    work = paths.htb_work_dir("ev", "web-1")
    work.mkdir(parents=True)
    (work / "NOTES.md").write_text(f"found {CANARY} and {PLAIN}\n")
    store.log_event("command", challenge="web-1", text=f"note {CANARY}")
    store.write_snapshot(runtime(**{"web-1": {"state": "running", "attempt_id": aid, "lane": "mythos-medium",
                                              "attempt_started_at": time.time() - 5, "last_note": PLAIN}}))
    c = Collector(event="ev")
    c.want("web-1")
    c.cycle()
    s = serve(c)
    assert PLAIN.encode() in s.get("/api/view")[2]  # not recorded yet, not flag-shaped: masking cannot know it
    store.append_flag({"flag_id": "F1", "challenge": "web-1", "attempt_id": aid, "status": "queued",
                       "value": CANARY, "at": time.time()})
    store.append_flag({"flag_id": "F2", "challenge": "web-1", "attempt_id": aid, "status": "rejected",
                       "value": PLAIN, "reason": "sanity", "at": time.time()})
    store.append_flag({"flag_id": "F2", "challenge": "web-1", "attempt_id": aid, "status": "rejected",
                       "reason": "sanity", "at": time.time()})  # later lines need not repeat the value
    store.write_snapshot(runtime(**{"web-1": {"state": "running", "attempt_id": aid, "lane": "mythos-medium",
                                              "attempt_started_at": time.time() - 5, "last_note": PLAIN}}))
    c.cycle()  # the first cycle after the flags were recorded masks them everywhere
    bodies = [s.get(path) for path in ("/api/view", "/api/challenge/web-1", "/api/challenge/pwn-9",
                                       "/api/challenge/nope", "/api/flag/F404", "/static/../x", "/")]
    bodies += [s.request("POST", "/api/flag/F1", body=b"x"), s.get("/api/flag/F1", host=["evil:1"]),
               s.request("HEAD", "/api/flag/F1")]
    for status, headers, body in bodies:
        assert CANARY.encode() not in body and PLAIN.encode() not in body and b"fake_canary" not in body
    detail = json.loads(s.get("/api/challenge/web-1")[2])
    assert detail["steps"][0]["text"].endswith("'HTB…") and detail["notes_md"].count("HTB{••••}") == 2
    assert {f["id"] for f in detail["flags"]} == {"F1", "F2"}
    assert json.loads(s.get("/api/flag/F1")[2]) == {"value": CANARY}
    assert json.loads(s.get("/api/flag/F2")[2]) == {"value": PLAIN}


def test_masking_happens_before_truncation():
    masker = view.Masker([PLAIN])
    text = "q" * 395 + PLAIN
    assert PLAIN[:5] not in view.finish({"text": text}, masker)["text"]
    assert "fake_canary" not in view.finish(["z" * 390 + CANARY], view.Masker())[0]
    assert view.finish({"notes_md": "n" * 1000}, masker)["notes_md"] == "n" * 1000
    assert view.Masker(["abc"])("abc def") == "abc def"  # short junk values are not masked
    assert view.Masker(["a{b}"])("x a{b} y") == "x HTB{••••} y"  # brace form is, at any length
    assert view.Masker()("key {not a flag} and HTB{x}") == "key {not a flag} and HTB{x}"
    plain = "mythosplainvalue7"  # a flag value holding a scrubbed word is still masked whole
    assert view.finish({"notes_md": f"v {plain}", "text": f"t {plain}"}, view.Masker([plain])) == {
        "notes_md": "v HTB{••••}", "text": "t HTB{••••}"}


# ---------------------------------------------------------------- HTTP rules

class StubCollector:
    def __init__(self):
        self.snapshot = page.Snapshot(view=b'{"schema":1}', details={"web-1": b'{"id":"web-1"}'},
                                      flags={"F1": "v"}, known=frozenset({"web-1", "rev-1"}))
        self.asked = []

    def want(self, cid):
        self.asked.append(cid)


HEADERS = {"Content-Type", "Content-Length", "Cache-Control", "X-Content-Type-Options", "Content-Security-Policy"}


def check_headers(headers):
    assert HEADERS <= set(headers), headers
    assert headers["Cache-Control"] == "no-store" and headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Content-Security-Policy"] == "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    assert headers["Server"] == "sapper-page"
    assert not any(k.lower().startswith("access-control") for k in headers)


def test_server_rules(serve, monkeypatch):
    with pytest.raises(ValueError):
        PageServer(StubCollector(), port=0, bind="0.0.0.0", static={})
    assert page.main(bind="0.0.0.0") == 2
    collector = StubCollector()
    s = serve(collector)
    assert s.server.server_address[0] == "127.0.0.1"
    responses = []
    status, headers, body = s.get("/api/view")
    assert status == 200 and body == b'{"schema":1}' and headers["Content-Type"].startswith("application/json")
    responses.append(headers)
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "FOO"):
        status, headers, _ = s.request(method, "/api/view", body=b"" if method != "FOO" else None)
        assert status == 405 and headers.get("Allow") == "GET, HEAD", method
        responses.append(headers)
    status, headers, body = s.request("HEAD", "/api/view")
    assert status == 200 and body == b"" and headers["Content-Length"] == str(len(b'{"schema":1}'))
    responses.append(headers)
    for host in (["evil.example:80"], [f"localhost:{s.port + 1}"], [], [f"localhost:{s.port}"] * 2,
                 [f"127.0.0.1:{s.port}", "localhost"]):
        status, headers, _ = s.get("/api/view", host=host)
        assert status == 403, host
        responses.append(headers)
    assert s.get("/api/view", host=[f"127.0.0.1:{s.port}"])[0] == 200
    assert s.get("/api/view", headers={"Origin": "http://evil.example"})[0] == 403
    assert s.get("/api/view", headers={"Origin": "null"})[0] == 403
    assert s.get("/api/view", headers={"Origin": f"http://localhost:{s.port}"})[0] == 200
    assert s.get("/api/view", headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert s.get("/api/view", headers={"Sec-Fetch-Site": "same-site"})[0] == 403
    assert s.get("/api/view", headers={"Sec-Fetch-Site": "same-origin"})[0] == 200
    for path in ("/static/..%2Fpage.py", "/static/%2e%2e/page.py", "/static/../page.py", "/static/nope.js",
                 "/api/challenge/UPPER", "/api/challenge/zzz", "/api/flag/F2", "/api/flag/x", "/api/view/",
                 "/api/scoreboard", "/%00", "/static/index.html%00"):
        status, headers, _ = s.get(path)
        assert status == 404, path
        responses.append(headers)
    assert s.get("/static/index.html")[0] == 200 and s.get("/")[0] == 200
    assert s.get("/api/view?x=../../etc")[0] == 200  # the query is dropped
    assert json.loads(s.get("/api/flag/F1")[2]) == {"value": "v"}
    assert json.loads(s.get("/api/challenge/rev-1")[2]) == {"schema": 1, "loading": True, "id": "rev-1"}
    assert collector.asked == ["rev-1"]
    for headers in responses:
        check_headers(headers)
    assert page.Handler.timeout == 10


def test_a_request_starts_no_probe_and_connections_are_capped(serve):
    calls = {"claude": 0}

    def stub(deadline):
        calls["claude"] += 1
        return {"windows": [{"label": "all", "kind": "weekly_all", "left": 0.5, "resets_at": None}]}
    probes = usage.UsageProbes({"claude": stub}, every_s=3600)
    probes.start()
    try:
        deadline = time.monotonic() + 5
        while calls["claude"] == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        c = Collector(demo=True, usage=probes)
        c.cycle()
        s = serve(c)
        before = calls["claude"]
        for _ in range(20):
            assert s.get("/api/view")[0] == 200
        assert calls["claude"] == before == 1
    finally:
        probes.stop()
    idle = [socket.create_connection(("127.0.0.1", s.port)) for _ in range(page.MAX_CONNECTIONS)]
    try:
        time.sleep(0.3)
        extra = socket.create_connection(("127.0.0.1", s.port), timeout=3)
        extra.sendall(f"GET /api/view HTTP/1.0\r\nHost: localhost:{s.port}\r\n\r\n".encode())
        assert extra.recv(100) == b""  # the 17th is closed at once
        extra.close()
    finally:
        for sock in idle:
            sock.close()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            if s.get("/api/view")[0] == 200:
                break
        except (ConnectionError, http.client.HTTPException):
            time.sleep(0.05)
    assert s.get("/api/view")[0] == 200


def test_demo_and_no_event_views():
    demo = Collector(demo=True)
    demo.cycle()
    v = json.loads(demo.snapshot.view)
    assert v["demo"] and v["event"] is None and v["board"]["rows"] == []


# ---------------------------------------------------------------- static files

def test_static_rules():
    static = page.STATIC_DIR
    files = [p for p in static.rglob("*") if p.is_file()]
    assert (static / "index.html").is_file() and "index.html" in page.load_static()
    handler = re.compile(r"""\son[a-z]+\s*=\s*["'{]""", re.I)
    for path in files:
        if path.suffix in (".html", ".js", ".css"):
            text = path.read_text()
            assert not re.search(r"""style\s*=\s*["']""", text, re.I), f"inline style in {path.name}"
            assert not handler.search(text), f"inline handler in {path.name}"
    scripts = [p for p in files if p.suffix == ".js"]
    if not scripts:
        return
    node = shutil.which("node")
    if node is None:
        if os.environ.get("CI"):
            pytest.fail("node is needed to check the page's scripts")
        pytest.skip("node is not installed")
    for script in scripts:
        result = subprocess.run([node, "--check", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, f"{script.name}: {result.stderr}"


# ---------------------------------------------------------------- usage probes

CLAUDE_REPLY = (  # synthetic, in the shape documented in Plan 009 §3 (no recorded reply is kept)
    b'{"type":"system","subtype":"init","model":"x"}\n'
    b'{"type":"result","subtype":"success","num_turns":0,"total_cost_usd":0,"usage_report":{"rate_limits":{"limits":['
    b'{"kind":"weekly_all","percent":34,"resets_at":"2026-11-20T08:00:00Z"},'
    b'{"kind":"weekly_scoped","percent":42,"resets_at":"2026-11-20T08:00:00Z","scope":{"model":{"display_name":"Fable"}}},'
    b'{"kind":"session","percent":10}]}}}\n')
CODEX_RESULT = {"rateLimits": {"primary": {"usedPercent": 36, "windowDurationMins": 10080, "resetsAt": 1795017040},
                               "planType": "pro"}, "rateLimitResetCredits": {"availableCount": 3}}
BALANCE = {"is_available": True, "balance_infos": [{"currency": "CNY", "total_balance": "100"},
                                                   {"currency": "USD", "total_balance": "18.42"}]}


def test_usage_replies_parse():
    claude = usage.parse_claude(CLAUDE_REPLY)
    assert [(w["label"], round(w["left"], 2)) for w in claude["windows"]] == [("all", 0.66), ("fable", 0.58)]
    assert claude["windows"][0]["resets_at"] is not None
    for model in ("Mythos", "Opus 5"):  # a model the owner never shows on the page: a plain label instead
        reply = CLAUDE_REPLY.replace(b'"display_name":"Fable"', b'"display_name":"' + model.encode() + b'"')
        assert [w["label"] for w in usage.parse_claude(reply)["windows"]] == ["all", "scoped"]
    codex = usage.parse_codex(CODEX_RESULT)
    assert codex["windows"] == [{"label": "week", "kind": "primary", "left": 0.64, "resets_at": 1795017040.0}]
    assert codex["note"] == "3 full resets banked" and codex["plan"] == "pro"
    balance = usage.parse_balance(BALANCE)
    assert balance == {"balance": 18.42, "currency": "USD", "available": True, "out_of_balance": False}
    assert usage.parse_balance({"is_available": False, "balance_infos": [{"currency": "USD", "total_balance": "5"}]})[
        "out_of_balance"]
    assert usage.parse_balance({"balance_infos": [{"currency": "USD", "total_balance": "0.00"}]})["out_of_balance"]
    for bad in (b'{"type":"result","num_turns":1,"total_cost_usd":0.02,"usage_report":{}}\n',
                b'{"type":"result","num_turns":0,"total_cost_usd":0.5,"usage_report":{}}\n',
                b'{"type":"result","num_turns":0,"result":"Unknown command"}\n'):
        with pytest.raises(usage.MeterOff):
            usage.parse_claude(bad)
    with pytest.raises(usage.ProbeError) as info:
        usage.parse_claude(b"garbage\n")
    assert not isinstance(info.value, usage.MeterOff)  # no result line: a failure, not a reason to turn off


def test_a_reply_with_a_turn_turns_the_claude_meter_off():
    calls = []

    def prompt_like(deadline):
        calls.append(deadline)
        return usage.parse_claude(b'{"type":"result","num_turns":2,"total_cost_usd":0.1,"usage_report":{}}\n')
    probes = usage.UsageProbes({"claude": prompt_like}, every_s=0.01)
    probes.start()
    time.sleep(0.3)
    probes.stop()
    result = probes.results()["claude"]
    assert result["off"] and "model prompt" in result["off_reason"] and len(calls) == 1


def test_child_environment_is_clean():
    env = usage.clean_env({"PATH": "/usr/bin", "HOME": "/h", "ANTHROPIC_API_KEY": "k", "CLAUDECODE": "1",
                           "CLAUDE_CODE_ENTRYPOINT": "x", "OPENAI_API_KEY": "k", "CODEX_API_KEY": "k",
                           "DEEPSEEK_API_KEY": "k"})
    assert env == {"PATH": "/usr/bin", "HOME": "/h", "DISABLE_AUTOUPDATER": "1"}


def _gone(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] == "Z"
    except (FileNotFoundError, ProcessLookupError):  # reaped before or while /proc was read
        return True


def _wait_gone(pid: int, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if _gone(pid):
            return True
        time.sleep(0.05)
    return False


def test_failing_hanging_flooding_and_forking_probes_leave_nothing_behind(tmp_path, monkeypatch):
    made = []  # only this test's folders: another test run may be using /tmp at the same time
    real_mkdtemp = usage.tempfile.mkdtemp
    monkeypatch.setattr(usage.tempfile, "mkdtemp", lambda **kw: made.append(real_mkdtemp(**kw)) or made[-1])
    started = time.monotonic()
    assert usage.run_cli(["sh", "-c", "exit 3"], time.monotonic() + 5) == b""
    with pytest.raises(usage.ProbeError):
        usage.parse_claude(b"")
    pidfile = tmp_path / "pid"
    with pytest.raises(usage.ProbeError, match="deadline"):
        usage.run_cli(["sh", "-c", f"echo $$ > {pidfile}; exec sleep 60"], time.monotonic() + 1)
    assert time.monotonic() - started < 10 and _wait_gone(int(pidfile.read_text()))
    with pytest.raises(usage.ProbeError, match="bytes of output"):
        usage.run_cli([sys.executable, "-c", f"open('{pidfile}','w').write(str(__import__('os').getpid()));"
                                             "import sys\nwhile True: sys.stdout.write('x' * 65536)"],
                      time.monotonic() + 10)
    assert _wait_gone(int(pidfile.read_text()))
    grand = tmp_path / "grand"
    out = usage.run_cli(["sh", "-c", f"sleep 60 & echo $! > {grand}; echo done"], time.monotonic() + 5)
    assert out == b"done\n" and _wait_gone(int(grand.read_text()))
    assert made and not [folder for folder in made if Path(folder).exists()]  # every probe folder removed


def test_stop_cancels_a_hanging_probe_and_leaves_no_child(tmp_path):  # Sol r1 S1
    pidfile, grand = tmp_path / "pid", tmp_path / "grand"

    def hanging(deadline):
        return usage.run_cli(["sh", "-c", f"sleep 60 & echo $! > {grand}; echo $$ > {pidfile}; exec sleep 60"],
                             deadline)
    probes = usage.UsageProbes({"claude": hanging}, every_s=3600, deadline_s=60)
    probes.start()
    end = time.monotonic() + 5
    while not (pidfile.exists() and pidfile.read_text().strip()) and time.monotonic() < end:
        time.sleep(0.02)
    pid, grandchild = int(pidfile.read_text()), int(grand.read_text())
    began = time.monotonic()
    probes.stop()
    assert time.monotonic() - began < 5
    assert _gone(pid) and _wait_gone(grandchild, 1.0)  # killed and reaped before stop() returned
    assert probes._children() == []
    assert not probes.results()["claude"]["ok"]


def test_the_cli_probes_against_stand_ins(tmp_path):
    fake_claude = tmp_path / "fake-claude"
    fake_claude.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write({CLAUDE_REPLY!r})\n")
    fake_claude.chmod(0o755)
    assert usage.probe_claude(time.monotonic() + 10, executable=str(fake_claude))["windows"][0]["label"] == "all"
    fake_codex = tmp_path / "fake-codex"
    fake_codex.write_text(f"""#!{sys.executable}
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") == 1:
        print(json.dumps({{"method": "note"}}), flush=True)
        print(json.dumps({{"id": 1, "result": {{"userAgent": "x"}}}}), flush=True)
    elif msg.get("id") == 2:
        print(json.dumps({{"id": 2, "result": {json.dumps(CODEX_RESULT)}}}), flush=True)
""")
    fake_codex.chmod(0o755)
    assert usage.probe_codex(time.monotonic() + 10, executable=str(fake_codex))["note"] == "3 full resets banked"
    silent = tmp_path / "silent"
    silent.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(60)\n")
    silent.chmod(0o755)
    with pytest.raises(usage.ProbeError):
        usage.probe_codex(time.monotonic() + 1, executable=str(silent))


class FakeReply:
    def __init__(self, body: bytes):
        self.body = body

    def read(self, n):
        chunk, self.body = self.body[:n], self.body[n:]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.seen = reply, error, []

    def open(self, request, timeout):
        self.seen.append((request.full_url, request.get_header("Authorization"), timeout))
        if self.error:
            raise self.error
        return FakeReply(self.reply)


class SlowReply(FakeReply):
    """A stand-in reply that is complete only after ``delay`` seconds."""

    def __init__(self, body: bytes, delay: float):
        super().__init__(body)
        self.delay = delay

    def read(self, n):
        time.sleep(self.delay)
        self.delay = 0
        return super().read(n)


class SlowOpener(FakeOpener):
    def __init__(self, reply):
        super().__init__()
        self.slow = reply

    def open(self, request, timeout):
        return self.slow


class RawServer:
    """A loopback TCP server that answers one request with ``head``, then sends ``body`` one byte every ``gap_s``."""

    def __init__(self, head: bytes, body: bytes, gap_s: float):
        self.head, self.body, self.gap_s = head, body, gap_s
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        conn, _ = self.listener.accept()
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            try:
                conn.sendall(self.head)
                for i in range(len(self.body)):
                    if self.done.wait(self.gap_s):
                        return
                    conn.sendall(self.body[i:i + 1])
            except OSError:
                return  # the client cut the connection: what the deadline should do

    def close(self):
        self.done.set()
        self.listener.close()
        self.thread.join(5)


def timers_alive() -> list:
    return [t for t in threading.enumerate() if isinstance(t, threading.Timer) and t.is_alive()]


def test_the_balance_probe_keeps_its_deadline():  # Sol r1 S3, r2 S3
    body = json.dumps(BALANCE).encode()
    late = SlowOpener(SlowReply(body, delay=0.6))  # complete, but after the deadline
    with pytest.raises(usage.ProbeError, match="deadline"):
        usage.probe_deepseek(time.monotonic() + 0.4, read_key=lambda: "k", opener=late)
    cases = {  # a body that trickles, and a chunk header that trickles in byte by byte
        "body": (b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n", b" " * 10000),
        "chunk header": (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"1" * 1000)}
    for name, (head, trickle) in cases.items():
        server = RawServer(head, trickle, gap_s=0.05)
        try:
            began = time.monotonic()
            with pytest.raises(usage.ProbeError, match="deadline"):
                usage.probe_deepseek(time.monotonic() + 0.6, read_key=lambda: "k",
                                     url=f"http://127.0.0.1:{server.port}/user/balance")
            assert time.monotonic() - began < 1.2, name
        finally:
            server.close()
    assert timers_alive() == []


def test_the_balance_probe_reads_a_normal_reply_and_refuses_a_redirect():  # Sol r2 S6
    seen = []

    class Balance(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            if self.path == "/moved":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            data = json.dumps(BALANCE).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Balance)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        got = usage.probe_deepseek(time.monotonic() + 5, read_key=lambda: "k-test", url=f"{base}/user/balance")
        assert got == {"balance": 18.42, "currency": "USD", "available": True, "out_of_balance": False}
        assert seen == ["Bearer k-test"]
        with pytest.raises(usage.ProbeError, match="redirect"):
            usage.probe_deepseek(time.monotonic() + 5, read_key=lambda: "k-test", url=f"{base}/moved")
    finally:
        server.shutdown()
        server.server_close()
    assert timers_alive() == []
    real = usage._balance_opener(usage._Deadline(time.monotonic() + 1)).handlers
    https = next(h for h in real if isinstance(h, usage._GuardedHTTPS))
    assert https._context.verify_mode == ssl.CERT_REQUIRED and https._context.check_hostname
    assert any(isinstance(h, usage._NoRedirect) for h in real)


def test_connect_retries_across_addresses_share_one_deadline(monkeypatch):  # Sol r3 S3
    attempts = []

    class Stalling(socket.socket):
        def connect(self, address):  # a connect that hangs for its whole timeout, then fails (no real network)
            attempts.append(self.gettimeout())
            time.sleep(self.gettimeout() or 5)
            raise TimeoutError("timed out")
    three = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)) for port in (9, 10, 11)]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: three)
    monkeypatch.setattr(socket, "socket", Stalling)
    began = time.monotonic()
    with pytest.raises(usage.ProbeError, match="deadline"):
        usage.probe_deepseek(time.monotonic() + 0.3, read_key=lambda: "k", url="http://balance.invalid/user/balance")
    assert time.monotonic() - began < 0.5 and len(attempts) >= 1
    assert sum(attempts) <= 0.31  # the attempts together get no more than the time left
    assert timers_alive() == []


def test_an_unavailable_address_family_falls_back_to_the_next_address(monkeypatch):  # Sol final S7
    class Balance(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data = json.dumps(BALANCE).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Balance)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    port = server.server_address[1]
    families = []

    class NoIPv6(socket.socket):
        def __init__(self, family=-1, type=-1, proto=-1, fileno=None):
            families.append(family)
            if family == socket.AF_INET6:
                raise OSError(97, "Address family not supported by protocol")
            super().__init__(family, type, proto, fileno)
    addresses = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
                 (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: addresses)
    monkeypatch.setattr(socket, "socket", NoIPv6)
    try:
        got = usage.probe_deepseek(time.monotonic() + 5, read_key=lambda: "k",
                                   url=f"http://balance.invalid:{port}/user/balance")
    finally:
        monkeypatch.undo()
        server.shutdown()
        server.server_close()
    assert got["balance"] == 18.42 and families[:2] == [socket.AF_INET6, socket.AF_INET]
    assert timers_alive() == []


def test_the_balance_probe_with_a_stubbed_key_and_network():
    import urllib.error
    secret = "sk-test-not-a-real-key-123456"
    opener = FakeOpener(json.dumps(BALANCE).encode())
    got = usage.probe_deepseek(time.monotonic() + 5, read_key=lambda: secret, opener=opener)
    assert got["balance"] == 18.42 and opener.seen[0][0] == usage.BALANCE_URL
    assert opener.seen[0][1] == f"Bearer {secret}"
    failing = FakeOpener(error=urllib.error.HTTPError(usage.BALANCE_URL, 401, f"bad key {secret}", {}, None))
    with pytest.raises(usage.ProbeError) as info:
        usage.probe_deepseek(time.monotonic() + 5, read_key=lambda: secret, opener=failing)
    assert str(info.value) == "balance: HTTP 401 from api.deepseek.com"
    with pytest.raises(usage.ProbeError) as info:
        usage.probe_deepseek(time.monotonic() + 5, read_key=lambda: (_ for _ in ()).throw(KeyError(secret)))
    assert secret not in str(info.value)
    big = FakeOpener(b"x" * (usage.BALANCE_CAP + 10))
    with pytest.raises(usage.ProbeError, match="larger"):
        usage.probe_deepseek(time.monotonic() + 5, read_key=lambda: secret, opener=big)
    with pytest.raises(usage.ProbeError):
        usage._NoRedirect().redirect_request(None, None, 302, "", {}, "https://elsewhere/")


def test_probe_threads_are_independent_and_back_off():
    hang = threading.Event()

    def ok(deadline):
        return {"windows": [{"label": "week", "kind": "primary", "left": 0.9, "resets_at": None}]}

    def broken(deadline):
        raise usage.ProbeError("down")

    def hanging(deadline):
        hang.wait(5)
        raise usage.ProbeError("never answered")
    probes = usage.UsageProbes({"codex": ok, "deepseek": broken, "claude": hanging}, every_s=0.05)
    probes.start()
    time.sleep(0.4)
    results = probes.results()
    hang.set()
    probes.stop()
    assert results["codex"]["ok"] and results["codex"]["last_ok_at"] is not None
    assert not results["deepseek"]["ok"] and results["deepseek"]["error"] == "down"
    assert results["deepseek"]["last_try_at"] is not None and results["claude"]["last_try_at"] is None
    waits = []
    backoff = usage.UsageProbes({"x": broken}, every_s=10, max_wait_s=25)

    class Recorder:
        def is_set(self):
            return len(waits) >= 4

        def wait(self, seconds):
            waits.append(seconds)
    backoff._stop = Recorder()
    backoff._loop("x")
    assert waits == [20, 25, 25, 25]
    kept = usage.UsageProbes({"x": ok})
    kept.run_once("x")
    kept.probes["x"] = broken
    kept.run_once("x")
    result = kept.results()["x"]
    assert not result["ok"] and result["windows"] and result["error"] == "down"  # the last good numbers stay


# ---------------------------------------------------------------- the contract with the controller

def test_producer_consumer(event_root):
    """A state written by the controller's own snapshot code and the shared fixture both load and yield a view."""
    store = event_root
    now = time.time()
    store.append_flag({"flag_id": "F1", "challenge": "rev-1", "attempt_id": "a1", "status": "correct",
                       "value": CANARY, "decided_at": now - 10, "at": now - 10})
    built = store.write_snapshot({
        "controller": {"pid": 1, "started_at": now - 100, "heartbeat_at": now, "version": "t", "htb_client": "fake",
                       "htb_client_state": "ok", "blocked": None},
        "queue": {"state": "running", "current": "web-1", "next": []},
        "challenges": {"web-1": {"state": "running", "attempt_id": CLAUDE_ID, "lane": "mythos-medium",
                                 "attempt_started_at": now - 30, "eligible": True, "target_ok": None}}})
    fixture = json.loads((FIXTURES / "state.json").read_text())
    fixture_events = [page.clean_event(line) for line in (FIXTURES / "events.jsonl").read_bytes().splitlines()]
    assert all(e is not None for e in fixture_events)
    for st, events, at in ((built, [], now), (fixture, fixture_events, fixture["written_at"] + 1)):
        latest = {(e["challenge"], e["type"]): e for e in events}
        m = view.Model(now=at, started_at=at - 10, pinned="ev", state=st, events=events, latest=latest)
        v = view.finish(view.build_view(m), view.Masker([CANARY]))
        json.dumps(v, allow_nan=False)
        assert v["counts"]["total"] == len(st["challenges"]) and v["controller"]["alive"]
        for c in st["challenges"]:
            assert view.build_detail(m, c["id"])["id"] == c["id"]
    latest = {(e["challenge"], e["type"]): e for e in fixture_events}
    early = view.build_view(view.Model(now=fixture["written_at"] + 1, state=fixture, events=fixture_events,
                                       latest=latest))
    assert {r["id"]: r["display"] for r in early["board"]["rows"]} == {  # 2 s after the usage limit, 14 s after a solve
        "pwn-1": "ON HOLD", "web-1": "LIMIT", "rev-1": "SOLVED"}
    v = view.build_view(view.Model(now=1_800_000_028.0, state=fixture, events=fixture_events, latest=latest))
    states = {r["id"]: r["display"] for r in v["board"]["rows"]}
    assert states == {"pwn-1": "ON HOLD", "web-1": "RUNNING"} and v["controller"]["alive"]
    assert {c["id"] for c in v["board"]["new"]} == {"misc-1"} and v["queue"]["next"][0]["id"] == "misc-1"
    assert [t["key"] for t in v["strip"]] == ["flags_held", "challenge:pwn-1", "fake_client"]
    assert {f["status"] for f in view._Ctx(view.Model(now=0, state=fixture)).flags} == {"correct", "incorrect", "held"}


OWNER_WORDS = re.compile(r"mythos|opus|cyber", re.I)  # never on the page (the owner's rule)


def hidden_names(blob: str, lane_ids) -> list[str]:
    """Each internal lane id (one that is not its own display name) or owner-forbidden word found in ``blob``."""
    return sorted({*(i for i in lane_ids if re.search(rf"(?<![\w.-]){re.escape(i)}(?![\w.-])", blob)),
                   *(w.lower() for w in OWNER_WORDS.findall(blob))})


def test_the_page_shows_display_names_never_lane_ids(event_root):
    """Rows, tiles, chips, the feed and the details carry each lane's display name; lanes whose ids hold the
    owner's forbidden words never show by id. The revealed flag value (/api/flag) is the one route not scanned."""
    store = event_root
    store.add_challenge("pwn-1", category="pwn", name="Pwn 1")
    store.add_challenge("misc-1", category="misc", name="Misc 1")
    lanes = store.settings.lanes
    hidden = [i for i in lanes if i != store.settings.display(i)]
    assert {"mythos-medium", "mythos-xhigh", "sol-cyber-high-fast"} <= set(hidden)
    now = time.time()
    store.append_flag({"flag_id": "F1", "challenge": "rev-1", "attempt_id": "a1", "status": "correct",
                       "value": CANARY, "decided_at": now - 100, "at": now - 100})
    for seq, lane in enumerate(("mythos-medium", "sol-cyber-high-fast", "mythos-xhigh", None)):
        store.log_event("attempt_started", challenge="web-1", lane=lane, text=f"attempt {seq} on {lane}")
    store.log_event("failover", challenge="web-1", lane="sol-cyber-high-fast",
                    text="refused on mythos-medium; starting sol-cyber-high-fast")
    aid = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-web-1-claude-ab12"
    (store.root / "attempts" / aid / "agent").mkdir(parents=True)
    tool = {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "cyberchef --recipe x # Opus"}}
    (store.root / "attempts" / aid / "agent" / "claude.jsonl").write_text(
        json.dumps({"type": "assistant", "message": {"content": [tool]}}) + "\n")
    paths.htb_work_dir("ev", "web-1").mkdir(parents=True)
    (paths.htb_work_dir("ev", "web-1") / "NOTES.md").write_text("# web-1\nI am Mythos; tried CyberChef.\n")
    store.write_snapshot(runtime(**{
        "web-1": {"state": "running", "attempt_id": aid, "lane": "mythos-medium", "attempt_n": 2,
                  "attempt_started_at": now - 30, "last_activity_at": now - 400, "eligible": True},
        "rev-1": {"lane": "sol-cyber-high-fast", "attempt_n": 1, "turns": 1},
        "pwn-1": {"state": "needs_owner", "lane": "mythos-xhigh", "attempt_n": 1, "turns": 1, "last_end": "error"},
        "misc-1": {"state": "idle", "lane": "sol-cyber-xhigh-fast", "attempt_n": 1, "turns": 1}}))
    state_json = (store.root / "state.json").read_text()
    assert set(hidden_names(state_json, hidden)) >= {"mythos-medium", "mythos"}  # the ids are in the file
    c = Collector(event="ev")
    for cid in ("web-1", "rev-1", "pwn-1", "misc-1"):
        c.want(cid)
    c.cycle()
    v = json.loads(c.snapshot.view)
    assert the_row(v)["lane"] == "cc1-medium" and the_row(v)["lane_short"] == "cc1"
    assert the_row(v)["last_step"] == "Bash •••chef --recipe x # •••"  # the agent's own words, scrubbed
    assert json.loads(c.snapshot.details["web-1"])["notes_md"] == "# web-1\nI am •••; tried •••Chef.\n"
    assert json.loads(c.snapshot.details["rev-1"])["row"]["reason"] == "solved on sol-high-fast"
    assert [e["lane"] for e in v["feed"][:5]] == ["sol-high-fast", None, "cc1-xhigh", "sol-high-fast", "cc1-medium"]
    assert any(t["lane"] == "cc1" for t in v["strip"]) and v["board"]["solved"][0]["lane"] == "sol-high-fast"
    blob = (c.snapshot.view + b"".join(c.snapshot.details.values())).decode()
    assert len(c.snapshot.details) == 4 and hidden_names(blob, hidden) == []
    bare = json.loads(state_json)  # an older state.json: no lane_display in the rows, only the lanes table
    for row_ in bare["challenges"]:
        row_.pop("lane_display", None)
    web = next(x for x in bare["challenges"] if x["id"] == "web-1")
    assert view.build_row(view._Ctx(view.Model(now=now, state=bare)), web)["lane"] == "cc1-medium"
    gone = page.clean_event(json.dumps({"seq": 9, "at": now - 1, "type": "attempt_started", "challenge": "web-1",
                                        "lane": "mythos-gone", "lane_display": "cc1-gone", "text": "x"}).encode())
    assert view.build_view(view.Model(now=now, state=bare, events=[gone], latest={}))["feed"][0]["lane"] == "cc1-gone"
    bare.pop("lanes")  # nothing names the lane: the row shows none rather than its id
    assert view.build_row(view._Ctx(view.Model(now=now, state=bare)), web)["lane"] is None


def test_event_text_in_reasons_and_notes_is_scrubbed():
    """Event text reaches the QUEUE IDLE tile and a row's LIMIT or BLOCKED reason; a row's note too."""
    events = [ev("queue_idle", text="idle after a Mythos refusal", seq=1),
              ev("rate_limited", challenge="rev-1", text="opus usage limit", seq=2)]
    st = state([row(state="idle", turns=1, last_note="tried CyberChef"), running("rev-1")], queue={"state": "idle"})
    v = view.finish(build(st, events), view.Masker())
    assert {t["key"]: t["reason"] for t in v["strip"]}["queue_idle"] == "idle after a ••• refusal"
    assert the_row(v, "rev-1")["reason"] == "••• usage limit" and the_row(v)["note"] == "tried •••Chef"
    assert not OWNER_WORDS.search(json.dumps(v))


DEMO_RUN = """
const demo = require(process.argv[1]);
(async () => {
  const out = [];
  for (const kind of process.argv.slice(2)) {
    let now = 1800000000;
    const src = demo.create(kind, { clock: () => now });
    for (let t = 0; t < (kind === 'normal' ? 2 * demo.LOOP_S : 1); t++, now += 1) {
      const v = await src.view();
      out.push(v);
      for (const id of new Set([...v.board.rows, ...v.board.new, ...v.board.solved].map(r => r.id)))
        out.push(await src.challenge(id));  // not src.flag(id): a revealed flag value is the one exception
    }
  }
  process.stdout.write(JSON.stringify(out));
})();
"""


def test_the_demo_scenes_show_no_lane_id_or_forbidden_word():
    """Every view and detail the demo script answers, through two loops of the scripted event and each still scene."""
    node = shutil.which("node")
    if node is None:
        if os.environ.get("CI"):
            pytest.fail("node is needed to run the demo script")
        pytest.skip("node is not installed")
    source = (page.STATIC_DIR / "demo.js").read_text()
    kinds = ["normal", "hostile", *re.findall(r"(\w+): \[\d+, \d+, \d+\]", source.split("const SCENES = ")[1].split(";")[0]),
             *re.findall(r"(\w+): \d+", source.split("const TILE_SCENES = ")[1].split(";")[0])]
    assert {"rows10", "mix8", "mix5", "tiles1", "tiles2", "tiles4"} <= set(kinds)
    done = subprocess.run([node, "-e", DEMO_RUN, str(page.STATIC_DIR / "demo.js"), *kinds], capture_output=True,
                          text=True, timeout=120, check=True)
    answers = json.loads(done.stdout)
    assert len(answers) > 2 * 160 and any(e["lane"] for a in answers for e in a.get("feed") or [])
    from sapper.htb import config
    settings = config.load(config.HTB_FILE, {})
    assert hidden_names(done.stdout, [i for i in settings.lanes if i != settings.display(i)]) == []


def test_cli_has_the_page_command(monkeypatch):
    seen = {}
    monkeypatch.setattr(page, "main", lambda **kwargs: seen.update(kwargs) or 0)
    assert cli.main(["htb", "page", "--port", "8766", "--no-usage", "--event", "drill"]) == 0
    assert seen == {"event": "drill", "port": 8766, "bind": "127.0.0.1", "vpn_iface": "tun0", "vpn_required": False,
                    "quiet_alert_s": 300.0, "no_usage": True, "demo": False}


def test_vpn_status(tmp_path):
    (tmp_path / "tun0").mkdir()
    (tmp_path / "tun0" / "flags").write_text("0x1091\n")
    assert page.vpn_status("tun0", tmp_path) == {"iface": "tun0", "exists": True, "up": True}
    (tmp_path / "tun0" / "flags").write_text("0x1090\n")
    assert page.vpn_status("tun0", tmp_path)["up"] is False
    assert page.vpn_status("tun9", tmp_path) == {"iface": "tun9", "exists": False, "up": False}
    assert page.vpn_status("../etc", tmp_path)["exists"] is False


def test_the_drill_writes_what_the_page_expects(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    from tests.htb_page_drill import CANARY_PREFIX, PLAIN_CANARY, Drill
    collector = Collector(event=None)
    drill = Drill("drill", step_s=0.0)
    collector.cycle()
    assert json.loads(collector.snapshot.view)["event"]["slug"] == "drill"
    drill.scenario(say=lambda text: None)
    drill.beat()
    for cid in ("web-relay", "pwn-heap", "crypto-lcg"):
        collector.want(cid)
    collector.cycle()
    v = json.loads(collector.snapshot.view)
    states = {r["id"]: r["display"] for r in v["board"]["rows"]}
    assert states["pwn-heap"] == "ON HOLD" and states["crypto-lcg"] == "COOLING"
    assert {"flags_held", "challenge:pwn-heap", "queue_idle", "flags_rejected", "fake_client"} <= set(tiles(v))
    assert v["counts"]["solved"] == 1 and v["counts"]["flags"]["wrong"] == 3
    blob = collector.snapshot.view + b"".join(collector.snapshot.details.values())
    assert CANARY_PREFIX.encode() not in blob and PLAIN_CANARY.encode() not in blob
    detail = json.loads(collector.snapshot.details["crypto-lcg"])
    assert detail["agent"] == "deepseek" and len(detail["steps"]) == 3
    assert json.loads(collector.snapshot.details["web-relay"])["agent"] == "codex"
