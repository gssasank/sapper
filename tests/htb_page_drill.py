"""A scripted fake event for the monitoring page (Plan 009): genuine controller files, no controller, no model, no HTB.

Run (the folder is created; use a temporary one, never the repository):

    uv run python -m tests.htb_page_drill --data-dir /tmp/page-drill --event drill [--step-s 1.5] [--die-after S]

then, in another shell, ``SAPPER_DATA_DIR=/tmp/page-drill uv run sapper htb page --port 8766 --no-usage``.

The event folder is made by the real ``sapper.htb.state.Store``, so ``state.json``, ``events.jsonl`` and
``flags.jsonl`` are written by the controller's own code (``Store.write_snapshot``, ``log_event``, ``append_flag``);
only the runtime part of the read model (what the controller process knows) is scripted here. Attempt logs are
written in each vendor's format (Claude ``claude.jsonl`` with ``stream_event`` lines, Codex ``codex.jsonl``,
DeepSeek ``transcript.jsonl``), and NOTES.md in the work folders. ``runs/htb/current.json`` names the event.

The scenario, in real time (``--step-s`` per beat): ten challenges, all new; web-relay runs on Claude, is refused and
fails over to Codex, sends a flag that is correct (solved); pwn-heap sends three wrong flags (on hold) and a fourth
is held; crypto-lcg runs on DeepSeek, its target goes down and comes back, a flag is rejected, a usage limit puts it in
a cooldown; then the queue is idle. ``heartbeat_at`` stays fresh (every second) until Ctrl-C, or until
``--die-after`` seconds, when the drill stops writing (the page then shows CONTROLLER DOWN) and exits.

Every flag is an obvious fake: ``HTB{fake_canary_<n>_drill}``, plus one plain value ``fakecanaryplain0042`` (no
braces) that only the known-value masking can hide. They are never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

from sapper.htb.steps import attempt_challenge

CANARY_PREFIX = "HTB{fake_canary_"
PLAIN_CANARY = "fakecanaryplain0042"
CHALLENGES = [("web-relay", "web", "Relay 7", "10.10.14.2:31337"), ("pwn-heap", "pwn", "Heapster", None),
              ("crypto-lcg", "crypto", "LCG Lottery", "10.10.14.3:1337"), ("rev-vault", "rev", "Vault 9", None),
              ("forensics-pcap", "forensics", "Pcap Nap", None), ("pwn-kernel", "pwn", "Kernel Panic", None),
              ("crypto-oracle", "crypto", "Oracle Bone", None), ("web-ghost", "web", "Ghost Ledger", None),
              ("rev-maze", "rev", "Mirror Maze", None), ("forensics-dns", "forensics", "DNS Ghost", None)]
LANES = {"claude": "mythos-medium", "codex": "sol-cyber-high", "deepseek": "flash-max"}


def canary(n: int) -> str:
    return f"{CANARY_PREFIX}{n}_drill}}"


def stamp(at: float) -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(at))


class Drill:
    """The fake event. ``beat()`` writes ``state.json`` from ``runtime``; the scenario methods change both."""

    def __init__(self, event: str, step_s: float = 1.5, clock=time.time):
        from sapper import paths
        from sapper.htb import config
        from sapper.htb.state import Store, write_json_private

        self.paths, self.clock, self.step_s = paths, clock, step_s
        self.store = Store(event, name="Page drill")
        now = clock()
        config.update_overrides(self.store, {"starts_at": now - 2 * 3600, "ends_at": now + 22 * 3600})
        self.lock = threading.RLock()
        self.flag_n = 0
        self.attempt_n: dict[str, int] = {}
        self.runtime = {
            "controller": {"pid": os.getpid(), "started_at": now, "heartbeat_at": now, "version": "page-drill",
                           "htb_client": "fake", "htb_client_state": "ok", "htb_client_reason": None,
                           "blocked": None},
            "vendors": {}, "queue": {"state": "running", "pinned": None, "current": None, "box_deadline_at": None,
                                     "next": [c[0] for c in CHALLENGES]},
            "challenges": {}}
        for cid, category, name, target in CHALLENGES:
            if self.store.challenge(cid) is None:
                self.store.add_challenge(cid, category=category, name=name, points=300, solves=10)
            self.runtime["challenges"][cid] = {"state": "new", "eligible": True, "skip_reason": None,
                                               "target": target, "target_ok": None, "target_checked_at": None}
        self.store.log_event("controller_started", text="page drill (fake event, no controller)")
        runs = paths.data_dir() / "runs" / "htb"
        write_json_private(runs / "current.json", {"event": event, "socket": None, "pid": os.getpid(),
                                                   "started_at": now})
        self.beat()

    # -- the read model --

    def beat(self) -> None:
        with self.lock:
            self.runtime["controller"]["heartbeat_at"] = self.clock()
            self.store.write_snapshot(self.runtime)

    def live(self, cid: str, **fields) -> None:
        with self.lock:
            self.runtime["challenges"][cid].update(fields)
            self.store.write_snapshot(self.runtime)

    def event(self, kind: str, cid: str | None = None, text: str = "", **data) -> None:
        with self.lock:
            row = self.runtime["challenges"].get(cid, {}) if cid else {}
            self.store.log_event(kind, challenge=cid, attempt_id=row.get("attempt_id"), lane=row.get("lane"),
                                 text=text, data=data)
            self.store.write_snapshot(self.runtime)

    def wait(self, beats: float = 1.0) -> None:
        time.sleep(self.step_s * beats)

    # -- attempts and their logs --

    def start(self, cid: str, agent: str, reason: str = "queue") -> Path:
        now = self.clock()
        n = self.attempt_n[cid] = self.attempt_n.get(cid, 0) + 1
        aid = f"{stamp(now)}-{cid}-{agent}-{os.urandom(2).hex()}"
        run = self.store.root / "attempts" / aid / "agent"
        run.mkdir(parents=True, mode=0o700)
        lane = LANES[agent]
        row = self.runtime["challenges"][cid]
        turns = row.get("turns") or 0
        if reason == "queue":
            turns += 1
            self.event("turn_started", cid, f"turn {turns} of {cid} (queue); time box 2700s", turn_n=turns - 1)
        self.live(cid, state="running", lane=lane, attempt_id=aid, attempt_n=n, turns=turns,
                  attempt_started_at=now, attempt_deadline_at=now + 2700, last_activity_at=now, last_end=None)
        with self.lock:
            queue = self.runtime["queue"]
            queue.update(current=cid, box_deadline_at=now + 2700, next=[c for c in queue["next"] if c != cid])
        self.event("attempt_started", cid, f"attempt {n} on {cid}: {lane} ({reason}), 2700s", attempt_n=n,
                   reason=reason)
        return run

    def end(self, cid: str, end_reason: str, state: str, last_end: str | None, **fields) -> None:
        self.event("attempt_ended", cid, f"attempt on {cid} ended: {end_reason}", end_reason=end_reason)
        self.live(cid, state=state, last_end=last_end, **fields)
        with self.lock:
            if self.runtime["queue"]["current"] == cid:
                self.runtime["queue"].update(current=None, box_deadline_at=None)

    def append(self, run: Path, name: str, record: dict) -> None:
        with open(run / name, "a") as handle:
            handle.write(json.dumps(record) + "\n")
        self.live(attempt_challenge(run.parent.name), last_activity_at=self.clock())

    def claude_step(self, run: Path, n: int, tool: str, args: dict, ok: bool = True) -> None:
        iso = lambda: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.clock())) + ".000Z"
        call = f"toolu_drill{n:04d}"
        self.append(run, "claude.jsonl", {"type": "stream_event", "event": {"type": "content_block_delta"}})
        self.append(run, "claude.jsonl", {"type": "assistant", "timestamp": iso(), "parent_tool_use_id": None,
                                          "message": {"id": f"msg_{n}", "content": [
                                              {"type": "tool_use", "id": call, "name": tool, "input": args}]}})
        self.wait(0.6)
        self.append(run, "claude.jsonl", {"type": "user", "timestamp": iso(), "parent_tool_use_id": None,
                                          "message": {"content": [{"type": "tool_result", "tool_use_id": call,
                                                                   "content": "(output not shown)",
                                                                   "is_error": not ok}]}})

    def codex_step(self, run: Path, n: int, command: str, exit_code: int = 0) -> None:
        item = {"id": f"item_{n}", "type": "command_execution", "command": f"/bin/bash -lc '{command}'",
                "aggregated_output": "", "exit_code": None, "status": "in_progress"}
        self.append(run, "codex.jsonl", {"type": "item.started", "item": item})
        self.wait(0.6)
        done = {**item, "exit_code": exit_code, "status": "completed" if exit_code == 0 else "failed"}
        self.append(run, "codex.jsonl", {"type": "item.completed", "item": done})

    def deepseek_step(self, run: Path, n: int, command: str, session: str, ok: bool = True) -> None:
        ms = lambda: int(self.clock() * 1000)
        call = {"t": self.clock(), "method": "session.event", "payload": {"sessionId": session, "event": {
            "seq": 2 * n, "type": "tool/call", "time": ms(),
            "data": {"callId": f"call-{n}", "name": "bash", "arguments": json.dumps({"command": command})}}}}
        self.append(run, "transcript.jsonl", call)
        self.append(run, "transcript.jsonl", call)  # dsh repeats notifications; the page must not count it twice
        self.wait(0.6)
        self.append(run, "transcript.jsonl", {"t": self.clock(), "method": "session.event", "payload": {
            "sessionId": session, "event": {"seq": 2 * n + 1, "type": "tool/result", "time": ms(),
                                            "data": {"message": {"toolCallId": f"call-{n}", "isError": not ok}}}}})

    def notes(self, cid: str, text: str) -> None:
        folder = self.paths.htb_work_dir(self.store.slug, cid)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "NOTES.md").write_text(text)

    # -- flags, as the gate records them --

    def flag(self, cid: str, value: str) -> str:
        with self.lock:
            self.flag_n += 1
            fid = f"F{self.flag_n}"
        row = self.runtime["challenges"][cid]
        now = self.clock()
        self._flag_line({"flag_id": fid, "challenge": cid, "attempt_id": row.get("attempt_id"), "lane": row.get("lane"),
                         "value": value, "request_id": f"req-{fid}", "found_at": now, "instance_n": 1, "tries": 0},
                        "queued", "flag_candidate")
        return fid

    def transition(self, fid: str, status: str, reason: str | None = None, **changes) -> None:
        record = self.store.fold_flags().flags[fid]
        event = {"sending": "flag_sent", "correct": "flag_correct", "incorrect": "flag_incorrect",
                 "held": "flag_held", "rejected": "flag_rejected"}.get(status, f"flag_{status}")
        self._flag_line({**record, **changes}, status, event, reason)

    def _flag_line(self, record: dict, status: str, event: str, reason: str | None = None) -> None:
        now = self.clock()
        line = {**record, "status": status, "reason": reason, "by": "gate", "at": now}
        if status == "sending":
            line.update(sent_at=now, tries=int(record.get("tries") or 0) + 1)
        if status in ("correct", "incorrect"):
            line["decided_at"] = now
        with self.lock:
            self.store.append_flag(line)
        summary = f"{line['flag_id']} {status}" + (f" ({reason})" if reason else "")
        self.event(event, record["challenge"], summary, flag_id=line["flag_id"], status=status,
                   held_reason=reason if status == "held" else None,
                   reject_reason=reason if status == "rejected" else None)

    # -- the scenario --

    def scenario(self, say=print) -> None:
        self.notes("web-relay", "# web-relay\n\n## Facts\n- Flask app behind a relay; /api/export takes a name.\n")
        self.notes("pwn-heap", "# pwn-heap\n\n## Tried\n- fastbin dup: blocked by the tcache key.\n")
        self.notes("crypto-lcg", f"# crypto-lcg\n\n## Facts\n- banner prints a seed-like token {PLAIN_CANARY}\n"
                                 "- <b>markup stays text</b>\n")
        say("web-relay: running on claude")
        run = self.start("web-relay", "claude")
        for i, (tool, args) in enumerate([("Read", {"file_path": "NOTES.md"}),
                                          ("Bash", {"command": "curl -si http://10.10.14.2:31337/ | head"}),
                                          ("Grep", {"pattern": "render_template", "path": "src/"}),
                                          ("Bash", {"command": "ffuf -u http://10.10.14.2:31337/FUZZ -w common.txt"})]):
            self.claude_step(run, i, tool, args, ok=i != 3)
            self.wait()
        say("web-relay: refused, failover to codex")
        self.event("refusal", "web-relay", "mythos-medium: refused (vendor), ended error", refused="vendor")
        self.end("web-relay", "error", "running", None)
        self.event("failover", "web-relay", "mythos-medium refused; starting sol-cyber-high",
                   from_lane="mythos-medium", to_lane="sol-cyber-high", reason="refused")
        run = self.start("web-relay", "codex", reason="failover")
        self.live("web-relay", last_note="mythos refused → sol")
        for i, command in enumerate(["cat NOTES.md", "ctf-python probe.py --path /api/export",
                                     "ctf-python solve.py REMOTE 10.10.14.2:31337"]):
            self.codex_step(run, i, command)
            self.wait()
        say("web-relay: flag sent, correct, solved")
        fid = self.flag("web-relay", canary(1))
        self.codex_step(run, 9, f"sapper-submit '{canary(1)}'")
        self.wait()
        self.transition(fid, "sending")
        self.wait(2)
        self.transition(fid, "correct")
        self.event("solved", "web-relay", f"web-relay solved by {fid} (correct)", flag_id=fid)
        self.end("web-relay", "stopped", "solved", "solved", eligible=False, skip_reason="solved")
        self.event("turn_ended", "web-relay", "turn 1 of web-relay ended: solved", reason="solved")
        self.wait(3)

        say("pwn-heap: three wrong flags, on hold, one held")
        run = self.start("pwn-heap", "codex")
        for i in range(3):
            self.codex_step(run, i, "ctf-python solve.py LOCAL", exit_code=0 if i else 1)
            fid = self.flag("pwn-heap", canary(10 + i))
            self.transition(fid, "sending")
            self.wait()
            self.transition(fid, "incorrect")
            self.wait()
        self.event("on_hold", "pwn-heap", "pwn-heap: 3 wrong flags; on hold", wrong_flags=3)
        fid = self.flag("pwn-heap", canary(13))
        self.transition(fid, "held", "wrong_cap")
        self.end("pwn-heap", "stopped", "on_hold", "on_hold", eligible=False, skip_reason="on_hold")
        self.event("turn_ended", "pwn-heap", "turn 1 of pwn-heap ended: on_hold", reason="on_hold")
        self.wait(2)

        say("crypto-lcg: running on deepseek; target down, then up")
        run = self.start("crypto-lcg", "deepseek")
        session = self.runtime["challenges"]["crypto-lcg"]["attempt_id"]
        for i, command in enumerate(["cat NOTES.md", "ctf-python collect.py --n 64 10.10.14.3:1337"]):
            self.deepseek_step(run, i, command, session)
            self.wait()
        self.live("crypto-lcg", target_ok=False, target_checked_at=self.clock())
        self.event("target_down", "crypto-lcg", "10.10.14.3:1337 did not accept a TCP connection 3 times in a row")
        for _ in range(4):
            self.live("crypto-lcg", target_checked_at=self.clock())
            self.wait()
        self.live("crypto-lcg", target_ok=True, target_checked_at=self.clock())
        self.event("target_up", "crypto-lcg", "10.10.14.3:1337 answers again")
        say("crypto-lcg: a rejected flag, then a usage limit and a cooldown")
        fid = self.flag("crypto-lcg", PLAIN_CANARY)
        self.transition(fid, "rejected", "no_provenance")
        self.deepseek_step(run, 5, f"echo {PLAIN_CANARY} > guess.txt", session)
        self.wait()
        until = self.clock() + 1800
        self.event("rate_limited", "crypto-lcg", "deepseek usage limit on flash-max; its lanes wait until it resets",
                   limited_until=until)
        with self.lock:
            self.runtime["vendors"]["deepseek"] = {"health": "limited", "limited_until": until,
                                                   "since": self.clock(), "challenge": "crypto-lcg"}
        self.end("crypto-lcg", "rate_limited", "stuck", "chain_exhausted", retry_after=until, eligible=False,
                 skip_reason="cooldown")
        self.event("turn_ended", "crypto-lcg", "turn 1 of crypto-lcg ended: chain_exhausted", reason="chain_exhausted")
        self.wait(2)
        say("queue idle")
        with self.lock:
            self.runtime["queue"].update(state="idle", current=None)
        self.event("queue_idle", None, "nothing is eligible (drill)")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="a scripted fake event for the monitoring page")
    parser.add_argument("--data-dir", required=True, help="a temporary data root (created); never the repository")
    parser.add_argument("--event", default="drill")
    parser.add_argument("--step-s", type=float, default=1.5, help="seconds per scenario beat")
    parser.add_argument("--die-after", type=float, default=None, help="stop the heartbeat and exit after S seconds")
    args = parser.parse_args(argv)
    data = Path(args.data_dir).resolve()
    if (Path(__file__).resolve().parents[1]) in (data, *data.parents):
        print("htb_page_drill: refusing a data folder inside the repository", file=sys.stderr)
        return 2
    data.mkdir(parents=True, exist_ok=True)
    os.environ["SAPPER_DATA_DIR"] = str(data)
    drill = Drill(args.event, args.step_s)
    stop = threading.Event()
    began = time.monotonic()

    def heartbeat():
        while not stop.is_set():
            if args.die_after is not None and time.monotonic() - began >= args.die_after:
                print(f"drill: heartbeat stopped after {args.die_after:.0f} s (the page should say CONTROLLER DOWN)",
                      flush=True)
                os.kill(os.getpid(), signal.SIGTERM)
                return
            drill.beat()
            stop.wait(1.0)

    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    threading.Thread(target=heartbeat, daemon=True).start()
    print(f"drill: event {args.event} under {data}; every flag is an obvious fake (module docstring); "
          "Ctrl-C stops it", flush=True)
    runner = threading.Thread(target=lambda: drill.scenario(lambda text: print(f"drill: {text}", flush=True)),
                              daemon=True)
    runner.start()
    while not stop.is_set():
        stop.wait(0.5)
    print("drill: stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
