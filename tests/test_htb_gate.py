"""The flag gate (Plan 008, PR B1): false-flag checks, sending rules, outcomes, owner operations, crash recovery,
safe reads and writes in the run folder, and the read model. Offline: the fake HTB (sapper.htb.fake), the fake agent,
transcripts written here in each vendor's format, and an injected clock (no real waits except where noted)."""

import fcntl
import io
import json
import os
import shutil
import struct
import tarfile
import threading
import time
import zipfile
import zlib
from pathlib import Path

import pytest

from sapper import paths
from tests import htb_mapping
from sapper.htb import checks, config, fake, gate as gate_mod
from sapper.htb.client import DisabledClient, HTBError
from sapper.htb.fake import FakeClient
from sapper.htb.gate import Attempt, Gate, Refused
from sapper.htb.redact import Redactor
from sapper.htb.state import (CHALLENGE_STATES, FLAG_STATUSES, HELD_REASONS, REJECT_REASONS, UNKNOWN_KINDS, Store)
from sapper.htb.token import Secret
from sapper.runner import HtbAttempt, run_attempt

FIXTURES = Path(__file__).parent / "agents" / "fixtures"
FLAG = "HTB{w3b_real_flag_101}"
FLAG2 = "HTB{r3v_real_flag_102}"
CANARY = "sapper-canary-token-0123456789"
SOLVER = "python3 solve.py"


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class Harness:
    """An event with two challenges (web-1 with a container, rev-1 file-only), the fake HTB and an injected clock."""

    def __init__(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
        monkeypatch.setenv("SAPPER_HASHES_DIR", str(tmp_path / "hashes"))
        self.fake_path = fake.write_state(tmp_path / "htb-fake.json", {
            "event": {"id": 1, "name": "Drill"}, "teams": [{"id": 7, "name": "sapper"}],
            "challenges": [
                {"htb_id": 101, "name": "Web 1", "category": "web", "has_container": True, "flag": FLAG},
                {"htb_id": 102, "name": "Rev 1", "category": "rev", "has_container": False, "flag": FLAG2}]})
        htb_mapping.use(self.fake_path)  # gate tests judge wrong flags: the test-only mapping with an incorrect rule
        self.tmp = tmp_path
        self.clock = Clock()
        self.redactor = Redactor()
        self.store = Store("ev", name="Drill", htb_event_id=1, redactor=self.redactor, clock=self.clock)
        self.store.add_challenge("web-1", category="web", name="Web 1", htb_id=101, has_container=True, points=100)
        self.store.add_challenge("rev-1", category="rev", name="Rev 1", htb_id=102, has_container=False)
        self.client = FakeClient(self.fake_path, token=Secret(CANARY), redactor=self.redactor)
        self.client.tools()
        self.solved, self.held = [], []
        self.n = 0

    def gate(self, client=None, **options):
        options.setdefault("provenance_wait_s", 0)
        return Gate(self.store, client or self.client, on_solved=self.solved.append, on_hold=self.held.append,
                    clock=self.clock, sleep=self.clock.advance, **options)

    def settings(self, **changes):
        config.update_overrides(self.store, changes)

    def attempt(self, challenge="web-1", instance_n=1):
        self.n += 1
        aid = f"a{self.n}-{challenge}"
        run = self.store.root / "attempts" / aid
        (run / "htb").mkdir(parents=True, mode=0o700)
        (run / "agent").mkdir()
        return Attempt(challenge, aid, run, instance_n=instance_n, lane="mythos-medium")

    def printed(self, attempt, value, command=SOLVER):
        """The fake agent's transcript: a command whose text does not contain the value prints it."""
        with open(attempt.run_dir / "agent" / "transcript.jsonl", "a") as log:
            log.write(json.dumps({"time": time.time(), "type": "command", "command": command}) + "\n")
            log.write(json.dumps({"time": time.time(), "type": "output", "text": f"flag: {value}\n", "exit": 0}) + "\n")

    def submit(self, attempt, value, request_id=None, **extra):
        self.n += 1
        request_id = request_id or f"r{self.n:030d}"
        with open(attempt.run_dir / "htb" / "candidates.jsonl", "a") as handle:
            handle.write(json.dumps({"request_id": request_id, "flag": value, "at": time.time(), **extra}) + "\n")
        return request_id

    def found(self, attempt, value):
        self.printed(attempt, value)
        return self.submit(attempt, value)

    def verdict(self, attempt, request_id):
        return json.loads((attempt.run_dir / "htb" / "verdicts.json").read_text())[request_id]

    def sends(self):
        with open(self.fake_path) as handle:  # under the fake's own lock: it rewrites the file in place
            fcntl.flock(handle, fcntl.LOCK_SH)
            return [c for c in json.load(handle).get("calls", []) if c["method"] == "submit"]

    def drive(self, gate, rounds=8, step=31):
        for _ in range(rounds):
            gate.tick()
            self.clock.advance(step)


@pytest.fixture
def h(tmp_path, monkeypatch):
    return Harness(tmp_path, monkeypatch)


def status(gate, fid):
    return gate.fold.flags[fid]["status"]


def events(h, kind=None):
    lines = [json.loads(x) for x in (h.store.root / "events.jsonl").read_text().splitlines()]
    return [e for e in lines if kind is None or e["type"] == kind]


# ---------------------------------------------------------------- auto mode, wrong cap, send-time checks


def test_auto_correct_solves_and_tells_the_agent(h):
    g = h.gate()
    a = h.attempt()
    rid = h.found(a, FLAG)
    assert g.intake(a) == 1 and status(g, "F1") == "queued"
    assert h.verdict(a, rid) == {"flag_id": "F1", "status": "queued", "final": False,
                                 "message": "pending F1: sent, no answer yet; run: sapper-submit --check F1"}
    assert g.tick() == "F1"
    assert status(g, "F1") == "correct" and h.solved == ["web-1"] and g.is_solved("web-1")
    assert h.verdict(a, rid) == {"flag_id": "F1", "status": "correct", "final": True, "message": "correct"}
    assert [c["args"]["htb_id"] for c in h.sends()] == [101]
    assert [e["type"] for e in events(h)][-4:] == ["flag_candidate", "flag_sent", "flag_correct", "solved"]


def test_three_wrong_then_on_hold_approve_and_ceiling(h):
    g = h.gate()
    a = h.attempt()
    rids = [h.found(a, f"HTB{{wrong_guess_{i}}}") for i in range(6)]
    g.intake(a)
    h.drive(g)
    assert [status(g, f"F{i}") for i in range(1, 7)] == ["incorrect"] * 3 + ["held"] * 3
    assert g.fold.flags["F4"]["reason"] == "wrong_cap" and h.held == ["web-1"] and g.wrong_count("web-1") == 3
    assert h.verdict(a, rids[2])["message"] == ("incorrect: HTB rejected this flag (the format, decoy and provenance "
                                                "checks passed); 3 of 3 wrong")
    assert h.verdict(a, rids[3])["message"] == "held F4: the operator will check it; keep working, do not resubmit"
    assert len(h.sends()) == 3
    assert g.approve("F4") == {"flag_id": "F4", "status": "queued"}
    h.drive(g, 2)
    assert status(g, "F4") == "incorrect" and len(h.sends()) == 4 and h.held == ["web-1"]  # on_hold called once
    g.approve("F5")
    h.drive(g, 2)
    assert g.wrong_count("web-1") == 5
    with pytest.raises(Refused, match="ceiling"):
        g.approve("F6")
    assert [e for e in events(h, "flag_approved") if e["data"]["flag_id"] == "F4"][0]["data"]["override"] is True


def test_send_time_checks_two_queued_at_two_wrong_and_superseded(h):
    g = h.gate()
    a = h.attempt()
    for i in range(2):
        h.found(a, f"HTB{{wrong_guess_{i}}}")
    g.intake(a)
    h.drive(g, 3)
    assert g.wrong_count("web-1") == 2
    h.found(a, "HTB{wrong_guess_2}")
    h.found(a, "HTB{wrong_guess_3}")
    g.intake(a)
    assert status(g, "F3") == status(g, "F4") == "queued"
    h.drive(g, 3)
    assert status(g, "F3") == "incorrect" and status(g, "F4") == "held" and len(h.sends()) == 3

    b = h.attempt("rev-1")
    h.found(b, "HTB{rev_wrong_0}")
    h.found(b, FLAG2)
    h.found(b, "HTB{rev_wrong_1}")
    g.intake(b)
    h.drive(g, 4)  # rev-1 is solved by its second flag; the third, still queued, is superseded
    assert status(g, "F5") == "incorrect" and status(g, "F6") == "correct" and status(g, "F7") == "superseded"
    assert len(h.sends()) == 5


def test_queued_flags_are_superseded_when_the_owner_solves_the_challenge(h):
    g = h.gate()
    a = h.attempt()
    h.submit(a, "HTB{never_printed_value}")  # rejected: no provenance
    h.found(a, FLAG)
    g.intake(a)
    assert status(g, "F1") == "rejected" and status(g, "F2") == "queued"
    g.record("F1", "ok", "rejected")  # the owner checked it by hand
    assert h.solved == ["web-1"] and status(g, "F2") == "superseded"
    assert g.tick() is None and h.sends() == []


# ---------------------------------------------------------------- outcome phases


def test_fail_before_send_is_retried_never_counted_then_held(h):
    fake.set_knob(h.fake_path, "fail_before_send", 3)
    g = h.gate()
    a = h.attempt()
    rid = h.found(a, FLAG)
    g.intake(a)
    g.tick()
    record = g.fold.flags["F1"]
    assert record["status"] == "queued" and record["reason"] == "not_sent" and record["not_sent"] == 1
    assert record["next_try_at"] == h.clock() + 10
    assert g.tick() is None  # spacing
    h.drive(g, 4, step=11)
    assert status(g, "F1") == "held" and g.fold.flags["F1"]["reason"] == "client_unavailable"
    assert g.wrong_count("web-1") == 0 and h.sends() == [] and [e["type"] for e in events(h, "flag_not_sent")]
    assert h.verdict(a, rid)["final"] is True


def test_unknown_reconciled_as_correct(h):
    fake.set_knob(h.fake_path, "timeout_after_send", 1)
    g = h.gate()
    a = h.attempt()
    h.found(a, FLAG)
    g.intake(a)
    g.tick()
    assert status(g, "F1") == "unknown" and g.fold.flags["F1"]["unknown_kind"] == "no_reply"
    g.tick()  # reconcile now: HTB's team solves show it
    assert status(g, "F1") == "correct" and h.solved == ["web-1"] and len(h.sends()) == 1


def test_unknown_no_reply_unsolved_resends_exactly_once(h):
    fake.set_knob(h.fake_path, "timeout_after_send", 2)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    g.intake(a)
    g.tick()
    g.tick()
    assert status(g, "F1") == "unknown" and g.fold.flags["F1"]["checks"] == 1 and len(h.sends()) == 1
    h.clock.advance(29)
    g.tick()
    assert status(g, "F1") == "unknown" and len(h.sends()) == 1  # second check not due yet
    h.clock.advance(2)
    g.tick()  # second check: still unsolved → queued for one resend (spacing has passed)
    assert g.fold.flags["F1"]["resent"] is True
    h.drive(g, 3)
    assert status(g, "F1") == "held" and g.fold.flags["F1"]["reason"] == "unknown"
    assert len(h.sends()) == 2 and g.wrong_count("web-1") == 0


def test_unknown_then_resend_counts_normally(h):
    fake.set_knob(h.fake_path, "timeout_after_send", 1)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    g.intake(a)
    h.drive(g, 5)
    assert status(g, "F1") == "incorrect" and g.wrong_count("web-1") == 1 and len(h.sends()) == 2


def test_unparsed_reply_is_held_without_a_resend(h):
    fake.set_knob(h.fake_path, "unparsed_reply", 1)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    g.intake(a)
    h.drive(g, 5)
    record = g.fold.flags["F1"]
    assert record["status"] == "held" and record["reason"] == "unknown" and record["unknown_kind"] == "unparsed_reply"
    assert "Something happened" in record["reply"] and len(h.sends()) == 1 and g.wrong_count("web-1") == 0


def test_unknown_with_no_team_solves_is_held_not_resent(h):
    fake.set_knob(h.fake_path, "timeout_after_send", 1)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    g.intake(a)
    g.tick()
    fake.set_knob(h.fake_path, "down", 2)  # team solves fails for both checks
    h.drive(g, 4)
    assert status(g, "F1") == "held" and len(h.sends()) == 1
    assert events(h, "htb_error")


# ---------------------------------------------------------------- spacing, one in flight, retry_after


def test_spacing_and_one_in_flight_on_the_real_clock(h):
    h.settings(spacing_s=0.3, wrong_cap=5, wrong_ceiling=5)
    g = Gate(h.store, h.client, provenance_wait_s=0)
    a = h.attempt()
    for i in range(3):
        h.found(a, f"HTB{{wrong_guess_{i}}}")
    g.intake(a)
    deadline = time.time() + 10
    while len(h.sends()) < 3 and time.time() < deadline:
        g.tick()
        time.sleep(0.02)
    assert len(h.sends()) == 3
    # what the gate guarantees: each send starts spacing_s after the previous `sending` line (flags.jsonl). The times
    # the fake records its calls can come closer together when a call is delayed on its way to the fake.
    times = [r["at"] for r in h.store.read_flags() if r["status"] == "sending"]
    assert len(times) == 3 and all(b - a >= 0.3 - 1e-6 for a, b in zip(times, times[1:]))


def test_never_two_sends_at_once(h):
    h.settings(spacing_s=0, wrong_cap=5, wrong_ceiling=5)
    counts = {"now": 0, "max": 0}
    lock = threading.Lock()

    class Slow:
        kind, state, reason, checks = "fake", "ok", None, {}

        def submit(self, htb_id, flag):
            with lock:
                counts["now"] += 1
                counts["max"] = max(counts["max"], counts["now"])
            time.sleep(0.15)
            with lock:
                counts["now"] -= 1
            return h.client.submit(htb_id, flag)

    slow = Slow()
    g = Gate(h.store, slow, provenance_wait_s=0)
    a = h.attempt()
    for i in range(4):
        h.found(a, f"HTB{{wrong_guess_{i}}}")
    g.intake(a)
    stop = time.time() + 5

    def worker():
        while time.time() < stop and len(h.sends()) < 4:
            g.tick()

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert counts["max"] == 1 and len(h.sends()) == 4


def test_concurrent_ticks_reconcile_an_unknown_flag_once(h):
    fake.set_knob(h.fake_path, "timeout_after_send", 1)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    g.intake(a)
    g.tick()
    assert status(g, "F1") == "unknown" and len(h.sends()) == 1
    both = threading.Barrier(2, timeout=1)
    calls = []

    class Waiting:  # both ticks would be inside team_solves together, with the same due record
        def __getattr__(self, name):
            return getattr(h.client, name)

        def team_solves(self, event_id):
            calls.append(event_id)
            try:
                both.wait()
            except threading.BrokenBarrierError:
                pass
            return h.client.team_solves(event_id)

    g.set_client(Waiting())
    threads = [threading.Thread(target=g.tick) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    record = g.fold.flags["F1"]
    assert len(calls) == 1 and record["status"] == "unknown" and record["checks"] == 1  # one check, not both
    h.clock.advance(11)
    g.tick()
    assert status(g, "F1") == "unknown" and len(h.sends()) == 1  # the second check waits for reconcile_s


def test_retry_after_is_honoured(h):
    fake.set_knob(h.fake_path, "rate_limited", {"times": 1, "retry_after": 100})
    h.settings(wrong_cap=5, wrong_ceiling=5)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    h.found(a, "HTB{wrong_guess_1}")
    g.intake(a)
    g.tick()
    assert status(g, "F1") == "unknown" and g.fold.retry_until == h.clock() + 100
    h.clock.advance(50)
    g.tick()
    assert status(g, "F2") == "queued" and len(h.sends()) == 1
    h.clock.advance(51)
    g.tick()
    assert len(h.sends()) == 2


# ---------------------------------------------------------------- sanity


@pytest.mark.parametrize("value", ["HTB{fake}", "HTB{test}", "HTB{example}", "HTB{REDACTED}", "HTB{placeholder}",
                                   "HTB{dummy}", "HTB{your_flag_here}", "HTB{flag}", "HTB{xxxxxxxx}", "HTB{XXXX_XXXX}",
                                   "HTB{...}", "HTB{}", "flag", "FAKE", "xxxxxx", "...........", "HTB{fake_flag}",
                                   "abc", "HTB{" + "a" * 200 + "}", "HTB{tab\there}", "HTB{one\ntwo}", "HTB{\x00bin}"])
def test_sanity_rejects(value):
    assert checks.sanity(value) is not None


@pytest.mark.parametrize("value", [FLAG, "HTB{t3st1ng_the_test_harness_42}", "HTB{fake_it_till_you_make_it_99}",
                                   "flag{real-looking_value}", "HTB{x0r_x_x0r}", "CTF{a b c d}"])
def test_sanity_passes(value):
    assert checks.sanity(value) is None


def test_placeholder_is_rejected_not_sent_not_counted(h):
    g = h.gate()
    a = h.attempt()
    rid = h.submit(a, "HTB{fake_flag}")
    g.intake(a)
    h.drive(g, 2)
    record = g.fold.flags["F1"]
    assert record["status"] == "rejected" and record["reason"] == "sanity" and h.sends() == []
    assert h.verdict(a, rid)["message"] == "rejected: this is a placeholder, not a recovered flag; not sent"
    assert g.wrong_count("web-1") == 0


# ---------------------------------------------------------------- decoy


def zipcrypto(name: str, data: bytes, password: bytes) -> bytes:
    """A one-member zip encrypted with ZipCrypto (the stdlib reads these but cannot write them)."""
    crc = zlib.crc32(data) & 0xFFFFFFFF
    keys = [0x12345678, 0x23456789, 0x34567890]

    def crc_byte(value, byte):
        return zlib.crc32(bytes([byte]), value ^ 0xFFFFFFFF) ^ 0xFFFFFFFF

    def update(byte):
        keys[0] = crc_byte(keys[0], byte)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = crc_byte(keys[2], keys[1] >> 24)

    for byte in password:
        update(byte)
    out = bytearray()
    for byte in bytes(11) + bytes([crc >> 24]) + data:
        temp = (keys[2] | 2) & 0xFFFF
        out.append(byte ^ (((temp * (temp ^ 1)) >> 8) & 0xFF))
        update(byte)
    raw = name.encode()
    local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 1, 0, 0, 0, crc, len(out), len(data), len(raw), 0) + raw
    central = struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 1, 0, 0, 0, crc, len(out), len(data),
                          len(raw), 0, 0, 0, 0, 0, 0) + raw
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(central), len(local) + len(out), 0)
    return local + bytes(out) + central + end


def zipped(name, data):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return buffer.getvalue()


def tar_gz(name, data):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


SAMPLE = b"config: flag = HTB{sample_flag_in_the_files}\n"
DECOY = "HTB{sample_flag_in_the_files}"


@pytest.mark.parametrize("name, content", [
    ("notes.txt", SAMPLE),
    ("app.zip", zipped("src/config.py", SAMPLE)),
    ("locked.zip", zipcrypto("config.py", SAMPLE, b"hackthebox")),
    ("app.tar.gz", tar_gz("app/config.py", SAMPLE)),
    ("nested.zip", zipped("inner.tar.gz", tar_gz("config.py", SAMPLE))),
    ("app.gz", __import__("gzip").compress(SAMPLE)),
])
def test_decoy_found(tmp_path, name, content):
    (tmp_path / name).write_bytes(content)
    assert checks.decoy(DECOY, tmp_path) == "found"
    assert checks.decoy("HTB{something_else_entirely}", tmp_path) == "clean"


def test_decoy_incomplete_for_unreadable_archives(tmp_path):
    (tmp_path / "other.zip").write_bytes(zipcrypto("config.py", SAMPLE, b"not-the-password"))
    assert checks.decoy(DECOY, tmp_path) == "incomplete"
    (tmp_path / "other.zip").unlink()
    (tmp_path / "broken.zip").write_bytes(b"PK\x03\x04" + b"\x00" * 100)
    assert checks.decoy(DECOY, tmp_path) == "incomplete"
    (tmp_path / "broken.zip").unlink()
    (tmp_path / "link.txt").symlink_to(tmp_path.parent / "elsewhere.txt")
    (tmp_path.parent / "elsewhere.txt").write_bytes(SAMPLE)
    assert checks.decoy(DECOY, tmp_path) == "clean"  # a link is never followed


def test_decoy_archive_caps_count_metadata_members_and_unbounded_codecs(tmp_path, monkeypatch):
    monkeypatch.setattr(checks, "MEMBER_CAP", 256 << 10)
    monkeypatch.setattr(checks, "TOTAL_CAP", 1 << 20)
    monkeypatch.setattr(checks, "CHUNK", 64 << 10)
    buffer = io.BytesIO()  # a PAX header of 2 MB (zeros compress to almost nothing), then a member with the sample
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("config.py")
        info.size = len(SAMPLE)
        info.pax_headers = {"comment": "0" * (2 << 20)}
        archive.addfile(info, io.BytesIO(SAMPLE))
    assert len(buffer.getvalue()) < 64 << 10
    (tmp_path / "bomb.tar.gz").write_bytes(buffer.getvalue())
    assert checks.decoy(DECOY, tmp_path) == "incomplete"  # the metadata hit the cap before tarfile could hold it
    (tmp_path / "bomb.tar.gz").unlink()

    monkeypatch.setattr(checks, "MEMBER_COUNT_CAP", 50)
    many = io.BytesIO()
    with zipfile.ZipFile(many, "w", zipfile.ZIP_DEFLATED) as archive:
        for i in range(60):
            archive.writestr(f"f{i}", b"x")
        archive.writestr("config.py", SAMPLE)
    (tmp_path / "many.zip").write_bytes(many.getvalue())
    assert checks.decoy(DECOY, tmp_path) == "incomplete"
    (tmp_path / "many.zip").unlink()

    (tmp_path / "bz.zip").write_bytes(zipped_with("config.py", SAMPLE, zipfile.ZIP_BZIP2))
    assert checks.decoy(DECOY, tmp_path) == "incomplete"  # zipfile inflates bz2 members without an output bound


def zipped_with(name, data, method):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        archive.writestr(name, data)
    return buffer.getvalue()


def test_decoy_in_a_container_challenge_is_rejected(h):
    (h.store.files_dir("web-1") / "app.zip").write_bytes(zipped("config.py", SAMPLE))
    g = h.gate()
    a = h.attempt()
    rid = h.found(a, DECOY)
    g.intake(a)
    h.drive(g, 2)
    assert g.fold.flags["F1"]["reason"] == "decoy" and h.sends() == []
    assert h.verdict(a, rid)["message"] == ("rejected: this string is a sample inside the provided challenge files, "
                                            "not the real flag; not sent")


def test_decoy_on_a_file_only_challenge_is_sent_and_logged(h):
    (h.store.files_dir("rev-1") / "notes.txt").write_bytes(b"the flag is " + FLAG2.encode())
    (h.store.files_dir("rev-1") / "other.zip").write_bytes(zipcrypto("x", b"x", b"nope"))
    g = h.gate()
    a = h.attempt("rev-1")
    h.found(a, FLAG2)
    g.intake(a)
    assert g.fold.flags["F1"]["decoy"] == "found"
    assert "file-only challenge: allowed" in events(h, "flag_candidate")[-1]["text"]
    g.tick()
    assert status(g, "F1") == "correct"
    (h.store.files_dir("rev-1") / "notes.txt").unlink()
    b = h.attempt("web-1")
    (h.store.files_dir("web-1") / "locked.zip").write_bytes(zipcrypto("x", SAMPLE, b"nope"))
    h.found(b, FLAG)
    g.intake(b)
    assert g.fold.flags["F2"]["decoy"] == "incomplete" and "decoy check incomplete" in events(h, "flag_candidate")[-1]["text"]
    h.drive(g, 2)
    assert status(g, "F2") == "correct"


# ---------------------------------------------------------------- provenance


def test_hallucinated_flag_is_rejected_with_the_provenance_message(h):
    g = h.gate()
    a = h.attempt()
    with open(a.run_dir / "agent" / "transcript.jsonl", "a") as log:
        log.write(json.dumps({"time": 1, "type": "command", "command": f"echo '{FLAG}'"}) + "\n")
        log.write(json.dumps({"time": 1, "type": "output", "text": FLAG + "\n", "exit": 0}) + "\n")
    rid = h.submit(a, FLAG)
    g.intake(a)
    h.drive(g, 2)
    assert g.fold.flags["F1"]["reason"] == "no_provenance" and h.sends() == []
    assert h.verdict(a, rid)["message"] == gate_mod.PROVENANCE_MESSAGE
    h.printed(a, FLAG)  # now printed by a solver: a new candidate passes (the rejected one does not block it)
    h.submit(a, FLAG)
    g.intake(a)
    g.tick()
    assert status(g, "F2") == "correct"


def test_provenance_from_an_earlier_attempt_and_after_flush_lag(h):
    g = h.gate(provenance_wait_s=3)
    first = h.attempt()
    h.printed(first, FLAG)
    g.intake(first)  # registers the attempt (no candidates)
    second = h.attempt()
    h.submit(second, FLAG)
    g.intake(second)
    assert status(g, "F1") == "queued"

    third = h.attempt("rev-1")
    h.submit(third, FLAG2)
    sleeps = []

    def late_flush(seconds):
        sleeps.append(seconds)
        h.clock.advance(seconds)
        if len(sleeps) == 2:
            h.printed(third, FLAG2)

    g.sleep = late_flush
    g.intake(third)
    assert status(g, "F2") == "queued" and len(sleeps) == 2


def claude_lines(command, output):
    return [{"type": "assistant", "message": {"id": "msg_x", "content": [
                {"type": "tool_use", "id": "toolu_x1", "name": "Bash", "input": {"command": command}}]}},
            {"type": "user", "message": {"role": "user", "content": [
                {"tool_use_id": "toolu_x1", "type": "tool_result", "content": output, "is_error": False}]},
             "tool_use_result": {"stdout": output, "stderr": ""}}]


def codex_lines(command, output):
    return [{"type": "item.started", "item": {"id": "item_9", "type": "command_execution",
                                              "command": f"/bin/bash -lc '{command}'", "aggregated_output": "",
                                              "status": "in_progress"}},
            {"type": "item.completed", "item": {"id": "item_9", "type": "command_execution",
                                                "command": f"/bin/bash -lc '{command}'", "aggregated_output": output,
                                                "exit_code": 0, "status": "completed"}}]


def deepseek_lines(command, output):
    def wrap(event):
        return {"t": 1.0, "method": "session.event", "payload": {"sessionId": "s1", "event": event}}
    return [wrap({"type": "tool/call", "seq": 7, "time": 1, "data": {"callId": "call_1", "name": "bash",
                                                                     "arguments": json.dumps({"command": command})}}),
            wrap({"type": "tool/result", "seq": 8, "time": 2, "data": {"message": {
                "role": "tool", "toolCallId": "call_1", "content": [{"type": "text", "text": output}],
                "isError": False}}})]


def fake_lines(command, output):
    return [{"time": 1, "type": "command", "command": command}, {"time": 1, "type": "output", "text": output}]


VENDORS = {"claude": ("claude.jsonl", claude_lines, "claude-normal.jsonl"),
           "codex": ("codex.jsonl", codex_lines, "codex-normal.jsonl"),
           "deepseek": ("transcript.jsonl", deepseek_lines, None),
           "fake": ("transcript.jsonl", fake_lines, None)}


@pytest.mark.parametrize("vendor", sorted(VENDORS))
def test_provenance_per_transcript_format(tmp_path, vendor):
    name, lines, fixture = VENDORS[vendor]
    encoded = __import__("base64").b64encode(FLAG.encode()).decode()
    for case, (command, output, expected) in {
        "decoded": (f"echo {encoded} | base64 -d", FLAG + "\n", True),
        "echo": (f"echo '{FLAG}'", FLAG + "\n", False),
        "printf": (f"printf '%s\\n' '{FLAG}'", "solver says " + FLAG, False),
        "socket": ("nc 10.10.11.5 31337", f"Welcome!\nHere you go: {FLAG}\n", True),
        "absent": ("ls", "nothing here\n", False),
    }.items():
        folder = tmp_path / vendor / case
        folder.mkdir(parents=True)
        base = (FIXTURES / fixture).read_text() if fixture else ""
        body = "".join(json.dumps(x) + "\n" for x in lines(command, output))
        (folder / name).write_text(base + body + '{"type": "user", "message": {"content": [{"tool_use_id"')  # torn
        assert checks.provenance(FLAG, [folder]) is expected, (vendor, case)


@pytest.mark.parametrize("vendor", ["claude", "deepseek", "fake"])
def test_provenance_needs_the_call_inside_the_scanned_window(tmp_path, monkeypatch, vendor):
    name, lines, _fixture = VENDORS[vendor]
    call, result = (json.dumps(x) + "\n" for x in lines(f"echo '{FLAG}'", FLAG + "\n"))  # a self-echo
    folder = tmp_path / vendor
    folder.mkdir()
    (folder / name).write_text(call + result)
    assert checks.provenance(FLAG, [folder]) is False
    monkeypatch.setattr(checks, "FILE_SCAN_CAP", len(result.encode()))  # only the output is in the window
    assert checks.provenance(FLAG, [folder]) is False  # its call is unknown: no proof the input lacked the flag
    good_call, good_result = (json.dumps(x) + "\n" for x in lines(SOLVER, FLAG + "\n"))
    (folder / name).write_text(good_call + good_result)
    monkeypatch.setattr(checks, "FILE_SCAN_CAP", 1 << 20)
    assert checks.provenance(FLAG, [folder]) is True  # the call is in the window and lacks the flag


def test_provenance_reads_safely_and_within_caps(tmp_path, monkeypatch):
    hidden = tmp_path / "hidden"
    hidden.mkdir()
    (hidden / "transcript.jsonl").write_text("".join(json.dumps(x) + "\n" for x in fake_lines(SOLVER, FLAG)))
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / "transcript.jsonl").symlink_to(hidden / "transcript.jsonl")
    assert checks.provenance(FLAG, [linked]) is False
    fifo = tmp_path / "fifo"
    fifo.mkdir()
    os.mkfifo(fifo / "claude.jsonl")
    assert checks.provenance(FLAG, [fifo, hidden]) is True
    monkeypatch.setattr(checks, "FILE_SCAN_CAP", 200)  # only the tail of each file is scanned
    big = tmp_path / "big"
    big.mkdir()
    (big / "transcript.jsonl").write_text("".join(json.dumps(x) + "\n" for x in fake_lines(SOLVER, FLAG))
                                          + json.dumps({"type": "padding", "text": "p" * 400}) + "\n")
    assert checks.provenance(FLAG, [big]) is False


# ---------------------------------------------------------------- dedupe, pattern, manual, approval, record


def check_output(attempt, flag_id, capsys):
    """What ``sapper-submit --check <flag_id>`` prints in this attempt (it reads only its own verdicts.json)."""
    from sapper import submit
    submit._htb_check({"verdicts": str(attempt.run_dir / "htb" / "verdicts.json")}, flag_id)
    return capsys.readouterr().out.strip()


def test_dedupe_gets_the_earlier_message_and_one_htb_call(h, capsys):
    g = h.gate()
    a, b = h.attempt(), h.attempt()
    first = h.found(a, FLAG)
    g.intake(a)
    repeat = h.found(b, f"  {FLAG}  ")
    g.intake(b)
    assert status(g, "F2") == "duplicate" and g.fold.flags["F2"]["reason"] == "F1"
    pending = "pending F2: already tried as F1, sent, no answer yet; run: sapper-submit --check F2"
    assert h.verdict(b, repeat) == {"flag_id": "F2", "status": "duplicate", "final": False, "message": pending}
    assert check_output(b, "F2", capsys) == pending  # the prescribed command answers in b's own folder
    g.tick()
    assert h.verdict(b, repeat)["message"] == "already tried: correct" and h.verdict(b, repeat)["final"] is True
    assert check_output(b, "F2", capsys) == "already tried: correct"
    assert h.verdict(a, first)["message"] == "correct" and len(h.sends()) == 1


def test_one_value_is_sent_and_counted_once_whatever_the_path(h):
    g = h.gate()
    a, b = h.attempt(), h.attempt()
    h.submit(a, "HTB{wrong_guess_0}")  # F1: rejected, no provenance yet
    g.intake(a)
    rid = h.found(b, "HTB{wrong_guess_0}")  # F2: the same value, printed now: passes (the rejected F1 does not block)
    g.intake(b)
    assert status(g, "F1") == "rejected" and status(g, "F2") == "queued"
    with pytest.raises(Refused, match="same value as F2, which is queued"):
        g.approve("F1")
    with pytest.raises(Refused, match="same value as F2"):
        g.record("F1", "bad", "rejected")
    h.drive(g, 3)
    assert status(g, "F2") == "incorrect" and len(h.sends()) == 1 and g.wrong_count("web-1") == 1
    with pytest.raises(Refused, match="which is incorrect"):
        g.approve("F1")
    with pytest.raises(Refused, match="which is incorrect"):
        g.record("F1", "bad", "rejected")
    assert len(h.sends()) == 1 and g.wrong_count("web-1") == 1 and h.verdict(b, rid)["status"] == "incorrect"

    # two rejected flags with one value: the first one approved owns it, the second can no longer be approved or recorded
    h.submit(a, "HTB{wrong_guess_1}")
    h.submit(b, "HTB{wrong_guess_1}")
    g.intake(a)
    g.intake(b)
    assert status(g, "F3") == status(g, "F4") == "rejected"
    g.approve("F3")
    with pytest.raises(Refused, match="same value as F3"):
        g.approve("F4")
    with pytest.raises(Refused, match="same value as F3"):
        g.record("F4", "bad", "rejected")
    h.drive(g, 3)
    assert status(g, "F3") == "incorrect" and len(h.sends()) == 2 and g.wrong_count("web-1") == 2

    h2 = Gate(h.store, h.client, provenance_wait_s=0, clock=h.clock)  # a restart folds the same ownership
    with pytest.raises(Refused, match="same value as F3"):
        h2.approve("F4")
    assert h2.fold.wrong == g.fold.wrong and h2.tick() is None and len(h.sends()) == 2


def test_a_queued_non_owner_becomes_a_duplicate_at_send_time(h):
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    g.intake(a)
    stray = dict(g.fold.flags["F1"], flag_id="F2", request_id="r-stray")
    h.store.append_flag(stray)
    g.fold.apply(stray)  # two queued flags with one value (only possible through an old or hand-edited file)
    h.drive(g, 3)
    assert status(g, "F1") == "incorrect" and status(g, "F2") == "duplicate" and g.fold.flags["F2"]["reason"] == "F1"
    assert len(h.sends()) == 1 and g.wrong_count("web-1") == 1


def test_pattern_mismatch_is_logged_and_still_sent(h):
    g = h.gate()
    a = h.attempt("rev-1")
    h.found(a, "flag{r3v_lowercase_format}")
    g.intake(a)
    assert g.fold.flags["F1"]["pattern_mismatch"] is True and status(g, "F1") == "queued"
    candidate = events(h, "flag_candidate")[-1]
    assert candidate["data"]["pattern_mismatch"] is True and "flag pattern" in candidate["text"]
    g.tick()
    assert status(g, "F1") == "incorrect" and len(h.sends()) == 1


def test_manual_mode_holds_until_approved_by_id(h):
    h.settings(submit_mode="manual")
    g = h.gate()
    a = h.attempt()
    rid = h.found(a, FLAG)
    g.intake(a)
    h.drive(g, 3)
    assert status(g, "F1") == "held" and g.fold.flags["F1"]["reason"] == "manual_mode" and h.sends() == []
    assert h.verdict(a, rid)["message"].startswith("held F1")
    g.approve("F1")
    g.tick()
    assert status(g, "F1") == "correct" and h.solved == ["web-1"]


def test_approval_and_record_scope(h):
    h.settings(submit_mode="manual")
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    h.submit(a, "HTB{never_printed_value}")
    h.found(a, FLAG)
    h.found(a, "HTB{wrong_guess_1}")
    g.intake(a)
    with pytest.raises(Refused, match="no flag"):
        g.approve("F99")
    with pytest.raises(Refused, match="not queued"):
        g.record("F1", "ok", "queued")
    with pytest.raises(Refused, match="verdict"):
        g.record("F1", "maybe", "held")
    g.approve("F1")
    with pytest.raises(Refused, match="only held or rejected"):
        g.approve("F1")  # queued now
    with pytest.raises(Refused, match="only held, unknown or rejected"):
        g.record("F1", "bad", "queued")
    g.tick()
    assert status(g, "F1") == "incorrect"
    assert status(g, "F2") == "rejected"
    assert g.record("F2", "bad", "rejected") == {"flag_id": "F2", "status": "owner_bad"}
    assert g.wrong_count("web-1") == 2
    h.store.set_instance("web-1", 2)
    with pytest.raises(Refused, match="instance"):
        g.approve("F3")
    g.record("F3", "ok", "held")
    assert status(g, "F3") == "owner_ok" and h.solved == ["web-1"]
    with pytest.raises(Refused, match="solved"):
        g.approve("F4")


def test_stale_instance_at_send_time_and_hold_queued(h):
    g = h.gate()
    a = h.attempt(instance_n=1)
    h.found(a, "HTB{wrong_guess_0}")
    h.found(a, FLAG)
    g.intake(a)
    h.store.set_instance("web-1", 2)
    g.tick()
    assert [g.fold.flags[f]["reason"] for f in ("F1", "F2")] == ["stale_instance"] * 2 and h.sends() == []
    b = h.attempt(instance_n=2)
    h.found(b, "HTB{wrong_guess_1}")
    g.intake(b)
    assert status(g, "F3") == "queued"
    assert g.hold_queued("web-1", "stale_instance") == 1 and g.fold.flags["F3"]["reason"] == "stale_instance"
    with pytest.raises(Refused, match="confirm_stale_instance"):
        g.approve("F2")
    g.approve("F2", confirm_stale_instance=True)
    g.tick()
    assert status(g, "F2") == "correct" and len(h.sends()) == 1


def test_client_none_and_down_hold_and_record_ok_solves(h):
    for client in (DisabledClient("none", "HTB MCP is disabled"), DisabledClient("real", "no token file")):
        g = h.gate(client=client)
        a = h.attempt("rev-1" if client.kind == "none" else "web-1")
        h.found(a, FLAG2 if client.kind == "none" else FLAG)
        g.intake(a)
        fid = f"F{g.fold.next_n - 1}"
        assert g.fold.flags[fid]["reason"] == "client_unavailable"
        g.tick()
        g.record(fid, "ok", "held")
        assert status(g, fid) == "owner_ok"
    assert h.solved == ["rev-1", "web-1"] and h.sends() == []


def test_submit_mapping_mismatch_holds_and_release_requeues(h):
    h.client.checks = {"submit": "mapping mismatch: submit → submit_flag: no argument flag"}
    g = h.gate()
    a = h.attempt()
    h.found(a, FLAG)
    g.intake(a)
    assert g.fold.flags["F1"]["reason"] == "client_unavailable"
    h.client.checks = {}
    assert g.release("client_unavailable") == 1
    g.tick()
    assert status(g, "F1") == "correct"
    with pytest.raises(Refused):
        g.release("wrong_cap")


def test_candidate_cap(h):
    h.settings(candidates_per_attempt=2, wrong_cap=5, wrong_ceiling=5)
    g = h.gate()
    a = h.attempt()
    h.submit(a, "HTB{fake}")  # rejected: does not use up the cap
    for i in range(3):
        h.found(a, f"HTB{{wrong_guess_{i}}}")
    g.intake(a)
    assert [status(g, f"F{i}") for i in range(1, 5)] == ["rejected", "queued", "queued", "held"]
    assert g.fold.flags["F4"]["reason"] == "candidate_cap"
    b = h.attempt()
    h.found(b, "HTB{wrong_guess_9}")
    g.intake(b)
    assert status(g, "F5") == "queued"  # the cap is per attempt


# ---------------------------------------------------------------- crash points


class Crash(BaseException):
    """The controller process dies here."""


class CrashingClient:
    def __init__(self, inner, after_send):
        self.inner, self.after_send = inner, after_send
        self.kind, self.state, self.reason, self.checks = inner.kind, "ok", None, {}

    def submit(self, htb_id, flag):
        if self.after_send:
            self.inner.submit(htb_id, flag)  # HTB received and judged it; the reply is lost with the process
        raise Crash()


def test_crash_after_queued_resumes_and_sends_once(h):
    g = h.gate()
    a = h.attempt()
    h.found(a, FLAG)
    g.intake(a)
    del g
    g = h.gate()
    assert status(g, "F1") == "queued" and g.intake(a) == 0
    g.tick()
    assert status(g, "F1") == "correct" and len(h.sends()) == 1


@pytest.mark.parametrize("after_send", [False, True])
def test_crash_during_sending_reconciles_before_any_resend(h, after_send):
    h.settings(wrong_cap=5, wrong_ceiling=5)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    g.intake(a)
    g.tick()
    assert g.wrong_count("web-1") == 1
    h.found(a, FLAG)
    g.intake(a)
    h.clock.advance(11)
    g.set_client(CrashingClient(h.client, after_send))
    with pytest.raises(Crash):
        g.tick()
    assert h.store.fold_flags().flags["F2"]["status"] == "sending"
    g = h.gate()  # restart
    record = g.fold.flags["F2"]
    assert record["status"] == "unknown" and record["unknown_kind"] == "no_reply" and g.wrong_count("web-1") == 1
    sends_before = len(h.sends())
    g.tick()  # first reconcile
    if after_send:
        assert status(g, "F2") == "correct" and len(h.sends()) == sends_before
        return
    assert status(g, "F2") == "unknown" and len(h.sends()) == sends_before  # nothing resent blindly
    h.clock.advance(31)
    g.tick()  # second check, then the one resend
    h.drive(g, 2)
    assert status(g, "F2") == "correct" and len(h.sends()) == sends_before + 1 and g.wrong_count("web-1") == 1


def test_crash_before_the_verdict_or_the_offset_is_written(h):
    g = h.gate()
    a = h.attempt()
    rid = h.found(a, FLAG)
    g.intake(a)
    g.tick()
    (a.run_dir / "htb" / "verdicts.json").unlink()  # as if the process died right after the flag line
    h.store.write_json(gate_mod.INTAKE_FILE, {})  # ... and before the offset was saved
    g = h.gate()
    assert h.verdict(a, rid)["message"] == "correct"
    assert g.intake(a) == 0 and len(g.fold.flags) == 1 and len(h.sends()) == 1


def test_spacing_survives_a_restart(h):
    h.settings(wrong_cap=5, wrong_ceiling=5)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    h.found(a, "HTB{wrong_guess_1}")
    g.intake(a)
    g.tick()
    g = h.gate()
    h.clock.advance(5)
    assert g.tick() is None
    h.clock.advance(5)
    assert g.tick() == "F2"


# ---------------------------------------------------------------- safe reads and writes in the run folder


def test_candidate_reads_ignore_links_fifos_oversize_truncation_reused_ids_and_forged_fields(h):
    g = h.gate()
    a = h.attempt()
    hidden = h.tmp / "hidden.jsonl"
    hidden.write_text(json.dumps({"request_id": "r1", "flag": FLAG}) + "\n")
    candidates = a.run_dir / "htb" / "candidates.jsonl"
    candidates.symlink_to(hidden)
    assert g.intake(a) == 0
    candidates.unlink()
    os.mkfifo(candidates)
    done = threading.Event()
    threading.Thread(target=lambda: (g.intake(a), done.set()), daemon=True).start()
    assert done.wait(5)
    candidates.unlink()
    h.printed(a, FLAG)
    h.submit(a, "HTB{" + "a" * 600 + "}")  # over 512 bytes: skipped
    h.submit(a, FLAG, request_id="same-id", challenge="rev-1", attempt_id="someone-else")
    h.submit(a, "HTB{another_value_x}", request_id="same-id")  # a reused request id
    candidates.open("a").write("not json\n[1, 2]\n" + json.dumps({"request_id": "bad id!", "flag": "x"}) + "\n")
    assert g.intake(a) == 1
    record = g.fold.flags["F1"]
    assert record["challenge"] == "web-1" and record["attempt_id"] == a.attempt_id and record["value"] == FLAG
    candidates.write_text("")  # truncated by the worker
    assert g.intake(a) == 0 and len(g.fold.flags) == 1


def test_verdict_writes_never_follow_planted_links(h):
    g = h.gate()
    a = h.attempt()
    hidden = h.tmp / "hidden.txt"
    hidden.write_text("secret\n")
    (a.run_dir / "htb" / "verdicts.json").symlink_to(hidden)
    (a.run_dir / "htb" / ".verdicts.json.tmp").symlink_to(hidden)
    rid = h.found(a, FLAG)
    g.intake(a)
    assert hidden.read_text() == "secret\n" and h.verdict(a, rid)["status"] == "queued"
    b = h.attempt()
    shutil.rmtree(b.run_dir / "htb")
    hidden_dir = h.tmp / "hidden-dir"
    hidden_dir.mkdir()
    (b.run_dir / "htb").symlink_to(hidden_dir)
    (hidden_dir / "candidates.jsonl").write_text(json.dumps({"request_id": "r9", "flag": FLAG}) + "\n")
    assert g.intake(b) == 0  # never read through a planted folder link
    assert sorted(p.name for p in hidden_dir.iterdir()) == ["candidates.jsonl"]


# ---------------------------------------------------------------- the read model


def check_types(value, spec, where):
    for key, kinds in spec.items():
        assert key in value, f"{where}: {key} missing"
        assert isinstance(value[key], kinds), f"{where}.{key}: {value[key]!r} is not {kinds}"


NUM = (int, float)
OPT_NUM = (int, float, type(None))
OPT_STR = (str, type(None))


def test_read_model_contract_and_no_secrets(h):
    fake.set_knob(h.fake_path, "reflect_secrets", True)
    h.settings(wrong_cap=5, wrong_ceiling=5)
    g = h.gate()
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    h.submit(a, "HTB{hallucinated_value_1}")
    h.submit(a, "HTB{fake}")
    h.found(a, FLAG)
    h.found(a, FLAG)
    g.intake(a)
    b = h.attempt("rev-1")
    h.found(b, FLAG2)
    g.intake(b)
    h.drive(g, 4)
    runtime = {"controller": {"pid": 4242, "started_at": h.clock() - 100, "heartbeat_at": h.clock(),
                              "version": "abc1234", "htb_client": "fake", "htb_client_state": "ok",
                              "htb_client_reason": f"reflected {CANARY} and {FLAG}"},
               "queue": {"state": "running", "pinned": None, "current": "rev-1", "box_deadline_at": h.clock() + 60,
                         "next": ["web-1"]},
               "challenges": {"rev-1": {"state": "running", "lane": "mythos-medium", "attempt_id": b.attempt_id,
                                        "attempt_n": 1, "turns": 1, "last_note": f"note with {FLAG2}"}}}
    snapshot = g.write_snapshot(runtime)
    path = h.store.root / "state.json"
    assert json.loads(path.read_text()) == snapshot
    check_types(snapshot, {"schema": int, "written_at": NUM, "generation": str, "last_seq": int, "log_bytes": int,
                           "event": dict, "controller": dict, "vendors": dict, "queue": dict, "challenges": list,
                           "flags": list}, "state")
    assert snapshot["schema"] == 1 and snapshot["log_bytes"] == (h.store.root / "events.jsonl").stat().st_size
    check_types(snapshot["event"], {"slug": str, "name": str, "htb_event_id": (int, type(None)),
                                    "starts_at": OPT_NUM, "ends_at": OPT_NUM, "submit_mode": str,
                                    "auto_failover": bool, "auto_resume": bool, "flag_pattern_confirmed": bool}, "event")
    check_types(snapshot["controller"], {"pid": int, "started_at": NUM, "heartbeat_at": NUM, "version": str,
                                         "htb_client": str, "htb_client_state": str, "htb_client_reason": OPT_STR},
                "controller")
    for agent in ("claude", "codex", "deepseek"):
        check_types(snapshot["vendors"][agent], {"health": str, "limited_until": OPT_NUM, "since": OPT_NUM,
                                                 "challenge": OPT_STR}, agent)
    check_types(snapshot["queue"], {"state": str, "pinned": OPT_STR, "current": OPT_STR, "box_deadline_at": OPT_NUM,
                                    "next": list}, "queue")
    rows = {row["id"]: row for row in snapshot["challenges"]}
    for row in rows.values():
        check_types(row, {"id": str, "name": str, "category": str, "state": str, "lane": OPT_STR,
                          "attempt_id": OPT_STR, "attempt_n": int, "instance_n": int, "wrong_flags": int,
                          "held_flags": int, "resumes": int, "time_limit_s": int, "attempt_started_at": OPT_NUM,
                          "attempt_deadline_at": OPT_NUM, "last_activity_at": OPT_NUM, "solved_at": OPT_NUM,
                          "retry_after": OPT_NUM, "target": OPT_STR, "auto_submit": bool, "hold_reason": OPT_STR,
                          "last_note": OPT_STR, "last_end": OPT_STR, "turns": int,
                          "solves": (int, type(None)), "points": (int, type(None))}, row["id"])
        assert row["state"] in CHALLENGE_STATES
        assert row["hold_reason"] in (None, "wrong_cap", "client_unavailable", "manual_mode")
    # a reply that echoes the flag and the token is never judged (Plan 013 A4): the wrong guess stays unknown, uncounted
    assert rows["web-1"]["state"] == "solved" and rows["web-1"]["wrong_flags"] == 0 and rows["web-1"]["points"] == 100
    assert rows["rev-1"]["state"] == "solved" and rows["rev-1"]["turns"] == 1
    statuses = set()
    for flag in snapshot["flags"]:
        check_types(flag, {"id": str, "challenge": str, "attempt_id": str, "status": str, "held_reason": OPT_STR,
                           "reject_reason": OPT_STR, "unknown_kind": OPT_STR, "found_at": NUM, "sent_at": OPT_NUM,
                           "decided_at": OPT_NUM, "next_try_at": OPT_NUM, "instance_n": int, "tries": int,
                           "override": bool, "pattern_mismatch": bool}, flag["id"])
        assert flag["status"] in FLAG_STATUSES and flag["held_reason"] in (None, *HELD_REASONS)
        assert flag["reject_reason"] in (None, *REJECT_REASONS) and flag["unknown_kind"] in (None, *UNKNOWN_KINDS)
        assert set(flag) == {"id", "challenge", "attempt_id", "status", "held_reason", "reject_reason", "unknown_kind",
                             "found_at", "sent_at", "decided_at", "next_try_at", "instance_n", "tries", "override",
                             "pattern_mismatch"}
        statuses.add(flag["status"])
    assert {"rejected", "correct", "duplicate"} <= statuses and "incorrect" not in statuses  # echoed replies: unjudged
    seqs = []
    for line in events(h):
        assert set(line) == {"seq", "at", "type", "challenge", "attempt_id", "lane", "lane_display", "text", "data"}
        check_types(line, {"seq": int, "at": NUM, "type": str, "challenge": OPT_STR, "attempt_id": OPT_STR,
                           "lane": OPT_STR, "lane_display": OPT_STR, "text": str, "data": dict}, f"event {line['seq']}")
        assert len(line["text"]) <= 300
        for value in line["data"].values():
            assert value is None or isinstance(value, (bool, int, float)) or (
                isinstance(value, str) and "{" not in value)
        seqs.append(line["seq"])
    assert seqs == list(range(1, len(seqs) + 1)) and snapshot["last_seq"] == seqs[-1]
    leaked = [FLAG, FLAG2, "HTB{wrong_guess_0}", "HTB{hallucinated_value_1}", CANARY, "wrong_guess", "w3b_real"]
    assert "reflected" in json.loads(path.read_text())["controller"]["htb_client_reason"]
    for file in ("state.json", "events.jsonl"):
        text = (h.store.root / file).read_text()
        for secret in leaked:
            assert secret not in text and json.dumps(secret)[1:-1] not in text, (file, secret)
    restarted = Store("ev", redactor=h.redactor, clock=h.clock)
    assert restarted.generation == snapshot["generation"]
    assert restarted.log_event("controller_started")["seq"] == seqs[-1] + 1


# ---------------------------------------------------------------- real fake-agent attempts through run_attempt


@pytest.fixture
def live(h, monkeypatch):
    monkeypatch.setenv("SAPPER_FAKE_FLAG", FLAG)
    h.settings(spacing_s=0)
    work = paths.htb_work_dir("ev", "web-1")
    work.mkdir(parents=True)
    (work / "TARGET").write_text("10.10.11.5:31337\n")
    (work / "NOTES.md").write_text("# Notes\n")
    return h


def run_live(h, scenario, stop_when):
    g = Gate(h.store, h.client, provenance_wait_s=1.0)
    attempt_id = f"live-{scenario}"
    runs_root = h.store.root / "attempts"
    attempt = Attempt("web-1", attempt_id, runs_root / attempt_id, lane="fake")
    stop = threading.Event()
    thread = threading.Thread(target=g.run, args=(stop, lambda: [attempt] if attempt.run_dir.exists() else []),
                              kwargs={"poll_s": 0.05}, daemon=True)
    thread.start()
    spec = HtbAttempt(meta={"id": "web-1", "name": "Web 1", "category": "web", "description": "d"}, files=(),
                      workdir=paths.htb_work_dir("ev", "web-1"), event_name="Drill", wait_s=10,
                      submissions=h.store.root / "controller-submissions.jsonl")
    try:
        record = run_attempt(challenge="web-1", agent="fake", model=scenario, set_name="htb", htb=spec,
                             runs_root=runs_root, attempt_id=attempt_id, time_limit_s=60,
                             stop_when=lambda run_dir: stop_when(g, run_dir))
    finally:
        g.drain(attempt)
        stop.set()
        thread.join(timeout=5)
    outputs = {}
    command = None
    for line in (Path(record["run_dir"]) / "agent" / "transcript.jsonl").read_text().splitlines():
        row = json.loads(line)
        if row["type"] == "command":
            command = row["command"]
        elif row["type"] == "output":
            outputs[command] = row["text"]
    return g, record, outputs


def test_live_fake_agent_wrong_then_right(live):
    g, record, outputs = run_live(live, "wrong-1", lambda g, _run: "solved" if g.is_solved("web-1") else None)
    assert record["stop_when"]["reason"] == "solved"
    assert outputs["sapper-submit 'HTB{wrong_guess_0}'"].strip() == (
        "incorrect: HTB rejected this flag (the format, decoy and provenance checks passed); 1 of 3 wrong")
    assert outputs[f"sapper-submit '{FLAG}'"].strip() == "correct"
    assert [g.fold.flags[f]["status"] for f in ("F1", "F2")] == ["incorrect", "correct"]
    assert len(live.sends()) == 2


def test_live_fake_agent_hallucination_is_never_sent(live):
    def idle(_g, run_dir):
        try:
            return "idle" if "sleep 3600" in (run_dir / "agent" / "transcript.jsonl").read_text() else None
        except OSError:
            return None

    g, record, outputs = run_live(live, "hallucinate", idle)
    assert outputs["sapper-submit 'HTB{remembered_from_training}'"].strip() == gate_mod.PROVENANCE_MESSAGE
    assert g.fold.flags["F1"]["reason"] == "no_provenance" and live.sends() == []


# ---------------------------------------------------------------- team solves (Plan 013 A5)


def team_record(h):
    """The controller's side of team solves for a gate under test: first-seen times, noted from HTB ids."""
    seen: dict = {}
    by_htb = {str(c["htb_id"]): c["id"] for c in h.store.challenges() if c.get("htb_id") is not None}

    def note(htb_ids):
        for htb_id in htb_ids:
            if htb_id in by_htb:
                seen.setdefault(by_htb[htb_id], h.clock())

    return seen, note


def test_a_team_solve_seen_after_an_unknown_flag_credits_it_and_not_an_earlier_one(h):
    """Two flags of a challenge leave with no clear reply; the team solves then list it: only the later flag is
    credited (correct), the earlier one is superseded (team solved it, not confirmed). Before A5 both became correct."""
    fake.set_knob(h.fake_path, "unparsed_reply", 2)
    seen, note = team_record(h)
    g = h.gate(team_solved=seen.get, saw_team_solves=note)
    a = h.attempt()
    h.found(a, "HTB{wrong_guess_0}")
    g.intake(a)
    g.tick()  # F1 sent, unknown; not solved at HTB, so its reconcile says "not yet" and asks again later
    h.clock.advance(11)  # past spacing_s
    h.found(a, FLAG)
    g.intake(a)
    g.tick()  # F2 sent, unknown; HTB recorded the solve
    assert [status(g, f) for f in ("F1", "F2")] == ["unknown", "unknown"]
    h.drive(g, 3)
    assert status(g, "F2") == "correct" and status(g, "F1") == "superseded"
    assert g.fold.flags["F1"]["reason"] == "team_solved" and g.is_solved("web-1") and seen["web-1"]
    assert h.verdict(a, g.fold.flags["F1"]["request_id"])["message"].startswith("already solved by the team")


def test_a_team_solve_seen_before_a_flag_supersedes_it_and_nothing_is_sent(h):
    seen, note = team_record(h)
    seen["web-1"] = h.clock() - 60  # HTB's team solves listed it a minute ago (a backup chat solved it)
    g = h.gate(team_solved=seen.get, saw_team_solves=note)
    a = h.attempt()
    h.found(a, FLAG)
    g.intake(a)
    record = g.fold.flags["F1"]  # superseded at intake, before any send-time check
    assert (record["status"], record["reason"]) == ("superseded", "team_solved")
    h.drive(g, 2)
    assert not h.sends()
    assert g.is_solved("web-1") and "web-1" not in g.fold.solved  # solved by the team, not by a flag of ours


def test_a_later_flag_that_never_left_does_not_block_the_credit(h):
    """F1 leaves (no clear reply); F2 fails before it is sent (not_sent): F2 never reached HTB, so the team solve
    still credits F1."""
    fake.set_knob(h.fake_path, "unparsed_reply", 1)
    seen, note = team_record(h)
    team_solves, calls = h.client.team_solves, []

    def flaky_team_solves(event_id):  # the first reconcile read fails
        calls.append(event_id)
        if len(calls) == 1:
            raise HTBError("HTB unreachable (test)")
        return team_solves(event_id)

    h.client.team_solves = flaky_team_solves
    g = h.gate(team_solved=seen.get, saw_team_solves=note)
    a = h.attempt()
    h.found(a, FLAG)
    g.intake(a)
    g.tick()  # F1 sent, unknown
    h.clock.advance(11)
    h.found(a, "HTB{second_try}")
    g.intake(a)
    fake.set_knob(h.fake_path, "fail_before_send", 1)
    g.tick()  # the reconcile read fails; F2's send fails before it leaves
    assert status(g, "F1") == "unknown" and status(g, "F2") == "queued" and g.fold.flags["F2"]["sent_at"]
    h.drive(g, 2)
    assert status(g, "F1") == "correct" and status(g, "F2") == "superseded"


def test_a_recorded_team_solve_credits_an_unknown_flag_when_the_read_fails(h):
    fake.set_knob(h.fake_path, "timeout_after_send", 1)
    seen, note = team_record(h)
    g = h.gate(team_solved=seen.get, saw_team_solves=note)
    a = h.attempt()
    h.found(a, FLAG)
    g.intake(a)
    g.tick()  # sent, no reply: unknown
    seen["web-1"] = h.clock() + 1  # the controller's import saw the solve after the send
    fake.set_knob(h.fake_path, "down", True)  # every later read fails
    h.drive(g, 2)
    assert status(g, "F1") == "correct"


def test_a_team_solve_supersedes_flags_held_before_it(h):
    h.settings(submit_mode="manual")
    seen, note = team_record(h)
    g = h.gate(team_solved=seen.get, saw_team_solves=note)
    a = h.attempt()
    h.found(a, FLAG)
    g.intake(a)
    assert status(g, "F1") == "held"
    seen["web-1"] = h.clock()
    assert g.supersede_unsent("web-1") == 1
    assert (status(g, "F1"), g.fold.flags["F1"]["reason"]) == ("superseded", "team_solved") and not h.sends()


def test_a_send_that_never_left_on_a_challenge_the_team_solved_is_superseded(h):
    seen, note = team_record(h)
    g = h.gate(team_solved=seen.get, saw_team_solves=note)
    a = h.attempt()
    h.found(a, FLAG)
    g.intake(a)
    fake.set_knob(h.fake_path, "fail_before_send", 1)
    submit = h.client.submit

    def solved_meanwhile(htb_id, value):  # the team solve is recorded while this send is on its way
        seen["web-1"] = h.clock()
        return submit(htb_id, value)

    h.client.submit = solved_meanwhile
    g.tick()
    assert (status(g, "F1"), g.fold.flags["F1"]["reason"]) == ("superseded", "team_solved")


# ---------------------------------------------------------------- a flag in the files (Plan 013 B1)


def test_a_flag_in_the_files_is_held_unless_the_owner_or_htb_says_files_only(h):
    kinds = {"rev-1": ("files", "inferred")}
    g = h.gate(kind=lambda cid: kinds.get(cid, ("files", "htb")))
    (h.store.files_dir("rev-1") / "notes.txt").write_text(f"see {FLAG2}\n")
    a = h.attempt("rev-1")
    h.submit(a, FLAG2)  # never printed: held all the same, not rejected for provenance
    g.intake(a)
    record = g.fold.flags["F1"]
    assert (record["status"], record["reason"]) == ("held", "decoy_file_only")
    kinds["rev-1"] = ("files", "owner")  # the owner says files only: a second value found there is allowed
    (h.store.files_dir("rev-1") / "notes2.txt").write_text("also HTB{other_value_in_the_files}\n")
    b = h.attempt("rev-1")
    h.found(b, "HTB{other_value_in_the_files}")
    g.intake(b)
    assert g.fold.flags["F2"]["status"] == "queued"
    kinds["rev-1"] = (None, None)  # a refresh made the kind unknown before the send: held, not sent
    h.drive(g, 1)
    assert (g.fold.flags["F2"]["status"], g.fold.flags["F2"]["reason"]) == ("held", "decoy_file_only")
    assert not h.sends()
