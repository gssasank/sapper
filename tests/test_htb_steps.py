"""The monitoring page's safe reads and live steps (Plan 009 §4.5, §4.11: test_safe_reads, test_steps_reader).
Offline; recorded vendor logs from tests/agents/fixtures, a trimmed DeepSeek transcript and a fake log built here."""

import json
import os
from pathlib import Path

import pytest

from sapper.htb import page, steps, view
from sapper.htb.steps import LineReader, Refused, StepReader, read_capped

FIXTURES = Path(__file__).parent / "agents" / "fixtures"
CLAUDE_ID = "20271115T090000Z-web-1-claude-ab12"
CODEX_ID = "20271115T090000Z-web-1-codex-ab12"
DEEPSEEK_ID = "20271115T090000Z-web-1-deepseek-ab12"
FAKE_ID = "20271115T090000Z-web-1-fake-ab12"


def agent_dir(root: Path, attempt_id: str) -> Path:
    folder = root / "attempts" / attempt_id / "agent"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def write(path: Path, lines, mode="w") -> None:
    with open(path, mode) as handle:
        for line in lines:
            handle.write((line if isinstance(line, str) else json.dumps(line)) + "\n")


def deepseek_lines(n: int, repeat: bool = True) -> list[dict]:
    out = []
    for i in range(n):
        call = {"t": 1.0, "method": "session.event", "payload": {"sessionId": "s1", "event": {
            "seq": 2 * i, "type": "tool/call", "time": 1_800_000_000_000 + i * 1000,
            "data": {"callId": f"call-{i}", "name": "bash", "arguments": json.dumps({"command": f"echo {i}"})}}}}
        out += [call, call] if repeat else [call]
        out.append({"t": 1.0, "method": "session.event", "payload": {"sessionId": "s1", "event": {
            "seq": 2 * i + 1, "type": "tool/result", "time": 1_800_000_000_500 + i * 1000,
            "data": {"message": {"toolCallId": f"call-{i}", "isError": i == 1}}}}})
    return out


def fake_lines(n: int) -> list[dict]:
    out = [{"time": 1_800_000_000.0, "type": "prompt", "text": "solve it"}]
    for i in range(n):
        out.append({"time": 1_800_000_001.0 + i, "type": "command", "command": f"ls {i}"})
        out.append({"time": 1_800_000_001.5 + i, "type": "output", "text": "x", "exit": 0 if i else 2})
    return out


# ---------------------------------------------------------------- safe reads

def test_safe_reads_refuse_links_fifos_folders_and_hard_links(tmp_path):
    root = tmp_path / "work"
    folder = root / "htb" / "ev" / "c1"
    folder.mkdir(parents=True)
    (tmp_path / "secret.txt").write_text("outside\n")
    notes = folder / "NOTES.md"
    parts = ("htb", "ev", "c1", "NOTES.md")

    notes.write_text("# fine\n")
    assert read_capped(root, parts, 1024) == (b"# fine\n", False)
    notes.unlink()
    notes.symlink_to(tmp_path / "secret.txt")
    with pytest.raises(Refused):
        read_capped(root, parts, 1024)
    notes.unlink()
    os.mkfifo(notes)
    with pytest.raises(Refused):  # a FIFO never blocks: opened O_NONBLOCK, refused by fstat
        read_capped(root, parts, 1024)
    notes.unlink()
    notes.mkdir()
    with pytest.raises(Refused):
        read_capped(root, parts, 1024)
    notes.rmdir()
    os.link(tmp_path / "secret.txt", notes)
    with pytest.raises(Refused):
        read_capped(root, parts, 1024)
    notes.unlink()
    with pytest.raises(FileNotFoundError):
        read_capped(root, parts, 1024)


def test_the_notes_reader_turns_a_refusal_into_a_message(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path))
    folder = tmp_path / "work" / "htb" / "ev" / "c1"
    folder.mkdir(parents=True)
    (tmp_path / "secret.txt").write_text("outside text\n")
    assert page.read_notes("ev", "c1") == {"text": None, "partial": False, "missing": True, "error": None}
    (folder / "NOTES.md").symlink_to(tmp_path / "secret.txt")
    result = page.read_notes("ev", "c1")
    assert result["text"] is None and result["error"].startswith("refused")
    (folder / "NOTES.md").unlink()
    (folder / "NOTES.md").write_text("n" * 100 + "\n" + "n" * (page.NOTES_CAP + 10))
    result = page.read_notes("ev", "c1")
    assert result["partial"] and result["text"] == "n" * 100 + "\n"  # only whole lines of a cut file


def test_notes_cut_at_the_cap_never_show_a_flag_prefix(tmp_path, monkeypatch):  # Sol r1 S4
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path))
    folder = tmp_path / "work" / "htb" / "ev" / "c1"
    folder.mkdir(parents=True)
    first = "a" * (page.NOTES_CAP - 21) + "\n"
    (folder / "NOTES.md").write_text(first + "see HTB{fake_canary_boundary_0042}\nmore\n")  # crosses the cap
    result = page.read_notes("ev", "c1")
    assert result["partial"] and result["text"] == first
    assert "fake_can" not in view.finish({"notes_md": result["text"]}, view.Masker())["notes_md"]


def test_safe_reads_refuse_a_replaced_or_linked_parent_folder(tmp_path):
    root = tmp_path / "ev"
    agent = agent_dir(root, CLAUDE_ID)
    write(agent / "claude.jsonl", ['{"type":"system"}'])
    parts = ("attempts", CLAUDE_ID, "agent", "claude.jsonl")
    assert read_capped(root, parts, 1024)[0].startswith(b'{"type"')
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    write(elsewhere / "claude.jsonl", ['{"type":"user"}'])
    agent.rename(tmp_path / "moved")
    agent.symlink_to(elsewhere)  # the agent folder replaced by a link
    with pytest.raises(Refused):
        read_capped(root, parts, 1024)
    attempt = root / "attempts" / CLAUDE_ID
    os.unlink(agent)
    attempt.rmdir()
    attempt.symlink_to(tmp_path / "moved")  # a link one level higher
    with pytest.raises(Refused):
        read_capped(root, ("attempts", CLAUDE_ID, "claude.jsonl"), 1024)
    with pytest.raises(Refused):
        read_capped(root, ("attempts", "..", "x"), 1024)
    linked_root = tmp_path / "linked-root"
    linked_root.symlink_to(root)  # the trusted root itself must not be a link either
    with pytest.raises(Refused):
        read_capped(linked_root, ("event.json",), 1024)
    reader = LineReader(root, parts)
    assert reader.poll() == ([], False) and reader.error == "refused"


def test_caps_hold(tmp_path):
    (tmp_path / "big").write_bytes(b"x" * 5000)
    data, partial = read_capped(tmp_path, ("big",), 1000)
    assert len(data) == 1000 and partial
    write(tmp_path / "log", [f"line {i}" for i in range(1000)])
    reader = LineReader(tmp_path, ("log",), chunk=256, cycle_cap=1024, total_cap=1 << 20)
    lines, _ = reader.poll()
    assert 0 < len(lines) < 1000 and reader.behind  # one call reads at most cycle_cap bytes
    total = len(lines)
    while reader.behind:
        total += len(reader.poll()[0])
    assert total == 1000
    huge = LineReader(tmp_path, ("log",), total_cap=2000)
    lines, _ = huge.poll()
    assert huge.partial and lines[-1][1] == b"line 999" and len(lines) < 400


# ---------------------------------------------------------------- the incremental reader

def test_line_reader_long_lines_torn_lines_truncation_and_replacement(tmp_path):
    path = tmp_path / "log"
    path.write_bytes(b"a\n" + b"y" * 3000 + b"\nb\nhalf")
    reader = LineReader(tmp_path, ("log",), chunk=1024)
    lines, restarted = reader.poll()
    assert [line for _, line in lines] == [b"a", b"b"] and not restarted  # the long line skipped, "half" waits
    with open(path, "ab") as handle:
        handle.write(b"-done\n")
    assert [line for _, line in reader.poll()[0]] == [b"half-done"]
    path.write_bytes(b"new\n")  # truncated and rewritten
    lines, restarted = reader.poll()
    assert restarted and [line for _, line in lines] == [b"new"]
    replacement = tmp_path / "log.new"
    replacement.write_bytes(b"first\nsecond\n")
    os.replace(replacement, path)  # another file under the same name (same size or larger)
    lines, restarted = reader.poll()
    assert restarted and [line for _, line in lines] == [b"first", b"second"]
    lines, _ = reader.poll(limit=3)
    assert lines == []


# ---------------------------------------------------------------- steps

def test_claude_recorded_logs(tmp_path):
    agent = agent_dir(tmp_path, CLAUDE_ID)
    write(agent / "claude.jsonl", (FIXTURES / "claude-normal.jsonl").read_text().splitlines())
    reader = StepReader(tmp_path, CLAUDE_ID)
    reader.poll(seen_at=2e9, live=False)
    result = reader.view()
    assert result["agent"] == "claude" and result["log"] == "claude.jsonl" and result["unavailable"] is None
    assert [s["text"] for s in result["steps"]] == ["cat numbers.txt", "cat words.txt",
                                                    "awk '{s+=$1} END {print s}' numbers.txt > answer.txt",
                                                    "cat answer.txt"]
    assert all(s["tool"] == "Bash" and s["status"] == "ok" and s["at"] is not None and not s["inferred"]
               and s["dur_s"] is not None and s["dur_s"] >= 0 for s in result["steps"])
    assert result["starts"] == 4
    reader.poll(seen_at=2e9, live=False)  # polling again counts nothing twice
    assert reader.view()["starts"] == 4 and len(reader.view()["steps"]) == 4
    for name in ("claude-timeout.jsonl", "claude-stopped.jsonl"):
        other = tmp_path / name
        aid = f"20271115T090000Z-c-{name.split('-')[1].split('.')[0]}-claude-ab12"
        write(agent_dir(other, aid) / "claude.jsonl", (FIXTURES / name).read_text().splitlines())
        r = StepReader(other, aid)
        r.poll(seen_at=2e9, live=False)
        statuses = [s["status"] for s in r.view()["steps"]]
        assert "err" in statuses and r.view()["starts"] == len(statuses)


def test_stream_event_lines_are_skipped_before_parsing(tmp_path, monkeypatch):
    agent = agent_dir(tmp_path, CLAUDE_ID)
    write(agent / "claude.jsonl", (FIXTURES / "claude-normal.jsonl").read_text().splitlines()
          + ['{"type":"stream_event", not json at all'])
    parsed = []
    original = steps.ClaudeParser.load

    def counting(line):
        parsed.append(line)
        return original(line)
    monkeypatch.setattr(steps.ClaudeParser, "load", staticmethod(counting))
    reader = StepReader(tmp_path, CLAUDE_ID)
    reader.poll(seen_at=2e9, live=False)
    assert not any(b"stream_event" in line[:30] for line in parsed)
    assert reader.view()["starts"] == 4


def test_codex_recorded_log_times_are_inferred_only_for_live_lines(tmp_path):
    agent = agent_dir(tmp_path, CODEX_ID)
    lines = (FIXTURES / "codex-normal.jsonl").read_text().splitlines()
    write(agent / "codex.jsonl", lines[:5])  # thread, turn, message, item_1 started and completed
    reader = StepReader(tmp_path, CODEX_ID)
    reader.poll(seen_at=1000.0, live=False)
    first = reader.view()["steps"]
    assert [s["text"] for s in first] == ["cat numbers.txt"] and first[0]["at"] is None  # already there: no time
    write(agent / "codex.jsonl", lines[5:6], mode="a")  # item_2 started, seen live
    reader.poll(seen_at=1010.0, live=False)
    write(agent / "codex.jsonl", lines[6:], mode="a")
    reader.poll(seen_at=1013.0, live=False)
    result = reader.view()["steps"]
    assert [s["text"] for s in result][:2] == ["cat numbers.txt", "cat words.txt"]
    assert result[1]["at"] == 1010.0 and result[1]["inferred"] and result[1]["dur_s"] == 3.0
    assert all(s["status"] == "ok" for s in result) and reader.view()["starts"] == 4
    assert result[2]["text"].startswith("awk")
    live = StepReader(tmp_path, CODEX_ID)  # an attempt that started after the page server: all lines are fresh
    live.poll(seen_at=5.0, live=True)
    assert all(s["at"] == 5.0 and s["inferred"] and s["dur_s"] is None for s in live.view()["steps"])


def test_deepseek_and_fake_transcripts_and_the_parser_follows_the_log(tmp_path):
    write(agent_dir(tmp_path, DEEPSEEK_ID) / "transcript.jsonl", deepseek_lines(3))
    reader = StepReader(tmp_path, DEEPSEEK_ID)
    reader.poll(seen_at=0.0, live=False)
    result = reader.view()
    assert result["starts"] == 3 and [s["status"] for s in result["steps"]] == ["ok", "err", "ok"]
    assert [s["text"] for s in result["steps"]] == ["echo 0", "echo 1", "echo 2"]
    assert result["steps"][0]["at"] == 1_800_000_000.0 and result["steps"][0]["dur_s"] == 0.5
    write(agent_dir(tmp_path, FAKE_ID) / "transcript.jsonl", fake_lines(2))
    fake = StepReader(tmp_path, FAKE_ID)
    fake.poll(seen_at=0.0, live=False)
    assert [(s["text"], s["status"]) for s in fake.view()["steps"]] == [("ls 0", "err"), ("ls 1", "ok")]
    assert all(s["id"].startswith("b") for s in fake.view()["steps"])
    # a fake adapter under a real agent's name writes transcript.jsonl: the log that exists decides
    write(agent_dir(tmp_path, CODEX_ID) / "transcript.jsonl", fake_lines(1))
    odd = StepReader(tmp_path, CODEX_ID)
    odd.poll(seen_at=0.0, live=False)
    assert odd.view()["log"] == "transcript.jsonl" and odd.view()["starts"] == 1
    missing = StepReader(tmp_path, "20271115T090000Z-web-1-claude-ffff")
    missing.poll(seen_at=0.0, live=False)
    assert missing.view()["unavailable"] == "no log yet" and missing.view()["steps"] == []
    with pytest.raises(ValueError):
        StepReader(tmp_path, "../etc")


def test_more_than_300_steps_split_polls_truncation_and_long_lines(tmp_path):
    agent = agent_dir(tmp_path, DEEPSEEK_ID)
    lines = deepseek_lines(350, repeat=False)
    write(agent / "transcript.jsonl", lines[:301])  # ends in the middle of a call/result pair
    reader = StepReader(tmp_path, DEEPSEEK_ID, chunk=4096)
    reader.poll(seen_at=0.0, live=False)
    write(agent / "transcript.jsonl", [json.dumps({"x": "z" * 9000})] + lines[301:], mode="a")  # a long line first
    reader.poll(seen_at=0.0, live=False)
    result = reader.view()
    assert len(result["steps"]) == 300 and result["starts"] == 350
    assert result["steps"][-1]["text"] == "echo 349" and result["steps"][0]["text"] == "echo 50"
    assert all(s["status"] != "running" for s in result["steps"])
    write(agent / "transcript.jsonl", deepseek_lines(2, repeat=False))  # truncated: the reader starts again
    reader.poll(seen_at=0.0, live=False)
    assert reader.view()["starts"] == 2 and len(reader.view()["steps"]) == 2


def test_an_ended_attempts_running_step_is_interrupted():
    state_row = {"id": "web-1", "name": "Web 1", "category": "web", "state": "idle", "attempt_id": CLAUDE_ID,
                 "last_end": "timeout"}
    info = {"agent": "claude", "log": "claude.jsonl", "starts": 1, "partial": False, "unavailable": None,
            "steps": [{"id": "t1", "at": 1.0, "inferred": False, "tool": "Bash", "text": "sleep 99",
                       "status": "running", "dur_s": None}]}
    model = view.Model(now=100.0, state={"schema": 1, "challenges": [state_row]}, steps={CLAUDE_ID: info})
    assert view.build_detail(model, "web-1")["steps"][0]["status"] == "interrupted"
    model.state["challenges"][0]["state"] = "running"
    assert view.build_detail(model, "web-1")["steps"][0]["status"] == "running"


def test_future_step_times_are_unknown():  # Sol r1 S5
    steps = [{"id": "t1", "at": 1000.0, "inferred": True, "tool": "Bash", "text": "a", "status": "ok", "dur_s": 3.0},
             {"id": "t2", "at": 50.0, "inferred": False, "tool": "Bash", "text": "b", "status": "ok", "dur_s": 80.0},
             {"id": "t3", "at": 60.0, "inferred": False, "tool": "Bash", "text": "c", "status": "ok", "dur_s": 5.0}]
    info = {"agent": "claude", "log": "claude.jsonl", "starts": 3, "partial": False, "unavailable": None,
            "steps": steps}
    challenge = {"id": "web-1", "name": "Web 1", "category": "web", "state": "running", "attempt_id": CLAUDE_ID}
    model = view.Model(now=100.0, state={"schema": 1, "challenges": [challenge]}, steps={CLAUDE_ID: info})
    for out in (view.build_detail(model, "web-1")["steps"], view.build_view(model)["running"]["steps"]):
        assert [(s["at"], s["dur_s"], s["inferred"]) for s in out] == [(None, None, False), (50.0, None, False),
                                                                        (60.0, 5.0, False)]
