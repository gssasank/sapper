"""The HTB controller's files and settings (Plan 008, PR B1): ids, the event folder, safe reads and writes in
worker-writable folders, htb.toml and its overrides. Offline; nothing here talks to HTB."""

import json
import os
import stat
import threading

import pytest

from sapper import evaluate, paths, prompt
from sapper.htb import config, state
from sapper.htb.redact import Redactor
from sapper.htb.state import Store, read_new_lines, write_in_dir, write_target


@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    return tmp_path / "data"


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


# ---------------------------------------------------------------- ids, folder, files


@pytest.mark.parametrize("bad", ["", "Web-1", "-web", "web_1", "a/b", "..", "a" * 41, "web 1", "wéb"])
def test_bad_ids_are_refused(data, bad):
    with pytest.raises(ValueError):
        state.check_id(bad)
    with pytest.raises(ValueError):
        Store(bad)
    store = Store("ev")
    with pytest.raises(ValueError):
        store.add_challenge(bad, category="web")


def test_event_folder_modes_and_fixed_event_id(data):
    store = Store("ev", name="Drill", htb_event_id=42)
    assert store.root == paths.htb_dir("ev") and mode(store.root) == 0o700
    assert json.loads((store.root / "event.json").read_text())["htb_event_id"] == 42
    assert Store("ev").event["name"] == "Drill"  # reopened as it is
    with pytest.raises(ValueError, match="fixed"):
        Store("ev", htb_event_id=43)
    store.append_ledger("attempt_started", attempt_id="a1", challenge="web-1")
    store.append_flag({"flag_id": "F1", "challenge": "web-1", "status": "queued", "value": "x"})
    store.log_event("command", text="hello")
    store.write_snapshot({})
    config.update_overrides(store, {"spacing_s": 5})
    store.add_challenge("web-1", category="web")
    for path in store.root.rglob("*"):
        assert mode(path) == (0o700 if path.is_dir() else 0o600), path


def test_add_challenge_copies_regular_files_only_with_safe_names(data, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "my file (1).txt").write_text("one\n")
    (src / ".hidden").write_text("two\n")
    (src / "link").symlink_to(src / "my file (1).txt")
    os.mkfifo(src / "fifo")
    (src / "dir").mkdir()
    store = Store("ev")
    record = store.add_challenge("web-1", category="web", name="Web 1", htb_id=101, source="htb", has_container=True,
                                 points=100, solves=3, files=[src / "my file (1).txt", src / ".hidden"])
    assert record["files"] == ["hidden", "my_file__1_.txt"] and record["source"] == "htb"
    copy = store.files_dir("web-1") / "my_file__1_.txt"
    assert copy.read_text() == "one\n" and not copy.is_symlink() and mode(copy) == 0o600
    assert os.stat(copy).st_ino != os.stat(src / "my file (1).txt").st_ino
    (src / "my file (1).txt").write_text("changed\n")
    assert copy.read_text() == "one\n"
    assert store.challenge("web-1") == record and [c["id"] for c in store.challenges()] == ["web-1"]
    for bad in ("link", "fifo", "dir"):
        with pytest.raises(ValueError):
            store.add_challenge(f"x-{bad}", category="web", files=[src / bad])
    with pytest.raises(ValueError, match="exists"):
        store.add_challenge("web-1", category="web")
    with pytest.raises(ValueError):
        store.add_challenge("bad-source", category="web", source="worker")
    assert store.update_challenge("web-1", solves=9)["solves"] == 9


def test_jsonl_append_survives_a_torn_line_and_concurrent_writers(data):
    store = Store("ev")
    path = store.root / "ledger.jsonl"
    store.append_ledger("one")
    with open(path, "ab") as handle:
        handle.write(b'{"type": "torn"')  # a crash mid-write
    store.append_ledger("two")
    threads = [threading.Thread(target=lambda i=i: [store.append_ledger("t", i=i, j=j) for j in range(20)])
               for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    lines = store.read_ledger()
    assert [x["type"] for x in lines[:2]] == ["one", "two"] and len(lines) == 82


def test_instances_are_folded_from_the_ledger(data):
    store = Store("ev")
    assert store.current_instance("web-1") == 1
    store.set_instance("web-1", 2, "10.10.11.5:31337")
    store.set_instance("pwn-1", 5)
    assert store.current_instance("web-1") == 2 and store.current_instance("pwn-1") == 5


# ---------------------------------------------------------------- safe reads


def test_read_new_lines_returns_complete_lines_and_offsets(tmp_path):
    path = tmp_path / "c.jsonl"
    path.write_bytes(b'{"a": 1}\n{"b": 2}\n{"half')
    lines, offset = read_new_lines(path, 0)
    assert lines == [b'{"a": 1}', b'{"b": 2}'] and offset == 18
    assert read_new_lines(path, offset) == ([], offset)  # the half-written line waits
    with open(path, "ab") as handle:
        handle.write(b'": 3}\n')
    assert read_new_lines(path, offset) == ([b'{"half": 3}'], path.stat().st_size)


def test_read_new_lines_skips_oversize_lines(tmp_path):
    path = tmp_path / "c.jsonl"
    path.write_bytes(b"x" * 600 + b"\n" + b"ok\n" + b"y" * 100_000 + b"\n" + b"after\n")
    seen, offset = [], 0
    for _ in range(10):
        lines, offset = read_new_lines(path, offset)
        seen += lines
    assert seen == [b"ok", b"after"] and offset == path.stat().st_size


def test_read_new_lines_never_follows_links_or_blocks_on_fifos(tmp_path):
    hidden = tmp_path / "hidden.jsonl"
    hidden.write_bytes(b'{"secret": 1}\n')
    link = tmp_path / "link.jsonl"
    link.symlink_to(hidden)
    assert read_new_lines(link, 0) == ([], 0)
    run = tmp_path / "run"
    run.mkdir()
    (run / "htb").symlink_to(tmp_path)  # a planted folder link
    assert read_new_lines(run / "htb" / "hidden.jsonl", 0) == ([], 0)
    fifo = tmp_path / "fifo.jsonl"
    os.mkfifo(fifo)
    result = {}
    thread = threading.Thread(target=lambda: result.setdefault("r", read_new_lines(fifo, 0)), daemon=True)
    thread.start()
    thread.join(timeout=5)
    assert result.get("r") == ([], 0)
    assert read_new_lines(tmp_path / "missing", 7) == ([], 7)
    folder = tmp_path / "dir.jsonl"
    folder.mkdir()
    assert read_new_lines(folder, 0) == ([], 0)


def test_a_truncated_file_is_not_reread_until_it_grows_past_the_offset(tmp_path):
    path = tmp_path / "c.jsonl"
    path.write_bytes(b"one\ntwo\n")
    _, offset = read_new_lines(path, 0)
    path.write_bytes(b"x\n")  # rewritten shorter
    assert read_new_lines(path, offset) == ([], offset)
    path.write_bytes(b"x\nyyyyyy\nthree\n")  # longer again: reading resumes at the old offset, mid-line skipped
    assert read_new_lines(path, offset) == ([b"three"], path.stat().st_size)


# ---------------------------------------------------------------- safe writes


def test_write_in_dir_replaces_a_planted_link_and_ignores_planted_temp_names(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    hidden = tmp_path / "hidden"
    hidden.write_text("secret\n")
    (work / "verdicts.json").symlink_to(hidden)
    (work / ".verdicts.json.tmp").symlink_to(hidden)  # the fixed temp name runner.write_json_atomic would use
    write_in_dir(work, "verdicts.json", b"{}\n")
    assert hidden.read_text() == "secret\n"
    assert not (work / "verdicts.json").is_symlink() and (work / "verdicts.json").read_text() == "{}\n"
    assert mode(work / "verdicts.json") == 0o600
    assert (work / ".verdicts.json.tmp").is_symlink()
    assert sorted(p.name for p in work.iterdir()) == [".verdicts.json.tmp", "verdicts.json"]  # no temp left behind
    (work / "TARGET").symlink_to(hidden)
    write_target(work, " 10.10.11.5:31337 ")
    assert hidden.read_text() == "secret\n" and (work / "TARGET").read_text() == "10.10.11.5:31337\n"


def test_write_in_dir_refuses_a_linked_folder(tmp_path):
    real = tmp_path / "hidden-dir"
    real.mkdir()
    run = tmp_path / "run"
    run.mkdir()
    (run / "htb").symlink_to(real)
    with pytest.raises(OSError):
        write_in_dir(run / "htb", "verdicts.json", b"{}")
    assert list(real.iterdir()) == []
    with pytest.raises(ValueError):
        write_in_dir(run, "../escape", b"x")


# ---------------------------------------------------------------- settings


def test_htb_toml_defaults_lanes_and_kits():
    settings = config.load()
    assert (settings.submit_mode, settings.auto_failover, settings.auto_resume) == ("auto", True, True)
    assert settings.flag_regex == r"^HTB\{[^\s{}]{1,200}\}$"
    assert (settings.spacing_s, settings.wait_s, settings.wrong_cap, settings.wrong_ceiling,
            settings.candidates_per_attempt) == (10, 25, 3, 5, 10)
    assert vars(settings.queue) == {"enabled": True, "time_box_s": 2700, "max_turns_per_challenge": 6,
                                    "solves_refresh_s": 600, "auto_import": True,
                                    "box_s": {"easy": 2700, "medium": 5400, "hard": 7200, "insane": 10800},
                                    "extend_s": 1800, "progress_window_s": 900, "max_extensions": 2,
                                    "default_difficulty": "medium",
                                    "difficulty_points": {"easy": 300, "medium": 600, "hard": 900},
                                    "difficulty_solves": {"easy": 50, "medium": 15, "hard": 1}, "helpers": True,
                                    "helpers_off": (), "continue_min_left_s": 300, "max_continues": 2,
                                    "container_poll_s": 3.0, "container_ready_s": 120, "preflight": True,
                                    "prepare_next": True, "start_paused": True, "import_s": 60,
                                    "block_failover": "switch"}
    assert settings.context_for("Drill") == prompt.htb_context("Drill")
    lanes = evaluate.load_lanes(config.HTB_FILE)
    assert list(lanes) == ["mythos-medium", "mythos-low", "sol-cyber-high-fast", "flash-max", "sol-cyber-xhigh-fast",
                           "mythos-high", "mythos-xhigh", "sol-cyber-high", "sol-cyber-xhigh"]
    assert lanes["mythos-xhigh"]["effort"] == "xhigh" and settings.display("mythos-xhigh") == "cc1-xhigh"
    for name, effort in (("sol-cyber-high", "high"), ("sol-cyber-xhigh", "xhigh")):  # no fast mode on these
        assert lanes[name]["effort"] == effort and "SAPPER_CODEX_SERVICE_TIER" not in lanes[name]["env"]
        assert settings.display(name) == f"sol-{effort}-normal"
    reference = evaluate.load_lanes()
    for name in ("mythos-medium", "flash-max", "sol-cyber-high-fast"):
        for key in ("agent", "model", "effort"):
            assert lanes[name][key] == reference[name][key]
    assert lanes["sol-cyber-high-fast"]["env"] == {**reference["sol-cyber-high-fast"]["env"], "SAPPER_CODEX_APPS": "off"}
    assert lanes["mythos-low"]["effort"] == "low" and lanes["mythos-low"]["model"] == "claude-mythos-5-2"
    assert settings.chain_for("pwn") == ("sol-cyber-high-fast", "flash-max")
    for category in ("rev", "crypto", "web", "forensics", "misc"):
        assert settings.chain_for(category) == ("mythos-medium", "sol-cyber-high-fast", "flash-max")
    assert settings.chain_for("blockchain") == ()
    pwn = settings.kit_for("pwn", "codex")
    assert pwn["kit"] == "K2" and pwn["card_only"] is False and pwn["kit_options"]["eager_mcp"] is True
    assert "`dbg BINARY" not in pwn["card_override"] and "2. `libc-db" in pwn["card_override"] and "{mcp_names}" not in pwn["card_override"]
    assert "`mcp__pwndbg` namespace" in pwn["card_override"]
    assert pwn["kit_options"]["mcp_instructions"].startswith("Live gdb+pwndbg session")
    assert "mcp__pwndbg__load_executable" in settings.kit_for("pwn", "deepseek")["card_override"]
    assert settings.kit_for("rev", "claude") == {"kit": "K1", "card_only": True, "card_override": None, "kit_options": {}}
    assert settings.kit_for("crypto", "claude")["card_only"] is True
    assert settings.kit_for("crypto", "codex") == {"kit": "K3", "card_only": False, "card_override": None,
                                                   "kit_options": {}}
    assert settings.kit_for("web", "claude") == settings.kit_for("misc", "codex") == {}


@pytest.mark.parametrize("overrides, problem", [
    ({"nonsense": 1}, "cannot be changed"),
    ({"lane": []}, "cannot be changed"),
    ({"chain.crypto": ["no-such-lane"]}, "unknown lanes"),
    ({"flag_regex": "HTB{("}, "does not compile"),
    ({"submit_mode": "yolo"}, "submit_mode"),
    ({"spacing_s": "10"}, "expected float"),
    ({"spacing_s": float("nan")}, "finite"),
    ({"wait_s": float("inf")}, "finite"),
    ({"ends_at": float("-inf")}, "finite"),
    ({"wrong_ceiling": 2}, "wrong_ceiling"),
    ({"queue.time_box_s": 0}, "positive"),
    ({"queue.nope": 1}, "cannot be changed"),
    ({"queue.box_s": {"hard": float("nan")}}, "expected int"),
    ({"queue.box_s": {"hard": float("inf")}}, "expected int"),
    ({"queue.box_s": {"hard": 0}}, "at least 1 second"),
    ({"queue.box_s": {"expert": 600}}, "unknown difficulties"),
    ({"queue.box_s": [600]}, "table of difficulty"),
    ({"queue.difficulty_points": {"easy": -1}}, "negative"),
    ({"queue.difficulty_points": {"easy": 500, "medium": 100}}, "must rise"),
    ({"queue.difficulty_solves": {"easy": 1, "hard": 50}}, "fall"),
    ({"queue.difficulty_solves": {"very easy": 1}}, "unknown difficulties"),
    ({"queue.extend_s": 0}, "positive"),
    ({"queue.extend_s": 1.5}, "expected int"),
    ({"queue.progress_window_s": -5}, "positive"),
    ({"queue.max_extensions": -1}, "max_extensions"),
    ({"queue.default_difficulty": "expert"}, "default_difficulty"),
    ({"queue.parallel_pwn": "yes"}, "expected bool"),
    ({"queue.max_continues": -1}, "must not be negative"),
    ({"queue.continue_min_left_s": -1}, "must not be negative"),
    ({"queue.max_continues": 1.5}, "expected int"),
    ({"queue.max_continues": "2"}, "expected int"),
    ({"queue.max_continues": True}, "expected int"),
    ({"queue.continue_min_left_s": 300.0}, "expected int"),
    ({"queue.continue_min_left_s": float("nan")}, "expected int"),
    ({"queue.continue_min_left_s": float("inf")}, "expected int"),
    ({"queue.max_continues": float("inf")}, "expected int"),
])
def test_bad_overrides_are_refused(overrides, problem):
    with pytest.raises(config.ConfigError, match=problem):
        config.load(overrides=overrides)


def test_difficulty_resolution_and_box_per_difficulty():
    queue = config.load().queue
    resolve = config.resolve_difficulty
    for word, value in (("Very Easy", "easy"), ("easy", "easy"), ("MEDIUM", "medium"), ("Hard", "hard"),
                        (" Insane ", "insane"), ("very_easy", "easy")):
        assert config.normalise_difficulty(word) == value
    assert config.normalise_difficulty("Expert") is None and config.normalise_difficulty(None) is None
    assert resolve(queue, "Hard", 100, 99) == ("hard", "htb")              # HTB's field first
    assert resolve(queue, "Expert", 100, 99) == ("easy", "points")         # an unknown word: points decide
    assert resolve(queue, None, 650, 99) == ("hard", "points")
    assert resolve(queue, None, 1000, 99) == ("easy", "solves")            # above every points bound: solves
    assert resolve(queue, None, None, 20) == ("medium", "solves")
    assert resolve(queue, None, None, 3) == ("hard", "solves")
    assert resolve(queue, None, None, 0) == ("medium", "default")          # no solves yet says nothing
    assert resolve(queue, None, True, None) == ("medium", "default")       # not a number
    assert [queue.box_for(d) for d in config.DIFFICULTIES] == [2700, 5400, 7200, 10800]
    fallback = config.load(overrides={"queue.box_s": {"insane": 9000}, "queue.time_box_s": 1234}).queue
    assert (fallback.box_for("insane"), fallback.box_for("easy"), fallback.box_for(None)) == (9000, 1234, 1234)


def test_continue_settings_take_zero_and_change_through_overrides():
    queue = config.load(overrides={"queue.max_continues": 0, "queue.continue_min_left_s": 0}).queue
    assert (queue.max_continues, queue.continue_min_left_s) == (0, 0)
    queue = config.load(overrides={"queue.max_continues": 5, "queue.continue_min_left_s": 60}).queue
    assert (queue.max_continues, queue.continue_min_left_s) == (5, 60)


def test_queue_keys_may_be_left_out_for_the_old_fixed_box(tmp_path):
    text = config.HTB_FILE.read_text()
    start, end = text.index("# The base box of one turn"), text.index("continue_min_left_s = ")
    path = tmp_path / "htb.toml"
    path.write_text(text[:start] + text[text.index("\n", end) + 1:])
    assert "max_continues" not in path.read_text().split("[[lane]]")[0]
    queue = config.load(path).queue
    assert (queue.box_s, queue.max_extensions, queue.helpers, queue.default_difficulty) == ({}, 0, False, "medium")
    assert (queue.max_continues, queue.continue_min_left_s) == (0, 300)  # absent: no continue, as before
    assert queue.box_for("insane") == queue.time_box_s == 2700


def test_bad_files_are_refused(tmp_path):
    text = config.HTB_FILE.read_text()
    for broken, problem in [("surprise = 1\n" + text, "unknown keys"),
                            (text + "\n[kit.web]\nkit = \"K9\"\n", "no kit"),
                            (text + "\n[kit.misc]\ncard_only = true\n", "no kit named"),
                            (text.replace('spacing_s = 10 ', '# '), "spacing_s is missing")]:
        path = tmp_path / "htb.toml"
        path.write_text(broken)
        with pytest.raises(config.ConfigError, match=problem):
            config.load(path)


def test_display_names_explicit_derived_and_resolved():
    settings = config.load()
    assert settings.displays == {"mythos-medium": "cc1-medium", "mythos-low": "cc1-low",
                                 "sol-cyber-high-fast": "sol-high-fast", "flash-max": "flash-max",
                                 "sol-cyber-xhigh-fast": "sol-xhigh-fast", "mythos-high": "cc1-high",
                                 "mythos-xhigh": "cc1-xhigh", "sol-cyber-high": "sol-high-normal",
                                 "sol-cyber-xhigh": "sol-xhigh-normal"}
    for name, lane in settings.lanes.items():  # the file's names follow the derived scheme
        assert config.derive_display(name, lane) == settings.displays[name], name
    assert settings.lanes["sol-cyber-xhigh-fast"]["env"] == settings.lanes["sol-cyber-high-fast"]["env"]
    efforts = (settings.lanes["sol-cyber-xhigh-fast"]["effort"], settings.lanes["mythos-high"]["effort"])
    assert efforts == ("xhigh", "high")
    assert not any("sol-cyber-xhigh-fast" in c or "mythos-high" in c for c in settings.chain.values())  # fallbacks only
    derived = [("opus-high", {"agent": "claude", "model": "claude-opus-5-5", "effort": "high"}, "cc2-high"),
               ("x", {"agent": "codex", "model": "gpt-6-sol", "effort": "medium", "env": {}}, "sol-medium-normal"),
               ("y", {"agent": "codex", "model": "gpt-6-sol", "effort": "max",
                      "env": {"SAPPER_CODEX_SERVICE_TIER": "priority"}}, "sol-max-fast"),
               ("z", {"agent": "deepseek", "model": "deepseek-flash", "effort": "max"}, "flash-max"),
               ("gpt-daybreak-cyber-high", {"agent": "codex", "model": "gpt-daybreak-blue-latest", "effort": "high",
                                            "env": {}}, "daybreak-high"),
               ("claude", {"agent": "fake", "model": "idle"}, "lane"),
               ("finish", {"agent": "codex", "model": "finish-unsolved", "env": {}}, "finish")]
    for name, lane, expected in derived:
        assert config.derive_display(name, lane) == expected, name
    assert settings.resolve_lane("cc1-high") == settings.resolve_lane(" CC1-High ") == "mythos-high"
    assert settings.resolve_lane("sol-cyber-xhigh-fast") == "sol-cyber-xhigh-fast"
    with pytest.raises(config.ConfigError, match="lanes: cc1-medium, cc1-low, sol-high-fast, flash-max"):
        settings.resolve_lane("nope")
    with pytest.raises(config.ConfigError, match="no lane"):
        settings.resolve_lane(None)
    assert settings.display("gone-cyber-lane") == "gone-lane"  # a lane no longer in the file: scrubbed
    assert settings.public_names()["claude-mythos-5-2"] == "cc1" and settings.public_names()["gpt-6-sol"] == "sol"
    assert "flash-max" not in settings.public_names()  # its id is its display name
    shown = settings.as_dict()
    assert shown["chain"]["pwn"] == ["sol-high-fast", "flash-max"] and "cc1-high" in shown["lanes"]


def test_display_names_are_validated(tmp_path):
    text = config.HTB_FILE.read_text()
    path = tmp_path / "htb.toml"
    for old, new, problem in [('display = "cc1-low"', 'display = "mythos-low"', "must not contain"),
                              ('display = "cc1-low"', 'display = "CYBER"', "must not contain"),
                              ('display = "cc1-low"', 'display = "GPT-low"', "must not contain"),
                              ('display = "cc1-low"', 'display = "cc1-medium"', "same display name"),
                              ('display = "cc1-low"', 'display = "CC1-Medium"', "same display name"),
                              ('display = "cc1-low"', 'display = ""', "display must be"),
                              ('display = "cc1-low"', 'display = "two words"', "display must be"),
                              ('display = "cc1-low"', 'display = 3', "display must be"),
                              ('display = "cc1-low"\n', '', "same display name")]:  # derived: cc1-low ... clash below
        changed = text.replace(old, new, 1)
        if not new:  # without a display, mythos-low derives cc1-low: clash with a lane named so
            changed = changed.replace('display = "cc1-high"', 'display = "cc1-low"')
        path.write_text(changed)
        with pytest.raises(config.ConfigError, match=problem):
            config.load(path)



def test_a_display_name_never_names_another_lane(tmp_path):
    """Ignoring case, a display is never another lane's id and two ids never differ only in case (a lane's display
    may be its own id: flash-max), so selecting a lane by a name the settings show always means one lane."""
    text = config.HTB_FILE.read_text()
    path = tmp_path / "htb.toml"
    for old, new, problem in [('display = "cc1-low"', 'display = "Flash-Max"', "is the id of lane 'flash-max'"),
                              ('name = "mythos-high"', 'name = "MYTHOS-medium"', "differ only in case")]:
        path.write_text(text.replace(old, new, 1))
        with pytest.raises(config.ConfigError, match=problem):
            config.load(path)
    assert config.load().displays["flash-max"] == "flash-max"

def test_chain_difficulty_names_known_difficulties_and_lanes(tmp_path):
    text = config.HTB_FILE.read_text()
    path = tmp_path / "htb.toml"
    for old, new, problem in [("[chain_difficulty.pwn]\neasy", "[chain_difficulty.pwn]\nexpert",
                               r"chain_difficulty.pwn: expected a table of \['easy', 'medium', 'hard', 'insane'\]"),
                              ('insane = ["sol-cyber-xhigh-fast", "sol-cyber-high-fast"',
                               'insane = ["nope", "sol-cyber-high-fast"',
                               r"chain_difficulty.pwn.insane: unknown lanes \['nope'\]")]:
        assert text.count(old) == 1
        path.write_text(text.replace(old, new))
        with pytest.raises(config.ConfigError, match=problem):
            config.load(path)


def test_update_overrides_validates_then_writes(data):
    store = Store("ev")
    settings = config.update_overrides(store, {"chain.crypto": ["mythos-low", "flash-max"], "queue.time_box_s": 600,
                                               "submit_mode": "manual", "starts_at": 1800000000})
    assert settings.chain_for("crypto") == ("mythos-low", "flash-max") and settings.queue.time_box_s == 600
    assert store.settings is settings and settings.starts_at == 1800000000.0
    assert json.loads((store.root / "settings.json").read_text())["submit_mode"] == "manual"
    with pytest.raises(config.ConfigError):
        config.update_overrides(store, {"chain.crypto": ["nope"]})
    assert Store("ev").settings.chain_for("crypto") == ("mythos-low", "flash-max")  # nothing written on refusal
    assert config.update_overrides(store, {"submit_mode": None}).submit_mode == "auto"  # None removes an override


# ---------------------------------------------------------------- events


def test_event_lines_seq_generation_and_redaction(data):
    redactor = Redactor(["sapper-canary-token-0123456789", "HTB{secret_value_123}"])
    store = Store("ev", redactor=redactor)
    generation = store.generation
    first = store.log_event("flag_held", challenge="web-1", attempt_id="a1", lane="mythos-medium",
                            text="token sapper-canary-token-0123456789 flag HTB{secret_value_123} " + "x" * 400,
                            data={"flag_id": "F1", "n": 3, "ok": True, "value": "HTB{secret_value_123}",
                                  "bad key!": 1, "nested": {"a": 1}})
    assert first["seq"] == 2 and len(first["text"]) == 300
    assert first["data"] == {"flag_id": "F1", "n": 3, "ok": True}
    reopened = Store("ev", redactor=redactor)
    assert reopened.generation == generation
    assert reopened.log_event("command")["seq"] == 3
    text = (store.root / "events.jsonl").read_text()
    assert "canary" not in text and "secret_value" not in text
    lines = [json.loads(x) for x in text.splitlines()]
    assert lines[0]["type"] == "log_created" and lines[0]["data"] == {"generation": generation}
    assert [x["seq"] for x in lines] == [1, 2, 3]
    assert reopened.read_events(since_seq=1, limit=1)[0]["seq"] == 2
    assert reopened.read_events(challenge="web-1")[0]["type"] == "flag_held"


def test_a_difficulty_chain_can_be_changed_by_an_override_and_an_unknown_agent_is_refused(tmp_path):
    """Plan 013 A7: every shipped category has a difficulty table, so the day's lane choice must reach it."""
    settings = config.load(None, {"chain_difficulty.rev.easy": ["sol-cyber-high", "mythos-xhigh"]})
    assert settings.chain_for("rev", "easy") == ("sol-cyber-high", "mythos-xhigh")
    assert settings.chain_for("rev", "hard") == config.load().chain_for("rev", "hard")
    with pytest.raises(config.ConfigError, match="unknown lanes"):
        config.load(None, {"chain_difficulty.rev.easy": ["no-such-lane"]})
    with pytest.raises(config.ConfigError, match="cannot be changed"):
        config.load(None, {"chain_difficulty.rev.extreme": ["sol-cyber-high"]})
    typo = tmp_path / "typo.toml"
    typo.write_text(config.HTB_FILE.read_text().replace('agent = "codex"', 'agent = "codexx"', 1))
    with pytest.raises(config.ConfigError, match="agent must be one of"):
        config.load(typo)
