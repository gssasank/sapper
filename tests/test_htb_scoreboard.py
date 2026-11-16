"""The scoreboard file for the monitoring page (Plan 008, R3/R3a): ``build`` on stub clients, and the controller's
loop on the fake HTB (sapper.htb.fake) with the fake agent. Offline; nothing here talks to HTB."""

import json
import os
import stat
import threading

import pytest

from sapper.htb import config, fake, scoreboard
from sapper.htb.client import HTBError, MappingMismatch, ScoreRow, Team, Unavailable
from sapper.htb.redact import Redactor
from sapper.htb.state import Store

from test_htb_controller import CANARY, EVENT, FLAG, env, wait_for  # noqa: F401  (env is a fixture)

KEYS = ["schema", "written_at", "fetched_at", "ok", "error", "last_ok_at", "refresh_s", "team_count", "our_team",
        "teams", "solves"]
TEAM_KEYS = ["rank", "id", "name", "points", "solves", "last_solve_at"]
SOLVE_KEYS = ["at", "team_id", "team_name", "challenge_id", "challenge_name"]


class Stub:
    """A client with canned replies; a reply that is an exception is raised."""

    kind, state, reason = "fake", "ok", None

    def __init__(self, scores=(), solves=(), teams=None):
        self.replies = {"scores": list(scores), "all_solves": list(solves),
                        "my_teams": [Team(7, "us")] if teams is None else teams}
        self.calls: list[str] = []

    def _reply(self, method):
        self.calls.append(method)
        reply = self.replies[method]
        if isinstance(reply, BaseException):
            raise reply
        return reply

    def scores(self, event_id):
        return self._reply("scores")

    def all_solves(self, event_id):
        return self._reply("all_solves")

    def my_teams(self):
        return self._reply("my_teams")


def board(n, ours_rank=None, our_id=7):
    """``n`` teams ranked 1..n; the one at ``ours_rank`` has our id."""
    return [ScoreRow(f"team {r}", 1000 - r, r, our_id if r == ours_rank else 100 + r, r % 5, 1800000000.0 + r)
            for r in range(1, n + 1)]


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "d"))
    return Store("sb", htb_event_id=1)


def ranks(doc):
    return [t["rank"] for t in doc["teams"]]


# ---------------------------------------------------------------- build


@pytest.mark.parametrize("ours, expected", [
    (1, list(range(1, 11))),                                      # ours first: just the top 10
    (40, list(range(1, 11)) + [37, 38, 39, 40]),                  # ours last
    (20, list(range(1, 11)) + list(range(17, 24))),               # in the middle
    (12, list(range(1, 16))),                                     # overlapping the top 10: no repeats
    (None, list(range(1, 11))),                                   # absent from the scores
])
def test_teams_are_top_ten_ours_and_three_either_side(store, ours, expected):
    rows = board(40, ours)
    rows.reverse()  # HTB's order does not matter: rank order
    doc = scoreboard.build(store, Stub(rows), None, 1000.0, 180)
    assert list(doc) == KEYS and doc["ok"] and doc["error"] is None
    assert ranks(doc) == expected and doc["team_count"] == 40
    assert doc["our_team"] == {"id": 7, "name": "us"}
    assert all(list(t) == TEAM_KEYS for t in doc["teams"])
    if ours:
        mine = next(t for t in doc["teams"] if t["id"] == 7)
        assert mine == {"rank": ours, "id": 7, "name": f"team {ours}", "points": 1000 - ours, "solves": ours % 5,
                        "last_solve_at": 1800000000.0 + ours}


def test_our_team_is_found_by_name_when_ids_are_missing(store):
    rows = [ScoreRow(f"team {r}", 0, r) for r in range(1, 31)]
    doc = scoreboard.build(store, Stub(rows, teams=[Team(None, "team 25")]), None, 1.0, 180)
    assert ranks(doc) == list(range(1, 11)) + list(range(22, 29))


def test_rows_without_a_rank_come_last_in_htb_order(store):
    rows = [ScoreRow("b", 5, None), ScoreRow("a", 9, 2), ScoreRow("c", 1, None), ScoreRow("d", 10, 1)]
    doc = scoreboard.build(store, Stub(rows), None, 1.0, 180)
    assert [t["name"] for t in doc["teams"]] == ["d", "a", "b", "c"] and ranks(doc) == [1, 2, None, None]


def test_solves_newest_three_hundred_first_with_our_challenge_ids(store):
    store.add_challenge("web-one", category="web", htb_id=101, source="htb")
    store.add_challenge("manual", category="misc")  # no HTB id: never matched
    solves = [{"team_id": i % 7, "team_name": f"t{i % 7}", "challenge_id": 101 if i % 2 else 999,
               "challenge_name": f"c{i}", "at": f"2026-11-20T{i // 60:02d}:{i % 60:02d}:00Z"} for i in range(400)]
    solves.reverse()
    doc = scoreboard.build(store, Stub(board(3), solves), None, 1.0, 180)
    got = doc["solves"]
    assert len(got) == 300 and all(list(s) == SOLVE_KEYS for s in got)
    assert [s["challenge_name"] for s in got] == [f"c{i}" for i in range(399, 99, -1)]
    assert got[0]["challenge_id"] == "web-one" and got[1]["challenge_id"] is None  # 399 → 101, 398 → 999
    assert got[0]["at"] == "2026-11-20T06:39:00Z"


def test_mixed_and_unparsed_solve_times(store):
    solves = [{"at": 1800000000}, {"at": "2028-01-01T00:00:00+00:00"}, {"at": "yesterday"}, {"at": None},
              {"at": 1700000000.5}]
    got = scoreboard.build(store, Stub(board(1), solves), None, 1.0, 180)["solves"]
    assert [s["at"] for s in got] == ["2028-01-01T00:00:00+00:00", 1800000000.0, 1700000000.5, None, "yesterday"]


def test_fields_htb_does_not_give_are_null(store):
    rows = [ScoreRow(None, None, None), object()]
    solves = [{}, "not a dict"]
    doc = scoreboard.build(store, Stub(rows, solves, teams=[Team(None, None)]), None, 1.0, 180)
    assert doc["ok"] and doc["team_count"] == 2
    assert doc["teams"] == [dict.fromkeys(TEAM_KEYS)] * 2
    assert doc["solves"] == [dict.fromkeys(SOLVE_KEYS)]
    assert doc["our_team"] == {"id": None, "name": None}
    flags = scoreboard.build(store, Stub([ScoreRow("x", True, True, True, True, True)]), None, 1.0, 180)["teams"][0]
    assert flags == {**dict.fromkeys(TEAM_KEYS), "name": "x"}  # booleans are not numbers


def test_our_team_needs_exactly_one_team_and_is_asked_once(store):
    doc = scoreboard.build(store, Stub(board(3), teams=[Team(1, "a"), Team(2, "b")]), None, 1.0, 180)
    assert doc["ok"] and doc["our_team"] is None and "lists 2 team(s)" in doc["error"]
    doc = scoreboard.build(store, Stub(board(3), teams=Unavailable("HTB down")), None, 1.0, 180)
    assert doc["ok"] and doc["our_team"] is None and doc["error"] == "my_teams: HTB down"
    stub = Stub(board(3))
    first = scoreboard.build(store, stub, None, 1.0, 180)
    second = scoreboard.build(store, stub, first, 2.0, 180)
    assert stub.calls.count("my_teams") == 1 and second["our_team"] == {"id": 7, "name": "us"}


@pytest.mark.parametrize("failure, text", [
    (Unavailable("HTB unreachable"), "scores: HTB unreachable"),
    (MappingMismatch("mapping mismatch: scores → retrieve_ctf_scores: not offered"), "scores: mapping mismatch"),
    (HTBError("rate limited", 5.0), "scores: rate limited"),
    (KeyError("data"), "scores: KeyError: 'data'"),
])
def test_a_failed_fetch_keeps_the_last_good_data(store, failure, text):
    good = scoreboard.build(store, Stub(board(30, 15), [{"team_id": 1, "at": 5.0}]), None, 100.0, 180)
    stub = Stub(board(2))
    stub.replies["scores"] = failure
    bad = scoreboard.build(store, stub, good, 300.0, 120)
    assert bad["ok"] is False and bad["error"].startswith(text)
    assert (bad["fetched_at"], bad["written_at"], bad["refresh_s"], bad["last_ok_at"]) == (300.0, 300.0, 120, 100.0)
    for key in ("teams", "solves", "team_count", "our_team"):
        assert bad[key] == good[key]
    again = scoreboard.build(store, stub, bad, 500.0, 120)  # still failing: still the first good data
    assert again["teams"] == good["teams"] and again["last_ok_at"] == 100.0
    stub.replies["scores"] = board(4)
    healed = scoreboard.build(store, stub, again, 700.0, 120)
    assert healed["ok"] and healed["error"] is None and healed["last_ok_at"] == 700.0 and healed["team_count"] == 4


def test_unexpected_replies_and_first_failure(store):
    stub = Stub()
    stub.replies["scores"] = "not a list"
    doc = scoreboard.build(store, stub, None, 9.0, 180)
    assert doc["ok"] is False and doc["error"] == "reply: unexpected reply (not a list)"
    assert (doc["teams"], doc["solves"], doc["team_count"], doc["our_team"], doc["last_ok_at"]) == ([], [], None, None, None)
    stub = Stub(board(1))
    stub.replies["all_solves"] = Unavailable("gone")
    assert scoreboard.build(store, stub, None, 9.0, 180)["error"] == "all_solves: gone"


def test_canary_secrets_never_reach_the_document(store):
    token, flag = "sapper-canary-token-sb-0123456789", "HTB{sc0reboard_canary_flag}"
    url = "https://files.example.test/x.zip?X-Amz-Signature=abcdef0123456789"
    store.redactor.add(token)
    store.redactor.add(flag)
    store.redactor.add(url)
    dirty = f"{token} {flag} {url} " + "x" * 400
    rows = [ScoreRow(dirty, 1, 1, dirty, 1, dirty)]
    solves = [{"team_id": dirty, "team_name": dirty, "challenge_id": dirty, "challenge_name": dirty, "at": dirty}]
    stub = Stub(rows, solves, teams=[Team(dirty, dirty)])
    doc = scoreboard.build(store, stub, None, 1.0, 180)
    stub.replies["scores"] = HTBError(dirty)  # an error text that (wrongly) carries them
    bad = scoreboard.build(store, stub, doc, 2.0, 180)
    for out in (doc, bad):
        text = json.dumps(out)
        assert token not in text and flag not in text and "abcdef0123456789" not in text and "[redacted]" in text
    assert len(doc["teams"][0]["name"]) == 300 and len(bad["error"]) == 300


def test_written_through_the_store_atomically_and_private(store):
    doc = scoreboard.build(store, Stub(board(3)), None, 1.0, 180)
    store.write_json(scoreboard.FILE, doc)
    path = store.path(scoreboard.FILE)
    first = os.stat(path)
    assert stat.S_IMODE(first.st_mode) == 0o600 and json.loads(path.read_text()) == doc
    store.write_json(scoreboard.FILE, {**doc, "ok": False})
    assert os.stat(path).st_ino != first.st_ino  # replaced (a new file renamed over it), never rewritten in place
    assert not [p for p in path.parent.iterdir() if p.name.startswith(".scoreboard")]  # no temp left


def test_run_skips_without_event_id_or_usable_client_and_stops(store, tmp_path, monkeypatch):
    from sapper.htb.client import DisabledClient
    stop = threading.Event()
    for client in (DisabledClient("real", "no token"), DisabledClient("none", "off")):
        thread = threading.Thread(target=scoreboard.run, args=(store, client, stop, lambda: 120),
                                  kwargs={"first_s": 0, "tick_s": 0.01})
        thread.start()
        thread.join(0.2)
        assert thread.is_alive() and not store.path(scoreboard.FILE).exists()
        stop.set()
        thread.join(2)
        assert not thread.is_alive()
        stop.clear()
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "other"))
    no_id = Store("sb")
    stub = Stub(board(1))
    thread = threading.Thread(target=scoreboard.run, args=(no_id, stub, stop, lambda: 120),
                              kwargs={"first_s": 0, "tick_s": 0.01})
    thread.start()
    thread.join(0.2)
    stop.set()
    thread.join(2)
    assert not thread.is_alive() and stub.calls == [] and not no_id.path(scoreboard.FILE).exists()


# ---------------------------------------------------------------- settings


@pytest.mark.parametrize("value", [119, 301, -1, float("nan"), 150.0, "180", True])
def test_scoreboard_refresh_out_of_range_is_refused(value):
    with pytest.raises(config.ConfigError):
        config.load(overrides={"scoreboard_refresh_s": value})


@pytest.mark.parametrize("value", [0, 120, 300])
def test_scoreboard_refresh_in_range_is_accepted(value):
    assert config.load(overrides={"scoreboard_refresh_s": value}).scoreboard_refresh_s == value


def test_scoreboard_refresh_default_and_settings_dict(tmp_path):
    assert config.load().scoreboard_refresh_s == 180 and config.load().as_dict()["scoreboard_refresh_s"] == 180
    path = tmp_path / "htb.toml"
    path.write_text(config.HTB_FILE.read_text().replace("scoreboard_refresh_s = 180", "# none"))
    assert config.load(path).scoreboard_refresh_s == 180  # left out of a file: the default


# ---------------------------------------------------------------- in the controller (fake HTB, fake agent)


def setup_board(e, **extra):
    data = json.loads(e.fake_path.read_text())
    data["scores"] = [{"team": f"team {r}", "team_id": 7 if r == 3 else 100 + r, "points": 900 - r, "rank": r,
                       "solves": 1, "last_solve_at": "2026-11-20T10:00:00Z"} for r in range(1, 21)]
    data["all_solves"] = [{"team_id": 101, "team_name": "team 1", "challenge_id": 501, "challenge_name": "Old",
                           "at": "2026-11-20T09:00:00Z"}]
    data.update(extra)
    e.fake_path.write_text(json.dumps(data))


def read_board(e):
    try:
        return json.loads((e.event_dir / scoreboard.FILE).read_text())
    except FileNotFoundError:
        return None


def scoreboard_threads():
    return [t for t in threading.enumerate() if t.name == "htb-scoreboard"]


def test_controller_writes_refreshes_and_survives_a_client_failure(env):
    env.write_settings(queue={"enabled": False}, scoreboard_refresh_s=120)
    setup_board(env)
    c = env.serve(scoreboard_first_s=0.1, scoreboard_every_s=0.3)
    first = wait_for(lambda: read_board(env), 10, "the scoreboard file")
    assert list(first) == KEYS and first["ok"] and first["refresh_s"] == 120 and first["team_count"] == 20
    assert first["our_team"] == {"id": 7, "name": "sapper"} and ranks(first) == list(range(1, 11))
    assert first["solves"][0]["challenge_name"] == "Old"
    assert stat.S_IMODE(os.stat(env.event_dir / scoreboard.FILE).st_mode) == 0o600
    wait_for(lambda: (read_board(env) or {}).get("written_at", 0) > first["written_at"], 10, "a refresh")
    fake.set_knob(env.fake_path, "down", True)
    failed = wait_for(lambda: (b := read_board(env)) and not b["ok"] and b, 10, "a failed fetch")
    assert "HTB unreachable" in failed["error"] and failed["teams"] == first["teams"]
    assert failed["last_ok_at"] is not None and failed["fetched_at"] > failed["last_ok_at"]
    fake.set_knob(env.fake_path, "down", None)
    wait_for(lambda: (read_board(env) or {}).get("ok"), 10, "a good fetch again")
    methods = {x["method"] for x in fake.calls(env.fake_path)}
    assert methods <= {"tools", "events", "details", "scores", "all_solves", "my_teams", "team_solves",
                       "challenge_solves"}  # read-only calls only
    assert len(fake.calls(env.fake_path, "my_teams")) == 1  # our team, once
    c.shutdown()
    assert not scoreboard_threads()  # ended with the controller (before the lock was released)
    after = read_board(env)
    threading.Event().wait(0.5)
    assert read_board(env) == after  # nothing writes after the shutdown


def test_controller_canary_with_reflected_secrets(env):
    env.write_settings(scoreboard_refresh_s=120)
    env.add_htb(311, "Web Canary", "web")
    setup_board(env)
    fake.set_knob(env.fake_path, "reflect_secrets", True)
    c = env.serve(scoreboard_first_s=0.1, scoreboard_every_s=0.2)
    wait_for(lambda: c.gate.is_solved("web-canary"), 60, "the solve")
    board_ = wait_for(lambda: (b := read_board(env)) and any(s["challenge_id"] == "web-canary" for s in b["solves"])
                      and b, 10, "our solve on the scoreboard")
    text = (env.event_dir / scoreboard.FILE).read_text()
    assert CANARY not in text and FLAG not in text and "[redacted]" in text
    ours = next(s for s in board_["solves"] if s["challenge_id"] == "web-canary")
    assert ours["team_id"] == 7 and ours["challenge_name"].startswith("Web Canary")
    c.shutdown()


def test_controller_writes_nothing_when_off_or_without_an_event_id(env):
    env.write_settings(queue={"enabled": False}, scoreboard_refresh_s=0)
    setup_board(env)
    c = env.serve(scoreboard_first_s=0, scoreboard_every_s=0.1)
    assert len(scoreboard_threads()) == 1
    wait_for(lambda: c.store._seq > 0, 5, "the controller to run")
    threading.Event().wait(0.6)
    assert read_board(env) is None and not fake.calls(env.fake_path, "scores")
    assert env.call("settings", changes={"scoreboard_refresh_s": 120})["ok"]  # turned on through `settings`
    wait_for(lambda: read_board(env), 10, "the scoreboard file once turned on")
    refused = env.call("settings", changes={"scoreboard_refresh_s": 119})
    assert not refused["ok"] and "scoreboard_refresh_s" in refused["message"]
    c.shutdown()
    assert not scoreboard_threads()


def test_controller_without_an_htb_event_id_writes_nothing(env):
    env.write_settings(queue={"enabled": False}, scoreboard_refresh_s=120)
    setup_board(env)
    c = env.serve(htb_event_id=None, scoreboard_first_s=0, scoreboard_every_s=0.1)
    threading.Event().wait(0.6)
    assert read_board(env) is None and not fake.calls(env.fake_path, "scores")
    c.shutdown()
    assert not scoreboard_threads()
