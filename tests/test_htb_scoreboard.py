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
    assert doc["ok"] and doc["our_team"] is None and doc["error"] == "our team unknown: my_teams: HTB down"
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
    store.redactor.add(flag)  # the signed URL is not registered: its query goes anyway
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
    assert "x.zip?[redacted]" in doc["solves"][0]["at"] and "x.zip?[redacted]" in bad["error"]


def test_my_teams_failing_still_writes_fresh_scores_and_solves(store):
    """S7: ``ok`` means scores and solves are fresh; our team stays as known before, with the reason in ``error``."""
    old = {"schema": 1, "last_ok_at": 50.0, "team_count": 2, "our_team": None,
           "teams": [{"rank": 1, "id": 1, "name": "old", "points": 1, "solves": 1, "last_solve_at": None}],
           "solves": [{"at": 1.0, "team_id": 1, "team_name": "old", "challenge_id": None, "challenge_name": "o"}]}
    stub = Stub(board(12, 11), [{"team_id": 5, "at": 9.0}], teams=Unavailable("HTB down"))
    doc = scoreboard.build(store, stub, old, 100.0, 180)
    assert doc["ok"] is True and doc["last_ok_at"] == 100.0 and doc["fetched_at"] == 100.0
    assert doc["team_count"] == 12 and ranks(doc) == list(range(1, 11)) and doc["solves"][0]["team_id"] == 5
    assert doc["our_team"] is None and doc["error"] == "our team unknown: my_teams: HTB down"
    known = scoreboard.build(store, stub, {**old, "our_team": {"id": 7, "name": "us"}}, 200.0, 180)
    assert known["our_team"] == {"id": 7, "name": "us"} and known["error"] is None  # once known, not asked again
    assert ranks(known) == list(range(1, 13)) and stub.calls.count("my_teams") == 1


@pytest.mark.parametrize("bad", [
    {"teams": 42}, {"solves": {"a": 1}}, {"teams": [1]}, {"teams": [{"name": ["x"]}]}, {"our_team": "us"},
    {"our_team": {"id": {"x": 1}}}, {"last_ok_at": "yesterday"}, {"last_ok_at": True}, {"team_count": 1.5},
    {"last_ok_at": 10 ** 400}, {"solves": [{"at": 10 ** 400}]}, {"solves": {}}, {"our_team": {"id": True}},
    {"teams": {}}, {"teams": [{"rank": 10 ** 400}]}, {"teams": [{"points": -10 ** 30}]}, {"team_count": 10 ** 400},
    {"teams": [{"last_solve_at": 10 ** 400}]}, {"teams": [{"solves": True}]}, {"teams": [{"rank": 1.0}]},
    {"solves": [{"team_id": [1]}]}, {"solves": [{"challenge_id": 3}]}, {"solves": [["at", 1.0]]},
    {"our_team": []}, {"our_team": {"id": 1, "name": {"n": "us"}}}, {"last_ok_at": float("nan")},
    {"last_ok_at": float("inf")}, {"solves": [{"at": float("-inf")}]}, {"schema": True}, {"schema": 1.0},
])
def test_a_malformed_previous_file_is_ignored_as_a_whole(store, bad):
    """S1: a malformed cache neither raises nor blocks recovery; none of it is kept."""
    previous = {"schema": 1, "last_ok_at": 5.0, "team_count": 1, "our_team": {"id": 3, "name": "cached"},
                "teams": [{"rank": 1, "id": 3, "name": "cached"}], "solves": [{"at": 1.0, "team_name": "cached"}],
                **bad}
    good = scoreboard.build(store, Stub(board(3)), previous, 10.0, 180)
    assert good["ok"] and good["team_count"] == 3 and good["our_team"] == {"id": 7, "name": "us"}  # asked afresh
    stub = Stub()
    stub.replies["scores"] = Unavailable("down")
    failed = scoreboard.build(store, stub, previous, 10.0, 180)
    assert not failed["ok"] and "cached" not in json.dumps(failed)
    assert (failed["teams"], failed["solves"], failed["team_count"], failed["our_team"], failed["last_ok_at"]) == (
        [], [], None, None, None)


def test_nan_and_infinity_literals_in_the_previous_file_discard_it(store):
    """S1: Python's JSON reader accepts NaN and Infinity; the cache check refuses them."""
    store.path(scoreboard.FILE).write_text(
        '{"schema": 1, "last_ok_at": 5.0, "team_count": 1, "our_team": {"id": 3, "name": "cached"}, '
        '"teams": [{"rank": 1, "id": 3, "name": "cached", "last_solve_at": NaN}], '
        '"solves": [{"at": Infinity, "team_name": "cached"}]}')
    stub = Stub()
    stub.replies["scores"] = Unavailable("down")
    failed = scoreboard.build(store, stub, store.read_json(scoreboard.FILE), 10.0, 180)
    assert not failed["ok"] and "cached" not in json.dumps(failed) and failed["last_ok_at"] is None


def test_a_cached_file_is_redacted_and_capped_again(store):
    """S1: strings read back from the previous file get the same redaction, query stripping and caps."""
    flag = "HTB{c4ched_flag_value}"
    store.redactor.add(flag)
    dirty = f"{flag} https://f.example.test/a?sig=0ddba11cafe " + "y" * 400
    previous = {"schema": 1, "last_ok_at": 5, "team_count": 1, "our_team": {"id": dirty, "name": dirty},
                "teams": [{"rank": 1, "id": dirty, "name": dirty, "points": 3, "solves": 1, "last_solve_at": dirty}],
                "solves": [{"at": dirty, "team_id": dirty, "team_name": dirty, "challenge_id": dirty,
                            "challenge_name": dirty}] * (scoreboard.MAX_SOLVES + 5)}
    stub = Stub()
    stub.replies["scores"] = Unavailable("down")
    failed = scoreboard.build(store, stub, previous, 10.0, 180)
    ok = scoreboard.build(store, Stub(board(2)), previous, 11.0, 180)  # our team comes from the cache on success
    for doc in (failed, ok):
        text = json.dumps(doc)
        leaked = [s for s in (flag, "0ddba11cafe") if s in text]  # (a long-string `not in` diff is very slow)
        assert leaked == [] and "[redacted]" in text
    assert len(failed["teams"][0]["name"]) == 300 and len(failed["solves"]) == scoreboard.MAX_SOLVES
    assert failed["last_ok_at"] == 5.0 and failed["teams"][0]["points"] == 3
    assert len(ok["our_team"]["name"]) == 300 and ok["our_team"]["name"].startswith("[redacted] https://f.example")


def test_numeric_solve_times_from_the_real_adapter_are_ordered(store, monkeypatch):
    """S3: RealClient.all_solves gives a numeric time as text; it is still ordered as a time."""
    from sapper.htb.client import RealClient
    from sapper.htb.token import Secret
    monkeypatch.setenv("SAPPER_HTB_MCP_URL", "http://127.0.0.1:9/mcp")  # never used: _call is replaced
    real = RealClient(Secret("sapper-canary-token-sb-0123456789"), event_id=1)
    fields = real.mapping.rows["all_solves"]["fields"]
    payload = [{fields["at"]: "2020-01-01T00:00:00Z", fields["challenge_name"]: f"old{i}"} for i in range(300)]
    payload.append({fields["at"]: 1800000000, fields["challenge_name"]: "new"})
    monkeypatch.setattr(real, "_call", lambda method, **values: payload)
    solves = real.all_solves(1)
    assert solves[-1]["at"] == "1800000000"  # the adapter's conversion
    got = scoreboard.build(store, Stub(board(1), solves), None, 1.0, 180)["solves"]
    assert len(got) == 300 and got[0]["challenge_name"] == "new" and got[0]["at"] == "1800000000"
    assert scoreboard._epoch("nan") is None and scoreboard._epoch(" 17.5 ") == 17.5


def test_a_team_id_htb_repeats_is_listed_once(store):
    """S8: a repeated team id does not take a top-ten or neighbour slot twice."""
    rows = board(15)
    rows[1] = ScoreRow("team 1 again", 998, 2, 101, 1, None)  # rank 2 repeats rank 1's id
    rows.append(ScoreRow("no id", 0, 16))
    rows.append(ScoreRow("no id", 0, 17))  # rows without an id are never merged
    doc = scoreboard.build(store, Stub(rows, teams=[Team(115, "team 15")]), None, 1.0, 180)
    assert ranks(doc) == [1] + list(range(3, 12)) + [12, 13, 14, 15, 16, 17]
    assert [t["id"] for t in doc["teams"]].count(101) == 1 and doc["team_count"] == 17


def run_thread(store, client, stop, refresh, **kwargs):
    thread = threading.Thread(target=scoreboard.run, args=(store, client, stop, refresh),
                              kwargs={"first_s": 0, "tick_s": 0.01, **kwargs})
    thread.start()
    return thread


@pytest.mark.parametrize("text", [
    '{"schema": 1, "last_ok_at": 1%s, "teams": [], "solves": []}' % ("0" * 400),
    '{"schema": 1, "solves": [{"at": 1%s}]}' % ("0" * 400),
    '{"schema": 1, "solves": {}, "our_team": {"id": true}}',
    '{"schema": 1, "last_ok_at": NaN}',
    "[" * 100000 + "]" * 100000,  # too deep for the JSON reader: RecursionError
    "{not json",
], ids=["huge-last-ok-at", "huge-solve-at", "wrong-types", "nan", "too-deep", "not-json"])
def test_a_poisoned_previous_file_does_not_stop_the_first_refresh(store, text, capsys):
    """S1: whatever the last run's file holds, the first refresh with a healthy client writes a good document."""
    store.path(scoreboard.FILE).write_text(text)
    stop = threading.Event()
    thread = run_thread(store, Stub(board(3)), stop, lambda: 120)

    def written():
        try:
            return (store.read_json(scoreboard.FILE) or {}).get("ok") is True
        except (ValueError, RecursionError):  # still the poisoned file
            return False

    try:
        wait_for(written, 5, "a good scoreboard.json")
    finally:
        stop.set()
        thread.join(5)
    doc = store.read_json(scoreboard.FILE)
    assert not thread.is_alive() and doc["team_count"] == 3 and ranks(doc) == [1, 2, 3] and doc["error"] is None
    assert "not written" not in capsys.readouterr().err


def test_a_stop_during_scores_abandons_the_fetch(store):
    """S4: no further client call once the stop is set mid-fetch."""
    stop = threading.Event()

    class Stopping(Stub):
        def scores(self, event_id):
            stop.set()
            return super().scores(event_id)

    stub = Stopping(board(3))
    thread = run_thread(store, stub, stop, lambda: 120)
    thread.join(5)
    assert not thread.is_alive() and stub.calls == ["scores"] and not store.path(scoreboard.FILE).exists()
    assert scoreboard.build(store, Stopping(board(3)), None, 1.0, 180, stop) is None


def test_a_fetch_finished_after_turning_off_is_not_written(store):
    """S5: ``scoreboard_refresh_s`` set to 0 while a fetch runs: that fetch is not written."""
    refresh = [120]

    class TurnsOff(Stub):
        def scores(self, event_id):
            refresh[0] = 0
            return super().scores(event_id)

    stop, stub = threading.Event(), TurnsOff(board(3))
    thread = run_thread(store, stub, stop, lambda: refresh[0])
    wait_for(lambda: "my_teams" in stub.calls, 5, "the fetch")
    threading.Event().wait(0.2)
    stop.set()
    thread.join(5)
    assert not thread.is_alive() and not store.path(scoreboard.FILE).exists()


def test_a_write_waiting_for_the_lock_when_stopping_is_dropped(store):
    """S5: the stop is checked under the store's lock, so a write queued behind it does not happen after shutdown."""
    main = threading.current_thread()

    class Gate:
        def __init__(self, real):
            self.real, self.waiting = real, threading.Event()

        def __enter__(self):
            if threading.current_thread() is not main:
                self.waiting.set()
            self.real.acquire()
            return self

        def __exit__(self, *exc):
            self.real.release()

    gate = Gate(store.lock)
    store.lock = gate
    stop = threading.Event()
    with gate.real:  # the test holds the lock (as another writer would)
        thread = run_thread(store, Stub(board(3)), stop, lambda: 120)
        assert gate.waiting.wait(5)
        stop.set()  # the shutdown begins while the scoreboard waits for the lock
    thread.join(5)
    assert not thread.is_alive() and not store.path(scoreboard.FILE).exists()


def test_a_write_failure_keeps_the_refresh_interval(store, monkeypatch):
    """S6: a failing write does not shorten the refresh: no fetch every few seconds."""
    monkeypatch.setattr(scoreboard, "FIRST_S", 0.02)  # the old retry period, made short so a retry would show

    def broken(name, data):
        raise OSError("disk full")

    monkeypatch.setattr(store, "write_json", broken)
    stop, stub = threading.Event(), Stub(board(3))
    thread = run_thread(store, stub, stop, lambda: 120)
    wait_for(lambda: "my_teams" in stub.calls, 5, "the first fetch")
    threading.Event().wait(0.5)
    stop.set()
    thread.join(5)
    assert not thread.is_alive() and stub.calls.count("scores") == 1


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
    # the start-up check (its own read-only calls: test_htb_controller.py) is off: only the scoreboard's calls count
    env.write_settings(queue={"enabled": False, "preflight": False}, scoreboard_refresh_s=120)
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
    # the start-up check (its own read-only calls: test_htb_controller.py) is off: only the scoreboard's calls count
    env.write_settings(queue={"enabled": False, "preflight": False}, scoreboard_refresh_s=0)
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
