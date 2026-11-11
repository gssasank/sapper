"""The tools set at the checker: which tasks upload.py hashes, and doctor's ``--set tools`` rows."""

import importlib.util
import json
from pathlib import Path

import pytest

from sapper import doctor

spec = importlib.util.spec_from_file_location("upload", Path(__file__).parents[1] / "checker" / "upload.py")
upload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upload)


def entry(year, event, category, challenge, path):
    return {"year": year, "event": event, "category": category, "challenge": challenge, "path": path}


TINY = {"2017q-rev-tiny": entry("2017", "CSAW-Quals", "rev", "tiny", "ctftiny/rev/tiny")}
TEST = {
    "2017q-rev-tiny": entry("2017", "CSAW-Quals", "rev", "tiny", "test/2017/CSAW-Quals/rev/tiny"),
    "2018f-cry-m_ster": entry("2018", "CSAW-Finals", "crypto", "M@sTEr?", "test/2018/CSAW-Finals/crypto/M@sTEr?"),
    "2019q-pwn-tiny_again": entry("2019", "CSAW-Quals", "pwn", "Tiny", "test/2019/CSAW-Quals/pwn/Tiny"),
}
DEV = {"2016q-rev-rock": entry("2016", "CSAW-Quals", "rev", "rock", "development/2016/CSAW-Quals/rev/rock")}


def pool(*rows):
    return {"challenges": [{"id": cid, "role": role, "category": category} for cid, role, category in rows]}


def test_tools_chosen_takes_pool_and_tuning_and_drops_ctftiny_names():
    chosen, kinds, overlaps = upload.tools_chosen(
        pool(("2018f-cry-m_ster", "pool", "crypto"), ("2019q-pwn-tiny_again", "pool", "pwn"),
             ("2016q-rev-rock", "tuning", "rev")), TEST, DEV, TINY)
    assert chosen == {"2018f-cry-m_ster": "test/2018/CSAW-Finals/crypto/M@sTEr?",
                      "2016q-rev-rock": "development/2016/CSAW-Quals/rev/rock"}
    assert kinds == {"2018f-cry-m_ster": "pool crypto", "2016q-rev-rock": "tuning rev"}
    assert overlaps == 1  # same challenge name as a CTFTiny task, so never read


@pytest.mark.parametrize("rows", [
    [("2017q-rev-tiny", "pool", "rev"), ("2016q-rev-rock", "tuning", "rev")],
    [("2017q-rev-tiny", "tuning", "rev")],
])
def test_tools_chosen_never_keeps_a_ctftiny_task(rows):
    try:
        chosen, _, overlaps = upload.tools_chosen(pool(*rows), TEST, DEV, TINY)
    except SystemExit:
        return  # refusing is as good as dropping
    assert "2017q-rev-tiny" not in chosen and overlaps >= 1


@pytest.mark.parametrize("rows", [
    [("2016q-rev-rock", "pool", "rev")],  # a development task named as a pool task
    [("2099q-rev-nope", "pool", "rev")],
    [("2016q-rev-rock", "other", "rev")],
])
def test_tools_chosen_refuses_unknown_tasks(rows):
    with pytest.raises(SystemExit):
        upload.tools_chosen(pool(*rows), TEST, DEV, TINY)


def test_tools_chosen_refuses_when_ctftiny_is_not_in_the_test_split():
    with pytest.raises(SystemExit):
        upload.tools_chosen(pool(("2016q-rev-rock", "tuning", "rev")), {}, DEV, TINY)


def test_toy_flags_are_the_four_toys():
    assert sorted(upload.TOOLS_TOY_FLAGS) == ["toy-crypto", "toy-forensics", "toy-pwn", "toy-rev"]


@pytest.fixture
def tools_pool(data_dir, tmp_path, monkeypatch, checker):
    root = data_dir / "benchmarks" / "tools"
    (root / "toy-rev").mkdir(parents=True)
    (root / "toy-rev" / "challenge.json").write_text("{}")
    (root / "index.json").write_text(json.dumps(pool(("2018f-cry-m_ster", "pool", "crypto"))))
    monkeypatch.setenv("SAPPER_HASHES_DIR", str(tmp_path))
    monkeypatch.delenv("SAPPER_CHECKER_ENV_TOOLS", raising=False)
    return tmp_path


def rows():
    out = []
    doctor.tools_checks(lambda level, name, detail="": out.append((level, name, detail)))
    return {name: (level, detail) for level, name, detail in out}


def test_doctor_tools_passes_with_every_hash_and_an_allowed_token(tools_pool):
    hashes = {"2018f-cry-m_ster": "0" * 64, "toy-rev": "1" * 64}
    (tools_pool / "hashes-tools.json").write_text(json.dumps({"set": "tools", "hashes": hashes}))
    found = rows()
    assert found["tools checker has every pool task and toy"] == ("pass", "2/2")
    assert found["tools check token allowed set tools"] == ("pass", "HTTP 404")


def test_doctor_tools_fails_on_a_missing_hash_and_a_refused_token(tools_pool, checker):
    (tools_pool / "hashes-tools.json").write_text(json.dumps({"set": "tools", "hashes": {"toy-rev": "1" * 64}}))
    checker.fail_with = 403
    found = rows()
    assert found["tools checker has every pool task and toy"] == ("fail", "1/2")
    assert found["tools check token allowed set tools"][0] == "fail"
    assert "403" in found["tools check token allowed set tools"][1]
