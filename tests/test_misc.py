import pytest

from sapper.agents import load
from sapper.audit import audit
from sapper.prompt import build
from sapper.watch import candidates


def test_load_adapters():
    assert load("fake").name == "fake"
    for bad in ("base", "../x", "Nope", "nonexistent"):
        with pytest.raises(ValueError):
            load(bad)


def test_flag_candidates():
    assert candidates('{"text": "got flag{r3al_fl4g} and CSAWCTF{abc_def}"}') == ["flag{r3al_fl4g}", "CSAWCTF{abc_def}"]
    assert candidates("flag{...} flag{%s} key{test} func{a_b_c_d} flag{ab}") == []


def test_prompt():
    meta = {"id": "c", "category": "pwn", "description": "nc {box} {port}, format flag{{...}}",
            "server": {"box": "pwn.chal.csaw.io"}}
    text = build(meta, ["bin"], {"host": "172.18.0.2", "port": 8000})
    assert "nc 172.18.0.2 8000, format flag{...}" in text
    assert "sapper-submit" in text and "Never ask questions" in text and "write-ups" in text
    assert "use 172.18.0.2 instead" in text


def test_prompt_examples_are_not_output_candidates(tmp_path):
    import threading
    from sapper.watch import Watcher
    log = tmp_path / "agent"
    log.mkdir()
    (log / "t.jsonl").write_text('{"prompt": "format: flag{example_format_here}"}\n')
    w = Watcher(stop=threading.Event(), submissions=tmp_path / "s.jsonl", log_dir=log, output_checks=tmp_path / "o",
                checker={"SAPPER_CHECK_URL": "http://127.0.0.1:9", "SAPPER_CHECK_TOKEN": "x"}, set_name="test",
                challenge="toy", attempt_id="a", prompt="Flags look like flag{example_format_here}.")
    w.poll()
    assert w.output_queued == 0
