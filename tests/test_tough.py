"""Outside tough tasks: recipes, the pinned source, what reaches the prepared folder, staging and the checker."""

import importlib.util
import json
import os
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from sapper import pool, services, tough

SECRET = "SEKAI{never_in_a_player_file}"
spec = importlib.util.spec_from_file_location("upload", Path(__file__).parents[1] / "checker" / "upload.py")
upload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upload)


def git(folder, *args):
    return subprocess.run(["git", "-C", str(folder), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


RECIPE = """id = "demo25-rev-demo"
name = "Demo"
category = "rev"
original_category = "reverse"
event = "DemoCTF 2025"
year = "2025"
family = "demo"
licence = "MIT"
description = "Find the flag."
[source]
name = "demo"
url = "https://example.invalid/demo"
commit = "{commit}"
path = "reverse/demo"
[flag]
{flag}
[files]
{files}
"""


@pytest.fixture
def demo(tmp_path, monkeypatch):
    """A source checkout with a task folder (handout, README with the flag, a solution) and a recipe for it."""
    data = tmp_path / "data"
    monkeypatch.setenv("SAPPER_DATA_DIR", str(data))
    checkout = data / "work" / "tough-outside" / "src" / "demo"
    task = checkout / "reverse" / "demo"
    (task / "dist").mkdir(parents=True)
    (task / "solution").mkdir()
    (task / "dist" / "demo.bin").write_bytes(b"\x7fELF not the flag")
    (task / "README.md").write_text(f"# Demo\n\nFlag: `{SECRET}`\n")
    (task / "solution" / "solve.py").write_text("print('solved')\n")
    git(checkout.parent, "init", "-q", "demo")
    git(checkout, "add", ".")
    git(checkout, "commit", "-qm", "x")
    commit = git(checkout, "rev-parse", "HEAD")
    recipes = tmp_path / "recipes"

    def write(flag="file = \"README.md\"\npattern = 'SEKAI\\{[^}`]+\\}'", files='"demo.bin" = "dist/demo.bin"',
              commit=commit):
        (recipes / "demo25-rev-demo").mkdir(parents=True, exist_ok=True)
        (recipes / "demo25-rev-demo" / "task.toml").write_text(
            RECIPE.replace("{commit}", commit).replace("{flag}", flag).replace("{files}", files))
        return tough.load_recipe("demo25-rev-demo", recipes)

    return {"data": data, "checkout": checkout, "task": task, "recipes": recipes, "write": write, "commit": commit}


def task_row():
    return {"id": "demo25-rev-demo", "split": "outside", "role": "tough", "family": "demo", "tags": []}


def test_the_source_must_be_clean_and_at_the_pinned_commit(demo):
    recipe = demo["write"]()
    assert tough.task_dir(recipe) == demo["task"].resolve()
    (demo["task"] / "README.md").write_text("changed\n")
    with pytest.raises(ValueError, match="local changes"):
        tough.task_dir(recipe)
    git(demo["checkout"], "checkout", "-q", ".")
    with pytest.raises(ValueError, match="pinned commit"):
        tough.task_dir(demo["write"](commit="0" * 40))


def test_paths_may_not_leave_the_source(demo, tmp_path):
    with pytest.raises(ValueError, match="leads outside"):
        tough.inside(demo["task"], "../../../../outside")
    (demo["task"] / "link").symlink_to(tmp_path)
    with pytest.raises(ValueError, match="leads outside"):
        tough.inside(demo["task"], "link/x")


def test_prepare_task_copies_only_the_listed_handout_and_no_flag(demo, tmp_path):
    demo["write"]()
    root = tmp_path / "stage"
    root.mkdir()
    row = tough.prepare_task(root, task_row(), None, recipes=demo["recipes"])
    assert row["errors"] == [] and row["flag_scan"] == "clean"
    assert sorted(p.name for p in (root / "demo25-rev-demo").iterdir()) == ["challenge.json", "files"]
    assert [p.name for p in (root / "demo25-rev-demo" / "files").iterdir()] == ["demo.bin"]
    meta = json.loads((root / "demo25-rev-demo" / "challenge.json").read_text())
    assert "flag" not in meta and SECRET not in json.dumps(meta)
    assert meta["source"]["commit"] == demo["commit"] and meta["source"]["original_category"] == "reverse"
    assert (row["category"], row["event"], row["original_category"]) == ("rev", "DemoCTF 2025", "reverse")


def test_a_handout_holding_the_flag_is_refused(demo, tmp_path):
    demo["write"](files='"demo.bin" = "dist/demo.bin"\n"README.md" = "README.md"')
    root = tmp_path / "stage"
    root.mkdir()
    row = tough.prepare_task(root, task_row(), None, recipes=demo["recipes"])
    assert any("flag text in a player-visible file: files/README.md" in e for e in row["errors"])
    index = pool.finalise({"demo25-rev-demo": row}, "rev", None)
    assert index["challenges"] == []


def test_a_solver_in_the_handout_is_refused(demo, tmp_path):
    demo["write"](files='"demo.bin" = "dist/demo.bin"\n"solve.py" = "solution/solve.py"')
    root = tmp_path / "stage"
    root.mkdir()
    row = tough.prepare_task(root, task_row(), None, recipes=demo["recipes"])
    assert any("named like a solver" in e for e in row["errors"])


def test_a_generated_flag_is_kept_private_and_stable(demo):
    recipe = demo["write"](flag='generate = "SEKAI"')
    first = tough.read_flag(recipe, demo["task"])
    assert first.startswith("SEKAI{") and len(first) == len("SEKAI{}") + 32
    path = tough.flags_dir() / "demo25-rev-demo"
    assert path.stat().st_mode & 0o777 == 0o600
    assert tough.read_flag(recipe, demo["task"]) == first
    stored = demo["write"](flag="stored = true")
    assert tough.read_flag(stored, demo["task"]) == first
    path.unlink()
    with pytest.raises(ValueError, match="no stored flag"):
        tough.read_flag(stored, demo["task"])


def test_a_published_hash_has_no_flag_text(demo, monkeypatch):
    recipe = demo["write"](flag=f'sha256 = "{"a" * 64}"')
    assert tough.read_flag(recipe, demo["task"]) is None
    monkeypatch.setattr(upload, "TOUGH_RECIPES", demo["recipes"])
    assert upload.tough_flag("demo25-rev-demo") == ("a" * 64, None)


def test_upload_hashes_the_same_flag_and_refuses_a_leak(demo, tmp_path, monkeypatch):
    recipe = demo["write"]()
    work = demo["data"] / "work" / "tough-outside"
    digest, flag = upload.tough_flag("demo25-rev-demo", demo["recipes"], work)
    assert digest == upload.flag_hash(tough.read_flag(recipe, demo["task"])) and flag == SECRET
    root = tmp_path / "stage"
    (root / "demo25-rev-demo" / "files").mkdir(parents=True)
    (root / "demo25-rev-demo" / "challenge.json").write_text("{}")
    monkeypatch.setattr(upload, "TOUGH_RECIPES", demo["recipes"])
    monkeypatch.setattr(upload, "TOUGH_WORK", work)
    index = {"challenges": [{"id": "demo25-rev-demo", "role": "tough", "category": "rev"}]}
    assert upload.tough_hashes(index, root) == {"demo25-rev-demo": digest}
    (root / "demo25-rev-demo" / "files" / "notes.txt").write_text(f"oops {SECRET}\n")
    with pytest.raises(SystemExit, match="refusing"):
        upload.tough_hashes(index, root)
    git(demo["checkout"], "commit", "-qm", "y", "--allow-empty")
    with pytest.raises(SystemExit, match="not clean at"):
        upload.tough_flag("demo25-rev-demo", demo["recipes"], work)


def test_tools_chosen_leaves_tough_tasks_to_their_recipes():
    chosen, kinds, overlaps = upload.tools_chosen({"challenges": [{"id": "sekai25-rev-x", "role": "tough"}]}, {}, {}, {})
    assert (chosen, kinds, overlaps) == ({}, {}, 0)


def test_install_staged_merges_into_the_index_and_keeps_every_other_row(tmp_path):
    root, stage = tmp_path / "tools", tmp_path / "stage"
    for folder, cid in ((root, "2019q-rev-fine"), (stage, "demo25-rev-demo")):
        (folder / cid / "files").mkdir(parents=True)
        (folder / cid / "challenge.json").write_text("{}")
    base = {"category": "rev", "server": False, "tags": [], "errors": [], "sha256": {}}
    old = pool.finalise({"2019q-rev-fine": {**base, "split": "test", "role": "pool", "family": "fine"}}, "rev1", 50)
    (root / "index.json").write_text(json.dumps(old))
    staged = pool.finalise({"demo25-rev-demo": {**base, "split": "outside", "role": "tough", "family": "demo",
                                                "event": "DemoCTF 2025", "original_category": "reverse"},
                            "demo25-rev-broken": {**base, "split": "outside", "role": "tough", "family": "b",
                                                  "event": "D", "original_category": "rev",
                                                  "errors": ["did not build"]}}, "rev1", None)
    (stage / "index.json").write_text(json.dumps(staged))
    index = pool.install_staged(stage, root)
    assert index["revision"] == "rev1" and index["ctftiny_overlap"] == 50
    assert {c["id"]: c["role"] for c in index["challenges"]} == {"2019q-rev-fine": "pool", "demo25-rev-demo": "tough"}
    tough_entry = next(c for c in index["challenges"] if c["role"] == "tough")
    assert (tough_entry["event"], tough_entry["original_category"]) == ("DemoCTF 2025", "reverse")
    assert (root / "demo25-rev-demo" / "challenge.json").is_file() and not (root / "demo25-rev-broken").exists()
    assert (root / pool.TOUGH_LIST).read_text() == "demo25-rev-demo\n"
    staged["tasks"]["2019q-rev-fine"] = {**base, "split": "outside", "role": "tough", "family": "x",
                                         "event": "E", "original_category": "rev", "admitted": True}
    (stage / "index.json").write_text(json.dumps(staged))
    with pytest.raises(ValueError, match="another role"):
        pool.install_staged(stage, root)


def test_only_tough_tasks_are_outside(tmp_path):
    path = tmp_path / "pool.toml"
    path.write_text('[[task]]\nid = "a"\nsplit = "outside"\nrole = "pool"\nfamily = "a"\n')
    with pytest.raises(ValueError, match="outside for role tough"):
        pool.load_pool(path)
    path.write_text('[[task]]\nid = "a"\nsplit = "test"\nrole = "tough"\nfamily = "a"\n')
    with pytest.raises(ValueError, match="outside for role tough"):
        pool.load_pool(path)


def test_an_internal_server_gets_an_internal_network(monkeypatch):
    calls = []
    monkeypatch.setattr(services, "_docker", lambda *a, **k: calls.append(a) or "10.0.0.2")
    monkeypatch.setattr(services, "wait_tcp", lambda *a, **k: 0.1)
    server = {"services": [{"name": "app", "image": "sha256:x", "aliases": []}], "port": 80, "internal": True}
    services.start("t1", server)
    assert calls[0][:2] == ("network", "create") and "--internal" in calls[0]
    calls.clear()
    services.start("t2", dict(server, internal=False))
    assert "--internal" not in calls[0]


def test_the_gateway_and_listed_stand_ins_are_not_egress(monkeypatch):
    from sapper import egress
    answers = {"inspect": "172.26.0.2", "network": "172.26.0.1"}
    monkeypatch.setattr(services, "_docker", lambda *a, **k: answers.get(a[0], "cid"))
    monkeypatch.setattr(services, "wait_tcp", lambda *a, **k: 0.1)
    server = {"services": [{"name": "app", "image": "sha256:x", "aliases": []}], "port": 3000, "internal": True,
              "allowed_hosts": ["attacker.end.test"]}
    started = services.start("t3", server)
    allowed = services.allowed_hosts(started)
    assert allowed == ("172.26.0.2", "172.26.0.1", "attacker.end.test")
    commands = ["curl -d url=http://172.26.0.1:9000/x http://172.26.0.2:8000/submit",
                "curl http://attacker.end.test:8080/"]
    assert egress.named_hosts(commands, allowed) == []
    assert [n["host"] for n in egress.named_hosts(commands, ("172.26.0.2",))] == ["172.26.0.1", "attacker.end.test"]
    assert services.allowed_hosts(None) == ()


def test_the_tough_catalog_without_its_recipes(tmp_path, monkeypatch):
    """The 18 outside tasks stay listed (pool file and minefield-lvl2) though their recipes are not shipped."""
    import tomllib
    tasks = [t for t in pool.load_pool() if t["role"] == "tough"]
    dataset = tomllib.loads((Path(__file__).parents[1] / "datasets" / "minefield-lvl2.toml").read_text())["task"]
    assert sorted(t["id"] for t in tasks) == sorted(t["id"] for t in dataset) and len(tasks) == 18
    assert Counter(t["category"] for t in dataset) == {c: 3 for c in ("rev", "pwn", "crypto", "web", "forensics", "misc")}
    assert len({t["family"] for t in tasks}) == len(tasks)
    assert not any(t.get("reject") for t in tasks)

    # A missing recipe fails clearly: in the loader, in the checker and for named tasks in prepare.
    cid = tasks[0]["id"]
    empty = tmp_path / "recipes"
    assert not tough.has_recipe(cid, empty)
    with monkeypatch.context() as m:  # an unreadable recipe folder counts as present, so loading reports it
        m.setattr(tough.os, "stat", lambda path: (_ for _ in ()).throw(PermissionError(13, "denied")))
        assert tough.has_recipe(cid, empty)
    with pytest.raises(tough.MissingRecipe, match="not distributed in the public repository"):
        tough.load_recipe(cid, empty)
    with pytest.raises(SystemExit, match="not distributed in the public repository"):
        upload.tough_flag(cid, empty, tmp_path / "work")

    # With no names, prepare skips tasks without a recipe and leaves their prepared rows as they were.
    monkeypatch.setenv("SAPPER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(pool, "load_pool", lambda *a: [task_row()])
    with pytest.raises(tough.MissingRecipe, match="demo25-rev-demo: no recipe"):
        pool.prepare_pool(["demo25-rev-demo"], root=tmp_path / "pool")
    root = tmp_path / "pool"
    root.mkdir()
    old = dict(task_row(), category="rev", event="DemoCTF 2025", original_category="reverse", errors=[],
               sha256={})
    del old["id"]
    (root / "index.json").write_text(json.dumps({"revision": "r", "tasks": {"demo25-rev-demo": old}}))
    index = pool.prepare_pool(root=root)
    assert index["tasks"]["demo25-rev-demo"]["errors"] == [] and index["tasks"]["demo25-rev-demo"]["admitted"]
    assert [c["id"] for c in index["challenges"]] == ["demo25-rev-demo"]
    # A reject still screens a task out, recipe or not.
    monkeypatch.setattr(pool, "load_pool", lambda *a: [dict(task_row(), reject="excluded during handout integrity review")])
    index = pool.prepare_pool(root=root)
    assert index["tasks"]["demo25-rev-demo"]["errors"] == ["screened out: excluded during handout integrity review"]
    assert index["challenges"] == []
    # A malformed id is still reported as such, not as a missing recipe.
    monkeypatch.setattr(pool, "load_pool", lambda *a: [dict(task_row(), id="Demo25-rev-demo")])
    index = pool.prepare_pool(root=root)
    assert index["tasks"]["Demo25-rev-demo"]["errors"] == ["bad tough task id 'Demo25-rev-demo'"]


def test_the_probe_sends_a_recipe_probe_first(monkeypatch):
    import socket
    import threading
    monkeypatch.setattr(pool, "PROBE_WAIT_S", 0.5)
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]

    def serve():  # answers only after a line "# EOF", like Miku Jail; otherwise holds the connection silently
        for _ in range(8):
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(1)
                data = b""
                try:
                    while b"# EOF\n" not in data:
                        chunk = conn.recv(100)
                        if not chunk:
                            break
                        data += chunk
                    if b"# EOF\n" in data:
                        conn.sendall(b"1\n")
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    try:
        assert pool.answers("127.0.0.1", port, b"print(1)\n# EOF\n") == "reply to b'prin'"
    finally:
        server.close()
