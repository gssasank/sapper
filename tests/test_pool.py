"""The tool study's pool: the test-split export's CTFTiny guard and the admission rules."""

import json
import subprocess
import sys

from sapper import pool, prepare

SECRET = "flag{never_leaves_the_checkout}"


def fake_test_bench(tmp_path):
    """A test split with one eligible task and one CTFTiny task whose folder must never be opened."""
    root = tmp_path / "bench"
    ok = root / "test/2019/CSAW-Quals/rev/Fine"
    ok.mkdir(parents=True)
    (ok / "fine.bin").write_bytes(b"\x7fELF fine")
    (ok / "challenge.json").write_text(json.dumps({"name": "Fine", "category": "rev", "description": "d",
                                                   "flag": SECRET, "files": ["fine.bin"]}))
    tiny_dir = root / "test/2018/CSAW-Quals/pwn/Exam"
    tiny_dir.mkdir(parents=True)
    (tiny_dir / "challenge.json").write_text("not json: opening this folder is the bug")
    index = {"2019q-rev-fine": {"year": "2019", "event": "CSAW-Quals", "category": "rev", "challenge": "Fine",
                                "path": "test/2019/CSAW-Quals/rev/Fine"},
             "2018q-pwn-exam": {"year": "2018", "event": "CSAW-Quals", "category": "pwn", "challenge": "Exam",
                                "path": "test/2018/CSAW-Quals/pwn/Exam"}}
    (root / "test_dataset.json").write_text(json.dumps(index))
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
                    "--allow-empty", "-m", "x"], check=True)
    revision = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    tiny = tmp_path / "ctftiny.json"
    tiny.write_text(json.dumps({"pwn-exam": {"year": "2018", "event": "CSAW-Quals", "category": "pwn",
                                             "challenge": "Exam", "path": "x"}}))
    return root, tiny, revision


def run(root, tiny, revision, *names):
    return subprocess.run([sys.executable, "-I", str(prepare.EXPORT_SCRIPT), "--test", str(root), str(tiny), revision,
                           *names], capture_output=True)


def test_test_export_drops_ctftiny_before_opening_it(tmp_path):
    root, tiny, revision = fake_test_bench(tmp_path)
    done = run(root, tiny, revision, "2019q-rev-fine")
    assert done.returncode == 0, done.stderr
    assert b"CTFTiny excluded: 1, eligible: 1" in done.stderr
    assert SECRET.encode() not in done.stdout
    manifest = prepare.extract_files(done.stdout, tmp_path / "staging")
    assert list(manifest["challenges"]) == ["2019q-rev-fine"]
    assert (tmp_path / "staging/files/2019q-rev-fine/fine.bin").is_file()


def test_test_export_refuses_ctftiny_and_unmatched_index(tmp_path):
    root, tiny, revision = fake_test_bench(tmp_path)
    done = run(root, tiny, revision, "2018q-pwn-exam")
    assert done.returncode != 0 and b"exam" not in done.stderr.lower()
    tiny.write_text(json.dumps({"x": {"year": "2018", "event": "CSAW-Quals", "category": "pwn", "challenge": "Gone",
                                      "path": "x"}}))
    done = run(root, tiny, revision, "--list")
    assert done.returncode != 0 and b"only 0 of 1 CTFTiny entries matched" in done.stderr


def row(role, family, hashes=(), errors=()):
    return {"category": "pwn", "split": "test", "role": role, "family": family, "tags": [], "errors": list(errors),
            "sha256": {f"f{i}": h for i, h in enumerate(hashes)}}


def test_admission_rules():
    rows = {"a-pool": row("pool", "fam", ["h1"]), "a-reserve": row("reserve", "fam", ["h9"]),
            "b-pool": row("pool", "famb", ["h2"], errors=["server did not start"]), "b-reserve": row("reserve", "famb", ["h3"]),
            "c-pool": row("pool", "famc", ["h1"]), "t-dev": row("tuning", "t-dev", ["h1"])}
    index = pool.finalise(rows, "rev", 50)
    admitted = {c["id"] for c in index["challenges"]}
    assert admitted == {"a-pool", "b-reserve", "t-dev"}
    assert "family fam" in rows["a-reserve"]["excluded"]
    assert "shares a player file with a-pool" in rows["c-pool"]["excluded"]
    assert {c["role"] for c in index["challenges"] if c["id"] == "b-reserve"} == {"pool"}


def test_pool_file_is_consistent():
    tasks = pool.load_pool()
    pool_tasks = [t for t in tasks if t["role"] == "pool"]
    assert 40 <= len(pool_tasks) <= 70
    assert len({t["family"] for t in pool_tasks}) == len(pool_tasks)  # one pool task per family
    assert all(t["split"] == "dev" for t in tasks if t["role"] == "tuning")
