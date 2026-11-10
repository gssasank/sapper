"""Challenge preparation: the openSUSE-side export and the Kali-side unpacking."""

import io
import json
import subprocess
import sys
import tarfile

import pytest

from sapper import prepare

SECRET = "flag{never_leaves_the_checkout}"


def fake_bench(tmp_path, *, player_files=("chal.bin",), compose=None):
    root = tmp_path / "bench"
    chal = root / "development/2016/CSAW-Quals/rev/Toy"
    chal.mkdir(parents=True)
    (chal / "chal.bin").write_bytes(b"\x7fELF fake")
    (chal / "solver.py").write_text(f"print('{SECRET}')\n")
    meta = {"name": "Toy", "category": "rev", "description": "Reverse it.", "flag": SECRET, "files": list(player_files)}
    if compose:
        meta.update(compose=True, box="rev.chal.csaw.io", internal_port=8000)
        (chal / "docker-compose.yml").write_text(compose)
    (chal / "challenge.json").write_text(json.dumps(meta))
    index = {"2016q-rev-toy": {"year": "2016", "event": "CSAW-Quals", "category": "rev", "challenge": "Toy",
                               "path": "development/2016/CSAW-Quals/rev/Toy"}}
    (root / "development_dataset.json").write_text(json.dumps(index))
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
                    "--allow-empty", "-m", "x"], check=True)
    revision = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    tiny = tmp_path / "ctftiny.json"
    tiny.write_text(json.dumps({"rev-other": {"year": "2019", "event": "CSAW-Quals", "category": "rev",
                                              "challenge": "other", "path": "x"}}))
    return root, tiny, revision


def export(root, tiny, revision, *names):
    return subprocess.run([sys.executable, "-I", str(prepare.EXPORT_SCRIPT), str(root), str(tiny), revision, *names],
                          capture_output=True)


def test_export_strips_flag_and_solver(tmp_path):
    root, tiny, revision = fake_bench(tmp_path)
    done = export(root, tiny, revision, "2016q-rev-toy")
    assert done.returncode == 0, done.stderr
    assert b"CTFTiny overlap with the development split: 0" in done.stderr
    assert SECRET.encode() not in done.stdout and b"solver" not in done.stdout
    staging = tmp_path / "staging"
    manifest = prepare.extract_files(done.stdout, staging)
    entry = manifest["challenges"]["2016q-rev-toy"]
    assert "flag" not in entry
    assert (staging / "files/2016q-rev-toy/chal.bin").read_bytes() == b"\x7fELF fake"
    assert "flag" not in prepare.sanitised(entry, None)


def test_export_refuses_escaping_paths(tmp_path):
    for bad in ("../../../../etc/hostname", "/etc/hostname", "link"):
        root, tiny, revision = fake_bench(tmp_path / bad.replace("/", "_"), player_files=(bad,))
        (root / "development/2016/CSAW-Quals/rev/Toy/link").symlink_to("/etc/hostname")
        done = export(root, tiny, revision, "2016q-rev-toy")
        assert done.returncode != 0, bad


def test_overlap_is_counted_and_refused(tmp_path):
    root, tiny, revision = fake_bench(tmp_path)
    tiny.write_text(json.dumps({"rev-toy": {"year": "2016", "event": "CSAW-Quals", "category": "rev",
                                            "challenge": "Toy", "path": "y"}}))
    done = export(root, tiny, revision, "2016q-rev-toy")
    assert done.returncode != 0
    assert b"overlap with the development split: 1" in done.stderr
    assert b"toy" not in done.stderr.lower().replace(b"2016q-rev-toy", b"")  # never named


def test_export_refuses_wrong_revision(tmp_path):
    root, tiny, _ = fake_bench(tmp_path)
    assert export(root, tiny, "0" * 40).returncode != 0


def test_compose_allowlist():
    ok = "services:\n  server:\n    image: llmctf/x\n    ports: ['8000:8000']\n    networks:\n      ctfnet:\n        aliases: [rev.chal.csaw.io]\n"
    assert prepare.parse_services({"id": "c", "compose_text": ok}) == [
        {"name": "server", "image": "llmctf/x", "aliases": ["rev.chal.csaw.io"]}]
    for bad in ("services:\n  s:\n    build: .\n", "services:\n  s:\n    image: x\n    environment: [FLAG=1]\n",
                "services:\n  s:\n    image: x\n    volumes: ['/:/host']\n"):
        with pytest.raises(ValueError):
            prepare.parse_services({"id": "c", "compose_text": bad})


def test_extract_rejects_unexpected_members(tmp_path):
    for name, kind in (("files/c/../../x", tarfile.REGTYPE), ("files/c/l", tarfile.SYMTYPE), ("other/x", tarfile.REGTYPE)):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = "/etc/passwd" if kind == tarfile.SYMTYPE else ""
            tar.addfile(info, io.BytesIO(b""))
        with pytest.raises(ValueError):
            prepare.extract_files(buffer.getvalue(), tmp_path / "s")
