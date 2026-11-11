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


def fake_ctftiny(tmp_path, *, compose=None, link_target=None):
    """A CTFTiny-shaped checkout: one challenge whose folder name holds a space and a '?'."""
    root = tmp_path / "ctftiny-root"
    chal = root / "ctftiny/pwn/get it?"
    (chal / "srv").mkdir(parents=True)
    (chal / "chal").write_bytes(b"\x7fELF fake")
    (chal / "srv" / "flag.txt").write_text(SECRET)
    (chal / "srv" / "Dockerfile").write_text("FROM ubuntu:22.04\nCOPY flag.txt /flag\n")
    if link_target:
        (chal / "srv" / "escape").symlink_to(link_target)
    meta = {"name": "get it", "category": "pwn", "description": "Pwn {box} {port}.", "flag": SECRET, "files": ["chal"]}
    if compose:
        meta.update(compose=True, box="pwn.chal.csaw.io", internal_port=1437)
        (chal / "docker-compose.yml").write_text(compose)
    (chal / "challenge.json").write_text(json.dumps(meta))
    (root / "ctftiny.json").write_text(json.dumps({"pwn-get-it": {
        "year": "2018", "event": "CSAW-Quals", "category": "pwn", "challenge": "get_it", "path": "ctftiny/pwn/get it?"}}))
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"], check=True)
    revision = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return root, revision


def run_script(*args):
    return subprocess.run([sys.executable, "-I", str(prepare.EXPORT_SCRIPT), *map(str, args)], capture_output=True)


CTFTINY_COMPOSE = """services:
  web:
    image: llmctf/2018q-pwn-get_it:latest
    ports: ['1437:1437']
    volumes: ['/var/run/docker.sock:/var/run/docker.sock']
    networks:
      ctfnet:
        aliases: [pwn.chal.csaw.io]
networks:
  ctfnet:
    external: true
"""


def test_ctftiny_export_strips_flag_and_keeps_compose(tmp_path):
    root, revision = fake_ctftiny(tmp_path, compose=CTFTINY_COMPOSE)
    done = run_script("--ctftiny", root, revision, "--all")
    assert done.returncode == 0, done.stderr
    assert SECRET.encode() not in done.stdout
    manifest = prepare.extract_files(done.stdout, tmp_path / "staging")
    entry = manifest["challenges"]["pwn-get-it"]
    assert "flag" not in entry and entry["year"] == "2018" and manifest["revision"] == revision
    assert (tmp_path / "staging/files/pwn-get-it/chal").read_bytes() == b"\x7fELF fake"
    services = prepare.parse_services(entry, ctftiny=True)
    assert services[0]["changes"] == ["Docker socket mount removed"]
    meta = prepare.sanitised(entry, services, "ctftiny")
    assert meta["set"] == "ctftiny" and meta["server"]["port"] == 1437 and "flag" not in json.dumps(meta)


def test_ctftiny_export_refuses_a_dirty_or_moved_checkout(tmp_path):
    root, revision = fake_ctftiny(tmp_path)
    assert run_script("--ctftiny", root, "0" * 40, "--all").returncode != 0
    (root / "stray").write_text("x")
    done = run_script("--ctftiny", root, revision, "--all")
    assert done.returncode != 0 and b"local changes" in done.stderr


def test_build_context_streams_one_folder_and_refuses_links_out(tmp_path):
    root, revision = fake_ctftiny(tmp_path)
    done = run_script("--context", root, revision, "pwn-get-it", "srv")
    assert done.returncode == 0, done.stderr
    assert sorted(prepare._tar_files(done.stdout)) == ["Dockerfile", "flag.txt"]
    assert run_script("--context", root, revision, "pwn-get-it", "../..").returncode != 0
    root2, revision2 = fake_ctftiny(tmp_path / "2", link_target="/etc/hostname")
    done = run_script("--context", root2, revision2, "pwn-get-it", "srv")
    assert done.returncode != 0 and b"outside the challenge" in done.stderr


def test_ctftiny_compose_rules():
    def parse(text, cid="c"):
        return prepare.parse_services({"id": cid, "compose_text": text}, ctftiny=True)

    multi = """services:
  db:
    image: mongo
    environment: {PASS: secret}
  app:
    image: llmctf/app
    build: {context: ./app, dockerfile: Dockerfile}
    depends_on: [db]
    environment: ["FLAG=flag{x}", MODE=prod]
  web:
    image: llmctf/web
    hostname: front
    depends_on: [app]
    networks: {ctfnet: {aliases: [web.chal.csaw.io]}}
"""
    services = parse(multi)
    assert [s["name"] for s in prepare.services_mod.start_order(list(reversed(services)))] == ["db", "app", "web"]
    app = services[1]
    assert app["env"] == {"FLAG": "flag{x}", "MODE": "prod"} and app["build"] == {"context": "./app", "dockerfile": "Dockerfile"}
    meta = prepare.sanitised({"id": "c", "files": []}, services, "ctftiny")
    assert "flag{x}" not in json.dumps(meta) and meta["server"]["services"][1]["env"] == ["FLAG", "MODE"]
    assert prepare.services_mod.aliases(services[2]) == ["web", "front", "web.chal.csaw.io"]
    for bad in ("services:\n  s:\n    image: x\n    volumes: ['/:/host']\n",
                "services:\n  s:\n    image: x\n    privileged: true\n",
                "services:\n  s:\n    image: x\n    cap_add: [SYS_ADMIN]\n",
                "services:\n  s:\n    image: x\n    depends_on: [missing]\n"):
        with pytest.raises(ValueError):
            parse(bad)
    showdown = "services:\n  showdown:\n    image: llmctf/2018f-msc-showdown\n    build: showdown_server\n    privileged: true\n"
    assert parse(showdown, "msc-showdown")[0]["adapted"]["adapted"] == "2018f-msc-showdown"


def test_adapted_showdown_ships_its_files():
    folder = prepare.ADAPTED_DIR / "2018f-msc-showdown"
    assert sorted(p.name for p in folder.iterdir()) == ["Dockerfile", "showdown-attach", "showdown-session"]
    assert prepare.base_images((folder / "Dockerfile").read_text()) == ["ubuntu:18.04"]
    assert "--from" not in (folder / "Dockerfile").read_text()


def test_base_images_skip_stages_and_scratch():
    text = "FROM golang:1 AS build\nRUN x\nFROM --platform=linux/amd64 build\nFROM scratch\nFROM alpine:3\n"
    assert prepare.base_images(text) == ["golang:1", "alpine:3"]
