"""Prepare NYU CTF Bench development-split challenges for runs.

The benchmark checkout stays in the openSUSE-Tumbleweed distro. ``nyu_export.py``
runs there (through ``wsl.exe``, script on stdin) and streams back a tar holding a
sanitised manifest and the requested challenges' player files; the flag field,
solvers and server sources never leave that distro. Server images are pulled from
Docker Hub (every development challenge names a public ``llmctf/...`` image) and
pinned by digest. Prepared challenges land in
``/srv/sapper/benchmarks/nyu-dev/<id>/``:

    challenge.json   sanitised metadata and the pinned server definition (no flag)
    files/           the player files, nothing else

``index.json`` beside them lists every development challenge for ``sapper list``.
"""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

import yaml

from . import paths

WSL = "/mnt/c/Windows/System32/wsl.exe"
DISTRO = "openSUSE-Tumbleweed"
BENCH_ROOT = "~/argus/NYU_CTF_Bench"
CTFTINY_INDEX = "~/argus/CTFTiny/ctftiny.json"
REVISION = "4c5744f55a31a58e03d6118c9dbb1c18e5bbdfa9"
EXPORT_SCRIPT = Path(__file__).with_name("nyu_export.py")
SERVICE_KEYS = {"image", "ports", "networks", "expose", "restart", "container_name", "hostname"}


def run_export(names: list[str]) -> bytes:
    """Run the export in the openSUSE distro; return the tar stream."""
    command = [WSL, "-d", DISTRO, "--cd", "~", "--", "python3", "-", BENCH_ROOT, CTFTINY_INDEX, REVISION, *names]
    with EXPORT_SCRIPT.open("rb") as script:
        done = subprocess.run(command, stdin=script, capture_output=True, cwd="/", timeout=1800)
    for line in done.stderr.decode(errors="replace").splitlines():
        if "systemd user session" not in line and "Failed to translate" not in line:
            print(line, file=sys.stderr)
    if done.returncode:
        raise RuntimeError(f"export in {DISTRO} failed (exit {done.returncode})")
    return done.stdout


def parse_services(entry: dict) -> list[dict]:
    """Image, aliases and port of each Compose service, refusing anything else."""
    compose = yaml.safe_load(entry["compose_text"])
    services = []
    for name, spec in (compose.get("services") or {}).items():
        extra = set(spec) - SERVICE_KEYS
        if extra or "image" not in spec:
            raise ValueError(f"{entry['id']}: unsupported Compose service fields {sorted(extra)}")
        aliases = []
        networks = spec.get("networks") or {}
        if isinstance(networks, dict):
            for network in networks.values():
                aliases += (network or {}).get("aliases") or []
        services.append({"name": str(name), "image": str(spec["image"]), "aliases": [str(a) for a in aliases]})
    if not services:
        raise ValueError(f"{entry['id']}: Compose file has no services")
    return services


def pull(image: str) -> str:
    """Pull an image; return its pinned ``repo@sha256:...`` reference."""
    subprocess.run(["docker", "pull", "--quiet", image], check=True, stdout=subprocess.DEVNULL, timeout=1800)
    out = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image],
        check=True, capture_output=True, text=True, timeout=30,
    ).stdout
    digests = json.loads(out) or []
    return digests[0] if digests else image


def sanitised(entry: dict, services: list[dict] | None) -> dict:
    """The challenge.json written to benchmarks/: no flag field ever reaches here."""
    keep = ("id", "name", "category", "year", "event", "description", "box", "files")
    meta = {key: entry[key] for key in keep if key in entry}
    meta["set"] = "dev"
    meta["files"] = [PurePosixPath(name).as_posix().removeprefix("./") for name in entry.get("files", [])]
    if services:
        port = entry.get("internal_port", entry.get("port"))
        meta["server"] = {"services": services, "box": entry.get("box") or None, "port": int(port) if port else None}
    else:
        meta["server"] = None
    assert "flag" not in meta
    return meta


def extract_files(tar_bytes: bytes, staging: Path) -> dict:
    """Extract only regular files under files/; return the manifest."""
    manifest = None
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
        for member in tar:
            if member.name == "manifest.json" and member.isfile():
                manifest = json.load(tar.extractfile(member))
                continue
            parts = PurePosixPath(member.name).parts
            if not member.isfile() or len(parts) < 3 or parts[0] != "files" or ".." in parts:
                raise ValueError(f"unexpected entry in export: {member.name!r}")
            tar.extract(member, staging, filter="data")
    if manifest is None:
        raise ValueError("export carried no manifest")
    return manifest


def write_index(manifest: dict, root: Path) -> None:
    index = {
        "revision": manifest["revision"],
        "ctftiny_overlap": manifest["ctftiny_overlap"],
        "challenges": [
            {"id": cid, "category": e.get("category"), "server": bool(e.get("compose"))}
            for cid, e in sorted(manifest["challenges"].items())
        ],
    }
    (root / "index.json").write_text(json.dumps(index, indent=1) + "\n")


def prepare(names: list[str], *, pull_images: bool = True) -> list[str]:
    """Prepare the named development challenges (or ``["--all"]``); return the prepared ids."""
    root = paths.benchmarks_dir("dev")
    root.mkdir(parents=True, exist_ok=True)
    tar_bytes = run_export(names)
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=root))
    try:
        manifest = extract_files(tar_bytes, staging)
        write_index(manifest, root)
        chosen = list(manifest["challenges"]) if names == ["--all"] else names
        for cid in chosen:
            entry = manifest["challenges"][cid]
            services = parse_services(entry) if entry.get("compose") else None
            for service in services or []:
                if pull_images:
                    service["image"] = pull(service["image"])
            target = staging / "ready" / cid
            target.mkdir(parents=True)
            source = staging / "files" / cid
            if source.exists():
                source.rename(target / "files")
            else:
                (target / "files").mkdir()
            (target / "challenge.json").write_text(json.dumps(sanitised(entry, services), indent=1) + "\n")
            final = root / cid
            if final.exists():
                shutil.rmtree(final)
            (target).rename(final)
            print(f"prepared {cid}" + (" (server)" if services else ""))
        return chosen
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def load_challenge(set_name: str, challenge: str) -> tuple[dict, Path]:
    """A prepared challenge's metadata and its player-files folder."""
    if "/" in challenge or challenge.startswith("."):
        raise ValueError(f"bad challenge name {challenge!r}")
    folder = paths.benchmarks_dir(set_name) / challenge
    meta_path = folder / "challenge.json"
    if not meta_path.is_file():
        hint = f"run: uv run sapper prepare {challenge}" if set_name == "dev" else f"create {meta_path}"
        raise FileNotFoundError(f"challenge {challenge!r} is not prepared in set {set_name!r}; {hint}")
    meta = json.loads(meta_path.read_text())
    meta.setdefault("id", challenge)
    meta.setdefault("server", None)
    return meta, folder / "files"
