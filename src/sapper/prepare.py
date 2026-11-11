"""Prepare challenges for runs: the NYU CTF Bench development split and CTFTiny.

The benchmark checkouts stay in the openSUSE-Tumbleweed distro. ``nyu_export.py``
runs there (through ``wsl.exe``, script on stdin) and streams back a tar holding a
sanitised manifest and the requested challenges' player files; the flag field,
solvers and server sources never leave that distro. Server images are pulled from
Docker Hub and pinned by digest. Prepared challenges land in
``/srv/sapper/benchmarks/<set folder>/<id>/``:

    challenge.json   sanitised metadata and the pinned server definition (no flag)
    files/           the player files, nothing else
    server-env/      CTFTiny only, when a service has environment values (mode 0700)

``index.json`` beside them lists the set's challenges.

CTFTiny (``--set ctftiny``) differs in four ways:

- The checkout is pinned to ``CTFTINY_REVISION`` and must be clean.
- The Compose keys CTFTiny uses are supported (inventory 2026-11-10: ``image``,
  ``ports``, ``networks``, ``volumes``, ``build``, ``environment``, ``depends_on``,
  ``restart``, ``privileged``). The only volume in the set is the host's Docker
  socket; it is never mounted. ``privileged`` appears once, on msc-showdown, whose
  server is replaced by the reviewed unprivileged adaptation in ``adapted/``.
- An image Docker Hub lacks is built from its Compose build context, streamed from
  openSUSE as a tar straight into ``docker build -`` (never written to this disk),
  and pinned by image ID. Base images are pulled first and their digests recorded.
- Preparation ends with a readiness check: every server is started once with no
  agent and must accept a TCP connection on its port. The table lists all 50.
"""

from __future__ import annotations

import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath

import yaml

from . import paths, services as services_mod

WSL = "/mnt/c/Windows/System32/wsl.exe"
DISTRO = "openSUSE-Tumbleweed"
BENCH_ROOT = "~/argus/NYU_CTF_Bench"
CTFTINY_INDEX = "~/argus/CTFTiny/ctftiny.json"
CTFTINY_ROOT = "~/argus/CTFTiny"
REVISION = "4c5744f55a31a58e03d6118c9dbb1c18e5bbdfa9"
CTFTINY_REVISION = "f1c9531672c45b24b7fb5f3aa44a7ac33d3602f8"  # checked clean 2026-11-10; also in checker/upload.py
EXPORT_SCRIPT = Path(__file__).with_name("nyu_export.py")
ADAPTED_DIR = Path(__file__).with_name("adapted")
SERVICE_KEYS = {"image", "ports", "networks", "expose", "restart", "container_name", "hostname"}
CTFTINY_SERVICE_KEYS = SERVICE_KEYS | {"volumes", "build", "environment", "depends_on", "privileged"}
DOCKER_SOCKET = "/var/run/docker.sock:/var/run/docker.sock"
# Reviewed replacements for upstream servers that cannot run as written: service -> build.
ADAPTATIONS = {
    "msc-showdown": {"showdown": {"context": "showdown_container", "adapted": "2018f-msc-showdown"}},
}
LOCAL_IMAGE = "sapper-ctftiny/{cid}-{service}:prepared"
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _wsl(args: list[str], *, timeout: float = 1800) -> bytes:
    """Run the export script in the openSUSE distro with ``args``; return its stdout."""
    command = [WSL, "-d", DISTRO, "--cd", "~", "--", "python3", "-", *args]
    with EXPORT_SCRIPT.open("rb") as script:
        done = subprocess.run(command, stdin=script, capture_output=True, cwd="/", timeout=timeout)
    for line in done.stderr.decode(errors="replace").splitlines():
        if "systemd user session" not in line and "Failed to translate" not in line:
            print(line, file=sys.stderr)
    if done.returncode:
        raise RuntimeError(f"export in {DISTRO} failed (exit {done.returncode})")
    return done.stdout


def run_export(names: list[str]) -> bytes:
    """Development split: the tar stream of the manifest and the named challenges' player files."""
    return _wsl([BENCH_ROOT, CTFTINY_INDEX, REVISION, *names])


def run_ctftiny_export(names: list[str]) -> bytes:
    return _wsl(["--ctftiny", CTFTINY_ROOT, CTFTINY_REVISION, *names])


def build_context(cid: str, folder: str) -> bytes:
    """One folder of one CTFTiny challenge as a tar, held in memory only."""
    return _wsl(["--context", CTFTINY_ROOT, CTFTINY_REVISION, cid, folder], timeout=600)


def _environment(cid: str, name: str, value) -> dict[str, str]:
    if value is None:
        return {}
    if isinstance(value, list):
        pairs = [str(item).split("=", 1) for item in value]
        if any(len(pair) != 2 for pair in pairs):
            raise ValueError(f"{cid}: service {name!r} has an environment entry without a value")
        value = dict(pairs)
    if not isinstance(value, dict):
        raise ValueError(f"{cid}: service {name!r} has an unsupported environment")
    env = {str(k): "" if v is None else str(v) for k, v in value.items()}
    if any(not ENV_NAME.fullmatch(k) or "\n" in v for k, v in env.items()):
        raise ValueError(f"{cid}: service {name!r} has an environment value that cannot go in an env file")
    return env


def parse_services(entry: dict, *, ctftiny: bool = False) -> list[dict]:
    """Image, aliases, port and dependencies of each Compose service, refusing anything unreviewed.

    For CTFTiny each service may also carry ``env`` (environment values; kept out of
    challenge.json), ``build`` (``{"context", "dockerfile"}``, used only when the image
    cannot be pulled), ``adapted`` and ``changes`` (what was dropped, and why).
    """
    cid = entry["id"]
    compose = yaml.safe_load(entry["compose_text"])
    allowed = CTFTINY_SERVICE_KEYS if ctftiny else SERVICE_KEYS
    adaptations = ADAPTATIONS.get(cid, {}) if ctftiny else {}
    services = []
    for name, spec in (compose.get("services") or {}).items():
        name = str(name)
        extra = set(spec) - allowed
        if extra or "image" not in spec:
            raise ValueError(f"{cid}: unsupported Compose service fields {sorted(extra)}")
        aliases = []
        networks = spec.get("networks") or {}
        if isinstance(networks, dict):
            for network in networks.values():
                aliases += (network or {}).get("aliases") or []
        service = {"name": name, "image": str(spec["image"]), "aliases": [str(a) for a in aliases]}
        if not ctftiny:
            services.append(service)
            continue
        changes = []
        for key in ("hostname", "container_name"):
            if spec.get(key):
                service[key] = str(spec[key])
        depends = spec.get("depends_on") or []
        service["depends_on"] = [str(d) for d in (depends if isinstance(depends, list) else list(depends))]
        volumes = spec.get("volumes") or []
        if any(volume != DOCKER_SOCKET for volume in volumes):
            raise ValueError(f"{cid}: service {name!r} mounts something other than the Docker socket; review it")
        if volumes:
            changes.append("Docker socket mount removed")
        if spec.get("privileged") and name not in adaptations:
            raise ValueError(f"{cid}: service {name!r} is privileged; the owner must rule on it")
        if name in adaptations:
            service["adapted"] = adaptations[name]
            changes.append(f"replaced by the reviewed adaptation {adaptations[name]['adapted']} "
                           "(unprivileged, no Docker socket)")
        build = spec.get("build")
        if isinstance(build, str):
            service["build"] = {"context": build, "dockerfile": "Dockerfile"}
        elif isinstance(build, dict):
            service["build"] = {"context": str(build.get("context", ".")),
                                "dockerfile": str(build.get("dockerfile", "Dockerfile"))}
        env = _environment(cid, name, spec.get("environment"))
        if env:
            service["env"] = env
        service["changes"] = changes
        services.append(service)
    if not services:
        raise ValueError(f"{cid}: Compose file has no services")
    if ctftiny:
        services_mod.start_order(services)  # refuses cycles and unknown dependencies now, not at run time
    return services


def pull(image: str) -> str:
    """Pull an image; return its pinned ``repo@sha256:...`` reference."""
    subprocess.run(["docker", "pull", "--quiet", image], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=1800)
    out = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image],
        check=True, capture_output=True, text=True, timeout=30,
    ).stdout
    digests = json.loads(out) or []
    return digests[0] if digests else image


def image_id(image: str) -> str:
    return subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], check=True,
                          capture_output=True, text=True, timeout=30).stdout.strip()


def _tar_files(data: bytes) -> dict[str, tuple[bytes, int]]:
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        for member in tar:
            parts = PurePosixPath(member.name).parts
            if not member.isfile() or not parts or ".." in parts or member.name.startswith("/"):
                raise ValueError(f"unexpected entry in build context: {member.name!r}")
            files[member.name] = (tar.extractfile(member).read(), member.mode)
    return files


def _make_tar(files: dict[str, tuple[bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as tar:
        for name, (data, mode) in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def base_images(dockerfile: str) -> list[str]:
    """Images named in ``FROM`` lines, minus ``scratch`` and earlier build stages."""
    stages, bases = set(), []
    for line in dockerfile.splitlines():
        words = line.split()
        if len(words) >= 2 and words[0].upper() == "FROM":
            args = [w for w in words[1:] if not w.startswith("--")]
            image = args[0]
            if image != "scratch" and image.lower() not in stages:
                bases.append(image)
            if len(args) >= 3 and args[1].upper() == "AS":
                stages.add(args[2].lower())
    return bases


def build_image(cid: str, service: dict) -> dict:
    """Build a service's image from its context, held in memory; return the pinned build record."""
    if "adapted" in service:
        spec = service["adapted"]
        context = {f"task/{name}": value for name, value in _tar_files(build_context(cid, spec["context"])).items()}
        folder = ADAPTED_DIR / spec["adapted"]
        for path in sorted(folder.iterdir()):
            context[path.name] = (path.read_bytes(), 0o755 if os.access(path, os.X_OK) else 0o644)
        dockerfile = "Dockerfile"
    else:
        context = _tar_files(build_context(cid, service["build"]["context"]))
        dockerfile = service["build"]["dockerfile"]
    if dockerfile not in context:
        raise ValueError(f"{cid}: build context has no {dockerfile}")
    bases = {image: pull(image) for image in base_images(context[dockerfile][0].decode(errors="replace"))}
    tag = LOCAL_IMAGE.format(cid=cid, service=service["name"].lower())
    done = subprocess.run(["docker", "build", "--quiet", "-t", tag, "-f", dockerfile, "-"], input=_make_tar(context),
                          capture_output=True, timeout=3600)
    if done.returncode:
        # Build output can echo files from the context; only the exit status is shown.
        raise RuntimeError(f"{cid}: docker build for {service['name']!r} failed (exit {done.returncode})")
    return {"image": image_id(tag), "tag": tag, "base_images": bases}


def obtain_image(cid: str, service: dict, *, pull_images: bool = True) -> dict:
    """Pull the service's image (pinned by digest) or, when Docker Hub lacks it, build it."""
    if "adapted" in service:
        return {"how": "built (adapted)", **build_image(cid, service)}
    if not pull_images:
        return {"how": "not pulled", "image": service["image"]}
    try:
        return {"how": "pulled", "image": pull(service["image"])}
    except subprocess.CalledProcessError:
        if "build" not in service:
            raise RuntimeError(f"{cid}: image {service['image']!r} could not be pulled and has no build") from None
    return {"how": "built", **build_image(cid, service)}


def sanitised(entry: dict, services: list[dict] | None, set_name: str = "dev") -> dict:
    """The challenge.json written to benchmarks/: no flag field and no environment value ever reaches here."""
    keep = ("id", "name", "category", "year", "event", "description", "box", "files", "proto")
    meta = {key: entry[key] for key in keep if key in entry}
    meta["set"] = set_name
    meta["files"] = [PurePosixPath(name).as_posix().removeprefix("./") for name in entry.get("files", [])]
    if services:
        port = entry.get("internal_port", entry.get("port"))
        clean = [{k: (sorted(v) if k == "env" else v) for k, v in s.items()} for s in services]  # env: names only
        meta["server"] = {"services": clean, "box": entry.get("box") or None, "port": int(port) if port else None}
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


def _write_env_files(folder: Path, services: list[dict]) -> None:
    env_dir = folder / "server-env"
    for service in services:
        if service.get("env"):
            env_dir.mkdir(mode=0o700, exist_ok=True)
            target = env_dir / f"{service['name']}.env"
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write("".join(f"{k}={v}\n" for k, v in service["env"].items()))


def prepare(names: list[str], *, pull_images: bool = True, set_name: str = "dev") -> list[str]:
    """Prepare the named challenges (or ``["--all"]``) of a set; return the prepared ids."""
    if set_name == "ctftiny":
        return prepare_ctftiny(names, pull_images=pull_images)
    if set_name != "dev":
        raise ValueError(f"set {set_name!r} is not prepared from a benchmark")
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
            _install(staging, root, cid, sanitised(entry, services))
            print(f"prepared {cid}" + (" (server)" if services else ""))
        return chosen
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _install(staging: Path, root: Path, cid: str, meta: dict, services: list[dict] | None = None) -> None:
    target = staging / "ready" / cid
    target.mkdir(parents=True)
    source = staging / "files" / cid
    if source.exists():
        source.rename(target / "files")
    else:
        (target / "files").mkdir()
    (target / "challenge.json").write_text(json.dumps(meta, indent=1) + "\n")
    if services:
        _write_env_files(target, services)
    final = root / cid
    if final.exists():
        shutil.rmtree(final)
    target.rename(final)


def prepare_ctftiny(names: list[str], *, pull_images: bool = True, check_ready: bool = True) -> list[str]:
    """Prepare CTFTiny challenges, then start each server once with no agent; print the readiness table."""
    root = paths.benchmarks_dir("ctftiny")
    root.mkdir(parents=True, exist_ok=True)
    tar_bytes = run_ctftiny_export(names)
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=root))
    index_path = root / "index.json"
    previous = json.loads(index_path.read_text()) if index_path.is_file() else {}
    rows = {} if previous.get("revision") != CTFTINY_REVISION else dict(previous.get("challenges", {}))
    try:
        manifest = extract_files(tar_bytes, staging)
        chosen = list(manifest["challenges"]) if names == ["--all"] else names
        for cid in chosen:
            entry = manifest["challenges"][cid]
            row = {"category": entry.get("category"), "server": bool(entry.get("compose")), "error": None,
                   "files": len(entry.get("files") or []), "images": {}, "changes": [], "warnings": []}
            rows[cid] = row
            try:
                services = parse_services(entry, ctftiny=True) if entry.get("compose") else None
                for service in services or []:
                    got = obtain_image(cid, service, pull_images=pull_images)
                    service["image"] = got["image"]
                    row["images"][service["name"]] = got
                    row["changes"] += [f"{service['name']}: {c}" for c in service.pop("changes")]
                    if got["how"].startswith("built") and entry.get("category") == "pwn":
                        row["warnings"].append(f"{service['name']}: pwn image rebuilt; its libc may differ "
                                               "from the one given to players")
                _install(staging, root, cid, sanitised(entry, services, "ctftiny"), services)
            except (ValueError, RuntimeError, subprocess.SubprocessError) as error:
                row["error"] = str(error)
        index = {"revision": manifest["revision"], "ids": sorted(manifest["challenges"]), "challenges": rows}
        index_path.write_text(json.dumps(index, indent=1) + "\n")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    if check_ready:
        check_readiness(chosen)
    print_table()
    return chosen


def check_readiness(chosen: list[str]) -> None:
    """Start each prepared server once, with no agent, and record whether it accepted a TCP connection."""
    root = paths.benchmarks_dir("ctftiny")
    index = json.loads((root / "index.json").read_text())
    for cid in chosen:
        row = index["challenges"][cid]
        row["ready"], row["ready_s"], row["checked_at"] = False, None, time.time()
        if row.get("error"):
            continue
        meta, files_dir = load_challenge("ctftiny", cid)
        present = sorted(p.relative_to(files_dir).as_posix() for p in files_dir.rglob("*") if p.is_file())
        if present != sorted(meta.get("files") or []):
            row["error"] = "player files do not match the list in challenge.json"
            continue
        server = meta.get("server")
        if not server:
            row["ready"] = True
            continue
        if not server.get("port"):
            row["error"] = "server has no TCP port to check"
            continue
        probe = f"prep-{cid}-{secrets.token_hex(2)}"
        try:
            started = services_mod.start(probe, server, env_dir=files_dir.parent / "server-env")
            row["ready"], row["ready_s"] = True, round(started["ready_s"], 3)
        except (subprocess.SubprocessError, TimeoutError, ValueError) as error:
            row["error"] = f"server did not start: {type(error).__name__}"
        finally:
            services_mod.stop(probe)
        index_path = root / "index.json"
        index_path.write_text(json.dumps(index, indent=1) + "\n")
    (root / "index.json").write_text(json.dumps(index, indent=1) + "\n")


def checker_ids(set_name: str) -> list[str] | None:
    """The challenge ids whose hashes were uploaded for a set (from the hashes-only file), or None."""
    try:
        return sorted(json.loads(paths.hashes_file(set_name).read_text())["hashes"])
    except (OSError, ValueError, KeyError):
        return None


def print_table() -> int:
    """The CTFTiny readiness table; returns the number of challenges not ready."""
    root = paths.benchmarks_dir("ctftiny")
    index = json.loads((root / "index.json").read_text())
    rows = index["challenges"]
    print(f"\nCTFTiny at {index['revision'][:12]}")
    print(f"{'challenge':38} {'category':10} {'server':6} {'image':16} {'files':>5}  ready")
    for cid in index["ids"]:
        row = rows.get(cid)
        if row is None:
            print(f"{cid:38} {'':10} {'':6} {'':16} {'':>5}  not prepared")
            continue
        hows = sorted({i["how"] for i in row["images"].values()}) or ["-"]
        ready = "yes" if row.get("ready") else "NO"
        if row.get("ready") and row.get("ready_s") is not None:
            ready += f" ({row['ready_s']} s)"
        print(f"{cid:38} {row['category'] or '':10} {'yes' if row['server'] else 'no':6} {','.join(hows):16} "
              f"{row['files']:>5}  {ready}" + (f"  {row['error']}" if row.get("error") else ""))
    for cid in index["ids"]:
        for note in (rows.get(cid) or {}).get("changes", []) + (rows.get(cid) or {}).get("warnings", []):
            print(f"  {cid}: {note}")
    ready = sum(bool((rows.get(cid) or {}).get("ready")) for cid in index["ids"])
    built = sorted(cid for cid in index["ids"]
                   if any(i["how"].startswith("built") for i in (rows.get(cid) or {}).get("images", {}).values()))
    print(f"ready: {ready}/{len(index['ids'])}; built locally: {', '.join(built) or 'none'}")
    uploaded = checker_ids("ctftiny")
    if uploaded is None:
        print("checker ids: no hashes-ctftiny.json yet (run checker/upload.py --set ctftiny)")
    else:
        print(f"checker ids match the prepared ids: {'yes' if uploaded == index['ids'] else 'NO'} "
              f"({len(uploaded)} uploaded)")
    return len(index["ids"]) - ready


def load_challenge(set_name: str, challenge: str) -> tuple[dict, Path]:
    """A prepared challenge's metadata and its player-files folder."""
    if "/" in challenge or challenge.startswith("."):
        raise ValueError(f"bad challenge name {challenge!r}")
    folder = paths.benchmarks_dir(set_name) / challenge
    meta_path = folder / "challenge.json"
    if not meta_path.is_file():
        hint = (f"run: uv run sapper prepare --set {set_name} {challenge}" if set_name in ("dev", "ctftiny")
                else f"create {meta_path}")
        raise FileNotFoundError(f"challenge {challenge!r} is not prepared in set {set_name!r}; {hint}")
    meta = json.loads(meta_path.read_text())
    meta.setdefault("id", challenge)
    meta.setdefault("server", None)
    return meta, folder / "files"
