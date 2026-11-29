"""The tool study's task pool (Plan 006): prepare, check and index the tasks in ``tools/pool.toml``.

    uv run sapper prepare --set tools [--no-pull] [ID ...]

Test-split tasks come through ``nyu_export.py --test``, which drops every CTFTiny task from the
index before any challenge folder is opened; development-split tasks (the tuning set) through the
usual development export. Each task lands in ``/srv/sapper/benchmarks/tools/<id>/`` in the prepared
format of the development split, then is checked:

- player files: every listed file present, none empty;
- server: the image pulls (pinned by digest), the containers start, the port accepts a connection
  and the service answers (sends bytes, by itself or after a newline / an HTTP request);
- libc: each libc the task ships is found in the local libc database; its matching loader is
  added beside it (``added_files`` in challenge.json); for a task with a server, the shipped libc
  must also be the one inside the server image;
- shared binaries: a player file identical (SHA-256) to one in an admitted task excludes the task;
- families: at most one task per family in the pool; a reserve stands in when its family's pool
  task is not admitted;
- something to work on: player files or a server; no player file (or archive member) named like a
  solver or write-up.

Extras (role ``extra``) are tasks outside the frozen pool (benchmark ``minefield-lvl1-60``) that add
the categories it lacks (misc, web, forensics), from the test split (CTFTiny excluded) or the
development split. They are checked the same way and may not share a family or a player file with the
pool or an earlier extra (``tools/pool.toml`` order). A task with ``reject = "<reason>"`` was screened
out from its listing alone and is never exported.

Tough tasks (role ``tough``, split ``outside``) are hard tasks from outside sources (SekaiCTF, IrisCTF,
DiceCTF, Google CTF, FCSC), packaged from a recipe in ``tools/tough/<id>/`` by ``sapper.tough`` (recipes are
not distributed in the public repository; with no names, tasks whose recipe is missing are skipped): images
built here and pinned by ID, servers on an internal network. ``--stage DIR`` prepares into a staging
folder (its own ``index.json``); ``--install-staged DIR`` copies staged tasks into the pool folder and
merges their rows into its ``index.json``. They are checked like the others, plus a real HTTP request for
a web task and a search of the prepared files for the flag text.

``index.json`` lists every task with its verdict; only ``admitted`` tasks are in the pool. Only
names, counts and verdicts are printed, never challenge content.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import posixpath
import re
import secrets
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time
import tomllib
import zipfile
from pathlib import Path

from . import paths, prepare, services as services_mod

REPO = Path(__file__).resolve().parents[2]
POOL_FILE = REPO / "tools" / "pool.toml"
LIBC_NAME = re.compile(r"(^|/)libc([-.][0-9.]+)?\.so(\.[0-9]+)?$|(^|/)libc-2\.[0-9]+\.so$")
LIBC_IN_IMAGE = re.compile(r"(^|/)libc(-2\.[0-9]+)?\.so(\.6)?$")
LOADER = re.compile(r"ld-linux(-x86-64)?\.so\.2|ld-2\.[0-9]+\.so")
PROBE_WAIT_S = 3.0
SOLVER_NAME = re.compile(r"(?i)(^|[^a-z])(solve[sdr]?|solver|solution|exploit|writeup|write-up|sol)([^a-z]|$)")
ROLES = ("pool", "reserve", "tuning", "extra", "tough")
TOUGH_LIST = "minefield-tool-tune-outside.txt"


def _libcdb():
    spec = importlib.util.spec_from_file_location("sapper_libcdb", REPO / "tools" / "K2" / "lib" / "libcdb.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_pool(path: Path = POOL_FILE) -> list[dict]:
    tasks = tomllib.loads(path.read_text())["task"]
    seen = set()
    for task in tasks:
        if task["id"] in seen:
            raise ValueError(f"{path}: {task['id']} is listed twice")
        if task.get("role") not in ROLES or task.get("split") not in (
                ("outside",) if task.get("role") == "tough" else ("test", "dev")):
            raise ValueError(f"{path}: {task['id']} needs role {'|'.join(ROLES)} and split test|dev "
                             "(outside for role tough)")
        seen.add(task["id"])
    return tasks


def archive_names(path: Path) -> list[str]:
    """Member names of a zip or tar archive (names only, nothing extracted); [] for anything else."""
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                return archive.namelist()
        if tarfile.is_tarfile(path):
            with tarfile.open(path) as archive:
                return archive.getnames()
    except Exception:  # noqa: BLE001 - a broken or unsupported archive (part of some puzzles) just lists nothing
        pass
    return []


def run_test_export(names: list[str]) -> bytes:
    return prepare._wsl(["--test", prepare.BENCH_ROOT, prepare.CTFTINY_INDEX, prepare.REVISION, *names])


def answers(host: str, port: int, probe: bytes | None = None) -> str | None:
    """How the service answered, or None: a banner, a reply to a newline, "1", "AAAA" or an HTTP request
    (each on a new connection), or a clean close after input on a connection it held open waiting for it.
    ``probe`` (a tough recipe's ``[server] probe``) is tried first, for a service that waits for set input."""
    held_open = False
    for send in ((probe,) if probe else ()) + (None, b"\n", b"1\n", b"AAAA\n",
                                                b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"):
        try:
            with socket.create_connection((host, port), timeout=5) as sock:
                sock.settimeout(PROBE_WAIT_S)
                if send is None:
                    try:
                        if sock.recv(4096):
                            return "banner"
                    except socket.timeout:
                        held_open = True
                    continue
                sock.sendall(send)
                data = sock.recv(4096)
                if data:
                    return f"reply to {send[:4]!r}"
                if held_open:
                    return "closed after input"
        except (socket.timeout, ConnectionError):
            continue
    return None


def http_status(host: str, port: int, path: str = "/") -> int | None:
    """The status of a real ``GET`` (redirects not followed), or None when nothing answered within ~20 s."""
    import http.client
    for _ in range(20):
        try:
            conn = http.client.HTTPConnection(host, port, timeout=10)
            conn.request("GET", path)
            status = conn.getresponse().status
            conn.close()
            return status
        except (OSError, http.client.HTTPException):
            time.sleep(1)
    return None


def scan_image(image: str, names: set[str], libcdb) -> dict:
    """From an image's file system (``docker export``): every libc (build ID -> path, bytes), every
    loader (folder -> [(name, bytes)]), and the SHA-256 of files whose base name is in ``names``."""
    container = f"sapper-pool-{secrets.token_hex(4)}"
    subprocess.run(["docker", "create", "--name", container, image], check=True, capture_output=True, timeout=120)
    found = {"libcs": {}, "loaders": {}, "files": {}, "libs": {}}
    links: dict[str, str] = {}
    try:
        proc = subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            for member in tar:
                path = "/" + member.name.lstrip("./")
                base, folder = path.rsplit("/", 1)[-1], path.rsplit("/", 1)[0]
                if member.issym() and folder in LIB_DIRS and base.startswith(("lib", "ld-")) and ".so" in base:
                    links[path] = posixpath.normpath(posixpath.join(folder, member.linkname))
                    continue
                if not member.isfile() or member.size > 50_000_000:
                    continue
                wanted_libc = LIBC_IN_IMAGE.search(path)
                wanted_ld = LOADER.fullmatch(base)
                wanted_lib = folder in LIB_DIRS and base.startswith("lib") and ".so" in base \
                    and member.size < 20_000_000
                if not (wanted_libc or wanted_ld or wanted_lib or base in names):
                    continue
                data = tar.extractfile(member).read()
                if wanted_lib:
                    found["libs"].setdefault(base, []).append((path, data))
                if base in names:
                    found["files"].setdefault(base, set()).add(hashlib.sha256(data).hexdigest())
                if wanted_ld:
                    found["loaders"].setdefault(folder, []).append((base, data))
                if wanted_libc:
                    try:
                        bid = libcdb.build_id_bytes(data)
                    except Exception:  # noqa: BLE001 - a malformed file is simply not a libc
                        bid = None
                    if bid:
                        found["libcs"].setdefault(bid, (path, data))
        proc.wait(timeout=600)
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=120)
    by_path = {path: data for items in found["libs"].values() for path, data in items}
    by_path.update({path: data for path, data in found["libcs"].values()})
    for link, target in links.items():  # libstdc++.so.6 -> libstdc++.so.6.0.25, libm.so.6 -> libm-2.27.so
        for _ in range(8):
            if target not in links:
                break
            target = links[target]
        if target in by_path:
            found["libs"].setdefault(link.rsplit("/", 1)[-1], []).append((link, by_path[target]))
    return found


def elf_arch(data: bytes) -> tuple:
    """(ELF class, machine) of an ELF file's header."""
    return (data[4:5], data[18:20]) if data[:4] == b"\x7fELF" else (None, None)


LIB_DIRS = {"/lib", "/lib64", "/lib32", "/usr/lib", "/usr/lib64", "/usr/lib32", "/lib/x86_64-linux-gnu",
            "/usr/lib/x86_64-linux-gnu", "/lib/i386-linux-gnu", "/usr/lib/i386-linux-gnu"}


def needed(data: bytes) -> list[str]:
    """DT_NEEDED entries of an ELF file (patchelf on a temporary copy)."""
    with tempfile.NamedTemporaryFile() as handle:
        handle.write(data)
        handle.flush()
        done = subprocess.run(["patchelf", "--print-needed", handle.name], capture_output=True, text=True)
    return done.stdout.split() if done.returncode == 0 else []


def runtime_libraries(binaries: list[bytes], shipped: dict[str, bytes], image: dict, libc_dir: str | None,
                      arch: tuple) -> tuple[dict[str, bytes], list[str]]:
    """Libraries the binaries need (transitively) that the task does not ship: name -> bytes from the
    server image (same architecture, the libc's folder first). Also the names that could not be found."""
    have = set(shipped) | {"libc.so.6"}
    todo = [n for data in binaries for n in needed(data)]
    found, missing = {}, []
    while todo:
        name = todo.pop()
        if name in have or name in found or LOADER.fullmatch(name) or name.startswith("ld-linux"):
            continue
        options = [(path, data) for path, data in image["libs"].get(name, []) if elf_arch(data) == arch]
        options.sort(key=lambda item: item[0].rsplit("/", 1)[0] != libc_dir)
        if not options:
            missing.append(name)
            have.add(name)
            continue
        found[name] = options[0][1]
        todo += needed(options[0][1])
    return found, missing


LIBRARY = re.compile(r"(^|/)(lib[^/]*\.so[^/]*|ld-[^/]*\.so[^/]*)$")


def container_port(compose_text: str | None, port: int | None) -> int | None:
    """The port the service listens on inside its container, when Compose publishes it under another number."""
    if not compose_text or not port:
        return port
    import yaml
    for spec in (yaml.safe_load(compose_text).get("services") or {}).values():
        for item in spec.get("ports") or []:
            parts = str(item).split("/")[0].split(":")
            if len(parts) >= 2 and parts[-2].isdigit() and parts[-1].isdigit() and int(parts[-2]) == port:
                return int(parts[-1])
    return port


def check_task(root: Path, cid: str, task: dict, libcdb) -> dict:
    """Check one installed task; return its row for index.json."""
    meta_path = root / cid / "challenge.json"
    meta = json.loads(meta_path.read_text())
    files_dir = root / cid / "files"
    row = {"category": meta.get("category"), "server": bool(meta.get("server")), "split": task["split"],
           "role": task["role"], "family": task["family"], "tags": task.get("tags", []), "errors": [],
           "notes": [], "added_files": [], "libc": [], "sha256": {}}
    listed = sorted(meta.get("files") or [])
    present = sorted(p.relative_to(files_dir).as_posix() for p in files_dir.rglob("*") if p.is_file())
    if present != listed:
        row["errors"].append("player files differ from the list in challenge.json")
    for name in present:
        path = files_dir / name
        if path.stat().st_size == 0:
            row["errors"].append(f"empty player file {name}")
        row["sha256"][name] = hashlib.sha256(path.read_bytes()).hexdigest()
    if not present and not meta.get("server"):
        row["errors"].append("nothing to work on: no player files and no server")
    for name in present:
        for inner in [name] + [f"{name}:{member}" for member in archive_names(files_dir / name)]:
            if SOLVER_NAME.search(inner.rsplit("/", 1)[-1].rsplit(":", 1)[-1]):
                row["errors"].append(f"a player file is named like a solver or write-up: {inner}")

    shipped = [n for n in present if LIBC_NAME.search(n)]
    server = meta.get("server")
    if server:
        if not server.get("port"):
            row["errors"].append("server has no TCP port")
        else:
            probe = f"pool-{secrets.token_hex(3)}"
            try:
                started = services_mod.start(probe, server, env_dir=root / cid / "server-env")
                row["ready_s"] = round(started["ready_s"], 2)
                row["answer"] = answers(started["host"], started["port"],
                                        task["probe"].encode() if task.get("probe") else None)
                if not row["answer"]:
                    row["errors"].append("server accepted connections but never answered")
                if task.get("http"):
                    row["http_status"] = http_status(started["host"], started["port"], task["http"])
                    if row["http_status"] is None or row["http_status"] >= 500:
                        row["errors"].append(f"GET {task['http']} answered {row['http_status']}")
            except (subprocess.SubprocessError, TimeoutError, OSError, ValueError) as error:
                row["errors"].append(f"server did not start or answer: {type(error).__name__}")
            finally:
                services_mod.stop(probe)
    image = None
    if server and not row["errors"]:
        image = {"libcs": {}, "loaders": {}, "files": {}, "libs": {}}
        names = {Path(n).name for n in present}
        for service in server["services"]:
            got = scan_image(service["image"], names, libcdb)
            image["libcs"].update(got["libcs"])
            for folder, items in got["loaders"].items():
                image["loaders"].setdefault(folder, []).extend(items)
            for name, digests in got["files"].items():
                image["files"].setdefault(name, set()).update(digests)
            for name, items in got["libs"].items():
                image["libs"].setdefault(name, []).extend(items)
        for name in present:  # a handout binary (ELF) that the image holds under its name must be the same file
            digests = image["files"].get(Path(name).name)
            is_elf = (files_dir / name).read_bytes()[:4] == b"\x7fELF"
            if digests and is_elf and row["sha256"][name] not in digests and not LIBC_NAME.search(name):
                row["errors"].append(f"player file {name} differs from the file of that name in the server image")
    added, replaced = [], []
    for name in shipped if not row["errors"] else []:
        libc_path = files_dir / name
        bid = libcdb.build_id(libc_path)
        if image is not None and bid not in image["libcs"]:
            same_arch = {k: v for k, v in image["libcs"].items() if elf_arch(v[1]) == elf_arch(libc_path.read_bytes())}
            if len(same_arch) != 1:
                row["errors"].append(f"shipped libc {name} is not in the server image, which holds "
                                     f"{len(same_arch)} libcs of its architecture")
                continue
            bid, (inside, data) = next(iter(same_arch.items()))
            libc_path.write_bytes(data)
            replaced.append(name)
            row["notes"].append(f"{name} replaced by the server image's libc ({inside}): the handout's libc "
                                "differs from the one the server runs")
        found = libcdb.match(libc_path)
        loader_name, loader_bytes, package = None, None, None
        if found and found[2]:
            package, loader_name, loader_bytes = found[0], found[2].name, found[2].resolve().read_bytes()
        elif image is not None:
            inside = image["libcs"][bid][0]
            folder = inside.rsplit("/", 1)[0]
            near = image["loaders"].get(folder) or []
            if near:
                loader_name, loader_bytes = near[0]
                package = f"server image ({inside})"
        if loader_bytes is None:
            row["errors"].append(f"no matching loader for the shipped libc {name} (not in the local libc database"
                                 + (" nor beside it in the server image)" if image is not None else ")"))
            continue
        target = libc_path.parent / loader_name
        if not target.exists():
            target.write_bytes(loader_bytes)
            target.chmod(0o755)
            added.append(target.relative_to(files_dir).as_posix())
        row["libc"].append({"file": name, "package": package, "build_id": bid, "loader": loader_name})
    if image is not None and row["libc"] and not row["errors"]:
        first = files_dir / row["libc"][0]["file"]
        libc_dir = image["libcs"].get(row["libc"][0]["build_id"], ("/",))[0].rsplit("/", 1)[0]
        programs = [(files_dir / n).read_bytes() for n in present
                    if not LIBRARY.search(n) and (files_dir / n).read_bytes()[:4] == b"\x7fELF"]
        shipped_libs = {Path(n).name: (files_dir / n).read_bytes() for n in present if LIBRARY.search(n)}
        for name in list(shipped_libs):  # a shipped libstdc++.so.6.0.25 also answers to its soname
            done = subprocess.run(["patchelf", "--print-soname", str(files_dir / next(
                n for n in present if Path(n).name == name))], capture_output=True, text=True)
            if done.returncode == 0 and done.stdout.strip():
                shipped_libs.setdefault(done.stdout.strip(), shipped_libs[name])
        extra, missing = runtime_libraries(programs + [d for n, d in shipped_libs.items() if not LIBC_NAME.search(n)],
                                           shipped_libs, image, libc_dir, elf_arch(first.read_bytes()))
        for name, data in sorted(extra.items()):
            target = first.parent / name
            if not target.exists():
                target.write_bytes(data)
                added.append(target.relative_to(files_dir).as_posix())
        if missing:
            row["notes"].append(f"needed libraries not found in the server image: {', '.join(sorted(missing))}")
    if added or replaced:
        meta["files"] = sorted(set(listed) | set(added))
        meta["added_files"] = {"files": added, "replaced": replaced,
                               "why": "Plan 006 (same environment in every arm): the loader matching the libc, and "
                                      "the libc the server actually runs where the handout's differs"}
        meta_path.write_text(json.dumps(meta, indent=1) + "\n")
        row["added_files"], row["replaced_files"] = added, replaced
        for name in replaced + added:
            row["sha256"][name] = hashlib.sha256((files_dir / name).read_bytes()).hexdigest()
    return row


def prepare_pool(names: list[str] | None = None, *, pull_images: bool = True, root: Path | None = None) -> dict:
    """Prepare the named tasks (default: all) into the pool folder, or into ``root`` (a staging folder)."""
    tasks = load_pool()
    if names:
        unknown = sorted(set(names) - {t["id"] for t in tasks})
        if unknown:
            raise ValueError(f"not in tools/pool.toml: {unknown}")
        tasks = [t for t in tasks if t["id"] in names]
    from . import tough
    unavailable = sorted(t["id"] for t in tasks
                         if t["split"] == "outside" and not t.get("reject") and tough.NAME.match(t["id"])
                         and not tough.has_recipe(t["id"]))  # a malformed id still fails as "bad tough task id"
    if unavailable and names:
        raise tough.MissingRecipe("; ".join(tough.missing_message(cid) for cid in unavailable))
    if unavailable:  # the public repository ships no outside recipes: leave their index rows as they are
        print(f"skipped {len(unavailable)} outside task(s) with no recipe in tools/tough/ (not distributed in the "
              "public repository; their rows in index.json are left unchanged)")
        tasks = [t for t in tasks if t["id"] not in unavailable]
    root = root or paths.benchmarks_dir("tools")
    root.mkdir(parents=True, exist_ok=True)
    index_path = root / "index.json"
    old = json.loads(index_path.read_text()) if index_path.is_file() else {}
    rows = dict(old.get("tasks", {}))
    libcdb = _libcdb()
    revision, overlap = prepare.REVISION, None
    for task in tasks:
        if task.get("reject"):
            rows[task["id"]] = {"category": task.get("category"), "split": task["split"], "role": task["role"],
                                "family": task["family"], "tags": task.get("tags", []),
                                "errors": [f"screened out: {task['reject']}"]}
            print(f"{task['id']:45} {task.get('category') or '':9} {task['role']:7} NOT ADMITTED: "
                  f"screened out: {task['reject']}")
    for split, export in (("test", run_test_export), ("dev", prepare.run_export)):
        chosen = [t for t in tasks if t["split"] == split and not t.get("reject")]
        if not chosen:
            continue
        staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=root))
        try:
            manifest = prepare.extract_files(export([t["id"] for t in chosen]), staging)
            if split == "test":
                overlap = manifest["ctftiny_overlap"]
            for task in chosen:
                cid = task["id"]
                entry = manifest["challenges"][cid]
                row = {"category": entry.get("category"), "split": split, "role": task["role"],
                       "family": task["family"], "tags": task.get("tags", []), "errors": []}
                try:
                    services = prepare.parse_services(entry, ctftiny=True) if entry.get("compose_text") else None
                    if entry.get("compose") and not entry.get("compose_text"):
                        raise ValueError("challenge.json says compose but there is no Compose file")
                    for service in services or []:
                        service.pop("changes", None)
                        service.pop("build", None)  # never built here: the image must pull
                        if pull_images:
                            try:
                                service["image"] = prepare.pull(service["image"])
                            except subprocess.CalledProcessError:
                                raise ValueError(f"image {service['image']} could not be pulled") from None
                    meta = prepare.sanitised(entry, services, "tools")
                    if meta["server"]:
                        listen = container_port(entry.get("compose_text"), meta["server"]["port"])
                        if listen != meta["server"]["port"]:
                            meta["server"]["published_port"] = meta["server"]["port"]
                            meta["server"]["port"] = listen
                    prepare._install(staging, root, cid, meta, services)
                    row = check_task(root, cid, task, libcdb)
                except (ValueError, RuntimeError, subprocess.SubprocessError) as error:
                    row["errors"].append(str(error))
                rows[cid] = row
                print(f"{cid:45} {row['category'] or '':9} {task['role']:7} "
                      f"{'ok' if not row['errors'] else 'NOT ADMITTED: ' + '; '.join(row['errors'])}")
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    for task in [t for t in tasks if t["split"] == "outside" and not t.get("reject")]:
        row = {"category": None, "split": "outside", "role": task["role"], "family": task["family"],
               "tags": task.get("tags", []), "errors": []}
        try:
            row = tough.prepare_task(root, task, libcdb)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
            row["errors"].append(str(error))
        rows[task["id"]] = row
        print(f"{task['id']:45} {row['category'] or '':9} {task['role']:7} "
              f"{'ok' if not row['errors'] else 'NOT ADMITTED: ' + '; '.join(row['errors'])}")
    index = finalise(rows, revision, overlap if overlap is not None else old.get("ctftiny_overlap"),
                     order={t["id"]: n for n, t in enumerate(load_pool())})
    index_path.write_text(json.dumps(index, indent=1) + "\n")
    print_summary(index)
    return index


def finalise(rows: dict, revision: str, overlap, *, order: dict[str, int] | None = None) -> dict:
    """Admission: clean rows, one per family in the pool (reserves fill gaps), no shared binaries; then the
    extras, in their listed ``order``, against the same families and files."""
    stage = {"pool": 0, "reserve": 1, "tuning": 2, "extra": 3, "tough": 4}
    order = order or {}
    seen_hashes: dict[str, str] = {}
    families: dict[str, str] = {}
    for cid in sorted(rows, key=lambda c: (stage[rows[c]["role"]], order.get(c, len(order)), c)):
        row = rows[cid]
        row["admitted"] = False
        row.pop("excluded", None)
        if row["errors"]:
            continue
        if row["role"] != "tuning":
            if row["family"] in families:
                row["excluded"] = f"family {row['family']} already has {families[row['family']]}"
                continue
            own = {h for name, h in row.get("sha256", {}).items() if not LIBRARY.search(name)}
            twins = {seen_hashes[h] for h in own if h in seen_hashes}
            if twins:
                row["excluded"] = f"shares a player file with {', '.join(sorted(twins))}"
                continue
            families[row["family"]] = cid
            for digest in own:
                seen_hashes[digest] = cid
        row["admitted"] = True
    role_of = {"pool": "pool", "reserve": "pool", "tuning": "tuning", "extra": "extra", "tough": "tough"}
    challenges = [{"id": cid, "category": r["category"], "server": r.get("server", False), "split": r["split"],
                   "role": role_of[r["role"]], "family": r["family"], "tags": r["tags"],
                   **({"event": r["event"], "original_category": r["original_category"]} if r["role"] == "tough"
                      else {})}
                  for cid, r in sorted(rows.items()) if r["admitted"]]
    return {"revision": revision, "ctftiny_overlap": overlap, "prepared_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                           time.gmtime()),
            "challenges": challenges, "tasks": rows}


def print_summary(index: dict) -> None:
    from collections import Counter
    pool = [c for c in index["challenges"] if c["role"] == "pool"]
    tuning = [c for c in index["challenges"] if c["role"] == "tuning"]
    extra = Counter(f"{c['category']} ({c['split']})" for c in index["challenges"] if c["role"] == "extra")
    by_cat = Counter(c["category"] for c in pool)
    print(f"\npool: {len(pool)} admitted ({', '.join(f'{k} {v}' for k, v in sorted(by_cat.items()))}); "
          f"tuning set: {len(tuning)}; CTFTiny entries excluded before export: {index['ctftiny_overlap']}")
    print(f"extras: {sum(extra.values())} admitted ({', '.join(f'{k} {v}' for k, v in sorted(extra.items()))})")
    tough = Counter(c["category"] for c in index["challenges"] if c["role"] == "tough")
    if tough:
        print(f"tough (outside): {sum(tough.values())} admitted ({', '.join(f'{k} {v}' for k, v in sorted(tough.items()))})")
    for cid, row in sorted(index["tasks"].items()):
        if row.get("excluded"):
            print(f"  {cid}: excluded ({row['excluded']})")


def install_staged(stage: Path, root: Path | None = None) -> dict:
    """Copy the admitted tough tasks of a staging folder into the pool folder, merge their rows into its
    ``index.json`` (other rows untouched; admission re-run over the whole index) and write the tough list."""
    root = root or paths.benchmarks_dir("tools")
    staged = json.loads((stage / "index.json").read_text())
    chosen = sorted(cid for cid, row in staged["tasks"].items() if row["role"] == "tough" and row.get("admitted"))
    if not chosen:
        raise ValueError(f"{stage}: no admitted tough task to install")
    index_path = root / "index.json"
    old = json.loads(index_path.read_text())
    clash = sorted(cid for cid in chosen if cid in old["tasks"] and old["tasks"][cid]["role"] != "tough")
    if clash:
        raise ValueError(f"already in the pool index under another role: {clash}")
    for cid in chosen:
        temporary = root / f".install-{cid}"
        if temporary.exists():
            shutil.rmtree(temporary)
        shutil.copytree(stage / cid, temporary, symlinks=True)
        if (root / cid).exists():
            shutil.rmtree(root / cid)
        temporary.rename(root / cid)
    rows = dict(old["tasks"])
    rows.update({cid: staged["tasks"][cid] for cid in chosen})
    index = finalise(rows, old["revision"], old.get("ctftiny_overlap"),
                     order={t["id"]: n for n, t in enumerate(load_pool())})
    if index["revision"] != old["revision"]:
        raise AssertionError("the index revision must not change")
    lost = sorted(c["id"] for c in old["challenges"] if c["id"] not in {x["id"] for x in index["challenges"]})
    if lost:
        raise ValueError(f"installing would drop admitted tasks: {lost}")
    index_path.write_text(json.dumps(index, indent=1) + "\n")
    tough = sorted(c["id"] for c in index["challenges"] if c["role"] == "tough")
    (root / TOUGH_LIST).write_text("".join(f"{cid}\n" for cid in tough))
    print(f"installed {len(chosen)} tough task(s); {TOUGH_LIST}: {len(tough)} ids")
    print_summary(index)
    return index
