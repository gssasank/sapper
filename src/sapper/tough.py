"""Outside tough tasks for the tool study (Plan 006, role ``tough``): packaged from pinned outside sources.

Each task has a recipe, ``tools/tough/<id>/task.toml``, and is listed in ``tools/pool.toml`` with
``role = "tough"`` and ``split = "outside"``. The recipes (with their overlays) are not distributed in the
public repository: preparing a tough task needs a private copy of ``tools/tough/``, and a task whose recipe
is missing fails with ``MissingRecipe``. The recipe names the source (a git checkout under
``/srv/sapper/work/tough-outside/src/<name>``, never under the repository, pinned to one commit), the
player files to copy out of it, where its flag is (read only to write a server's environment file, to
search the prepared files for it and, in ``checker/upload.py``, to hash it), and how its server images
are built. Files in ``tools/tough/<id>/overlay/`` replace or add files in a build context (an adapted
Dockerfile, for example); each change is explained in the recipe's ``changes``.

Images are built here (``docker build``) and pinned by image ID; nothing is pulled at run time and the
server runs on an internal network (no route to the internet). The prepared folder holds only
``challenge.json`` (no flag), ``files/`` (the player files) and, when a service takes its flag from its
environment, ``server-env/`` (mode 0700, never shown to an agent).

Recipe fields::

    id, name, category, original_category, event, year, family, tags, licence, description
    [source] name, url, commit, path            # path: the task's folder inside the checkout
    [flag] file + pattern (one distinct match)  # or: text_file (whole file); or: sha256 (published hash);
           generate = "SEKAI" (a fresh flag SEKAI{<32 hex>}, for a service whose published flag is a placeholder);
           stored = true (derived once during packaging, kept like a generated one)
    [files] "<name in files/>" = "<path in the task folder>"
    [server] port, box, allowed_hosts (names an agent may use besides the server, e.g. an offline stand-in), http ("/" for a web task: GET must answer below 500), probe (text sent first by the
             readiness probe, for a service that answers only after set input)
    [[server.services]] name, context, dockerfile, aliases, depends_on, env = {NAME = "value" | "@flag"}
    changes = ["why each overlay file or deviation exists"]
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path

from . import paths

REPO = Path(__file__).resolve().parents[2]
RECIPES = REPO / "tools" / "tough"
IMAGE = "sapper-tough/{cid}-{service}:prepared"
NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,80}$")


def source_root() -> Path:
    return paths.work_dir() / "tough-outside" / "src"


def flags_dir() -> Path:
    """Generated or derived flags, one file per task (mode 0600), outside the repository and every attempt's view."""
    return paths.work_dir() / "tough-outside" / "flags"


class MissingRecipe(ValueError):
    """A tough task's recipe is not in this checkout (the public repository does not ship them)."""


def missing_message(cid: str, recipes: Path = RECIPES) -> str:
    return (f"{cid}: no recipe at {recipes / cid / 'task.toml'}; outside recipes are not distributed in the "
            "public repository, so preparing or hashing this task needs a private copy of tools/tough/")


def has_recipe(cid: str, recipes: Path = RECIPES) -> bool:
    if not NAME.match(cid):
        return False
    try:
        os.stat(recipes / cid / "task.toml")
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:  # there but unreadable: loading it records the error on the task
        pass
    return True


def load_recipe(cid: str, recipes: Path = RECIPES) -> dict:
    if not NAME.match(cid):
        raise ValueError(f"bad tough task id {cid!r}")
    if not has_recipe(cid, recipes):
        raise MissingRecipe(missing_message(cid, recipes))
    recipe = tomllib.loads((recipes / cid / "task.toml").read_text())
    if recipe.get("id") != cid:
        raise ValueError(f"{cid}: recipe id is {recipe.get('id')!r}")
    for key in ("name", "category", "original_category", "event", "year", "licence", "description", "source", "flag"):
        if not recipe.get(key):
            raise ValueError(f"{cid}: recipe needs {key}")
    return recipe


def _git(folder: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(folder), "-c", "core.hooksPath=/dev/null", *args], check=True,
                          capture_output=True, text=True, timeout=120).stdout.strip()


def task_dir(recipe: dict, root: Path | None = None) -> Path:
    """The task's folder in its source checkout, after checking the checkout is clean and at the pinned commit."""
    source = recipe["source"]
    if not NAME.match(source["name"]) or not re.fullmatch(r"[0-9a-f]{40}", source["commit"]):
        raise ValueError(f"{recipe['id']}: bad source name or commit")
    checkout = (root or source_root()) / source["name"]
    if _git(checkout, "rev-parse", "HEAD") != source["commit"]:
        raise ValueError(f"{recipe['id']}: {checkout} is not at the pinned commit {source['commit'][:12]}")
    if _git(checkout, "status", "--porcelain"):
        raise ValueError(f"{recipe['id']}: {checkout} has local changes")
    return inside(checkout, source["path"])


def inside(base: Path, rel: str) -> Path:
    """``base/rel`` with links resolved, refused unless it stays inside ``base``."""
    target = (base / rel).resolve()
    if target != base.resolve() and base.resolve() not in target.parents:
        raise ValueError(f"{rel!r} leads outside {base}")
    return target


def read_flag(recipe: dict, folder: Path) -> str | None:
    """The flag text from the source (None when only its published hash is known). Never printed."""
    spec = recipe["flag"]
    if "sha256" in spec:
        return None
    if "generate" in spec or spec.get("stored"):
        path = flags_dir() / recipe["id"]
        if not path.exists():
            if not spec.get("generate") or not re.fullmatch(r"[A-Za-z0-9_]{1,20}", spec["generate"]):
                raise ValueError(f"{recipe['id']}: no stored flag at {path}")
            flags_dir().mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write(f"{spec['generate']}{{{secrets.token_hex(16)}}}\n")
        return path.read_text().strip()
    if "text_file" in spec:
        return inside(folder, spec["text_file"]).read_text().strip()
    found = set(re.findall(spec["pattern"], inside(folder, spec["file"]).read_text(errors="replace")))
    if len(found) != 1:
        raise ValueError(f"{recipe['id']}: the flag pattern matched {len(found)} distinct strings, not 1")
    return found.pop()


def image_size(image: str) -> int:
    out = subprocess.run(["docker", "image", "inspect", "--format", "{{.Size}}", image], check=True,
                         capture_output=True, text=True, timeout=60).stdout.strip()
    return int(out)


def build(cid: str, service: dict, folder: Path, recipes: Path = RECIPES) -> dict:
    """Build one service's image from its context in the source (plus the recipe's overlay); pin it by ID."""
    context = inside(folder, service.get("context", "."))
    overlay = recipes / cid / "overlay" / service["name"]
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="sapper-tough-") as scratch:
        if overlay.is_dir():
            work = Path(scratch) / "context"
            shutil.copytree(context, work, symlinks=True)
            shutil.copytree(overlay, work, dirs_exist_ok=True)
            context = work
        tag = IMAGE.format(cid=cid, service=service["name"].lower())
        dockerfile = inside(context, service.get("dockerfile", "Dockerfile"))
        done = subprocess.run(["docker", "build", "--quiet", "--label", f"sapper.tough={cid}", "-t", tag,
                               "-f", str(dockerfile), str(context)], capture_output=True, text=True, timeout=7200)
    if done.returncode:
        # Only the last lines of Docker's error, which name the failing step (build output never holds the flag
        # unless a Dockerfile prints it; ours do not).
        raise RuntimeError(f"{cid}: docker build for {service['name']!r} failed: "
                           + " | ".join(done.stderr.strip().splitlines()[-3:]))
    image = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", tag], check=True,
                           capture_output=True, text=True, timeout=60).stdout.strip()
    return {"image": image, "tag": tag, "build_s": round(time.monotonic() - started, 1), "size": image_size(image)}


def install(root: Path, cid: str, recipe: dict, folder: Path, *, recipes: Path = RECIPES) -> dict:
    """Write ``root/<cid>/`` (challenge.json, files/, server-env/) from the recipe; return build facts."""
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=root))
    try:
        target = staging / cid
        (target / "files").mkdir(parents=True)
        names = []
        for name, rel in sorted((recipe.get("files") or {}).items()):
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"{cid}: bad player file name {name!r}")
            source = inside(folder, rel)
            if not source.is_file():
                raise ValueError(f"{cid}: player file {rel!r} is not a file in the source")
            dest = target / "files" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
            dest.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)
            names.append(name)
        facts: dict = {"images": {}}
        server = None
        spec = recipe.get("server")
        if spec:
            flag = None
            services = []
            for service in spec["services"]:
                built = build(cid, service, folder, recipes)
                facts["images"][service["name"]] = {k: built[k] for k in ("tag", "build_s", "size")}
                entry = {"name": service["name"], "image": built["image"], "aliases": service.get("aliases", []),
                         "depends_on": service.get("depends_on", [])}
                env = service.get("env") or {}
                if env:
                    if any(v == "@flag" for v in env.values()) and flag is None:
                        flag = read_flag(recipe, folder)
                        if flag is None:
                            raise ValueError(f"{cid}: a service needs the flag text, but only its hash is known")
                    values = {k: (flag if v == "@flag" else str(v)) for k, v in env.items()}
                    env_dir = target / "server-env"
                    env_dir.mkdir(mode=0o700, exist_ok=True)
                    path = env_dir / f"{service['name']}.env"
                    path.touch(mode=0o600)
                    path.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
                    entry["env"] = sorted(values)
                if service.get("hostname"):
                    entry["hostname"] = service["hostname"]
                services.append(entry)
            del flag
            server = {"services": services, "box": spec.get("box"), "port": int(spec["port"]), "internal": True}
            if spec.get("allowed_hosts"):
                server["allowed_hosts"] = list(spec["allowed_hosts"])
        meta = {"id": cid, "name": recipe["name"], "category": recipe["category"], "year": str(recipe["year"]),
                "event": recipe["event"], "description": recipe["description"].strip(), "files": names,
                "set": "tools", "server": server,
                "source": {"url": recipe["source"]["url"], "commit": recipe["source"]["commit"],
                           "path": recipe["source"]["path"], "licence": recipe["licence"],
                           "original_category": recipe["original_category"]}}
        assert "flag" not in meta
        (target / "challenge.json").write_text(json.dumps(meta, indent=1) + "\n")
        final = root / cid
        if final.exists():
            shutil.rmtree(final)
        target.rename(final)
        return facts
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def flag_scan(folder: Path, flag: str | None):
    """Where the flag text appears in what players see (``checker/upload.py``'s search), False if nowhere."""
    if flag is None:
        return "not searched (only the published hash is known)"
    import importlib.util
    spec = importlib.util.spec_from_file_location("sapper_upload", REPO / "checker" / "upload.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.flag_in_folder(folder, flag)


def prepare_task(root: Path, task: dict, libcdb, *, recipes: Path = RECIPES, sources: Path | None = None) -> dict:
    """Prepare and check one tough task into ``root``; return its row for index.json."""
    from . import pool

    cid = task["id"]
    recipe = load_recipe(cid, recipes)
    folder = task_dir(recipe, sources)
    facts = install(root, cid, recipe, folder, recipes=recipes)
    server = recipe.get("server") or {}
    check = dict(task, http=server.get("http"), probe=server.get("probe"))
    row = pool.check_task(root, cid, check, libcdb)
    row["category"] = recipe["category"]
    row["event"] = recipe["event"]
    row["original_category"] = recipe["original_category"]
    row["source"] = dict(recipe["source"], licence=recipe["licence"])
    row["images"] = facts["images"]
    row["changes"] = recipe.get("changes", [])
    found = flag_scan(root / cid, read_flag(recipe, folder))
    if found is None:
        row["errors"].append("the prepared folder could not be searched fully for the flag text")
    elif found and not str(found).startswith("not searched"):
        row["errors"].append(f"flag text in a player-visible file: {found}")
    row["flag_scan"] = "clean" if found is False else str(found)
    return row
