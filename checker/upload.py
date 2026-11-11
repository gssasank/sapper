# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Upload flag hashes to the Sapper flag checker.

    uv run checker/upload.py --set dev            # NYU CTF Bench development split (2013-2016)
    uv run checker/upload.py --set test           # the toy challenge with a dummy flag
    uv run checker/upload.py --set tools          # the tool study's pool, tuning tasks and toys
    uv run checker/upload.py --set dev --dry-run  # hash, count, upload nothing
    uv run checker/upload.py --self-test          # check the normalisation rule

The benchmark checkout lives in the openSUSE-Tumbleweed WSL distro; it is read through a
short script placed under /mnt/c/tmp (visible to both distros) and deleted afterwards.
Flags are hashed here (SHA-256 of the UTF-8 flag with surrounding ASCII whitespace
stripped) and only the hashes are sent. No flag is ever printed or logged.

The tools set (Plan 006) takes its task list from the prepared pool index
(/srv/sapper/benchmarks/tools/index.json: test-split pool tasks and development-split tuning
tasks) and reads their flags from the same benchmark checkout, which must be clean and at the
index's revision. CTFTiny entries are dropped by benchmark key, id and challenge name before any
flag field is read. The four toys get public dummy flags. After the upload the hashes are also
written to ~/.config/sapper/hashes-tools.json (mode 0600) for the results' hash gate.

The CTFTiny set is uploaded by the owner only; it needs --i-am-the-owner. Its checkout must
be clean and at CTFTINY_REVISION, and every file read must resolve inside it. After the upload
the hashes (nothing else) are also written to ~/.config/sapper/hashes-ctftiny.json (mode 0600):
the evaluation records the 50 ids from it, and the Langfuse export gate compares against it.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

WSL = "/mnt/c/Windows/System32/wsl.exe"
DISTRO = "openSUSE-Tumbleweed"
SHARED_TMP = Path("/mnt/c/tmp")
BENCH = "~/argus/NYU_CTF_Bench"
CTFTINY = "~/argus/CTFTiny"
CONFIG = Path.home() / ".config" / "sapper"

SET_RE = re.compile(r"^[a-z0-9-]{1,32}$")
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
DEV_PATH_RE = re.compile(r"^development/(2013|2014|2015|2016)/[A-Za-z0-9._ /-]+$")
CTFTINY_PATH_RE = re.compile(r"^ctftiny/[a-z]+/(?!\.\.?$)[^/\x00]+$")  # folder names hold spaces, ! and ?
CTFTINY_REVISION = "f1c9531672c45b24b7fb5f3aa44a7ac33d3602f8"  # same pin as src/sapper/prepare.py
DEV_YEARS = {"2013", "2014", "2015", "2016"}
# Test-split folder names hold spaces, !, ', ? and @; the read is pinned and stays inside the checkout.
TEST_PATH_RE = re.compile(r"^test/(2017|2018|2019|2020|2021|2022|2023)/[^\x00]+$")
TOOLS_INDEX = Path("/srv/sapper/benchmarks/tools/index.json")

# The test set: a toy challenge whose dummy flag is not a secret. The runner's
# stop-on-correct test uses it without a model.
TEST_FLAGS = {"toy": "sapper{toy-test-flag}"}
# The tool study's toys (tools/smoke/make_toys.py on the kits branch): dummy flags, public on
# purpose, so the checker answers for them; a toy's real answer is not a flag.
TOOLS_TOY_FLAGS = {f"toy-{c}": f"sapper{{toy-{c}-dummy-flag}}" for c in ("rev", "pwn", "crypto", "forensics")}

ASCII_WHITESPACE = " \t\n\r\f\v"


def flag_hash(flag: str) -> str:
    """The one normalisation rule, shared with the Worker (checker/src/index.ts)."""
    return hashlib.sha256(flag.strip(ASCII_WHITESPACE).encode("utf-8")).hexdigest()


def self_test() -> None:
    vectors = json.loads((Path(__file__).parent / "test" / "normalize-vectors.json").read_text())
    for v in vectors["vectors"]:
        assert v["input"].strip(ASCII_WHITESPACE) == v["normalized"], v["input"]
        assert flag_hash(v["input"]) == v["sha256"], v["input"]
    print(f"self-test ok: {len(vectors['vectors'])} vectors")


def run_in_opensuse(script: str) -> bytes:
    """Run a bash script in the openSUSE distro and return its stdout."""
    folder = Path(tempfile.mkdtemp(prefix="sapper-upload-", dir=SHARED_TMP))
    try:
        path = folder / "read.sh"
        path.write_text("set -euo pipefail\n" + script)
        done = subprocess.run(
            [WSL, "-d", DISTRO, "--", "bash", "-l", str(path)],
            capture_output=True,
            timeout=300,
        )
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if done.returncode != 0:
        # stderr is from cat/base64/cd only; it never carries file contents.
        noise = ("Failed to translate", "systemd user session")
        lines = [l for l in done.stderr.decode(errors="replace").splitlines() if not any(n in l for n in noise)]
        sys.exit(f"reading the benchmark failed (exit {done.returncode}): " + " | ".join(lines[-3:]))
    return done.stdout


def read_files(root: str, paths: list[str], revision: str | None = None) -> list[bytes]:
    """Read root/<path> for each path in one openSUSE call, in order.

    With ``revision``, the checkout must be a clean git checkout at that commit, and each
    path must resolve (links followed) to a file inside it.
    """
    lines = [f"cd {root}"]
    if revision:
        lines += [
            f'[ "$(git rev-parse HEAD)" = {shlex.quote(revision)} ] || {{ echo "checkout not at the pinned revision" >&2; exit 3; }}',
            '[ -z "$(git status --porcelain)" ] || { echo "checkout has local changes" >&2; exit 3; }',
            'base=$(pwd -P)',
        ]
    for p in paths:
        if revision:
            lines.append(f'f=$(realpath -e -- {shlex.quote(p)}); case "$f" in "$base"/*) ;; '
                         '*) echo "a path leads outside the checkout" >&2; exit 3;; esac; base64 -w0 -- "$f"; echo')
        else:
            lines.append(f"base64 -w0 -- {shlex.quote(p)}; echo")
    out = run_in_opensuse("\n".join(lines) + "\n").decode().splitlines()
    if len(out) != len(paths):
        sys.exit("reading the benchmark failed: unexpected output")
    return [base64.b64decode(line) for line in out]


def norm_key(entry: dict) -> str:
    parts = [str(entry.get(k, "")) for k in ("year", "event", "category", "challenge")]
    return re.sub(r"[^a-z0-9]+", "-", "-".join(parts).lower()).strip("-")


def hash_challenges(root: str, chosen: dict[str, str], revision: str | None = None) -> dict[str, str]:
    """chosen: challenge id -> challenge folder (relative to root). Returns id -> hash."""
    ids = sorted(chosen)
    blobs = read_files(root, [f"{chosen[i]}/challenge.json" for i in ids], revision)
    hashes: dict[str, str] = {}
    skipped = []
    for cid, blob in zip(ids, blobs):
        flag = json.loads(blob).get("flag")
        if isinstance(flag, str) and flag.strip(ASCII_WHITESPACE):
            hashes[cid] = flag_hash(flag)
        else:
            skipped.append(cid)
        del flag
    if skipped:
        print(f"skipped {len(skipped)} challenge(s) without a usable flag field: {', '.join(skipped)}")
    return hashes


def dev_hashes() -> dict[str, str]:
    index, tiny = read_files("~/argus", ["NYU_CTF_Bench/development_dataset.json", "CTFTiny/ctftiny.json"])
    dev = json.loads(index)
    # Only the names of the CTFTiny challenges are used, to count and drop overlaps.
    tiny_keys = {norm_key(v) for v in json.loads(tiny).values()} | {
        re.sub(r"[^a-z0-9]+", "-", k.lower()) for k in json.loads(tiny)
    }
    del tiny

    chosen: dict[str, str] = {}
    for cid, entry in dev.items():
        path = entry.get("path", "")
        if (
            NAME_RE.match(cid)
            and str(entry.get("year")) in DEV_YEARS
            and DEV_PATH_RE.match(path)
            and ".." not in path.split("/")
        ):
            chosen[cid] = path
    print(f"development split: {len(dev)} entries, {len(chosen)} usable (2013-2016)")

    overlaps = {
        cid for cid in chosen
        if norm_key(dev[cid]) in tiny_keys or re.sub(r"[^a-z0-9]+", "-", cid.lower()) in tiny_keys
    }
    print(f"CTFTiny overlaps: {len(overlaps)}")
    for cid in overlaps:  # dropped before any flag field is read
        del chosen[cid]
    return hash_challenges(BENCH, chosen)


def squash(name: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def tools_chosen(pool: dict, test: dict, dev: dict, tiny: dict) -> tuple[dict[str, str], dict[str, str], int]:
    """From the pool index and the benchmark's index files (names and paths only): the pool and
    tuning tasks to hash (id -> folder), their categories (id -> "pool rev" etc.) and the number of
    CTFTiny overlaps dropped. Refuses unless every CTFTiny entry is found in the test split."""
    tiny_keys = {norm_key(v) for v in tiny.values()}
    tiny_ids = {re.sub(r"[^a-z0-9]+", "-", k.lower()) for k in tiny}
    tiny_names = {squash(v.get("challenge", "")) for v in tiny.values()} - {""}
    if {norm_key(v) for v in test.values()} & tiny_keys != tiny_keys:
        sys.exit("refusing: not every CTFTiny entry was found in the test split")

    chosen: dict[str, str] = {}
    kinds: dict[str, str] = {}
    overlaps = 0
    for item in pool.get("challenges", []):
        cid, role = item.get("id", ""), item.get("role")
        source, years, path_re = {"pool": (test, None, TEST_PATH_RE), "tuning": (dev, DEV_YEARS, DEV_PATH_RE)}.get(
            role, (None, None, None))
        entry = source.get(cid) if source is not None else None
        path = entry.get("path", "") if entry else ""
        if not (NAME_RE.match(cid) and entry and path_re.match(path) and ".." not in path.split("/")
                and (years is None or str(entry.get("year")) in years)):
            sys.exit(f"refusing: pool entry {cid!r} ({role}) is not a known {role} task")
        if (cid in tiny or norm_key(entry) in tiny_keys or re.sub(r"[^a-z0-9]+", "-", cid.lower()) in tiny_ids
                or squash(entry.get("challenge", "")) in tiny_names):
            overlaps += 1  # dropped before any flag field is read
            continue
        chosen[cid] = path
        kinds[cid] = f"{role} {item.get('category')}"
    return chosen, kinds, overlaps


def tools_hashes() -> tuple[dict[str, str], str]:
    pool = json.loads(TOOLS_INDEX.read_text())
    revision = pool.get("revision", "")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        sys.exit("refusing: the pool index has no benchmark revision")
    test, dev, tiny = (json.loads(b) for b in read_files(
        "~/argus", ["NYU_CTF_Bench/test_dataset.json", "NYU_CTF_Bench/development_dataset.json", "CTFTiny/ctftiny.json"]))
    chosen, kinds, overlaps = tools_chosen(pool, test, dev, tiny)
    del tiny
    print(f"tools pool index: {len(pool.get('challenges', []))} tasks; CTFTiny overlaps dropped: {overlaps}")
    hashes = hash_challenges(BENCH, chosen, revision)
    hashes |= {cid: flag_hash(flag) for cid, flag in TOOLS_TOY_FLAGS.items()}
    counts: dict[str, int] = {}
    for cid in hashes:
        kind = kinds.get(cid, "toy")
        counts[kind] = counts.get(kind, 0) + 1
    print("hashed per category: " + ", ".join(f"{k} {n}" for k, n in sorted(counts.items())))
    return hashes, revision


def ctftiny_hashes() -> dict[str, str]:
    (raw,) = read_files(CTFTINY, ["ctftiny.json"], CTFTINY_REVISION)
    index = json.loads(raw)
    chosen = {
        cid: e["path"] for cid, e in index.items()
        if NAME_RE.match(cid) and CTFTINY_PATH_RE.match(e.get("path", "")) and ".." not in e["path"].split("/")
    }
    print(f"CTFTiny: {len(index)} entries, {len(chosen)} usable")
    return hash_challenges(CTFTINY, chosen, CTFTINY_REVISION)


def write_hashes_file(set_name: str, revision: str, hashes: dict[str, str]) -> Path:
    """Hashes only, mode 0600, replaced atomically."""
    CONFIG.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = CONFIG / f"hashes-{set_name}.json"
    temporary = target.with_suffix(".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump({"set": set_name, "revision": revision, "hashes": hashes}, handle, indent=1, sort_keys=True)
    os.replace(temporary, target)
    return target


def load_env(path: Path) -> dict[str, str]:
    if not path.exists():
        sys.exit(f"missing {path}")
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def upload(set_name: str, hashes: dict[str, str]) -> int:
    admin = load_env(CONFIG / "checker-admin.env")
    url = admin.get("SAPPER_CHECK_URL") or load_env(CONFIG / "checker.env").get("SAPPER_CHECK_URL")
    token = admin.get("SAPPER_ADMIN_TOKEN")
    if not url or not token:
        sys.exit("checker-admin.env needs SAPPER_ADMIN_TOKEN (and SAPPER_CHECK_URL here or in checker.env)")
    request = urllib.request.Request(
        url.rstrip("/") + "/admin/hashes",
        data=json.dumps({"set": set_name, "hashes": hashes}).encode(),
        method="PUT",
        headers={
            "authorization": f"Bearer {token}",
            "content-type": "application/json",
            "user-agent": "sapper-upload",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            result = json.loads(response.read())
    except urllib.error.HTTPError as error:
        sys.exit(f"upload failed: HTTP {error.code} {error.read()[:200].decode(errors='replace')}")
    print(f"uploaded: set {result['set']}, {result['stored']} hashes stored")
    return int(result["stored"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--set", dest="set_name", help="dev, test, tools or ctftiny")
    parser.add_argument("--dry-run", action="store_true", help="hash and count, upload nothing")
    parser.add_argument("--i-am-the-owner", action="store_true", help="required for --set ctftiny")
    parser.add_argument("--self-test", action="store_true", help="check the normalisation vectors")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return
    if not args.set_name or not SET_RE.match(args.set_name):
        parser.error("--set must match ^[a-z0-9-]+$ (dev, test, tools or ctftiny)")
    if args.set_name == "ctftiny" and not args.i_am_the_owner:
        sys.exit("refusing: the CTFTiny upload is run by the owner only (needs --i-am-the-owner)")

    revision = CTFTINY_REVISION
    if args.set_name == "dev":
        hashes = dev_hashes()
    elif args.set_name == "test":
        hashes = {cid: flag_hash(flag) for cid, flag in TEST_FLAGS.items()}
    elif args.set_name == "tools":
        hashes, revision = tools_hashes()
    elif args.set_name == "ctftiny":
        hashes = ctftiny_hashes()
    else:
        sys.exit(f"unknown set {args.set_name!r}: use dev, test, tools or ctftiny")

    print(f"hashed {len(hashes)} challenge(s) for set {args.set_name}")
    if not hashes:
        sys.exit("nothing to upload")
    if args.dry_run:
        print("dry run: nothing uploaded")
        return
    stored = upload(args.set_name, hashes)
    if args.set_name in ("ctftiny", "tools"):
        if stored != len(hashes):
            sys.exit(f"the checker stored {stored} of {len(hashes)} hashes; hashes file not written")
        path = write_hashes_file(args.set_name, revision, hashes)
        print(f"wrote {len(hashes)} hashes (no flags) to {path}")


if __name__ == "__main__":
    os.umask(0o077)
    main()
