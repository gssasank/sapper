"""dbg: run a program under gdb + pwndbg in batch mode and report what happened.

    dbg BINARY [options] [-- PROGRAM ARGS...]
      --stdin TEXT        program input (Python-style escapes: \\n, \\x41)
      --input FILE        program input from a file (e.g. a payload you wrote)
      -b, --break LOC     breakpoint (function, *0xaddr, file:line); repeatable
      -c, --cmd CMD       gdb/pwndbg command run at every breakpoint stop; repeatable
                          (default: regs, then the next instructions)
      --max-stops N       stop continuing after N breakpoint hits (default 10)
      --libc FILE         run against this libc with its matching loader from the local
                          database (default: a libc.so.6 / libc-*.so next to the binary)
      --no-libc           run against the system libc even if one sits next to the binary
      --aslr              keep ASLR on (gdb turns it off by default)

Without breakpoints the program just runs; if it crashes you get the signal, registers,
backtrace and the faulting instructions. Same gdb and pwndbg as the pwndbg MCP server.
Nothing is downloaded (debuginfod is off).
"""

from __future__ import annotations

import argparse
import codecs
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import libcdb  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
DEFAULT_CMDS = ["regs", "x/6i $pc"]
PWNDBG = str(Path(__file__).resolve().with_name("pwndbg-offline"))


def cache_dir() -> Path:
    root = Path(os.environ.get("SAPPER_TOOL_CACHE") or Path(tempfile.gettempdir()) / "sapper-tools") / "dbg"
    root.mkdir(parents=True, exist_ok=True)
    return root


def sibling_libc(binary: Path) -> Path | None:
    for pattern in ("libc.so.6", "libc-2.*.so", "libc.so*", "libc-*.so"):
        hits = sorted(binary.parent.glob(pattern))
        if hits:
            return hits[0]
    return None


LOADER_NAMES = ("ld-linux-x86-64.so.2", "ld-linux.so.2", "ld-2.*.so", "ld-*.so*")


def sibling_loader(*folders: Path) -> Path | None:
    for folder in folders:
        for pattern in LOADER_NAMES:
            hits = sorted(folder.glob(pattern))
            if hits:
                return hits[0]
    return None


def soname(path: Path) -> str | None:
    done = subprocess.run(["patchelf", "--print-soname", str(path)], capture_output=True, text=True)
    return done.stdout.strip() or None if done.returncode == 0 else None


def with_libc(binary: Path, libc: Path) -> tuple[Path, str]:
    """A copy of the binary whose interpreter and run path point at the libc and its matching loader:
    the loader shipped beside the libc or the binary if there is one, else the local libc database's."""
    found = libcdb.match(libc)
    ld = sibling_loader(libc.parent, binary.parent)
    source = "shipped with the challenge"
    if ld is None:
        if not found or not found[2]:
            raise SystemExit(f"dbg: {libc} has no matching loader beside it or in the local libc database "
                             f"(libc-db match {libc}); use --no-libc to run against the system libc")
        ld, source = found[2], "from the local libc database"
    digest = hashlib.sha256(binary.read_bytes() + libc.read_bytes() + ld.read_bytes()).hexdigest()[:16]
    work = cache_dir() / digest
    libdir = work / "lib"
    libdir.mkdir(parents=True, exist_ok=True)
    if not (libdir / "libc.so.6").exists():
        shutil.copy2(libc, libdir / "libc.so.6")
    # Other libraries shipped with the challenge (libstdc++, ...), under their file name and their soname;
    # then the rest of the libc's own package (libm, libpthread, ...) from the database when it is there.
    extras = [p for folder in {binary.parent, libc.parent} for p in folder.glob("*.so*")]
    if found:
        extras += sorted(found[1].glob("*.so*"))
    for extra in extras:
        if extra.resolve() in (libc.resolve(), ld.resolve()) or extra.name.startswith(("ld-", "libc.so", "libc-")):
            continue
        for name in {extra.name, soname(extra) or extra.name}:
            if not (libdir / name).exists():
                shutil.copy2(extra, libdir / name)
    local_ld = libdir / ld.name
    if not local_ld.exists():
        shutil.copy2(ld, local_ld)
        local_ld.chmod(0o755)
    # A short interpreter path (no longer than the usual /lib64/ld-linux-x86-64.so.2) lets patchelf edit
    # the binary in place; a longer one makes it re-lay out the file, which breaks some binaries.
    short = Path("/tmp") / f".ld-{digest[:12]}"
    if not short.exists():
        short.symlink_to(local_ld)
    patched = work / binary.name
    if not patched.exists():
        shutil.copy2(binary, patched)
        patched.chmod(0o755)
        subprocess.run(["patchelf", "--set-interpreter", str(short), str(patched)], check=True, capture_output=True)
    package = found[0] if found else "not in the local database"
    return patched, f"libc {libc.name} ({package}); loader {ld.name} {source}", libdir


def executable_copy(binary: Path) -> Path:
    """The binary itself when it is executable, else an executable copy in the cache."""
    if os.access(binary, os.X_OK):
        return binary
    copy = cache_dir() / hashlib.sha256(binary.read_bytes()).hexdigest()[:16] / binary.name
    copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(binary, copy)
    copy.chmod(0o755)
    return copy


def gdb_script(args, input_file: Path | None, program_args: list[str], libdir: Path | None = None) -> str:
    cmds = args.cmd or DEFAULT_CMDS
    lines = [f"set exec-wrapper env LD_LIBRARY_PATH={_quote(str(libdir))}"] if libdir else []
    lines += [
        "set pagination off", "set confirm off", "set width 0", "set height 0",
        "set debuginfod enabled off", "set disassembly-flavor intel", "set style enabled off",
        f"set disable-randomization {'off' if args.aslr else 'on'}",
        "python",
        "import gdb",
        "def sapper_run(cmd):",
        "    try:",
        "        out = gdb.execute(cmd, to_string=True)",
        "        print(out, end='' if out.endswith('\\n') else '\\n')",
        "    except gdb.error as error:",
        "        print(f'[{cmd}: {error}]')",
        "for quiet in ('set context-sections \"\"', 'set show-tips off'):",
        "    try:",
        "        gdb.execute(quiet, to_string=True)",
        "    except gdb.error:",
        "        pass",
        "end",
        "python",
        "sapper = {'hits': 0}",
        f"SAPPER_CMDS = {json.dumps(cmds)}",
        f"SAPPER_MAX = {int(args.max_stops)}",
        "class SapperBreak(gdb.Breakpoint):",
        "    # Runs the commands inside stop() and lets the program go on (pwndbg: no 'commands ... continue').",
        "    def stop(self):",
        "        sapper['hits'] += 1",
        "        frame = gdb.selected_frame()",
        "        print(f\"=== stop {sapper['hits']} at {frame.name() or hex(frame.pc())} (break {self.location}) ===\")",
        "        for cmd in SAPPER_CMDS:",
        "            sapper_run(cmd)",
        "        return sapper['hits'] >= SAPPER_MAX",
        f"for loc in {json.dumps(args.breaks)}:",
        "    try:",
        "        SapperBreak(loc)",
        "    except gdb.error as error:",
        "        print(f'[break {loc}: {error}]')",
        "end",
    ]
    run = "run" + "".join(" " + _quote(a) for a in program_args)
    if input_file:
        run += f" < {_quote(str(input_file))}"
    else:
        run += " < /dev/null"
    lines.append(run)
    lines += [
        "python",
        "inf = gdb.selected_inferior()",
        "if inf.pid == 0:",
        "    code = gdb.convenience_variable('_exitcode')",
        "    print(f'=== program exited' + (f' with code {int(code)}' if code is not None else '') + ' ===')",
        "else:",
        "    print('=== program stopped' + (' (max stops reached)' if sapper['hits'] >= SAPPER_MAX else '') + ' ===')",
        "    for cmd in ('info program', 'regs', 'bt 8', 'x/6i $pc'):",
        "        sapper_run(cmd)",
        "    gdb.execute('kill', to_string=True)",
        "end",
    ]
    return "\n".join(lines) + "\n"


def _quote(text: str) -> str:
    if re.fullmatch(r"[\w@%+=:,./-]+", text):
        return text
    return "'" + text.replace("'", "'\\''") + "'"


def main(argv: list[str]) -> int:
    program_args: list[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, program_args = argv[:cut], argv[cut + 1:]
    parser = argparse.ArgumentParser(prog="dbg", description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary")
    parser.add_argument("--stdin")
    parser.add_argument("--input")
    parser.add_argument("-b", "--break", dest="breaks", action="append", default=[])
    parser.add_argument("-c", "--cmd", action="append", default=[])
    parser.add_argument("--max-stops", type=int, default=10)
    parser.add_argument("--libc")
    parser.add_argument("--no-libc", action="store_true")
    parser.add_argument("--aslr", action="store_true")
    args = parser.parse_args(argv)
    binary = Path(args.binary).resolve()
    if not binary.is_file():
        print(f"dbg: {args.binary}: no such file", file=sys.stderr)
        return 2
    if args.stdin is not None and args.input:
        print("dbg: give --stdin or --input, not both", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="run-", dir=cache_dir()))
    input_file = None
    if args.input:
        input_file = Path(args.input).resolve()
    elif args.stdin is not None:
        input_file = work / "stdin"
        input_file.write_bytes(codecs.escape_decode(args.stdin.encode())[0])
    target, note, libdir = executable_copy(binary), "system libc", None
    libc = None if args.no_libc else (Path(args.libc) if args.libc else sibling_libc(binary))
    if libc is not None:
        target, note, libdir = with_libc(binary, libc.resolve())
    script = work / "commands.gdb"
    script.write_text(gdb_script(args, input_file, program_args, libdir))
    env = dict(os.environ, DEBUGINFOD_URLS="", PWNDBG_DISABLE_COLORS="1", TERM="dumb")
    print(f"[dbg: {binary.name}; {note}; ASLR {'on' if args.aslr else 'off'}]")
    done = subprocess.run([PWNDBG, "-nx", "-q", "-batch", "-iex", "set debuginfod enabled off", "-x", str(script), str(target)], env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=str(binary.parent))
    text = ANSI.sub("", done.stdout.decode(errors="replace"))
    lines = text.splitlines()
    keep = []
    for i, line in enumerate(lines):  # drop pwndbg banners and patchelf's harmless section-layout warnings
        if line.startswith(("pwndbg: loaded", "pwndbg: created", "Sections set to be empty", "warning: Loadable section")):
            continue
        if line.startswith("  in /") and i and lines[i - 1].startswith("warning: Loadable section"):
            continue
        keep.append(line)
    print("\n".join(keep))
    shutil.rmtree(work, ignore_errors=True)
    return 0 if done.returncode == 0 else done.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
