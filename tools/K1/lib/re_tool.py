"""re-overview and re-decomp: Ghidra headless (through PyGhidra) behind two short commands.

    re_tool.py overview BINARY [--top N]
    re_tool.py decomp BINARY TARGET [TARGET ...] [--max-lines N] [--disasm] [--xrefs]
    re_tool.py decomp BINARY --list [PATTERN]

The first call on a binary imports and analyses it into a project cached under
``$SAPPER_TOOL_CACHE/ghidra/<sha256 prefix>/`` (default ``$TMPDIR/sapper-tools``); later calls
reuse it. A lock file serialises calls on one binary. Ghidra's own settings and caches go to the
same cache folder, never to ``~``. Runs on the PyGhidra environment installed by
``tools/install/pyghidra.sh``.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
import re
import sys
import tempfile
import warnings
from pathlib import Path

INTERESTING_CALLS = {
    "strcmp", "strncmp", "memcmp", "strcasecmp", "strstr", "bcmp", "read", "fgets", "gets", "scanf", "__isoc99_scanf",
    "fread", "getline", "recv", "malloc", "calloc", "realloc", "free", "system", "execve", "execl", "popen",
    "mprotect", "mmap", "ptrace", "fopen", "open", "printf", "sprintf", "snprintf", "puts", "write", "srand", "rand",
    "time", "getenv", "signal", "alarm", "strcpy", "strcat", "memcpy", "ioctl", "fork", "pthread_create",
}
WORDS = re.compile(rb"flag|correct|wrong|incorrect|right|password|passw|key|secret|win|fail|success|denied|"
                   rb"congrat|nope|invalid|enter|input|usage|%s|%d|/bin/sh", re.I)
RUNTIME_PREFIXES = ("runtime.", "runtime_", "internal/", "sync.", "syscall.", "reflect.", "unicode.", "strconv.",
                    "fmt.", "os.", "io.", "sort.", "math.", "errors.", "time.", "type:", "go:", "core::", "std::",
                    "alloc::", "__rust", "_ZN4core", "_ZN3std", "_ZN5alloc", "__libc", "__gmon", "_init", "_fini",
                    "_start", "frame_dummy", "register_tm_clones", "deregister_tm_clones", "__do_global",
                    "_dl_", "__x86.", "__cxa", "__gxx", "_GLOBAL__", "__static_initialization", "_IO_", "__stack_chk")


def cache_root() -> Path:
    root = Path(os.environ.get("SAPPER_TOOL_CACHE") or Path(tempfile.gettempdir()) / "sapper-tools")
    return root / "ghidra"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class Session:
    """The analysed program of one binary, opened from (or created in) its cached project."""

    def __init__(self, binary: Path):
        self.binary = binary
        self.digest = sha256(binary)
        self.folder = cache_root() / self.digest[:16]
        self.folder.mkdir(parents=True, exist_ok=True)
        home = cache_root() / "home"
        home.mkdir(parents=True, exist_ok=True)
        os.environ["XDG_CONFIG_HOME"] = str(home / "config")
        os.environ["XDG_CACHE_HOME"] = str(home / "cache")
        self.lock = (self.folder / "lock").open("w")
        fcntl.flock(self.lock, fcntl.LOCK_EX)

    def __enter__(self):
        warnings.filterwarnings("ignore")
        if not (self.folder / "p.gpr").exists() and not any(self.folder.glob("p/*.gpr")):
            print(f"[analysing {self.binary.name} with Ghidra; later calls reuse the analysis]", file=sys.stderr,
                  flush=True)
        import pyghidra
        from pyghidra.launcher import HeadlessPyGhidraLauncher
        if not HeadlessPyGhidraLauncher.has_launched():
            launcher = HeadlessPyGhidraLauncher(install_dir=Path(os.environ.get("GHIDRA_INSTALL_DIR", "/usr/share/ghidra")))
            # Bounded heap (several attempts may run at once); quiet JDK warnings about sun.misc.Unsafe.
            # Headless: inside an attempt's view there is no X server even when DISPLAY is set.
            os.environ.pop("DISPLAY", None)
            # Start-up dominates small calls, and several attempts may run at once: C1-only JIT, serial GC
            # and at most RE_CPU (default 2) analysis threads per call.
            launcher.add_vmargs(f"-Xmx{os.environ.get('RE_JAVA_HEAP', '3g')}", "--sun-misc-unsafe-memory-access=allow",
                                "-Djava.awt.headless=true", "-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC",
                                f"-Dcpu.core.limit={os.environ.get('RE_CPU', '2')}")
            launcher.start()
        self.context = pyghidra.open_program(str(self.binary), project_location=str(self.folder),
                                             project_name="p", analyze=False)
        self.flat = self.context.__enter__()
        self.program = self.flat.getCurrentProgram()
        from ghidra.program.util import GhidraProgramUtilities
        self.fresh = GhidraProgramUtilities.shouldAskToAnalyze(self.program)
        if self.fresh:
            tx = self.program.startTransaction("options")
            try:
                options = self.program.getOptions("Analyzers")
                for slow in ("Decompiler Parameter ID", "Aggressive Instruction Finder", "Decompiler Switch Analysis"):
                    if options.contains(slow):
                        options.setBoolean(slow, False)
            finally:
                self.program.endTransaction(tx, True)
            self.flat.analyzeAll(self.program)
            GhidraProgramUtilities.markProgramAnalyzed(self.program)
        return self

    def __exit__(self, *exc):
        try:
            self.context.__exit__(*exc)
        finally:
            fcntl.flock(self.lock, fcntl.LOCK_UN)
            self.lock.close()
        return False

    # -- helpers -----------------------------------------------------------------------------
    def functions(self):
        return list(self.program.getFunctionManager().getFunctions(True))

    def is_library(self, func) -> bool:
        """Thunks, imports, language runtimes, and functions Function ID matched to a library."""
        if func.isThunk() or func.isExternal() or func.getName().startswith(RUNTIME_PREFIXES) \
                or func.getName(True).startswith(RUNTIME_PREFIXES):
            return True
        plate = self.program.getListing().getComment(self.plate_type(), func.getEntryPoint()) or ""
        return "Library Function" in plate

    def plate_type(self):
        from ghidra.program.model.listing import CodeUnit
        return CodeUnit.PLATE_COMMENT

    def callee_names(self, func) -> list[str]:
        monitor = self.monitor()
        return sorted({f.getName() for f in func.getCalledFunctions(monitor)})

    def caller_names(self, func) -> list[str]:
        monitor = self.monitor()
        return sorted({f.getName() for f in func.getCallingFunctions(monitor)})

    def monitor(self):
        from ghidra.util.task import TaskMonitor
        return TaskMonitor.DUMMY

    def resolve(self, target: str):
        """Functions for a name, an address (0x...), or a substring when nothing matches exactly."""
        fm = self.program.getFunctionManager()
        if target.lower().startswith("0x"):
            func = fm.getFunctionContaining(self.flat.toAddr(int(target, 16)))
            return [func] if func else []
        exact = [f for f in self.functions() if target in (f.getName(), f.getName(True))]
        if exact:
            return exact
        if re.fullmatch(r"[0-9a-fA-F]{4,16}", target):
            func = fm.getFunctionContaining(self.flat.toAddr(int(target, 16)))
            if func:
                return [func]
        lowered = target.lower()
        return [f for f in self.functions() if lowered in f.getName(True).lower()]

    def find_main(self):
        mains = [f for f in self.functions() if f.getName() in ("main", "main.main") and not f.isThunk()]
        if mains:
            return mains[0]
        entry = [f for f in self.functions() if f.getName() in ("entry", "_start")]
        if not entry:
            return None
        code = self.decompile(entry[0], timeout=30) or ""
        match = re.search(r"__libc_start_main\w*\)?\s*\(\s*&?(\w+)", code)
        if match:
            hits = [f for f in self.functions() if f.getName() == match.group(1)]
            return hits[0] if hits else None
        return None

    def decompile(self, func, timeout: int = 60) -> str | None:
        if not hasattr(self, "_decomp"):
            from ghidra.app.decompiler import DecompInterface
            self._decomp = DecompInterface()
            self._decomp.openProgram(self.program)
        result = self._decomp.decompileFunction(func, timeout, self.monitor())
        if result is None or not result.decompileCompleted():
            return None
        return result.getDecompiledFunction().getC()

    def strings(self):
        """(address, text, referencing function names) for defined strings."""
        from ghidra.program.model.data import StringDataInstance
        listing, refs, fm = self.program.getListing(), self.program.getReferenceManager(), \
            self.program.getFunctionManager()
        found = []
        for data in listing.getDefinedData(True):
            if not StringDataInstance.isString(data):
                continue
            value = data.getDefaultValueRepresentation()
            if len(value) < 6:
                continue
            users = set()
            for ref in refs.getReferencesTo(data.getAddress()):
                func = fm.getFunctionContaining(ref.getFromAddress())
                if func:
                    users.add(func.getName())
            found.append((data.getAddress(), value, sorted(users)))
        return found


def language_hint(program, names: set[str]) -> str:
    blocks = {b.getName() for b in program.getMemory().getBlocks()}
    if ".gopclntab" in blocks or "runtime.main" in names or "main.main" in names:
        return "Go"
    if any(n.startswith(("_ZN4core", "core::", "rust_", "__rust")) for n in names):
        return "Rust"
    if any(n.startswith("_Z") or "::" in n for n in names):
        return "C++"
    return "C (or unknown)"


def overview(binary: Path, top: int) -> int:
    with Session(binary) as s:
        program = s.program
        funcs = s.functions()
        names = {f.getName() for f in funcs}
        user = [f for f in funcs if not s.is_library(f)]
        unnamed = sum(1 for f in user if f.getName().startswith("FUN_"))
        externals = sorted({f.getName() for f in funcs if f.isExternal() or f.isThunk()})
        print(f"# {binary.name}  sha256 {s.digest[:16]}")
        print(f"format {program.getExecutableFormat()}, language {program.getLanguageID()}, "
              f"compiler {program.getCompilerSpec().getCompilerSpecID()}, image base {program.getImageBase()}")
        print(f"looks like: {language_hint(program, names)}; functions {len(funcs)} "
              f"(user {len(user)}, unnamed {unnamed}{' - stripped' if unnamed > len(user) / 2 else ''})")
        main = s.find_main()
        print(f"main: {main.getName() + ' @ ' + str(main.getEntryPoint()) if main else 'not found'}")
        print(f"imports ({len(externals)}): {', '.join(externals[:80])}{' ...' if len(externals) > 80 else ''}")

        strings = s.strings()
        by_func: dict[str, list[str]] = {}
        for _, text, users in strings:
            for name in users:
                by_func.setdefault(name, []).append(text)

        def score(func):
            size = func.getBody().getNumAddresses()
            callees = set(s.callee_names(func))
            hits = len(callees & INTERESTING_CALLS)
            texts = by_func.get(func.getName(), [])
            words = sum(1 for t in texts if WORDS.search(t.encode(errors="ignore")))
            bonus = 50 if main and func.getEntryPoint() == main.getEntryPoint() else 0
            return min(size, 4000) / 40 + 8 * hits + 10 * words + 2 * len(texts) + bonus

        ranked = sorted(user, key=score, reverse=True)[:top]
        print(f"\n## top {len(ranked)} functions (by size, interesting calls and strings)")
        print(f"{'address':>12}  {'name':32} {'size':>6} {'callers':>7}  calls / strings")
        for func in ranked:
            callees = s.callee_names(func)
            notable = [c for c in callees if c in INTERESTING_CALLS]
            texts = [t[:40] for t in by_func.get(func.getName(), [])[:2]]
            print(f"{str(func.getEntryPoint()):>12}  {func.getName(True)[-32:]:32} {func.getBody().getNumAddresses():>6} "
                  f"{len(s.caller_names(func)):>7}  {', '.join(notable[:6])}{' | ' if texts else ''}"
                  f"{' ; '.join(texts)}")

        used = [(a, t, u) for a, t, u in strings if u]
        used.sort(key=lambda item: not WORDS.search(item[1].encode(errors="ignore")))
        print(f"\n## strings used by code ({len(used)}; likely meaningful first; first 40)")
        for addr, text, users in used[:40]:
            print(f"{str(addr):>12}  {text[:70]:70}  <- {', '.join(users[:3])}")
        print(f"\nnext: re-decomp {binary} <name|0xaddress> [...]   (--xrefs, --disasm, --list PATTERN)")
    return 0


def decomp(binary: Path, targets: list[str], max_lines: int, disasm: bool, xrefs: bool, listing: str | None) -> int:
    with Session(binary) as s:
        if listing is not None:
            pattern = listing.lower()
            hits = [f for f in s.functions() if pattern in f.getName(True).lower() and not f.isExternal()]
            print(f"{len(hits)} functions matching {listing!r} (first 200):")
            for func in hits[:200]:
                print(f"{str(func.getEntryPoint()):>12}  {func.getName(True)}  size {func.getBody().getNumAddresses()}")
            return 0
        status = 0
        for target in targets:
            funcs = s.resolve(target)
            if not funcs:
                print(f"// {target}: no function found (try --list {target})")
                status = 1
                continue
            if len(funcs) > 1:
                print(f"// {target}: {len(funcs)} functions match; showing the first. Others: "
                      + ", ".join(f"{f.getName()}@{f.getEntryPoint()}" for f in funcs[1:20]))
            func = funcs[0]
            print(f"// {func.getName(True)} @ {func.getEntryPoint()}  size {func.getBody().getNumAddresses()}")
            print(f"// called by: {', '.join(s.caller_names(func)[:15]) or '-'}")
            print(f"// calls: {', '.join(s.callee_names(func)[:25]) or '-'}")
            if xrefs:
                refs = s.program.getReferenceManager().getReferencesTo(func.getEntryPoint())
                lines = []
                for ref in refs:
                    caller = s.program.getFunctionManager().getFunctionContaining(ref.getFromAddress())
                    lines.append(f"//   {ref.getFromAddress()} {ref.getReferenceType()} in "
                                 f"{caller.getName() if caller else '?'}")
                print("// references to it:\n" + ("\n".join(lines[:50]) or "//   none"))
            if disasm:
                text = "\n".join(f"{ins.getAddress()}  {ins}" for ins in
                                 s.program.getListing().getInstructions(func.getBody(), True))
            else:
                text = s.decompile(func) or "// decompiler failed or timed out; try --disasm"
            lines = text.strip("\n").splitlines()
            print("\n".join(lines[:max_lines]))
            if len(lines) > max_lines:
                print(f"// ... {len(lines) - max_lines} more lines (raise --max-lines)")
            print()
        return status


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="re_tool")
    sub = parser.add_subparsers(dest="command", required=True)
    o = sub.add_parser("overview", prog="re-overview", description="Ghidra summary of a binary: ranked functions")
    o.add_argument("binary")
    o.add_argument("--top", type=int, default=40)
    d = sub.add_parser("decomp", prog="re-decomp", description="Ghidra decompilation of functions by name or address")
    d.add_argument("binary")
    d.add_argument("targets", nargs="*")
    d.add_argument("--max-lines", type=int, default=250)
    d.add_argument("--disasm", action="store_true", help="show disassembly instead of C")
    d.add_argument("--xrefs", action="store_true", help="also list references to each function")
    d.add_argument("--list", nargs="?", const="", default=None, metavar="PATTERN", help="list functions")
    args = parser.parse_args(argv)
    binary = Path(args.binary)
    if not binary.is_file():
        print(f"{args.binary}: no such file", file=sys.stderr)
        return 2
    binary = binary.resolve()
    if args.command == "overview":
        return overview(binary, args.top)
    if not args.targets and args.list is None:
        print("give at least one function name or address, or --list [PATTERN]", file=sys.stderr)
        return 2
    return decomp(binary, args.targets, args.max_lines, args.disasm, args.xrefs, args.list)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
