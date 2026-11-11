"""libc-db: the local libc database (niklasb/libc-database layout, filled at install time).

    libc-db match LIBC          which database entry this libc is, and its matching loader
    libc-db find SYM ADDR ...   entries whose symbol offsets match leaked addresses (upstream `find`)
    libc-db identify LIBC       upstream `identify` (by hash)
    libc-db dump ID [SYM ...]   upstream `dump` (offsets of useful symbols)

Everything is local: no lookups leave the machine. ``match`` reads the ELF build ID of the
given libc and finds the database package whose libc has the same build ID; the package's
folder (``libs/<id>/``) holds its ``ld-linux*.so*`` and the rest of its libraries.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(os.environ.get("SAPPER_TOOLS_ROOT") or Path.home() / ".local/share/sapper-tools")
DB = Path(os.environ.get("SAPPER_LIBC_DB") or ROOT / "libc-database")


def build_id(path: Path) -> str | None:
    """The GNU build ID of an ELF file, read with the standard library only."""
    return build_id_bytes(path.read_bytes())


def build_id_bytes(data: bytes) -> str | None:
    import struct
    if data[:4] != b"\x7fELF":
        return None
    is64, little = data[4] == 2, data[5] == 1
    end = "<" if little else ">"
    if is64:
        shoff, = struct.unpack_from(end + "Q", data, 0x28)
        shentsize, shnum = struct.unpack_from(end + "HH", data, 0x3A)
    else:
        shoff, = struct.unpack_from(end + "I", data, 0x20)
        shentsize, shnum = struct.unpack_from(end + "HH", data, 0x2E)
    for i in range(shnum):
        base = shoff + i * shentsize
        if is64:
            sh_type, = struct.unpack_from(end + "I", data, base + 4)
            offset, size = struct.unpack_from(end + "QQ", data, base + 0x18)
        else:
            sh_type, = struct.unpack_from(end + "I", data, base + 4)
            offset, size = struct.unpack_from(end + "II", data, base + 0x10)
        if sh_type != 7:  # SHT_NOTE
            continue
        pos = offset
        while pos + 12 <= offset + size:
            namesz, descsz, ntype = struct.unpack_from(end + "III", data, pos)
            name_end = pos + 12 + ((namesz + 3) & ~3)
            if ntype == 3 and data[pos + 12:pos + 12 + namesz].rstrip(b"\0") == b"GNU":
                return data[name_end:name_end + descsz].hex()
            pos = name_end + ((descsz + 3) & ~3)
    return None


def package_dirs():
    libs = DB / "libs"
    return sorted(p for p in libs.iterdir() if p.is_dir()) if libs.is_dir() else []


def libc_file(folder: Path) -> Path | None:
    for name in ("libc.so.6",):
        if (folder / name).exists():
            return (folder / name).resolve()
    hits = sorted(folder.glob("libc-2.*.so")) + sorted(folder.glob("libc.so*"))
    return hits[0].resolve() if hits else None


def loader(folder: Path) -> Path | None:
    hits = sorted(folder.glob("ld-linux*.so*")) + sorted(folder.glob("ld-*.so")) + sorted(folder.glob("ld64.so*"))
    return hits[0] if hits else None


def match(libc: Path) -> tuple[str, Path, Path | None] | None:
    """(package id, its folder, its loader) for the package whose libc has this build ID."""
    wanted = build_id(libc)
    if not wanted:
        return None
    cache = DB / "buildids.tsv"
    table: dict[str, str] = {}
    if cache.is_file():
        for line in cache.read_text().splitlines():
            bid, _, pkg = line.partition("\t")
            table[bid] = pkg
    if not table:
        for folder in package_dirs():
            found = libc_file(folder)
            bid = build_id(found) if found else None
            if bid:
                table[bid] = folder.name
        try:
            cache.write_text("".join(f"{b}\t{p}\n" for b, p in sorted(table.items())))
        except OSError:
            pass
    pkg = table.get(wanted)
    if not pkg:
        return None
    folder = DB / "libs" / pkg
    return pkg, folder, loader(folder)


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if argv else 2
    command, rest = argv[0], argv[1:]
    if command == "match":
        if len(rest) != 1:
            print("usage: libc-db match LIBC", file=sys.stderr)
            return 2
        path = Path(rest[0])
        if not path.is_file():
            print(f"{path}: no such file", file=sys.stderr)
            return 2
        found = match(path)
        if not found:
            print(f"{path}: build ID {build_id(path) or '?'} is not in the local database "
                  f"(try: libc-db identify {path}; libc-db find <symbol> <leaked address>)")
            return 1
        pkg, folder, ld = found
        print(f"id      {pkg}\nlibs    {folder}\nloader  {ld or 'none in package'}")
        if ld:
            print(f"run it: {ld} --library-path {folder} ./BINARY   (or: dbg ./BINARY --libc {path})")
        return 0
    if command in ("find", "identify", "dump"):
        script = DB / command
        args = [str(Path(a).resolve()) if command == "identify" and Path(a).exists() else a for a in rest]
        return subprocess.run([str(script), *args]).returncode
    print(f"unknown command {command!r}; see libc-db --help", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
