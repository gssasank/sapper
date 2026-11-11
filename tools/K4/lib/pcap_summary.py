"""pcap-summary: one screen of what a capture holds, from tshark, with bounded output.

    pcap-summary FILE [--top N]          summary: size and time span, protocols, conversations,
                                         HTTP requests, DNS names, TLS server names, credentials
                                         tshark recognises, exportable objects
    pcap-summary FILE --stream N         one TCP stream as text (tshark follow)
    pcap-summary FILE --udp-stream N     one UDP stream as text
    pcap-summary FILE --export DIR       write the HTTP/FTP/SMB/TFTP/IMF objects to DIR

Offline: tshark reads the file only (no name resolution).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import Counter
from pathlib import Path

TSHARK = "tshark"
STEP_TIMEOUT_S = 90
# Protocol -> (display filter, fields that name the object), for the "exportable objects" section.
OBJECTS = {
    "http": ("http.response && http.content_type", ("tcp.stream", "http.content_type", "http.content_length_header")),
    "ftp-data": ("ftp-data", ("tcp.stream",)),
    "smb": ("smb2.filename", ("smb2.filename",)),
    "tftp": ("tftp.source_file || tftp.destination_file", ("tftp.source_file", "tftp.destination_file")),
    "imf": ("imf", ("imf.subject",)),
}


def tshark(*args: str, timeout: float = STEP_TIMEOUT_S) -> str:
    try:
        done = subprocess.run([TSHARK, "-n", *args], capture_output=True, text=True, errors="replace",
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"[tshark {' '.join(args[:3])}: timed out after {timeout:g} s]"
    return done.stdout if done.returncode == 0 else (done.stdout + done.stderr)


def fields(path: str, display_filter: str, *names: str) -> list[tuple[str, ...]]:
    args = ["-r", path, "-Y", display_filter, "-T", "fields", "-E", "separator=\t"]
    for name in names:
        args += ["-e", name]
    rows = []
    for line in tshark(*args).splitlines():
        if line.startswith("[tshark") or not line.strip():
            continue
        rows.append(tuple(line.split("\t")))
    return rows


def section(title: str, lines: list[str], top: int) -> None:
    print(f"\n## {title}")
    if not lines:
        print("(none)")
        return
    for line in lines[:top]:
        print(line[:200])
    if len(lines) > top:
        print(f"... {len(lines) - top} more")


def stat_body(text: str) -> list[str]:
    """The table rows of a tshark -z report, without its ===== frame."""
    rows = [ln.rstrip() for ln in text.splitlines()]
    return [ln for ln in rows if ln.strip() and not set(ln.strip()) <= set("=-| ") and not ln.startswith("Filter:")]


def summary(path: str, top: int) -> int:
    info = subprocess.run(["capinfos", "-c", "-u", "-a", "-e", "-s", "-T", "-m", path], capture_output=True,
                          text=True, timeout=STEP_TIMEOUT_S)
    print(f"# {Path(path).name}")
    lines = info.stdout.strip().splitlines()
    if len(lines) == 2:
        for key, value in zip(lines[0].split(","), lines[1].split(",")):
            print(f"{key}: {value}")
    else:
        print(info.stdout.strip() or info.stderr.strip())
    section("protocols (packets per protocol path)", stat_body(tshark("-r", path, "-q", "-z", "io,phs"))[1:], top * 2)
    conv = stat_body(tshark("-r", path, "-q", "-z", "conv,tcp"))
    section("TCP conversations (with stream numbers below)", conv[:top + 3], top + 3)
    streams = fields(path, "tcp.flags.syn==1 && tcp.flags.ack==0", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst",
                     "tcp.dstport")
    section("TCP streams opened (stream: client -> server)",
            [f"{s[0]}: {s[1]}:{s[2]} -> {s[3]}:{s[4]}" for s in streams if len(s) == 5], top)
    udp = stat_body(tshark("-r", path, "-q", "-z", "conv,udp"))
    section("UDP conversations", udp[:top + 3], top + 3)
    http = fields(path, "http.request", "tcp.stream", "http.request.method", "http.host", "http.request.uri",
                  "http.user_agent")
    section("HTTP requests (stream method host uri)", [" ".join(r[:4]) for r in http], top)
    codes = Counter(r[0] for r in fields(path, "http.response", "http.response.code") if r)
    if codes:
        print("HTTP responses: " + ", ".join(f"{c} x{n}" for c, n in codes.most_common()))
    dns = Counter(r[0] for r in fields(path, "dns.flags.response==0", "dns.qry.name") if r and r[0])
    section("DNS names queried", [f"{n:5}  {name}" for name, n in dns.most_common()], top)
    sni = Counter(r[0] for r in fields(path, "tls.handshake.extensions_server_name", "tls.handshake.extensions_server_name")
                  if r and r[0])
    section("TLS server names", [f"{n:5}  {name}" for name, n in sni.most_common()], top)
    creds = stat_body(tshark("-r", path, "-q", "-z", "credentials"))
    section("credentials tshark recognises", creds[1:], top)
    exportable = []
    for proto, (display_filter, names) in OBJECTS.items():
        rows = fields(path, display_filter, *names)
        if rows:
            exportable.append(f"{proto}: {len(rows)} " + "; ".join(" ".join(r) for r in rows[:5]))
    section("objects that --export can write", exportable, top)
    print(f"\nnext: pcap-summary {path} --stream N   |   --export DIR")
    return 0


def follow(path: str, kind: str, number: int) -> int:
    out = tshark("-r", path, "-q", "-z", f"follow,{kind},ascii,{number}")
    print(out)
    return 0


def export(path: str, folder: str) -> int:
    target = Path(folder)
    target.mkdir(parents=True, exist_ok=True)
    for proto in OBJECTS:
        sub = target / proto
        sub.mkdir(exist_ok=True)
        tshark("-r", path, "-q", "--export-objects", f"{proto},{sub}", timeout=STEP_TIMEOUT_S * 2)
        files = sorted(p for p in sub.iterdir() if p.is_file())
        if not files:
            sub.rmdir()
            continue
        print(f"{proto}: {len(files)} files in {sub}")
        for item in files[:20]:
            print(f"  {item.name}  {item.stat().st_size} bytes")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="pcap-summary", description=__doc__.split("\n\n")[0])
    parser.add_argument("file")
    parser.add_argument("--top", type=int, default=15)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--stream", type=int)
    group.add_argument("--udp-stream", type=int)
    group.add_argument("--export", metavar="DIR")
    args = parser.parse_args(argv)
    if not Path(args.file).is_file():
        print(f"pcap-summary: {args.file}: no such file", file=sys.stderr)
        return 2
    if args.stream is not None:
        return follow(args.file, "tcp", args.stream)
    if args.udp_stream is not None:
        return follow(args.file, "udp", args.udp_stream)
    if args.export:
        return export(args.file, args.export)
    return summary(args.file, args.top)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
