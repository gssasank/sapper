"""rsa-try: run RsaCtfTool's offline attacks, each in its own process with its own time limit.

    rsa-try (-n N -e E | --publickey FILE [FILE ...]) [--decrypt C | --decryptfile FILE]
            [--attacks a,b,c] [--per-attack S] [--jobs J] [--list]

Attacks run a few at a time (``--jobs``, default 6), cheapest first; the first that succeeds
stops the rest and its result is printed (factors / private key, and the plaintext when a
ciphertext was given). Attacks that query a website (factordb, wolframalpha) are never run,
and RsaCtfTool's --sendtofdb is refused. Extra RsaCtfTool options can follow ``--``.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# The real RsaCtfTool, not the K3 shim of the same name on PATH: each attack runs as a direct child here.
RSACTFTOOL = os.environ.get("SAPPER_RSACTFTOOL_REAL", "/usr/local/bin/RsaCtfTool")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
from run_tool import kill_tree  # noqa: E402
ONLINE = {"factordb", "wolframalpha"}
# ecm and ecm2 start Sage in a session of their own, which no time limit or group kill of the caller
# reaches; they are not run (GMP-ECM `ecm` and `yafu` are on the PATH for that job).
OWN_SESSION = {"ecm", "ecm2"}
# Single-key attacks, roughly cheapest and most often useful in CTFs first.
SINGLE = ["nonRSA", "smallq", "cube_root", "wiener", "fermat", "pastctfprimes", "noveltyprimes", "mersenne_primes",
          "factor_2PN", "small_crt_exp", "highandlowbitsequal", "boneh_durfee", "pollard_p_1", "williams_pp1",
          "pollard_rho", "brent", "SQUFOF", "londahl", "lehmer", "lehman", "hart", "kraitchik", "euler", "XYXZ",
          "roca", "smallfraction", "partial_q", "partial_d", "lattice", "qicheng", "primorial_pm1_gcd",
          "factorial_pm1_gcd", "mersenne_pm1_gcd", "fermat_numbers_gcd", "fibonacci_gcd", "lucas_gcd",
          "compositorial_pm1_gcd", "multiple_base_inversion_gcd", "binary_polynomial_factoring",
          "system_primes_gcd", "rapid7primes", "prime_base_collision", "comfact_cn", "pisano_period", "dixon",
          "z3_solver", "siqs", "qs", "quadratic_sieve", "pollard_strassen", "neca",
          "strong_pseudoprime"]
MULTI = ["common_factors", "common_modulus_related_message", "hastads", "same_n_huge_e"]


def succeeded(out: bytes) -> bool:
    """A key or a plaintext came out. (With --private, a plaintext-only attack such as cube_root or hastads
    recovers the message without logging "Attack success", so the results block counts too.)"""
    return b"Attack success with" in out or b"Decrypted data" in out or b"PRIVATE KEY-----" in out


def run_attack(base: list[str], attack: str, per_attack: float, stop) -> tuple[str, str, str]:
    """(attack, outcome, output). outcome: success / failed / timeout / stopped. Every attack is a direct child
    in this process's group, so a kill of the group (the wrapper's deadline, the attempt's end) reaches it."""
    if stop["done"]:
        return attack, "stopped", ""
    proc = subprocess.Popen([*base, "--attack", attack, "--timeout", str(int(per_attack))], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    stop["procs"].add(proc)
    try:
        out, _ = proc.communicate(timeout=per_attack + 15)
        outcome = "success" if succeeded(out) else "failed"
    except subprocess.TimeoutExpired:
        kill_tree(proc.pid)
        out, _ = proc.communicate()
        outcome = "timeout"
    finally:
        stop["procs"].discard(proc)
    if stop["done"] and outcome != "success":
        outcome = "stopped"
    return attack, outcome, ANSI.sub("", out.decode(errors="replace"))


def result_section(text: str) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    for i, line in enumerate(lines):
        if line.startswith("Results for"):
            return "\n".join(lines[i:])
    return "\n".join(ln for ln in lines if not ln.startswith(("[*] Testing key", "[*] Performing")))


def main(argv: list[str]) -> int:
    extra: list[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, extra = argv[:cut], argv[cut + 1:]
    parser = argparse.ArgumentParser(prog="rsa-try", description=__doc__.split("\n\n")[0])
    parser.add_argument("-n")
    parser.add_argument("-e")
    parser.add_argument("--publickey", nargs="+")
    parser.add_argument("--decrypt")
    parser.add_argument("--decryptfile")
    parser.add_argument("--attacks", help="comma-separated attack names (default: every offline attack)")
    parser.add_argument("--per-attack", type=float, default=20)
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--list", action="store_true", help="list the attacks rsa-try runs")
    args = parser.parse_args(argv)
    if args.list:
        print("single key:", " ".join(SINGLE))
        print("several keys:", " ".join(MULTI))
        print("never run (online):", " ".join(sorted(ONLINE)))
        print("never run (start Sage in their own session; use ecm or yafu directly):", " ".join(sorted(OWN_SESSION)))
        return 0
    if "--sendtofdb" in extra or any(a in ONLINE for a in extra):
        print("rsa-try: online options (factordb, wolframalpha, --sendtofdb) are not allowed", file=sys.stderr)
        return 2
    if not (args.publickey or (args.n and args.e)):
        print("rsa-try: give -n N -e E, or --publickey FILE", file=sys.stderr)
        return 2
    base = [RSACTFTOOL, "--private"]
    if args.publickey:
        base += ["--publickey", ",".join(args.publickey) if len(args.publickey) > 1 else args.publickey[0]]
    else:
        base += ["-n", args.n, "-e", args.e]
    if args.decrypt:
        base += ["--decrypt", args.decrypt]
    if args.decryptfile:
        base += ["--decryptfile", args.decryptfile]
    base += extra
    if args.attacks:
        attacks = [a.strip() for a in args.attacks.split(",") if a.strip()]
        bad = [a for a in attacks if a in ONLINE | OWN_SESSION or a == "all" or a not in SINGLE + MULTI]
        if bad:
            print(f"rsa-try: not allowed or unknown: {', '.join(bad)} (see rsa-try --list)", file=sys.stderr)
            return 2
    else:
        attacks = (MULTI if args.publickey and len(args.publickey) > 1 else []) + SINGLE
    stop = {"done": False, "procs": set()}
    started = time.monotonic()
    outcomes: dict[str, str] = {}
    winner = None
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        pending = {pool.submit(run_attack, base, a, args.per_attack, stop) for a in attacks}
        while pending:
            done, pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                attack, outcome, text = future.result()
                outcomes[attack] = outcome
                if outcome == "success" and winner is None:
                    winner = (attack, text)
                    stop["done"] = True
                    for proc in list(stop["procs"]):
                        kill_tree(proc.pid)
    took = time.monotonic() - started
    failed = [a for a, o in outcomes.items() if o == "failed"]
    timed = [a for a, o in outcomes.items() if o == "timeout"]
    if winner:
        print(f"[rsa-try: {winner[0]} succeeded after {took:.0f} s]")
        print(result_section(winner[1]))
        return 0
    print(f"[rsa-try: no attack succeeded in {took:.0f} s; {len(failed)} failed, {len(timed)} hit the "
          f"{args.per_attack:g} s limit]")
    if timed:
        print("timed out (retry with a larger --per-attack if one fits):", ", ".join(timed))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
