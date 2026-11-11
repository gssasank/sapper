"""The K3 RsaCtfTool shim's argument filter: RsaCtfTool with its online attacks off.

Refuses factordb, wolframalpha and --sendtofdb in any form; replaces "all" (``--attack all``,
``--attack=all``) by every offline attack; and when no --attack is given (upstream then runs "all",
factordb included) adds the offline list. Prints nothing; execs the real RsaCtfTool through the
kits' runner (time limit, output cap).
"""

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rsa_try import MULTI, ONLINE, OWN_SESSION, SINGLE  # noqa: E402

OFFLINE = SINGLE + MULTI
REAL = os.environ.get("SAPPER_RSACTFTOOL_REAL", "/usr/local/bin/RsaCtfTool")
NO_ATTACK_MODES = {"--createpub", "--dumpkey", "--isroca", "--convert_idrsa_pub", "-h", "--help"}
# Options whose abbreviations (argparse accepts any unique prefix) would slip past the checks below.
GUARDED = ("--attack", "--sendtofdb", "--tests")


def filtered(argv: list[str]) -> list[str]:
    for arg in argv:
        name, value = arg.split("=", 1)[0], arg.split("=", 1)[-1]
        if name.startswith("--") and len(name) > 2 and name not in GUARDED and any(g.startswith(name) for g in GUARDED):
            raise SystemExit(f"RsaCtfTool: write {name!r} out in full here")
        if name in ("--sendtofdb", "--tests") or any(n in arg for n in ONLINE):
            raise SystemExit("RsaCtfTool: online attacks (factordb, wolframalpha, --sendtofdb) and --tests are off here")
        if set(value.split(",")) & OWN_SESSION:
            raise SystemExit("RsaCtfTool: ecm and ecm2 are off here (they start Sage in their own session); "
                             "use GMP-ECM (`ecm`) or `yafu` directly")
    out, seen_attack, in_attack = [], False, False
    for arg in argv:
        if arg.startswith("--attack="):
            seen_attack, in_attack = True, False
            values = [v for v in arg.split("=", 1)[1].split(",") if v]
            out += ["--attack", *[a for v in values for a in (OFFLINE if v == "all" else [v])]]
            continue
        if arg == "--attack":
            seen_attack, in_attack = True, True
            out.append(arg)
            continue
        if in_attack and not arg.startswith("-"):
            out += OFFLINE if arg == "all" else [arg]
            continue
        in_attack = False
        out.append(arg)
    if not seen_attack and not NO_ATTACK_MODES & set(argv):
        out += ["--attack", *OFFLINE]
    return out


def main() -> None:
    args = filtered(sys.argv[1:])
    runner = HERE.parents[1] / "common" / "run_tool.py"
    timeout = os.environ.get("RSACTFTOOL_TIMEOUT", "900")
    os.execv(sys.executable, [sys.executable, "-I", str(runner), "--name", "RsaCtfTool", "--timeout", timeout,
                              "--cap", "16000", "--", REAL, *args])


if __name__ == "__main__":
    main()
