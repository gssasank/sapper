"""Controller commands defined once, for the CLI (``sapper htb <name>``) and the Sapper MCP server (tool ``<name>``)
(Plan 013 D6: the MCP stays, and every new command lands in both from one definition).

Each ``Command`` is one controller op of the same name. ``cli.main`` adds a subcommand per command (a required
argument is positional, an optional one ``--name``); ``mcp_server.build`` adds a tool per command whose input schema
comes from the same arguments. A test checks that the CLI's subcommands, the MCP's tools and ``Controller.OPS`` agree.
The commands older than this table are still written out by hand in both places.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Arg:
    name: str
    help: str
    kind: type = str       # str, int, or Path (a file: the CLI sends it as an absolute path; the MCP as a string)
    required: bool = True
    choices: tuple = ()


@dataclass(frozen=True)
class Command:
    name: str              # the CLI subcommand, the MCP tool and the controller op
    help: str              # the CLI help and the MCP description
    args: tuple = ()
    owner_only: bool = True  # the MCP description tells the chat to call it only when the owner asked
    cli: str | None = None   # the CLI subcommand when it differs from the name

    @property
    def cli_name(self) -> str:
        return self.cli or self.name


CHALLENGE = Arg("challenge", "a challenge id, as `status` lists it")

COMMANDS = (
    Command("halt", "Stop everything at once: the running attempt is stopped, a pending start, hint or switch is "
                    "dropped, a container start in progress is given up, and no flag is sent (queued ones are held). "
                    "Flags already sent cannot be called back; the reply lists them. Only `queue resume` undoes it, "
                    "also after a restart."),
    Command("hold", "Keep Sapper off one challenge: no turn starts on it and a running attempt on it is stopped, "
                    "until `unhold`. Kept across restarts.",
            (CHALLENGE, Arg("reason", "why, in a few words (optional)", required=False))),
    Command("unhold", "Let Sapper work on a held challenge again (the queue may pick it).", (CHALLENGE,)),
    Command("kind", "Say whether a challenge runs on its files only (no target) or needs an instance, or auto (what "
                    "HTB's reply says, inferring files only when hasDocker is null, hasMachine empty and a file is "
                    "named). Wins over every refresh; applies from the next launch.",
            (CHALLENGE, Arg("kind", "files, instance or auto", choices=("files", "instance", "auto")))),
    Command("digest", "One screen for the owner: what is solved (by a flag or by the team), what runs (lane, time, its "
                      "last two steps), what waits for the owner (held flags and challenges, errors, the start gate), "
                      "and when the data was read. Read-only and redacted; no notes.", (), owner_only=False),
    Command("settings_check", "Check a settings file (a .toml such as htb.toml or another event's file) without using "
                              "it: every lane, chain and setting is validated as the controller would load it. "
                              "Read-only; the reply lists its lanes and chains by display name, or what is wrong.",
            (Arg("file", "the settings file (.toml)", kind=Path),), owner_only=False, cli="settings-check"),
)

NAMES = tuple(c.name for c in COMMANDS)
