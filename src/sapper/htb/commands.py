"""Controller commands defined once, for the CLI (``sapper htb <name>``) and the Sapper MCP server (tool ``<name>``)
(Plan 013 D6: the MCP stays, and every new command lands in both from one definition).

Each ``Command`` is one controller op of the same name. ``cli.main`` adds a subcommand per command (a required
argument is positional, an optional one ``--name``); ``mcp_server.build`` adds a tool per command whose input schema
comes from the same arguments. A test checks that the CLI's subcommands, the MCP's tools and ``Controller.OPS`` agree.
The commands older than this table are still written out by hand in both places.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Arg:
    name: str
    help: str
    kind: type = str
    required: bool = True
    choices: tuple = ()


@dataclass(frozen=True)
class Command:
    name: str              # the CLI subcommand, the MCP tool and the controller op
    help: str              # the CLI help and the MCP description
    args: tuple = ()
    owner_only: bool = True  # the MCP description tells the chat to call it only when the owner asked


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
)

NAMES = tuple(c.name for c in COMMANDS)
