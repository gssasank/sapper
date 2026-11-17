"""The HTB event's settings (Plan 008): ``htb.toml`` in the repository, overridden per event by ``settings.json``.

``load(path=None, overrides=None)`` returns one validated ``Settings``. ``overrides`` are flat, dotted keys
(``{"spacing_s": 5, "chain.crypto": ["mythos-low"], "queue.time_box_s": 1800}``); only the gate's numbers, the
modes, ``starts_at``/``ends_at``, ``scoreboard_refresh_s``, ``queue.*`` and ``chain.*`` can be overridden (lanes, kits and the context
statement live in the file). Unknown keys, unknown lanes in a chain, bad types, a number that is not finite (nan,
inf; in the file or an override) and a ``flag_regex`` that does not compile are a ``ConfigError``.
``update_overrides(store, changes)`` is the only writer of ``settings.json``: it merges ``changes`` (a ``None`` value
removes an override), validates the result and writes it through the store.

The time box (``[queue]``): ``box_s`` gives the base box per difficulty (``easy``/``medium``/``hard``/``insane``;
a difficulty without an entry uses ``time_box_s``); ``extend_s``, ``progress_window_s`` and ``max_extensions`` the
extensions at expiry; ``default_difficulty`` and the ``difficulty_points`` (upper bounds) and ``difficulty_solves``
(lower bounds) tables how a challenge's difficulty is guessed (``resolve_difficulty``); ``parallel_pwn`` switches the
parallel rule for hard pwn; ``max_continues`` and ``continue_min_left_s`` the fresh sessions on the same lane after a
worker ends its turn without a solve (the controller's ``continue``); ``container_poll_s`` (above 0, at most 60) and
``container_ready_s`` (at least 1) how often and how long a started container's status is asked until it is ready.
These keys may be left out of the file: then
there is no table (every box is ``time_box_s``), no extension, no parallel rule and no continue, as before. Unknown
difficulty names, negative or non-finite numbers and unordered bound tables are a ``ConfigError``.
"""

from __future__ import annotations

import math
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .. import evaluate, kits

HTB_FILE = Path(__file__).resolve().parents[3] / "htb.toml"
OVERRIDES_FILE = "settings.json"
SUBMIT_MODES = ("auto", "manual")
AGENTS = ("claude", "codex", "deepseek", "fake")
KIT_KEYS = ("kit", "card_only", "card_override", "kit_options")
KIT_OPTION_KEYS = ("eager_mcp", "mcp_instructions", "instructions", "record_programs")
# Top-level keys and their types; every one but `context` may be overridden.
SCALARS = {"submit_mode": str, "auto_failover": bool, "auto_resume": bool, "flag_regex": str, "spacing_s": float,
           "wait_s": float, "wrong_cap": int, "wrong_ceiling": int, "candidates_per_attempt": int,
           "starts_at": float, "ends_at": float, "scoreboard_refresh_s": int}
OPTIONAL = ("starts_at", "ends_at")  # may be null
DEFAULTS = {"scoreboard_refresh_s": 180}  # used when the file leaves the key out
SCOREBOARD_REFRESH = (120, 300)  # scoreboard_refresh_s: seconds in this range, or 0 = no scoreboard file
QUEUE = {"enabled": bool, "time_box_s": int, "max_turns_per_challenge": int, "solves_refresh_s": int,
         "auto_import": bool, "box_s": dict, "extend_s": int, "progress_window_s": int, "max_extensions": int,
         "default_difficulty": str, "difficulty_points": dict, "difficulty_solves": dict, "parallel_pwn": bool,
         "continue_min_left_s": int, "max_continues": int, "container_poll_s": float, "container_ready_s": int}
QUEUE_REQUIRED = ("enabled", "time_box_s", "max_turns_per_challenge", "solves_refresh_s", "auto_import")
# [queue] keys a file may leave out: the old behaviour (one fixed box, no extension, no parallel rule, no continue)
QUEUE_DEFAULTS = {"box_s": {}, "extend_s": 1800, "progress_window_s": 900, "max_extensions": 0,
                  "default_difficulty": "medium", "difficulty_points": {}, "difficulty_solves": {},
                  "parallel_pwn": False, "continue_min_left_s": 300, "max_continues": 0, "container_poll_s": 3.0,
                  "container_ready_s": 120}
DIFFICULTIES = ("easy", "medium", "hard", "insane")
DIFFICULTY_WORDS = {"very easy": "easy", "easy": "easy", "medium": "medium", "normal": "medium", "hard": "hard",
                    "insane": "insane"}
FILE_KEYS = {*SCALARS, "context", "queue", "lane", "chain", "kit"}


class ConfigError(ValueError):
    """The settings file or an override is not valid."""


@dataclass(frozen=True)
class Queue:
    enabled: bool
    time_box_s: int
    max_turns_per_challenge: int
    solves_refresh_s: int
    auto_import: bool
    box_s: dict = field(default_factory=dict)              # difficulty -> base box (s); missing: time_box_s
    extend_s: int = 1800                                   # one extension at expiry
    progress_window_s: int = 900                           # progress this recent earns an extension
    max_extensions: int = 0                                # per turn (owner `extend`s do not count)
    default_difficulty: str = "medium"
    difficulty_points: dict = field(default_factory=dict)  # difficulty -> upper bound on points
    difficulty_solves: dict = field(default_factory=dict)  # difficulty -> lower bound on solves
    parallel_pwn: bool = False
    continue_min_left_s: int = 300                         # a continue needs this much of the box left (0: any)
    max_continues: int = 0                                 # continues per lane per turn (0: off)
    container_poll_s: float = 3.0                          # a started container's status is asked this often ...
    container_ready_s: int = 120                           # ... until it is ready, at most this long

    def box_for(self, difficulty: str | None) -> int:
        return int(self.box_s.get(difficulty or self.default_difficulty, self.time_box_s))


def normalise_difficulty(text) -> str | None:
    """HTB's wording (``Very Easy``, ``Easy``, ``Medium``, ``Hard``, ``Insane``) as one of ``DIFFICULTIES``; None for
    anything else."""
    if text is None:
        return None
    return DIFFICULTY_WORDS.get(re.sub(r"[\s_-]+", " ", str(text).strip().lower()))


def resolve_difficulty(queue: Queue, htb, points, solves) -> tuple[str, str]:
    """``(difficulty, source)`` without an owner override: HTB's own field (``htb``), else the first difficulty whose
    points upper bound holds, else the first whose solves lower bound holds, else ``default_difficulty``."""
    if (value := normalise_difficulty(htb)) is not None:
        return value, "htb"
    numeric = (int, float)
    if isinstance(points, numeric) and not isinstance(points, bool):
        for name in DIFFICULTIES:
            if name in queue.difficulty_points and points <= queue.difficulty_points[name]:
                return name, "points"
    if isinstance(solves, numeric) and not isinstance(solves, bool):
        for name in DIFFICULTIES:
            if name in queue.difficulty_solves and solves >= queue.difficulty_solves[name]:
                return name, "solves"
    return queue.default_difficulty, "default"


@dataclass(frozen=True)
class Settings:
    submit_mode: str
    auto_failover: bool
    auto_resume: bool
    flag_regex: str
    spacing_s: float
    wait_s: float
    wrong_cap: int
    wrong_ceiling: int
    candidates_per_attempt: int
    starts_at: float | None
    ends_at: float | None
    scoreboard_refresh_s: int
    context: str
    queue: Queue
    lanes: dict[str, dict]                 # lane name -> evaluate.load_lanes's definition
    chain: dict[str, tuple[str, ...]]      # category -> lane names, in order
    kits: dict[str, dict]                  # category -> setup; per-agent overrides under "agents"
    overrides: dict = field(default_factory=dict)
    source: Path = HTB_FILE

    def chain_for(self, category: str) -> tuple[str, ...]:
        """The category's lanes in order; ``()`` for a category with no chain (the owner names the lane)."""
        return self.chain.get(category, ())

    def lane(self, name: str) -> dict:
        if name not in self.lanes:
            raise ConfigError(f"no lane {name!r} in {self.source.name}")
        return self.lanes[name]

    def kit_for(self, category: str, agent: str) -> dict:
        """``run_attempt``'s ``kit``, ``card_only``, ``card_override`` and ``kit_options`` for a category on an agent
        (``{}`` when the category has no kit). ``{mcp_names}`` in a card is filled with the agent's tool names."""
        setup = self.kits.get(category)
        if not setup:
            return {}
        merged = {k: v for k, v in setup.items() if k != "agents"} | setup.get("agents", {}).get(agent, {})
        out = {"kit": merged["kit"], "card_only": bool(merged.get("card_only", False)),
               "card_override": merged.get("card_override"), "kit_options": dict(merged.get("kit_options") or {})}
        if out["card_override"] is not None:
            from ..uptake import MCP_NAMES
            out["card_override"] = out["card_override"].strip().replace("{mcp_names}", MCP_NAMES.get(agent, ""))
        if "mcp_instructions" in out["kit_options"]:
            out["kit_options"]["mcp_instructions"] = str(out["kit_options"]["mcp_instructions"]).strip()
        return out

    def context_for(self, event_name: str) -> str:
        return self.context.replace("{event}", event_name).strip()

    def as_dict(self) -> dict:
        """The settings a ``settings`` ack shows (no secrets exist here)."""
        return {**{k: getattr(self, k) for k in SCALARS}, "queue": {k: (dict(v) if isinstance(v, dict) else v)
                                                                     for k, v in vars(self.queue).items()},
                "chain": {k: list(v) for k, v in self.chain.items()}, "lanes": list(self.lanes),
                "overrides": dict(self.overrides)}


def _typed(value, kind, where: str, optional: bool = False):
    if value is None and optional:
        return None
    if kind is float and isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(value):  # nan disables every comparison, inf keeps a poll waiting forever
            raise ConfigError(f"{where}: expected a finite number, got {value!r}")
        return float(value)
    if kind is int and isinstance(value, int) and not isinstance(value, bool):
        return value
    if kind in (bool, str) and isinstance(value, kind):
        return value
    raise ConfigError(f"{where}: expected {kind.__name__}, got {value!r}")


def _apply(data: dict, overrides: dict) -> dict:
    data = {**data, "queue": dict(data.get("queue") or {}), "chain": dict(data.get("chain") or {})}
    for key, value in overrides.items():
        if key in SCALARS:
            data[key] = value
        elif key.startswith("queue.") and key[6:] in QUEUE:
            data["queue"][key[6:]] = value
        elif key.startswith("chain.") and key[6:]:
            data["chain"][key[6:]] = value
        else:
            raise ConfigError(f"setting {key!r} cannot be changed (allowed: {sorted(SCALARS)}, queue.<field>, "
                              "chain.<category>)")
    return data


def _kit_setup(category: str, raw) -> dict:
    if not isinstance(raw, dict):
        raise ConfigError(f"kit.{category}: expected a table")
    setup: dict = {"agents": {}}
    for key, value in raw.items():
        if key in AGENTS:
            if not isinstance(value, dict) or set(value) - set(KIT_KEYS):
                raise ConfigError(f"kit.{category}.{key}: expected a table of {KIT_KEYS}")
            setup["agents"][key] = _kit_fields(f"kit.{category}.{key}", value)
        elif key in KIT_KEYS:
            setup.update(_kit_fields(f"kit.{category}", {key: value}))
        else:
            raise ConfigError(f"kit.{category}: unknown key {key!r} (setup keys {KIT_KEYS} or an agent {AGENTS})")
    if "kit" not in setup:
        raise ConfigError(f"kit.{category}: no kit named")
    for agent, override in setup["agents"].items():
        merged = {**setup, **override}
        if merged.get("card_only") and merged["kit"] == kits.CONTROL:
            raise ConfigError(f"kit.{category}.{agent}: card_only needs a kit other than {kits.CONTROL}")
    return setup


def _kit_fields(where: str, values: dict) -> dict:
    out = {}
    for key, value in values.items():
        if key == "kit":
            if not isinstance(value, str) or not kits.NAME_RE.fullmatch(value) or not (
                    kits.KITS_DIR / value / "kit.toml").is_file():
                raise ConfigError(f"{where}: no kit {value!r} under {kits.KITS_DIR}")
            out[key] = value
        elif key == "card_only":
            out[key] = _typed(value, bool, f"{where}.card_only")
        elif key == "card_override":
            out[key] = _typed(value, str, f"{where}.card_override")
        elif key == "kit_options":
            if not isinstance(value, dict) or set(value) - set(KIT_OPTION_KEYS):
                raise ConfigError(f"{where}.kit_options: expected a table of {KIT_OPTION_KEYS}")
            out[key] = dict(value)
    return out


def load(path: Path | str | None = None, overrides: dict | None = None) -> Settings:
    """``htb.toml`` (or ``path``) with ``overrides`` applied, validated."""
    source = Path(path) if path is not None else HTB_FILE
    try:
        data = tomllib.loads(source.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"{source}: {error}") from None
    unknown = set(data) - FILE_KEYS
    if unknown:
        raise ConfigError(f"{source.name}: unknown keys {sorted(unknown)}")
    overrides = dict(overrides or {})
    data = _apply(data, overrides)
    try:
        lanes = evaluate.load_lanes(source)
    except ValueError as error:
        raise ConfigError(str(error)) from None
    values = {}
    for key, kind in SCALARS.items():
        if key not in data and key not in OPTIONAL and key not in DEFAULTS:
            raise ConfigError(f"{source.name}: {key} is missing")
        values[key] = _typed(data.get(key, DEFAULTS.get(key)), kind, key, optional=key in OPTIONAL)
    if values["submit_mode"] not in SUBMIT_MODES:
        raise ConfigError(f"submit_mode must be one of {SUBMIT_MODES}, not {values['submit_mode']!r}")
    try:
        re.compile(values["flag_regex"])
    except re.error as error:
        raise ConfigError(f"flag_regex does not compile: {error}") from None
    for key in ("spacing_s", "wait_s"):
        if values[key] < 0:
            raise ConfigError(f"{key} must not be negative")
    for key in ("wrong_cap", "wrong_ceiling", "candidates_per_attempt"):
        if values[key] < 1:
            raise ConfigError(f"{key} must be at least 1")
    if values["wrong_ceiling"] < values["wrong_cap"]:
        raise ConfigError("wrong_ceiling must be at least wrong_cap")
    low, high = SCOREBOARD_REFRESH
    if values["scoreboard_refresh_s"] != 0 and not low <= values["scoreboard_refresh_s"] <= high:
        raise ConfigError(f"scoreboard_refresh_s must be 0 (off) or {low} to {high} seconds")
    queue = _queue(data.get("queue") or {})
    chain = {}
    for category, names in (data.get("chain") or {}).items():
        if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
            raise ConfigError(f"chain.{category}: expected a non-empty list of lane names")
        missing = [n for n in names if n not in lanes]
        if missing:
            raise ConfigError(f"chain.{category}: unknown lanes {missing} (lanes: {list(lanes)})")
        chain[category] = tuple(names)
    kit_table = data.get("kit") or {}
    setups = {category: _kit_setup(category, raw) for category, raw in kit_table.items()}
    context = data.get("context")
    if not isinstance(context, str) or not context.strip():
        raise ConfigError(f"{source.name}: context (the HTB context statement) is missing")
    return Settings(**values, context=context, queue=queue, lanes=lanes, chain=chain, kits=setups,
                    overrides=overrides, source=source)


def _difficulty_table(raw, key: str) -> dict:
    if not isinstance(raw, dict):
        raise ConfigError(f"queue.{key}: expected a table of difficulty -> number")
    unknown = set(raw) - set(DIFFICULTIES)
    if unknown:
        raise ConfigError(f"queue.{key}: unknown difficulties {sorted(unknown)} (difficulties: {list(DIFFICULTIES)})")
    table = {name: _typed(raw[name], int, f"queue.{key}.{name}") for name in DIFFICULTIES if name in raw}
    if any(v < 0 for v in table.values()):
        raise ConfigError(f"queue.{key}: numbers must not be negative")
    return table


def _queue(raw: dict) -> Queue:
    unknown, missing = set(raw) - set(QUEUE), set(QUEUE_REQUIRED) - set(raw)
    if unknown or missing:
        raise ConfigError(f"[queue] needs {sorted(QUEUE_REQUIRED)} and may have {sorted(QUEUE_DEFAULTS)}"
                          + (f"; unknown {sorted(unknown)}" if unknown else "")
                          + (f"; missing {sorted(missing)}" if missing else ""))
    values = {}
    for key, kind in QUEUE.items():
        value = raw.get(key, QUEUE_DEFAULTS.get(key))
        if kind is dict:
            values[key] = _difficulty_table(value, key)
        else:
            values[key] = _typed(value, kind, f"queue.{key}")
    queue = Queue(**values)
    if min(queue.time_box_s, queue.solves_refresh_s) < 1 or queue.max_turns_per_challenge < 0:
        raise ConfigError("queue: time_box_s and solves_refresh_s must be positive, max_turns_per_challenge >= 0")
    if any(v < 1 for v in queue.box_s.values()):
        raise ConfigError("queue.box_s: every box must be at least 1 second")
    if queue.extend_s < 1 or queue.progress_window_s < 1 or queue.max_extensions < 0:
        raise ConfigError("queue: extend_s and progress_window_s must be positive, max_extensions >= 0")
    if queue.continue_min_left_s < 0 or queue.max_continues < 0:
        raise ConfigError("queue: continue_min_left_s and max_continues must not be negative")
    if not 0 < queue.container_poll_s <= 60 or queue.container_ready_s < 1:
        raise ConfigError("queue: container_poll_s must be above 0 and at most 60, container_ready_s at least 1")
    if queue.default_difficulty not in DIFFICULTIES:
        raise ConfigError(f"queue.default_difficulty must be one of {DIFFICULTIES}, not {queue.default_difficulty!r}")
    points = [queue.difficulty_points[n] for n in DIFFICULTIES if n in queue.difficulty_points]
    solves = [queue.difficulty_solves[n] for n in DIFFICULTIES if n in queue.difficulty_solves]
    if points != sorted(points) or solves != sorted(solves, reverse=True):
        raise ConfigError("queue: difficulty_points must rise and difficulty_solves fall from easy to insane")
    return queue


def update_overrides(store, changes: dict, path: Path | str | None = None) -> Settings:
    """Merge ``changes`` into the event's overrides (``None`` removes one), validate, write ``settings.json`` through
    ``store`` (its lock, an atomic 0600 write) and return the new settings. Nothing is written if they are invalid."""
    with store.lock:
        merged = dict(store.read_json(OVERRIDES_FILE) or {})
        for key, value in changes.items():
            if value is None:
                merged.pop(key, None)
            else:
                merged[key] = value
        settings = load(path if path is not None else store.settings_path, merged)
        store.write_json(OVERRIDES_FILE, merged)
        store.settings = settings
        return settings
