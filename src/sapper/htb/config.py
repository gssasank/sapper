"""The HTB event's settings (Plan 008): ``htb.toml`` in the repository, overridden per event by ``settings.json``.

``load(path=None, overrides=None)`` returns one validated ``Settings``. ``overrides`` are flat, dotted keys
(``{"spacing_s": 5, "chain.crypto": ["mythos-low"], "queue.time_box_s": 1800}``); only the gate's numbers, the
modes, ``starts_at``/``ends_at``, ``scoreboard_refresh_s``, ``queue.*``, ``chain.*`` and
``chain_difficulty.<category>.<difficulty>`` can be overridden (lanes, kits and the context
statement live in the file). Unknown keys, unknown lanes in a chain, bad types, a number that is not finite (nan,
inf; in the file or an override) and a ``flag_regex`` that does not compile are a ``ConfigError``.
``[chain_difficulty.<category>]`` (file only) gives a category's lanes per difficulty; ``[chain]`` is its fallback.
``update_overrides(store, changes)`` is the only writer of ``settings.json``: it merges ``changes`` (a ``None`` value
removes an override), validates the result and writes it through the store.

The time box (``[queue]``): ``box_s`` gives the base box per difficulty (``easy``/``medium``/``hard``/``insane``;
a difficulty without an entry uses ``time_box_s``); ``extend_s``, ``progress_window_s`` and ``max_extensions`` the
extensions at expiry; ``default_difficulty`` and the ``difficulty_points`` (upper bounds) and ``difficulty_solves``
(lower bounds) tables how a challenge's difficulty is guessed (``resolve_difficulty``); ``helpers`` (default false) and
``helpers_off`` (a list of categories, default empty) the helper rule: every attempt on a Codex lane runs with Codex's
subagents, except in the categories listed (the owner's per-challenge ``parallel`` on/off overrides it);
``max_continues`` and ``continue_min_left_s`` the fresh sessions on the same lane after a worker ends its turn without a
solve (the controller's ``continue``); ``container_poll_s`` (above 0, at most 60) and ``container_ready_s`` (at least 1)
how often and how long a started container's status is asked until it is ready; ``preflight`` (default true) whether
the controller's start-up check of HTB's replies (``sapper htb preflight``) may hold the queue (false: the owner's way
past a check that is wrong); ``prepare_next`` (default true) whether the queue's next challenge gets its files and
container while a turn runs (false: set up only when its turn comes); ``start_paused`` (default false) whether, after
every launch of the controller, nothing acts (no turn, no recovered turn, no flag sent) until the owner's ``queue
resume``; ``import_s`` (default 0 = off) how often HTB's challenge list is read and new challenges imported whatever the
queue's state (no download, no container; team solves only every ``solves_refresh_s``); ``block_failover``
(``switch``, the default, or ``ask``) what a provider block does: switch the turn to the next vendor outside the
blocked set, or end the turn and hold the challenge for the owner (read at each block, so a change applies from the
next one). These keys may be left out of the file: then
there is no table (every box is ``time_box_s``), no extension, no helper rule and no continue, as before.
Unknown difficulty names, negative or non-finite numbers and unordered bound tables are a ``ConfigError``. The old key ``parallel_pwn`` (the pwn-only rule
it replaced) is still read without error, from the file or an event's overrides: ``parallel_pwn = false`` means
``helpers = false`` unless ``queue.helpers`` itself is overridden; ``parallel_pwn = true`` changes nothing.

Display names (the owner's rule: the monitoring page and the chat never show internal lane names or model ids): every
lane has one, its ``display`` field in the file, else one derived by ``derive_display`` (Mythos models ``cc1-<effort>``,
Opus models ``cc2-<effort>``, Sol on the priority tier ``sol-<effort>-fast``, on another tier ``sol-<effort>-normal``,
DeepSeek flash ``flash-<effort>``, any other the lane name without the words in ``FORBIDDEN_WORDS``). Display names are
unique (ignoring case), 1-40 of ``A-Z a-z 0-9 . _ -`` and never contain a word of ``FORBIDDEN_WORDS`` (ignoring case);
anything else is a ``ConfigError``. ``Settings.display(lane)`` gives a lane's display name,
``Settings.resolve_lane(name)`` the lane an id or a display name names, ``Settings.public_names()`` the table that turns internal names into display
names in text meant for the chat (``control.public``).
"""

from __future__ import annotations

import math
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .. import evaluate, kits
from . import control
from .redact import cap

HTB_FILE = Path(__file__).resolve().parents[3] / "htb.toml"
OVERRIDES_FILE = "settings.json"
SUBMIT_MODES = ("auto", "manual")
AGENTS = ("claude", "codex", "deepseek", "fake")
KIT_KEYS = ("kit", "card_only", "card_override", "kit_options")
KIT_OPTION_KEYS = ("eager_mcp", "mcp_instructions", "instructions", "record_programs")
# Top-level keys and their types; every one but `context` may be overridden.
SCALARS = {"submit_mode": str, "auto_failover": bool, "auto_resume": bool, "flag_regex": str, "spacing_s": float,
           "wait_s": float, "wrong_cap": int, "wrong_ceiling": int, "candidates_per_attempt": int,
           "starts_at": float, "ends_at": float, "scoreboard_refresh_s": int, "keep_session": bool}
OPTIONAL = ("starts_at", "ends_at")  # may be null
DEFAULTS = {"scoreboard_refresh_s": 180, "keep_session": True}  # used when the file leaves the key out
SCOREBOARD_REFRESH = (120, 300)  # scoreboard_refresh_s: seconds in this range, or 0 = no scoreboard file
QUEUE = {"enabled": bool, "time_box_s": int, "max_turns_per_challenge": int, "solves_refresh_s": int,
         "auto_import": bool, "box_s": dict, "extend_s": int, "progress_window_s": int, "max_extensions": int,
         "default_difficulty": str, "difficulty_points": dict, "difficulty_solves": dict, "helpers": bool,
         "helpers_off": list, "continue_min_left_s": int, "max_continues": int, "container_poll_s": float,
         "container_ready_s": int, "preflight": bool, "prepare_next": bool, "start_paused": bool, "import_s": int,
         "block_failover": str}
LEGACY_QUEUE = {"parallel_pwn": bool}  # read without error (old event overrides); see the module docstring
QUEUE_REQUIRED = ("enabled", "time_box_s", "max_turns_per_challenge", "solves_refresh_s", "auto_import")
# [queue] keys a file may leave out: the old behaviour (one fixed box, no extension, no helper rule, no continue)
QUEUE_DEFAULTS = {"box_s": {}, "extend_s": 1800, "progress_window_s": 900, "max_extensions": 0,
                  "default_difficulty": "medium", "difficulty_points": {}, "difficulty_solves": {},
                  "helpers": False, "helpers_off": [], "continue_min_left_s": 300, "max_continues": 0,
                  "container_poll_s": 3.0, "container_ready_s": 120, "preflight": True,
                  "prepare_next": True, "start_paused": False, "import_s": 0, "block_failover": "switch"}
DIFFICULTIES = ("easy", "medium", "hard", "insane")
BLOCK_FAILOVER = ("switch", "ask")  # queue.block_failover (Plan 013 D3, the owner's choice of both)
DIFFICULTY_WORDS = {"very easy": "easy", "easy": "easy", "medium": "medium", "normal": "medium", "hard": "hard",
                    "insane": "insane"}
FILE_KEYS = {*SCALARS, "context", "queue", "lane", "chain", "chain_difficulty", "kit"}
FORBIDDEN_WORDS = ("cyber", "mythos", "opus", "claude", "gpt")  # never in a display name (ignoring case)
DISPLAY_RE = re.compile(r"[A-Za-z0-9._-]{1,40}")
VENDOR_MODEL_RE = re.compile(r"(claude|gpt|deepseek)-", re.IGNORECASE)  # model ids public_names() hides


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
    helpers: bool = False                                  # every Codex attempt runs with subagents ...
    helpers_off: tuple = ()                                # ... except in these categories
    continue_min_left_s: int = 300                         # a continue needs this much of the box left (0: any)
    max_continues: int = 0                                 # continues per lane per turn (0: off)
    container_poll_s: float = 3.0                          # a started container's status is asked this often ...
    container_ready_s: int = 120                           # ... until it is ready, at most this long
    preflight: bool = True                                 # a failed start-up check of HTB's replies holds the queue
    prepare_next: bool = True                              # the next challenge's container starts during a turn
    start_paused: bool = False                             # after each launch nothing acts until `queue resume`
    import_s: int = 0                                      # HTB's challenge list read this often, paused or not (0: off)
    block_failover: str = "switch"                         # a provider block: switch vendor, or ask (end and hold)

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


def scrub_name(name: str) -> str:
    """A lane name without the parts that hold a word of ``FORBIDDEN_WORDS`` (``-``/``_`` separated); ``lane`` when
    nothing is left."""
    parts = [p for p in re.split(r"[-_\s]+", str(name)) if p and not any(w in p.lower() for w in FORBIDDEN_WORDS)]
    return "-".join(parts)[:40] or "lane"


def derive_display(name: str, lane: dict) -> str:
    """A lane's display name when its ``display`` field is absent (the scheme in the module docstring; the model id's
    ``-``/``.``/``_`` separated words decide)."""
    words, agent = _model_words(lane.get("model")), lane.get("agent")
    effort = str(lane.get("effort") or "default")
    if "mythos" in words:
        return f"cc1-{effort}"
    if "opus" in words:
        return f"cc2-{effort}"
    if agent == "codex" and "sol" in words:
        return f"sol-{effort}-" + ("fast" if evaluate.service_tier(lane) == "priority" else "normal")
    if agent == "deepseek" and "flash" in words:
        return f"flash-{effort}"
    return scrub_name(name)


def _model_words(model) -> set[str]:
    return set(re.split(r"[-._\s]+", str(model or "").lower()))


def model_family(model: str) -> str:
    """What ``public_names`` shows instead of a vendor model id."""
    words = _model_words(model)
    return next((family for word, family in (("mythos", "cc1"), ("opus", "cc2"), ("sol", "sol"), ("flash", "flash"))
                 if word in words), "model")


def _displays(lanes: dict[str, dict]) -> dict[str, str]:
    """Each lane's display name. Ignoring case, no two lane ids are the same, no two display names are, and no
    display name is another lane's id (a lane's display may be its own id), so a name always means one lane."""
    displays, seen, ids = {}, {}, {}
    for name in lanes:
        if name.lower() in ids:
            raise ConfigError(f"lanes {ids[name.lower()]!r} and {name!r} differ only in case; rename one")
        ids[name.lower()] = name
    for name, lane in lanes.items():
        value = lane.get("display")
        if value is None:
            value = derive_display(name, lane)
        if not isinstance(value, str) or not DISPLAY_RE.fullmatch(value):
            raise ConfigError(f"lane {name!r}: display must be 1-40 of A-Z, a-z, 0-9, '.', '_', '-' (got {value!r})")
        if any(word in value.lower() for word in FORBIDDEN_WORDS):
            raise ConfigError(f"lane {name!r}: display {value!r} must not contain {', '.join(FORBIDDEN_WORDS)}")
        if value.lower() in seen:
            raise ConfigError(f"lanes {seen[value.lower()]!r} and {name!r} have the same display name {value!r}; give "
                              "one a `display`")
        if ids.get(value.lower(), name) != name:
            raise ConfigError(f"lane {name!r}: display {value!r} is the id of lane {ids[value.lower()]!r}; give it "
                              "another `display`")
        seen[value.lower()] = name
        displays[name] = value
    return displays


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
    keep_session: bool                     # the HTB client keeps one MCP session for calls but submit (client.py)
    context: str
    queue: Queue
    lanes: dict[str, dict]                 # lane name -> evaluate.load_lanes's definition
    chain: dict[str, tuple[str, ...]]      # category -> lane names, in order
    kits: dict[str, dict]                  # category -> setup; per-agent overrides under "agents"
    displays: dict[str, str] = field(default_factory=dict)  # lane name -> display name
    chain_difficulty: dict = field(default_factory=dict)  # category -> difficulty -> lane names (before `chain`)
    overrides: dict = field(default_factory=dict)
    source: Path = HTB_FILE

    def chain_for(self, category: str, difficulty: str | None = None) -> tuple[str, ...]:
        """The category's lanes for ``difficulty``, else its ``[chain]`` entry; ``()`` if neither (owner names one)."""
        return self.chain_difficulty.get(category, {}).get(difficulty) or self.chain.get(category, ())

    def lane(self, name: str) -> dict:
        if name not in self.lanes:
            raise ConfigError(f"no lane {self.display(name)!r} in {self.source.name}")
        return self.lanes[name]

    def display(self, lane: str | None) -> str | None:
        """The lane's display name (a lane no longer in the file: its scrubbed name); None for None."""
        if lane is None:
            return None
        return self.displays.get(lane) or scrub_name(lane)

    def display_names(self) -> str:
        return ", ".join(self.display(name) for name in self.lanes)

    def resolve_lane(self, name) -> str:
        """The lane ``name`` names: its id or its display name (ignoring case and surrounding spaces). An unknown
        name, or one that is one lane's id and another's display name, is a ``ConfigError`` listing the display
        names."""
        key = name.strip().lower() if isinstance(name, str) else None
        hits = {lane for lane in self.lanes if key and key in (lane.lower(), self.display(lane).lower())}
        if len(hits) == 1:
            return hits.pop()
        if hits:
            raise ConfigError(f"lane {name!r} is ambiguous; name it by its display name: {self.display_names()}")
        raise ConfigError(f"no lane {name!r}; lanes: {self.display_names()}")

    def public_names(self) -> dict[str, str]:
        """Internal name -> what text for the chat shows instead: every lane id whose display name differs, and every
        vendor model id of a lane (``claude-*``, ``gpt-*``, ``deepseek-*``) as its family (``model_family``)."""
        names = {lane: display for lane, display in self.displays.items() if lane != display}
        for lane in self.lanes.values():
            model = str(lane.get("model") or "")
            if VENDOR_MODEL_RE.match(model):
                names.setdefault(model, model_family(model))
        return names

    def public_text(self, text, keep=(), redactor=None, limit: int | None = None) -> str:
        """Controller- or adapter-written text as a person may read it (before it is persisted to ``events.jsonl`` or
        ``state.json``), in this order, the one rule wherever names and secrets meet: (1) ``redactor`` masks every
        registered secret in the ORIGINAL text (a name replacement inside a flag would otherwise hide it from the
        redactor); (2) every lane id and vendor model id of ``public_names`` replaced as a whole token, except inside
        a string of ``keep`` quoted in it (the challenge's id, name and target: ``control.replace_tokens``); (3)
        redacted once more (a replacement cannot complete a secret either); (4) capped at ``limit`` characters."""
        if redactor is not None:
            text = redactor.redact(text)
        text = control.replace_tokens(text, self.public_names(), keep)
        if redactor is not None:
            text = redactor.redact(text)
        return cap(text, limit) if limit is not None else text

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
        """The settings a ``settings`` ack shows (no secrets exist here); lanes and chains by display name."""
        return {**{k: getattr(self, k) for k in SCALARS}, "queue": {k: (dict(v) if isinstance(v, dict) else v)
                                                                     for k, v in vars(self.queue).items()},
                "chain": {k: [self.display(x) for x in v] for k, v in self.chain.items()},
                "chain_difficulty": {k: {d: [self.display(x) for x in v] for d, v in t.items()}
                                     for k, t in self.chain_difficulty.items()},
                "lanes": [self.display(x) for x in self.lanes],
                "overrides": {k: ([self.display(x) if isinstance(x, str) else x for x in v]
                                  if k.startswith(("chain.", "chain_difficulty.")) and isinstance(v, list) else v)
                              for k, v in self.overrides.items()}}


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
    data = {**data, "queue": dict(data.get("queue") or {}), "chain": dict(data.get("chain") or {}),
            "chain_difficulty": {k: dict(v) if isinstance(v, dict) else v
                                 for k, v in (data.get("chain_difficulty") or {}).items()}}
    for key, value in overrides.items():
        parts = key.split(".")
        if key in SCALARS:
            data[key] = value
        elif key.startswith("queue.") and (key[6:] in QUEUE or key[6:] in LEGACY_QUEUE):
            data["queue"][key[6:]] = value
        elif key.startswith("chain.") and key[6:]:
            data["chain"][key[6:]] = value
        elif parts[0] == "chain_difficulty" and len(parts) == 3 and parts[1] and parts[2] in DIFFICULTIES:
            table = data["chain_difficulty"].setdefault(parts[1], {})
            if isinstance(table, dict):
                table[parts[2]] = value
        else:
            raise ConfigError(f"setting {key!r} cannot be changed (allowed: {sorted(SCALARS)}, queue.<field>, "
                              "chain.<category>, chain_difficulty.<category>.<difficulty>)")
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
        lanes = evaluate.load_lanes(source, accounts_allowed=False)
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
    for name, lane in lanes.items():  # a misspelled agent would only fail when its adapter is loaded
        if lane["agent"] not in AGENTS:
            raise ConfigError(f"lane {name}: agent must be one of {list(AGENTS)}, not {lane['agent']!r}")
    displays = _displays(lanes)
    raw_queue = dict(data.get("queue") or {})
    legacy = raw_queue.pop("parallel_pwn", None)
    if legacy is not None and _typed(legacy, bool, "queue.parallel_pwn") is False and "queue.helpers" not in overrides:
        raw_queue["helpers"] = False  # the old pwn-only rule switched off: no helper rule either
    queue = _queue(raw_queue)
    def lane_list(where: str, names) -> tuple[str, ...]:
        if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
            raise ConfigError(f"{where}: expected a non-empty list of lane names")
        missing = [n for n in names if n not in lanes]
        if missing:
            raise ConfigError(f"{where}: unknown lanes {missing} (lanes: {', '.join(displays[n] for n in lanes)})")
        return tuple(names)
    chain = {category: lane_list(f"chain.{category}", names) for category, names in (data.get("chain") or {}).items()}
    chain_difficulty = {}
    for category, table in (data.get("chain_difficulty") or {}).items():
        if not isinstance(table, dict) or set(table) - set(DIFFICULTIES):
            raise ConfigError(f"chain_difficulty.{category}: expected a table of {list(DIFFICULTIES)} -> lane names")
        chain_difficulty[category] = {d: lane_list(f"chain_difficulty.{category}.{d}", v) for d, v in table.items()}
    kit_table = data.get("kit") or {}
    setups = {category: _kit_setup(category, raw) for category, raw in kit_table.items()}
    context = data.get("context")
    if not isinstance(context, str) or not context.strip():
        raise ConfigError(f"{source.name}: context (the HTB context statement) is missing")
    return Settings(**values, context=context, queue=queue, lanes=lanes, chain=chain, kits=setups,
                    displays=displays, chain_difficulty=chain_difficulty, overrides=overrides, source=source)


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
        if key == "block_failover" and value not in BLOCK_FAILOVER:  # never echo the value: it reaches event text
            raise ConfigError(f"queue.block_failover must be one of {BLOCK_FAILOVER}")
        if kind is dict:
            values[key] = _difficulty_table(value, key)
        elif kind is list:
            if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
                raise ConfigError(f"queue.{key}: expected a list of category names")
            values[key] = tuple(dict.fromkeys(v.strip().lower() for v in value))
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
    if queue.import_s < 0:
        raise ConfigError("queue.import_s must not be negative (0 = off)")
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
