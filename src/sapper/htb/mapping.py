"""Loads and checks ``mapping.toml``: which HTB tool, arguments and result keys each client method uses.

``load()`` validates the file. A structural error raises ``ValueError``; a bad submit verdict rule (unanchored, has a
wildcard, does not compile, misses its own examples, matches the other rule's or an ``unknown_examples`` entry)
disables ``submit`` only. ``correct_when`` is required; ``incorrect_when`` (with ``incorrect_examples``) is optional:
without it no reply is ever ``incorrect`` (it stays unknown, reconciled through team solves). A structured reply is
judged only in the recorded shape (``shape_keys``: exactly these keys; ``shape_message``: the text the rules judge;
``shape_number``: a number, never a boolean); any other object stays unknown. Every example is run through the same
parser the client uses (``judge``), JSON examples parsed first. ``check(mapping, tools)``
compares the rows with a ``tools/list`` result: a tool that is absent, or whose input schema lacks an argument we send
or requires one we do not, disables that method with ``mapping mismatch: <method> → <tool>: <what>``. Nothing guesses.

Beyond the method rows, ``[categories]`` is HTB's ``challenge_category_id`` → category name fallback table (``names``;
``verified`` lists the ids seen on a live event), loaded as ``Mapping.categories`` and ``Mapping.verified_categories``.
A row's ``convert`` table names how a field becomes a yes/no (``CONVERSIONS``); ``items`` reads a list path, where
``a[].b`` flattens the lists ``b`` inside each item of the list ``a``.
"""

from __future__ import annotations

import json
import math
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

MAPPING_FILE = Path(__file__).with_name("mapping.toml")

# method -> its own parameters (each must be mapped in `args`)
PARAMS = {
    "events": (), "details": ("event_id",), "challenge_solves": ("htb_id",), "team_solves": ("event_id",),
    "all_solves": ("event_id",), "scores": ("event_id",), "my_teams": (), "download": ("htb_id",), "container_start": ("htb_id",),
    "container_stop": ("htb_id",), "container_status": ("htb_id",), "submit": ("htb_id", "flag"),
}
CONTEXT = ("event_id", "team_id")
CONVERSIONS = ("truthy", "nonempty")
SECTIONS = ("categories",)  # tables that are not methods
_INLINE_FLAGS = re.compile(r"^\(\?[aiLmsux]+\)")


def mismatch(method: str, tool: str, what: str) -> str:
    return f"mapping mismatch: {method} → {tool}: {what}"


@dataclass
class Mapping:
    rows: dict[str, dict]
    disabled: dict[str, str] = field(default_factory=dict)  # method -> reason, from loading
    correct_re: re.Pattern | None = None
    incorrect_re: re.Pattern | None = None
    categories: dict[int, str] = field(default_factory=dict)  # challenge_category_id -> HTB's name (fallback)
    verified_categories: frozenset = frozenset()               # the ids among them seen on a live event

    def sent_arguments(self, method: str) -> list[str]:
        row = self.rows[method]
        return [*row.get("args", {}).values(), *row.get("context", {}).values()]


def _anchored(rule: str) -> bool:
    body = _INLINE_FLAGS.sub("", rule, count=1)
    return body.startswith("^") and body.endswith("$") and not body.endswith("\\$")


def _wildcard(rule: str) -> bool:
    """Whether a rule can swallow arbitrary text: an unescaped ``.`` outside a class, ``[^…]``, ``\\S``, ``\\W``
    or ``\\D``. A verdict rule must spell out the messages it accepts."""
    i, in_class = 0, False
    while i < len(rule):
        c = rule[i]
        if c == "\\":
            if rule[i + 1:i + 2] in ("S", "W", "D"):
                return True
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            if rule[i + 1:i + 2] == "^":
                return True
        elif c == ".":
            return True
        i += 1
    return False


def _shape_problem(row: dict) -> str | None:
    keys = row.get("shape_keys")
    if keys is None and row.get("shape_message") is None and row.get("shape_number") is None:
        return None
    if (not isinstance(keys, list) or not keys or not all(isinstance(k, str) and k for k in keys)
            or len(set(keys)) != len(keys) or row.get("shape_message") not in keys
            or row.get("shape_number") not in keys or row.get("shape_message") == row.get("shape_number")):
        return "shape_keys needs distinct key names that include shape_message and shape_number"
    return None


def message_of(row: dict, payload, text: str) -> str | None:
    """The reply text the verdict rules judge, or None when the reply cannot be judged. With ``shape_keys``, an object
    counts only if its keys are exactly those, its ``shape_message`` is a string with no space around it and its
    ``shape_number`` a finite number (not a boolean); any other object is None. Without it: the ``message_key`` value if it is a string, else the
    whole text. A JSON string counts as its value."""
    if isinstance(payload, dict):
        keys = row.get("shape_keys")
        if keys:
            if set(payload) != set(keys):
                return None
            number = payload.get(row["shape_number"])
            if isinstance(number, bool) or not isinstance(number, (int, float)) or (
                    isinstance(number, float) and not math.isfinite(number)):
                return None
            message = payload.get(row["shape_message"])
            # the recorded value exactly: no space around it (the whole-text rule tolerates that, this field does not)
            return message if isinstance(message, str) and message == message.strip() else None
        message = get(payload, row["message_key"]) if row.get("message_key") else None
        return message if isinstance(message, str) else text
    return payload if isinstance(payload, str) else text


def judge(row: dict, correct_re, incorrect_re, payload, text: str, mask=lambda value: value) -> str | None:
    """``correct`` / ``incorrect`` on an unambiguous match of the submit row's rules (a typed status key first, else
    the whole-message rules over ``message_of``), with ``mask`` applied to the judged text first; else None."""
    key = row.get("status_key")
    if key and isinstance(payload, dict) and get(payload, key) is not None:
        value = get(payload, key)
        if isinstance(value, bool):
            return "correct" if value else "incorrect"
        value = mask(str(value)).strip().lower()
        good = value in {str(v).lower() for v in row.get("correct_values", [])}
        bad = value in {str(v).lower() for v in row.get("incorrect_values", [])}
        return "correct" if good and not bad else "incorrect" if bad and not good else None
    if correct_re is None:
        return None
    message = message_of(row, payload, text)
    if message is None:
        return None
    message = mask(message)
    good = bool(correct_re.fullmatch(message))
    bad = bool(incorrect_re is not None and incorrect_re.fullmatch(message))
    return "correct" if good and not bad else "incorrect" if bad and not good else None


def _example(example: str):
    """An example as the client would parse a one-text reply: its JSON value if it is JSON, else the text."""
    try:
        return json.loads(example)
    except ValueError:
        return example


def _verdict_rules(row: dict) -> tuple[re.Pattern | None, re.Pattern | None, str | None]:
    """The compiled verdict rules, or the reason submit is disabled."""
    if shape := _shape_problem(row):
        return None, None, shape
    key = row.get("status_key")
    if key is not None:
        good = {str(v).lower() for v in row.get("correct_values", [])}
        bad = {str(v).lower() for v in row.get("incorrect_values", [])}
        if not isinstance(key, str) or not key or good & bad:
            return None, None, "status_key needs a name and disjoint correct_values / incorrect_values"
    rules = {name: row.get(name) for name in ("correct_when", "incorrect_when")}
    if not any(rules.values()):
        return (None, None, None) if key else (None, None, "no verdict rule (status_key or correct_when/incorrect_when)")
    if rules["incorrect_when"] is None:  # no incorrect wording recorded yet: only a correct verdict is possible
        del rules["incorrect_when"]
    compiled = {}
    for name, rule in rules.items():
        if not isinstance(rule, str) or not rule:
            return None, None, f"{name} missing (correct_when is needed; incorrect_when is optional)"
        if not _anchored(rule):
            return None, None, f"{name} is not anchored (^…$)"
        if _wildcard(rule):
            return None, None, f"{name} has a wildcard (., [^…], \\S, \\W or \\D); spell out the messages"
        try:
            compiled[name] = re.compile(rule)
        except re.error as error:
            return None, None, f"{name} does not compile ({error})"
    good_examples, bad_examples = row.get("correct_examples", []), row.get("incorrect_examples", [])
    if not good_examples or ("incorrect_when" in compiled) != bool(bad_examples):
        return None, None, "correct_examples are needed, and incorrect_examples exactly when incorrect_when is set"
    def text(example):  # the text the rules see for this example (None: an object that cannot be judged)
        return message_of(row, _example(example), example)

    for name, own, other in (("correct_when", good_examples, bad_examples),
                             ("incorrect_when", bad_examples, good_examples)):
        rule = compiled.get(name)
        if rule is None:
            continue
        if missed := [e for e in own if text(e) is None or not rule.fullmatch(text(e))]:
            return None, None, f"{name} does not match its own example {missed[0]!r}"
        if hit := [e for e in other if text(e) is not None and rule.fullmatch(text(e))]:
            return None, None, f"{name} also matches the other rule's example {hit[0]!r}"
        if hit := [e for e in row.get("unknown_examples", []) if text(e) is not None and rule.fullmatch(text(e))]:
            return None, None, f"{name} matches the unknown example {hit[0]!r}"
    good, bad = compiled["correct_when"], compiled.get("incorrect_when")
    for examples, expected in ((good_examples, "correct"), (bad_examples, "incorrect"),
                               (row.get("unknown_examples", []), None)):  # the client's own parser agrees
        if wrong := [e for e in examples if judge(row, good, bad, _example(e), e) != expected]:
            return None, None, f"the example {wrong[0]!r} is not judged {expected or 'unknown'}"
    return good, bad, None


def load(path: Path | None = None) -> Mapping:
    path = Path(path) if path is not None else MAPPING_FILE
    data = tomllib.loads(path.read_text())
    if unknown := sorted(set(data) - set(PARAMS) - set(SECTIONS)):
        raise ValueError(f"{path.name}: unknown method(s) {unknown}")
    mapping = Mapping(rows={})
    table = data.get("categories") or {}
    names, verified = table.get("names") or {}, table.get("verified") or []
    if (not isinstance(names, dict) or not all(str(k).isdigit() and isinstance(v, str) and v for k, v in names.items())
            or not isinstance(verified, list) or not all(isinstance(v, int) and str(v) in names for v in verified)):
        raise ValueError(f"{path.name}: [categories] needs names = {{ <id> = \"<name>\" }} and verified = [<ids in names>]")
    mapping.categories = {int(k): v for k, v in names.items()}
    mapping.verified_categories = frozenset(verified)
    for method, params in PARAMS.items():
        row = data.get(method)
        if row is None:
            mapping.disabled[method] = f"mapping mismatch: {method}: not mapped"
            continue
        tool = row.get("tool")
        if not isinstance(tool, str) or not tool:
            raise ValueError(f"{path.name}: [{method}] needs a tool name")
        if "join" in tool.lower():
            raise ValueError(f"{path.name}: [{method}] names {tool!r}; Join CTF Event is never mapped")
        if not isinstance(row.get("verified"), bool):
            raise ValueError(f"{path.name}: [{method}] needs verified = true or false")
        args, context = row.get("args", {}), row.get("context", {})
        if set(args) != set(params) or not all(isinstance(v, str) and v for v in args.values()):
            raise ValueError(f"{path.name}: [{method}] args must map exactly {list(params)} to HTB names")
        if set(context) - set(CONTEXT) or not all(isinstance(v, str) and v for v in context.values()):
            raise ValueError(f"{path.name}: [{method}] context may only map {list(CONTEXT)}")
        sent = [*args.values(), *context.values()]
        if len(set(sent)) != len(sent):
            raise ValueError(f"{path.name}: [{method}] sends one HTB argument twice")
        convert = row.get("convert", {})
        if not isinstance(convert, dict) or set(convert) - set(row.get("fields", {})) or not all(
                v in CONVERSIONS for v in convert.values()):
            raise ValueError(f"{path.name}: [{method}] convert maps mapped fields to one of {list(CONVERSIONS)}")
        mapping.rows[method] = row
    if "submit" in mapping.rows:
        good, bad, reason = _verdict_rules(mapping.rows["submit"])
        if reason:
            mapping.disabled["submit"] = mismatch("submit", mapping.rows["submit"]["tool"], reason)
        mapping.correct_re, mapping.incorrect_re = good, bad
    return mapping


def check(mapping: Mapping, tools: list[dict]) -> dict[str, str | None]:
    """Per method: None (ok) or why it is disabled, against a ``tools/list`` result."""
    by_name = {t.get("name"): t for t in tools}
    result: dict[str, str | None] = {}
    for method in PARAMS:
        if method in mapping.disabled:
            result[method] = mapping.disabled[method]
            continue
        tool = mapping.rows[method]["tool"]
        offered = by_name.get(tool)
        if offered is None:
            result[method] = mismatch(method, tool, "not offered by HTB's tools/list")
            continue
        schema = offered.get("input_schema") or {}
        properties = schema.get("properties") or {}
        sent = mapping.sent_arguments(method)
        missing = [a for a in sent if a not in properties]
        required = [r for r in schema.get("required") or [] if r not in sent]
        if missing:
            result[method] = mismatch(method, tool, f"argument {missing[0]!r} is not in its input schema")
        elif required:
            result[method] = mismatch(method, tool, f"it requires argument {required[0]!r}, which Sapper does not send")
        else:
            result[method] = None
    return result


def get(payload, path: str):
    """The value at a dotted path ("" = the whole payload), or None."""
    if not path:
        return payload
    value = payload
    for part in path.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def items(payload, path: str) -> list | None:
    """The list at ``path`` ("" = the payload itself), with ``a[].b`` flattening the list ``b`` of every item of the
    list ``a`` (an item without that list adds nothing); None when a list is not where the path says."""
    parts = path.split("[].")
    value = get(payload, parts[0])
    if not isinstance(value, list):
        return None
    for part in parts[1:]:
        flat = []
        for item in value:
            inner = get(item, part) if isinstance(item, dict) else None
            if isinstance(inner, list):
                flat.extend(inner)
            elif inner is not None:
                return None
        value = flat
    return value
