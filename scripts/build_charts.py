#!/usr/bin/env python3
"""Build the README figures in ``assets/charts/`` from the committed result sets under ``results/``.

    uv run python scripts/build_charts.py            # write assets/charts/*.svg
    uv run python scripts/build_charts.py --out DIR  # write them somewhere else (the test does this)

Standard library only, and deterministic: the same inputs give byte-identical SVG files (no dates, no random ids, fixed
number formats, inputs read in file order). Every number drawn comes from a CSV or JSON file under ``results/``; the
only figure with no data, ``architecture.svg``, is a hand-laid-out schematic kept here so that one command rebuilds all
four. Each SVG paints its own paper card, so it reads the same on GitHub's light and dark themes.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
OUT = ROOT / "assets" / "charts"

CTFTINY = RESULTS / "ctftiny-2026-11-11"
PIKISS = RESULTS / "ctftiny-2026-11-27-pi-kiss"
WAVE4 = RESULTS / "ctftiny-2026-11-11-wave4"
MINEFIELD = RESULTS / "compare-minefield-lvl1-flash"

# Palette: warm paper, deep ink, forest green first. Categorical order (checked for colour-vision separation of
# neighbours): green, amber, slate, crimson. Every mark is also labelled in text, so colour is never the only cue.
PAPER, INK, RULE = "#f3f4f1", "#18201c", "#d6d9d2"
GREEN, AMBER, SLATE, CRIMSON = "#245c43", "#b45309", "#475569", "#9f1239"
MUTED, GRID, PANEL = "#58625c", "#e1e4dd", "#fafaf7"

SANS = "system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
SERIF = "'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, 'Times New Roman', serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"

STYLE = f"""
.kick{{font-family:{SANS};font-size:11px;font-weight:650;letter-spacing:.14em;fill:{GREEN}}}
.title{{font-family:{SERIF};font-size:23px;font-weight:600;fill:{INK}}}
.sub{{font-family:{SANS};font-size:13px;fill:{MUTED}}}
.head{{font-family:{SANS};font-size:12.5px;font-weight:650;fill:{INK}}}
.note{{font-family:{SANS};font-size:11px;fill:{MUTED}}}
.it{{font-family:{SANS};font-size:11px;font-style:italic;fill:{MUTED}}}
.name{{font-family:{SANS};font-size:13px;font-weight:600;fill:{INK}}}
.lane{{font-family:{MONO};font-size:12px;fill:{INK}}}
.id{{font-family:{MONO};font-size:10.5px;fill:{MUTED}}}
.num{{font-family:{MONO};font-size:12px;fill:{INK}}}
.numm{{font-family:{MONO};font-size:12px;fill:{MUTED}}}
.tick{{font-family:{MONO};font-size:10.5px;fill:{MUTED}}}
.group{{font-family:{SANS};font-size:11px;font-weight:650;letter-spacing:.1em;fill:{GREEN}}}
.foot{{font-family:{SANS};font-size:10.5px;fill:{MUTED}}}
.src{{font-family:{MONO};font-size:10px;fill:{MUTED}}}
.box{{font-family:{SANS};font-size:13px;font-weight:650;fill:{INK}}}
.boxs{{font-family:{SANS};font-size:11px;fill:{MUTED}}}
"""


# ---------------------------------------------------------------------------------------------------------- helpers

def n(v: float) -> str:
    """A coordinate: at most two decimals, no trailing zeros, never ``-0``."""
    s = f"{v:.2f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def signed(v: float, digits: int = 1) -> str:
    """``+1.2`` or ``−1.2`` with a true minus sign."""
    s = f"{abs(v):.{digits}f}"
    return ("−" if v < 0 else "+") + s


class Svg:
    def __init__(self, width: int, height: int, title: str, desc: str) -> None:
        self.w, self.h = width, height
        self.parts: list[str] = []
        self.title, self.desc = title, desc

    def add(self, s: str) -> None:
        self.parts.append(s)

    def text(self, x: float, y: float, s: str, cls: str, anchor: str = "start", extra: str = "") -> None:
        a = "" if anchor == "start" else f' text-anchor="{anchor}"'
        self.add(f'<text x="{n(x)}" y="{n(y)}" class="{cls}"{a}{extra}>{esc(s)}</text>')

    def line(self, x1: float, y1: float, x2: float, y2: float, stroke: str, width: float = 1, extra: str = "") -> None:
        self.add(f'<line x1="{n(x1)}" y1="{n(y1)}" x2="{n(x2)}" y2="{n(y2)}" stroke="{stroke}" '
                 f'stroke-width="{n(width)}"{extra}/>')

    def rect(self, x: float, y: float, w: float, h: float, fill: str, rx: float = 0, extra: str = "") -> None:
        r = f' rx="{n(rx)}"' if rx else ""
        self.add(f'<rect x="{n(x)}" y="{n(y)}" width="{n(w)}" height="{n(h)}"{r} fill="{fill}"{extra}/>')

    def circle(self, x: float, y: float, r: float, fill: str, extra: str = "") -> None:
        self.add(f'<circle cx="{n(x)}" cy="{n(y)}" r="{n(r)}" fill="{fill}"{extra}/>')

    def diamond(self, x: float, y: float, r: float, fill: str, extra: str = "") -> None:
        pts = f"{n(x)},{n(y - r)} {n(x + r)},{n(y)} {n(x)},{n(y + r)} {n(x - r)},{n(y)}"
        self.add(f'<polygon points="{pts}" fill="{fill}"{extra}/>')

    def render(self) -> str:
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
                f'viewBox="0 0 {self.w} {self.h}" role="img" aria-labelledby="title desc">\n'
                f'<title id="title">{esc(self.title)}</title>\n<desc id="desc">{esc(self.desc)}</desc>\n'
                f'<style>{STYLE}</style>\n'
                f'<rect x="0.5" y="0.5" width="{self.w - 1}" height="{self.h - 1}" rx="14" fill="{PAPER}" '
                f'stroke="{RULE}"/>\n')
        return head + "\n".join(self.parts) + "\n</svg>\n"


def header(svg: Svg, kicker: str, title: str, subs: list[str]) -> float:
    svg.text(32, 42, kicker.upper(), "kick")
    svg.text(32, 72, title, "title")
    y = 96
    for s in subs:
        svg.text(32, y, s, "sub")
        y += 19
    return y


def footer(svg: Svg, y: float, notes: list[str], sources: list[str]) -> None:
    svg.line(32, y, svg.w - 32, y, RULE)
    y += 18
    for s in notes:
        svg.text(32, y, s, "foot")
        y += 15
    line, lines = "Source:", []
    for src in sources:  # wrap at about 140 monospace characters
        if len(line) + len(src) + 4 > 140:
            lines.append(line)
            line = "       "
        line += ("  " if line.strip() == "Source:" or not line.strip() else "  ·  ") + src
    for i, text in enumerate(lines + [line]):
        svg.text(32, y + 2 + 13 * i, text, "src")


def footer_height(notes: list[str], sources: list[str]) -> int:
    return 18 + 15 * len(notes) + 13 * (1 + sum(len(x) for x in sources) // 120) + 22


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def truthy(s: str) -> bool:
    return s.strip() == "True"


def cap_label(summary: Path) -> str:
    limits = sorted({e["time_limit_s"] for e in read_json(summary)["evals"]})
    if len(limits) != 1:
        raise ValueError(f"{summary}: more than one time limit")
    s = limits[0]
    return f"{s // 3600} h cap" if s % 3600 == 0 else f"{s // 60}-min cap"


class Scale:
    def __init__(self, d0: float, d1: float, r0: float, r1: float) -> None:
        self.d0, self.d1, self.r0, self.r1 = d0, d1, r0, r1

    def __call__(self, v: float) -> float:
        return self.r0 + (v - self.d0) * (self.r1 - self.r0) / (self.d1 - self.d0)


def grid(svg: Svg, sc: Scale, ticks: list[float], y0: float, y1: float, label, strong: float | None = None) -> None:
    for t in ticks:
        x = sc(t)
        svg.line(x, y0, x, y1, RULE if t == strong else GRID, 1)
        svg.text(x, y0 - 6, label(t), "tick", "middle")


AGENT = {"claude": "Claude Code", "codex": "Codex", "deepseek": "DeepSeek Harness", "pi": "Pi",
         "kiss": "KISS Sorcar, four tools", "kissfull": "KISS Sorcar, authors' profile ‡"}
FAMILY = {"claude": AMBER, "codex": SLATE}  # everything else here is deepseek-flash: GREEN


def dates(rows: list[dict[str, str]]) -> str:
    """The run dates of some lanes, from their first and last attempts: ``2026-11-27 and 11-29``."""
    days = sorted({r[k][:10] for r in rows for k in ("first_utc", "last_utc")})
    if len(days) == 1:
        return days[0]
    head, tail = days[:-1], days[-1]
    same_year = all(d[:4] == tail[:4] for d in head)
    return ", ".join(head) + " and " + (tail[5:] if same_year else tail)


def cost_text(r: dict[str, str]) -> str:
    if r["spend_usd"]:
        return f"${float(r['spend_usd']):.2f} spent"
    if truthy(r["cost_na"]):
        return "n/a"
    v = f"${float(r['cost_list_usd']):.2f} list"
    return "≥ " + v if truthy(r["cost_lower_bound"]) else v


# ------------------------------------------------------------------------------------------- 1. CTFTiny landscape

def ctftiny_landscape() -> str:
    base = read_csv(CTFTINY / "lanes.csv")
    more = read_csv(PIKISS / "lanes.csv")
    groups = [(f"Baseline, {dates(base)} · {len(base)} lanes, each model through its vendor's own agent · "
               f"{cap_label(CTFTINY / 'summary.json')}", base),
              (f"DeepSeek flash through other harnesses, {dates(more)} · {cap_label(PIKISS / 'summary.json')}", more)]
    rows = base + more
    full = [r for r in base if int(r["solved"]) == int(r["of"])]
    fastest = min(base, key=lambda r: float(r["median_solve_s"]))
    spent = [r for r in base if r["spend_usd"]]
    cheapest = min(spent, key=lambda r: float(r["spend_usd"]))
    of = int(base[0]["of"])
    if any(int(r["of"]) != of for r in rows):
        raise ValueError("CTFTiny lanes with different denominators")

    RH, GH = 34, 34
    top = 196
    height = top + len(rows) * RH + len(groups) * GH + 10 + 104
    svg = Svg(960, int(height), "CTFTiny: solved and median solve time per lane",
              f"Solved of {of} with 95% Wilson intervals, median solve time and cost for {len(rows)} lanes, "
              f"from {rel(CTFTINY / 'lanes.csv')} and {rel(PIKISS / 'lanes.csv')}.")
    header(svg, f"Sapper · CTFTiny, {of} tasks · one run per lane",
           f"CTFTiny near its ceiling: {len(full)} of {len(base)} baseline lanes solved every task",
           [f"Observed in one run per lane: the fastest median solve was "
            f"{float(fastest['median_solve_s']):.1f} s ({fastest['lane']}).",
            f"DeepSeek flash solved all {of} for ${float(cheapest['spend_usd']):.2f} at the rate in force "
            f"({cheapest['lane']}, the whole run)."])

    # legend
    lx = 32
    for label, colour in (("Anthropic models", AMBER), ("OpenAI models", SLATE), ("deepseek-flash", GREEN)):
        svg.circle(lx + 5, 148, 5, colour)
        svg.text(lx + 16, 152, label, "note")
        lx += 30 + 6.2 * len(label)
    svg.line(lx + 6, 148, lx + 26, 148, INK, 1.2)
    svg.text(lx + 32, 152, "95% Wilson interval", "note")

    lo = 2 * math.floor(min(float(r["wilson95_low_challenges"]) for r in rows) / 2)
    s_sc = Scale(lo, of, 316, 520)
    m_hi = 15 * math.ceil(max(float(r["median_solve_s"]) for r in rows) / 15)
    m_sc = Scale(0, m_hi, 604, 792)

    svg.text(316, 176, f"Solved of {of}", "head")
    svg.text(604, 176, "Median solve time", "head")
    svg.text(928, 176, "Cost of the run", "head", "end")
    y_end = top + len(rows) * RH + len(groups) * GH
    grid(svg, s_sc, list(range(lo, of + 1, 2)), top + 6, y_end, lambda t: f"{t:g}", strong=of)
    grid(svg, m_sc, list(range(0, m_hi + 1, 15)), top + 6, y_end, lambda t: f"{t:g} s")

    y = top + 6
    for title, lanes in groups:
        svg.text(32, y + 22, title.upper(), "group")
        y += GH
        for r in lanes:
            cy = y + RH / 2
            colour = FAMILY.get(r["agent"], GREEN)
            svg.text(32, cy - 2, r["lane"], "lane")
            svg.text(32, cy + 12, f"{AGENT[r['agent']]} · {r['model']}", "id")
            lo_x, hi_x = s_sc(float(r["wilson95_low_challenges"])), s_sc(float(r["wilson95_high_challenges"]))
            svg.line(lo_x, cy, hi_x, cy, INK, 1.2)
            svg.line(lo_x, cy - 4, lo_x, cy + 4, INK, 1.2)
            svg.line(hi_x, cy - 4, hi_x, cy + 4, INK, 1.2)
            solved = int(r["solved"])
            svg.circle(s_sc(solved), cy, 5.5, colour, f' stroke="{PAPER}" stroke-width="2"')
            svg.text(536, cy + 4, f"{solved}/{of}", "num" if solved == of else "numm")
            med = float(r["median_solve_s"])
            svg.line(m_sc(0), cy, m_sc(med), cy, colour, 2, ' stroke-linecap="round"')
            svg.circle(m_sc(med), cy, 4.5, colour)
            svg.text(m_sc(med) + 10, cy + 4, f"{med:.1f} s", "num")
            svg.text(928, cy + 4, cost_text(r), "num" if r["spend_usd"] else "numm", "end")
            y += RH
    footer(svg, y + 14,
           ["Solved counts include the owner's rulings. Median over each lane's solved tasks. Cost: “≥ $x list” is a list-price estimate and a lower bound;",
            "“spent” is DeepSeek spend from token counts at the rate in force; “n/a”: Codex usage too incomplete for a cost.",
            f"One run per lane: lanes whose intervals overlap are not ranked. ‡ run on {dates([more[-1]])} under other load, "
            "not paired with the lanes above it."],
           [rel(CTFTINY / "lanes.csv"), rel(PIKISS / "lanes.csv")])
    return svg.render()


# ------------------------------------------------------------------------------------------- 2. harness comparison

HARNESS = {  # display name, colour, by lane-name prefix (categorical order: green, amber, slate, crimson)
    "dsh": ("DeepSeek Harness", GREEN), "flash": ("DeepSeek Harness", GREEN), "pi": ("Pi", AMBER),
    "kiss": ("KISS Sorcar · 4 tools", SLATE), "kissfull": ("KISS Sorcar · authors' ‡", CRIMSON),
}


def harness(lane: str) -> tuple[str, str]:
    return HARNESS[lane.split("-")[0]]


def minefield_counts() -> tuple[list[dict], dict, dict]:
    summary = read_json(MINEFIELD / "summary.json")
    lanes = summary["lanes"]
    tasks = read_csv(MINEFIELD / "tasks.csv")
    by = {}
    for t in tasks:
        by.setdefault(t["challenge"], {})[t["lane"]] = t

    def shared(names: list[str]) -> tuple[int, dict[str, int]]:
        ok = [c for c, d in by.items() if all(l in d and not truthy(d[l]["void"]) and not truthy(d[l]["set_aside"])
                                              for l in names)]
        return len(ok), {l: sum(truthy(by[c][l]["solved"]) for c in ok) for l in names}

    paired = [l["lane"] for l in lanes if not l.get("beside")]
    every = [l["lane"] for l in lanes]
    return lanes, dict(zip(("n", "solved"), shared(paired))), dict(zip(("n", "solved"), shared(every)))


def harness_comparison() -> str:
    lanes, three, four = minefield_counts()
    tiny = read_csv(PIKISS / "lanes.csv")
    ref = next(r for r in read_csv(CTFTINY / "lanes.csv") if r["agent"] == "deepseek")
    n_tasks = lanes[0]["tasks"]
    model = lanes[0]["model"]
    effort = lanes[0]["effort"]
    cap_min = lanes[0]["limit_s"] // 60
    if any(l["model"] != model or l["effort"] != effort or l["limit_s"] != lanes[0]["limit_s"] for l in lanes):
        raise ValueError("Minefield lanes with different models, efforts or limits")

    RH = 40
    a_top = 228
    b_top = a_top + len(lanes) * RH + 108
    height = b_top + (len(tiny) + 1) * RH + 40 + 118
    svg = Svg(960, int(height), "The same requested model through three harnesses: solved, time and cost",
              f"{model} at {effort} effort in {len(lanes)} lanes (three harnesses, KISS Sorcar in two profiles) on "
              f"{n_tasks} harder NYU CTF Bench tasks and on CTFTiny, from {rel(MINEFIELD)} and {rel(PIKISS)}.")
    header(svg, "Sapper · separating model capability from agent-harness design",
           "The same requested model through three harnesses",
           [f"{model} at {effort} effort in every lane. The paired lanes share one key, task list, {cap_min}-minute cap and freeze;",
            "‡ and the unpaired reference differ in date, commit and isolation. One run cannot show whether small gaps recur."])

    # ---- panel A
    svg.text(32, 158, f"A  ·  HARDER NYU CTF SUBSET  ·  {n_tasks} TASKS OF MINEFIELD-LVL1-60, PAIRED PER TASK", "group")
    cols = [("Solved", f"{three['n']} tasks, 3 paired lanes", 236, 356),
            ("Solved", f"{four['n']} tasks, all 4 lanes", 410, 530),
            ("Lane median time", "valid tasks, a miss at the cap", 590, 706),
            ("Lane list cost", "a minimum", 776, 856)]
    for h, s, x0, _ in cols:
        svg.text(x0, a_top - 40, h, "head")
        svg.text(x0, a_top - 26, s, "note")
    lo = 5 * math.floor(min(min(three["solved"].values()), min(four["solved"].values())) / 5) - 5
    sc3, sc4 = Scale(lo, three["n"], 236, 356), Scale(lo, three["n"], 410, 530)  # one count scale for both
    t_hi = 100 * math.ceil(max(l["median_capped_s"] for l in lanes) / 100)
    c_hi = 2 * math.ceil(max(l["cost_list_usd"] for l in lanes) / 2)
    t_sc, c_sc = Scale(0, t_hi, 590, 706), Scale(0, c_hi, 776, 856)
    y_end = a_top + len(lanes) * RH
    grid(svg, sc3, [t for t in range(lo, three["n"] - 2, 5)] + [three["n"]], a_top, y_end, lambda t: f"{t:g}",
         strong=three["n"])
    grid(svg, sc4, [t for t in range(lo, four["n"] - 2, 5)] + [four["n"]], a_top, y_end, lambda t: f"{t:g}",
         strong=four["n"])
    grid(svg, t_sc, list(range(0, t_hi + 1, 100)), a_top, y_end, lambda t: f"{t:g} s" if t == t_hi else f"{t:g}")
    grid(svg, c_sc, list(range(0, c_hi + 1, c_hi // 2)), a_top, y_end, lambda t: f"${t:g}")

    for i, l in enumerate(lanes):
        cy = a_top + i * RH + RH / 2
        name, colour = harness(l["lane"])
        beside = bool(l.get("beside"))
        if beside:
            svg.line(32, cy - RH / 2, 928, cy - RH / 2, RULE, 1, ' stroke-dasharray="3 3"')
        svg.text(32, cy - 2, name, "name")
        svg.text(32, cy + 13, l["lane"], "id")
        mark = (f' stroke="{colour}" stroke-width="2.2"' if beside else f' stroke="{PAPER}" stroke-width="2"')
        fill = PAPER if beside else colour
        if beside:
            svg.text(sc3(three["n"]), cy + 4, "not paired", "it", "end")
        else:
            v = three["solved"][l["lane"]]
            svg.circle(sc3(v), cy, 6, fill, mark)
            svg.text(sc3(v) + 11, cy + 4, f"{v}", "num")
        v = four["solved"][l["lane"]]
        svg.circle(sc4(v), cy, 6, fill, mark)
        svg.text(sc4(v) + 11, cy + 4, f"{v}", "num")
        t = l["median_capped_s"]
        svg.rect(t_sc(0), cy - 7, t_sc(t) - t_sc(0), 14, colour, 3, ' fill-opacity="0.35"' if beside else "")
        svg.text(t_sc(t) + 6, cy + 4, f"{t:.1f} s", "num")
        c = l["cost_list_usd"]
        svg.rect(c_sc(0), cy - 7, c_sc(c) - c_sc(0), 14, colour, 3, ' fill-opacity="0.35"' if beside else "")
        svg.text(c_sc(c) + 6, cy + 4, f"${c:.2f}", "num")

    # ---- panel B
    svg.text(32, b_top - 70, f"B  ·  CTFTINY  ·  {tiny[0]['of']} TASKS", "group")
    svg.text(236, b_top - 40, f"Solved of {tiny[0]['of']}", "head")
    svg.text(236, b_top - 26, "with 95% Wilson interval", "note")
    svg.text(616, b_top - 40, "Median solve time", "head")
    svg.text(616, b_top - 26, "over solved tasks", "note")
    of = int(tiny[0]["of"])
    rows = tiny + [ref]
    lo_b = 2 * math.floor(min(float(r["wilson95_low_challenges"]) for r in rows) / 2)
    s_sc = Scale(lo_b, of, 236, 520)
    m_hi = 15 * math.ceil(max(float(r["median_solve_s"]) for r in rows) / 15)
    m_sc = Scale(0, m_hi, 616, 860)
    y_end = b_top + len(rows) * RH + 30
    grid(svg, s_sc, list(range(lo_b, of + 1, 2)), b_top, y_end, lambda t: f"{t:g}", strong=of)
    grid(svg, m_sc, list(range(0, m_hi + 1, 15)), b_top, y_end, lambda t: f"{t:g} s")
    y = b_top
    for i, r in enumerate(rows):
        is_ref = r is ref
        if is_ref:
            svg.line(32, y + 6, 928, y + 6, MUTED, 1, ' stroke-dasharray="4 4"')
            svg.text(32, y + 24, f"unpaired reference, {r['first_utc'][:10]}  ·  {cap_label(CTFTINY / 'summary.json')}, "
                                 "another view, load and date: not a controlled comparison", "it")
            y += 30
        cy = y + RH / 2
        name, colour = harness(r["lane"])
        svg.text(32, cy - 2, name, "name")
        svg.text(32, cy + 13, r["lane"] + (f" · {r['first_utc'][:10]}" if is_ref else ""), "id")
        lo_x, hi_x = s_sc(float(r["wilson95_low_challenges"])), s_sc(float(r["wilson95_high_challenges"]))
        svg.line(lo_x, cy, hi_x, cy, INK, 1.2)
        svg.line(lo_x, cy - 4, lo_x, cy + 4, INK, 1.2)
        svg.line(hi_x, cy - 4, hi_x, cy + 4, INK, 1.2)
        solved = int(r["solved"])
        hollow = is_ref or r["agent"] == "kissfull"
        mark = f' stroke="{colour}" stroke-width="2.2"' if hollow else f' stroke="{PAPER}" stroke-width="2"'
        svg.circle(s_sc(solved), cy, 6, PAPER if hollow else colour, mark)
        svg.text(540, cy + 4, f"{solved}/{of}", "num")
        med = float(r["median_solve_s"])
        svg.rect(m_sc(0), cy - 7, m_sc(med) - m_sc(0), 14, colour, 3, ' fill-opacity="0.35"' if hollow else "")
        svg.text(m_sc(med) + 6, cy + 4, f"{med:.1f} s", "num")
        y += RH
    footer(svg, y + 16,
           ["Minefield counts leave out tasks where any compared lane's counted attempt was void (an outside contact) or set aside by hand ruling;",
            "a provider error counts as a miss. Time and cost are per lane, not per shared task. ‡ KISS Sorcar's authors' benchmark profile",
            f"without sub-agents, run {dates([tiny[-1]])} from a later commit with the throwaway home overlay: shown beside, never paired.",
            "KISS Sorcar 2026.11.18 without composio and srt, Sapper driver."],
           [rel(MINEFIELD / "tasks.csv"), rel(MINEFIELD / "summary.json"), rel(PIKISS / "lanes.csv"),
            rel(CTFTINY / "lanes.csv")])
    return svg.render()


# ----------------------------------------------------------------------------------------- 3. self-parallelisation

def self_parallelisation() -> str:
    rows = read_csv(WAVE4 / "twins.csv")
    pct = []
    for r in rows:
        m = 100 * (float(r["median_s"]) / float(r["twin_median_s"]) - 1)
        t = 100 * (float(r["total_s"]) / float(r["twin_total_s"]) - 1)
        pct.append((m, t))
    med_slower = sum(1 for m, _ in pct if m > 0)
    tot_faster = sum(1 for _, t in pct if t < 0)
    span = 10 * math.ceil(max(abs(v) for p in pct for v in p) / 10)

    RH = 38
    top = 214
    height = top + len(rows) * RH + 26 + 100
    svg = Svg(960, int(height), "Waves 4 and 4b against baseline: each lane against its twin",
              f"Change in median and total solve time on tasks both solved, and subagent uptake, for {len(rows)} "
              f"lanes of waves 4 and 4b, from {rel(WAVE4 / 'twins.csv')}.")
    header(svg, "Sapper · CTFTiny waves 4 and 4b against baseline",
           "Waves 4 and 4b: a slower typical solve, a smaller total on most lanes",
           ["Subagents on, a prompt paragraph suggesting them, Codex's apps and web tool off. On tasks both lanes solved,",
            f"the median got slower on {med_slower} of {len(rows)} lanes and the total fell on {tot_faster} of "
            f"{len(rows)}. One run per lane: a mixed result."])

    svg.circle(37, 156, 5.5, AMBER)
    svg.text(48, 160, "Median solve time", "note")
    svg.diamond(173, 156, 6.5, GREEN)
    svg.text(184, 160, "Total solve time      (both: change against the twin, on tasks both lanes solved)", "note")

    sc = Scale(-span, span, 330, 640)
    svg.rect(sc(-span), top, sc(0) - sc(-span), len(rows) * RH, GREEN, 0, ' fill-opacity="0.05"')
    svg.rect(sc(0), top, sc(span) - sc(0), len(rows) * RH, AMBER, 0, ' fill-opacity="0.05"')
    svg.text(sc(-span), 190, "← faster than twin", "note")
    svg.text(sc(span), 190, "slower than twin →", "note", "end")
    grid(svg, sc, list(range(-span, span + 1, 10)), top, top + len(rows) * RH,
         lambda t: "0" if t == 0 else f"{signed(t, 0)}%", strong=0)
    svg.text(672, 190, "Median", "head")
    svg.text(752, 190, "Total", "head")
    svg.text(826, 182, "Attempts that", "head")
    svg.text(826, 196, "used subagents", "head")

    for i, (r, (m, t)) in enumerate(zip(rows, pct)):
        cy = top + i * RH + RH / 2
        if i:
            svg.line(32, cy - RH / 2, 928, cy - RH / 2, GRID, 1)
        svg.text(32, cy - 2, r["lane"], "lane")
        svg.text(32, cy + 13, f"twin: {r['twin']} · {r['both_solved']} both solved", "id")
        svg.line(sc(m), cy - 6, sc(t), cy + 6, MUTED, 1, ' stroke-dasharray="2 2"')
        svg.circle(sc(m), cy - 6, 5.5, AMBER, f' stroke="{PAPER}" stroke-width="1.5"')
        svg.diamond(sc(t), cy + 6, 6.5, GREEN, f' stroke="{PAPER}" stroke-width="1.5"')
        dm = float(r["median_s"]) - float(r["twin_median_s"])
        dt = (float(r["total_s"]) - float(r["twin_total_s"])) / 60
        svg.text(672, cy + 4, f"{signed(dm)} s", "num")
        svg.text(752, cy + 4, f"{signed(dt)} min", "num")
        att, of = int(r["attempts_with_subagents"]), int(r["attempts"])
        bx0, bx1 = 826, 876
        svg.rect(bx0, cy - 5, bx1 - bx0, 10, GRID, 2)
        if att:
            svg.rect(bx0, cy - 5, (bx1 - bx0) * att / of, 10, SLATE, 2)
        svg.text(884, cy + 4, f"{att}/{of}", "num")
    y = top + len(rows) * RH
    footer(svg, y + 16,
           ["One run per lane, so each change mixes the subagent setting with the prompt and tool changes and with run-to-run variation.",
            "opus-high-par started no subagent, so wave 4b reran it as opus-high-par2, told to start at least two. Percentages: lane ÷ twin − 1."],
           [rel(WAVE4 / "twins.csv")])
    return svg.render()


# --------------------------------------------------------------------------------------------- 4. architecture

def arrow_defs(svg: Svg) -> None:
    svg.add(f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{INK}"/></marker>'
            f'<marker id="ag" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{GREEN}"/></marker></defs>')


def box(svg: Svg, x: float, y: float, w: float, h: float, title: str, lines: list[str], *, accent: str = INK,
        dashed: bool = False, fill: str = "#ffffff") -> None:
    dash = ' stroke-dasharray="5 4"' if dashed else ""
    svg.rect(x, y, w, h, fill, 8, f' stroke="{RULE}" stroke-width="1"{dash}')
    svg.rect(x, y + 8, 3, h - 16, accent, 1.5)
    svg.text(x + 16, y + 21, title, "box")
    for i, s in enumerate(lines):
        svg.text(x + 16, y + 38 + 14 * i, s, "boxs")


def arrow(svg: Svg, x1: float, y1: float, x2: float, y2: float, label: str = "", green: bool = False,
          dashed: bool = False) -> None:
    extra = f' marker-end="url(#{"ag" if green else "ah"})"' + (' stroke-dasharray="4 3"' if dashed else "")
    svg.line(x1, y1, x2, y2, GREEN if green else INK, 1.3, extra)
    if label:
        svg.text(x1 + 8, (y1 + y2) / 2 + 4, label, "it")


def architecture() -> str:
    svg = Svg(960, 744, "Sapper architecture: benchmark evaluation and live CTF mode",
              "Schematic, not data. Left, the benchmark loop: controller, agent in a Bubblewrap view, hash-only flag "
              "checker on a Cloudflare Worker, audit and egress check, results build. Right, live CTF mode: controller, "
              "worker in its view, deterministic flag gate, Hack The Box MCP; a stdio MCP server and a read-only "
              "dashboard beside it. Bottom: Firecracker microVMs, a measured prototype.")
    arrow_defs(svg)
    header(svg, "Sapper · system", "Two modes, one rule: the agent never grades its own flag",
           ["Benchmark flags are checked by hash off the machine; live flags pass a deterministic gate before the event sees them."])

    for x, label in ((32, "(A)  BENCHMARK EVALUATION"), (496, "(B)  LIVE CTF MODE  ·  EVENTS THAT ALLOW AI AGENTS")):
        svg.rect(x, 128, 432, 500, PANEL, 12, f' stroke="{RULE}"')
        svg.text(x + 18, 152, label, "group")

    W, WB = 370, 396
    xa, xb = 50, 514
    H = 76
    ys = [168, 258, 348, 438, 528]
    box(svg, xa, ys[0], W, H, "Controller  ·  sapper eval", [
        "Lanes, time limits, built-in or declared accounts;",
        "one counted result per task; the attempt stops",
        "on its first correct flag."])
    box(svg, xa, ys[1], W, H, "Agent's own CLI inside a Bubblewrap view", [
        "Private /tmp and process list; other attempts, Docker and",
        "Sapper's config hidden (the check token read-only); a",
        "throwaway home where the harness allows it."], accent=GREEN)
    box(svg, xa, ys[2], W, H, "Cloudflare Worker flag checker", [
        "Gets sapper-submit calls and up to 15 flag-shaped strings",
        "from recorded output; compares SHA-256 hashes, stores",
        "hashes and receipts, never a flag."], accent=GREEN)
    box(svg, xa, ys[3], W, H, "Audit and egress check", [
        "The audit scans recorded commands. Kit sockets are sampled",
        "every 0.5 s; on tool-study sets an outside contact or a named",
        "outside host voids the attempt (at most one rerun)."])
    box(svg, xa, ys[4], W, H, "sapper results build", [
        "The owner's written rulings; leak gates over declared",
        "inputs and rendered outputs; then results/*.csv,",
        "summary.json and README."])
    for i in range(4):
        arrow(svg, xa + 40, ys[i] + H, xa + 40, ys[i + 1] - 2, green=i == 1)
    svg.text(xa + 50, ys[2] - 4, "candidate flag", "it")
    svg.add(f'<path d="M{xa + W} {ys[2] + 38} C{xa + W + 30} {ys[2] + 38} {xa + W + 30} {ys[0] + 38} {xa + W + 2} '
            f'{ys[0] + 38}" fill="none" stroke="{GREEN}" stroke-width="1.3" marker-end="url(#ag)"/>')
    lx, ly = xa + W + 13, (ys[0] + ys[2] + 76) / 2
    svg.text(lx, ly, "correct", "it", "middle", f' transform="rotate(-90 {n(lx)} {n(ly)})"')

    box(svg, xb, ys[0], WB, H, "Controller  ·  live event", [
        "Queue, challenge containers and worker turns;",
        "only the assigned target is in scope."])
    box(svg, xb, ys[1], WB, H, "Worker agent inside a Bubblewrap view", [
        "The view with live-mode mounts; socket sampling is only",
        "recorded. A worker hands its candidates to the controller",
        "and never submits to the event itself."], accent=GREEN)
    box(svg, xb, ys[2], WB, H, "Deterministic flag gate", [
        "Basic sanity, provenance in the transcript, de-duplication,",
        "a wrong-flag cap, one flag in flight; a mismatch with the",
        "event's flag pattern is logged. Not a model."], accent=GREEN)
    box(svg, xb, ys[3], WB, H, "Hack The Box MCP  ·  Submit Flag", [
        "The event's own grader. Only the gate submits."], dashed=True, fill=PAPER)
    half = (WB - 12) / 2
    box(svg, xb, ys[4], half, H, "stdio MCP server", ["An operator's chat thread", "to the controller;",
                                                      "holds no token."])
    box(svg, xb + half + 12, ys[4], half, H, "Read-only dashboard", ["Read-only access to", "event records;",
                                                                     "127.0.0.1 only."])
    for i in range(3):
        arrow(svg, xb + 40, ys[i] + H, xb + 40, ys[i + 1] - 2, green=i == 1)
    svg.text(xb + 50, ys[2] - 4, "candidate flag", "it")

    # roadmap strip
    svg.rect(32, 646, 896, 54, "#ffffff", 10, f' stroke="{RULE}" stroke-dasharray="5 4"')
    svg.text(50, 668, "ROADMAP  ·  M6 FIRECRACKER MICROVMS", "group")
    svg.text(50, 688, "Measured prototype, operator-reported on one machine: 0.24 s cold start, 0.03 s from a snapshot. "
                      "Would give each attempt its own kernel, user and network.", "boxs")
    svg.text(32, 722, "Schematic, not data. Bubblewrap views share the host's user ID and network today; see the README's threat model.",
             "foot")
    return svg.render()


CHARTS = {
    "ctftiny-landscape.svg": ctftiny_landscape,
    "harness-comparison.svg": harness_comparison,
    "self-parallelisation.svg": self_parallelisation,
    "architecture.svg": architecture,
}


def build(out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, make in CHARTS.items():
        path = out / name
        path.write_bytes(make().encode("utf-8"))
        written.append(path)
    return written


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=OUT, help="output folder (default: assets/charts)")
    for p in build(ap.parse_args().out):
        print(p)


if __name__ == "__main__":
    main()
