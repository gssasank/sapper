#!/usr/bin/env python3
"""Build the README's data figures in ``assets/charts/`` from the committed result sets under ``results/``.

    uv run python scripts/build_charts.py            # write assets/charts/*.svg
    uv run python scripts/build_charts.py --out DIR  # write them somewhere else (the test does this)

Each figure is written twice: ``<name>.svg`` on a white ground for GitHub's light theme and ``<name>-dark.svg`` on
GitHub's dark canvas; the README picks one with ``<picture>``. Standard library only, and deterministic: the same
inputs give byte-identical files (no dates, no random ids, fixed number formats, inputs read in file order). Every
number drawn comes from a CSV or JSON file under ``results/``. Captions live in the README, not in the images.
The architecture diagram (``architecture.png``) is drawn by hand and is not built here.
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

FONT = "Arial, Helvetica, sans-serif"

# Two themes with the same roles. BLUE marks the measured or paired lanes, SLATE a lane shown beside them or a
# reference. Every mark also carries a printed value, so colour is never the only cue.
THEMES = {
    "light": {"bg": "#ffffff", "ink": "#1f2328", "mute": "#59636e", "axis": "#818b98", "grid": "#e6e8eb",
              "stem": "#d1d9e0", "blue": "#2563a6", "slate": "#6e7781"},
    "dark": {"bg": "#0d1117", "ink": "#e6edf3", "mute": "#9198a1", "axis": "#6e7681", "grid": "#21262d",
             "stem": "#30363d", "blue": "#58a6ff", "slate": "#8b949e"},
}


# ---------------------------------------------------------------------------------------------------------- helpers

def n(v: float) -> str:
    """A coordinate: at most two decimals, no trailing zeros, never ``-0``."""
    s = f"{v:.2f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def usd(v: float) -> str:
    return f"${v:.2f}"


class Svg:
    def __init__(self, width: int, height: int, title: str, desc: str, theme: dict[str, str]) -> None:
        self.w, self.h, self.title, self.desc, self.t = width, height, title, desc, theme
        self.parts: list[str] = []

    def add(self, s: str) -> None:
        self.parts.append(s)

    def text(self, x: float, y: float, s: str, cls: str = "", anchor: str = "start") -> None:
        c = f' class="{cls}"' if cls else ""
        a = "" if anchor == "start" else f' text-anchor="{anchor}"'
        self.add(f'<text x="{n(x)}" y="{n(y)}"{c}{a}>{esc(s)}</text>')

    def line(self, x1: float, y1: float, x2: float, y2: float, role: str = "axis", width: float = 1) -> None:
        self.add(f'<line x1="{n(x1)}" y1="{n(y1)}" x2="{n(x2)}" y2="{n(y2)}" stroke="{self.t[role]}" '
                 f'stroke-width="{n(width)}"/>')

    def mark(self, x: float, y: float, role: str = "blue", *, diamond: bool = False, hollow: bool = False,
             r: float = 4.4) -> None:
        """A data mark: a circle, or a diamond for a lane shown beside the others or a reference."""
        c = self.t[role]
        fill = self.t["bg"] if hollow else c
        if diamond:
            d = r * 1.25
            self.add(f'<path d="M{n(x)} {n(y - d)}L{n(x + d)} {n(y)}L{n(x)} {n(y + d)}L{n(x - d)} {n(y)}Z" '
                     f'fill="{fill}" stroke="{c}" stroke-width="1.5"/>')
        else:
            self.add(f'<circle cx="{n(x)}" cy="{n(y)}" r="{n(r)}" fill="{fill}" stroke="{c}" stroke-width="1.5"/>')

    def whisker(self, x0: float, x1: float, y: float, role: str) -> None:
        """A 95% interval: a thin line with short end caps."""
        self.line(x0, y, x1, y, role, 1)
        self.line(x0, y - 3, x0, y + 3, role, 1)
        self.line(x1, y - 3, x1, y + 3, role, 1)

    def render(self) -> str:
        t = self.t
        style = (f"text{{font-family:{FONT};font-size:12px;fill:{t['ink']}}}"
                 f".h{{font-weight:700}}.b{{font-size:13px;font-weight:700}}.s{{font-size:11px;fill:{t['mute']}}}"
                 f".k{{font-size:11px;fill:{t['mute']};font-variant-numeric:tabular-nums}}"
                 f".v{{font-size:11.5px;font-variant-numeric:tabular-nums}}"
                 f".vm{{font-size:11.5px;fill:{t['mute']};font-variant-numeric:tabular-nums}}")
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
                f'viewBox="0 0 {self.w} {self.h}" role="img" aria-labelledby="title desc">\n'
                f'<title id="title">{esc(self.title)}</title>\n<desc id="desc">{esc(self.desc)}</desc>\n'
                f'<style>{style}</style>\n<rect width="{self.w}" height="{self.h}" fill="{t["bg"]}"/>\n')
        return head + "\n".join(self.parts) + "\n</svg>\n"


class Scale:
    def __init__(self, d0: float, d1: float, r0: float, r1: float) -> None:
        self.d0, self.d1, self.r0, self.r1 = d0, d1, r0, r1

    def __call__(self, v: float) -> float:
        return self.r0 + (v - self.d0) * (self.r1 - self.r0) / (self.d1 - self.d0)


def panel_head(svg: Svg, x: float, y: float, head: str, sub: str = "") -> None:
    svg.text(x, y, head, "h")
    if sub:
        svg.text(x, y + 14, sub, "s")


def gridlines(svg: Svg, sc: Scale, ticks: list[float], y0: float, y1: float) -> None:
    for v in ticks:
        svg.line(sc(v), y0, sc(v), y1, "grid", 1)


def axis(svg: Svg, sc: Scale, ticks: list[float], y: float, fmt=lambda v: f"{v:g}", spine_top: float | None = None) -> None:
    """A bottom axis with ticks and tick labels; ``spine_top`` also draws the zero line up the panel."""
    svg.line(sc.r0, y, sc.r1, y)
    if spine_top is not None:
        svg.line(sc.r0, spine_top, sc.r0, y)
    for v in ticks:
        svg.line(sc(v), y, sc(v), y + 3.5)
        svg.text(sc(v), y + 15, fmt(v), "k", "middle")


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
    return f"{s // 3600}-hour cap" if s % 3600 == 0 else f"{s // 60}-minute cap"


def dates(rows: list[dict[str, str]]) -> str:
    """The run dates of some lanes, from their first and last attempts: ``2026-11-27 and 11-29``."""
    days = sorted({r[k][:10] for r in rows for k in ("first_utc", "last_utc")})
    if len(days) == 1:
        return days[0]
    head, tail = days[:-1], days[-1]
    same_year = all(d[:4] == tail[:4] for d in head)
    return ", ".join(head) + " and " + (tail[5:] if same_year else tail)


# ------------------------------------------------------------------------------------------- 1. CTFTiny landscape

def ctftiny_landscape(theme: dict[str, str]) -> str:
    base = read_csv(CTFTINY / "lanes.csv")
    more = read_csv(PIKISS / "lanes.csv")
    rows = base + more
    of = int(base[0]["of"])
    if any(int(r["of"]) != of for r in rows):
        raise ValueError("CTFTiny lanes with different denominators")
    groups = [(f"Each model through its vendor's own agent, {dates(base)}, {cap_label(CTFTINY / 'summary.json')}",
               base),
              (f"deepseek-flash through Pi and KISS Sorcar, {dates(more)}, {cap_label(PIKISS / 'summary.json')}",
               more)]

    W, RH, GH = 760, 20, 30
    LBL, P1, W1, P2, W2, P3, W3 = 160, 176, 150, 406, 160, 612, 80
    top = 40
    height = top + len(rows) * RH + len(groups) * GH + 34
    svg = Svg(W, height, "CTFTiny: tasks solved, median solve time and cost per lane",
              f"Tasks solved of {of} with 95% Wilson intervals, median solve time over solved tasks and cost for "
              f"{len(rows)} lanes, one run each, from {rel(CTFTINY / 'lanes.csv')} and {rel(PIKISS / 'lanes.csv')}.",
              theme)

    lo = 2 * math.floor(min(float(r["wilson95_low_challenges"]) for r in rows) / 2)
    s_sc = Scale(lo, of, P1, P1 + W1)
    m_hi = 20 * math.ceil(max(float(r["median_solve_s"]) for r in rows) / 20)
    m_sc = Scale(0, m_hi, P2, P2 + W2)
    costs = [float(r["spend_usd"] or r["cost_list_usd"]) for r in rows if not truthy(r["cost_na"])]
    c_hi = 5 * math.ceil(max(costs) / 5)
    c_sc = Scale(0, c_hi, P3, P3 + W3)

    panel_head(svg, P1, 14, f"Tasks solved of {of}", "with 95% Wilson interval")
    panel_head(svg, P2, 14, "Median solve time (s)", "over solved tasks")
    panel_head(svg, P3, 14, "Cost of the run (USD)", "≥: list price, a lower bound")

    s_ticks = list(range(lo, of + 1, 2))
    m_ticks = list(range(0, m_hi + 1, 20))
    c_ticks = list(range(0, c_hi + 1, 5))
    y = top
    for title, lanes in groups:
        svg.text(0, y + 20, title, "h")
        y += GH
        y0 = y
        for _ in lanes:
            y += RH
        gridlines(svg, s_sc, s_ticks, y0, y)
        gridlines(svg, m_sc, m_ticks[1:], y0, y)
        gridlines(svg, c_sc, c_ticks[1:], y0, y)
        svg.line(P2, y0, P2, y)  # zero lines, broken at the group headings
        svg.line(P3, y0, P3, y)
    ax = top + len(rows) * RH + len(groups) * GH + 6
    axis(svg, s_sc, s_ticks, ax)
    axis(svg, m_sc, m_ticks, ax, spine_top=ax - 7)
    axis(svg, c_sc, c_ticks, ax, lambda v: f"${v:g}", spine_top=ax - 7)
    y = top
    for title, lanes in groups:
        y += GH
        for r in lanes:
            cy = y + RH / 2
            beside = r["agent"] == "kissfull"
            role = "slate" if beside else "blue"
            svg.text(LBL, cy + 4, r["lane"] + (" ‡" if beside else ""), "", "end")
            svg.whisker(s_sc(float(r["wilson95_low_challenges"])), s_sc(float(r["wilson95_high_challenges"])), cy, role)
            solved = int(r["solved"])
            svg.mark(s_sc(solved), cy, role, diamond=beside)
            svg.text(P1 + W1 + 10, cy + 4, f"{solved}/{of}", "v")
            med = float(r["median_solve_s"])
            svg.line(P2, cy, m_sc(med), cy, "stem", 1)
            svg.mark(m_sc(med), cy, role, diamond=beside)
            svg.text(m_sc(med) + 9, cy + 4, f"{med:.1f}", "v")
            if truthy(r["cost_na"]):
                svg.text(P3 + 6, cy + 4, "n/a", "vm")
            else:
                spent = bool(r["spend_usd"])
                c = float(r["spend_usd"] or r["cost_list_usd"])
                label = f"{usd(c)} spent" if spent else ("≥ " if truthy(r["cost_lower_bound"]) else "") + usd(c)
                svg.line(P3, cy, c_sc(c), cy, "stem", 1)
                svg.mark(c_sc(c), cy, role, diamond=beside)
                svg.text(c_sc(c) + 9, cy + 4, label, "v")
            y += RH
    return svg.render()


# ------------------------------------------------------------------------------------------- 2. harness comparison

NAMES = {"dsh": "DeepSeek Harness", "flash": "DeepSeek Harness", "pi": "Pi", "kiss": "KISS Sorcar, 4 tools",
         "kissfull": "KISS Sorcar, authors' ‡"}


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


def harness_comparison(theme: dict[str, str]) -> str:
    lanes, three, four = minefield_counts()
    tiny = read_csv(PIKISS / "lanes.csv")
    ref = next(r for r in read_csv(CTFTINY / "lanes.csv") if r["agent"] == "deepseek")
    model, effort, limit = lanes[0]["model"], lanes[0]["effort"], lanes[0]["limit_s"]
    if any(l["model"] != model or l["effort"] != effort or l["limit_s"] != limit for l in lanes):
        raise ValueError("Minefield lanes with different models, efforts or limits")
    if any(r["model"] != model or r["effort"] != effort for r in tiny + [ref]):
        raise ValueError("CTFTiny lanes with a different model or effort")
    of = int(tiny[0]["of"])

    W = 720
    LBL, P1, W1, P2, W2, P3, W3 = 150, 168, 156, 384, 140, 580, 100
    svg = Svg(W, 444, f"{model} through three harnesses: tasks solved, median time and cost",
              f"{model} at {effort} effort in {len(lanes)} lanes on {lanes[0]['tasks']} Minefield Level 1 tasks and "
              f"on CTFTiny, from {rel(MINEFIELD)}, {rel(PIKISS)} and the {ref['first_utc'][:10]} reference lane in "
              f"{rel(CTFTINY)}.", theme)

    def block(top, title, sub, names, beside, heads, draw_p1, p1, times, t_hi, t_step, costs, c_hi, c_step, clabels):
        svg.add(f'<text x="0" y="{n(top)}"><tspan class="b">{esc(title)}</tspan>'
                f'<tspan class="s" dx="8">{esc(sub)}</tspan></text>')
        for x, (a, b) in zip((P1, P2, P3), heads):
            panel_head(svg, x, top + 25, a, b)
        ys = [top + 71 + 24 * i for i in range(len(names))]
        ax = ys[-1] + 18
        sc1 = Scale(p1[0], p1[1], P1, P1 + W1)
        t_sc, c_sc = Scale(0, t_hi, P2, P2 + W2), Scale(0, c_hi, P3, P3 + W3)
        t_ticks, c_ticks = list(range(0, t_hi + 1, t_step)), list(range(0, c_hi + 1, c_step))
        gridlines(svg, sc1, p1[2], ys[0] - 13, ax)
        gridlines(svg, t_sc, t_ticks[1:], ys[0] - 13, ax)
        gridlines(svg, c_sc, c_ticks[1:], ys[0] - 13, ax)
        axis(svg, sc1, p1[2], ax)
        axis(svg, t_sc, t_ticks, ax, spine_top=ys[0] - 13)
        axis(svg, c_sc, c_ticks, ax, lambda v: f"${v:g}", spine_top=ys[0] - 13)
        for i, y in enumerate(ys):
            role = "slate" if beside[i] else "blue"
            svg.text(LBL, y + 4, names[i], "", "end")
            for sc, x0, v, lab in ((t_sc, P2, times[i], f"{times[i]:.1f}"), (c_sc, P3, costs[i], clabels[i])):
                svg.line(x0, y, sc(v), y, "stem", 1)
                svg.mark(sc(v), y, role, diamond=beside[i])
                svg.text(sc(v) + 9, y + 4, lab, "v")
            draw_p1(sc1, i, y)

    # ---- Minefield Level 1: shared-task solves (of the three paired lanes' tasks, and of all four lanes' tasks)
    mf_beside = [bool(l.get("beside")) for l in lanes]
    mf_t = [l["median_capped_s"] for l in lanes]
    mf_c = [l["cost_list_usd"] for l in lanes]
    lo = min(four["solved"].values()) - 2

    def mf_p1(sc, i, y):
        lane = lanes[i]["lane"]
        v4 = four["solved"][lane]
        if mf_beside[i]:
            svg.mark(sc(v4), y, "slate", diamond=True, hollow=True)
            svg.text(sc(v4) + 9, y + 4, str(v4), "v")
            return
        v3 = three["solved"][lane]
        svg.mark(sc(v4), y, "blue", hollow=True)
        svg.text(sc(v4) - 9, y + 4, str(v4), "v", "end")
        svg.mark(sc(v3), y, "blue")
        svg.text(sc(v3) + 9, y + 4, str(v3), "v")

    top = 14
    block(top, "Minefield Level 1", f"{lanes[0]['tasks']} harder NYU CTF Bench tasks, {limit // 60}-minute cap, "
          "one run per lane", [NAMES[l["lane"].split("-")[0]] for l in lanes], mf_beside,
          [("Shared tasks solved", None), ("Median time (s)", f"a miss counts as {limit} s"),
           ("List cost (USD)", "lower bound")],
          mf_p1, (lo, three["n"], list(range(lo + 1, three["n"] + 1, 2))),
          mf_t, 100 * math.ceil(max(mf_t) / 100), 100, mf_c, 4 * math.ceil(max(mf_c) / 4), 4, [usd(c) for c in mf_c])
    for k, (hollow, s) in enumerate(((False, f"of {three['n']} (three paired lanes)"),
                                     (True, f"of {four['n']} (all four lanes)"))):
        y = top + 39 + 13 * k
        svg.mark(P1 + 4, y - 3.5, "blue", hollow=hollow, r=3.4)
        svg.text(P1 + 13, y, s, "s")

    # ---- CTFTiny, with the first evaluation's DeepSeek Harness lane as an unpaired reference
    rows = [ref] + tiny
    ct_beside = [r is ref or r["agent"] == "kissfull" for r in rows]
    lo_b = 2 * math.floor(min(float(r["wilson95_low_challenges"]) for r in rows) / 2)
    ct_t = [float(r["median_solve_s"]) for r in rows]
    ct_c = [float(r["spend_usd"] or r["cost_list_usd"]) for r in rows]

    def ct_p1(sc, i, y):
        r = rows[i]
        role = "slate" if ct_beside[i] else "blue"
        svg.whisker(sc(float(r["wilson95_low_challenges"])), sc(float(r["wilson95_high_challenges"])), y, role)
        svg.mark(sc(int(r["solved"])), y, role, diamond=ct_beside[i])
        svg.text(P1 + W1 + 9, y + 4, f"{r['solved']}/{of}", "v")

    top = 228
    block(top, "CTFTiny", f"{of} tasks, one run per lane",
          [NAMES[r["lane"].split("-")[0]] + (" †" if r is ref else "") for r in rows], ct_beside,
          [("Tasks solved", "with 95% Wilson interval"), ("Median solve time (s)", "over solved tasks"),
           ("Cost (USD)", "≥: list price, a lower bound")],
          ct_p1, (lo_b, of, list(range(lo_b, of + 1, 2))),
          ct_t, 20 * math.ceil(max(ct_t) / 20), 20, ct_c, math.ceil(max(ct_c)), 1,
          [f"{usd(c)} spent" if r["spend_usd"] else ("≥ " if truthy(r["cost_lower_bound"]) else "") + usd(c)
           for r, c in zip(rows, ct_c)])

    # ---- key
    y = 432
    svg.mark(4.5, y - 3.5, "blue", r=3.4)
    svg.text(13, y, "Minefield: paired lanes; CTFTiny: lanes of 2026-11-27, run side by side", "s")
    svg.mark(420, y - 3.5, "slate", diamond=True, r=3.4)
    svg.text(429, y, "a later run or a reference, shown beside", "s")
    return svg.render()


# ----------------------------------------------------------------------------------------- 3. self-parallelisation

def self_parallelisation(theme: dict[str, str]) -> str:
    rows = read_csv(WAVE4 / "twins.csv")
    med = [(float(r["median_s"]), float(r["twin_median_s"])) for r in rows]
    tot = [(float(r["total_s"]) / 60, float(r["twin_total_s"]) / 60) for r in rows]
    med_slower = sum(1 for a, b in med if a > b)
    tot_lower = sum(1 for a, b in tot if a < b)

    W, RH = 780, 22
    LBL, P1, W1, P2, W2, P3, W3, NB = 168, 186, 170, 396, 170, 606, 90, 772
    top = 50
    height = top + len(rows) * RH + 62
    svg = Svg(W, height, "Subagents on CTFTiny: each lane against its baseline twin",
              f"Median and total solve time on the tasks both lanes solved, for {len(rows)} lanes of waves 4 and 4b "
              f"against their baseline twins, and the attempts that started subagents, from {rel(WAVE4 / 'twins.csv')}.",
              theme)

    m_hi = 10 * math.ceil(max(v for p in med for v in p) / 10)
    t_hi = 10 * math.ceil(max(v for p in tot for v in p) / 10)
    of = int(rows[0]["attempts"])
    if any(int(r["attempts"]) != of for r in rows):
        raise ValueError("wave 4 lanes with different attempt counts")
    m_sc, t_sc, a_sc = Scale(0, m_hi, P1, P1 + W1), Scale(0, t_hi, P2, P2 + W2), Scale(0, of, P3, P3 + W3)
    m_ticks, t_ticks, a_ticks = list(range(0, m_hi + 1, 10)), list(range(0, t_hi + 1, 10)), [0, of // 2, of]

    panel_head(svg, P1, 14, "Median solve time (s)", f"slower than the twin on {med_slower} of {len(rows)} lanes")
    panel_head(svg, P2, 14, "Total solve time (min)", f"lower than the twin on {tot_lower} of {len(rows)} lanes")
    panel_head(svg, P3, 14, "Used subagents", f"attempts, of {of}")
    svg.text(NB, 14, "Tasks", "h", "end")
    svg.text(NB, 28, "both solved", "s", "end")

    y_end = top + len(rows) * RH
    gridlines(svg, m_sc, m_ticks[1:], top, y_end)
    gridlines(svg, t_sc, t_ticks[1:], top, y_end)
    gridlines(svg, a_sc, a_ticks[1:], top, y_end)
    ax = y_end + 6
    axis(svg, m_sc, m_ticks, ax, spine_top=top)
    axis(svg, t_sc, t_ticks, ax, spine_top=top)
    axis(svg, a_sc, a_ticks, ax, spine_top=top)

    def dumbbell(sc, lane_v, twin_v, cy, fmt):
        dy = 5.5 if abs(sc(lane_v) - sc(twin_v)) < 11 else 0  # pull close pairs apart vertically, keep their x
        svg.line(sc(twin_v), cy - dy, sc(lane_v), cy + dy, "slate", 1)
        svg.mark(sc(twin_v), cy - dy, "slate", hollow=True)
        svg.mark(sc(lane_v), cy + dy, "blue")
        low, high = (lane_v, twin_v) if lane_v <= twin_v else (twin_v, lane_v)
        svg.text(sc(low) - 9, cy + 4, fmt(low), "vm" if low == twin_v and lane_v != twin_v else "v", "end")
        svg.text(sc(high) + 9, cy + 4, fmt(high), "vm" if high == twin_v else "v")

    for i, r in enumerate(rows):
        cy = top + i * RH + RH / 2
        svg.text(LBL, cy + 4, r["lane"], "", "end")
        dumbbell(m_sc, med[i][0], med[i][1], cy, lambda v: f"{v:.1f}")
        dumbbell(t_sc, tot[i][0], tot[i][1], cy, lambda v: f"{v:.1f}")
        att = int(r["attempts_with_subagents"])
        if att:
            svg.line(P3, cy, a_sc(att), cy, "stem", 1)
        svg.mark(a_sc(att), cy, "blue")
        svg.text(a_sc(att) + 9, cy + 4, str(att), "v")
        svg.text(NB, cy + 4, r["both_solved"], "vm", "end")

    y = height - 10
    svg.mark(4.5, y - 3.5, "blue", r=3.4)
    svg.text(13, y, "with subagents (wave 4 or 4b lane)", "s")
    svg.mark(230, y - 3.5, "slate", hollow=True, r=3.4)
    svg.text(239, y, "baseline twin (same lane name without -par or -par2)", "s")
    return svg.render()


# ------------------------------------------------------------------------------------------------------- build

CHARTS = {
    "ctftiny-landscape": ctftiny_landscape,
    "harness-comparison": harness_comparison,
    "self-parallelisation": self_parallelisation,
}


def outputs() -> dict[str, tuple]:
    """Every file this script writes, mapped to its figure function and theme."""
    out = {}
    for name, make in CHARTS.items():
        out[f"{name}.svg"] = (make, THEMES["light"])
        out[f"{name}-dark.svg"] = (make, THEMES["dark"])
    return out


def build(out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, (make, theme) in outputs().items():
        path = out / name
        path.write_bytes(make(theme).encode("utf-8"))
        written.append(path)
    return written


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=OUT, help="output folder (default: assets/charts)")
    for p in build(ap.parse_args().out):
        print(p)


if __name__ == "__main__":
    main()
