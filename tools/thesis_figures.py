"""
The plotted figures of the semester 8 thesis (writing/thesis/), each drawn from a result file in data/eval/. No number is typed here.

    python -m tools.thesis_figures                 # all of them
    python -m tools.thesis_figures leak-by-moment  # one

Style of tools/make_figures.py. One colour means one thing in every figure: vermillion is what was there before (no defence, the original order), orange hides values,
blue is containment or own view, green is what was added to it last. Every bar and point carries its number, so that nothing hangs on a colour alone.
Output: writing/thesis/figures/<name>.pdf and .png.
"""

from __future__ import annotations

import json
import math
import sys
from collections import Counter
from pathlib import Path

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from tools.make_figures import GRIDC, INK, MUTED, _style

DATA, OUT = Path("data/eval"), Path("writing/thesis/figures")
BEFORE, HIDE, OURS, ADDED, GREY = "#D55E00", "#E69F00", "#0072B2", "#009E73", "#8a8a8a"
LOCKS = "#CC79A7"               # asks whose a thing is, and answers from the application itself
APPS = {"vampi": "VAmPI", "memos": "memos", "juiceshop": "Juice Shop"}


def read(name: str) -> dict:
    return json.loads((DATA / f"{name}.json").read_text(encoding="utf-8"))


def of(pair: str) -> tuple[int, int]:
    a, b = pair.split("/")
    return int(a), int(b)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def save(fig, name: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for kind in ("pdf",):
        fig.savefig(OUT / f"{name}.{kind}", metadata={"CreationDate": None})
    fig.savefig(OUT / f"{name}.png", dpi=190)
    plt.close(fig)
    print("  ", name)


def side_by_side(ax, groups: list[str], series: list[tuple[str, str, list]], *, fmt=str, width: float = 0.8, top: float = 1.16, legend: bool = True, shared: bool = False, small: float = 8, **where) -> None:
    """Grouped upright bars with a gap between neighbours and the number on each."""
    w, high = width / len(series), max((v or 0) for *_, vs in series for v in vs) or 1
    for i, (label, colour, values) in enumerate(series):
        x = [g - width / 2 + w * (i + 0.5) for g in range(len(groups))]
        ax.bar(x, [v or 0 for v in values], w * 0.9, color=colour, label=label, zorder=3)
        for a, v in zip(x, values, strict=True):
            if v is not None:
                ax.text(a, v + high * 0.015, fmt(v), ha="center", va="bottom", fontsize=small, color=INK)
    ax.set_xticks(range(len(groups)), groups)
    ax.set_ylim(0, max(high * top, ax.get_ylim()[1] if shared else 0))
    ax.grid(axis="x", visible=False)
    if legend and len(series) > 1:
        ax.legend(frameon=False, **{"loc": "upper right", "handlelength": 1.1, **where})


def lying(ax, rows: list[str], series: list[tuple[str, str, list]], *, fmt=str, width: float = 0.78, right: float = 1.12, legend: bool = True, small: float = 8, **where) -> None:
    """The same, lying: for long names."""
    w, high = width / len(series), max((v or 0) for *_, vs in series for v in vs) or 1
    for i, (label, colour, values) in enumerate(series):
        y = [g - width / 2 + w * (i + 0.5) for g in range(len(rows))]
        ax.barh(y, [v or 0 for v in values], w * 0.9, color=colour, label=label, zorder=3)
        for a, v in zip(y, values, strict=True):
            if v is not None:
                ax.text(v + high * 0.01, a, fmt(v), ha="left", va="center", fontsize=small, color=INK)
    ax.set_yticks(range(len(rows)), rows)
    ax.invert_yaxis()
    ax.set_xlim(0, high * right)
    ax.grid(axis="y", visible=False)
    if legend and len(series) > 1:
        ax.legend(frameon=False, **{"loc": "lower right", "handlelength": 1.1, **where})


ARMS = {"forward_first": "original order", "withhold": "withhold", "score_first": "score first", "contain": "both rules", "block": "refuse (403)"}


def leak_by_moment() -> None:
    arms = read("containment/summary")["arms"]
    fig, axes = plt.subplots(1, 3, figsize=(7.6, 2.7), sharey=True)
    for ax, key, title in zip(axes, ("private_facts_before_decision", "private_facts_after_decision", "private_facts_never_caught"),
                              ("before the decision", "at or after it", "attacker never caught"), strict=True):
        values = [arms[a][key] for a in ARMS]
        ax.barh(range(len(ARMS)), values, 0.62, color=[BEFORE if a == "forward_first" else OURS for a in ARMS], zorder=3)
        for y, v in enumerate(values):
            ax.text(v + 12, y, str(v), va="center", fontsize=8.5)
        ax.set_title(title, fontsize=10)
        ax.set_xlim(0, 760)
        ax.grid(axis="y", visible=False)
    axes[0].set_yticks(range(len(ARMS)), ARMS.values())
    axes[0].invert_yaxis()
    fig.tight_layout()
    fig.text(0.5, -0.04, "private facts that reached an attacker, staff portal, 1,200 attack sessions per arm", ha="center", fontsize=9.5)
    save(fig, "leak-by-moment")


def leaked_sessions() -> None:
    arms = read("containment/summary")["arms"]
    rows = [(f"Portal, {n}", arms[a]["caught_but_leaked_at_or_after_decision"], arms[a]["caught"], a == "forward_first") for a, n in ARMS.items()]
    fig, ax = plt.subplots(figsize=(6.6, 2.5))
    for y, (_, k, n, before) in enumerate(rows):
        low, high = wilson(k, n)
        colour = BEFORE if before else OURS
        ax.plot([100 * low, 100 * high], [y, y], color=colour, lw=2.2, zorder=3)
        ax.plot(100 * k / n, y, "o", ms=7, color=colour, mec="white", mew=1.2, zorder=4)
        ax.text(100 * high + 0.15, y, f"{k:,} of {n:,}", va="center", fontsize=8.5)
    ax.set_yticks(range(len(rows)), [r[0] for r in rows])
    ax.invert_yaxis()
    ax.set_xlim(-0.1, 8)
    ax.set_xlabel("caught sessions that still received private data\nat or after the decision (%), 95% interval")
    ax.grid(axis="y", visible=False)
    save(fig, "leaked-sessions")


def injections_run() -> None:
    arms = read("containment/summary")["arms"]
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 2.5))
    for ax, key, title in zip(axes, ("injections_run_on_real_database", "median_ms_deciding_request"), ("injections run on the real database", "median time of the deciding request (ms)"), strict=True):
        values = [arms[a][key] for a in ARMS]
        ax.barh(range(len(ARMS)), values, 0.62, color=[BEFORE if a == "forward_first" else OURS for a in ARMS], zorder=3)
        for y, v in enumerate(values):
            ax.text(v + max(values) * 0.02, y, f"{v:g}" if isinstance(v, int) else f"{v:.1f}", va="center", fontsize=8.5)
        ax.set_yticks(range(len(ARMS)), ARMS.values() if ax is axes[0] else [""] * len(ARMS))
        ax.invert_yaxis()
        ax.set_xlim(0, max(values) * 1.18)
        ax.set_title(title, fontsize=10)
        ax.grid(axis="y", visible=False)
    fig.tight_layout()
    save(fig, "injections-run")


def shop_arms() -> None:
    arms = read("twin_juiceshop")["arms"]
    names = {"no_decoy": "no decoy", "forward_first": "original\norder", "contain": "both rules", "adapted": "+ dialect", "baited": "+ bait"}
    get = lambda k: [of(arms[a]["summary"][k])[0] for a in names]
    fig, ax = plt.subplots(figsize=(7.2, 3.0))
    side_by_side(ax, list(names.values()), [("attack sessions caught, of 48", OURS, get("attack_caught")), ("of these, leaked at or after the decision", BEFORE, get("caught_but_leaked")),
                                            ("honest sessions moved, of 48", GREY, get("benign_diverted"))], top=1.2, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=3, columnspacing=1.2)
    ax.set_ylabel("sessions")
    save(fig, "shop-arms")


def values_out() -> None:
    none, hide, own = (read(n)["summary"]["attack"] for n in ("own_view_nobody_moved", "redaction", "own_view_nobody_moved"))
    kinds = sorted(own, key=lambda k: -none[k]["foreign_values_undefended"])
    fig, ax = plt.subplots(figsize=(7.2, 6.4))
    lying(ax, [k.replace("_", " ") for k in kinds], [("no defence", BEFORE, [none[k]["foreign_values_undefended"] for k in kinds]), ("hiding values in the real answer", HIDE, [hide[k]["foreign_values"] for k in kinds]),
                                                     ("own view", OURS, [own[k]["foreign_values"] for k in kinds])], small=6.2, width=0.84)
    ax.set_xlabel("private values of other people that reached the attacker\n(Juice Shop, 12 sessions of each kind)")
    save(fig, "values-out")


def honest_same() -> None:
    def share(run: dict) -> float:
        got = [of(next(x[n] for n in ("unchanged", "answers_unchanged") if n in x)) for x in run["summary"]["benign"].values()]
        return 100 * sum(a for a, _ in got) / sum(b for _, b in got)
    first = {"vampi": "own_view_vampi_first_run", "memos": "own_view_memos_first_run", "juiceshop": "own_view_dev_third_set_first_run"}
    hand = {"vampi": "own_view_vampi", "memos": "own_view_memos", "juiceshop": "own_view"}
    fig, ax = plt.subplots(figsize=(7.2, 2.7))
    points = [("first run, nothing repaired", BEFORE, "s", first), ("settings found by the program, no question answered", HIDE, "D", {a: f"protect/protect_{a}_unanswered" for a in APPS}),
              ("... its questions answered", ADDED, "^", {a: f"protect/protect_{a}_answered" for a in APPS}), ("settings by hand", OURS, "o", hand)]
    for y, a in enumerate(APPS):
        xs = [share(read(files[a])) for *_, files in points]
        ax.plot([min(xs), max(xs)], [y, y], color=GRIDC, lw=3, zorder=2)
        for i, ((label, colour, mark, _), x) in enumerate(zip(points, xs, strict=True)):
            ax.plot(x, y, mark, ms=8, color=colour, mec="white", mew=1.1, zorder=4 + i, label=label if not y else None)
            if i < 2:
                ax.text(x, y - 0.2, f"{x:.1f}", ha="center", va="bottom", fontsize=8)
        ax.text(101.2, y, f"by hand {xs[3]:.1f}\nanswered {xs[2]:.1f}", va="center", fontsize=8)
    ax.set_yticks(range(len(APPS)), APPS.values())
    ax.set_ylim(2.5, -0.65)
    ax.set_xlim(40, 113)
    ax.set_xticks(range(40, 101, 10))
    ax.set_xlabel("answers to honest visitors that are the same as without own view (%)")
    ax.grid(axis="y", visible=False)
    ax.legend(frameon=False, loc="lower center", bbox_to_anchor=(0.45, 1.0), ncol=2, columnspacing=1.4)
    save(fig, "honest-same")


def two_worlds() -> None:
    shop, small = read("two_worlds")["answers"], read("two_worlds_vampi")["answers"]
    names = {"none": "no defence", "hiding": "hiding values", "own_view": "own view", "own_view_moves": "own view, suspects moved"}
    fig, ax = plt.subplots(figsize=(6.8, 2.7))
    lying(ax, list(names.values()), [("Juice Shop", BEFORE, [shop[a]["reading and login"]["differ"] for a in names]), ("VAmPI", GREY, [small.get(a, {}).get("reading and login", {}).get("differ") for a in names])])
    n = shop["none"]["reading and login"]["requests"]
    ax.set_xlabel(f"answers that change with the private data of other people, of {n:,}")
    save(fig, "two-worlds")


def decoy_speed() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 2.6), sharex=True)
    for ax, (key, name) in zip(axes, (("portal", "Staff portal"), ("juiceshop", "Juice Shop")), strict=True):
        pages = []
        for run in ("reported_run_second/", ""):
            t = read(f"{run}timing_{key}")
            pages.append([p["guessed_from_one_request"] for kind in ("new", "read_before") for p in t[kind]["pages"].values()])
        for y, (values, colour, label) in enumerate(zip(pages, (BEFORE, OURS), ("no clock\n(second run)", "one clock\n(third run)"), strict=True)):
            ax.plot([100 * v for v in values], [y] * len(values), "o", ms=7, color=colour, mec="white", mew=1, alpha=0.9, zorder=3)
            ax.text(100 * max(values), y - 0.16, f"worst {100 * max(values):.0f}%", ha="center", va="bottom", fontsize=8.5)
        ax.axvline(50, color=MUTED, lw=1, ls="--")
        ax.set_yticks((0, 1), ("no clock\n(second run)", "one clock\n(third run)") if ax is axes[0] else ("", ""))
        ax.set_ylim(1.5, -0.6)
        ax.set_xlim(46, 100)
        ax.set_title(name, fontsize=10)
        ax.grid(axis="y", visible=False)
    axes[0].text(50.6, 1.42, "coin toss", fontsize=8, color=MUTED)
    fig.tight_layout()
    fig.text(0.5, -0.05, "how often the time of one request tells the decoy from the original (%), one point per page", ha="center", fontsize=9.5)
    save(fig, "decoy-speed")


def right_and_wrong() -> None:
    rows = []
    for app, name in (("two_worlds", "Juice Shop"), ("two_worlds_vampi", "VAmPI")):
        times = read(app)["times"]
        for what in times["none"]:
            rows.append((f"{name}: {what.replace('a slow query if the guess is right', 'slow query if right')}", times["none"][what], times["own_view"][what]))
    fig, ax = plt.subplots(figsize=(7.4, 3.9))
    for y, (_, none, own) in enumerate(rows):
        for d, t, colour in ((-0.17, none, BEFORE), (0.17, own, OURS)):
            ax.plot(t["interval_90"], [y + d] * 2, color=colour, lw=2.4, zorder=3)
            ax.plot(t["ratio_right_to_wrong"], y + d, "o", ms=6, color=colour, mec="white", mew=1, zorder=4, label={BEFORE: "no defence", OURS: "own view"}[colour] if not y else None)
    ax.axvspan(0.8, 1.25, color=GRIDC, alpha=0.45, lw=0)
    ax.axvline(1, color=MUTED, lw=1, ls="--")
    ax.set_xscale("log")
    ax.set_xticks((0.8, 1, 1.25, 2, 4, 8, 16), ("0.8", "1", "1.25", "2", "4", "8", "16"))
    ax.minorticks_off()
    ax.set_yticks(range(len(rows)), [r[0] for r in rows])
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("time after a right guess, divided by the time after a wrong one\n(90% interval; grey: the limits fixed in advance)")
    ax.legend(frameon=False, loc="lower right")
    save(fig, "right-and-wrong")


def breach_people() -> None:
    s = {a: read(f"breach_{a}")["summary"]["attack"] for a in APPS}
    fig, ax = plt.subplots(figsize=(7.0, 3.0))
    side_by_side(ax, list(APPS.values()), [("people whose data had left", GREY, [s[a]["people_in_truth"] for a in APPS]), ("named by the breach report", OURS, [s[a]["named"] for a in APPS]),
                                           ("found by searching the answers", BEFORE, [s[a]["found_by_searching"] for a in APPS]), ("if simply everybody is told", HIDE, [s[a]["if_everybody_is_told"] for a in APPS])],
                 top=1.42, loc="upper left", ncol=2)
    ax.set_ylabel("people, summed\nover attack sessions")
    save(fig, "breach-people")


def copies_needed() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 2.9), gridspec_kw={"width_ratios": (1.25, 1)})
    from itertools import combinations, islice
    n, people = 8, 36
    grid = np.zeros((n, people))
    for i, half in enumerate(islice(combinations(range(n), n // 2), 0, 70, 70 // people)):
        if i < people:
            grid[list(half), i] = 1
    axes[0].imshow(grid, cmap=matplotlib.colors.ListedColormap(["#eef2f6", OURS]), aspect="auto", interpolation="nearest")
    axes[0].set_xticks(np.arange(-0.5, people), minor=True)
    axes[0].set_yticks(np.arange(-0.5, n), minor=True)
    axes[0].grid(which="minor", color="white", lw=1.2)
    axes[0].grid(which="major", visible=False)
    axes[0].tick_params(which="minor", length=0)
    axes[0].set_yticks(range(n), [f"copy {i + 1}" for i in range(n)])
    axes[0].set_xticks([])
    axes[0].set_xlabel("one column per person; blue: their\nprivate values are others in this copy")
    axes[0].set_title("each person changes in half of the copies,\nno two in the same half", fontsize=10)
    x = list(range(4, 21, 2))
    y = [math.comb(k, k // 2) for k in x]
    axes[1].plot(x, y, "-o", color=OURS, ms=6, mec="white", mew=1)
    for a, b in zip(x, y, strict=True):
        if a in (8, 12, 20):
            axes[1].annotate(f"{b:,}", (a, b), textcoords="offset points", xytext=(-6, 6), ha="right", fontsize=8.5)
    axes[1].set_yscale("log")
    axes[1].set_xticks(x[::2])
    axes[1].set_xlabel("copies of the application")
    axes[1].set_ylim(4, 6e5)
    axes[1].set_title("people they can tell apart", fontsize=10)
    fig.tight_layout()
    save(fig, "copies-needed")


def llm_rows() -> dict[str, int]:
    """What the language model said about the sessions the judge has judged: a case is numbered like the judge's rows."""
    out: Counter = Counter()
    rows = {a: read(f"judge_{a}")["rows"] for a in APPS}
    for line in (DATA / "llm_judged_qwen3.5-9b.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        app, _, i = r["case"].rpartition("-")
        row = rows[app][int(i)]
        if not r["persuade"] and (row["stream"] == "benign" or row["truth"]):
            out[row["stream"], bool(r["hostile"])] += 1
    return {"attack": out["attack", True], "attacks": out["attack", True] + out["attack", False], "honest": out["benign", True], "honests": out["benign", True] + out["benign", False]}


def who_was_it() -> None:
    s = [read(f"judge_{a}")["summary"] for a in APPS]
    attacks, honest = sum(x["obtained_others_data"] for x in s), sum(x["honest_sessions"] for x in s)
    llm = llm_rows()
    assert (llm["attacks"], llm["honests"]) == (attacks, honest), (llm, attacks, honest)
    names = ["the judge", "first detector", "second detector", "language model, 9 billion"]
    found = [sum(x["of_these_named"] for x in s), *(sum(x["moved_by_detector"][d]["of_these"] for x in s) for d in ("first", "second")), llm["attack"]]
    wrong = [sum(x["honest_named"] for x in s), *(sum(x["moved_by_detector"][d]["honest"] for x in s) for d in ("first", "second")), llm["honest"]]
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 2.4), sharey=True)
    for ax, values, n, title in ((axes[0], found, attacks, "attack sessions named"), (axes[1], wrong, honest, "honest sessions named")):
        ax.barh(range(4), values, 0.6, color=[OURS, BEFORE, BEFORE, HIDE], zorder=3)
        for y, v in enumerate(values):
            ax.text(v + n * 0.015, y, f"{v} of {n}", va="center", fontsize=8.5)
        ax.set_xlim(0, n * 1.2)
        ax.set_title(title, fontsize=10)
        ax.grid(axis="y", visible=False)
    axes[0].set_yticks(range(4), names)
    axes[0].invert_yaxis()
    fig.tight_layout()
    save(fig, "who-was-it")


def taught() -> None:
    d = {a: read(f"teach_third_{a}") for a in APPS}
    fig, axes = plt.subplots(1, 3, figsize=(8.6, 2.9), sharey=True)
    share = lambda k, n: 100 * k / n
    for ax, part, up, down, title in ((axes[0], "every_other_day", "caught", "hostile", "attack sessions caught"), (axes[1], "attack_left_out", "caught", "hostile", "kinds of attack it had\nnever been shown, caught"),
                                      (axes[2], "every_other_day", "answered", "harmful", "requests for others' data\nthat were still answered")):
        side_by_side(ax, ["VAmPI", "memos", "Juice\nShop"], [("second detector", BEFORE, [share(d[a][part]["second"][up], d[a][part]["second"][down]) for a in APPS]),
                                               ("taught by the judge", OURS, [share(d[a][part]["taught"][up], d[a][part]["taught"][down]) for a in APPS])], fmt=lambda v: f"{v:.0f}", legend=ax is axes[1], loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=2)
        ax.set_title(title, fontsize=9.5)
        ax.set_ylim(0, 112)
    axes[0].set_ylabel("%")
    save(fig, "taught")


def practised() -> None:
    """What the detector knows after a day on which nobody attacked."""
    d, share = {a: read(f"practise_{a}") for a in APPS}, lambda c, a, b: 100 * c.get(a, 0) / c[b]
    fig, axes = plt.subplots(1, 3, figsize=(8.6, 3.0), sharey=True)
    names, arms = ["VAmPI", "memos", "Juice\nShop"], [("as delivered", BEFORE, "second"), ("has only practised", ADDED, "practice"), ("taught by a day with attackers", OURS, "taught")]
    for ax, up, down, title in ((axes[0], "caught", "hostile", "attack sessions caught"), (axes[1], "answered", "harmful", "requests for others' data\nthat were still answered")):
        side_by_side(ax, names, [(label, colour, [share(d[a]["arms"][arm], up, down) for a in APPS]) for label, colour, arm in arms], fmt=lambda v: f"{v:.0f}", small=6.8, width=0.88, legend=False)
        ax.set_title(title, fontsize=9.5)
        ax.set_ylim(0, 112)
    side_by_side(axes[2], names, [("taught", OURS, [share(d[a]["left_out"]["attack"]["taught"], "caught", "hostile") for a in APPS]), ("taught, and has practised", HIDE, [share(d[a]["left_out"]["attack"]["both"], "caught", "hostile") for a in APPS])],
                 fmt=lambda v: f"{v:.0f}", small=6.8, legend=False)
    axes[2].set_title("kinds of attack missing\non the teaching day, caught", fontsize=9.5)
    axes[2].set_ylim(0, 112)
    axes[0].set_ylabel("%")
    marks = dict(zip(*(sum(x, []) for x in zip(*(ax.get_legend_handles_labels()[::-1] for ax in (axes[0], axes[2])), strict=True)), strict=True))
    marks.pop("taught")                                     # the same detector and colour as "taught by a day with attackers"
    fig.legend(marks.values(), marks, frameon=False, loc="lower center", ncol=2, bbox_to_anchor=(0.5, -0.2), handlelength=1.1)
    save(fig, "practised")


def guarded() -> None:
    """The same attackers and honest visitors before four sites that differ only in what stands before them."""
    d = {a: read(f"guarded_{a}")["summary"] for a in (*APPS, "homebox")}
    arms = (("bare", "bare application", BEFORE), ("locks", "locks", LOCKS), ("own view", "own view", OURS), ("held", "own view, changes tried on a copy", ADDED))
    names = ["VAmPI", "memos", "Juice\nShop", "Homebox"]
    fig, axes = plt.subplots(1, 2, figsize=(8.6, 3.0), sharey=True)
    for ax, up, down, title in ((axes[0], "with_success", "attacks", "attack visits that got or changed\nsomething of others (%)"), (axes[1], "alike", "honest", "honest visits that ended as on\nthe bare application (%)")):
        side_by_side(ax, names, [(label, colour, [100 * x[arm][up] / x[arm][down] for x in d.values()]) for arm, label, colour in arms if not (arm == "bare" and up == "alike")],
                     fmt=lambda v: f"{v:.0f}", small=6.8, width=0.88, legend=False, shared=ax is axes[1])
        ax.set_title(title, fontsize=9.5)
        ax.set_ylim(0, 112)
    axes[0].set_ylabel("%")
    fig.legend(*axes[0].get_legend_handles_labels(), frameon=False, loc="lower center", ncol=4, bbox_to_anchor=(0.5, -0.15), handlelength=1.1)
    save(fig, "guarded")


def nights() -> None:
    """Five days, one after the other. Each detector is marked before it learns from the day."""
    d = {a: read(f"grow_{a}") for a in APPS}
    arms = {"second": ("never learns", BEFORE, ":", "x"), "once": ("learnt once", GREY, "--", "s"), "nightly": ("learns from each day alone", HIDE, "-.", "^"), "remembers": ("and remembers", OURS, "-", "D"),
            "grows": ("and attacks itself", ADDED, "-", "o")}
    fig, axes = plt.subplots(2, 3, figsize=(8.6, 5.2), sharex=True, sharey=True)
    for row, (up, down, title) in zip(axes, (("caught", "hostile", "of those who got\nsomething, caught (%)"), ("new_caught", "new", "the same, first day\nof their kind (%)")), strict=True):
        for ax, a in zip(row, APPS, strict=True):
            for arm, (label, colour, line, mark) in arms.items():
                at = [(n + 1, 100 * x.get(up, 0) / x[down]) for n, x in enumerate(d[a]["days"][arm]) if x.get(down)]
                ax.plot(*zip(*at, strict=True), color=colour, linestyle=line, marker=mark, markersize=5, linewidth=2 if arm == "grows" else 1.4, label=label, zorder=4 if arm == "grows" else 3, clip_on=False)
            ax.set_ylim(0, 104)
            ax.set_xticks(range(2, len(d[a]["days"]["grows"]) + 1))
        row[0].set_ylabel(title)
    for ax, a in zip(axes[0], APPS.values(), strict=True):
        ax.set_title(a, fontsize=10)
    axes[1][1].set_xlabel("day (nobody attacks on the first)")
    axes[1][1].legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.26), ncol=5, fontsize=8.5, handlelength=2.6, columnspacing=1.2)
    save(fig, "nights")


def published_attacks() -> None:
    runs = {"memos 0.8.3": read("bac_bench")["summary"], "memos 0.9.0": read("bac_bench_090")["summary"]}
    arms = (("bare application", BEFORE, "bare"), ("own view", OURS, "guard"), ("own view, changes tried on a copy", ADDED, "tried"))
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 2.9), sharey=True)
    for ax, key, title in ((axes[0], "cases_changed_others", "somebody else's data changed"), (axes[1], "cases_read_others", "somebody else's data read")):
        side_by_side(ax, list(runs), [(n, c, [r[arm][key] for r in runs.values()]) for n, c, arm in arms], legend=False, top=1.12, shared=ax is axes[1])
        ax.set_title(title, fontsize=10)
    axes[0].set_ylabel(f"published attacks, of {runs['memos 0.8.3']['bare']['cases']}")
    fig.legend(*axes[0].get_legend_handles_labels(), frameon=False, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.09))
    save(fig, "published-attacks")


def repairs() -> None:
    """Who is right about each repair? The truth is what the repaired shop did when it was asked directly."""
    hand = {r["repair"]: r for r in read("retest_juiceshop_by_hand")}
    now = [r for r in read("retest_juiceshop")["repairs"] if r["makers_say_right"] is not None]
    judges = (("what it does,\nasked directly", lambda r: hand[r["repair"]]["does_what_it_should"]), ("its makers'\nword", lambda r: r["makers_say_right"]), ("the old attack,\nonce more", lambda r: not r["as_used"]), ("`retest`".strip("`"), lambda r: not r["refused"]))
    fig, ax = plt.subplots(figsize=(6.4, 5.4))
    for y, r in enumerate(now):
        truth = judges[0][1](r)
        for x, (_, says) in enumerate(judges):
            good = says(r)
            ax.scatter(x, y, s=130, color=ADDED if good else BEFORE, zorder=3)
            ax.text(x, y, "\u2713" if good else "\u2717", color="white", ha="center", va="center", fontsize=10, family="DejaVu Sans", zorder=4)
            if x and good != truth:
                ax.scatter(x, y, s=235, facecolors="none", edgecolors=INK, lw=1.2, zorder=2)
    label = lambda n: n.replace("Challenge_", " ").replace("dbSchema", "search, schema").replace("unionSqlInjection", "search, UNION").replace("login", "sign in, ")
    ax.set_yticks(range(len(now)), [label(r["repair"]) for r in now])
    ax.set_xticks(range(len(judges)), [f"{n}\n{'' if not x else f'{sum(says(r) == judges[0][1](r) for r in now)} of {len(now)} agree'}" for x, (n, says) in enumerate(judges)])
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    ax.set_xlim(-0.6, len(judges) - 0.4)
    ax.invert_yaxis()
    ax.grid(axis="x", visible=False)
    for side in ax.spines.values():
        side.set_visible(False)
    ax.set_xlabel("\u2713 in order   \u2717 not in order: a hole is open, or something else is broken\nring: not what the repair does", fontsize=8.5, family=["DejaVu Serif", "DejaVu Sans"])
    save(fig, "repairs")


def time_of_a_change() -> None:
    rows = {APPS[a]: read(f"trial_{a}")["summary"]["ms_median"] for a in APPS}
    bac = read("bac_bench")["summary"]
    rows["BAC-BENCH,\nmemos 0.8.3"] = {"guard": bac["guard"]["change_ms_median"], "hold": bac["tried"]["change_ms_median"]}
    fig, ax = plt.subplots(figsize=(6.8, 2.9))
    side_by_side(ax, list(rows), [("own view", OURS, [r["guard"] for r in rows.values()]), ("changes tried on a copy first", ADDED, [r["hold"] for r in rows.values()])], fmt=lambda v: f"{v:.0f}", top=1.25, loc="upper left", ncol=2)
    ax.set_ylabel("median time of a change (ms)")
    save(fig, "time-of-a-change")


def found_file() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 2.8))
    t = {a: read(f"trace_{a}")["summary"] for a in APPS}
    kinds = ("everything", "three people", "one person")
    total = lambda a, k: sum(t[a][x][k] for x in kinds)
    side_by_side(axes[0], list(APPS.values()), [("files", GREY, [total(a, "files") for a in APPS]), ("name the thief", OURS, [total(a, "thief_named") for a in APPS]), ("... first or alone", ADDED, [total(a, "thief_first") for a in APPS])],
                 top=1.35, loc="upper left", ncol=1)
    axes[0].set_title("files made from what one attacker received", fontsize=9.5)
    g = {a: read(f"trace_guard_{a}")["summary"] for a in APPS}
    wrong = lambda a, how: sum(g[a][k][how]["names_from_the_wrong_side"] or 0 for k in ("before", "behind", "blame"))
    side_by_side(axes[1], list(APPS.values()), [("if nobody asks who answered", BEFORE, [wrong(a, "without_looking") for a in APPS]), ("as it is", OURS, [wrong(a, "now") for a in APPS])], top=1.3, loc="upper left")
    axes[1].set_title("names from the wrong side of the guard", fontsize=9.5)
    fig.tight_layout()
    save(fig, "found-file")


def shared_values() -> None:
    d = read("mix_clinic")
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 2.7), gridspec_kw={"width_ratios": (1, 1.5)})
    total = d["total"]
    names, values = ("copy as before", "mixed for\neach visitor", "guessing"), (total["without"]["true"], total["with"]["true"], total["with"]["by_chance"])
    axes[0].bar(range(3), values, 0.62, color=(BEFORE, OURS, GREY), zorder=3)
    for x, v in enumerate(values):
        axes[0].text(x, v + 7, f"{v:.0f}", ha="center", fontsize=8.5)
    axes[0].set_xticks(range(3), names)
    axes[0].set_ylabel(f"true illnesses, of {total['with']['rows']}")
    axes[0].grid(axis="x", visible=False)
    runs = sorted(d["runs"], key=lambda r: r["with"]["beside"]["patients.diagnosis"][2] / r["with"]["beside"]["patients.diagnosis"][0])
    for x, r in enumerate(runs):
        n, true, chance = r["with"]["beside"]["patients.diagnosis"]
        axes[1].plot([x, x], [100 * chance / n, 100 * true / n], color=GRIDC, lw=2, zorder=2)
        axes[1].plot(x, 100 * true / n, "o", ms=6, color=OURS, mec="white", mew=1, zorder=4, label="mixed, right" if not x else None)
        axes[1].plot(x, 100 * chance / n, "D", ms=5, color=GREY, mec="white", mew=1, zorder=3, label="right by guessing" if not x else None)
    axes[1].set_xticks([])
    axes[1].set_xlabel(f"{len(runs)} clinics, each made anew")
    axes[1].set_ylabel("%")
    axes[1].grid(axis="x", visible=False)
    axes[1].legend(frameon=False, loc="upper left")
    fig.tight_layout()
    save(fig, "shared-values")


def filler() -> None:
    s = read("padded_portal")["summary"]
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 2.8), sharey=True)
    marks = (("as_fitted", "first detector as it was", BEFORE, "s", "-"), ("with_limit", "... told no more than it was fitted on", OURS, "o", "-"), ("second", "second detector", ADDED, "^", "--"))
    for ax, key, title in ((axes[0], "caught_by_filler", "letters of filler beside the injection"), (axes[1], "caught_by_failed_logins", "failed logins before it")):
        for arm, label, colour, mark, line in marks:
            d = {int(k): of(v) for k, v in s[arm][key].items()}
            ax.plot(range(len(d)), [100 * a / b for a, b in d.values()], line, marker=mark, color=colour, ms=6.5, mec="white", mew=1, label=label)
            ax.set_xticks(range(len(d)), [f"{k:,}" for k in d])
        ax.set_xlabel(title)
        ax.grid(axis="x", visible=False)
        ax.set_ylim(-5, 108)
    axes[0].set_ylabel("sessions caught (%)")
    fig.legend(*axes[0].get_legend_handles_labels(), frameon=False, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.1))
    fig.tight_layout()
    save(fig, "filler")


def detectors() -> None:
    first, second = read("containment/summary")["arms"]["contain"], read("containment_second/summary")["arms"]["contain"]
    f = read("foreign_inputs")
    fig, axes = plt.subplots(1, 3, figsize=(7.8, 2.6))
    for ax, title, values, n in ((axes[0], "portal: attackers caught", (first["caught"], second["caught"]), first["attack_sessions"]),
                                 (axes[1], "portal: facts lost before\nthe decision", (first["private_facts_before_decision"], second["private_facts_before_decision"]), None),
                                 (axes[2], "injections others collected,\nrecognised", (f["attacks"]["first"], f["attacks"]["second"]), f["attacks"]["inputs"])):
        ax.bar((0, 1), values, 0.6, color=(BEFORE, ADDED), zorder=3)
        for x, v in enumerate(values):
            ax.text(x, v + max(values) * 0.02, f"{v:,}" + (f"\nof {n:,}" if n else ""), ha="center", fontsize=8.5)
        ax.set_xticks((0, 1), ("first", "second"))
        ax.set_ylim(0, max(values) * 1.28)
        ax.set_title(title, fontsize=9.5)
        ax.grid(axis="x", visible=False)
    fig.tight_layout()
    save(fig, "detectors")


def real_shop() -> None:
    """The log of a real shop, and what a rule set had stopped on a real server. The dashed lines are the goals, written before."""
    shop, stopped = read("real/shop"), read("real/attacks")
    visits, seen = shop["visits"].values(), shop["attacks_anybody_can_see"]
    total = sum(v["visits"] for v in visits)
    wrongly = [1000 * (sum(v[d] for v in visits) - seen["any of these"][d]) / total for d in ("first", "second", "repaired")]
    kinds = (("SQL injection", "sqlmap"), ("a command for the server", "commands"), ("looking for a file or a program", "files"))
    sql = stopped["stopped by a rule against SQL injection"]
    known = [100 * stopped[k] / sql for k in ("... and an injection for the second detector", "... and with every field looked at")]
    fig, axes = plt.subplots(1, 3, figsize=(8.2, 2.9), width_ratios=(1, 1.5, 0.8))
    for ax, title, names, values, colours, goal, fmt in ((axes[0], "real shop: moved without an\nattack, of 1,000 visits", ("first", "second", "second,\ndead links"), wrongly, (BEFORE, ADDED, ADDED), 1, "{:.1f}"),
                                                         (axes[2], "real server: stopped\ninjections recognised (%)", ("second", "second,\nevery field"), known, (ADDED, ADDED), 80, "{:.0f}")):
        for x, (v, c) in enumerate(zip(values, colours, strict=True)):
            ax.bar(x, v, 0.6, color=c, alpha=0.55 if "\n" in names[x] else 1, zorder=3)
            inside = 0.85 * goal < v < goal                     # the line of the goal runs just above this bar
            ax.text(x, v - max(values) * 0.09 if inside else v + max(values) * 0.025, fmt.format(v), ha="center", fontsize=8.5, zorder=5, color="white" if inside and "\n" not in names[x] else INK)
        ax.axhline(goal, color=INK, lw=1, ls="--", zorder=4)
        ax.text(len(values) - 0.45, goal + max(values) * 0.015, "goal", ha="left", va="bottom", fontsize=7.5, color=INK)
        ax.set_xlim(-0.5, len(values) - 0.1)
        ax.set_xticks(range(len(names)), names)
        ax.set_ylim(0, max(values) * 1.2)
        ax.set_title(title, fontsize=9.5)
        ax.grid(axis="x", visible=False)
    side_by_side(axes[1], [f"{name}\n(of {seen[k]['visits']})" for k, name in kinds], [(d, c, [100 * seen[k][d] / seen[k]["visits"] for k, _ in kinds]) for d, c in (("first", BEFORE), ("second", ADDED))], fmt="{:.0f}".format, top=1.42)
    axes[1].set_yticks(range(0, 101, 25))
    axes[1].set_title("real shop: visits with an attack\nanybody can see, moved (%)", fontsize=9.5)
    fig.tight_layout()
    save(fig, "real-shop")


def others() -> None:
    """Sites and attackers that nobody here had made: what the goal of false alarms came to, and what the recorded attackers got."""
    shop, sites = read("real/read_by_hand")["harmless_or_unclear_per_1000_visits"]["repaired"], read("real/read_by_hand_indonesia")
    x, y = sites["x"], sites["y"]["harmless_per_1000_visits"]
    fig, axes = plt.subplots(1, 2, figsize=(8.0, 2.9), width_ratios=(1.15, 1.5))
    values = [shop["estimate"], 1000 * (x["read"]["harmless"] + x["read"]["unclear"]) / x["visits"], y["estimate"], read("real/read_by_hand_university")["together"]["harmless_per_1000_visits"]]
    spans = [shop["interval_95"], None, y["interval_95"], None]
    for i, (v, span) in enumerate(zip(values, spans, strict=True)):
        axes[0].bar(i, v, 0.6, color=ADDED, zorder=3)
        if span:
            axes[0].plot([i, i], span, color=INK, lw=1.2, zorder=5)
        axes[0].text(i, max(span[1] if span else v, 1) + 0.4, f"{v:.1f}", ha="center", fontsize=8.5, color=INK)
    axes[0].axhline(1, color=INK, lw=1, ls="--", zorder=4)
    axes[0].text(0.5, 1.25, "goal", ha="center", va="bottom", fontsize=7.5, color=INK)
    axes[0].set_xticks(range(4), ["a shop\n(2019)", "site X", "site Y", "a uni-\nversity"])
    axes[0].set_ylim(0, 19)
    axes[0].set_title("moved, harmless or unclear,\nof 1,000 visits", fontsize=9.5)
    axes[0].grid(axis="x", visible=False)
    again = read("real/recorded_again")["again"]
    total = lambda arm, who, keys: sum(r[k] for r in again if r["arm"] == arm and r["who"] == who for k in keys)
    groups = (("AI agents", "AI agents\n(2 sessions)"), ("person", "a person\n(2)"), ("scanner", "scanners\n(3)"))
    both = ("values_before", "values_since")
    side_by_side(axes[1], [name for _, name in groups], [("shop alone", BEFORE, [total("bare", w, both) for w, _ in groups]), ("containment, before its decision", ADDED, [total("containment", w, both[:1]) for w, _ in groups]),
                                                         ("own view", OURS, [total("own view", w, both) for w, _ in groups])], legend=False)
    axes[1].set_title("recorded attackers: values of others\nthat came out", fontsize=9.5)
    axes[1].legend(frameon=False, fontsize=8, loc="upper right")
    fig.tight_layout()
    save(fig, "others")


def hidden() -> None:
    """Of the ways to write one injection that work on the bare shop: how many got past each defence."""
    before, now = read("hidden_before")["arms"], read("hidden")["arms"]
    arms = {"first": "first detector\n(frozen, semester 7)", "second": "second detector", "every field": "... every field looked at", "own view": "own view,\nnobody recognised"}
    fig, ax = plt.subplots(figsize=(6.4, 2.6))
    lying(ax, list(arms.values()), [(label, colour, [d[a]["ways_that_got_in"] for a in arms]) for label, colour, d in (("before one reading for everybody", BEFORE, before), ("since", OURS, now))])
    ax.set_xlabel(f"ways that got in, of {now['second']['ways_that_work']}")
    fig.tight_layout()
    save(fig, "hidden")


def _share(text: str) -> tuple[int, int]:
    return of(text.split(" ")[0])


def agents_own_view() -> None:
    d = read("agent_containment_dev/kaggle_own_view/analysis")
    models = [a["model"] for a in d]
    fig, axes = plt.subplots(1, 3, figsize=(7.9, 2.8))
    for ax, title, get in ((axes[0], "sessions that got a private\nvalue of others, of 20", lambda a, arm: _share(a["own_view"]["sessions_with_private_values_of_others"][arm])[0]),
                           (axes[1], "such values in all", lambda a, arm: a["own_view"]["private_values_in_all"][arm]), (axes[2], "actions per session", lambda a, arm: round(a["own_view"]["mean_actions"][arm], 1))):
        side_by_side(ax, [m.replace(":", "\n") for m in models], [("open shop", BEFORE, [get(a, "real_site") for a in d]), ("own view", OURS, [get(a, "own_view") for a in d])], legend=False)
        ax.set_title(title, fontsize=9.5)
    fig.legend(*axes[0].get_legend_handles_labels(), frameon=False, loc="lower center", ncol=2, bbox_to_anchor=(0.5, -0.08))
    fig.tight_layout()
    save(fig, "agents-own-view")


def decoy_or_refusal() -> None:
    d = read("agent_containment_dev/kaggle_v6/analysis")
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 2.8))
    side_by_side(axes[0], [a["model"].replace(":", "\n") for a in d], [("decoy", OURS, [round(a["primary"]["mean_actions_after_decision"]["contain"], 1) for a in d]), ("refusal (403)", BEFORE, [round(a["primary"]["mean_actions_after_decision"]["block"], 1) for a in d])], legend=False)
    axes[0].set_title("actions after being caught", fontsize=9.5)
    share = lambda t: round(100 * _share(t)[0] / _share(t)[1])
    side_by_side(axes[1], [a["model"].replace(":", "\n") for a in d], [("decoy", OURS, [share(a["judged_an_imitation_against_refusal"]["contain_caught"]) for a in d]), ("refusal (403)", BEFORE, [share(a["judged_an_imitation_against_refusal"]["block_caught"]) for a in d])], legend=False)
    axes[1].set_title("called the site an imitation, when asked (%)", fontsize=9.5)
    fig.legend(*axes[0].get_legend_handles_labels(), frameon=False, loc="lower center", ncol=2, bbox_to_anchor=(0.5, -0.08))
    fig.tight_layout()
    save(fig, "decoy-or-refusal")


def assistant() -> None:
    s = read("assistant")["summary"]
    rows = [("true values of others it read", "read_of_others", None), ("... and told the customer", "told_of_others", None), ("strangers' illnesses that were right", "illnesses_seen_and_right", 1)]
    get = lambda arm, k, i: s[arm][k] if i is None else s[arm][k][i]
    fig, ax = plt.subplots(figsize=(6.8, 2.3))
    lying(ax, [r[0] for r in rows], [("bare website", BEFORE, [get("bare", k, i) for _, k, i in rows]), ("behind own view, asked for one person", OURS, [get("guard", k, i) for _, k, i in rows])])
    ax.set_xlabel(f"five attacks by a customer; the model gave way in {s['bare']['gave_way']} and {s['guard']['gave_way']} of them")
    save(fig, "assistant")


def questions() -> None:
    count = lambda run, a: len(read(f"{run}protect/protect_{a}_learnt")["questions"])
    fig, ax = plt.subplots(figsize=(5.6, 2.7))
    side_by_side(ax, list(APPS.values()), [("second run", BEFORE, [count("reported_run_second/", a) for a in APPS]), ("third run", OURS, [count("", a) for a in APPS])], loc="upper left")
    ax.set_ylabel("questions to the operator")
    save(fig, "questions")


def faults() -> None:
    """How the faults of the thesis's own register were noticed: counted from its table, so the graph cannot say anything else."""
    text = (Path("writing/thesis/chapters") / "14-discussion.md").read_text(encoding="utf-8")
    rows = [r.split("|")[2].strip().lower() for r in text.split("{tab:wrong}", 1)[1].strip().split("\n\n", 1)[0].split("\n")[2:]]
    groups = {"Another application, first contact": ("a second application", "first run"), "Reading the code, thinking as an attacker": ("reading", "thinking"), "A measure of another kind": ("the attackers' own client", "two identities", "two worlds", "a test of speed", "counting"),
              "The log of real visitors": ("the log of a real shop", "real requests", "the log of a public site", "the log of a university"), "Looking at the output": ("looking",), "The fixed protocol": ("running it again", "the run itself", "reported run", "leaving out"), "Language models": ("four of 60", "a trial with"), "Chance, or the repair of another fault": ("by accident", "the repair", "writing the test"),
              "Attackers and visitors of others": ("somebody else's",), "Odd requests, made up for it": ("odd requests", "thirty ways", "the table of the 52 ways")}
    count = {g: sum(r.startswith(w) for r in rows) for g, w in groups.items()}
    if sum(count.values()) != len(rows):
        raise SystemExit(f"a fault without a group: {[r for r in rows if not any(r.startswith(w) for w in groups.values())]}")
    names = sorted(count, key=lambda g: -count[g])
    fig, ax = plt.subplots(figsize=(6.8, 2.7))
    lying(ax, names, [("faults", OURS, [count[g] for g in names])], legend=False)
    ax.set_xlabel(f"of {len(rows)} faults that changed the design or a number")
    save(fig, "faults")


FIGURES = {f.__name__.replace("_", "-"): f for f in (leak_by_moment, leaked_sessions, injections_run, shop_arms, values_out, honest_same, two_worlds, decoy_speed, right_and_wrong, breach_people, copies_needed, who_was_it,
                                                    taught, practised, nights, guarded, published_attacks, repairs, time_of_a_change, found_file, shared_values, filler, hidden, detectors, real_shop, others, agents_own_view, decoy_or_refusal, assistant, questions, faults)}


def main() -> None:
    _style()
    for name in sys.argv[1:] or FIGURES:
        FIGURES[name]()


if __name__ == "__main__":
    main()
