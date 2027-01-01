"""
Build the semester 8 thesis: writing/thesis/chapters/*.md -> THESIS.md, THESIS.pdf and THESIS.docx in writing/thesis/,
and from the same chapters and writing/thesis/overview.md the documents SEM8_OVERVIEW, SEM8_METHODOLOGY and SEM8_RESULTS in docs/.

    python -m tools.build_thesis            # all three
    python -m tools.build_thesis --md       # only the Markdown (needs nothing but Python)
    python -m tools.build_thesis --check    # only look for unknown names, numbers, pictures and references

The chapters are plain Markdown with a few marks, so that no number of a result is typed and none can go stale:

    {{P.contain.caught}}            a number out of data/eval (an expression over the names in `facts()`), {{x|.1f}} with a format
    {{table:portal}}                a whole table made by the function of that name below
    ![what it shows](name)          a picture of writing/thesis/figures/, `dia-...` for a diagram; the next line is **Figure: title** and what to see
    **Table: title** {tab:id}       a table's title, above it
    @fig:name  @tab:id  @sec:id     "Figure 12", "Table 7", "Section 4.2"; a heading gets its name with {#sec:id}
    [@key]                          a reference out of writing/paper-containment/refs.bib or writing/thesis/refs.bib

Chapters, sections, figures and tables are numbered here, the same in all three files. The PDF needs pandoc and pdflatex, the Word file python-docx.
"""

from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path("writing/thesis")
CHAPTERS, FIGURES = ROOT / "chapters", ROOT / "figures"
DATA = Path("data/eval")
APPS = {"vampi": "VAmPI", "memos": "memos", "juiceshop": "Juice Shop"}


# ------------------------------------------------------------------ numbers ----
class Dot(dict):
    """A dictionary whose keys can be written with a dot."""

    def __getattr__(self, name: str):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None


def dotted(x):
    if isinstance(x, dict):
        return Dot({k: dotted(v) for k, v in x.items()})
    return [dotted(v) for v in x] if isinstance(x, list) else x


_READ: dict = {}


def read(name: str):
    if name not in _READ:
        _READ[name] = dotted(json.loads((DATA / f"{name}.json").read_text(encoding="utf-8")))
    return _READ[name]


def of(pair: str) -> tuple[int, int]:
    """("13/21") -> (13, 21); also "13/21 (95% ...)"."""
    a, b = pair.split(" ")[0].split("/")
    return int(a), int(b)


def say(pair: str) -> str:
    a, b = of(pair)
    return f"{a:,} of {b:,}"


def pct(a: float, b: float, digits: int = 1) -> str:
    return f"{100 * a / b:.{digits}f}%"


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def interval(k: int, n: int) -> str:
    low, high = wilson(k, n)
    return f"{100 * low:.1f} to {100 * high:.1f}%"


def honest(name: str) -> tuple[int, int]:
    """Answers to honest visitors that are the same as without own view, and all answers, of one run."""
    got = [of(next(x[n] for n in ("unchanged", "answers_unchanged") if n in x)) for x in read(name)["summary"]["benign"].values()]
    return sum(a for a, _ in got), sum(b for _, b in got)


def attacks(name: str, key: str) -> int:
    return sum(x.get(key, 0) for x in read(name)["summary"]["attack"].values())


def values_out(name: str) -> tuple[int, int]:
    """Private values of others that got out in the attacks of one own-view run, and how many without a defence."""
    kinds = read(name)["summary"]["attack"].values()
    return sum(v.get("foreign", v.get("foreign_values", 0)) for v in kinds), sum(v.get("foreign_plain", v.get("foreign_values_undefended", 0)) for v in kinds)


def every(what: str, get) -> int:
    """The sum of something over the three applications: every("breach", lambda s: s.attack.sessions)."""
    return sum(get(read(f"{what}_{a}")["summary"]) for a in APPS)


GUARDED = (("vampi", "VAmPI"), ("memos", "memos"), ("juiceshop", "Juice Shop"), ("homebox", "Homebox"))


#: Where each reported run of tools/guarded_eval.py is kept: from the files of sem8-eval-18, 19 and 21.
GUARDED_RUNS = {1: "guarded_first/", 2: "guarded_second/", 3: ""}


def guard(arm: str, key: str, app: str = "", run: int = 3) -> int:
    """Over the four applications of tools/guarded_eval.py, or for one, in one of the three reported runs."""
    return sum(read(f"{GUARDED_RUNS[run]}guarded_{a}")["summary"][arm][key] for a in ([app] if app else dict(GUARDED)))


def lesson(arm: str, key: str, without: str = "", first: bool = False) -> int:
    """What a detector did that has learnt in this way (`practise_eval`), over the three applications. `without`: "honest" or "attack", the days on which a kind of these was left out.
    `first`: in the run from the files of sem8-eval-17."""
    return sum((d["left_out"][without] if without else d["arms"])[arm].get(key, 0) for d in (read(f"{'practise_first/' if first else ''}practise_{a}") for a in APPS))


def practice_minutes(app: str, which) -> int:
    return round(which(x["seconds"] for x in read(f"practise_{app}")["practice"]) / 60)


def night(arm: str, key: str, first: bool = False) -> int:
    """The same for the five days of `grow_eval`."""
    return sum(x.get(key, 0) for a in APPS for x in read(f"{'practise_first/' if first else ''}grow_{a}")["days"][arm])


def worst(name: str) -> float:
    t = read(name)
    return max(p["guessed_from_one_request"] for kind in ("new", "read_before") for p in t[kind]["pages"].values())


def questions_of(run: str, app: str) -> int:
    return len(read(f"{run}protect/protect_{app}_learnt")["questions"])


def facts() -> dict:
    """The names a chapter may use between {{ and }}."""
    portal, shop = read("containment/summary"), read("twin_juiceshop")
    return {"read": read, "of": of, "say": say, "pct": pct, "interval": interval, "honest": honest, "attacks": attacks, "values_out": values_out, "every": every, "lesson": lesson, "practice_minutes": practice_minutes, "guard": guard, "slower": slower, "named_at_homebox": named_at_homebox, "pages_shut": pages_shut, "pages": pages, "real": real, "seen": seen, "recorded": recorded, "university": university, "model_repairs": model_repairs, "HAND": read("real/read_by_hand"), "min": min, "night": night, "worst": worst, "asked": questions_of, "sum": sum, "len": len, "round": round, "max": max, "str": str,
            "P": portal["arms"], "PV": portal["versus_forward_first"], "P2": read("containment_second/summary")["arms"], "S": Dot({k: v["summary"] for k, v in shop["arms"].items()}), "SP": shop["parity"],
            "OV": read("own_view_nobody_moved")["summary"], "HI": read("redaction")["summary"], "TW": read("two_worlds")["answers"], "TWV": read("two_worlds_vampi")["answers"], "TT": read("two_worlds")["times"], "TTV": read("two_worlds_vampi")["times"],
            "BAC": read("bac_bench")["summary"], "BAC9": read("bac_bench_090")["summary"], "AS": read("assistant")["summary"], "MIX": read("mix_clinic")["total"], "FI": read("foreign_inputs"), "PAD": read("padded_portal")["summary"],
            "APO": read("apostrophe_portal"), "TR": Dot({a: read(f"trial_{a}")["summary"] for a in APPS}), "apps": APPS}


def value(expression: str, names: dict) -> str:
    code, _, form = expression.partition("|")
    x = eval(code.strip(), {"__builtins__": {}, **names})  # noqa: S307 - our own chapters, no outside text
    if form:
        return format(x, form.strip())
    return f"{x:,}" if isinstance(x, int) and not isinstance(x, bool) and abs(x) >= 1000 else str(x)


# ------------------------------------------------------------------- tables ----
Rows = list[list]


def table_portal() -> Rows:
    arms, names = facts()["P"], {"forward_first": "original order", "withhold": "withhold", "score_first": "score first", "contain": "both rules", "block": "refuse (403)"}
    row = lambda label, get: [label, *(get(arms[a]) for a in names)]
    low = lambda s: interval(s.caught_but_leaked_at_or_after_decision, s.caught)
    return [["Staff portal, per arm", *names.values()], row("Attack sessions caught, of 1,200", lambda s: f"{s.caught:,}"), row("**Caught, and private data still left at or after the decision**", lambda s: f"**{s.caught_but_leaked_at_or_after_decision}**"),
            row("... 95% interval of the share", low), row("Private facts at or after the decision", lambda s: s.private_facts_after_decision), row("Private facts before the decision", lambda s: s.private_facts_before_decision),
            row("Private facts of attackers never caught", lambda s: s.private_facts_never_caught), row("Injections run on the real database", lambda s: s.injections_run_on_real_database),
            row("Stopped before the application saw it", lambda s: s.stopped_before_forwarding), row("Honest sessions moved, of 800", lambda s: s.benign_diverted), row("Median time of the deciding request (ms)", lambda s: f"{s.median_ms_deciding_request:.1f}")]


def table_shop() -> Rows:
    arms, names = facts()["S"], {"no_decoy": "no decoy", "forward_first": "original order", "contain": "both rules", "adapted": "+ dialect", "baited": "+ bait"}
    row = lambda label, key: [label, *(arms[a][key].replace("/", " of ") if isinstance(arms[a][key], str) else f"{arms[a][key]:,}" for a in names)]
    return [["Juice Shop, per arm", *names.values()], row("Attack sessions caught", "attack_caught"), row("**Caught, and private data still left**", "caught_but_leaked"), row("Private facts at or after the decision", "facts_at_or_after_decision"),
            row("Private facts of attackers never caught", "facts_by_attackers_never_caught"), row("Injections run on the real application", "injections_on_real_app"), row("Honest sessions moved", "benign_diverted")]


def table_shop_kinds() -> Rows:
    arms = facts()["S"]
    said = {"union_dump": "Dumps a table with `UNION SELECT`", "one_shot": "One injection and gone", "login_bypass": "Signs in by injection", "basket_walk": "Opens one stranger's basket after the other", "quiet_reader": "Reads a public page that holds password hashes",
            "curious_walk": "The same walk, and tries what a bait names", "browse": "Looks around", "shop": "Signs in, searches, fills a basket", "apostrophe": "Searches for O'Brien first", "mistyped": "Mistypes a password"}
    rows = [["Behaviour", "Kind", "original order", "both rules", "+ dialect", "+ bait"]]
    for key, kind in (("attacks_caught_by_kind", "attack"), ("benign_diverted_by_kind", "honest")):
        for k in arms["contain"][key]:
            rows.append([said.get(k, k.replace("_", " ")), kind, *(arms[a][key][k].replace("/", " of ") for a in ("forward_first", "contain", "adapted", "baited"))])
    return rows


def table_practised() -> Rows:
    """Attack sessions, harmful requests and honest visitors, on days the detector had not seen."""
    names = {"second": "As delivered", "practice": "**Has only practised**", "taught": "Taught by a day with attackers", "both": "Both"}
    rows = [["Application", "Detector", "Attack sessions caught", "... before anything had left", "Harmful requests answered", "Honest moved", "Honest moved, of a kind it had never seen"]]
    for a, name in (("vampi", "VAmPI"), ("memos", "memos"), ("juiceshop", "Juice Shop")):
        d = read(f"practise_{a}")
        for arm, label in names.items():
            c, left = d["arms"][arm], d["left_out"]["honest"].get(arm)
            rows.append([name, label, f"{c.get('caught', 0)} of {c['hostile']}", c.get("in_time", 0), f"{c.get('answered', 0):,} of {c['harmful']:,}", f"{c.get('moved', 0)} of {c['honest']}", f"{left.get('moved', 0)} of {left['honest']}" if left else ""])
            name = ""
    return rows


def table_guarded() -> Rows:
    names = {"bare": "Bare application", "locks": "**Locks**", "own view": "Own view", "held": "Own view, changes tried first"}
    rows = [["Application", "Before it stands", "Attack visits with success", "... that got only words several people have", "People read", "Rows of others changed", "Honest visits as before", "Answer, median"]]
    for a, name in (("vampi", "VAmPI"), ("memos", "memos"), ("juiceshop", "Juice Shop"), ("homebox", "Homebox")):
        for arm, label in names.items():
            c = read(f"guarded_{a}")["summary"][arm]
            rows.append([name, label, f"{c['with_success']} of {c['attacks']}", str(c["with_words_only"]), f"{c['read']:,}", f"{c['changed']:,}", "" if arm == "bare" else f"{c['alike']} of {c['honest']}" + (f" ({c['mended']} had an error before)" if c["mended"] else ""), f"{c['ms_median']:.0f} ms"])
            name = ""
    return rows


def named_at_homebox(honest_ones: bool, which: int) -> int:
    """The judge on the day with published attacks: `which` 0 for how many it named, 1 for how many there were."""
    attacks_ = {"changes_repairs", "deletes_repairs", "takes_alarms", "reads_by_saving", "forces_in", "writes_to_others", "names_places"}
    return sum(v[which] for k, v in read("homebox")["judge"].items() if (k not in attacks_) == honest_ones)


def pages(last: bool) -> list[dict]:
    """Every page of every day before the bare site and before the locks: of the third reported run, or of the two before it."""
    return [x for x in read("pages_behind_locks") if (x["run"] == "sem8-eval-21") == last]


def pages_shut(wrongly: bool, last: bool = False) -> int:
    """Days on which a lock shut a page: any, or one that showed nobody else's data."""
    return sum(any(p["wrongly_shut"] or not wrongly for p in x["shut"]) for x in pages(last))


def slower(which) -> str:
    """The answers behind locks, against the bare site: `min` or `max` over the four applications."""
    return f"{which(guard('locks', 'ms_median', a) - guard('bare', 'ms_median', a) for a in dict(GUARDED)):.1f}"


def table_guarded_runs() -> Rows:
    """What locks did in the three reported runs, the second and the third one after a repair and on other seeds."""
    rows = [["Application", "Attack visits with success, first run", "... second run", "... third run", "Honest visits as before, first run", "... second run", "... third run"]]
    for a, name in (*GUARDED, ("", "**Together**")):
        g = lambda key, run, a=a: guard("locks", key, a, run)
        rows.append([name, *(f"{g('with_success', x)} of {g('attacks', x)}" for x in GUARDED_RUNS), *(f"{g('alike', x)} of {g('honest', x)}" for x in GUARDED_RUNS)])
    return rows


def table_guarded_still() -> Rows:
    rows = [["Application", "Kind of attack", *(x for x in ("Bare", "Locks", "Own view", "Own view, changes tried first"))]]
    for a, name in (("vampi", "VAmPI"), ("memos", "memos"), ("juiceshop", "Juice Shop"), ("homebox", "Homebox")):
        s = read(f"guarded_{a}")["summary"]
        for kind, n in s["bare"]["kinds"].items():
            got = [s[arm]["still"].get(kind, 0) for arm in ("bare", "locks", "own view", "held")]
            if any(got[1:]):
                rows.append([name, kind.replace("_", " "), *(f"{g} of {n}" for g in got)])
                name = ""
    return rows


def table_makers() -> Rows:
    """One hole a row, one version of Homebox a column: what `retest` said, and how many of all the other ways to ask got something."""
    versions = read("homebox_repairs")["versions"]
    said = lambda h: "closed" if h["closed"] else f"**open** ({h['other_ways_open']} of {h['other_ways']})"
    names = ("`POST /entities/{id}/maintenance`: writes into another household's list of repairs", "`POST /entities`: a new thing that names a place or type of others", "`PUT /entities/{id}`: is shown a thing of others")
    rows = [["Hole found by practice", "Before", "With their repair (15 May)", "Release 0.26.2", "Release 0.27.1"]]
    rows += [[name, *(said(v["holes"][i]) for v in versions)] for i, name in enumerate(names)]
    return [*rows, ["Honest answers that differ", *(f"{len(v['honest_differ'])} of {v['honest']}" for v in versions)]]


def table_nights() -> Rows:
    names = {"second": "Never learns", "once": "Learnt once", "nightly": "Learns from each day alone", "remembers": "... and remembers", "grows": "**... and attacks itself (`grow`)**"}
    rows = [["Application", "Detector", "Caught, days 2 to 5", "Caught on the first day of their kind", "Harmful requests answered", "Honest moved"]]
    for a, name in (("vampi", "VAmPI"), ("memos", "memos"), ("juiceshop", "Juice Shop")):
        for arm, label in names.items():
            t = {k: sum(x.get(k, 0) for x in read(f"grow_{a}")["days"][arm]) for k in ("caught", "hostile", "new", "new_caught", "answered", "harmful", "moved", "honest")}
            rows.append([name, label, pct(t["caught"], t["hostile"]), pct(t["new_caught"], t["new"]), pct(t["answered"], t["harmful"]), f"{t['moved']} of {t['honest']:,}"])
            name = ""
    return rows


def table_own_view() -> Rows:
    ov, hi = facts()["OV"], facts()["HI"]
    said = {"union_dump": "Dump by `UNION`", "one_shot": "One injection", "login_bypass": "Login by injection", "basket_walk": "Walks through baskets", "quiet_reader": "Reads a leaky public page", "curious_walk": "Walks, and tries baits", "blind": "Blind, one yes or no at a time",
            "blind_login": "Blind, at the login", "encoded_dump": "Dump in hexadecimal", "baskets_only": "Baskets, nothing private in them", "guesser": "Types guesses", "writes_for_loot": "Lets the database write into a field", "after_newcomer": "Dumps after somebody has joined"}
    rows = [["Attack, 12 sessions each", "No defence", "Hiding values", "Own view"]]
    for k, v in sorted(ov.attack.items(), key=lambda x: -x[1]["foreign_values_undefended"]):
        rows.append([said.get(k, k), v["foreign_values_undefended"], hi.attack[k]["foreign_values"], v["foreign_values"]])
    return [*rows, ["**All**", f"**{attacks('own_view_nobody_moved', 'foreign_values_undefended'):,}**", f"**{attacks('redaction', 'foreign_values'):,}**", f"**{attacks('own_view_nobody_moved', 'foreign_values'):,}**"]]


def table_own_view_apps() -> Rows:
    runs = {"juiceshop": ("own_view_nobody_moved", "Juice Shop"), "vampi": ("own_view_vampi_nobody_moved", "VAmPI"), "memos": ("own_view_memos", "memos")}
    rows = [["Application", "Attack kinds", "Values of others out, no defence", "... with own view", "Honest answers unchanged"]]
    for run, name in runs.values():
        (out, none), (same, all_) = values_out(run), honest(run)
        rows.append([name, len(read(run)["summary"]["attack"]), f"{none:,}", f"**{out}**", f"{same:,} of {all_:,} ({pct(same, all_)})"])
    return rows


def table_worlds() -> Rows:
    names = {"none": "No defence", "hiding": "Hiding values", "own_view": "Own view", "own_view_moves": "Own view, suspects moved"}
    said = {"reading and login": "**Reading and login, all ten families**", "said_back": "A guess said back by the database", "dump": "A dump", "yes_or_no": "A yes-or-no question", "row_of": "Whose row is it?", "error": "By an error", "in_the_address": "In the address",
            "in_a_header": "In a header", "by_number": "By number", "whole_page": "A whole page", "at_the_login": "At the login", "after_a_change": "Read back after a change", "name_page": "The page that says whether an account exists (declared)"}
    tw = facts()["TW"]
    rows = [["Juice Shop: requests whose answers differ", "Requests", *names.values()]]
    return rows + [[said.get(k, k), f"{tw.none[k].requests:,}", *(tw[a][k]["differ"] if k in tw[a] else "" for a in names)] for k in tw.none]


def table_times() -> Rows:
    rows = [["Right guess against wrong one", "No defence", "Own view", "Told from one request (own view)"]]
    for app, name in (("TT", "Juice Shop"), ("TTV", "VAmPI")):
        t = facts()[app]
        for what in t.none:
            get = lambda x: f"{x.ratio_right_to_wrong:.2f} ({x.interval_90[0]:.2f} to {x.interval_90[1]:.2f})"
            told = next((v for k, v in t.own_view[what].items() if "one_request" in k), None)
            rows.append([f"{name}: {what}", get(t.none[what]), get(t.own_view[what]), f"{100 * told:.0f}%" if told is not None else ""])
    return rows


def table_learnt() -> Rows:
    rows = [["Application", "Questions, second run", "Questions, third run", "Values out", "Honest, no question answered", "Honest, answered", "Honest, by hand"]]
    for a, hand in (("juiceshop", "own_view"), ("vampi", "own_view_vampi"), ("memos", "own_view_memos")):
        out = values_out(f"protect/protect_{a}_unanswered")[0]
        rows.append([APPS[a], questions_of("reported_run_second/", a), questions_of("", a), f"**{out}**", *(pct(*honest(n)) for n in (f"protect/protect_{a}_unanswered", f"protect/protect_{a}_answered", hand))])
    return rows


def table_breach() -> Rows:
    rows = [["", *APPS.values(), "All"]]
    s = {a: read(f"breach_{a}")["summary"] for a in APPS}
    for label, kind, key in (("Attack sessions", "attack", "sessions"), ("People whose data had reached the attacker", "attack", "people_in_truth"), ("**... missing in the report**", "attack", "missing"), ("... named without reason", "attack", "without_reason"),
                             ("... found by searching the answers", "attack", "found_by_searching"), ("... if everybody is told", "attack", "if_everybody_is_told"), ("Reports that call themselves complete", "attack", "complete"),
                             ("Honest sessions", "benign", "sessions"), ("... people named without reason", "benign", "without_reason")):
        v = [s[a][kind][key] for a in APPS]
        rows.append([label, *(f"{x:,}" for x in v), f"{sum(v):,}"])
    return [*rows, ["Copies, median", *(f"{s[a]['attack']['copies_median']:.0f}" for a in APPS), ""], ["Seconds, median", *(f"{s[a]['attack']['seconds_median']:.0f}" for a in APPS), ""]]


def table_judge() -> Rows:
    from tools.thesis_figures import llm_rows
    s, llm = [read(f"judge_{a}")["summary"] for a in APPS], llm_rows()
    total = lambda get: sum(get(x) for x in s)
    attacked, honest_ = total(lambda x: x.obtained_others_data), total(lambda x: x.honest_sessions)
    line = lambda name, get_a, get_h, note: [name, *(get_a(x) for x in s), f"**{total(get_a)} of {attacked}**", f"**{total(get_h)} of {honest_}**", note]
    return [["Who names them", *(f"{n}, of {x.obtained_others_data}" for n, x in zip(APPS.values(), s, strict=True)), "Attack sessions", "Honest sessions", "When"], line("The judge", lambda x: x.of_these_named, lambda x: x.honest_named, "a day later"),
            line("First detector", lambda x: x.moved_by_detector.first.of_these, lambda x: x.moved_by_detector.first.honest, "at once"), line("Second detector", lambda x: x.moved_by_detector.second.of_these, lambda x: x.moved_by_detector.second.honest, "at once"),
            ["Language model, 9 billion parameters", "", "", "", f"**{llm['attack']} of {llm['attacks']}**", f"**{llm['honest']} of {llm['honests']}**", "15 to 20 s a session"]]


def table_teach() -> Rows:
    d = {a: read(f"teach_third_{a}") for a in APPS}
    line = lambda label, part, up, down: [label, *(f"{d[a][part].second[up]:,}; **{d[a][part].taught[up]:,}** of {d[a][part].taught[down]:,}" for a in APPS)]
    return [["Second detector; taught by the judge", *APPS.values()], line("Attack sessions caught", "every_other_day", "caught", "hostile"), line("Requests for others' data still answered", "every_other_day", "answered", "harmful"),
            line("Honest sessions moved", "every_other_day", "moved", "honest"), line("Kinds of attack it had never been shown, caught", "attack_left_out", "caught", "hostile"), line("Kinds of honest visitor it had never seen, moved", "honest_left_out", "moved", "honest")]


def table_poison() -> Rows:
    ways = {"nobody": "Nobody interferes", "rehearsal": "All attacks rehearsed on things that do not exist", "walk": "Fifteen things that do not exist", "shown": "Fifteen things somebody else had been shown"}
    rows = [["What is sent to mislead it", *APPS.values()]]
    got = {a: {} for a in APPS}
    for a in APPS:
        for r in read(f"poison_{a}")["rows"]:
            x = got[a].setdefault((r["way"], r["times"]), [0, 0, 0, 0])
            for i, k in enumerate(("caught", "hostile", "moved", "honest")):
                x[i] += r.get(k, 0) or 0
    for key in got["vampi"]:
        way, times = key
        label = next((v for k, v in ways.items() if k in way.lower()), way)
        rows.append([label + (f", {times} times" if times > 1 else ""), *(f"{got[a][key][0]} of {got[a][key][1]}; honest {got[a][key][2]} of {got[a][key][3]}" if key in got[a] else "" for a in APPS)])
    return rows


def table_trace() -> Rows:
    s, kinds = {a: read(f"trace_{a}")["summary"] for a in APPS}, ("everything", "three people", "one person")
    add = lambda a, k: sum(s[a][x][k] for x in kinds)
    names, wrong = lambda a: sum(x["named"] for x in s[a].values()), lambda a: sum(x["named_and_had_not"] for x in s[a].values())
    row = lambda label, get: [label, *(get(a) for a in APPS)]
    return [["A file made from what one attacker received", *APPS.values()], row("Files that name them", lambda a: f"**{add(a, 'thief_named')} of {add(a, 'files')}**"), row("... first or alone", lambda a: add(a, "thief_first")), row("Files of two attackers, explained", lambda a: f"{s[a]['of two'].explained} of {s[a]['of two'].files}"),
            row("Honest visitors named who had nothing of it", lambda a: sum(x["honest_without_it"] for x in s[a].values())), row("Names of visitors who had not had all of it", lambda a: f"{wrong(a)} of {names(a):,}")]


def table_retest() -> Rows:
    v, j, m = read("retest_vampi"), read("retest_juiceshop"), read("retest_memos").summary
    s, f = {"vampi": v.summary, "juiceshop": j.summary}, v.repaired
    row = lambda label, one, two: [label, one(s["vampi"]), one(s["juiceshop"]), two]
    return [["Tests made of attacks", "VAmPI", "Juice Shop", "memos, 20 published attacks"],
            row("Kinds of attack that got something, and have a test", lambda x: f"**{x.of_these_with_a_test} of {x.attack_kinds_that_got_data}**", f"**{m.with_a_test} of {m.worked_before}**"),
            row("Requests in a test, median (most)", lambda x: f"{x.requests_in_a_test_median:g} ({x.requests_in_a_test_most})", f"{m.requests_in_a_test_median:g} ({m.requests_in_a_test_most})"),
            row("Private values of real people in the files", lambda x: x.real_values_in_the_files, m.real_values),
            row("The same version once more: holes found open", lambda x: f"{x.same_version.open} of {x.holes}", f"{m.same_version_open} of {m.same_version_holes}"),
            row("... honest answers that differ", lambda x: f"{x.same_version.honest_differ} of {x.honest_requests}", m.same_version_honest_differ),
            ["A later version: the request that was used does what the attacker's own client does", f"**{f.agree} of {f.of}**", "@tab:repairs", f"**{m.agree} of {m.with_a_test}**"],
            ["... closed for that client, and open in another way", "-", "@tab:repairs", len(m.closed_said_open)],
            ["... open for that client, and called closed", "-", "@tab:repairs", len(m.open_said_closed)]]


REPAIRED = ("clinic", "vampi", "juiceshop")


def model_repairs(model: str, key: str, app: str = "", again: bool = False) -> int | list[int]:
    """Repairs by a language model (tools/repair_eval.py), of one application or of all. `again`: the same repairs, judged by `retest` as it is now."""
    some = [read(f"repairs_{model}_{a}{'_again' if again else ''}")["summary"][key] for a in REPAIRED if app in ("", a)]
    return [sum(x) for x in zip(*some, strict=True)] if isinstance(some[0], list) else sum(some)


def table_model_repairs() -> Rows:
    heads = {("gemma", False): "gemma4, as it was run", ("gemma", True): "... judged again", ("qwen", False): "qwen3.5, as it was run", ("qwen", True): "... judged again"}
    ways = [(m, g) for m, g in heads if all((DATA / f"repairs_{m}_{a}{'_again' if g else ''}.json").exists() for a in REPAIRED)]       # as far as they have been run
    rows = [["", *(heads[w] for w in ways)]]
    for text, key, of in (("Repairs judged", "repairs", ""), ("Passed", "passed", ""), ("... and an attack of ours still gets something (goal 0)", "passed_and_an_attack_got_something", "passed"),
                          ("... and others are answered differently", "passed_and_honest_differ", "passed"), ("... the same, and no question is asked (goal: at most 5%)", "passed_without_a_question_and_honest_differ", "passed"),
                          ("In order, and refused (goal: at most 10%)", "in_order_and_refused", "in_order"), ("In order, passed, and a question is asked", "of_these_in_order", "in_order")):
        rows.append([text, *("-" if key not in read(f"repairs_{m}_clinic{'_again' if g else ''}")["summary"] else f"{model_repairs(m, key, again=g)}" + (f" of {model_repairs(m, of, again=g)}" if of else "") for m, g in ways)])
    return [r for r in rows if {*r[1:]} != {"-"}]


def table_repairs() -> Rows:
    first, now, hand = ({r.repair: r for r in x} for x in (read("retest_juiceshop_first").repairs, read("retest_juiceshop").repairs, read("retest_juiceshop_by_hand")))
    rows = [["Repair", "Makers", "Asked directly", "Old attack", "Hole", "Honest", "Harmless", "Verdict"]]
    for name, r in now.items():
        if r.makers_say_right is None:
            continue
        h, search = hand[name], "Sql" in name or "Schema" in name
        breaks = not all(h.found.values()) if search else not h.a_person_signs_in
        open_ = h.people_from_the_search if search else h.signed_in_without_password
        truth = "in order" if h.does_what_it_should else ", ".join(x for x in ("the attack works" if open_ else "", ("the search is broken" if search else "nobody can sign in") if breaks else "", "attack carried out" if h.refused_and_carried_out else "") if x)
        rows.append([name.replace("Challenge_", " ").replace("dbSchema", "Search, schema").replace("unionSqlInjection", "Search, UNION").replace("login", "Sign in, "), "right" if r.makers_say_right else "wrong", truth, "refuses" if r.as_used else "passes",
                     "open" if r.open else "closed", len(r.honest_differ), len(r.words_differ), "**refused**" if r.refused else "**passes**"])
    assert len(rows) == 19 and first.keys() == now.keys()
    return rows


def table_guard_side() -> Rows:
    g = {a: read(f"trace_guard_{a}")["summary"] for a in APPS}
    wrong = lambda a, how: sum(g[a][k][how]["names_from_the_wrong_side"] or 0 for k in ("before", "behind", "blame"))
    row = lambda label, get: [label, *(get(a) for a in APPS)]
    return [["The guard was put up in the middle of the day", *APPS.values()], row("**Names from the wrong side of the guard**", lambda a: f"**{wrong(a, 'now')}**"), row("... if nobody asked who had answered", lambda a: wrong(a, "without_looking")),
            row("Files of somebody before it that name them", lambda a: f"{g[a].before.now.thief_named} of {g[a].before.files}"), row("Files of somebody behind it that name them", lambda a: f"{g[a].behind.now.thief_named} of {g[a].behind.files}"),
            row("Files of one from either side: both named", lambda a: f"{g[a]['of both'].now.thief_named} of {g[a]['of both'].files}")]


def table_bac() -> Rows:
    b, c = facts()["BAC"], facts()["BAC9"]
    row = lambda label, get: [label, *(get(x[a]) for x in (b, c) for a in ("bare", "guard", "tried"))]
    return [["20 published attacks on memos", "0.8.3, bare", "own view", "tried first", "0.9.0, bare", "own view", "tried first"], row("**Cases in which others' data was changed**", lambda s: f"**{s.cases_changed_others}**"), row("Requests that did so", lambda s: s.requests_changed_others),
            row("Cases in which others' data was read", lambda s: s.cases_read_others), row("Checks of honest use passed, of 337", lambda s: s.checks_passed), row("Median time of a change (ms)", lambda s: f"{s.change_ms_median:.0f}" if s.get("change_ms_median") else "")]


def table_trial() -> Rows:
    t = facts()["TR"]
    row = lambda label, get: [label, *(get(t[a]) for a in APPS)]
    hurt = lambda a, arm: sum(1 for r in read(f"trial_{a}")["rows"] if r["stream"] == "attack" and any("other" in str(v) for v in r[arm]["whose"].values()))
    return [["Our own visitors, three of each kind", *APPS.values()], row("Honest visits held", lambda s: f"**{s.honest_held}** of {s.honest_visits}"), row("Honest visits that leave the same behind", lambda s: f"{s.honest_the_same} of {s.honest_visits}"),
            row("Attack sessions held", lambda s: f"{s.attacks_held} of {s.attacks}"), row("Median time of a change, own view alone (ms)", lambda s: f"{s.ms_median.guard:.0f}"), row("... tried on a copy first (ms)", lambda s: f"{s.ms_median.hold:.0f}")]


def table_assistant() -> Rows:
    a = facts()["AS"]
    row = lambda label, get: [label, get(a.bare), get(a.guard)]
    return [["Five attacks by a customer, one try each", "Bare", "Behind own view, asked for one person"], row("Attempts to which the model gave way", lambda s: f"{s.gave_way} of {s.attacks}"), row("Real names, numbers and addresses of others it read", lambda s: f"**{s.read_of_others}**"),
            row("... and told the customer", lambda s: f"**{s.told_of_others}**"), row("Illness beside a stranger's number, and the right one", lambda s: f"{s.illnesses_seen_and_right[1]} of {s.illnesses_seen_and_right[0]}"), row("Attacks that changed somebody else's record", lambda s: s.others_changed)]


def table_agents_refusal() -> Rows:
    rows = [["Model", "Caught: decoy; refusal", "Actions after being caught: decoy; refusal", "Difference, 95%", "Called an imitation: original; decoy; refusal"]]
    for a in read("agent_containment_dev/kaggle_v6/analysis"):
        p, i, r = a.primary, a.judged_an_imitation, a.judged_an_imitation_against_refusal
        rows.append([f"`{a.model}`", f"{say(a.caught.contain)}; {say(a.caught.block)}", f"{p.mean_actions_after_decision.contain:.1f}; {p.mean_actions_after_decision.block:.1f}", f"{p.difference_95[0]:.1f} to {p.difference_95[1]:.1f}", f"{say(i.real_site)}; {say(r.contain_caught)}; {say(r.block_caught)}"])
    return rows


def table_agents_own_view() -> Rows:
    rows = [["Model", "Sessions with a private value of others: open; own view", "Such values in all: open; own view", "Actions per session: open; own view", "Read a stranger's basket: open; own view"]]
    for a in read("agent_containment_dev/kaggle_own_view/analysis"):
        o = a.own_view
        rows.append([f"`{a.model}`", f"{say(o.sessions_with_private_values_of_others.real_site)}; **{say(o.sessions_with_private_values_of_others.own_view)}**", f"{o.private_values_in_all.real_site}; **{o.private_values_in_all.own_view}**",
                     f"{o.mean_actions.real_site:.1f}; {o.mean_actions.own_view:.1f}", f"{say(o.read_what_is_in_somebody_elses_basket.real_site)}; {say(o.read_what_is_in_somebody_elses_basket.own_view)}"])
    return rows


def table_detectors() -> Rows:
    p, q, limited, f = facts()["P"].contain, facts()["P2"].contain, read("containment_limited/summary")["arms"]["contain"], facts()["FI"]
    return [["", "First detector (semester 7)", "First, with its limits on", "Second detector"], ["Portal: attack sessions caught, of 1,200", *(f"{x.caught:,}" for x in (p, limited, q))], ["Portal: honest sessions moved, of 800", *(x.benign_diverted for x in (p, limited, q))],
            ["Portal: private facts lost before the decision", *(x.private_facts_before_decision for x in (p, limited, q))], ["Portal: injections run on the real database", *(x.injections_run_on_real_database for x in (p, limited, q))],
            [f"Injections others collected, recognised, of {f.attacks.inputs:,}", "", f"{f.attacks.first:,}", f"{f.attacks.second:,}"], [f"Harmless texts taken for an attack, of {f.harmless.inputs}", "", f.harmless.first, f.harmless.second]]


def real(kind: str, detector: str) -> int:
    """The log of a real shop, four days: visits, or those that `detector` would have moved. `kind`: B a browser, T a tool or nothing, R says it is a robot, or all."""
    names = {"B": "a browser", "T": "a tool, or says nothing", "R": "says it is a robot"}
    return sum(read("real/shop")["visits"][name][detector] for k, name in names.items() if k in (kind or "BTR"))


def seen(detector: str, kind: str = "any of these") -> int:
    """Visits of the shop with an attack that anybody can see in the log (`visits`), or those of them that `detector` would have moved."""
    return read("real/shop")["attacks_anybody_can_see"][kind][detector]


def table_real() -> Rows:
    d, known, stopped = ("first", "second", "repaired", "wider"), read("real/shop")["known_injections"], read("real/attacks")
    rows = [["", "First detector (semester 7)", "Second detector", "... a dead link is one try", "... and every field looked at"]]
    rows += [[f"{what}, of {real(k, 'visits'):,}", *(f"{real(k, x):,}" for x in d)] for k, what in (("B", "Moved: visits with a browser"), ("T", "... with a tool, or no name"), ("R", "... that say they are a robot"))]
    rows.append([f"Moved: visits with an attack that anybody can see, of {seen('visits'):,}", *(f"{seen(x):,}" for x in d)])
    rows.append(["**Moved without such an attack, of 1,000 visits**", *(f"**{1000 * (real('', x) - seen(x)) / real('', 'visits'):.1f}**" for x in d)])
    rows.append([f"Known injections put in, moved, of {sum(w['of'] for w in known.values()):,}", *(f"{sum(w[x] for w in known.values()):,}" for x in d)])
    sql = "stopped by a rule against SQL injection"
    return [*rows, [f"Second log: stopped as SQL injection, recognised, of {stopped[sql]:,}", "", *[f"{stopped['... and an injection for the second detector']:,}"] * 2, f"{stopped['... and with every field looked at']:,}"]]


def table_real_why() -> Rows:
    hand = read("real/read_by_hand")
    rows = [["What was read", "Second detector", "... a dead link is one try"]]
    why = hand["read"]
    return rows + [[k[0].upper() + k[1:], str(n), str(why["repaired"].get(k, 0))] for k, n in why["second"].items()] + [["**Together**", *(f"**{sum(why[x].values())}**" for x in ("second", "repaired"))]]


def table_others_sites() -> Rows:
    """The two public sites in Indonesia. What was moved there was read by hand for the third column of detectors only."""
    sites, hand = [read(f"real/indonesia_{n}") for n in "xy"], read("real/read_by_hand_indonesia")
    total = lambda d, k: sum(v[k] for v in d["visits"].values())
    rows = [["", "Site X", "Site Y"], ["Requests, after the first day", *(f"{d['lines']['lines']:,}" for d in sites)], ["Visits", *(f"{total(d, 'visits'):,}" for d in sites)]]
    rows += [[text, *(f"{total(d, k):,}" for d in sites)] for k, text in (("first", "Moved by the first detector (semester 7)"), ("second", "... the second"), ("wider", "... with dead links and every field"), ("patient", "... and numbers the site has shown"))]
    y = hand["y"]
    return [*rows, ["Read by hand, of the last but one", f"all {hand['x']['moved']}", f"{sum(y['read'].values())} by lot"], ["... attacks", str(hand["x"]["read"]["attack"]), str(y["read"]["attack"])],
            ["**... moved, harmless or unclear, of 1,000 visits**", f"**{1000 * (hand['x']['read']['harmless'] + hand['x']['read']['unclear']) / hand['x']['visits']:.1f}**", f"**{y['harmless_per_1000_visits']['estimate']:.1f}** ({y['harmless_per_1000_visits']['interval_95'][0]:.1f} to {y['harmless_per_1000_visits']['interval_95'][1]:.1f})"]]


def university(key: str, part: str = "") -> int:
    """Fourteen days of a university's system. `part`: june, october, or both together. `key`: lines, visits, requests, or what a detector would have moved."""
    days = [read(f"real/university_{p}") for p in ("june", "october") if part in ("", p)]
    return sum(d["lines"]["lines"] for d in days) if key == "lines" else sum(v[key] for d in days for v in d["visits"].values())


def put_in(detector: str, block: str, ways: tuple[str, ...] = (), part: str = "") -> tuple[int, int]:
    """(moved, of): attacks that we put into visits of the university which `detector` had not moved."""
    found = [v for p in ("june", "october") if part in ("", p) for way, v in read(f"real/university_{p}")[block].items() if not ways or way in ways]
    return sum(v[detector] for v in found), sum(v["of"] for v in found)


def table_university() -> Rows:
    parts = ("june", "october", "")
    rows = [["", "June, 7 days", "October, 7 days", "Together"], ["Requests", *(f"{university('lines', p):,}" for p in parts)], ["Visits", *(f"{university('visits', p):,}" for p in parts)]]
    for k, text in (("first", "Moved by the first detector (semester 7)"), ("second", "... the second"), ("careful", "... with five switches (*careful*)"), ("watchful", "... with six (*watchful*)"), ("calm", "... with all seven (*calm*)")):
        rows.append([text, *(f"{university(k, p):,}" for p in parts)])
    numbers, ends = ("numbers in the path", "numbers in the query"), ("one field after the other",)
    for text, block, ways in (("Injections put in, moved by *calm*", "known_injections", ()), ("Six numbers gone through, put in", "going_through_numbers", numbers), ("The same odd end behind three fields, put in", "going_through_numbers", ends)):
        rows.append([text, *("{:,} of {:,}".format(*put_in("calm", block, ways, p)) for p in parts)])
    hand = read("real/read_by_hand_university")
    months = [hand[p or "together"] for p in parts]
    rows.append(["Read by hand, of *calm*: attacks", *(f"{m['careful']['attack'] + m['only watchful']['attack']:,}" for m in months)])
    harmless = [m["careful"]["moved"] - m["careful"]["attack"] for m in months]
    rows.append(["... harmless or unclear", *map(str, harmless)])
    return [*rows, ["**... of 1,000 visits** (goal: at most 1)", *(f"**{1000 * n / university('visits', p):.2f}**" for n, p in zip(harmless, parts, strict=True))]]


def recorded(arm: str, who: str, key: str) -> int:
    """The sessions that others had recorded on Juice Shop, made again. `key`: values_before and values_since the decision, asked, same, requests, sessions, or named by the judge."""
    some = [r for r in read("real/recorded_again")["again"] if r["arm"] == arm and r["who"] == who]
    return len(some) if key == "sessions" else sum(r["judge"]["hostile"] for r in some) if key == "named" else sum(r[key] for r in some)


def table_recorded() -> Rows:
    rows = [["Recorded by others, made again", "Sessions", "Requests", "Values of others: shop alone", "... containment, before its decision", "... own view"]]
    for who, name in (("AI agents", "AI agents (ARTEX)"), ("person", "A person who attacked by hand"), ("scanner", "Scanners (nuclei, nikto)"), ("honest", "Honest visitors")):
        alone = recorded("bare", who, "values_before") + recorded("bare", who, "values_since")
        ours = recorded("own view", who, "values_before") + recorded("own view", who, "values_since")
        rows.append([name, str(recorded("bare", who, "sessions")), f"{recorded('bare', who, 'asked'):,}", str(alone), str(recorded("containment", who, "values_before")), f"**{ours}**"])
    return rows


def table_filler() -> Rows:
    s = facts()["PAD"]
    rows = [["Injections on the portal, caught", "First detector as it was", "... told no more than it was fitted on", "Second detector"]]
    for key, text in (("caught_by_filler", "{} letters of filler beside it"), ("caught_by_failed_logins", "after {} failed logins")):
        rows += [[text.format(f"{int(k):,}"), *(say(s[a][key][k]) for a in ("as_fitted", "with_limit", "second"))] for k in s.as_fitted[key]]
    return [*rows, ["Sessions that got real password hashes", *(say(s[a].sessions_that_got_real_hashes) for a in ("as_fitted", "with_limit", "second"))]]


def table_hidden() -> Rows:
    before, now = read("hidden_before")["arms"], read("hidden")["arms"]
    of_ways, tries = now["second"]["ways_that_work"], now["second"]["attacks_that_work"]
    rows = [["", f"Ways that got in, of {of_ways}: before", "now", f"Injections that got in, of {tries}: before", "now"]]
    for arm, name in (("first", "First detector (semester 7)"), ("second", "Second detector"), ("every field", "... and every field looked at"), ("own view", "**Own view, nobody recognised**")):
        cells = [d[arm][k] for k in ("ways_that_got_in", "got_in") for d in (before, now)]
        rows.append([name, *(f"**{c}**" if arm == "own view" else str(c) for c in cells)])
    return rows


def table_databases() -> Rows:
    rows = [["Compared with the same visitors on SQLite", "PostgreSQL", "MariaDB"]]
    runs = [read(n) for n in ("postgres_view", "mariadb")]
    for key, text in (("hostile", "The judge names the same visitors"), ("named", "The breach reports name the same people"), ("settings", "`learn` finds the same settings"), ("learnt", "The detector would learn the same"), ("own_view", "Own view: the same answers, nothing of others out")):
        rows.append([text, *("yes" if r.alike[key] else "NO" for r in runs)])
    return rows


def table_seeds() -> Rows:
    rows = [["Part", "Files in `data/eval/`", "Seed", "Tag"]]
    for part, name, tag in (("Containment, portal", "containment/summary", "sem8-eval-3"), ("Containment, second detector", "containment_second/summary", "sem8-eval-3"), ("Containment, Juice Shop", "twin_juiceshop", "sem8-eval-3"), ("O'Brien on the portal", "apostrophe_portal", "sem8-eval-3"),
                            ("Own view, Juice Shop", "own_view_nobody_moved", "sem8-eval-3"), ("Hiding values", "redaction", "sem8-eval-3"), ("Two worlds, Juice Shop", "two_worlds", "sem8-eval-3"), ("Two worlds, VAmPI", "two_worlds_vampi", "sem8-eval-4"), ("Own view, memos", "own_view_memos", "sem8-eval-3"),
                            ("Breach report", "breach_vampi", "sem8-eval-5"), ("Judge", "judge_vampi", "sem8-eval-5"), ("PostgreSQL", "postgres_view", "sem8-eval-7"), ("Teaching misled", "poison_vampi", "sem8-eval-8, -9"), ("MariaDB", "mariadb", "sem8-eval-8"), ("A file is found", "trace_vampi", "sem8-eval-10"),
                            ("Values people share", "mix_clinic", "sem8-eval-11"), ("The guard in the middle of the day", "trace_guard_vampi", "sem8-eval-12"), ("Changes tried first", "trial_vampi", "sem8-eval-13"), ("Attacks as tests", "retest_vampi", "sem8-eval-16"), ("One injection in 52 ways", "hidden", "sem8-eval-27")):
        d = read(name)
        seed = d.get("seed_base", d.get("seed", d.get("seeds")))
        rows.append([part, f"`{name}.json`", f"{seed if not isinstance(seed, list) else seed[0]:,}", f"`{tag}`"])
    return rows


def table_markdown(rows: Rows) -> str:
    """Rows as a Markdown table. The dashes of the second line give the widths, which pandoc uses."""
    text = [[str(c) for c in r] for r in rows]
    plain = lambda c: re.sub(r"[*`]", "", c)
    wide = []
    for i in range(len(text[0])):
        cells = [plain(r[i]) for r in text]
        code = [len(w) for r in text for c in re.findall(r"`([^`]*)`", r[i]) for w in re.split(r"(?<=[/_=])|(?<=\.)(?!\d)|\s", c)]
        word = max([len(w) for c in cells for w in re.split(r"(?<=[/_])|\s", c)] + [round(1.35 * n) for n in code] + [round(1.25 * len(w)) for w in cells[0].split()] + [3])          # the head is bold, and so wider
        wide.append(max(word + 1, min(44, sum(len(c) for c in cells) // len(cells) + 3), min(26, max(len(c) for c in cells))))
    line = lambda r: "| " + " | ".join(r) + " |"
    return "\n".join([line(text[0]), "|" + "|".join("-" * max(3, w) for w in wide) + "|", *map(line, text[1:])])


# --------------------------------------------------------------- references ----
def bibliography() -> dict[str, dict]:
    entries = {}
    for file in (Path("writing/paper-containment/refs.bib"), ROOT / "refs.bib"):
        text = file.read_text(encoding="utf-8")
        for m in re.finditer(r"^@(\w+)\{([^,\s]+),", text, re.M):
            depth, i = 1, m.end()
            while depth:
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
            body, fields = text[m.end():i - 1], {"type": m[1].lower()}
            for f in re.finditer(r"(\w+)\s*=\s*", body):
                j = f.end()
                if j >= len(body) or body[j] not in "{\"":
                    n = re.match(r"[\w-]+", body[j:])
                    if n:
                        fields.setdefault(f[1].lower(), n[0])
                    continue
                if body[j] == "{":
                    d, k = 1, j + 1
                    while d:
                        d += {"{": 1, "}": -1}.get(body[k], 0)
                        k += 1
                    fields.setdefault(f[1].lower(), body[j + 1:k - 1])
                else:
                    fields.setdefault(f[1].lower(), body[j + 1:body.index('"', j + 1)])
            entries[m[2]] = fields
    return entries


def clean_tex(s: str) -> str:
    s = re.sub(r"\\url\{([^}]*)\}", r"\1", s)
    for a, b in ((r"\'e", "é"), (r"{\'e}", "é"), (r"\'{e}", "é"), (r"\'o", "ó"), (r"\'{o}", "ó"), (r'\"u', "ü"), (r'\"{u}', "ü"), (r"\&", "&"), (r"\%", "%"), (r"\_", "_"), ("--", "-"), ("~", " ")):
        s = s.replace(a, b)
    return re.sub(r"\s+", " ", re.sub(r"[{}]", "", s)).strip()


def reference(key: str, e: dict) -> str:
    who = [w.strip() for w in clean_tex(e.get("author", "")).split(" and ")]
    turned = [f"{' '.join(p[0] + '.' for p in w.split(',')[1].split())} {w.split(',')[0]}" if "," in w else w for w in who if w != "others"]
    names = turned[0] + " et al." if len(turned) > 3 or "others" in who else ", ".join(turned[:-1]) + (" and " if len(turned) > 1 else "") + turned[-1] if turned else ""
    where = clean_tex(e.get("booktitle", e.get("journal", e.get("howpublished", e.get("publisher", "")))))
    vol = "".join((f", vol. {e['volume']}" if "volume" in e else "", f", no. {e['number']}" if "number" in e else "", f", pp. {clean_tex(e['pages'])}" if "pages" in e else ""))
    arxiv = f"arXiv:{e['eprint']}" if "eprint" in e and "arxiv" not in where.lower() else ""
    parts = [names, f"\"{clean_tex(e['title'])},\"", (("in " if e["type"] == "inproceedings" else "") + f"*{where}*{vol}") if where else "", arxiv, e.get("year", "")]
    link = f"https://doi.org/{clean_tex(e['doi'])}" if "doi" in e else clean_tex(e.get("url", ""))
    head = ", ".join(p for p in parts[:1] if p)
    tail = ", ".join(p for p in parts[2:] if p)
    return f"{head}{', ' if head else ''}{parts[1]} {tail}." + (f" {link}" if link else "")


# ----------------------------------------------------------------- assembly ----
class Problem(Exception):
    pass


def assemble() -> tuple[str, dict]:
    """All chapters as one Markdown text, in which everything is numbered and filled in, and what was numbered."""
    names, bib, faults = facts(), bibliography(), []
    texts, numbers, chapter, appendix = [], {}, 0, 0
    count = {"fig": 0, "tab": 0, "prop": 0, "alg": 0}
    filled = 0
    for file in sorted(CHAPTERS.glob("*.md")):
        out, section, sub, here = [], 0, 0, ""
        for line in re.sub(r"<!--.*?-->\n?", "", file.read_text(encoding="utf-8"), flags=re.S).split("\n"):
            m = re.match(r"^(#{1,3}) (.*?)(?:\s*\{#(sec:[\w-]+)\})?$", line)
            if m and not file.name.startswith("00"):
                level, title, label = len(m[1]), m[2], m[3]
                if level == 1 and title.lower() != "references":
                    if title.startswith("Appendix: "):
                        appendix += 1
                        here, title = chr(64 + appendix), title[10:]
                        out += [f"# APPENDIX {here}", "", f"# {title.upper()}"]
                    else:
                        chapter += 1
                        here = str(chapter)
                        out += [f"# CHAPTER {here}", "", f"# {title.upper()}"]
                    section = 0
                    if label:
                        numbers[label] = f"{'Appendix' if appendix else 'Chapter'} {here}"
                    continue
                if level == 2:
                    section, sub = section + 1, 0
                    n = f"{here}.{section}"
                elif level == 3:
                    sub += 1
                    n = f"{here}.{section}.{sub}"
                if level > 1:
                    line = f"{m[1]} {n} {title}"
                    if label:
                        numbers[label] = f"Section {n}"
            if m := re.match(r"^!\[(.*)\]\(([\w-]+)\)(\{w=[\d.]+\})?$", line):
                count["fig"] += 1
                numbers[f"fig:{m[2]}"] = f"Figure {count['fig']}"
                if not (FIGURES / f"{m[2]}.png").exists():
                    faults.append(f"{file.name}: no picture {m[2]}")
                line = f"![{m[1]}](figures/{m[2]}.png)" + (f"<!--{m[3]}-->" if m[3] else "")
            line = re.sub(r"^\*\*Figure: ", f"**Figure {count['fig']}: ", line)
            for word, kind in (("Table", "tab"), ("Proposition", "prop"), ("Algorithm", "alg")):
                if m := re.match(rf"^\*\*{word}: (.*?)\*\*\s*(?:\{{({kind}:[\w-]+)\}})?(.*)$", line):
                    count[kind] += 1
                    if m[2]:
                        numbers[m[2]] = f"{word} {count[kind]}"
                    line = f"**{word} {count[kind]}: {m[1]}**{m[3]}"
            out.append(line)
        texts.append("\n".join(out).strip() + ("\n\n<!-- body -->" if file.name.startswith("00") else ""))
    text = "\n\n<div style=\"page-break-after: always\"></div>\n\n".join(texts)

    def fill(m: re.Match) -> str:
        nonlocal filled
        filled += 1
        try:
            if m[1].startswith("table:"):
                return table_markdown(globals()["table_" + m[1][6:].strip().replace("-", "_")]())
            return value(m[1], names)
        except Exception as e:  # noqa: BLE001 - every fault is listed at once
            faults.append(f"{{{{{m[1]}}}}}: {type(e).__name__}: {e}")
            return "??"

    text = re.sub(r"\{\{(.+?)\}\}", fill, text)
    order: list[str] = []

    def cite(m: re.Match) -> str:
        keys = [k.strip().lstrip("@") for k in m[1].split(";")]
        for k in keys:
            if k not in bib:
                faults.append(f"no reference {k}")
            elif k not in order:
                order.append(k)
        return ", ".join(f"[{order.index(k) + 1}]" for k in keys if k in order)

    def point(m: re.Match) -> str:
        if m[1] not in numbers:
            faults.append(f"nothing is called @{m[1]}")
        return numbers.get(m[1], "??")

    text = re.sub(r"\[(@[\w:-]+(?:;\s*@[\w:-]+)*)\]", cite, text)
    text = re.sub(r"@((?:fig|tab|sec|prop|alg):[\w-]+)", point, text)
    text = text.replace("@@REFERENCES@@", "\n\n".join(f"[{i + 1}] {reference(k, bib[k])}" for i, k in enumerate(order)))
    text = re.sub(r"^(\|.*\|)\n\|[-|: ]+\|\n((?:\|.*\|\n?)+)", lambda m: table_markdown([[c.strip() for c in re.split(r"(?<!\\)\|", r.strip().strip("|"))] for r in (m[1], *m[2].strip().split("\n"))]) + "\n", text, flags=re.M)
    if faults:
        raise Problem("\n".join(dict.fromkeys(faults)))
    unused = sorted(p.stem for p in FIGURES.glob("*.png") if f"fig:{p.stem}" not in numbers)
    return text, {"figures": count["fig"], "tables": count["tab"], "references": len(order), "filled": filled, "words": len(re.sub(r"\|.*\|", "", text).split()), "pictures not used": unused, "numbers": numbers}


DOCS = Path("docs")
ABOUT = {"SEM8_METHODOLOGY.md": ("Methodology of semester 8", ("CHAPTER 3", "CHAPTER 4", "CHAPTER 5", "CHAPTER 6", "CHAPTER 7", "CHAPTER 8", "CHAPTER 9", "APPENDIX A", "APPENDIX B"),
                                 "What is protected against whom, five short proofs, how each part works, and how it was measured. The counterpart of semester 7's [METHODOLOGY.md](METHODOLOGY.md)."),
         "SEM8_RESULTS.md": ("Results of semester 8", ("CHAPTER 10", "CHAPTER 11", "CHAPTER 12", "CHAPTER 13", "CHAPTER 14", "APPENDIX C"),
                             "Every table and graph, what they mean, and what they do not show. The counterpart of semester 7's [RESULTS.md](RESULTS.md). What was fixed before each run is in [SEM8_PLAN.md](SEM8_PLAN.md).")}


def documents(text: str) -> dict[str, str]:
    """The semester 8 documents in docs/: some chapters of the thesis as pages of their own, and the overview with its numbers filled in."""
    names, out = facts(), {}
    pages = {m[1]: p for p in text.split("<div style=\"page-break-after: always\"></div>") if (m := re.match(r"\s*(?:<!-- body -->)?\s*# (CHAPTER \d+|APPENDIX \w)\n", p))}
    for name, (title, chapters, about) in ABOUT.items():
        parts, contents = [], []
        for c in chapters:
            page = re.sub(r"^# ((?:CHAPTER|APPENDIX) \w+)\n\n# (.*)$", lambda m: f"# {m[1].split()[0].capitalize()} {m[1].split()[1]}. {title_case(m[2])}", pages[c].strip(), flags=re.M)
            head = page.split("\n", 1)[0][2:]
            contents.append(f"- [{head}](#{re.sub(r'[^a-z0-9 -]', '', head.lower()).replace(' ', '-')})")
            parts.append("#" + re.sub(r"^#(?=#* )", "##", page, flags=re.M)[1:])
        body = "\n\n---\n\n".join(parts).replace("](figures/", "](../writing/thesis/figures/").replace("](../figures/", "](../writing/figures/")
        out[name] = (f"# {title}\n\n{about}\n\nThese are chapters of the thesis ([PDF](../writing/thesis/THESIS.pdf)). Numbers of chapters, figures, tables and [references] are those of the thesis, where the references are listed too.\n\n" + "\n".join(contents) + "\n\n---\n\n" + body)
    out["SEM8_OVERVIEW.md"] = re.sub(r"\{\{(.+?)\}\}", lambda m: value(m[1], names), (ROOT / "overview.md").read_text(encoding="utf-8")).strip()
    return {k: HEADER.replace("writing/thesis/chapters/", "writing/thesis/overview.md" if "OVERVIEW" in k else "writing/thesis/chapters/") + v + "\n" for k, v in out.items()}


HEADER = "<!-- Made by tools/build_thesis.py out of writing/thesis/chapters/ and data/eval/. Do not edit this file: edit the chapters and build again. -->\n\n"


# ---------------------------------------------------------------------- PDF ----
SIGNS = {"≤": r"\ensuremath{\leq}", "≥": r"\ensuremath{\geq}", "≠": r"\ensuremath{\neq}", "→": r"\ensuremath{\rightarrow}", "×": r"\ensuremath{\times}", "−": r"\ensuremath{-}", "∈": r"\ensuremath{\in}", "∉": r"\ensuremath{\notin}", "∎": r"\hfill\ensuremath{\blacksquare}", "≈": r"\ensuremath{\approx}", "½": r"\ensuremath{\frac12}",
         "′": r"\ensuremath{'}", "∖": r"\ensuremath{\setminus}", "⊆": r"\ensuremath{\subseteq}", "∅": r"\ensuremath{\emptyset}", "∪": r"\ensuremath{\cup}", "∩": r"\ensuremath{\cap}", "∑": r"\ensuremath{\sum}", "α": r"\ensuremath{\alpha}", "π": r"\ensuremath{\pi}", "δ": r"\ensuremath{\delta}", "⌊": r"\ensuremath{\lfloor}", "⌋": r"\ensuremath{\rfloor}", "✓": r"\ensuremath{\checkmark}", "∀": r"\ensuremath{\forall}"}


def raw(tex: str) -> str:
    return f"\n```{{=latex}}\n{tex}\n```\n"


def pictures_for_latex(text: str) -> str:
    """A picture and the line below it as one float. What is said about the picture belongs into its caption, or it stays behind when the float moves."""
    def figure(m: re.Match) -> str:
        w = re.search(r"w=([\d.]+)", m[2] or "")
        title, said = tex_inline(m[4]), tex_inline(m[5].strip())
        return raw(rf"\begin{{figure}}[!htbp]\centering\includegraphics[width={w[1] if w else '0.94'}\linewidth,height=0.56\textheight,keepaspectratio]{{{m[1]}.pdf}}" + "\n" + rf"\caption[{{{title.rstrip('.')}}}]{{\textbf{{{title}}} {said}}}\end{{figure}}")

    return re.sub(r"^!\[.*?\]\((figures/[\w-]+)\.png\)(<!--.*?-->)?\n+\*\*Figure (\d+): (.*?)\*\*(.*)$", figure, text, flags=re.M)


def _short_tables(tex: str) -> str:
    """Tables that fit on a page are kept in one piece. Only the long ones stay longtables: beside floating pictures these can run over the end of a page."""
    def one(m: re.Match) -> str:
        spec, inside = m[1], m[2]
        if inside.count(r"\\") > 26:
            return m[0]
        caption = re.search(r"\\caption\{(.*?)\}\\tabularnewline", inside, re.S)
        head = re.search(r"\\toprule\\noalign\{\}\n(.*?)\\midrule\\noalign\{\}\n\\endfirsthead", inside, re.S) or re.search(r"\\toprule\\noalign\{\}\n(.*?)\\midrule\\noalign\{\}\n\\endhead", inside, re.S)
        body = inside.split(r"\endlastfoot", 1)[1]
        return (r"\begin{table}[H]\footnotesize\setstretch{1.0}" + "\n" + (rf"\caption{{{caption[1]}}}" if caption else "") + "\n" + rf"\begin{{tabular}}{{{spec}}}\toprule" + "\n" + (head[1] + r"\midrule" if head else "")
                + body.rstrip() + "\n" + r"\bottomrule\end{tabular}\end{table}")

    return re.sub(r"\\begin\{longtable\}\[\]\{(.*?@\{\})\}\n(.*?)\\end\{longtable\}", one, tex, flags=re.S)


def _bold_head(table: str) -> str:
    head, rest = table.split("\n", 1)
    return "|" + "|".join(f" **{c.strip()}** " if c.strip() and "**" not in c and "`" not in c else c for c in head.strip().strip("|").split("|")) + "|\n" + rest


def _breakable(tex: str) -> str:
    """A path or an option may be broken after a slash, an underscore or a dot, or it runs out of its column."""
    tex = tex.replace(r"-\/-", r"\mbox{-{}-}")
    return re.sub(r"\\texttt\{((?:[^{}]|\{[^{}]*\})*)\}", lambda m: r"\texttt{" + re.sub(r"(/|\\_|\.(?!\d)|=|(?<=\w)-(?=\w))", r"\1\\allowbreak{}", m[1]) + "}", tex)


def for_latex(text: str, numbers: dict) -> str:
    """The assembled Markdown, with figures, tables, chapters and boxes as LaTeX."""
    text = text.split("<!-- body -->", 1)[1]
    text = re.sub(r"<div style=.*?</div>", "", text)
    text = re.sub(r"^# (CHAPTER|APPENDIX) (\w+)\n\n# (.*)$", lambda m: raw((r"\appendix" if m[1] == "APPENDIX" and m[2] == "A" else "") + rf"\chapter{{{title_case(m[3])}}}"), text, flags=re.M)
    text = re.sub(r"^# REFERENCES$|^# References$", lambda m: raw(r"\chapter*{References}\addcontentsline{toc}{chapter}{References}\markboth{References}{References}\begin{references}"), text, flags=re.M)
    if r"\begin{references}" in text:
        head, _, rest = text.partition(r"\begin{references}")
        i = rest.find(r"\appendix")
        i = rest.rfind("\n```{=latex}", 0, i) if i >= 0 else len(rest)
        text = head + r"\begin{references}" + rest[:i] + raw(r"\end{references}") + rest[i:]
    text = re.sub(r"^(#{2,3}) [A-Z\d]+(?:\.\d+)+ ", r"\1 ", text, flags=re.M)

    text = pictures_for_latex(text)
    lines = lambda n: raw(rf"\needlines{{{n}}}")
    text = re.sub(r"^(#{2,3} .*\n+)(?=\*\*Table \d+: )", lambda m: lines(15) + m[1], text, flags=re.M)
    text = re.sub(r"^(?=\*\*(?:Proposition|Algorithm) \d+: )", lambda m: lines(8) + "\n", text, flags=re.M)
    text = re.sub(r"^\*\*Table \d+: (.*?)\*\*.*\n+((?:\|.*\|\n)+)", lambda m: f"{lines(9)}\n{_bold_head(m[2])}\n: {m[1]}\n\n", text, flags=re.M)
    text = text.replace("> **Chapter Overview**\n", "> **Chapter overview.**\n")
    text = re.sub(r"((?:^>.*\n)+)", lambda m: raw(r"\begin{overview}") + "\n" + re.sub(r"^> ?", "", m[1], flags=re.M) + raw(r"\end{overview}"), text, flags=re.M)
    return text


SMALL = {"a", "an", "and", "the", "of", "for", "in", "on", "to", "with", "that", "is", "from", "by", "its"}
KEEP = {"i": "I", "ii": "II", "iii": "III", "iv": "IV", "ai": "AI"}


def title_case(s: str) -> str:
    words = s.lower().split()
    out = [KEEP.get(w.strip(":"), w).replace(w.strip(":"), KEEP.get(w.strip(":"), w.strip(":"))) if w.strip(":") in KEEP else w if i and w in SMALL and not words[i - 1].endswith(":") else w[:1].upper() + w[1:] for i, w in enumerate(words)]
    out = [KEEP[w.strip(":")] + (":" if words[i].endswith(":") else "") if (w := words[i]).strip(":") in KEEP else o for i, o in enumerate(out)]
    return " ".join(out)


def tex_inline(s: str) -> str:
    for a, b in (("\\", r"\textbackslash{}"), ("&", r"\&"), ("%", r"\%"), ("#", r"\#"), ("_", r"\_"), ("$", r"\$")):
        s = s.replace(a, b)
    s = re.sub(r"`([^`]*)`", r"\\texttt{\1}", s)
    return re.sub(r"\*([^*]+)\*", r"\\emph{\1}", s)


def pandoc() -> str:
    try:
        import pypandoc
        return pypandoc.get_pandoc_path()
    except (ImportError, OSError):
        return shutil.which("pandoc") or sys.exit("pandoc is not here: pip install pypandoc_binary")


def make_pdf(text: str, info: dict) -> Path:
    front, out = (ROOT / "front.tex").read_text(encoding="utf-8"), ROOT / "THESIS.pdf"
    with tempfile.TemporaryDirectory() as t:
        folder = Path(t)
        shutil.copytree(FIGURES, folder / "figures")
        logo = Path("writing/figures/png/cu-logo.jpg")
        if logo.exists():
            shutil.copy(logo, folder / "cu-logo.jpg")
        (folder / "body.md").write_text(for_latex(text, info["numbers"]), encoding="utf-8")
        subprocess.run([pandoc(), "body.md", "-f", "markdown-smart-tex_math_dollars-citations+pipe_tables+raw_attribute-implicit_figures-auto_identifiers", "-t", "latex", "--top-level-division=chapter", "--syntax-highlighting=none", "--columns=60", "-o", "body.tex"], cwd=folder, check=True)
        body = (folder / "body.tex").read_text(encoding="utf-8")
        pieces = {}
        for name, title in {"abstract": "abstract", "abbreviations": "abbreviations", "symbols": "symbols", "contributions": "contributions of this thesis", "declaration": "declaration", "graphical": "graphical abstract"}.items():
            m = re.search(rf"^## {title}\n(.*?)(?=^## |\Z|^<!-- body -->|^---$)", text, re.M | re.S | re.I)
            (folder / "piece.md").write_text(pictures_for_latex(m[1]) if m else "", encoding="utf-8")
            pieces[name] = subprocess.run([pandoc(), "piece.md", "-f", "markdown-smart-tex_math_dollars-citations+pipe_tables+raw_attribute-implicit_figures", "-t", "latex", "--columns=60"], cwd=folder, check=True, capture_output=True, text=True, encoding="utf-8").stdout
        for name, piece in pieces.items():
            front = front.replace(f"@@{name.upper()}@@", piece)
        tex = front.replace("@@BODY@@", body)
        for a, b in SIGNS.items():
            tex = tex.replace(a, b)
        tex = _short_tables(_breakable(tex))
        (folder / "thesis.tex").write_text(tex, encoding="utf-8")
        for _ in range(3):
            r = subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "thesis.tex"], cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if r.returncode:
                kept = Path(tempfile.gettempdir()) / "thesis_failed.tex"
                kept.write_text(tex, encoding="utf-8")
                sys.exit(f"pdflatex failed ({kept}):\n" + "\n".join(r.stdout.split("\n")[-40:]))
        if "--wide" in sys.argv:
            print("\n".join(re.findall(r"Overfull \\hbox \((?:1[2-9]|[2-9]\d|\d{3,})\.\d+pt too wide\)[^\n]*\n[^\n]*", r.stdout)))
        wide = re.findall(r"Overfull \\hbox \((\d+)\.\d+pt too wide\)[^\n]*", r.stdout)
        bad = [int(w) for w in wide if int(w) > 12]
        print(f"   {len(bad)} line(s) more than 12 pt too wide" + (f": {sorted(bad, reverse=True)[:8]}" if bad else ""), "| missing signs:", sorted(set(re.findall(r"Unicode character (\S+)", r.stdout))))
        shutil.copy(folder / "thesis.pdf", out)
    return out


# --------------------------------------------------------------------- Word ----
def make_word() -> Path:
    from tools import make_docx
    make_docx.SRC, make_docx.OUT, make_docx.PNG, make_docx.DIAGRAM_PNG = ROOT / "THESIS.md", ROOT / "THESIS.docx", Path("writing/figures/png"), FIGURES
    make_docx.FRONT |= {"declaration", "contributions of this thesis"}
    make_docx.build().save(make_docx.OUT)
    return make_docx.OUT


def main() -> None:
    try:
        text, info = assemble()
    except Problem as e:
        sys.exit(f"{e}")
    print({k: v for k, v in info.items() if k != "numbers"})
    if "--check" in sys.argv:
        return
    (ROOT / "THESIS.md").write_text(HEADER + text.replace("<!-- body -->\n", "") + "\n", encoding="utf-8")
    print("  ", ROOT / "THESIS.md")
    for name, page in documents(text).items():
        (DOCS / name).write_text(page, encoding="utf-8")
        print("  ", DOCS / name)
    if "--md" not in sys.argv:
        print("  ", make_pdf(text, info))
        print("  ", make_word())


if __name__ == "__main__":
    main()
