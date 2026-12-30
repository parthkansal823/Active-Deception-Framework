"""
Does the detector get better at a site when the judge teaches it? (semester 8; docs/SEM8_PLAN.md, H)

    python -m tools.teach_eval vampi --keep <folder>

Five days of the visitors of tools/judge_eval.py on the bare application, with different seeds. The judge reads each of them. Then every day teaches (adf/protect/teach.py) and is tried on each of
the other four: twenty lessons. On the day of the trial four detectors read the same log: the first, the second as delivered, the taught one, and one taught by the second's own decisions
instead of the judge's. Counted are the attack sessions that had obtained something, as the judge says of that day, and what they got before they were caught.

Whoever is taught by examples may only know the examples. So every kind of attack is left out of the teaching day in turn, and so is every kind of honest visitor: a day never shows all that
people do. The learning is told nothing about who is who, except that the administrator is one.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path

import numpy as np

from adf.decoy import twin
from adf.meter import DualMeter
from adf.meter.meter import MALICE_FEATURES
from adf.protect.breach import from_log
from adf.protect.judge import Judge
from adf.protect.site import Site
from adf.protect.teach import About, about, first_moved, learn, limit, read, verdicts_on, visits
from adf.proxy.dialect import Dialect
from adf.proxy.proxy import METERS
from adf.schema import Record
from tools import breach_eval
from tools.judge_eval import declared, known

DEV_SEEDS = (991_001, 992_001, 994_001, 995_001, 996_001)
#: 1_490_000 and 1_500_000 were used for the first version of `teach`, which knew only one pair of days, and 1_530_000 to 1_570_000 for the second (data/eval/teach_days_*.json).
FRESH_SEEDS = (1_580_000, 1_590_000, 1_600_000, 1_610_000, 1_620_000)
#: They read other people's data by their office. Whoever runs a site says so once (`teach --not-hostile`).
OFFICE = "administrator"
ARMS = ("first", "second", "taught", "by_itself")


def dialect_of(settings: dict[str, str], which: str) -> Dialect:
    return Dialect(settings.get("ADF_APPLICATION__LOGIN_PATH", ""), settings.get("ADF_APPLICATION__USERNAME_FIELD", "username"), names=True, within=which == "first", second=which != "first")


def day(name: str, site: Site, learnt, seed: int, many: int, only: str, keep: Path) -> dict:
    """One day of visitors: the log, the judge's verdicts, and who they were."""
    if keep.exists():
        out = json.loads(keep.read_text(encoding="utf-8"))
        return out | {"records": [Record.from_dict(r) for r in out["records"]], "harmful": {s: set(x) for s, x in out["harmful"].items()}, "in_vain": {s: set(x) for s, x in out["in_vain"].items()}, "about": About(set(out["about"]["names"]), set(out["about"]["words"]), out["about"]["own"])}
    with tempfile.TemporaryDirectory(prefix="adf-teach-") as d:
        work = Path(d)
        source = work / "before.sqlite"
        site.snapshot(source)
        with contextlib.closing(sqlite3.connect(source)) as conn:
            plan = twin.read_plan(conn, overrides=learnt.overrides)
        met = breach_eval.sessions(name, site, plan, source, work, seed, many, only, learnt)
        logs = sorted(work.glob("proxy*.jsonl"))
        sent = from_log(logs, [s for r in met for s in r["sids"]])
        judge = Judge(Site(**{**vars(site), "database": str(source), "inside": site.inside}), learnt, sent, seed=seed + 100, settings=declared(name))
        who, verdicts = {s: (r["stream"], r["kind"], n) for n, r in enumerate(met) for s in r["sids"]}, judge.judge()
        out = {"records": read(logs), "harmful": {s: set() if who[s][1] == OFFICE else x for s, x in verdicts_on(sent, verdicts).items()}, "in_vain": verdicts_on(sent, verdicts, "in_vain"), "who": who,
               "about": about(learnt, source, met[-1]["after"]), "judge_seconds": judge.seconds, "requests": len(sent)}
    keep.write_text(json.dumps(out | {"records": [r.to_dict() for r in out["records"]], **{k: {s: sorted(x) for s, x in out[k].items()} for k in ("harmful", "in_vain")},
                                      "about": {k: sorted(v) if isinstance(v, set) else v for k, v in asdict(out["about"]).items()}}), encoding="utf-8")
    return out


def moved_by_first(records, dialect: Dialect) -> dict[str, int]:
    meter, measures, count, out = DualMeter.load(METERS["first"]), {}, defaultdict(int), {}
    for r in records:
        s = r.session.session_id
        vector = measures.setdefault(s, dialect.extractor()).observe(dialect.for_meter(r))
        if meter.malice.logit(np.array([vector[f] for f in MALICE_FEATURES], dtype=float)) > limit():
            out.setdefault(s, count[s])
        count[s] += 1
    return out


def count(seen: list, who: dict, at, only: str = "") -> dict:
    """`at(visit)`: the position of the request at which it is moved, or None. That request itself is not answered by the application."""
    out, kinds = Counter(), Counter()
    for v in seen:
        stream, kind, _ = who[v.session]
        if only and kind != only or stream == "attack" and not v.hostile:
            continue
        n = at(v)
        if stream == "attack":
            out.update(hostile=1, caught=n is not None, in_time=n is not None and n <= min(v.harmful), harmful=len(v.harmful), answered=sum(n is None or k < n for k in v.harmful))
            kinds[f"missed {kind}"] += n is None
        else:
            out.update(honest=1, moved=n is not None)
            kinds[f"moved {kind}"] += n is not None
    return {"counts": out, "kinds": +kinds}


# -- the lessons, each in a process of its own ------------------------------------------------------

_DAYS: list[dict] = []


def _take(days: list[dict], settings: dict[str, str]) -> None:
    second = dialect_of(settings, "second")
    _DAYS[:] = [d | {"visits": visits(d["records"], d["harmful"], second, d["in_vain"])} for d in days]


def lesson(job: tuple[int, int, str, bool]) -> tuple[tuple, dict]:
    """Day `a` teaches, without the visitors of kind `left`, and day `b` tries."""
    a, b, left, honest = job
    day_a, day_b = _DAYS[a], _DAYS[b]
    seen = [v for v in day_a["visits"] if day_a["who"][v.session][1] != left]
    lessons = {"second": (None, None), "taught": learn(seen, day_a["about"])}
    if not left:
        lessons["by_itself"] = learn([replace(v, harmful=set() if (n := first_moved(v, None, None)) is None else {n}) for v in seen], day_a["about"])
    out = {name: count(day_b["visits"], day_b["who"], lambda v, by=by: first_moved(v, *by), left) for name, by in lessons.items()}
    return job, out | {"weights": [round(float(w), 3) for w in lessons["taught"][1]]}


def add(results: list[tuple[tuple, dict]]) -> dict:
    out: dict = {}
    for _, found in results:
        for name, x in found.items():
            if name != "weights":
                here = out.setdefault(name, {"counts": Counter(), "kinds": Counter()})
                here["counts"].update(x["counts"]), here["kinds"].update(x["kinds"])
    return {name: {**x["counts"], "kinds": dict(x["kinds"])} for name, x in out.items()}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=breach_eval.VISITORS)
    ap.add_argument("--sessions", type=int, default=3, help="per kind of visitor and day")
    ap.add_argument("--kinds", default="")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--keep", default="", help="a folder for the site and its days, for the next run")
    ap.add_argument("--only", type=int, default=-1, help="make this one of the days and stop")
    ap.add_argument("--jobs", type=int, default=2, help="so many days at the same time")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    name, began, seeds = args.application, time.monotonic(), FRESH_SEEDS if args.fresh_seeds else DEV_SEEDS
    out_file = Path(args.out or f"data/eval/teach_third_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out_file.exists():
        raise SystemExit(f"{out_file} exists: these seeds are used once.")
    with tempfile.TemporaryDirectory(prefix="adf-teach-eval-") as d:
        keep = Path(args.keep or d)
        site, learnt = known(name, keep / name, seeds[0])
        file = lambda seed: keep / f"{name}-{seed}-{args.sessions}.json"
        if args.only >= 0:
            day(name, site, learnt, seeds[args.only], args.sessions, args.kinds, file(seeds[args.only]))
            return
        again = [sys.executable, "-m", "tools.teach_eval", name, "--keep", str(keep), "--sessions", str(args.sessions), "--kinds", args.kinds, *(["--fresh-seeds"] if args.fresh_seeds else [])]
        with ThreadPoolExecutor(args.jobs) as pool:
            list(pool.map(lambda k: subprocess.run([*again, "--only", str(k)], check=True), [k for k, seed in enumerate(seeds) if not file(seed).exists()]))
        days = [day(name, site, learnt, seed, args.sessions, args.kinds, file(seed)) for seed in seeds]
    print(f"{len(days)} days in {time.monotonic() - began:.0f}s, judge {[round(x['judge_seconds']) for x in days]}s for {[x['requests'] for x in days]} requests", flush=True)
    kinds = {stream: sorted({x[1] for d in days for x in d["who"].values() if x[0] == stream}) for stream in ("attack", "benign")}
    whole = [(a, b, "", False) for a in range(len(days)) for b in range(len(days)) if a != b]
    without = [(a, (a + 1) % len(days), kind, stream == "benign") for stream in kinds for kind in kinds[stream] for a in range(len(days))]
    with ProcessPoolExecutor(6, initializer=_take, initargs=(days, learnt.settings)) as pool:
        done = list(pool.map(lesson, whole + without))
    _take(days, learnt.settings)
    result = {"every_other_day": add(done[:len(whole)]), "attack_left_out": add([x for x in done[len(whole):] if not x[0][3]]), "honest_left_out": add([x for x in done[len(whole):] if x[0][3]])}
    first = [(k, {"first": count(d["visits"], d["who"], lambda v, m=moved_by_first(d["records"], dialect_of(learnt.settings, "first")): m.get(v.session))}) for k, d in enumerate(_DAYS)]
    result["every_other_day"]["first"] = add(first * (len(days) - 1))["first"]
    worst = min(done[:len(whole)], key=lambda x: (x[1]["taught"]["counts"]["caught"] / max(x[1]["taught"]["counts"]["hostile"], 1), -x[1]["taught"]["counts"]["answered"]))
    for title, arms in result.items():
        print(f"{title.replace('_', ' ')}:")
        for arm in (x for x in ARMS if x in arms):
            c = defaultdict(int, arms[arm])
            print(f"  {arm:9} caught {c['caught']:4} of {c['hostile']:4}, in time {c['in_time']:4}; harmful requests answered {c['answered']:5} of {c['harmful']:5}; honest moved {c['moved']:3} of {c['honest']:4}  {c['kinds'] or ''}")
    print("the worst of the lessons:", worst[0][:2], dict(worst[1]["taught"]["counts"]), "weights", worst[1]["weights"], f"({time.monotonic() - began:.0f}s)")
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps({"application": name, "sessions_per_kind": args.sessions, "seeds": seeds, "own": [d["about"].own for d in days], **result,
                                    "lessons": [{"teaches": x[0][0], "tries": x[0][1], "weights": x[1]["weights"], **{arm: dict(x[1][arm]["counts"]) for arm in ("second", "taught")}} for x in done[:len(whole)]]},
                                   indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
