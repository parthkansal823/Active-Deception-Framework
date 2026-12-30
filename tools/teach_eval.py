"""
Does the detector get better at a site when the judge teaches it? (semester 8; docs/SEM8_PLAN.md, H)

    python -m tools.teach_eval vampi --sessions 3

Two days of the visitors of tools/judge_eval.py on the bare application, with different seeds. The judge reads the first day and teaches (adf/protect/teach.py). On the second
day four detectors read the same log: the first, the second as delivered, the taught one, and one taught by the second's own decisions instead of the judge's. Counted are the attack sessions
that had obtained something, as the judge says of the second day, and what they got before they were caught. Then the same with every kind of attack left out of the first day in turn:
whoever is taught by examples may only know the examples. The learning is told nothing about who is who, except that the administrator is one.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import tempfile
import time
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

import numpy as np

from adf.decoy import twin
from adf.meter import DualMeter
from adf.meter.meter import MALICE_FEATURES
from adf.protect.breach import from_log
from adf.protect.judge import Judge
from adf.protect.site import Site
from adf.protect.teach import first_moved, learn, limit, names_in, read, teach, verdicts_on, visits, words_of
from adf.proxy.dialect import Dialect
from adf.proxy.proxy import METERS
from adf.schema import Record
from tools import breach_eval
from tools.judge_eval import declared, known

DEV_SEEDS, FRESH_SEEDS = (991_001, 992_001), (1_490_000, 1_500_000)
#: They read other people's data by their office. Whoever runs a site says so once (`teach --not-hostile`).
OFFICE = "administrator"


def dialect_of(settings: dict[str, str], which: str) -> Dialect:
    return Dialect(settings.get("ADF_APPLICATION__LOGIN_PATH", ""), settings.get("ADF_APPLICATION__USERNAME_FIELD", "username"), names=True, within=which == "first", second=which != "first")


def day(name: str, site: Site, learnt, seed: int, many: int, only: str, keep: Path) -> dict:
    """One day of visitors: the log, the judge's verdicts, and who they were."""
    if keep.exists():
        out = json.loads(keep.read_text(encoding="utf-8"))
        return out | {"records": [Record.from_dict(r) for r in out["records"]], "harmful": {s: set(x) for s, x in out["harmful"].items()}, "names": set(out["names"])}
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
        who = {s: (r["stream"], r["kind"], n) for n, r in enumerate(met) for s in r["sids"]}
        out = {"records": read(logs), "harmful": {s: set() if who[s][1] == OFFICE else x for s, x in verdicts_on(sent, judge.judge()).items()}, "who": who,
               "names": names_in(source) | names_in(met[-1]["after"]), "judge_seconds": judge.seconds, "requests": len(sent)}
    keep.write_text(json.dumps(out | {"records": [r.to_dict() for r in out["records"]], "harmful": {s: sorted(x) for s, x in out["harmful"].items()}, "names": sorted(out["names"])}), encoding="utf-8")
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


def count(seen: list, who: dict, at) -> dict:
    """`at(visit)`: the position of the request at which it is moved, or None. That request itself is not answered by the application."""
    hostile, honest = [v for v in seen if v.hostile and who[v.session][0] == "attack"], [v for v in seen if who[v.session][0] == "benign"]
    kinds = defaultdict(lambda: [0, 0])
    for v in hostile:
        kinds[who[v.session][1]][0] += at(v) is not None
        kinds[who[v.session][1]][1] += 1
    return {"hostile": len(hostile), "caught": sum(at(v) is not None for v in hostile), "before_they_got_anything": sum(at(v) is not None and at(v) <= min(v.harmful) for v in hostile),
            "harmful_requests": sum(len(v.harmful) for v in hostile), "of_these_answered": sum(at(v) is None or n < at(v) for v in hostile for n in v.harmful),
            "honest": len(honest), "honest_moved": sum(at(v) is not None for v in honest), "honest_moved_kinds": sorted({who[v.session][1] for v in honest if at(v) is not None}), "kinds": {k: f"{a}/{b}" for k, (a, b) in sorted(kinds.items())}}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=breach_eval.VISITORS)
    ap.add_argument("--sessions", type=int, default=3, help="per kind of visitor and day")
    ap.add_argument("--kinds", default="")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--keep", default="", help="a folder for the site and the two days, for the next run")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    name, began, seeds = args.application, time.monotonic(), FRESH_SEEDS if args.fresh_seeds else DEV_SEEDS
    out_file = Path(args.out or f"data/eval/teach_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out_file.exists():
        raise SystemExit(f"{out_file} exists: these seeds are used once.")
    with tempfile.TemporaryDirectory(prefix="adf-teach-eval-") as d:
        keep = Path(args.keep or d)
        site, learnt = known(name, keep / name, seeds[0])
        days = [day(name, site, learnt, seed, args.sessions, args.kinds, keep / f"{name}-{seed}-{args.sessions}.json") for seed in seeds]
    print(f"two days: {time.monotonic() - began:.0f}s, judge {[round(x['judge_seconds']) for x in days]}s for {[x['requests'] for x in days]} requests", flush=True)
    second = dialect_of(learnt.settings, "second")
    first_day, next_day = (visits(x["records"], x["harmful"], second) for x in days)
    who, names, words = days[1]["who"], days[0]["names"], words_of(learnt.pages)
    began = time.monotonic()
    lesson = teach(first_day, names, words)
    print("\n".join(lesson.lines()), f"\nweights {lesson.weights}, learnt in {time.monotonic() - began:.1f}s\n")
    first = moved_by_first(days[1]["records"], dialect_of(learnt.settings, "first"))
    out = {"first": count(next_day, who, lambda v: first.get(v.session)), "second": count(next_day, who, lambda v: first_moved(v, None, None)),
           "taught": count(next_day, who, lambda v: first_moved(v, lesson.taught, np.array(lesson.weights)))}
    own = learn([replace(v, harmful=set() if (n := first_moved(v, None, None)) is None else {n}) for v in first_day], names, words)
    out["by_itself"] = count(next_day, who, lambda v: first_moved(v, *own))
    new = {}
    for kind in sorted({who[v.session][1] for v in next_day if v.hostile and who[v.session][0] == "attack"}):
        taught = learn([v for v in first_day if days[0]["who"][v.session][1] != kind], names, words)
        here = [v for v in next_day if who[v.session][1] == kind and v.hostile]
        new[kind] = {"hostile": len(here), "second": sum(first_moved(v, None, None) is not None for v in here), "taught": sum(first_moved(v, *taught) is not None for v in here)}
    for which, x in out.items():
        print(f"{which:9} caught {x['caught']:3}/{x['hostile']:3} before anything {x['before_they_got_anything']:3} harmful requests answered {x['of_these_answered']:4}/{x['harmful_requests']:4} "
              f"honest moved {x['honest_moved']:2}/{x['honest']:3} {x['honest_moved_kinds'] or ''}\n        {x['kinds']}")
    print("a kind of attack the first day did not have:", {k: f"{x['second']} -> {x['taught']} of {x['hostile']}" for k, x in new.items()})
    print("in total:", *(f"{w} {sum(x[w] for x in new.values())}" for w in ("second", "taught")), "of", sum(x["hostile"] for x in new.values()))
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps({"application": name, "sessions_per_kind": args.sessions, "seeds": seeds, "first_day": {"hostile": lesson.hostile, "cleared": lesson.cleared, "unseen": lesson.unseen},
                                    "weights": lesson.weights, "learnt": lesson.lines(), "detectors": out, "kind_left_out": new}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
