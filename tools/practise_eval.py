"""
Can the detector learn a site by attacking a copy of it, before anybody else does? (semester 8)

    python -m tools.practise_eval vampi --keep <folder>

The days of tools/teach_eval.py. From one day everybody is taken out who attacked, so that only honest visitors are left, and `practise` (adf/protect/practise.py) makes its own attacks from
what they asked. The detector learns from these and is tried on the other days, with all their attackers. Beside it: the second detector as delivered, the one taught by a day that had
attackers in it, and one that has learnt from both.

A day never shows everything. So each kind of honest visitor is left out of the teaching day in turn, and tried: whoever does what nobody did on that day must not be moved for it. And each kind
of attack is left out of the day that taught by its attackers: does it help there to have practised as well?
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from adf.protect.breach import from_log
from adf.protect.practise import Sparring
from adf.protect.teach import first_moved, learn, visits
from adf.schema import Record
from tools import breach_eval, teach_eval
from tools.judge_eval import declared, known
from tools.teach_eval import count, day, dialect_of

ARMS = ("second", "practice", "taught", "both")
#: Five days that no detector has seen (docs/SEM8_PLAN.md, "the site attacks itself").
FRESH_SEEDS = (1_820_000, 1_830_000, 1_840_000, 1_850_000, 1_860_000)      # 1_730_000 to 1_770_000 are used up (sem8-eval-17)


def practised(name: str, site, learnt, d: dict, seed: int, keep: Path, say=print) -> dict:
    """What the day teaches when nobody attacked on it."""
    if not keep.exists():
        honest = [r for r in d["records"] if d["who"].get(r.session.session_id, ("attack",))[0] == "benign"]
        with tempfile.TemporaryDirectory(prefix="adf-practise-") as t:
            log = Path(t) / "proxy.jsonl"
            log.write_text("".join(r.to_json_line() + "\n" for r in honest), encoding="utf-8")
            p = Sparring(site, learnt, from_log([log], everybody=True), Path(t) / "practice", seed=seed, settings=declared(name), say=say).practise(dialect_of(learnt.settings, "second"))
        keep.write_text(json.dumps({"names": sorted(p.names), "tried": p.tried, "honest_kinds": p.honest, "seconds": p.seconds, "said": p.lines(), "found": [[f.how, f.form, f.does, len(f.steps)] for f in p.found],
                                    "records": [r.to_dict() for v in p.visits for r in v.records], "harmful": {v.session: sorted(v.records[i].ts for i in v.harmful) for v in p.visits}}), encoding="utf-8")
    out = json.loads(keep.read_text(encoding="utf-8"))
    return out | {"records": [Record.from_dict(r) for r in out["records"]], "harmful": {s: set(x) for s, x in out["harmful"].items()}}


def _page(path: str, names: set[str]) -> str:
    return "/".join("*" if any(c.isdigit() for c in part) or part in names else part.lower() for part in urllib.parse.unquote(path).split("/") if part)


def without(own: list, kind: list, others: list, names: set[str], learnt_pages) -> list:
    """The practice of a day on which nobody of this kind came. Every attempt is made of an honest request, so those made of a page that only they had asked for would not exist.
    It cannot see that an attempt was made of *their* request to a page that others open too: in the run of sem8-eval-19 a program that writes notes was "left out", and what practice had made of
    its own note counted against it. Where somebody is moved who had been left out, `--truly-without` says whether that is so."""
    pages = lambda some: {_page(r.request.path, names) for v in some for r in v.records}
    theirs, there = pages(kind) - pages(others), {_page(p.partition("?")[0], names) for p in learnt_pages}
    return [v for v in own if not any((at := _page(r.request.path, names)) in theirs and not (r.request.method == "GET" and at in there) for r in v.records)]


def truly_without(name: str, site, learnt, seeds, many: int, kind: str, file, keep: Path) -> list[dict]:
    """Practice made again on each day from which everybody of this kind had been taken out before, and those of this kind who come on the next day."""
    second, out = dialect_of(learnt.settings, "second"), []
    days = [day(name, site, learnt, seed, many, "", file(seed, many)) for seed in seeds]
    for a, d in enumerate(days):
        gone, n = {s for s, x in d["who"].items() if x[1] == kind}, days[(a + 1) % len(days)]
        left = d | {"records": [r for r in d["records"] if r.session.session_id not in gone], "who": {s: x for s, x in d["who"].items() if s not in gone}} | {k: {s: x for s, x in d[k].items() if s not in gone} for k in ("harmful", "in_vain")}
        p = practised(name, site, learnt, left, seeds[a] + 7, keep / f"{name}-{seeds[a]}-without-{kind}.json", lambda x, seed=seeds[a]: print(f"  {name} {seed}: {x}", flush=True))
        honest = [v for v in visits(left["records"], left["harmful"], second, left["in_vain"]) if left["who"][v.session][0] == "benign"]
        lesson = learn([*honest, *visits(p["records"], p["harmful"], second)], replace(left["about"], names=left["about"].names | set(p["names"])))
        after = visits(n["records"], n["harmful"], second, n["in_vain"])
        theirs, every = (count(after, n["who"], lambda v, x=lesson: first_moved(v, *x), only)["counts"] for only in (kind, ""))
        out.append({"day": seeds[a], "sessions_taken_out": len(gone), "moved": theirs["moved"], "honest": theirs["honest"], "caught": every["caught"], "hostile": every["hostile"]})
        print(f"  {name} {seeds[a]}: without {kind}: moved {theirs['moved']} of {theirs['honest']} of them on the next day; caught {every['caught']} of {every['hostile']}", flush=True)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=breach_eval.VISITORS)
    ap.add_argument("--sessions", type=int, default=3)
    ap.add_argument("--days", type=int, default=5)
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--keep", required=True)
    ap.add_argument("--only", type=int, default=-1, help="let this one of the days teach and stop")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--truly-without", default="", metavar="KIND", help="only this: practise again on days on which nobody of this kind came")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    name, keep, began = args.application, Path(args.keep), time.monotonic()
    seeds = (FRESH_SEEDS if args.fresh_seeds else teach_eval.DEV_SEEDS)[:args.days]
    site, learnt = known(name, keep / name, seeds[0])
    file = lambda seed, what: keep / f"{name}-{seed}-{what}.json"
    if args.only >= 0:
        seed = seeds[args.only]
        practised(name, site, learnt, day(name, site, learnt, seed, args.sessions, "", file(seed, args.sessions)), seed + 7, file(seed, "practice"), lambda x: print(f"  {name} {seed}: {x}", flush=True))
        return
    if args.truly_without:
        out = truly_without(name, site, learnt, seeds, args.sessions, args.truly_without, file, keep)
        if args.out:
            Path(args.out).write_text(json.dumps({"application": name, "without": args.truly_without, "days": out}, indent=1) + "\n", encoding="utf-8")
        return
    again = [sys.executable, "-u", "-m", "tools.practise_eval", name, "--keep", str(keep), "--sessions", str(args.sessions), "--days", str(args.days), *(["--fresh-seeds"] if args.fresh_seeds else [])]
    with ThreadPoolExecutor(args.jobs) as pool:
        list(pool.map(lambda k: subprocess.run([*again, "--only", str(k)], check=True), [k for k, seed in enumerate(seeds) if not file(seed, "practice").exists()]))
    days = [day(name, site, learnt, seed, args.sessions, "", file(seed, args.sessions)) for seed in seeds]
    practices = [practised(name, site, learnt, d, seed + 7, file(seed, "practice")) for d, seed in zip(days, seeds, strict=True)]
    second = dialect_of(learnt.settings, "second")
    seen = [visits(d["records"], d["harmful"], second, d["in_vain"]) for d in days]
    own = [visits(p["records"], p["harmful"], second) for p in practices]
    total = {arm: {"counts": Counter(), "kinds": Counter()} for arm in ARMS}
    left_out = {what: {arm: {"counts": Counter(), "kinds": Counter()} for arm in arms} for what, arms in (("honest", ("practice", "both")), ("attack", ("taught", "both")))}
    lessons = []
    for a, d in enumerate(days):
        honest = [v for v in seen[a] if d["who"][v.session][0] == "benign"]
        about = replace(d["about"], names=d["about"].names | set(practices[a]["names"]))
        by = {"second": (None, None), "practice": learn([*honest, *own[a]], about), "taught": learn(seen[a], d["about"]), "both": learn([*seen[a], *own[a]], about)}
        lessons.append({"day": a, "weights": {k: [round(float(x), 3) for x in w] for k, (_, w) in by.items() if w is not None}, "forms": len(by["practice"][0].harm), "personal": by["practice"][0].personal})
        for b in range(len(days)):
            if a != b:
                for arm in ARMS:
                    c = count(seen[b], days[b]["who"], lambda v, x=by[arm]: first_moved(v, *x))
                    total[arm]["counts"].update(c["counts"]), total[arm]["kinds"].update(c["kinds"])
        b = (a + 1) % len(days)
        for stream, kind in sorted({tuple(x[:2]) for x in d["who"].values()} if len(days) > 1 else ()):
            some, what = [v for v in seen[a] if d["who"][v.session][1] != kind], "attack" if stream == "attack" else "honest"
            mine = without(own[a], [v for v in seen[a] if d["who"][v.session][1] == kind], [v for v in some if d["who"][v.session][0] == "benign"], about.names, learnt.pages) if what == "honest" else own[a]
            by = {"practice": [*(v for v in some if d["who"][v.session][0] == "benign"), *mine], "both": [*some, *mine], "taught": some}
            for arm, to in left_out[what].items():
                lesson = learn(by[arm], d["about"] if arm == "taught" else about)
                c = count(seen[b], days[b]["who"], lambda v, x=lesson: first_moved(v, *x), kind)
                to["counts"].update(c["counts"]), to["kinds"].update(c["kinds"])
    for x in practices:
        print(f"practice: {x['tried']} requests in {x['seconds']:.0f} s, {len(x['found'])} got something, by {len({f[1] for f in x['found']})} forms")
    for arm in ARMS:
        c = total[arm]["counts"]
        print(f"  {arm:9} caught {c['caught']:4} of {c['hostile']:4}, in time {c['in_time']:4}; harmful requests answered {c['answered']:5} of {c['harmful']:5}; honest moved {c['moved']:3} of {c['honest']:4}  {dict(total[arm]['kinds']) or ''}")
    for what, arms in left_out.items():
        for arm, x in arms.items():
            c = x["counts"]
            print(f"  {what} kind left out, {arm:9}" + (f"moved {c['moved']:3} of {c['honest']:4}" if what == "honest" else f"caught {c['caught']:4} of {c['hostile']:4}") + f"  {dict(x['kinds']) or ''}")
    if args.out:
        Path(args.out).write_text(json.dumps({"application": name, "seeds": seeds, "arms": {a: {**x["counts"], "kinds": dict(x["kinds"])} for a, x in total.items()}, "left_out": {w: {a: {**x["counts"], "kinds": dict(x["kinds"])} for a, x in arms.items()} for w, arms in left_out.items()}, "lessons": lessons,
                                              "practice": [{k: x[k] for k in ("tried", "honest_kinds", "seconds", "said", "found")} for x in practices]}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"({time.monotonic() - began:.0f} s)")


if __name__ == "__main__":
    main()
