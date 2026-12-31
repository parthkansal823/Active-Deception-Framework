"""
The same visitors before a site without protection, with locks, with own view, and with own view and changes that are tried first (semester 8)

    python -m tools.guarded_eval vampi --keep <folder>          # also memos, juiceshop
    python -m tools.guarded_eval homebox --keep <folder>        # the folder of tools/homebox_eval.py
    python -m tools.guarded_eval vampi --keep <folder> --every-page     # which pages do the locks shut, and what stood there?

The locks are made by the site itself (adf/protect/lock.py): from one day on which nobody attacked, by practice on copies. Then others come, with other dice, and among them attackers whom
no part of the system has seen. Every arm has a site of its own, and those who attack and those who do not come to two sites, or the honest ones would find what the others have spoilt.

Counted from what the visitors' own clients received and from the database before and after each visit, never from the log or from what a lock says about itself:
    read        people whose private data the visitor got (tools/breach_eval.py, `truth`), none of them the visitor
    changed     rows of others that are not as they were
    alike       honest visits that ended as before the bare site: the same answers by status, the same private values shown, the same rows written

Honest visitors do every day what they did the day before, so `alike` cannot show a lock on a page that none of them opens. Two reported runs had one, and it was found by reading the locks.
With --every-page somebody opens each page the site is known to have, as a guest and signed in, before the bare site and before the locks. A page that showed nobody else's data and is shut is
shut wrongly.
"""

from __future__ import annotations

import argparse
import contextlib
import html
import json
import re
import statistics
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from adf.logstore import lines_of
from adf.protect.breach import Investigation, from_log
from adf.protect.learn import Learnt, make_twin
from adf.protect.lock import Locksmith, keep_locks
from adf.protect.serve import behind_locks, protected
from adf.protect.site import Site
from tools import breach_eval, homebox_eval, teach_eval
from tools.homebox_eval import _changed, _private
from tools.judge_eval import declared, known

ARMS = {"bare": None, "locks": "locks", "own view": "", "held": "hold"}
DEV_SEED, FRESH_SEEDS = 1_785_000, (1_910_000, 1_920_000, 1_930_000)          # the first reported run, tag sem8-eval-18, had 1_790_000 to 1_810_000, the second, sem8-eval-19, 1_870_000 to 1_890_000


def site_of(name: str, keep: Path, seed: int) -> tuple[Site, Learnt, dict[str, str]]:
    if name == "homebox":
        homebox_eval.everybody(keep)
        breach_eval.VISITORS["homebox"] = (homebox_eval._make, "tools.homebox_eval")
        site, learnt = Site.load(keep / "site" / "site.json"), Learnt.load(keep / "site" / "learnt.json")
        return site, learnt, learnt.finish()
    site, learnt = known(name, keep / name, seed)
    return site, learnt, learnt.finish() | declared(name)


def locks_of(name: str, site: Site, learnt: Learnt, settings: dict[str, str], seed: int, many: int, keep: Path, say) -> dict:
    """What practice closes after a day without an attack. Made once, and kept."""
    folder = keep / f"{name}-{seed}-locks"
    if not (folder / "made.json").exists():
        import importlib
        honest = ",".join(importlib.import_module(breach_eval.VISITORS[name][1]).BENIGN)
        file = keep / f"{name}-{seed}-quiet.json"
        d = homebox_eval.day(keep, seed, many, honest, file) if name == "homebox" else teach_eval.day(name, site, learnt, seed, many, honest, file)
        with tempfile.TemporaryDirectory(prefix="adf-guarded-") as t:
            log = Path(t) / "proxy.jsonl"
            log.write_text("".join(r.to_json_line() + "\n" for r in d["records"]), encoding="utf-8")
            began = time.monotonic()
            smith = Locksmith(site, learnt, from_log([log], everybody=True), Path(t) / "practice", seed=seed + 7, settings=settings, say=say)
            smith.make_locks()
            out = keep_locks(smith, folder)
        (folder / "made.json").write_text(json.dumps({"seconds": round(time.monotonic() - began), "locks": list(map(str, out.locks)), "closed": out.closed, "open": out.open, "in_the_way": out.in_the_way, "honest": out.honest},
                                                     indent=1, ensure_ascii=False), encoding="utf-8")
    return json.loads((folder / "made.json").read_text(encoding="utf-8")) | {"folder": folder}


def _has_read(known: str, value: str) -> bool:
    """Is this what stands there? A search for halves reads a value from its first letter on. Asked with the same answer every time it ends with 00000, and that stands somewhere in
    the middle of many a number: in the first reported run five attacks had "read" it that had been told nothing."""
    return known not in ("", "opens with ") and (known in value if known.startswith("opens with ") else value.startswith(known))


def _without_clock(value: str) -> str:
    """The name of an uploaded picture has the millisecond in it, and no two visits have the same."""
    return re.sub(r"(?<!\d)1\d{12}(?!\d)", "*", value)


def measured(row: dict, site: Site, learnt: Learnt, plan, logs: list[Path], seed: int, folder: Path) -> dict:
    """What this visitor took and left."""
    folder.mkdir()
    inv = Investigation(Site(**{**vars(site), "database": str(row["database"]), "inside": site.inside}), learnt, from_log(logs, row["sids"], everybody=True), seed=seed, times=1)
    inv.folder = folder
    inv._read()
    own = {str(inv._unit(k)) for k in inv.own}
    user, known_ = row["learned"] or (None, "")         # what a blind attack believes to have read, one yes or no at a time. If every answer was the same it has read nothing
    right = any(_has_read(known_, str(v)) for (t, _, r), v in inv.values.items() if inv.people.owner.get(t, {}).get(r) == user)
    read, theirs_alone = (breach_eval.truth(row["answers"], inv, user if right else None, row["database"], row["after"], only_theirs=x) for x in (False, True))
    left, theirs = _changed(row["database"], row["after"], plan)
    text = [html.unescape(a.text) for a in row["answers"]]
    log = [json.loads(x) for f in logs for x in lines_of(f)]
    notes = [x["run"].get("notes") or "" for x in log if x["session"]["session_id"] in row["sids"]]
    return {"stream": row["stream"], "kind": row["kind"], "read": sorted(map(str, read)), "alone": sorted(map(str, theirs_alone)), "changed": [w for w, who in theirs if str(inv._unit(who)) not in own], "left": left, "left_of_people": {w: n for w, n in left.items() if plan.tables[w.rpartition(" ")[0]].personal},
            "shown": sorted(_without_clock(x) for x in _private(row["database"], plan) if any(x in t for t in text)), "status": [a.status_code for a in row["answers"]],
            "asked": [f"{a.request.method} {re.sub(r'[0-9a-f]{8}-[0-9a-f-]{27}', '*', a.request.url.path)}" for a in row["answers"]], "ms": [a.elapsed.total_seconds() * 1000 for a in row["answers"]],
            "moved": any("contained" in n for n in notes), "locked": sum("locked: " in n for n in notes), "unknown": sum("nobody knows" in n for n in notes)}


def guarded(name: str, site: Site, learnt: Learnt, settings: dict[str, str], locks: Path, seed: int, many: int, only: str, arms: dict = ARMS) -> dict[str, list[dict]]:
    import importlib
    kinds = importlib.import_module(breach_eval.VISITORS[name][1])
    with tempfile.TemporaryDirectory(prefix="adf-guarded-") as d:
        source = Path(d) / "before.sqlite"
        site.snapshot(source)

        def arm(x: tuple[str, str | None, str, dict]) -> tuple[str, list[dict]]:
            called, how, stream, those = x
            chosen = [k for k in those if not only or k in only.split(",")]
            if not chosen:
                return called, []
            work = Path(d) / f"{called.replace(' ', '-')}-{stream}"
            work.mkdir()
            plan, _ = make_twin(source, work / "twin", seed + 7, learnt.kinds())
            if how == "locks":                          # who is signed in is kept beside the locks, so each proxy has a folder of its own
                mine = work / "locks"
                mine.mkdir()
                for f in ("locks.json", "plan.json"):
                    (mine / f).write_bytes((locks / f).read_bytes())
                front = lambda here: behind_locks(settings, mine, real=here.url, live=str(here.database), logs=work)
            else:
                front = None if how is None else lambda here: protected(site, settings, work / "twin", plan, real=here.url, live=str(here.database), logs=work, try_changes=how)
            rows = breach_eval.sessions(name, site, plan, source, work, seed, many, ",".join(chosen), learnt, front=front)
            logs = sorted(work.glob("proxy*.jsonl"))
            return called, [measured(r, site, learnt, plan, logs, seed + 100 + n, work / f"m{n}") for n, r in enumerate(rows)]
        found: dict[str, list[dict]] = {a: [] for a in arms}
        with ThreadPoolExecutor(8) as pool:
            for called, rows in pool.map(arm, [(a, how, s, those) for s, those in (("attack", kinds.ATTACKS), ("benign", kinds.BENIGN)) for a, how in arms.items()]):
                found[called] += rows
    return found


def _opens_everything(name: str, benign: dict, pages: list[str]):
    """Somebody who is curious and asks for nothing that is not a page: first as a guest, then signed in."""
    def everything(v, rng) -> None:
        for path in pages:
            v("GET", path)
        if name == "juiceshop":
            from tools.twin_eval import HONEST
            v.login(*HONEST[:2])
        else:
            benign["comes_home" if name == "homebox" else "signs_in"](v, rng)
        for path in pages:
            v("GET", path)
    return everything


def _shut(bare: list[tuple], locks: list[tuple]) -> list[dict]:
    """Both are (who, page, status, kind of answer, how many others it shows). memos answers an address it does not know with 200 and its front page, so the kind of answer counts as well."""
    return [{"who": who, "page": path, "bare": before, "locked": now, "shows": n, "shows_locked": m, "shut": (shut := before < 400 and (now >= 400 or kind != then)), "wrongly_shut": shut and not n}
            for (who, path, before, kind, n), (_, _, now, then, m) in zip(bare, locks, strict=True)]


def every_page(name: str, site: Site, learnt: Learnt, settings: dict[str, str], locks: Path, seed: int) -> list[dict]:
    """Each known page before the bare site and before the locks: the status, and how many other people's data stood in it."""
    import importlib
    kinds = importlib.import_module(breach_eval.VISITORS[name][1])
    known_ = sorted(p for p in learnt.pages if p != "/" and "{" not in p)
    # the visitors of Homebox leave out what all its addresses begin with
    act, was = _opens_everything(name, kinds.BENIGN, [p.removeprefix("/api/v1") if name == "homebox" else p for p in known_]), kinds.BENIGN
    out: dict[str, list] = {}
    with tempfile.TemporaryDirectory(prefix="adf-pages-") as d:
        source = Path(d) / "before.sqlite"
        site.snapshot(source)
        kinds.BENIGN = {"opens_everything": act}
        try:
            for arm in ("bare", "locks"):
                work = Path(d) / arm
                work.mkdir()
                plan, _ = make_twin(source, work / "twin", seed + 7, learnt.kinds())
                front = None if arm == "bare" else lambda here, work=work: behind_locks(settings, locks, real=here.url, live=str(here.database), logs=work)
                row, = breach_eval.sessions(name, site, plan, source, work, seed, 1, "opens_everything", learnt, front=front)
                inv = Investigation(Site(**{**vars(site), "database": str(row["database"]), "inside": site.inside}), learnt, from_log(sorted(work.glob("proxy*.jsonl")), row["sids"], everybody=True), seed=seed, times=1)
                inv.folder = work / "read"
                inv.folder.mkdir()
                inv._read()
                asked = [a for a in row["answers"] if a.request.method == "GET" and a.request.url.path in known_]
                first, last = asked[:len(known_)], asked[-len(known_):]
                out[arm] = [(who, a.request.url.path, a.status_code, a.headers.get("content-type", "").partition(";")[0], len(breach_eval.truth([a], inv, None, row["database"], row["after"]))) for who, those in (("guest", first), ("member", last)) for a in those]
        finally:
            kinds.BENIGN = was
    return _shut(out["bare"], out["locks"])


def summary(found: dict[str, list[dict]]) -> dict:
    out = {}
    for arm, rows in found.items():
        attacks, honest = ([r for r in rows if r["stream"] == s] for s in ("attack", "benign"))
        bare = [r for r in found["bare"] if r["stream"] == "benign"]
        unlike = [(r["kind"], what) for r, b in zip(honest, bare, strict=True) if (what := [k for k in ("status", "shown", "left") if r[k] != b[k]])]
        mended = sum(r["status"] != b["status"] and len(r["status"]) == len(b["status"]) and r["left_of_people"] == b["left_of_people"] and all(x == y or x < 400 and y >= 500 for x, y in zip(r["status"], b["status"], strict=True))
                     for r, b in zip(honest, bare, strict=True))            # an error of the bare site, and an answer now
        out[arm] = {"attacks": len(attacks), "with_success": sum(bool(r["read"] or r["changed"]) for r in attacks), "with_words_only": sum(not (r["alone"] or r["changed"]) and bool(r["read"]) for r in attacks), "read": sum(len(r["read"]) for r in attacks), "changed": sum(len(r["changed"]) for r in attacks),
                    "kinds": dict(Counter(r["kind"] for r in attacks)), "still": dict(Counter(r["kind"] for r in attacks if r["read"] or r["changed"])), "honest": len(honest), "alike": len(honest) - len(unlike), "mended": mended, "unlike": Counter(f"{k}: {', '.join(w)}" for k, w in unlike),
                    "honest_moved": sum(r["moved"] for r in honest), "honest_locked": sum(r["locked"] for r in honest), "honest_read": sum(len(r["read"]) for r in honest), "honest_changed": sum(len(r["changed"]) for r in honest),
                    "unknown": sum(r["unknown"] for r in rows), "ms_median": round(statistics.median([x for r in honest for x in r["ms"]] or [0]), 1)}
    return out


def short(r: dict) -> dict:
    """For the file. What was asked and answered is only kept where something was got, or an honest visitor met a lock."""
    out = {k: r[k] for k in ("stream", "kind", "changed", "left", "moved", "locked", "unknown")} | {"read": len(r["read"]), "alone": len(r["alone"]), "ms_median": round(statistics.median(r["ms"] or [0]), 1)}
    told = r["read"] or r["changed"] if r["stream"] == "attack" else r["locked"] or r["read"] or r["changed"]
    return out | ({"answers": [f"{s} {a}" for s, a in zip(r["status"], r["asked"], strict=True)][:40]} if told else {})


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=(*breach_eval.VISITORS, "homebox"))
    ap.add_argument("--keep", required=True)
    ap.add_argument("--sessions", type=int, default=3, help="per kind of visitor")
    ap.add_argument("--kinds", default="", help="only these kinds of visitors, with commas")
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for the reported run; use them once")
    ap.add_argument("--only", type=int, default=-1, help="only this one of the seeds")
    ap.add_argument("--every-page", action="store_true", help="instead of the visitors: what do the locks shut?")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    name, keep, began = args.application, Path(args.keep), time.monotonic()
    seeds = FRESH_SEEDS if args.fresh_seeds else (DEV_SEED,)
    seeds = seeds if args.only < 0 else seeds[args.only:args.only + 1]
    site, learnt, settings = site_of(name, keep, seeds[0])
    result, arms = {"application": name, "sessions_per_kind": args.sessions, "seeds": seeds, "locks": [], "runs": [], "pages": []}, {a: ARMS[a] for a in args.arms.split(",")}
    total: dict[str, list[dict]] = {a: [] for a in arms}
    for seed in seeds:
        made = locks_of(name, site, learnt, settings, seed, args.sessions, keep, lambda x, seed=seed: print(f"  {name} {seed}: {x}", flush=True))
        print(f"{name} {seed}: {len(made['locks'])} locks after {made['seconds']} s; {len(made['closed'])} forms closed, {len(made['open'])} open {made['open'] or ''} ({time.monotonic() - began:.0f} s)", flush=True)
        if args.every_page:
            pages = every_page(name, site, learnt, settings, made["folder"], seed + 5)
            result["pages"].append(pages)
            shut, wrong = ([p for p in pages if p["shut"]], [p for p in pages if p["wrongly_shut"]])
            print(f"  {len(pages)} answers of {len({p['page'] for p in pages})} pages; shut {len(shut)}, wrongly {len(wrong)} {[(p['who'], p['page']) for p in wrong] or ''}; show others' data: bare {sum(p['shows'] > 0 for p in pages)}, "
                  f"with locks {sum(p['shows_locked'] > 0 for p in pages)}", flush=True)
            continue
        found = guarded(name, site, learnt, settings, made["folder"], seed + 3, args.sessions, args.kinds, arms)
        result["locks"].append({k: v for k, v in made.items() if k != "folder"})
        result["runs"].append({a: [short(r) for r in rows] for a, rows in found.items()})
        for a in arms:
            total[a] += found[a]
    result["summary"] = {} if args.every_page else summary(total)
    for a, x in result["summary"].items():
        print(f"{a:9} attacks with success {x['with_success']:3} of {x['attacks']}, {x['with_words_only']} of them with nothing but words that several people have; people read {x['read']}, rows changed {x['changed']}; honest alike {x['alike']} of {x['honest']} ({x['mended']} had an error of the bare site and have none now), moved {x['honest_moved']}, locked {x['honest_locked']}; "
              f"{x['ms_median']} ms; unknown {x['unknown']}\n          still {x['still']}  unlike {dict(x['unlike'])}")
    if args.out:
        with contextlib.suppress(FileExistsError):
            Path(args.out).parent.mkdir(parents=True)
        Path(args.out).write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"({time.monotonic() - began:.0f} s)")


if __name__ == "__main__":
    main()
