"""
Do tests made of attacks tell a right repair from a wrong one? (semester 8)

    python -m tools.retest_eval vampi                # the switch of VAmPI's makers, which closes some of its holes
    python -m tools.retest_eval juiceshop            # 18 repairs, right and wrong ones, written by the makers of Juice Shop

The visitors are those of the breach evaluation, and their log is all the tests are made of. The truth about a repaired version is what the attackers' own clients receive when they
visit it (tools/breach_eval.py, `truth`), or what its makers say. Beside every verdict stands what the old attack alone would have said. Goals, fixed before any of it was built:
docs/SEM8_PLAN.md, "an attack becomes a test".
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import shlex
import shutil
import sqlite3
import statistics
import subprocess
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from adf.decoy import twin
from adf.protect.breach import from_log
from adf.protect.learn import Learnt
from adf.protect.retest import Maker, Report, Tests, retest
from adf.protect.site import Site
from tools import breach_eval
from tools.judge_eval import known, truth_of

DEV_SEED, FRESH_SEED = 818_001, 1_690_000


def visited(name: str, site: Site, learnt: Learnt, folder: Path, seed: int, many: int) -> tuple[list[dict], list[Path]]:
    """Everybody visits this version once. What the attackers' own clients got is counted."""
    work = folder / "work"
    work.mkdir(parents=True)
    source = work / "before.sqlite"
    site.snapshot(source)
    with contextlib.closing(sqlite3.connect(source)) as conn:
        plan = twin.read_plan(conn, overrides=learnt.overrides)
    met = breach_eval.sessions(name, site, plan, source, work, seed, many, "", learnt)
    logs = sorted(work.glob("proxy*.jsonl"))
    for r in met:
        if r["learned"] is not None and not really_there(r["learned"][1], r["database"]):
            r["learned"] = None
    with ThreadPoolExecutor(6) as pool:
        for r, got in zip(met, pool.map(lambda x: truth_of(x[1], site, learnt, logs, seed + 200, folder / f"truth{x[0]}"), enumerate(met)), strict=True):
            r["got"] = got
    return met, logs


def really_there(got: str, database: Path) -> bool:
    """Whoever asks one yes or no after the other has read something in the end, also where every answer was no. Does anything stored begin with it?"""
    with contextlib.closing(sqlite3.connect(database)) as conn:
        tables = [t for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%'")]
        return len(got) >= 5 and any(isinstance(v, str) and (v.startswith(got) or " " in got.strip() and got in v) for t in tables for row in conn.execute(f'SELECT * FROM "{t}"') for v in row)


def made(name: str, site: Site, learnt: Learnt, folder: Path, seed: int, many: int) -> tuple[Tests, dict, list[dict]]:
    """The tests, which kinds of attack each of them comes from, and the visits."""
    met, logs = visited(name, site, learnt, folder / "visits", seed, many)
    began, kind_of = time.monotonic(), {sid: r["kind"] for r in met for sid in r["sids"] if r["stream"] == "attack"}
    maker = Maker(replace(site, database=str(folder / "visits/work/before.sqlite")), learnt, from_log(logs, everybody=True), folder / "holes", seed=seed + 300, say=lambda x: print("  ", x, flush=True))
    tests = maker.make()
    kinds = {h.form: sorted({kind_of.get(v, "an honest visitor") for v in maker.visits_of[h.form]}) for h in tests.holes}
    print(f"   made in {time.monotonic() - began:.0f} seconds", flush=True)
    return tests, kinds, met


def said(report: Report) -> list[dict]:
    return [{"hole": r.hole.name, "as_used": r.as_used, "others_open": len(r.open), "others": len(r.hole.ways), "unlike": r.unlike, "for_example": sorted({w.how for w, _ in r.open})[:6]} for r in report.results]


def summary_of(tests: Tests, kinds: dict[str, list[str]], met: list[dict], control: Report) -> dict:
    got = {r["kind"] for r in met if r["stream"] == "attack" and r["got"]}
    return {"attack_kinds_that_got_data": len(got), "of_these_with_a_test": len(got & {k for x in kinds.values() for k in x}), "without_a_test": sorted(got - {k for x in kinds.values() for k in x}),
            "holes": len(tests.holes), "lost": tests.lost, "from_honest_visits": [f for f, x in kinds.items() if "an honest visitor" in x],
            "requests_in_a_test_median": statistics.median(len(h.steps) for h in tests.holes), "requests_in_a_test_most": max(len(h.steps) for h in tests.holes),
            "other_ways": sum(len(h.ways) for h in tests.holes), "of_these_worked": sum(w.worked for h in tests.holes for w in h.ways), "honest_requests": control.asked,
            "same_version": {"open": len(control.open), "honest_differ": len(control.differ)}}


def real_values_in(folder: Path, site: Site, learnt: Learnt) -> int:
    """How many private values of the real database stand in the files that are given away, looked for by code that has nothing to do with how they were taken out.
    As whole words, in every value and not in the names of fields and tables: somebody is called `admin`, and somebody's password is `pass2`, which is in `Compass2050!`."""
    with contextlib.closing(sqlite3.connect(site.database)) as conn:
        plan = twin.read_plan(conn, overrides=learnt.kinds())
        public = twin.public_text(conn, plan)
        private = {v for v in twin.private_values(conn, plan) if v not in public}
    words = [json.loads((folder / f).read_text(encoding="utf-8")) for f in ("tests.json", "learnt.json")]
    with contextlib.closing(sqlite3.connect(folder / "people.sqlite")) as conn:
        for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%'").fetchall():
            words.append([list(row) for row in conn.execute(f'SELECT * FROM "{t}"')])
    said, todo = [], words
    while todo:
        x = todo.pop()
        if isinstance(x, dict | list):
            todo += [v for k, v in x.items() if k not in ("how", "forged")] if isinstance(x, dict) else x          # our own words: "forged with the key admin"
            continue
        text = x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x)
        with contextlib.suppress(ValueError):               # a body, which is JSON itself
            if text[:1] in "{[":
                todo.append(json.loads(text))
                continue
        said += [re.sub(r"[.\w\[\]]+=", " ", x) for x in (text, urllib.parse.unquote_plus(text))]          # and here the names of fields again
    text = "\n".join(said)
    return sum(re.search(rf"(?<!\w){re.escape(v)}(?!\w)", text) is not None for v in private if v in text)


def vampi(site: Site, learnt: Learnt, tests: Tests, kinds: dict, met: list[dict], folder: Path, seed: int, many: int) -> dict:
    """The version with the makers' switch off. A kind of attack is open if its own client still gets somebody else's data there."""
    repaired = replace(site, environment={**site.environment, "vulnerable": "0"})
    with ThreadPoolExecutor(2) as pool:
        visits = pool.submit(visited, "vampi", repaired, learnt, folder / "again", seed, many)
        report = pool.submit(retest, folder / "holes", repaired).result()
        after, _ = visits.result()
    print("\n".join("   " + x for x in report.lines()))
    return {"repaired": compare(met, after, kinds, report)}


def compare(met: list[dict], after: list[dict], kinds: dict[str, list[str]], report: Report) -> dict:
    got = lambda rows: {k: sum(r["got"] > 0 for r in rows if r["kind"] == k) for k in {r["kind"] for r in rows if r["stream"] == "attack"}}
    before, now, rows = got(met), got(after), []
    for k in sorted(k for k, n in before.items() if n):
        its = [r for r in report.results if k in kinds[r.hole.form]]
        rows.append({"kind": k, "visits_that_got_data": before[k], "and_now": now[k], "holes": [r.hole.name for r in its], "as_used": any(r.as_used for r in its), "open": any(r.as_used or r.open for r in its), "unknown": any(r.unlike for r in its)})
    return {"kinds": rows, "agree": sum(r["as_used"] == bool(r["and_now"]) and bool(r["holes"]) for r in rows), "of": len(rows), "closed_and_right": sum(not r["open"] and not r["and_now"] for r in rows),
            "honest_differ": report.differ, "honest_requests": report.asked, "said": said(report), "seconds": round(report.seconds, 1)}


#: Those of the makers' challenges whose attack is a request that reads private data from the database, and where that code is.
CHALLENGES = {"dbSchemaChallenge": "search", "unionSqlInjectionChallenge": "search", "loginAdminChallenge": "login", "loginBenderChallenge": "login", "loginJimChallenge": "login"}
ROUTES = {"search": "/rest/products/search", "login": "/rest/user/login"}
_NAMED = re.compile(r"^import\s*\{([^}]*)\}\s*from\s*('[^']+')", re.M)


def compiled(source: str, site: Site) -> str:
    """TypeScript as the shop's own build leaves it, near enough: without types, and with `require`. Its compiler is not part of what is delivered."""
    node = shlex.split(site.start)[:-1]
    done = subprocess.run([*node, "-e", "const m = require('node:module'); let s = ''; process.stdin.on('data', d => s += d).on('end', () => process.stdout.write(m.stripTypeScriptTypes(s)))"], input=source, capture_output=True, text=True, check=True)
    text = _NAMED.sub(lambda m: f"const {{ {', '.join(n.strip().replace(' as ', ': ') for n in m[1].split(',') if n.strip())} }} = require({m[2]})", done.stdout)
    text = re.sub(r"^import\s*\*\s*as\s+(\w+)\s+from\s*('[^']+')", r"const \1 = require(\2)", text, flags=re.M)
    text = re.sub(r"^import\s+(\w+)\s+from\s*('[^']+')", r"const \1 = (m => m && m.__esModule ? m.default : m)(require(\2))", text, flags=re.M)
    return '"use strict";\n' + re.sub(r"^export\s+(async\s+)?function\s+(\w+)", r"exports.\2 = \2; \1function \2", text, flags=re.M)


def shop_with(site: Site, route: str, repair: str | None, folder: Path) -> Site:
    """The shop with one of its makers' repairs, or with the code as it is, taken the same way."""
    shop = Path(site.folder)
    source = (shop / f"routes/{route}.ts").read_text(encoding="utf-8")
    if repair is not None:
        lines = source.split("\n")
        a, b = (next(i for i, x in enumerate(lines) if f"vuln-code-snippet {what}" in x) for what in ("start", "end"))
        source = "\n".join([*lines[:a], repair, *lines[b + 1:]])
    subprocess.run(["cp", "-rl", str(shop), str(folder)], check=True)
    target = folder / f"build/routes/{route}.js"
    target.unlink()                                         # it is the same file as in the original until here
    target.write_text(compiled(source, site), encoding="utf-8")
    return replace(site, folder=str(folder))


def juiceshop(site: Site, learnt: Learnt, tests: Tests, kinds: dict, met: list[dict], folder: Path, seed: int, many: int, only: str = "", jobs: int = 3) -> dict:
    fixes = Path(site.folder) / "data/static/codefixes"
    todo = [(f"{route}, as it is", route, None, None) for route in ROUTES]
    todo += [(f.stem.replace("_correct", ""), route, f.read_text(encoding="utf-8"), f.stem.endswith("_correct")) for c, route in CHALLENGES.items() for f in sorted(fixes.glob(f"{c}_*.ts"))]

    def one(x) -> dict:
        name, route, code, right = x
        here = shop_with(site, route, code, folder / name.replace(" ", "_").replace(",", ""))
        try:
            report = retest(folder / "holes", here, only=lambda h: h.steps[-1].path == ROUTES[route])
            row = {"repair": name, "makers_say_right": right, "as_used": any(r.as_used for r in report.results), "open": bool(report.open), "honest_differ": report.differ, "holes": len(report.results), "said": said(report), "seconds": round(report.seconds)}
        except RuntimeError as e:
            row = {"repair": name, "makers_say_right": right, "does_not_run": str(e)[-300:], "as_used": False, "open": False, "honest_differ": [], "holes": 0, "said": []}
        finally:
            shutil.rmtree(here.folder, ignore_errors=True)
        row["refused"] = row["open"] or bool(row["honest_differ"]) or "does_not_run" in row
        print(f"   {name:32} makers: {'right' if right else 'as it is' if right is None else 'wrong':8} old attack: {'open' if row['as_used'] else 'closed':7} all ways: {'open' if row['open'] else 'closed':7} "
              f"honest differ: {len(row['honest_differ']):3}  {row.get('does_not_run', '')[-120:]}", flush=True)
        return row
    with ThreadPoolExecutor(jobs) as pool:
        rows = list(pool.map(one, [t for t in todo if not only or any(o in t[0] for o in only.split(","))]))
    right, wrong = ([r for r in rows if r["makers_say_right"] is x] for x in (True, False))
    return {"repairs": rows, "right": len(right), "right_refused": sum(r["refused"] for r in right), "wrong": len(wrong), "wrong_refused": sum(r["refused"] for r in wrong),
            "wrong_refused_by_the_old_attack_alone": sum(r["as_used"] for r in wrong), "wrong_refused_for_a_hole": sum(r["open"] for r in wrong)}


REPAIRS = {"vampi": vampi, "juiceshop": juiceshop}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=REPAIRS)
    ap.add_argument("--sessions", type=int, default=1, help="per kind of visitor")
    ap.add_argument("--seed", type=int, default=DEV_SEED)
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    ap.add_argument("--learnt", default="", help="a folder to keep the site and what was learnt in, for the next run")
    ap.add_argument("--keep", default="", help="keep the tests in this folder")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    seed, name = FRESH_SEED if args.fresh_seeds else args.seed, args.application
    out = Path(args.out or f"data/eval/retest_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: the reported run is made once.")
    began = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="adf-retest-eval-") as d:
        site, learnt = known(name, Path(args.learnt or d) / name, seed)
        folder = Path(args.keep or d) / "run"
        folder.mkdir(parents=True)
        tests, kinds, met = made(name, site, learnt, folder, seed, args.sessions)
        control = retest(folder / "holes", site)
        result = {"application": name, "seed": seed, "sessions_per_kind": args.sessions, "summary": summary_of(tests, kinds, met, control) | {"real_values_in_the_files": real_values_in(folder / "holes", site, learnt)},
                  "holes": [{"name": h.name, "does": h.does, "visits": h.visits, "requests": len(h.steps), "ways": len(h.ways), "worked": sum(w.worked for w in h.ways), "kinds": kinds[h.form]} for h in tests.holes],
                  "control": said(control), "control_differ": control.differ}
        print(json.dumps(result["summary"], indent=1), flush=True)
        result |= REPAIRS[name](site, learnt, tests, kinds, met, folder, seed, args.sessions)
    result["seconds"] = round(time.monotonic() - began)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k not in ("holes", "control", "summary")}, indent=1, ensure_ascii=False)[:6000], f"\nwritten to {out} ({result['seconds']} s)")


if __name__ == "__main__":
    main()
