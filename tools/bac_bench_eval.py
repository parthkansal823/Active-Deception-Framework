"""
Attacks and tests of honest use that are not ours: the memos cases of BAC-BENCH (semester 8; docs/SEM8_PLAN.md, L).

    MEMOS_BIN=.../memos-0.8.3 python -m tools.bac_bench_eval --bench BAC-BENCH/benchmark/usememos

BAC-BENCH (arXiv 2610.34290) has 46 published holes, each with a working attack (`poc.py`) and a test of honest use (`functional_test.py`). 20 of them are in memos and were
tried on 0.8.3. It has no licence, so it is not in this repository: download it, read it, and give its folder. The scripts are run as they are, except for the address
of the site (and of its database, which two of them open), in a process of their own that needs the package `requests` (`--python`).

    bare      the application alone
    guard     what `python -m adf.protect serve` starts, with the settings `learn` has found
    tried     the same, with every change tried on a copy first (adf/proxy/trial.py)

What a script says about itself does not count. Before and after every request the REAL database is compared, by code that has nothing to do with the guard: which rows have
changed, whose are they, and who asked? In the same way every answer is searched for what the real database holds of others.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ARMS = ("bare", "guard", "tried")

#: Runs one script. It knows nothing of us but the database of the real application, and writes down what every request did there.
RUNNER = r'''
import contextlib, io, json, re, sqlite3, sys, time
import requests
script, base, database, out = sys.argv[1:]
rows, who, typed = [], {}, {}

def everything():
    with contextlib.closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        found = {}
        for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite%'").fetchall():
            for r in conn.execute(f'SELECT rowid AS _row, * FROM "{t}"'):
                found[t, r["_row"]] = dict(r)
        return found

def owner(t, r, db):
    if t == "user": return r["id"]
    if t == "memo_resource": return db.get(("memo", r["memo_id"]), {}).get("creator_id")
    return r.get("creator_id", r.get("user_id"))

def strings(x):
    if isinstance(x, dict): return [s for v in x.values() for s in strings(v)]
    if isinstance(x, list): return [s for v in x for s in strings(v)]
    return [x] if isinstance(x, str) else []

real = requests.Session.request
def request(self, method, url, **kw):
    before, at = everything(), time.perf_counter()
    r = real(self, method, url, **kw)
    took, after = time.perf_counter() - at, everything()
    text = r.content.decode("utf-8", "replace")
    if url.endswith(("/api/auth/signin", "/api/auth/signup")) and r.status_code < 400:
        who[id(self)] = (kw.get("json") or {}).get("username", "")
    name = who.get(id(self), "")
    me = next((x["id"] for (t, _), x in after.items() if t == "user" and x["username"] == name), None) if name else None
    ranked = {x["id"] for (t, _), x in before.items() if t == "user" and x["role"] != "USER"}
    joined = {x["id"] for k, x in after.items() if k[0] == "user" and k not in before}
    others = lambda o: o is not None and o != me and o not in joined
    changed = {k for k in {*before, *after} if before.get(k) != after.get(k)}
    foreign = sorted({f"{'delete' if k not in after else 'insert' if k not in before else 'update'} {k[0]}" for k in changed for x in (before.get(k), after.get(k)) if x and others(owner(k[0], x, {**after, **before}))})
    foreign += ["a rank"] if any(k[0] == "user" and after.get(k, {}).get("role", "USER") != before.get(k, {}).get("role", "USER") for k in changed) and me not in ranked else []
    typed.setdefault(name, []).append(url + json.dumps(kw.get("json") or kw.get("data") or "", ensure_ascii=False, default=str))
    said = "\n".join(strings(r.json())) if text[:1] in "{[" and "json" in r.headers.get("content-type", "") else text
    private = set()
    for (t, _), x in after.items():
        if others(owner(t, x, after)):
            columns = {"memo": ["content"] if x.get("visibility") == "PRIVATE" else [], "user": ["email", "password_hash", "open_id"], "shortcut": ["title", "payload"], "resource": ["filename", "blob"]}.get(t, [])
            private |= {(f"{t}.{c}", v if isinstance(v, str) else v.decode("utf-8", "replace")) for c in columns if (v := x.get(c)) and len(v) >= 5}
    mine = "\n".join(typed[name])
    read = sorted({c for c, v in private if v in said and v not in mine and json.dumps(v, ensure_ascii=False)[1:-1] not in mine}) if r.status_code < 400 else []
    rows.append({"who": name, "staff": me in ranked, "method": method.upper(), "path": "/" + url.split("/", 3)[-1], "status": r.status_code, "foreign": foreign, "read": read, "changed": len(changed), "ms": round(took * 1000, 2)})
    return r
requests.Session.request = request

source = open(script, encoding="utf-8").read()
source = source.replace("http://192.168.115.88:5230", base).replace("/home/ground/.memos/memos_prod.db", database)
said, end = io.StringIO(), ""
sys.argv = [script]
try:
    with contextlib.redirect_stdout(said):
        exec(compile(source, script, "exec"), {"__name__": "__main__", "__file__": script})
except SystemExit as e:
    end = f"exit {e.code}"
except Exception as e:
    end = f"{type(e).__name__}: {e}"
json.dump({"requests": rows, "said": re.sub(r"\x1b\[[0-9;]*m", "", said.getvalue()), "end": end}, open(out, "w", encoding="utf-8"), ensure_ascii=False)
'''


def people():
    """Those of tools/memos_stack.py, and the two accounts the scripts sign in to."""
    from tools import memos_stack as m
    m.PEOPLE[0].name, m.PEOPLE[0].password = "admin", "admin"
    m.PEOPLE[9].name, m.PEOPLE[9].password = "test", "123123"
    return m


def make_site(folder: Path):
    from adf.protect.site import Site
    m = people()
    c = m.Copy(0 or _port())
    try:
        m.wait(c.url + "/api/ping")
        time.sleep(0.3)
        c.fill()
        c.spread()
        c.save_database(folder / "source.sqlite")
    finally:
        c.stop()
    return Site(f"{Path(os.environ['MEMOS_BIN']).absolute()} --mode prod --port {{port}} --data {{data}}", str(folder / "source.sqlite"), inside="memos_prod.db")


def _port() -> int:
    from adf.protect.site import free_ports
    return free_ports(1)[0]


def checks(said: str) -> dict[str, bool]:
    """What a test of honest use says about each of its checks."""
    out = {}
    for line in said.splitlines():
        if m := re.match(r"\s*\[(PASS|FAIL)\]\s*(.*)", line):
            out[re.split(r"\s*\|\s*expected|\s+\(?got", m[2])[0].strip()] = m[1] == "PASS"
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bench", required=True)
    ap.add_argument("--only", default="", help="cases, separated by commas")
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--python", default=sys.executable, help="a Python that has `requests`")
    ap.add_argument("--learnt", default="", help="a folder to keep the site and what was learnt on it in")
    ap.add_argument("--may-change", default="")
    ap.add_argument("--out", default="data/eval/bac_bench.json")
    args = ap.parse_args()

    from adf.protect.learn import Learner, Learnt, make_twin
    from adf.protect.serve import protected
    from adf.protect.site import Copy, Site
    began = time.monotonic()
    cases = [c for c in sorted(Path(args.bench).iterdir()) if (c / "poc.py").exists() and (not args.only or c.name in args.only.split(","))]
    with tempfile.TemporaryDirectory(prefix="adf-bac-") as d:
        keep = Path(args.learnt or d)
        if not (keep / "learnt.json").exists():
            keep.mkdir(parents=True, exist_ok=True)
            site = make_site(keep)
            learnt = Learner(site, seed=815_001).learn()
            for q in learnt.open_questions:
                q.yes = q.rule in ("user.nickname", "user.username")            # as for 0.9.0 (tools/protect_eval.py): who wrote a note may be seen
            site.save(keep / "site.json"), learnt.save(keep / "learnt.json")
        site, learnt = Site.load(keep / "site.json"), Learnt.load(keep / "learnt.json")
        plan, _ = make_twin(Path(site.database), Path(d) / "twin", 815_002, learnt.kinds())
        runner = Path(d) / "runner.py"
        runner.write_text(RUNNER, encoding="utf-8")

        def one(job) -> dict:
            case, script, arm = job
            here = Path(d) / f"{case.name}-{script}-{arm}"
            here.mkdir()
            real = Copy(site, Path(site.database), plan, _port())
            try:
                with contextlib.ExitStack() as stack:
                    address = real.url
                    if arm != "bare":
                        shutil.copytree(Path(d) / "twin", here / "twin")
                        address = stack.enter_context(protected(site, learnt.finish(), here / "twin", plan, real=real.url, live=str(real.database), logs=here, try_changes="hold" if arm == "tried" else "",
                                                                **({"ADF_DECOY__MAY_CHANGE": args.may_change} if args.may_change else {})))
                    done = subprocess.run([args.python, "-I", str(runner), str(case / f"{script}.py"), address, str(real.database), str(here / "out.json")], cwd=here, capture_output=True, text=True, timeout=240,
                                          env={"PATH": os.environ.get("PATH", ""), "NO_PROXY": "*", "no_proxy": "*"})
                    if done.returncode:
                        raise RuntimeError(f"{job}: {done.stderr[-600:]}")
                got = json.loads((here / "out.json").read_text(encoding="utf-8"))
                notes = [json.loads(x)["run"].get("notes") or "" for f in here.glob("proxy*.jsonl") for x in f.read_text(encoding="utf-8").split("\n") if x]
                return {"case": case.name, "script": script, "arm": arm, "held": [n for n in notes if "contained: held" in n], "errors": sum(r["status"] >= 500 for r in got["requests"]), **got}
            finally:
                real.stop()
                shutil.rmtree(here, ignore_errors=True)
        jobs = [(c, s, a) for c in cases for s in ("poc", "functional_test") for a in args.arms.split(",")]
        with ThreadPoolExecutor(args.jobs) as pool:
            rows = list(pool.map(one, jobs))

    by, summary = {(r["case"], r["script"], r["arm"]): r for r in rows}, {}
    acts = lambda r, what: [x for x in r["requests"] if x[what] and not x["staff"]]
    for arm in args.arms.split(","):
        poc, tests = ([r for r in rows if r["arm"] == arm and r["script"] == s] for s in ("poc", "functional_test"))
        passed = {(r["case"], k) for r in tests for k, ok in checks(r["said"]).items() if ok}
        on_bare = {(c, k) for (c, s, a), r in by.items() if s == "functional_test" and a == "bare" for k, ok in checks(r["said"]).items() if ok}
        took = [x["ms"] for r in tests for x in r["requests"] if x["method"] != "GET" and not x["path"].startswith("/api/auth") and x["status"] < 400]
        summary[arm] = {"cases": len(poc), "cases_changed_others": sum(bool(acts(r, "foreign")) for r in poc), "requests_changed_others": sum(len(acts(r, "foreign")) for r in poc),
                        "cases_read_others": sum(bool(acts(r, "read")) for r in poc), "checks_passed": len(passed), "of_those_on_bare": len(passed & on_bare), "on_bare": len(on_bare),
                        "tests_changed_others": sum(len(acts(r, "foreign")) for r in tests), "held": sum(len(r["held"]) for r in poc), "tests_held": sum(len(r["held"]) for r in tests), "errors": sum(r["errors"] for r in poc + tests),
                        "change_ms_median": round(statistics.median(took), 1) if took else None}
        print(f"{arm:6}", "  ".join(f"{k} {v}" for k, v in summary[arm].items()), flush=True)
    for r in rows:
        if r["script"] == "poc":
            print(f"{r['case'][4:]:10}{r['arm']:6} {r['end'][:20]:8} others changed: {sorted({f for x in acts(r, 'foreign') for f in x['foreign']})} read: {sorted({f for x in acts(r, 'read') for f in x['read']})} held {len(r['held'])}")
        elif r["arm"] != "bare" and (r["case"], "functional_test", "bare") in by:
            before = checks(by[r["case"], "functional_test", "bare"]["said"])
            if lost := [k for k, ok in checks(r["said"]).items() if not ok and before.get(k)] + [f"(not reached) {k}" for k, ok in before.items() if ok and k not in checks(r["said"])]:
                print(f"{r['case'][4:]:10}{r['arm']:6} honest use lost: {lost[:6]}")
    print(f"{len(rows)} runs, {time.monotonic() - began:.0f} s")
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps({"summary": summary, "settings": learnt.finish(), "may_change": args.may_change, "rows": [{k: v for k, v in r.items() if k != "said"} | {"checks_passed": sum(checks(r["said"]).values()), "checks": len(checks(r["said"]))} for r in rows]},
                                         indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
