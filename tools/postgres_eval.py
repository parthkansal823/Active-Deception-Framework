"""
The same application on SQLite and on a database server: do judge, breach report and teaching say the same, and does own view hold back the same? (semester 8; docs/SEM8_PLAN.md, I)

    VAMPI_DIR=... VAMPI_PYTHON=<one that has psycopg and pymysql too> python -m tools.postgres_eval --server mariadb --sessions 2

VAmPI, with the same people in both databases and the same visitors with the same seeds. The stand-in for the real server is one of its own; nothing here may write to it after it was filled.
The attackers' SQL is said in the server's words where these differ, and is otherwise the same.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sqlite3
import tempfile
import time
from pathlib import Path

from adf.decoy import twin
from adf.protect import mariadb, postgres
from adf.protect.check import Trial
from adf.protect.day import look
from adf.protect.learn import Learner, Learnt
from adf.protect.site import Copy, Site, free_ports
from adf.protect.teach import about_sites
from tools import breach_eval, own_view_vampi, protect_eval

#: 1_510_000 was used before own view worked with PostgreSQL.
DEV_SEED, FRESH_SEED = 993_001, {"postgresql": 1_520_000, "mariadb": 1_630_000}
START = """{python} -c "import flask_sqlalchemy as f, sys; at = '{{database}}'.replace('postgresql:', 'postgresql+psycopg:').replace('mysql:', 'mysql+pymysql:'); first = f.SQLAlchemy.__init__
def init(self, app, *a, **k): app.config['SQLALCHEMY_DATABASE_URI'] = at; first(self, app, *a, **k)
f.SQLAlchemy.__init__ = init
from config import vuln_app; vuln_app.run(host='127.0.0.1', port={{port}}, debug=False)" """


def in_postgres_words(sql: str) -> str:
    for a, b in (("SELECT 1,2,3,", "SELECT 1,'2','3',"), (",3,", ",'3',"), (",5 FROM", ",true FROM"), ("unicode(", "ascii(")):
        sql = sql.replace(a, b)
    sql = re.sub(r"group_concat\((\w+)\)", r"string_agg(\1, ',')", sql)
    return re.sub(r"hex\((string_agg\([^)]*\))\)", r"encode(convert_to(\1, 'UTF8'), 'hex')", sql)


def in_mariadb_words(sql: str) -> str:
    return re.sub(r"--\s*$", "-- -", sql.replace("unicode(", "ascii("))


def _fill(real, site: Site) -> None:
    with contextlib.closing(sqlite3.connect(site.database)) as rows, contextlib.closing(real.admin("vampi")) as conn:
        conn.execute("DELETE FROM books"), conn.execute("DELETE FROM users")
        for table, columns in (("users", "id, username, password, email, admin"), ("books", "id, book_title, secret_content, user_id")):
            for row in rows.execute(f"SELECT {columns} FROM {table} ORDER BY id").fetchall():
                conn.execute(f"INSERT INTO {table} ({columns}) VALUES ({', '.join(['%s' if isinstance(real, postgres.Server) else '?'] * len(row))})",
                             [bool(v) if c == "admin" else v for c, v in zip(columns.split(", "), row, strict=True)])
            if isinstance(real, postgres.Server):
                conn.execute(f"SELECT setval('{table}_id_seq', (SELECT max(id) FROM {table}))")


def on_a_server(site: Site, real: postgres.Server | mariadb.Server, folder: Path) -> Site:
    """The same application with the same rows, in a database on `real`."""
    if isinstance(real, postgres.Server):
        with real.admin() as conn:
            conn.execute("CREATE DATABASE vampi OWNER app")
    else:
        with contextlib.closing(real.admin("mysql")) as conn:
            conn.execute("CREATE DATABASE vampi CHARACTER SET utf8mb4")
            conn.execute("GRANT ALL ON vampi.* TO app@'127.0.0.1'")
    address = real.address("vampi")
    start = START.format(python=Path(os.environ["VAMPI_PYTHON"]).absolute())
    there = Site(start, address, folder=site.folder)
    # its own tables, made by itself: once started beside the real one
    import shlex
    import subprocess

    import httpx
    port = free_ports(1)[0]
    with (folder / "make.log").open("w") as log:
        process = subprocess.Popen([w.format(port=port, database=address) for w in shlex.split(start)], cwd=site.folder, stdout=log, stderr=log, env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"})
    try:
        for _ in range(100):
            with contextlib.suppress(httpx.HTTPError):
                if httpx.get(f"http://127.0.0.1:{port}/createdb", trust_env=False, timeout=20).status_code == 200:
                    break
            time.sleep(0.2)
        else:
            raise RuntimeError((folder / "make.log").read_text()[-800:])
    finally:
        process.terminate()
        process.wait(10)
    _fill(real, site)
    return there


def learn(site: Site, seed: int) -> Learnt:
    learnt = Learner(site, seed=seed).learn()
    for q in learnt.open_questions:
        q.yes = protect_eval.answered_yes("vampi", q.rule)
    return learnt


def one(which: str, site: Site, learnt: Learnt, seed: int, many: int, only: str) -> dict:
    began = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="adf-pg-eval-") as d:
        work = Path(d)
        source = work / "before.sqlite"
        site.snapshot(source)
        with contextlib.closing(sqlite3.connect(source)) as conn:
            plan = twin.read_plan(conn, overrides=learnt.overrides)
        met = breach_eval.sessions("vampi", site, plan, source, work, seed, many, only, learnt)
        traffic = time.monotonic() - began
        day = look(site, learnt, sorted(work.glob("proxy*.jsonl")), seed=seed + 100, known=about_sites(learnt, site), most=1000)
    who = {s: f"{r['stream']} {r['kind']} {n}" for n, r in enumerate(met) for s in r["sids"]}
    named = {who[c.verdict.session]: sorted(p.called.split(" / ")[0] for p in c.breach.people) for c in day.cases}
    lesson = day.lesson
    return {"database": which, "sessions": len(met), "attacks": sum(r["stream"] == "attack" for r in met), "hostile": sorted(named), "named": named, "complete": all(c.breach.complete for c in day.cases),
            "unlike_the_log": day.unlike, "learnt": sorted(lesson.taught.harm), "personal": lesson.taught.personal, "unseen": lesson.unseen, "traffic_seconds": round(traffic, 1), "seconds": round(day.seconds, 1)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", choices=("postgresql", "mariadb"), default="postgresql")
    ap.add_argument("--sessions", type=int, default=1, help="per kind of visitor")
    ap.add_argument("--kinds", default="")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    other, seed = args.server, FRESH_SEED[args.server] if args.fresh_seeds else DEV_SEED
    out = Path(args.out or f"data/eval/{'postgres_view' if other == 'postgresql' else other}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: these seeds are used once.")
    with tempfile.TemporaryDirectory(prefix="adf-pg-site-") as d:
        (Path(d) / "s").mkdir()
        lite = protect_eval.SITES["vampi"][0](Path(d) / "s")
        real, in_its_words = (postgres.Server(), in_postgres_words) if other == "postgresql" else (mariadb.Server(), in_mariadb_words)
        try:
            there = on_a_server(lite, real, Path(d))
            learnt = {"sqlite": learn(lite, seed + 1), other: learn(there, seed + 1)}
            same = {k: v.finish() for k, v in learnt.items()}
            print("settings alike:", same["sqlite"] == same[other], {k: (same["sqlite"].get(k), same[other].get(k)) for k in same["sqlite"].keys() | same[other].keys() if same["sqlite"].get(k) != same[other].get(k)}, flush=True)
            inject, results = own_view_vampi._inject, []
            for which, site in (("sqlite", lite), (other, there)):
                own_view_vampi._inject = inject if which == "sqlite" else lambda v, sql: inject(v, in_its_words(sql))
                results.append(one(which, site, learnt[which], seed, args.sessions, args.kinds))
                r, began = results[-1], time.monotonic()
                tried = Trial(site, learnt[which], seed=seed + 2).run()
                r["own_view"] = {"passed": tried.passed, "asked": tried.asked, "same": tried.same, "values_out": tried.out, "values_out_without": tried.out_without, "holes": sorted(tried.holes), "seconds": round(time.monotonic() - began, 1)}
                print(f"{which:10} own view: {tried.out} values of others out, {tried.out_without} without it; {tried.same} of {tried.asked} answers unchanged; {len(tried.holes)} holes in the site; passed {tried.passed}", flush=True)
                print(f"{which:10} {r['sessions']} sessions, {r['attacks']} attacks, hostile {len(r['hostile'])}, people named {sum(map(len, r['named'].values()))}, complete {r['complete']}, unlike the log {r['unlike_the_log']}, "
                      f"traffic {r['traffic_seconds']}s, judge and reports {r['seconds']}s", flush=True)
            own_view_vampi._inject = inject
        finally:
            real.stop()
    a, b = results
    alike = {"hostile": a["hostile"] == b["hostile"], "named": a["named"] == b["named"], "learnt": a["learnt"] == b["learnt"], "settings": same["sqlite"] == same[other],
             "own_view": all(a["own_view"][k] == b["own_view"][k] for k in ("passed", "asked", "same", "values_out", "values_out_without", "holes"))}
    print("alike:", alike)
    for k in sorted(a["named"].keys() | b["named"].keys()):
        if a["named"].get(k) != b["named"].get(k):
            print("  differs:", k, len(a["named"].get(k) or []), len(b["named"].get(k) or []), sorted(set(a["named"].get(k) or []) ^ set(b["named"].get(k) or []))[:8])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"seed": seed, "alike": alike, "results": results}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
