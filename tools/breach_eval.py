"""
Does the breach report name everybody whose data an attacker got, and nobody else? (semester 8)

    python -m tools.breach_eval vampi            # half a minute
    python -m tools.breach_eval memos
    python -m tools.breach_eval juiceshop        # some minutes

The sessions of the own-view evaluations run against the bare application with a proxy in front that only writes its log. What the attacker's own client received is the truth: every
person of whom a private value is in it, also in hexadecimal or in a signed token, or a row with such a column, and for the blind attacks the person whose password they read. The report sees the log and the database
as it was before the session, and none of this. Counted: people it does not name (the goal is none), people it names without reason, and honest sessions with somebody in the report.

Beside it: searching the same answers for the values of the database as they are, and telling everybody. Rules, fixed before the first run: docs/SEM8_PLAN.md, "a breach report".
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import random
import re
import shutil
import sqlite3
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from adf.decoy import twin
from adf.protect.breach import Investigation, _opened, from_log
from adf.protect.learn import Learner, Learnt
from adf.protect.serve import start_proxy
from adf.protect.site import Copy, Site, free_ports
from tools import protect_eval

DEV_SEED, FRESH_SEED = 970_001, 1_480_000
_HEX = re.compile(r"\b(?:[0-9A-Fa-f]{2}){5,}\b")


def _vampi(proxy: str, beside: str, shop: str, source: Path, i: int, stream: str):
    from tools import own_view_vampi as m
    return m.Visitor(proxy, beside, shop, {"nothing"}, set(), i), "http", ("GET", "/")


def _memos(proxy: str, beside: str, shop: str, source: Path, i: int, stream: str):
    from tools import own_view_memos as m
    return m.Visitor(proxy, beside, shop, {"nothing"}, set(), i), "here", ("GET", "/api/ping")


def _juiceshop(proxy: str, beside: str, shop: str, source: Path, i: int, stream: str):
    from tools import own_view_eval as m
    return m.Compared(proxy, beside, shop, {"nothing": "Users.username"}, {}, set(), i), "http", ("GET", "/rest/admin/application-version")


VISITORS = {"vampi": (_vampi, "tools.own_view_vampi"), "memos": (_memos, "tools.own_view_memos"), "juiceshop": (_juiceshop, "tools.own_view_eval")}


def _snapshot(live: Copy, to: Path) -> Path:
    with live.look() as a, contextlib.closing(sqlite3.connect(to)) as b:
        a.backup(b)
    return to


def _rows_in(said: object, inv: Investigation, by_key: dict, by_name: dict, new: dict) -> tuple[set, set]:
    """Rows of the database that an answer hands out as they are, with a column nobody else may see: a number or a word that several people share names nobody, and is still theirs.
    Whose row it is says its key, or a name or address only one person has. Also: what stands in rows that are new since the visitor came, their own."""
    out, own, todo = set(), set(), [said]
    while todo:
        x = todo.pop()
        todo += x.values() if isinstance(x, dict) else x if isinstance(x, list) else []
        fits = [(t, [c for c in t.columns if c in x and x[c] not in (None, "") and not isinstance(x[c], (dict, list))])
                for t in inv.plan.tables.values() if t.personal] if isinstance(x, dict) else []
        most = max((len(shown) for _, shown in fits), default=0)
        for t, shown in fits:
            if len(shown) < 3:
                continue
            if t.key in x:
                row = by_key[t.name].get(x[t.key])
                if len(shown) == most and x[t.key] in new[t.name]:          # an address has columns of a card, so only the table it fits best
                    own |= {str(x[c]) for c in shown}
            else:
                row = next((r for c in shown if (r := by_name.get((t.name, c, str(x[c])))) is not None), None)
            if row is not None:
                cells = [(t.name, c, row) for c in shown if inv.values.get((t.name, c, row)) == x[c]]
                out |= {inv.unit_of[c] for c in cells if c in inv.unit_of}
    return out, own


def truth(answers: list, inv: Investigation, blind: object, database: Path, after: Path, readable: set | None = None, *, only_theirs: bool = False) -> set:
    """Whose private values are in what the client received, however they were written down. `readable` is filled with the cells whose value could be read there.
    `only_theirs`: without what several people have, such as "Kitchen", also if it is said whose kitchen it is."""
    typed, out = "\n".join(s.text() for s in inv.sent), set() if blind is None else {blind}
    with contextlib.closing(sqlite3.connect(database)) as conn:
        by_key = {t.name: dict(conn.execute(f'SELECT "{t.key}", rowid FROM "{t.name}"')) for t in inv.plan.tables.values() if t.personal}
        who = inv.plan.tables[inv.plan.identity]
        by_name: dict = {}
        for c in [c for c, k in who.kinds.items() if k in ("username", "email")]:
            rows = conn.execute(f'SELECT "{c}", min(rowid) FROM "{who.name}" WHERE "{c}" NOT IN (\'\') GROUP BY "{c}" HAVING count(*) = 1')
            by_name |= {(who.name, c, str(v)): row for v, row in rows}
    with contextlib.closing(sqlite3.connect(after)) as conn:                    # what they have entered themselves in the meantime is theirs
        added = {t.name: {key: row for key, *row in conn.execute(f'SELECT "{t.key}", * FROM "{t.name}"') if key not in by_key[t.name]} for t in inv.plan.tables.values() if t.personal}
    mine = {str(v) for rows in added.values() for row in rows.values() for v in row}
    for r in answers:
        with contextlib.suppress(ValueError):
            theirs, own = _rows_in(r.json(), inv, by_key, by_name, added)
            out |= set() if only_theirs else theirs
            mine |= own                             # also what they have changed since
    for r in answers:
        if r.status_code >= 400 and not r.content:
            continue
        text = twin.words_of(r)
        text = "\n".join([text, _opened(text), *(bytes.fromhex(h).decode("utf-8", "replace") for h in _HEX.findall(text))])
        # a value that several people have, such as an address of the network, names none of them: the row it is in does (_rows_in)
        one = lambda v: len({inv.people.owner.get(t, {}).get(row) for t, _, row in inv.people.of_value[v]}) == 1
        cells = [c for v in set(inv.people.pattern.findall(text)) if v not in typed and v not in mine and one(v) for c in inv.people.of_value[v]]
        if file := inv.people.files.get(r.content):
            cells.append(file)
        out |= {inv.unit_of[c] for c in cells if c in inv.unit_of}
        if readable is not None:
            readable |= {c for c in cells if c in inv.unit_of}
    return out


def sessions(name: str, site: Site, plan, source: Path, work: Path, seed: int, many: int, only: str, learnt: Learnt | None = None, front=None) -> list[dict]:
    """Every kind of visitor, one after the other, on the bare application. Before each one the database is put aside.
    `front(copy)`, a context manager with the address to visit, puts something else than a silent proxy before it."""
    import importlib
    make, module = VISITORS[name]
    kinds = importlib.import_module(module)
    a, b, p = free_ports(3)
    rows = []
    with ThreadPoolExecutor(2) as pool:
        here, beside = pool.map(lambda port: Copy(site, source, plan, port), (a, b))
    proxy, guard = None, contextlib.ExitStack()
    try:
        clean = {k: v for k, v in os.environ.items() if not k.startswith("ADF_")}
        # where one signs in, so that the log can say whether it worked
        clean |= {k: v for k, v in (learnt.settings if learnt else {}).items() if k.startswith(("ADF_APPLICATION__LOGIN", "ADF_APPLICATION__USERNAME", "ADF_SESSION__APP_"))}
        at = f"http://127.0.0.1:{p}" if front is None else guard.enter_context(front(here))
        proxy = None if front else start_proxy(clean | {"ADF_MODE": "b2_passive", "ADF_NETWORK__PROXY_PORT": str(p), "ADF_NETWORK__TARGET_UPSTREAM": here.url, "ADF_BAIT__ENABLED": "false",
                                     "ADF_SESSION__FINGERPRINT_FALLBACK": "false", "ADF_LOGGING__LOG_DIR": str(work), "ADF_LOGGING__LABEL_DIR": str(work), "NO_PROXY": "*", "no_proxy": "*"})
        for stream, acts in (("attack", kinds.ATTACKS), ("benign", kinds.BENIGN)):
            for i in range(many):
                for kind, act in acts.items():
                    if only and kind not in only.split(","):
                        continue
                    # memos gives the same cookie to whoever signs in twice within a second, and our attackers share an account: two visitors were one session (2026-12-30)
                    time.sleep(1 - time.time() % 1)
                    before = _snapshot(here, work / f"{stream}-{kind}-{i}.sqlite")
                    v, client, first = make(at, beside.url, here.url, source, i, stream)
                    got: list = []
                    hears = getattr(getattr(v, client), "http", getattr(v, client)).event_hooks["response"]
                    hears.append(lambda r, got=got: (r.read(), got.append(r)))
                    sids: list = []                         # who throws the cookies away is somebody new to the proxy
                    hears.append(lambda r, sids=sids: sids.extend(re.findall(r"(?:adf_sid|visit)=([^;]+)", r.headers.get("set-cookie", ""))))
                    v(*first)
                    act(v, random.Random(f"{seed}:{kind}:{i}"))
                    rows.append({"stream": stream, "kind": kind, "database": before, "answers": got, "learned": getattr(v, "learned", None), "sids": sids,
                                 "after": _snapshot(here, work / f"{stream}-{kind}-{i}-after.sqlite")})
                    v.close()
    finally:
        if proxy:
            proxy.terminate()
            proxy.wait(10)
        guard.close()
        here.stop(), beside.stop()
    return rows


def report_on(row: dict, site: Site, learnt: Learnt, logs: list[Path], seed: int) -> dict:
    sent = from_log(logs, row["sids"])
    inv = Investigation(Site(**{**vars(site), "database": str(row["database"]), "inside": site.inside}), learnt, sent, seed=seed)
    report = inv.run()
    real = truth(row["answers"], inv, None if row["learned"] is None else row["learned"][0], row["database"], row["after"])
    named, plain = {p.key for p in report.people} | report.outside.keys(), report.outside.keys() | {p.key for p in report.people if p.plain}
    return {"stream": row["stream"], "kind": row["kind"], "requests": len(sent), "people": report.everybody, "truth": len(real), "named": len(named), "missing": sorted(map(str, real - named)),
            "without_reason": sorted(map(str, named - real)), "search_finds": len(plain & real), "complete": report.complete, "unlike_the_log": len(report.unlike_the_log),
            "copies": report.copies, "seconds": round(report.seconds, 1), "hidden_in": sorted({c for p in report.people for c in p.hidden_in}), "lines": report.lines()}


def summary(rows: list[dict]) -> dict:
    out = {}
    for stream in ("attack", "benign"):
        here = [r for r in rows if r["stream"] == stream]
        if here:
            out[stream] = {"sessions": len(here), "with_somebodys_data": sum(r["truth"] > 0 for r in here), "people_in_truth": sum(r["truth"] for r in here), "named": sum(r["named"] for r in here),
                           "missing": sum(len(r["missing"]) for r in here), "without_reason": sum(len(r["without_reason"]) for r in here), "found_by_searching": sum(r["search_finds"] for r in here),
                           "if_everybody_is_told": sum(r["people"] for r in here if r["truth"]), "complete": sum(r["complete"] for r in here), "copies_median": statistics.median(r["copies"] for r in here),
                           "seconds_median": statistics.median(r["seconds"] for r in here)}
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=VISITORS)
    ap.add_argument("--sessions", type=int, default=1, help="per kind of visitor")
    ap.add_argument("--kinds", default="", help="only these kinds of visitors, with commas")
    ap.add_argument("--at-once", type=int, default=3, help="reports made side by side, five copies each")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    ap.add_argument("--learnt", default="", help="a folder to keep the site and what was learnt in, for the next run")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    seed = FRESH_SEED if args.fresh_seeds else DEV_SEED
    out = Path(args.out or f"data/eval/breach_{args.application}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: the reported run is made once.")
    began = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="adf-breach-eval-") as d:
        keep = Path(args.learnt or d) / args.application
        if not (keep / "learnt.json").exists():
            (keep / "s").mkdir(parents=True, exist_ok=True)
            site = protect_eval.SITES[args.application][0](keep / "s")
            learnt = Learner(site, seed=seed + 1).learn()
            for q in learnt.open_questions:
                q.yes = protect_eval.answered_yes(args.application, q.rule)
            site.save(keep / "site.json"), learnt.save(keep / "learnt.json")
        site, learnt = Site.load(keep / "site.json"), Learnt.load(keep / "learnt.json")
        work = Path(d) / "work"
        work.mkdir()
        source = work / "before.sqlite"
        site.snapshot(source)
        with contextlib.closing(sqlite3.connect(source)) as conn:
            plan = twin.read_plan(conn, overrides=learnt.overrides)
        met = sessions(args.application, site, plan, source, work, seed, args.sessions, args.kinds, learnt)
        print(f"{len(met)} sessions ({time.monotonic() - began:.0f}s)", flush=True)
        logs = sorted(work.glob("proxy*.jsonl"))
        with ThreadPoolExecutor(args.at_once) as pool:
            rows = []
            for r in pool.map(lambda x: report_on(x[1], site, learnt, logs, seed + 100 + x[0]), enumerate(met)):
                rows.append(r)
                print(f"{r['stream']:7}{r['kind']:20} truth {r['truth']:3} named {r['named']:3} missing {len(r['missing']):2} without reason {len(r['without_reason']):2} search {r['search_finds']:3} of {r['people']:3} "
                      f"{'' if r['complete'] else 'NOT COMPLETE '}{r['copies']:3} copies {r['seconds']:5.1f}s {'unlike the log: ' + str(r['unlike_the_log']) if r['unlike_the_log'] else ''} {', '.join(r['hidden_in'])}", flush=True)
        shutil.rmtree(work, ignore_errors=True)
    result = {"application": args.application, "seed": seed, "sessions_per_kind": args.sessions, "summary": summary(rows), "rows": rows}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=1), f"\nwritten to {out} ({time.monotonic() - began:.0f}s)")


if __name__ == "__main__":
    main()
