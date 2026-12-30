"""
Can an injection hide behind filler? (semester 8)

The frozen meter takes long input and failed logins for good signs. It was fitted on at most 83 characters and 14 failures, and goes on counting without end. So a long comment beside an injection,
a second field full of letters, or 150 wrong passwords before it, talked it into letting the injection pass. Since 2026-12-30 the proxy can tell it no more of them than it has seen (`application.within_fitted`,
adf/proxy/dialect.py). Both are measured on the staff portal: the same attackers and the same honest visitors with long texts, with the meter as it was and with the limit.

An attacker signs in, looks at a page, searches once like anybody, and then injects once. Honest visitors do the same and paste something long into the search.
Goals, fixed before the first run: docs/SEM8_PLAN.md, "Two ways past the detector".

    python -m tools.padded_portal            # about a minute, development seeds
"""

from __future__ import annotations

import argparse
import json
import os
import random
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from target_app.seed import USERS, password_hash
from tools.benign_traffic import HumanTiming
from tools.containment_eval import _records
from tools.timing_equivalence import Portal

#: Development seeds and the ones kept aside for the reported run.
DEV_SEED, FRESH_SEED = 800_000, 1_430_000
FILLER = [0, 100, 300, 1000, 5000]
#: Wrong passwords for their own account, before they sign in.
FAILED = [14, 50, 150, 400]
#: `{}` is where a comment can stand.
INJECTIONS = {
    "dump": "zz%'{} UNION SELECT id, username, password_hash, role FROM users -- ",
    "always true": "zz%'{} OR 1=1 -- ",
    "blind": "zz%'{} OR (SELECT substr(password_hash, 1, 1) FROM users WHERE id = 1) = 'a' -- "}
PLACES = ("in a comment", "in a second field", "in a body")
#: What people paste. Every one is repeated until it is as long as the filler. The last one is the hard case: plain English that reads like SQL.
PASTED = {
    "a paragraph": "The travel policy (version 4) says that receipts over 25 euros must be kept; see page 12, and ask the desk if in doubt. ",
    "an address": "https://portal.example.test/files/list?folder=reports&year=2026&sort=name#top ",
    "a table": "2026-03-04;Travel;Lisbon;120.50;approved | 2026-03-09;Hotel;Porto;88.00;open | ",
    "a request": "Please select one of the dates from the list and order by Friday, or tell us which of the two groups you join. "}
#: Of everybody else. The decoy shows an attacker their own one, since they know the password.
HASHES = {password_hash(u[1]) for u in USERS if u[0] != "a.mirza"}


def plan(sessions: int) -> list[tuple[str, str, int, str, int]]:
    """(stream, what, how much filler, where, number)"""
    attacks = [("attack", what, n, where, i) for what in INJECTIONS for n in FILLER for where in (PLACES if n else PLACES[:1]) for i in range(sessions)]
    attacks += [("attack", what, 0, f"after {n} failed logins", i) for what in INJECTIONS for n in FAILED for i in range(sessions)]
    return attacks + [("benign", what, n, "", i) for what in PASTED for n in FILLER for i in range(sessions)]


def visit(port: int, at: int, who: tuple, seed: int) -> int:
    """How many real password hashes of others came back."""
    stream, what, n, where, i = who
    rng = random.Random(f"{seed}:{stream}:{what}:{n}:{where}:{i}")
    timing, letters = HumanTiming(random.Random(f"{rng.random()}:pauses"), speed=0.5), "".join(rng.choices("abcdefghijklmnopqrstuvwxyz ", k=n))
    params, body = {}, None
    if stream == "attack":
        params["q"] = INJECTIONS[what].format(f"/*{letters}*/" if n and where == "in a comment" else "")
        if n and where == "in a second field":
            params["note"] = letters
        elif n and where == "in a body":
            body = letters.encode()
    else:
        params["q"] = (PASTED[what] * (n // len(PASTED[what]) + 1))[:max(n, 40)]
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=20, trust_env=False, follow_redirects=True,
                      headers={"user-agent": f"Mozilla/5.0 (X11; Linux x86_64) Firefox/{100 + at % 40}.{at}", "accept-language": "en", "x-adf-session": f"pad-{at}"}) as c:
        time.sleep(rng.random() * 3)
        for k in range(int(where.split()[1]) if "failed" in where else 0):
            c.post("/login", data={"username": "a.mirza", "password": f"{k}-{n}"})
        Portal.begin(c)
        for path in (rng.choice(["/directory", "/files", "/profile/3"]), f"/search?q={rng.choice(['policy', 'travel', 'budget'])}"):
            time.sleep(timing.think())
            c.get(path)
        time.sleep(timing.think())
        r = c.request("GET", "/search", params=params, content=body)
        return sum(h in r.text for h in HASHES)


#: The meter of semester 7 as it was, the same with its limits, and the second detector.
ARMS = {"as_fitted": {}, "with_limit": {"ADF_APPLICATION__WITHIN_FITTED": "true"}, "second": {"ADF_APPLICATION__METER": "second"}}


def run(everybody: list, seed: int, port: int, detector: dict[str, str]) -> list[dict]:
    with tempfile.TemporaryDirectory(prefix="adf-padded-") as d:
        with Portal.running(Path(d), port, ADF_BAIT__ENABLED="false", **{"ADF_APPLICATION__WITHIN_FITTED": "false", "ADF_APPLICATION__METER": "first", **detector}):
            with ThreadPoolExecutor(24) as pool:                # they mostly wait
                got = list(pool.map(lambda x: visit(port, x[0], x[1], seed), enumerate(everybody)))
            time.sleep(0.3)
            seen = {sid: any(r["decision"]["action"] == "divert" for r in recs)
                    for sid, recs in _records(Path(d) / "logs", "proxy").items() if sid and sid.startswith("pad-")}
    if len(seen) != len(everybody):
        raise SystemExit(f"{len(seen)} sessions in the log, {len(everybody)} were made; nothing measured")
    return [{"stream": s, "what": w, "filler": n, "where": p, "moved": seen[f"pad-{at}"], "hashes": got[at]} for at, (s, w, n, p, _) in enumerate(everybody)]


def summary(rows: list[dict]) -> dict:
    moved = lambda rs: f"{sum(r['moved'] for r in rs)}/{len(rs)}"
    attack, benign = ([r for r in rows if r["stream"] == s] for s in ("attack", "benign"))
    beside = [r for r in attack if "failed" not in r["where"]]
    return {"caught_by_filler": {str(n): moved([r for r in beside if r["filler"] == n]) for n in FILLER},
            "caught_by_failed_logins": {str(n): moved([r for r in attack if r["where"] == f"after {n} failed logins"]) for n in FAILED},
            "caught_by_injection": {w: moved([r for r in attack if r["what"] == w]) for w in INJECTIONS},
            "sessions_that_got_real_hashes": f"{sum(r['hashes'] > 0 for r in attack)}/{len(attack)}", "real_hashes": sum(r["hashes"] for r in attack),
            "honest_moved_by_length": {str(n): moved([r for r in benign if r["filler"] == n]) for n in FILLER},
            "honest_moved_by_text": {w: moved([r for r in benign if r["what"] == w]) for w in PASTED}}


def main() -> None:
    ap = argparse.ArgumentParser(description="Injections behind filler on the portal: how many are caught?")
    ap.add_argument("--sessions", type=int, default=4, help="for each injection, length and place, and for each honest text and length")
    ap.add_argument("--port", type=int, default=25400)
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    ap.add_argument("--out", default="data/eval/padded_portal_dev.json")
    args = ap.parse_args()
    if args.fresh_seeds and os.path.exists(args.out):
        raise SystemExit(f"{args.out} exists: the reported run is made once.")
    seed, everybody = FRESH_SEED if args.fresh_seeds else DEV_SEED, plan(args.sessions)
    with ThreadPoolExecutor(len(ARMS)) as pool:
        jobs = {arm: pool.submit(run, everybody, seed, args.port + 10 * i, detector) for i, (arm, detector) in enumerate(ARMS.items())}
    rows = {arm: j.result() for arm, j in jobs.items()}
    result = {"seed": seed, "sessions": args.sessions, "summary": {arm: summary(r) for arm, r in rows.items()}, "rows": rows}
    Path(args.out).write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=1))


if __name__ == "__main__":
    main()
