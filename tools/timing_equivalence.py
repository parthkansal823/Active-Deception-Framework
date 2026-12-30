"""
Can the decoy, or a bait, be told by its speed? (docs/SEM8_PLAN.md, "Fixed in advance")

Two one-sided tests: the claim is only made if the 90% interval of the difference lies inside a
margin fixed beforehand. A large p from an ordinary t-test would show nothing.

A caught and an honest visitor ask for the same pages in turn, in random order, through the real
proxy, so that a slow moment of the machine hits both. The unit is the PAIR of sessions, not the
request: requests of one session are not independent.

    python -m tools.timing_equivalence                                # the portal, about a minute
    python -m tools.timing_equivalence --application juiceshop        # needs Docker or JUICESHOP_DIR

Run it on an idle machine. It writes data/eval/timing_equivalence_<application>.json.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import random
import statistics
import tempfile
import time
from pathlib import Path

import httpx
from scipy import stats

from tools.containment_eval import _records, require_free, start_stack, stop_stack

BAIT_MARGIN_MS = 0.5
RATIO_MARGIN = (0.80, 1.25)
ALPHA = 0.05
UNION = "zz%' UNION SELECT id, username, password_hash, role FROM users -- "


def tost(values: list[float], low: float, high: float) -> dict:
    """Is the mean inside (low, high)? p is the larger of the two one-sided p-values."""
    n, mean = len(values), statistics.mean(values)
    se = statistics.stdev(values) / math.sqrt(n)
    if se == 0:
        inside = low < mean < high
        return {"n": n, "mean": mean, "interval_90": [mean, mean], "p": 0.0 if inside else 1.0, "equivalent": inside}
    p = max(stats.t.sf((mean - low) / se, n - 1), stats.t.cdf((mean - high) / se, n - 1))
    half = float(stats.t.ppf(1 - ALPHA, n - 1) * se)
    return {"n": n, "mean": mean, "interval_90": [mean - half, mean + half], "p": float(p), "equivalent": bool(p < ALPHA)}


def ratio_test(caught: list[float], honest: list[float]) -> dict:
    """The same on logarithms: a ratio of times, one pair of sessions per entry."""
    t = tost([math.log(a / b) for a, b in zip(caught, honest)], *map(math.log, RATIO_MARGIN))
    return {"pairs": t["n"], "ratio": round(math.exp(t["mean"]), 3),
            "interval_90": [round(math.exp(x), 3) for x in t["interval_90"]],
            "p": float(f"{t['p']:.2g}"), "equivalent": t["equivalent"],
            "median_ms": {"caught": round(statistics.median(caught), 2), "honest": round(statistics.median(honest), 2)},
            "guessed_from_one_request": round(guess(caught, honest), 3)}


def guess(a: list[float], b: list[float]) -> float:
    """How often the better of the two simple rules ("slower is the decoy", "faster is") is right
    about one request of each kind. 0.5 is a coin toss."""
    u = stats.mannwhitneyu(a, b).statistic / (len(a) * len(b))
    return float(max(u, 1 - u))


# -- the two applications ----------------------------------------------------


class Portal:
    new = ["/directory", "/profile/3", "/api/profile/4", "/records/5", "/api/records/6", "/search?q=policy", "/files"]
    read_before = ["/dashboard", "/profile/1"]

    @staticmethod
    @contextlib.contextmanager
    def running(work: Path, port: int, **extra: str):
        from adf.proxy.containment import ALL_ON
        procs, _ = start_stack(work, port, ALL_ON | extra)
        try:
            yield
        finally:
            stop_stack(procs)

    @staticmethod
    def begin(c: httpx.Client) -> None:
        from target_app.otp import otp_for
        c.post("/login", data={"username": "a.mirza", "password": "Summer2024!"})
        c.post("/otp", data={"code": otp_for(1)})

    @staticmethod
    def attack(c: httpx.Client) -> None:
        c.get("/search", params={"q": UNION})


class JuiceShop:
    new = ["/rest/products/search?q=apple", "/rest/products/1/reviews", "/api/Quantitys", "/rest/languages",
           "/rest/admin/application-configuration", "/api/Feedbacks", "/"]
    read_before = ["/rest/products/search?q=juice", "/rest/products/3/reviews"]

    @staticmethod
    @contextlib.contextmanager
    def running(work: Path, port: int):
        from tools.twin_stack import proxy_env, start_proxy, two_copies
        require_free(port, port + 1, port + 2)
        with two_copies(work / "twin", port + 1, name=f"adf-timing-{port}"):
            proxy = start_proxy(proxy_env(work / "twin", port + 1, port, ADF_BAIT__HOLDOUT_FRACTION="0",
                                          ADF_LOGGING__LOG_DIR=str(work / "logs"), ADF_LOGGING__LABEL_DIR=str(work / "labels")))
            try:
                yield
            finally:
                stop_stack([proxy])

    @staticmethod
    def begin(c: httpx.Client) -> None:
        c.get("/")

    @staticmethod
    def attack(c: httpx.Client) -> None:
        from tools.twin_eval import SEARCH, _union
        c.get(SEARCH, params={"q": _union("Users", "id,email,password,role", random.Random(1))})


APPLICATIONS = {"portal": Portal, "juiceshop": JuiceShop}


def measure(app, port: int, pairs: int, warm_up: int, log_dir: Path) -> dict:
    """times[page][who] with one entry per pair, and what the two were told about each page."""
    pages = app.new + app.read_before
    rng = random.Random(20261229)
    times = {p: {"caught": [], "honest": []} for p in pages}
    shapes: dict[str, set] = {p: set() for p in pages}
    for pair in range(-warm_up, pairs):
        visitors = {}
        for who in ("caught", "honest"):
            c = visitors[who] = httpx.Client(
                base_url=f"http://127.0.0.1:{port}", timeout=20, trust_env=False, follow_redirects=True,
                # its own name: visitors arriving without a cookie are told apart by it
                headers={"user-agent": f"Mozilla/5.0 (X11; Linux x86_64) Firefox/{130 + pair + warm_up}.{int(who == 'caught')}",
                         "x-adf-session": f"{who}-{pair}"})
            app.begin(c)
            for p in app.read_before:
                c.get(p)
        app.attack(visitors["caught"])
        for p in rng.sample(pages, len(pages)):
            for who in rng.sample(["caught", "honest"], 2):
                began = time.perf_counter()
                r = visitors[who].get(p)
                took = (time.perf_counter() - began) * 1000
                if pair >= 0:
                    times[p][who].append(took)
                    shapes[p].add((who, r.status_code, tuple(k.decode().lower() for k, _ in r.headers.raw)))
        for c in visitors.values():
            c.close()
    time.sleep(0.3)
    moved = {sid: any(r["session"]["in_decoy"] for r in recs) for sid, recs in _records(log_dir, "proxy").items() if sid}
    wrong = [s for s, m in moved.items() if m != s.startswith("caught")]
    if wrong or len(moved) != 2 * (pairs + warm_up):
        raise SystemExit(f"the sessions are not what they should be ({len(moved)} seen, wrong side: {wrong[:5]}); nothing measured")
    return {"times": times, "same_status_and_headers": {
        p: {s[1:] for s in seen if s[0] == "caught"} == {s[1:] for s in seen if s[0] == "honest"}
        for p, seen in shapes.items()}}


def bait_overhead(base_url: str, repeats: int = 200) -> dict:
    """What planting each certified bait adds, on pages the application really sent."""
    from adf.bait.baits import build_bait
    from adf.bait.gate import load_certificates
    from tools.certify_baits import collect_benign_responses
    pages, out = collect_benign_responses(base_url), {}
    for bait_id in sorted(load_certificates()):
        added = []
        for i in range(repeats):
            bait = build_bait(bait_id, session_id=f"timing-{i}", seed=1)
            for page in filter(bait.applicable, pages):
                began = time.perf_counter()
                bait.inject(page)
                added.append((time.perf_counter() - began) * 1000)
        t = tost(added, -BAIT_MARGIN_MS, BAIT_MARGIN_MS)
        out[bait_id] = {"n": t["n"], "mean_ms": round(t["mean"], 4), "interval_90": [round(x, 4) for x in t["interval_90"]],
                        "p": float(f"{t['p']:.2g}"), "equivalent": t["equivalent"]}
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Equivalence of timing: decoy against application, bait against none.")
    ap.add_argument("--application", choices=APPLICATIONS, default="portal")
    ap.add_argument("--pairs", type=int, default=150)
    ap.add_argument("--port", type=int, default=25000)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    app = APPLICATIONS[args.application]
    out = args.out or Path(f"data/eval/timing_equivalence_{args.application}.json")
    result: dict = {"application": args.application, "pairs": args.pairs, "ratio_margin": RATIO_MARGIN, "alpha": ALPHA}
    with tempfile.TemporaryDirectory(prefix="adf-timing-") as d:
        with app.running(Path(d), args.port):
            got = measure(app, args.port, args.pairs, 5, Path(d) / "logs")
            if args.application == "portal":
                result["bait_margin_ms"] = BAIT_MARGIN_MS
                result["bait"] = bait_overhead(f"http://127.0.0.1:{args.port + 1}")
    for kind in ("new", "read_before"):
        tests = {p: ratio_test(**got["times"][p]) for p in getattr(app, kind)}
        result[kind] = {"equivalent": all(t["equivalent"] for t in tests.values()), "pages": tests}
    result["same_status_and_headers"] = got["same_status_and_headers"]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")

    for kind, title in (("new", "pages new to the caught visitor"), ("read_before", "pages read before the capture")):
        print(f"\n{title}: {'EQUIVALENT' if result[kind]['equivalent'] else 'NOT shown equivalent'}")
        for p, t in result[kind]["pages"].items():
            print(f"  {p:42} {t['median_ms']['honest']:7.2f} -> {t['median_ms']['caught']:7.2f} ms   ratio {t['ratio']:.2f} "
                  f"[{t['interval_90'][0]:.2f}, {t['interval_90'][1]:.2f}]  one guess {t['guessed_from_one_request']:.2f}  "
                  f"{'ok' if t['equivalent'] else 'DIFFERENT'}{'' if result['same_status_and_headers'][p] else '  headers differ'}")
    for b, t in result.get("bait", {}).items():
        print(f"  bait {b:10} adds {t['mean_ms']:.3f} ms {t['interval_90']}  {'ok' if t['equivalent'] else 'TOO SLOW'}")
    print(f"\nwritten to {out}")


if __name__ == "__main__":
    main()
