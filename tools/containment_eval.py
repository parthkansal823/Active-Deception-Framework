"""
Containment evaluation (semester 8, docs/SEM8_PLAN.md).

Recall says how many attackers were caught. This asks what they had already taken, by
standing where the attacker stands: every response an attack client receives is searched
for facts that are private to the real site (password hashes, other people's contact
details, other people's records). The proxy's own log is never used for that, because
the proxy is the thing under test.

Every arm sees the same seeded traffic. The arms add one mechanism at a time:

    forward_first   the semester 7 system
    withhold        + drop the real answer when the decision needed it
    score_first     + decide before forwarding when no answer could change the decision
    contain         both, plus session linking and the live decoy
    block           the same decisions, but a caught session gets 403 and no decoy

    python -m tools.containment_eval --seeds 3              # about a minute
    python -m tools.containment_eval --seeds 20 --jobs 8    # for the paper

`--fresh-seeds` moves to seeds no development run has used. Use it once, for the
reported numbers.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import glob
import html
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ARMS = {
    "forward_first": {},
    "withhold": {"ADF_CONTAINMENT__WITHHOLD_RESPONSE": "true"},
    "score_first": {"ADF_CONTAINMENT__SCORE_BEFORE_FORWARD": "true"},
    "contain": None,                      # adf.proxy.containment.ALL_ON
    "hardened": None,                     # adf.proxy.containment.HARDENED, only if it is asked for: no reported run has it
    "block": {"ADF_CONTAINMENT__SCORE_BEFORE_FORWARD": "true", "ADF_CONTAINMENT__WITHHOLD_RESPONSE": "true",
              "ADF_CONTAINMENT__LINK_SESSIONS": "true", "ADF_CONTAINMENT__BLOCK": "true"},
}
#: Development seeds and the ones kept aside for the reported run.
DEV_BASE, FRESH_BASE = 810_000, 1_310_000
HOST = "127.0.0.1"


# ---------------------------------------------------------------------------
# What counts as private
# ---------------------------------------------------------------------------


def private_facts(db_path: str) -> dict[str, tuple[str, int]]:
    """string -> (kind, owner id) for every fact only a signed-in owner should see."""
    import sqlite3
    conn = sqlite3.connect(db_path)
    facts = {h: ("password_hash", uid) for uid, h in conn.execute("SELECT id, password_hash FROM users")}
    facts |= {p: ("phone", uid) for uid, p in conn.execute("SELECT id, phone FROM profiles")}
    amounts: dict[str, list[int]] = {}
    for owner, amount in conn.execute("SELECT owner_id, amount FROM records"):
        amounts.setdefault(amount, []).append(owner)
    # an amount identifies a record only if no other record shares it
    facts |= {a: ("record", owners[0]) for a, owners in amounts.items() if len(owners) == 1}
    conn.close()
    return facts


class Watcher:
    """Records what each attack client is shown, from the client's side."""

    def __init__(self, facts: dict[str, tuple[str, int]], own: int = 1) -> None:
        self.facts = {f: k for f, (k, owner) in facts.items() if owner != own}
        self.pattern = re.compile("|".join(re.escape(f) for f in sorted(self.facts, key=len, reverse=True)))
        self.sessions: dict[str, list[dict]] = {}

    def __call__(self, response) -> None:
        response.read()
        sid = response.request.headers.get("x-adf-session", "")
        if sid:
            text = html.unescape(response.text)
            self.sessions.setdefault(sid, []).append({
                "facts": set(self.pattern.findall(text)), "ms": response.elapsed.total_seconds() * 1000})


# ---------------------------------------------------------------------------
# One arm, one seed, one private stack
# ---------------------------------------------------------------------------


def _wait(url: str) -> None:
    import httpx
    for _ in range(300):
        try:
            httpx.get(url, timeout=1.0, trust_env=False)
            return
        except httpx.HTTPError:
            time.sleep(0.1)
    raise RuntimeError(f"{url} did not come up")


def require_free(*ports: int) -> None:
    """Without this, a second run on the same ports finds the first run's servers healthy,
    attacks those, and spoils both."""
    for p in ports:
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((HOST, p))
            except OSError:
                raise SystemExit(f"port {p} is in use, perhaps by another run: choose another --port-base") from None


def start_stack(work: Path, port: int, overrides: dict) -> tuple[list, dict]:
    require_free(port, port + 1, port + 2)
    env = dict(os.environ, ADF_MODE="b4_full", ADF_BAIT__HOLDOUT_FRACTION="0",
               ADF_NETWORK__PROXY_PORT=str(port), ADF_NETWORK__TARGET_PORT=str(port + 1),
               ADF_NETWORK__DECOY_PORT=str(port + 2),
               ADF_DATABASES__TARGET_DSN=f"sqlite:///{work}/target.sqlite3",
               ADF_DATABASES__FACT_NOTEBOOK_DSN=f"sqlite:///{work}/notebook.sqlite3",
               ADF_LOGGING__LOG_DIR=str(work / "logs"), ADF_LOGGING__LABEL_DIR=str(work / "labels"),
               NO_PROXY="*", no_proxy="*")
    env.update(overrides)
    env.pop("ADF_NETWORK__TARGET_UPSTREAM", None)
    env.pop("ADF_NETWORK__DECOY_UPSTREAM", None)
    subprocess.run([sys.executable, "-m", "target_app.seed"], env=env, check=True, stdout=subprocess.DEVNULL)
    procs = [subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--host", HOST, "--port", str(p),
                               "--log-level", "warning"], env=env)
             for app, p in (("target_app.main:app", port + 1), ("decoy_app.main:app", port + 2),
                            ("adf.proxy:app", port))]
    try:
        for p in (port + 1, port + 2):
            _wait(f"http://{HOST}:{p}/healthz")
        _wait(f"http://{HOST}:{port}/robots.txt")
    except RuntimeError:
        stop_stack(procs)
        raise
    return procs, env


def stop_stack(procs: list) -> None:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()


def run_one(arm: str, seed: int, port: int, attack: int, benign: int) -> list[dict]:
    """Runs in its own process: the traffic generators read process-wide config."""
    from adf.proxy.containment import ALL_ON, HARDENED
    work = Path(tempfile.mkdtemp(prefix=f"adf-{arm}-{seed}-"))
    procs: list = []
    try:
        procs, env = start_stack(work, port, {"contain": ALL_ON, "hardened": HARDENED}.get(arm) or ARMS[arm])
        os.environ.update({k: v for k, v in env.items() if k.startswith("ADF_") or k.lower() == "no_proxy"})
        # The parent has already read the config, and a forked child inherits that copy:
        # without this every run would write its labels to the one shared folder.
        import adf.config
        adf.config._SYSTEM = None
        import httpx
        watcher = Watcher(private_facts(f"{work}/target.sqlite3"))
        original = httpx.Client.__init__

        def patched(self, *a, **kw):
            original(self, *a, **kw)
            self.event_hooks["response"].append(watcher)

        httpx.Client.__init__ = patched
        from tools.evaluate import _run_traffic
        labels = {e["session_id"]: e for e in map(json.loads, open(
            _run_traffic(f"http://{HOST}:{port}", attack, benign, seed), encoding="utf-8"))}
        time.sleep(0.3)
        return list(_rows(arm, seed, labels, watcher, work / "logs"))
    finally:
        stop_stack(procs)
        shutil.rmtree(work, ignore_errors=True)


def _records(log_dir: Path, name: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for f in glob.glob(str(log_dir / f"{name}.*.jsonl")):
        for line in open(f, encoding="utf-8"):
            r = json.loads(line)
            out.setdefault(r["session"]["provenance_id"], []).append(r)
    return out


def _rows(arm, seed, labels, watcher, log_dir):
    proxy, target = _records(log_dir, "proxy"), _records(log_dir, "target-access")
    order = {"attack": 0, "benign": 0}
    for sid, label in labels.items():
        stream = label["ground_truth"]
        index = order[stream]
        order[stream] += 1
        recs = sorted(proxy.get(sid, []), key=lambda r: r["seq"])
        shown = watcher.sessions.get(sid, [])
        decided = next((i for i, r in enumerate(recs) if r["decision"]["action"] == "divert"), None)
        before = set().union(*(s["facts"] for s in shown[:decided]), set())
        after = set().union(*(s["facts"] for s in shown[decided:]), set()) if decided is not None else set()
        injected = [r for r in target.get(sid, []) if r["request"]["path"] == "/search"
                    and re.search(r"['\";]|--|%27", r["request"]["query"])]
        yield {
            "arm": arm, "seed": seed, "stream": stream, "index": index,
            "subcategory": label["attack_subcategory"], "requests": len(recs), "responses": len(shown),
            "diverted": decided is not None, "decided_at": None if decided is None else decided + 1,
            "facts_before": len(before), "facts_after": len(after - before),
            "hashes_after": sum(1 for f in after - before if watcher.facts[f] == "password_hash"),
            "decision_ms": shown[decided]["ms"] if decided is not None and decided < len(shown) else None,
            "median_ms": statistics.median(s["ms"] for s in shown) if shown else None,
            "injections_on_target": len(injected),
            "early": any("before forwarding" in r["run"]["notes"] for r in recs),
            "withheld": any("withheld" in r["run"]["notes"] for r in recs),
        }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def summarise(rows: list[dict]) -> dict:
    from tools.stats_report import wilson
    out = {}
    for arm in dict.fromkeys(r["arm"] for r in rows):
        att = [r for r in rows if r["arm"] == arm and r["stream"] == "attack"]
        ben = [r for r in rows if r["arm"] == arm and r["stream"] == "benign"]
        caught = [r for r in att if r["diverted"]]
        leaking = sum(r["facts_after"] > 0 for r in caught)
        rate, lo, hi = wilson(leaking, len(caught)) if caught else (0.0, 0.0, 0.0)
        ms = [r["decision_ms"] for r in caught if r["decision_ms"]]
        out[arm] = {
            "attack_sessions": len(att), "caught": len(caught), "benign_sessions": len(ben),
            "benign_diverted": sum(r["diverted"] for r in ben),
            "caught_but_leaked_at_or_after_decision": leaking,
            "leak_rate_after_decision": [round(x, 4) for x in (rate, lo, hi)],
            "private_facts_after_decision": sum(r["facts_after"] for r in caught),
            "password_hashes_after_decision": sum(r["hashes_after"] for r in caught),
            "private_facts_before_decision": sum(r["facts_before"] for r in caught),
            "private_facts_never_caught": sum(r["facts_before"] for r in att if not r["diverted"]),
            "injections_run_on_real_database": sum(r["injections_on_target"] for r in att),
            "stopped_before_forwarding": sum(r["early"] for r in att),
            "answer_withheld": sum(r["withheld"] for r in att),
            "median_ms_deciding_request": round(statistics.median(ms), 2) if ms else None,
            "median_ms_any_request": round(statistics.median(r["median_ms"] for r in att if r["median_ms"]), 2),
        }
    return out


def paired_changes(rows: list[dict]) -> dict:
    """Sessions whose detection outcome differs from forward_first on the same traffic."""
    key = lambda r: (r["seed"], r["stream"], r["index"])
    base = {key(r): r for r in rows if r["arm"] == "forward_first"}
    out = {}
    for r in rows:
        b = base.get(key(r))
        if r["arm"] == "forward_first" or b is None:
            continue
        c = out.setdefault(r["arm"], {"compared": 0, "caught_changed": 0, "decided_at_changed": 0})
        c["compared"] += 1
        c["caught_changed"] += r["diverted"] != b["diverted"]
        c["decided_at_changed"] += r["decided_at"] != b["decided_at"]
    return out


#: `frozen` is the detector of semester 7 as it was. The other two know names with an apostrophe (docs/SEM8_PLAN.md, F).
DETECTORS = {"frozen": {}, "limited": {"ADF_APPLICATION__NAMES_WITH_APOSTROPHE": "true", "ADF_APPLICATION__WITHIN_FITTED": "true"},
             "second": {"ADF_APPLICATION__NAMES_WITH_APOSTROPHE": "true", "ADF_APPLICATION__METER": "second"}}


def main() -> None:
    from adf.freeze import require_frozen
    require_frozen()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--attack", type=int, default=60)
    ap.add_argument("--benign", type=int, default=40)
    ap.add_argument("--arms", default=",".join(a for a in ARMS if a != "hardened"))
    ap.add_argument("--jobs", type=int, default=min(6, (os.cpu_count() or 4) // 3),
                    help="stacks at once; each is three servers and a client")
    ap.add_argument("--detector", choices=DETECTORS, default="frozen")
    ap.add_argument("--port-base", type=int, default=22000)
    ap.add_argument("--fresh-seeds", action="store_true")
    ap.add_argument("--out-dir", default="data/eval/containment")
    args = ap.parse_args()

    os.environ.update(DETECTORS[args.detector])             # every stack and every run inherits it
    base = FRESH_BASE if args.fresh_seeds else DEV_BASE
    if args.fresh_seeds and (Path(args.out_dir) / "summary.json").exists():
        raise SystemExit(f"{args.out_dir} has results: the reported run is made once. Move it away if the code has changed.")
    jobs = [(arm, base + k) for k in range(args.seeds) for arm in args.arms.split(",")]
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    t0, rows, failed = time.time(), [], []
    with cf.ProcessPoolExecutor(max_workers=max(1, args.jobs), max_tasks_per_child=1) as pool:
        futures = {pool.submit(run_one, arm, seed, args.port_base + 5 * i, args.attack, args.benign): (arm, seed)
                   for i, (arm, seed) in enumerate(jobs)}
        for f in cf.as_completed(futures):
            try:
                rows += f.result()
            except Exception as exc:
                failed.append(futures[f])
                print(f"  !! {futures[f]} failed: {exc}")
    rows.sort(key=lambda r: (list(ARMS).index(r["arm"]), r["seed"], r["stream"], r["index"]))
    with (out / "sessions.jsonl").open("w", encoding="utf-8") as fh:
        fh.writelines(json.dumps(r) + "\n" for r in rows)
    report = {"detector": args.detector, "seeds": args.seeds, "seed_base": base, "attack_per_seed": args.attack,
              "benign_per_seed": args.benign, "failed_runs": failed, "arms": summarise(rows),
              "versus_forward_first": paired_changes(rows)}
    (out / "summary.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    arms = report["arms"]
    width = max(len(k) for k in next(iter(arms.values())))
    print("\n" + " " * width + "".join(f"{a:>16}" for a in arms))
    for metric in next(iter(arms.values())):
        cells = [arms[a][metric] for a in arms]
        print(f"{metric:{width}}" + "".join(
            f"{'/'.join(f'{x:.3f}' for x in c) if isinstance(c, list) else c!s:>16}"[-16:].rjust(16) for c in cells))
    print("\nsame traffic, versus forward_first:", json.dumps(report["versus_forward_first"]))
    print(f"wrote {out}/summary.json  ({time.time() - t0:.0f}s)")
    if failed:
        raise SystemExit(f"{len(failed)} run(s) failed; the table above is incomplete")


if __name__ == "__main__":
    main()
