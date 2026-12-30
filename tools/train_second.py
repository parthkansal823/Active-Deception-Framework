"""
Fit the second detector's malice head (semester 8; docs/SEM8_PLAN.md, F).

    python -m tools.train_second            # about a minute, writes data/models/meter_second.json

Its traffic is semester 7's first round, made anew on seeds nothing else uses. Round 2, the attacks everything is evaluated with, is never seen here. No sign of an attack may speak for the
visitor, so every weight is at least 0. The automation head is the first meter's: it does not enter the decision, and without pauses this traffic says nothing about timing.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

from adf.dataset import build, iter_sessions
from adf.features import MALICE_FEATURES
from adf.meter import DualMeter
from adf.proxy.dialect import Dialect

SEED = 700_000
FIRST, SECOND = "data/models/meter.json", "data/models/meter_second.json"


def one_part(k: int) -> tuple[list, list]:
    from tools.containment_eval import HOST, start_stack, stop_stack
    work = Path(tempfile.mkdtemp(prefix=f"adf-second-{k}-"))
    procs: list = []
    try:
        port = 29_000 + 10 * k
        procs, env = start_stack(work, port, {"ADF_MODE": "b2_passive", "ADF_BAIT__ENABLED": "false"})
        os.environ.update({n: v for n, v in env.items() if n.startswith("ADF_") or n.lower() == "no_proxy"})
        import adf.config
        adf.config._SYSTEM = None
        from tools import attack_traffic, benign_agents, benign_traffic
        (work / "labels").mkdir(exist_ok=True)
        more = {"base_url": f"http://{HOST}:{port}", "round": "train", "run_id": "second", "label_path": str(work / "labels" / "l.jsonl"), "dwell": False}
        benign_traffic.generate(sessions=36, seed=SEED + 10 * k, **more)
        benign_agents.generate(sessions=12, seed=SEED + 10 * k + 1, profiles=list(benign_agents.PROFILES), **more)
        attack_traffic.generate(sessions=36, seed=SEED + 10 * k + 2, mix=attack_traffic.DEFAULT_MIX, **more)
        time.sleep(0.5)
        corpus, _ = build(sorted(map(str, (work / "logs").glob("proxy.*.jsonl"))), [str(work / "labels" / "l.jsonl")], strict=False)
        dialect, xs, ys = Dialect(names=True, second=True), [], []
        for _, session in iter_sessions(corpus):
            if session[0].labels.ground_truth == "unknown":
                continue
            measure = dialect.extractor()
            for record in session:
                v = measure.observe(dialect.for_meter(record))
                xs.append([v[f] for f in MALICE_FEATURES])
                ys.append(int(session[0].labels.ground_truth == "attack"))
        return xs, ys
    finally:
        stop_stack(procs)
        shutil.rmtree(work, ignore_errors=True)


def fit(X: np.ndarray, y: np.ndarray, strength: float = 1.0) -> tuple[np.ndarray, float]:
    """Logistic regression as in semester 7 (classes balanced, L2), with every weight at least 0."""
    from scipy.optimize import minimize
    weight = np.where(y == 1, len(y) / (2 * y.sum()), len(y) / (2 * (len(y) - y.sum())))
    sign = 2 * y - 1

    def loss(p):
        z = sign * (X @ p[:-1] + p[-1])
        return (weight * np.logaddexp(0, -z)).sum() + p[:-1] @ p[:-1] / (2 * strength)

    def slope(p):
        z = sign * (X @ p[:-1] + p[-1])
        g = -weight * sign / (1 + np.exp(np.clip(z, -500, 500)))
        return np.append(X.T @ g + p[:-1] / strength, g.sum())
    r = minimize(loss, np.zeros(X.shape[1] + 1), jac=slope, method="L-BFGS-B", bounds=[(0, None)] * X.shape[1] + [(None, None)])
    if not r.success:
        raise RuntimeError(r.message)
    return r.x[:-1], float(r.x[-1])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--parts", type=int, default=6)
    ap.add_argument("--out", default=SECOND)
    args = ap.parse_args()
    with ProcessPoolExecutor(args.parts) as pool:
        parts = list(pool.map(one_part, range(args.parts)))
    X, y = np.array([x for xs, _ in parts for x in xs]), np.array([v for _, ys in parts for v in ys])
    meter = DualMeter.load(FIRST)
    head = meter.malice
    head.mean, head.scale = X.mean(axis=0), X.std(axis=0)
    head.scale[head.scale == 0] = 1.0
    head.weights, head.bias = fit((X - head.mean) / head.scale, y)
    # rounded, so that the same traffic gives the same file on another machine
    for part in ("mean", "scale", "weights"):
        setattr(head, part, np.round(getattr(head, part), 6))
    head.bias = round(head.bias, 6)
    print(f"{len(y)} requests, {y.sum()} of attackers")
    for name, w, m, s in zip(MALICE_FEATURES, head.weights, head.mean, head.scale, strict=True):
        print(f"  {name:26} weight {w:7.3f}  per unit {w / s:7.3f}  mean {m:7.3f}")
    nothing = np.zeros(X.shape[1])
    for said, at in (("nothing seen", {}), ("one injection now", {"mal_db_keyword_hits": 1, "mal_db_keyword_any": 1}), ("one injection earlier", {"mal_db_keyword_any": 1}),
                     ("one broken quote in 10 answers", {"mal_error_ratio": 0.1}), ("2 numbers refused", {"mal_param_mutation": 1}), ("3 numbers refused", {"mal_param_mutation": 2}), ("4 names", {"mal_distinct_usernames": 4}), ("3 failed logins", {"mal_failed_auth": 3, "mal_distinct_usernames": 1})):
        x = nothing.copy()
        for f, v in at.items():
            x[MALICE_FEATURES.index(f)] = v
        z = head.logit(x)
        print(f"  {said:30} p = {1 / (1 + math.exp(-z)):.3f}")
    meter.save(args.out)
    doc = json.loads(Path(args.out).read_text(encoding="utf-8"))
    Path(args.out).write_text(json.dumps({"fitted_by": f"tools/train_second.py, seeds from {SEED}, {args.parts} parts", **doc}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
