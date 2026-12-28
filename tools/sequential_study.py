"""
Is planning over the whole session worth it? (semester 8, docs/SEM8_PLAN.md)

Exact, not simulated: both rules are evaluated by backward induction under the same
model, the frozen cost table and the measured bite rates. The answer is in expected cost
per session and is only as good as the model, so it says whether the live experiment is
worth running, not what it will show.

    python -m tools.sequential_study
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from adf.config import costs
from adf.policy.engine import BaitLibrary
from adf.policy.sequential import BaitCertificate, SequentialModel, zero_events_upper_bound

OUT = Path("data/eval/sequential_study.json")


def main() -> None:
    table, effects = costs(), {e.bait_id: e for e in BaitLibrary.load().effects()}
    rows = []
    print(f"{'bait':9}{'requests':>9}{'aware':>7}{'bait band now':>18}{'planned band':>18}"
          f"{'mean saving':>13}{'most saved':>12}{'at p':>7}")
    for bait_id in ("B-SQL-1", "B-IDOR-2", "B-AUTH-1"):
        for requests in (5, 10, 20):
            for aware in (0.0, 0.3, 0.6):
                m = SequentialModel(table, effects[bait_id], requests, aware, grid=1001)
                now, now_actions = m.per_request_rule()
                best, best_actions = m.optimal()
                saving = now - best
                a, b = m.bands(now_actions), m.bands(best_actions)
                band = lambda x: f"{x.get('bait', float('nan')):.3f}-{x.get('divert', float('nan')):.3f}"
                i = int(np.argmax(saving))
                rows.append({"bait": bait_id, "requests": requests, "aware": aware, "bands_now": a,
                             "bands_planned": b, "mean_saving": float(saving.mean()),
                             "max_saving": float(saving[i]), "max_saving_at_p": float(m._p[i]),
                             "mean_cost_now": float(now.mean()), "mean_cost_planned": float(best.mean())})
                print(f"{bait_id:9}{requests:9}{aware:7.1f}{band(a):>18}{band(b):>18}"
                      f"{saving.mean():13.3f}{saving[i]:12.3f}{m._p[i]:7.3f}")

    # The certificate, on the benign sessions already collected
    sessions = Path("data/eval/curious_v2/sessions.jsonl")
    cert = {}
    if sessions.exists():
        benign = [r for r in map(json.loads, sessions.open(encoding="utf-8"))
                  if r["arm"] == "b4_full" and r["stream"] == "benign" and r["baited"]]
        bites = sum(r["bit"] for r in benign)
        if bites == 0:
            rate = zero_events_upper_bound(len(benign))
            cert = {"benign_baited_sessions": len(benign), "bites": 0, "honest_rate_upper_95": rate}
            print(f"\nbenign sessions baited: {len(benign)}, bites: 0 -> honest bite rate at most {rate:.5f} (95%)")
            for refused in range(5):
                c = BaitCertificate(rate)
                for _ in range(refused):
                    c.observe(effects["B-SQL-1"], bite=False)
                c.observe(effects["B-SQL-1"], bite=True)
                cert[f"alpha_after_{refused}_refused_then_bite"] = 1 / c.peak
                print(f"  a bite after {refused} refused: an honest visitor is certified "
                      f"at most {1 / c.peak:.3%} of the time, at any session length")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"rows": rows, "certificate": cert}, indent=2), encoding="utf-8")
    print(f"\nwrote {OUT}")


if __name__ == "__main__":
    main()
