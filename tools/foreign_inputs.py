"""
Which inputs that others have collected does a detector take for an attack? (semester 8)

libinjection comes with some hundred files of injections, and with harmless texts that were once taken for one. We wrote none of them. Half of the files and half of the
harmless texts were looked at while the second detector was made. The other half is kept aside for the reported run (docs/SEM8_PLAN.md, F).

    git clone https://github.com/libinjection/libinjection; export LIBINJECTION=<that folder>
    python -m tools.foreign_inputs            # the half for development
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import subprocess
import urllib.parse
from collections.abc import Callable
from pathlib import Path

#: So many of one file at most: two of them have 30,000 lines from one tool.
MOST = 300


def _kept_aside(name: str) -> bool:
    return hashlib.sha256(name.encode()).digest()[0] % 2 == 1


def inputs(folder: Path, kept_aside: bool) -> dict[str, list[str]]:
    """File -> what was typed. The harmless ones are divided line by line, since there is one file of them."""
    out = {}
    for f in sorted((folder / "data").glob("*.txt")):
        harmless = f.name == "false_positives.txt"
        if not (harmless or f.name.startswith("sqli-")) or not harmless and _kept_aside(f.name) != kept_aside:
            continue
        lines = [x for x in f.read_text("utf-8", "replace").splitlines() if x.strip() and not x.startswith("#")]
        if harmless:
            lines = [x for x in lines if _kept_aside(x) == kept_aside]
        lines = list(dict.fromkeys(lines))
        out[f.name] = [urllib.parse.unquote_plus(x) for x in (random.Random(f.name).sample(lines, MOST) if len(lines) > MOST else lines)]
    return out


def moved(which: str) -> Callable[[str], bool]:
    """Would this detector move somebody whose first request is a search for this text? The answer is not known yet, as with containment."""
    from adf.config import costs
    from adf.meter import DualMeter
    from adf.proxy.dialect import Dialect
    from adf.proxy.proxy import METERS
    from adf.schema import Record
    meter = DualMeter.load(METERS["first" if which == "first" else "second"])
    dialect = Dialect(names=True, within=which == "first", second=which != "first", every_field=which == "every field", sql_anywhere=which == "sql anywhere")
    table = costs()

    def one(text: str) -> bool:
        r = Record(source="proxy")
        r.request.method, r.request.path, r.request.query_params = "GET", "/search", {"q": [text]}
        p = meter.score(dialect.extractor().observe(dialect.for_meter(r))).malice
        return table.expected_cost("divert", p) < table.expected_cost("pass", p)
    return one


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fresh-seeds", action="store_true", help="the other half, for a reported run; use it once")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    folder = os.environ.get("LIBINJECTION", "")
    if not (Path(folder) / "data" / "false_positives.txt").exists():
        raise SystemExit("LIBINJECTION has to name a copy of https://github.com/libinjection/libinjection")
    out = Path(args.out or f"data/eval/foreign_inputs{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: the reported run is made once.")
    detectors = {which: moved(which) for which in ("first", "second", "every field", "sql anywhere")}
    files = {name: {"inputs": len(texts), **{which: sum(map(d, texts)) for which, d in detectors.items()}} for name, texts in inputs(Path(folder), args.fresh_seeds).items()}
    harmless = files.pop("false_positives.txt")
    # every file counts the same: two of them are one tool's output, and larger than all others together
    share = {which: round(sum(f[which] / f["inputs"] for f in files.values()) / len(files), 3) for which in detectors}
    version = subprocess.run(["git", "-C", folder, "rev-parse", "HEAD"], capture_output=True, text=True, check=False).stdout.strip()
    result = {"kept_aside": args.fresh_seeds, "libinjection": version, "attacks": {k: sum(f[k] for f in files.values()) for k in ("inputs", *detectors)}, "mean_share_per_file": share, "harmless": harmless, "files": files}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "files"}, indent=1), f"\nwritten to {out}")


if __name__ == "__main__":
    main()
