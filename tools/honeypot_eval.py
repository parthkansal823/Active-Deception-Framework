"""
Scanners of November 2026, as a web honeypot met them, and what each detector would have done (docs/SEM8_PLAN.md, "who only looks for files").

    python -m tools.honeypot_eval data/real/ct_honeypot/ct.zip --out data/eval/real/honeypot.json --read data/real/ct_honeypot/visits.jsonl

"CT Discovery Honeypot v1.0" (G. L. Green, Zenodo 24203362, CC BY 4.0): 18 new hostnames to which nobody had linked, 24 hours. Each host lists 500 pages that are empty, and everything else is 404.
Nobody had a reason to come, so whoever asks for a page that is not listed has made it up. Who only takes what is listed is a crawler, and it must not be moved.

The file has no addresses. So a visit is one host, one browser and one network, until nothing has come for half an hour. Several scanners may be one visit then. The maker's own requests are left out.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

from tools.real_log_eval import SILENCE, Listening, Visit, record_of

#: What a crawler asks for that means no harm. `hp`, `sitemap`, `root`, `robots` and `sitemap-guess` are words of the file.
LISTED = {"hp", "sitemap", "root", "robots", "sitemap-guess"}
USUAL = {"/favicon.ico", "/robots.txt", "/sitemap.xml", "/ads.txt", "/app-ads.txt", "/llms.txt", "/humans.txt", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"}
THEIR_OWN = ("self_check", "launch_test", "operator_device", "cloudflare_infra", "exempt")
#: So many different made-up pages are a scan, whoever reads them.
SCAN = 3


def rows(file: Path) -> list[dict]:
    out = []
    with zipfile.ZipFile(file) as z:
        for name in sorted(n for n in z.namelist() if n.endswith(("requests_exact.csv", "requests_postcap.csv"))):
            out += [r for r in csv.DictReader(io.TextIOWrapper(z.open(name), encoding="utf-8")) if not any(r.get(k) == "1" for k in THEIR_OWN)]
    return sorted(out, key=lambda r: r["time_utc"])


def made_up(row: dict) -> bool:
    return row["kind"] not in LISTED and row["path"].lower() not in USUAL and not row["path"].startswith("/.well-known/")


def visits(asked: list[dict], ears: Listening) -> list[tuple[Visit, set[str]]]:
    open_, out = {}, []
    for n, row in enumerate(asked):
        at = datetime.fromisoformat(row["time_utc"].replace("Z", "+00:00")).timestamp()
        r = record_of(f"{row['method']} {row['path']}{'?' + row['query'].lstrip('?') if row['query'] else ''} HTTP/1.1", int(row["status"]), row["ua"])
        if r is None:
            continue
        who = row["host"], row["ua"], row["asn"]
        v, strange = open_.get(who, (None, None))
        if v is None or at - v.at > SILENCE:
            v, strange = open_[who] = Visit(n, row["ua"]), set()
            out.append((v, strange))
        v.at = at
        if made_up(row):
            strange.add(row["path"])
        if len(v.kept) < 40:
            v.kept.append((f"{row['method']} {row['path']}{'?' + row['query'] if row['query'] else ''}"[:300], int(row["status"])))
        ears.hear(v, r)
    return out


def summary(found: list[tuple[Visit, set[str]]], names: list[str]) -> dict:
    kinds = {"a scan": lambda s: len(s) >= SCAN, "one or two made-up pages": lambda s: 0 < len(s) < SCAN, "only what is listed": lambda s: not s}
    return {kind: {"visits": len(some := [(v, s) for v, s in found if of(s)]), "requests": sum(v.requests for v, _ in some), **{k: sum(k in v.over for v, _ in some) for k in names}} for kind, of in kinds.items()}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--read", type=Path, help="every visit that made pages up, and what it asked for: to be read by hand")
    args = ap.parse_args()
    ears, asked = Listening(), rows(args.file)
    found = visits(asked, ears)
    result = {"file": args.file.name, "requests": len(asked), "kinds": dict(Counter(r["kind"] for r in asked)), "visits": summary(found, [*ears.meters])}
    args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    if args.read:
        args.read.write_text("".join(json.dumps({"who": v.who, "moved_by": v.over, "requests": v.requests, "made_up": len(s), "asked": v.kept}, ensure_ascii=False) + "\n" for v, s in found if s or v.over), encoding="utf-8")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
