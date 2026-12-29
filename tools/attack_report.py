"""
Turn a caught session into something a defender can read (semester 8).

Reads the proxy log and writes one Markdown report: what the visitor did, which request
gave them away and why, what they went on to do inside the decoy, the matching MITRE
ATT&CK techniques, and a DRAFT detection rule. Offline and rule-based: no model call,
and every line can be traced to a log record.

    python -m tools.attack_report                       # every caught session, newest log
    python -m tools.attack_report --session sid-ab12    # one session
"""

from __future__ import annotations

import argparse
import glob
import json
import re
import urllib.parse
from collections import Counter
from pathlib import Path

from adf.config import system

_SQL = re.compile(r"union\s+select|or\s+'?\d|order\s+by\s+\d|sqlite_master|information_schema|--|/\*|'", re.I)
_OBJECT = re.compile(r"^/(?:api/)?(?:profile|records)/(\d+)$")
#: Fragments specific enough to propose as rule keywords.
_KEYWORDS = re.compile(r"union\s+select|sqlite_master|information_schema|order\s+by\s+\d+|password_hash|"
                       r"\bor\s+'?1'?\s*=\s*'?1", re.I)


def _shown(text: str, most: int = 80) -> str:
    """Text the attacker chose, for use between backticks in one line of the report. A line
    break or a backtick would let them write lines of their own into it."""
    text = "".join(c if c.isprintable() else " " for c in text)[:most]
    return text.replace("`", "'").replace("|", "\\|")


def _query(rec: dict) -> str:
    # undo the inline comments used to split keywords (UN/**/ION)
    text = urllib.parse.unquote_plus(urllib.parse.unquote_plus(rec["request"]["query"]))
    return re.sub(r"/\*.*?\*/", "", text)


def _username(rec: dict) -> str:
    return dict(urllib.parse.parse_qsl(rec["request"]["body"])).get("username", "")


def techniques(records: list[dict]) -> list[tuple[str, str, str]]:
    """(id, name, evidence) for each technique the log supports."""
    out = []
    sql = [r for r in records if r["request"]["path"] == "/search" and _SQL.search(_query(r))]
    if sql:
        out.append(("T1190", "Exploit Public-Facing Application", f"{len(sql)} SQL injection request(s) to /search"))
    failed = [r for r in records if r["request"]["method"] == "POST" and r["request"]["path"] == "/login"
              and r["response"]["status"] == 401]
    names = Counter(_username(r) for r in failed)
    if len(names) >= 3:
        out.append(("T1110.003", "Password Spraying", f"{len(failed)} failed logins across {len(names)} accounts"))
    elif len(failed) >= 3:
        out.append(("T1110.001", "Password Guessing", f"{len(failed)} failed logins on {len(names)} account(s)"))
    ids = {m.group(1) for r in records if (m := _OBJECT.match(r["request"]["path"]))}
    if len(ids) >= 5:
        out.append(("T1213", "Data from Information Repositories", f"{len(ids)} different profile/record ids opened"))
    if any(r["request"]["path"] == "/files/service.ini" for r in records):
        out.append(("T1552.001", "Credentials In Files", "opened /files/service.ini"))
    if any("exists only in the decoy" in r["run"]["notes"] for r in records):
        out.append(("T1078", "Valid Accounts", "used a credential planted in the decoy"))
    return out


def draft_rule(session: str, records: list[dict]) -> str:
    words = sorted({re.sub(r"\s+", " ", m.lower()) for r in records for m in _KEYWORDS.findall(_query(r))})
    if not words:
        return ""
    lines = "\n".join(f"      - {json.dumps(w)}" for w in words)
    return (f"title: Draft from caught session {session}\nstatus: experimental\n"
            f"logsource:\n  category: webserver\ndetection:\n  keywords:\n    cs-uri-query|contains:\n{lines}\n"
            f"  condition: keywords\nfalsepositives:\n  - Not measured. Test on normal traffic before use.\n")


def report(session: str, records: list[dict]) -> str:
    records = sorted(records, key=lambda r: r["seq"])
    caught = next(i for i, r in enumerate(records) if r["decision"]["action"] == "divert")
    r = records[caught]
    why = sorted((x for x in r["decision"]["reason"] if not x["feature"].startswith(("p_attack", "evsi"))),
                 key=lambda x: -x["contribution"])[:3]
    served = ("the decoy; the real application never saw it" if "contained" in r["run"]["notes"] else
              "the decoy; the real answer was withheld" if "withheld" in r["run"]["notes"] else
              "THE REAL APPLICATION (containment was off)")
    out = [f"## Session `{session}`", "",
           f"- First seen {records[0]['ts']}, {len(records)} requests, client `{_shown(records[0]['request']['user_agent'])}`",
           f"- Caught on request {caught + 1}: `{_shown(r['request']['method'] + ' ' + r['request']['path'])}` "
           f"at attack probability {r['scores']['p_attack']:.3f}",
           f"- That request was answered by {served}",
           "- Strongest evidence: " + (", ".join(f"{x['feature']} ({x['contribution']:+.2f})" for x in why) or "none recorded"),
           f"- Requests made inside the decoy afterwards: {len(records) - caught - 1}", ""]
    bites = [x for x in records if x["bite"]["occurred"]]
    if bites:
        out += [f"- Took bait `{x['bite']['bait_id']}` on `{_shown(x['request']['path'])}`" for x in bites] + [""]
    found = techniques(records)
    if found:
        out += ["| ATT&CK | Technique | Evidence |", "|---|---|---|"] + [f"| {a} | {b} | {c} |" for a, b, c in found] + [""]
    out += ["| # | Request | Status | p | Decision |", "|---|---|---|---|---|"]
    shown = [(i, x) for i, x in enumerate(records, 1) if not x["request"]["path"].startswith("/static/")]
    for i, x in shown[:40]:
        q, asked = _query(x), f"{x['request']['method']} {x['request']['path']}"
        out.append(f"| {i} | `{_shown(asked)}{'?' + _shown(q, 70) if q else ''}` "
                   f"| {x['response']['status']} | {x['scores']['p_attack']:.2f} | {x['decision']['action']} |")
    if len(shown) > 40:
        out.append(f"\n{len(shown) - 40} more requests not shown.")
    rule = draft_rule(session, records)
    if rule:
        out += ["", "Draft rule (Sigma). A person must review it before use:", "", "```yaml", rule.rstrip(), "```"]
    return "\n".join(out) + "\n"


def caught_sessions(paths: list[str]) -> dict[str, list[dict]]:
    sessions: dict[str, list[dict]] = {}
    for path in paths:
        for line in open(path, encoding="utf-8"):
            if line.strip():
                r = json.loads(line)
                sessions.setdefault(r["session"]["session_id"], []).append(r)
    return {s: rs for s, rs in sessions.items() if any(r["decision"]["action"] == "divert" for r in rs)}


def main() -> None:
    ap = argparse.ArgumentParser(description="Report on caught sessions.")
    ap.add_argument("--log", default=None, help="proxy log (default: the newest one)")
    ap.add_argument("--session", default=None, help="only sessions whose id starts with this")
    ap.add_argument("--out", default="data/reports/attack_report.md")
    args = ap.parse_args()
    paths = [args.log] if args.log else sorted(
        glob.glob(str(system().log_dir / "proxy.*.jsonl")), key=lambda p: Path(p).stat().st_mtime)[-1:]
    if not paths:
        raise SystemExit("no proxy log found; run the stack first (python -m tools.run_stack)")
    found = {s: r for s, r in caught_sessions(paths).items() if not args.session or s.startswith(args.session)}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(f"# Attack report\n\nSource: `{Path(paths[0]).name}`. Caught sessions: {len(found)}.\n\n"
                   + "\n".join(report(s, r) for s, r in found.items()), encoding="utf-8")
    print(f"{len(found)} caught session(s) -> {out}")


if __name__ == "__main__":
    main()
