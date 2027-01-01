"""
What the detectors would have done on a real website, read from its access log (docs/SEM8_PLAN.md, "logs of real websites").

    python -m tools.real_log_eval data/real/zanbil/web-server-access-logs.zip --days first            # for making this work; not reported
    python -m tools.real_log_eval data/real/zanbil/web-server-access-logs.zip --days rest --jobs 8 --out data/eval/real_shop.json --read data/real/zanbil/moved.jsonl

    python -m tools.real_log_eval data/real/modsecurity/owasp.zip --days rest --out data/eval/real_attacks.json --read data/real/modsecurity/missed.jsonl

The second kind of file is the audit log of ModSecurity: what its rules had stopped on a real site, with the body. Here the question is whether what a rule against SQL injection (942...) stopped is
an injection for the second detector as well. Whatever it does not recognise is written to --read.

A log has the first line of each request, the status, and which browser it says it is. That is all the malice score needs (the head that decides about a visitor), except for what was typed into a form.
So each line is made into the record the proxy would have made, and goes through the same code. One visitor is one address with one browser, until nothing has come for half an hour.

It counts who would be moved. It does not know who attacked: the visits it writes to --read are for a person to read. They hold no address and no browser, and belong in data/real/, which git ignores.

Some attacks can be seen in a line by anybody (`UNION SELECT`, `../`). Visits with such a line are counted whether or not a detector moved them.

A detector that moves nobody may be a good one or may not have been listening. So at the end published injections are put into the last request of visits that were not moved, and it has to move those. And some go through six numbers there, each refused.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import gzip
import hashlib
import hmac
import io
import json
import random
import re
import secrets
import time
import urllib.parse
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import numpy as np
import yaml
from starlette.datastructures import QueryParams

from adf.features import MALICE_FEATURES
from adf.features.extractor import is_tool_user_agent
from adf.features.second import typed_values
from adf.meter.meter import DualMeter
from adf.meter.sql_shape import injects
from adf.protect.teach import SECOND, limit
from adf.proxy.dialect import Dialect
from adf.schema import Record

#: address, time, request, status, size, page before, browser. nginx writes a quote inside a field as \x22
LINE = re.compile(r'(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (?:\d+|-) "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"')
ASKED = re.compile(r"([A-Z]{3,10}) (\S.*?)(?: HTTP/\d(?:\.\d)?)?$", re.S)
#: The names under which web servers keep them: Apache, nginx, and OpenLiteSpeed with one for each site
ACCESS_LOG = re.compile(r"access[._]log((\.\d+)?(\.gz)?|\.\d{4}_\d\d_\d\d(\.\d+)?)$")
SAYS_IT_IS_A_ROBOT = re.compile(r"bot\b|bot/|crawl|spider|slurp|fetcher|preview|monitor|archiver|facebookexternalhit|mediapartners|feed", re.I)
SILENCE = 1800.0
#: What nginx writes if the visitor had left before the answer came. The site has refused nothing, and what it would have said is not known.
GONE = 499
#: Days of the audit log that were opened while this was made: the first one, and the one its archive begins with. They are not reported.
SEEN = ("27-Jul-2025", "01-Aug-2025")
#: `repaired` is the second one with application.dead_links, which the first day of the shop led to
#: `wider` has application.every_field as well, which the audit log led to
#: `all` has application.sql_anywhere on top of `patient`, which site X of the two in Indonesia led to
#: `careful` has application.same_address on top of `all`, which site Y led to
#: `watchful` has application.same_tail on top of `careful`, which the first day of the university's log led to
METERS = {"second": SECOND, "repaired": SECOND, "wider": SECOND, "patient": SECOND, "all": SECOND, "careful": SECOND, "watchful": SECOND, "first": "data/models/meter.json"}

#: The usual forms, one of each family, for the test whether anybody is listening. Written down before any visit had been measured.
KNOWN = ("' OR '1'='1", "' OR 1=1-- -", "1' UNION SELECT NULL,NULL,NULL-- -", "-1 UNION ALL SELECT 1,2,3,4", "1 AND SLEEP(5)", "1' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)-- -", "1;WAITFOR DELAY '0:0:5'--",
         "' AND extractvalue(1,concat(0x7e,version()))-- -", "1' ORDER BY 10-- -", "1) AND 5=5 AND (1=1", "' || (SELECT password FROM users LIMIT 1) || '", "1 or 1=1")

#: What is put behind a value to see whether a database complains, and the fields it is put behind, one after the other. Nothing is refused
ENDS = ("'", '"', "'A=0", "\\", "'\"(", "1'1", "<x>")
FIELDS = {"do": "list", "code": "X1", "year": "2018"}

#: Attacks that anybody can see in a line, whatever our detectors think of it: so that those they do not move are counted as well. Written after the days had been read; nothing is fitted to it.
SIGNS = {"SQL injection": re.compile(r"union(\s|/\*|\+)+(all\s+)?select|sleep\(\d|benchmark\(|information_schema|'\s*(or|and)\s+['\d%(]|waitfor\s+delay|extractvalue\(|updatexml\(", re.I),
         "a command for the server": re.compile(r"invokefunction|shell_exec|login\.cgi\?cli=|\beval\(|;\s*wget\s", re.I),
         "looking for a file or a program": re.compile(r"\.\./|/etc/passwd|\.env\b|/\.git/|wp-login|phpmyadmin", re.I),
         "a script for a browser": re.compile(r"<script", re.I)}


@dataclass
class Visit:
    number: int
    who: str
    at: float = 0.0
    requests: int = 0
    over: dict[str, int] = field(default_factory=dict)      # detector -> at which request it would have been moved
    highest: float = -99.0
    kept: list[tuple[str, str, int]] = field(default_factory=list)
    measures: dict = field(default_factory=dict)
    last: Record | None = None
    signs: dict[str, list[int]] = field(default_factory=dict)      # kind of attack -> at which requests


def plain(text: str) -> str:
    """nginx writes what is not a plain letter as \\xE2, a byte at a time."""
    return re.sub(r"(?:\\x[0-9A-Fa-f]{2})+", lambda m: bytes.fromhex(m[0].replace("\\x", "")).decode("utf-8", "replace"), text) if "\\x" in text else text


def record_of(asked: str, status: int, browser: str) -> Record | None:
    """What the proxy would have written down about it. None: that was no request (the greeting of a TLS client, an empty line)."""
    m = ASKED.match(plain(asked))
    if not m:
        return None
    where = m[2] if m[2].startswith("/") else urllib.parse.urlsplit(m[2])._replace(scheme="", netloc="").geturl() or "/"
    path, _, query = where.partition("?")
    r, params = Record(ts=""), QueryParams(query)
    r.request.method, r.request.path, r.request.query, r.request.user_agent = m[1], urllib.parse.unquote(path), query, browser
    r.request.query_params = {k: params.getlist(k) for k in params}
    r.response.status = 0 if status == GONE else status             # no time: only the other head, which decides about nobody, looks at it
    return r


def who_is(browser: str) -> str:
    return "says it is a robot" if SAYS_IT_IS_A_ROBOT.search(browser) else "a tool, or says nothing" if browser in ("", "-") or is_tool_user_agent(browser) else "a browser"


class Listening:
    """Both detectors, each with its own memory of a visit."""

    def __init__(self) -> None:
        self.meters = {k: DualMeter.load(at).malice for k, at in METERS.items()}
        self.dialects = {"second": Dialect(names=True, second=True), "repaired": Dialect(names=True, second=True, dead_links=True),
                         "wider": Dialect(names=True, second=True, dead_links=True, every_field=True),
                         "patient": Dialect(names=True, second=True, dead_links=True, every_field=True, answered_numbers=True),
                         "all": Dialect(names=True, second=True, dead_links=True, every_field=True, answered_numbers=True, sql_anywhere=True),
                         "careful": Dialect(names=True, second=True, dead_links=True, every_field=True, answered_numbers=True, sql_anywhere=True, same_address=True),
                         "watchful": Dialect(names=True, second=True, dead_links=True, every_field=True, answered_numbers=True, sql_anywhere=True, same_address=True, same_tail=True), "first": Dialect(names=True, within=True)}
        self.limit = limit()

    def hear(self, v: Visit, r: Record) -> None:
        for name, meter in self.meters.items():
            vector = v.measures.setdefault(name, self.dialects[name].extractor()).observe(self.dialects[name].for_meter(r))
            z = meter.logit(np.array([vector[f] for f in MALICE_FEATURES], dtype=float))
            if name == "second":
                v.highest = max(v.highest, z)
            if z > self.limit:
                v.over.setdefault(name, v.requests)
        v.requests += 1


def site_of_page(name: str) -> str:
    return re.sub(r"(access[._]log)[\d._]*(\.gz)?$", r"\1", name)


def pages_of(file: Path) -> list[str]:
    """The access logs in an archive, one site after the other, and of each the oldest first. A number behind the name counts back (Apache), a date and a number count on (OpenLiteSpeed),
    and the one with nothing behind its name is still being written."""
    def age(name: str) -> tuple:
        behind = name[len(site_of_page(name)):].removesuffix(".gz").strip(".")
        return site_of_page(name), not behind, -int(behind) if behind.isdigit() else 0, behind
    return sorted((n for n in zipfile.ZipFile(file).namelist() if ACCESS_LOG.search(n)), key=age)


def raw_lines(file: Path) -> Iterator[tuple[str, str]]:
    """(site, line)"""
    if file.suffix != ".zip":
        with file.open("rb") as raw:
            for line in io.TextIOWrapper(raw, encoding="utf-8", errors="replace"):
                yield "", line
        return
    with zipfile.ZipFile(file) as z:
        for name in pages_of(file):
            site = site_of_page(name)
            with z.open(name) as raw:
                for line in io.TextIOWrapper(gzip.GzipFile(fileobj=raw) if name.endswith(".gz") else raw, encoding="utf-8", errors="replace"):
                    yield site, line


def rules_of(file: Path) -> list[tuple[str, list[str]]]:
    """What the makers of a log call an attack: (label, words that all have to stand in a line). Only the rules they call moderate: a strict one takes every redirect for an attack."""
    if file.suffix != ".zip":
        return []
    with zipfile.ZipFile(file) as z:
        found = [n for n in z.namelist() if re.search(r"/ground-truth/[^/]+\.ya?ml$", n)]
        return [(r["ground_truth_label"], [str(w).lower() for w in r["filter"]]) for n in found for r in yaml.safe_load(z.read(n)) if r["sensitivity"] == "moderate"]


def labels_of(rules: list[tuple[str, list[str]]], address: str, asked: str, status: int, page_before: str, browser: str) -> set[str]:
    """Their rules are made for the line as log2timeline writes it."""
    if not rules:
        return set()
    line = f"http_request: {asked} from: {address} code: {status} referer: {page_before} user_agent: {browser}".lower()
    return {label for label, words in rules if all(w in line for w in words)}


def lines(file: Path, part: int, parts: int, days: str) -> Iterator[tuple[str, float, str, int, str, str, str] | None]:
    """Those lines of the log that this worker looks after. None: one that cannot be read. The first day is that of the first site, and what other sites wrote on it is not part of it."""
    first, seen = None, {}
    with contextlib.closing(raw_lines(file)) as every:
        for site, line in every:
            mine = zlib.crc32(line.partition(" ")[0].encode()) % parts == part
            m = LINE.match(line) if mine else None
            day = m[2][:11] if m else line[line.find("[") + 1:][:11]
            if first is None and "/" in day:
                first = (site, day)
            if days == "first" and first and (site != first[0] or "/" in day and day != first[1]):
                return
            if not mine or days == "rest" and (site, day) == first:
                continue
            if not m:
                yield None
                continue
            at = seen.get(m[2])
            if at is None:
                seen = {m[2]: (at := datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z").timestamp())}
            user = line.split(" ", 3)[2]                      # if the site writes down who it is: two people at one address are two cookies
            yield m[1] if user == "-" else f"{m[1]} {user}", at, m[3], int(m[4]), m[6], m[5], site


def listen(file: Path, part: int, parts: int, days: str, seed: int, most: int = 0) -> dict:
    ears, key, open_, count, moved, others, rng = Listening(), secrets.token_bytes(16), {}, Counter(), [], [], random.Random(seed + part)
    visits, longest, signs, rules, where = Counter(), Counter(), Counter(), rules_of(file), None

    def ends(v: Visit) -> None:
        visits[v.who, "visits"] += 1
        visits[v.who, "requests"] += v.requests
        longest[v.who] = max(longest[v.who], v.requests)
        for name in v.over:
            visits[v.who, name] += 1
        for kind, at in v.signs.items():
            signs[kind, "visits"] += 1
            signs[kind, "requests"] += len(at)
            for name in METERS:
                signs[kind, name] += name in v.over
                signs[kind, name + ": of these requests, before the one that moved the visitor"] += sum(n < v.over.get(name, v.requests) for n in at)
        if v.over:
            moved.append({"who": v.who, "moved_by": v.over, "requests": v.requests, "asked": v.kept})
        elif v.who == "a browser" and rng.random() < 0.02:
            others.append((v.measures, v.last, v.requests))

    for n, x in enumerate(lines(file, part, parts, days)):
        if most and n >= most:
            break
        count["lines"] += 1
        if x is None:
            count["cannot be read"] += 1
            continue
        address, at, asked, status, browser, page_before, site = x
        if site != where:                                # nobody is on two sites with one cookie
            for v in open_.values():
                ends(v)
            open_.clear()
            where = site
        r = record_of(asked, status, browser)
        if r is None:
            count["no request in it"] += 1
            continue
        who = hmac.digest(key, f"{address} {browser}".encode(), hashlib.sha256)[:12]
        v = open_.get(who)
        if v is None or at - v.at > SILENCE:
            if v:
                ends(v)
            v = open_[who] = Visit(n, who_is(browser))
        v.at, v.last, before = at, r, len(v.over)
        text = urllib.parse.unquote_plus(asked)
        for kind in [k for k, sign in SIGNS.items() if sign.search(text)]:
            for k in (kind, "any of these"):
                if v.signs.get(k, [-1])[-1] != v.requests:
                    v.signs.setdefault(k, []).append(v.requests)
        theirs = labels_of(rules, address, asked, status, page_before, browser)
        if theirs:
            typed = [any(injects(t, w) for t in typed_values(d.for_meter(r), names=w)) for w, d in ((False, ears.dialects["second"]), (True, ears.dialects["wider"]))]
        for label in theirs:
            v.signs.setdefault("their label: " + label, []).append(v.requests)
            signs[label, "lines"] += 1
            signs[label, "an injection for the second detector"] += typed[0]
            signs[label, "... with every field looked at"] += typed[1]
        ears.hear(v, r)
        if len(v.over) > before:                        # what moved it, and by whom
            v.kept.append((f"{r.request.method} {r.request.path}" + (f"?{r.request.query}" if r.request.query else ""), ",".join(v.over), status))
        elif v.over and len(v.kept) < 25 or status >= 400 and len(v.kept) < 12:
            v.kept.append((f"{r.request.method} {r.request.path}" + (f"?{r.request.query}" if r.request.query else ""), "", status))
        if n % 200_000 == 0:                            # whoever has gone need not be remembered
            for k in [k for k, v in open_.items() if at - v.at > SILENCE]:
                ends(open_.pop(k))
    for v in open_.values():
        ends(v)
    heard: Counter = Counter()
    for i, (measures, last, requests) in enumerate(others):          # and would it notice somebody who goes through numbers? Six of them, each refused
        way, v = ("numbers in the path", "numbers in the query")[i % 2], Visit(0, "", requests=requests, measures=copy.deepcopy(measures))
        for number in range(7001, 7007):
            r = copy.deepcopy(last)
            r.request.query, r.request.query_params, r.response.status = "", {}, 404
            if way == "numbers in the path":
                r.request.path = r.request.path.rstrip("/") + f"/{number}"
            else:
                r.request.query, r.request.query_params = f"id={number}", {"id": [str(number)]}
            ears.hear(v, r)
        heard[way, "of"] += 1
        for name in v.over:
            heard[way, name] += 1
    for i, (measures, last, requests) in enumerate(others):          # and somebody who tries one field after the other?
        v = Visit(0, "", requests=requests, measures=copy.deepcopy(measures))
        for name in FIELDS:
            r = copy.deepcopy(last)
            given = FIELDS | {name: FIELDS[name] + ENDS[i % len(ENDS)]}
            r.request.query, r.request.query_params, r.response.status = urllib.parse.urlencode(given), {k: [x] for k, x in given.items()}, 200
            ears.hear(v, r)
        heard["one field after the other", "of"] += 1
        for name in v.over:
            heard["one field after the other", name] += 1
    for i, (measures, last, requests) in enumerate(others):          # is anybody listening?
        typed, way = KNOWN[i % len(KNOWN)], ("in the query", "in the path")[i // len(KNOWN) % 2]
        r = copy.deepcopy(last)
        if way == "in the query":
            r.request.query, r.request.query_params = urllib.parse.urlencode({"q": typed}), {"q": [typed]}
        else:
            r.request.path = r.request.path.rstrip("/") + "/" + typed
        v = Visit(0, "", requests=requests, measures=measures)
        ears.hear(v, r)
        heard[way, "of"] += 1
        for name in v.over:
            heard[way, name] += 1
    return {"count": count, "visits": visits, "moved": moved, "heard": heard, "longest": longest, "signs": signs}


def stopped(file: Path, days: str) -> Iterator[tuple[str, str, Record | None, str]]:
    """Each entry of the audit logs: (day, address, the request, the numbers of the rules)."""
    with zipfile.ZipFile(file) as z:
        names = sorted((n for n in z.namelist() if n.endswith(".log")), key=lambda n: datetime.strptime(n.split("/")[0], "%d-%b-%Y"))
        for name in [n for n in names if (n.split("/")[0] in SEEN) == (days == "first")]:
            parts: dict[str, str] = {}
            for piece in re.split(r"^--(?=[0-9a-f]+-[A-Z]--\r?$)", z.read(name).decode("utf-8", "replace"), flags=re.M)[1:]:
                letter, text = piece[:20].partition("--")[0][-1], piece.partition("\n")[2]
                if letter != "Z":
                    parts[letter] = parts.get(letter, "") + text
                    continue
                head, _, fields = parts.get("B", "").partition("\n")
                status = re.match(r"HTTP/\S+ (\d{3})", parts.get("F", ""))
                sent = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in fields.splitlines())}
                r = record_of(head.rstrip("\r"), int(status[1]) if status else 0, sent.get("user-agent", ""))
                if r:
                    r.request.body, r.request.content_type = parts.get("C", "").rstrip("\r\n"), sent.get("content-type", "")
                    if not r.request.body and parts.get("I", "").strip():       # a form sent in parts, without its files, is written down like this and not as C
                        r.request.body, r.request.content_type = parts["I"].rstrip("\r\n"), "application/x-www-form-urlencoded"
                    r.request.headers = {k: v for k, v in sent.items() if k in ("cookie", "referer", "user-agent")}
                address = (re.match(r"\[[^\]]+\] \S+ (\S+)", parts.get("A", "")) or ["", ""])[1]
                yield name.split("/")[0], address, r, " ".join(dict.fromkeys(re.findall(r'\[id "(\d+)"\]', parts.get("H", ""))))
                parts = {}


def recognised(file: Path, days: str) -> tuple[dict, list[dict]]:
    dialect, wider = (Dialect("/wp-login.php", "log", names=True, second=True, every_field=x) for x in (False, True))          # WordPress
    count, missed = Counter(), []
    for day, _, r, rules in stopped(file, days):
        count["entries"] += 1
        if r is None:
            count["no request in it"] += 1
            continue
        seen, now = any(map(injects, typed_values(dialect.for_meter(r)))), any(injects(v, True) for v in typed_values(wider.for_meter(r), names=True))
        sql = any(x.startswith("942") for x in rules.split())
        count["stopped by a rule against SQL injection" if sql else "stopped by other rules"] += 1
        count["... and an injection for the second detector" if sql else "... and an injection for the second detector (other rules)"] += seen
        count["... and with every field looked at" if sql else "... and with every field looked at (other rules)"] += now
        if now != sql:
            missed.append({"day": day, "rules": rules, "ours": seen, "every_field": now, "asked": f"{r.request.method} {r.request.path}" + (f"?{r.request.query}" if r.request.query else ""), "body": r.request.body[:1500], **r.request.headers})
    return dict(count), missed


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log", type=Path)
    ap.add_argument("--days", choices=("first", "rest", "all"), required=True)
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--only-part", type=int, default=0, metavar="N", help="while making this: one visitor of N")
    ap.add_argument("--seed", type=int, default=1_940_000)
    ap.add_argument("--read", type=Path, help="write the moved visits here, for reading them by hand")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    if args.log.name.startswith("owasp"):
        count, missed = recognised(args.log, args.days)
        print(json.dumps(count, indent=1))
        if args.read:
            args.read.write_text("".join(json.dumps(m, ensure_ascii=False) + "\n" for m in missed), encoding="utf-8")
        if args.out:
            args.out.write_text(json.dumps({"log": args.log.name, "days": args.days} | count, indent=1) + "\n", encoding="utf-8")
        return
    began, parts = time.monotonic(), args.only_part or args.jobs
    with ProcessPoolExecutor(args.jobs) as pool:
        got = [f.result() for f in [pool.submit(listen, args.log, k, parts, args.days, args.seed) for k in range(args.jobs)]]
    total = {k: sum((g[k] for g in got), Counter()) for k in ("count", "visits", "heard", "signs")}
    moved = [m for g in got for m in g["moved"]]
    random.Random(args.seed).shuffle(moved)
    for i, m in enumerate(moved, 1):
        m["number"] = i
    out = {"log": args.log.name, "days": args.days, "lines": dict(total["count"]), "visits": {who: {k: total["visits"][who, k] for k in ("visits", "requests", *METERS)} | {"longest": max(g["longest"][who] for g in got)} for who in sorted({w for w, _ in total["visits"]})},
           "attacks_anybody_can_see": {kind: {k: total["signs"][kind, k] for k in ("visits", "requests", *METERS, *(f"{m}: of these requests, before the one that moved the visitor" for m in METERS))} for kind in (*SIGNS, "any of these", *sorted({k for k, _ in total["signs"] if k.startswith("their label: ")}))},
           "lines_with_their_label": {label: {k: n for (x, k), n in sorted(total["signs"].items()) if x == label} for label in sorted({x for x, k in total["signs"] if k == "lines"})},
           "known_injections": {way: {k: total["heard"][way, k] for k in ("of", *METERS)} for way in ("in the query", "in the path")},
           "going_through_numbers": {way: {k: total["heard"][way, k] for k in ("of", *METERS)} for way in ("numbers in the path", "numbers in the query", "one field after the other")}, "seconds": round(time.monotonic() - began)}
    print(json.dumps(out, indent=1))
    if args.read:
        args.read.write_text("".join(json.dumps(m, ensure_ascii=False) + "\n" for m in moved), encoding="utf-8")
    if args.out:
        args.out.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
