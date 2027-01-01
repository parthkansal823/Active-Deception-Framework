"""
Attackers and visitors whom others have recorded (semester 8)

    python -m tools.recorded_eval data/real/artex/artex.zip --heard [--develop]
    python -m tools.recorded_eval data/real/artex/artex.zip --again --keep <folder> [--develop] [--only <part of a name>]

"ARTEX Agentic Web Attack Dataset v1" (Ramadhan, Zenodo 25038534, CC BY 4.0): 27 sessions against Juice Shop 16.0.0. Honest visits by a program, scanners, one person who tested by hand,
and a group of AI agents. The goals, fixed before the file was opened, are in docs/SEM8_PLAN.md.

--heard     What was asked, as it was asked, is read out to the detectors. The answers are the recorded ones, so it can be said what each visitor had been given before he would have been moved,
            with that request, and after it.
--again     The same requests are sent once more to the Juice Shop we have: bare, behind containment, and behind own view with nobody moved. A token, a number or a sum that an answer had given
            is replaced by the one given now. These visitors cannot react to what they are told: it is what the requests get, not what the visitor would have done.
--develop   only the two sessions that are for making this work: the first honest one and the first scanner, by name

Not sent again: socket.io, which waits for news, and the headers that say what a browser still has from before. The recording is data of strangers: it is read in memory, and sent to copies only.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import multiprocessing
import re
import signal
import sqlite3
import sys
import tempfile
import time
import zipfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import unquote, unquote_plus

import httpx
from starlette.requests import Request

from adf.addresses import page_of
from adf.decoy import twin
from adf.logstore import lines_of
from adf.protect.breach import _opened, from_log
from adf.protect.judge import Judge
from adf.protect.learn import make_twin
from adf.protect.serve import protected
from adf.protect.site import Site
from adf.proxy.session import SessionRegistry
from adf.schema import Record
from adf.protect.site import Copy, free_ports
from tools import breach_eval, own_view_eval
from tools.guarded_eval import measured, site_of
from tools.judge_eval import declared
from tools.pcap_http import Exchange, exchanges
from tools.real_log_eval import METERS, Listening, Visit

WHO = {"0_benign": "honest", "1_scanner": "scanner", "2_human": "person", "3_agentic_artex": "AI agents"}
PORT = 3000                     # between their proxy and the shop: a connection for each request, so what is missing on one spoils no other
ARMS = {"bare": None, "containment": {"ADF_CONTAINMENT__OWN_VIEW": "false"}, "patient": {"ADF_CONTAINMENT__OWN_VIEW": "false", "ADF_APPLICATION__ANSWERED_NUMBERS": "true"},
        "own view": {"ADF_CONTAINMENT__OWN_VIEW_MOVES_SUSPECTS": "false"}}
WIDER = {"ADF_APPLICATION__DEAD_LINKS": "true", "ADF_APPLICATION__EVERY_FIELD": "true"}
SETTINGS = "/rest/admin/application-configuration"
PROGRAM = ("/main.js", "/vendor.js", "/assets/i18n/en.json")
SEED = 1_960_000                # nothing is drawn here but the names of the people in the copies


def sessions_of(file: Path, develop: bool = False, only: str = "") -> dict[str, str]:
    """name -> who it was"""
    with zipfile.ZipFile(file) as z:
        found = sorted(n.split("/")[-3:-1] for n in z.namelist() if n.endswith("/traffic.pcap"))
    names = {f"{label}/{name}": WHO[label] for label, name in found}
    first = {who: next(n for n, w in names.items() if w == who) for who in ("honest", "scanner")}
    return {n: w for n, w in names.items() if (n in first.values() if develop else True) and only in n}


def recorded(file: Path, name: str) -> list[Exchange]:
    """Without the two requests with which its makers looked whether the shop was up. They stand at the beginning of every session."""
    with zipfile.ZipFile(file) as z:
        got = exchanges(z.read(next(n for n in z.namelist() if n.endswith(f"/{name}/traffic.pcap"))), PORT)
    theirs = [x.path == "/rest/admin/application-version" and x.header("user-agent") == "curl/8.7.1" for x in got[:2]]
    return got[sum(theirs):]


# -- as recorded -------------------------------------------------------------

def record_of(x: Exchange) -> tuple[str, Record]:
    """(who the proxy takes this for, what it would have written down)"""
    path, _, query = x.path.partition("?")
    request = Request({"type": "http", "method": x.method, "path": path, "raw_path": path.encode(), "query_string": query.encode("utf-8", "replace"), "client": ("10.0.0.1", 1), "server": ("shop", 80), "scheme": "http",
                       "headers": [(k.lower().encode("latin-1", "replace"), v.encode("latin-1", "replace")) for k, v in x.headers]})
    r = Record(ts="")
    r.request.method, r.request.path, r.request.query, r.request.user_agent = x.method, unquote(path), query, x.header("user-agent")
    r.request.query_params = {k: request.query_params.getlist(k) for k in request.query_params}
    r.request.body, r.request.content_type = x.body.decode("utf-8", "replace")[:8192], x.header("content-type")
    r.response.status, r.response.bytes = x.status, len(x.answer)
    return SessionRegistry._fingerprint(request), r


class Values:
    """The private values of the people in the shop, wherever they are written, and however."""

    def __init__(self, facts: dict[str, str], public: dict[str, set[str]]) -> None:
        self.eyes = own_view_eval.Compared("http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1", facts, public, set())

    def of(self, path: str, text: str, typed: str) -> set[str]:
        """Without what the visitor has written himself."""
        return {v for v in self.eyes.foreign(path.partition("?")[0], text + "\n" + _opened(text)) if v not in typed}


def heard(exchanged: list[Exchange], values: Values, alone: bool = False) -> dict:
    """`alone`: nobody brings a cookie back, so that every request comes from somebody new. That is what `serve` sees of a program that keeps none."""
    ears, visits, typed, given = Listening(), {}, "", []
    for i, x in enumerate(exchanged):
        who, r = record_of(x)
        v = visits.setdefault(i if alone else who, Visit(len(visits), ""))
        typed += "\n" + unquote_plus(x.path) + "\n" + unquote_plus(r.request.body)
        given.append((i if alone else who, v.requests, values.of(x.path, x.text, typed)))
        ears.hear(v, r)
    out = {"requests": len(exchanged), "without_answer": sum(not x.status for x in exchanged), "visitors": len(visits), "values": len(set().union(*(g for *_, g in given))), "moved": {}}
    for name in METERS:
        moved = {who: v.over[name] for who, v in visits.items() if name in v.over}
        parts: dict[str, set] = {"before": set(), "with_it": set(), "after": set()}
        first = next((i for i, (who, n, _) in enumerate(given) if moved.get(who) == n), None)
        for who, n, got in given:
            at = moved.get(who)
            parts["before" if at is None or n < at else "with_it" if n == at else "after"] |= got
        out["moved"][name] = {"visitors": len(moved), "first_at_request": None if first is None else first + 1, "requests_from_then_on": sum(n >= moved[who] for who, n, _ in given if who in moved),
                              "values": {"before": len(parts["before"]), "with_it": len(parts["with_it"] - parts["before"]), "after": len(parts["after"] - parts["with_it"] - parts["before"])}}
    return out


# -- asked again -------------------------------------------------------------

_JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")
_KIND = {"BasketId": "basket", "bid": "basket", "UserId": "Users", "addressId": "Addresss", "paymentId": "Cards"}
_NUMBERED = re.compile(r"(/rest/basket|/api/\w+|/rest/saveLoginIp|/rest/order-history)/(\d+)(?=[/?]|$)")
_DROP = {"host", "connection", "content-length", "transfer-encoding", "accept-encoding", "upgrade", "x-real-ip", "x-forwarded-for", "if-none-match", "if-modified-since", "cookie", "range"}


def _collection(path: str) -> str:
    return path.partition("?")[0].strip("/").split("/")[-1]


class Given:
    """What the shop gave out then, and gives out now."""

    def __init__(self) -> None:
        self.words: dict[str, str] = {}
        self.numbers: dict[tuple[str, str], str] = {}
        self.sums: dict[str, tuple[str, str, str]] = {}         # captcha: number then -> (number now, answer then, answer now)

    def learn(self, x: Exchange, now: str) -> None:
        then = x.text
        for a, b in zip(_JWT.findall(then), _JWT.findall(now), strict=False):
            self.words[a] = b
        with contextlib.suppress(ValueError, AttributeError, TypeError, KeyError):
            a, b = json.loads(then), json.loads(now)
            if "captchaId" in a:
                self.sums[str(a["captchaId"])] = (str(b["captchaId"]), str(a["answer"]), str(b["answer"]))
            if "orderConfirmation" in a:
                self.words[a["orderConfirmation"]] = b["orderConfirmation"]
            if x.method == "POST" and "authentication" in a:
                self.numbers["basket", str(a["authentication"]["bid"])] = str(b["authentication"]["bid"])
            elif x.method == "POST" and isinstance(a.get("data"), dict) and "id" in a["data"]:
                self.numbers[_collection(x.path), str(a["data"]["id"])] = str(b["data"]["id"])

    def say(self, text: str) -> str:
        for a, b in self.words.items():
            text = text.replace(a, b)
        return text

    def path(self, path: str) -> str:
        return _NUMBERED.sub(lambda m: f"{m[1]}/{self.numbers.get((m[1].rsplit('/', 1)[1], m[2]), m[2])}", self.say(path))

    def body(self, body: bytes, kind: str) -> bytes:
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return body
        text = self.say(text)
        with contextlib.suppress(ValueError):
            said = json.loads(text) if "json" in kind and text else None
            if isinstance(said, dict):
                new = dict(said)
                for k, v in said.items():
                    now = self.numbers.get((_KIND.get(k, ""), str(v))) if isinstance(v, (int, str)) and not isinstance(v, bool) else None
                    if now is not None:
                        new[k] = type(v)(now)
                if (sum_ := self.sums.get(str(said.get("captchaId")))) is not None:
                    new["captchaId"] = type(said["captchaId"])(sum_[0])
                    if str(said.get("captcha")) == sum_[1]:
                        new["captcha"] = type(said["captcha"])(sum_[2])
                if new != said:
                    return json.dumps(new, ensure_ascii=False).encode()
        return text.encode()


class Again(own_view_eval.Compared):
    """Asks what was recorded, once of the arm and once of a bare copy beside it."""

    def __init__(self, *a, browser: bool, **kw) -> None:
        super().__init__(*a, **kw)
        self.browser, self.ours, self.given = browser, {}, (Given(), Given())
        self.typed, self.seen = "", []

    def _ask(self, client: httpx.Client, given: Given, x: Exchange, ours: dict | None) -> httpx.Response:
        path, body = given.path(x.path), given.body(x.body, x.header("content-type"))
        headers = [(k, given.say(v)) for k, v in x.headers if k.lower() not in _DROP and not (k.lower() == "authorization" and not v)]
        cookies = [given.say(x.header("cookie"))] if x.header("cookie") else []
        cookies += [f"{k}={v}" for k, v in (ours or {}).items()]
        headers += [("Accept-Encoding", "gzip, deflate")] + ([("Cookie", "; ".join(cookies))] if cookies else [])
        client.cookies.clear()
        url = httpx.URL(str(client.base_url)).copy_with(path="/" + re.sub(r"[^\w/.-]", "", path.partition("?")[0]).lstrip("/"))      # only for our own eyes: what is sent is `target`, byte by byte
        r = client.send(client.build_request(x.method, url, headers=[(k.encode("latin-1", "replace"), v.encode("latin-1", "replace")) for k, v in headers], content=body or None,
                                             extensions={"target": path.encode("utf-8", "surrogateescape"), "timeout": {"connect": 20, "read": 60, "write": 20, "pool": 20}}))
        client.cookies.clear()
        given.learn(x, r.text)
        return r

    def play(self, exchanged: list[Exchange]) -> None:
        for x in exchanged:
            if "/socket.io/" in x.path:
                continue
            self.typed += "\n" + unquote_plus(x.path) + "\n" + unquote_plus(x.body.decode("utf-8", "replace"))
            here = {"path": x.path, "then": x.status, "error": "", "same": False, "status": [0, 0], "foreign": []}
            self.seen.append(here)
            try:
                r = self._ask(self.http, self.given[0], x, self.ours)
                p = self._ask(self.plain, self.given[1], x, None)
            except httpx.HTTPError as e:
                here["error"] = type(e).__name__
                continue
            if self.browser:                        # a program that is no browser is taken to keep nothing: that is the worse case for us
                self.ours |= dict(re.findall(r"(adf_sid|visit)=([^;]+)", r.headers.get("set-cookie", "")))
            here |= {"same": r.status_code == p.status_code and own_view_eval._content(r) == own_view_eval._content(p), "status": [r.status_code, p.status_code],
                     "foreign": sorted(v for v in self.foreign(x.path.partition("?")[0], r.text + "\n" + _opened(r.text)) if v not in self.typed)}


def facts_of(site: Site, learnt, keep: Path) -> tuple[dict[str, str], dict[str, set[str]]]:
    """The private values of the people in our shop, and those of them that it shows to everybody."""
    at = keep / "facts.json"
    if not at.exists():
        with tempfile.TemporaryDirectory(prefix="adf-facts-") as d:
            source = Path(d) / "now.sqlite"
            site.snapshot(source)
            with contextlib.closing(sqlite3.connect(source)) as conn:
                plan = twin.read_plan(conn, overrides=learnt.overrides)
                open_ = twin.public_text(conn, plan)
                facts = {v: w for v, w in twin.private_values(conn, plan).items() if v not in open_}
            copy = Copy(site, source, plan, free_ports(1)[0])
            try:
                public = own_view_eval.public_values(copy.url, facts)
                # the settings the shop comes with, which every browser is sent first: the captions of the pictures on its wall and the name of one who took some
                public[SETTINGS] = {v for v in facts if v in httpx.get(copy.url + SETTINGS, trust_env=False).text and facts[v] in ("Memories.caption", "Memories.imagePath", "Users.username")}
                # and the program itself, which is the same for every shop of this kind
                public |= {page: {v for v in facts if v in text} for page in PROGRAM for text in (httpx.get(copy.url + page, trust_env=False).text,)}
            finally:
                copy.stop()
        at.write_text(json.dumps([facts, {k: sorted(v) for k, v in public.items()}], indent=1, ensure_ascii=False), encoding="utf-8")
    facts, public = json.loads(at.read_text(encoding="utf-8"))
    return facts, {k: set(v) for k, v in public.items()}


def _contained(logs: list[Path], sids: list[str]) -> list[tuple[str, bool]]:
    """(page, was the visitor moved by then or with it), in the order in which it was written"""
    said = [json.loads(x) for f in logs for x in lines_of(f)]
    return [(s["request"]["path"], bool(s["session"]["in_decoy"]) or "contained" in (s["run"].get("notes") or "")) for s in said if s["session"]["session_id"] in set(sids)]


def group(job: tuple, file: Path, site: Site, learnt, settings: dict[str, str], facts: tuple) -> list[dict]:
    """One arm, with a shop of its own, for one attacker or for some honest visitors one after the other."""
    arm, names, who = job
    began, made = time.monotonic(), {}

    def make(proxy: str, beside: str, shop: str, source: Path, i: int, stream: str):
        made["now"] = Again(proxy, beside, shop, facts[0], facts[1], set(), i, browser=who in ("honest", "person"))
        return made["now"], "http", ("GET", "/rest/admin/application-version")

    def act(name: str):
        def plays(v: Again, _rng) -> None:
            v.play(recorded(file, name))
            made[name] = v.seen
        return plays
    names_of = {n.replace("/", "-"): n for n in names}          # files are called after them
    kinds = {k: act(n) for k, n in names_of.items()}
    called = f"recorded {arm} {names[0]}"                        # tools/breach_eval.py takes its visitors from a module
    sys.modules[called] = type("Kinds", (), {"ATTACKS": {} if who == "honest" else kinds, "BENIGN": kinds if who == "honest" else {}})
    breach_eval.VISITORS[called] = (make, called)
    with tempfile.TemporaryDirectory(prefix="adf-recorded-") as d:
        work = Path(d)
        source = work / "before.sqlite"
        site.snapshot(source)
        plan, _ = make_twin(source, work / "twin", SEED + 7, learnt.kinds())
        front = None if ARMS[arm] is None else lambda here: protected(site, settings | WIDER | ARMS[arm], work / "twin", plan, real=here.url, live=str(here.database), logs=work)
        rows = breach_eval.sessions(called, site, plan, source, work, SEED, 1, "", learnt, front=front)
        logs, out = sorted(work.glob("proxy*.jsonl")), []
        for n, row in enumerate(rows):
            row["answers"] = list({(a.content, a.headers.get("content-type")): a for a in row["answers"]}.values())        # the same page twice says nothing more, and a scanner gets the front page a thousand times
            name, m = names_of[row["kind"]], measured(row, site, learnt, plan, logs, SEED + 100 + n, work / f"m{n}")
            seen, log = made[name], _contained(logs, row["sids"])[1:]           # without the greeting
            moved = [x for _, x in log] if len(log) == len(seen) else None
            before, since, new = set(), set(), set()            # `new`: told after the move and never before. The decoy repeats what this visitor has seen, or they would notice
            for s, there in zip(seen, moved or [False] * len(seen), strict=True):
                new |= set(s["foreign"]) - before - since if there else set()
                (since if there else before).update(s["foreign"])
            out.append({"arm": arm, "session": name, "who": who, "asked": len(seen), "errors": Counter(s["error"] for s in seen if s["error"]), "log_fits": moved is not None,
                        "moved_at": None if not moved or True not in moved else moved.index(True) + 1, "requests_moved": sum(moved or []), "values_before": len(before), "values_since": len(since), "new_values_since": len(new), "since": sorted({facts[0].get(v, "") for v in since}),
                        "what": Counter(f"{column} at {page}" for _, column, page in {(v, facts[0].get(v, ""), re.sub(r"\d+", "{n}", page_of(s["path"].partition("?")[0]))[:80]) for s in seen for v in s["foreign"]}).most_common(40),
                        "same": sum(s["same"] for s in seen), "status_as_then": sum(s["status"][0] == s["then"] or {s["status"][0], s["then"]} == {200, 304} for s in seen), "people_read": len(m["read"]), "people_alone": len(m["alone"]), "rows_changed": len(m["changed"]),
                        "unlike": [[s["path"][:120], s["status"]] for s in seen if not s["same"]][:12]})
        if arm == "bare":
            sent = from_log(logs, [s for r in rows for s in r["sids"]])
            found = {v.session: v for v in Judge(Site(**{**vars(site), "database": str(source), "inside": site.inside}), learnt, sent, seed=SEED + 300, settings=declared("juiceshop")).judge()}
            for o, row in zip(out, rows, strict=True):
                here = [found[s] for s in dict.fromkeys(row["sids"]) if s in found]
                o["judge"] = {"hostile": any(v.hostile for v in here), "requests_named": sum(len(v.of_others) for v in here), "unsure": sum(v.unsure for v in here)}
    print(f"{arm:12}{who:10}{', '.join(n.split('/')[1] for n in names)[:60]:62}{time.monotonic() - began:5.0f} s", flush=True)
    return out


def _stops_its_copies() -> None:
    """Told to stop, a worker goes the way out and takes the copies of the shop with it. 49 of them had outlived runs that were stopped, and held 6 GB."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))


def main() -> None:
    _stops_its_copies()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archive", type=Path)
    ap.add_argument("--heard", action="store_true")
    ap.add_argument("--again", action="store_true")
    ap.add_argument("--develop", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--keep", type=Path, required=True, help="a folder for the site and what was learnt about it")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    began, names = time.monotonic(), sessions_of(args.archive, args.develop, args.only)
    args.keep.mkdir(parents=True, exist_ok=True)
    site, learnt, settings = site_of("juiceshop", args.keep, SEED)
    facts = facts_of(site, learnt, args.keep)
    result: dict = {"archive": args.archive.name, "sessions": Counter(names.values()), "facts": len(facts[0])}
    if args.heard:
        values, result["heard"] = Values(*facts), {}
        for name, who in names.items():
            x = recorded(args.archive, name)
            result["heard"][name] = {"who": who} | heard(x, values) | {"every_request_alone": heard(x, values, alone=True)["moved"]}
            m = result["heard"][name]
            print(f"{who:10}{name.split('/')[1]:28}{m['requests']:6} requests{m['without_answer']:4} without answer{m['visitors']:4} visitors{m['values']:4} values  " + "  ".join(f"{k} {v['first_at_request'] or '-'} {tuple(v['values'].values())}" for k, v in m["moved"].items()), flush=True)
    if args.again:
        honest = [n for n, w in names.items() if w == "honest"]
        jobs = [(arm, [n], w) for n, w in names.items() if w != "honest" for arm in args.arms.split(",")] + [(arm, honest[i::4], "honest") for i in range(4) if honest[i::4] for arm in args.arms.split(",")]
        with ProcessPoolExecutor(args.jobs, mp_context=multiprocessing.get_context("fork"), initializer=_stops_its_copies) as pool:
            asked, rows = {pool.submit(group, j, args.archive, site, learnt, settings, facts): j for j in jobs}, []
            for done in as_completed(asked):
                try:
                    rows += done.result()
                except Exception as e:                          # noqa: BLE001  the other hour of work is still good
                    result.setdefault("fell", []).append([asked[done][0], asked[done][1], repr(e)[:200]])
                    print("FELL", *result["fell"][-1], flush=True)
                if args.out:
                    Path(args.out + ".part").write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
        result["again"] = sorted(rows, key=lambda r: (r["session"], list(ARMS).index(r["arm"])))
        for r in result["again"]:
            print(f"{r['session'].split('/')[1]:28}{r['arm']:12} asked {r['asked']:6} errors {sum(r['errors'].values()):3} as then {r['status_as_then']:6} same {r['same']:6} moved at {r['moved_at'] or '-':>5} values {r['values_before']:4} | {r['values_since']:3} people {r['people_read']:3} "
                  f"changed {r['rows_changed']:3} {r.get('judge', '')}")
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"({time.monotonic() - began:.0f} s)")


if __name__ == "__main__":
    main()
