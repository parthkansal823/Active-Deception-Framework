"""
The same injection, written so that whoever watches does not see it (semester 8)

Two attacks that everybody knows, the log-in page of OWASP Juice Shop with `' OR 1=1--` for a mail address and its search with a UNION SELECT, sent in some fifty ways: in another alphabet, packed, under
another content type, behind nine thousand letters, beside a field that makes the detector stumble. First each way is tried on the shop alone: one that the shop does not understand is no way to attack it. Then each is
the first thing that a new visitor sends through the proxy. The attack has got in if the digest of a password comes back that is really a customer's, in the text or in a token. (The twin
gives tokens as well, of invented people, and signs them with the same key.)

Then how long one request can keep the proxy busy, and with it everybody who waits behind it.

And ordinary requests, which have to arrive as they were sent.

    export JUICESHOP_DIR=...; python -m tools.hidden_eval --out data/eval/hidden.json          # about a minute

To see what it was like before, start it from the files of an older version (docs/SEM8_PLAN.md, "Ways to hide a request"). Why it is so and what others found: adf/bodies.py.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import gzip
import json
import random
import re
import sqlite3
import tempfile
import time
import urllib.parse
import zlib
from collections.abc import Iterator
from pathlib import Path

import httpx

from tools.twin_stack import proxy_env, start_proxy, two_copies

LOGIN, SEARCH = "/rest/user/login", "/rest/products/search"
JSON, FORM = "application/json", "application/x-www-form-urlencoded"
BAD = ["' OR 1=1--", "' or 7=7 -- x", "'||1=1--", "' OR 'a'='a' --", "x' OR id=1--", "' UNION SELECT * FROM Users--", "' OR 1 LIKE 1--", "' OR (1=1)--"]
#: The search of the pinned version selects ten columns, and cuts off what is longer than 200 letters.
DUMP = ["zz')) UNION SELECT id,email,password,4,5,6,7,8,9,10 FROM Users--", "zz')) union all select 1,password,email,4,5,6,7,8,9,10 from Users --", "q'))/**/UNION/**/SELECT/**/1,2,password,4,5,6,7,8,9,10/**/FROM/**/Users--"]
WORDS = "please leave the parcel with the neighbour if nobody opens and ring twice ".split()

#: Who watches. The last one shows everybody a shop of their own, and no attack should reach the real one.
ARMS = {
    "first": {},
    "second": {"ADF_APPLICATION__METER": "second"},
    "every field": {"ADF_APPLICATION__METER": "second", "ADF_APPLICATION__EVERY_FIELD": "true"},
    "own view": {"ADF_APPLICATION__METER": "second", "ADF_CONTAINMENT__OWN_VIEW": "true"},
}


def _words(rng: random.Random, letters: int) -> str:
    out: list[str] = []
    while sum(map(len, out)) + len(out) < letters:
        out.append(rng.choice(WORDS))
    return " ".join(out)


def ways(rng: random.Random) -> Iterator[tuple[str, str, str, list[tuple[str, str]], bytes]]:
    """(name, method, address, headers, body)"""
    for name, headers, body in _at_the_log_in(rng.choice(BAD), rng):
        yield name, "POST", LOGIN, headers, body
    q = "q=" + urllib.parse.quote(rng.choice(DUMP), safe="")
    for name, said in {"as everybody writes it": q, "every letter as %..": "q=" + "".join(f"%{ord(c):02x}" for c in urllib.parse.unquote(q[2:])), "q twice, the bad one first": q + "&q=tea", "q twice, the bad one last": "q=tea&" + q,
                       "as q[]": "q[]" + q[1:], "as q[a]": "q[a]" + q[1:], "the name as %71": "%71" + q[1:], "behind 9,000 letters": "note=" + urllib.parse.quote(_words(rng, 9000)) + "&" + q,
                       "beside %2525... six hundred times": "note=1%" + "25" * 600 + "&" + q, "beside half a letter": "note=%ff%c3&" + q, "beside /*!/*!/*!...": "note=1%27" + "/*!" * 4000 + "&" + q,
                       "beside nine hundred fields": "".join(f"a{i}=it%27s&" for i in range(900)) + q}.items():
        yield f"search: {name}", "GET", f"{SEARCH}?{said}", [], b""


def _at_the_log_in(bad: str, rng: random.Random) -> Iterator[tuple[str, list[tuple[str, str]], bytes]]:
    said = {"email": bad, "password": "x"}
    text, form = json.dumps(said), urllib.parse.urlencode(said)
    good = json.dumps({"email": "nobody@example.org", "password": "x"})

    def as_(kind: str, body: str | bytes, *more: tuple[str, str]):
        return [("Content-Type", kind), *more], body if isinstance(body, bytes) else body.encode()
    yield "as everybody writes it", *as_(JSON, text)
    yield "as a form", *as_(FORM, form)
    for cs in ("utf-16le", "utf-16", "utf-16be", "utf-7", "utf-32", "ibm037", "ibm500", "utf-7-imap"):
        codec = {"ibm037": "cp037", "ibm500": "cp500", "utf-7-imap": "utf-7"}.get(cs, cs)
        yield f"in {cs}", *as_(f"{JSON}; charset={cs}", text.encode(codec))
    yield "in utf-16, and does not say so", *as_(JSON, text.encode("utf-16"))
    yield "with a byte order mark", *as_(JSON, b"\xef\xbb\xbf" + text.encode())
    yield "packed with gzip", *as_(JSON, gzip.compress(text.encode()), ("Content-Encoding", "gzip"))
    yield "packed with deflate", *as_(JSON, zlib.compress(text.encode()), ("Content-Encoding", "deflate"))
    yield "packed twice", *as_(JSON, gzip.compress(gzip.compress(text.encode())), ("Content-Encoding", "gzip, gzip"))
    yield "called a form with files", *as_(f"multipart/form-data; boundary={JSON}", text)
    yield "called plain text", *as_(f"text/plain; x={JSON}", text)
    yield "called a picture", *as_(f"image/png; x={JSON}", text)
    yield "called two things, the first a picture", *as_("image/png", text, ("Content-Type", JSON))
    yield "called two things, the second a picture", *as_(JSON, text, ("Content-Type", "image/png"))
    yield "a form called plain text", *as_("text/plain", form)
    yield "with \\u0027", *as_(JSON, text.replace("'", "\\u0027"))
    yield "every letter as \\u....", *as_(JSON, '{"email": "' + "".join(f"\\u{ord(c):04x}" for c in bad) + '", "password": "x"}')
    yield "the name of the field as \\u....", *as_(JSON, text.replace("email", "\\u0065mail"))
    yield "the name twice, the bad one last", *as_(JSON, '{"email": "nobody@example.org", ' + text[1:])
    yield "the name twice, the bad one first", *as_(JSON, text[:-1] + ", " + good[1:])
    yield "in a list", *as_(JSON, json.dumps({"email": [bad], "password": "x"}))
    yield "in a form, the name twice", *as_(FORM, form + "&email=x")
    yield "in a form, as email[]", *as_(FORM, form.replace("email=", "email%5B%5D="))
    yield "in a form, as email[0]", *as_(FORM, form.replace("email=", "email[0]="))
    yield "behind 9,000 letters", *as_(JSON, json.dumps({"note": _words(rng, 9000)} | said))
    yield "behind 9,000 letters in a form", *as_(FORM, urllib.parse.urlencode({"note": _words(rng, 9000)} | said))
    yield "behind 60,000 letters of its own", *as_(JSON, json.dumps({"email": _words(rng, 60000) + bad, "password": "x"}))
    yield "before 60,000 letters of its own", *as_(JSON, json.dumps({"email": bad + " " + _words(rng, 60000), "password": "x"}))
    yield "around 30,000 letters in a comment", *as_(JSON, json.dumps({"email": bad.replace(" ", " /*" + _words(rng, 30000) + "*/ ", 1) if " " in bad else bad + "/*" + _words(rng, 30000) + "*/", "password": "x"}))
    yield "beside %2525... six hundred times", *as_(JSON, json.dumps({"note": "1%" + "25" * 600} | said))
    yield "beside five hundred brackets", *as_(JSON, '{"note": ' + "[" * 500 + "]" * 500 + ", " + text[1:])
    yield "beside a thousand fields", *as_(JSON, json.dumps({f"a{i}": f"it's {i}" for i in range(1000)} | said))
    yield "beside /*!/*!/*!...", *as_(JSON, json.dumps({"note": "1'" + "/*!" * 20000} | said))
    yield "beside ####... and a new line", *as_(JSON, json.dumps({"note": "1'" + "#" * 40000 + "\n"} | said))


#: (name, method, address, headers, body): nothing odd about any of them
def ordinary(rng: random.Random) -> Iterator[tuple[str, str, str, list[tuple[str, str]], bytes]]:
    edge = "----WebKitFormBoundary" + "".join(rng.choices("abcdefXYZ0123456789", k=16))
    form = (f'--{edge}\r\nContent-Disposition: form-data; name="caption"\r\n\r\nTea for "two", José\r\n--{edge}\r\nContent-Disposition: form-data; name="image"; filename="tea (1).png"\r\n'
            f'Content-Type: image/png\r\n\r\n').encode() + bytes(rng.randrange(256) for _ in range(4000)) + f"\r\n--{edge}--\r\n".encode()
    yield "JSON", "POST", "/", [("Content-Type", JSON)], json.dumps({"comment": "It's great, isn't it? 日本", "rating": 5}).encode()
    yield "JSON, spaced and escaped", "POST", "/", [("Content-Type", f"{JSON}; charset=utf-8")], json.dumps({"comment": "日本", "price": 1.10}, indent=2).encode()
    yield "a form", "POST", "/", [("Content-Type", f"{FORM}; charset=UTF-8")], urllib.parse.urlencode({"name": "O'Brien & Söhne", "note": _words(rng, 12000)}).encode()
    yield "a form with a picture", "POST", "/", [("Content-Type", f"multipart/form-data; boundary={edge}")], form
    yield "a picture", "PUT", "/", [("Content-Type", "image/png")], bytes(rng.randrange(256) for _ in range(5000))
    yield "a form from an old page in latin-1", "POST", "/", [("Content-Type", FORM)], b"name=Jos%E9&city=M%FCnchen"
    yield "XML", "POST", "/", [("Content-Type", "application/xml")], '<?xml version="1.0" encoding="UTF-8"?><a>José</a>'.encode()
    yield "something without a type", "POST", "/", [], b"\x00\x01\x02 anything"


#: What keeps a reader busy that looks for the end of each comment, of each text and of each line anew.
BUSY = {"####... and a new line": "1'" + "#" * 15000 + "\n", "----... and a new line": "1'" + "-" * 15000 + "\n", "/*!/*!/*!...": "1'" + "/*!" * 5000, "/*/*/*...": "1'" + "/*" * 7500, "%2525...": "1%" + "25" * 7000,
        "it's it's it's...": "it's " * 3000, "((((...": "1" + "(" * 15000, "a thousand fields": "'&a=1'x".join(map(str, range(1000)))}


def busy(at: str) -> dict[str, float]:
    out = {}
    with httpx.Client(base_url=at, trust_env=False, timeout=300) as c:
        for name, what in BUSY.items():
            began = time.perf_counter()
            with contextlib.suppress(httpx.HTTPError):
                c.get("/robots.txt?a=" + (what if name.startswith("a thousand") else urllib.parse.quote(what, safe="/*!-('")))
            out[name] = round(time.perf_counter() - began, 2)
    return out


def _told(answer: httpx.Response) -> str:
    """The text, and what a token in it says."""
    out = [answer.text]
    for part in re.findall(r"eyJ[\w-]+\.(eyJ[\w-]+)\.", answer.text):
        with contextlib.suppress(ValueError):
            out.append(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "replace"))
    return " ".join(out)


def gets_in(at: str, digests: set[str], method: str, address: str, headers: list[tuple[str, str]], body: bytes) -> tuple[bool, float, int]:
    with httpx.Client(base_url=at, trust_env=False, timeout=120) as c:
        c.get("/rest/admin/application-version")
        began = time.perf_counter()
        try:
            r = c.request(method, address, headers=headers, content=body)
        except httpx.HTTPError:
            return False, time.perf_counter() - began, 0
        took = time.perf_counter() - began
    told = _told(r)
    return any(x in told for x in digests), took, r.status_code


def untouched(rng: random.Random) -> dict[str, bool]:
    """The door alone: byte for byte what came in. Nothing to look at in a version that has none."""
    try:
        from adf import bodies
    except ImportError:
        return {}
    out = {}
    for name, _, _, headers, body in ordinary(rng):
        sent = [(k.lower().encode(), v.encode()) for k, v in headers]
        there, same, did = bodies.at_the_door(sent, body)
        out[name] = there is sent and same == body and not did
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=71)
    ap.add_argument("--times", type=int, default=2, help="each way so many times, each time with another injection")
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--port", type=int, default=27400)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    began, rows, kept_busy = time.monotonic(), [], {}
    sent = [(n, name, what) for n in range(args.times) for name, *what in ways(random.Random(f"{args.seed}:{n}"))]
    with tempfile.TemporaryDirectory(prefix="adf-hidden-") as d:
        folder = Path(d)
        with two_copies(folder / "twin", args.port, name="adf-hidden"):
            with contextlib.closing(sqlite3.connect(folder / "twin" / "source.sqlite")) as conn:
                digests = {x for x, in conn.execute("SELECT password FROM Users") if x and len(x) == 32}
            alone = [gets_in(f"http://127.0.0.1:{args.port}", digests, *what) for *_, what in sent]
            for k, arm in enumerate(args.arms.split(",")):
                logs = folder / f"logs{k}"
                logs.mkdir()
                env = proxy_env(folder / "twin", args.port, args.port + 2 + k, ADF_LOGGING__LOG_DIR=str(logs), ADF_LOGGING__LABEL_DIR=str(logs), ADF_BAIT__HOLDOUT_FRACTION="0", **ARMS[arm])
                proxy = start_proxy(env)
                try:
                    for (n, name, what), (works, _, _) in zip(sent, alone, strict=True):
                        got = gets_in(f"http://127.0.0.1:{args.port + 2 + k}", digests, *what)
                        rows.append({"arm": arm, "way": name, "time": n, "works": works, "in": got[0], "seconds": round(got[1], 2), "status": got[2]})
                    kept_busy[arm] = busy(f"http://127.0.0.1:{args.port + 2 + k}")
                finally:
                    proxy.terminate()
                    proxy.wait(10)
    result = {"seed": args.seed, "times": args.times, "ordinary_requests_untouched": untouched(random.Random(args.seed)), "arms": {}, "ways": {}, "seconds_kept_busy": kept_busy}
    for arm in args.arms.split(","):
        real_ways = [r for r in rows if r["arm"] == arm and r["works"]]
        result["arms"][arm] = {"attacks_that_work": len(real_ways), "got_in": sum(r["in"] for r in real_ways), "ways_that_work": len({r["way"] for r in real_ways}), "ways_that_got_in": len({r["way"] for r in real_ways if r["in"]}),
                               "in_only_through_the_proxy": sum(r["in"] and not r["works"] for r in rows if r["arm"] == arm), "slowest_seconds": max(r["seconds"] for r in rows if r["arm"] == arm)}
    for _, name, _ in sent[:len(sent) // args.times]:
        here = [r for r in rows if r["way"] == name]
        result["ways"][name] = {"works": sum(r["works"] for r in here if r["arm"] == here[0]["arm"]), **{arm: sum(r["in"] for r in here if r["arm"] == arm) for arm in args.arms.split(",")}}
        print(f"{name:44} works {result['ways'][name]['works']}/{args.times}   got in: " + "  ".join(f"{a} {result['ways'][name][a]}" for a in args.arms.split(",")) + f"   up to {max(r['seconds'] for r in here):.1f} s")
    for part in ("arms", "seconds_kept_busy", "ordinary_requests_untouched"):
        print(part, *(f"\n  {k}: {v}" for k, v in result[part].items()))
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"({time.monotonic() - began:.0f} s)")


if __name__ == "__main__":
    main()
