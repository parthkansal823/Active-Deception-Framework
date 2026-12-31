"""Which addresses an application has, as far as it says so itself."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field

import httpx

_DESCRIPTIONS = ("/docs.json", "/doc.json", "/openapi.json", "/swagger.json", "/api-docs", "/api/openapi.json", "/api/swagger.json", "/v3/api-docs", "/swagger/v1/swagger.json", "/api-docs/swagger.json")
_FEEDS = ("/rss.xml", "/feed", "/feed.xml", "/atom.xml")
_STATIC = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|mp[34]|webmanifest|wasm|pdf|zip)$", re.I)
_A = r"""["'`]"""
_PATH = r"/[^\s\"'`<>\\,;(){}|^\[\]]*(?:(?:\$\{[^}]*\}|\{\w+\})[^\s\"'`<>\\,;(){}|^\[\]]*)*"
_CALL = re.compile(rf"\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*{_A}({_PATH}){_A}?\s*(?:,\s*\{{([^{{}}]*)\}})?", re.I)
_ALONE = re.compile(rf"{_A}({_PATH}){_A}")
_BASE = re.compile(rf"\b(\w+)\s*[=:]\s*[^;,\"'`=]{{0,60}}{_A}(/[\w./-]+){_A}")
_ON_BASE = re.compile(rf"(?:\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*)?(?:this\.)?(\w+)\s*\+\s*{_A}(/?[\w./?=&-]*){_A}(\s*\+\s*[\w.$()]+(?:\s*\+\s*{_A}(/[\w./-]*){_A})?)?")
_IN_BASE = re.compile(rf"(?:\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*)?`\$\{{(?:this\.)?(\w+)\}}([^`]*)`")
#: client.post({url: "/login", ...}), as clients written by a generator do it, or {url: route("/login")}
_BY_URL = re.compile(rf"\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*\{{(?:[^{{}}]|\{{[^{{}}]*\}}){{0,300}}?\burl\s*:\s*(?:[\w$.]{{1,40}}\(\s*)?{_A}({_PATH}){_A}", re.I)
#: baseURL: "/api/v2". What stands before the addresses of a script, which are then written without it
_UNDER = re.compile(rf"\b(?:\w*base_?(?:url|path)|\w*api_?(?:url|base|root|path|prefix))[\"']?\s*[:=]\s*{_A}(?:https?://[^/\"'`]+)?(/[\w./-]+){_A}", re.I)
#: "/api/v1", in quotes and nothing behind it, whatever the script calls it
_API = re.compile(r"(?:/[\w-]+)*?/(?:api|rest)(?:/v\d+)?")
_NOWHERE = "/there-is-no-such-page-4711"


@dataclass
class Page:
    form: str                                       # /api/memo/{id}
    methods: set[str] = field(default_factory=set)  # empty: only the address is known
    fields: set[str] = field(default_factory=set)   # of what is sent there
    asks: set[str] = field(default_factory=set)     # names in its query string


class Pages(dict):
    """form -> Page"""

    def __init__(self) -> None:
        super().__init__()
        self.words: set[str] = set()                # every name of a query parameter seen anywhere
        self.under: set[str] = set()                # what may stand before the addresses found

    def add(self, address: str, method: str = "", fields=()) -> None:
        path, _, query = address.partition("?")
        form = re.sub(r"\$\{[^}]*\}|\{\w+\}|(?<=/):\w+|(?<=/)<[^>]*>", "{id}", path)
        form = re.sub(r"(\{id\})+", "{id}", form)
        if "/{id}" not in form and "{id}" in form:          # `${base}/x`, or a suffix we cannot know
            form = form.partition("{id}")[0]
        form = form.rstrip("/") or "/"
        if not form.startswith("/") or form.startswith("//") or _STATIC.search(form) or not re.fullmatch(r"[\w./{}%~@+-]+", form) or len(form) > 120:
            return
        page = self.setdefault(form, Page(form))
        page.methods |= {method.upper()} if method else set()
        page.fields |= {f for f in fields if f}
        page.asks |= (asks := set(re.findall(r"(\w+)=", query)))
        self.words |= asks


def _script(text: str, out: Pages) -> None:
    out.words |= set(re.findall(r"[`\"'?&](\w{2,30})=\$\{", text)) | set(re.findall(r"[?&](\w{2,30})=[\"'`]\s*\+", text))
    for m in _CALL.finditer(text):
        out.add(m[2], m[1], re.findall(r"(?:^|,)\s*[\"']?(\w+)[\"']?\s*(?=[:,]|$)", m[3] or ""))
    for m in _BY_URL.finditer(text):
        out.add(m[2], m[1])
    out.under |= {m[1].rstrip("/") for m in _UNDER.finditer(text)} - {""}
    for m in _ALONE.finditer(text):
        out.add(m[1])
        if _API.fullmatch(m[1].rstrip("/")):
            out.under.add(m[1].rstrip("/"))
    base: dict[str, str] = {}                       # host = server + "/rest/user" ... this.host + "/login"
    found = sorted([*_BASE.finditer(text), *_ON_BASE.finditer(text), *_IN_BASE.finditer(text)], key=lambda m: m.start())
    for m in found:
        if m.re is _BASE:
            base[m[1]] = m[2].rstrip("/")
        elif m[2] in base:
            tail = m[3] if m.re is _IN_BASE else (m[3] or "") + ("{id}" + (m[5] or "") if m[4] and (m[3] or "").endswith("/") else "")
            out.add(base[m[2]] + ("" if tail.startswith(("/", "?")) or not tail else "/") + tail, m[1] or "")


def _whole(text: str, doc: dict) -> str:
    """With what it refers to in place of the reference."""
    def named(m: re.Match) -> str:
        at = doc
        for step in m[1].split("/"):
            at = at.get(step, {}) if isinstance(at, dict) else {}
        return json.dumps(at)[1:-1]
    return re.sub(r'"\$ref": "#/([^"]+)"', named, text)


def _put_together(http: httpx.Client, out: Pages) -> None:
    """`/login` in the script and `/api/v2` as its base: the address is /api/v2/login. An application says so by answering differently there than where nothing is."""
    def says(path: str) -> tuple:
        try:
            r = http.get(path)
        except httpx.HTTPError:
            return ()
        return r.status_code, r.headers.get("content-type", ""), r.text.replace(path, "").replace(path.rpartition("/")[2], "")[:3000]
    nothing = says(_NOWHERE)
    # an earlier version of an interface is often still there, and forgotten
    asked = {re.sub(r"/v\d+$", f"/v{n}", base) for base in out.under for n in range(1, int((re.search(r"/v(\d+)$", base) or [0, 1])[1]) + 1)} | out.under
    alone = {f: p for f, p in out.items() if not any(f == b or f.startswith(b + "/") for b in asked)}
    lost = [f for f in alone if says(f.replace("{id}", "1")) in ((), nothing)] if asked else []
    out.under = set()
    for base in sorted(asked):
        if says(base + _NOWHERE) not in ((), nothing) or any(says(base + f.replace("{id}", "1")) not in ((), nothing) for f in lost[:40]):
            out.under.add(base)
            for f in lost:
                page = out.setdefault(base + f if f != "/" else base, Page(base + f if f != "/" else base))
                page.methods, page.fields, page.asks = page.methods | alone[f].methods, page.fields | alone[f].fields, page.asks | alone[f].asks


def _description(doc: dict, out: Pages) -> None:
    at = urllib.parse.urlsplit((doc.get("servers") or [{}])[0].get("url", "") or doc.get("basePath", "")).path.rstrip("/")
    for path, does in doc["paths"].items():
        for method, about in does.items() if isinstance(does, dict) else ():
            if method.lower() in ("get", "post", "put", "patch", "delete") and isinstance(about, dict):
                text = _whole(json.dumps([about.get("requestBody"), [p for p in about.get("parameters", []) if p.get("in") == "body"]]), doc)
                names = {n for block in re.findall(r'"properties": \{(.*)', text) for n in re.findall(r'"(\w+)": \{', block)} - {"schema", "items", "properties"}
                out.add(at + path, method, names)
                out[re.sub(r"\{\w+\}", "{id}", at + path).rstrip("/") or "/"].asks |= (asks := {p["name"] for p in about.get("parameters", []) if p.get("in") == "query"})
                out.words |= asks


def discover(http: httpx.Client, log: str = "", most: int = 60) -> Pages:
    out, todo, seen = Pages(), ["/"], set()
    out.add("/", "get")
    while todo and len(seen) < most:
        path = todo.pop(0)
        if path in seen:
            continue
        seen.add(path)
        try:
            r = http.get(path, follow_redirects=True)
        except httpx.HTTPError:
            continue
        kind = r.headers.get("content-type", "")
        if "javascript" in kind:
            _script(r.text, out)
            todo += [urllib.parse.urljoin(path, x) for x in re.findall(rf"""{_A}((?:\./|/)?[\w./-]+\.m?js){_A}""", r.text)]
        elif "html" in kind:
            _script("\n".join(re.findall(r"<script[^>]*>(.*?)</script>", r.text, re.S)), out)
            for tag, x in re.findall(r"""<(\w+)[^>]*?\s(?:src|href|action)=["']?([^"'\s>]+)""", r.text):
                to = urllib.parse.urlsplit(urllib.parse.urljoin(str(r.url), x))
                if to.netloc == r.url.netloc.decode():
                    if not _STATIC.search(to.path):
                        out.add(concrete(to.path) + (f"?{to.query}" if to.query else ""), "post" if tag == "form" else "get")
                    if tag != "form" and (not _STATIC.search(to.path) or to.path.endswith("js")):
                        todo.append(to.path + (f"?{to.query}" if to.query else ""))
    _put_together(http, out)
    for path in [base + d for base in ("", *sorted(out.under)) for d in _DESCRIPTIONS]:
        try:
            doc = http.get(path, follow_redirects=True).json()
        except (httpx.HTTPError, ValueError):
            continue
        if isinstance(doc, dict) and isinstance(doc.get("paths"), dict):
            _description(doc, out)
    for method, path in re.findall(r'"(GET|POST|PUT|PATCH|DELETE) (/\S*) HTTP/', log):
        out.add(concrete(urllib.parse.unquote(path.partition("?")[0])) + "?" + path.partition("?")[2], method)
    for form in [f for f in out if out[f].methods <= {"GET"}]:
        for feed in _FEEDS:
            if "/api" not in form and http.get(form.replace("{id}", "1").rstrip("/") + feed).headers.get("content-type", "").partition(";")[0].endswith("xml"):
                out.add(form.rstrip("/") + feed, "get")
    return out


def concrete(path: str) -> str:
    """/people/17/edit -> /people/{id}/edit"""
    return re.sub(r"(?<=/)(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24,})(?=/|$)", "{id}", path)
