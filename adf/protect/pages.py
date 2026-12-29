"""Which addresses an application has, as far as it says so itself."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field

import httpx

_DESCRIPTIONS = ("/openapi.json", "/swagger.json", "/api-docs", "/api/openapi.json", "/api/swagger.json", "/v3/api-docs", "/swagger/v1/swagger.json", "/api-docs/swagger.json")
_FEEDS = ("/rss.xml", "/feed", "/feed.xml", "/atom.xml")
_STATIC = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|mp[34]|webmanifest|wasm|pdf|zip)$", re.I)
_A = r"""["'`]"""
_PATH = r"/[^\s\"'`<>\\,;(){}|^\[\]]*(?:(?:\$\{[^}]*\}|\{\w+\})[^\s\"'`<>\\,;(){}|^\[\]]*)*"
_CALL = re.compile(rf"\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*{_A}({_PATH}){_A}?\s*(?:,\s*\{{([^{{}}]*)\}})?", re.I)
_ALONE = re.compile(rf"{_A}({_PATH}){_A}")
_BASE = re.compile(rf"\b(\w+)\s*[=:]\s*[^;,\"'`=]{{0,60}}{_A}(/[\w./-]+){_A}")
_ON_BASE = re.compile(rf"(?:\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*)?(?:this\.)?(\w+)\s*\+\s*{_A}(/?[\w./?=&-]*){_A}(\s*\+\s*[\w.$()]+(?:\s*\+\s*{_A}(/[\w./-]*){_A})?)?")
_IN_BASE = re.compile(rf"(?:\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*)?`\$\{{(?:this\.)?(\w+)\}}([^`]*)`")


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
    for m in _ALONE.finditer(text):
        out.add(m[1])
    base: dict[str, str] = {}                       # host = server + "/rest/user" ... this.host + "/login"
    found = sorted([*_BASE.finditer(text), *_ON_BASE.finditer(text), *_IN_BASE.finditer(text)], key=lambda m: m.start())
    for m in found:
        if m.re is _BASE:
            base[m[1]] = m[2].rstrip("/")
        elif m[2] in base:
            tail = m[3] if m.re is _IN_BASE else (m[3] or "") + ("{id}" + (m[5] or "") if m[4] and (m[3] or "").endswith("/") else "")
            out.add(base[m[2]] + ("" if tail.startswith(("/", "?")) or not tail else "/") + tail, m[1] or "")


def _description(doc: dict, out: Pages) -> None:
    at = urllib.parse.urlsplit((doc.get("servers") or [{}])[0].get("url", "") or doc.get("basePath", "")).path.rstrip("/")
    for path, does in doc["paths"].items():
        for method, about in does.items() if isinstance(does, dict) else ():
            if method.lower() in ("get", "post", "put", "patch", "delete") and isinstance(about, dict):
                text = json.dumps([about.get("requestBody"), [p for p in about.get("parameters", []) if p.get("in") == "body"]])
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
    for path in _DESCRIPTIONS:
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
