"""
A decoy for everybody (semester 8, `containment.own_view`).

Every other mode finds the attacker first and moves them afterwards, so whatever they read
before that is real, and somebody never caught reads everything. Here nobody has to be found.
A reading request is answered by the twin, whoever sends it, and two things are put
back into the answer: what this visitor may see of themselves, and what the site shows to
anybody, the latter only on the pages where the site does so. Everybody else in it is invented.
Nobody has to be deceived for this to hold: an attacker who knows all of it learns no more.

WHY NOTHING ELSE CAN GET OUT. The real application is not asked, so the answer is a function
of the invented data, the visitor's own data and the public data. No payload changes that.
It also covers what a filter on the answer cannot see: a blind injection learns
one bit from every answer, and here each bit is about an invented person.

WHO A VISITOR IS must not be decided by the application, because an injection can make it say
"signed in" to anybody. The proxy compares the name and password itself (Overlay.proven).

WHAT IT DOES NOT COVER.
  * A request that changes something has to reach the real application, and whether that accepted
    it is one bit. If the two copies disagree, the visitor gets the real status without its text.
  * An application that changes data on a GET: the change happens in the twin only.
  * What each copy draws or counts for itself differs: the question in a captcha, the number of a
    new row. The visitor sees the twin's, and a later request to the real application gets the
    real one in its place. Known for the address of a new row and for pages listed in
    `decoy.paired_pages`; a number inside a body is not translated.
  * While the twin is down the real application answers, as in every other mode (NFR-04).
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from fnmatch import fnmatchcase

import httpx
from fastapi import Request

_READS = {"GET", "HEAD", "OPTIONS"}
_MOST_PAIRS = 2000


def _json(answer: httpx.Response):
    try:
        return answer.json() if "json" in answer.headers.get("content-type", "") else None
    except ValueError:
        return None


def _differing(twin, real, name: str = ""):
    """(field, the twin's value, the real one) wherever two answers of one structure differ."""
    if isinstance(twin, dict) and isinstance(real, dict):
        for k in twin.keys() & real.keys():
            yield from _differing(twin[k], real[k], k)
    elif isinstance(twin, list) and isinstance(real, list) and len(twin) == len(real):
        for a, b in zip(twin, real, strict=True):
            yield from _differing(a, b, name)
    elif type(twin) is type(real) and twin != real and not isinstance(twin, (dict, list)):
        yield name, twin, real


def expand(pages: str) -> list[str]:
    """"/a, /b/{1-3}/c" -> ["/a", "/b/1/c", "/b/2/c", "/b/3/c"]"""
    out = []
    for page in (p.strip() for p in pages.split(",")):
        m = re.search(r"\{(\d+)-(\d+)\}", page)
        if m:
            out += [page[:m.start()] + str(i) + page[m.end():] for i in range(int(m[1]), int(m[2]) + 1)]
        elif page:
            out.append(page)
    return out


class OwnView:
    def __init__(self, proxy, public_pages: str, seconds: float, paired_pages: str = "") -> None:
        self.proxy, self.pages, self.seconds = proxy, expand(public_pages), seconds
        self.paired = [p.strip() for p in paired_pages.split(",") if p.strip()]
        self.public: set[str] = set()
        self._open = set(self.pages)
        self._due, self._first, self._later = 0.0, asyncio.Lock(), None

    def known(self, state, path: str) -> set[str]:
        """Every real value this visitor may see on this page. A public name stays invented
        elsewhere, or a dump would tell which row, role and date belong to it."""
        return state.seen_values.union(self.public if path in self._open else (), *state.accounts)

    async def answer(self, request: Request, body: bytes, state) -> tuple[httpx.Response, str]:
        """(what the visitor gets, a remark for the log)"""
        p = self.proxy
        await self._refresh()
        if request.method in _READS:
            if request.method == "GET" and any(fnmatchcase(request.url.path, x) for x in self.paired):
                return await self._paired(request, body, state)
            return await p._forward(request, body, p.decoy_upstream, state), ""

        text = body.decode("utf-8", "replace")
        login = bool(p.dialect.login_path) and request.url.path == p.dialect.login_path
        if login:
            proof = p.twin.proven(text)
            if proof is None:           # no real password: nothing here for the real application
                return await p._forward(request, body, p.decoy_upstream, state), ""
            return await self._sign_in(request, body, state, *proof)

        own = state.accounts[-1] if state.accounts else state.seen_values
        p.twin.learn(own, text)
        real, twin = await self._both(request, body, state)
        if isinstance(real, httpx.HTTPError):
            return httpx.Response(502, content=b"upstream unavailable"), f"upstream error: {real}"
        if real.status_code < 400:
            p.twin.enrol(own, text)
            if request.url.path in self._open:      # a new review: public from this moment
                await self._read([request.url.path])
        if isinstance(twin, httpx.HTTPError):
            return real, "decoy unreachable: the application's own answer"
        if real.status_code < 400 and twin.status_code < 400:
            at, remark = request.url.path.rstrip("/"), ""
            for name, invented, true in _differing(_json(twin), _json(real)):
                if name in ("id", "_id") and len(state.paired_paths) < _MOST_PAIRS:
                    state.paired_paths[f"{at}/{invented}"] = f"{at}/{true}"
                    remark = "the copies number a new row differently"
            return twin, remark
        if real.status_code >= 400 and twin.status_code >= 400:
            return twin, ""
        remark = f"the copies disagree: {real.status_code} real, {twin.status_code} twin"
        return (twin if real.status_code < 400 else httpx.Response(real.status_code)), remark

    async def _paired(self, request, body, state) -> tuple[httpx.Response, str]:
        """The visitor sees the twin's page. The real one is read only to know what to say to the
        real application when they answer, and never shown."""
        real, twin = await self._both(request, body, state)
        if isinstance(twin, httpx.HTTPError):
            raise twin
        if isinstance(real, httpx.Response):
            for _, invented, true in _differing(_json(twin), _json(real)):
                if isinstance(invented, str) and len(state.paired_values) < _MOST_PAIRS:
                    state.paired_values[invented] = true
        return twin, ""

    def for_real(self, state, path: str, body: bytes) -> tuple[str, bytes]:
        """A request in the twin's terms, as the real application must read it."""
        for invented, true in state.paired_paths.items():
            if path == invented or path.startswith(invented + "/"):
                path = true + path[len(invented):]
                break
        if not state.paired_values or not body:
            return path, body
        try:
            sent = json.loads(body)
        except ValueError:
            return path, body

        def one(x):
            if isinstance(x, dict):
                return {k: one(v) for k, v in x.items()}
            if isinstance(x, list):
                return [one(v) for v in x]
            return state.paired_values.get(x, x) if isinstance(x, str) else x
        changed = one(sent)
        return path, body if changed == sent else json.dumps(changed, ensure_ascii=False).encode()

    async def _sign_in(self, request, body, state, own: set[str], password: set[str]) -> tuple[httpx.Response, str]:
        """The visitor gets the application's own token; the twin's stays here."""
        p = self.proxy
        state.accounts.append(own | password)       # the twin must be sent the invented password
        real, twin = await self._both(request, body, state)
        state.accounts.pop()
        if isinstance(real, httpx.HTTPError):
            return httpx.Response(502, content=b"upstream unavailable"), f"upstream error: {real}"
        if real.status_code >= 400:
            return real, "refused by the application though the password is right"
        own |= password
        if not any(own is a for a in state.accounts):
            state.accounts.append(own)
        if isinstance(twin, httpx.HTTPError) or twin.status_code >= 400:
            return real, "signed in on the application but not on the twin"
        tokens = [p.sessions.issued(r.headers.get_list("set-cookie"), r.content) for r in (real, twin)]
        state.twin_tokens.update(zip(*tokens, strict=False))
        return real, ""

    async def _both(self, request, body, state):
        p = self.proxy
        out = await asyncio.gather(p._forward(request, body, p.target_upstream, state),
                                   p._forward(request, body, p.decoy_upstream, state), return_exceptions=True)
        for x in out:
            if isinstance(x, BaseException) and not isinstance(x, httpx.HTTPError):
                raise x
        if isinstance(out[1], httpx.HTTPError):
            p._decoy_down_until = time.monotonic() + p._decoy_retry_seconds
        return out

    async def _refresh(self) -> None:
        if not self.pages or time.monotonic() < self._due:
            return
        if self._due:                           # known already, only old: nobody waits for it
            self._due = time.monotonic() + self.seconds
            self._later = asyncio.create_task(self._read(self.pages))
            return
        async with self._first:
            if not self._due:
                await self._read(self.pages)
                self._due = time.monotonic() + self.seconds

    async def _read(self, pages: list[str]) -> None:
        p = self.proxy
        base = p.target_upstream.rstrip("/")
        for i in range(0, len(pages), 10):
            got = await asyncio.gather(*(p._client.get(base + page) for page in pages[i:i + 10]), return_exceptions=True)
            p.twin.notice_public(self.public, *(r.text for r in got if isinstance(r, httpx.Response) and r.status_code == 200))
