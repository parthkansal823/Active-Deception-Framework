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

THREE COPIES, when `decoy.view_upstream` is set. The twin everybody reads from must get exactly the
changes the real application gets, or their numbers run apart: somebody caught adds a row to the
twin only, and an honest visitor's "delete row 4" then means another row on the real site. So whoever is
caught, or signs in with a password that proves nothing, lives in the decoy, a copy of its own.
That one is told of every change too, so nothing disappears for a visitor who is moved there.

A FOURTH ONE, when `decoy.trial_upstream` is set, has the real data, and no visitor ever gets an answer from it. What changes
something is carried out there first, and goes to the real application only if it touched nothing of anybody else (adf/proxy/trial.py).

WHAT A PERSON HAS TO DECLARE for an application, in `decoy:` of config/system.yaml:
  public_pages     pages whose personal values the site shows to anybody; `/path:field` if only that
                   field of the answer is meant to be public. `/people/{name}` is a page about the person
                   named in it: true for that person is what the other pages show of them. `=/page`
                   may show public values, but is no page to learn them from; `{id}` in it stands for any part
  closed_pages     addresses that `{id}` or `{name}` must not stand for: /users/_export is no person
  shared_rows      rows people have opened to everybody or to members, by the column that says so (adf/proxy/shared.py)
  member_rows      tables that say whom somebody has let into something of theirs: projects_users.user_id>project_id (adf/decoy/let_in.py)
  paired_pages     pages holding something each copy draws for itself, such as a captcha
  drawn_fields     fields of an answer in which each copy writes a value of its own that belongs to
                   this visitor, such as an order number; `/path:field` for one address only
  changing_gets    addresses that change something although they are read
  name_pages       addresses where somebody not signed in types a name or address in full. The login
                   too, if it tells a wrong password from an unknown name

  outside_pages    pages that show private data kept outside the database, in a file or a second store. The twin has it as it
                   is, so there, and only there, real values are looked for in the answer and replaced
  key_fields       names under which an API key is sent, in the address or a header, instead of signing in
  reading_posts    addresses where a POST asks a question, such as /graphql (adf/proxy/graphql.py)
  may_change       with a trial copy: what everybody may change of others, `message` or `user.password@/reset`
  assistants       with session.for_whom_header: the accounts of programs that ask for many people, such as a chat assistant,
                   and say in that header for whom. From anybody else the header means nothing
  private_fields   fields of a form that hold something private under a name nobody could guess, with its kind:
                   `new:password, word:text`. Known without: names like `password` or `email`, those of the
                   database's own private columns, and anything typed twice in one form

WHAT IT DOES NOT COVER.
  * A request that changes something has to reach the real application (without a trial copy, also one that changes
    what is somebody else's), and whether that accepted it is one bit. If the two copies disagree, the visitor gets the real status without its text.
    A drawn field is the real one, and only if it has the same form as the twin's.
  * Private data the application keeps outside its database is in the twin as it is, and shown, unless its
    pages are declared (`outside_pages`). On those a guess can be confirmed: the answer depends on it.
  * On a name page the visitor learns whether that account exists, as they do without us.
  * A number computed for one person, such as a balance, is the invented one unless many share it.
  * Who joined, and every new password, survives a restart of the proxy (adf/decoy/since.py). The numbers
    of new rows that the copies count differently (`paired_paths`) and answers to a puzzle do not.
  * A picture or a plain text somebody uploads is another one in the copies, and its owner gets their own from the real
    application. Any other file is given to every copy as it is. Nobody else can fetch it whole, but what the
    application takes out of it is there.
  * A file the application makes for somebody (a PDF) holds the invented data.
  * While the twin does not answer nobody reads anything: 503 (`containment.closed_without_decoy`, on wherever own view is).
    Before 2026-12-30 the real application answered then, and one slow injection was enough to bring that about.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
from collections import Counter

import httpx
from fastapi import Request

from adf import nested
from adf.addresses import like, page_of, tidy
from adf.decoy.since import Since
from adf.decoy.twin import Own, _fields, _sha, _swap, words_of
from adf.proxy import graphql, letters, multipart
from adf.proxy.shared import Members, Shared
from adf.proxy.newborn import Newborn
from adf.proxy.trial import Trial

_READS = {"GET", "HEAD", "OPTIONS"}
_MOST_PAIRS = 2000


def _json(answer: httpx.Response | httpx.HTTPError):
    if isinstance(answer, httpx.HTTPError):
        return None
    try:
        return answer.json() if "json" in answer.headers.get("content-type", "") else None
    except (ValueError, RecursionError):
        return None


def _with_text(answer: httpx.Response, text: str, header=None) -> httpx.Response:
    if text == answer.text and header is None:
        return answer
    headers = [(k, header(v) if header and k.lower() == "location" else v) for k, v in answer.headers.multi_items() if k.lower() not in ("content-length", "content-encoding", "transfer-encoding")]
    content = answer.content if text == answer.text else text.encode(answer.charset_encoding or "utf-8", "replace")
    return letters.answer_with(answer.status_code, headers, content, answer.request)


def _said(wrong: list) -> str:
    return ", ".join(f"{t}{f' ({n} rows)' if n > 1 else ''}" for t, n in Counter(map(str, wrong)).most_common(5))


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


def _places(answer, at: tuple = ("",)) -> dict[tuple, object]:
    """Where in an answer -> what stands there. The last part of a place is the name of the field."""
    if isinstance(answer, dict):
        return {k: v for name, x in answer.items() for k, v in _places(x, (*at, str(name))).items()}
    if isinstance(answer, list):
        return {k: v for n, x in enumerate(answer) for k, v in _places(x, (*at[:-1], str(n), at[-1])).items()}
    return {at: answer}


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


def _same_form(a: str, b: str) -> bool:
    form = lambda s: re.sub(r"[A-Z]", "A", re.sub(r"[a-z0-9]", "a", s))
    return form(a) == form(b)


def _list(text: str) -> list[str]:
    return [x.strip() for x in text.split(",") if x.strip()]


class OwnView:
    def __init__(self, proxy, get) -> None:
        """`get(name, default)` reads one setting of the `decoy:` section."""
        self.proxy = proxy
        if proxy.twin.unreadable:
            raise ValueError("containment.own_view must recognise people by their password, and cannot with those stored as "
                             f"{', '.join(proxy.twin.unreadable)}... (adf/decoy/stored_password.py)")
        if proxy.sessions.fingerprint_fallback:
            raise ValueError("containment.own_view excludes session.fingerprint_fallback: two people with the same address "
                             "and browser would be one visitor, and see each other's data")
        proxy.twin.for_everybody = True
        self.upstream = str(get("view_upstream", "") or "") or proxy.decoy_upstream
        self._copies = {"view": self.upstream, "decoy": proxy.decoy_upstream}       # as adf/decoy/since.py calls them
        #: A copy with the real data, which nobody gets an answer from. What changes something is tried there first (adf/proxy/trial.py).
        self.trial, self.tried_on, self.holds = None, None, str(get("try_changes", "hold") or "hold") == "hold"
        if tried := str(get("trial_upstream", "") or ""):
            self._copies["trial"] = self.tried_on = tried
            self.trial = Trial(str(get("trial_database", "") or ""), proxy.twin.plan, str(get("live_database", "") or ""), may=str(get("may_change", "") or ""), members=str(get("member_rows", "") or ""),
                               staff=str(get("staff_words", "") or ""))
        #: Sessions that lie in the database come to the trial copy with everything else it takes over, so there the application's own token is good. Signed ones do not. Found out at the first refusal.
        self.same_tokens = False
        self.seconds = float(get("public_seconds", 300))
        self._shows: dict[str, set[str]] = {}               # page -> the fields that are public, none named: all
        for page in expand(str(get("public_pages", "") or "")):
            at, _, name = page.rpartition(":")
            self._shows.setdefault(at or page, set()).update([name] if at else [])
        #: Pages with a part that can be anything. What such a page answers proves nothing: the part may be a statement for the database.
        self._any = [re.compile("[^/]+".join(map(re.escape, tidy(p.removeprefix("=")).split("{id}"))), re.I) for p in self._shows if "{id}" in p]
        if any("{id}" in p and not p.startswith("=") for p in self._shows):
            raise ValueError("decoy.public_pages: a page with {id} can only show what is public (`=/page/{id}`), not say what is")
        self.closed = set(map(page_of, _list(str(get("closed_pages", "") or ""))))
        self.shared = Shared(str(get("live_database", "") or ""), str(get("shared_rows", "") or ""), proxy.twin)
        if self.shared.due():
            self.shared.read()
        self.members = Members(str(get("live_database", "") or ""), str(get("member_rows", "") or ""), proxy.twin)
        self.keys, self.asked = [k.lower() for k in _list(str(get("key_fields", "") or ""))], _list(str(get("reading_posts", "") or ""))
        self._about = [re.compile("([^/]+)".join(map(re.escape, tidy(p).split("{name}"))), re.I) for p in self._shows if p.count("{name}") == 1]
        # "=/path": its answers may show public values, but it is not a page to read them from
        self.pages = [p for p in self._shows if not p.startswith("=") and "{name}" not in p and "{id}" not in p]
        self._open, self._among = {page_of(p.removeprefix("=")) for p in self._shows}, {page_of(p[1:]) for p in self._shows if p.startswith("=")}
        #: What each page shows to anybody. A page may show its own only, one with "=" those of all.
        self._public: dict[str, Own] = {p: Own(0) for p in self.pages}
        self._shown = {page_of(p): own for p, own in self._public.items()}
        self.paired, self.changing = _list(str(get("paired_pages", "") or "")), set(map(page_of, _list(str(get("changing_gets", "") or ""))))
        self.names, self.outside = set(map(page_of, _list(str(get("name_pages", "") or "")))), _list(str(get("outside_pages", "") or ""))
        self.drawn = [(at or "*", name) for at, _, name in (x.rpartition(":") for x in _list(str(get("drawn_fields", "") or "")))]
        self.since = Since(proxy.twin.folder, proxy.twin)
        self.born = Newborn(proxy.twin.folder / "twin.sqlite", proxy.twin.plan, self.since.note_born, self.since.born())
        self._called = {upstream: copy for copy, upstream in reversed(self._copies.items())}        # "view" if it is the decoy as well
        # found now and once, by the account and not by its name: somebody could call themselves so later
        named = _list(str(get("assistants", "") or ""))
        self.assistants = {own.ref for own in proxy.twin.people() if not own.names.keys().isdisjoint(named) and own.ref}
        if proxy.sessions.for_whom and len(self.assistants) != max(len(named), 1):
            raise ValueError(f"session.for_whom_header needs decoy.assistants: the accounts that may ask for others. Of {named} {len(self.assistants)} are in the database")
        proxy.sessions.is_assistant = self._is_assistant
        for field, _, kind in (x.partition(":") for x in _list(str(get("private_fields", "") or ""))):
            proxy.twin.declare(field, kind or "text")
        self._due, self._first, self._later = 0.0, asyncio.Lock(), None

    async def recognise(self, request: Request, body: bytes, state) -> None:
        """Whose token is this, if they signed in before the proxy was started? And checking a salted password
        takes a tenth of a second or more: not while everybody waits."""
        sessions = self.proxy.sessions
        customer = sessions.customer(request)
        for token in (*([customer] if customer else ()), *sessions.carried(request)):       # the person an assistant asks for comes first: the last account is the one signed in
            found = None if any(token in t for t in state.twin_tokens.values()) else self.since.whose(token)
            if found is not None:
                own, theirs = found
                if token == customer:
                    state.served = own
                if not any(own is a for a in state.accounts):
                    state.accounts.append(own)
                for copy, other in theirs.items():
                    state.twin_tokens.setdefault(self._copies[copy], {})[token] = other
        for key in self.keys_in(request):
            own = self.proxy.twin.enters(key)
            if own is not None and not any(own is a for a in state.accounts):
                state.accounts.append(own)
        if self.proxy.dialect.is_login(request.url.path):
            await asyncio.to_thread(self.proxy.twin.recognise, multipart.typed_text(request, body))

    def _is_assistant(self, request: Request) -> bool:
        """Is it signed in as one of the accounts that may say for whom they ask?"""
        signed_in = [found[0] for t in self.proxy.sessions.carried(request) if (found := self.since.whose(t)) is not None]
        return any(own.ref in self.assistants for own in (*signed_in, *filter(None, map(self.proxy.twin.enters, self.keys_in(request)))))

    def speaker(self, request: Request, state) -> Own | None:
        """Whose is what this request types: of the account signed in last, or of the person an assistant asks for, if that is somebody."""
        if self.proxy.sessions.customer(request):
            return state.served
        # Signed out, and somebody else sits at the same browser: who joined then was taken for the one before, who got their name and password (Homebox, 2026-12-31)
        signed_out = self.proxy.sessions.app_cookie and not self.proxy.sessions.carried(request) and not self.keys_in(request)
        return state.accounts[-1] if state.accounts and not signed_out else None

    def _with_the_rights_of(self, request: Request, state, accounts: list[Own]) -> tuple[list[Own], list[Own]]:
        """(whose things may be changed, through whose account). An assistant may do for a person what that person may do."""
        if not self.proxy.sessions.customer(request):
            return accounts, []
        return [state.served] if state.served is not None else [], [a for a in accounts if a is not state.served]

    def keys_in(self, request: Request) -> list[str]:
        """What is sent under a name that holds an API key: `?key=...`, or a header, there perhaps after a word like Bearer."""
        said = [v for k, v in request.query_params.multi_items() if k.lower() in self.keys]
        return [v for v in (*said, *(request.headers.get(k, "").rpartition(" ")[2] for k in self.keys)) if v]

    def known(self, request: Request, state, text: str = "") -> Own:
        """Everything real that this visitor may see on this page. A public name stays invented
        elsewhere, or a dump would tell which row, role and date belong to it. This holds for
        somebody who was caught as well: their own password still opens their own account (`confirm`)."""
        p, path = self.proxy, page_of(request.url.path)
        if not hasattr(request.state, "adf_named"):
            own = p.twin.proven(text) if p.dialect.is_login(path) else None
            request.state.adf_named = own or (p.twin.named(request.url.query, text) if path in self.names else None)
        out = Own(state.own.key)
        named = getattr(request.state, "adf_named", None)
        closed = path in self.closed
        form = not closed and any(x.fullmatch(path) for x in self._any)
        public = self._public.values() if path in self._among or form else [self._shown[path]] if path in self._shown else []
        if not closed and not self.is_about_somebody(path):         # there it is shown of that person only, below
            public = [*public, *self.shared.on(path, bool(state.accounts), path in self._open or form)]
        about = [p.twin.shown_of(m[1], self._everything(path, bool(state.accounts))) for x in self._about if not closed and (m := x.fullmatch(tidy(request.url.path)))]
        for own in (state.own, *state.accounts, *map(self.members.of, state.accounts), *public, *about, getattr(request.state, "adf_taken", Own(0))):
            out.take(own)
        if named is not None:       # to be understood by the twin; their data is not opened by this
            out.passwords |= named.passwords
            out.names = named.names
        return out

    def hides(self, path: str) -> bool:
        """Is this a page whose answer must be searched for real values? On any other, the answer may not depend on
        whether a text is somebody's: whoever can make the page say something would learn it."""
        return any(like(path, x) for x in self.outside)

    def is_about_somebody(self, path: str) -> bool:
        return page_of(path) not in self.closed and any(x.fullmatch(tidy(path)) for x in self._about)

    def _everything(self, path: str, signed_in: bool) -> Own:
        out = Own(0)
        for own in (*self._public.values(), *self.shared.on(path, signed_in)):
            out.take(own)
        return out

    def _let_in(self, state, own: Own, true: list[str], answers: list) -> None:
        """`own` holds the application's tokens from now on. Every copy gave its own, which stay here."""
        fresh = {"": dict.fromkeys(true, "")}
        for copy, upstream in self._copies.items():
            theirs = next((r for u, r in answers if u == upstream), None)
            if isinstance(theirs, httpx.Response) and theirs.status_code < 400:
                fresh[copy] = dict(zip(true, self.proxy.sessions.issued(theirs.headers.get_list("set-cookie"), theirs.content), strict=False))
                state.twin_tokens.setdefault(upstream, {}).update(fresh[copy])
        self.since.note_tokens(own, fresh)

    def let_in_decoy(self, own: Own, answer: httpx.Response) -> None:
        """The same for somebody caught, who gets the decoy's own token."""
        self.since.note_tokens(own, {"": dict.fromkeys(self.proxy.sessions.issued(answer.headers.get_list("set-cookie"), answer.content), "")})

    async def confirm(self, request: Request, body: bytes, state) -> Own | None:
        """Somebody caught signs in with the right name and password. Their account is opened only if the
        application itself would do so: the password may have been changed since, or not be enough. It is
        asked in our words, two fields and nothing else the visitor sent. Returns the account, if it is open."""
        p, text = self.proxy, multipart.typed_text(request, body)
        if not p.dialect.is_login(request.url.path):
            return None
        found = next(((own, name, field, password) for own, at, name, field, password in p.twin.proof(text)
                      if at == p.dialect.username_field and re.fullmatch(r"\w+", field)), None)
        if found is None or any(found[0] is a for a in state.accounts):
            return found and found[0]
        own, name, field, password = found
        as_json = "json" in request.headers.get("content-type", "")
        try:
            real = await p._client.post(p.target_upstream.rstrip("/") + p.dialect.login_path, follow_redirects=False,
                                        **{"json" if as_json else "data": {p.dialect.username_field: name, field: password}})
        except httpx.HTTPError:
            return None
        if not self._signed_in(real):
            return None
        state.accounts.append(own)
        return own

    def _signed_in(self, answer: httpx.Response) -> bool:
        """Did the application let them in? Some say no with 200, so a session must come with it, or
        the way to the next page."""
        return (answer.status_code < 400 and
                (300 <= answer.status_code or bool(self.proxy.sessions.issued(answer.headers.get_list("set-cookie"), answer.content))))

    async def answer(self, request: Request, body: bytes, state) -> tuple[httpx.Response, str]:
        """(what the visitor gets, a remark for the log)"""
        p, path = self.proxy, request.url.path
        await self._refresh()
        if self.shared.due():
            await asyncio.to_thread(self.shared.read)
        if self.members.rules and state.accounts:
            await asyncio.to_thread(self.members.look, list(state.accounts))
        text = multipart.typed_text(request, body)
        changes = (request.method not in _READS and not self._asks(request, text)) or page_of(path) in self.changing
        if not changes:
            if request.method == "GET" and any(like(path, x) for x in self.paired):
                async with self._alone():
                    return await self._paired(request, body, state)
            answer = await p._forward(request, body, self.upstream, state)
            return await self._explained(request, body, state, answer) if self.born.needed else answer, ""
        if p.closed and time.monotonic() < p._decoy_down_until:     # reading goes on asking the twin, and opens this again
            raise httpx.ConnectError("the twin did not answer a moment ago and would miss this change, so nobody makes it")
        if p.dialect.is_login(path):
            own = p.twin.proven(text)
            if own is None:            # no real password: nothing here for the real application
                self._opens_in_decoy(request, state, None, text)
                return await p._forward(request, body, p.decoy_upstream, state), ""
            async with self._alone():
                return await self._sign_in(request, body, state, own)
        async with self._alone():
            return await self._change(request, body, state, text or request.url.query)

    async def _explained(self, request: Request, body: bytes, state, answer: httpx.Response) -> httpx.Response:
        """A new row that came with something else, a household with its first member, has identifiers here that the application does not know. It is asked for the same page,
        by the visitor's own session and only in words that cannot be an attack. Nobody is shown what it says: the two pages are laid side by side, and tell which is which."""
        p = self.proxy
        if not (request.method == "GET" and state.accounts and answer.status_code == 200 and _json(answer) is not None and self.born.may_ask(request.url.path, request.url.query)):
            return answer
        if not (strange := await asyncio.to_thread(self.born.strange, answer.text)):
            return answer
        others = [u for u in dict.fromkeys((p.target_upstream, p.decoy_upstream)) if u != self.upstream]
        got = await asyncio.gather(*(p._forward(request, body, u, state) for u in others), return_exceptions=True)
        real = got[0]
        if not isinstance(real, httpx.Response) or real.status_code != 200 or _json(real) is None:
            self.born.in_vain(strange)
            return answer
        for upstream, other in ((self.upstream, answer), *zip(others[1:], got[1:], strict=True)):
            if isinstance(other, httpx.Response) and _json(other) is not None:
                await asyncio.to_thread(self.born.note, self._called[upstream], _json(other), _json(real))
        text = self.born.for_visitor(self._called[self.upstream], answer.text)
        self.born.in_vain({x for x in strange if x in text})
        return _with_text(answer, text)

    def _alone(self) -> contextlib.AbstractAsyncContextManager:
        """With a trial copy one change is made after the other, or what one visitor touched would be held against another."""
        return self.trial.lock if self.trial is not None else contextlib.nullcontext()

    async def _try(self, request: Request, body: bytes, state, accounts: list[Own]) -> tuple[httpx.Response, str]:
        """The change is made on the copy that nobody gets an answer from: (what it says, whose things it touched)."""
        p, trial, path = self.proxy, self.trial, request.url.path
        accounts, through = self._with_the_rights_of(request, state, accounts)

        async def ask() -> httpx.Response:
            await asyncio.to_thread(trial.begin)
            try:
                return await p._forward(request, body, self.tried_on, state)
            except httpx.HTTPError:
                trial.late = True                   # it may still be made. Whatever is, is taken back before the next one
                raise

        async def looked_at() -> list:
            await asyncio.to_thread(trial.wait)
            return trial.not_theirs(await asyncio.to_thread(trial.touched), accounts, path, through)
        answer = await ask()
        if answer.status_code in (401, 403) and not self.same_tokens and state.twin_tokens.get(self.tried_on) and not await asyncio.to_thread(trial.touched):
            self.same_tokens, before = True, answer
            answer = await ask()
            if answer.status_code in (401, 403):
                self.same_tokens, answer = False, before
        wrong = await looked_at()
        request.state.adf_only_theirs = not wrong and self.born.needed and trial.only_theirs(await asyncio.to_thread(trial.touched), accounts)
        if wrong and self.holds:
            await asyncio.to_thread(trial.take_back)
            if trial.let_in(wrong, accounts):
                wrong, answer = [], await ask()
                trial.trusted = True
                await asyncio.to_thread(trial.wait)
        return answer, _said(wrong)

    async def _held(self, request: Request, body: bytes, state, what: str) -> tuple[httpx.Response, str]:
        """The application never hears of it. Whoever did it goes on in the decoy, where it has worked, unless another site has sent them."""
        if self.proxy.moves_suspects and request.headers.get("sec-fetch-site", "") != "cross-site":
            state.diverted = True
            answer = await self.answer_moved(request, body, state)
        else:
            answer = await self.proxy._forward(request, body, self.proxy.decoy_upstream, state)
        return answer, f"contained: held, it would have changed what is not theirs: {what}"

    def _asks(self, request: Request, text: str) -> bool:
        return request.method == "POST" and any(like(request.url.path, x) for x in self.asked) and graphql.only_reads(text)

    def files(self, request: Request, body: bytes, state) -> dict[tuple[str, bytes], tuple[str, bytes]]:
        """(name, content) of every file in this request -> what the copies get instead. The same for each of them."""
        if not hasattr(request.state, "adf_files"):
            p, own = self.proxy, self.speaker(request, state) or state.own
            request.state.adf_files = {}
            for name, content in multipart.files(body, request.headers.get("content-type", "")):
                request.state.adf_files[name, content] = said, invented = p.twin.file_into_twin(own, name, content)
                if content:
                    p.twin.files[_sha(invented)] = own.key, _sha(content)
        return request.state.adf_files

    async def own_file(self, request: Request, state, content: bytes) -> bytes | None:
        """The twin has answered with something that stands for a file. Its owner gets the real one from the application, if it is that one."""
        p = self.proxy
        whose, real = p.twin.files.get(_sha(content), (None, ""))
        if whose is None:
            return None
        if whose not in {own.key for own in (state.own, *state.accounts)}:
            return p.twin.nobodys_file(content) if real == _sha(content) else None
        if real == _sha(content):
            return None
        try:
            answer = await p._forward(request, b"", p.target_upstream, state)
        except httpx.HTTPError:
            return None
        return answer.content if _sha(answer.content) == real else None

    async def answer_moved(self, request: Request, body: bytes, state) -> httpx.Response:
        """Somebody caught lives in the decoy, and only the decoy hears of what they change. What they type into a private field gets a
        stand-in there too: they may be an honest visitor caught by mistake, and share the decoy with thieves (2026-12-29)."""
        p, path, new = self.proxy, request.url.path, None
        text, account = multipart.typed_text(request, body), self.speaker(request, state)
        opened = await self.confirm(request, body, state)
        if p.dialect.is_login(path):
            self._opens_in_decoy(request, state, opened, text)
        elif request.method not in _READS or page_of(path) in self.changing:
            theirs = {k[1] if isinstance(k, tuple) else k for own in state.accounts for k in (*own.values, *own.names)}
            given = {(name, v) for v, (_, name) in state.paired_on.items()} | {(n, str(v)) for n, v in _fields(text or request.url.query) if str(v) in theirs}
            new = p.twin.learn(state.own, text or request.url.query, given)         # never into the account: that is the real one
        answer = await p._forward(request, body, p.decoy_upstream, state)
        if opened is not None:
            self.let_in_decoy(opened, answer)
        if new is not None and answer.status_code < 400:
            p.twin.made_in_decoy(account, new)
        if request.method == "GET" and any(like(path, x) for x in self.paired) and _json(answer) is not None:
            for name, v in _fields(answer.text):            # the answer to a puzzle is no secret when they type it
                if isinstance(v, str) and len(state.paired_on) < _MOST_PAIRS:
                    state.paired_on[v] = path, name
        return answer

    def _opens_in_decoy(self, request: Request, state, opened: Own | None, text: str) -> None:
        """Their name and password open an account that only the decoy has."""
        theirs = self.proxy.twin.proven_in_decoy(text) if opened is None else None
        if theirs is not None:
            request.state.adf_named = theirs
            if not any(theirs is a for a in state.accounts):
                state.accounts.append(theirs)

    async def _change(self, request, body, state, text: str) -> tuple[httpx.Response, str]:
        p, at = self.proxy, page_of(request.url.path)
        account = self.speaker(request, state)
        first, (taken, refused) = None, p.twin.taken([state.own, *state.accounts], text)
        tried, what = None, ""
        if self.trial is not None:
            tried, what = await self._try(request, body, state, [*state.accounts, *state.made])
            if self.holds and what:
                return await self._held(request, body, state, what)
            if self.holds and tried.status_code >= 400:
                first = tried           # it has the same data, so the application would say the same. It is not asked: what cannot be seen here must not be done there
        if refused:         # as we suppose. The application says whether it is so
            try:
                first = first if first is not None else await p._forward(request, body, p.target_upstream, state)
            except httpx.HTTPError as e:
                await self._settle(e, request, state, [], what)
                return httpx.Response(502, content=b"upstream unavailable"), f"upstream error: {e}"
            if first.status_code >= 400:
                request.state.adf_taken = taken
            else:
                refused = set()
        given = refused | {(name, v) for v, (_, name) in state.paired_on.items()} | ({(n, v) for n, v in _fields(text) if self.born.explains(v)} if self.born.needed else set())
        new, answers = p.twin.learn(account or state.own, text, given), []
        real, twin = await self._everywhere(request, body, state, answers, first, tried)
        too_late = await self._settle(real, request, state, [*state.accounts, *state.made], what)
        if isinstance(real, httpx.HTTPError):
            return httpx.Response(502, content=b"upstream unavailable"), f"upstream error: {real}"
        by_twin, agreed, keys = isinstance(twin, httpx.Response) and twin.status_code < 400, {}, []
        if real.status_code < 400 and state.half_in is not None:
            self._second_step(state, answers)
        if real.status_code < 400:
            self.shared.soon()
            self.members.soon()
            named = next(map(p.twin.account, p.twin.named(text).names), None) if at in self.names else None
            joins = account is None and named is None and bool(new.names) and bool(new.passwords)
            if joins and self.trial is not None:
                state.made.append(new)
            p.twin.accepted(account or named, new, by_twin=by_twin)
            for name, invented, true in _differing(_json(twin), _json(real)) if by_twin else ():
                if (isinstance(true, str) and _same_form(invented, true)
                        and any(name == field and like(at, where) for where, field in self.drawn)):
                    p.twin._pair(account or (new if joins else state.own), true, invented)
                    agreed[invented] = true
                    if name.lower() in self.keys:
                        keys.append(true)
                        p.twin.can_enter(account or named or new, true)
            if by_twin and account is not None and getattr(request.state, "adf_only_theirs", False):
                self._codes(account, answers, agreed)
            files = {_sha(b): _sha(a) for (_, a), (_, b) in self.files(request, body, state).items() if a}
            await asyncio.to_thread(self.since.note, account or state.own, account or named, new, by_twin=by_twin, drawn=agreed, keys=tuple(keys), files=files)
            if joins and by_twin and p.sessions.issued(real.headers.get_list("set-cookie"), real.content):
                # the application signs in whoever joins. It is an account made of what they have just typed, and nobody else's
                state.accounts.append(new)
                self._let_in(state, new, p.sessions.issued(real.headers.get_list("set-cookie"), real.content), answers[1:])
            # a new review, or a change to one: public from this moment on. A change to /people/7 changes the list /people
            above = {at[:i] for i, c in enumerate(at) if c == "/" and i}
            touched = {at, *above, *(page_of(page) for value, (page, _) in state.paired_on.items() if value in text)}
            if touched & self._open:
                await self._read([page for page in self.pages if page_of(page) in touched])
            if self.born.needed:
                for upstream, other in answers[1:]:
                    if isinstance(other, httpx.Response) and other.status_code < 400 and upstream != self.tried_on:         # the trial copy takes over the application's
                        await asyncio.to_thread(self.born.note, self._called[upstream], _json(other), _json(real))
                        await asyncio.to_thread(self.born.note_address, self._called[upstream], other.headers.get("location", ""), real.headers.get("location", ""))
                if by_twin:
                    twin = _with_text(twin, self.born.for_visitor(self._called[self.upstream], twin.text), lambda v: self.born.for_visitor(self._called[self.upstream], v))
                    answers[1:] = [(u, _with_text(other, self.born.for_visitor(self._called[u], other.text)) if isinstance(other, httpx.Response) else other) for u, other in answers[1:]]
        if isinstance(twin, httpx.HTTPError):
            if p.closed:
                return httpx.Response(real.status_code, json={}), "decoy unreachable: closed. The change is made, its answer is not shown"
            return real, "decoy unreachable: the application's own answer"
        if real.status_code < 400 and by_twin:
            remark = f"it changed what is not theirs: {what}" if what else too_late
            for upstream, other in answers:
                paths = state.paired_paths.setdefault(upstream, {})
                for name, invented, true in _differing(_json(twin), _json(other)):
                    if name in ("id", "_id") and len(paths) < _MOST_PAIRS:
                        paths[f"{at}/{invented}"] = f"{at}/{true}"
                        if name == "id" and upstream == p.target_upstream and not remark:
                            remark = "the copies number a new row differently"
            return self._final(request, state, answers, real, twin, agreed), remark
        if real.status_code >= 400 and not by_twin:
            return twin, ""
        return (httpx.Response(real.status_code, json={}),
                f"the copies disagree: {real.status_code} real, {twin.status_code} twin" + (f". {too_late}" if too_late else ""))

    def _codes(self, account: Own, answers: list, agreed: dict) -> None:
        """A code that was drawn just now for this visitor, such as an invitation. See adf/proxy/newborn.py, at the end of its first lines."""
        said = {u: _places(_json(a)) for u, a in answers}
        real, tried = said[self.proxy.target_upstream], said.get(self.tried_on, {})
        for place, true in real.items():
            theirs = said[self.upstream].get(place)
            if not self.born.is_code(place[-1], true, theirs) or not self.born.is_code(place[-1], true, tried.get(place)):
                continue
            self.proxy.twin._pair(account, true, theirs)
            agreed[theirs] = true
            for upstream, copy in self._called.items():
                if upstream != self.tried_on and self.born.is_code(place[-1], true, other := said.get(upstream, {}).get(place)):
                    self.born.note_code(copy, true, other)

    async def _settle(self, real, request: Request, state, accounts: list[Own], what: str) -> str:
        """What the application has not made is not made in the trial copy either. Returns a remark if the copy has touched something of others only now: the application has done it too."""
        if self.trial is None:
            return ""
        failed, late = isinstance(real, httpx.HTTPError) or real.status_code >= 400, ""
        accounts, through = self._with_the_rights_of(request, state, accounts)
        if not failed and not what and not self.trial.trusted and (late := _said(self.trial.not_theirs(await asyncio.to_thread(self.trial.touched), accounts, request.url.path, through))):
            self.trial.was_late()
            if self.holds and self.proxy.moves_suspects and request.headers.get("sec-fetch-site", "") != "cross-site":
                state.diverted = True
        await asyncio.to_thread(self.trial.take_back if failed else self.trial.keep)
        return f"it changed what is not theirs, and that was seen too late: {late}" if late else ""

    def _final(self, request, state, answers: list, real: httpx.Response, twin: httpx.Response, agreed: dict) -> httpx.Response:
        """The twin's answer to a change both accepted, already in this visitor's terms. What has just
        been agreed on (an order number) is put in, and a renewed session token is the
        application's own, if it speaks of nobody else."""
        p, known = self.proxy, self.known(request, state)
        ours, theirs = (p.sessions.issued(r.headers.get_list("set-cookie"), r.content) for r in (twin, real))
        swap = {a: b for a, b in zip(ours, theirs, strict=False) if state.accounts and p.twin.speaks_only_of(known, b)}
        if swap:
            renewed = {"": dict.fromkeys(swap.values(), "")}
            for copy, upstream in self._copies.items():
                other = next((r for u, r in answers if u == upstream), None)
                if isinstance(other, httpx.Response) and other.status_code < 400:
                    given = p.sessions.issued(other.headers.get_list("set-cookie"), other.content)
                    renewed[copy] = {b: c for b, c in zip(theirs, given, strict=False) if b in swap.values()}
                    state.twin_tokens.setdefault(upstream, {}).update(renewed[copy])
            self.since.note_tokens(state.accounts[-1], renewed)

        def put(text: str) -> str:
            for a, b in swap.items():
                text = text.replace(a, b)
            return text
        content = twin.content
        if _json(twin) is not None:
            content = put(_swap(twin.text, list(agreed.items()))).encode()
        headers = [(k, put(v)) for k, v in twin.headers.multi_items() if k.lower() not in ("content-length", "content-encoding")]
        return letters.answer_with(twin.status_code, headers, content, twin.request)

    async def _paired(self, request, body, state) -> tuple[httpx.Response, str]:
        """The visitor sees the twin's page. The real one is read only to know what to say to the
        real application when they answer, and never shown."""
        answers: list = []
        if self.trial is not None:
            self.trial.draws = True
        _, twin = await self._everywhere(request, body, state, answers)
        if isinstance(twin, httpx.HTTPError):
            raise twin
        for upstream, other in answers:
            values = state.paired_values.setdefault(upstream, {})
            for name, invented, true in _differing(_json(twin), _json(other)):
                if isinstance(invented, str) and len(values) < _MOST_PAIRS:
                    values[invented] = true
                    state.paired_on[invented] = request.url.path, name
        return twin, ""

    def for_copy(self, state, upstream: str, path: str, body: bytes) -> tuple[str, bytes]:
        """A request in the terms of the copy this visitor reads from, as another copy must read it."""
        # the trial copy has the rows of the real application, with their numbers
        for invented, true in state.paired_paths.get(self.proxy.target_upstream if upstream == self.tried_on else upstream, {}).items():
            if path == invented or path.startswith(invented + "/"):
                path = true + path[len(invented):]
                break
        values = state.paired_values.get(upstream)
        if not values or not body:
            return path, body
        try:
            sent = nested.loads(body)
        except ValueError:
            return path, body

        def one(x):
            if isinstance(x, dict):
                return {k: one(v) for k, v in x.items()}
            if isinstance(x, list):
                return [one(v) for v in x]
            return values.get(x, x) if isinstance(x, str) else x
        changed = one(sent)
        return path, body if changed == sent else json.dumps(changed, ensure_ascii=False).encode()

    async def _sign_in(self, request, body, state, own: Own) -> tuple[httpx.Response, str]:
        """The visitor gets the application's own token; the twin's stays here."""
        p, upstreams = self.proxy, []
        request.state.adf_named = own           # the twin must be sent the invented name and password
        tried = None
        if self.trial is not None:
            tried, what = await self._try(request, body, state, [*state.accounts, own])
            if self.holds and what:
                return await self._held(request, body, state, what)
        real, twin = await self._everywhere(request, body, state, upstreams, tried=tried)
        too_late = await self._settle(real, request, state, [*state.accounts, own], "" if self.trial is None else what)
        if isinstance(real, httpx.HTTPError):
            return httpx.Response(502, content=b"upstream unavailable"), f"upstream error: {real}"
        if not self._signed_in(real):
            state.half_in = own
            return real, "the application wants more than the right password"
        if not any(own is a for a in state.accounts):
            state.accounts.append(own)
        self._let_in(state, own, p.sessions.issued(real.headers.get_list("set-cookie"), real.content), upstreams[1:])
        if isinstance(twin, httpx.HTTPError) or twin.status_code >= 400:
            return real, ("signed in on the application but not on the twin: "
                          + (f"{type(twin).__name__} {twin}" if isinstance(twin, httpx.HTTPError) else str(twin.status_code)))
        return real, too_late

    def _second_step(self, state, answers: list) -> None:
        """Somebody whose password was right, and whom the application asked for more, has now given it.
        That is the application's word, so it opens only the account whose password was proven here."""
        p, own = self.proxy, state.half_in
        true = p.sessions.issued(answers[0][1].headers.get_list("set-cookie"), answers[0][1].content)      # the application's
        if true and all(p.twin.speaks_only_of(own, t) and p.twin.is_about(own, t) for t in true):
            state.half_in = None
            state.accounts.append(own)
            self._let_in(state, own, true, answers[1:])

    async def _everywhere(self, request, body, state, answers: list | None = None, first: httpx.Response | None = None, tried: httpx.Response | None = None):
        """The same request to the application, the twin, and the decoy if that is a third copy.
        Returns the first two answers; `answers` gets (copy, answer) for all. `first`: what the
        application has already said. `tried`: and the copy on which changes are tried."""
        p = self.proxy

        async def said(answer: httpx.Response) -> httpx.Response:
            return answer
        copies = [self.upstream, *([p.decoy_upstream] if p.decoy_upstream != self.upstream else []), *([self.tried_on] if self.trial is not None else [])]
        real, *twins = await asyncio.gather(said(first) if first is not None else p._forward(request, body, p.target_upstream, state),
                                            *(said(tried) if tried is not None and u == self.tried_on else p._forward(request, body, u, state) for u in copies), return_exceptions=True)
        for x in (real, *twins):
            if isinstance(x, BaseException) and not isinstance(x, httpx.HTTPError):
                raise x
        if isinstance(twins[0], httpx.HTTPError):
            p._decoy_down_until = time.monotonic() + p._decoy_retry_seconds
        if answers is not None:
            answers += zip((p.target_upstream, *copies), (real, *twins), strict=True)
        return real, twins[0]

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
            for page, r in zip(pages[i:i + 10], got, strict=True):
                if isinstance(r, httpx.Response) and r.status_code == 200:
                    only = self._shows[page]
                    p.twin.notice_public(self._public[page], *([str(v) for n, v in _fields(r.text) if n in only] if only else [words_of(r)]))
