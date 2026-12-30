"""
Session identification for the proxy (spec §5.2 step 2).

The proxy groups requests into sessions using a cookie, falling back to a
client fingerprint when no cookie is carried (FR-02). The fingerprint matters
for the threat model: an attack tool that does not persist cookies would
otherwise get a fresh session per request and never accumulate a score, which
is precisely the evasion the accumulating meter exists to resist. So a
cookieless client is still tracked, by the stable parts of its request.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections import OrderedDict
from http.cookies import CookieError, SimpleCookie

from fastapi import Request
from fastapi.responses import Response


#: Application sessions remembered for linking. Oldest are dropped first.
_MAX_LINKED = 200_000

#: Single-page applications hand the session over as a signed token in a JSON answer
#: and get it back in the Authorization header, with no Set-Cookie at all.
_TOKEN = re.compile(rb"eyJ[\w-]+\.[\w-]+\.[\w-]+")


class SessionRegistry:
    """Maps a request to a detection session.

    `app_cookie` names the PROTECTED APPLICATION's own session cookie and turns on
    linking (`containment.link_sessions`). Without it a diverted visitor could delete
    `adf_sid`, keep the application's cookie, and be back on the real site still signed
    in: two cookies describe one session and only ours was being read. With it:

      * the application cookie decides. It is learned only from the `Set-Cookie` an
        upstream actually sent, so a client cannot invent a link;
      * an `adf_sid` this proxy never issued is treated as no cookie at all, instead of
        starting a clean session under whatever value the client made up.

    What it cannot do is recognise somebody who throws away BOTH cookies and signs in
    again. Nothing in the request says it is the same person, and linking by account
    name instead would divert the real owner of a stolen account."""

    def __init__(self, *, cookie_name: str = "adf_sid", fingerprint_fallback: bool = True,
                 app_cookie: str = "", token_fields: tuple[str, ...] = (), for_whom: str = "") -> None:
        self.cookie_name = cookie_name
        self.fingerprint_fallback = fingerprint_fallback
        self.app_cookie = app_cookie
        #: Fields of a JSON answer that hold a token which does not look like one (`session.app_token_fields`).
        self.token_fields = re.compile(rb'"(?:' + b"|".join(re.escape(f.encode()) for f in token_fields) + rb')"\s*:\s*"([\w.~+/=-]{16,})"') if token_fields else None
        #: The header in which a program that serves many people says for whom it asks: with that person's own session token (`session.for_whom_header`).
        #: Only the accounts named as assistants may do so. Whether a request comes from one is known to own view, which sets this (adf/proxy/ownview.py).
        #: If anybody could, whoever was caught would be somebody new with every value they think of.
        self.for_whom, self.is_assistant = for_whom, lambda request: False
        self._by_app: OrderedDict[str, str] = OrderedDict()
        self._issued: OrderedDict[str, None] = OrderedDict()
        # fingerprint -> synthetic session id, so a cookieless client keeps one
        # identity across requests
        self._by_fingerprint: dict[str, str] = {}
        self._store = None

    def restore(self, store) -> None:
        """Recognise the sessions an earlier run caught (adf/proxy/remember.py)."""
        self._store = store
        self._issued.update(dict.fromkeys(store.caught))

    def tokens_of(self, session_id: str) -> list[str]:
        return [token for token, sid in self._by_app.items() if sid == session_id]

    def carried(self, request: Request) -> list[str]:
        """The application's session tokens in a request."""
        return [t for t in (request.headers.get("authorization", "").partition(" ")[2].strip(),
                            request.cookies.get(self.app_cookie, "")) if t] if self.app_cookie else []

    def customer(self, request: Request) -> str:
        """The session token of the person an assistant asks for, or nothing."""
        said = request.headers.get(self.for_whom, "").rpartition(" ")[2].strip() if self.for_whom else ""
        return said if said and self.is_assistant(request) else ""

    def _known_by(self, request: Request) -> list[str]:
        """What a request is recognised by. An assistant is another visitor for everybody it asks for, or what one of them
        talks it into would be held against the next."""
        customer, own = self.customer(request), self.carried(request)
        return ["\0".join(("for", customer, *own))] if customer else own            # never the person's token alone, which is their own session

    def resolve(self, request: Request) -> tuple[str, str, bool]:
        """Return (session_id, fingerprint, is_new)."""
        fingerprint = self._fingerprint(request)

        tokens = self._known_by(request)
        if tokens:
            linked = next(filter(None, map(self._by_app.get, tokens)), None)
            if linked is None and self._store is not None:
                linked = next(filter(None, map(self._store.session_of, tokens)), None)
            if linked is not None:
                return linked, fingerprint, False
        if self.customer(request):              # not by its cookie, which is the same for everybody it serves
            sid = self._by_app[tokens[0]] = self._mint()
            if len(self._by_app) > _MAX_LINKED:
                self._by_app.popitem(last=False)
            return sid, fingerprint, True

        cookie = request.cookies.get(self.cookie_name)
        if cookie and (not self.app_cookie or cookie in self._issued):
            return cookie, fingerprint, False

        # No cookie. This is either a first contact by a cookie-capable client,
        # or a client that refuses cookies. We cannot tell yet, so we mint a
        # real session and hand out a cookie. A cookie-capable client carries
        # it on its next request and is thereafter distinct; a client that
        # ignores it keeps arriving cookieless and is re-linked by fingerprint
        # below, which is the anti-evasion path spec §5.2 wants (a tool that
        # drops cookies must not reset its score every request).
        #
        # LIMITATION, stated honestly: the fingerprint is coarse (UA + IP +
        # a couple of headers, §_fingerprint). Distinct cookie-refusing clients
        # that share all of those — e.g. several tools from one host — will be
        # grouped together. On real traffic IPs differ so this is rare; on
        # localhost it is worst-case. Cookie-capable clients are unaffected.
        if self.fingerprint_fallback:
            existing = self._by_fingerprint.get(fingerprint)
            if existing is not None:
                return existing, fingerprint, False
            sid = self._mint()
            self._by_fingerprint[fingerprint] = sid
            return sid, fingerprint, True

        return self._mint(), fingerprint, True

    def is_guest(self, request: Request) -> bool:
        """Did this request bring nothing that says who it is? If `resolve` knew it all the same, it was by its fingerprint."""
        cookie = request.cookies.get(self.cookie_name)
        return not (cookie and (not self.app_cookie or cookie in self._issued)) and not any(t in self._by_app for t in self._known_by(request))

    def another(self) -> str:
        """For a visitor who is only known by their browser: if they keep it, they are themselves from the next request on."""
        return self._mint()

    def renew(self, session_id: str, request: Request) -> str:
        """A new number for a visitor who was away for long. What they are signed in with goes with them."""
        sid = self._mint()
        for token in self._known_by(request):
            if self._by_app.get(token) == session_id:
                self._by_app[token] = sid
        return sid

    def _mint(self) -> str:
        sid = "sid-" + secrets.token_hex(12)
        if self.app_cookie:
            self._issued[sid] = None
            if len(self._issued) > _MAX_LINKED:
                self._issued.popitem(last=False)
        return sid

    def learn(self, session_id: str, set_cookie_headers: list[str], body: bytes = b"") -> list[str]:
        """Remember which application session an upstream just gave this visitor, and return it.
        Called for the target AND the decoy, which issues its own. `body` is the answer
        to a login-like request, for applications that put the token there."""
        if not self.app_cookie:
            return []
        tokens = self.issued(set_cookie_headers, body)
        for token in tokens:
            self._by_app.setdefault(token, session_id)
            if len(self._by_app) > _MAX_LINKED:
                self._by_app.popitem(last=False)
        return tokens

    def issued(self, set_cookie_headers: list[str], body: bytes = b"") -> list[str]:
        """The application's session tokens in an answer."""
        tokens = [token.decode("ascii") for token in _TOKEN.findall(body)]
        if self.token_fields is not None:
            tokens += [t.decode("ascii") for t in self.token_fields.findall(body) if not _TOKEN.fullmatch(t)]
        for header in set_cookie_headers:
            try:
                morsel = SimpleCookie(header).get(self.app_cookie)
            except CookieError:
                continue
            if morsel is not None and morsel.value:       # empty value = a logout
                tokens.append(morsel.value)
        return tokens

    def attach(self, response: Response, session_id: str) -> None:
        # Always set the cookie. A cookie-capable client will carry it and
        # diverge from anyone it briefly shared a fingerprint with; a client
        # that refuses it falls back to fingerprint grouping in `resolve`.
        response.set_cookie(self.cookie_name, session_id, httponly=True, samesite="lax", path="/")

    @staticmethod
    def _fingerprint(request: Request) -> str:
        """A stable-ish identity from headers a tool tends to keep constant.

        Deliberately coarse. It is not meant to be unforgeable — an attacker who
        rotates every header defeats it — only to stop the trivial evasion of
        dropping cookies. The remote address anchors it so unrelated clients do
        not collide.
        """
        parts = [
            request.client.host if request.client else "",
            request.headers.get("user-agent", ""),
            request.headers.get("accept-language", ""),
            request.headers.get("accept-encoding", ""),
        ]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:24]
