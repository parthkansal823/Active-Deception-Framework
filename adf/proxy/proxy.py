"""
The reverse proxy (spec §5, FR-01, NFR-04, NFR-10).

Every request passes through here before reaching anything real. This is the
one component that sees the whole pipeline, and the architecture is built
around it for three reasons spec §5.3 spells out:

  * the target application never needs to know the security system exists, so
    it can be swapped without touching detection code (NFR-10);
  * turning scoring/bait off (via `mode`) converts the system into an ordinary
    passive classifier — the same code path serves the contribution and every
    baseline (§5.3, FR-12);
  * it is a single point of failure, so it MUST fail open: if any detection
    component raises, the request is still forwarded to the real application
    rather than dropped (NFR-04). The security layer must never be able to
    take the site down.

WHAT THIS FILE DOES TODAY (Phase 3)
-----------------------------------
Forwards to the target, scores each request with the dual meter, applies the
cost-weighted policy, and logs the full record. In `b2_passive` that is the
entire behaviour and it is baseline B2. Bait injection (Phase 4) and decoy
routing (Phase 5) are left as explicit, empty hooks — `_maybe_inject_bait`
and `_route_upstream` — so those phases extend rather than rewrite this.

The proxy holds per-session state (the streaming feature extractor and the
running scores) in memory. A single worker keeps that state coherent and the
corpus reproducible, which is why the app is meant to run unreplicated.
"""

from __future__ import annotations

import asyncio
import base64
import http
import json
import re
import sqlite3
import sys
import time
import traceback
import urllib.parse
from dataclasses import dataclass, field, replace
from http.cookiejar import CookieJar, DefaultCookiePolicy
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import Response
from starlette.routing import BaseRoute, Match

from adf import bodies, nested
from adf.addresses import at_the_door, leads_elsewhere, methods_of
from adf.config import system
from adf.features import SessionFeatureExtractor
from adf.features.taught import Taught
from adf.logstore import LogStore, default_log_path
from adf.meter import DualMeter
from adf.policy.engine import DecisionPolicy, _logit, _sigmoid
from adf.schema import Record, ReasonItem, PROVENANCE_HEADER
from adf.decoy.credential import is_honey_login, planted_credential
from adf.decoy.twin import Own, _fields, words_of
from adf.proxy import bystander, etag, letters, multipart
from adf.proxy.alerts import Alerter, message
from adf.proxy.clock import Clock
from adf.proxy.containment import divert_is_certain
from adf.proxy.dialect import Dialect
from adf.proxy.ownview import OwnView
from adf.proxy.remember import CaughtStore
from adf.proxy.session import SessionRegistry

# Hop-by-hop headers must not be forwarded verbatim (RFC 7230 §6.1); doing so
# corrupts the proxied response.
_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "content-length", "content-encoding",
}

# Headers only this proxy may set on the hop to the decoy. The decoy trusts them,
# so a copy sent by the CLIENT is dropped: forwarding it let a diverted visitor
# log themselves into the decoy (303 -> 200 on /directory), which the real site
# would never do. The generators' provenance header is deliberately not listed.
#: Why a visitor was not moved although this request was answered by the decoy. `adf/protect/breach.py` reads it.
BY_LINK = "a link from another site"
_INTERNAL_HEADERS = {"x-adf-authenticated", "x-adf-observed"}

# Form fields whose VALUES never reach the log. Same set as target_app.main, whose
# own log was already redacted; this one was not (docs/DECISIONS.md, 2026-12-28).
_REDACTED_BODY_FIELDS = {"password", "passwd", "pwd", "otp", "code", "token", "secret"}


def _encoded(text: str, charset: str | None) -> bytes:
    """In the alphabet the application says the page is in, if that has all the letters."""
    try:
        return text.encode(charset or "utf-8")
    except (LookupError, UnicodeEncodeError):
        return text.encode("utf-8")


def _raw_path(request: Request) -> str:
    """The path as it was sent. `request.url.path` is decoded: sent on like that, a %23 in it became
    a # and the application saw only what stood before it (found 2026-12-29 with a coupon code)."""
    raw = request.scope.get("raw_path") or request.url.path.encode()
    return urllib.parse.quote(raw.split(b"?")[0], safe="%/:@!$&'()*+,;=~-._[]|^{}`\\\"<>")


def _redact_json(value):
    if isinstance(value, dict):
        # An empty field hides nothing. Homebox sends `"token": ""` with everybody who joins without an invitation, and on a copy a drawn token was no valid one (2026-12-31).
        return {k: "[REDACTED]" if (k.lower() in _REDACTED_BODY_FIELDS or "password" in k.lower()) and v not in ("", None)
                else _redact_json(v) for k, v in value.items()}
    return [_redact_json(v) for v in value] if isinstance(value, list) else value


def _claims(authorization: str) -> str:
    """What a signed token says, without the signature: whose it was can be read later, and nobody can sign in with it."""
    parts = (authorization.split() or [""])[-1].split(".")
    try:
        said = nested.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))) if len(parts) == 3 else None
    except ValueError:
        return ""
    return json.dumps(_redact_json(said), ensure_ascii=False)[:2000] if isinstance(said, dict) else ""


def _redact_form_secrets(body: str, content_type: str) -> str:
    """Drop credential values from a form or JSON body, keeping the field names."""
    if body and "json" in content_type:
        try:
            sent = nested.loads(body)
        except ValueError:
            return body
        kept = _redact_json(sent)
        return body if kept == sent else json.dumps(kept, ensure_ascii=False)
    if not body or "application/x-www-form-urlencoded" not in content_type:
        return body
    try:
        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
    except ValueError:
        return ""
    if not any(k.lower() in _REDACTED_BODY_FIELDS for k, _ in pairs):
        return body          # nothing secret: keep the exact bytes that were sent
    return urllib.parse.urlencode(
        [(k, "[REDACTED]" if v and k.lower() in _REDACTED_BODY_FIELDS else v) for k, v in pairs])


@dataclass
class SessionState:
    """Per-session detection state. Scores accumulate; they do not reset each
    request (spec §5.2, §6.4)."""

    extractor: SessionFeatureExtractor = field(default_factory=SessionFeatureExtractor)
    automation: float = 0.0
    malice: float = 0.0
    request_index: int = 0
    diverted: bool = False          # once true, the session lives in the decoy (Phase 5)
    authenticated: bool = False     # did the session authenticate on the TARGET before diverting?

    #: Extra malice evidence, in log-odds, accumulated from bait bites. A bite
    #: is manufactured evidence (spec §5.2); its weight is the bait's calibrated
    #: likelihood ratio, added here and folded into the malice logit so the
    #: score "jumps sharply" on a bite -- derived, not a hand-set constant.
    bite_logodds: float = 0.0

    #: How many times each bait has been shown to this session WITHOUT a bite.
    #: Feeds the EVSI decay so the policy stops paying full price to re-ask a
    #: question the session has already declined to answer -- without this, a
    #: bait-aware adversary is baited forever instead of diverted (spec §18).
    bait_exposures: dict = field(default_factory=dict)

    #: Scores as they stood BEFORE this request's update. FR-11 requires the
    #: record to carry both, because "the score moved from 0.26 to 0.96 on this
    #: request" is what makes a decision auditable after the fact; the after
    #: value alone does not show what the request itself contributed.
    prev_automation: float = 0.0
    prev_malice: float = 0.0

    #: What this session was actually SHOWN on the real target before it was
    #: diverted, keyed by "METHOD path?query" -> (status, content_type, body, etag).
    #: After a divert, a re-read of one of these paths is replayed from here
    #: rather than answered by the decoy's independent world, which closes the
    #: cross-boundary tell in docs/LIMITATIONS.md §7. It only ever echoes bytes
    #: this same session already received, so it exposes nothing new (NFR-06).
    observed_target: dict = field(default_factory=dict)

    #: The FACTS behind those pages, per entity: {"user": {id: {...}}, ...}.
    #: Page replay above fixes a re-read of the same path; this fixes the
    #: second-order tell where an aggregate (the directory, the dashboard) under
    #: a DIFFERENT path re-lists an entity the attacker already saw. The proxy
    #: hands these to the decoy on each diverted request and the decoy overlays
    #: them, so every surface agrees for seen ids (docs/LIMITATIONS.md §7).
    observed_entities: dict = field(default_factory=lambda: {"user": {}, "record": {}})

    #: Real private values this session already knows, when the decoy is a twin of the
    #: application (adf/decoy/twin.py). They stay true after the move.
    seen_values: set = field(default_factory=set)

    #: What this visitor typed that the twin must not be told.
    own: Own = field(default_factory=Own)
    #: With containment.own_view (adf/proxy/ownview.py): what each account they proved to be may see of
    #: itself, and for each copy the application's session tokens -> its own.
    accounts: list = field(default_factory=list)
    served: Own | None = None           # the person an assistant asks for (session.for_whom_header)
    half_in: Own | None = None          # their password was right, and the application asked for more
    twin_tokens: dict = field(default_factory=dict)
    #: Accounts this visitor has made here, signed in or not (adf/proxy/trial.py)
    made: list = field(default_factory=list)
    #: What the copies drew or counted differently, for every copy but the one the visitor reads from:
    #: the value the visitor knows -> the one of that copy. And where each was read: (page, field).
    paired_paths: dict = field(default_factory=dict)
    paired_values: dict = field(default_factory=dict)
    paired_on: dict = field(default_factory=dict)

    #: Has the capture been written down and announced (adf/proxy/remember.py, alerts.py)?
    announced: bool = False
    #: When it asked last, and how many links of others it was forgiven (adf/proxy/bystander.py).
    last_seen: float = 0.0
    forgiven: int = 0


class Proxy:
    """Holds the wiring. Kept as a class so tests can construct one with a
    stub meter and a temporary log rather than the process-wide singletons."""

    def _upstream_for(self, port_key: str, default_port: int) -> str:
        """Build an upstream URL from the configured bind host and port."""
        host = self.cfg.get("network.bind_host", "127.0.0.1")
        port = self.cfg.get(f"network.{port_key}", default_port)
        return f"http://{host}:{port}"

    def __init__(
        self,
        *,
        meter: DualMeter | None = None,
        policy: DecisionPolicy | None = None,
        target_upstream: str | None = None,
        decoy_upstream: str | None = None,
        log: LogStore | None = None,
    ) -> None:
        self.cfg = system()
        self.mode = self.cfg.mode
        self.scoring_enabled = self.cfg.scoring_enabled
        self.fail_open = bool(self.cfg.get("proxy.fail_open", True))
        self.timeout = float(self.cfg.get("proxy.upstream_timeout_seconds", 10.0))

        # Circuit breaker on the decoy. Falling back to the target when the
        # decoy is down keeps the CONTENT honest, but retrying a dead port on
        # every request costs a connect timeout each time -- measured at ~2.0s
        # against ~0.03s before the divert. A 75x slowdown that begins at the
        # exact request the attacker was caught on is a timing tell, which is
        # the same leak in a different channel. So once the decoy has failed,
        # skip it for a cooldown and answer at normal speed.
        self._decoy_retry_seconds = float(self.cfg.get("proxy.decoy_retry_seconds", 5.0))
        self._decoy_down_until = 0.0

        # Bounds on the per-session pre-divert view cache (see SessionState).
        # `replay_pre_divert_views` gates the whole mechanism; turning it off
        # restores the old behaviour (the decoy answers re-reads too), which is
        # how tools/boundary_consistency.py demonstrates the tell it closes.
        self._replay_enabled = bool(self.cfg.get("proxy.replay_pre_divert_views", True))
        self._replay_cache_max = int(self.cfg.get("proxy.replay_cache_max_entries", 500))
        self._replay_cache_max_bytes = int(self.cfg.get("proxy.replay_cache_max_bytes", 262144))

        # B1: the rule-based WAF baseline (spec §10.1). Present only in b1_rules
        # mode; in every other mode this stays None so the arm cannot leak.
        self.rules_waf = None
        if self.cfg.rules_enabled:
            from adf.proxy.rules import RuleWAF
            self.rules_waf = RuleWAF()

        # Upstreams follow the configured PORTS unless an upstream is set explicitly.
        #
        # These used to be independent literals, which made a whole class of runs
        # silently wrong: overriding `network.target_port` to isolate a concurrent
        # evaluation moved the target to a new port while the proxy kept forwarding
        # to 8001. If nothing was listening there the proxy simply never answered
        # and the run reported "proxy did not come up"; worse, if ANOTHER run's
        # target happened to be on 8001, the isolated proxy forwarded to it and the
        # run produced plausible numbers measured against the wrong application.
        # Deriving the default from the port makes the two impossible to disagree.
        self.target_upstream = (target_upstream
                                or self.cfg.get("network.target_upstream")
                                or self._upstream_for("target_port", 8001))
        self.decoy_upstream = (decoy_upstream
                               or self.cfg.get("network.decoy_upstream")
                               or self._upstream_for("decoy_port", 8002))

        self.meter = meter
        self.policy = policy
        self.sessions = SessionRegistry(
            cookie_name=self.cfg.get("session.cookie_name", "adf_sid"),
            fingerprint_fallback=bool(self.cfg.get("session.fingerprint_fallback", True)),
            app_cookie=(str(self.cfg.get("session.app_cookie_name", "portal_sid"))
                        if self._containment("link_sessions") else ""),
            token_fields=tuple(filter(None, (f.strip() for f in str(self.cfg.get("session.app_token_fields", "") or "").split(",")))),
            for_whom=str(self.cfg.get("session.for_whom_header", "") or "").lower() if self._containment("own_view") else "",
        )
        # Containment (adf/proxy/containment.py). All off by default: the published
        # results were produced with the forward-first behaviour.
        self.score_before_forward = self._containment("score_before_forward")
        self.withhold_response = self._containment("withhold_response")
        self.link_sessions = self._containment("link_sessions")
        self.live_decoy = self.cfg.decoy_enabled and bool(self.cfg.get("decoy.live_sql", False))
        # The comparison arm: refuse a caught session instead of moving it. A refusal has
        # nothing to keep consistent, so the replay of earlier pages goes too.
        self.block = self._containment("block")
        if self.block:
            self.live_decoy = self._replay_enabled = False
        self.dialect = Dialect(str(self.cfg.get("application.login_path", "") or ""),
                               str(self.cfg.get("application.username_field", "username")),
                               str(self.cfg.get("application.object_path", "") or ""),
                               bool(self.cfg.get("application.names_with_apostrophe", False)),
                               bool(self.cfg.get("application.within_fitted", False)),
                               self.cfg.get("application.meter", "first") in ("second", "taught"),
                               Taught.load(self.cfg.get("application.taught", "")) if self.cfg.get("application.meter", "first") == "taught" else None,
                               dead_links=bool(self.cfg.get("application.dead_links", False)), every_field=bool(self.cfg.get("application.every_field", False)),
                               answered_numbers=bool(self.cfg.get("application.answered_numbers", False)), sql_anywhere=bool(self.cfg.get("application.sql_anywhere", False)),
                               same_address=bool(self.cfg.get("application.same_address", False)), same_tail=bool(self.cfg.get("application.same_tail", False)))
        #: `grow` writes a new file every night (adf/protect/grow.py). Off by default.
        self.taught_again = float(self.cfg.get("application.taught_again_seconds", 0)) if self.dialect.taught and meter is not None else 0.0
        self._looked, self._taught_at = time.monotonic(), Path(str(self.cfg.get("application.taught", ""))).stat().st_mtime_ns if self.taught_again else 0
        self.twin = None
        twin_dir = str(self.cfg.get("decoy.twin_dir", "") or "")
        if self.cfg.decoy_enabled and twin_dir:
            from adf.decoy.twin import load_overlay
            if not self.link_sessions:
                # Both copies accept each other's tokens. Without linking, a token won in
                # the decoy opens the real site, so refuse to start (issued_by_twin).
                raise ValueError("decoy.twin_dir needs containment.link_sessions: true")
            self.twin = load_overlay(Path(twin_dir), seed=self.cfg.seed)
        # What a review found (adf/proxy/bystander.py). Off by default like the rest.
        self.forgives_links = self._containment("forgive_links") and self.withhold_response and self._containment("closed_without_decoy")
        #: The application's own cookie stays what it was when a visitor is moved. A twin's is translated anyway.
        self.kept_cookie = str(self.cfg.get("session.app_cookie_name", "") or "") if self._containment("keep_app_cookie") else ""
        self.most_baits = int(self.cfg.get("bait.max_baits_per_session", 3)) if self.cfg.get("bait.enforce_limit", False) else 0
        #: With own view a session holds what this visitor may see of themselves, and is not forgotten.
        self.idle = float(self.cfg.get("session.idle_timeout_seconds", 1800)) if self.cfg.get("session.enforce_idle", False) and not self._containment("own_view") else 0.0
        self._swept = time.monotonic()
        #: Somebody who belongs in the decoy is never shown the real application, also not while the decoy does not answer (adf/proxy/containment.py).
        self.closed = self._containment("closed_without_decoy")
        #: An answer leaves when the page is due, whoever gave it (adf/proxy/clock.py).
        self.clock = Clock(share=float(self.cfg.get("containment.clock_share", 0.9)), most_ms=float(self.cfg.get("containment.clock_most_ms", 40))) if self._containment("one_clock") else None
        self.own_view = None
        #: With own view nobody has to be moved to keep the data safe, and somebody moved by mistake
        #: loses what they write. False: the meter's verdict is only logged. A secret from the decoy still moves.
        self.moves_suspects = not self._containment("own_view") or self._containment("own_view_moves_suspects")
        if self._containment("own_view"):
            if self.twin is None or self.block:
                raise ValueError("containment.own_view needs decoy.twin_dir, and excludes containment.block")
            self.own_view = OwnView(self, lambda name, default: self.cfg.get(f"decoy.{name}", default))
        #: Holes that practice has found are closed here, without any copy of the site (adf/proxy/locks.py). Off by default.
        self.locks = None
        if file := str(self.cfg.get("application.locks", "") or ""):
            if self.twin is not None:
                raise ValueError("application.locks is for a site served without copies. With own view nobody is shown what is others', and with decoy.try_changes nobody changes it")
            from adf.decoy.twin import Plan
            from adf.proxy.locks import Locks
            self.locks = Locks(file, str(self.cfg.get("application.locks_database", "") or ""), Plan.load(Path(str(self.cfg.get("application.locks_plan", "")))),
                               application=self.target_upstream, login=(self.dialect.login_path, self.dialect.username_field), cookie=str(self.cfg.get("session.app_cookie_name", "") or ""), staff=str(self.cfg.get("decoy.staff_words", "") or ""),
                               members=str(self.cfg.get("decoy.member_rows", "") or ""), key_fields=str(self.cfg.get("decoy.key_fields", "") or ""))
        self._state: dict[str, SessionState] = {}
        # Both off by default: who was caught survives a restart, and somebody is told.
        self.store = None
        if self._containment("remember_file"):
            self.store = CaughtStore(str(self.cfg.get("containment.remember_file")),
                                     float(self.cfg.get("containment.remember_days", 30)))
            self.sessions.restore(self.store)
        webhook = str(self.cfg.get("alerts.webhook", "") or "")
        self.alerter = Alerter(webhook, float(self.cfg.get("alerts.timeout_seconds", 3.0))) if webhook else None
        self.log = log or LogStore(default_log_path("proxy", self.cfg.log_dir))
        self._client = self.new_client()

        #: Comment baits that may travel in a JSON answer. Named one by one: a bait the policy
        #: counts on but may not show would move the line at which it diverts.
        self.json_notes = frozenset(x.strip() for x in str(self.cfg.get("bait.json_notes", "") or "").split(",") if x.strip())
        # The bait engine is only wired in when the mode allows bait (b4_full);
        # in every baseline it stays None, so the proxy is provably bait-free
        # there rather than relying on the policy alone (spec §10.1).
        self.bait_engine = None
        if self.cfg.bait_enabled:
            from adf.bait.engine import BaitEngine
            self.bait_engine = BaitEngine(
                seed=self.cfg.seed,
                require_certificate=bool(self.cfg.get("bait.require_invisibility_certificate", True)),
                certificates=str(self.cfg.get("bait.certificates", "") or "") or None,
                json_notes=self.json_notes,
            )

    def new_client(self, transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
        """The one connection pool every visitor shares -- which must therefore never
        keep a cookie. httpx clients do by default: the application's `portal_sid` for
        whoever was served last was replayed on the next request that arrived without a
        cookie, so a brand-new visitor was handed that person's signed-in session."""
        no_cookies = CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))
        return httpx.AsyncClient(timeout=self.timeout, transport=transport, cookies=no_cookies)

    def _containment(self, name: str) -> bool:
        """A containment switch. Meaningless without a decoy to contain into."""
        return self.cfg.decoy_enabled and bool(self.cfg.get(f"containment.{name}", False))

    async def aclose(self) -> None:
        await self._client.aclose()
        if self.alerter is not None:
            await self.alerter.aclose()
        if self.store is not None:
            self.store.close()

    def _taught_again(self) -> None:
        """`python -m adf.protect grow` has written what it learnt last night. A file that cannot be read changes nothing."""
        self._looked = time.monotonic()
        path = Path(str(self.cfg.get("application.taught", "")))
        try:
            if (now := path.stat().st_mtime_ns) == self._taught_at:
                return
            self._taught_at = now
            meter, taught = DualMeter.load(path), Taught.load(path)
        except (OSError, ValueError, KeyError, TypeError) as e:
            print(f"{path} cannot be read ({type(e).__name__}), so the detector stays as it was.", file=sys.stderr, flush=True)
            return
        self.meter, self.dialect = meter, replace(self.dialect, taught=taught)

    def _state_of(self, session_id: str) -> SessionState:
        if self.taught_again and time.monotonic() - self._looked >= self.taught_again:
            self._taught_again()
        state = self._state.get(session_id)
        if state is None:
            state = self._state[session_id] = SessionState(extractor=self.dialect.extractor())
            if self.store is not None and session_id in self.store.caught:      # by an earlier run
                state.diverted = state.announced = True
                state.authenticated = self.store.caught[session_id]
        return state

    def _learn(self, session_id: str, state: SessionState, request: Request, response: httpx.Response) -> None:
        """Which of the application's sessions this visitor has just been given."""
        learned = self.sessions.learn(session_id, response.headers.get_list("set-cookie"),
                                      response.content if request.method == "POST" else b"")
        if learned and self.store is not None and state.announced:
            try:
                self.store.link(session_id, learned)        # a login inside the decoy
            except sqlite3.Error:
                if not self.fail_open:
                    raise

    async def _replayed(self, request: Request, body: bytes, state: SessionState,
                        cached: tuple[int, str, bytes, str]) -> httpx.Response:
        """A page from before the capture, at the pace and with the headers of the decoy.

        Answered from memory alone it came back three times as fast as any page of the site and
        without the application's own headers, so one request told a caught visitor that they
        were caught (tools/timing_equivalence.py, 2026-12-29). So the decoy is asked as for any
        other page, and only its body and status are replaced."""
        status, ctype, content, tag = cached
        kept = {"content-type": ctype, "etag": tag}
        headers = [(k, v) for k, v in kept.items() if v]        # if the decoy does not answer
        if time.monotonic() >= self._decoy_down_until:
            try:
                answer = await self._forward(request, body, self.decoy_upstream, state)
                names = {k.lower() for k in answer.headers}
                headers = [(k, kept.get(k.lower()) or v) for k, v in answer.headers.multi_items()
                           if k.lower() not in ("content-length", "content-encoding", "transfer-encoding")]
                headers += [(k, v) for k, v in kept.items() if v and k not in names]
            except httpx.HTTPError:
                self._decoy_down_until = time.monotonic() + self._decoy_retry_seconds
        return letters.answer_with(status, headers, content)

    def _announce(self, request: Request, state: SessionState, session_id: str, decision) -> str:
        """Once per caught session: write it down and tell somebody. The answer is ready by now,
        so a full disk must not cost the visitor anything (NFR-04). Returns what went wrong, for
        the log: a capture nobody hears about must at least be findable."""
        if not state.diverted or state.announced or (self.store is None and self.alerter is None):
            return ""
        state.announced = True
        try:
            if self.store is not None:
                self.store.add(session_id, state.authenticated, self.sessions.tokens_of(session_id))
            if self.alerter is not None:
                self.alerter.send(message(session_id=session_id, request=request, decision=decision,
                                          requests_so_far=request.state.adf_request_index + 1,
                                          signed_in=state.authenticated, refused=self.block))
        except Exception as exc:
            if not self.fail_open:
                raise
            return f"capture not remembered or announced: {type(exc).__name__}: {exc}"
        return ""

    # -- the request path (spec §5.2) -------------------------------------

    async def handle(self, request: Request) -> Response:
        began = time.perf_counter()
        try:
            response = await self._answer(request)
        except Exception as exc:
            response = self._stumbled(request, exc, began)
        if self.clock is not None:
            await self.clock.hold(self.clock.kind(request.method, request.url.path), began)
        return response

    def _stumbled(self, request: Request, exc: Exception, began: float) -> Response:
        """Something in here broke, not in the application, which may have done what it was asked. The visitor gets nothing of its answer, and the request is written down all the same: one byte
        that is no UTF-8 in a password had been enough to change something and stand in no log, where `breach` and `judge` look for it (docs/DECISIONS.md, 2027-01-01)."""
        who = getattr(request.state, "adf_who", None)
        if who is None or getattr(request.state, "adf_logged", False):          # nobody has asked yet (the visitor hung up), or it is written down
            raise exc
        traceback.print_exception(exc)
        session_id, fingerprint, body = who
        note = f"the proxy stumbled: {type(exc).__name__}"
        for kept, more in ((body, ""), (b"", ", and its body cannot be written down")):
            try:
                self._log(request, kept, getattr(request.state, "adf_answer", None), self._state_of(session_id), session_id, fingerprint, decision=None, fail_open=False,
                          elapsed_ms=(time.perf_counter() - began) * 1000.0, note=note + more)
                break
            except Exception as again:
                traceback.print_exception(again)
        response = Response(content=b"Internal Server Error", status_code=500, media_type="text/plain")
        self.sessions.attach(response, session_id)
        return response

    def _after_a_pause(self, session_id: str, is_new: bool, request: Request) -> str:
        """Whoever was away for `session.idle_timeout_seconds` starts anew. Nobody who is caught or suspected does: waiting must not wash anybody clean."""
        now = time.monotonic()
        clean = lambda s: not s.diverted and s.malice < 0.5 and s.bite_logodds <= 0
        if now - self._swept > 60:              # or the memory only grows
            self._swept = now
            for sid in [k for k, s in self._state.items() if now - s.last_seen > self.idle and clean(s)]:
                del self._state[sid]
        known = self._state.get(session_id)
        if not is_new and (known is None or now - known.last_seen > self.idle) and clean(self._state_of(session_id)):
            self._state.pop(session_id, None)
            session_id = self.sessions.renew(session_id, request)
        self._state_of(session_id).last_seen = now
        return session_id

    @staticmethod
    def _in_the_usual_way(request: Request, body: bytes) -> bytes:
        """What is packed, in another alphabet or written in an odd way is written anew, for everybody who reads it from here on and for the application (adf/bodies.py)."""
        request.state.adf_body_was, request.state.adf_body_refused = "", 0
        try:
            headers, body, did = bodies.at_the_door(request.scope["headers"], body)
        except bodies.Refused as e:
            request.state.adf_body_was, request.state.adf_body_refused = str(e), e.status
            return b""
        if did:
            request.state.adf_body_was = "the body was " + ", ".join(did)
            request.scope["headers"] = headers
            if hasattr(request, "_headers"):
                del request._headers
        return body

    async def _answer(self, request: Request) -> Response:
        started = time.perf_counter()
        body = self._in_the_usual_way(request, await request.body())
        session_id, fingerprint, is_new = self.sessions.resolve(request)
        if self.idle:
            session_id = self._after_a_pause(session_id, is_new, request)
        request.state.adf_who = (session_id, fingerprint, body)
        state = self._state_of(session_id)
        if self.sessions.fingerprint_fallback and not is_new and self.sessions.is_guest(request):
            apart = bystander.stranger(state)
            try:
                return await self._answer_as(request, body, started, session_id, fingerprint, apart, cookie=self.sessions.another())
            finally:
                bystander.judged_as(state, apart)
        if self.forgives_links and not state.diverted and state.forgiven < bystander.FORGIVEN and bystander.came_by_link(request):
            trial = bystander.rehearsal(state)
            trial.announced = True              # nobody is caught by this
            response = await self._answer_as(request, body, started, session_id, fingerprint, trial, note=BY_LINK)
            if trial.diverted:
                state.forgiven, state.request_index = state.forgiven + 1, trial.request_index
            else:
                trial.announced = state.announced
                vars(state).update(vars(trial))
            return response
        return await self._answer_as(request, body, started, session_id, fingerprint, state)

    async def _answer_as(self, request: Request, body: bytes, started: float, session_id: str, fingerprint: str, state: SessionState,
                         *, cookie: str = "", note: str = "") -> Response:
        """`cookie`: the number to hand out, if it is not that of the session this request is judged with."""
        cookie = cookie or session_id
        # Fixed on arrival, not read back when logging: a browser sends requests in
        # parallel, and by then the shared counter belongs to a later one.
        request.state.adf_request_index = state.request_index
        state.request_index += 1
        # Reset per-request scratch so stale values from the previous request
        # cannot be logged against this one if scoring is skipped (b0 mode, or
        # a fail-open fault).
        state._last_bait = None      # type: ignore[attr-defined]
        state._last_bite = None      # type: ignore[attr-defined]
        state._last_vector = None    # type: ignore[attr-defined]

        status = getattr(request.state, "adf_body_refused", 0)
        if status or nested.too_deep(body):
            # Neither the detector nor own view can follow it, and what is not judged must not be answered.
            self._log(request, b"", None, state, session_id, fingerprint, decision=None, fail_open=False, elapsed_ms=(time.perf_counter() - started) * 1000.0,
                      note="refused: " + (request.state.adf_body_was if status else f"JSON nested deeper than {nested.MOST}"))
            refused = Response(content=http.HTTPStatus(status or 400).phrase.encode(), status_code=status or 400, media_type="text/plain")
            self.sessions.attach(refused, cookie)
            return refused

        if self.own_view is not None:
            await self.own_view.recognise(request, body, state)
        contained = self._contain_early(request, body, state, session_id)
        if contained:
            state.diverted = True

        # Forward FIRST. Detection must never delay or block the response path
        # in a way that could fail closed; scoring happens around the forward
        # and, if it raises, we have already served the user (NFR-04).
        upstream = self._route_upstream(state)
        decoy_fallback = False
        # A decoy for everybody: the twin answers this visitor too, though nobody suspects them.
        own_view = self.own_view if not state.diverted else None
        if own_view is not None:
            upstream = self.decoy_upstream
        aside = ""
        if self.locks is not None and upstream == self.target_upstream:
            request.state.adf_instead, aside = await asyncio.to_thread(self.locks.instead, request.method, request.url.path, request.url.query, body, request.headers.get("content-type", ""),
                                                                       *self.locks.brought(request.headers, request.cookies, request.url.query),
                                                                       meant=methods_of(request.method, request.headers, request.url.query, body))
            if self.locks.never_given(self.locks.brought(request.headers, request.cookies, "")[0]):
                request.state.adf_forged, aside = True, "; ".join(filter(None, (aside, "locked: a token that this site has given to nobody")))

        # Cross-divert-boundary consistency (docs/LIMITATIONS.md §7). A diverted
        # session re-reading a path it already saw on the real target gets the
        # SAME view back, not the decoy's independent world -- otherwise the same
        # id returns different data after the divert, a tell the decoy's own
        # self-consistency cannot cover. Replaying bytes this session already
        # received exposes nothing new (NFR-06); genuinely new probes still fall
        # through to the decoy below. GET only, so credential POSTs still reach
        # the decoy and are captured.
        if (self._replay_enabled and state.diverted and self.cfg.decoy_enabled
                and request.method == "GET"):
            cached = state.observed_target.get(self._replay_key(request))
            if cached is not None:
                synthetic = await self._replayed(request, body, state, cached)
                self._learn(cookie, state, request, synthetic)
                resp = self._build_response(synthetic)
                self.sessions.attach(resp, cookie)
                # Scored like any other request: the one that caused the divert can itself be
                # a re-read, and leaving the rest out made them faster than a normal page.
                decision, failed = self._decide(request, body, synthetic, state, session_id, contained)
                unheard = self._announce(request, state, session_id, decision)
                elapsed = (time.perf_counter() - started) * 1000.0
                self._log(request, body, synthetic, state, session_id, fingerprint,
                          decision=decision, elapsed_ms=elapsed, fail_open=failed,
                          note="; ".join(x for x in (
                              contained, note, "replayed pre-divert view (decoy consistency)", unheard) if x))
                return self._unless_known(request, resp)

        silent = upstream == self.decoy_upstream and time.monotonic() < self._decoy_down_until
        if silent and self.fail_open and not self.closed:
            # Known-down: go straight to the target, at target speed.
            upstream = self.target_upstream
            decoy_fallback = True
        try:
            if own_view is not None and not decoy_fallback:
                upstream_response, aside = await own_view.answer(request, body, state)
                if not aside and getattr(request.state, "adf_real_value_in_twin", False):
                    aside = "a real value in the twin's answer: typed by somebody, or kept outside the database (decoy.outside_pages)"
            else:
                upstream_response = await (self.own_view.answer_moved(request, body, state) if self.own_view is not None and state.diverted
                                           and not decoy_fallback else self._forward(request, body, upstream, state))
        except httpx.HTTPError as exc:
            # A DIVERTED session whose decoy is unreachable must never be served
            # an error. The site failing at the exact request the attacker was
            # caught on is the loudest tell this system can emit -- and it is
            # strictly worse than passive, which would simply have served the
            # real application. So fall back to the target: the attacker sees an
            # ordinary working site and learns nothing, and the log says plainly
            # that the deception was degraded.
            #
            # This is not hypothetical. In the one manual pentest on record
            # (manual-testing/) the decoy was not running, and every request
            # after the divert returned 502 for 30 seconds. 99 seeds x 3 arms
            # never found it, because the evaluation harness starts the decoy
            # itself -- only a human following the README hit it.
            #
            # With containment.closed_without_decoy they do get an error. The fallback assumed that
            # an outage is an accident, and a slow injection makes one (containment.py).
            upstream_response = None
            closed = self.closed and upstream == self.decoy_upstream
            if closed and not silent:
                self._decoy_down_until = time.monotonic() + self._decoy_retry_seconds
            elif not closed and upstream == self.decoy_upstream and self.fail_open:
                self._decoy_down_until = time.monotonic() + self._decoy_retry_seconds
                try:
                    upstream_response = await self._forward(
                        request, body, self.target_upstream, state)
                    decoy_fallback = True
                except httpx.HTTPError:
                    upstream_response = None
            if upstream_response is None:
                # Upstream failed and there is nowhere to fall back to. Surface
                # a 502 but still log it so the corpus is complete.
                elapsed = (time.perf_counter() - started) * 1000.0
                self._log(request, body, None, state, session_id, fingerprint,
                          decision=None, elapsed_ms=elapsed, fail_open=False,
                          note=("decoy unreachable: closed. " if closed else "") + f"upstream error: {exc}")
                return self._closed() if closed else Response(content=b"upstream unavailable", status_code=502)
        request.state.adf_answer = upstream_response

        # Only a request that actually reached the decoy proves it is back. On a
        # fallback `upstream` still names the decoy while the response came from
        # the target, so testing the name alone reopened the breaker every time
        # and the cooldown never held.
        if upstream == self.decoy_upstream and not decoy_fallback:
            self._decoy_down_until = 0.0      # the decoy answered: close the breaker

        # Track whether the session authenticated on the TARGET, so that if it
        # is later diverted the decoy can keep it logged in (no re-login tell).
        # The canonical signal is the post-login landing page served 200, or a
        # successful OTP redirect off /otp.
        if not state.diverted:
            path = request.url.path
            if (path == "/dashboard" and upstream_response.status_code == 200) or (
                path == "/otp" and request.method == "POST"
                and upstream_response.status_code in (302, 303)
            ):
                state.authenticated = True

        decision, fail_open_triggered = self._decide(
            request, body, upstream_response, state, session_id, contained)

        # The decision needed the application's answer, so the application has run the
        # request -- but nothing has been sent to the client yet. Drop the real answer
        # and let the decoy give one. If the decoy cannot, the real one stands: the
        # proxy fails open here as everywhere else (NFR-04).
        from_target = upstream == self.target_upstream and not decoy_fallback
        withheld, by = False, "decoy answered"
        if (self.withhold_response and from_target and decision is not None
                and decision.action == "divert"
                and (self.closed or time.monotonic() >= self._decoy_down_until)):
            try:
                upstream_response = await self._forward(request, body, self.decoy_upstream, state)
                withheld = True
            except httpx.HTTPError:
                self._decoy_down_until = time.monotonic() + self._decoy_retry_seconds
                if self.closed:
                    shut = self._closed()
                    upstream_response = httpx.Response(shut.status_code, headers=dict(shut.headers), content=shut.body)
                    withheld, by = True, "decoy unreachable: closed"
        if fail_open_triggered and from_target and not withheld and self.closed:
            # Whoever makes the detector stumble would otherwise be served without being looked at.
            shut = self._closed()
            upstream_response = httpx.Response(shut.status_code, headers=dict(shut.headers), content=shut.body)
            withheld, by = True, "it could not be judged: closed"
        self._learn(cookie, state, request, upstream_response)
        if self.locks is not None and from_target:
            self.locks.gives(upstream_response)
            await asyncio.to_thread(self.locks.noticed, request.method, request.url.path, _fields(multipart.typed_text(request, body)), upstream_response,
                                    self.locks.brought(request.headers, request.cookies, "")[0])
        if self.twin is not None and from_target and not withheld:
            self._remember_values(state, request, body, upstream_response)
        if self.live_decoy and from_target and not withheld:
            self._remember_account(state, request, body, upstream_response)

        response = self._build_response(upstream_response)
        # Bait injection runs on the OUTBOUND response, outside the scoring
        # try/except, so it needs its own fail-open guard: a fault in injection
        # must degrade to the clean response, never break it (NFR-04). The
        # clean upstream response is already in hand, so we simply keep it.
        try:
            response = self._maybe_inject_bait(response, decision, state, session_id)
        except Exception:
            fail_open_triggered = True
            if not self.fail_open:
                raise
        self.sessions.attach(response, cookie)
        unheard = self._announce(request, state, session_id, decision)

        # Remember what this session was shown on the real target, so a later
        # re-read after a divert can be replayed identically above. The signal
        # is that the request was SERVED from the target (upstream == target,
        # not a decoy fallback) -- NOT `not state.diverted`, because scoring may
        # flip `diverted` to True on the very request that is still being served
        # from the target, and that request (e.g. the 404 that maps the id-space
        # boundary right before the divert fires) is exactly the one worth
        # caching. Routing to the target already implies it was pre-divert.
        if (request.method == "GET" and not withheld
                and upstream == self.target_upstream and not decoy_fallback):
            self._remember_target_view(state, request, response)

        elapsed = (time.perf_counter() - started) * 1000.0
        self._log(request, body, upstream_response, state, session_id, fingerprint,
                  decision=decision, elapsed_ms=elapsed,
                  fail_open=fail_open_triggered or decoy_fallback,
                  note="; ".join(x for x in (
                      contained, note, aside,
                      f"target response withheld, {by}" if withheld else "",
                      "decoy unreachable: served the target instead, so the "
                      "divert stays silent" if decoy_fallback else "", unheard) if x))
        return self._unless_known(request, response)

    @staticmethod
    def _closed() -> Response:
        return Response(content=b"Service Unavailable", status_code=503, headers={"retry-after": "5"}, media_type="text/plain")

    def _decide(self, request: Request, body: bytes, response: httpx.Response, state: SessionState,
                session_id: str, contained: str) -> tuple:
        """Score and decide, wrapped so a detection bug fails open: (decision, did it fail)."""
        try:
            if contained:
                return self._decide_contained(request, body, response, state, session_id, contained), False
            if self.rules_waf is not None:
                return self._rule_decide(request, body, state), False
            if self.scoring_enabled and self.meter is not None and self.policy is not None:
                return self._score_and_decide(request, body, response, state, session_id), False
        except Exception:
            if not self.fail_open:
                raise
            # swallow: the response is already in hand, the user is unaffected
            return None, True
        return None, False

    # -- containment (adf/proxy/containment.py) ----------------------------

    def _contain_early(self, request: Request, body: bytes, state: SessionState,
                       session_id: str) -> str:
        """Why this request must not reach the real application, or "".

        Runs before forwarding, so a fault here must not stop the request (NFR-04).
        A session already in the decoy is asked too and the answer ignored: skipping it made
        every page about a tenth faster from the capture on (tools/timing_equivalence.py)."""
        if not (self.score_before_forward or self.link_sessions):
            return ""
        why = self._reason_to_contain(request, body, state, session_id)
        return "" if state.diverted else why

    def _reason_to_contain(self, request: Request, body: bytes, state: SessionState,
                           session_id: str) -> str:
        try:
            if self.link_sessions and self._carries_decoy_secret(request, body):
                return "contained: presented a secret that exists only in the decoy"
            if (self.score_before_forward and self.meter is not None and self.moves_suspects
                    and self.policy is not None and self.rules_waf is None):
                bite = self._check_bite(request, body, session_id)
                if divert_is_certain(
                        record=self.dialect.for_meter(self._to_record(request, body, None, state, session_id, whole=self.dialect.second)),
                        extractor=state.extractor, meter=self.meter, policy=self.policy,
                        # the check stops at the first answer that would not divert; an honest
                        # visitor's stops at once, so a caught one's has to as well
                        bite_logodds=(-50.0 if state.diverted else
                                      state.bite_logodds + (bite.logodds if bite else 0.0)),
                        exposures=state.bait_exposures, categories=self._suspected_categories,
                        applicable_baits=lambda kind: self._baits_left(kind, state), session_id=session_id):
                    return "contained: diverted before forwarding"
        except Exception:
            if not self.fail_open:
                raise
        return ""

    def _decide_contained(self, request, body, response, state, session_id, why):
        """The logged decision for a request that was contained early."""
        decision = self._score_and_decide(request, body, response, state, session_id)
        if decision.action != "divert":
            # Only a presented decoy secret gets here: it is proof on its own, whatever
            # the request looks like to the meter.
            decision.action = "divert"
            decision.reason.append(ReasonItem(feature=why, value=1.0, weight=1.0))
        return decision

    def _carries_decoy_secret(self, request: Request, body: bytes) -> bool:
        """Did a session that is NOT in the decoy present something only the decoy
        hands out -- the planted API key, or a login cracked from its password table?"""
        text = body.decode("utf-8", "replace")
        query = urllib.parse.unquote_plus(request.url.query)
        if planted_credential(self.cfg.seed).appears_in(request.url.path, query, text):
            return True
        if self.twin is not None and (
                self.twin.issued_by_twin(request.headers.get("authorization", ""))
                or self.twin.issued_by_twin(request.headers.get("cookie", ""))
                or self.twin.carries_honey(text)):
            return True
        if request.method != "POST" or request.url.path != "/login":
            return False
        form = dict(urllib.parse.parse_qsl(text, keep_blank_values=True))
        return is_honey_login(self.cfg.seed, form.get("username", ""), form.get("password", ""))

    @staticmethod
    def _remember_account(state: SessionState, request: Request, body: bytes, response) -> None:
        """What the login form has told this session, so the decoy can agree with it."""
        if request.method != "POST" or request.url.path != "/login":
            return
        name = dict(urllib.parse.parse_qsl(body.decode("utf-8", "replace"))).get("username", "")
        account = state.observed_entities.setdefault("account", {}).setdefault(0, {})
        if response.status_code in (302, 303):
            account["username"] = name
        elif response.status_code == 401:
            account["failed_logins"] = account.get("failed_logins", 0) + 1
            if b"Incorrect password" in response.content:
                account["known"] = sorted({*account.get("known", []), name})

    def _remember_values(self, state: SessionState, request: Request, body: bytes, response) -> None:
        """What the real application has just told this visitor, for the twin to respect."""
        text = multipart.typed_text(request, body) or body.decode("utf-8", "replace")
        self.twin.notice(state.seen_values, urllib.parse.unquote_plus(request.url.query), text,
                         words_of(response) if multipart.is_text(response) else "")
        if request.method == "POST" and response.status_code < 400:
            self.twin.notice_password(state.seen_values, text)

    def _without_twin_tokens(self, headers: dict) -> dict:
        """The decoy may be down, and then even a diverted session is served by the real
        application. It must not arrive there with a login it won in the decoy."""
        out = dict(headers)
        for name, value in headers.items():
            if name.lower() == "authorization" and self.twin.issued_by_twin(value):
                del out[name]
            elif name.lower() == "cookie" and self.twin.issued_by_twin(value):
                out[name] = "; ".join(c for c in value.split("; ") if not self.twin.issued_by_twin(c))
        return out

    # -- forwarding --------------------------------------------------------

    @staticmethod
    def _replay_key(request: Request) -> str:
        q = request.url.query
        return f"{request.method} {request.url.path}" + (f"?{q}" if q else "")

    def _remember_target_view(self, state: "SessionState", request: Request, response) -> None:
        """Cache one pre-divert target view for possible replay after a divert.

        Only readable content the attacker would cross-reference (a 200 HTML or
        JSON body) is kept, capped in count and size so a long session cannot
        grow the map without bound. First view of a path wins; re-baiting on a
        later view does not overwrite what was first shown.
        """
        if len(state.observed_target) >= self._replay_cache_max:
            return
        key = self._replay_key(request)
        if key in state.observed_target:
            return
        ctype = response.headers.get("content-type", "")
        # A 404 on an object-reference path (a record/profile id past the
        # target's range) is itself a fact the attacker can pin to. If it is not
        # cached, the same id returns 200 from the larger decoy after the divert
        # -- a record that did not exist *appears*, and a row cannot un-delete.
        # So remember out-of-range 404s and replay them (docs/LIMITATIONS.md §7,
        # the id-space tell). The decoy stays larger than the target; what this
        # closes is the impossible SAME-id 404->200 flip, not the ambiguous case
        # of a different high id (which a real DB could hold across a gap).
        is_ref_404 = (response.status_code == 404
                      and _OBJECT_REF.match(request.url.path) is not None)
        # A server error page is a fact too. The payload that gets a session
        # diverted is usually one that ERRORED, and re-sending it is the first
        # thing an attacker does; the decoy invents its own database message, so
        # the same payload changed its error the moment they were caught.
        is_error_view = response.status_code >= 500 and "html" in ctype
        if not (is_ref_404 or is_error_view) and (
                response.status_code != 200 or not ("html" in ctype or "json" in ctype)):
            return
        body = bytes(getattr(response, "body", b"") or b"")
        if len(body) > self._replay_cache_max_bytes:
            return
        state.observed_target[key] = (response.status_code, ctype, body, response.headers.get("etag", ""))
        if is_ref_404 or is_error_view:
            return                     # no entity to extract from an error body

        # Also lift the entity facts so an aggregate under a different path stays
        # consistent for this id after the divert (docs/LIMITATIONS.md §7).
        from adf.decoy.observed import extract_entity, extract_listing
        if self.live_decoy:
            for ns, ent_id, fields in extract_listing(request.url.path, ctype, body):
                seen = state.observed_entities.setdefault(ns, {}).setdefault(ent_id, {})
                for key, value in fields.items():
                    seen.setdefault(key, value)
        got = extract_entity(request.url.path, ctype, body)
        if got is not None:
            ns, ent_id, fields = got
            state.observed_entities.setdefault(ns, {}).setdefault(ent_id, {}).update(fields)

    def _route_upstream(self, state: SessionState) -> str:
        """Where this request goes. Once a session is diverted it stays in the
        decoy (Phase 5); until then, the real application."""
        if state.diverted and self.cfg.decoy_enabled:
            return self.decoy_upstream
        return self.target_upstream

    async def _forward(self, request: Request, body: bytes, upstream: str,
                       state: "SessionState") -> httpx.Response:
        if self.block and upstream == self.decoy_upstream:
            return httpx.Response(403, headers={"content-type": "text/html; charset=utf-8"},
                                  content=b"<html><body><h1>403 Forbidden</h1></body></html>")
        url, query = upstream.rstrip("/") + _raw_path(request), request.url.query
        instead = getattr(request.state, "adf_instead", None) if upstream == self.target_upstream else None
        if instead is not None:
            url, query, body = upstream.rstrip("/") + instead.path, instead.query, instead.body
        if query:
            url += "?" + query
        # The client's Cookie header is forwarded as-is via fwd_headers (cookie
        # is not a hop-by-hop header), so passing cookies= as well would send
        # them twice and is the deprecated httpx path. Headers alone is enough.
        fwd_headers = {k: v for k, v in request.headers.items()
                       if k.lower() not in _HOP_BY_HOP and k.lower() != "host"
                       and k.lower() not in _INTERNAL_HEADERS and k.lower() != self.sessions.for_whom and not leads_elsewhere(k, v, request.url.path)}
        if self.locks is not None and getattr(request.state, "adf_forged", False):
            fwd_headers = self.locks.broken(fwd_headers)
        # Vouch to the decoy that a diverted session was already authenticated
        # on the real site, so it does not force a re-login (which would itself
        # be a tell). Trusted because this path is localhost-only (NFR-14).
        if self.twin is not None:
            return await self._forward_twin(request, body, upstream, state, fwd_headers)
        if upstream == self.decoy_upstream and state.authenticated:
            fwd_headers["X-ADF-Authenticated"] = "1"
        # Hand the decoy the entity facts this session already saw on the target,
        # so its aggregates agree with the pages the attacker read before the
        # divert (docs/LIMITATIONS.md §7). Localhost-only, same trust as above.
        if (self._replay_enabled and upstream == self.decoy_upstream
                and any(state.observed_entities.values())):
            from adf.decoy.observed import HEADER, encode
            fwd_headers[HEADER] = encode(state.observed_entities)
        mine = request.cookies.get(self.kept_cookie, "") if self.kept_cookie and upstream == self.decoy_upstream else ""
        theirs = state.twin_tokens.setdefault(upstream, {}) if mine else {}
        if mine in theirs:
            fwd_headers = {k: v.replace(mine, theirs[mine]) if k.lower() == "cookie" else v for k, v in fwd_headers.items()}
        answer = letters.as_it_came(await self._client.request(
            request.method, url, headers=letters.sent_on(fwd_headers), content=body,
            follow_redirects=False,
        ))
        if instead is not None and multipart.is_text(answer):
            answer = letters.answer_with(answer.status_code, headers=[(k, instead.back(v)) for k, v in answer.headers.multi_items() if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")],
                                    content=_encoded(instead.back(answer.text), answer.charset_encoding), request=answer.request)
        return self._with_kept_cookie(answer, mine, theirs) if mine else answer

    def _with_kept_cookie(self, answer: httpx.Response, mine: str, theirs: dict[str, str]) -> httpx.Response:
        """The decoy does not know the visitor's session and starts one of its own. A cookie that changes at the very request they were caught on would tell them."""
        def kept(header: str) -> str:
            name, _, rest = header.partition("=")
            value = rest.partition(";")[0].strip()
            if name.strip() != self.kept_cookie or not value or value == mine or value != theirs.setdefault(mine, value):
                return header               # another one of the application's, signed out, or really a new one
            return header.replace(value, mine, 1)
        answer.headers = httpx.Headers([(k, kept(v) if k.lower() == "set-cookie" else v) for k, v in answer.headers.multi_items()])
        return answer

    async def _forward_twin(self, request: Request, body: bytes, upstream: str,
                            state: SessionState, headers: dict) -> httpx.Response:
        """Forwarding when the decoy is a second copy of the application itself. It knows
        nothing of this proxy, so it gets no X-ADF headers; the visitor's values are
        translated here instead."""
        path, raw, query = request.url.path, _raw_path(request), request.url.query
        view = self.own_view
        inside = upstream == self.decoy_upstream or (view is not None and upstream == view.upstream)
        text, kind = multipart.typed_text(request, body), request.headers.get("content-type", "")
        if inside:
            if view is not None:
                view.files(request, body, state)            # their names are among what this visitor may see
            known = view.known(request, state, text) if view is not None else self.twin.seen_before(state.seen_values, state.own)
            leave = frozenset() if view is not None and view.is_about_somebody(path) else self.twin.names_in_address(path, known)
            hide = view is None or view.hides(path)
            if hide:
                self.twin.as_typed(state.own, known, path, leave=leave)
                self.twin.as_typed(state.own, known, urllib.parse.unquote_plus(query), text)
            known.values |= state.own.values        # not the passwords: an account's own come last and count
            there, query = self.twin.into_twin(known, path, leave=leave), self.twin.fields_into_twin(known, query)
            if there != path:
                raw = urllib.parse.quote(there, safe="/:@!$&'()*+,;=~-._")
            if "multipart/form-data" in kind.lower():
                body = multipart.rewritten(body, kind, lambda name, value: self.twin.into_twin(known, value, name),
                                           (lambda name, content: files.get((name, content), (name, content))) if (files := view.files(request, body, state) if view else {}) else None)
            elif text:
                body = self.twin.body_into_twin(known, text).encode("utf-8", "surrogateescape")
            if view is not None:
                raw, body = view.for_copy(state, upstream, raw, body)
            for real, invented in state.twin_tokens.get(upstream, {}).items():
                headers = {k: v.replace(real, invented) for k, v in headers.items()}
            for name in view.keys if view is not None else ():
                headers = {k: self.twin.into_twin(known, v) if k.lower() == name else v for k, v in headers.items()}
        else:
            headers = self._without_twin_tokens(headers)
            if view is not None:
                raw, body = view.for_copy(state, upstream, raw, body)
                if upstream == view.tried_on and not view.same_tokens:           # the real data, and signed in there by itself
                    for real, theirs in state.twin_tokens.get(upstream, {}).items():
                        headers = {k: v.replace(real, theirs) for k, v in headers.items()}
        born = view.born if view is not None and view.born.needed and upstream != self.target_upstream else None
        if born is not None:
            copy = view._called[upstream]
            raw, query, body = born.for_copy(copy, raw), born.for_copy(copy, query), born.body_for_copy(copy, body)
            headers = {k: born.for_copy(copy, v) for k, v in headers.items()}
        answer = letters.as_it_came(await self._client.request(
            request.method, upstream.rstrip("/") + raw + (f"?{query}" if query else ""),
            headers=letters.sent_on(headers), content=body, follow_redirects=False))
        words = multipart.is_text(answer)
        if inside and view is not None and request.method == "GET" and self.twin.files and answer.content:
            theirs = await view.own_file(request, state, answer.content)
            if theirs is not None:
                return letters.answer_with(answer.status_code, content=theirs, request=answer.request,
                                           headers=[(k, v) for k, v in answer.headers.multi_items() if k.lower() not in ("content-encoding", "content-length", "transfer-encoding", "etag")])
        if not inside or not words and "location" not in answer.headers:
            return answer
        if not hide and words and self.twin.holds_real(known, answer.text, path, urllib.parse.unquote_plus(request.url.query), text):
            request.state.adf_real_value_in_twin = True
        text = self.twin.for_owner(known, answer.text, answer.headers.get("content-type", ""), hide) if words else ""
        if born is not None:
            text = born.for_visitor(copy, text)
        content = answer.content if text == (answer.text if words else "") else _encoded(text, answer.charset_encoding)
        kept = [(k, etag.renewed(v, answer.content, content) if k.lower() == "etag" else
                 (born.for_visitor(copy, found) if born is not None else found) if k.lower() == "location" and (found := self.twin.for_owner(known, v, "text/uri-list", hide)) is not None else v)
                for k, v in answer.headers.multi_items()
                if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
        return letters.answer_with(answer.status_code, kept, content, answer.request)

    @staticmethod
    def _unless_known(request: Request, response: Response) -> Response:
        """304 for a visitor who already holds this page. The application says so itself when
        the ETag is its own; when the proxy wrote the ETag, only the proxy can."""
        asked = request.headers.get("if-none-match", "")
        if (not asked or request.method != "GET" or response.status_code != 200
                or not etag.matches(asked, response.headers.get("etag", ""))):
            return response
        short = Response(status_code=304)
        short.raw_headers = [(k, v) for k, v in response.raw_headers if k not in (b"content-type", b"content-length")]
        return short

    def _build_response(self, upstream: httpx.Response) -> Response:
        headers = {k: v for k, v in upstream.headers.items()
                   if k.lower() not in _HOP_BY_HOP and k.lower() != "set-cookie"}
        # "no content" and "not modified" have none; with some, the server breaks off the connection
        response = Response(content=b"" if upstream.status_code in (204, 304) else upstream.content, status_code=upstream.status_code,
                            headers=headers, media_type=upstream.headers.get("content-type"))
        # Set-Cookie is the one header that may not be comma-joined (RFC 6265 §3),
        # which is what a dict of headers does to an app that sets two cookies.
        for cookie in upstream.headers.get_list("set-cookie"):
            response.headers.append("set-cookie", cookie)
        return response

    # -- scoring + decision (spec §5.2 steps 3-5) -------------------------

    def _check_bite(self, request: Request, body: bytes, session_id: str):
        if self.bait_engine is None:
            return None
        return self.bait_engine.check_bite(
            session_id=session_id, method=request.method,
            path=request.url.path, query=request.url.query,
            body=body.decode("utf-8", "replace"))

    def _score_and_decide(self, request: Request, body: bytes, upstream: httpx.Response,
                          state: SessionState, session_id: str):
        record = self.dialect.for_meter(self._to_record(request, body, upstream, state, session_id, whole=self.dialect.second))
        vector = state.extractor.observe(record)
        # FR-11: the record must carry the extracted feature vector and the
        # scores as they stood before this request's update.
        state._last_vector = vector          # type: ignore[attr-defined]
        state.prev_automation = state.automation
        state.prev_malice = state.malice

        # Bite detection happens BEFORE scoring, so a request that acts on a
        # previously planted bait raises malice on this very request rather than
        # the next one (spec §5.2 "the malice score jumps sharply").
        bite = self._check_bite(request, body, session_id)
        if bite is not None:
            state.bite_logodds += bite.logodds
        state._last_bite = bite  # type: ignore[attr-defined]

        scores = self.meter.score(vector)
        state.automation = scores.automation
        # Fold the accumulated bite evidence into malice, in log-odds. With no
        # bites this is exactly the meter's malice; a bite shifts it upward by
        # the bait's calibrated weight.
        eps = float(self.policy.fusion.get("epsilon", 1e-6)) if self.policy else 1e-6
        effective_malice = _sigmoid(_logit(scores.malice, eps) + state.bite_logodds)
        state.malice = effective_malice

        contributions = [
            ReasonItem(feature=c.feature, value=c.value, weight=c.weight, contribution=c.contribution)
            for c in scores.malice_expl.top(5)
        ]
        if bite is not None:
            contributions.append(ReasonItem(
                feature=f"bite[{bite.bait_id}]", value=1.0, weight=1.0,
                contribution=round(bite.logodds, 4),
            ))
        decision = self.policy.decide(
            session_id=session_id,
            automation=scores.automation,
            malice=effective_malice,
            suspected_categories=self._suspected_categories(vector, self.dialect.surface(request.url.path)),
            feature_contributions=contributions,
            exposures=state.bait_exposures,
            applicable_baits=self._baits_left(upstream.headers.get("content-type", ""), state),
        )
        if decision.action == "divert" and self.moves_suspects:
            state.diverted = True   # subsequent requests route to the decoy (Phase 5)
        # stash for logging
        state._last_scores = scores  # type: ignore[attr-defined]
        state._last_decision = decision  # type: ignore[attr-defined]
        return decision

    def _rule_decide(self, request: Request, body: bytes, state: "SessionState"):
        """Baseline B1: a signature WAF verdict for this request (spec §10.1).

        Stateless by nature — each request is judged alone, no session, no cost,
        no accumulation. A rule hit is recorded as a `divert` so the same
        evaluation code scores B1 alongside B2/B4; the request is still
        forwarded (detection-only comparison). A `Decision` is fabricated with
        just enough fields for the log and the scorer."""
        from adf.policy.engine import Decision, POLICY_VERSION

        hits = self.rules_waf.inspect(
            query=request.url.query,
            body=body.decode("utf-8", "replace"),
            user_agent=request.headers.get("user-agent", ""),
        )
        action = "divert" if hits else "pass"
        reason = [ReasonItem(feature=f"rule[{h.rule_id}]", value=1.0, weight=1.0, contribution=1.0)
                  for h in hits[:5]]
        return Decision(
            action=action, p_attack=1.0 if hits else 0.0, evsi=0.0, bait_id="",
            bait_assignment="none", immediate_costs={}, effective_costs={},
            likelihood_ratio=0.0, reason=reason, policy_version=f"b1-waf/{POLICY_VERSION}",
        )

    def _baits_left(self, content_type: str, state: SessionState) -> set[str]:
        """The policy must not count on a bait that this session gets no more (`bait.max_baits_per_session`)."""
        return set() if self.most_baits and sum(state.bait_exposures.values()) >= self.most_baits else self._applicable_baits(content_type)

    def _applicable_baits(self, content_type: str) -> set[str]:
        fits = _applicable_baits(content_type, self.json_notes)
        certified = self.bait_engine.certified if self.bait_engine is not None else None
        return fits if certified is None else fits & certified

    @staticmethod
    def _suspected_categories(vector: dict[str, float], path: str = "") -> list[str]:
        """A cheap guess at what the visitor is attempting, used only to pick
        which baits are relevant (spec §6.6). Not a classification — the meter
        does that — just routing.

        Routing considers BOTH the accumulated malice features AND the surface
        being probed. The surface half matters for the case the meter is least
        sure about: an attacker walking object-reference endpoints
        (/profile/{id}, /records/{id}) leaves almost no malice signal, so a
        purely feature-based router would hand them an SQL bait they would never
        take. Matching the bait to the endpoint they are actually poking is what
        lets a probe resolve the uncertain IDOR case at all (see docs/RESULTS.md
        — this was a real routing gap the evaluation exposed)."""
        cats = []
        if vector.get("mal_db_keyword_hits", 0) > 0 or vector.get("mal_special_char_ratio", 0) > 0.1:
            cats.append("sqli")
        if _OBJECT_REF.search(path):
            cats.append("idor")
        if vector.get("mal_failed_auth", 0) >= 2 or path in ("/login", "/otp"):
            cats.append("auth")
        return cats   # empty -> the policy considers all baits and lets EVSI choose

    # -- bait injection (spec §6.6, §6.7) ---------------------------------

    def _maybe_inject_bait(self, response: Response, decision, state: SessionState,
                           session_id: str) -> Response:
        """Inject the policy-selected bait into the outgoing response, through
        the bait engine's certificate guard and non-rendered channels.

        The engine never breaks a response: an uncertified, inapplicable or
        un-injectable bait degrades to the clean response (the fail-open spirit
        of NFR-04). A successful injection is recorded on the session for the
        log and so bite detection can watch for the token later."""
        state._last_bait = None  # type: ignore[attr-defined]
        if self.bait_engine is None or decision is None or decision.action != "bait":
            return response
        if not getattr(decision, "bait_id", ""):
            return response

        baited = self._to_baited(response)
        new_baited, issued = self.bait_engine.serve(
            session_id=session_id,
            bait_id=decision.bait_id,
            response=baited,
            likelihood_ratio=decision.likelihood_ratio,
        )
        if issued is None:
            return response
        state._last_bait = issued  # type: ignore[attr-defined]
        # Count the exposure. This is what decays the EVSI on later requests, so
        # a session that keeps declining the bait stops being paid for as though
        # its answer were still unknown (spec §18 robustness).
        bid = issued.bait.bait_id
        state.bait_exposures[bid] = state.bait_exposures.get(bid, 0) + 1
        return self._from_baited(new_baited, response)

    @staticmethod
    def _to_baited(response: Response):
        from adf.bait.channels import BaitedResponse
        body = response.body.decode("utf-8", "replace") if isinstance(response.body, (bytes, bytearray)) else str(response.body)
        return BaitedResponse(
            body=body,
            headers={k: v for k, v in response.headers.items()},
            content_type=response.headers.get("content-type", response.media_type or ""),
            status=response.status_code,
        )

    @staticmethod
    def _from_baited(baited, original: Response) -> Response:
        new_body = baited.body.encode("utf-8")
        headers = dict(original.headers)
        # carry any header-channel bait, drop the length so it is recomputed
        headers.update(baited.headers)
        headers.pop("content-length", None)
        headers.pop("Content-Length", None)
        headers.pop("set-cookie", None)
        if "etag" in headers:
            headers["etag"] = etag.renewed(headers["etag"], bytes(original.body), new_body)
        response = Response(content=new_body, status_code=baited.status,
                            headers=headers, media_type=original.media_type)
        for cookie in original.headers.getlist("set-cookie"):
            response.headers.append("set-cookie", cookie)
        return response

    # -- logging (spec §6.11) ---------------------------------------------

    def _to_record(self, request, body, upstream, state, session_id, whole: bool = False) -> Record:
        """`whole`: the body to its end. The log keeps the beginning, and until 2027-01-01 no detector saw more: an injection behind 8,192 characters was none. The first one still sees no more, as in semester 7."""
        rec = Record(source="proxy")
        rec.run.mode = self.mode
        rec.run.seed = self.cfg.seed
        rec.session.session_id = session_id
        rec.session.request_index = getattr(
            request.state, "adf_request_index", state.request_index - 1)
        rec.session.in_decoy = state.diverted
        # Generator marker, if this is synthetic traffic. It is what joins the
        # proxy's DECISIONS (divert/bait, keyed by the proxy's own cookie
        # session id) back to the ground-truth label the generator wrote in
        # advance -- without it the Phase 7 evaluation cannot be scored. Kept
        # out of request.headers so it can never reach a feature vector
        # (adf.schema.NEVER_FEATURE_FIELDS); a real client never sends it.
        rec.session.provenance_id = request.headers.get(PROVENANCE_HEADER, "")
        rec.request.method = request.method
        rec.request.path = request.scope.get("adf_as_sent", request.url.path)
        rec.request.query = request.url.query
        rec.request.query_params = {k: request.query_params.getlist(k) for k in request.query_params}
        rec.request.headers = {k.lower(): v for k, v in request.headers.items() if k.lower() in _LOGGED_HEADERS}
        rec.request.header_order = [k.lower() for k, _ in request.headers.items()]
        rec.request.body = body.decode("utf-8", "replace")
        if not whole:
            rec.request.body = rec.request.body[: int(self.cfg.get("logging.max_body_capture_bytes", 8192))]
        rec.request.content_type = request.headers.get("content-type", "")
        rec.request.user_agent = request.headers.get("user-agent", "")
        rec.request.remote_addr = request.client.host if request.client else ""
        if upstream is not None:
            rec.response.status = upstream.status_code
            rec.response.content_type = upstream.headers.get("content-type", "")
            rec.response.bytes = len(upstream.content)
        return rec

    def _came_in(self, request, answer) -> str:
        """Whether a login worked. Some applications refuse with status 200, and whoever reads the log later could not tell (adf/protect/judge.py)."""
        if request.method != "POST" or not self.dialect.is_login(request.url.path) or answer is None:
            return ""
        given = answer.headers.get_list("set-cookie")
        cookie = str(self.cfg.get("session.app_cookie_name", "") or "")         # the registry knows it only if sessions are linked
        came = answer.status_code < 400 and (self.sessions.issued(given, answer.content) or cookie and any(re.match(re.escape(cookie) + r"=[^;\s\"]", c) for c in given))
        return "signed in" if came else "not signed in"

    def _log(self, request, body, upstream, state, session_id, fingerprint, *,
             decision, elapsed_ms, fail_open, note="") -> None:
        rec = self._to_record(request, body, upstream, state, session_id)
        rec.session.fingerprint = fingerprint
        rec.response.elapsed_ms = round(elapsed_ms, 3)
        was = getattr(request.state, "adf_body_was", "")
        rec.run.notes = "; ".join(filter(None, (note, was if was not in note else "", self._came_in(request, upstream))))
        # Redacted here, not in _to_record: scoring reads that record first and
        # must see exactly what the client sent.
        if self.cfg.get("logging.redact_credentials", True):
            rec.request.body = _redact_form_secrets(rec.request.body, rec.request.content_type)
        if said := _claims(request.headers.get("authorization", "")):
            rec.request.headers["authorization"] = said

        # FR-11 / spec §6.11: the extracted features and BOTH score pairs.
        vector = getattr(state, "_last_vector", None)
        if vector:
            rec.features = {k: round(float(v), 6) for k, v in vector.items()}
        rec.scores.before.automation = round(state.prev_automation, 6)
        rec.scores.before.malice = round(state.prev_malice, 6)
        rec.scores.after.automation = round(state.automation, 6)
        rec.scores.after.malice = round(state.malice, 6)
        if decision is not None:
            rec.scores.p_attack = round(decision.p_attack, 6)
            rec.decision.action = decision.action
            rec.decision.reason = decision.reason
            rec.decision.expected_costs = decision.effective_costs
            rec.decision.evsi = round(decision.evsi, 6)
            rec.decision.bait_assignment = decision.bait_assignment
            rec.decision.policy_version = decision.policy_version
        else:
            # Nothing was scored on this request (scoring disabled, a fail-open
            # fault, or an upstream error). The defaults are action="pass" and
            # p_attack=0.0, which read exactly like a deliberate PASS on a
            # harmless request -- so an already-caught attacker could be logged
            # as benign and quietly deflate a measured recall. Say so instead.
            rec.run.notes = "; ".join(x for x in (rec.run.notes, "not scored") if x)
        rec.decision.fail_open_triggered = fail_open

        # bait injected on this response (spec §6.11)
        issued = getattr(state, "_last_bait", None)
        if issued is not None:
            rec.bait.injected = True
            rec.bait.bait_id = issued.bait.bait_id
            rec.bait.category = issued.bait.category
            rec.bait.token = issued.bait.token
            rec.bait.location = issued.bait.spec.channel
            rec.bait.invisibility_certificate = getattr(issued, "certificate", "")

        # bite detected on this request
        bite = getattr(state, "_last_bite", None)
        if bite is not None:
            rec.bite.occurred = True
            rec.bite.bait_id = bite.bait_id
            rec.bite.matched_token = bite.token
            rec.bite.evidence = bite.evidence
            rec.bite.cross_session = bite.cross_session
            rec.bite.issued_to_session = bite.issued_to_session
            rec.bite.likelihood_ratio = round(bite.likelihood_ratio, 4)

        self.log.append(rec)
        request.state.adf_logged = True


_LOGGED_HEADERS = {
    "user-agent", "accept", "accept-language", "accept-encoding",
    "referer", "connection", "cache-control", "content-type", "cookie",
}

# Object-reference endpoints — the IDOR surface. An attacker walking these by
# id is doing IDOR whether or not the ids are sequential, so bait routing keys
# on the surface, not only on the sequential-access feature.
_OBJECT_REF = re.compile(r"^/(?:api/)?(?:profile|records)/\d+")


def _applicable_baits(content_type: str, json_notes: frozenset[str] = frozenset()) -> set[str]:
    """Which baits can be injected into a response of this content-type, by
    channel. A json_field bait needs a JSON body; an html_comment bait needs
    HTML; a response_header bait fits anything. Computed from the bait specs so
    it cannot drift from the injection code."""
    from adf.bait.baits import BAIT_SPECS
    is_json = "json" in (content_type or "").lower()
    is_html = "html" in (content_type or "").lower()
    out = set()
    for bid, spec in BAIT_SPECS.items():
        if spec.channel == "json_field" and is_json or spec.channel == "html_comment" and is_html or spec.channel == "response_header":
            out.add(bid)
    return out | json_notes if is_json else out


# ---------------------------------------------------------------------------
# FastAPI app factory
# ---------------------------------------------------------------------------


#: The first is semester 7's, frozen. The second: docs/SEM8_PLAN.md, F.
METERS = {"first": "data/models/meter.json", "second": "data/models/meter_second.json"}


class _Everything(BaseRoute):
    """Whatever is asked, however, is for the application to answer. A route of FastAPI knows seven methods, and no address with a line end in it (%0A): the framework answered both itself, in words that
    are no application's, and they stood in no log (docs/DECISIONS.md, 2027-01-01)."""

    def matches(self, scope):
        return (Match.FULL if scope["type"] == "http" else Match.NONE), {}

    async def handle(self, scope, receive, send) -> None:
        request = Request(at_the_door(scope), receive)
        response = await request.app.state.proxy.handle(request)
        await response(scope, receive, send)


def create_app(proxy: Proxy | None = None) -> FastAPI:
    from contextlib import asynccontextmanager
    from pathlib import Path

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if getattr(app.state, "proxy", None) is None:
            # Lazy default wiring: load the frozen meter if present, else run
            # in forward-only mode. A proxy that cannot find a model must still
            # serve traffic (fail open), so a missing meter is not fatal.
            meter = None
            policy = None
            which = system().get("application.meter", "first")
            # the third is made for one site, by `python -m adf.protect teach`
            meters = METERS | {"taught": str(system().get("application.taught", "") or "application.taught is not set")}
            if which not in meters:
                raise ValueError(f"application.meter is {which!r}; it can be {' or '.join(meters)}")
            model_path = Path(meters[which])
            if which != "first" and not model_path.exists():        # nobody chose the first one instead
                raise FileNotFoundError(model_path)
            if system().scoring_enabled and model_path.exists():
                meter = DualMeter.load(model_path)
                policy = DecisionPolicy.from_config()
            app.state.proxy = Proxy(meter=meter, policy=policy)
        try:
            yield
        finally:
            p = getattr(app.state, "proxy", None)
            if p is not None:
                await p.aclose()

    # no page of its own, or /openapi.json tells everybody that there is a proxy (it did until 2026-12-29)
    app = FastAPI(title="ADF reverse proxy", openapi_url=None, docs_url=None, redoc_url=None, lifespan=lifespan)

    if proxy is not None:
        app.state.proxy = proxy

    app.router.routes.append(_Everything())
    return app


app = create_app()
