"""
Is the bait invisible on the second application as well? (semester 8, docs/SEM8_PLAN.md)

A certificate made on this project's portal says nothing about OWASP Juice Shop, so the
proxy shows no bait there without one made here. Juice Shop is a single-page application:
bait travels in JSON answers and the page is drawn by the application's own code. So three
things are checked, all against the unmodified application:

  answers   the gate of adf/bait/gate.py: every field an honest visitor's answers had is
            still there and unchanged, and the extra time is below its limit
  pages     Chromium draws each page from the same answers, without and with bait. The
            text, the document and the picture with bait must each be one that is also drawn
            WITHOUT bait. Usually the first drawing already is. The browser does not always
            draw an icon's edge the same way, so a page may be drawn again without bait; what
            never appears without bait is a failure
  use       signing in, filling the basket and emptying it again goes the same way
  control   the same comparison must NOTICE a change that a visitor can see

    python -m tools.certify_twin          # writes config/bait_certificates_juiceshop.json

Needs Docker, and `pip install playwright` with a Chromium (`playwright install chromium`).
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

import httpx

from adf.bait.baits import BAIT_SPECS, Bait, build_bait
from adf.bait.channels import BaitedResponse
from adf.bait.gate import InvisibilityGate
from tools.twin_eval import BENIGN, HONEST, Visitor
from tools.twin_stack import BAITS, CERTIFICATES, IMAGE, JSON_NOTES, one_copy

ANSWERS = re.compile(r"/(?:rest|api)/")
VIEWS = ("/#/search", "/#/search?q=apple", "/#/basket", "/#/login", "/#/register", "/#/order-history",
         "/#/address/saved", "/#/saved-payment-methods", "/#/wallet", "/#/recycle", "/#/score-board",
         "/#/about", "/#/complain", "/#/contact", "/#/privacy-security/change-password", "review dialog")
LOOK = ("text", "document", "pixels")
#: A page that looks new with bait is drawn this often without it before that is a failure.
REDRAW = 15


class Visible(Bait):
    """The control: one letter of a real product name changed, which must not pass."""

    def __init__(self) -> None:
        super().__init__(BAIT_SPECS["B-IDOR-1"], "control")

    def inject(self, response: BaitedResponse) -> BaitedResponse:
        out = response.clone()
        out.body = out.body.replace('"name":"Apple Juice', '"name":"Apple Juise', 1)
        return out


def as_response(r) -> BaitedResponse:
    return BaitedResponse(body=r.text, headers=dict(r.headers), content_type=r.headers.get("content-type", ""),
                          status=r.status_code)


def honest_answers(base: str) -> list[BaitedResponse]:
    """What honest visitors receive: the scripts of tools/twin_eval.py, and each page's own calls."""
    import random
    got: list[BaitedResponse] = []
    for i, kind in enumerate(BENIGN.values()):
        v = Visitor(base, {"\0": ""}, set())
        v.http.event_hooks["response"].append(lambda r: (r.read(), got.append(as_response(r))))
        kind(v, random.Random(i))
        for path in ("/rest/languages", "/rest/order-history", "/rest/wallet/balance", "/rest/captcha/",
                     "/api/Challenges/?name=Score%20Board", "/api/Quantitys/", "/rest/basket/999", "/api/Users/1",
                     "/rest/admin/application-configuration", "/rest/user/whoami?fields=email", "/api/Nothing"):
            v("GET", path)
        v.http.close()
    return got


class Browser:
    def __init__(self, playwright, base: str) -> None:
        self.base = base
        self.app = playwright.chromium.launch(executable_path=shutil.which("chromium"), args=["--no-sandbox"])
        self.who = httpx.post(f"{base}/rest/user/login", json={"email": HONEST[0], "password": HONEST[1]},
                              trust_env=False).json()["authentication"]

    def open(self, bait: Bait | None, answers: dict | None, *, signed_in: bool = True):
        """A fresh visitor. With `answers`, every request is answered as it was the first time,
        so that nothing but the bait can differ. Returns (page, how many answers were baited)."""
        ctx = self.app.new_context(viewport={"width": 1280, "height": 900}, reduced_motion="reduce", locale="en-GB")
        cookies = {"welcomebanner_status": "dismiss", "cookieconsent_status": "dismiss", "language": "en"}
        if signed_in:
            cookies["token"] = self.who["token"]
            ctx.add_init_script(f"localStorage.setItem('token',{json.dumps(self.who['token'])});"
                                f"sessionStorage.setItem('bid',{json.dumps(str(self.who['bid']))})")
        ctx.add_cookies([{"name": k, "value": v, "url": self.base} for k, v in cookies.items()])
        baited: list[str] = []

        def answer(route) -> None:
            key = (route.request.method, route.request.url)
            if answers is None or key not in answers:
                r = route.fetch()
                kept = (r.status, r.headers, r.text())
                if answers is not None:
                    answers[key] = kept
            else:
                kept = answers[key]
            status, headers, body = kept
            clean = BaitedResponse(body=body, content_type=headers.get("content-type", ""), status=status)
            if bait is not None and bait.applicable(clean):
                body = bait.inject(clean).body
                baited.append(route.request.url)
            route.fulfill(status=status, body=body,
                          headers={k: v for k, v in headers.items() if k not in ("content-length", "content-encoding", "etag")})

        ctx.route(ANSWERS, answer)
        ctx.route("**/socket.io/**", lambda route: route.abort())     # announcements, not answers
        return ctx.new_page(), baited

    def draw(self, view: str, bait: Bait | None, answers: dict) -> dict:
        page, baited = self.open(bait, answers)
        try:
            page.goto(self.base + ("/#/search" if view == "review dialog" else view))
            page.wait_for_load_state("networkidle")
            if view == "review dialog":
                page.locator("mat-card img").first.click()
                page.wait_for_load_state("networkidle")
            document = self.settled(page)
            return {"text": page.inner_text("body"), "document": document, "baited": len(baited),
                    "pixels": hashlib.sha256(page.screenshot(animations="disabled", caret="hide")).hexdigest()}
        finally:
            page.context.close()

    @staticmethod
    def settled(page) -> str:
        """The document once it stops changing. The order of class names is left out: the
        application's framework adds them in whatever order its parts finish loading."""
        read = ("() => document.body.outerHTML.replace(/ class=\"([^\"]*)\"/g, "
                "(_, c) => ` class=\"${c.trim().split(/\\s+/).sort().join(' ')}\"`)")
        last = None
        for _ in range(30):
            now = page.evaluate(read)
            if now == last:
                break
            last = now
            page.wait_for_timeout(300)
        return last

    def use(self, bait: Bait | None) -> tuple[list, int]:
        """Sign in with the form, put something in the basket, take it out again."""
        page, baited = self.open(bait, None, signed_in=False)
        trace: list = []
        try:
            page.goto(self.base + "/#/login")
            page.fill("#email", HONEST[0])
            page.fill("#password", HONEST[1])
            page.click("#loginButton")
            page.wait_for_url("**/search")
            trace.append("signed in")
            rows = page.locator("mat-row")

            def basket() -> list[str]:
                page.goto("about:blank")                # leaving first makes the next page load afresh
                page.goto(self.base + "/#/basket")
                page.wait_for_load_state("networkidle")
                page.wait_for_timeout(400)
                return [re.sub(r"\s+", " ", t) for t in rows.all_inner_texts()]

            before = basket()
            page.goto("about:blank")
            page.goto(self.base + "/#/search?q=lemon")
            page.wait_for_load_state("networkidle")
            page.locator("button[aria-label='Add to Basket']").first.click()
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(400)
            filled = basket()
            new = next(i for i, row in enumerate(filled) if row not in before)
            rows.nth(new).locator("button").last.click()
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(400)
            trace += [before, filled, basket()]
            return trace, len(baited)
        finally:
            page.context.close()


def _in_browser(base: str, work):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = Browser(p, base)
        try:
            return work(browser)
        finally:
            browser.app.close()


def compare(base: str, bait: Bait, views, redraw: int = REDRAW, jobs: int = 4) -> list[tuple]:
    """(page, answers baited, drawings without bait, what never appeared without it) for each."""
    def pages(views):
        def work(browser):
            got = []
            for view in views:
                answers: dict = {}
                browser.draw(view, None, answers)                   # fills the answers
                baited, clean = browser.draw(view, bait, answers), []
                new = set(LOOK)
                while new and len(clean) < redraw:
                    clean.append(browser.draw(view, None, answers))
                    new = {k for k in LOOK if baited[k] not in [c[k] for c in clean]}
                got.append((view, baited["baited"], len(clean), sorted(new)))
            return got
        return _in_browser(base, work)

    parts = [p for p in (views[i::jobs] for i in range(jobs)) if p]
    with cf.ThreadPoolExecutor(jobs) as pool:                       # one browser per thread
        return sorted((x for part in pool.map(pages, parts) for x in part), key=lambda x: VIEWS.index(x[0]))


def check_pages(base: str, bait: Bait) -> dict:
    out: dict = {"browser": _in_browser(base, lambda b: f"Chromium {b.app.version}"),
                 "pages": {}, "not_counted": [], "failures": []}
    (_, _, _, noticed), = compare(base, Visible(), ("/#/search",), redraw=3)
    out["control"] = {"change": "one letter of a product name", "noticed_in": noticed}
    if set(noticed) != set(LOOK):
        out["failures"].append(f"the control was noticed only in {noticed}")
    for view, n, tries, new in compare(base, bait, VIEWS):
        if not n:
            out["not_counted"].append(view)         # nothing on it was baited, so it shows nothing
            continue
        out["pages"][view] = {"answers_baited": n, "drawings_without_bait": tries}
        out["failures"] += [f"{view}: this {k} never appeared without bait in {tries} drawings" for k in new]
    clean, used, n = _in_browser(base, lambda b: (b.use(None)[0], *b.use(bait)))
    out["use"] = {"answers_baited": n, "same": clean == used, "steps": clean}
    if clean != used:
        out["failures"].append(f"use differs: {clean} against {used}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Certify bait for OWASP Juice Shop.")
    ap.add_argument("--port", type=int, default=23800)
    ap.add_argument("--out", type=Path, default=Path(CERTIFICATES))
    args = ap.parse_args()
    certificates, now = {}, datetime.now(timezone.utc).isoformat(timespec="seconds")
    with one_copy(args.port, name="adf-certify") as base:
        corpus = honest_answers(base)
        for bait_id in BAITS:
            assert bait_id in BAIT_SPECS
            bait = build_bait(bait_id, session_id="gate-certification", in_json=bait_id in JSON_NOTES)
            gate = InvisibilityGate().test(bait, corpus)
            pages = check_pages(base, bait)
            print(f"{bait_id}: {gate.injected_responses} of {gate.tested_responses} answers baited, "
                  f"median {gate.median_overhead_ms:.3f} ms; {len(pages['pages'])} pages compared, "
                  f"not counted: {pages['not_counted'] or 'none'}; use the same: {pages['use']['same']}")
            for reason in gate.failures + pages["failures"]:
                print("  FAILED:", reason)
            if gate.passed and not pages["failures"] and pages["pages"]:
                certificates[bait_id] = gate.certificate() | {"browser": pages}
    if not certificates:
        raise SystemExit("nothing certified; the certificate file was not changed")
    args.out.write_text(json.dumps({"generated": now, "gate_version": 1, "application": IMAGE,
                                    "certificates": certificates}, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
