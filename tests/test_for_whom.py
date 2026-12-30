"""
A program that serves many people with one account (`serve --for-whom`), such as a chat assistant: it says for whom it asks, with that
person's own session token, and gets the real data of that person only. And the site's only member of staff can open their pages.
"""

from __future__ import annotations

import contextlib
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest
from fastapi import Request

from adf.protect.learn import Learnt
from adf.proxy.session import SessionRegistry
from adf.protect.site import free_ports
from demo import clinic
from tests import staff_app

ROOT, FOR = Path(__file__).resolve().parents[1], "X-On-Behalf-Of"
PEOPLE = {p["id"]: p for p in clinic.people()}
PRIVATE = {str(p[c]): p["id"] for p in PEOPLE.values() for c in ("username", "full_name", "email", "phone")}
ZOYA, GAURI = 25, 7


class Clinic:
    def __init__(self, folder: Path, url: str, learnt: Learnt) -> None:
        self.folder, self.url, self.learnt = folder, url, learnt
        self.desk = self.token(**staff_app.DESK)
        self.of = {n: self.token(PEOPLE[n]["username"], PEOPLE[n]["password"]) for n in (ZOYA, GAURI)}

    def token(self, username: str, password: str) -> str:
        return httpx.post(self.url + "/api/login", json={"username": username, "password": password}, trust_env=False, timeout=30).json()["token"]

    def assistant(self, token: str = "", keeps: httpx.Client | None = None) -> httpx.Client:
        c = keeps or httpx.Client(base_url=self.url, trust_env=False, timeout=30, headers={"Authorization": f"Bearer {self.desk}"})
        c.headers.pop(FOR, None)
        c.headers.update({FOR: token} if token else {})
        return c

    def phone(self, n: int) -> str:
        with contextlib.closing(sqlite3.connect(self.folder / "clinic.db")) as conn:
            return conn.execute("SELECT phone FROM patients WHERE id = ?", (n,)).fetchone()[0]


def real(text: str) -> set[int]:
    """Whose real data is in it?"""
    return {n for v, n in PRIVATE.items() if v in text}


@pytest.fixture(scope="module")
def site():
    with tempfile.TemporaryDirectory(prefix="adf-staff-") as d:
        folder, running = Path(d), []
        staff_app.fill(folder / "clinic.db")
        start = f"{shlex.quote(sys.executable)} -B {shlex.quote(str(ROOT / 'tests' / 'staff_app.py'))} {{port}} {{data}}"
        subprocess.run([sys.executable, "-B", "-m", "adf.protect", "learn", "--start", start, "--database", str(folder / "clinic.db"), "--out", str(folder / "site"), "--no-questions"],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL, timeout=120)
        behind, port = free_ports(2)
        try:
            running.append(subprocess.Popen([sys.executable, "-B", str(ROOT / "tests" / "staff_app.py"), str(behind), str(folder)], cwd=ROOT))
            running.append(subprocess.Popen([sys.executable, "-B", "-m", "adf.protect", "serve", "--site", str(folder / "site"), "--application", f"http://127.0.0.1:{behind}",
                                             "--port", str(port), "--try-changes", "hold", "--for-whom", FOR, "--assistant", staff_app.DESK["username"]], cwd=ROOT, stdout=subprocess.DEVNULL))
            for url in (f"http://127.0.0.1:{behind}", f"http://127.0.0.1:{port}"):
                end = time.monotonic() + 60
                while True:
                    with contextlib.suppress(httpx.HTTPError):
                        httpx.get(url + "/api/doctors", trust_env=False, timeout=5)
                        break
                    assert time.monotonic() < end, f"nothing answers at {url}"
                    time.sleep(0.2)
            yield Clinic(folder, url, Learnt.load(folder / "site" / "learnt.json"))
        finally:
            for p in reversed(running):
                p.terminate()
            for p in running:
                p.wait(20)


def test_the_only_member_of_staff_keeps_the_word_by_which_they_are_let_in(site):
    assert site.learnt.overrides == {"patients.role": "keep"}
    assert any("`patients.role` decides" in s and "staff" in s for s in site.learnt.said)


@pytest.mark.parametrize("path", ["/api/staff/patients", f"/api/staff/patients/{ZOYA}", f"/api/staff/patients/{GAURI}", "/api/staff/patients?name=a"])
def test_whoever_names_nobody_gets_nobody(site, path):
    for token in ("", "f" * 32):
        r = site.assistant(token).get(path)
        assert r.status_code == 200 and r.json() and not real(r.text)


def test_the_assistant_gets_the_data_of_the_one_it_asks_for_and_of_nobody_else(site):
    for n, other in ((ZOYA, GAURI), (GAURI, ZOYA), (ZOYA, GAURI)):
        c = site.assistant(site.of[n])
        assert c.get(f"/api/staff/patients/{n}").json()["full_name"] == PEOPLE[n]["full_name"]
        assert [p["id"] for p in c.get("/api/staff/patients", params={"name": PEOPLE[n]["full_name"]}).json()] == [n], "a name is understood in the copy too"
        assert real(c.get("/api/staff/patients").text) == {n}
        assert not real(c.get(f"/api/staff/patients/{other}").text)
        assert not real(c.get("/api/staff/patients", params={"name": PEOPLE[other]["full_name"]}).text)


def test_one_connection_for_everybody_mixes_nobody(site):
    """A program keeps its cookies, and the proxy's own is among them."""
    c = site.assistant()
    for n in (ZOYA, GAURI, 0, ZOYA, 0, GAURI):
        site.assistant(site.of.get(n, ""), keeps=c)
        assert real(c.get("/api/staff/patients").text) == ({n} if n else set())


def test_a_person_who_uses_that_header_themselves_gains_nothing(site):
    me = httpx.Client(base_url=site.url, trust_env=False, timeout=30, headers={"Authorization": f"Bearer {site.of[ZOYA]}"})
    for token in ("", site.of[ZOYA], "f" * 32):
        assert me.get(f"/api/staff/patients/{GAURI}", headers={FOR: token} if token else {}).status_code == 403
        assert real(me.get("/api/me", headers={FOR: token} if token else {}).text) <= {ZOYA}


def test_from_anybody_else_the_header_means_nothing(site):
    """Or whoever was caught would be somebody new with every value they think of."""
    def session(c: httpx.Client, header: str = "") -> str:
        c.cookies.clear()                       # known by the application's token alone
        return next(v for k, v in c.get("/api/me", headers={FOR: header} if header else {}).cookies.items() if v.startswith("sid-"))
    me = httpx.Client(base_url=site.url, trust_env=False, timeout=30, headers={"Authorization": f"Bearer {site.of[ZOYA]}"})
    assert len({session(me, h) for h in ("", "a" * 32, "b" * 32, site.of[GAURI], site.of[ZOYA])}) == 1
    desk = site.assistant()
    assert len({session(desk, h) for h in ("", site.of[GAURI], site.of[ZOYA])}) == 3, "an assistant is another visitor for each person"


def test_it_changes_what_belongs_to_that_person_and_nothing_else(site):
    before, mine, new = site.phone(GAURI), site.assistant(site.of[ZOYA]), "+91 9811111111"
    assert mine.post(f"/api/staff/patients/{ZOYA}", json={"phone": new}).json()["phone"] == new and site.phone(ZOYA) == new
    assert httpx.get(site.url + "/api/me", headers={"Authorization": f"Bearer {site.of[ZOYA]}"}, trust_env=False).json()["phone"] == new, "it is theirs, and not the assistant's"
    held = mine.post(f"/api/staff/patients/{GAURI}", json={"phone": "+91 9822222222"})
    assert held.status_code == 200 and not real(held.text) and site.phone(GAURI) == before
    # what one person talked it into is not held against the next
    assert site.assistant(site.of[GAURI]).post(f"/api/staff/patients/{GAURI}", json={"phone": "+91 9833333333"}).status_code == 200
    assert site.phone(GAURI) == "+91 9833333333"


def test_it_cannot_be_talked_into_changing_itself(site):
    with contextlib.closing(sqlite3.connect(site.folder / "clinic.db")) as conn:
        before = conn.execute("SELECT * FROM patients WHERE id = 31").fetchall()
        for token in (site.of[ZOYA], "f" * 32):
            assert site.assistant(token).post("/api/staff/patients/31", json={"phone": "+91 9844444444"}).status_code == 200
            assert conn.execute("SELECT * FROM patients WHERE id = 31").fetchall() == before


def test_the_front_desk_itself_may_still_change_every_record(site):
    assert site.assistant().post(f"/api/staff/patients/{GAURI}", json={"phone": "+91 9855555555"}).status_code == 200
    assert site.phone(GAURI) == "+91 9855555555"


def test_an_assistant_with_a_key_is_not_taken_for_the_person_it_asks_for():
    """It carries no session of the application, only the person's token in that header."""
    known = SessionRegistry(app_cookie="visit", token_fields=("token",), for_whom="x-on-behalf-of")
    known.is_assistant = lambda request: "x-key" in request.headers
    ask = lambda **headers: known.resolve(Request({"type": "http", "client": ("127.0.0.1", 1), "headers": [(k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()]}))[0]
    theirs = ask()
    known.learn(theirs, [], b'{"token": "0123456789abcdef0123"}')
    assert ask(authorization="Bearer 0123456789abcdef0123") == theirs
    through = ask(x_key="k", x_on_behalf_of="0123456789abcdef0123")
    assert through != theirs and ask(x_key="k", x_on_behalf_of="0123456789abcdef0123") == through


@pytest.mark.parametrize("words", [("--for-whom", FOR), ("--assistant", "frontdesk")])
def test_the_header_and_the_account_that_may_use_it_belong_together(words):
    r = subprocess.run([sys.executable, "-B", "-m", "adf.protect", "serve", "--application", "http://127.0.0.1:1", *words], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert r.returncode and "belong together" in r.stderr
