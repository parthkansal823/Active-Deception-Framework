"""
Own view for an application whose data is in PostgreSQL (adf/decoy/live.py, adf/protect/postgres.py): the board of tests/modern_app.py, where people share posts and let others into their
rooms while it is running. What it does on SQLite is in tests/test_protect.py and tests/test_own_view_modern.py.
"""

from __future__ import annotations

import contextlib
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from adf.decoy.live import open_live
from adf.protect import postgres
from adf.protect.check import Trial
from adf.protect.learn import Learner, Learnt
from adf.protect.site import Site, free_ports
from tests import modern_app
from tests.test_own_view_modern import ANIL, BELA, CHAND

try:
    postgres.programs()
except RuntimeError as e:
    pytest.skip(str(e), allow_module_level=True)

ROOT = Path(__file__).resolve().parent.parent
APP = [sys.executable, "-B", str(ROOT / "tests" / "modern_app.py")]


@pytest.fixture(scope="module")
def real(tmp_path_factory):
    there = postgres.Server()
    with there.admin() as conn:
        conn.execute("CREATE DATABASE board OWNER app")
    with there.admin("board") as conn:
        conn.execute("ALTER SCHEMA public OWNER TO app")
    modern_app.fill_postgres(there.address("board"), modern_app.fill(tmp_path_factory.mktemp("board") / "board.db"))
    yield there
    there.stop()


@pytest.fixture(scope="module")
def learnt(real, tmp_path_factory):
    folder = tmp_path_factory.mktemp("site")
    site = Site(f"{' '.join(APP)} {{port}} {{database}}", real.address("board"))
    Learner(site, seed=11).learn().save(folder / "learnt.json")
    site.save(folder / "site.json")
    return folder


def test_it_learns_the_same_and_the_trial_lets_nothing_out(learnt):
    out = Learnt.load(learnt / "learnt.json")
    assert out.settings["ADF_DECOY__SHARED_ROWS"] == "post[audience=PUBLIC], post[audience=TEAM]:members"
    assert out.settings["ADF_DECOY__MEMBER_ROWS"] == "room_person.account_id>room_id" and not out.missing
    report = Trial(Site.load(learnt / "site.json"), out, seed=12).run()
    assert report.passed and report.out == 0 < report.out_without and any("post.body" in h for h in report.holes)


def _until(ask, seconds: float = 6) -> bool:
    """A change is seen within half a second and a request."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if ask():
            return True
        time.sleep(0.2)
    return False


def test_what_people_share_while_it_runs_is_seen_at_once_and_no_longer_when_they_take_it_back(learnt, real):
    (learnt / "passed").write_text("tests")
    port, at = free_ports(2)
    app = subprocess.Popen([*APP, str(port), real.address("board")])
    shield = subprocess.Popen([sys.executable, "-B", "-m", "adf.protect", "serve", "--site", str(learnt), "--application", f"http://127.0.0.1:{port}", "--port", str(at)],
                              cwd=ROOT, stdout=subprocess.PIPE, text=True)
    try:
        assert shield.stdout.readline().startswith("Protected")
        with contextlib.ExitStack() as browsers, real.admin("board") as conn:
            c, bela, chand, anil = (browsers.enter_context(httpx.Client(base_url=f"http://127.0.0.1:{at}", trust_env=False, timeout=20)) for _ in range(4))
            for browser, who in ((bela, BELA), (chand, CHAND), (anil, ANIL)):
                browser.headers["Authorization"] = f"Bearer {browser.post('/api/enter', json={'handle': who['handle'], 'pass': who['password']}).json()['sessionKey']}"
            assert "Real secret words" in httpx.get(f"http://127.0.0.1:{port}/api/posts?audience=SECRET", trust_env=False).text
            assert "Real" not in c.get("/api/posts?audience=SECRET").text and "Real public words written by bela" in c.get("/api/posts").text
            assert bela.get("/api/me").json()["mail"] == BELA["mail"] and CHAND["mail"] not in bela.get("/api/accounts/3").text

            for body, audience in (("Tea at five for everybody", "PUBLIC"), ("Only for my own eyes", "SECRET")):
                assert bela.post("/api/posts", json={"body": body, "audience": audience}).status_code == 200
            sees = lambda: "Tea at five for everybody" in c.get("/api/posts").text
            assert _until(sees), "written after the start, and open to everybody by the column that says so"
            assert "Only for my own eyes" not in c.get("/api/posts?audience=SECRET").text and "Only for my own eyes" in bela.get("/api/posts").text
            conn.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'adf (reads only)'")          # as if the server had been started again
            conn.execute("UPDATE post SET audience = 'SECRET' WHERE body = 'Tea at five for everybody'")
            assert _until(lambda: not sees())

            room = lambda who: "Real room of anil" in who.get("/api/v2/rooms/1").text
            assert _until(lambda: room(anil) and room(bela)) and not room(chand), "everybody has let the next one in"
            conn.execute("DELETE FROM room_person WHERE account_id = 2 AND room_id = 1")
            assert _until(lambda: not room(bela)) and room(anil)
            conn.execute("INSERT INTO room_person VALUES (2, 1)")
            assert _until(lambda: room(bela))
    finally:
        for p in (shield, app):
            p.terminate()
            p.wait(20)


def test_it_only_reads_and_notices_every_change(real):
    live = open_live(real.address("board"), "a test")
    with pytest.raises(sqlite3.Error, match="read-only"):
        live.execute("UPDATE post SET body = 'x'")
    before = live.version()
    live.execute("SELECT count(*) FROM post")
    assert live.version() == before, "reading is no change"
    with real.admin("board") as conn, conn.transaction():
        conn.execute("UPDATE account SET full_name = 'Somebody Else' WHERE id = 9")
        still = live.version()
        with live.at_once():
            held = live.version(), live.execute("SELECT full_name FROM account WHERE id = ?", (9,)).fetchone()
    assert live.version() not in (before, still), "a change that is being made, and the same when it is done, are not one state"
    assert held[1] == ("Isha Realname",) and live.execute("SELECT full_name FROM account WHERE id = ?", (9,)).fetchone() == ("Somebody Else",)
    (row,), = live.execute('SELECT "rowid" FROM post WHERE body = ?', ("Real team words written by gita",))
    assert live.execute('SELECT body, audience FROM post WHERE "rowid" IN (?)', (row,)).fetchall() == [("Real team words written by gita", "TEAM")]
    with real.admin("board") as conn:
        conn.execute("UPDATE account SET full_name = 'Isha Realname' WHERE id = 9")


def test_values_are_what_the_twin_calls_them(real, tmp_path):
    """The twin knows a value as the mirror has it: a yes is 1, an address, a date or JSON is text."""
    with real.admin() as conn:
        conn.execute("CREATE DATABASE kinds OWNER app")
    with real.admin("kinds") as conn:
        conn.execute("ALTER SCHEMA public OWNER TO app")
    with real.psycopg.connect(real.address("kinds"), autocommit=True) as conn:
        conn.execute("CREATE TABLE t (id SERIAL PRIMARY KEY, a BOOLEAN, b NUMERIC(8,2), c TIMESTAMPTZ, d JSONB, e UUID, f TEXT[], g BYTEA, h CHAR(5), i INET, j DATE, k INTERVAL)")
        conn.execute("INSERT INTO t (a, b, c, d, e, f, g, h, i, j, k) VALUES (true, 12.50, '2026-12-30 10:05+05:30', '{\"a\":  [1]}', '00000000-0000-0000-0000-00000000002a', '{x,\"y z\"}', '\\x00ff', 'ab', '10.0.0.1', '2026-12-30', '1 day')")
    try:
        postgres.server().template(real.address("kinds"), tmp_path / "mirror.sqlite")
        with contextlib.closing(sqlite3.connect(tmp_path / "mirror.sqlite")) as mirror:
            assert open_live(real.address("kinds"), "a test").execute("SELECT * FROM t").fetchall() == mirror.execute("SELECT * FROM t").fetchall()
    finally:
        with real.admin() as conn:
            conn.execute("DROP DATABASE kinds WITH (FORCE)")


def test_a_server_that_cannot_be_reached_is_said_before_the_start(real):
    with pytest.raises(ValueError, match="decoy.shared_rows needs decoy.live_database") as e:
        open_live(real.address("board").replace(real.app_password, "wrong-secret"), "decoy.shared_rows")
    assert "wrong-secret" not in str(e.value)
