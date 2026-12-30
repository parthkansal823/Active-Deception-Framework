"""An application that keeps its data in MariaDB (adf/protect/mariadb.py, adf/decoy/live.py): judge, report and own view, as tests/test_postgres.py and tests/test_postgres_view.py have it for PostgreSQL."""

from __future__ import annotations

import contextlib
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import httpx
import pytest

from adf.decoy.live import open_live
from adf.protect import mariadb
from adf.protect.breach import investigate
from adf.protect.check import Trial
from adf.protect.learn import Learner, Learnt, make_twin
from adf.protect.site import Copy, Site, free_ports
from tests import leaky_app, modern_app
from tests.test_judge import LOGIN, _adds, _asks, _judged, _me, _signs_in
from tests.test_own_view_modern import ANIL, BELA, CHAND
from tests.test_postgres_view import _until

try:
    mariadb.programs()
except RuntimeError as e:
    pytest.skip(str(e), allow_module_level=True)

ROOT = Path(__file__).resolve().parent.parent
APP = [sys.executable, "-B", str(ROOT / "tests" / "modern_app.py")]


@pytest.fixture(scope="module")
def real(tmp_path_factory):
    """A server that stands for the real one. Nobody here but this fixture may change anything on it."""
    there, folder = mariadb.Server(), tmp_path_factory.mktemp("real")
    with contextlib.closing(there.admin("mysql")) as conn:
        for name in ("clinic", "board", "kinds"):
            conn.execute(f"CREATE DATABASE {name} CHARACTER SET utf8mb4")
            conn.execute(f"GRANT ALL ON {name}.* TO app@'127.0.0.1'")
    leaky_app.fill_mariadb(there.address("clinic"), leaky_app.fill(folder / "clinic.db"))
    modern_app.fill_mariadb(there.address("board"), modern_app.fill(folder / "board.db"))
    yield there
    there.stop()


@pytest.fixture(scope="module")
def site(real) -> Site:
    return Site(f"{sys.executable} -B {Path(leaky_app.__file__)} {{port}} {{database}}", real.address("clinic"))


def _written(real) -> list:
    with contextlib.closing(real.admin("clinic")) as conn:
        return conn.execute("SHOW GLOBAL STATUS WHERE Variable_name IN ('Handler_write', 'Handler_update', 'Handler_delete')")


def test_the_same_verdicts_as_with_sqlite(site, real):
    """The sessions of tests/test_judge.py, with MariaDB's words where SQLite has others."""
    before = _written(real)
    out = _judged(site, _signs_in("own", "farouk"), _asks("dump", "zz' UNION SELECT id, email FROM users-- "), _me("own"), _asks("hex", "hours"), _asks("hex", "zz' UNION SELECT id, hex(password) FROM users WHERE id = 6-- "),
                  *(_asks("blind", f"hours%' AND ascii(substr((SELECT password FROM users WHERE id = 7), {k}, 1)) > {n}-- ") for k in range(1, 4) for n in (52, 56, 98)),
                  _signs_in("other", "greta"), _me("other"), _asks("words", "please select one from the list"), _asks("noise", "hours' OR 1=1-- "))
    assert {s for s, v in out.items() if v.hostile} == {"dump", "hex", "blind"}
    assert out["hex"].of_others == [1] and out["own"].accounts == ["farouk / farouk@clinic.example"]
    assert _written(real) == before, "nothing was written to the real server"


def test_what_an_attack_leaves_behind_is_held_against_nobody_else(site):
    """The second insert fails in some copies, depending on a password, and the counter has moved on in all of them or in some. Whoever comes later gets the same number everywhere."""
    is_hers = f"(SELECT substr(password, 1, 20) FROM users WHERE id = 9) = '{leaky_app.digest('pw-imani')[:20]}'"
    sneaks = "a'), ((SELECT substr(password, 1, 3) FROM users WHERE id = 4)) -- "
    sometimes = f"b'), (CASE WHEN {is_hers} THEN 'c' ELSE (SELECT id FROM users u WHERE id < 9) END) -- "
    out = _judged(site, _adds("early", "Before"), _adds("sneaks", sneaks), _adds("sometimes", sometimes), _adds("late", "After"), _asks("late", ""), _asks("reads", ""))
    assert out["sneaks"].of_others == [0] and out["sometimes"].hostile and not any(out[s].hostile for s in ("early", "late", "reads"))


def test_the_breach_report_names_them(site):
    sent = [_asks("s", "zz' UNION SELECT id, phone FROM users WHERE id IN (2, 5)-- "), _asks("s", "zz' UNION SELECT 1, said FROM letters WHERE user_id = 8-- ")]
    found = investigate(site, Learnt(login=LOGIN), sent, seed=3)
    assert {p.called.split(" / ")[0] for p in found.people} == {"bilal", "esther", "hiroshi"} and found.complete and not found.unlike_the_log


def _of(conn: sqlite3.Connection) -> dict[str, list]:
    return {t: sorted(map(repr, conn.execute(f'SELECT rowid, * FROM "{t}"'))) for t in ("users", "visits", "pages", "letters", "seen")}


def test_a_copy_holds_what_its_mirror_says(site, tmp_path):
    """All types, with other people in them, a row more and a row less, and no trigger that writes something more. It is there again for the application, which can go on numbering its rows."""
    site.snapshot(tmp_path / "now.sqlite")
    plan, _ = make_twin(tmp_path / "now.sqlite", tmp_path / "t", 5, {})
    assert {t.name for t in plan.tables.values() if t.personal} == {"users", "visits", "letters", "seen"}
    changed = tmp_path / "t" / "twin.sqlite"
    with contextlib.closing(sqlite3.connect(changed)) as conn:
        conn.execute("DELETE FROM pages WHERE id = 2")
        conn.execute("INSERT INTO pages (id, title, made) VALUES (40, 'Parking', '2026-12-31 00:00:00')")
        conn.execute("UPDATE users SET active = 0 WHERE id = 3")
        conn.commit()
        want = _of(conn)
    copy = Copy(site, changed, plan, free_ports(1)[0])
    try:
        with copy.look() as conn:
            got = _of(conn)
        for t in want:
            if t != "pages":                                # how long a title is, the database works out itself
                assert got[t] == want[t], t
        assert [x[:3] for x in map(eval, got["pages"])] == [(1, 1, "Opening hours"), (3, 3, "Our team"), (40, 40, "Parking")]
        assert httpx.post(copy.url + "/pages", json={"title": "New"}, trust_env=False).json() == {"number": 41}
        with contextlib.closing(mariadb.Connection(copy.database)) as conn:
            conn.execute("UPDATE users SET active = 1 WHERE id = 3")
            assert conn.execute("SELECT * FROM seen WHERE at = 'changed'").fetchall() == [(3, "changed")]
            assert conn.execute("SELECT DISTINCT DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()").fetchall() == [("app@127.0.0.1",)], "it may do no more than the application"
    finally:
        copy.stop()
    with contextlib.closing(mariadb.server().admin("mysql")) as conn:
        assert conn.execute("SELECT count(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ?", (copy.name,)).fetchone() == (0,), "and nothing is left of it"


def test_an_attacker_s_request_that_is_made_again_touches_no_file_here(site, tmp_path):
    secret, written = tmp_path / "secret", tmp_path / "written"
    secret.write_text("of this computer")
    tmp_path.chmod(0o777), secret.chmod(0o666)
    site.snapshot(tmp_path / "now.sqlite")
    here = mariadb.server()
    name = here.copy(tmp_path / "now.sqlite")
    try:
        with contextlib.closing(mariadb.Connection(here.address(name))) as conn:
            for wrong in (f"SELECT 1 INTO OUTFILE '{written}'", "CREATE USER more", "SELECT * FROM mysql.global_priv", "SET GLOBAL general_log = 1", "CREATE DATABASE more"):
                with pytest.raises(sqlite3.Error, match="denied"):
                    conn.execute(wrong)
            assert conn.execute(f"SELECT LOAD_FILE('{secret}')").fetchone() == (None,) and not written.exists()
    finally:
        here.drop(name)
    assert here.folder.stat().st_mode & 0o77 == 0 and not (here.folder / "first.sql").exists()
    with pytest.raises(sqlite3.Error, match="denied"):
        mariadb.Connection(f"mysql://app@127.0.0.1:{here.port}/mysql")
    with pytest.raises(sqlite3.Error, match="denied"):
        mariadb.Connection(f"mysql://root@127.0.0.1:{here.port}/mysql")
    with contextlib.closing(here.admin("mysql")) as conn:
        assert conn.execute("SELECT User, Host FROM mysql.global_priv WHERE User NOT IN ('mariadb.sys') ORDER BY 1").fetchall() == [("adf_admin", "127.0.0.1"), ("app", "127.0.0.1"), ("root", "localhost")]


def test_no_command_and_no_error_shows_a_password(site, monkeypatch, tmp_path):
    said, run = [], subprocess.run
    monkeypatch.setattr(mariadb.subprocess, "run", lambda words, **more: said.append(" ".join(map(str, words))) or run(words, **more))
    site.snapshot(tmp_path / "now.sqlite")
    ours = mariadb.server()
    assert [w.split()[0].rsplit("/")[-1] for w in said] == ["mariadb-dump", "mariadb"]
    assert not [w for w in said if ours.password in w or ours.app_password in w or site.database.split(":")[2].split("@")[0] in w]
    with pytest.raises((RuntimeError, sqlite3.Error)) as e:
        Site("x {port}", "mysql://shop:hunter2@127.0.0.1:1/none").snapshot(tmp_path / "x.sqlite")
    assert "hunter2" not in str(e.value)


def test_an_account_that_may_only_read_is_enough(real, tmp_path):
    """README.md says which rights it needs. Without the last one, functions the site keeps in its database are missing in the copies, and mariadb-dump does not say so."""
    with contextlib.closing(real.admin("clinic")) as conn:
        conn.execute("CREATE FUNCTION twice(x INT) RETURNS INT DETERMINISTIC RETURN 2 * x")
        conn.execute("CREATE VIEW names AS SELECT username FROM users")
        conn.execute("CREATE USER reader@'127.0.0.1' IDENTIFIED BY 'reads'")
        conn.execute("GRANT SELECT, SHOW VIEW, TRIGGER, SHOW CREATE ROUTINE ON clinic.* TO reader@'127.0.0.1'")
    here, address = mariadb.server(), f"mysql://reader:reads@127.0.0.1:{real.port}/clinic"
    try:
        here.template(address, tmp_path / "now.sqlite")
        name = here.copy(tmp_path / "now.sqlite")
        with contextlib.closing(mariadb.Connection(here.address(name))) as conn:
            assert conn.execute("SELECT twice(21), (SELECT count(*) FROM names), (SELECT count(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE())").fetchone() == (42, 12, 2)
        here.drop(name)
        assert open_live(address, "a test").execute('SELECT count(*) FROM "users"').fetchone() == (12,)
    finally:
        with contextlib.closing(real.admin("clinic")) as conn:
            conn.execute("DROP FUNCTION twice"), conn.execute("DROP VIEW names"), conn.execute("DROP USER reader@'127.0.0.1'")


def test_the_mirror_knows_what_a_column_does_not_take(site, tmp_path):
    site.snapshot(tmp_path / "now.sqlite")
    with contextlib.closing(sqlite3.connect(tmp_path / "now.sqlite")) as conn:
        for wrong in ("UPDATE letters SET colour = 'grey'", "UPDATE visits SET was = 'dead'", "UPDATE users SET role = 'chief'", "UPDATE users SET username = NULL"):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(wrong)


# -- own view -------------------------------------------------------------------------------------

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


def test_what_people_share_while_it_runs_is_seen_at_once_and_no_longer_when_they_take_it_back(learnt, real):
    (learnt / "passed").write_text("tests")
    port, at = free_ports(2)
    app = subprocess.Popen([*APP, str(port), real.address("board")])
    shield = subprocess.Popen([sys.executable, "-B", "-m", "adf.protect", "serve", "--site", str(learnt), "--application", f"http://127.0.0.1:{port}", "--port", str(at)], cwd=ROOT, stdout=subprocess.PIPE, text=True)
    try:
        assert shield.stdout.readline().startswith("Protected")
        with contextlib.ExitStack() as browsers, contextlib.closing(real.admin("board")) as conn:
            c, bela, chand, anil = (browsers.enter_context(httpx.Client(base_url=f"http://127.0.0.1:{at}", trust_env=False, timeout=20)) for _ in range(4))
            for browser, who in ((bela, BELA), (chand, CHAND), (anil, ANIL)):
                browser.headers["Authorization"] = f"Bearer {browser.post('/api/enter', json={'handle': who['handle'], 'pass': who['password']}).json()['sessionKey']}"
            assert "Real secret words" in httpx.get(f"http://127.0.0.1:{port}/api/posts?audience=SECRET", trust_env=False).text
            assert "Real" not in c.get("/api/posts?audience=SECRET").text and "Real public words written by bela" in c.get("/api/posts").text
            assert bela.get("/api/me").json()["mail"] == BELA["mail"] and CHAND["mail"] not in bela.get("/api/accounts/3").text
            for body, audience in (("Tea at five for everybody", "PUBLIC"), ("Only for my own eyes", "SECRET")):
                assert bela.post("/api/posts", json={"body": body, "audience": audience}).status_code == 200
            sees = lambda: "Tea at five for everybody" in c.get("/api/posts").text
            assert _until(sees)
            assert "Only for my own eyes" not in c.get("/api/posts?audience=SECRET").text and "Only for my own eyes" in bela.get("/api/posts").text
            for (number,) in conn.execute("SELECT ID FROM information_schema.PROCESSLIST WHERE USER = 'app'"):                # as if the server had been started again
                with contextlib.suppress(sqlite3.Error):
                    conn.execute(f"KILL {number}")
            conn.execute("UPDATE post SET audience = 'SECRET' WHERE body = 'Tea at five for everybody'")
            assert _until(lambda: not sees())
            room = lambda who: "Real room of anil" in who.get("/api/v2/rooms/1").text
            assert _until(lambda: room(anil) and room(bela)) and not room(chand)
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
    with pytest.raises(sqlite3.Error, match="READ ONLY"):
        live.execute("UPDATE post SET body = 'x'")
    before = live.version()
    live.execute("SELECT count(*) FROM post")
    assert live.version() == before, "reading is no change"
    with contextlib.closing(real.admin("board")) as conn:
        with conn.transaction():
            conn.execute("UPDATE account SET full_name = 'Somebody Else' WHERE id = 9")
            with live.at_once():
                held = live.version(), live.execute("SELECT full_name FROM account WHERE id = ?", (9,)).fetchone()
        assert held[1] == ("Isha Realname",) and live.version() not in (before, held[0]), "a change that is being made, and the same when it is done, are not one state"
        assert live.execute("SELECT full_name FROM account WHERE id = ?", (9,)).fetchone() == ("Somebody Else",)
        conn.execute("UPDATE account SET full_name = 'Isha Realname' WHERE id = 9")
    (row,), = live.execute('SELECT "rowid" FROM "post" WHERE body = ?', ("Real team words written by gita",))
    assert live.execute('SELECT body, audience FROM "post" WHERE "rowid" IN (?)', (row,)).fetchall() == [("Real team words written by gita", "TEAM")]
    pairs = live.execute('SELECT rowid, "account_id" FROM "room_person" WHERE "room_id" = ?', (1,)).fetchall()
    assert live.execute('SELECT "account_id" FROM "room_person" WHERE rowid IN (?)', (pairs[0][0],)).fetchall() == [(pairs[0][1],)], "a table without a key of its own"


def test_a_change_during_the_look_is_not_missed(real):
    """What is new is asked before the transaction begins. A change between the two is read again, instead of being taken for known."""
    live = open_live(real.address("board"), "a test")
    with contextlib.closing(real.admin("board")) as conn:
        for n in range(20):
            writer = threading.Thread(target=conn.execute, args=(f"UPDATE room SET about = 'n{n}' WHERE id = 5",))
            writer.start()
            with live.at_once():
                known, seen = live.version(), live.execute("SELECT about FROM room WHERE id = 5").fetchone()
            writer.join()
            assert seen == (f"n{n}",) or live.version() != known
        conn.execute("UPDATE room SET about = NULL WHERE id = 5")


def test_values_are_what_the_twin_calls_them(real, tmp_path):
    with contextlib.closing(mariadb.Connection(real.address("kinds"))) as conn:
        conn.execute("CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, a BOOLEAN, b DECIMAL(8,2), c DATETIME(3), d JSON, e SET('x','y'), f DOUBLE, g VARBINARY(9), h CHAR(5), i BIT(4), j DATE, k TIME, l YEAR)")
        conn.execute("""INSERT INTO t (a, b, c, d, e, f, g, h, i, j, k, l) VALUES (true, 12.50, '2026-12-30 10:05:00.250', '{"a":  [1, "x\\ny"]}', 'x,y', 0.1, 0x00ff, 'ab', 5, '2026-12-30', '25:00:01', 2026)""")
    mariadb.server().template(real.address("kinds"), tmp_path / "mirror.sqlite")
    with contextlib.closing(sqlite3.connect(tmp_path / "mirror.sqlite")) as mirror:
        (row,) = mirror.execute("SELECT * FROM t").fetchall()
        assert open_live(real.address("kinds"), "a test").execute("SELECT * FROM t").fetchall() == [row]
    assert row[1:4] == (1, 12.5, "2026-12-30 10:05:00.250") and row[7:10] == (b"\x00\xff", "ab", 5)


def test_the_server_goes_away_with_its_data():
    there = mariadb.Server()
    there.stop()
    assert not there.folder.exists()
    with pytest.raises(sqlite3.Error):
        there.admin("mysql")
