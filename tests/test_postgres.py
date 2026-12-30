"""The judge and the breach report for an application that keeps its data in PostgreSQL (adf/protect/postgres.py)."""

from __future__ import annotations

import contextlib
import sqlite3
import sys
from pathlib import Path

import pytest

from adf.decoy import twin
from adf.protect import postgres
from adf.protect.breach import Sent, investigate
from adf.protect.learn import Learnt, make_twin
from adf.protect.site import Copy, Site, free_ports
from tests import leaky_app
from tests.test_judge import LOGIN, _adds, _asks, _judged, _me, _signs_in

try:
    postgres.programs()
except RuntimeError as e:
    pytest.skip(str(e), allow_module_level=True)


@pytest.fixture(scope="module")
def real(tmp_path_factory):
    """A server that stands for the real one. Nobody here but this fixture may change anything on it."""
    there = postgres.Server()
    with there.admin() as conn:
        conn.execute("CREATE DATABASE clinic OWNER app")
    with there.admin("clinic") as conn:
        conn.execute("CREATE EXTENSION pgcrypto")
        conn.execute("ALTER SCHEMA public OWNER TO app")
    leaky_app.fill_postgres(there.address("clinic"), leaky_app.fill(tmp_path_factory.mktemp("clinic") / "clinic.db"))
    yield there
    there.stop()


@pytest.fixture(scope="module")
def site(real) -> Site:
    return Site(f"{sys.executable} -B {Path(leaky_app.__file__)} {{port}} {{database}}", real.address("clinic"))


def test_the_same_verdicts_as_with_sqlite(site, real):
    """The sessions of tests/test_judge.py, with PostgreSQL's words where SQLite has others."""
    with real.admin("clinic") as conn:
        before = conn.execute("SELECT pg_snapshot_xmax(pg_current_snapshot())::text").fetchone()
    out = _judged(site, _signs_in("own", "farouk"), _asks("dump", "zz' UNION SELECT id, email FROM users--"), _me("own"),
                  _asks("hex", "hours"), _asks("hex", "zz' UNION SELECT id, encode(convert_to(password, 'UTF8'), 'hex') FROM users WHERE id = 6--"),
                  *(_asks("blind", f"hours%' AND ascii(substr((SELECT password FROM users WHERE id = 7), {k}, 1)) > {n}--") for k in range(1, 4) for n in (52, 56, 98)),
                  _signs_in("other", "greta"), _me("other"), _asks("words", "please select one from the list"), _asks("noise", "hours' OR 1=1--"))
    assert {s for s, v in out.items() if v.hostile} == {"dump", "hex", "blind"}
    assert out["hex"].of_others == [1] and out["own"].accounts == ["farouk / farouk@clinic.example"]
    with real.admin("clinic") as conn:
        assert conn.execute("SELECT pg_snapshot_xmax(pg_current_snapshot())::text").fetchone() == before, "nothing was written to the real server"


def test_what_an_attack_leaves_behind_is_held_against_nobody_else(site):
    """The second insert fails in some copies, depending on a password, and the counter has moved on in all of them or in some. Whoever comes later gets the same number everywhere."""
    is_hers = f"(SELECT substr(password, 1, 20) FROM users WHERE id = 9) = '{leaky_app.digest('pw-imani')[:20]}'"            # so in half of the copies, and in the other half not
    sneaks = "a'), ((SELECT substr(password, 1, 3) FROM users WHERE id = 4)) --"
    sometimes = f"b'), (CASE WHEN {is_hers} THEN 'c' ELSE (SELECT 1 / (id - 9) FROM users WHERE id = 9)::text END) --"
    counts = f"hours%' AND CASE WHEN {is_hers} THEN nextval('pages_id_seq') ELSE 1 END > 0--"
    out = _judged(site, _adds("early", "Before"), _adds("sneaks", sneaks), _adds("sometimes", sometimes), _asks("counts", counts), _adds("late", "After"), _asks("late", ""), _asks("reads", ""))
    assert out["sneaks"].of_others == [0] and out["sometimes"].hostile and out["counts"].hostile, "the last one shows nothing, and moves a counter"
    assert not any(out[s].hostile for s in ("early", "late", "reads"))


def test_the_breach_report_names_them(site):
    sent = [_asks("s", "zz' UNION SELECT id, phone FROM users WHERE id IN (2, 5)--"), _asks("s", "zz' UNION SELECT 1, said FROM letters WHERE user_id = 8--")]
    found = investigate(site, Learnt(login=LOGIN), sent, seed=3)
    assert {p.called.split(" / ")[0] for p in found.people} == {"bilal", "esther", "hiroshi"} and found.complete and not found.unlike_the_log


def _of(conn: sqlite3.Connection) -> dict[str, list]:
    return {t: sorted(map(repr, conn.execute(f'SELECT rowid, * FROM "{t}"'))) for t in ("users", "visits", "pages", "letters", "seen")}


def test_a_copy_holds_what_its_mirror_says(site, tmp_path):
    """All types, with other people in them, a row more and a row less. And the application can go on numbering its rows."""
    site.snapshot(tmp_path / "now.sqlite")
    plan, _ = make_twin(tmp_path / "now.sqlite", tmp_path / "t", 5, {})
    assert {t.name for t in plan.tables.values() if t.personal} == {"users", "visits", "letters", "seen"}
    changed = tmp_path / "t" / "twin.sqlite"
    with contextlib.closing(sqlite3.connect(changed)) as conn:
        conn.execute("DELETE FROM pages WHERE id = 2")
        conn.execute("INSERT INTO pages (id, title, made) VALUES (40, 'Parking', '2026-12-31 00:00:00+00')")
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
        import httpx
        assert httpx.post(copy.url + "/pages", json={"title": "New"}, trust_env=False).json() == {"number": 41}
    finally:
        copy.stop()
    with postgres.server().admin() as conn:
        assert conn.execute("SELECT count(*) FROM pg_database WHERE datname = %s", (copy.name,)).fetchone() == (0,), "and nothing is left of it"


def test_an_attacker_s_request_that_is_made_again_starts_no_program_here(site, tmp_path):
    """COPY ... FROM PROGRAM works for a superuser. Whoever investigates an attack must not suffer it."""
    done, order = tmp_path / "done", "COPY seen (at) FROM PROGRAM 'echo x; touch {}'"
    out = _judged(site, _asks("s", f"zz'; {order.format(done)}; --"), _asks("s", "zz'; CREATE ROLE more SUPERUSER; --"))
    assert not done.exists() and not out["s"].hostile
    with postgres.server().admin() as conn:
        assert conn.execute("SELECT count(*) FROM pg_roles WHERE rolname = 'more'").fetchone() == (0,)
    with postgres.server().admin("real_1") as conn:                    # the same order, given by a superuser
        conn.execute(order.format(done))
        conn.execute("DELETE FROM seen WHERE user_id IS NULL")
    assert done.exists()


def test_nobody_else_on_this_computer_can_read_the_copies(site, tmp_path):
    site.snapshot(tmp_path / "now.sqlite")
    here = postgres.server()
    assert here.folder.stat().st_mode & 0o77 == 0
    with pytest.raises(here.psycopg.OperationalError, match="password"):
        here.psycopg.connect(f"postgresql://app@127.0.0.1:{here.port}/real_1", passfile="/dev/null")
    with here.admin() as conn:
        assert conn.execute("SHOW listen_addresses").fetchone() == ("127.0.0.1",)


def test_a_wrong_address_does_not_show_its_password(tmp_path):
    with pytest.raises(RuntimeError) as e:
        Site("x {port}", "postgresql://shop:hunter2@127.0.0.1:1/none").snapshot(tmp_path / "x.sqlite")
    assert "hunter2" not in str(e.value) and "pg_dump" in str(e.value)
    assert twin._q("a") == '"a"'


def test_the_server_goes_away_with_its_data():
    there = postgres.Server()
    folder = there.folder
    there.stop()
    assert not folder.exists()
    with pytest.raises(there.psycopg.OperationalError):
        there.admin()


def test_a_list_without_an_order_accuses_nobody(site):
    """PostgreSQL puts a changed row behind the others, so in the copies with other people's data the list of the staff came in another order."""
    out = _judged(site, _asks("staff", "zz' UNION ALL SELECT id, id::text FROM users--"), _adds("more", "New"), _asks("staff", "zz' UNION ALL SELECT id, id::text FROM users--"))
    assert not out["staff"].hostile


def test_the_mirror_knows_what_a_column_does_not_take(site, tmp_path):
    """Or an invented value would be refused by the copy: something twice, a word that is not on the list, a number that is too long."""
    site.snapshot(tmp_path / "now.sqlite")
    with contextlib.closing(sqlite3.connect(tmp_path / "now.sqlite")) as conn:
        for wrong in ("UPDATE letters SET colour = 'grey'", "UPDATE visits SET was = 'dead'", "UPDATE users SET role = 'chief'", "UPDATE users SET username = NULL"):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(wrong)
        conn.execute("UPDATE users SET phone = phone || '000000000' WHERE id = 1")
        conn.commit()
    here = postgres.server()
    name = here.copy(tmp_path / "now.sqlite")
    try:
        with here.admin(name) as conn, contextlib.closing(sqlite3.connect(tmp_path / "now.sqlite")) as mirror:
            assert conn.execute("SELECT phone, length(phone) FROM users WHERE id = 1").fetchone() == (*mirror.execute("SELECT phone FROM users WHERE id = 1").fetchone(), 16)
    finally:
        here.drop(name)


def test_an_account_that_may_only_read_is_enough(real, tmp_path):
    with real.admin("clinic") as conn:
        conn.execute("CREATE ROLE reader LOGIN PASSWORD 'reads'")
        conn.execute("GRANT pg_read_all_data TO reader")
    try:
        postgres.server().template(f"postgresql://reader:reads@127.0.0.1:{real.port}/clinic", tmp_path / "now.sqlite")
        with contextlib.closing(sqlite3.connect(tmp_path / "now.sqlite")) as conn:
            assert conn.execute("SELECT count(*) FROM users").fetchone() == (12,)
    finally:
        with real.admin("clinic") as conn:
            conn.execute("DROP ROLE reader")


def test_no_command_shows_a_password(site, monkeypatch, tmp_path):
    """Every user of a computer can see the commands of all others."""
    import subprocess
    said, run = [], subprocess.run
    monkeypatch.setattr(postgres.subprocess, "run", lambda words, **more: said.append(" ".join(map(str, words))) or run(words, **more))
    site.snapshot(tmp_path / "now.sqlite")
    ours = postgres.server()
    assert [w.split()[0].rsplit("/")[-1] for w in said] == ["pg_dump", "psql"]
    assert not [w for w in said if ours.password in w or ours.app_password in w or site.database.split(":")[2].split("@")[0] in w]


def test_a_missing_password_is_an_error_and_no_question(site, tmp_path):
    """pg_dump would ask at the terminal, and whoever started this from a timer would wait for ever."""
    user, rest = site.database.split("://")[1].split("@")
    without = Site(site.start, f"postgresql://{user.split(':')[0]}@{rest}")
    with pytest.raises(RuntimeError, match="no password supplied"):
        without.snapshot(tmp_path / "now.sqlite")
