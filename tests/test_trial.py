"""
Changes are tried on a copy first (adf/proxy/trial.py): is it seen whose rows a statement touches, and is the copy afterwards as it was?
"""

from __future__ import annotations

import contextlib
import shutil
import sqlite3

import pytest

from adf.decoy.twin import Own, Plan, Table
from adf.proxy.trial import Trial

SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, email TEXT, password TEXT, role TEXT DEFAULT 'user', updated INTEGER DEFAULT 7);
CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id), body TEXT, updated INTEGER DEFAULT 7);
CREATE TABLE files (id INTEGER PRIMARY KEY, note_id INTEGER, name TEXT);
CREATE TABLE pins (note_id INTEGER, user_id INTEGER, pinned INTEGER, UNIQUE (note_id, user_id));
CREATE TABLE prices (id INTEGER PRIMARY KEY, amount REAL);
CREATE TRIGGER touch AFTER UPDATE ON notes BEGIN UPDATE notes SET updated = updated + 1 WHERE id = old.id; END;
INSERT INTO users (name, email, password, role) VALUES ('boss', 'b@x.test', 'p1', 'admin'), ('ana', 'a@x.test', 'p2', 'user'), ('ben', 'n@x.test', 'p3', 'user'), ('cem', 'c@x.test', 'p4', 'user');
INSERT INTO notes (user_id, body) VALUES (2, 'anas it''s'), (3, 'bens'), (3, 'bens second'), (4, x'00ff');
INSERT INTO files VALUES (1, 1, 'a.txt'), (2, 2, 'b.txt');
INSERT INTO pins VALUES (1, 2, 0), (2, 3, 1);
INSERT INTO prices VALUES (1, 9.5);
"""


def _plan() -> Plan:
    def table(called, columns, refs, personal=True, **kinds):
        return Table(name=called, key="id" if "id" in columns else columns[0], columns=dict.fromkeys(columns, "TEXT"), refs=refs, personal=personal, kinds={c: kinds.get(c, "keep") for c in columns})
    return Plan(identity="users", tables={
        "users": table("users", ["id", "name", "email", "password", "role", "updated"], {}, name="username", email="email", password="password"),
        "notes": table("notes", ["id", "user_id", "body", "updated"], {"user_id": "users"}, body="text"),
        "files": table("files", ["id", "note_id", "name"], {"note_id": "notes"}, name="text"),
        "pins": table("pins", ["note_id", "user_id", "pinned"], {"note_id": "notes", "user_id": "users"}),
        "prices": table("prices", ["id", "amount"], {}, personal=False)})


def _of(key: int | None = None, name: str = "") -> Own:
    own = Own(f"p{key or name}")
    own.ref = f"p{key}" if key else ""
    own.names = {name: name} if name else {}
    return own


ANA, BOSS = _of(2), _of(1)


@pytest.fixture
def site(tmp_path):
    path = tmp_path / "copy.sqlite"
    with sqlite3.connect(path) as conn:
        conn.executescript(SCHEMA)
    live = tmp_path / "live.sqlite"
    shutil.copyfile(path, live)
    app = sqlite3.connect(path, isolation_level=None)
    app.execute("PRAGMA foreign_keys = ON")

    def everything():
        return {t: app.execute(f"SELECT rowid, * FROM {t}").fetchall() for t in ("users", "notes", "files", "pins", "prices")} | {
            "next": sorted(x for x in app.execute("SELECT * FROM sqlite_sequence").fetchall() if x[0] != "_touched"),
            "triggers": sorted(app.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall())}

    def tried(sql: str, *who: Own, path_="/x", **settings):
        """(what is not theirs, was the copy as before after taking it back?)"""
        trial = Trial(str(path), _plan(), str(live), **settings)
        before = everything()
        trial.begin()
        app.executescript(sql)
        wrong = trial.not_theirs(trial.touched(), list(who), path_)
        trial.take_back()
        same = everything() == before
        trial.close()
        return sorted(map(str, wrong)), same
    tried.path, tried.live, tried.app, tried.everything = path, live, app, everything
    yield tried
    app.close()


@pytest.mark.parametrize(("sql", "wrong"), [
    ("UPDATE notes SET body = 'x' WHERE id = 1", []),
    ("UPDATE notes SET body = 'x' WHERE id = 2", ["update notes.body", "update notes.updated"]),                   # with what the site's own trigger does
    ("DELETE FROM notes WHERE id = 2", ["delete notes"]),
    ("DELETE FROM files WHERE id = 2", ["delete files"]),                                                           # whose it is stands in the note
    ("DELETE FROM files WHERE note_id = 1; DELETE FROM notes WHERE id = 1", []),
    ("DELETE FROM notes WHERE id = 2; DELETE FROM files WHERE note_id = 2", ["delete files", "delete notes"]),      # the note is gone already
    ("INSERT INTO notes (user_id, body) VALUES (2, 'new')", []),
    ("INSERT INTO notes (user_id, body) VALUES (3, 'in his name')", ["insert notes"]),
    ("UPDATE notes SET user_id = 3 WHERE id = 1", ["update notes.updated", "update notes.user_id"]),               # given away, and the time is then set in his note
    ("UPDATE notes SET user_id = 2 WHERE id = 2", ["update notes.user_id"]),                                       # taken
    ("UPDATE users SET email = 'new@x.test' WHERE id = 2", []),
    ("UPDATE users SET password = 'mine' WHERE id = 3", ["update users.password"]),
    ("UPDATE users SET role = 'admin' WHERE id = 2", ["update users.role (a rank)"]),
    ("UPDATE users SET password = 'mine'", ["update users.password"] * 3),
    ("UPDATE prices SET amount = 1", []),                                                                           # nobody's: said to be not seen
    ("INSERT OR REPLACE INTO pins VALUES (2, 3, 0)", ["delete pins", "insert pins"]),                               # SQLite runs no trigger for the row thrown out
    ("INSERT OR IGNORE INTO pins VALUES (2, 3, 0)", []),
    ("INSERT INTO pins VALUES (1, 2, 1) ON CONFLICT (note_id, user_id) DO UPDATE SET pinned = 1", []),
    ("INSERT INTO pins VALUES (2, 3, 0) ON CONFLICT (note_id, user_id) DO UPDATE SET pinned = 0", ["update pins.pinned"]),
    ("UPDATE notes SET body = body", None),
])
def test_what_is_touched_is_seen_and_taken_back(site, sql, wrong):
    found, same = site(sql, ANA)
    if wrong is not None:
        assert found == sorted(wrong)
    assert same


def test_signing_up(site):
    new = "INSERT INTO users (name, email, password, role) VALUES ('new', 'w@x.test', 'p', '{}'); INSERT INTO notes (user_id, body) VALUES (5, 'welcome')"
    assert site(new.format("user")) == ([], True)
    assert site(new.format("admin")) == (["insert users (a rank)"], True)


def test_who_runs_the_site_may_change_others_but_not_become_something_else(site):
    assert site("UPDATE users SET password = 'x' WHERE id = 3", BOSS) == ([], True)
    assert site("UPDATE users SET role = 'admin' WHERE id = 3; UPDATE users SET role = 'user' WHERE id = 1", BOSS)[0] != []


def test_another_role_than_most_does_not_make_anybody_run_the_site(site):
    """A member who pays has one too, and anybody can pay."""
    site.app.execute("UPDATE users SET role = 'deluxe' WHERE id = 2")
    assert site("UPDATE users SET role = 'user' WHERE id = 2; UPDATE users SET role = 'deluxe' WHERE id = 2", ANA) == ([], True)
    assert site("UPDATE users SET password = 'x' WHERE id = 3", ANA)[0] == ["update users.password"]
    assert site("UPDATE users SET password = 'x' WHERE id = 3", ANA, staff="nurse, deluxe") == ([], True)
    assert site("UPDATE users SET role = 'Administrator' WHERE id = 2", ANA)[0] == ["update users.role (a rank)"]


def test_an_assistant_has_the_rights_of_the_person_it_asks_for(site):
    trial = Trial(str(site.path), _plan(), str(site.live))
    def wrong(sql, who, through):
        trial.begin()
        site.app.executescript(sql)
        out = sorted(map(str, trial.not_theirs(trial.touched(), who, "/x", through)))
        trial.take_back()
        return out
    others, note = "UPDATE users SET password = 'x' WHERE id = 3", "INSERT INTO notes (user_id, body) VALUES (1, 'she called')"
    assert not wrong(others, [BOSS], []) and wrong(others, [ANA], [BOSS]) and wrong(others, [], [BOSS])
    assert not wrong("UPDATE users SET email = 'new@x.test' WHERE id = 2", [ANA], [BOSS]) and not wrong(note, [ANA], [BOSS])
    assert wrong("UPDATE users SET email = 'new@x.test' WHERE id = 1", [ANA], [BOSS]) and wrong(note, [ANA], [])
    trial.close()


def test_a_visitor_does_not_become_staff_by_the_same_request(site):
    assert len(site("UPDATE users SET role = 'admin' WHERE id = 2; UPDATE users SET password = 'x' WHERE id = 3", ANA)[0]) == 2


def test_somebody_who_joined_later_is_known_by_name(site):
    site.app.execute("INSERT INTO users (name, email, password) VALUES ('new', 'w@x.test', 'p')")
    new = _of(name="new")
    assert site("INSERT INTO notes (user_id, body) VALUES (5, 'mine')", new) == ([], True)
    assert site("UPDATE notes SET body = 'x' WHERE id = 1", new)[0]


@pytest.mark.parametrize("sql, theirs", [("INSERT INTO notes (user_id, body) VALUES (2, 'mine')", True), ("INSERT INTO notes (user_id, body) VALUES (3, 'bens')", False), ("SELECT 1", False),
                                         ("INSERT INTO prices VALUES (2, 1.0)", False), ("INSERT INTO notes (user_id, body) VALUES (2, 'mine'); INSERT INTO prices VALUES (2, 1.0)", False)])
def test_a_code_is_told_only_if_every_row_is_theirs_and_none_nobodys(tmp_path, sql, theirs):
    """A code to set a new password may stand in a table that does not say for whom it is. Told to whoever asked, it opens somebody else's account."""
    for name in ("copy", "live"):
        with contextlib.closing(sqlite3.connect(tmp_path / f"{name}.sqlite")) as conn:
            conn.executescript(SCHEMA)
    trial = Trial(str(tmp_path / "copy.sqlite"), _plan(), str(tmp_path / "live.sqlite"))
    trial.begin()
    with contextlib.closing(sqlite3.connect(tmp_path / "copy.sqlite")) as conn:
        conn.executescript(sql)
    assert trial.only_theirs(trial.touched(), [ANA]) is theirs


def test_what_a_person_has_declared(site):
    reset = "UPDATE users SET password = 'x', updated = 8 WHERE id = 3"
    assert site(reset, path_="/reset")[0]
    assert site(reset, path_="/reset", may="users.password@/reset") == ([], True)
    assert site(reset, path_="/other", may="users.password@/reset")[0]
    assert site("UPDATE users SET password = 'x', email = 'e' WHERE id = 3", path_="/reset", may="users.password@/reset")[0]
    assert site("INSERT INTO notes (user_id, body) VALUES (3, 'a message')", ANA, may="notes") == ([], True)
    with pytest.raises(ValueError, match="may_change"):
        site("SELECT 1", may="nothing.at.all")


def test_the_copy_goes_on_with_what_is_kept(site):
    trial = Trial(str(site.path), _plan(), str(site.live))
    trial.begin()
    site.app.execute("INSERT INTO notes (user_id, body) VALUES (2, 'kept')")
    site.app.execute("UPDATE notes SET body = 'later' WHERE id = 1")
    with sqlite3.connect(site.live) as real:            # the application draws a value of its own, and is a moment later
        real.execute("INSERT INTO notes (user_id, body, updated) VALUES (2, 'kept, and drawn there', 99)")
        real.execute("UPDATE notes SET body = 'later', updated = 50 WHERE id = 1")
    trial.keep()
    assert site.app.execute("SELECT id, body, updated FROM notes WHERE id IN (1, 5)").fetchall() == [(1, "later", 51), (5, "kept, and drawn there", 99)]
    before = site.everything()
    trial.begin()
    site.app.execute("UPDATE notes SET body = 'x'")
    trial.take_back()
    assert site.everything() == before
    trial.begin()
    site.app.execute("DELETE FROM notes WHERE id = 5")
    trial.keep()                                        # it is still there in the application, so it comes back
    assert site.everything() == before
    trial.close()


def test_a_change_that_comes_too_late_is_taken_back(site):
    trial = Trial(str(site.path), _plan(), str(site.live))
    before = site.everything()
    trial.begin()
    trial.late = True                                   # no answer in time
    site.app.execute("DELETE FROM notes")
    trial.begin()
    assert site.everything() == before and trial.touched() == []
    trial.close()


def test_it_needs_the_files(site, tmp_path):
    with pytest.raises(ValueError, match="trial_database"):
        Trial(str(tmp_path / "none"), _plan(), str(site.live))
    with pytest.raises(ValueError, match="live_database"):
        Trial(str(site.path), _plan(), "")
