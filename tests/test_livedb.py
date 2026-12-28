"""
The live decoy: injectable like the target, and holding nothing real.
"""

from __future__ import annotations

import hashlib
import re
import time

import pytest
from fastapi.testclient import TestClient

from adf.decoy.credential import honey_password
from adf.decoy.livedb import LiveDecoy
from adf.decoy.notebook import FactNotebook
from adf.decoy.observed import HEADER, encode, extract_entity, extract_listing
from target_app.db import DatabaseError
from target_app.otp import otp_for
from target_app.seed import USERS, password_hash

PAYLOADS = [
    "policy", "O'Connell", "'", "x' AND", "zz%' OR '1'='1' -- ", "a' ORDER BY 9 -- ",
    "zz%' UNION SELECT 1 -- ", "zz%' UNION SELECT 1,2,3,4 -- ",
    "zz%' UNION SELECT 1,sqlite_version(),3,4 -- ",
    "zz%' UNION SELECT 1,name,sql,4 FROM sqlite_master -- ",
    "zz%' UNION SELECT id,username,2,3 FROM nope -- ", "zz%'; DROP TABLE users -- ",
    "%' AND (SELECT COUNT(*) FROM notices)=8 -- ", "%' AND 1=CAST('a' AS INT) -- ",
]


@pytest.fixture
def apps(seeded_db, tmp_path, monkeypatch):
    import decoy_app.main as decoy
    import target_app.main as target
    monkeypatch.setattr(target, "db", seeded_db)
    notebook = FactNotebook(tmp_path / "nb.sqlite3", seed=decoy.SEED)
    monkeypatch.setattr(decoy, "notebook", notebook)
    monkeypatch.setattr(decoy, "LIVE", LiveDecoy(notebook, decoy.SEED))
    tc = TestClient(target.app)
    tc.post("/login", data={"username": "a.mirza", "password": "Summer2024!"})
    tc.post("/otp", data={"code": otp_for(1)})

    def diverted(observed=None):
        observed = {"account": {0: {"username": "a.mirza"}}, **(observed or {})}
        return TestClient(decoy.app, headers={"X-ADF-Authenticated": "1", HEADER: encode(observed)})

    return tc, diverted, decoy


def _view(r):
    """What an attacker compares: status, database message, number and shape of rows."""
    error = re.search(r'db-error">(.*?)</pre>', r.text, re.S)
    return r.status_code, error and error.group(1), len(re.findall(r'<li class="notice">', r.text)), \
        len(re.findall(r'<p class="meta">', r.text))


@pytest.mark.parametrize("q", PAYLOADS)
def test_a_payload_behaves_as_it_does_on_the_target(apps, q):
    tc, diverted, _ = apps
    assert _view(tc.get("/search", params={"q": q})) == _view(diverted().get("/search", params={"q": q}))


def test_public_notices_match_so_the_home_page_does_not_change(apps):
    tc, diverted, _ = apps
    titles = lambda r: re.findall(r"<h2>(.*?)</h2>", r.text)
    assert titles(tc.get("/")) == titles(diverted().get("/")) != []


def _dump(client, table, cols):
    a, b, c, d = cols
    q = f"zz%' UNION SELECT {a}, {b}||'|'||{c}||'|'||{d}, 3, 4 FROM {table} -- "
    r = client.get("/search", params={"q": q})
    assert r.status_code == 200
    import html
    return [html.unescape(x).split("|") for x in re.findall(r"<h2>(.*?)</h2>", r.text)]


def test_a_full_dump_contains_nothing_private_from_the_real_site(apps):
    tc, diverted, _ = apps
    dumps = {name: ({tuple(x) for x in _dump(tc, t, c)}, {tuple(x) for x in _dump(diverted(), t, c)})
             for name, t, c in (("logins", "users", ("id", "username", "password_hash", "role")),
                                ("people", "profiles", ("id", "full_name", "email", "phone")),
                                ("records", "records", ("id", "title", "amount", "created_at")))}
    for name, (real, fake) in dumps.items():
        assert real and fake
        shared = real & fake
        # the visitor's own login is theirs already; nothing else may match
        assert shared <= {("a.mirza", password_hash("Summer2024!"), "staff")}, f"{name}: {shared}"


def test_the_dump_agrees_with_the_pages(apps):
    _, diverted, _ = apps
    c = diverted()
    dumped = {tuple(row) for row in _dump(c, "profiles", ("id", "full_name", "email", "phone"))}
    pages = [c.get(f"/api/profile/{k}").json()["profile"] for k in range(1, 25)]
    assert dumped == {(p["full_name"], p["email"], p["phone"]) for p in pages}
    listing = c.get("/directory").text
    assert all(p["full_name"] in listing for p in pages)


def test_the_decoy_no_longer_confirms_real_passwords(apps):
    """The semester 7 decoy accepted all twelve, so a password-guessing attacker kept
    finding valid real credentials after being caught."""
    _, diverted, decoy = apps
    accepted = [u[0] for u in USERS if diverted().post(
        "/login", data={"username": u[0], "password": u[1]}, follow_redirects=False).status_code == 303]
    assert accepted == ["a.mirza"], "only the login this visitor had already used"


def test_a_cracked_password_works(apps):
    _, diverted, decoy = apps
    c = diverted()
    username, digest, _ = _dump(c, "users", ("id", "username", "password_hash", "role"))[5]
    uid = next(k for k in range(1, 25)
               if hashlib.sha256(honey_password(decoy.SEED, k).encode()).hexdigest() == digest)
    r = c.post("/login", data={"username": username, "password": honey_password(decoy.SEED, uid)},
               follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/otp"


def test_people_seen_in_the_directory_are_still_there(apps):
    tc, diverted, _ = apps
    page = tc.get("/directory")
    observed: dict = {}
    for ns, i, fields in extract_listing("/directory", "text/html", page.content):
        observed.setdefault(ns, {})[i] = fields
    c = diverted(observed)
    names = lambda text: re.findall(r"<td>(.*?)</td>\s*<td>", text)[::2]
    assert names(c.get("/directory").text) == names(page.text)
    assert len(_dump(c, "users", ("id", "username", "password_hash", "role"))) == len(USERS)
    assert c.get(f"/profile/{len(USERS) + 1}").status_code == 404


def test_a_username_the_login_form_confirmed_still_exists(apps):
    _, diverted, _ = apps
    c = diverted({"account": {0: {"known": ["d.okafor"], "failed_logins": 6}}})
    r = c.post("/login", data={"username": "d.okafor", "password": "password1"})
    assert "Incorrect password" in r.text and "7 failed attempt" in r.text
    people = _dump(c, "profiles", ("id", "full_name", "email", "phone"))
    assert not any("Daniel" in p[0] for p in people), "the name is confirmed, the person is not"


def test_a_runaway_query_is_cut_off_and_writes_are_impossible(tmp_path, monkeypatch):
    monkeypatch.setattr("adf.decoy.livedb.QUERY_SECONDS", 0.2)
    world = LiveDecoy(FactNotebook(tmp_path / "n.sqlite3", seed=1), 1).world({})
    t = time.monotonic()
    with pytest.raises(DatabaseError):
        world.query_raw("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c")
    assert time.monotonic() - t < 2
    with pytest.raises(DatabaseError):
        world.query_raw("DELETE FROM users")
    assert world.query_raw("SELECT count(*) AS n FROM users")[0]["n"] == 24


@pytest.mark.parametrize("path,key", [("/api/profile/3", "profile"), ("/api/records/3", "record")])
def test_json_twins_have_the_targets_keys(apps, path, key):
    """`role` and `username` were extra, `user_id` and `notes` missing: one JSON
    response was enough to tell the decoy from the site."""
    tc, diverted, _ = apps
    assert list(diverted().get(path).json()[key]) == list(tc.get(path).json()[key])


def test_dashboard_facts_are_extracted(apps):
    tc, _, _ = apps
    got = extract_listing("/dashboard", "text/html", tc.get("/dashboard").content)
    assert got[0][:2] == ("user", 1) and got[0][2]["full_name"] == "Ayesha Mirza"
    ns, rid, fields = got[1]
    page = extract_entity(f"/records/{rid}", "text/html", tc.get(f"/records/{rid}").content)[2]
    assert ns == "record" and fields.items() <= page.items()
