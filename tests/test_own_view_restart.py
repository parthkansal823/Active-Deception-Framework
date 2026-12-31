"""
Own view after the proxy was restarted (adf/decoy/since.py). The application and its copies go on; only the proxy
starts from nothing. Until 2026-12-29 whoever had joined since the twin was made could then not sign in any more, and
neither could anybody who had changed their password.
"""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import stat
from pathlib import Path

import pytest

from adf.decoy import since, twin
from adf.proxy.ownview import OwnView
from tests import test_twin as base
from tests.test_own_view import ANA, BEN, _login, _two_steps, folder, sha1  # noqa: F401  (a fixture)
from tests.test_own_view import shop as plain_shop  # noqa: F401  (a fixture)
from tests.test_own_view_by_name import DJANGO, WERKZEUG, _enter, _open_club
from tests.test_twin import UNION

NEW = {"email": "noor@mail.test", "password": "a-new-password"}
DECLARED = {"public_pages": "/reviews, /walls/{1-2}", "paired_pages": "/puzzle", "changing_gets": "/password",
            "name_pages": "/forgotten, /question", "drawn_fields": "order"}


def _keep(proxy, folder, declared=DECLARED):  # noqa: F811
    """The applications of these tests run on the files the twin was made from. As it should be, the proxy gets its own."""
    own = folder.parent / "proxy"
    shutil.copytree(folder, own)
    proxy.twin = twin.load_overlay(own, seed=5)
    proxy.own_view = OwnView(proxy, declared.get)
    return proxy


@pytest.fixture
def shop(plain_shop, folder):  # noqa: F811
    return _keep(plain_shop, folder)


def _again(proxy, folder, tmp_path, declared=DECLARED):  # noqa: F811
    """The same copies behind a proxy that has just started."""
    made = folder / "made.txt"
    kept = made.read_text()
    made.unlink()                               # `build` reads this folder first
    out = base.build(folder, tmp_path)
    made.write_text(kept)
    out.twin = twin.load_overlay(folder.parent / "proxy", seed=5)
    out.dialect, out.meter, out.policy, out.score_before_forward = proxy.dialect, None, None, False
    out.own_view = OwnView(out, declared.get)
    out.real = proxy.real
    return out


def _dump(proxy) -> str:
    q = "zz' UNION SELECT id, email, pwd FROM members UNION SELECT full_name, street, phone FROM deliveries -- "
    return proxy.visitor().get("/goods", params={"q": q}).text


def _joins(shop):  # noqa: F811
    c = shop.visitor()
    assert c.post("/members", json=NEW).status_code == 200 and _login(c, *NEW.values()) == 200
    c.post("/deliveries", json={"full_name": "Noor Newcomer", "street": "3 Unseen Road", "phone": "5550107"})
    return c


def test_who_joined_can_still_sign_in_and_stays_invented_to_others(shop, folder, tmp_path):  # noqa: F811
    before = _joins(shop).get("/me").json()
    for _ in range(3):                          # more than once: what is read back is not written again
        shop = _again(shop, folder, tmp_path)  # noqa: PLW2901
        c = shop.visitor()
        assert _login(c, *NEW.values()) == 200 and c.get("/me").json() == before
        assert before["deliveries"] == [["Noor Newcomer", "3 Unseen Road", "5550107"]]
        assert not any(x in _dump(shop) for x in ("noor@mail", "Newcomer", "Unseen", "5550107", sha1(NEW["password"])))
        wrong = shop.visitor()
        assert _login(wrong, NEW["email"], "a-new-passwore") == 401


def test_nobody_has_to_sign_in_again(shop, folder, tmp_path):  # noqa: F811
    """They still hold the application's token, and the proxy knows whose it is."""
    c, ana = _joins(shop), shop.visitor()
    _login(ana, ANA[1], ANA[2])
    before = c.get("/me").json(), ana.get("/me").json()
    shop = _again(shop, folder, tmp_path)
    for old, page in ((c, before[0]), (ana, before[1])):
        new = shop.visitor()
        new.headers["authorization"] = old.headers["authorization"]
        assert new.get("/me").json() == page
        new.post("/deliveries", json={"full_name": "Noor Newcomer", "street": "9 Later Lane", "phone": "5550999"})
        assert "9 Later Lane" in new.get("/me").text
    assert len(shop.real("SELECT 1 FROM deliveries WHERE street = '9 Later Lane'")) == 2
    assert "Later Lane" not in _dump(shop)
    assert not any(NEW["email"] in told or "9 Later" in told for told in shop.transport.told), "nor is the twin told now"


@pytest.mark.parametrize("how", ["changed", "forgotten"])
def test_a_new_password_is_remembered_and_the_old_one_is_not_enough(shop, folder, tmp_path, how):  # noqa: F811
    c = shop.visitor()
    if how == "changed":
        _login(c, ANA[1], ANA[2])
        assert c.get("/password", params={"current": ANA[2], "new": "another-one-9", "repeat": "another-one-9"}).status_code == 200
    else:
        assert c.post("/forgotten", json={"email": ANA[1], "word": "blue", "new": "another-one-9", "repeat": "another-one-9"}).status_code == 200
    shop = _again(shop, folder, tmp_path)
    assert _login(shop.visitor(), ANA[1], ANA[2]) == 401
    c = shop.visitor()
    assert _login(c, ANA[1], "another-one-9") == 200 and c.get("/me").json()["email"] == ANA[1]


def test_what_was_said_in_public_stays_public(shop, folder, tmp_path):  # noqa: F811
    shop.visitor().post("/walls/1", json={"body": "Lovely shop, says Noor Newcomer"})
    shop = _again(shop, folder, tmp_path)
    assert "Lovely shop, says Noor Newcomer" in shop.visitor().get("/walls/1").json()


def test_the_number_of_an_order_and_a_second_step_are_kept(shop, folder, tmp_path):  # noqa: F811
    c, _ = _two_steps(shop, "123456")
    assert c.post("/orders", json={}).json() == {"order": "o-real"}
    shop = _again(shop, folder, tmp_path)
    new = shop.visitor()
    new.headers["authorization"] = c.headers["authorization"]
    assert new.get("/me").json()["email"] == BEN[1] and new.get("/orders/o-real").json() == {"order": "o-real"}


def test_a_token_won_in_the_twin_is_still_known_for_one(shop, folder, tmp_path):  # noqa: F811
    _joins(shop)
    invented = shop.twin.typed[shop.twin.account(NEW["email"]).key, NEW["email"]]
    token = base._token((4, invented, "x"))
    assert shop.twin.issued_by_twin(token) and _again(shop, folder, tmp_path).twin.issued_by_twin(token)


def test_what_was_refused_is_not_kept(shop, folder, tmp_path):  # noqa: F811
    c = shop.visitor()
    c.post("/forgotten", json={"email": ANA[1], "word": "wrong", "new": "another-one-9", "repeat": "another-one-9"})
    assert c.get("/password", params={"current": "x", "new": "y-long-enough", "repeat": "y-long-enough"}, headers={"authorization": "Bearer a." + base._token((2, ANA[1], "x")).split(".")[1] + ".c"}).status_code == 401
    assert sqlite3.connect(folder.parent / "proxy" / since.FILE).execute("SELECT COUNT(*) FROM changes").fetchone() == (0,)


def test_two_who_type_the_same_are_two_people(shop, folder, tmp_path):  # noqa: F811
    _joins(shop)
    shop = _again(shop, folder, tmp_path)
    other = shop.visitor()
    other.post("/members", json={"email": "omar@mail.test", "password": "yet-another-1"})
    _login(other, "omar@mail.test", "yet-another-1")
    other.post("/deliveries", json={"full_name": "Noor Newcomer", "street": "1 Omar Way", "phone": "5550188"})
    loot = other.get("/goods", params={"q": UNION.replace("members", "deliveries").replace("email", "full_name").replace("pwd", "street")}).text
    assert loot.count("Noor Newcomer") <= 1, "a stranger of the same name is not pointed out"


def test_the_file_opens_nothing_by_itself(shop, folder, tmp_path):  # noqa: F811
    c = _joins(shop)
    folder = folder.parent / "proxy"
    path = folder / since.FILE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = b"".join(p.read_bytes() for p in Path(folder).glob(since.FILE + "*"))
    token = c.headers["authorization"].split()[1]
    assert NEW["password"].encode() not in raw and token.encode() not in raw
    theirs = {t for state in shop._state.values() for pairs in state.twin_tokens.values() for t in pairs.values()}
    assert theirs and not any(t.encode() in raw or t.split(".")[1].encode() in raw for t in theirs)


def test_a_new_twin_forgets_the_old_ones_people(shop, folder, tmp_path):  # noqa: F811
    _joins(shop)
    folder = folder.parent / "proxy"
    assert list(folder.glob(since.FILE + "*"))
    twin.prepare(folder / "source.sqlite", folder, seed=5)
    assert not list(folder.glob(since.FILE + "*"))


@pytest.mark.parametrize("like", ["", WERKZEUG, DJANGO])
def test_a_salted_password_is_kept_salted(tmp_path, monkeypatch, like):
    """The quick form the proxy uses in memory would be easier to guess than what the application stores."""
    declared = {"public_pages": "/people, /notes, /people/{name}", "name_pages": "/people/login"}
    club = _keep(_open_club(tmp_path, monkeypatch, like), tmp_path / "twin", declared)
    club.visitor().post("/people/join", json={"username": "noor5", "password": "Quilt-7731", "email": "noor@mail.test"})
    raw = b"".join(p.read_bytes() for p in (tmp_path / "proxy").glob(since.FILE + "*"))
    assert (b"Quilt-7731" in raw) == (like == ""), "as it is only where the application itself keeps it so"
    if like:
        kept = [k for (what,) in sqlite3.connect(tmp_path / "proxy" / since.FILE).execute("SELECT what FROM changes") for k in json.loads(what)["passwords"]]
        assert kept and all(re.match(re.escape(like[:8]), k) for k in kept)
    again = _again(club, tmp_path / "twin", tmp_path, declared)
    c = again.visitor()
    assert not _enter(c, "noor5", "Quilt-7732") and _enter(c, "noor5", "Quilt-7731")
    assert c.get("/me").json()["email"] == "noor@mail.test"
    assert again.visitor().get("/people").json()[-1]["username"] == "noor5"


def test_an_application_on_the_proxys_own_files_is_noticed(shop, folder):  # noqa: F811
    _joins(shop)
    with pytest.raises(ValueError, match="has changed since"):
        twin.load_overlay(folder, seed=5)


def test_it_refuses_to_mix_up_visitors(shop):  # noqa: F811
    """Grouping visitors by address and browser would show one of them what another may see."""
    shop.sessions.fingerprint_fallback = True
    with pytest.raises(ValueError, match="fingerprint"):
        OwnView(shop, DECLARED.get)


def test_half_a_letter_is_remembered_as_it_was_typed(shop, folder, tmp_path):  # noqa: F811
    """A form is not JSON: nobody has put a whole sign there yet. Written down as text, it could not be written at all (2027-01-01, a scanner of somebody else)."""
    own = shop.twin.somebody("")
    shop.own_view.since.note(own, None, shop.twin.learn(own, "email=noor\udcc2@mail.test&password=a long one\udcc2&phone=555-010-\udcff", set()), by_twin=True, drawn={"\udcc2": "\ud800"})
    shop.own_view.since.note_tokens(own, {"": {"half\udcc2": "x"}, "twin": {"half\udcc2": "of \ud800it"}})
    half = lambda proxy: {(k[1], v) for k, v in proxy.twin.typed.items() if not v.isascii()}
    again = _again(shop, folder, tmp_path)
    assert len(half(shop)) == 2 and half(again) == half(shop) | {("\ud800", "\udcc2")}
    assert again.own_view.since.whose("half\udcc2")[1] == {"twin": "of \ufffdit"}
