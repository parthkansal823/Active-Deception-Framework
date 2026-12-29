"""The comparison for own view (tools/redacting_proxy.py): it must do well what it can do, or beating it says nothing."""

from __future__ import annotations

import pytest

from adf.proxy.ownview import OwnView
from tests.test_own_view import ANA, BEN, _login, folder, sha1  # noqa: F401  (a fixture)
from tests.test_own_view import shop as plain_shop  # noqa: F401  (a fixture)
from tests.test_own_view_restart import DECLARED, NEW, _joins
from tests.test_twin import MEMBERS, UNION


@pytest.fixture
def shop(plain_shop, monkeypatch):  # noqa: F811
    from adf.proxy import proxy as proxy_module
    monkeypatch.setattr(proxy_module, "OwnView", OwnView)       # importing the tool changes it
    from tools.redacting_proxy import Redacting
    plain_shop.own_view = Redacting(plain_shop, DECLARED.get)
    plain_shop.meter, plain_shop.policy, plain_shop.score_before_forward = None, None, False
    return plain_shop


def test_the_real_application_answers_without_other_peoples_values(shop):
    c = shop.visitor()
    rows = c.get("/goods", params={"q": UNION}).json()
    assert len(rows) == 3 and "/goods" in shop.asked("target") and "/goods" not in shop.asked("decoy")
    assert not any(x in str(rows) for _, e, p, _ in MEMBERS for x in (e, sha1(p))) and "REDACTED" in str(rows)


def test_an_honest_visitor_sees_their_own_data_and_what_is_public(shop):
    c = shop.visitor()
    assert _login(c, ANA[1], ANA[2]) == 200
    assert c.get("/me").json() == {"email": ANA[1], "deliveries": [["Ana Realname", "7 Secret Street", "555-010-7788"]]}
    assert c.get("/reviews").json() == [{"by": BEN[1], "text": "Good kettle"}]
    assert c.post("/orders", json={}).json() == {"order": "o-real"}


def test_a_newcomer_is_hidden_from_others_and_not_from_themselves(shop):
    c = _joins(shop)
    assert c.get("/me").json() == {"email": NEW["email"], "deliveries": [["Noor Newcomer", "3 Unseen Road", "5550107"]]}
    q = "zz' UNION SELECT id, email, pwd FROM members UNION SELECT full_name, street, phone FROM deliveries -- "
    loot = shop.visitor().get("/goods", params={"q": q}).text
    assert not any(x in loot for x in ("noor@", "Newcomer", "Unseen", "5550107", sha1(NEW["password"])))


def test_what_the_database_changes_first_gets_through(shop):
    """Where own view gives an invented value and this gives the real one: the reason to compare."""
    q = UNION.replace("SELECT id, email, pwd", "SELECT id, hex(email), pwd")
    assert ANA[1].encode().hex().upper() in shop.visitor().get("/goods", params={"q": q}).text
