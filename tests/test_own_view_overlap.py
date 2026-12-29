"""One invented value inside another: "Carlton", which stands for somebody's town, in "Carlton 15", which stands for something
they typed. Until 2026-12-29 the twin's page was translated in two passes, the first replaced a part of the second's value, and
the visitor read "Testilvania 15" where they had written something else. Found on Juice Shop by comparing two modes."""

from __future__ import annotations

import json
import random
import sqlite3

import pytest

from adf.decoy import twin

TOWNS = ["Pune", "Nashik", "Thane", "Satara", "Latur", "Nagpur", "Akola", "Wardha", "Jalna", "Beed", "Dhule", "Sangli"]


@pytest.fixture(scope="module")
def overlay(tmp_path_factory):
    d = tmp_path_factory.mktemp("overlap")
    c = sqlite3.connect(d / "app.sqlite")
    c.executescript("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, username TEXT, password TEXT);"
                    "CREATE TABLE homes (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), city TEXT, street TEXT);")
    for i in range(1, 7):
        c.execute("INSERT INTO users VALUES (?,?,?,?)", (i, f"person{i}@real.test", f"realname{i}", f"{i:032x}"))
        c.execute("INSERT INTO homes VALUES (?,?,?,?)", (i, i, f"Realtown{'abcdef'[i - 1]}", f"{i} Real Lane"))
    c.commit(), c.close()
    twin.prepare(d / "app.sqlite", d / "twin", seed=3)
    return twin.load_overlay(d / "twin", seed=3)


@pytest.mark.parametrize("who", range(1, 7))
def test_whatever_somebody_types_comes_back_as_typed(overlay, who):
    """Twelve towns, and six invented ones to stand for them."""
    own = overlay.account(f"person{who}@real.test")
    rng = random.Random(who)
    for _ in range(30):
        body = json.dumps({"city": rng.choice(TOWNS), "street": f"{rng.randint(1, 99)} {rng.choice(TOWNS)} Road",
                           "username": rng.choice(["asha.rao", "vik"]), "home": f"Realtown{'abcdef'[who - 1]}"})
        overlay.learn(own, body)
        told = overlay.body_into_twin(own, body)
        assert not any(t in told for t in TOWNS) and "Realtown" not in told
        assert overlay.for_owner(own, told) == body


def test_the_longer_one_counts_wherever_they_start(overlay):
    typed = [("b c", "2"), ("a", "1"), ("Q", "3")]
    town, real = next((f, r) for f, r in overlay.real_of.items() if r.startswith("Realtown"))
    seen = {real}
    text = f"a b c, {town}, {town} Q, Q {town} 15, Q"
    assert overlay.for_visitor(seen, text, str, [*typed, (f"{town} 15", "long")]) == f"1 2, {real}, {real} 3, 3 long, 3"
    assert overlay.for_visitor(set(), text, str) == text
    assert overlay.for_visitor(seen, f"{real}", str, [(real, "mine")]) == "mine", "what was typed goes before what is stored"
