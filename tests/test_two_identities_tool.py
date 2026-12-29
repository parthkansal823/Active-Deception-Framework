"""The part of tools/two_identities.py that needs no running shop. A rehearsal of the reported run found it broken on 2026-12-30."""

from __future__ import annotations

import random
import sqlite3
from types import SimpleNamespace

from adf.config import system
from adf.decoy import twin
from tools import two_identities

TOWNS = ["Realhaven", "Oldbridge", "Westmoor", "Kingsford"]


def test_the_control_opens_the_twin_as_the_proxy_does_and_tells_right_from_wrong_only_by_chance(tmp_path):
    c = sqlite3.connect(tmp_path / "app.sqlite")
    c.executescript("CREATE TABLE Users (id INTEGER PRIMARY KEY, email TEXT, password TEXT);"
                    "CREATE TABLE Addresses (id INTEGER PRIMARY KEY, UserId INTEGER, city TEXT);")
    c.executemany("INSERT INTO Users VALUES (?,?,?)", [(i, f"p{i}@shop.test", f"word-{i}") for i in range(1, 5)])
    c.executemany("INSERT INTO Addresses VALUES (?,?,?)", [(i, i, town) for i, town in enumerate(TOWNS, start=1)])
    c.commit(), c.close()
    twin.prepare(tmp_path / "app.sqlite", tmp_path / "twin", seed=system().seed)
    got = two_identities.by_chance(SimpleNamespace(folder=tmp_path / "twin", facts=dict.fromkeys(TOWNS, "Addresses.city")), random.Random(1), times=400)
    assert got["tried"] == 400 and 0 < got["right"] < 150 and 0 < got["wrong"] < 150, "there are six invented towns, so about one in six"
