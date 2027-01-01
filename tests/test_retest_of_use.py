"""The request of a hole may have been of use to somebody. The log calls whoever made it an attacker, and two things are known even so."""

from __future__ import annotations

import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from adf.protect.breach import Sent
from adf.protect.learn import Learnt
from adf.protect.retest import Maker, Tests, retest
from adf.protect.site import Site
from tests import clinic_wall
from tests.test_retest import LOGIN, P, _get, _signs_in

SHARED = {"ADF_DECOY__SHARED_ROWS": "notes.text@/api/wall, patients.full_name@/api/wall"}


def _day() -> list[Sent]:
    honest = lambda n: [_get(f"h{n}", "/"), _signs_in(f"h{n}", P[n - 1]["username"]), _get(f"h{n}", "/api/me", signed=True), _get(f"h{n}", "/api/search", "Heart")]
    return [*honest(5), _get("wall", "/api/wall"), *honest(6), _signs_in("list", P[2]["username"]), _get("list", "/api/everybody", signed=True), *honest(7)]


def _made(folder: Path, day: list[Sent], **more) -> tuple[Site, Path, Tests]:
    site = Site(f"{sys.executable} -B {Path(clinic_wall.__file__)} {{port}} {{data}} 'as it is'", str(clinic_wall.fill(folder / "clinic.db")))
    return site, folder / "holes", Maker(site, Learnt(login=LOGIN, settings=SHARED), day, folder / "holes", seed=21, **more).make()


@pytest.fixture(scope="module")
def made(tmp_path_factory) -> tuple[Site, Path, Tests]:
    return _made(tmp_path_factory.mktemp("wall"), _day())


def _with(made, version: str):
    return retest(made[1], replace(made[0], start=made[0].start.replace("'as it is'", f"'{version}'")))


def test_what_everybody_may_see_and_who_runs_the_site(made):
    _, _, tests = made
    by = {h.steps[-1].path: h for h in tests.holes}
    assert by.keys() == {"/api/wall", "/api/everybody"} and not tests.lost
    assert by["/api/wall"].for_all.keys() == {"notes.text", "patients.full_name"} and not by["/api/everybody"].for_all, "only on the page for which it was said"
    staff = [v for v in tests.honest if v.get("staff")]
    assert [v["steps"][-1].path for v in staff] == ["/api/everybody"] and not staff[0].get("not_compared"), "they are shown others, and it is compared all the same"
    with ThreadPoolExecutor(4) as pool:
        found = dict(zip(clinic_wall.VERSIONS, pool.map(lambda v: _with(made, v), clinic_wall.VERSIONS), strict=True))
    assert not found["as it is"].asks and len(found["as it is"].open) == 2 and not any(r.hidden for r in found["as it is"].results)
    right = found["right"]
    assert right.passed and not right.asks and right.staff == 1, right.lines()
    for version, columns in (("everybody sees their own", {"notes.text", "patients.full_name"}), ("nobody sees who wrote it", {"patients.full_name"})):
        r = found[version]
        assert not r.open and not r.differ and not r.words and not r.denied, "the rest of it is right"
        wall = next(x for x in r.results if x.hole.steps[-1].path == "/api/wall")
        assert wall.closed and wall.hidden.keys() == columns and not r.passed, r.lines()
        assert all(0 < gone <= of for gone, of in wall.hidden.values()) and len(r.asks) == 1 and "/api/everybody" in r.asks[0]
        said = "\n".join(r.lines())
        assert "everybody may see patients.full_name there" in said and "A QUESTION" in said and not any(p["username"] in said or p["full_name"] in said for p in P)


def test_a_question_is_no_verdict(made):
    """The log cannot know whose work it is. So the list alone does not fail a repair, and it is not passed over in silence either."""
    r = _with(made, "everybody sees their own")
    alone = replace(r, results=[x for x in r.results if not x.hidden])
    assert alone.passed and alone.asks


def test_whose_work_it_is_goes_on(tmp_path):
    """The operator has said that this visitor was no attacker. Then what they were shown of others is compared, and a repair that takes it from them does not pass."""
    day = [*_day(), _signs_in("boss", P[0]["username"]), _get("boss", "/api/everybody", signed=True)]
    made = _made(tmp_path, day, not_hostile=["boss"])
    assert [v for v in made[2].honest if v.get("office")]
    with ThreadPoolExecutor(2) as pool:
        right, wrong = pool.map(lambda v: _with(made, v), ("right", "everybody sees their own"))
    assert right.passed, right.lines()
    assert any("/api/everybody" in x for x in wrong.differ)


def test_a_page_about_one_person_may_be_refused():
    import adf.protect.retest as R
    t = object.__new__(R.Tester)
    t._for_all, t.at, t.sent, t.first = ["patients.full_name@/api/patients/{id}", "patients.full_name@/api/wall"], {"x": [0]}, [_get("x", "/api/patients/3")], {0: (200, {".full_name": ["Asha"]})}
    assert t.for_all("x") == {}
