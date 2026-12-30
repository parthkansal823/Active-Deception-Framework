"""What `adf.protect` asks a person, and what it does not have to ask."""

from __future__ import annotations

import pytest

from adf.protect.__main__ import answer
from adf.protect.learn import Learner, Learnt, Question
from adf.protect.site import Site


@pytest.fixture
def learner(tmp_path):
    (tmp_path / "app").mkdir()
    return Learner(Site("run", str(tmp_path / "x.db"), folder=str(tmp_path / "app")), seed=1)


def test_the_same_thing_on_several_pages_is_one_question(learner):
    learner._ask(["user.mail@/a", "user.mail@/b"], "Is that meant to be so?", ["/a", "/b"])
    learner._ask(["user.mail:members@/a", "user.mail:members@/c"], "And for members?", ["/a", "/c"])
    learner._ask(["user.mail@/b"], "Again?", ["/b"])
    assert [q.rule for q in learner.out.questions] == ["user.mail@/a, user.mail@/b", "user.mail:members@/c"], "what everybody may see is not asked again for members"


def test_a_page_that_gives_away_secrets_is_closed_and_nobody_is_asked(learner, monkeypatch):
    learner._ask(["user.name@/debug"], "/debug shows it", ["/debug"], "closed")
    out: Learnt = learner.out
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("this is no question"))
    answer(out, ["all"], ask=True)
    assert not out.open_questions and out.finish()["ADF_DECOY__SHARED_ROWS"] == ""
    answer(out, ["user.name@/debug"], ask=False)
    assert out.finish()["ADF_DECOY__SHARED_ROWS"] == "user.name@/debug", "a person can still open it by name"


def test_yes_for_one_page_is_not_yes_for_the_others():
    out = Learnt(questions=[Question("user.mail@/a, user.mail@/b", "?", ["/a", "/b"])])
    answer(out, ["user.mail@/a"], ask=False)
    assert out.finish()["ADF_DECOY__SHARED_ROWS"] == "user.mail@/a"


@pytest.mark.parametrize(("file", "published"), [("lib/team.js", True), ("config/default.yml", True), ("data/customers.json", False), ("export.csv", False), ("logs/today.html", False),
                                                 ("uploads/cv.html", False), ("node_modules/x/index.js", False), (".cache/page.html", False)])
def test_published_with_the_program_is_what_stands_in_the_program(learner, tmp_path, file, published):
    path = tmp_path / "app" / file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("team = ['Bjoern Example', 'Mira Example']", encoding="utf-8")
    assert learner._in_the_program({"Bjoern Example", "Mira Example"}) is published
    assert not learner._in_the_program({"Bjoern Example", "Somebody Else"}), "all of them, or it is asked"


def test_without_a_folder_everything_is_asked(tmp_path):
    assert not Learner(Site("run", str(tmp_path / "x.db")), seed=1)._in_the_program({"Bjoern Example"})
