"""A repair is written by a model, tried, and sent back with what the test said. The model here is a list of answers."""

from __future__ import annotations

import ast
import json
import sys

import pytest

from adf.protect.site import Site
from tools import repair_cases as cases
from tools import repair_eval as E

CLINIC = {c.name: c for c in cases.CASES if c.app == "clinic"}


def test_the_branches_with_the_safe_version_are_not_shown():
    seen = ast.unparse(cases._bare(ast.parse('"""About it"""\nif vuln:  # the hole\n    a = 1\nelse:\n    a = 2\nif vuln and x:\n    b = 1\nif vuln and x and y:\n    c = 1\nif x:\n    if vuln:\n        d = 1\n    else:\n        d = 2')))
    assert seen == "a = 1\nif x:\n    b = 1\nif x and y:\n    c = 1\nif x:\n    d = 1"


def test_the_marks_of_the_game_are_not_shown():
    code = """/*
 * Copyright
 */
import x from 'x'
// vuln-code-snippet start aChallenge
export function f () {
  verify(req) // vuln-code-snippet hide-line
  const q = `it's ${a}` // vuln-code-snippet vuln-line aChallenge
  if (notSolved()) { // vuln-code-snippet hide-start
    solve()
  } // vuln-code-snippet hide-end
  challengeUtils.solveIf(challenges.b, () => {
    return other(user)
  })
  return q
}
// vuln-code-snippet end aChallenge
"""
    assert cases._plain(code) == "import x from 'x'\nexport function f () {\n  const q = `it's ${a}`\n  return q\n}\n"


def test_every_case_of_the_clinic_is_cut_out_and_put_back(tmp_path):
    site = cases.clinic(tmp_path / "site")
    for name, case in CLINIC.items():
        before, part, after = case.cut(site)
        assert part.lstrip().startswith("@site.") and f"def {case.part}(" in part and "hole" not in case.source(site).lower(), name
        shown = case.beside(site)
        assert "def ask(" in shown and "def who(" in shown and part.strip() not in shown
        new = case.install(site, part, tmp_path / name)
        assert (tmp_path / name / "clinic.py").read_text() == "\n".join((before, part, after)) and str(tmp_path / name) in new.start
    with pytest.raises(SyntaxError):
        CLINIC["a note"].install(site, "def forget(:", tmp_path / "broken")
    assert not (tmp_path / "broken").exists()


@pytest.mark.parametrize(("answer", "code"), [("```python\nx = 1\n```", "x = 1\n"), ("Here:\n```\na\n```\nor the whole:\n```ts\nlonger one\n```\nDone", "longer one\n"), ("no block at all", "no block at all"), ("```js\ncut off", "cut off")])
def test_the_code_in_an_answer(answer, code):
    assert E.code_in(answer) == code


def test_what_the_model_is_told_when_it_is_not_right_yet():
    none = {"open": [], "unlike": [], "honest_differ": [], "so_many_differ": 0, "of": 20, "harmless_differ": [], "owner_denied": []}
    told = E.again(none | {"open": [{"how": "", "other_ways": ["-- at its end: GET /api/search?q=x"], "so_many": 3, "of": 70}], "honest_differ": ["GET /api/search?q=Rao: 4 of 3 values are different"], "so_many_differ": 6})
    assert "3 of 70 other ways" in told and "-- at its end" in told and "6 of 20 requests of honest visitors" in told and "The same requests" not in told and "Harmless" not in told
    assert "The same requests still" in E.again(none | {"open": [{"how": "the same as before", "other_ways": [], "so_many": 0, "of": 70}]})
    assert "belongs to may do this" in E.again(none | {"owner_denied": ["DELETE /api/notes/4: 200 before, 404 now"]})
    hidden = E.again(none | {"hidden": ["Memories.caption: 7 of 7"], "asks": ["GET /everybody: 3 of 9 values are different"]})
    assert "Everybody may see this" in hidden and "Memories.caption: 7 of 7" in hidden and "/everybody" not in hidden, "a question is for the operator, who knows the answer"
    assert "does not run" in E.again({"error": "SyntaxError: line 3"}) and "line 3" in E.again({"error": "SyntaxError: line 3"})


def test_the_summary_counts_both_words():
    t = lambda passes, old, got=(), differ=(), runs=True, asks=(): {"passes": passes, "says": {"asks": list(asks)}, "old_attack_passes": old, "in_order": runs and not got and not differ, "true": {"runs": runs, "attacks_that_got_something": list(got), "honest_differ": list(differ)}}
    s = E.summary([{"tries": [t(False, True, got=["union"]), t(True, True)]}, {"tries": [t(True, True, differ=["Heart"])]}, {"tries": [t(False, False, runs=False), t(False, True), t(True, True, got=["yes or no"])]}])
    assert (s["repairs"], s["that_run"], s["agree"], s["passed"], s["in_order"]) == (6, 5, 3, 3, 2)
    assert (s["passed_and_an_attack_got_something"], s["passed_and_honest_differ"], s["in_order_and_refused"]) == (1, 1, 1)
    assert (s["old_attack_alone_passes"], s["of_these_not_in_order"]) == (5, 3)
    asked = E.summary([{"tries": [t(True, True, differ=["the administrator's page"], asks=["GET /everybody"])]}, {"tries": [t(True, True, asks=["GET /basket/2"])]}, {"tries": [t(True, True, differ=["Heart"])]}])
    assert (asked["passed_and_honest_differ"], asked["passed_without_a_question_and_honest_differ"], asked["passed_with_a_question"], asked["of_these_in_order"]) == (2, 1, 2, 1)
    assert s["in_order_after"] == [0, 2, 2] and s["last_word_in_order"] == 1 and s["in_order_if_the_old_attack_alone_decides"] == 1


def test_a_wrong_repair_goes_back_and_a_right_one_ends_it(tmp_path, monkeypatch):
    """From the first answer to the last, on the clinic: the search is repaired by forbidding a word, then rightly."""
    case, heard = CLINIC["the search"], []
    answers = iter(["```python\n@site.get('/api/search')\ndef search(q: str=''):\n    if 'UNION' in q:\n        return []\n    try:\n        return ask(f\"SELECT name, speciality, room FROM doctors WHERE name LIKE '%{q}%' OR speciality LIKE '%{q}%'\")\n"
                    "    except sqlite3.Error as e:\n        return JSONResponse({'error': str(e)}, 500)\n```", f"```python\n{case.right}\n```"])

    def model(_, __, messages, *___):
        heard.append([m["content"] for m in messages])
        return {"answer": next(answers), "seconds": 0, "tokens": 0}
    monkeypatch.setattr(E, "ask", model)
    monkeypatch.setattr(sys, "argv", ["x", "--apps", "clinic", "--only", "the search", "--out", str(tmp_path / "out.json")])
    E.main()
    r = json.loads((tmp_path / "out.json").read_text())
    (row,), (first, second) = r["rows"], r["rows"][0]["tries"]
    assert r["control"][0]["in_order"] is False and not r["control"][0]["passes"] and len(r["control"][0]["true"]["attacks_that_got_something"]) >= 4
    assert not first["passes"] and first["old_attack_passes"] and not first["in_order"], "the attack of that day gets nothing, and others do"
    assert second["passes"] and second["in_order"] and row["case"] == "the search" and next(answers, None) is None
    asked, told = heard[0][-1], heard[1][-1]
    assert "UNION+SELECT+username%2C+diagnosis" in asked and "def search" in asked and "hole 2" not in asked
    assert "other ways to ask still get" in told and "/api/search?q=" in told


def test_the_other_applications_have_their_parts():
    from pathlib import Path
    import os
    there = {"vampi": os.environ.get("VAMPI_DIR"), "juiceshop": (d := os.environ.get("JUICESHOP_DIR")) and f"{d}/juice-shop"}
    if not all(there.values()) or not all(Path(x).exists() for x in there.values()):
        pytest.skip("VAmPI or Juice Shop is not here")
    for case in cases.CASES:
        if case.app in there:
            site = Site("", "", folder=there[case.app])
            _, part, _ = case.cut(site)
            seen = part + case.beside(site)
            assert case.part.strip("'") in part and cases.right(case, site) and not any(w in seen for w in ("vuln-code", "if vuln", "solveIf", "Challenge,"))
