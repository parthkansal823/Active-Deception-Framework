"""The second reader of real logs, without a model."""

from __future__ import annotations

import json
import sys

import pytest

from tools import second_reader as S


def _visit(n, **more):
    return {"who": "a browser", "moved_by": {"careful": n}, "requests": n, "asked": [[f"GET /p/{i}", "careful" if i == 1 else "", 404] for i in range(n)], "number": n} | more


def test_what_is_shown_says_nothing_of_a_detector():
    text = S.shown(_visit(40))
    assert "careful" not in text and "22 more requests" in text and text.count("-> 404") == 18 and "/p/39 " in text and "40 requests in all" in text
    assert "robot" in S.shown(_visit(1, who="says it is a robot")) and "robot" not in S.shown(_visit(1)) and "tool" in S.shown(_visit(1, who="a tool, or says nothing"))


@pytest.mark.parametrize(("answer", "is_"), [("They try SQL.\nATTACK", "attack"), ("No ATTACK, a search engine.\n**HARMLESS**", "harmless"), ("Too little.\nUNCLEAR", "unclear"), ("An attack, I think", "no answer")])
def test_the_last_word_counts(answer, is_):
    assert S.word(answer) == is_


def test_agreement():
    assert S.kappa([(True, True), (False, False)] * 5) == 1 and S.kappa([(True, True)] * 3) == 1
    assert S.kappa([(True, True), (True, False), (False, True), (False, False)]) == 0
    assert S.kappa([(True, True)] * 20 + [(True, False)] * 5 + [(False, True)] * 10 + [(False, False)] * 15) == pytest.approx(0.4)     # the example in Cohen's article on Wikipedia


def test_two_readers(tmp_path, monkeypatch, capsys):
    visits = [_visit(3), _visit(5, moved_by={"first": 1}), _visit(4), _visit(6, moved_by={"careful": 1, "keen": 1}), _visit(2, who="says it is a robot")]
    (tmp_path / "moved.jsonl").write_text("".join(json.dumps(v) + "\n" for v in visits), encoding="utf-8")
    (tmp_path / "list.json").write_text(json.dumps({"name": "a site", "file": str(tmp_path / "moved.jsonl"), "detector": "careful", "without": "keen", "harmless": [3], "unclear": []}), encoding="utf-8")
    asked = []

    def model(ollama, name, messages, seed, warm):
        asked.append(messages[1]["content"])
        return {"answer": "Follows links.\nHARMLESS" if "robot" in asked[-1] or "4 requests" in asked[-1] else "Goes through numbers.\nATTACK", "seconds": 1.0}
    monkeypatch.setattr(S, "ask", model)
    monkeypatch.setattr(sys, "argv", ["x", str(tmp_path / "list.json"), "--model", "m", "--answers", str(tmp_path / "a.jsonl"), "--out", str(tmp_path / "o.json")])
    S.main()
    r = json.loads((tmp_path / "o.json").read_text())
    assert r["together"]["visits"] == 3 and r["together"]["agree"] == 2 and r["differ"] == [["a site", 2, "attack", "harmless"]] and r["together"]["not_attacks"] == {"first": 1, "second": 2}
    assert "GET" not in json.dumps(r) and len(asked) == 3
    S.main()
    assert len(asked) == 3, "what has been answered is not asked again"
