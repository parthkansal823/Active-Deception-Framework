"""The thesis says what the result files say (tools/build_thesis.py)."""
import re
from pathlib import Path

import pytest

pytest.importorskip("matplotlib")                                    # one table takes its counts from the graphs' program
from tools import build_thesis  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not (HERE / "writing/thesis/chapters").exists(), reason="the thesis is not here")


@pytest.fixture(scope="module")
def built(request) -> tuple[str, dict]:
    patch = pytest.MonkeyPatch()
    patch.chdir(HERE)
    request.addfinalizer(patch.undo)
    return build_thesis.assemble()


def test_every_number_picture_and_reference_is_found_and_the_file_is_up_to_date(built) -> None:
    text, info = built                                              # assemble() stops at a number, a picture, a reference or a chapter that is not there
    written = (HERE / "writing/thesis/THESIS.md").read_text(encoding="utf-8")
    assert written == build_thesis.HEADER + text.replace("<!-- body -->\n", "") + "\n", "a chapter or a result has changed: python -m tools.build_thesis"
    assert info["pictures not used"] == []
    for name, page in build_thesis.documents(text).items():
        assert (HERE / "docs" / name).read_text(encoding="utf-8") == page, f"docs/{name}: python -m tools.build_thesis"
    assert "{{" not in text and "??" not in text


def test_a_wrong_name_in_a_chapter_is_an_error_and_not_an_empty_place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(HERE)
    (tmp_path / "01-x.md").write_text("# One {#sec:one}\n\nThere are {{P.contain.caught}} and {{P.contain.nothing}}, see @sec:two and [@nobody2020].\n", encoding="utf-8")
    monkeypatch.setattr(build_thesis, "CHAPTERS", tmp_path)
    with pytest.raises(build_thesis.Problem) as e:
        build_thesis.assemble()
    assert all(x in str(e.value) for x in ("P.contain.nothing", "sec:two", "nobody2020")) and "P.contain.caught" not in str(e.value)


def test_a_share_and_its_interval() -> None:
    assert build_thesis.say("13/21") == "13 of 21" and build_thesis.interval(0, 1147) == "0.0 to 0.3%"


def test_the_documents_point_at_files_that_are_there(built) -> None:
    for name, page in build_thesis.documents(built[0]).items():
        links = re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", re.sub(r"```.*?```|`[^`]*`", "", page, flags=re.S))
        missing = [x for x in links if not x.startswith("http") and not (HERE / "docs" / x).exists()]
        assert not missing, (name, missing)
