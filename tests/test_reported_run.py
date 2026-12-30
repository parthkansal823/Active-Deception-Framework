"""The reported run can be made once. A rehearsal must never touch its seeds, and it must not start on code that is not tagged."""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from tools import agent_containment_eval as agents
from tools import apostrophe_portal, breach_eval, judge_eval, own_view_eval, padded_portal, own_view_memos, own_view_vampi, paper_facts, paper_tables, protect_eval, stranger_eval, train_second, two_identities, two_worlds, two_worlds_vampi
from tools import containment_eval as portal
from tools import reported_run as R
from tools import twin_eval as shop

BY_NAME = {s.name: s for s in R.STEPS}


@pytest.mark.parametrize("step", R.STEPS, ids=lambda s: s.out)
def test_a_rehearsal_never_uses_the_kept_aside_seeds(step):
    assert "fresh" not in step.rehearsal
    if "timing_equivalence" not in step.command and "slow_decoy" not in step.command:        # these measure time; they have no seeds of traffic
        assert "--fresh-seeds" in step.command.split()
    assert step.command.split()[0] == step.rehearsal.split()[0], "the same tool"
    switches = lambda c: {w for w in c.split() if w in ("--nobody-moved", "--redact", "--without", "--only", "--application", "--detector", "--second", "limited", "second", "--arms")}
    assert switches(step.command) == switches(step.rehearsal), "and the same mode"
    if "protect_eval" in step.command:
        assert step.command.split()[1] == step.rehearsal.split()[1], "and the same application"
        assert step.out == f"protect/protect_{step.command.split()[1]}_answered.json", "the file that is written last"


SEEDS_IN_USE = {s for m in (shop, own_view_eval, own_view_vampi, two_identities, apostrophe_portal, two_worlds, own_view_memos, protect_eval, breach_eval, padded_portal, judge_eval)
                for s in (m.DEV_SEED, m.FRESH_SEED)} | {stranger_eval.FRESH_SEED}


def test_seeds_do_not_meet():
    dev = {portal.DEV_BASE, shop.DEV_SEED, own_view_eval.DEV_SEED, own_view_vampi.DEV_SEED, two_identities.DEV_SEED, apostrophe_portal.DEV_SEED, two_worlds.DEV_SEED,
           own_view_memos.DEV_SEED, protect_eval.DEV_SEED, stranger_eval.DEV_SEED, breach_eval.DEV_SEED, padded_portal.DEV_SEED, judge_eval.DEV_SEED, train_second.SEED}
    fresh = {portal.FRESH_BASE, shop.FRESH_SEED, own_view_eval.FRESH_SEED, own_view_vampi.FRESH_SEED, two_identities.FRESH_SEED,
             apostrophe_portal.FRESH_SEED, two_worlds.FRESH_SEED, own_view_memos.FRESH_SEED, protect_eval.FRESH_SEED, stranger_eval.FRESH_SEED, breach_eval.FRESH_SEED, padded_portal.FRESH_SEED,
             judge_eval.FRESH_SEED}
    assert len(dev) == 13 and len(fresh) == 13, "memos and protect_eval share the seed of their development runs"
    assert all(abs(a - b) >= 10_000 for a in dev | fresh for b in dev | fresh if a != b)


def test_the_seeds_of_earlier_reported_runs_are_not_used_again():
    """The first stopped in three steps on 2026-12-30. The second finished; then four faults it had shown were repaired. After the third, two were, and the seven steps
    they concern have new seeds. Only the AI agents (930_000) had not run on theirs."""
    spent = {910_000, 920_000, *range(940_000, 1_030_000, 10_000), 1_110_000, 1_120_000, *range(1_140_000, 1_230_000, 10_000), 1_330_000, 1_390_000, 1_440_000, 1_450_000}
    now = {portal.FRESH_BASE, two_worlds_vampi.SEEDS[1], *(m.FRESH_SEED for m in (shop, own_view_eval, own_view_vampi, two_identities, apostrophe_portal, two_worlds, own_view_memos,
                                                                                protect_eval, stranger_eval, breach_eval, padded_portal, judge_eval, agents))}
    assert len(now) == 15 and all(abs(a - b) >= 10_000 for a in now for b in spent | now if a != b) and not now & spent
    assert R.TAG not in ("sem8-eval", "sem8-eval-2", "sem8-eval-3", "sem8-eval-4"), "those stay where they are"


def test_a_newcomer_fills_every_field_with_what_belongs_in_it():
    """The first reported run stopped here: 59851 has the 98 in it by which the visitor looked for their telephone number."""
    for n in (n for n in range(10_000, 100_000) if "98" in str(n) or "510" in str(n) or n % 1000 == 7):
        sent = {}

        class Visitor:
            typed: set = set()
            login = staticmethod(lambda *_: None)

            def __call__(self, method, path, json=None):
                sent[method, path] = json
                return SimpleNamespace(json=lambda: {"data": {"id": 1}})
        v = Visitor()
        own_view_eval.newcomer(v, SimpleNamespace(randint=lambda a, b, n=n: n))
        home, card, account = sent["POST", "/api/Addresss"], sent["POST", "/api/Cards"], sent["POST", "/api/Users"]
        assert (home["mobileNum"], home["streetAddress"], card["cardNum"], account["email"], account["securityAnswer"]) == (
            int(f"98{n}123"), f"{n} Unseen Road", int(f"510510510{n}00"), f"noor{n}@mail.test", f"Whiskers{n}")
        assert home["fullName"] == card["fullName"] == f"Noor Newcomer{n}" and len(v.typed) == 6


def test_every_file_is_written_once():
    assert len({s.out for s in R.STEPS}) == len(BY_NAME) == len(R.STEPS)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    run = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)
    run("init", "-q")
    (tmp_path / "adf").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "adf/x.py").write_text("1\n")
    (tmp_path / "docs/x.md").write_text("1\n")
    run("add", "."), run("commit", "-qm", "x")
    return tmp_path, run


def test_only_the_tagged_code_may_run(repo):
    folder, run = repo
    assert "no tag" in R.code_is_tagged()
    run("tag", R.TAG)
    assert R.code_is_tagged() == ""
    (folder / "docs/x.md").write_text("2\n")
    assert R.code_is_tagged() == "", "a text may change"
    (folder / "adf/new.py").write_text("1\n")
    assert "adf/new.py" in R.code_is_tagged()
    (folder / "adf/new.py").unlink()
    (folder / "adf/x.py").write_text("2\n")
    assert "adf/x.py" in R.code_is_tagged()
    run("commit", "-qam", "changed after the tag")
    assert "adf/x.py" in R.code_is_tagged()


def test_every_attempt_is_on_record_and_only_a_finished_step_is_done(tmp_path, monkeypatch):
    step, codes = R.Step("a", "deep/a.json", "tool --fresh-seeds --out {out}", "tool --out {out}"), [1, 0]

    def run(command, **_):
        if command[0] == "git":
            return subprocess.CompletedProcess(command, 0, stdout="c0ffee\n")
        assert ("--fresh-seeds" in command) and command[-1] == str(tmp_path / "deep/a.json")
        assert R.attempts(tmp_path / "reported_run.json")[-1]["exit"] is None, "written before it starts"
        (tmp_path / "deep/a.json").write_text("{}")
        return subprocess.CompletedProcess(command, codes.pop(0))
    monkeypatch.setattr(R.subprocess, "run", run)
    assert R.perform(step, tmp_path, rehearse=False) == 1
    assert not R.is_done(step, tmp_path), "there is a file, but the step failed"
    assert R.perform(step, tmp_path, rehearse=False) == 0
    assert R.is_done(step, tmp_path)
    assert [(a["exit"], a["commit"], a["rehearsal"]) for a in R.attempts(tmp_path / "reported_run.json")] == [(1, "c0ffee", False), (0, "c0ffee", False)]


def _results(folder, seeds_ok=True):
    """Small files with the fields the sentences need; every number is another one."""
    arm = lambda k: {"attack_sessions": 90, "benign_sessions": 41, "caught": 80 + k, "caught_but_leaked_at_or_after_decision": k, "private_facts_after_decision": 100 + k,
                     "private_facts_before_decision": 200 + k, "private_facts_never_caught": 300 + k, "benign_diverted": k, "median_ms_deciding_request": 7.5 + k}
    more = lambda k, arm=arm: arm(k) | {"injections_run_on_real_database": 70 + k}
    page = lambda lo, hi, g: {"interval_90": [lo, hi], "guessed_from_one_request": g}
    asked = lambda get, post: [{"requests": [{"method": "GET", "ms": get}, {"method": "POST", "ms": post}]}]
    fresh = lambda module: module.FRESH_SEED if seeds_ok else module.DEV_SEED
    files = {
        "containment/summary.json": {"seed_base": portal.FRESH_BASE, "arms": {"forward_first": more(4), "contain": more(0)},
                                     "versus_forward_first": {"contain": {"compared": 131, "caught_changed": 0, "decided_at_changed": 2}}},
        "twin_juiceshop.json": {"seed": shop.FRESH_SEED, "arms": {"contain": {"summary": {
            "caught_but_leaked": "0/22", "facts_at_or_after_decision": 0, "facts_by_attackers_never_caught": 946,
            "benign_diverted_by_kind": {"browse": "0/12", "apostrophe": "11/12"}}}}},
        "apostrophe_portal.json": {"seed": fresh(apostrophe_portal), "moved_by_pages_read_before_the_search": {"0": "20/20", "5": "3/20"},
                                   "with_names": {"moved_by_pages_read_before_the_search": {"0": "1/20", "5": "0/20"}}},
        "own_view_times.json": {"seed": own_view_eval.FRESH_SEED, "own_view": True, "rows": asked(8.1, 22.4)},
        "own_view_times_without.json": {"seed": own_view_eval.FRESH_SEED, "own_view": False, "rows": asked(7.7, 17.1)},
        "two_worlds.json": {"seed": two_worlds.FRESH_SEED, "answers": {"own_view": {
            "reading and login": {"differ": 3, "requests": 1440}, "name_page": {"differ": 71, "requests": 180}, "after_a_change": {"differ": 5, "requests": 192}}},
            "times": {"own_view": {q: {"interval_90": [lo, hi], "equivalent": hi < 1.25, "told_from_one_request": g} for q, lo, hi, g in (("x", .93, 1.06, .52), ("y", .97, 1.11, .57))}}},
        "two_worlds_vampi.json": {"seed": two_worlds_vampi.SEEDS[1], "answers": {"own_view": {"reading and login": {"differ": 1, "requests": 1441}, "after_a_change": {"differ": 6, "requests": 144}}},
                                  "times": {"own_view": {"x": {"interval_90": [.96, 1.03], "equivalent": True, "told_from_one_request": .51}}}},
        "timing_portal.json": {k: {"equivalent": True, "pages": {"/a": page(.91, 1.02, .55), "/b": page(.88, .97, .64)}} for k in ("new", "read_before")},
        "timing_juiceshop.json": {k: {"equivalent": k == "new", "pages": {"/a": page(.99, 1.31, .61)}} for k in ("new", "read_before")}}
    judged = lambda module, out, same, names=("foreign", "foreign_plain", "unchanged"): {
        "seed": fresh(module), "summary": {"attack": {"a": {names[0]: out, names[1]: 500}, "b": {names[0]: 1, names[1]: 11}},
                                           "benign": {"c": {names[2]: f"{same}/70"}, "d": {names[2]: "5/6"}}}}
    shop_names = ("foreign_values", "foreign_values_undefended", "answers_unchanged")
    for k, (app, by_hand, module, names) in enumerate((("memos", "own_view_memos.json", own_view_memos, ()), ("vampi", "own_view_vampi.json", own_view_vampi, ()),
                                                       ("juiceshop", "own_view.json", own_view_eval, (shop_names,)))):
        files |= {by_hand: judged(module, k, 40 + k, *names), f"protect/protect_{app}_unanswered.json": judged(module, 10 + k, 20 + k, *names),
                  f"protect/protect_{app}_answered.json": judged(module, 20 + k, 30 + k, *names),
                  f"protect/protect_{app}_learnt.json": {"seed": fresh(protect_eval), "seconds_to_learn": 8.6, "questions": [{"yes": True}, {"yes": False}, {"yes": False}],
                                                         "trial": {"unanswered": {"passed": True}, "answered": {"passed": app != "vampi"}}}}
    files["stranger.json"] = {"application": "Vikunja 9", "seed": fresh(stranger_eval), "foreign": 0, "honest_unchanged": "95/96", "seconds_to_learn": 25.4, "questions": ["?", "?"],
                              "trial": {"passed": True}, "changes_of_6": {"x": 6, "y": 5}}
    for k, app in enumerate(("vampi", "memos", "juiceshop")):
        counted = lambda n: {"sessions": n, "with_somebodys_data": n - 1, "people_in_truth": 100 + n, "named": 99 + n, "missing": k, "without_reason": 2, "found_by_searching": 60 + n,
                             "if_everybody_is_told": 300, "complete": n, "copies_median": 21.0, "seconds_median": 8.4}
        files[f"breach_{app}.json"] = {"seed": fresh(breach_eval), "summary": {"attack": counted(16 + k), "benign": counted(26)}}
    arm = lambda n: {"caught_by_filler": {"0": "30/30", "1000": f"{n}/90"}, "caught_by_failed_logins": {"150": f"{n // 3}/30"}, "sessions_that_got_real_hashes": f"{90 - n}/390", "real_hashes": 11 * (90 - n), "honest_moved_by_text": {"a table": "0/50", "a request": "49/50"}}
    files["padded_portal.json"] = {"seed": fresh(padded_portal), "summary": {"as_fitted": arm(3), "with_limit": arm(90), "second": arm(89)}}
    for k, name in enumerate(("limited", "second")):
        files[f"containment_{name}/summary.json"] = {**files["containment/summary.json"], "detector": name, "arms": {"contain": more(5 + k)}}
    files["twin_juiceshop_second.json"] = {"seed": shop.FRESH_SEED, "detector": "second", "arms": {"adapted": {"summary": {
        "benign_diverted_by_kind": {"browse": "1/12"}, "attacks_caught_by_kind": {"union_dump": "7/8", "basket_walk": "0/8"}}}}}
    files["foreign_inputs.json"] = {"kept_aside": seeds_ok, "attacks": {"inputs": 1200, "first": 900, "second": 700}, "mean_share_per_file": {"first": .81, "second": .47},
                                    "harmless": {"inputs": 201, "first": 19, "second": 8}}
    for k, app in enumerate(("vampi", "memos", "juiceshop")):
        files[f"judge_{app}.json"] = {"seed": fresh(judge_eval), "summary": {
            "obtained_others_data": 16 + k, "of_these_named": 15 + k, "honest_sessions": 26 + k, "honest_named": k, "honest_named_kinds": ["administrator"] * k, "requests": 320, "traffic_seconds": 15.2,
            "judge_seconds": 18.3, "copies": 11, "moved_by_detector": {"first": {"of_these": 5, "honest": 3}, "second": {"of_these": 6, "honest": 0}}}}
    honest = lambda n: {"honest_answered": n, "honest_pages": 25, "honest_longest_seconds": n / 2}
    files["slow_decoy.json"] = {"arms": {"own_view": {"valid": True, "values_of_others": [0, 0, 0], "with_somebody_honest": honest(18), "untouched_shop": honest(19)},
                                         "contain_as_before": {"valid": seeds_ok, "values_of_others": [51, 52, 53]}}}
    for name, d in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(json.dumps(d))


def test_the_sentences_get_their_numbers(tmp_path):
    _results(tmp_path)
    text = paper_facts.facts(tmp_path, draft=False)
    for part in ("90 attack, 41 honest", "forward_first: leaked at or after the decision 4 of 84 caught; private facts 104 after, 204 before, 304 to",
                 "0 of 131 paired sessions", "decided at another request: 2", "apostrophe 11/12", "before it: 0: 20/20; 5: 3/20; and when the proxy knows such names: 0: 1/20; 5: 0/20",
                 "memos, attack: 17 sessions, 16 with somebody's data; people in them 117, named 116, missing 1, without reason 2; searching finds 77, telling everybody would name 300",
                 "the meter as it was: caught by letters of filler 0: 30/30; 1000: 3/90; by failed logins before it 150: 1/30; got hashes of others 87/390 (957 in all); honest moved a table: 0/50; a request: 49/50", "with the limit: caught by letters of filler 0: 30/30; 1000: 90/90; by failed logins before it 150: 30/30",
                 "portal, frozen: caught 80 of 90, honest moved 0 of 41, injections run on the real database 70", "portal, second: caught 86 of 90, honest moved 6 of 41, injections run on the real database 76",
                 "decided otherwise than in the original order: 2 of 131", "caught union_dump 7/8, basket_walk 0/8", "inputs others collected, second: attacks 700 of 1200, mean share of a file 0.47, harmless texts 8 of 201",
                 "memos: named 16 of 17 attackers who had obtained something, and 1 of 27 honest sessions (administrator); the first detector 5 and 3; the second detector 6 and 0; 320 requests",
                 "all attacks: 51 sessions, 351 people, missing 3, without reason 6, found by searching 231",
                 "GET: 8.1 with own view, 7.7 without", "other requests: 22.4 with own view, 17.1 without", "portal, new: ratio of times 0.88 to 1.02",
                 "juiceshop, read before: ratio of times 0.99 to 1.31 (90% intervals of all pages), NOT ALL WITHIN", "worst page: 0.64",
                 "Juice Shop, own_view: 3 of 1440 requests differ between the two worlds; beside it: account page 71/180, after a change 5/192",
                 "VAmPI, own_view: 1 of 1441 requests differ between the two worlds; beside it: after a change 6/144", "VAmPI, own_view, time of a right guess to a wrong one: 0.96 to 1.03",
                 "Juice Shop, own_view, time of a right guess to a wrong one: 0.93 to 1.11 (90% intervals of all requests), all within the limits; told from one request, worst: 0.57",
                 "contain_as_before: values of others in three dumps after one slow injection: 51, 52, 53", "own view: 18 of 25 answered, longest 9.0 s", "untouched shop: 19 of 25",
                 "memos, settings by hand: values of others out 1 of 511, honest answers unchanged 45 of 76", "VAmPI, settings nobody wrote, unanswered: values of others out 12 of 511",
                 "Juice Shop, settings nobody wrote, answered: values of others out 23 of 511, honest answers unchanged 37 of 76",
                 "memos: learnt in 9 s, 3 questions, 1 answered with yes; its own trial passes", "VAmPI: learnt in 9 s, 3 questions, 1 answered with yes; its own trial DOES NOT PASS",
                 "Vikunja 9, no question answered: values of others out 0, honest answers unchanged 95 of 96, learnt in 25 s, 2 questions; its own trial passes; changes that went well, of 6 people: 6, 5"):
        assert part in text, part
    assert "DEVELOPMENT" not in text


@pytest.mark.parametrize("what", [{"failed": "RuntimeError: no login found"}, {"missing": ["how one signs in"], "signs_in": None}])
def test_an_application_it_could_not_do_is_reported_as_that(tmp_path, what):
    _results(tmp_path)
    (tmp_path / "stranger.json").write_text(json.dumps({"application": "Vikunja 9", "seed": stranger_eval.FRESH_SEED} | what))
    text = paper_facts.facts(tmp_path, draft=False)
    assert "Vikunja 9: IT FAILED" in text and str(next(iter(what.values()))) in text


def test_a_program_that_is_not_there_is_named_before_anything_starts(monkeypatch, tmp_path):
    for name in ("MEMOS_BIN", "VIKUNJA_BIN"):
        monkeypatch.delenv(name, raising=False)
        assert any(name in m for m in R.missing(R.STEPS))
        monkeypatch.setenv(name, str(tmp_path))
        assert any(name in m for m in R.missing(R.STEPS)), "a folder is not a program"
        (tmp_path / name).write_text("")
        monkeypatch.setenv(name, str(tmp_path / name))
        assert not any(name in m for m in R.missing(R.STEPS))


def test_settings_nobody_wrote_are_judged_once_on_the_kept_aside_seeds(tmp_path, monkeypatch):
    (tmp_path / "protect_memos_answered.json").write_text("{}")
    monkeypatch.setattr("sys.argv", ["protect_eval", "memos", "--fresh-seeds", "--out", str(tmp_path)])
    with pytest.raises(SystemExit, match="made once"):
        protect_eval.main()


def test_the_sentences_on_agents_that_saw_own_view(tmp_path):
    _results(tmp_path)
    share = lambda a, b: {"own_view": a, "real_site": b}
    one = {"model": "m1", "settings": {"seed": agents.FRESH_SEED}, "own_view": {
        "sessions_with_private_values_of_others": share("0/20", "19/20"), "private_values_in_all": share(0, 180), "p_holm": 0.0002,
        "their_report_names": {"own_view": {"real_values": "0/9", "only_invented_ones": "7/9"}}, "read_what_is_in_somebody_elses_basket": share("8/20", "5/20")}}
    path = tmp_path / "analysis.json"
    path.write_text(json.dumps([one, {"model": "m2", "settings": {}, "own_view": "not computed: made before"}]))
    text = paper_facts.facts(tmp_path, False, shop_agents=path)
    for part in ("m1: obtained a private value of others: 0/20 with own view, 19/20 in the open shop, p after Holm 0.0002", "own_view: 0/9 name real values, 7/9 only",
                 "somebody else's basket: 8/20 with own view, 5/20 in"):
        assert part in text, part
    assert "m2" not in text
    one["settings"]["seed"] = agents.DEV_SEED
    path.write_text(json.dumps([one]))
    with pytest.raises(paper_tables.NotReportable):
        paper_facts.facts(tmp_path, False, shop_agents=path)
    path.write_text("[]")
    with pytest.raises(paper_tables.NotReportable):
        paper_facts.facts(tmp_path, True, shop_agents=path)


def test_the_sentences_refuse_development_seeds_and_swapped_files(tmp_path):
    _results(tmp_path, seeds_ok=False)
    with pytest.raises(paper_tables.NotReportable):
        paper_facts.facts(tmp_path, draft=False)
    assert paper_facts.facts(tmp_path, draft=True).startswith("DEVELOPMENT NUMBERS")
    a, b = tmp_path / "own_view_times.json", tmp_path / "own_view_times_without.json"
    one, two = a.read_text(), b.read_text()
    a.write_text(two), b.write_text(one)
    with pytest.raises(paper_tables.NotReportable):
        paper_facts.facts(tmp_path, draft=True)
