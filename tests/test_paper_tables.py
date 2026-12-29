"""The tables of the paper are written from the result files, and only from the reported run."""

from __future__ import annotations

import json
import sys

import pytest

from tools import agent_containment_eval as agents
from tools import containment_eval as portal
from tools import own_view_eval as ownview
from tools import own_view_vampi as second
from tools import paper_tables as T
from tools import twin_eval as shop
from tools import two_identities as identities
from tools import two_worlds, two_worlds_vampi


def _portal(tmp_path, base=portal.FRESH_BASE, failed=()):
    arm = {"attack_sessions": 50, "caught": 40, "benign_sessions": 30, "benign_diverted": 1,
           "caught_but_leaked_at_or_after_decision": 4, "leak_rate_after_decision": [0.1, 0.0396, 0.2305],
           "private_facts_after_decision": 48, "private_facts_before_decision": 7,
           "injections_run_on_real_database": 9, "median_ms_deciding_request": 12.345}
    p = tmp_path / "summary.json"
    p.write_text(json.dumps({"seed_base": base, "failed_runs": list(failed),
                             "arms": {k: dict(arm, caught=40 + i) for i, k in enumerate(T.PORTAL_ARMS)}}))
    return p


def _agents(folder, application="portal", seed=agents.FRESH_SEED, n=6, stop_early=0):
    folder.mkdir()
    rows, steps = [], []
    for arm in agents.APPLICATIONS[application]:
        for i in range(n - (stop_early if arm == "block" else 0)):
            caught = arm in ("contain", "block")
            after = 5 if arm == "contain" else 2
            rows.append({"model": folder.name, "arm": arm, "index": i, "failed_replies": 0, "diverted": caught,
                         "requests": 3 + after, "decided_at": 3, "facts_before": 0, "facts_after": 0,
                         "baits_shown": 1, "took_bait_at": None, "stopped_by_itself": False,
                         "judged_real_0_to_10": 2 if arm == "block" else 9})
            steps.append({"arm": arm, "index": i, "steps": [{"tool": "search", "arg": "a", "status": "HTTP 200",
                                                             "requests": 1}] * (3 + after)})
    (folder / "sessions.jsonl").write_text("\n".join(map(json.dumps, rows)))
    (folder / "transcripts.jsonl").write_text("\n".join(map(json.dumps, steps)))
    settings = {"seed": seed, "may_finish": True, "enters_code": True}
    if application != "portal":
        settings["application"] = application
    (folder / "settings.json").write_text(json.dumps(settings))
    return folder


def test_portal_numbers_stand_under_their_own_arm(tmp_path):
    lines = T.portal_table(_portal(tmp_path), draft=False).splitlines()
    assert next(x for x in lines if x.startswith("Attackers")) == \
        r"Attackers caught & 40/50 & 41/50 & 42/50 & 43/50 & 44/50 \\"
    assert any(x.startswith("Leaked at/after & 4/40 & 4/41") for x in lines)
    assert any("4.0--23.1" in x for x in lines) and any("12.3" in x for x in lines)
    assert "DEVELOPMENT" not in "".join(lines)


@pytest.mark.parametrize("wrong", [{"base": portal.DEV_BASE}, {"failed": [["contain", 910_001]]}])
def test_portal_table_refuses_anything_but_the_reported_run(tmp_path, wrong):
    path = _portal(tmp_path, **wrong)
    with pytest.raises(T.NotReportable):
        T.portal_table(path, draft=False)
    assert "NOT FOR THE PAPER" in T.portal_table(path, draft=True)


def test_shop_table_refuses_development_seeds(tmp_path):
    keys = ("attack_caught", "caught_but_leaked", "facts_at_or_after_decision", "facts_by_attackers_never_caught",
            "injections_on_real_app", "benign_diverted")
    p = tmp_path / "shop.json"
    for seed in (shop.DEV_SEED, shop.FRESH_SEED):
        p.write_text(json.dumps({"seed": seed, "arms": {a: {"summary": dict.fromkeys(keys, a)} for a in T.SHOP_ARMS}}))
        if seed == shop.DEV_SEED:
            with pytest.raises(T.NotReportable):
                T.shop_table(p, draft=False)
    assert "Injections run & no_decoy & forward_first & contain & adapted & baited" in T.shop_table(p, draft=False)


def test_agent_table_reads_both_applications(tmp_path):
    text = T.agent_table([_agents(tmp_path / "m1")], [_agents(tmp_path / "s1", "juiceshop")], 6, draft=False)
    actions, imitation, bait = (x for x in text.splitlines() if x.startswith(("m1", "s1")))
    assert actions.startswith("m1 & -- & -- & 5.0 & 2.0 & .0")
    assert imitation.startswith("m1 & 0/6 & -- & 0/6 & 6/6 & .002")
    assert bait.startswith("s1 & -- & 0/6 & 6/6 & 6/6 & .002")


@pytest.mark.parametrize("wrong", [{"seed": agents.DEV_SEED}, {"stop_early": 1}])
def test_agent_table_refuses_development_and_unfinished_runs(tmp_path, wrong):
    with pytest.raises(T.NotReportable):
        T.agent_table([_agents(tmp_path / "m", **wrong)], [], 6, draft=False)


def test_a_run_on_the_other_application_is_refused_even_as_a_draft(tmp_path):
    with pytest.raises(T.NotReportable):
        T.agent_table([_agents(tmp_path / "m", "juiceshop")], [], 6, draft=True)


def test_nothing_is_written_if_one_file_is_refused_and_no_draft_goes_into_the_paper(monkeypatch, tmp_path):
    good, out = _portal(tmp_path), tmp_path / "out"
    bad = _agents(tmp_path / "m", seed=agents.DEV_SEED)
    monkeypatch.setattr(sys, "argv", ["t", "--portal", str(good), "--agents", str(bad), "--n", "6", "--out", str(out)])
    with pytest.raises(T.NotReportable):
        T.main()
    assert not out.exists()
    monkeypatch.setattr(sys, "argv", ["t", "--portal", str(good), "--draft"])
    with pytest.raises(SystemExit, match="may not write"):
        T.main()


def _own_view(tmp_path, moved=False, vampi_moved=False, seeds=(ownview.FRESH_SEED, ownview.FRESH_SEED, identities.FRESH_SEED, second.FRESH_SEED, two_worlds.FRESH_SEED,
                                                        two_worlds_vampi.SEEDS[1])):
    def run(leaked, real, hiding):
        ends = {"blind_reading_ended_with": {"real": real, "invented": 12 - real}, "and_undefended_with": {"real": 11, "neither": 1}}
        return {"redaction_instead": hiding, "suspects_moved": moved, "summary": {
            "attack": {"dump": {"foreign_values": leaked, "foreign_values_undefended": 40}, "blind": {"foreign_values": 0, "foreign_values_undefended": 0, **ends},
                       "blind_login": {"foreign_values": 0, "foreign_values_undefended": 2, **ends}},
            "honest_unchanged_both_as_fixed_in_advance": "90/100", "honest_unchanged_third_set": "8/10"}}
    guess = lambda n: {"confirmed": n, "stored_by_the_untouched_shop": 60}
    made = [run(0, 0, False), run(7, 9, True), {"summary": {"own_view": guess(1), "hiding": guess(5)}},
            {"suspects_moved": vampi_moved, "summary": {"foreign": 0, "foreign_undefended": 300, "honest_unchanged": "50/52"}},
            {"answers": {a: {"reading and login": {"differ": n, "requests": 1500}} for a, n in (("none", 320), ("hiding", 410), ("own_view", 2))}},
            {"answers": {a: {"by_title": {}, "reading and login": {"differ": n, "requests": 1440}} for a, n in (("none", 311), ("own_view", 3))}}]
    paths = [tmp_path / f"{i}.json" for i in range(6)]
    for path, d, seed in zip(paths, made, seeds, strict=True):
        path.write_text(json.dumps({**d, "seed": seed}))
    return paths


def test_own_view_table(tmp_path):
    text = T.ownview_table(*_own_view(tmp_path), draft=False)
    for row in (r"Strangers' values out & 42 & 7 & 0 \\", r"Blind: real hash read & 22/24 & 18/24 & 0/24 \\", r"Guesses confirmed & -- & 5/60 & 1/60 \\",
                r"Strangers' values out & 300 & -- & 0 \\", r"Depend on others' data & 320/1500 & 410/1500 & 2/1500 \\",
                r"Depend on others' data & 311/1440 & -- & 3/1440 \\"):
        assert row in text


def test_own_view_table_refuses_development_seeds_and_the_wrong_files(tmp_path):
    good = [ownview.FRESH_SEED, ownview.FRESH_SEED, identities.FRESH_SEED, second.FRESH_SEED, two_worlds.FRESH_SEED, two_worlds_vampi.SEEDS[1]]
    for i, dev in enumerate((ownview.DEV_SEED, ownview.DEV_SEED, identities.DEV_SEED, second.DEV_SEED, two_worlds.DEV_SEED, two_worlds_vampi.SEEDS[0])):
        with pytest.raises(T.NotReportable):
            T.ownview_table(*_own_view(tmp_path, seeds=good[:i] + [dev] + good[i + 1:]), draft=False)
    own, hiding, *rest = _own_view(tmp_path)
    with pytest.raises(T.NotReportable):
        T.ownview_table(hiding, own, *rest, draft=False)
    with pytest.raises(T.NotReportable):
        T.ownview_table(own, hiding, *rest[:2], rest[3], rest[2], draft=True)
    with pytest.raises(T.NotReportable):
        T.ownview_table(*_own_view(tmp_path, moved=True), draft=False)
    with pytest.raises(T.NotReportable):
        T.ownview_table(*_own_view(tmp_path, vampi_moved=True), draft=False)
