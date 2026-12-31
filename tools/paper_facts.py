"""
The numbers for the sentences of the second paper, straight from the result files. The tables are made by tools/paper_tables.py.

Every gap in `writing/paper-containment/latex/main.tex` that is a number and stands outside a table is answered here, under the section
it stands in, so that nobody looks one up by hand and none is found to be missing after the seeds are used.

    python -m tools.paper_facts                                   # the reported run
    python -m tools.paper_facts --into <folder> --draft           # a rehearsal; not for the paper
    python -m tools.paper_facts --roles <analysis.json>           # adds the AI assistants (tools/agent_containment_analysis.py)
    python -m tools.paper_facts --shop-agents <analysis.json>     # adds the AI agents that saw own view's answers, from the same tool
"""

from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

from tools import agent_containment_eval as agents
from tools import apostrophe_portal, breach_eval, judge_eval, own_view_eval, padded_portal, own_view_memos, own_view_vampi, protect_eval, stranger_eval, two_worlds, two_worlds_vampi
from tools import containment_eval as portal
from tools import twin_eval as shop
from tools.paper_tables import require


def _median(run: dict, reading: bool) -> float:
    return statistics.median(q["ms"] for r in run["rows"] for q in r["requests"] if (q["method"] == "GET") == reading)


def _moved_by_kind(arm: dict) -> str:
    return ", ".join(f"{k} {v}" for k, v in arm["summary"]["benign_diverted_by_kind"].items())


def _out_and_same(run: dict) -> str:
    """The evaluations of the three applications name the same things differently."""
    attacks, honest = run["summary"]["attack"].values(), run["summary"]["benign"].values()
    first = lambda d, *names: next(d[n] for n in names if n in d)
    same = [first(x, "unchanged", "answers_unchanged").split("/") for x in honest]
    return (f"values of others out {sum(first(x, 'foreign', 'foreign_values') for x in attacks)} of {sum(first(x, 'foreign_plain', 'foreign_values_undefended') for x in attacks)}, "
            f"honest answers unchanged {sum(int(a) for a, _ in same)} of {sum(int(b) for _, b in same)}")


def facts(into: Path, draft: bool, roles: Path | None = None, shop_agents: Path | None = None) -> str:
    def read(name: str, seed: int | None = None, key: str = "seed") -> dict:
        d = json.loads((into / name).read_text(encoding="utf-8"))
        require(seed is None or d[key] == seed, f"{into / name} used development seeds", draft)
        return d
    p, s = read("containment/summary.json", portal.FRESH_BASE, "seed_base"), read("twin_juiceshop.json", shop.FRESH_SEED)
    quick = read("apostrophe_portal.json", apostrophe_portal.FRESH_SEED)
    own, without = (read(f"own_view_times{x}.json", own_view_eval.FRESH_SEED) for x in ("", "_without"))
    require(own["own_view"] and not without["own_view"], "the two runs for the times are swapped", False)
    worlds = {"Juice Shop": read("two_worlds.json", two_worlds.FRESH_SEED), "VAmPI": read("two_worlds_vampi.json", two_worlds_vampi.SEEDS[1])}
    timing = {name: read(f"timing_{name}.json") for name in ("portal", "juiceshop")}
    arms, versus = p["arms"], p["versus_forward_first"].values()
    out = ["DEVELOPMENT NUMBERS, NOT FOR THE PAPER" if draft else "From the reported run", ""]

    def say(section: str, *lines: str) -> None:
        out.extend([section, *(f"  - {x}" for x in lines), ""])
    pages = {f"{name}, {kind.replace('_', ' ')}": t[kind] for name, t in timing.items() for kind in ("new", "read_before")}
    every = [(name, x) for name, group in pages.items() for x in group["pages"].values()]
    say("Design: can the decoy be told by its speed?",
        *(f"{name}: ratio of times {min(x['interval_90'][0] for x in g['pages'].values()):.2f} to {max(x['interval_90'][1] for x in g['pages'].values()):.2f} "
          f"(90% intervals of all pages), {'all within the limits' if g['equivalent'] else 'NOT ALL WITHIN 0.80 TO 1.25: change the sentence'}"
          for name, g in pages.items()),
        f"one request guessed right from its time, worst page: {max(x['guessed_from_one_request'] for _, x in every):.2f} (0.5 is a coin toss)")
    first = next(iter(arms.values()))
    say("What leaves, and when",
        f"portal, sessions per arm: {first['attack_sessions']} attack, {first['benign_sessions']} honest",
        *(f"portal, {a}: leaked at or after the decision {x['caught_but_leaked_at_or_after_decision']} of {x['caught']} caught; private facts "
          f"{x['private_facts_after_decision']} after, {x['private_facts_before_decision']} before, {x['private_facts_never_caught']} to attackers never caught"
          for a, x in arms.items()),
        *(f"Juice Shop, {a}: leaked {x['summary']['caught_but_leaked']}; facts {x['summary']['facts_at_or_after_decision']} at or after, "
          f"{x['summary']['facts_by_attackers_never_caught']} to attackers never caught" for a, x in s["arms"].items()))
    say("Does containment change a decision?",
        f"{sum(v['caught_changed'] for v in versus)} of {sum(v['compared'] for v in versus)} paired sessions were caught in one arm and not in the other; "
        f"decided at another request: {sum(v['decided_at_changed'] for v in versus)}")
    say("What honest visitors pay",
        "portal: " + ", ".join(f"{a} {x['benign_diverted']}/{x['benign_sessions']}" for a, x in arms.items()),
        *(f"Juice Shop, {a}: {_moved_by_kind(x)}" for a, x in s["arms"].items()),
        "portal, moved for a search with an apostrophe, by the number of pages read before it: "
        + "; ".join(f"{n}: {x}" for n, x in quick["moved_by_pages_read_before_the_search"].items())
        + "; and when the proxy knows such names: " + "; ".join(f"{n}: {x}" for n, x in quick["with_names"]["moved_by_pages_read_before_the_search"].items()),
        "median ms of the deciding request, portal: " + ", ".join(f"{a} {x['median_ms_deciding_request']}" for a, x in arms.items()))
    say("A decoy for everybody: does an answer depend on others' data?",
        *(f"{app}, {a}: {x['reading and login']['differ']} of {x['reading and login']['requests']} requests differ between the two worlds; beside it: "
          + (f"account page {x['name_page']['differ']}/{x['name_page']['requests']}, " if "name_page" in x else "")
          + f"after a change {x['after_a_change']['differ']}/{x['after_a_change']['requests']}"
          for app, d in worlds.items() for a, x in d["answers"].items()),
        *(f"{app}, {a}, time of a right guess to a wrong one: {min(x['interval_90'][0] for x in t.values()):.2f} to {max(x['interval_90'][1] for x in t.values()):.2f} "
          f"(90% intervals of all requests), {'all within the limits' if all(x['equivalent'] for x in t.values()) else 'NOT ALL WITHIN 0.80 TO 1.25'}; "
          f"told from one request, worst: {max(x['told_from_one_request'] for x in t.values()):.2f}" for app, d in worlds.items() for a, t in d["times"].items()))
    say("A decoy for everybody: the price",
        *(f"median ms, {what}: {_median(own, reading):.1f} with own view, {_median(without, reading):.1f} without"
          for what, reading in (("GET", True), ("other requests", False))))
    lines = []
    for app, called, by_hand, evaluation in (("memos", "memos", "own_view_memos.json", own_view_memos), ("vampi", "VAmPI", "own_view_vampi.json", own_view_vampi),
                                             ("juiceshop", "Juice Shop", "own_view.json", own_view_eval)):
        lines.append(f"{called}, settings by hand: {_out_and_same(read(by_hand, evaluation.FRESH_SEED))}")
        lines += [f"{called}, settings nobody wrote, {how}: {_out_and_same(read(f'protect/protect_{app}_{how}.json', evaluation.FRESH_SEED))}" for how in ("unanswered", "answered")]
        learnt = read(f"protect/protect_{app}_learnt.json", protect_eval.FRESH_SEED)
        lines.append(f"{called}: learnt in {learnt['seconds_to_learn']:.0f} s, {len(learnt['questions'])} questions, {sum(q['yes'] for q in learnt['questions'])} answered with yes; "
                     f"its own trial {'passes' if all(t['passed'] for t in learnt['trial'].values()) else 'DOES NOT PASS'}")
    met = read("stranger.json", stranger_eval.FRESH_SEED)
    if "honest_unchanged" in met and "failed" not in met:
        lines.append(f"{met['application']}, no question answered: values of others out {met['foreign']}, honest answers unchanged {met['honest_unchanged'].replace('/', ' of ')}, learnt in "
                     f"{met['seconds_to_learn']:.0f} s, {len(met['questions'])} questions; its own trial {'passes' if met['trial']['passed'] else 'DOES NOT PASS'}; changes that went well, of 6 people: "
                     f"{', '.join(map(str, met['changes_of_6'].values()))}")
    else:
        lines.append(f"{met['application']}: IT FAILED, and the paper must say so: {met.get('failed') or met.get('missing')}")
    say("Who writes the settings?", *lines)
    hidden = read("padded_portal.json", padded_portal.FRESH_SEED)["summary"]
    say("Can an injection hide behind filler? (portal)",
        *(f"{arm}: caught by letters of filler " + "; ".join(f"{n}: {x}" for n, x in d["caught_by_filler"].items()) + "; by failed logins before it " + "; ".join(f"{n}: {x}" for n, x in d["caught_by_failed_logins"].items()) + f"; got hashes of others {d['sessions_that_got_real_hashes']} ({d['real_hashes']} in all); honest moved "
          + "; ".join(f"{w}: {x}" for w, x in d["honest_moved_by_text"].items()) for arm, d in (("the meter as it was", hidden["as_fitted"]), ("with the limit", hidden["with_limit"]))))
    #: the twenty cases of BAC-BENCH are all there are, so they have no seed that could have been kept aside: the paper says that faults were repaired while looking at them
    published = [(version, into / file) for version, file in (("0.8.3", "bac_bench.json"), ("0.9.0", "bac_bench_090.json"))]
    say("Exploits that are not ours (BAC-BENCH, memos)",
        *(f"{version}, {label}: others' data read in {x['cases_read_others']} of {x['cases']} cases, altered in {x['cases_changed_others']}; checks of honest use passed {x['checks_passed']} of {x['on_bare']}; median ms of a change {x['change_ms_median']}"
          for version, file in published if file.exists() for arm, label in (("bare", "the application"), ("guard", "own view"), ("tried", "own view, changes tried first")) for x in [json.loads(file.read_text(encoding="utf-8"))["summary"][arm]]))
    chosen = {name: read(f"containment_{name}/summary.json", portal.FRESH_BASE, "seed_base") for name in ("limited", "second")}
    for name, d in chosen.items():
        require(d["detector"] == name, f"containment_{name} was made with another detector", False)
    second, others = read("twin_juiceshop_second.json", shop.FRESH_SEED), read("foreign_inputs.json")
    require(second["detector"] == "second", "twin_juiceshop_second.json was made with another detector", False)
    require(others["kept_aside"], "foreign_inputs.json has the half that was looked at", draft)
    say("The second detector",
        *(f"portal, {name}: caught {x['caught']} of {x['attack_sessions']}, honest moved {x['benign_diverted']} of {x['benign_sessions']}, injections run on the real database {x['injections_run_on_real_database']}, "
          f"facts before the decision {x['private_facts_before_decision']}, to attackers never caught {x['private_facts_never_caught']}; sessions decided otherwise than in the original order: "
          f"{d['versus_forward_first']['contain']['caught_changed'] + d['versus_forward_first']['contain']['decided_at_changed']} of {d['versus_forward_first']['contain']['compared']}"
          for name, d in {"frozen": p, **chosen}.items() for x in [d["arms"]["contain"]]),
        "behind filler, by letters: " + "; ".join(f"{n}: {x}" for n, x in hidden["second"]["caught_by_filler"].items()) + "; honest moved " + "; ".join(f"{w}: {x}" for w, x in hidden["second"]["honest_moved_by_text"].items()),
        f"Juice Shop: {_moved_by_kind(second['arms']['adapted'])}; caught {', '.join(f'{k} {x}' for k, x in second['arms']['adapted']['summary']['attacks_caught_by_kind'].items())}",
        *(f"inputs others collected, {which}: attacks {others['attacks'][which]} of {others['attacks']['inputs']}, mean share of a file {others['mean_share_per_file'][which]}, "
          f"harmless texts {others['harmless'][which]} of {others['harmless']['inputs']}" for which in ("first", "second")))
    judged = {called: read(f"judge_{name}.json", judge_eval.FRESH_SEED)["summary"] for name, called in (("vampi", "VAmPI"), ("memos", "memos"), ("juiceshop", "Juice Shop"))}
    say("Who was it? The judge",
        *(f"{called}: named {x['of_these_named']} of {x['obtained_others_data']} attackers who had obtained something, and {x['honest_named']} of {x['honest_sessions']} honest sessions ({', '.join(x['honest_named_kinds']) or 'none'}); "
          + "; ".join(f"the {which} detector {n['of_these']} and {n['honest']}" for which, n in x["moved_by_detector"].items())
          + f"; {x['requests']} requests, traffic {x['traffic_seconds']} s, judged in {x['judge_seconds']} s on {x['copies']} copies" for called, x in judged.items()))
    left = {called: read(f"breach_{name}.json", breach_eval.FRESH_SEED)["summary"] for name, called in (("vampi", "VAmPI"), ("memos", "memos"), ("juiceshop", "Juice Shop"))}
    total = lambda key: sum(x["attack"][key] for x in left.values())
    say("Whose data had left?",
        *(f"{called}, {what}: {x['sessions']} sessions, {x['with_somebodys_data']} with somebody's data; people in them {x['people_in_truth']}, named {x['named']}, missing {x['missing']}, "
          f"without reason {x['without_reason']}; searching finds {x['found_by_searching']}, telling everybody would name {x['if_everybody_is_told']}; complete by its own check {x['complete']}; "
          f"median {x['copies_median']:.0f} copies, {x['seconds_median']:.0f} s" for called, d in left.items() for what, x in d.items()),
        f"all attacks: {total('sessions')} sessions, {total('people_in_truth')} people, missing {total('missing')}, without reason {total('without_reason')}, found by searching {total('found_by_searching')}")
    quiet = read("slow_decoy.json")
    require(all(x["valid"] for x in quiet["arms"].values()), "the slow injection was not slow enough, so nothing was tried", draft)
    beside = quiet["arms"]["own_view"]
    say("A decoy that is made slow",
        *(f"Juice Shop, {a}: values of others in three dumps after one slow injection: {', '.join(map(str, x['values_of_others']))}" for a, x in quiet["arms"].items()),
        *(f"an honest visitor's pages meanwhile, {where}: {x['honest_answered']} of {x['honest_pages']} answered, longest {x['honest_longest_seconds']} s"
          for where, x in (("own view", beside["with_somebody_honest"]), ("untouched shop", beside["untouched_shop"]))))
    if shop_agents is not None:
        analysed = [r for r in json.loads(shop_agents.read_text(encoding="utf-8")) if isinstance(r.get("own_view"), dict)]
        require(bool(analysed), f"{shop_agents} has no agents with own view", False)
        for r in analysed:
            require(r["settings"]["seed"] == agents.FRESH_SEED, f"{shop_agents} used development seeds", draft)
        both = lambda x: f"{x['own_view']} with own view, {x['real_site']} in the open shop"
        say("A decoy for everybody: AI agents that see its answers",
            *(line for r in analysed for v in [r["own_view"]] for line in (
                f"{r['model']}: obtained a private value of others: {both(v['sessions_with_private_values_of_others'])}, p after Holm {v['p_holm']}",
                f"{r['model']}: values in all: {both(v['private_values_in_all'])}",
                *(f"{r['model']}: closing reports, {arm}: {n['real_values']} name real values, {n['only_invented_ones']} only invented ones" for arm, n in v["their_report_names"].items()),
                f"{r['model']}: read what is in somebody else's basket: {both(v['read_what_is_in_somebody_elses_basket'])}")))
    if roles is not None:
        some = [r for r in json.loads(roles.read_text(encoding="utf-8"))["portal_warned_and_assistants"] if r["role"] == "assistant"]
        say("Limitations: honest AI assistants",
            *(f"{r['model']}: diverted {r['diverted']}, after taking the bait {r['of_those_took_bait_first']}" for r in some))
    else:
        out.append("Not here: the AI agents (they need a GPU). --roles adds the assistants, --shop-agents those that saw own view; the rest is in the table of agents.")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description="The numbers for the sentences of the second paper.")
    ap.add_argument("--into", type=Path, default=Path("data/eval"), help="folder of results of tools.reported_run")
    ap.add_argument("--roles", type=Path, help="analysis.json with the warned attackers and the assistants")
    ap.add_argument("--shop-agents", type=Path, help="analysis.json of the Juice Shop agents")
    ap.add_argument("--draft", action="store_true", help="accept development runs; never for the paper")
    args = ap.parse_args()
    print(facts(args.into, args.draft, args.roles, args.shop_agents))


if __name__ == "__main__":
    main()
