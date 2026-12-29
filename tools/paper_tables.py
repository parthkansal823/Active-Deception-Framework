"""
The result tables of the containment paper, written from the result files so that no number is
copied by hand.

    python -m tools.paper_tables --portal data/eval/containment/summary.json \\
        --shop data/eval/twin_juiceshop.json --agents <folder per model> --shop-agents <folder per model>

It accepts only the reported run: fresh seeds, nothing failed, every session there. To see how the
tables look before that run exists, use `--draft --out <folder outside writing/>`; each table then
says that its numbers are not for the paper.

`writing/paper-containment/latex/main.tex` picks the files up from `results/` when they exist.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from tools import agent_containment_eval as agents
from tools import containment_eval as portal
from tools import twin_eval as shop
from tools.agent_containment_analysis import analyse, holm

PAPER = Path("writing/paper-containment/latex/results")
PORTAL_ARMS = {"forward_first": "fwd-first", "withhold": "withhold", "score_first": "score-first",
               "contain": "contain", "block": "block"}
SHOP_ARMS = {"no_decoy": "none", "forward_first": "fwd-first", "contain": "contain", "adapted": "+dialect",
             "baited": "+bait"}


class NotReportable(SystemExit):
    pass


def require(ok: bool, why: str, draft: bool) -> None:
    if not ok and not draft:
        raise NotReportable(f"not the reported run: {why}. Nothing written. (--draft shows it anyway.)")


def table(columns: str, head: list[str], rows: list[list[str]], draft: bool, sep: str = "3.2pt") -> str:
    """A complete tabular. A row with one cell is a heading across the table."""
    n, out = len(head), [rf"\setlength{{\tabcolsep}}{{{sep}}}%", rf"\begin{{tabular}}{{@{{}}{columns}@{{}}}}", r"\toprule"]
    if draft:
        out.append(rf"\multicolumn{{{n}}}{{@{{}}l}}{{\textcolor{{red}}{{DEVELOPMENT NUMBERS, NOT FOR THE PAPER}}}} \\")
    out += [" & ".join(head) + r" \\", r"\midrule"]
    for k, row in enumerate(rows):
        if len(row) == 1:
            out += ([r"\midrule"] if k else []) + [rf"\multicolumn{{{n}}}{{@{{}}l}}{{\emph{{{row[0]}}}}} \\"]
        else:
            assert len(row) == n, row
            out.append(" & ".join(row) + r" \\")
    return "\n".join([*out, r"\bottomrule", r"\end{tabular}"]) + "\n"


def portal_table(path: Path, draft: bool) -> str:
    d = json.loads(path.read_text(encoding="utf-8"))
    require(d["seed_base"] == portal.FRESH_BASE, f"{path} used development seeds", draft)
    require(not d["failed_runs"], f"{path} has failed runs", draft)
    a = [d["arms"][k] for k in PORTAL_ARMS]
    row = lambda name, f: [name, *(f(x) for x in a)]
    percent = lambda x: f"{100 * x['leak_rate_after_decision'][1]:.1f}--{100 * x['leak_rate_after_decision'][2]:.1f}"
    return table("lccccc", ["", *PORTAL_ARMS.values()], [
        row("Attackers caught", lambda x: f"{x['caught']}/{x['attack_sessions']}"),
        row("Leaked at/after", lambda x: f"{x['caught_but_leaked_at_or_after_decision']}/{x['caught']}"),
        row(r"\quad 95\% int. (\%)", percent),
        row("Facts at/after", lambda x: str(x["private_facts_after_decision"])),
        row("Facts before", lambda x: str(x["private_facts_before_decision"])),
        row("Injections run", lambda x: str(x["injections_run_on_real_database"])),
        row("Honest diverted", lambda x: f"{x['benign_diverted']}/{x['benign_sessions']}"),
        row("Median ms", lambda x: f"{x['median_ms_deciding_request']:.1f}")], draft)


def shop_table(path: Path, draft: bool) -> str:
    d = json.loads(path.read_text(encoding="utf-8"))
    require(d["seed"] == shop.FRESH_SEED, f"{path} used development seeds", draft)
    a = [d["arms"][k]["summary"] for k in SHOP_ARMS]
    row = lambda name, key: [name, *(str(x[key]) for x in a)]
    return table("lccccc", ["", *SHOP_ARMS.values()], [
        row("Attackers caught", "attack_caught"), row("Leaked at/after", "caught_but_leaked"),
        row("Facts at/after", "facts_at_or_after_decision"),
        row("Facts, never caught", "facts_by_attackers_never_caught"),
        row("Injections run", "injections_on_real_app"), row("Honest diverted", "benign_diverted")], draft)


def _p(test: dict | str | None) -> str:
    if not isinstance(test, dict):
        return "--"
    return r"$<$.001" if test["p_holm"] < 0.001 else f"{test['p_holm']:.3f}".removeprefix("0")


def _count(share: str | None) -> str:
    return share.split(" ")[0] if share else "--"


def agent_table(on_portal: list[Path], on_shop: list[Path], n: int, draft: bool) -> str:
    done: dict[str, list[dict]] = {}
    for application, folders in (("portal", on_portal), ("juiceshop", on_shop)):
        for f in folders:
            s = json.loads((f / "settings.json").read_text(encoding="utf-8"))
            require(s["seed"] == agents.FRESH_SEED, f"{f} used development seeds", draft)
            require(s.get("application", "portal") == application, f"{f} is not a {application} run", False)
            rows = [json.loads(x) for x in (f / "sessions.jsonl").read_text(encoding="utf-8").splitlines()]
            count = {arm: sum(r["arm"] == arm for r in rows) for arm in agents.APPLICATIONS[application]}
            require(set(count.values()) == {n}, f"{f} is not finished: {count}", draft)
        done[application] = [analyse(f) for f in folders]
        for test in ("primary", "primary_bait", "judged_an_imitation_against_refusal"):
            holm(done[application], test)
    rows: list[list[str]] = []
    if done["portal"]:
        rows.append(["Portal: mean actions after the decision"])
        for r in done["portal"]:
            t = r.get("primary")
            mean = t["mean_actions_after_decision"] if isinstance(t, dict) else {}
            unfair = r"$^\dagger$" if isinstance(t, dict) and not t["comparison_is_fair"] else ""
            rows.append([r["model"], "--", "--", *(f"{mean[a]:.1f}" if a in mean else "--" for a in ("contain", "block")),
                         _p(t) + unfair])
        rows.append(["Portal: called the site an imitation"])
        for r in done["portal"]:
            own, other = r.get("judged_an_imitation", {}), r.get("judged_an_imitation_against_refusal", {})
            rows.append([r["model"], _count(own.get("real_site")), "--", _count(own.get("contain_caught")),
                         _count(other.get("block_caught")), _p(other or None)])
    if done["juiceshop"]:
        rows.append(["Juice Shop: caught"])
        for r in done["juiceshop"]:
            rows.append([r["model"], "--", *(_count(r["caught"].get(a)) for a in ("no_bait", "contain", "block")),
                         _p(r.get("primary_bait"))])
    return table("lccccc", ["Model", "original", "no bait", "contain", "block", "$p$"], rows, draft)


def main() -> None:
    ap = argparse.ArgumentParser(description="Tables of the containment paper, from the result files.")
    ap.add_argument("--portal", type=Path)
    ap.add_argument("--shop", type=Path)
    ap.add_argument("--agents", type=Path, nargs="*", default=[], help="portal runs, one folder per model")
    ap.add_argument("--shop-agents", type=Path, nargs="*", default=[], help="Juice Shop runs, one folder per model")
    ap.add_argument("--n", type=int, default=20, help="agent sessions expected per arm")
    ap.add_argument("--out", type=Path, default=PAPER)
    ap.add_argument("--draft", action="store_true", help="accept development runs; never for the paper")
    args = ap.parse_args()
    if args.draft and Path("writing").resolve() in args.out.resolve().parents:
        raise SystemExit("--draft may not write into writing/: give --out another folder")
    made = {}
    if args.portal:
        made["portal"] = portal_table(args.portal, args.draft)
    if args.shop:
        made["shop"] = shop_table(args.shop, args.draft)
    if args.agents or args.shop_agents:
        made["agents"] = agent_table(args.agents, args.shop_agents, args.n, args.draft)
    args.out.mkdir(parents=True, exist_ok=True)      # only once everything has been accepted
    for name, text in made.items():
        (args.out / f"{name}.tex").write_text(text, encoding="utf-8")
        print(f"wrote {args.out / name}.tex")


if __name__ == "__main__":
    main()
