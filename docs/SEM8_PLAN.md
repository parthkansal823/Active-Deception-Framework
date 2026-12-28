# Semester 8 plan: from detecting attackers to containing them

Semester 7 asked **"can we catch the attacker?"** Semester 8 asks **"what did they take
before and after we caught them?"** The second question has its own code, its own
evaluation and its own paper.

Everything new is **off by default**, so every semester 7 number can still be reproduced.
To switch it all on:

```bash
python -m tools.run_stack --contain
```

## 1. The gap

The semester 7 proxy forwards a request, scores it, and uses the score to route the
*next* request. So the request that proves the attack is answered with real data. One
`UNION SELECT` returned all 12 password hashes while the log recorded `divert` at
p = 0.99999. Recall counts that session as a success.

## 2. What was built

| Part | Switch | What it does | Code |
|---|---|---|---|
| Score first | `containment.score_before_forward` | Sends a request to the decoy before the real app sees it, when *no* possible answer would change the decision | `adf/proxy/containment.py` |
| Withhold | `containment.withhold_response` | When the decision needed the real answer, drops that answer and lets the decoy reply | `adf/proxy/proxy.py` |
| Linking | `containment.link_sessions` | Follows a visitor by the app's own cookie; diverts anyone who presents a secret that exists only in the decoy | `adf/proxy/session.py` |
| Live decoy | `decoy.live_sql` | SQL injection really works, on a fake database with crackable fake passwords | `adf/decoy/livedb.py` |
| Session planning | not wired in | Decides over the whole session; learns from ignored bait | `adf/policy/sequential.py` |
| Attack report | tool | Timeline, ATT&CK mapping and a draft rule for each caught session | `tools/attack_report.py` |

## 3. Research questions

| | Question | Measured by | State |
|---|---|---|---|
| RQ1 | How much private data leaves *at or after* the decision, and does containment stop it? | `tools/containment_eval.py` | Development run done; reported run not done |
| RQ2 | Does containment change who gets diverted? | same tool, paired sessions | Argued in `containment.py`, tested, 0 changes in development |
| RQ3 | Can an attacker tell the live decoy from the site? | payload parity tests; human study; AI agents | Parity tests done; people and agents not done |
| RQ4 | Does planning over the session beat the per-request rule? | `tools/sequential_study.py`, then a live arm | Model study done; live arm not built |

**RQ2 is an argument, not only a measurement.** An answer can affect the decision in a
small number of ways. Containment fires only if the frozen policy diverts under all of
them, and the real answer is one of them. So the old system would have diverted on the
same request.

## 4. Development results

3 seeds, 180 attack and 120 benign sessions per arm, holdout off. **These are
development numbers. Do not put them in the paper as results.**

| | forward first (sem 7) | withhold | score first | all on |
|---|---|---|---|---|
| Attack sessions caught | 168 | 168 | 168 | 168 |
| Benign sessions diverted | 0 | 0 | 0 | 0 |
| Caught, but private data left at or after the decision | 9 | 0 | 0 | 0 |
| Real password hashes that left at or after the decision | 99 | 0 | 0 | 0 |
| Injections that ran on the real database | 94 | 94 | 17 | 17 |
| Private facts taken *before* the decision | 89 | 89 | 89 | 89 |
| Median time of the deciding request (ms) | 9.7 | 16.3 | 11.5 | 12.9 |

What this already says:

- Withholding alone stops the leak, but the payload still runs on the real database and
  the deciding request is visibly slower. Scoring first fixes both. That is why both exist.
- Containment does nothing about the 89 facts taken *before* the decision. Only a faster
  decision can. This is the honest limit of RQ1 and the reason RQ4 matters.

**Session planning, on the model only.** It waits longer before diverting (from about
p = 0.86 to 0.91–0.99 when at least 70% of attackers are curious) because a wrong divert costs
200 and one more bait is cheap. Averaged over all beliefs equally it saves 0.2 to 3.0 cost units per
session. The gain shrinks sharply once 30% of attackers recognise bait. Waiting longer
also means more data taken before the decision, so RQ4 can come out negative. Report it
either way.

**Bait certificate.** Semester 7 showed bait to 7,098 honest visitors and none bit, so an
honest visitor's bite rate is at most 0.042% (95%). One bite then certifies an honest
visitor as hostile at most 0.075% of the time, at any session length. This covers bait
evidence only, not diverts made on the passive score.

## 5. Rules for the reported run

Fixed now, before any final number exists.

1. Tag the code first: `git tag sem8-eval`.
2. Run once on seeds no development run has used:
   `python -m tools.containment_eval --seeds 20 --fresh-seeds --out-dir data/eval/containment`
3. Primary metric: share of caught sessions where private data left at or after the
   decision, with 95% intervals. Secondary: injections run on the real database, benign
   diversions, time of the deciding request.
4. If the code changes after that run, say so and use new seeds again.
5. Do not change the cost table, meter or bait rates. They are still the semester 7 freeze.

## 6. Work left, in order

1. **Read the closest papers** (section 7) and write down in one line each what they do
   that we do not, and the reverse. Do this before writing any claim.
2. Reported run for RQ1 and RQ2.
3. **AI agents (RQ3).** Needs a machine with Ollama. Set the four switches as environment
   variables, then run `tools/llm_agent_sweep.py` with and without them. Compare how long
   agents stay and whether they say they are in a decoy.
4. **Human study to at least 8 people.** At n = 4 no significant result is possible. Leave
   `decoy.live_sql` off for the existing protocol: it logs people straight in to the
   decoy, which the live decoy refuses for any account it was not told about.
5. RQ4 live arm, only if 1–4 are finished.
6. A second application with its own decoy. This is the strongest answer to "does it
   generalise?", and the most work.

## 7. Paper outline

Working title: *Caught but Not Contained: Measuring and Closing the Data Leak in Inline
Web Deception*

1. **Introduction.** Recall hides what the attacker took. The one-request dump as the example.
2. **Threat model.** What counts as private; what the attacker can see and reset.
3. **Containment.** Score first, withhold, and the argument that neither adds a false positive.
4. **A decoy worth staying in.** One fake world behind every page and the SQL.
5. **Evaluation.** RQ1 to RQ3, ablation by switch.
6. **Limits.** Section 8 below, in full.
7. **Related work.**

Read first. These were found by search and only their summaries were seen, so **no
novelty claim here has been checked against the full texts**:

- PARALLAX (eCrime 2025): cloned web app with synthetic data. Does it move a visitor in the middle of a session?
- A Gingerbread House for LLM Agents (arXiv 2611.07611): routes attackers to an isolated shadow. The closest on routing.
- Honeyval (arXiv 2605.29963): evaluates LLM web honeypots with AI attackers. The closest on method.
- LLM-Based Penetration Testing in the Presence of Honeypots (arXiv 2609.08093).
- Mantis (arXiv 2410.20911): decoys that attack the attacking agent.
- Hammar and Stadler (arXiv 2205.14694): optimal stopping for intrusion response, for RQ4.

## 8. Known limits

- **A visitor who deletes every cookie and signs in again is a new visitor.** Linking by
  account name would also divert the real owner of a stolen account, so it was not done.
- If the decoy is down, a contained request goes to the real application. The proxy fails
  open here as everywhere else, by design.
- Withholding protects data, not state: the real application has already run that request.
- The proxy remembers sessions in memory, so a restart forgets who was diverted.
- `pragma_database_list` in the live decoy shows an empty file name.
- A record or profile id that returned 404 before the divert can still appear in a dump
  of the live decoy's database.
- All traffic so far is scripted and all of it targets one application.
