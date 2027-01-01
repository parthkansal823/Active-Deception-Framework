# Appendix: Seeds, Tags and Reproduction {#sec:reproduce}

**Table: Which run made which number** {tab:seeds}

{{table:seeds}}

Seeds of development are below 900,000 or between 990,000 and 1,000,000 and are named in the plan (`docs/SEM8_PLAN.md`). Seeds from 930,000 are kept for the AI agents and have not been used.

**To repeat the reported run** (about 80 minutes, no GPU):

```
git checkout sem8-eval-3
pip install -r requirements.txt
python -m tools.reported_run --rehearse     # small, on development seeds
python -m tools.reported_run                # refuses other code and finished steps
```

Juice Shop, VAmPI, memos and Vikunja are fetched as their makers publish them. Each evaluation says in its first lines where it looks for them. The tables and numbers of this thesis are read from the result files each time it is built:

```
python -m tools.thesis_figures              # the graphs, from data/eval/
python -m tools.thesis_diagrams             # the diagrams, also as draw.io files
python -m tools.build_thesis                # this document: Markdown, PDF and Word
```

**What was reported, and what was seen first**

**Table: Runs and what became of them** {tab:runs}

| Run | Tag | What happened | Kept in |
|---|---|---|---|
| First | `sem8-eval` | 3 of 21 steps stopped by a fault in a test script; nothing read before the seeds were discarded | `reported_run_first/` |
| Second | `sem8-eval-2` | 21 of 21 steps; read; showed four faults that could be repaired | `reported_run_second/` |
| Third | `sem8-eval-3` | 32 of 32 steps; two results were wrong | `reported_run_third/` |
| Third, seven steps again | `sem8-eval-4`, `-5` | one try stopped after two steps; then all finished | `data/eval/` |
| Single parts | `sem8-eval-6` to `-13` | teaching, PostgreSQL, MariaDB, tracing, mixing, changes | `data/eval/` |
| Assistant, one trial | `sem8-eval-14` | no goals fixed beforehand | `assistant.json` |
| Attacks become tests, first contact with 18 repairs | commit `a04862a` | 1 of 6 goals missed: right repairs refused | `retest_juiceshop_first.json` |
| Attacks become tests, reported run | `sem8-eval-15`, `-16`, `-21`, then `-25` | Honest answers on the same version: missed in the first and the third run, reached in the fourth. Requests in a test on memos: missed | `retest_*.json`; earlier runs in `retest_second/`, `retest_third/` |
| Practice and five nights | `sem8-eval-17`, then `-19` | both runs kept; every attack caught in the second, and two goals missed: one kind of honest visitor was moved, and a night on Juice Shop took too long | `practise_*.json`, `grow_*.json`, `practise_first/` |
| Homebox, never seen before | `sem8-eval-17`, then `-19`, `-21` | stopped with an error at first contact; then the trial, and its makers' own repair | `homebox.json`, `homebox_repairs.json` |
| Locks | `sem8-eval-18`, then `-19`, `-21` | three runs, all kept; one goal missed by the letter in each | `guarded_*.json`, `guarded_first/`, `guarded_second/` |
| Logs of real websites | `sem8-eval-22`, counted again from `-24` | 3 of 6 goals missed: harmless visits moved (twice), injections recognised. Two more could not be measured | `real/` |
| Two public sites, and what others had recorded | `sem8-eval-26`, then `-27` | 4 of 10 goals reached, 2 more but for the letter, 4 missed. Missed: harmless visits on site Y, injections recognised, honest visitors moved, attackers moved. The first run of the recordings broke off and was made again | `real/indonesia_*.json`, `real/recorded_*.json` |
| One injection in 52 ways | `sem8-eval-27`, and `-26` for comparison | all 7 goals reached | `hidden.json`, `hidden_before.json`, `foreign_inputs_again.json` |
| Fourteen days of a university's system | `sem8-eval-29` | all 8 goals reached; two of the repairs that were to be tried made no difference there | `real/university_*.json` |
