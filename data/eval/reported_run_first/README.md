# The first reported run, 2026-12-30: not the one in the paper

Tag `sem8-eval` (`6352560`), seeds 910_000 to 1_020_000. 18 of 21 steps finished and 3 stopped with an error: "Own view, nobody moved", "Hiding values instead" and
"Settings nobody wrote, Juice Shop". `reported_run.json` has every step with its exit code.

**Why.** A fault in a test script, not in the system. The honest visitor `newcomer` in `tools/own_view_eval.py` looked for their own telephone number among the things they had typed, by the "98" it begins with.
The number drawn for one of them was 59851, which has a 98 in it, so the script sometimes took the e-mail address or the street instead, and could not make a number of it. Which one it took depended
on the order of a Python set, another in every process. That is why "Own view, Juice Shop" finished with the same visitors.

**What was done.** The script was repaired, and the whole run was made again on new seeds under the tag `sem8-eval-2`, as rule 4 of the plan asks (docs/SEM8_PLAN.md, section 5). This was decided
when only the exit codes and the errors had been read, not the results. The finished results stay here, so that anybody can compare the two runs.
