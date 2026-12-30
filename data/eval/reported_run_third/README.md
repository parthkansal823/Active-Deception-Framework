# Seven steps of the third reported run, 2026-12-30, as they first came out

Tag `sem8-eval-3` (`5dfc6d8`), seeds 1_330_000 (whose data had left), 1_440_000 (the judge) and 1_390_000 (two worlds on VAmPI). All 32 steps of that run finished, each started once. The other 25 stand in `data/eval/`.

**Why these seven were made again.** The breach report had named 16 people without reason in one honest session on Juice Shop: they shared an address of the network with the person it was read of. And the test of the two worlds on VAmPI had by chance signed in
with somebody's own password, after which five answers differed, rightly. Both are repaired; the second was a fault of the test only. Which code changed, and what the repair had to reach, was written down first (docs/SEM8_PLAN.md, section 5, "seven steps of the third again").

**`breach_vampi_sem8-eval-4.json`** is from the first try of the repetition (tag `sem8-eval-4`, `537465b`, seed 1_450_000). Its 10 people "without reason" were named rightly: they share a password, and the evaluation, not the report, had lost them. That try was stopped there.

`reported_run.json` in `data/eval/` has both attempts of each, with the commit they ran on.
