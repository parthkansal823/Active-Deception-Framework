# The second reported run, 2026-12-30: complete, and followed by a third

Tag `sem8-eval-2` (`eecbdfb`), seeds 1_110_000 to 1_220_000. 21 of 21 steps, each started once, 34 minutes. Its results stand in docs/SEM8_PLAN.md, section 5b.

**Why there is a third.** Nothing was wrong with this run. Its results showed four faults of the system: the time of one request told the decoy from the site in 88% of cases on the worst page; an honest visitor whose
first search was O'Brien was always diverted; `adf.protect` asked up to 25 questions about one site; and nobody could say whose data had left before a decision. What a repair had to reach was written down first
(docs/SEM8_PLAN.md, "four faults of the reported run, and a breach report"), then the code was changed. By rule 4 of the plan, code that has changed is reported on new seeds: tag `sem8-eval-3`.

So the third run, unlike this one, was planned by people who had read results. That is why this one stays here in full: where a repair changed a number, the paper gives both.
