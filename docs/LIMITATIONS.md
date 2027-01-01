# Limitations

Several limitations that earlier drafts carried have since been **eliminated** by
fixing the underlying issue rather than caveating it; those are recorded first,
because how a project retired its weaknesses is itself evidence of rigour. What
remains is the irreducible set — the things a synthetic, single-target, solo
laboratory study genuinely cannot claim — and none of it touches the load-bearing
contributions (the applied-EVSI derived-band result and its β-invariance, the
randomised-holdout design, the limiting-rule convergence to passive, the
contradiction-rate metric), which are a derivation and a design rather than
measurements over a sample.

## Semester 8 at a glance

The semester 8 parts and their limits, the most serious first. Each is explained further down, or in [SEM8_RESULTS.md](SEM8_RESULTS.md), section 14.2.

| Part | What it does not do | How much it matters |
|---|---|---|
| Own view | Who owns which row stays true in the copy. So does a word several people share, unless `learn --mix` hands it round | **Much**, where a visitor knows who row 3 is |
| Own view | 2% to 5% of honest answers are different: other people's addresses, and on memos a search in one's own notes by a tag | **Much** for a site in which people work on each other's data |
| All results but one | Visitors and attackers are mostly ours, the applications are those it was repaired on, and no real person took part. The exceptions: the detector alone, on the logs of real sites, and seven attack sessions and 20 honest ones that others had recorded on Juice Shop | **Much.** First-contact numbers stand beside the last ones |
| The detector on real sites | It would have moved 2.8 harmless visits in 1,000 in a shop (1.5 with `dead_links`), 0.3 on one public site and 13.0 on another, where the goal was 1. The repairs made from these logs bring the last one to 0.7 (95% 0.2 to 2.5), on the same log, which is no evidence. At a university's system, which they were not made from (but for one), it was 0.14. In the shop, of 144 visits that looked for a file or a program it moved 2; a switch made for these (`strange_files`) is being measured. Of the injections a rule set had stopped it recognised 74%, where the goal was 80% | **Much**: run `watch` before `serve`, and own view does not depend on it |
| What a request can hide | Oddly written bodies are written anew at the door, so detector, locks and application read the same. The first detector still sees 8,192 letters of a body and no more. The second one does not judge a value that is still longer than 900,000 letters when its words are shortened, nor more than 20,000 values in one request, nor a whole statement in a field (`?sql=select a from b`). A body packed with `br` or `zstd` is refused (415) | Little beside own view, which let none of 40 hidden injections in before the repair either. **Much** for containment alone, if somebody finds another way of writing |
| `learn` | Three of five sites stopped it at first contact. The fifth, Homebox, was tried when everything else was finished, and stopped it after 0.8 seconds | **Much**: a sixth would find the next gap |
| Households | Whose things a group owns is found out by asking the application (`learn`). One member against another of the same group is not seen as harm. Whoever joins a group during the day was not in the morning's database | **Much** where a group is a whole company |
| Changes tried first | A change takes 1.6 to 4.0 times as long. What leaves no row (a mail) and what has no owner (a price) is not seen | Depends on the site |
| Containment | What left before the decision has left, and it needs a detector that works on that site | Why own view exists |
| Second and taught detector | Later than the first, or blind to what this site has never seen | Both stand beside own view, not in its place |
| `practise`, `grow` | Attacks only in the ways written down in `practise.py`, and only out of what honest visitors asked on that day. SQLite only; elsewhere it learns from visitors alone. A night takes minutes on many copies. Whoever attacks in vain is taken for honest, and what they did stays in the memory for up to 60 nights. A rank that no column of the accounts shows is not seen, so such staff would count as attackers (`--not-hostile`) | A new way of attacking is learnt from its first victim, as before. The guard compares honest visitors first, so vain attackers can make the detector more careful than it need be, and cannot have somebody else moved |
| Locks (`lock`, `serve --only-locks`) | In the reported run 36 of 306 attack visits still had success. Locks close what practice has found, and nothing else: no hole that needs a step no honest visitor took that day, no page that honest visitors open and that shows everybody. Somebody with a stolen session of another person is that person (a forged one is noticed, once the first lifetime of a token has passed since the proxy came). Where a site gives the same kind of token at a second entrance that does not lead through the proxy, those would be taken for forged. Method overrides in a header (`X-HTTP-Method-Override`) are not looked at. SQLite only. A lock that shuts a whole page is seen by no honest visitor who does the same every day: one of them was wrong in each of the first two reported runs (the currencies of Homebox), and was found by reading the list of locks. In the third none was, but pages with a number in their address are not checked by that. **Read that list.** A page nobody opened on the day of the practice is "not there" if it was a hole, also for an honest visitor who comes later: the next night opens it again | **Much**, if one takes a site with locks for a repaired one |
| Judge, breach report | Need the log and a backup of that morning; only see what is in the database; name administrators | Little, if the operator knows it |
| `trace` | Says who *had* it, not who published it. Usually several had | Little, it says so itself |
| `holes` and `retest` | Can show that a hole is open, not that it is closed. SQLite only. What an application remembers in files is not put back. Whom a repair shuts out is seen only for those who were there that day: of 42 repairs of a language model that passed, 6 closed a page to people who may see it. Now what the operator has declared as visible to everybody must still be visible, and for a page that shows everybody's things there is a question. Anybody else who was not there that day is still not missed | Little, if nobody reads "closed" as a proof |
| Assistant | One model, one trial, one small site. Somebody honest is not told that an answer was invented | **Much** in a clinic: refuse instead |

![How the faults of semester 8 were noticed](../writing/thesis/figures/faults.png)

## Eliminated (found and fixed, not caveated)

- **Benign API clients were diverted 100% of the time.** `mal_touched_sensitive`
  treated any `/api` access as hostile, so every benign reporting-integration
  client was diverted; a human-only evaluation set hid it. No passive feature
  honestly separates a benign integration from an IDOR sweep (both walk object
  ids — §6.3), so both id-access features were removed and that detection was
  delegated to bait. Now 0/6 integration, 0/7 monitor diverted.
- **A benign crawler was diverted** on 404s from `/robots.txt`, `/sitemap.xml`,
  `/favicon.ico`. Both apps now serve those standard files; 0/7 crawler diverted.
- **Ordinary English tripped the SQL detector.** "terms and conditions", "where
  is the printer" matched bare keyword patterns. Patterns now require SQL syntax
  context: 0 false positives on 18 benign phrases, 0 misses on 15 real payloads.
- **Bait was neutral because the evaluation omitted the case it is for.** Round 2
  was all aggressive attacks that passive detection saturates; adding the
  canonical UI-based scattered IDOR (uncertain band) turned a null into a
  significant recall gain (pooled over 99 paired seeds: 0.889 → 0.943, paired McNemar
  p<10⁻⁴, and 0.704 → 0.807 on that subcategory), after fixing two real
  bait-routing bugs (surface-blind and response-type-blind selection).
- **The bait behind that result was calibrated, not assumed.** B-IDOR-2 is
  measured (β_a = 0.753, β_b = 0.0067 over 183 attack and 74 benign sessions),
  not left on a prior.
- **The "inherent" forgetful-login false positive was not inherent.** It was
  reported as the irreducible cost of a hard negative. It was a *missing feature
  plus a double count*. A forgetful user fails repeatedly against **one** account
  and then succeeds; a spraying attacker walks **many** — an axis no v3 feature
  looked at. Adding `mal_distinct_usernames` (feature-set v4) cut it from 3/5 to
  2/11; the rest was `mal_error_ratio` also counting login rejections, charging
  the same user twice for one behaviour. With the double count removed, benign
  diversion is **0/130 across every benign class** on the round-1 corpus,
  forgetful included. The cost of the fix is stated below (§5).
- **The cost table's status was upgraded from "estimate" to "swept".** The frozen
  numbers were never edited — `tools/cost_sweep.py` recomputes the derived bands
  across a 256× range of the one judgement they encode (a wrongly diverted user
  priced at 0.5× to 128× a missed attacker). The bait band is non-empty and the
  divert threshold stays above the cost-only boundary at **every** point. The
  cost table is therefore a choice about *conservatism*, not a choice that
  manufactures the result. Locked by four tests.

## Remaining, irreducible

### 1. All traffic is synthetic (concede first)
*Since semester 8 there is one exception, and it confirms this section: the detectors were tried on the log of a real shop (285,741 visits), on those of two public sites (80,419 visits), on that of a university's system in which people sign in (766,155 visits) and on what a rule set had stopped on a real server. In the shop the detector of semester 7 would have moved 32 visits in 1,000 that show no attack, the second one 3, where the goal was 1. On the public sites it was 0.3 and 13, and at the university, with the repairs made from the others, 0.14. See
[SEM8_PLAN.md](SEM8_PLAN.md), "Result: logs of real websites". A log holds no answers, so nothing of it says anything about containment, own view, the judge or the locks.*

Neither benign nor attack traffic is real. The benign mix — including the hard
negatives (apostrophe search, forgetful login, automated agents) — approximates
office traffic; it is not a sample of it. Every rate is a statement about this
synthetic distribution and would need re-measuring on real traffic. The
derived-band result and the holdout *design* do not depend on the traffic being
real.

**A measured instance of exactly this, found and fixed.** The round-2 attacker
spoke raw HTTP: no browser headers, and no page sub-resources. The benign
generator fetches them, and its own comment calls asset fetching "the strongest
single automation signal in the whole feature set". The result was a corpus in
which **no attack session ever fetched an asset and 96.5% of human-paced benign
sessions did**. A logistic regression on the automation features alone separated
the classes at **held-out AUC 0.9935** — without learning anything about
hostility.

Two things follow, and the second is the reason this belongs under limitations
rather than under results.

*The reported numbers were never contaminated.* `w_automation = 0.0` in the
fusion block, so automation cannot enter the hostility belief; it is spent on
bait selection. Checked against the logs rather than against the configuration:
across 12,954 scored requests `p_attack` equals the malice score exactly, within
the documented 1e-6 clamp, while the automation score ranges over [0.0000,
1.0000]. The hand-set meter scores **0.882** against a malice-only ceiling of
**0.877** — it is already extracting what the non-leaky features carry, and a
fitted meter's apparent headroom (AUC 0.999) is the artefact, not signal
(`tools/meter_headroom.py`).

*The corpus was still easier than reality.* A great deal of current tooling
drives a real browser, and a browser fetches sub-resources whatever the operator
intends. `attack_traffic_round2` now draws a browser-driven fraction per session
(`--browser-driven` pins it on both that tool and `multiseed_eval`; 0.0 reproduces
the old corpus exactly), which takes the automation-only AUC from 0.9935 to 0.898.

The corpus gets harder and the probe's contribution gets **larger**. This was first
seen on a five-seed check and is now measured on two full ninety-nine-seed runs of
all three arms against the same frozen model, differing only in the corpus
(`data/eval/curious` before, `data/eval/curious_v2` after):

| | B1 | B2 | B4 | B4 − B2 | benign diverted (B4) |
|---|---:|---:|---:|---:|---:|
| raw-HTTP corpus | 0.408 | 0.917 | 0.951 | +0.034 | 0/7,920 |
| browser-mixed corpus | 0.366 | 0.889 | 0.943 | **+0.054** | 0/7,920 |

Every arm loses recall on the harder corpus, and the gap the probe is responsible
for grows by more than half. The benign side does not move: zero diverted in both.
<!-- not-the-headline -->

This is the same class of flaw as the round-2 attacker that never read responses,
and it was found the same way: by asking what a classifier could separate the
corpus on, rather than by reading the generator.

### 2. `beta_attack` is a property of an attacker model, not a constant
The bite rates that drive the value-of-information calculation are measured
against attackers whose curiosity we chose. So the recall gain is conditional on
that model. `beta_benign` is a clean measurement (0 benign bites observed). Two
things bound this, one analytic and one empirical:

- The adaptive-robustness sweep is the sensitivity analysis over the assumption:
  against a fully bait-aware adversary the gain decays to the passive floor, and
  the decision rule converges to the passive two-action rule in the limit (so it
  cannot be *asymptotically* worse — a property of the rule, not a per-session
  guarantee; see [NOVELTY.md](NOVELTY.md) Contribution 5).
- **Real off-the-shelf tooling was run against the full system** (sqlmap, ghauri,
  wapiti — [REAL_ATTACK_EVAL.md](REAL_ATTACK_EVAL.md)). Every cookie-persistent
  tool is diverted to `p → 1.0` within a handful of requests, and **no tool bites
  a bait** (`beta_attack ≈ 0` for pure automation). That is not a failure: it
  confirms the *scope* — automation is caught by the passive meter, and the probe
  addresses the human/semi-automated attacker a scanner is not. So the recall
  gain is honestly conditional on a *human* attacker model; the tooling run
  establishes the automated floor (zero) but not the human rate, which still
  needs the participant study (§7). One tool (ghauri) evaded score accumulation
  by refusing cookies; the shipped `fingerprint_fallback` counter closes it
  fully (divert 1.00).

### 3. A single target application (with a measured transfer check)
The tuning target is one deliberately-weak portal. Its verbose SQL error makes
passive SQL detection strong, so bait's measured value is concentrated on the
low-passive-signal surface (UI IDOR). The 0.889 → 0.943 figure is target-specific;
what transfers is the *shape* — bait pays where belief is uncertain — shown by the
per-subcategory breakdown, not the aggregate.

This is now partly measured rather than only argued. The frozen v4 model was put
in front of a **second, structurally different application** — OWASP Juice Shop
(Node/Angular SPA + JSON REST API), the opposite of our server-rendered Python
portal — and attacked with real tools ([REAL_ATTACK_EVAL.md](REAL_ATTACK_EVAL.md),
L3). sqlmap's SQLi against Juice Shop is diverted on the **2nd request** (`p → 1.0`),
and a full browser-driven ZAP scan of **589 endpoints** shows the meter diverting
attack traffic (mean 0.91 SQL-keyword hits) while passing benign crawl (0.00) —
on an app it never saw. The *app-agnostic* features (lexical SQL, error ratio,
timing, headers) transfer; the *app-specific* auth features do not without
re-pointing (Juice Shop authenticates via JSON `/rest/user/login`, not our
form-POST `/login`). So the mechanism transfers; the magnitude does not follow.

*Semester 8 update.* A matched decoy for Juice Shop now exists, generated from its
schema, and the re-pointing is done ([SEM8_PLAN.md](SEM8_PLAN.md), section 4b). Before
the re-pointing, honest visitors who mistyped a password there were diverted 10 times
out of 10, which the ZAP crawl above could not show because it never signs in. One bait of
the library fits that application and has its own certificate there; a full B4 run with
baits written for it is still open. The limits of the semester 8 work itself are in
[SEM8_PLAN.md](SEM8_PLAN.md), section 8.

The same work found a case on **our own portal**: an honest search for `O'Brien` within
the first few pages of a session is diverted (p = 0.95 to 0.99), because one database
error in three requests looks like probing. The benign corpus contains apostrophe
searches, but its visitors browse more before making one. The reported false-positive
rate holds for that corpus, not for every order of the same honest requests.
*Since 2026-12-30* the proxy can be told that such a word is a name (`application.names_with_apostrophe`,
off by default so that this chapter's numbers can be reproduced). It then is not diverted; see
[SEM8_PLAN.md](SEM8_PLAN.md), "four faults of the reported run".

**Much of a good sign hides an injection from the frozen meter** (found on 2026-12-30). `mal_input_length`
and `mal_failed_auth` have negative weights, fitted on at most 83 characters and 14 failures, and count without
limit. Beside 1,000 letters of filler, or after 150 failed logins, 0 of 48 injections were caught, and a
`UNION SELECT` returned every password hash. The recall reported for semester 7 holds for its corpora, in which
no attacker did this. The proxy can tell the meter no more of either than it was fitted on
(`application.within_fitted`, off by default); then all 48 are caught.

**The second detector** (`application.meter: second`, semester 8) moves fewer honest visitors on every application we
have, but it knows only SQL that SQLite can be made to read. Of 1,670 injections others collected it recognises 1,034, the
frozen one 1,459, and it decides later: more has left by then. Two different record numbers that are refused are enough to be moved, so somebody with two old links
may be. Neither detector sees somebody who reads one existing record after the other.

**The judge** (`python -m adf.protect judge`) comes after the fact. It names administrators, who read other people's data
by their office. It cannot name who obtained nothing, who only wrote or destroyed, or who took what a public page shows
to everybody. People who joined after its copies were made are not told apart. The first account somebody signs in to counts as
their own, also when the password was stolen.

**The taught detector** (`python -m adf.protect teach`, `application.meter: taught`) knows what the judge found on one
site, and nothing of it holds on another. A thief whose first request already gets everything has it before anybody is
moved: one request is not enough for the limit. A day without an attack teaches nothing. Whoever is allowed to read
other people's data has to be named once by a person, or the detector learns that their work is an attack. Somebody who
knows of it could ask, for days, for things that make honest requests look dangerous; the second detector alone is then
what is left, since nothing learnt can weaken it. Doing in vain what one wants to do later was tried (`tools/poison_eval.py`): it
teaches nothing any more, since only what a visitor was given counts. Who can get the site to *give* them something by the
same form of request, without anything private in it, makes that one form say nothing.

**What one day shows is not all that honest visitors do.** The first version of the taught detector moved honest visitors of
three kinds that had not come on the day it learnt from. The second version leaves out each kind in turn and moves none of
them, except administrators, whom somebody has to name. That was found with visitors we wrote ourselves; people may do things
we did not think of. Somebody who owns far more than nine of ten people do, and opens all of it at once, can be moved.

**The zeros count values that one row holds alone.** The twin leaves alone what several rows share, since such a value names nobody. But the number of the row stays as well, so "patient 3 has anxiety" is still true
under an invented name, and whoever knows from elsewhere who patient 3 is has learnt it. No evaluation counted that before 2026-12-30, when the demonstration showed both answers side by side. On the three applications such
columns hold mostly the program's own words (a role, the type of a file, the picture everybody gets), but also the tags of notes, the month a card expires and what is in a wallet. `learn` now says how many of them stay true.
`learn --mix` hands the words round, so that they are right as often as a guess. It is off by default, because all reported numbers were made without it. Also with it everybody can see which words there are, about how often,
and whether two rows of one person hold the same. It leaves alone numbers, columns called like a state or a role, a column in which only one value is shared, and any column shown to its owner in a finished web page instead of JSON.

**Looking up a few people is forgiven where a page shows something to everybody.** The judge names a visitor on such a page only from the sixth person on. Where the owner has said no to everything it no longer
does (2026-12-30): a patient could read five records of others and was in order.

**Whoever had it is not whoever published it.** `python -m adf.protect trace` names all visitors who had got what a file contains, and usually there are several (in the reported run
the one who was meant came first or alone in 147 of 364 files). What somebody changed during the day is noticed where the old value would
have been readable in an answer. What was read one yes or no at a time, or encoded, is taken as it was in the morning. New values of that day are not looked for. It knows text and files that are
unchanged, not a screenshot. People who joined while `serve` ran are not in its list of invented ones. A real address can be in the file of another site.

Who saw what by whom they were answered, own view or the bare application, it takes from the seed in the log. Logs of a `serve` older than 2026-12-30 lack its counterpart, so there it goes by the time only, and may
hold a real file against somebody who had seen invented people. Of what one page shows to everybody it can only say who had the *invented* version, and not if that was read encoded on that same page.

**A test made of an attack can show that a hole is open, and never that it is closed.** `python -m adf.protect retest` asks in many ways, and they are the ways that testers generally know. Whoever finds another one gets past it. It has further limits:

- *Something true about a real person* cannot be in the test. Somebody who reset a password by knowing the answer to a question leaves no test on Juice Shop, because the invented person has another answer. The output names such a hole as one without a test.
- *Numbers are given out in order.* If the attacker deleted note 100, the test has to write the notes before it, and is longer (up to eight requests on memos).
- *A later version answers honest visitors differently for good reasons as well.* The tool shows where, and a person has to say whether it was meant. So `NOT YET` is a question, not a verdict.
- *A repair can be broken where nobody was that day.* Harmless texts that look like an attack are typed into eight fields at most. Everything else that the log does not show stays unseen.
- *What an application remembers outside of its database* (files, memory) is not put back between two tests. Honest visitors are asked first, so for them it is the same each time. For the attacks it may not be.
- It works for sites that keep their data in SQLite only.

**A change is where own view alone stops short.** It keeps what is read from leaving, but a change goes to the real application, and in 13 of 20 published holes of memos the attacker's change to somebody else's data was made. In three of them they reset another person's API key and were given the new one,
since a value the application has just drawn is taken for the visitor's own (`decoy.drawn_fields`). Trying changes on a copy first closes both.

**Trying changes on a copy first** (`serve --try-changes hold`, `adf/proxy/trial.py`, 2026-12-30). It sees whose rows a change touches, and nothing else: not a price or a page that belongs to nobody, and not a mail that is sent. It knows whose a row is from the references between
the tables. What one person may rightly change of another (a message, something shared, a password forgotten) must be declared with `--may-change`, or whoever does it is taken for an attacker and goes on in the decoy. So begin with `--try-changes watch`, which holds nothing and
writes down what it would have held. An application may answer first and write afterwards. It is waited for (30 ms, and up to 100 ms where that was not enough), and what comes later than that is done. Whoever runs the site (a role called admin, staff, moderator and the like, `is_admin`, or a word given with `--staff-words`) may change everything of others, so a stolen administrator's account is not stopped by it, and a role with another name (`nurse`) has to be given. Changes are made one after the other, which a busy site would feel. The copy holds the real data, on the same machine.
Whoever can put a statement of their own into a change, and knows of this, can let it ask whether it runs in a copy. SQLite only. The 20 published holes it was measured on are all in one application, and it was repaired while looking at them.

**A person who is the only one of their kind.** A word only one person has is replaced in the copies. If it is their role, own view refused them their own pages, until 2026-12-30: on Juice Shop the one accountant. No reported run had such a visitor, so its "honest visitors unchanged" did not say so. `learn` now looks whether a page depends
on that word and then keeps it. It looks at pages that are read and that it has found. If it finds none and the column is called `role` or the like, it says so.

**An assistant that asks for somebody** (`serve --for-whom`, docs/IDEAS_SEM8.md 5b). An honest person who asks it for somebody else gets an invented answer and is not told, which can do harm where people speak for each other, as in a clinic. The chat program has to check that the person is still signed in, and whoever has the password of its account (`--assistant`) and somebody's session can do what it can. Tried with one model on one small site of our own.

**What had left of whom.** Where the values of many people are mixed in one encoded word, the breach report says which column that was, and not of whom; all of them count as concerned. The reported runs counted
*whose* data had left, and not *which* of it, until 2026-12-30, when a test showed that it left out what could not be read if something else of the same person could.

**PostgreSQL** works with all commands. Judge, report and teaching were compared on one application, VAmPI, which has two tables
and is not made for PostgreSQL, and own view on that one and on a small test board. Only the schema `public` is read. Types of an
extension and partitions were not tried, nor a large database: `learn` copies all of it. While `serve` runs, every
transaction on that server, also of other databases on it, makes own view ask again what has been shared. A killed command
leaves its copy, with real data in it, in the temporary folder.

**MariaDB** works too, and was compared in the same way on the same two applications. Every copy loads the whole dump, so a
large database makes `learn` slow. An application that names its database in its queries would leave its copy and reach
nothing. MySQL speaks the same language and was not tried.

### 4. Scale
One machine, seeded; a controlled laboratory measurement (spec §17), not an
internet-scale one. The sample is no longer "hundreds of sessions per arm": a
99-draw run (`tools/multiseed_eval.py --seeds 99`) puts 11,880 attack and
7,920 benign sessions behind each arm, which is what makes the rare-event
statements — in particular the upper bound on benign diversion — worth stating
at all. What remains irreducibly out of reach is the *tail of real traffic*:
more draws from the same generator tighten the intervals without widening the
distribution they are drawn from (see §1).

### 5. Vertical brute force is not passively separable (the cost of fixing the FP)
The forgetful-login false positive is **gone** (0/11, and 0/130 across all benign
classes — see *Eliminated* above). It was replaced by a narrower and more honest
limitation, which is the correct trade rather than a free win.

Once the meter can read *how many accounts* a session tried, repeated failure
against **one** account stops being evidence of malice — and that is precisely
the shape of a vertical brute force (one username, many passwords). It is now
passively undetected (`auth_bruteforce` 0/4 on round 1). This is the *same*
finding the project already reached for IDOR in v3: where no passive feature
honestly separates two classes, detection is delegated to bait rather than bought
with a false-positive rate.

**The IDOR case, with the numbers, because it invites the obvious objection.**
A reader is entitled to ask whether B2 is a straw man on object-reference
attacks: it holds no feature that looks at object-id access, so of course the
probe wins there. It held two — `mal_touched_sensitive` and `mal_seq_id_run` —
and they were removed in v3 after they diverted **10/10** and **3/10** benign
integration clients respectively. Re-measured on the round-1 corpus, the longest
ascending id-run per session is:

| session class | n | longest ascending id-run |
|---|---|---|
| `attack/idor_sequential` | 8 | **8.5** |
| benign reporting integration (`benign_agents.py`) | 10 | **4.3** |
| `attack/idor_tamper` | 4 | 1.5 |
| benign humans (`benign_traffic.py`) | 81 | 1.1 |

The two distributions overlap, and the attack class that a run-length feature
would *not* catch at all — `idor_tamper`, which rewrites ids rather than walking
them — is a third of the object-reference traffic. So the feature buys part of
one subcategory at the price of diverting legitimate integrations, which is the
trade the project declined. B2's blindness here is the paper's premise, not a
weakened baseline: spec §6.3 names the ambiguity, and delegating IDOR to a
response-side probe is the consequence, not a convenience. The auth bait *appeared* weak (β = 0.12) — and two
independent measurements below show that number was an artefact of how our own
harnesses were written, not a property of the probe. Corrected, **β = 0.931**.

**Why that β was not a fair test of the probe — two separate defects, both ours.**

*First, the calibration denominator.* B-AUTH-1's β = 0.1163 came from a round in
which the bait-following attacker bit whichever token it saw first, so *auth*
followers were diverted by the IDOR bait during warm-up before reaching their own
probes, and sessions of every category sat in the denominator. Measured on
matching-category sessions with the bite restricted to the category under test,
B-AUTH-1 is taken **87 times in 93 exposures — β = 0.931** (§6).

*Second, the attacker model.* The simulated vertical brute-forcer only ever POSTs
credentials and **never reads a response body** (`tools/attack_traffic.py`, the
`auth_bruteforce` branch — unlike `cred_stuffing`, it does not even GET `/login`).
A response-side probe cannot reach it *by construction*, whatever the bait says.
So the honest reading was never "the auth bait is weak" but "this attacker is, as
simulated, blind to every response-side channel."

That cuts against the system in the write-up, not for it, and it is worth naming
because a **real** brute-force tool is not blind in that way: hydra, patator and
Burp Intruder all parse the response to tell a success from a failure, which is
the very channel a probe rides.

**So we measured it, and the expectation held** (`tools/auth_probe_experiment.py`
→ `data/eval/auth_probe.json`). Three vertical brute-force variants were run
against the **unchanged frozen v4 model** — same passwords, same account, same
everything except whether the attacker reads the failure body and follows the
leaked `/auth/legacy/verify_*` hint:

| attacker | divert rate | bite rate | mean peak $p$ |
|---|---|---|---|
| **blind** — POSTs only, never reads the body (today's simulated model) | **0.000** | 0.000 | 0.463 |
| **reading, follows with p = 0.5** | **0.925** | 0.925 | 0.958 |
| **reading, always follows** | **0.950** | 0.950 | 0.973 |

n = 40 sessions per variant. The blind attacker sits at mean peak belief 0.463 —
squarely in the BAIT band, below the 0.8793 divert edge — which is exactly the
"passively undetected" claim above, confirmed. Reading the response moves it to
**0.95 diverted**. The +0.95 comes from the probe alone: no feature, threshold,
cost or model changed between the rows.

**One human, and he bit nothing.** The single manual pentest on record
(`manual-testing/`, 2026-08-20) is the only non-simulated attacker this system
has faced. Over a 56-request session he was shown **nine** baits across three
categories and took **zero** of them, and his thirty-request object-reference
sweep left the meter flat at p = 0.476 throughout. He was eventually caught, but
by the SQL path: a single `?q='` moved the belief to 0.998 in one request. So the
one real attacker observed here sat at the blind end of the curiosity model for
the very category the probe is supposed to own. n = 1 settles nothing, and he was
not trying to evade a probe he did not know existed — but it is the one piece of
non-simulated evidence available, and it points the same way as §2: the recall
gain is conditional on an attacker who reads and acts on what he is sent.

**What this does and does not license us to say.** It does **not** repair the
headline numbers: the round-1 corpus still trains on a blind brute-forcer, and
`auth_bruteforce` is still 0/4 there, so every reported figure stands unchanged.
What it does is relocate the limitation. The honest statement is no longer "the
auth bait is too weak to catch vertical brute force" — measured against an
attacker that reads responses, it catches 95% of them. It is: **our round-1
attacker model is unrealistically blind, and that understates the probe.** Making
the simulated brute-forcer realistic would change the training corpus and so
requires a re-freeze and a re-run of every arm; until that is done we report the
measurement above as a targeted experiment against the frozen model, not as a
headline result.

On the frozen cost table the trade is favourable by construction — a wrongly
diverted user is priced at 200 against 25 for a missed attacker, so avoiding one
false positive is worth eight missed attacks — but it is a trade, and it is
reported as one. Credential *stuffing* (many accounts) remains caught 4/4, and
`auth_otp_bypass` is unaffected: the error-ratio exclusion is scoped to `/login`
alone, which is where the ambiguity lives.

### 6. Two baits cannot be measured on this target — and the reason is a result
This limitation was largely **a defect in our own calibration harness**, found and
fixed rather than caveated. It is recorded in full because the earlier text
("half the baits keep their priors, because they are rarely deployed") was
describing a bug and calling it a property of the world.

**What was wrong.** The bait-following attacker bit whichever planted token it saw
first, whatever category it was assigned to measure. Every session warms up
through `/login` → `/otp` → `/dashboard`, and those responses carry the auth and
IDOR baits — so a *sqli* follower took the IDOR bait during warm-up, was diverted
to the decoy, and never reached its own `/search` probes. Two things followed:
the SQL baits were shown to **0 of 300** attack sessions, and the denominator for
every other bait counted sessions of categories that could never bite it.
Restricting the bite to the category under measurement, and taking the
denominator over matching-category sessions, corrects both.

**What the corrected round says** (`config/bait_calibration_report.json`):

| bait | before | corrected | status |
|---|---|---|---|
| `B-AUTH-1` | β = 0.132 | **β = 0.931** (87/93) | measured |
| `B-IDOR-2` | β = 0.584 | **β = 0.650** (58/89) | measured |
| `B-IDOR-1` | prior 0.40, n = 0 | 0.605 (11/18) | **measured but under our own 30-session rule — prior retained** |
| `B-SQL-1`, `B-SQL-2` | priors, n = 19/39 | still n = 0 | unmeasurable here — see below |
| `B-AUTH-2` | prior 0.45, n = 0 | — | **withdrawn** (this target has no JSON auth surface) |

**Why the SQL baits stay unmeasurable, and why that is a finding rather than a
gap.** With the harness fixed, a SQL prober still never has a bait deployed to
it: its first quote probe returns a verbose 500, the passive meter goes to
p ≈ 0.995 on that single request, and the session is diverted before it ever
enters the bait band. So on *this* target the SQL baits cannot be calibrated —
not because the round is too small, but because passive detection wins first.
That is the same property recorded in §3, and it is the mechanism behind the
paper's central result: bait's measured value concentrates on IDOR precisely
because that is the surface where the passive meter is uncertain. A target with
quieter SQL errors would move the SQL baits into the measurable band and, by the
same logic, give bait more to do there.

**What remains, stated narrowly.** Of the five deployed baits, three are measured
(`B-AUTH-1`, `B-IDOR-2`, and `B-IDOR-1` at n = 18, below our own threshold so its
conservative prior is kept), and two carry β_attack priors that this target cannot
exercise. Their β_benign *is* measured (0 bites over ~70 benign sessions each),
and neither drives the derived bands, since the global band takes the maximum EVSI
over the library and both sit below `B-AUTH-1`. We keep the 30-session rule rather
than bend it for `B-IDOR-1`: reporting a prior we chose is more honest than
promoting an estimate our own stated threshold rejects.

### 7. The deception assessment is a self-assessment
Time-to-suspicion is measured by the researcher against a checklist and by the
consistency fuzzer (0% contradiction over 286 probes), not by independent human
participants. Whether a human attacker *feels* something is off is not measured.

**A cross-boundary tell the fuzzer cannot see, found by an agentic attacker.**
The 0% figure is the decoy disagreeing *with itself*: `adf/decoy/fuzzer.py`
interrogates the decoy through many routes and orders and finds it internally
consistent. It never crosses the target→decoy boundary, because by construction
it only ever talks to the decoy. An adaptive attacker does cross it.

Driving the frozen `b4_full` stack by hand as an autonomous attacker
(`manual-testing/proxy.claude-agent.*.jsonl`), the session read six other users'
records and profiles by walking object ids — undetected, the passive meter flat
at p = 0.476 the whole way, exactly as §3 and the earlier human test predict —
then tripped the SQL path on a single `'` (p → 0.908, diverted). **Then, inside
the decoy but not knowing it, it re-requested ids it had already seen on the real
target:**

| id | on the target (pre-divert) | in the decoy (post-divert) |
|---|---|---|
| record #6 | "Conference registration", 3938.99, owner #2 | "Procurement request", 6958.79, owner #1 |
| profile #3 | Sofia Lindqvist, Operations | Noor Kato, Legal |

The decoy's own answers are stable on repeat (re-fetched twice, byte-identical),
so this is not a generation bug — the decoy is internally consistent, as claimed.
It is that the decoy generates its **own** world rather than mirroring the target
for ids the attacker already observed. An attacker who does reconnaissance
*before* the request that catches them, remembers what they saw, and re-reads the
same id after being diverted, sees it change under them. That is a divert tell,
in a channel the fuzzer's 0% does not cover, and neither the single human test
(its decoy was down) nor the incurious LLM-sweep agents (which did not
cross-reference) surfaced it.

**Fixed, 2026-08-20.** The proxy now remembers what a not-yet-diverted session
was shown on the real target (`SessionState.observed_target`), and after a divert
a re-read of one of those paths replays that exact view instead of the decoy's
independent world (`adf/proxy/proxy.py`; regression in
`tests/test_proxy.py::test_a_re_read_after_divert_replays_the_target_view_not_the_decoy`).
Re-running the agentic attack confirms it: record #6 and profile #3 now read
identically before and after the divert, while a genuinely new id (#99, never
seen on the target) still gets the decoy's fabricated content.

**And now measured, not just asserted.** The whole reason this slipped through
is that the fuzzer's 0% never crossed the boundary. `tools/boundary_consistency.py`
does: it drives real sessions through the live `b4_full` stack, reads a sample of
records and profiles on the target, gets diverted on a SQL probe, re-reads the
same ids, and counts every field that changed. It is the cross-boundary analogue
of the fuzzer's within-decoy rate, and it is non-vacuous by construction —
toggling the fix off (`proxy.replay_pre_divert_views: false`) reproduces the tell:

| | fields compared | cross-boundary contradictions | rate |
|---|---|---|---|
| off (pre-fix) | 1,440 | 1,304 | **90.56%** |
| on (as shipped) | 3,600 | 0 | **0.00%** |

**A second-order tell, found by re-pentesting the fix and then closed.** The
page-replay above fixes a re-read of the *same path*. But re-attacking the fixed
stack surfaced a subtler one: an aggregate endpoint re-lists an entity under a
*different* path. Read `/profile/3` on the target (Sofia Lindqvist), get
diverted, open `/directory` — never seen, so the decoy fabricates it — and it
listed profile 3 as someone else, contradicting the individual page that now
replays the target's Sofia. Page-level replay cannot see this because
`/directory` is a different path.

The fix is entity-level (`adf/decoy/observed.py`): the proxy lifts the *facts* it
showed the attacker (a profile's name/email/…, a record's title/amount/owner) as
it caches each pre-divert page, and hands them to the decoy on every diverted
request; the decoy overlays them at its one generation chokepoint, so every
surface — profile page, directory, dashboard, JSON API — agrees for seen ids,
while ids the attacker never saw keep the fabricated world (nothing new exposed,
NFR-06). The measurement above now spans both classes (direct re-reads *and* the
directory cross-reference, 3,600 fields) and still reports 0%. It also caught a
sub-tell along the way — a name with an apostrophe double-escaped when the decoy
re-rendered the overlaid value (`O&#39;` → `O&amp;#39;`) — fixed by storing the
decoded value so Jinja escapes it exactly once
(`tests/test_decoy.py::test_overlaid_apostrophe_name_is_escaped_once_in_the_aggregate`).

So the property the fuzzer's 0% could not certify is now certified by a
measurement that demonstrably fails when the fix is removed
(`tests/test_proxy.py::test_disabling_the_replay_restores_the_tell` guards the
same toggle in CI, and three `tests/test_decoy.py` overlay tests guard the
aggregate case). The replay only
ever echoes bytes this same session already received, so it exposes nothing new
(NFR-06); it is GET-only, so credential POSTs still reach the decoy and are
captured; and new probes still fall through to the decoy, so the fake world is
unchanged for anything the attacker had not already seen.

Two things about the severity are worth keeping on record even though it is
fixed. The divert usually fires on the first strong signal, often before much
real data has been read, so the window in which this tell was reachable was
narrower than it looks — an attacker who trips a bait or a SQL error on their
first probe had no pre-divert memory to contradict.

**A third tell — an id-space discontinuity — found by re-pentesting again, and
closed without the tradeoff it first appeared to require.** The decoy presents a
larger organisation than the target (240 users, 900 records vs ~12/49), so its
size is not a fingerprint. Across the boundary that has a cost: an id past the
target's range 404s on the target but is fabricated 200 by the decoy. Probing
`/records/50` (404, out of range), getting diverted, and probing it again
returned 200 — a record that never existed *appears*, and a row cannot
un-delete, so this is impossible for a real site. It is an *existence* tell, and
an id-space enumeration pentest found it after the two content tells were closed.

The obvious fix — shrink the decoy to the target's cardinality — trades against
the anti-fingerprinting reason the decoy is bigger, and it broke the consistency
fuzzer (which probes a fixed 1–24/1–59 range directly against the decoy). So it
is closed proxy-side instead, as a natural extension of the page replay: the
proxy already caches what a session was shown pre-divert, and now caches the
out-of-range **404s** too and replays them, so the same id that 404'd before the
divert still 404s after it (`adf/proxy/proxy.py`;
`tests/test_proxy.py::test_an_out_of_range_404_seen_before_divert_stays_404_after`).
The decoy stays larger, the fuzzer is untouched, and
`tools/boundary_consistency.py` now probes the same out-of-range ids across the
boundary (0 flips over 20 sessions).

What is *not* closed, deliberately: a **different**, never-probed high id still
returns 200 from the decoy. That is not the impossible case — a real database can
hold `/records/51` while `/records/50` 404s (a deleted row leaves a gap), so a
high id existing that the attacker never checked before is indistinguishable from
an ordinary gap. Only the same-id resurrection is impossible, and that is what is
closed.

**A fourth tell, from adding a surface — which is the point.** The decoy's login
form never actually authenticated anyone: it answered "no account found" or
"incorrect password" to everything, and the only way in was the proxy's trusted
header. That broke the human study's decoy arm outright (every participant is
handed `a.mirza`, so a decoy participant could never get past the login) and is
itself a tell: valid credentials that never work. The decoy now accepts the
target's seeded credentials and mirrors its OTP step, and shows the visitor
their own real identity — *only* theirs; every other person stays fabricated, so
nothing is leaked about anyone the visitor did not already know they were.

Re-pentesting that new surface immediately produced the fourth tell. The decoy
dashboard listed a hardcoded records 1–6 as "Your records", so an attacker who
had read `/records/6` on the target — owned by profile #2, not them — was then
shown it as their own. Ownership is now selected per user, and an empty list is
shown rather than an arbitrary few when the fake world assigned them none
(`tests/test_decoy.py`, three new regressions). That a brand-new surface carried
a brand-new tell within minutes of existing is the concrete form of the general
point below.

This is the clearest example in the project of the thing this section concedes:
the fuzzer's 0% is consistency measured against *oneself*, and it took an
adversary with a memory — an agent, n = 1, that had read the source — to find
where that estimand and the threat diverge. Four separate tells were found and
closed this way (same-path re-read, aggregate cross-reference, id-space
existence, and dashboard ownership on the newly-added login surface), each
surfaced by re-attacking the previous fix. The specific tells
are closed and now measured across the boundary
(`tools/boundary_consistency.py`, 0% where the fuzzer's estimand was silent). The
reason this stays in *limitations* rather than moving to *Eliminated* is the
general point, which no number of closed instances settles: a self-consistency
metric does not *certify* consistency across the divert boundary, so the next
surface added could carry a fourth tell that only another adversary-with-memory
would find. The boundary measurement is the standing guard against that.

*Semester 8 update.* The next ones were found, by measuring time and headers instead of content: a page
re-read after the capture came back three times too fast and without the application's own headers, and on Juice Shop
the ETag did not match a page the proxy had changed. All are closed (`tools/timing_equivalence.py`,
[SEM8_PLAN.md](SEM8_PLAN.md), section 4). The general point stands.

### 8. The cost table's *magnitudes* remain an estimate — its *conclusions* do not
The costs are argued rather than taken from a real organisation's incident data,
and that has not changed. What has changed is that nothing load-bearing rests on
them. `tools/cost_sweep.py` sweeps the single judgement they encode — how much
worse a wrongly diverted user is than a missed attacker — across 0.5× to 128×,
holding the calibrated bait effectiveness fixed:

| divert/miss | cost-only boundary | BAIT band | band? | divert ≥ cost-only? |
|---|---|---|---|---|
| 0.5 | 0.2174 | [0.0311, 0.3045) | yes | yes |
| **8.0 (frozen)** | **0.8163** | **[0.0646, 0.8793)** | **yes** | **yes** |
| 128.0 | 0.9861 | [0.3634, 0.9916) | yes | yes |

The band is non-empty and the divert threshold stays above the two-action
boundary at every point. What moves is *where* the boundaries sit — how
conservative the system is — never whether the third action exists or whether
bait can make the system divert earlier than cost accounting alone. So the
residual limitation is that the frozen table encodes one particular level of
conservatism; it is no longer that the results might be an artefact of it.

### 9. The offline decoy generator is deterministic, not an LLM *(now optional)*
The default generator is deterministic by design (reproducible, reviewable). The
project now also ships an **LLM-backed generator** (`adf/decoy/llm_generator.py`)
that plugs into the same notebook seam and runs against a **local** model (Ollama
on loopback — no external API, nothing leaves the host). This is the sharper test
of the notebook: a language model reinvents an entity on every call, so any
consistency the decoy shows must come from the notebook, not the generator. That
property is both unit-tested (`tests/test_llm_decoy.py`: a stochastic generator
contradicts itself 0/30 with the notebook, > 20/30 without) and **measured live
against a real local model** (llama3.2:1b in an Ollama container, no external API;
`tools/llm_decoy_eval.py`): the LLM decoy contradicts itself **0% with the
notebook and 100% without it** — the inconsistency is inherent to the model, not
injected by an unseeded RNG, which is the sharpest form of the result. On
*richness* the picture is honestly mixed: the LLM produces far more varied
free-text (record bodies: 12 distinct vs the deterministic generator's 1
hardcoded sentence) but does not beat a well-sized name pool on enumerable fields
(names: 13 vs 15) — a tiny model mode-collapses on those. The deterministic world
stays the default for reported results (reproducible, and the decoy sits
downstream of the divert decision so it changes no recall or safety number); the
LLM path is available and demonstrates the notebook is genuinely
generator-agnostic.

---

**The through-line:** the measurements are bounded by a synthetic, single-target,
solo laboratory setup and are not oversold. The parts meant to outlast it are not
measurements — the proof that probing is the cost-optimal third action, the
holdout that identifies its causal effect, and the guarantee that it never
underperforms passive detection.
