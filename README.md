# An Active Deception Framework for Web Attack Detection.

**Response-side probes and state-consistent decoys.**

Existing defences wait until they are confident before acting. This system
_deceives a little in order to become sure_ — it plants invisible bait in
responses to manufacture the evidence that passive systems can only wait for,
and it measures what that costs real users.

> ⚠️ **This repository contains deliberately vulnerable software.**
> Read [SAFETY.md](SAFETY.md) before running anything. Never expose any
> service here to a network you do not fully control.

📖 **New here? Read [docs/OVERVIEW.md](docs/OVERVIEW.md).** It explains the
whole project end to end in plain language, with diagrams: what it does, why,
how each component works, how the numbers are derived, and where the work
stands. This README is the short version plus the commands.

The full specification is in [docs/PROJECT_SPEC.txt](docs/PROJECT_SPEC.txt);
section references throughout the code (`spec §6.5`) point into it.

---

## The idea in one paragraph

When the system is unsure about a visitor, it adds something to the response
that a real browser never displays but anyone reading raw traffic will see —
a fake database error naming a table that does not exist, an unused JSON
field, a hint at a deprecated login endpoint. An honest user never notices.
Someone probing the site acts on it, and the moment they do, they have
identified themselves. They are not blocked: they are moved silently into a
consistent fake copy of the site where everything they do is recorded.

![The life of a single request: client to reverse proxy, which identifies the session, extracts features, updates the dual meter and applies the cost policy, then chooses PASS, BAIT or DIVERT — all written to an append-only hash-chained log.](writing/figures/architecture.svg)

## Status

| Phase | Name                                                                          | State                                                                                                                                                                                                                                                                                                                                  |
| ----- | ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0     | Foundation — cost table, label schema, logging skeleton                       | ✅ complete                                                                                                                                                                                                                                                                                                                            |
| 1     | Target application + benign traffic generator                                 | ✅ complete — corpus verified, all 6 exit checks pass                                                                                                                                                                                                                                                                                  |
| 2     | Attack round 1 (training corpus)                                              | ✅ generator + verification + 2×2 coverage; clean corpus                                                                                                                                                                                                                                                                               |
| 3     | Detection engine — features, dual meter, cost policy, proxy (baseline **B2**) | ✅ **B2 validated end-to-end**: caught on identical traffic, 0 benign diversions among automated clients                                                                                                                                                                                                                               |
| 4     | Bait library — **invisibility gate first**                                    | ✅ gate built first; five deployed baits (a sixth withdrawn — see below), **calibrated** bite rates (per-category likelihood ratios)                                                                                                                                                                                                                                             |
| 5     | Decoy environment + Fact Notebook + consistency fuzzer                        | ✅ 0.00% contradiction over 286 probes; full target/decoy parity (0 tells); credential capture                                                                                                                                                                                                                                         |
| 6     | Integration, fail-open verification, model freeze                             | ✅ per-component fail-open, baits calibrated, model frozen (hash manifest, verified)                                                                                                                                                                                                                                                   |
| 7     | Attack round 2, baselines, ablations, results                                 | ✅ B0/B1/B2/B4 over **99 paired seeds** against the re-frozen **v5** library, against a browser-driven adversary; recall B2 **0.889** → B4 **0.943**, CIs separate, **paired McNemar p=1.9×10⁻⁹⁵** (b=842, c=197 over 11,880 pairs; the gain is confined to UI-IDOR); causal holdout **+0.070 [+0.052,+0.088], Fisher p=3.4×10⁻¹⁹**; B4 diverts **0/7,920** benign; see [docs/RESULTS.md](docs/RESULTS.md) |

![The eight phases with their exit conditions and current state: all eight phases complete.](writing/figures/phases.svg)

Each phase met its exit condition before the next began (spec §13) — that
sequencing is what prevents discovering in the final week that the data was
collected in the wrong format. All eight are now complete; the work in progress
is hardening and the write-up (see [writing/planning/PAPER_OUTLINE.md](writing/planning/PAPER_OUTLINE.md)).

Phase 4 was built in the right order: the invisibility gate exists before the
baits do, and a passing bait carries a certificate the engine checks at run time.

### Semester 8: containing the attacker

Semester 7 catches attackers, but the request that exposes them was still answered with real data.
Semester 8 stops that request, keeps the attacker in a copy with a working fake database, and measures
what private data leaves before, at and after the decision. Then it goes further: with *own view* nobody has to be caught
any more. It is **off by default**, so every semester 7 number can still be reproduced.

**Read** [docs/SEM8_OVERVIEW.md](docs/SEM8_OVERVIEW.md) first (ten minutes, with pictures), then
[SEM8_METHODOLOGY.md](docs/SEM8_METHODOLOGY.md) and [SEM8_RESULTS.md](docs/SEM8_RESULTS.md), or the thesis:
[PDF](writing/thesis/THESIS.pdf), [Word](writing/thesis/THESIS.docx).

![The whole work of semester 8 in one picture: one proxy, and four moments at which it acts](writing/thesis/figures/dia-overview.png)

![Private facts that left before, at and after the decision, and those of attackers never caught](writing/thesis/figures/leak-by-moment.png)

| Part | State (2026-12-31) |
|---|---|
| Containment, session linking, live fake database | Built and tested |
| Second application, OWASP Juice Shop, with a generated decoy and its own certified bait | Reported run done: 13 of 21 caught attackers still got private data before, 0 of 21 now |
| `block` arm: a plain refusal on the same decisions | Reported run done with scripts; with AI agents still to come |
| AI agents as attackers, on both applications | Development runs done |
| AI agents against own view, live | Development run done: 0 of 60 got a private value of somebody else, 60 of 60 without a defence. What is in a stranger's basket stays true |
| Warned attackers and honest AI assistants | Development run done: 2 of 20 honest assistants were diverted |
| Own view, a decoy for everybody: each visitor sees their own data as it is and invented data for everybody else | Off by default. Reported run done: 0 of 4,935 values of others out on Juice Shop, 98% of honest answers unchanged |
| An attacker with two identities, against own view | It confirmed guesses; repaired. Reported run: 1 of 179, by chance |
| Own view's proposition as a test: two databases that differ only in others' data | Reported run done: 0 of 1,440 answers differ on each of two applications (290 and 368 without a defence) |
| `python -m adf.protect`: own view for a website nobody has described. It learns the settings on copies and tries them | Reported run done on four applications: 0 values of others got out. All four use SQLite; PostgreSQL and MariaDB are said below |
| `python -m adf.protect breach`: whose data had an attacker got before they were stopped? | Reported run done: of 973 people in 54 attacks 0 missing, 0 named without reason; searching the answers finds 721 |
| `python -m adf.protect judge`: who got data of others? It makes all requests of a log again on copies in which half of the people have other data, and names whoever's answers depended on somebody else | Reported run done: 52 of 54 attack sessions named that had obtained something, also those that read one record after the other; of 108 honest ones 2 (administrator) |
| A second detector beside the frozen one (`application.meter: second`). It asks an SQL parser instead of counting words | Off by default. Reported run done: 1,179 of 1,200 attackers on the portal (the first: 1,147), no honest visitor moved on any of four applications (the first: up to 6 of 26). It decides later, and is **weaker** on injections others collected: 1,034 of 1,670 against 1,459 |
| Both detectors on real visitors: the log of a shop, and what a rule set had stopped on a real server (`tools/real_log_eval.py`, `data/eval/real/`) | Done, goals written first, **two of the main ones missed**. Of 285,741 visits the second detector would have moved 2.8 in 1,000 that are harmless (goal: 1; the first detector: 32), or 1.5 with `application.dead_links`. It moved both real attackers with `sqlmap` before an injection of theirs could have worked, and 2 of 144 scanners that look for files. Of 4,059 stopped injections it recognised 74% (goal: 80%), or 87% with `application.every_field`, which was made after reading them. Both switches are off by default |
| The same on the logs of two public sites in Indonesia (`data/eval/real/indonesia_*.json`) | Done, goals written first. On site X the goal was reached: of 224 visits that would have been moved 222 are attacks and none is harmless. **On site Y it was missed by far**: 13 harmless visits in 1,000 (goal: 1), most of them search engines at links that somebody else had once put there. `application.same_address` was made after that |
| The same on fourteen days of a university's student system, drawn by lot (`data/eval/real/university_*.json`) | Done, goals written first, **all eight reached**. Of 766,155 visits the repaired detector would have moved 195. All were read: 86 attacks and 109 harmless, 0.14 in 1,000 (goal: 1). The detector of semester 7 would have moved 1,542. Without the repair that a shop had led to, 53 people would have been moved while they were enrolling for an exam |
| Attackers that others recorded: two runs of an AI agent, a person, three scanners, and 20 honest visitors, each request made again (`tools/recorded_eval.py`) | Done, goals written first. Values of others that came out: 106 from the shop alone; with containment 92 before its decision; with own view 4, all of them public or the visitor's own. 98.8% of the honest answers stayed the same. Two goals of zero were missed by the letter for such values ([docs/SEM8_PLAN.md](docs/SEM8_PLAN.md)) |
| One injection written in 52 ways: who still recognises it? (`tools/hidden_eval.py`) | Done, all goals reached. 40 ways work on Juice Shop. Past the second detector: 7 before, 0 since every body is read in one way by everybody (`adf/bodies.py`). Past own view: 0 before and after |
| `python -m adf.protect teach`: the judge's verdicts teach the second detector what is dangerous on this site (`application.meter: taught`) | Off by default. Reported run done, all goals met on three applications: attack sessions caught 600 of 1,560 before, 1,560 after; honest ones moved 0 of 2,992. An administrator has to be named once, or is moved. An attacker who tries in vain first teaches it nothing (0 sessions lost in six ways of trying) |
| `serve --grow 24`: at night the site attacks itself on copies, and the detector learns from that and from the day. Nobody has to be attacked first ([how](adf/protect/grow.py)) | Off by default. Two reported runs on three applications (numbers of the second). After one quiet day, attack sessions caught 600 of 1,560 as delivered, 1,560 after practising alone (first run 1,536). Over five days in a row 4,002 of 4,002, on the first day of their kind as well; honest ones moved 0 of 14,940. A night of practice took up to 25 minutes on a busy laptop, where the goal was 15. Harmful requests answered fell from 80% to 20%, not to 0: the first ones are answered before anything can be known |
| `python -m adf.protect lock`: closes the holes that the site finds in itself, until somebody repairs the program ([how](adf/protect/lock.py)) | Off by default. Three reported runs on four applications: of 306 attack visits that succeed on the bare sites 36 still do (first run 47), 1.8 to 4.2 ms more for an answer, no honest visit of ours refused. In the first two runs one lock each shut a harmless page that no visitor of ours opens. That was repaired, and in the third none did on twelve days ([how](docs/SEM8_PLAN.md)). All the same: **read the list of locks before you use them**. The goal for honest visits was missed by the letter: 9 of 585 got an answer where the shop had an error before |
| `python -m adf.protect trace`: a file with data was found somewhere. Is it from here, is it real, and which visitor had it? | Reported run done on three applications, goals met: 364 of 364 files name the visitor they were made from, and 16 of 2,842 names had not had all of it. Usually several had, so it narrows down and seldom convicts. If the guard is put up in the middle of a day, it tells who was before and who behind it: 0 wrong names in the reported run, 554 without that |
| `learn --mix`: values that several people share (an illness, a town) are handed round among the rows of the copy | Off by default. Reported run done on twenty clinics: the illness beside an invented name is the real one in 442 of 442 rows without it, and in 133 of 442 with it, where guessing gives 126. Nothing changes for honest visitors. It found nothing to mix on VAmPI, memos and Juice Shop ([docs/SEM8_PLAN.md](docs/SEM8_PLAN.md)) |
| `serve --try-changes hold`: every change is made on a copy first, and reaches the site only if it touches nothing of others ([how](adf/proxy/trial.py)) | Off by default. 20 published attacks that are not ours (BAC-BENCH, a development run): 19 of them change other people's data on the bare site, 13 with own view alone, **0** with this, and all 337 checks of honest use still pass. Reported run with our own visitors on three applications: 0 of 162 honest visits held. A change takes 1.6 to 4.0 times as long as with own view alone |
| `python -m adf.protect holes` and `retest`: what attackers did that day becomes tests with invented people, and they say of a repaired version whether the hole is closed and whether something else broke | New. Reported run done on three applications: a test for 39 of 39 kinds of attack that got something, 0 private values in them, and 27 of 27 end as for the attacker's own client. First contact with 18 repairs by the makers of Juice Shop: all 13 wrong ones refused, and all 5 right ones too, three of them by our fault. Since then it agrees with what each repaired shop does in 18 of 18. Of Homebox it says that the makers' repair of 15 May 2026 left one of three holes open, which they closed two months later ([docs/SEM8_PLAN.md](docs/SEM8_PLAN.md)) |
| `serve --for-whom HEADER --assistant ACCOUNT`: a chat assistant with one account for all customers gets the real data of the one it asks for, and invented people instead of all others ([how](docs/IDEAS_SEM8.md)) | Off by default. A trial with one model on one small site: it was talked into other people's records in 5 of 5 attacks on both sides, and read 139 real values of others without and 0 with it. For a next paper |
| Seven weaknesses that a review found | Tried, repaired and tried again: [docs/PENTEST_REPORT.md](docs/PENTEST_REPORT.md). The repairs are on in `serve` and `run_stack --contain` |
| `python -m demo`: the whole story in a browser, on a clinic with two holes | New, for showing. Every answer on the page is a live one |
| `python -m adf.protect watch` and `day`: change nothing, write everything down, and one page a day of who took what | New, tested, no measurement of its own |
| PostgreSQL and MariaDB, for all commands | One run each on a fresh seed: the same 16 attackers and the same people named as on SQLite, and own view let 0 values out (858 without it). On one application |
| A large language model as a second judge, for comparison | `qwen3.5:9b` read the same 162 sessions on a laptop: it named 33 of 54 attackers and 11 of 108 honest visitors, where the judge named 52 and 2. A larger model is still to come ([docs/HEAVY_MODEL_ON_A_PC.md](docs/HEAVY_MODEL_ON_A_PC.md)) |
| Four faults the second reported run had shown: speed, O'Brien, too many questions, data already gone | Repaired, and shown in the third reported run ([SEM8_PLAN.md](docs/SEM8_PLAN.md), section 5c) |
| An attacker who hides an injection behind 1,000 letters of filler or 150 failed logins | Found by us: the frozen meter let 240 of 240 pass (it is semester 7's). Repaired without refitting it: 240 of 240 caught in the third reported run |
| An attacker who makes the decoy slow | Found by us: the real site answered then, 50 private values. Repaired: 0, and a 503 while the decoy does not answer |
| Test that the decoy cannot be told by its speed | Passed after three repairs |
| Reported run on fresh seeds | **Done without the AI agents** (30 December 2026, tag `sem8-eval-3`; after a repair one step again with `sem8-eval-4` and six with `sem8-eval-5`): [all results](docs/SEM8_PLAN.md). The agents need a GPU and are still to come |

```bash
python -m tools.run_stack --contain
# optional: stay caught after a restart, and send a message when somebody is caught
python -m tools.run_stack --contain --remember data/caught.sqlite3 --alert http://127.0.0.1:9000/hook
```

Plan, results so far and limits: [docs/SEM8_PLAN.md](docs/SEM8_PLAN.md).

## Quick start

```bash
pip install -r requirements.txt

# 1. a clean, labelled, verified corpus in one command:
#    wipe → seed a fresh DB → start a private server → run every generator
#    → stop the server → assemble and verify
python -m tools.generate_corpus
python -m tools.generate_corpus --benign 100 --agents 30 --attacks 48

# 2. train the dual meter on round 1 only — this configuration is baseline B2
python -m tools.train_meter                      # → data/models/meter.json

# 3. run the stack. Use this: it starts target + DECOY + proxy, wired together.
python -m tools.run_stack
#    clients talk to port 8000 (the proxy) and never to 8001/8002 directly

#    By hand, if you must -- all THREE, in three shells:
python -m uvicorn target_app.main:app --host 127.0.0.1 --port 8001   # shell 1
python -m uvicorn decoy_app.main:app  --host 127.0.0.1 --port 8002   # shell 2
python -m uvicorn adf.proxy:app       --host 127.0.0.1 --port 8000   # shell 3
#    Omitting the decoy is NOT a partial setup -- it is a broken one. The moment
#    a session is diverted the proxy routes it to :8002, and with nothing
#    listening there the attacker gets HTTP 502 on every subsequent request.
#    That is the loudest possible tell: the site dies at the exact request they
#    were caught on. Seen for real -- see manual-testing/.
```

<details>
<summary><b>Generating traffic step by step</b></summary>

```bash
# create the synthetic world (deterministic for a given seed)
python -m target_app.seed

# run the target application
python -m uvicorn target_app.main:app --host 127.0.0.1 --port 8001

# in another shell: generate labelled traffic
python -m tools.benign_traffic --sessions 100        # simulated humans
python -m tools.benign_agents  --sessions 30         # benign BUT automated
python -m tools.attack_traffic --sessions 48         # attack round 1 (train)

# assemble the corpus and verify the labels actually joined
python -m adf.dataset

# characterise it — this is the phase exit evidence
python -m tools.corpus_report
```

</details>

```bash
# inspect the cost table, and the decision bands derived from it
python -m adf.config
python -m adf.policy

# verify a log's hash chain has not been tampered with
python -m adf.logstore data/logs/target-access.<stamp>.jsonl

pytest                                    # 1645 tests
```

> Add `--no-dwell` for a fast smoke run, but **never for a corpus you intend to
> train on**: it removes the think-times, and inter-request timing is the first
> automation feature in spec §6.3. `corpus_report` will tell you if timing has
> failed to separate.

`mode:` in `config/system.yaml` selects which system is running — `b2_passive`
is the baseline, `b4_full` the contribution. Same code path, one flag: that is
what makes the comparison honest (spec §5.3, FR-12).

### Why there are two benign generators

Spec §6.3 justifies the two-axis suspicion model with three cases: a scanner
(automated, hostile), a price-comparison bot (automated, harmless) and a
careful human attacker (manual, hostile). If the corpus contains only the
first and third, automation and malice are perfectly correlated — a single
combined score would do just as well, and the second axis is indefensible.

`benign_agents.py` supplies the missing class. It also supplies the hardest
negative in the corpus: a reporting integration that walks record ids in
ascending order over the API, which is the request shape of an IDOR sweep
from a client doing nothing wrong.

`benign_traffic.py` adds two awkward-but-honest human personas for the same
reason — one who looks up a colleague named _O'Connell_ (the apostrophe hits
the concatenated SQL and returns the same verbose error an attacker sees while
probing), and one who forgets their password three to five times. Without
cases like these, "benign bait exposure rate" would be trivially zero and
would describe the corpus rather than the system.

### And why the attack generator refuses `--round eval`

Attack data is generated twice and the two rounds are never mixed (spec §7.2):
round 1 trains the meter, round 2 tests the finished, frozen system with
deliberately varied techniques. `attack_traffic.py` produces the
_straightforward, documented_ attacks of round 1 and accepts only
`dev | train | calibrate`, so a rerun of the training corpus cannot quietly
become the test set.

Or with containers (spec NFR-12):

```bash
docker compose up --build        # db + target + decoy + proxy; clients use 127.0.0.1:8000
docker compose up target db      # just the target app on its Postgres backend
```

Every published port is bound to `127.0.0.1`. Train the meter first
(`python -m tools.train_meter`): the containers read `data/` and `config/` from
the host through bind mounts.

### Sign-in details for the synthetic world

Seeded users are listed in `target_app/seed.py`. Second-factor codes are
computed by `target_app/otp.py` — deliberately predictable, which is the
OTP-bypass surface. The benign traffic generator computes them the same way,
because a legitimate user would have received the code by another channel.

### See it in a browser (semester 8)

```bash
python -m demo                      # then open http://127.0.0.1:8500. It is ready after about half a minute
```

A clinic's website with two real holes, once bare and once behind the guard. Each button sends the same request to both and shows both answers: an honest patient, one who counts through the records,
an SQL injection, the same encoded, and an address of your own. Then the judge, and a list that was "found on the internet". It needs no internet, no GPU and no data. On Windows run it in Docker:

```bash
docker build -f demo/Dockerfile -t adf-demo .
docker run --rm -p 8500:8500 adf-demo
```

### Protect your own website (semester 8)

Put the software in front of a website it has never seen. It needs the command that starts the site and its database, so it works for **your own** site only, and nothing has
to be described by hand.

```bash
# learn: about two minutes, the trial included. {port} and {data} are filled in; everything happens on copies with invented people
python -m adf.protect learn --start "./board --port {port} --data {data}" --database /var/board/board.db --out site

# serve: visitors go to port 8080, the real site stays where it is
python -m adf.protect serve --site site --application http://127.0.0.1:5230 --port 8080
```

`learn` finds the addresses, the login, the API keys, what is meant to be public and who has let whom into what. What it cannot decide it **asks, and hides until you say yes**. Then it
attacks its own result, names the holes it found in your site, and says which values that several people share still stand true beside an invented name. `--mix` hands those round, wherever honest visitors do not notice. `serve` refuses to start if that trial was not passed. Every visitor then sees their own data as it is and invented people
everywhere else ([docs/IDEAS_SEM8.md](docs/IDEAS_SEM8.md), section 0).

```bash
# breach: somebody was caught by the proxy. Whose data did they have by then? Works on copies, from the proxy's own log
python -m adf.protect breach --site site --log <the proxy's log, proxy.*.jsonl> --database <a backup from that day> --out report.txt
```

```bash
# judge: nobody was caught, or not everybody. Who got data of somebody else? Every session in the log is judged
python -m adf.protect judge --site site --log <the proxy's log> --database <a backup from that day>
```

**The harmless way to begin** is to change nothing at all:

```bash
# watch: stands in front of the site, lets everything through as it is and writes it down
python -m adf.protect watch --site site --application http://127.0.0.1:5230 --port 8080

# day: one page for one day. Who got data of others, whose, who has to be told, and what the detector would learn from it
python -m adf.protect day --site site --database <a backup from the start of that day> --out day.html

# serve --try-changes watch: writes down which changes touched somebody else's data. After some days: --try-changes hold
# teach: the detector learns from what the judge found on this site. Then: serve --taught
python -m adf.protect teach --site site --database <a backup from the start of that day>
```

The page is one file without scripts or anything from outside. It holds private data, like the report. Somebody whose work it is to read other people's data (an administrator) is named once with `--not-hostile`.

```bash
# trace: a file was found somewhere. Whose data is it, is it real, and which visitor had all of it?
python -m adf.protect trace --site site --leak found.csv --database <a backup from the start of those days>
```

It names whoever *had* what is in the file, which is not the same as having published it. Only what own view had invented proves that a file went out through this site: a real address may be in another site's file as well.

```bash
# grow: every night the detector learns by itself, from the day and from attacking the site on copies. Nobody has to be attacked first, and nobody has to do anything
python -m adf.protect serve --site site --application http://127.0.0.1:5230 --port 8080 --grow 24

# or one night at a time, for example from cron. The first one can follow a day of `watch`
python -m adf.protect grow --site site
```

It takes a new detector only if it does no worse than the old one on all it knows, and it remembers shapes of visits with nobody in them. Administrators see everybody's data, so they are known by the role the database gave them in the morning. Whoever has got such a role since the first night is not believed until you say so (`grow --new-staff-is-right`), and roles with other names are given with `--staff-words`. It needs SQLite to attack a copy; with PostgreSQL and MariaDB it learns from the visitors alone. In the site's folder it keeps a backup of the database (`then.sqlite`), which is as confidential as the original.

```bash
# lock: attack the site on copies, and close each hole that works until somebody repairs the program. A hole is kept shut only if the attack then gets nothing, and no honest visitor of that day is stopped
python -m adf.protect lock --site site

# one proxy before the application, and no copy of it while it serves. With --grow 24 it looks for new holes every night
python -m adf.protect serve --site site --only-locks --application http://127.0.0.1:5230 --port 8080
```

A lock asks whose a thing is, where the program forgets to. Somebody else's is answered as if it did not exist, in the program's own words. Read what it prints before you use it: a lock that shuts a whole page should shut one that shows other people's data. It closes what practice has found and nothing more; own view (`serve` without `--only-locks`) shows nothing of others whatever is asked, and needs copies. The proxy reads the application's database, and `signed_in.sqlite` in the site's folder remembers whose a session is, without the session itself.

```bash
# holes: what attackers did that day becomes tests, with invented people only. Whoever repairs the site gets this folder and need not see a real person
python -m adf.protect holes --site site --database <a backup from the start of that day>

# and without waiting for an attacker: copies of the site are attacked, out of what honest visitors asked, and what works becomes a test as well
python -m adf.protect holes --site site --practise

# retest: is it closed in the repaired version, also for those who ask in another way, and does everything else still work?
python -m adf.protect retest --holes site/holes --start "<the command that starts the repaired version, with {port} and {data}>"
```

`retest` ends with 0 if the site is repaired and with 1 if not, so it can stand in a build after every change. It can show that a hole is open. That it is closed it can only make likely.

**PostgreSQL and MariaDB:** give `--database postgresql://user:password@host/name` or `mysql://user:password@host/name`, and in the start command `{database}` or `{db_host}`, `{db_port}`, `{db_user}`, `{db_password}`, `{db_name}`. `learn`, `watch`, `day`, `judge`, `breach`, `teach`, `check` and `serve` work with it. The real server is only read: by `pg_dump` or `mariadb-dump`, and while `serve` runs by transactions that may not write. All copies are on a server
of its own that runs as long as the command does, so the programs of PostgreSQL or MariaDB have to be installed here (`ADF_POSTGRES_BIN` or `ADF_MARIADB_BIN` says where, if they are not found). An address in a command can be seen by other users of the same computer, so rather start the site with `env DATABASE_URL={database} ./board --port {port}`. An account that may only read is enough: in PostgreSQL `GRANT pg_read_all_data TO reader`, in MariaDB `GRANT SELECT, SHOW VIEW, TRIGGER, SHOW CREATE ROUTINE ON shop.* TO reader` (without the last one, functions kept in the database are missing in the copies, and nothing says so).
In PostgreSQL the tables have to be in the schema `public`. MySQL itself has not been tried.

`breach` names the people, and which of the attacker's answers it could not get again. It does not see what was read outside the database or guessed from times. The report itself holds private data.

Tried on four applications (Juice Shop, VAmPI, memos, Vikunja). First contact **failed** on the last two, which were new to it: 4,711 private values got out on memos, and on Vikunja it stopped with
an error. What it lacked was added, and in the development runs since then no private value of another person got out on any of the four ([docs/SEM8_PLAN.md](docs/SEM8_PLAN.md)). **Limits:** SQLite, or PostgreSQL or MariaDB (tried on two small applications only); no WebSocket; changes still reach the real site, so an attack that destroys something is
not stopped by this; what belongs to whom stays true (the products in a stranger's basket, under an invented name), and without `--mix` so does whatever several people share; it needs two extra copies of the site, and if one of them stops, the site is closed until `serve` is started again; Linux or macOS (on Windows inside WSL or Docker); the folder `site` holds real private data and must be guarded like the database.

## What is where

```text
adf/                the deception framework
  schema.py         FROZEN record schema v3 — every log line and dataset row
  config.py         config loading + cost-table freeze enforcement
  logstore.py       append-only, hash-chained record store
  dataset.py        corpus assembly: joins labels to traffic, verifies coverage
  features/         request -> 18 numbers (v4), session-streaming   ✅
  meter/            dual suspicion meter, two logistic heads        ✅
  policy/           three-way decision + value-of-information       ✅
    voi.py          EVSI: why bait is ever worth deploying; adaptive-adversary decay
    engine.py       score fusion, bait selection, randomised holdout
  proxy/            the reverse proxy everything sits behind        ✅
    proxy.py        session -> features -> meter -> policy -> log
    session.py      session identity (cookie; optional fingerprint)
    rules.py        signature WAF — baseline B1 (catches textbook, blind to IDOR)  ✅
  bait/             bait library + invisibility gate                ✅
    gate.py         the three tests; issues the certificate the engine checks
    baits.py        per-session bait construction and tokens
    channels.py     where a bait can ride, and rendered-output comparison
  decoy/            Fact Notebook, planted credential, world gen    ✅
  dashboard/        read-only monitoring dashboard over the proxy log
  freeze.py         model freeze: hash manifest checked at start-up
demo/               the demonstration: a clinic with two holes, bare and guarded, side by side in a browser
target_app/         the deliberately weak application — knows nothing of adf
decoy_app/          the fake site (full target parity)                 ✅
tools/
  generate_corpus.py  one command: clean, labelled, verified corpus end to end
  run_evaluation.py   Phase 7 driver — all baseline arms (B0/B1/B2/B4), one seed
  multiseed_eval.py   the SAME arms over N seeded draws — one row per session
  stats_report.py     Wilson CIs + paired McNemar + Fisher over the multi-seed dump
  beta_sweep.py       sensitivity of the derived bands to beta_attack (invariance)
  make_figures.py     publication-quality figures (matplotlib) -> writing/figures/*.svg + pdf/
  calibrate_baits.py  the dedicated calibrate round (bite likelihood ratios)
  certify_baits.py    the invisibility gate; writes bait_certificates.json
  robustness_eval.py  adaptive-adversary sweep (never-worse-than-passive)
  boundary_consistency.py cross-divert-boundary decoy consistency (0% over 2,880 fields)
  benign_traffic.py   simulated humans, incl. awkward-but-honest personas
  benign_agents.py    benign BUT automated clients (the §6.3 middle case)
  attack_traffic.py   attack round 1 — 12 profiles across three categories
  train_meter.py      fits both heads on round 1 only -> data/models/meter.json
  corpus_report.py    quantitative realism check + the phase exit gates
  sharded_eval.py     the multi-seed run split across cores (7.4x on 16 cores)
  parallel_ablation.py  the fixed-threshold arms concurrently instead of in turn
  calibration_split.py  a labelled split held out from the evaluation by seed range
  fit_calibration.py  is the belief a probability? Platt/Beta/isotonic, chosen by
                      leave-one-draw-out held-out ECE
  calibration_report.py  derived vs hand-set vs calibrated edges, paired
  meter_headroom.py   what refitting the hand-set meter would buy (and why not)
  waf_baseline.py     replay the corpus through OWASP ModSecurity CRS
  waf_sweep.py        the same across every CRS paranoia level
  check_doc_numbers.py  every documented figure against the data behind it
config/             costs.yaml (FROZEN), bait_library.yaml, system.yaml, bait certificates
data/
  models/meter.json the frozen meter that every reported number was produced with
  corpus/round1/    the round-1 training corpus
  eval/             evaluation dumps and summaries — data/eval/README.md says which is canonical
                    (raw request logs, SQLite stores and run logs are generated, not committed)
docs/               overview, spec, method, results, limitations, decision log
tests/              1645 pytest tests, incl. the frozen-artefact and invisibility checks
human-study/        anonymised responses from the human deception study (docs/HUMAN_STUDY.md)
manual-testing/     logs and notes from human-driven pentests of the frozen system
writing/            report, paper, figures and diagram sources — writing/README.md
```

## The two things that must not drift

Both are enforced by tests rather than trusted to discipline
(`tests/test_frozen_artefacts.py`):

1. **The cost table** (`config/costs.yaml`) is hashed. The system refuses to
   start if the numbers move, because thresholds are _derived_ from them
   rather than tuned, and editing them after seeing results invalidates every
   baseline comparison (spec §6.5, §16). Re-freezing is deliberate and leaves
   a dated entry in `config/costs.CHANGELOG.md`.

2. **The record schema** (`adf/schema.py`) is fingerprinted. Spec §11: fixing
   the label format after collection begins means either re-running every
   experiment or abandoning the dataset release.

## Why bait is ever justified

Baiting has **no immediate benefit**. The request still reaches the real
application, so baiting an attacker costs exactly what letting them past
costs, plus a small residual risk to benign users. On cost accounting alone
the policy collapses to an ordinary two-outcome rule — PASS below p = 0.816,
DIVERT above it, **no middle band anywhere**.

The third action exists because a probe buys _information_, and that value is
computed rather than assumed:

```text
V(p) = min_a E[C(a) | p]  −  E_Z[ min_a E[C(a) | p after observing Z] ]

effective_cost(bait) = E[C(bait) | p] − V(p)      # cheapest action wins
```

`V(p) ≥ 0` always (Jensen), and `V(0) = V(1) = 0` — when you are already
certain, probing is worth exactly nothing, so the band is bounded on both
sides by construction. With the frozen costs and the **calibrated** bait
effectiveness:

```text
PASS    p < 0.0647
BAIT    0.0647 ≤ p < 0.8793
DIVERT  p ≥ 0.8793
```

![The p axis split into three derived bands — PASS below 0.0647, BAIT between, DIVERT above 0.8793 — and, below it, the same axis under cost accounting alone: a single PASS/DIVERT boundary at 0.816 with no middle band.](writing/figures/decision-bands.svg)

> The band edges move whenever the bait library is recalibrated, because they are
> *derived* from β rather than tuned — that is the point of the rule, not a
> defect. The values above are the current frozen library, and every figure in
> `writing/figures/` is regenerated from it (`python -m adf.policy` prints the bands;
> `python -m tools.make_figures` redraws). Figures read the live cost table and
> library rather than embedding numbers, and `make_figures` refuses to plot a
> `report.json` whose recorded digests no longer match `config/`.

Nothing in those numbers was chosen. See [docs/NOVELTY.md](docs/NOVELTY.md);
inspect them with `python -m adf.policy`.

**Bait effectiveness is calibrated, not assumed.** The bite likelihood ratios
that set the band's edges (β_attack vs β_benign per bait category — e.g. the
IDOR JSON-field bait B-IDOR-2 at β_attack = 0.753, β_benign = 0.0067 over 183
attack and 74 benign sessions) are _measured_ in a dedicated `calibrate` round,
not read from priors. Four of the five deployed baits are measured; B-SQL-2
retains its prior under the 30-session rule, and the report says so per bait.
That round exists because the spec's own phase order left the bait library
uncalibratable in place (round 1 predates it; round 2 is the test set). See
[docs/SPEC_REVIEW.md](docs/SPEC_REVIEW.md) finding 1 and
`tools/calibrate_baits.py`; the frozen result is `config/bait_library.yaml`,
with the per-bait sample sizes and `measured`/`prior` status in
`config/bait_calibration_report.json`.

## Scope discipline

Spec §15 lists cuts already made, so they are not accidentally reintroduced:
three attack categories not six, no language model in the request path, no
live internet deployment, no online learning, no deep models. Section 15.2
lists the temptations to refuse — treat that list as binding.

If time runs short, drop in this order: dashboard → planted credential →
dataset release → two of the four ablations. **Never drop** the invisibility
gate, attack round 2, or the comparison against B2. (B0/B1 baselines and the
two load-bearing ablations — no-bait and no-notebook — are already done.)

## Documentation map

| Document                                               | What it is for                                                                                                          |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------- |
| [docs/OVERVIEW.md](docs/OVERVIEW.md)                   | **Start here.** The whole project in plain language, with diagrams.                                                     |
| [docs/PROJECT_SPEC.txt](docs/PROJECT_SPEC.txt)         | The original specification — the authority on _what_ is being built.                                                    |
| [docs/NOVELTY.md](docs/NOVELTY.md)                     | What is actually new, written as claims a reviewer can attack.                                                          |
| [writing/planning/ABSTRACT.md](writing/planning/ABSTRACT.md)                   | Title + abstract + contributions, in the order to claim them (lead with the structural result).                         |
| [writing/planning/PAPER_OUTLINE.md](writing/planning/PAPER_OUTLINE.md)         | Section-by-section map from each claim to the proof/number/test that backs it.                                          |
| [docs/RESULTS.md](docs/RESULTS.md)                     | The measured results, with the statistical protocol (CIs, paired tests) and honest significance.                        |
| [docs/CALIBRATION.md](docs/CALIBRATION.md)             | Is the meter's belief a probability? Derived vs hand-set band edges, and what calibration changes.                      |
| [docs/REAL_ATTACK_EVAL.md](docs/REAL_ATTACK_EVAL.md)   | The defence against off-the-shelf attack tools we did not write (sqlmap, ghauri, wapiti, ZAP).                          |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md)             | Limitations, split into _eliminated_ (fixed) and _irreducible_.                                                         |
| [docs/LITERATURE_REVIEW.md](docs/LITERATURE_REVIEW.md) | Related work: 38 verified references, comparison tables, the gap matrix, and BibTeX.                                    |
| [docs/SEM8_OVERVIEW.md](docs/SEM8_OVERVIEW.md)         | **Semester 8, start here:** the whole of it in plain language, with flowcharts, results at a glance and short answers.   |
| [docs/SEM8_METHODOLOGY.md](docs/SEM8_METHODOLOGY.md)   | **Semester 8:** threat model, five proofs, how every part works, how it was measured.                                    |
| [docs/SEM8_RESULTS.md](docs/SEM8_RESULTS.md)           | **Semester 8:** every table and graph, the discussion, and the register of what went wrong.                             |
| [writing/thesis/](writing/thesis/THESIS.pdf)           | **The thesis of semester 8** (PDF, Word, Markdown), its chapters, 52 figures, diagrams as draw.io files.                 |
| [docs/SEM8_PLAN.md](docs/SEM8_PLAN.md)                 | The log of semester 8: what was fixed before each run, all runs, known limits.                                          |
| [docs/LITERATURE_REVIEW_SEM8.md](docs/LITERATURE_REVIEW_SEM8.md) | Related work for the second paper: containment and AI agents, and what we may and may not claim.              |
| [writing/paper-containment/DRAFT.md](writing/paper-containment/DRAFT.md) | The longer text behind the second paper ([PDF source](writing/paper-containment/latex/main.tex)).       |
| [docs/METHODOLOGY.md](docs/METHODOLOGY.md)             | The complete method: every formula, flowcharts, feature and metric tables, experimental design.                         |
| [docs/SPEC_REVIEW.md](docs/SPEC_REVIEW.md)             | Gaps found in the spec while implementing it, and what was done about each.                                             |
| [docs/DECISIONS.md](docs/DECISIONS.md)                 | Dated log of every judgement call. Re-read before each evaluation run.                                                  |
| [docs/HUMAN_STUDY.md](docs/HUMAN_STUDY.md)             | **Step-by-step guide for running the human deception study** — written for a facilitator with no knowledge of the code. |
| [SAFETY.md](SAFETY.md)                                 | The rules for running deliberately vulnerable software. Not optional.                                                   |

## License

Released under the [MIT License](LICENSE) © 2026 Parth Kansal, Amrit Singh
Nijjar, Siddhant Mehta and Niyati. The software is provided "as is" and
**contains deliberately vulnerable components** — read [SAFETY.md](SAFETY.md)
before running anything. If you use this work, please cite the paper *"Pricing
Deception: Deciding When a Web Attack Detector Should Probe"* (ITI 2026).
