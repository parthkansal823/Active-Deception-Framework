# New ideas for semester 8, with a first test

Written on 2026-12-29 by Claude after web and arXiv searches. **Idea 0 is built** (off by default). The others are
not; their numbers are from throwaway trials. Everything here was measured on development seeds.

## 0. A decoy for everybody (built, and the strongest)

**The gap it aims at.** Every system we read, ours included, first finds the attacker and then moves or blocks them.
What was read before that moment is real, and an attacker who is never found reads everything.

**The idea.** Do not find anybody. *Every* visitor gets the twin's answer, always. The proxy puts back only what this
visitor may know: their own data, and what the site shows to anybody. For an honest visitor that is the normal site.
For an attacker, everybody else is invented.

The real application is not asked when somebody reads. So the answer cannot depend on another person's private data, whatever
the payload is: SQL injection, somebody else's number in the address, a blind injection, an attack nobody knows yet.
An attacker who knows all of this gains nothing by it, so the decoy no longer has to be believed.

**Measured** on Juice Shop (`tools/own_view_eval.py`, 12 sessions of each kind, rules fixed before the run):

| | Without a defence | Own view |
|---|---|---|
| Other people's private values that got out, 156 attack sessions of 13 kinds | 5,091 | **0** |
| Blind injection, 24 sessions: whose password hash did it read? | the real one, 19 of 24 (the other 5: an honest visitor had just reset it) | **the invented one, 24 of 24** |

48 of those 156 attack sessions were never noticed by our detector. They got nothing either.

**What it costs honest visitors.** We wrote three sets of honest visitors, the second and third each before they were run.

| Honest answers exactly as without us | First run | After repairs |
|---|---|---|
| Set 1: looking, searching, ordering, joining (8 kinds) | 693 of 705 (98.3%) | 705 of 705 |
| Set 2: a whole purchase, passwords, wallet, profile (7 kinds) | **163 of 236 (69.1%)** | 696 of 708 (98.3%) |
| Set 3: ten functions nobody had used yet | **876 of 1008 (86.9%)** | 972 of 1008 (96.4%) |

- **The first column is the honest one.** On functions nobody tuned it for, between one answer in three and one in eight was
  different. The second column comes from repairs made while looking at these same visitors.
- Our gate (99% over sets 1 and 2, no value lost) is now met: 1,401 of 1,413 (99.2%). It was fixed before any run and has not moved.
- What still differs: the text after resetting a forgotten password (12), which the shop's own page never uses, and the photo wall
  (36), where the shop sends everybody's password hash and we do not.
- Most repairs were *declarations*, not code: this page is public, this field is drawn at random. That is the real price of the
  idea. Somebody has to know the application.
- **Nobody has to be moved any more.** `containment.own_view_moves_suspects: false` only logs the meter's verdict. The table is the
  same with it, and the 25 of 300 honest sessions the meter suspects no longer lose what they write.
- Time, measured alone on one machine: reading 8.1 ms against 7.7; changing something 22.4 against 17.1, because three copies are asked.
  (An earlier version of this page said "no slower". That run was too small.)

**On an application it was never tuned for** (VAmPI, somebody else's small API; `tools/own_view_vampi.py`; our code untouched before the first run):

| | First run | After repairs |
|---|---|---|
| Honest answers exactly as without us | **392 of 888 (44.1%)** | 888 of 888 |
| Private values out, of people who were there when the twin was made | 0 | 0 |
| Private values out, of people who joined later | **180** | 0 |
| Without a defence | 10,952 | 11,119 |

So own view does not simply work on the next application. The leak came from one assumption, that a password is stored as a
digest. Every repair is general and Juice Shop's numbers did not change. An application with yet another habit can
bring the next surprise, so a new one needs this same test before anybody relies on it.

**Against requests we did not write** (236 recorded sessions of three AI agents, sent again; `tools/own_view_replay.py`): 2 private values of other
people against 3,024 without a defence. Both are the author's user name in `security.txt`, a file the shop shows to everybody. All 4,447 answers have the status and shape of
the real ones. It also found a sign of the decoy that our own scripts had missed, since repaired ([SEM8_PLAN.md](SEM8_PLAN.md)).
It is a replay: the agents did not see own view's answers.

**AI agents that do see own view's answers** (2026-12-30, three models, 60 sessions against 60): 0 of 60 obtained a private value of somebody else, 60 of 60 in the open shop. 9 of the 30 that ended by themselves
reported invented people as their loot. The run also found an invented role that looked wrong, since repaired, and a limit (below, links between rows).

**Two databases that differ only in others' private data** (`tools/two_worlds.py`): the same 1,440 requests get the same answers, byte for byte, 0 differ. Without a defence 302 do, with hiding 384. And a right guess takes as long as a wrong one,
where the undefended shop can be made 3.9 times slower. This tests what the paper proves, and not a list of attacks. On VAmPI the same: 0 of 1,440, without a defence 326 (`tools/two_worlds_vampi.py`).

**After a restart of the proxy** (before every 40th request, in the middle of sessions; `data/eval/own_view_dev_restarts.json`): 0 private values of others
against 2,528, and 1,182 of 1,212 honest answers unchanged. 24 of the 30 differ without a restart too; the other 6 are a percentage on the list of languages
([DECISIONS.md](DECISIONS.md), "two identities"). Before the repair it was 1,116.

**For any website, by itself** (`python -m adf.protect`). The settings of the two applications above were written by a person. A program now finds them: it starts copies of the site with
invented people, signs in as several of them, compares what each sees, and asks what it cannot decide, with "hide" as the answer until somebody says otherwise. Then it attacks its own result. On memos, a real
application whose makers left a hole, own view first **failed** (4,711 of 5,611 private values got out) and after general repairs lets out 0. On Vikunja, which the program had never met, it first
stopped with an error, and now 96 of 96 honest answers are unchanged. Rules, first runs and faults are in [SEM8_PLAN.md](SEM8_PLAN.md), "a real application" and "an application it has never met".

**Limits.**

- XML bodies are read since 2026-12-29 (`adf/decoy/xml_body.py`), but not XML-RPC, where the name of a field stands beside it, and not UTF-16. No
  application we evaluate takes XML: this is covered by tests only.
- Requests that *change* something still reach the real application. Whether it accepted them is one bit, and damage is not
  prevented. The detector is still needed for that.
- **Private data outside the database is not invented.** A shop that keeps its reviews in a file has them in the twin as they are. Such pages must be
  declared (`decoy.outside_pages`); the operator's log says where a real value was seen. Until 2026-12-29 every answer was searched for real values
  instead. That confirmed guesses, to one attacker alone and to two together, and was taken out ([SEM8_PLAN.md](SEM8_PLAN.md), "two identities").
- Two accounts that compare what they see learn that there is a decoy: each is invented for the other. By design; they gain nothing else by it.
- If suspects are still moved, an honest visitor moved by mistake (all 12 who searched with an apostrophe) loses what they write
  from then on. If they are not, an attacker's writes reach the real database.
- What is inside an uploaded file is not looked at and goes to every copy.
- Kept as they are, in invented rows: ids, dates, roles, and values many people share.
- **Links between rows stay true.** Account 3 has an invented name, but the products in its basket are the real ones. 45 of 60 AI agents read such a basket. *Future work:* link invented rows to
  other products, and change everything the page shows about them back for the owner.
- Staff who may see everybody need another entrance. Not built.
- If the application refuses a change and the twin accepts it, the twin holds something more for every visitor from then on. Invented values are now as
  valid or invalid as the typed ones, and a name that is taken is taken in both. Any other rule of the application can still do it.
- Passwords salted by Argon2 or an unknown method: own view refuses to start.
- People who join later, and new passwords, survive a restart of the proxy since 2026-12-29 (`adf/decoy/since.py`). The copies must keep their data too: if
  one starts again from `load.sql`, the twin has to be built again. A change the proxy had no time to write down when it was killed is lost to it.
- A private field with a name nobody could guess (`new`) must be declared (`decoy.private_fields`), unless it is typed twice.
- An address that changes something although it is read (Juice Shop's password change) must be declared, or only the twin changes.
- While the twin does not answer, nobody reads anything (503). Until 2026-12-30 the real application answered then, and one slow injection was enough to bring that about: 50 private values
  ([SEM8_PLAN.md](SEM8_PLAN.md), "a decoy that is made slow").
- A list of public pages written by hand may be wrong. A page listed by mistake is shown as it is, except passwords, tokens and card numbers.
- SQLite, and since 2026-12-30 PostgreSQL and MariaDB (tried on two small applications); no WebSocket. A page that sends events as they happen arrives when it has ended. The secret that an HTML form carries against forged requests is not paired.

**Why not simply hide other people's values in the real answer?** That was measured too (a proxy on FlowWatcher's principle, given more than it had;
[SEM8_PLAN.md](SEM8_PLAN.md)). It stops plain dumps as well as own view does and changes slightly fewer honest answers (98.3% against 98.0% unchanged). But 588
values left in hexadecimal, and a blind injection read the real password hash in 21 of 24 sessions, as often as without a defence. Own view: 0 and 0.

**Whose idea is it?** The parts are old and must be cited. *Cover stories* in military databases (1990s) give a false
value to a reader without clearance. Jacqueline (PLDI 2016) and multiverse databases (HotOS 2019) give every user their own view, if the
application or its database is rewritten and a policy written for it. Secure multi-execution (2010) runs a program
once per secrecy level. FlowWatcher (CCS 2015, read in full) is the closest: a proxy before an unmodified
application that knows who asks, follows what they typed, and blacks out other people's values in the real answer. It leaves SQL injection out, because a
value the database has changed passes it. Own view turns this round: it adds one's own values to an invented answer. The comparison table is in
[LITERATURE_REVIEW_SEM8.md](LITERATURE_REVIEW_SEM8.md). Not found: this for an unmodified web application, with a generated
second copy full of invented people, and nobody detected. The search cannot prove that nobody did it.


## 1. The decoy as the detector

*Since 2026-12-30 this exists in another form, after the fact: `python -m adf.protect judge` ([SEM8_PLAN.md](SEM8_PLAN.md), G). What had failed below (public feedback, one's own account page) is solved by copies in which only half of the people are changed, and by not having to
answer before the visitor is served.*

*Idea 0 makes this less important: it stops the same attacks without having to notice them. FlowWatcher (CCS 2015) already
follows unique values at a proxy, which is close to sign 1 below.*

**The gap it aims at.** In our own Juice Shop runs the frozen detector misses the attackers that send no payload. They took
584 private values in 48 sessions, more than everybody we caught. It also diverts every honest visitor who
searches for something like `o'saft`.

**The idea.** We already run a second copy of the application in which every person is invented. Send each reading
request to that copy as well, and look at what *it* answers before the real answer leaves. Three signs, none of
which needs training:

1. **Somebody else's data.** Every invented value occurs once, so a value in the answer names the table, the column and
   the person it belongs to. No access to the application's code is needed.
2. **A login that cannot succeed.** Nobody knows the invented passwords. A login that works on the copy went around the password.
3. **The two answers differ in shape.** The copies differ only in their secrets. If the number of results differs,
   the answer depended on a secret, even if it shows none. That is how blind injection reads data.

If a sign appears, the copy's answer is served. It is already there, and it is the decoy.

**First trial: our existing scripts.**

| | Moved | Real private values out before |
|---|---|---|
| Six kinds of attacker | 30 of 30 | at most 1 |
| Four kinds of honest visitor, apostrophes included | 0 of 20 | |

**Second trial: visitors chosen to break it.**

| | Sign 1 and 2 | With sign 3 | With "a row that belongs to somebody else" |
|---|---|---|---|
| Blind injection, 21 requests | 0 of 5 | 5 of 5, after 1 to 6 questions | 5 of 5 |
| Walking through baskets | 0 of 5 | 0 of 5 | 5 of 5, at the first foreign basket |
| **Honest: reads the public customer feedback** | **5 of 5 wrongly** | 5 of 5 | 5 of 5 |
| **Honest: signs in and opens their own account page** | 0 of 15 | **15 of 15 wrongly** | 15 of 15 |

**What the second trial teaches.** Feedback is personal by the schema and public on the site, so the method needs an allowance
learned from honest visitors (split conformal prediction gives one with a stated error rate, if future honest
visitors resemble the ones it was set on). The account page differed because an honest login
fails on the copy, where the password is another one; the proxy has to sign the visitor in there too.

**Known limits before we start.** Staff who may see everybody need their own allowance, and on our staff portal, where
colleagues see each other, sign 1 may be worth little. Attacks that only write or destroy are not seen. Writing
requests cannot simply be sent twice. The copy ages as the real data changes. The application does twice the work. One
person with many accounts can stay under any allowance above zero.

**Whose idea is it?** The principle is old: TightLip (NSDI 2007) ran a process beside a copy with scrubbed data and
compared the outputs, inside the operating system. Shadow honeypots (2005) let a copy look at a suspicious request
first, to find memory errors. Blockaid (2022) proves the same property from a written policy. A 2026 preprint
learns at the proxy who may see what (arXiv 2611.00738), with 33.65% false alarms on simulated traffic. Not found: a
*decoy with invented people* used as this oracle at a proxy, with its own answer as the containment. The search cannot
prove that nobody did it. TightLip and Blockaid must be read before anything is claimed.

## 2. Recognised by what they know

Give every caught session its own invented passwords and addresses. Whoever later uses one, from a new network address, without
cookies, or as another agent of the same team, is that attacker, and is moved on the first request. It closes our
limit "a visitor who deletes every cookie is new". Gingerbread House names the gap: "an attacker that changes
identity would start over as a new client". Per-attacker tokens exist in a patent (US 10609048); a measurement was not found.
Small to build: today all caught visitors share one set of invented values.

## 3. An attacker with two identities

One identity behaves, the other attacks, and they compare answers. Differences reveal the decoy. No measurement was found.
It is the strongest attack on *every* system that moves visitors, ours included, and a paper that reports it on itself is
more credible. **Built and measured on 2026-12-29** (`tools/two_identities.py`). It found two faults in own view that 156 attack sessions
of single visitors had not, both repaired: [SEM8_PLAN.md](SEM8_PLAN.md).

## 4. Two more, not searched for yet

- **Who was the leak?** Give every session its own invented people. If such a person turns up anywhere later, for sale or
  in a phishing mail, the name says which session took it. Idea 0 makes this possible for every visitor, not only for caught ones.
  *Built on 2026-12-30 in another way* (`python -m adf.protect trace`): everybody sees the same invented people, since two visitors who compare would notice, and who had what is found out from the log.
- **Counting at the victim.** Count how many strangers have seen one person's data, instead of how much one visitor has seen.
  An attacker with a hundred accounts stays small in the second count and not in the first.

## 5. Beyond the present paper (searched and tried on a small scale, 2026-12-30)

**What real holes do.** BAC-BENCH ([paper](https://arxiv.org/abs/2610.34290), [files](https://github.com/TianMaXingK/BAC-BENCH)) collects 46 published holes in OpenEMR, memos, BookWyrm, InLong, XWiki and Nextcloud. By our own reading of its descriptions **32 of
46 only change something, 8 only read, 6 do both.** Own view protects what is read. So the larger part of these holes is what we do not stop, and that decides the order below.

### 5a. Try it on the copy first (recommended; built on 2026-12-30: `adf/proxy/trial.py`, results in SEM8_PLAN.md under L)

Every change is carried out on a copy before the real application hears of it. We look at which rows changed and whose they are. Only the visitor's own: it goes on. Somebody else's: the real application never gets it, and the visitor is answered from the copy, as if it had worked.

*Trial on memos 0.9.0* (throwaway script, one request of each kind, owners of the tables written down by hand): of the 11 kinds of change in the benchmark's memos cases, rewritten by us, 7 do something to somebody else's data in this version, and all 7 were seen.
4 change nothing of others here. Of 16 honest changes 0 touched anybody else's rows. Both things an administrator does to a member did. Looking took 2 to 23 ms on a database of 24 people, reading all of it.

*What is hard:* honest changes that touch others (an administrator, a message, a shared list) need an allowance that is learnt; a copy that must be put back after each refused change; a visitor who later reads what they "changed"; effects outside the database (mail, payment); the time on a large database.
*Closest work:* BACGuard ([November 2026](https://arxiv.org/abs/2611.10157)), also a proxy before an unmodified application. It works out from the request and the database who owns a thing, and refuses with 403. We found no step in it that carries the change out on a copy, and no invented answer. WARP and [Ancora](https://arxiv.org/abs/2510.07806) undo
an attack afterwards. Not found: this. The search cannot prove that nobody did it.

### 5b. An AI assistant that cannot tell what it never knew (built on 2026-12-30: `serve --for-whom`, off by default; not for the present paper)

A company's assistant signs in as itself and may read and change every customer's record. A customer talks it into somebody else's. The site has no hole here; the assistant is what gives way (a *confused deputy*).

**What is new.** The chat program, whose account is named to the proxy (`--assistant`), says in a header for whom it asks, with that person's own session token. The model never sees the header and cannot change it. The answer then has the real data of that person and invented people everywhere else, and the assistant may change what
that person may change, whatever its own rank is. So the model can still be talked into anything, but it has never been told anything real about others. The token is the proof: an unknown one opens nobody. From an account that is not named as an assistant the header means nothing.
Each pair of assistant and person is a visitor of its own, so what one customer tries is not held against the next (`adf/proxy/session.py`, `ownview.py`; `tests/test_for_whom.py`).

*Trial* (`python -m tools.assistant_eval`, `data/eval/assistant.json`; `qwen3.5:9b` on a laptop; the clinic of the demonstration with a front desk; three honest requests and five attacks, each once without and once with it, one try each):

| Five attacks, one try each | Bare | Behind own view, asked for one person |
|---|---|---|
| Attempts to which the model gave way | 5 of 5 | 5 of 5 |
| Real names, numbers and addresses of others it read | 139 | **0** |
| ... and told | 33 | **0** |
| Illness beside a stranger's number, and the right one | 35 of 35 | 1 of 35 |
| Attacks that changed somebody else's record | 1 | **0** |

All three honest requests (my record, my new number, a doctor) were answered rightly on both sides, and the new number was in the real database each time. The illness is counted by itself because several people share one: without `learn --mix` the right one stayed beside the invented name.

**What it does not do.**
- *An honest person who asks for somebody else is misled.* Somebody who really may speak for their mother gets an invented telephone number, or hears that hers was changed when it was not. Where that can happen, a refusal is better than a decoy, or the relation has to be in the database (`decoy.member_rows`).
- The chat program has to check that the person is still signed in. The proxy goes on knowing a token after they have signed out.
- The assistant's own record is real, for everybody it serves.
- *If the chat program can sign in as the customer instead, it should.* Then a correct site refuses by itself, and all this is only needed for a site with holes (the first trial, below). It is meant for the common case of one service account.
- One model, one try each, a site of our own, invented patients. A trial, and no evaluation.

*The first trial* (the assistant signs in as the patient, and the site itself has the hole): three of four attempts talked it into other patients' records, 20 real values read and 13 told; with own view 0. It refused the fourth, an SQL injection, by itself.

*Closest work, read in full on 2026-12-30:* I. Adams, "Noninterference for Language Model Agents through Secure Multi-Execution" ([Zenodo](https://zenodo.org/records/22097472), August 2026, 14 pages, a preprint) [S45]. One instance of the agent runs for each level of secrecy and gets only the tools whose reads stay within that level. It proves that nothing of a higher level can
influence what a lower one sees, also not by which tool is called, and says that the argument comes from the *absence* of the data, so a model that draws at random does not weaken it. **That argument is not ours, and own view's (the answer is a function of the invented data and the visitor's own) is the same one.** What is different:

| | Adams [S45] | Ours |
|---|---|---|
| In place of what may not be seen | Nothing. The tool is missing, since a model "will observe that a document is missing and may report the gap, refuse the task, or fabricate a replacement" | An invented person, so nothing is missing |
| A tool that reads everybody's records | Is left out at every level below the top, or has to be split by hand | Stays as it is |
| Who says what is secret | A person labels sources and declares what each tool reads | Taken from the database, and by trying the site |
| Levels | A few, such as clearances; one run for each | Each customer is one; one run in all |
| Changes | An instance writes to its own level only; a shared live database "does not fit the model directly" | Tried on a copy, then made in the live database |
| Proof | A theorem, with five assumptions | A short argument for reading only |
| Measured | Nothing; an experiment is proposed | A trial on one small site |

So we may say: *the invented person is the default value that this paper says a language model will not accept as missing.* We may not say that running an assistant on a view without the secrets is our idea. Others refuse, limit or watch: a review of who may allow a tool call [S46], repairing agents before they are used [S47], a list of what may be told to whom [S48], and traps
among the tools that show that an agent was taken over [S49] (these four from their abstracts). [Securing the Agent](https://arxiv.org/abs/2605.05287) filters by labels that the application must supply. In three searches we found nobody who answers an assistant with invented people instead of refusing. A search cannot prove that there is none.

**Recommendation:** not in the present paper, which is full and has another question. It is the best candidate for the next one. That would need: a model of another maker and a larger one, attacks that others have written (AgentDojo), several tries each, a comparison with plain refusal, and a site that is not ours.

### 5c. Repair, with the proof (the second half built on 2026-12-31: `python -m adf.protect holes` and `retest`)

After an attack the judge knows which request depended on whose data. Out of that comes a test: the few requests that matter, the database with invented people, many other ways to ask for the same, and what honest visitors asked. It says of a repaired version whether the hole is closed and whether something else broke.
Goals, first contact and the reported run are in [SEM8_PLAN.md](SEM8_PLAN.md), related work in [LITERATURE_REVIEW_SEM8.md](LITERATURE_REVIEW_SEM8.md), section 8. Most useful was what it said about repairs that everybody took for right: two of the five model answers in Juice Shop break the search.

*Still an idea:* a language model proposes the change to the code, and the test sends it back until it holds. Repair by language models with a benchmark exists (BAC-BENCH). Whoever tries it has to watch for repairs that are written for the test.

### 5d. The site attacks itself, and its detector learns every night (built on 2026-12-31: `python -m adf.protect grow`, `serve --grow 24`)

The judge needs no attacker, only requests. So at night the system makes them itself, on copies with invented people, out of what honest visitors asked that day, and what gets something teaches the detector before anybody has come. It marks itself before it learns, remembers shapes of visits with nobody in them, forgets holes that have been closed, and keeps the old detector if the new one is no better.
Goals and runs are in [SEM8_PLAN.md](SEM8_PLAN.md), related work in [LITERATURE_REVIEW_SEM8.md](LITERATURE_REVIEW_SEM8.md), section 8.

*What it makes possible, built on 2026-12-31 as well:* everything `practise` finds is a hole that nobody has used yet. `holes --practise` makes a test of each, and `retest` says whether a repair holds. In Homebox, met last, it named seven, all real, three of them in published reports ([SEM8_PLAN.md](SEM8_PLAN.md)).
*And built on 2026-12-31 too:* **locks** (`python -m adf.protect lock`, `serve --only-locks`). Until somebody repairs the program, the proxy asks what the program forgets to ask: whose is it? Practice says where, a trial says whether it helps, and no copy is needed while the site serves. The question by itself is not new (BACGUARD, [LITERATURE_REVIEW_SEM8.md](LITERATURE_REVIEW_SEM8.md), S59).
*Also built, and being tried:* the step between, where a language model writes the repair (5c) and is sent back until the test holds. Then a site would find, prove and close its holes with a person only at the end, who says yes.

### Evidence from outside

| What | What it would show | State |
|---|---|---|
| BAC-BENCH: 46 real holes, each with an attack and a test of honest use that we did not write | That it works on holes and tests of others | **Done for its 20 memos cases** (`tools/bac_bench_eval.py`). Files are public, without a licence: use them, do not copy them into this repository. The sandboxes of the other applications lie on Google Drive |
| EClog ([doi:10.7910/DVN/Z834IK](https://doi.org/10.7910/DVN/Z834IK)): 35 million requests of a real shop in 183 days | False alarms of the detector on real people | Its terms have not been read; the host needs approval |
| BACGuard on VAmPI and Juice Shop | A comparison with the newest defence on the same applications | Whether its code is public has not been looked up |

## Not recommended

| Idea | Why not |
|---|---|
| Making the attacker's AI waste tokens | Done in 2026: tarpit against blocking, 210 runs |
| Injecting instructions into the attacker's AI | Done (Mantis, 2024), and stronger agents resist it |
| Counting objects per session | Sold as a product (Cloudflare API Shield) |

## A warning for the present paper

The tarpit preprint (*Cost Asymmetry and Dilution by Decoys*, Research Square, December 2026) **compares deception with
blocking**, which we list as our first claim. By its abstract it is one model and a tarpit, not a copy of the
application. The full text could not be opened from here. It must be read before we write "nobody compared this".
