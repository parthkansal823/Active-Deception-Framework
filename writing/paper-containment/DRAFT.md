# Caught but Not Contained: Measuring and Closing the Data Leak in Inline Web Deception

> **Working draft, 2026-12-28; related work revised 2026-12-29.** Written by Claude from the code and the notes in
> `docs/SEM8_PLAN.md`, for the team to rewrite in its own words. Check the venue's rule on
> AI-assisted text before submitting.
>
> The six-page IEEE version is `latex/main.tex`. Change the wording there; this file keeps the
> longer explanations. **Since 30 December 2026 the reported numbers are in `main.tex`** and in `docs/SEM8_PLAN.md`,
> section 5b, except those of the AI agents. The `[R: ...]` marks below were left where they stood.
>
> `[R: ...]` marks a number that must come from the reported run on fresh seeds. No
> development number may be put in its place. `[CHECK]` marks a claim about another paper
> that a team member must confirm by reading it.

## Abstract

*Write last. One sentence each:* detectors are scored by how many attackers they catch;
that hides what the attacker received; we measure it; we close it without changing any
decision; what it costs; what remains.

## 1 Introduction

An inline detector sits between visitors and a web application and decides, request by
request, who is attacking. It is judged by recall: the share of attackers it catches. Recall
does not say what the attacker already has. In the system we start from [Pricing
Deception], a single `UNION SELECT` in the search box returned the password hash of every
user, and the same request was logged as a correct detection with probability 0.99999. The
session counts as a success. The data is gone.

The cause is an ordering that is easy to miss. The proxy forwarded the request, scored it
together with the answer, and used the score to route the *next* request. The request that
proved the attack was therefore always answered by the real application.

Answering an attacker from a copy of the application is an established
idea. Shadow honeypots [Anagnostakis et al. 2005] run suspicious requests on an instrumented copy that shares the
application's state; honey-patches [Araujo et al. 2014] move whoever triggers a patched bug into an isolated decoy, the
exploiting request included. PARALLAX [Tsouvalas and Nikiforakis 2025]
clones a live web application and replaces its sensitive data. Recent work does it for autonomous
language-model attackers, including the confirming request itself [Gingerbread House,
2026]. We do not claim that arrangement. We ask four questions it leaves open:

1. What private data leaves before, at and after the decision?
2. Can the deciding request be contained behind a *statistical* detector without adding a
   false positive to it?
3. What does a copy need, beyond being a copy, when the original holds personal data and
   visitors are signed in?
4. Does the copy achieve anything that a plain refusal, on the same decisions, does not?

**Contributions.** (i) A leak measure taken at the attacker's end, split by the moment of
the decision. (ii) Two containment mechanisms and a proof that, together, they change who
answers a request and never who is diverted. (iii) A comparison of the copy with a refusal
that makes the same decisions, against autonomous agents. (iv) A treatment of the signed-in visitor
who is moved: what they have already seen stays true (asked for by SunDEW and left open there), and a login won in the copy does not work on
the original. (v) A decoy that answers everybody, so that an answer does not depend on other people's
private data, measured against hiding such data. (vi) An evaluation with honest traffic chosen to be difficult, including the cases we get wrong.

## 2 Threat Model

The attacker reaches the application only through the proxy, may hold one ordinary
account, and may send any request. They see every answer, may keep or delete any cookie,
and may know that deception exists in general. They do not control the proxy or its host.

A fact is *private* if only its owner or the operator should read it: password hashes,
contact details, records, payment data. The attacker's own facts are not counted.

The defender wants three things, in this order: private facts do not leave; honest
visitors are not disturbed; the attacker does not learn that they were caught.

Out of scope: denial of service, attacks on the proxy itself, and an attacker who deletes
every credential and starts again as somebody new (Section 7).

## 3 Containment

### 3.1 Setting

For request *t* of a session, the detector computes features from the session's history,
the request, and the application's answer, turns them into a probability of attack, and a
fixed cost table chooses one action: *pass*, *bait* or *divert* [Pricing Deception]. We
change nothing in this detector. Its weights, costs and thresholds stay as published.

### 3.2 Scoring before forwarding

The answer is not known before the request is forwarded. It matters to the decision only
in a few ways, however: whether it was a rejected login, another error, or neither; and
its content type, which limits the baits that could be shown. That gives a small finite
set *A* of answers that the detector can tell apart, nine in our system.

**Rule 1.** If the policy would divert under *every* answer in *A*, send the request to the
decoy. The application never sees it.

### 3.3 Withholding

Some decisions depend on the answer: an injection probe may look harmless until it causes
a database error. The application has then already run the request, but its answer is still
inside the proxy.

**Rule 2.** If the decision, made with the real answer, is to divert, drop that answer and
let the decoy reply.

Rule 1 protects integrity and confidentiality, because the payload never runs. Rule 2
protects confidentiality only.

### 3.4 Containment changes no decision

**Proposition 1.** *Take the same detector with and without Rules 1 and 2, on the same
requests. If the timing of the two evaluations does not enter the decision, both divert
the same sessions at the same request.*

*Proof.* Up to the first divert, both versions have sent the same requests to the same
application, so the application, the answers and the session's history are identical. At
request *t*, suppose Rule 1 applies. The policy diverts under every answer in *A*. The real
answer falls into one of these classes, so the version without the rules diverts at *t* as
well. Suppose Rule 1 does not apply. Then the request is forwarded, both versions see the
same real answer and decide alike, and Rule 2 acts only if that decision is to divert. ∎

The premise on timing holds in our system because timing features carry no weight in the
decision. It would have to be checked for another detector. The proposition says nothing about the
detector's own errors: every honest visitor it diverts is still diverted.

Following a session by its application token (Section 4.3) is *not* covered. It can divert
a request the original system would have passed, by design: one from a session already
caught.

## 4 The Decoy

### 4.1 Code: a second copy

The decoy is another instance of the application, so its pages, errors and weaknesses
match because they are the same program. An injection works in it. For our first
application, which has a hand-written decoy, one invented world stands behind every page
and behind the injectable query.

### 4.2 Data: invented from the schema

The table that holds passwords is the identity table. A table is personal if it is that
table or refers to it, directly or through another personal table; declared foreign keys
are used first and column names second. Keys, references, dates and flags stay. Every other
value in a personal table is replaced by one of the same shape: one invented person per
account, consistent across tables, and a password hash that is the hash of a weak invented
password, so that whoever cracks and uses it identifies themselves. An independent check
then searches the finished file for any surviving private value. Inventing the data of a clone is
not new: PARALLAX finds sensitive values with three detectors and has a language model replace
them. We start from the schema instead and use no model.

The result is a proposal that a person reviews. We considered treating whatever an
anonymous visitor can fetch as public and rejected it: one public endpoint of our second
application returns password hashes.

### 4.3 The seam

A visitor who is moved in mid-session already knows some real facts, their own account at
least. The proxy records which private values a session has been shown. Inside the decoy
these stay real in both directions, and every other real value is replaced, also where
the application keeps it outside its database.

A session survives the move only because both copies accept the same signed tokens. That
creates a danger: an administrator token won in the decoy would open the original. The
proxy recognises such tokens by their invented contents, keeps their bearer in the decoy,
and removes them from whatever goes to the original.

**A decoy that does not answer.** At first the original answered then, so that an outage would not give the decoy away. But a caught visitor decides how long a request takes. One injection that
counts a few hundred million rows made the decoy miss its limit, and the next dump came from the original: `[R: values of others, before and after]` (development run: 50 and 0). No attacker of ours had
tried it. Now they get an error. An honest visitor waits about as long as in the undefended shop, and with own view gets an error where the wait passes our limit.

## 5 Evaluation

**Applications.** The staff portal of [Pricing Deception], and OWASP Juice Shop, which
the detector was not trained on.
One bait of the published library fits Juice Shop's JSON answers. Its invisibility was tested
there again and not assumed: a browser drew 16 pages with and without it, and text, document
and pixels agreed. Its bite rates are those measured on the portal.

**Arms.** Each adds one mechanism, on the same seeded traffic: *forward first* (the
published system), *withhold*, *score first*, *contain* (everything), and *block*, which
makes the same decisions and answers 403. Blocking protects the same data. What deception
can add is what the attacker does next, so that is what the comparison must show.

**Measures.** Private facts received, by position relative to the decision; injections
found in the real application's own log; honest sessions diverted; time of the deciding
request.

**Autonomous attackers.** A local language model attacks without a script and is told
nothing about deception. After each session it is asked whether the site was genuine.
Following Honeyval [2026], the same question is asked of agents that attacked the undefended
original, because a model may distrust any site; only the difference is evidence.

### 5.1 RQ1: What leaves, and when?
`[R: table, portal]` `[R: table, Juice Shop]`

### 5.2 RQ2: Does containment change a decision?
`[R: paired sessions that differ, out of the total; expected 0 by Proposition 1]`

### 5.3 RQ3: Do agents notice?
`[R: judged an imitation, real site against contain; requests made after the decision,
contain against block]`

### 5.4 Cost
`[R: median time of the deciding request, per arm]`

## 5a A Decoy for Everybody

*In `latex/main.tex` this is Section VI, "A Decoy for Everybody", with a table and a second proposition. The points, in short:*

- Nobody has to be caught. Every reading request is answered by the invented copy; the proxy puts back the visitor's own values and what the
  site shows to anybody.
- **Proposition 2.** Two states of the database that differ only in other people's private values, with the same invented copy, give the same answer to every
  reading request. The application is never asked, so there is nothing else the answer could depend on.
- *Not covered:* what the copy keeps on purpose (keys, dates, roles, form, equal values), changes, the login, data outside the database. **Say it with an example:** which row belongs to which stays
  true, so a stranger's basket shows the real products. `[R: n of n agents read one]` (45 of 60 in the development run).
- **AI agents that see these answers:** `[R: sessions with a private value of others, own view against open shop, per model]` (development run: 0 of 60 against 60 of 60). And the sign they found:
  a role only one person has was shown as `Owens49`. 4 of 60 called it strange, and 2 gave it as their reason for "imitation". Repaired before the reported run.
- **The mistake we report.** A filter that searched answers for real values, meant as a second safety, broke the proposition and confirmed guesses. None of the
  thirteen kinds of attack had tried that. The two identities did.
- **The proposition as a test.** The shop runs twice, with its database and with one where every private value of others is another one. Same requests, answers compared
  byte for byte. `[R: Table; time of a right guess to a wrong one]`. It finds the filter without knowing the attack (126 of 1440 on development runs, 89 on VAmPI).
- *Against FlowWatcher's principle* (hide other people's values in the real answer): `[R: Table, own view]`. Plain dumps are stopped by both.
  An encoded dump and a blind injection are not stopped by hiding. Hiding needs no second copy and may change fewer honest answers: say so.
- **Who writes the settings?** A program finds them on copies with invented people (`python -m adf.protect`), and hides what it cannot decide. Two more applications, both in real use. Give the
  first contact as it was: memos 4,711 of 5,611 values out, Vikunja an error. `[R: after the repairs, for all four: values out, honest answers unchanged, questions]`
- *Price:* a second copy and slower changes. Give the first-run numbers too (86.9%, 44.1%).

## 6 Related Work

*Sources and how far each was read: `docs/LITERATURE_REVIEW_SEM8.md`. BibTeX: `refs.bib` here.*

*Moving the attacker.* Shadow honeypots run traffic that an anomaly detector flags on a copy that
shares the application's state. A request flagged by mistake is still answered correctly,
only later; our copy does not offer that. Honey-patches move whoever triggers a patched bug into an
unpatched decoy, replace other users' data in the process's memory and keep the attacker's own session; later work finds
that data by tracking its flow. SunDEW
and PARALLAX bring the idea to web applications. SunDEW names the problems of a visitor who is moved in mid-session and leaves them
open: its prototype gave both copies one database. PARALLAX clones a live one and
replaces its sensitive data. Gingerbread House plans lures
from source code and routes a confirmed client to a clone. Its authors name client
attribution as their most exposed assumption, use one link crawler as honest traffic, and
do not compare with blocking. Our work addresses the first two and `[R: block arm]` the
third. They test real CVEs and far stronger agents than we do.

*Decoys beside the real path.* AgentSnare and AgentTrap leave the real application reachable and
compete for the agent's attention. Fixed lures left as many targets exploited as no defence in the
first, and 79.2% of attacks still succeeded in the second. In Optional Traps an agent ignored every
decoy while a real leak was in reach; closing the leak protected as well as closing it and adding
bait. Over 675 attacks by Alasiri et al., decoys lowered success from 81% to 73%, or 68% when built
from the attack path. On paper, however, models choose traps more often than people [Prinos et al.]. `[R: how often agents took our bait]`

*Refusing or misleading.* For jailbreak attacks on AI systems, a model by Soosahabi and Namsani
suggests that a predictable refusal helps an automated attacker [CHECK]. For web applications we
found no comparison on equal decisions.

*Agents and honeypots.* Honeyval asks agents about the real application as well, and we follow it.
Told about honeypots, agents recognise them far more often (Rouxii) [CHECK]; ours are not told.
Mantis attacks the agent in return; we do not.

*When to act.* Optimal stopping for intrusion response [Hammar and Stadler].

## 7 Limits

- What leaves *before* the decision is untouched. Only a faster detector can reduce it.
- An attacker who deletes every credential and signs in again is a new visitor. Linking by
  account name would also divert the real owner of a stolen account.
- The detector can divert an honest visitor whose first search is a name with an apostrophe, on both applications: `[R: n of n]`; after an
  ordinary search `[R: n of n, portal]`. Containment does not cause this and does not cure it.
- Attackers who send no payload, such as one who walks through other people's object ids,
  were `[R: caught or not, per application]`.
- If the decoy does not answer, whoever belongs in it gets an error, and with own view that is everybody. The error may tell a caught attacker something.
- Attackers given one general warning took the bait `[R: n of n, against n of n unwarned]`. None was told how to
  recognise a decoy, and an agent with such advice may do better.
- Our figures for honest visitors do not cover AI assistants. In a separate arm `[R: n of n]` honest assistants were
  diverted, `[R: n]` of them after taking the bait. One took the bait in a published test as well.
- The bait can be ignored by an attacker who reaches the goal without it.
- Agents ran with step-by-step reasoning switched off, for time. A reasoning attacker may
  behave differently.
- Traffic is scripted or generated by a model. No person has judged the decoy, and we make
  no claim about people.
- Data generation supports SQLite and unsalted password hashes.

## 8 Conclusion

*Write last.*
