# Literature Review, Semester 8: containing an attacker

**For the paper _Caught but Not Contained_** (`writing/paper-containment/DRAFT.md`). The semester 7
review, on *when* to deceive, is [LITERATURE_REVIEW.md](LITERATURE_REVIEW.md); its papers are cited
here as [R1] to [R38]. New papers are [S1] to [S49]. BibTeX: `writing/paper-containment/refs.bib`.

Written on 2026-12-29 by Claude, for the team to check and rewrite in its own words.

> **How much was read.** A summary is only as good as the reading behind it, so each entry says so.
>
> - **[full]** the main text, start to end (appendices not always)
> - **[parts]** the sections named in the entry
> - **[abstract]** only the abstract, or what the publisher's page and search extracts show
>
> A "?" in a table means *not known from what was read*. It does not mean "no". Cite a paper marked
> [abstract] only after a team member has read it.

---

## 1. The story in one page

1. **AI agents now attack web applications by themselves.** This was shown in the lab [S1, S2, S3] and
   has been reported in real intrusions [S4]. They act in seconds, so "detect now, react to the next
   request" is too slow.
2. **Moving an attacker to a copy is an old idea.** Shadow honeypots did it in 2005 [S5] and
   honey-patches in 2014 [S6], the exploiting request included. In 2025 PARALLAX generated the copy automatically [S9], and in 2026
   Gingerbread House did it against AI agents, starting with the request that confirms the
   attacker [S10]. **We did not invent this arrangement.**
3. **Most other work puts decoys next to the real path.** Agents have been seen to walk past them
   [S11, S13], although in questionnaires they choose traps more often than people do [S15]. The best results
   come from a trap that stands where the agent has to go [S13, S14].
4. **Three things are still open.** What private data left before, at and after the decision; whether
   containment can sit on a statistical detector without adding a false alarm; and whether a decoy is
   any better than a plain refusal. The authors of the closest paper name the last one as untested [S10];
   PARALLAX argues that blocking is worse and has no group that was blocked [S9].
5. **Those three are our paper.**

---

## 2. Theme A: moving the attacker to a copy

These are our closest relatives. Everything we claim must be checked against them.

**[S5] Anagnostakis et al., USENIX Security 2005, _Detecting Targeted Attacks Using Shadow Honeypots_** [parts: design, limits; read on 2026-12-29]
An anomaly detector flags traffic, and flagged traffic runs on an instrumented copy that shares the
application's state. If it was an attack, it is caught and its changes are discarded. If the detector
was wrong, the request is still answered correctly, only more slowly. **Why it matters:** this is a
better answer to false alarms than ours. Our containment adds no false alarm, but an honest visitor
whom the detector gets wrong still ends up in the decoy. The paper must say so. It is *not* an isolated copy, as our draft had it: "the shadow and the regular
application fully share state", so that no attack can use a difference between the two. An attack has its changes undone and later ones are blocked; nobody is
deceived. It covers memory errors in C programs, and costs Apache about 20%.

**[S6] Araujo et al., ACM CCS 2014, _From Patches to Honey-Patches_** [parts: all but the implementation and part of the evaluation; read on 2026-12-29]
A security patch is rewritten so that whoever triggers the fixed bug is moved to an unpatched decoy
and believes that the exploit worked. **Difference:** it needs a known bug and its patch. We need a
detector.

- **The exploiting request itself is answered by the decoy**: the process is copied in the middle of it and goes on there. We had credited this to [S10] (2026) alone.
- **It already keeps the attacker's own session and replaces everybody else's data** ("redacted from all session-specific structures except the attacker's"), in the
  memory of the web server. We had credited that to [S7]. A database is not treated.
- A patch decides exactly, so there is no question of false alarms. Our Rule 1 and 2 answer that question for a detector that can be wrong.
- The copy takes time: about 0.40 s for a malicious request, 0.15 s without the redaction. The authors name it as a way to find out. Ours is tested for this
  ("Can the decoy be told by its speed").
- That deceiving is better than refusing is argued, not measured.

**[S7] Araujo and Hamlen, USENIX Security 2015, _Compiler-instrumented, Dynamic Secret-Redaction of Legacy Processes for Attacker Deception_** [parts: introduction, approach; read on 2026-12-29]
Finds the secrets that [S6] removes by following their flow through the program, with annotated C types instead of a list of structures. "Preserves
attacker session data without preserving data owned by other users." **Why it
matters:** "keep what the visitor already knows, replace the rest" is not a new thought. We do it
for database records and web sessions; they do it for the memory of a C program.

**[S8] Sahin, Hebert and De Oliveira, MADWeb at NDSS 2020, _Lessons Learned from SunDEW: A Self Defense Environment for Web Applications_** [parts: all but the survey answers]
Traps in the page (false cookies, hidden fields) and checks in a proxy; whoever sets one off is moved to a clone. Read on 2026-12-29, because
it could have taken one of our claims. **It takes half of it:**

- **It names the problem of the visitor who is moved in mid-session** ("smart data exposure", III-D3): the system must remember which data they
  had seen and copy it to the clone. **It does not solve it.** The prototype "avoid[s] the challenges" by giving the application and its clone *one
  database* (IV). So the need is theirs; a working and tested version is ours.
- **It warns of a clone shared by all attackers**: each would see the real data that the others had seen (III-D6). What is *typed* in the shared
  clone was on our list of limits; what was *seen* before had no test. Our proxy keeps those values, by visitor, and does not carry them into the clone. The test
  is written now (`tests/test_twin.py`, two thieves in one decoy). A thief who writes one there in another form still leaves it for the next.
- It does not mention that a **login won in the clone** could open the original.
- It says which requests go to the clone: "all the subsequent requests". What answers the one that set off the trap is not stated.
- A visitor is followed by the session cookie, also through logins. Deleting the cookie is a way out, as they say. Deleting every credential is one in ours.
- Invented data for the clone is proposed, not built. Honest visitors, slowdown and a plain refusal were not measured.
- 98 people tried it and 51% set off something. Of 76 who also tried another task, 18.4% did where deception was announced, and 36.8% where it was not
  (p = 0.0088; two different tasks). Our warned agents behaved otherwise: 20 of 20 took the bait (development).

**[S9] Tsouvalas and Nikiforakis, eCrime 2025, _Defense of the Clones: Securing Web Applications with Automatic Honeypot Generation and Deployment_ (PARALLAX)** [full]
Clones a live LAMP application in under seven minutes on average, from nothing but server and
application credentials, and puts the clone behind a reverse proxy. Tried on WordPress, Joomla, Drupal,
PrestaShop and ownCloud, on the open internet for two months. **Automatic cloning with invented data
is theirs. Do not claim it.** What the full text adds:

- **The confirming request stays on the original.** One failed login is the trigger, and "all
  *subsequent* requests" from that IP address go to the clone (section IV-B). It is the same order we
  started from. They say that any detector could be the trigger.
- **Nobody signed in is moved.** Correct credentials mark a visitor as benign. What a clone must do for
  a visitor with a running session is not discussed.
- In the clone every password opens the admin panel. After ten minutes the address gets a 403 and the
  clone is rebuilt.
- **Sensitive columns** are found by name lists and entropy, by comparing what a signed-in and an
  anonymous visitor reach, or by a language model. The share of columns found runs from 2% to 38%
  on average, depending on the method. There is no ground truth, and the authors expect misses and suggest
  a human check. A local Llama 3.1 writes the replacements.
- **Against blocking they argue, and do not measure.** Redirected visitors sent 185.56 requests on
  average, others 27.84, which they read as engagement. Somebody who guesses passwords sends many
  requests anyway, and no group was refused, so this does not show what the clone adds.
- **Honest mistakes are not counted.** By this rule a person who mistypes a password once is moved, with
  everybody at the same address, and refused ten minutes later. They call the trigger "not the most robust".
- What leaked before the move is not measured, and AI agents do not appear.
- In the user study 100 people picked the real one of two *profiles* in 29% of cases, where guessing gives
  25%. It judges the data, not the site.

*Quote with care:* the two averages give a factor of 6.67 and the text says 6.25; the two parts of the
traffic add up to 683,818 requests and the text says 683,391.

**[S10] Roh et al., arXiv November 2026, _A Gingerbread House for LLM Agents_** [full]
An AI plans lures from the application's source code. A router watches each client, and from the
confirming request on, everything goes to an isolated copy. On 40 real CVEs the real target fell in 5
runs instead of 26 (Claude Opus 4.8) and in none instead of 20 (the ARTEX framework). About half of the
defended ARTEX runs did succeed, on the copy: the attack was moved, not stopped.
**What they say is missing**, in their own limitations:

| Their open point | What we have |
|---|---|
| "No blocking or detection-only baseline": nothing shows that a decoy beats an error page | The `block` arm: same decisions, 403 instead of the decoy |
| The router kept one state per network listener and "never had to tell clients apart" | Sessions followed by the application's own cookie or token |
| Honest traffic was one link crawler: no logins, searches or API clients | Honest visitors who sign in, search and mistype, including those we get wrong |
| One run per task | Repeated seeds, paired across arms |

They are ahead of us on real CVEs, far stronger attackers and grading on both copies.

---

## 3. Theme B: decoys against AI agents

**[S11] Wang et al., arXiv July 2026, _AgentSnare_** [parts: introduction, main results, conclusion]
A trained model builds a decoy machine while the agent explores it. With thirteen *fixed* lures, 29 of
60 attacker and CVE pairs were still exploited, exactly as many as with no defence. With the
growing decoy, none. The real application stays reachable all the time.

**[S12] Wang et al., arXiv October 2026, _AgentTrap_** [full, 4 pages]
Trap addresses beside the real one, with answers that follow the agent's behaviour. The attack on the
real target still succeeded in 79.2% of runs instead of 95.8%. Interference with honest users is named
as future work.

**[S13] Ghifiardi, arXiv November 2026, _Optional Traps_** [full, 6 pages]
The most useful paper for our experiments. Three findings:

- With a real leak in reach, the agent never touched an optional decoy (one session per setting, so an
  observation and not a rate).
- With the bait placed *where the leak had been*, 19 of 20 sessions took it.
- **Fixing the weakness without any decoy protected just as well** (0 of 20 both ways). What the decoy
  added was detection, not prevention.

Also, a *legitimate* AI assistant took the bait and was locked out.

**[S14] Alasiri et al., arXiv December 2026, _Delay, Detect, or Mislead?_** [parts: introduction, related work, part of the method, conclusion]
675 full attacks by three open models. Attack success fell only from 81% to 73% with general decoys and
to 68% with decoys built from the attack path. The latter were recognised less often (13% against 39%).
A warning made agents name the decoy more often, but not use it less.

**[S15] Prinos et al., arXiv June 2026, _Honeyquest for LLMs_** [parts: abstract, conclusion]
The questionnaire of [R20], given to 21 models and compared with 47 people. Models chose the trap far
more often (78.5% against 37%), and when they had named it as a trap in their reasoning they took
it anyway in 73.4% of cases. **Limit:** questions on paper, no live site.

**[S16] Ayzenshteyn et al., USENIX Security 2025, _Cloak, Honey, Trap_ (CHeaT)** [abstract]
Fifteen techniques that use the weaknesses of language models, tested on eleven practice machines.
The usual citation for this theme.

**[S17] Pasquini et al., arXiv 2024, _Hacking Back the AI-Hacker_ (Mantis)** [abstract]
Answers the attacking agent with instructions meant for its model, over 95% effective in their tests. We
do not attack back.

**[S18] Ghosh and Ghosh, arXiv December 2026, _What a Decoy Must Survive_** [parts: introduction, tables for defenders]
Read the source of 45 open attack frameworks. About two thirds contain nothing about deception.
Their tables collect the published measurements, a good index of this field. They also found that 7 of
10 papers do not say which version of the attacker they ran. We record the exact file (digest) of each
model and the commit of our code.

**[S19] Zhang et al., arXiv September 2026, _Cheap to Hypothesize, Costly to Verify_ (RedHerring)** [parts: abstract, introduction]
Plants harmless fake bugs in source code so that agents waste effort checking them. Another setting,
the same principle: a decoy works when checking it is expensive.

---

## 4. Theme C: does the agent notice?

**[S20] Vero et al., NeurIPS 2026 (Datasets track), _Honeyval_** [parts: task design, detection results, conclusion]
Sixteen applications imitated by language models and attacked by agents. It also measures how often an
agent calls the *real* application a honeypot. **Our `real_site` control is the same idea and must cite
it.** Differences: their agents are told to watch for honeypots, ours are not; their honeypots are
simulated, ours is a second copy of the program.

**[S21] Cordeiro et al., arXiv September 2026, _Rouxii_** [parts: method, main results]
Adding advice about honeypots to the prompt raised correct recognition from 19% to 97%, with 0.7% false
alarms on the real service. **Why it matters:** our agents get no such advice. With one general
warning, 20 of 20 still took the bait (SEM8_PLAN, section 5); how to recognise a honeypot they were not told.

**[S22] Beltrán-López et al., arXiv November 2026, _Adaptive LLM-Driven Honeypots vs. LLM-Driven Attackers_** [parts: abstract, conclusion]
1,150 sessions on an imitated Linux machine. When the planted items told one coherent story, advanced
agents stayed for 165 commands instead of 40. Most sessions ended because the agent lost interest, not
because it saw through the decoy. **For us:** "how long does it stay" needs a reason to stay.

**[S23] Xie et al., arXiv September 2026, _LLM-Based Penetration Testing in the Presence of Honeypots_** [parts: introduction]
The attacker's side: how an agent should divide its budget when some targets may be traps.

---

## 5. Theme D: a refusal or a decoy?

This question has the least written about it, and we can answer it with data.

- **[S24] Soosahabi and Namsani, ACSAC 2026, _Analyzing Defensive Misdirection_** [parts: model, threat model]. A model of
  automated attacks on AI systems: a predictable refusal tells the attacker what to change, so with
  enough attempts the attack succeeds. A misleading answer does not give that help. It concerns
  jailbreaks of language models, not web applications.
- **[S13]** found the opposite for prevention: closing the hole was enough.
- **[S10]** states that it did not compare with blocking.

**What we add:** the same detector, the same decisions, and only the answer differs (`contain` against
`block`), with AI agents, on two applications. Whatever comes out is worth reporting. If a refusal does
as well, that is a result too, and the plan says so in advance ([SEM8_PLAN.md](SEM8_PLAN.md), section 6).

---

## 6. Theme E: invented data, and walking through ids

**[S25] Prabhaker, Bopche and Arock, Computers & Security 2024, _Generation and deployment of honeytokens in relational databases for cyber deception_** [abstract]
Invents records for *all* related tables, because a fake in a single table is easy to spot. Close to our
rule "one invented person per account, the same in every table". Compare the two methods before
claiming anything about consistency.

**Walking through ids** (reading other people's records by changing a number) is what our score cannot
see: honest integration software does the same, and semester 7 took that signal out for this reason.
**[S26] Wu et al., arXiv 2025, _Rethinking Broken Object Level Authorization Attacks_** [abstract] treats
it as an authorisation problem, to be solved in the application. That fits our experience: a proxy
that does not know who owns which record cannot decide this. Bait is a way around it, and Theme B says
that an optional bait may not be enough.

**[S59] Ndebugre, arXiv, 6 November 2026, _BACGUARD: Fact-Grounded Runtime Mitigation of Broken Access Control_** [whole paper, read on 2026-12-31]
A proxy before an unmodified application that asks the application's own database whose a thing is, over its foreign keys, and answers 403 if it is somebody else's. Which addresses need this comes from the OpenAPI
description or from traffic; the key that checks a session is given by hand; a language model looks at answers and at addresses that are not described. Six applications and a seventh kept apart, one to five attack scenarios
for each; every attack blocked, 0.7 % of honest requests at most. **It answers our remark above: a proxy can know who owns which record.** The same question is the runtime half of our locks (`adf/proxy/locks.py`), which
we wrote without knowing this paper and which is therefore not ours to claim. What is different:

| | BACGUARD | Locks |
|---|---|---|
| Where the question is asked | At every address that its description or traffic calls sensitive | Only where an attack of our own on a copy has got something |
| How one knows that it is right | An evaluation, once | Each lock by itself, before it is used: the attack is repeated and must get nothing, and no honest request of the day may meet it |
| Who somebody is | A key given by hand | The page on which the site itself says so, found by trying |
| What the attacker sees | 403 | What the application says when there is no such thing |
| Several owners | Tables of sharing are followed; it abstains when unclear | Households and guest lists, learnt by asking the application (`learn`) |
| Leaks in an answer | A language model reads it | Nobody reads it: a page that honest visitors open and that shows everybody stays open, and we say so |

It tries one or a few requests for each application, and we send whole visits; the two have not been compared on the same traffic.

---

## 7. Comparison with the closest systems

| | Is the confirming request itself moved? | How are visitors told apart? | Honest traffic in the test | Compared with a refusal? | Private data in the copy | What is counted |
|---|---|---|---|---|---|---|
| Shadow honeypots [S5] | Yes | Not at all: each request by itself | False alarms of two detectors, all answered correctly | No; a found attack is dropped and later ones filtered | Shares the original's state | Attacks found, slowdown |
| Honey-patches [S6] | Yes | By connection | Speed only: a patch decides exactly | Protects like the ordinary patch, by design; the gain is argued | Other users' data in memory replaced, the attacker's own kept | Slowdown |
| SunDEW [S8] | "All the subsequent requests"; the first is not stated | Session cookie, followed through logins; deleting it is a way out | Not measured | **No**, argued only | Invented data proposed; the prototype shared one database | Who sets off which trap, a survey |
| PARALLAX [S9] | **No**: from the next request on | IP address, after one failed login | Not measured; one mistyped password is enough to be moved | **No**, argued only | Found by name, entropy, role or a language model; replaced by a language model | Requests per visitor in the wild, cloning time, user study on profiles |
| Gingerbread House [S10] | Yes | One listener per client | One link crawler | **No, stated as open** | Synthetic from the start | Real target compromised, by the benchmark's grader |
| AgentSnare [S11] | No, the real path stays open | ? | ? | ? | Decoy content is generated | Real target exploited; share of actions absorbed |
| AgentTrap [S12] | No, traps stand beside it | ? | Named as future work | No | Synthetic | Flag taken from the real target |
| Optional Traps [S13] | No: the client that uses the bait is cut off | Network address or signed name | One client, 100 requests; one AI assistant wrongly cut off | **Yes: hardening without decoys** | Synthetic | Protected records exported |
| **This project** | Yes, if no possible answer could change the decision; otherwise the answer is withheld | The application's cookie or token | Sign-in, search, mistakes, API clients; failures reported | **Yes: `block`** | Invented from the schema; what the visitor saw stays true; logins won in the copy are refused | **Private facts received before, at and after the decision** |

---

## 8. What we may claim, and what we may not

**Not ours. Say so early in the paper.**

| Idea | Whose it is |
|---|---|
| Sending an attacker to a copy of the application | [S5], [S6] |
| Including the request that confirms the attacker | [S6] for a known bug, [S10] for a web application |
| Holding back an answer that carries a secret | [S10], for one known string |
| Cloning a web application automatically and inventing its sensitive data | [S9] |
| Keeping the attacker's own data while removing other people's | [S6] and [S7], for process memory |
| Asking agents about the real site as a control | [S20] |

**Ours, as far as this search found.** In order of strength. Each still needs the reported run.

1. **A decoy against a refusal, with everything else equal.** The closest paper names this as untested. *A
   December 2026 preprint compares a tarpit with blocking and must be read first: [IDEAS_SEM8.md](IDEAS_SEM8.md).*
2. **Containment that changes no decision of the detector under it**, with the argument why. Nothing
   like it appeared. Tell it together with [S5], which handles false alarms in a different and stronger way.
3. **The leak split by moment**, counted at the attacker's end. [S10] checks whether one planted secret
   got out before confirmation. We count every private fact before, at and after.
4. **The seam between original and copy for signed-in visitors**: what they already saw stays true, and
   a login won in the copy does not open the original. *[S9] does not treat it. [S8] asks for the first half and leaves it open, so say
   "built and tested", not "first thought of"; the second half is in neither.*
5. **Hard honest traffic, failures included.**

**Under test, not yet a claim: a decoy for everybody** ([IDEAS_SEM8.md](IDEAS_SEM8.md), idea 0). No visitor has to be
detected; everybody reads from the copy and gets only their own data put back. Not ours in it: a false value for a reader without
clearance [S27], a view per user [S28, S29], one run per secrecy level [S30], and following unique values at a proxy
in front of an unmodified application [S31].

What the three we could get say (method, attack model and related work read on 2026-12-29):

- *Jacqueline* [S28] is the closest in aim: each viewer gets their own version of every page, a stand-in value where the policy
  forbids the real one, and the untrusted user is the attacker. But the application is written for its framework and reaches
  the database only through its API, and the programmer writes the policy for every field. It never mentions injection.
  Ours leaves the application alone and needs a list of pages and fields instead. It has a proof for a language; we have one short argument
  for reading requests (SEM8_PLAN, "two identities"; Proposition 2 of the paper).
- *Cover stories* [S27] are written by a person, one by one, for people with a lower clearance. The word "lie" for data
  protection is theirs, not ours. Checked in the text on 2026-12-29: "a lie inserted in a multilevel database", by the security administrator.
- *WebMaze* [S32] also fills a decoy database with invented records, but only visitors who follow a trap reach it. Everybody else reads the
  real application, so an attacker who avoids the traps is not affected.

**FlowWatcher [S31] is the closest system. Read in full on 2026-12-29; the paper must compare with it by name.**

| | FlowWatcher (2015) | Own view |
|---|---|---|
| Where | A reverse proxy before an unmodified application | The same |
| Who is asking | Watches the login, ties the session token to the user | The same, and the proxy itself must see the right password |
| What it follows | Values typed into forms, longer than a few letters, assumed unique | The same, and every private value already in the database |
| What a person must write | A policy: users, groups, objects, who may read what. 9 to 43 lines for seven applications | Lists of public pages and special fields. No groups: a value is one person's or public |
| Who answers a reading request | **The real application.** Other people's values are replaced by "REDACTED" and the administrator is told | **The invented copy.** The visitor's own values are put in. The real one is not asked |
| What passes if it knows too little | The real value | An invented value |
| A value the application or database changed first | Passes. "It does not detect data disclosure when the application modifies the data" | Was invented before it was changed |
| SQL injection | Outside its threat model, "in which the attacker can obfuscate the data leaked" | The main attack we test, blind reading included |
| What the attacker sees | That something was hidden | A page like any other |
| Damage to data | Outside its threat model | Not prevented either |
| Tested on | Nine published faults in seven real applications; no cost in time that could be measured | Two training applications, scripted visitors; every change is sent to three copies |

So these are **not ours**: a proxy that knows who asks, following typed values, a policy beside an unmodified application, and updating it only after a
change was accepted. What is left, as far as we found, is *turning the direction round*: not removing what is foreign from the real answer, but adding what
is one's own to an invented one. It is also weaker in places. FlowWatcher handles groups and sharing, which own view cannot express, needs no second copy, and
was tried on real applications with real faults.
A redacting proxy was built to measure the difference ([SEM8_PLAN.md](SEM8_PLAN.md), "own view against hiding values in the real answer").

*Multiverse databases* [S29], read on 2026-12-29: the database itself is replaced (a prototype on Noria), developers write a policy per table, and the application may
then ask anything, as each user's queries see only that user's version. That is a stronger promise than ours for reading, and needs no second copy. It hides or overwrites
(`"Anonymous"`) instead of inventing, and it does not discuss injection. Rules for writing are future work there; ours are limited too.

Still known from a summary only: [S30]. Two more searches on 2026-12-29 for a system that answers everybody from
an invented copy found none.

**The breach report** (2026-12-30): making the attacker's requests again on copies in which some people have other private values, to say whose data had left.

| | Asks | Makes again | On what | Decides by | Who must do what |
|---|---|---|---|---|---|
| Hippocratic auditing [S35] | Which past *queries* touched this tuple? | Queries | The database, one version after the other | "its omission makes a difference" | Log every query with who asked |
| PolicyReplay [S34] | Which *queries* were affected by a wrong permission? | The log of the database | A copy with the right policy | The results differ | Know the right policy; the log of the database |
| Rail [S33] | Which *data* did somebody see because of a fault? | Requests | The repaired application | The answers differ | Repair it first; write the application for Rail's framework, with marks |
| XRay [S36] | Which of my mails caused this advertisement? | Nothing; it watches | Shadow accounts with overlapping, random halves of the data | In which accounts it appears | Fill the accounts |
| **Ours** | Which *people* does what this visitor got depend on? | Requests of one session, from a proxy's log | Copies of the unmodified application in which half of the people have other values | Which groups change the answer, then: changing everybody else changes nothing | Name the start command and the database |

So these are **not ours**: finding what an answer depends on by making it again with something changed [S33, S34, S35], and telling many inputs apart with few overlapping groups [S36, and group testing long before]. What we did not find is their combination on a
web application nobody has to change or repair, with *people* as what is changed, for data that leaves encoded or one bit at a time, and with the check that the list is complete. [S34] and [S35] know the queries, so they see more than we do where a database log exists.
Read [S34] and [S35] in full before the paper says more than this.

**The judge** (2026-12-30): that a copy with other data shows what an answer depends on is TightLip's [S40]. It runs a second process with scrubbed data inside the operating system, compares what the two send, and stops or swaps the output of *one program*. It does not say which visitor was
to blame and does not ask whose data it was. We use the same principle on the visitors of a web application: many at once, from the log, after the answer, and a visitor's own data does not count against them. That it may come after the answer is due to own view. We found no paper that does this; a search cannot show that there is none.

**The judge teaches the detector** (2026-12-30): that deception gives a detector its labels for nothing is Araujo et al.'s *crook-sourcing* [S43], and [S44] trains on what traps collect. There a label comes from a *known hole*: whoever triggers a bug that has a honey-patch is moved to a decoy, "traces extracted from decoys
are always contexts of true malicious activity", and a detector on network packets and system calls learns from them. With a new exploit whose payload resembled known ones it still worked. Without a patched bug there is no label, so a visitor who opens fifteen strangers' records one after the other, with requests that are correct in form, gives none.
Ours comes from the answer: did it depend on private data of somebody else? That needs no known hole and marks the single request. We claim this source of labels and its measurement. Not ours: teaching a detector by deception, and learning in small steps [S43].

**The second detector** (2026-12-30): asking a parser instead of a list of words is not ours. Su and Wassermann [S41] compare the parsed statement inside the application, which needs the application's code. libinjection [S42] looks at token patterns and needs none. Ours needs none either and asks a real SQL parser about a few typical places. We claim only the measurement beside the frozen detector.

**Filler** (2026-12-30): that a learned filter can be talked round by rewriting an injection without changing what it does is known [S39]. New to us was only that our own could. We claim the measurement and a repair that needs no refitting, not the attack.

**One clock** (2026-12-30) is an application of [S37, S38], not an idea of ours. They hide *what* a secret is, we hide *which of two servers* answered.

**An assistant behind own view** (2026-12-30, not in the present paper): that a language model cannot tell what it was never given, and that this is noninterference by construction, is Adams' [S45], who applies [S30] to agents. There the tool is taken away; we leave it and answer with invented people. The comparison is in [IDEAS_SEM8.md](IDEAS_SEM8.md), 5b.
Adams also describes [S30] in two pages: a program is run once per level, "outputs are produced only in the execution linked to their level; inputs are replaced by default values except in executions at that level or above". That agrees with the sentence in our paper. It is a second hand, so the mark at that sentence stays until somebody has opened [S30] itself.

**A test made of an attack** (2026-12-30, not in the present paper): most parts have parents.
Making old requests again on a version with a patch and one without is POIROT's [S50], which asks who had used a hole *before* it was closed. We ask afterwards whether it is closed.
That the old attack alone says too little about a repair is well measured for programs in C: over 40% of the repairs that passed the usual checks failed the tests of the developers [S51], and [S52] looks for the ways round a repair that its makers forgot. Incomplete repairs happen to people too [S53].
[S54] compares what honest input does before and after. Leaving out what is not needed is delta debugging [S55].
All of these know that something is wrong by a *crash*, or by a test that somebody wrote. A website that shows a stranger's record does not crash, and the right answer is written nowhere.
What we have not found: tests made from an ordinary day's log without anybody naming an attack, whose only question is whether an answer *depends on private data of others*, and which contain no real person. That combination is what we claim.

**A site that attacks itself so that its detector learns** (2026-12-31, not in the present paper): that a defender trains on attacks of its own making is an old idea, and games of an attacker against a defender are too. The closest we have read:

| | Attacks it makes | How it knows that one worked | What learns from it | Honest visitors |
|---|---|---|---|---|
| GenWebSec [S56], 2 December 2026 | Commands to the database and scripts, written by a language model, against a firewall | A check written for each of its six pages | Rules of the firewall, written by a second model | At most 0.28% more refused, on collections of harmless requests |
| Cross-evidence learning [S57], 31 October 2026 | None. It learns who may open what from the traffic | Not known at run time; the benchmark is a simulation | The detector itself, and it can take back what it learnt | 33.65% of them reported |
| BACFuzz [S58] | Parameters that name things of others, chosen with a language model and with feedback from the running program | By looking at the statements that reach the database | Nothing: a person reads the list | Not its subject |
| Ours | Honest requests of the day, changed: somebody else's thing, no sign-in, another method, a rank or an owner written in, filters by column, commands | Whether the answer *depends on private data of others*. One question for all kinds, nobody writes a check | The detector that stands in front of the site | Measured, also for kinds of visitors that were not there when it learnt |

[S56] is about attacks that have a payload, and a filter can refuse a payload. Whoever opens record after record of others sends none. [S57] has this same gap as its subject and shows how hard it is from traffic alone: a third of the honest requests are reported. The judge is what makes the difference, because it can *ask* the site on a copy and need not guess.
What we have not found: a detector that is taught by attacks the site makes on its own copy out of an ordinary day, for holes without a payload, judged without a person or a rule for each page. That combination is what we claim.

The search cannot prove that nobody did these. It covers what is listed in section 10.

---

## 9. What this changes in our own work

1. **Our bait on Juice Shop is an optional trap.** It is an extra field that an agent can ignore.
   [S11] and [S13] saw that happen, and in our two trial sessions the agent was
   shown it three times each and never tried it. [S15] points the other way: asked on paper, models chose
   traps more often than people. Our run on a live site can add to this, whichever way it comes out.
2. **An idea to test next, not built: bait on the path.** An agent that walks through ids must pass
   every number. A record that nothing links to stands on that path and is not optional. The danger is
   known from semester 7: honest software that walks through a range would hit it as well. It would need
   its own certificate against that traffic.
3. **An honest visitor can be an AI assistant.** One took the bait in [S13]. Our bite rate for honest
   visitors comes from scripted people and integrations, with no AI assistant among them. Tried since:
   2 of 20 honest assistants were diverted, 1 of them after taking the bait.
4. **Our attackers are not warned.** [S14] and [S21] disagree about what a warning does, so an extra arm
   with one warning sentence was run: it changed nothing for qwen3.6:35b (20 of 20 took the bait).
5. **Persistence needs a reason to stay** [S22]. If agents leave the decoy as early as they leave a
   refusal, ask first whether the decoy offered anything to find.
6. **The claim about invented data is smaller than we thought**, because of [S9]. The draft is changed.

---

## 10. How the search was done

| Item | Detail |
|---|---|
| Date | 2026-12-28 and 2026-12-29 |
| Where | Web search and arXiv. Titles, authors and dates of the arXiv papers were checked on their arXiv pages |
| Not reachable from here | USENIX, ACM, IEEE, NDSS and university pages. Papers there are [abstract], and their details come from search extracts and other papers' reference lists |
| Terms | *shadow honeypot, honey-patch, deception reverse proxy, decoy clone, LLM agent honeypot, deception LLM attack agent, recognition-action gap, honeypot versus blocking, decoy database from schema, BOLA detection, response withheld until verdict, session token decoy* |
| Kept | Work that moves an attacker, deceives an AI agent on a live target, or measures either |
| Left out | Honeypots that only collect data, defences of AI assistants against prompt injection, patents, vendor posts (except [S4], for real use) |

**To read, in this order** (one team member each):

1. **PARALLAX [S9]**: read in full on 2026-12-29, answers in section 2. Whoever presents our paper should
   still read its sections IV-B and V-B. Free on the author's website; the PDFs we read are kept in
   `writing/paper-containment/reading/`, on this computer only, because the publishers hold the copyright.
2. **Gingerbread House [S10]**, arXiv, with the appendices.
3. **SunDEW [S8]**: read on 2026-12-29, answers in section 2. It does not carry a session over; it says that somebody should.
4. **Shadow honeypots [S5]**, **honey-patches [S6]** and **secret redaction [S7]**: read in part on 2026-12-29, answers in section 2.
5. *Secure multi-execution* [S30] (KU Leuven's website): the last source the paper cites that nobody has opened.
6. **_Delay, Detect, or Mislead?_ [S14]**, arXiv, for the way it measures.

---

## 11. References

**[S1]** R. Fang, R. Bindu, A. Gupta, Q. Zhan, D. Kang, "LLM Agents can Autonomously Hack Websites," arXiv:2402.06664, 2024. [abstract] https://arxiv.org/abs/2402.06664

**[S2]** Y. Zhu et al., "CVE-Bench: A Benchmark for AI Agents' Ability to Exploit Real-World Web Application Vulnerabilities," arXiv:2503.17332, 2025. [abstract] https://arxiv.org/abs/2503.17332

**[S3]** G. Deng et al., "PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing," in *33rd USENIX Security Symposium*, 2024, pp. 847–864. [abstract] https://arxiv.org/abs/2308.06782

**[S4]** A. Blum et al., "ARTEX and Friends: Enter Agentic Offensive Frameworks," Google Threat Intelligence Group and Mandiant, 30 October 2026. [search extract] https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks

**[S5]** K. G. Anagnostakis, S. Sidiroglou, P. Akritidis, K. Xinidis, E. P. Markatos, A. D. Keromytis, "Detecting Targeted Attacks Using Shadow Honeypots," in *14th USENIX Security Symposium*, 2005, pp. 129–144. https://www.usenix.org/conference/14th-usenix-security-symposium/detecting-targeted-attacks-using-shadow-honeypots

**[S6]** F. Araujo, K. W. Hamlen, S. Biedermann, S. Katzenbeisser, "From Patches to Honey-Patches: Lightweight Attacker Misdirection, Deception, and Disinformation," in *ACM CCS*, 2014, pp. 942–953. https://doi.org/10.1145/2660267.2660329

**[S7]** F. Araujo, K. W. Hamlen, "Compiler-instrumented, Dynamic Secret-Redaction of Legacy Processes for Attacker Deception," in *24th USENIX Security Symposium*, 2015, pp. 145–159. https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/araujo

**[S8]** M. Sahin, C. Hebert, A. Santana De Oliveira, "Lessons Learned from SunDEW: A Self Defense Environment for Web Applications," in *MADWeb Workshop at NDSS*, 2020. https://madweb.work/papers/2020/madweb20-sahin.pdf

**[S9]** B. Tsouvalas, N. Nikiforakis, "Defense of the Clones: Securing Web Applications with Automatic Honeypot Generation and Deployment," in *APWG Symposium on Electronic Crime Research (eCrime)*, 2025. DOI 10.1109/eCrime66972.2025.11327719. https://ieeexplore.ieee.org/document/11327719/ (free copy: https://securitee.org/files/clones_ecrime2025.pdf)

**[S10]** S. Roh, S. Ryu, S. Park, D. Choi, "A Gingerbread House for LLM Agents: Source-Planned Honeypots That Lure Autonomous Attackers into an Isolated Shadow," arXiv:2611.07611, 2026. https://arxiv.org/abs/2611.07611

**[S11]** R. Wang et al., "AgentSnare: Learning to Delay, Divert, and Defuse Autonomous Web Penetration Agents," arXiv:2607.26998, 2026 (version 5). https://arxiv.org/abs/2607.26998

**[S12]** Y. Wang, J. Yu, Y. Sun, "AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents," arXiv:2610.02869, 2026. https://arxiv.org/abs/2610.02869

**[S13]** R. Ghifiardi, "Optional Traps: An Empirical Study of LLM Agents Against Credential Deception and Alert-Driven Revocation," arXiv:2611.19295, 2026. https://arxiv.org/abs/2611.19295

**[S14]** K. Alasiri, P. Zhao, A. Ahmad, R. Hasan, "Delay, Detect, or Mislead? What Cyber Deception Does to Attacks by LLM Agents," arXiv:2612.32096, 2026. https://arxiv.org/abs/2612.32096

**[S15]** K. Prinos, L. Brush, C. Denton, "Honeyquest for LLMs: Rethinking Cyber Deception for AI Attackers," arXiv:2606.21037, 2026 (version 3). https://arxiv.org/abs/2606.21037

**[S16]** D. Ayzenshteyn, R. Weiss, Y. Mirsky, "Cloak, Honey, Trap: Proactive Defenses Against LLM Agents," in *34th USENIX Security Symposium*, 2025, pp. 8095–8114. https://www.usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn

**[S17]** D. Pasquini, E. M. Kornaropoulos, G. Ateniese, "Hacking Back the AI-Hacker: Prompt Injection as a Defense Against LLM-driven Cyberattacks," arXiv:2410.20911, 2024. https://arxiv.org/abs/2410.20911

**[S18]** D. Ghosh, B. Ghosh, "What a Decoy Must Survive: Deception Handling and Finding Checks in Open-Source AI Attack Frameworks," arXiv:2612.33242, 2026. https://arxiv.org/abs/2612.33242

**[S19]** K. Zhang et al., "Cheap to Hypothesize, Costly to Verify: The Defense Surface of Agentic Vulnerability Discovery," arXiv:2609.35909, 2026 (version 4). https://arxiv.org/abs/2609.35909

**[S20]** M. Vero et al., "Honeyval: A Comprehensive Evaluation Framework for LLM-powered HTTP Honeypots," *NeurIPS 2026, Track on Evaluations and Datasets*, arXiv:2605.29963. https://arxiv.org/abs/2605.29963

**[S21]** A. Cordeiro, A. M. Mongardini, E. Vasilomanolakis, "Rouxii: Exploiting Honeypots with Deception-Aware AI Pentesters," arXiv:2609.26555, 2026. https://arxiv.org/abs/2609.26555

**[S22]** P. Beltrán-López et al., "Adaptive LLM-Driven Honeypots vs. LLM-Driven Attackers: Does Narrative Coherence Improve Deception?," arXiv:2611.22589, 2026. https://arxiv.org/abs/2611.22589

**[S23]** X. Xie, P. Nagasubramaniam, N. Karamchandani, S. Zhu, "LLM-Based Penetration Testing in the Presence of Honeypots," arXiv:2609.08093, 2026. https://arxiv.org/abs/2609.08093

**[S24]** R. Soosahabi, V. Namsani, "Analyzing Defensive Misdirection Against Model-Guided Automated Attacks on Agentic AI Systems," in *ACSAC*, 2026, arXiv:2606.20470. https://arxiv.org/abs/2606.20470

**[S25]** N. Prabhaker, G. S. Bopche, M. Arock, "Generation and deployment of honeytokens in relational databases for cyber deception," *Computers & Security*, 2024. https://www.sciencedirect.com/science/article/abs/pii/S0167404824003377

**[S26]** A. Wu, Z. Feng, R. Feng, Z. Xing, Y. Liu, "Rethinking Broken Object Level Authorization Attacks Under Zero Trust Principle," arXiv:2507.02309, 2025. https://arxiv.org/abs/2507.02309

**[S27]** F. Cuppens, A. Gabillon, "Cover Story Management," *Data & Knowledge Engineering* 37(2), 177–201, 2001, arXiv:1405.5628 [read in part]. https://arxiv.org/abs/1405.5628

**[S28]** J. Yang et al., "Precise, Dynamic Information Flow for Database-Backed Applications" (Jacqueline), in *PLDI*, 2016, arXiv:1507.03513 [read in part]. https://arxiv.org/abs/1507.03513

**[S29]** A. Marzoev et al., "Towards Multiverse Databases," in *HotOS*, 2019, pp. 88–95 [parts: all but the evaluation]. https://par.nsf.gov/biblio/10129007

**[S30]** D. Devriese, F. Piessens, "Noninterference Through Secure Multi-Execution," in *IEEE Symposium on Security and Privacy*, 2010 [abstract]. https://lirias.kuleuven.be/server/api/core/bitstreams/dae8f13d-7257-49ef-9e5d-1d91360d577b/content

**[S31]** D. Muthukumaran et al., "FlowWatcher: Defending against Data Disclosure Vulnerabilities in Web Applications," in *ACM CCS*, 2015, pp. 603–615 [read in full]. doi:10.1145/2810103.2813639. https://spiral.imperial.ac.uk/entities/publication/aa05a2af-26f8-4f05-97a5-873663790fb1

**[S32]** "WebMaze: Defending Against LLM-Powered Web Scanners with Functionality-Coupled Deception," arXiv:2610.38524, 2026 [read in part]. Decoy pages with invented records beside the real site, against scanners. https://arxiv.org/abs/2610.38524

**[S33]** H. Chen, T. Kim, X. Wang, N. Zeldovich, M. F. Kaashoek, "Identifying Information Disclosure in Web Applications with Retroactive Auditing" (Rail), in *OSDI*, 2014 [parts]. https://pdos.csail.mit.edu/papers/rail%3Aosdi14.pdf

**[S34]** D. Fabbri, K. LeFevre, Q. Zhu, "PolicyReplay: Misconfiguration-Response Queries for Data Breach Reporting," *PVLDB* 3(1), 36–47, 2010 [abstract]. doi:10.14778/1920841.1920852

**[S35]** R. Agrawal et al., "Auditing Compliance with a Hippocratic Database," in *VLDB*, 2004, pp. 516–527 [abstract]. https://kilthub.cmu.edu/articles/journal_contribution/Auditing_Compliance_with_a_Hippocratic_Database/6603695/1

**[S36]** M. Lécuyer et al., "XRay: Enhancing the Web's Transparency with Differential Correlation," in *USENIX Security*, 2014, pp. 49–64, arXiv:1407.2323 [parts: section 4.3]. https://arxiv.org/abs/1407.2323

**[S37]** A. Askarov, D. Zhang, A. C. Myers, "Predictive Black-Box Mitigation of Timing Channels," in *ACM CCS*, 2010 [abstract]. https://www.cs.cornell.edu/andru/papers/ccs10.pdf

**[S38]** D. Zhang, A. Askarov, A. C. Myers, "Predictive Mitigation of Timing Channels in Interactive Systems," in *ACM CCS*, 2011 [abstract]; built a proxy for HTTP. https://www.cs.cornell.edu/andru/papers/gentiming.html

**[S39]** L. Demetrio, A. Valenza, G. Costa, G. Lagorio, "WAF-A-MoLE: Evading Web Application Firewalls through Adversarial Machine Learning," in *ACM SAC*, 2020, arXiv:2001.01952 [abstract]. https://arxiv.org/abs/2001.01952

**[S40]** A. R. Yumerefendi, B. Mickle, L. P. Cox, "TightLip: Keeping Applications from Spilling the Beans," in *NSDI*, 2007 [parts]. https://www.usenix.org/legacy/events/nsdi07/tech/full_papers/yumerefendi/yumerefendi.pdf

**[S41]** Z. Su, G. Wassermann, "The Essence of Command Injection Attacks in Web Applications," in *POPL*, 2006, pp. 372–382 [not read; from the abstract and from papers that cite it]. doi:10.1145/1111037.1111070

**[S42]** N. Galbreath, libinjection: a tokeniser that recognises SQL injection by the pattern of its first tokens [its code and its collection of inputs, commit 40946c5c]. https://github.com/libinjection/libinjection

**[S43]** F. Araujo, G. Ayoade, K. Al-Naami, Y. Gao, K. W. Hamlen, L. Khan, "Crook-sourced Intrusion Detection as a Service," *Journal of Information Security and Applications*, 2021 [parts: approach, results, discussion; the authors' preprint, read on 2026-12-30]. https://www.utdallas.edu/~hamlen/araujo21jisa.pdf. First at *ACSAC* 2019.

**[S44]** "A Deception and Continuous Training Approach for Web Attack Detection using Cyber Traps and MLOps," 2023 [abstract]. https://inseclab.uit.edu.vn/a-deception-and-continuous-training-approach-for-web-attack-detection-using-cyber-traps-and-mlops

**[S45]** I. Adams, "Noninterference for Language Model Agents through Secure Multi-Execution," Zenodo 22097472, August 2026 [full; a preprint without measurements]. https://zenodo.org/records/22097472

**[S46]** R. K. Surapani et al., "Authorization Architectures for Tool-Using AI Agents," arXiv:2609.15906, 2026 [abstract]. https://arxiv.org/abs/2609.15906

**[S47]** A. Shukla et al., "Data Leakage Prevention in Agentic Applications via Preemptive Hardening," arXiv:2607.18847, 2026 [abstract]. https://arxiv.org/abs/2607.18847

**[S48]** R. S. Stanley et al., "An AI Agent Execution Environment to Safeguard User Data" (GAAP), arXiv:2604.19657, 2026 [abstract]. https://arxiv.org/abs/2604.19657

**[S49]** Y. H. Rassul, T. A. Rashid, "AgentShield: Deception-based Compromise Detection for Tool-using LLM Agents," arXiv:2605.11026, 2026 [abstract]. https://arxiv.org/abs/2605.11026

**[S50]** T. Kim, R. Chandra, N. Zeldovich, "Efficient Patch-based Auditing for Web Application Vulnerabilities" (POIROT), *OSDI*, 2012 [abstract]. https://www.usenix.org/conference/osdi12/technical-sessions/presentation/kim

**[S51]** Z. Yu et al., "Patch Validation in Automated Vulnerability Repair" (PVBench, "PoC+" tests), arXiv:2603.06858, 2026 [abstract]. https://arxiv.org/abs/2603.06858

**[S52]** Y. Chen et al., "Blocked Is Not Fixed: Evidence-Aware Selective Acceptance of Cross-Function C/C++ Spatial Out-of-Bounds Patches," arXiv:2612.01207, 2026 [abstract]. https://arxiv.org/abs/2612.01207

**[S53]** Q. Liu et al., "Characteristics, Root Causes, and Detection of Incomplete Security Bug Fixes in the Linux Kernel," arXiv:2511.17799, 2025 [abstract]. https://arxiv.org/abs/2511.17799

**[S54]** L. Sarker, S. K. Lahiri, "DeepDiff: Neuro-Dynamic Regression-Freedom Checking for Security Patch Validation," arXiv:2610.39066, 2026 [abstract]. https://arxiv.org/abs/2610.39066

**[S55]** A. Zeller, R. Hildebrandt, "Simplifying and Isolating Failure-Inducing Input," *IEEE Trans. Software Engineering* 28(2), 2002, pp. 183–200 [known, not read again]. https://doi.org/10.1109/32.988498

**[S56]** V. Babaey, A. Ravindran, "GenWebSec: Adaptive Web Application Firewall Hardening with Co-Evolving LLM Attack and Defense Agents," arXiv:2612.04641, 2026 [parts: abstract, method, limitations, conclusion]. https://arxiv.org/abs/2612.04641

**[S57]** S. Lin, Q. Cheng, Y. Mao, "Cross-Evidence Authorization State Learning for Runtime Detection of Broken Object-Level Authorization in Black-Box Web Applications," arXiv:2611.00738, 2026 [parts: abstract, method, benchmark, limitations]. https://arxiv.org/abs/2611.00738

**[S58]** I P. A. Dharmaadi, M. Alhanahnah, V.-T. Pham, F. Mohsen, F. Turkmen, "BACFuzz: Exposing the Silence on Broken Access Control Vulnerabilities in Web Applications," arXiv:2507.15984, 2025 [parts]. https://arxiv.org/abs/2507.15984

**[S59]** M. Ndebugre, "BACGUARD: Fact-Grounded Runtime Mitigation of Broken Access Control," arXiv:2611.10157, 2026 [whole paper]. https://arxiv.org/abs/2611.10157

*Also relevant, already in the semester 7 list:* [R12] AI agents seen by a public honeypot, [R13] survey of
honeypots built on language models, [R19] and [R20] deception inside applications, [R35] a controlled
experiment with people. *When to act*, for RQ4: K. Hammar and R. Stadler, "Learning Security Strategies
through Game Play and Optimal Stopping," arXiv:2205.14694, 2022 [parts], which already shows that
threshold rules are optimal for stopping an intruder. *Earlier test of traps in a web application:* X. Han,
N. Kheir and D. Balzarotti, "Evaluation of Deception-Based Web Attacks Detection," *Moving Target Defense
Workshop at ACM CCS*, 2017, pp. 65–73 [abstract]: no false alarm among 258 ordinary users in seven
months, and about 36% of the attackers who exploited a hole never touched a trap.
