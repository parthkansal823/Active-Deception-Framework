# CHAPTER 1

# INTRODUCTION

> **Chapter Overview**
>
> This chapter explains why the project was undertaken. It identifies the client as a class of organisation, one that runs a custom web application whose authorisation logic it cannot fully verify and that must keep serving its legitimate users while under attack, and shows from current industry evidence why that need is pressing. It then narrows the need to a single problem: a defence that can only allow or block must act on whatever evidence a request happens to carry, and in the uncertain middle neither action is defensible. The chapter closes by dividing the work into tasks, showing how the work was shared within the team and over time, and outlining the rest of the report.
>
> **Key points**
>
> - Broken access control is the most common web application risk: OWASP found some form of it in 94 % of the applications it tested [54], and such attacks use requests that are syntactically identical to legitimate ones.
> - A two-action defence fails in both directions: blocking early on weak evidence harms honest users, and waiting for strong evidence lets valid-syntax attacks through.
> - The project asks whether a defence can *gather* evidence while its decision is still open, by placing an invisible probe that only an attacker would act on.
> - The work divides into eight tasks, each with an exit condition that had to be met before the next began.

## 1.1 Identification of the Client and the Need

This project was not commissioned by an outside organisation, so its client is
identified as a class rather than as a name: **an organisation that runs a custom web
application whose authorisation logic it cannot fully verify, and that must keep the
application available to its legitimate users while it is being attacked.** Internal
staff portals, student and patient record systems and line-of-business dashboards are
typical examples, and the target application built for this project, a staff portal
for a fictitious organisation called Northbridge with a sign-in step, a one-time
password, a notice search and pages of profiles and records addressed by number,
is a deliberately small member of that class (Section 3.1.2).

Four groups of people have a stake in how such an application is defended, and each
needs something different from the defence.

**Table 1: Stakeholders, their needs and how this project addresses them**

| Stakeholder | What they need | What fails them today | How this framework responds | Evaluated in |
|---|---|---|---|---|
| Application owner | Attacks detected without the site being taken down or slowed | Blocking rules that are evaded, or that block customers | A reverse proxy that serves every request and fails open (Section 3.8.11) | Section 4.2, Section 4.3 |
| Legitimate users | Never to be blocked or diverted for behaving unusually | Thresholds that act early on weak evidence | Diversion only past a derived edge; probes they cannot see | Section 4.3.6, Section 4.1.2 |
| Security analysts | Alerts they can trust and evidence they can audit | Base-rate-dominated false alarms [6] | Belief-based decisions, a hash-chained decision log | Section 3.3.5, Section 4.3 |
| Developers | No change to application code they may not control | Deception tools that require code changes | Deception added in the proxy, not in the application [41] | Section 3.8 |

The need that unites them can be stated as one requirement: **detect attacks that look
like ordinary traffic early enough to matter, without harming legitimate users, without
changing the application, and with evidence that can be checked afterwards.** The rest of
this chapter explains why no existing defence meets that requirement, and the rest of
the report builds and measures one that does.

## 1.2 Relevant Contemporary Issues

Five current developments make the requirement above pressing rather than academic.

### 1.2.1 Broken access control is the most common web application risk

In the 2021 edition of the OWASP Top Ten, broken access control moved up from fifth
place to first. OWASP reports that 94 % of the applications it tested showed some form
of broken access control, with an average incidence rate of 3.81 %, and that the
category had the most occurrences in the contributed dataset, over 318,000, across 34
mapped weaknesses (CWEs) [54]. Among the failures it lists is "permitting viewing or
editing someone else's account, by providing its unique identifier (insecure direct
object references)", and its example attack is an attacker who simply changes an
account-number parameter in the browser [54]. For APIs the picture is the same: the
OWASP API Security Top 10 places broken object level authorisation first in its 2023
edition [55], and a 2024 study of database-backed applications found 193 such
vulnerabilities in 25 applications, 178 of them previously unreported [33]. These are
exactly the attacks a signature cannot see, because the malicious request is
syntactically identical to a legitimate one; this project's own signature baseline
detects none of the user-interface IDOR sessions in its evaluation (Section 4.3.5).

### 1.2.2 Web application firewalls are routinely evaded

Research on firewall evasion has moved from hand-crafted tricks to automated search.
Machine-learning-driven evolutionary testing finds SQL-injection payloads that bypass
ModSecurity and a production firewall [4]; mutation operators that preserve a
payload's meaning bypass every machine-learning firewall they were tested against
[16]; and reinforcement learning finds bypassing payloads faster than earlier methods
[3]. On this project's traffic the industry-standard OWASP ModSecurity Core Rule Set [56]
reaches an attack recall of 0.353 at its default paranoia level, and reaches 1.000 only
at a setting that blocks 30 % of legitimate sessions (Section 4.3.4).

### 1.2.3 Attackers are becoming autonomous

Language-model agents can now attack web applications without human guidance: Fang et
al. show agents performing blind database-schema extraction and SQL injection without
being told the vulnerability in advance [22], and a public SSH honeypot designed to
recognise such agents recorded 8,130,731 hacking attempts and identified 8 potential AI
agents in about three months [65]. An autonomous attacker reads every response it
receives, which is precisely the behaviour a response-side probe is designed to
exploit; Section 4.3.9 measures how three local models behave against the probe.

### 1.2.4 Deception is moving into the application

Deception research has moved from separate honeypot machines into applications
themselves. A 2024 review catalogues nineteen ways of adding deception to an
application without access to its source code [41], and a 2025 Kubernetes operator
automates their deployment, rotation and removal, while stating that it still "lacks
the means to write conditional and stateful deception policies, such as activating
deception objects only for unauthenticated users or after detecting anomalous behavior
patterns" [43]. Language-model honeypots are being evaluated against AI attackers
[84]. The open question this report answers, *when* to deploy deception and for whom,
is therefore a current one.

### 1.2.5 Machine-learning security results are hard to trust

A study of 30 papers from top security venues found that every one of them suffered
from at least three of ten common methodological pitfalls, with sampling bias present
at least partly in 90 % of them and data snooping in 73 % [5]. A detection result is
only as credible as the evaluation behind it. This is why the evaluation in this report
freezes its model before seeing test data, reports a causal effect rather than only a
comparison, replays a real third-party ruleset, and documents the measurement errors it
found in itself (Table 10, Section 5.2).

## 1.3 Problem Identification

The issues above converge on one problem. Section 1.3.1 defines it precisely, and
Section 1.3.2 locates the point at which existing work stops.

### 1.3.1 Problem Definition

Almost every organisation now delivers its core services over the web. Banking,
healthcare records, student information systems, internal dashboards and customer
portals are all reachable over HTTP, and the application in front of that data is
frequently the only thing standing between a stranger and the records it holds.
Protecting that application is therefore not a peripheral concern; it is the
security boundary itself.

The standard control placed in front of a web application is a **Web Application
Firewall (WAF)**. A WAF inspects each incoming request, compares it against a body
of rules, and makes a decision. That decision is binary: the request is allowed
through to the application, or it is blocked. Modern learned detectors replace the
hand-written rules with a statistical model, but the shape of the decision does not
change. The system watches evidence accumulate and eventually commits to one of two
outcomes.

This binary structure creates a dilemma that cannot be resolved by improving the
classifier, because it is a property of the *action set* rather than of the
*evidence*. Consider what the defender faces at the moment a request arrives:

1. **Acting early on weak evidence.** If the system blocks whenever suspicion
   crosses a low threshold, it will interrupt legitimate users. A customer searching
   for a colleague named *O'Connell* sends an apostrophe in a query parameter, which
   is indistinguishable, at the level of a single request, from the opening move of
   an SQL injection. A staff member who has forgotten their password produces a run
   of failed logins that looks like a credential-stuffing attempt. A nightly
   reporting integration walks record identifiers in ascending order, which is
   exactly the access pattern of an object-reference sweep. Blocking these users
   damages the business more reliably than the attack would have.

2. **Acting late on strong evidence.** If the system waits until suspicion is
   overwhelming, it will be right when it finally acts, but by then the attacker
   has had many requests in which to succeed. An object-reference attack does not
   need a hundred requests; it needs the handful required to walk from record 1041
   to record 1042. Waiting for certainty means waiting past the point at which the
   damage is done.

Between those two failures lies a wide region in which the defender is *genuinely
uncertain*, and it is precisely in that region that a two-action system has nothing
useful to do. It must choose one of two bad options, and its only tuning knob, the
threshold, merely selects which of the two errors it prefers to make.

The problem is sharpest for attacks that are **valid syntax**. The canonical example
is the **Insecure Direct Object Reference (IDOR)**, in which an attacker changes an
identifier in a URL, `/records/1041` becomes `/records/1042`, and reads another
user's data. There is nothing malformed to match. There is no injection payload, no
suspicious character class, no signature. The request is exactly the request a
legitimate user would send if that record were theirs. A signature firewall is blind
to it by construction, and a learned detector must infer hostility from the *pattern
of access* rather than from the content of any single request, which takes time it
may not have.

A second structural weakness follows from the same binary design. Because a WAF must
commit, its verdict is a **terminal event**. Once a session is blocked, the defender
learns nothing further about it: the attacker simply changes address and returns. The
defence has spent its only move and gained no intelligence. Deception technologies,
honeypots and honeynets, do collect intelligence, but they are conventionally
deployed as *separate destinations*, and a session only reaches them once it has
already been judged hostile. Deception, in current practice, is something that
happens **after** the decision, not something that helps to **make** it.

Stated compactly, the problem this project addresses is:

> A web-attack detector is forced to commit to allowing or blocking a session using
> only the evidence that arrives on its own. In the region where the detector is
> genuinely uncertain, which is exactly where valid-syntax attacks such as IDOR
> live, neither action is defensible, and the detector has no mechanism by which it
> could *acquire* the evidence that would let it decide correctly.

An adequate solution must therefore satisfy several conditions simultaneously,
and it is the *simultaneity* that makes the problem hard:

1. It must give the detector a **third action** that neither allows nor blocks, so
   that uncertainty has a response other than a coin flip.
2. That third action must be **invisible to legitimate users**, since a defence that
   is felt by honest traffic has replaced one cost with another.
3. It must be **inert**. It can never grant real access, change application state,
   or produce behaviour a user could trip over.
4. The decision to use it must be **principled rather than tuned**, because a
   hand-set threshold in the middle of a two-action system is simply a third
   arbitrary number, and a reviewer is right to distrust it.
5. Its effect must be **measurable causally**, not merely correlated with better
   outcomes, since a system that improves for reasons its designers cannot identify
   has not been evaluated.
6. Everything it records must be **tamper-evident**, so that the audit trail retains
   value even when an attacker obtains privileges.

### 1.3.2 Problem Overview

The gap identified above is narrow but consequential, and it is worth being precise
about where existing work stops.

**Signature firewalls** encode known-bad patterns. They are fast, explainable and
widely deployed, and they perform well against textbook payloads. They fail in two
predictable ways: obfuscation, where the same injection is split across inline
comments, case-mixed, or URL-encoded twice until the canonical pattern no longer
matches; and valid-syntax attacks, where there is no pattern to match at all. This
project measured both failures directly. A signature ruleset built from regular
expressions for injection, scripting, traversal and command injection, plus scanner
user-agents, reaches an attack recall of only **0.366** on the evaluation corpus, and
its recall on user-interface IDOR is **exactly zero**, because nothing in such a
request is anomalous at the byte level. To confirm this is not an
artefact of a weak in-house baseline, the industry-standard **OWASP ModSecurity Core
Rule Set** was replayed against identical traffic and scored **0.353** at its default
paranoia level, marginally *below* the project's own baseline.

**Learned detectors** replace signatures with a model and do materially better on
obfuscation, because they generalise over payload shape rather than matching it. But
they keep the passive stance. They observe, accumulate, and commit. Their improvement
is in *how well they read the evidence*, not in *whether they can obtain more of it*.
The passive detector built in this project reaches a recall of **0.889**, a large
improvement over signatures, and yet it still misses a substantial share of
user-interface IDOR sessions, precisely the ones on which its belief sits in the
uncertain middle and never rises far enough to act.

**Honeypots and cyber deception** are a mature field with decades of work behind
them, and this project reuses much of it. But in almost all of that literature the
deception is a **destination**: a caught attacker is moved somewhere. The move
follows a decision that has already been made by some other mechanism. The question
of *whether deception could contribute to making the decision in the first place* is
largely unasked.

**Honeytokens**, planting a fake credential, file or record as a tripwire, come
closest. A honeytoken is deception used as a sensor rather than as a destination,
which is the right idea. But the literature treats honeytokens as **always-on**: the
token is planted once and left in place. That is reasonable when planting is free.
It is not free here, because a probe placed in a response served to a real user
carries a small but genuine risk, and because a token that every visitor sees is a
token that will eventually be catalogued and published, burning it permanently. The
question the honeytoken literature does not ask is **when** to deploy one.

The gap, then, is a decision-theoretic one. There exists a body of work on *how to
build convincing deception* and a body of work on *how to detect attacks passively*,
and almost nothing on *how a detector should decide, at a given moment and for a
given visitor, whether deploying deception is worth what it costs*. That is the
question this project answers, and answering it requires treating the probe not as a
security gadget but as an **information purchase** with a price and a return.

## 1.4 Task Identification

From the problem definition and the gap analysis, the work decomposes into eight
concrete tasks. Each was treated as a phase with an explicit exit condition that had
to be met before the next phase began, and the sequencing is deliberate: several of
these tasks are impossible to do honestly if attempted in the wrong order.

**Task 1 — Build a deliberately vulnerable target and a labelled benign corpus.**
Before any detector can be evaluated, there must be an application to defend and
traffic to defend it against. The target is a small records application with genuine,
intentional weaknesses: an SQL-injectable search, object-reference endpoints with no
ownership check, and a login flow that leaks whether an account exists. The benign
generator must produce traffic that is *hard*, not merely normal, including honest
users who behave in ways an attacker also behaves.

**Task 2 — Construct a training attack corpus and verify the label join.**
Attack traffic must be generated with ground-truth labels attached, and, this is the
part that is easy to get wrong, those labels must actually join to the requests they
describe. An early version of this project produced a labelled corpus in which the
join matched **zero** requests, a failure that would have silently invalidated every
downstream number.

**Task 3 — Build the two-axis detection engine.**
Rather than collapsing everything into one suspicion score, the detector maintains
two independent axes: **automation** (is this client a script?) and **malice** (are
these inputs hostile?). The reason is that the interesting cases live in the
off-diagonal quadrants. A scanner is automated *and* hostile. A price-comparison bot
is automated *and* harmless. A careful human attacker is *neither* automated *nor*
obviously hostile. A single score cannot express the middle cases, and it is exactly
the middle cases the probe exists to resolve.

**Task 4 — Build the bait library, with the invisibility gate first.**
The ordering here is a hard requirement rather than a preference. A bait may not
enter the library until it holds a passing **invisibility certificate** proving that
injecting it leaves the rendered output unchanged, keeps JSON parseable, and adds
negligible latency. Building the gate after the baits would mean the baits were
designed without the constraint they must satisfy.

**Task 5 — Build the state-consistent decoy.**
A diverted attacker must land in a fake world that does not contradict itself. If the
decoy answers "user 1041 is Rakesh Malhotra" on one request and "user 1041 is Priya
Nair" on the next, it has announced itself. This requires separating *what the fake
world contains* from *what generates it*, so that the consistency guarantee holds
regardless of whether a deterministic generator or a language model produces the
content.

**Task 6 — Derive the decision rule and freeze the cost model.**
The core intellectual task. The cost of every kind of mistake must be written down
**before any results are seen**, hashed, and enforced, because the entire argument
depends on those numbers not having been chosen to make the results look good. The
decision rule is then *derived* from that table plus the measured effectiveness of
each probe, not tuned against outcomes.

**Task 7 — Evaluate against a held-out attack round with statistical rigour.**
A second attack corpus, written after the detector was built and deliberately unlike
the one it was tuned on, is run over many independent seeds against one frozen model.
Comparisons use paired tests because the harness gives every arm byte-identical
traffic. A randomised holdout inside the treated arm isolates the probe's causal
contribution from every other difference between two configurations.

**Task 8 — Validate against adversaries the project did not design.**
Because the attacker model is the project's own construction, the sharpest objection
is that it was chosen to suit the defence. This task answers it from three
directions: real third-party attack tools, a swept-parameter adversary population,
and an autonomous language-model attacker that chooses its own requests and is told
nothing about bait.

The overall goal is an **Active Deception Framework (ADF)**: a system that treats
deception as a priced, measurable action available to the detector during
uncertainty, rather than as a container for attackers who have already been caught.

### 1.4.1 Division of Work

The project was carried out by a team of three, and the tasks above were divided so that
each member led one strand and contributed to the others. Parth Kansal led the system
and its evaluation: the design, the implementation, the traffic generators, the
statistics and the results. Amrit Singh Nijjar led the research-paper strand: the
literature review, the synopsis and abstract, the paper itself, the project's safety
rules and the running of the human deception study. Siddhant Mehta worked across both
strands, leading the manual penetration testing and its live monitor and the review
presentations, and contributing to the design, the evaluation, the human study and the
writing. Figure 2 shows the division activity by activity.

![A matrix of fourteen project activities against the three team members, each cell marked Lead, Contributor or empty.](../figures/ch1-work-division.svg)

**Figure 2: Division of work within the team** "Lead" marks the member responsible
for an activity; "Contributor" marks members who worked on it under that lead.

The division is the team's own account of who did what. Where the repository records
authorship it agrees with that account: the code, the evaluation data, the figures and
the report were committed by Parth Kansal; the paper abstract, the safety rules and three
of the human-study records by Amrit Singh Nijjar; and the manual-testing records, the
live penetration-test monitor and the first human-study record by Siddhant Mehta.

## 1.5 Timeline

The project was planned as eight phases. Each phase had a written exit condition, and
work on the next phase did not begin until that condition was met and verified,
the discipline that prevents discovering in the final week that data was collected
in the wrong format.

| Phase | Name | Exit condition | Planned period |
|---|---|---|---|
| 0 | Foundation | Cost table written and hashed; label schema fixed; logging skeleton in place | Week 1 |
| 1 | Target application + benign corpus | All six corpus verification checks pass | Weeks 2–3 |
| 2 | Attack round 1 (training) | 2 × 2 automation/malice coverage; clean label join | Weeks 3–4 |
| 3 | Detection engine (baseline B2) | Validated end-to-end on identical traffic; zero benign diversions among automated clients | Weeks 5–6 |
| 4 | Bait library — **gate first** | Gate built before any bait; every bait certified; bite rates calibrated | Weeks 7–8 |
| 5 | Decoy + Fact Notebook + fuzzer | 0 % contradiction rate over 286 adversarial probes; full target/decoy parity | Weeks 9–10 |
| 6 | Integration, fail-open, model freeze | Per-component fail-open verified; hash manifest frozen and verified | Week 11 |
| 7 | Attack round 2, baselines, ablations | 99-seed evaluation; statistical protocol pre-registered; all ablations reported | Weeks 12–14 |

![The eight development phases shown as a completed pipeline, each with its exit condition.](../figures/phases.svg)

**Figure 3: Project timeline** The phases are strictly ordered. Phase 4 in
particular could not be reordered: the invisibility gate had to exist before any
bait was written, because a bait designed without its acceptance criterion tends to
be a bait that fails it.

### 1.5.1 Timeline of the project and the research paper

The phase plan above sets out the order of the work; Figure 4 shows how the work was
spread across the four months from July to October 2026, and it combines the two
strands that ran side by side, the research paper and the project itself. The first two
research activities, problem formulation and the literature review, are drawn hatched:
they are shown as they were planned, because the project repository did not yet exist
to record them. Every other bar is placed from what the repository and the deliverables
record: the commit history of the code, data and writing, the entries of the decision
log (`docs/DECISIONS.md`), and the files of the deliverables themselves.

![A Gantt chart from July to October 2026 with two groups of bars, research and documentation in blue and project work in orange, and a row of milestone diamonds; problem formulation and literature review are hatched as planned work before the repository existed.](../figures/ch1-gantt-jul-oct.svg)

**Figure 4: Timeline of the project and the research paper, July to October 2026**
Hatched bars are planned activities from before the repository existed; solid bars and
milestones are placed from the repository's records.

The two strands depend on each other. The design and the cost table had to exist before
any evaluation could be trusted; the evaluation had to be complete, and re-run whenever a
defect was found (Section 5.2), before the paper could state a result; and the external
validation against tools and agents the project did not design (Section 4.3.8, Section 4.3.9) and the
human study continued alongside the writing, so that the paper and this report report
the same, final numbers.

## 1.6 Organisation of This Report

The report follows the department's format for undergraduate project reports. After
the front matter (bonafide certificate, acknowledgement, contents, lists of figures and
tables, abstract, graphical abstract, abbreviations and symbols), it is organised as
follows.

**Chapter 1**, this chapter, identifies the client and the need (Section 1.1), the
contemporary issues that make the need pressing (Section 1.2), the problem (Section 1.3), the tasks
into which the work divides (Section 1.4), and the timeline of the project and the research
paper (Section 1.5).

**Chapter 2** surveys the literature. It traces the reported problem through time
(Section 2.1), compares the main approaches by their features, effectiveness and drawbacks (Section 2.2), and reviews the solutions
proposed by different researchers across nine themes (Section 2.3): web attack detection, bot
and automation detection, honeypots and cyber deception, honeytokens and bait,
application-layer and language-model deception, probability calibration, the decision
theory the pricing rests on, evaluation methodology, and tamper-evident logging. It
then states the research gaps (Section 2.4), summarises the key papers and datasets
(Section 2.5–Section 2.6), links the review to the project (Section 2.7), and closes with the problem
definition (Section 2.8) and the goals and objectives, mapped to Bloom's taxonomy (Section 2.9).

**Chapter 3** is the design chapter and the longest. It generates the concept (Section 3.1),
evaluates and selects the specifications and features (Section 3.2), develops the selected
concept in detail, the two-axis meter, the priced three-action rule, the bait library
with its invisibility gate, the state-consistent decoy and the frozen, tamper-evident
evaluation (Section 3.3), states the design constraints (Section 3.4), analyses and finalises the
features against those constraints (Section 3.5), compares alternative designs (Section 3.6) and
selects the best (Section 3.7), and then gives the implementation plan: the system
architecture and its data, interface and deployment design (Section 3.8), the algorithms
(Section 3.9), the flowcharts and UML diagrams (Section 3.10), and the phased plan (Section 3.11).

**Chapter 4** reports the implementation and the evaluation: the engineering tools used
for design, analysis, report preparation, project management and communication, and
the system shown running (Section 4.1); the testing strategy and
its results (Section 4.2); the headline results with confidence intervals, paired tests and
the causal holdout estimate, the comparison against a real signature ruleset, the
breakdown that localises the effect, and validation against third-party tools and
autonomous agents (Section 4.3); the analysis of those results (Section 4.4); the validation summary
(Section 4.5); and an honest account of the system's limitations (Section 4.6).

**Chapter 5** concludes, documents the ways in which the results deviated from what was
expected, including measurement errors that were caught and corrected and two modelling
errors that happen to cancel each other out, sets out the way ahead, and lists the
references in alphabetical order.

**The appendices** give the repository layout, the frozen cost table and derived bands,
a step-by-step user manual with screenshots, the project's achievements and a glossary.
