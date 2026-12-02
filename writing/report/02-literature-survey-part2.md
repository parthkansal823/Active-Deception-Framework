## 2.4 Research Gaps

Reading across the nine themes, four gaps emerge. Each is stated as an observation
about what the literature does *not* do, followed by what this project does instead.

**Gap 1 — Deception is a destination, not an instrument.**
In Themes C and D, deception is deployed either after a decision has been made
(honeypots) or independently of any decision at all (always-on honeytokens). No
surveyed work treats deception as an action available to a detector *during*
uncertainty, whose deployment is chosen per-visitor on the basis of current belief.

**Gap 2 — The middle action, where it exists, is a tuned heuristic.**
Systems that offer something between allow and block, step-up authentication,
additional verification, escalation to review, select that action by a hand-set
threshold. A threshold is a free parameter, and a free parameter placed in the
middle of a two-action system can always be accused of having been tuned until the
results looked acceptable. No surveyed work *derives* the middle action's operating
region from stated costs.

**Gap 3 — Deception effectiveness is asserted, correlated, or questionnaire-based.**
Han et al. [29] identify this explicitly as an open problem for the field. Honeyquest
[42] measures enticingness by questionnaire and says so. Timmer et al. [81] find
that some standard realism metrics do not track human judgement. Ferguson-Walter et
al. [24] is the notable exception, and it is a human-subject study rather than a
system evaluation. No surveyed system-building work isolates the causal contribution
of its deception component from the rest of the system.

**Gap 4 — Generated decoys are not guaranteed self-consistent.**
Theme E's LLM honeypots are evaluated for stealth, fidelity and realism, but not for
whether the fake world answers the same question the same way twice. Vetterl and
Clayton [85] show that subtle inconsistency is exactly what fingerprinting exploits.

**Table 12: Research gaps and how this project addresses them**

| # | Gap in the literature | How this project addresses it | Where |
|---|---|---|---|
| 1 | Deception used only after the decision, or always-on regardless of it | A third action, **BAIT**, available to the detector while the decision is still open, chosen per session from the current belief | Section 3.3.2 |
| 2 | The middle action is a hand-set threshold | Both band edges are *derived* from a frozen cost table and a measured bite likelihood ratio; under cost alone the band is provably empty | Section 3.3.2, Section 4.3 |
| 3 | Deception effectiveness asserted or correlated, not identified | A **randomised holdout inside the treated arm** withholds the probe from ~10 % of sessions at the same belief state, giving a causal estimate | Section 3.9, Section 4.3.3 |
| 4 | Generated decoys not guaranteed self-consistent | A **Fact Notebook**, in which each generated fact is fixed on first use, pins every entity the decoy has ever asserted; consistency is a property of the store, not of the generator | Section 3.3.4, Section 4.3.7 |

Two of these claims, the priced band (Gap 2) and the randomised holdout (Gap 3),
do not, to our knowledge, appear together in the deception literature. They are also
the two cheapest to defend, and it is worth being precise about why. Neither is a
measurement. The band is a *derivation*: given the frozen cost table and a stated
bite rate, its edges follow by arithmetic that a reader can redo, and the decision
theory underneath is textbook [32], [21] rather than ours. The holdout is an
*experimental design*: it identifies the probe's effect by construction, whatever
magnitude that effect turns out to have. A replication could reasonably find a
smaller gain than reported here; it could not find that the arithmetic yields
different edges, or that the randomisation stopped identifying what it identifies.

## 2.5 Research Paper Summaries

**Table 13: Summary of research papers surveyed**

| Theme | Citation | Year | Relevance (1–5) |
|---|---|---|---|
| Deception planning model | Almeshekah & Spafford — *Planning and Integrating Deception* [2] | 2014 | 4 |
| Deception survey, measurement critique | Han, Kheir & Balzarotti — *Deception Techniques* [29] | 2018 | 5 |
| Game-theoretic deception taxonomy | Pawlick, Colbert & Zhu [59] | 2019 | 3 |
| Deception survey (GT + ML) | Zhu et al. [94] | 2021 | 3 |
| Cyber deception taxonomy, open challenges | Beltrán-López, Gil Pérez & Nespoli [9] | 2026 | 4 |
| Virtual honeypot framework | Provos — *Honeyd* [62] | 2004 | 3 |
| Honeypot software survey | Nawrocki et al. [51] | 2016 | 2 |
| Honeypot performance via deception | Javadpour et al. [38] | 2024 | 3 |
| Attacker behaviour vs environment realism | Barron & Nikiforakis — *Picky Attackers* [7] | 2017 | 5 |
| Honeypot fingerprinting at scale | Vetterl & Clayton — *Bitter Harvest* [85] | 2018 | 5 |
| Moving target defence survey | Cho et al. [15] | 2020 | 2 |
| LLM shell honeypot | Sladić et al. — *shelLM* [72] | 2024 | 4 |
| LLM agents attacking in the wild | Reworr & Volkov [65] | 2025 | 4 |
| SoK: honeypots and LLMs | Bridges et al. [12] | 2026 | 4 |
| LLM HTTP honeypot evaluation | Vero et al. — *Honeyval* [84] | 2026 | 4 |
| RAG vs prompt-tuned LLM honeypots | Adebimpe, Neukirchen & Welsh — *SBASH* [1] | 2025 | 3 |
| Honeyfiles as intrusion detection | Yuill et al. [91] | 2004 | 4 |
| Decoy documents, formal decoy properties | Bowen et al. [11] | 2009 | 5 |
| Honeywords | Juels & Rivest [40] | 2013 | 4 |
| Honeytoken fingerprinting | Srinivasa et al. [76] | 2021 | 4 |
| Honeyfile realism and enticement metrics | Timmer et al. [81] | 2025 | 4 |
| Application-layer deception, 19 methods | Kahlhofer & Rass [41] | 2024 | 5 |
| Enticingness by questionnaire | Kahlhofer et al. — *Honeyquest* [42] | 2024 | 4 |
| Deception orchestration for Kubernetes | Kahlhofer, Golinelli & Rass — *Koney* [43] | 2025 | 5 |
| Anomaly detection of web attacks | Kruegel & Vigna [44] | 2003 | 4 |
| Generalisation in web anomaly detection | Robertson et al. [66] | 2006 | 3 |
| CSIC 2010 HTTP dataset | Torrano-Giménez et al. [82] | 2010 | 3 |
| CNN for web attack detection | Tekerek [80] | 2021 | 3 |
| RL-driven WAF evasion discovery | Amouei, Rezvani & Fateh — *RAT* [3] | 2022 | 4 |
| Advanced web bot detection framework | Iliou et al. [35] | 2019 | 4 |
| Web bots + mouse biometrics | Iliou et al. [36] | 2021 | 5 |
| Information value theory (EVSI) | Howard [32] | 1966 | 5 |
| Cost-sensitive learning foundations | Elkan [21] | 2001 | 5 |
| Leaky deception signalling games | Pawlick, Colbert & Zhu [58] | 2019 | 3 |
| Base-rate fallacy in intrusion detection | Axelsson [6] | 2000 | 5 |
| Outside the closed world | Sommer & Paxson [73] | 2010 | 5 |
| Dos and don'ts of ML in security | Arp et al. [5] | 2022 | 5 |
| Efficacy of decoy-based cyber deception | Ferguson-Walter et al. [24] | 2021 | 5 |
| Tamper-evident audit logs | Schneier & Kelsey [69] | 1999 | 4 |
| Two one-sided tests (equivalence) | Schuirmann [70] | 1987 | 2 |
| Platt scaling | Platt [61] | 1999 | 3 |
| Isotonic calibration | Zadrozny & Elkan [92] | 2002 | 4 |
| Beta calibration | Kull, Filho & Flach [46] | 2017 | 3 |

## 2.6 Datasets and Tools

**Table 14: Datasets, tools and platforms used**

| Name | Type | Licence | Role in this project |
|---|---|---|---|
| **Synthetic benign corpus** (this work) | Dataset | Project-internal | 80 sessions per draw: three-quarters simulated humans including hard negatives (apostrophe search, forgetful login, URL mistyping), one quarter automated-but-harmless clients (uptime monitor, crawler, reporting integration) |
| **Attack round 1** (this work) | Dataset | Project-internal | Training corpus for the dual meter; 2 × 2 automation/malice coverage |
| **Attack round 2** (this work) | Dataset | Project-internal | Held-out evaluation corpus, written after the detector was built; five subcategories, deliberately unlike round 1 |
| **CSIC 2010 HTTP dataset** [82] | Dataset | Public research use | Named in Section 5.3 as the natural next step for bounding the benign side against a public corpus; not used for any reported number |
| **OWASP ModSecurity Core Rule Set [56]** | Rule set | Apache 2.0 | Replayed at paranoia levels 1–4 on identical traffic to prove the signature baseline is not a straw man |
| **OWASP Juice Shop [57]** | Application | MIT | Second, structurally unlike target (Node/Express SPA with JSON API) used for the transfer check |
| **sqlmap 1.10.8 [75]** | Attack tool | GPLv2 | Third-party SQL injection engine used for external validation |
| **ghauri 1.4.3 [26]** | Attack tool | MIT | Third-party injection tool; notable for refusing the proxy's cookie, which exposed a real evasion |
| **wapiti 3.2.3 [89]** | Attack tool | GPLv2 | Third-party web vulnerability scanner |
| **OWASP ZAP [93]** | Attack tool | Apache 2.0 | Browser-driven scanner used against the second application |
| **Python 3.11** | Language | PSF | Implementation language for the framework, harness and tests |
| **FastAPI [64] + Uvicorn** | Web framework | MIT / BSD | Asynchronous reverse proxy, target application and decoy service |
| **httpx** | HTTP client | BSD | Upstream client inside the proxy and in every traffic generator |
| **scikit-learn [60]** | ML library | BSD | Logistic heads of the dual meter; calibration maps (Platt, beta, isotonic) |
| **NumPy [30], pandas [48]** | Numeric / data | BSD | Feature handling, evaluation statistics |
| **matplotlib [34]** | Visualisation | PSF-based | Publication-quality figures (Okabe–Ito palette, serif + computer-modern maths) |
| **SQLite** | Database | Public domain | Target world, decoy world and Fact Notebook storage |
| **Ollama [53]** (llama3.2:1b, llama3.2:3b, qwen2.5:7b) | Local LLM runtime | MIT | Two roles: decoy content generation behind the consistency seam, and — separately — the autonomous attacker of Section 4.3.9. Never in the request path of any reported arm |
| **Docker** | Containerisation | Apache 2.0 | Isolation for the CRS ruleset, the second target application and the browser-driven scanner |
| **pytest** | Test framework | MIT | 371 automated tests across 26 files; all must pass before a model may be frozen |
| **Git** | Version control | GPLv2 | Source management and the audit trail of decisions |

A note on the dataset row that is *absent*. This project does not use a public
labelled web-attack corpus for its headline numbers, and that is a genuine
limitation rather than an oversight; it is stated as such in Section 4.6 and
Section 5.2. The reason is that the contribution being measured is the effect of a
*response-side* probe, which requires a live application that can be probed and an
attacker that can react to what comes back. A recorded request log, however large
and however well labelled, contains no responses and no opportunity for an attacker
to act on one, so it cannot exercise the mechanism under test. Replaying CSIC 2010
[82] would bound the *passive* half of the system honestly and is proposed as future
work, but it cannot substitute for the interactive setting the probe requires.

## 2.7 Summary Linking the Literature Review with the Project

The review supports a short argument, and each step of it is taken by a component of the
design.

1. **Passive detection reaches a limit on well-formed attacks.** Signatures cannot see an
   IDOR request at all, and learned detectors read the evidence better but still wait for
   it (Section 2.3.1). The project therefore keeps an honest passive detector as its baseline
   and asks what can be added to it, rather than building a better classifier.
2. **Deception works, but the literature uses it after the decision or all the time.**
   Honeypots are destinations (Section 2.3.3) and honeytokens are always on (Section 2.3.4). The project
   moves deception *into* the decision, as a probe deployed while the detector is unsure.
3. **The newest deception systems state the missing piece themselves.** A deception
   operator for Kubernetes lacks "conditional and stateful deception policies" [43]. The
   project supplies the condition, a belief inside a priced band, and the state, per-session
   exposures and bites (Section 3.3.2).
4. **Decision theory already knows how to price an observation.** The expected value of
   sample information [32] turns "when should we probe?" into arithmetic; cost-sensitive
   decision making [21] and the base-rate argument [6] set the costs (Section 3.3.2).
5. **A decoy must be consistent and must look like the real system.** Realism changes
   human behaviour [7] and inconsistency exposes a honeypot [85]; the project pins the
   decoy's facts in a store and builds it from the target's own templates (Section 3.3.4).
6. **A security evaluation must avoid known pitfalls.** The ten pitfalls of [5] and the
   warnings of [73] shape the evaluation: a frozen model, two attack rounds, identical
   traffic for every arm, a real third-party ruleset, a causal holdout and the benign side
   reported first (Section 2.3.8, Chapter 4).

What the project adds to the literature is therefore not a new detector, a new honeypot or
new decision theory. It is the combination: deception used as an information purchase by
the detector, priced so that the middle action exists only because information has value,
and evaluated so that its contribution is measured causally.

## 2.8 Problem Definition

The problem can now be stated precisely.

**Setting.** A reverse proxy sits in front of a web application that it did not write and
cannot modify. Clients send HTTP requests; the proxy groups them into sessions, forwards
every request to the application, and may modify the response it returns.

**Observations.** For each request *t* of a session the proxy observes the request, the
application's response and the session's history, and computes a feature vector
**x**<sub>t</sub>. If the session was earlier shown a probe, the proxy also observes
whether the request uses the planted token (a bite).

**Belief.** From these observations the proxy maintains a belief *p*<sub>t</sub> that the
session is hostile.

**Decision.** For each request the proxy chooses one action: PASS (return the response
unchanged), BAIT with a chosen probe *j* (return the response with an invisible probe
added), or DIVERT (send the session's subsequent requests to a decoy).

**Objective.** Choose actions to minimise the expected cost per session under a cost table
that is fixed and frozen before any data are seen (Table 27), in which missing an attack,
diverting a benign user and showing a probe each carry an explicit price.

**Constraints.**

- Every request is answered; a failure in the defence must never block the application
  (fail-open).
- A probe must not change what a browser renders, must keep structured responses valid,
  and must add negligible latency (invisibility).
- The application's source code is not available and is not changed.
- A diverted session must see a decoy that never contradicts itself or what the session
  saw before diversion.
- Every reported number must come from one frozen model and one frozen cost table.

**Success criteria.** The problem is solved if, on held-out traffic: (i) the band in which
probing is optimal is *derived* from the cost table and measured bite rates, not tuned;
(ii) the probe raises attack recall over the passive detector, with the improvement shown
to be *caused* by the probe through a randomised holdout; (iii) no benign session is
diverted that the passive detector would not divert; (iv) probes are certified invisible;
(v) the decoy's contradiction rate is zero; and (vi) these conclusions hold across the
plausible range of the estimated parameters.

## 2.9 Goals and Objectives

The goal of the project is an **Active Deception Framework**: a reverse proxy that treats
deception as a priced action available to the detector while it is uncertain, rather than
as a container for attackers already caught. The goal is broken into six research
objectives, carried over from the project synopsis, each written so that it can fail and
each tied to a measurement. Table 15 maps each to its level in Bloom's revised taxonomy,
the action verb that makes it measurable, and the section that reports the outcome.

**Table 15: Research objectives mapped to Bloom's taxonomy**

| No. | Bloom level | Verb | Objective | Measurable outcome | Reported in |
|---|---|---|---|---|---|
| RO1 | L3 Apply | Apply, derive | Apply the value of information to derive the probing band from a frozen cost table and measured bite rates, and check that the band is empty without the information term | Band edges 0.0647 and 0.8793; empty band under cost alone | Section 3.3.2 |
| RO2 | L5 Evaluate | Test, judge | Test whether the conclusions survive the estimated parameters by sweeping the attack bite rate and the cost ratio | Band non-empty and divert edge at or above the cost-only boundary across both sweeps | Section 3.3.2 |
| RO3 | L5 Evaluate | Measure, assess | Assess what the mechanism costs honest users, against a benign population built to look suspicious | Benign diversions, probe exposure and bites, with intervals | Section 4.3.6 |
| RO4 | L4 Analyze | Analyse, distinguish | Analyse the probe's effect causally with a randomised holdout at the same belief state | Holdout effect with confidence interval and exact test | Section 4.3.3 |
| RO5 | L6 Create | Design, build | Design and build a decoy that does not contradict itself, and measure its contradiction rate under two generators | Contradiction rate with and without the Fact Notebook | Section 3.3.4, Section 4.3.7 |
| RO6 | L5 Evaluate | Critique | Critique the limits: where the gain concentrates, where probing costs detection, and what an adversary who knows about probes achieves | Subcategory breakdown, discordant pairs, adaptive-adversary sweep | Section 4.3.5, Section 4.3.9, Section 4.6 |
