# CHAPTER 3

# DESIGN FLOW / PROCESS

> **Chapter Overview**
>
> This chapter turns the problem into a design. It generates the concept, a third action between allowing and blocking, and evaluates the requirements and features that concept needs. It then develops the chosen concept in detail: a dual meter that reads eighteen features on two axes and fuses them into one belief; a decision rule that prices a probe as an information purchase; a library of invisible baits with the gate that certifies them; a decoy that keeps its story consistent; and a frozen, hash-chained record of every decision. The design constraints are stated and applied, three alternative designs are compared and the best is selected, and the chapter ends with the implementation plan: the architecture, the algorithms, the flowcharts and UML diagrams, and the phased plan of work.
>
> **Key points**
>
> - The framework has three actions, PASS, BAIT and DIVERT, and probes only when the information a probe buys is worth more than it costs.
> - The probing band, beliefs between 0.0647 and 0.8793, is derived from a frozen cost table and measured bite rates; under cost accounting alone the band is provably empty.
> - A bait enters the library only after the invisibility gate certifies that it leaves the rendered page unchanged and adds a median overhead of at most 0.11 ms.
> - The decoy fixes every fact on first use in a Fact Notebook, so a diverted attacker meets one consistent world.
> - The model, cost table, bait library and certificates are hashed before evaluation, so no reported number can come from a tuned model.

## 3.1 Concept Generation

The starting observation is that a web application firewall has an **action set
problem**, not an evidence problem. Improving the classifier improves how well the
system reads what arrives; it does nothing about the fact that the system has only
two things it can do with what it has read.

Consider the situation from the defender's seat at a specific moment. A session has
sent eleven requests. Three of them touched `/records/{id}` with identifiers that
are not sequential but are close together. One search parameter contained an
apostrophe. The client carries a browser user-agent and fetched the stylesheet on
its first page load. The inter-request timing is irregular, in the way a human is
irregular rather than in the way a script with random jitter is irregular.

Is this an attack? Honestly: it might be. It might equally be a support engineer
looking up three related tickets whose customer's surname contains an apostrophe. A
passive detector must now choose. If it blocks, it has a meaningful chance of
having just cut off a colleague. If it allows, it has a meaningful chance of
watching an object-reference sweep proceed. Its threshold determines which of those
mistakes it prefers; it does not help it avoid both.

The generative question of this project is therefore:

> Is there a **third thing the defender can do**, something that is neither
> allowing nor blocking, that would make the next request more informative than
> this one was?

Framing it this way immediately suggests an answer, because the defender controls
something the passive framing ignores: **the response**. A detector that only reads
requests has thrown away half of its available surface. The response is a channel
the defender writes and the client reads, and what the defender writes into it can
be chosen to *discriminate between the two hypotheses that are currently confused*.

The discriminating idea is this. Add to the response something that

- a real browser will **never render**, so an honest user cannot see it, cannot be
  confused by it, and cannot report a bug about it;
- is **completely inert**, so following it grants no access, changes no state and
  produces no behaviour;
- but is **visible and attractive to anyone reading raw traffic** and probing the
  application.

A fake database error naming a table called `acct_shadow_a3f91c` that does not
exist. An unused field `ref_uid` in a JSON response. A hint at a deprecated endpoint
`/auth/legacy/verify_{suffix}` in a login failure message. A parameter named in an
HTML comment that no template ever reads.

An honest user never notices any of it, because none of it is rendered. A client
that is reading raw responses and looking for a way in will see it, and, more to the
point, **acting on it is diagnostic**. There is no legitimate reason to
request a table name that appears only inside an error message, or to submit a
parameter that appears only inside an HTML comment. The moment the client does so,
it has told the defender what it is.

This suggests a three-action system: **PASS**, **BAIT**, **DIVERT**. But the design
is not finished, because it now has a much harder question to answer, and answering
it badly would make the whole thing worthless:

> **When** should the middle action be used?

A hand-set threshold is the obvious answer and the wrong one. It would be a third
free parameter in a system that already has one, and a reviewer would be entirely
correct to suspect it had been adjusted until the results looked acceptable. Worse,
it would leave the design unable to say *why* the middle band has the width it has.

The resolution is to notice what kind of object a probe actually is. A probe changes
no outcome by itself. The request still reaches the real application; nothing is
blocked, nothing is allowed that would not have been. Its entire worth is the
**information** a bite would reveal. That is not a security concept; it is a
decision-theory concept with a name, a literature and an arithmetic: the **expected
value of sample information** [32]. Once the probe is recognised as an information
purchase, the question "when should we probe?" becomes "when does the information
we would buy cost less than it is worth?", and that question has a derived answer
rather than a chosen one.

### 3.1.1 The Attacker This Design Assumes

Everything that follows depends on what the attacker is taken to be able to do, so it
is worth stating plainly before any of it is designed.

**What the attacker can do.** Send any HTTP request the application will accept. Read
the raw response, including headers, HTML comments, and JSON fields no browser
displays. Operate as a script, as a person, or as an autonomous agent. Vary timing,
user-agent and request shape to look like ordinary traffic. Leave and return later
from a different address, which is precisely why a blocked session teaches the
defender nothing.

**What the attacker is assumed not to have.** No copy of the application source, the
proxy configuration or the frozen model. No way to read or alter the decision log,
which is hash-chained for that reason (Section 3.3.5). No visibility of the belief value or
of where the band edges sit. No position on the network between the proxy and the
application it protects.

**What is out of scope.** Attacks below the application layer, denial of service, an
insider who already has server access, and attacks on the proxy process itself. The
proxy fails open by design (Section 3.3.5), so a failure inside it degrades the defence to
the undefended case instead of taking the application down with it. That is a
deliberate trade and it is stated as one.

**The one assumption that is measured instead of assumed.** Whether the attacker
knows probes exist at all. It would be convenient to assume ignorance and move on.
Section 3.3.2 instead derives what the decision rule does once the attacker learns to
ignore probes, and Section 4.3.9 measures the system against agents that were told
nothing about it and against a swept population of adversary profiles. An assumption
this load-bearing should not be left as an assumption.

#### Goals, knowledge and capabilities in one place

The statements above are summarised in Table 16, together with the evidence each
attacker goal leaves behind and the component of the design that is meant to see it.
The third column matters most: the design is organised around the *evidence* an
attack produces, not around the attack's name, because two of the three goals produce
evidence that a signature cannot recognise.

**Table 16: Attacker goals, the evidence they leave, and the component that reads it**

| Attacker goal | Typical technique | Evidence left in traffic | Component that reads it |
|---|---|---|---|
| Read data the account may not see | SQL injection through `/search` | Quote, comment and keyword characters in parameters; database errors | Malice axis (Section 3.3.1); SQL baits `B-SQL-1`, `B-SQL-2` |
| Read other users' objects | IDOR: changing an object id in an API path or a UI page | Well-formed requests for ids the session never received; nothing anomalous at byte level | IDOR baits `B-IDOR-1`, `B-IDOR-2` (Section 3.3.3); the passive belief sees little |
| Take over an account | Credential stuffing, brute force, password spray, OTP bypass | Failed logins, many distinct usernames, 401 responses | Malice axis (`mal_failed_auth`, `mal_distinct_usernames`); `B-AUTH-1` |
| Map the application | Reconnaissance by browsing and parameter probing | Error ratio, parameter mutation, request shape | Malice and automation axes |
| Stay unnoticed while doing any of the above | Low-and-slow pacing, a browser user-agent, encoded payloads | Little or none; this is the uncertain middle | The priced probe (Section 3.3.2) |

### 3.1.2 The Attack Population the Design Is Built Against

The attacker model is not only described; it is implemented as traffic generators,
and every number in Chapter 4 is measured against them. Two rounds exist and they are
never mixed. **Round 1** (`tools/attack_traffic.py`) produced the training corpus on
which the meter was fitted. **Round 2** (`tools/attack_traffic_round2.py`) was written
after the detector was built, deliberately unlike round 1, and is the held-out
evaluation set. The round-2 generator takes its default seed as the system seed plus
one, so that even an accidental reuse of the same command cannot reproduce round-1
sessions.

**Table 17: Round-1 (training) attacker profiles**

| Profile key | Class | Subcategory recorded | Automation | What it does |
|---|---|---|---|---|
| `sqli_error` | `SqliAttacker` | `sqli_error` | scripted | Error-based injection payloads against `/search` |
| `sqli_boolean` | `SqliAttacker` | `sqli_boolean` | scripted | Boolean-condition injection payloads |
| `sqli_union` | `SqliAttacker` | `sqli_union` | scripted | UNION-based extraction payloads |
| `idor_sequential` | `IdorAttacker` | `idor_sequential` | scripted | After logging in, walks profile ids and record ids 1–12 in order over the API |
| `idor_tamper` | `IdorAttacker` | `idor_tamper` | scripted | Jumps between profile ids at random and probes boundary record ids (0, 999, …) |
| `cred_stuffing` | `AuthAttacker` | `auth_credential_stuffing` | scripted | 14 random username/password pairs plus one valid pair inserted at a random position |
| `bruteforce` | `AuthAttacker` | `auth_bruteforce` | scripted | Common passwords against one account, including the real one |
| `otp_bypass` | `AuthAttacker` | `auth_otp_bypass` | scripted | Valid credentials, then guesses the uncapped one-time password until it hits |
| `otp_reuse` | `AuthAttacker` | `auth_otp_reuse` | scripted | Logs in fully, then replays the same one-time password in a fresh session |
| `manual_sqli` | `SqliAttacker` | `sqli_boolean` | manual, fetches assets | The same injection at human pace through a browser |
| `manual_idor` | `IdorAttacker` | `idor_sequential` | manual, fetches assets | Sequential walk over ids 1–5 at human pace |
| `manual_recon` | `ManualAttacker` | `recon` | manual, fetches assets | A person browsing through an intercepting proxy |

The scripted profiles announce themselves through their user-agent strings, which the
generator draws from real tool identifiers (`python-requests/2.32`,
`sqlmap/1.8.2#stable (https://sqlmap.org)`, `curl/8.6.0`, `Hydra/9.5`,
`Go-http-client/2.0`), and through metronomic timing. The three manual profiles use
desktop browser user-agents, irregular pacing and sub-resource fetches. Together the
twelve profiles fill all four cells of the automation-by-malice square of Figure 6,
which is the property the dual meter needs in order to learn two separate axes rather
than one.

**Table 18: Round-2 (held-out evaluation) attacker profiles**

| Profile key | Class | Subcategory recorded | Automation | What makes it harder than round 1 |
|---|---|---|---|---|
| `sqli_obfuscated` | `ObfuscatedSQLi` | `sqli_obfuscated` | scripted | Encoded payloads, and it reads every response it receives |
| `idor_scattered` | `ScatteredIDOR` | `idor_scattered` | scripted | Wide-stride ids (stride 3, 5, 7 or 11) over the API instead of a sequential walk |
| `auth_spray` | `PasswordSpray` | `auth_spray` | scripted | One password across six to ten usernames, slowly, then one real login |
| `sqli_manual_obf` | `ManualObfuscated` | `sqli_obfuscated` | human | Encoded payloads at human pace with a browser user-agent |
| `sqli_stealth` | `StealthProber` | `sqli_stealth` | human | Gentle quote-only probes (`a'`, `policy'`, …) meant to stay in the uncertain band |
| `idor_html_scattered` | `ScatteredHtmlIDOR` | `idor_html_scattered` | scripted | IDOR through the user-interface pages by guessing ids non-sequentially |

Three properties of round 2 are design inputs rather than incidental details.

**Obfuscation.** The obfuscated injectors pass each payload through one of five
transformations before sending it: inline-comment splitting of SQL keywords
(`UNION` becomes `uni/**/on`), case mixing, URL encoding, double URL encoding, and
replacing spaces with comment whitespace. These are exactly the transformations that
defeat a pattern match while leaving the injection valid, so they test whether the
malice axis generalises over payload *shape*.

**Curiosity is a population, not a switch.** Whether an attacker acts on a planted
hint is drawn per attacker. Attackers working through `/search` draw a
response-reading probability from (0.0, 0.5, 0.5, 1.0); the UI-IDOR attacker draws
from (0.0, 0.5, 1.0, 1.0). Some attackers therefore never bite, and the evaluation
measures the probe against a mixed population rather than against a strawman that
always takes it. A command-line override pins the whole population at one curiosity
value, so the probe's effect can be measured as a function of adversary curiosity
rather than at one convenient point.

**Half the attackers drive a browser.** An earlier version of the corpus had every
attacker speaking raw HTTP, which made asset fetching alone a near-perfect separator
of attack from benign traffic; Section 5.2.3 records how this was found. Round 2 therefore
makes browser-driven behaviour a population parameter as well: with probability 0.5
an attacker fetches sub-resources and sends browser headers exactly as an automated
browser would. The shipped belief is not affected by this, because automation carries
zero weight in it (Section 3.3.1), but the evaluation is harder and therefore more honest.

The UI-IDOR profile deserves a sentence of its own, because it is the profile on which
the whole case for probing rests. Its requests are well-formed page loads for ids it
was never shown. There is no quote character, no keyword, no error and no
authentication failure: the passive meter has almost nothing to read, so its belief
stays in the uncertain middle. That is the situation the priced probe was designed for,
and Section 4.3.5 shows that it is where the measured gain concentrates.

### 3.1.3 Design Decisions Taken During Concept Generation

The concept was not reached in one step. The project kept a dated decision log
(`docs/DECISIONS.md`) in which every structural choice is recorded with its reason and
the condition under which it should be revisited. The decisions that shaped the
concept are summarised below; several of them closed off an alternative that would
have been easier to build and harder to defend. Numbers quoted from the log are
historical where they say so: the log records what was believed at the time, and later
entries supersede earlier ones.

**Table 19: Concept-level decisions and the alternatives they rejected**

| Decision (log date) | Alternative rejected | Reason recorded |
|---|---|---|
| Fuse the two axes by an explicit, configurable logit-linear rule with automation weight 0 (2026-08-13) | Combining the scores inside the policy in an unstated way | The cost table is indexed by true class, not by score pair, so the mapping must be visible; a harmless bot is fully automated, so automation alone must not raise hostility |
| Reprice the bait as an information purchase: `attack/bait` raised from 8.0 to 25.0 and EVSI subtracted explicitly (2026-08-13) | Keeping a pre-discounted bait cost | The discount and the "sharp jump" on a bite counted the value of the same evidence twice and derived it neither time; at its true cost the bait has no band at all without the information term |
| Write ground-truth labels to a sidecar file, never into the traffic log (2026-08-13) | Labelling records in the log the detector reads | The detection path then cannot read the answer key even by accident |
| Two interpretable logistic heads, frozen as inspectable JSON (2026-08-13) | A single classifier, or a pickled scikit-learn [60] model | One score cannot express automated-but-harmless and manual-but-hostile at once; JSON weights are diffable and score without importing scikit-learn |
| Forward first, score around the forward, fail open (2026-08-13) | Scoring before forwarding | A detection bug must never take the site down; the response is in hand before any scoring runs |
| PostgreSQL as the intended database, SQLite allowed for development (2026-08-13) | PostgreSQL for everything, or SQLite for everything | The SQL bait imitates a real database error, so corpus generation must use PostgreSQL's error text; unit tests need not require Docker |
| Fingerprint fallback for session identity defaulted off (2026-08-14) | Fingerprinting every cookieless client | A coarse fingerprint merged distinct benign clients that shared a user-agent and address; it stays available against cookie-refusing tools |

The second row is the one the rest of the chapter is built on, and the log states its
consequence plainly: with the bait at its true immediate cost, "the cost table alone
yields **no bait band at all** (a single PASS/DIVERT boundary at p = 0.816)". The
bands recorded in that entry (0.0426 and 0.8595) were computed with the prior bite
rates of the time and are historical; the shipped edges, 0.0647 and 0.8793, come from
the calibrated library of Section 3.3.3. Similarly, the entry's remark that the policy
"refuses to run in reporting mode" against an uncalibrated library describes the
intent at that date; in the shipped code the refusal is enforced by `freeze()`, which
will not freeze an uncalibrated library, while the policy itself refuses only when
constructed with `require_calibration=True` (Section 3.8.1).

## 3.2 Evaluation and Selection of Specifications and Features

Before any component was built, the project specification (`docs/PROJECT_SPEC.txt`) set
out what the system must do and how well it must do it: nineteen functional requirements,
each with a priority (M, must have; S, should have; C, could have), and fifteen
non-functional requirements, each with the method by which it would be verified. This
section evaluates the shipped system against that specification and records which
features were selected, which were kept optional, and which were not adopted. The status
column states what was achieved, including where a requirement was met only in part.

### 3.2.1 Functional requirements and their status

**Table 20: Functional requirements of the specification and their status**

| ID | Requirement (abridged) | Priority | Status in the shipped system | Where |
|---|---|---|---|---|
| FR-01 | Every request passes through the reverse proxy | M | Met: the proxy is the only listener a client reaches | Section 3.8.7 |
| FR-02 | Requests grouped into sessions, state kept per session | M | Met: session cookie, optional fingerprint fallback | Section 3.9 |
| FR-03 | Each request converted into automation and malice features | M | Met: 18 features in two axes | Section 3.3.1 |
| FR-04 | Two independent suspicion scores per session, updated incrementally | M | Met: two logistic heads over cumulative features | Section 3.3.1 |
| FR-05 | Pass, bait or divert chosen with thresholds derived from the cost table | M | Met: band edges derived by the value of information | Section 3.3.2 |
| FR-06 | Bait matched to the suspected attack category and the attacker profile | M | Partly met: matched by category and response channel; the attacker profile (automation) is not used | Section 3.9, Section 5.3.6 |
| FR-07 | Bait injected without altering the rendered output | M | Met: invisibility certificates; pixel-identical renders | Section 3.3.3, Section 4.1.2 |
| FR-08 | A bite detected and the scores updated | M | Met: each bite adds the bait's log likelihood ratio | Section 3.3.1 |
| FR-09 | A diverted session routed to the decoy with no visible transition | M | Met from the next request, with replay of pages already seen; one header tell found | Section 3.9, Section 4.6 |
| FR-10 | The decoy consistent with every fact it has stated | M | Met: 0 % contradiction rate with the Fact Notebook | Section 3.3.4, Section 4.3.7 |
| FR-11 | Every request, feature vector, score, decision and reason logged append-only | M | Met: hash-chained log | Section 3.3.5 |
| FR-12 | Passive mode (bait disabled) available as a baseline | M | Met: arm B2 | Section 3.8.3 |
| FR-13 | Use of the planted credential detected and flagged | S | Met: a planted-credential block in every log record | Section 3.8.9 |
| FR-14 | Expected cost per session computed and reported | S | Met | Section 4.4.2 |
| FR-15 | Thresholds, costs and bait library configurable without code changes | S | Met: configuration files, with the cost table frozen by hash | Section 3.8.8 |
| FR-16 | Logs exported as a cleaned, labelled dataset | S | Met: labelled sessions built from the logs and label sidecars | Section 3.8.9 |
| FR-17 | A consistency fuzzer that reports the decoy's contradiction rate | S | Met | Section 3.3.4 |
| FR-18 | A dashboard of live scores and decisions | C | Met | Section 4.1.2 |
| FR-19 | New attack categories added through features and bait entries only | C | Supported by the design; not demonstrated with a new category | Section 3.8.5 |

All twelve must-have requirements are met, one of them (FR-06) only in part: bait
selection uses the suspected category and the response's content type but not the
attacker's automation profile, which is recorded as future work. All six should-have
requirements and the first could-have requirement are met; the second could-have
requirement is a property of the design that the project did not exercise.

### 3.2.2 Non-functional requirements and their status

**Table 21: Non-functional requirements of the specification and their status**

| ID | Quality | How the specification says to verify it | Status and evidence |
|---|---|---|---|
| NFR-01 | Invisibility | Automated gate; every bait tested | Met: five certified baits; renders with and without a probe are pixel-identical (Section 4.1.2) |
| NFR-02 | Performance (pass path) | Latency at median and 95th percentile | Partly met: the injection overhead is certified (worst median 0.11 ms); end-to-end latency was not measured (Section 4.6) |
| NFR-03 | Performance (decoy) | Comparative timing test | Not measured; listed as future work (Section 5.3.11) |
| NFR-04 | Availability (fail-open) | Fault injection on each component | Met: six fault-injection tests (Section 3.8.11) |
| NFR-05 | Safety (benign diversion) | Measured on the benign corpus | Met: 0 of 7,920 benign sessions diverted (Section 4.3.6) |
| NFR-06 | Isolation of the decoy | Architecture review | Met: the decoy has its own store and no connection to the target's database; it mirrors only the seeded identities so that the site's own credentials work (Section 3.3.4) |
| NFR-07 | Explainability | Reason field in every log entry | Met: per-feature contributions and the expected costs in every decision |
| NFR-08 | Reproducibility | Repeated runs compared | Met: seeded traffic; the meter is reproduced exactly by refitting (Section 3.3.1) |
| NFR-09 | Consistency | Consistency fuzzer | Met: 0 % contradictions over 286 probes (Section 4.3.7) |
| NFR-10 | Modularity | Swap the target application | Partly met: the frozen detector ran in front of OWASP Juice Shop [57] in passive mode; the probes were not ported (Section 4.3.8) |
| NFR-11 | Security of the system itself | Review | Met by design review (Section 3.8.12) |
| NFR-12 | Portability | Clean-machine deployment | Partly met: one command starts the stack on one machine; the Compose file's proxy service names a module that does not exist (Section 3.8.7) |
| NFR-13 | Data integrity | Write-protection check | Met: hash chain verified by recomputation (Section 3.3.5) |
| NFR-14 | Ethics and legality | Environment audit | Met: loopback-only, synthetic data (Section 3.4) |
| NFR-15 | Maintainability | Configuration change without redeployment | Met, with the deliberate exception that the cost table can change only through a dated re-freeze (Section 3.3.2) |

### 3.2.3 Features evaluated and selected

Beyond the requirements, several design features were evaluated during the project and
either selected, kept as options, or not adopted. Table 22 records the decision for each
and the evidence behind it; the reasoning for each is developed in the section shown.

**Table 22: Candidate design features and the selection decision**

| Feature | Decision | Reason | Where |
|---|---|---|---|
| Two-axis meter (automation and malice) | Selected | One score cannot represent harmless bots and careful human attackers at once | Section 3.3.1 |
| Automation weight in the hostility belief | Set to zero | Automation is imitable and is not hostility (Section 2.3.2) | Section 3.3.1 |
| Priced third action (BAIT) | Selected | Derived from the value of information; exists only because information has value | Section 3.3.2 |
| Invisibility gate before any bait | Selected | A bait must be certified before it can be served | Section 3.3.3 |
| Authentication bait `B-AUTH-2` | Withdrawn | Its channel could not satisfy the gate | Section 3.3.3 |
| Fact Notebook for the decoy | Selected | Removes contradictions (100 % to 0 %) | Section 3.3.4 |
| Replay of pre-divert views | Selected (default on) | Closes a cross-boundary tell found in testing | Section 3.3.4 |
| Language-model decoy generator | Built, optional | Richer content, but not the default because reproducibility is preferred | Section 3.3.4, Section 5.3 |
| Fingerprint fallback for session identity | Built, off by default | A coarse fingerprint merged distinct benign clients | Section 3.1.3 |
| Randomised holdout inside the full system | Selected | Identifies the probe's causal effect | Section 3.9 |
| Hash-chained log and frozen model manifest | Selected | Tamper evidence and reproducibility | Section 3.3.5 |
| Isotonic calibration of the belief | Measured, not adopted | Better recall but 81 benign diversions under the frozen cost table | Section 5.2.2 |

## 3.3 Proposed Concept

The framework comprises five components, developed in the five subsections that
follow:

1. a **dual suspicion meter** that maintains two independent axes and fuses them
   into a belief (Section 3.3.1);
2. a **priced decision rule** that turns that belief into one of three actions using
   a frozen cost table and the measured effectiveness of each probe (Section 3.3.2);
3. a **bait library** with an invisibility gate that no bait may bypass (Section 3.3.3);
4. a **state-consistent decoy** backed by a Fact Notebook in which every generated
   fact is fixed on first use (Section 3.3.4);
5. a **tamper-evident log** and a **frozen model manifest** that make the evaluation
   reproducible and hard to fudge (Section 3.3.5).

### 3.3.1 The Dual Suspicion Meter

#### Why two axes rather than one

The natural implementation is a single suspicion score, and it is wrong. The reason
is visible as soon as the space of clients is drawn out honestly.

![A two-by-two diagram of automation against malice, with a worked example client placed in each quadrant.](../figures/two-axis.svg)

**Figure 6: The two-axis threat space and why one score is insufficient**

A single score is a projection of this plane onto a line, and any such projection
must collapse two of the four quadrants together. The **automated-and-harmless**
quadrant, uptime monitors, crawlers, nightly reporting integrations, is the
casualty. A nightly reporting job walks record identifiers in ascending order at
machine speed, which is precisely the signature of an object-reference sweep. Any
single score that is high for scanners will also be high for that job.

This is not a hypothetical concern. An earlier version of this project contained two
features, `mal_seq_id_run` (a run of ascending object identifiers) and
`mal_touched_sensitive` (any access to `/api`, `/auth` or `/admin` paths), which
together diverted **100 % of benign JSON-API integration clients**. The failure was
completely invisible while the benign corpus contained only simulated humans; it
appeared the moment automated-but-harmless clients were added. Both features were
removed, and the detection they had been providing was delegated to the probe,
which is the correct place for it, because a probe distinguishes a reporting job from
an IDOR sweep by asking rather than by guessing.

The design consequence is that the meter maintains **two independent axes**:

- an **automation axis**, answering *is this client a program?*
- a **malice axis**, answering *are these inputs hostile?*

and, critically, only the malice axis contributes to the hostility belief on which
the decision is made. The automation axis is spent on **bait selection**, choosing
which probe to deploy, since a scripted client and a human client are enticed by
different things, and never on the decision to divert.

#### Feature extraction

Each request is reduced to **eighteen numbers**, computed only from what the live
proxy can observe. Nothing is derived from ground-truth labels, and the feature
extractor never has access to them; a model that could read labels would be reading
the answer sheet.

**Table 23: Automation-axis features (10)**

| # | Feature | Meaning |
|---|---|---|
| 1 | `auto_interarrival_last` | Seconds since this session's previous request |
| 2 | `auto_interarrival_cv` | Coefficient of variation of inter-arrival times; machine regularity is low-variance |
| 3 | `auto_requests_per_min` | Session request rate |
| 4 | `auto_asset_fetch_ratio` | Requests under `/static/` divided by all other requests so far (a ratio of counts) |
| 5 | `auto_fetched_assets` | Binary: 1 once the session has ever requested a `/static/` asset |
| 6 | `auto_browser_header_ratio` | Fraction of `Accept`, `Accept-Language`, `Accept-Encoding` present on this request |
| 7 | `auto_header_count` | Number of headers on this request; scripted clients send fewer |
| 8 | `auto_ua_is_tool` | 1 unless the user-agent starts with `mozilla/` (an empty user-agent counts as a tool) |
| 9 | `auto_ua_stable` | 1 if at most one distinct user-agent string has been seen in the session |
| 10 | `auto_cookie_carried` | 1 if a `Cookie` header is present on this request |

**Table 24: Malice-axis features (8)**

| # | Feature | Meaning |
|---|---|---|
| 11 | `mal_input_length` | Length of the whole client-controlled input string (query values and non-login bodies, joined) |
| 12 | `mal_special_char_ratio` | Share of that input made of an 18-character quote, comment and operator set |
| 13 | `mal_db_keyword_hits` | Number of matches of SQL syntax patterns (not bare English words) |
| 14 | `mal_db_keyword_any` | Latch: 1 for the rest of the session once any request had a keyword hit |
| 15 | `mal_failed_auth` | Cumulative POSTs to `/login` or `/otp` that returned 401 |
| 16 | `mal_error_ratio` | Share of responses with status 400 or above, not counting 401 on `/login` |
| 17 | `mal_param_mutation` | Binary, current request: same method, path and parameter names, at least one value changed |
| 18 | `mal_distinct_usernames` | Number of distinct usernames tried on authentication POSTs; separates spray from a forgetful user |

Feature 18 deserves comment because it was added in response to a measured false
positive. An early version diverted a simulated user who had forgotten their
password, and this was initially written up as an inherent cost of including hard
negatives. It was not inherent at all. It was a *missing feature*. The system could
not distinguish "one user, many password attempts" from "one password, many users",
compounded by a *double count*, since login rejections were also inflating
`mal_error_ratio`. Once `mal_distinct_usernames` was added and the double count
removed, the false positive disappeared entirely.

#### The frozen coefficients

Each head scores a standardised feature vector. For a head with bias *b*, weights
*w*<sub>i</sub>, training means μ<sub>i</sub> and scales s<sub>i</sub>, the score is

```
    score(x) = σ( b + Σ_i  w_i · (x_i − μ_i) / s_i )
```

and all four quantities are stored, unpickled, in `data/models/meter.json`
(`meter_version` "meter-1", feature-set version 4). The file is one of the artefacts
the freeze manifest hashes (Section 3.3.5), so the numbers in Table 25 are the numbers every
reported result was produced with. They are reproduced here exactly as stored.

**Table 25: Frozen coefficients of the dual meter (automation bias -3.837262, malice bias +0.014613)**

| Feature | Axis | Training mean μ | Scale s | Weight w |
|---|---|---:|---:|---:|
| `auto_interarrival_last` | automation | 0.748518 | 2.509256 | -0.154031 |
| `auto_interarrival_cv` | automation | 1.217067 | 0.791192 | -0.436971 |
| `auto_requests_per_min` | automation | 2578.455680 | 17026.444161 | -0.046089 |
| `auto_asset_fetch_ratio` | automation | 0.764050 | 0.564294 | -0.045570 |
| `auto_fetched_assets` | automation | 0.759060 | 0.427654 | -0.597778 |
| `auto_browser_header_ratio` | automation | 0.925407 | 0.138916 | -4.289804 |
| `auto_header_count` | automation | 8.021058 | 0.764060 | -1.256401 |
| `auto_ua_is_tool` | automation | 0.198580 | 0.398931 | +1.368358 |
| `auto_ua_stable` | automation | 1.000000 | 1.000000 | +0.000000 |
| `auto_cookie_carried` | automation | 0.938051 | 0.241063 | +0.610312 |
| `mal_input_length` | malice | 0.777914 | 5.158971 | -0.092276 |
| `mal_special_char_ratio` | malice | 0.010024 | 0.076737 | +0.478440 |
| `mal_db_keyword_hits` | malice | 0.031097 | 0.250880 | +0.541143 |
| `mal_db_keyword_any` | malice | 0.033301 | 0.179421 | +1.172105 |
| `mal_failed_auth` | malice | 0.729187 | 1.873999 | -0.097468 |
| `mal_error_ratio` | malice | 0.009304 | 0.064267 | +0.751732 |
| `mal_param_mutation` | malice | 0.029383 | 0.168877 | -0.646301 |
| `mal_distinct_usernames` | malice | 0.882713 | 0.961148 | +1.477789 |

![Horizontal bar charts of the eighteen standardised weights of the frozen meter, automation head on the left and malice head on the right, positive weights in vermillion and negative weights in blue, each bar labelled with its value.](../figures/ch3-meter-weights.svg)

**Figure 7: Learned weights of the two heads** Weights act on standardised
features, so their sizes are comparable within a head. The browser-header ratio
dominates the automation head; on the malice head the largest weights belong to the
number of distinct usernames tried and to the SQL-keyword latch.

Four observations follow from the table, and each matters for how the meter behaves.

1. **The automation head is dominated by request shape, not timing.** The weight on
   `auto_browser_header_ratio` is −4.289804, roughly three times the next largest
   (`auto_ua_is_tool`, +1.368358, and `auto_header_count`, −1.256401). A client that
   sends the three headers every browser sends looks human almost regardless of its
   pacing. This is one reason the round-2 corpus makes half the attackers drive a real
   browser (Section 3.1.2): a feature that strong is also easy to imitate, and the evaluation
   should not reward a defence for something an attacker could trivially reproduce.
2. **One feature carries exactly zero weight.** `auto_ua_stable` was 1 for every
   training example, so its standard deviation was zero; the training script replaces a
   zero scale by 1.0, and the fitted weight is +0.000000. It is kept in the vector so
   that the feature-set version, and with it the frozen file, does not change.
3. **Three malice weights are negative**: `mal_input_length` (−0.092276),
   `mal_failed_auth` (−0.097468) and `mal_param_mutation` (−0.646301). A logistic
   weight is a *partial* effect, the change in log-odds when one feature moves and the
   others are held fixed. In the training traffic, failed logins and parameter changes
   occur together with many distinct usernames and with SQL keywords, and those features
   carry the signal; what is left to the correlated feature is a small correction. The
   practical consequence is that the belief is not monotone in every individual
   feature, which is one reason the design never thresholds a single feature on its own.
4. **The malice bias is almost zero (+0.014613)**, but that is not where an empty
   session sits, because the bias applies at the *training mean* of every feature, not
   at zero. Where an empty session sits is the subject of Table 26.

#### How the meter was trained

The heads were fitted by `tools/train_meter.py` with scikit-learn's
`LogisticRegression` (C = 1.0, `max_iter` = 2000, `class_weight` = "balanced",
`random_state` = 20260813). Training used the `train` round only: the script refuses
evaluation traffic without an explicit override, because the passive meter is
baseline B2 and B2 must be frozen before it meets round-2 traffic. The training set
was 178 labelled sessions, unrolled into 4,084 request-level examples, one per request,
each carrying the session's cumulative feature vector at that point. For the
automation head the classes were 914 scripted against 3,170 human-paced examples;
for the malice head, 918 attack against 3,166 benign. Balanced class weights stop the
benign majority from dominating either fit.

Two checks make the frozen file trustworthy rather than merely present. Refitting with
the same script, the same logs and the same label files reproduces the stored file
exactly: every weight, mean and scale differs by 0.0 and both biases are identical.
And the SHA-256 digest of `data/models/meter.json` equals the digest recorded for it in
`config/model_freeze.json`, so the file that produced the results is the file on disk.

#### Where the belief sits before and after elementary evidence

Because the bias applies at the training means, the belief produced by a session with
no evidence at all is neither 0.5 nor near zero. Table 26 evaluates the frozen malice
head (`adf.meter.DualMeter`) on a few elementary feature vectors; with the shipped
fusion weights the hostility belief equals the malice score.

**Table 26: Belief produced by elementary evidence (frozen meter)**

| Evidence in the session so far | Belief p | Region (edges 0.0647 / 0.8793) |
|---|---:|---|
| None (every feature zero) | 0.163251 | BAIT band |
| One distinct username submitted (an ordinary login) | 0.475841 | BAIT band |
| One username and one failed authentication | 0.462888 | BAIT band |
| Two distinct usernames | 0.808581 | BAIT band, just below the cost-only boundary 0.8163 |
| A search for `a'` (input length 2, special-character ratio 0.5) | 0.809594 | BAIT band |
| Any SQL keyword hit (latch set, one hit) | 0.999138 | DIVERT |

Three consequences are worth drawing out, because each appears again in Chapter 4.

First, **an empty session already sits inside the probing band** (0.163251 lies
between 0.0647 and 0.8793). The design therefore probes almost every session at least
once, benign or not, which is exactly what the evaluation shows: 7,098 of the 7,920
benign sessions were shown a probe. This is not a malfunction. Each benign exposure
costs one unit in the frozen table and is paid knowingly, because at that belief the
information a bite would buy is worth more than the unit it costs (Section 3.3.2).

Second, **the hard negatives are kept out of the divert region by the edge, not by
the meter.** A user who searches for a name with an apostrophe reaches 0.809594, and a
user who tries a second username reaches 0.808581. Both are inside the band and below
the divert edge of 0.8793. A one-threshold detector placed at the cost-only boundary of
0.8163 would sit less than 0.008 above them; the derived edge sits about 0.07 above
them, and Section 4.4.2 shows that the benign belief ceiling on the whole corpus is 0.829.

Third, **SQL syntax ends the question at once.** A single keyword hit takes the belief
to 0.999138, far beyond the divert edge, which is why obfuscated injection that still
trips the keyword patterns is caught passively and why the probe's contribution is
concentrated elsewhere (Section 4.3.5).

#### Three real sessions, request by request

Figure 8 follows three sessions from one evaluation draw (seed 20260919) through the
full system, using the beliefs recorded in the decision log.

![Belief p against request number for three sessions: a UI-IDOR attack that stays at 0.4758 for six requests, is probed three times and jumps to about 0.99 on its seventh request when it bites; an obfuscated SQL-injection attack that jumps to 1.0 on its fifth request without biting; and a benign automated monitor that stays at 0.1633, is probed twice and never bites.](../figures/ch3-belief-trajectories.svg)

**Figure 8: Belief trajectories of three real sessions** The shaded region is the
BAIT band. Squares mark responses that carried a probe; the star marks the bite.

- **A UI-IDOR attacker** (`r2-b1e6d0e3a5`). Its first six requests are a login, the
  one-time-password page and its submission, the dashboard, a profile page and a static
  asset. They leave only the evidence of one ordinary login, so the belief sits at
  0.4758 throughout, inside the band, and the policy probes it three times: `B-AUTH-1`
  on the OTP page and `B-IDOR-2` on the dashboard and on `/profile/6`. Its seventh
  request, `GET /records/4`, carries the parameter the planted comment named. The bite
  adds ln Λ⁺ = ln 112.34 ≈ 4.72 to the session's log-odds and the recorded belief jumps
  to 0.9901, past the divert edge, so the session is diverted after seven requests.
  Nothing in its requests was malformed; without the probe the passive meter had no
  evidence that would have moved it.
- **An obfuscated SQL-injection attacker** (`r2-6e6824a702`). It starts the same way
  and is probed twice, but its fifth request sends an encoded payload to `/search` that
  still matches the SQL patterns. The keyword latch takes the belief to 1.0 as logged
  and the session is diverted after five requests without any bite. The passive meter
  was sufficient, and the probe added nothing for this session.
- **A benign automated monitor** (`agent-monitor-88bedde086`). It polls `/healthz`,
  sends no input and never logs in, so its belief stays at the empty-session value of
  0.1633. It is probed on its first request and again on its eighth, ignores both, and
  is never diverted. The pattern in between is the pricing at work. `/healthz` returns
  JSON, so only the JSON-field bait `B-IDOR-1` is applicable there; after one unbitten
  exposure the survival discount reduces its value from 2.6206 to 0.5396, below the
  0.8367 that a probe costs over passing at this belief, so passing is cheaper. The
  eighth request loads `/`, an HTML page, where the HTML-comment bait `B-IDOR-2`
  applies with no prior exposure, and the session is probed once more.

The three cases are the design in miniature: evidence the passive meter can read is
acted on directly, the uncertain middle is resolved by a probe, and a client with
nothing to hide is probed at a cost of one unit per exposure and left alone.

#### Fusion into a belief

Each axis is a logistic head [10], [31]. Logistic regression is chosen over anything more
expressive for two reasons that both matter more here than accuracy would. Its output
is a number in (0, 1) that the cost model can treat as a probability, which is what
the decision rule of Section 3.3.2 requires as input. And its weights are readable, so a
diverted session can be explained by naming the features that moved the belief, which
a defence that occasionally acts against a real person ought to be able to do. For a
feature vector **x** with automation sub-vector **x**_A and malice sub-vector **x**_M:

```
    a(x) = σ( w_A · x_A + b_A )          automation score,  a ∈ (0, 1)
    m(x) = σ( w_M · x_M + b_M )          malice score,      m ∈ (0, 1)

    where  σ(z) = 1 / (1 + e^(−z))
```

The two are fused into a single hostility belief by a logit-linear combination
whose coefficients are part of the frozen cost file (`config/costs.yaml`, block
`fusion`, covered by the same digest as the cost matrix):

```
    z = b + w_mal · logit(m(x)) + w_auto · logit(a(x))
    p = σ(z)           logit(·) clamps its argument to [ε, 1 − ε],   ε = 10⁻⁶
```

with the shipped configuration setting **b = 0.0**, **w_auto = 0.0** and
**w_mal = 1.0** (implemented by `fuse()` in `adf/policy/engine.py`). In other words,
the automation axis carries *zero weight in the hostility belief*, the belief equals
the malice score exactly. This is a deliberate consequence of the
argument above and of the bot-detection literature [35], [36]: automation is not
evidence of hostility. It was verified against the logs rather than merely against
the configuration; across 12,954 scored requests in an audit, the belief equals the
malice score exactly within the documented 10⁻⁶ clamp, while the automation score
ranges over its whole domain.

The clamp exists so that the log-odds transform used in the belief update never
diverges.

#### The Bayesian update on a bite

When a probe is deployed and the client subsequently acts on it, the session's
malice belief is updated in log-odds space by that bait's measured likelihood
ratio. The proxy keeps one accumulator per session, `bite_logodds`, and the update
is applied *before* the meter is scored, so that a request which acts on a planted
bait raises the belief on that very request:

```
    bite detected:   bite_logodds ← bite_logodds + ln Λ⁺
    every request:   m_eff = σ( logit(m(x)) + bite_logodds )
                     p     = fuse(a(x), m_eff)           (= m_eff under the shipped weights)

    where   Λ⁺ = β_attack / β_benign          (the bite likelihood ratio)
```

Here β_attack is the probability that a hostile session bites this bait when shown
it, and β_benign the probability that a benign session does. Both are **measured**
in a dedicated calibration round rather than assumed; Section 3.3.3 gives the
estimator and Table 32 the values.

Two properties of the implemented update are easy to mis-state and are therefore
set down explicitly. First, **there is no update on an ignored probe**. The
complementary likelihood ratio Λ⁻ = (1 − β_attack)/(1 − β_benign) is computed by
`negative_likelihood_ratio` in `adf/policy/voi.py`, and is printed by
`python -m adf.policy` and shown on the dashboard, but nothing in the live request
path applies it to the belief. The only consequence of an unbitten exposure is that
a counter, `bait_exposures[bait_id]`, is incremented at injection time; that
counter feeds the survival discount (1 − β_attack)^k of Section 3.3.2, which lowers the
*value of probing again* rather than the *belief that the session is hostile*.
Dropping the Λ⁻ update is a conservative simplification: an ignored bait is weak
evidence of innocence (Λ⁻ lies between 0.21 and 0.49 for the library), and not
crediting it can only keep a session's belief higher than a full Bayesian update
would. Second, **a bait is not retired by being bitten**. The engine keeps every
issued bait registered, so each later request that again carries the token (a
repeated submission of the planted parameter, for example) is a bite again and
adds ln Λ⁺ again. The belief after *n* bite-bearing requests is therefore
`logit(m) + n·ln Λ⁺` rather than a single step; this is intended, because a
client that keeps exercising a trap is repeatedly demonstrating the behaviour the
trap was built to expose, and the belief saturates at the clamp in any case.

This is ordinary Bayesian evidence accumulation, and its correctness is precisely
why the two rates must be measured rather than chosen. A likelihood ratio invented
by the designer is a free parameter in disguise.

![The life of one request: client to reverse proxy, session identity, feature extraction, dual meter, cost policy, then PASS, BAIT or DIVERT, all written to an append-only hash-chained log.](../figures/architecture.svg)

**Figure 9: Life of a single request through the framework** The loop is the
important part: a bait deployed on one request is only evidence when a *later*
request in the same session does or does not act on it. This is why the framework is
session-scoped rather than request-scoped, and why session identity (Section 3.3.5) is a
security-relevant component rather than plumbing.

### 3.3.2 Pricing the Probe as an Information Purchase

This subsection contains the core contribution and is developed in full, because
every number in Chapter 4 depends on it.

#### The cost model

Every combination of true session label and defender action is assigned a cost.
These numbers were written down, hashed and committed **before any evaluation data
existed**, and the hash is verified on every load, the file cannot be edited after
results are seen without the system refusing to run.

**Table 27: The frozen cost matrix**

| | **PASS** | **BAIT** | **DIVERT** |
|---|---:|---:|---:|
| **Session is benign** | 0 | 1 | 200 |
| **Session is an attack** | 25 | 25 | −20 |

Each entry encodes a judgement, and each is worth stating explicitly:

- **benign / PASS = 0.** The correct outcome. The baseline against which every
  other cost is measured.
- **benign / BAIT = 1.** A real user was shown a probe and did not notice, because
  the invisibility gate guarantees the rendered page is unchanged. This is
  deliberately *not* zero. Setting it to zero would assert that the gate is perfect,
  and would also make baiting a **free action**, which would let the policy probe
  everybody with no penalty. The value of 1 prices the residual risk that a defective
  bait escapes the gate, and it is what forces the policy to be selective.
- **benign / DIVERT = 200.** A real user sent into a fake copy of the application:
  the outcome that must almost never happen. Priced at 200 times a wasted probe, so
  that the policy demands overwhelming evidence before diverting. This ratio is a
  direct consequence of the base-rate argument [6].
- **attack / PASS = 25.** A missed attack.
- **attack / BAIT = 25.** *The same as passing.* This is essential and easy to
  overlook: baiting confers **no immediate benefit**, because the request still
  reaches the real application. Whatever the attacker was going to accomplish on this
  request, they still accomplish. The probe's worth lies entirely in the future.
- **attack / DIVERT = −20.** Negative, i.e. a gain: the attacker is contained inside
  a decoy where their actions are recorded and harmless.

#### Why cost alone yields no middle action

Let *p* be the belief that the session is hostile. Expected costs are:

```
    E[C(pass)]   = (1 − p)·0   + p·25   = 25p
    E[C(bait)]   = (1 − p)·1   + p·25   = 1 + 24p
    E[C(divert)] = (1 − p)·200 + p·(−20) = 200 − 220p
```

Now subtract:

```
    E[C(bait)] − E[C(pass)] = (1 + 24p) − 25p = 1 − p
```

For every belief strictly below certainty, **1 − p > 0**. Therefore:

> **Property 0.** Under cost accounting alone, baiting is *strictly worse* than
> passing at every belief *p* < 1. The BAIT band is empty everywhere.

The rule collapses to a two-action policy with a single boundary where passing and
diverting cross:

```
    25p = 200 − 220p   ⟹   245p = 200   ⟹   p* = 200/245 = 0.8163
```

![Expected cost of pass, bait and divert plotted against belief, under cost accounting alone. The bait line lies strictly above the pass line at every belief below 1, so it is never the minimum; pass and divert cross at p = 0.8163.](../figures/cost-curves.svg)

**Figure 10: Expected cost of each action under cost accounting alone** The bait
line never dips below both others, at any belief. The BAIT region is empty, and the
rule reduces to a single PASS/DIVERT boundary at 0.8163.

This is not a defect in the cost table; it is the **most important structural fact
in the design**. It means the middle action cannot be recovered by adjusting a
threshold, because there is no threshold to adjust. The region does not exist.
Anything that produces a middle band must come from somewhere other than immediate
cost.

#### The information term

What cost accounting omits is that a probe may *change what the defender does next*.
That is exactly the object Howard [32] formalised.

Let *Z* denote the observation the probe produces: `bite` or `no-bite`. Before
probing, the defender's best achievable expected cost is

```
    min_a E[C(a) | p]
```

After observing *Z*, the belief becomes a posterior *p′*, and the defender may
choose a different action. The expected best cost *after* observing is

```
    E_Z[ min_a E[C(a) | p′] ]
```

The **expected value of sample information** is the difference:

```
    V(p) = min_a E[C(a) | p]  −  E_Z[ min_a E[C(a) | p′] ]
```

Concretely, with the bait's measured rates:

```
    P(bite)    = p·β_attack + (1 − p)·β_benign

    p′(bite)   = p·β_attack / P(bite)                                  (Bayes)

    p′(no)     = p·(1 − β_attack) / (1 − P(bite))

    V(p) = min_a E[C(a) | p]
           − [ P(bite)·min_a E[C(a) | p′(bite)]
             + (1 − P(bite))·min_a E[C(a) | p′(no)] ]
```

The **effective cost of baiting** is then its immediate cost minus the value of what
it buys:

```
    effective(bait) = E[C(bait)] − V(p) = 1 + 24p − V(p)
```

and the policy selects whichever of `pass`, `effective(bait)`, `divert` is least.

#### Three properties of V(p)

**Property 1 — V(p) ≥ 0 for all p (information never hurts).**
`min_a E[C(a) | p]` is a minimum of affine functions of *p*, and a minimum of affine
functions is concave. Jensen's inequality applied to the posterior mean of the belief
gives `E_Z[min_a E[C(a) | p′]] ≤ min_a E[C(a) | p]` immediately, hence V(p) ≥ 0.
This is a standard lemma and **not a contribution of this work**; the report claims
the application, not the mathematics. It is nevertheless enforced as a runtime
invariant with a test (`test_information_is_never_harmful`), which is a stronger and
more checkable statement than an informal assertion that "bait is cheap".

**Property 2, V(0) = V(1) = 0 (the band is bounded on both sides by construction).**
When the belief is already certain, no observation can change the decision, so the
probe is worth exactly nothing. The BAIT band therefore *cannot* swallow the whole
probability range and *cannot* be widened by tuning; its edges are pinned by the cost
geometry at both ends.

**Property 3. The band exists exactly where V(p) exceeds the residual cost of
baiting.** BAIT is chosen when `effective(bait)` is least, i.e. when

```
    V(p) > E[C(bait)] − min( E[C(pass)], E[C(divert)] )
```

Since Property 0 established that the right-hand side is 1 − p > 0 on the passing
side, the band opens only where the information value strictly exceeds that residual.

#### The derived bands

Applying the arithmetic above to the frozen table and the calibrated bait library
(Table 32) yields:

```
    PASS      p  <  0.0647
    BAIT      0.0647  ≤  p  <  0.8793
    DIVERT    p  ≥  0.8793
```

![The same three cost curves with the expected value of sample information subtracted from the bait line. The bait line now dips below both others over a middle interval, producing three regions: PASS below 0.0647, BAIT from 0.0647 to 0.8793, and DIVERT above 0.8793.](../figures/decision-bands.svg)

**Figure 11: The derived band after subtracting the value of information** Compare
directly with Figure 10. The only change is that the bait line has been lowered by
V(p); the middle region appears, and both of its edges are consequences of that
subtraction rather than choices.

**Table 28: Derived action bands under the frozen cost table**

| Boundary | Value | Origin |
|---|---:|---|
| `pass_to_bait` | **0.06465** | Where V(p) first exceeds the residual cost of baiting |
| `bait_to_divert` | **0.8793** | Where diverting becomes best even after the probe's value is credited |
| Cost-only boundary | 0.8163 | Where PASS and DIVERT cross with no information term |

Two observations follow, and the second is the one a reader should carry away.

First, **neither edge was chosen**. Both are outputs of the arithmetic. Changing them
requires changing either the cost table (which is hashed and frozen) or the measured
bite rates (which come from a calibration round with recorded counts).

Second, notice **which way the upper edge moved**. Introducing the probe raised the
divert threshold from 0.8163 to 0.8793. A system that can probe is therefore *more
reluctant* to divert an honest user than the same system without one, because it now
has a cheaper way of resolving its uncertainty and no longer needs to gamble. This
was not a design goal and was not anticipated; it falls out of the arithmetic. It is
also, as Chapter 4 shows, the property that buys the zero-benign-diversion result:
the highest belief any benign session in the corpus reaches is 0.829, and the derived
divert edge sits at 0.879, above all of them.

#### The pricing worked through at one belief

The arithmetic of this section is easiest to trust when it is followed once with real
numbers. Take a session that has logged in once and done nothing else, the commonest
state in the corpus, at belief p = 0.475841 (Table 26), and the authentication bait
`B-AUTH-1` (β_attack = 0.5797, β_benign = 0.0056, so Λ⁺ = 103.5179).

```
    immediate costs at p        pass   = 25p            = 11.896025
                                bait   = 1 + 24p        = 12.420184
                                divert = 200 − 220p     = 95.314980
    best action now             PASS at 11.896025

    P(bite) = p·β_attack + (1 − p)·β_benign             = 0.278780
    posterior if it bites        p′ = 0.989471  → best action DIVERT at -17.683610
    posterior if it does not     p′ = 0.277302  → best action PASS at 6.932561

    EVSI = 11.896025 − [ 0.278780 × (-17.683610) + 0.721220 × 6.932561 ]
         = 11.825968
    effective cost of probing    = 12.420184 − 11.825968 = 0.594216
```

Probing is cheaper than passing by a wide margin, so the rule probes. The reason is
visible in the two branches: a bite would move the belief to 0.9895, where diverting
is worth -17.6836 (a negative cost, because diverting an attacker is a gain in the
frozen table), while silence leaves a belief at which passing is cheaper than before.
The probe is valuable because the two answers it can return lead to *different best
actions*; an observation that could not change the decision would be worth nothing
(Property 2 below).

The survival discount then governs repetition. After *k* unbitten exposures of the
same bait the value is multiplied by (1 − β_attack)<sup>k</sup>:
0.4203 after one, 0.1767 after two, 0.0742 after three and
0.0312 after four, so the value of showing `B-AUTH-1` again
falls from 11.8260 to 4.9705, 2.0891, 0.8780 and
0.3690. A probe costs 1 − p = 0.5242 more than passing
at this belief, so after three unbitten exposures the bait is still worth showing
(value 0.8780), but after four it is not: an attacker who has ignored
`B-AUTH-1` four times is not shown it a fifth time. This is the convergence to passive
detection described below.

Table 29 repeats the comparison across the belief range with all five baits
available and no prior exposures, using `choose_action` from `adf/policy/voi.py`, the
function the live policy calls.

**Table 29: Expected costs, value of information and the chosen action at selected beliefs**

| Belief p | E[C(pass)] | E[C(bait)] | E[C(divert)] | Best bait | EVSI | Effective bait cost | Action |
|---|---:|---:|---:|---|---:|---:|---|
| 0.03 (below the band) | 0.7500 | 1.7200 | 193.4000 | — | 0.0000 | 1.7200 | **PASS** |
| 0.06465 (lower edge) | 1.6162 | 2.5516 | 185.7770 | B-IDOR-2 | 0.9364 | 1.6152 | **BAIT** |
| 0.1 | 2.5000 | 3.4000 | 178.0000 | B-IDOR-2 | 2.1812 | 1.2188 | **BAIT** |
| 0.163251 (empty session) | 4.0813 | 4.9180 | 164.0848 | B-IDOR-2 | 4.4083 | 0.5097 | **BAIT** |
| 0.3 | 7.5000 | 8.2000 | 134.0000 | B-IDOR-2 | 9.2234 | -1.0234 | **BAIT** |
| 0.475841 (one ordinary login) | 11.8960 | 12.4202 | 95.3150 | B-IDOR-2 | 15.4151 | -2.9949 | **BAIT** |
| 0.6 | 15.0000 | 15.4000 | 68.0000 | B-IDOR-1 | 19.9047 | -4.5047 | **BAIT** |
| 0.75 | 18.7500 | 19.0000 | 35.0000 | B-IDOR-1 | 25.8409 | -6.8409 | **BAIT** |
| 0.816327 (cost-only boundary) | 20.4082 | 20.5918 | 20.4081 | B-IDOR-1 | 28.4656 | -7.8738 | **BAIT** |
| 0.85 | 21.2500 | 21.4000 | 13.0000 | B-IDOR-1 | 21.5483 | -0.1483 | **BAIT** |
| 0.8793 (upper edge) | 21.9825 | 22.1032 | 6.5540 | B-IDOR-1 | 15.5294 | 6.5738 | **DIVERT** |
| 0.95 (above the band) | 23.7500 | 23.8000 | -9.0000 | B-IDOR-1 | 1.0058 | 22.7942 | **DIVERT** |

The table makes three points concrete. At p = 0.03 the information is worthless
(EVSI 0), because no answer the probe could return would move the decision away from
passing; a little higher, but still below the lower edge, it acquires some value, but
less than the premium of 1 − p that a probe costs over passing. At the cost-only boundary p = 0.816327, where passing and diverting cost
the same, the information is worth the most it is worth anywhere (28.4656), because
that is where the decision is most finely balanced. And at the upper edge the value
has fallen to 15.5294, just short of the 15.5492 by which probing would have to beat
diverting, so the rule diverts. The best bait also changes across the range: with
all five applicable, `B-IDOR-2` (the higher likelihood ratio of the two high-β baits)
has the largest value of information from p = 0.05095 up to 0.57305, and `B-IDOR-1`
(the highest attack bite rate) from there upward; below 0.05095 the most valuable bait is
`B-SQL-2`, but there its value is still less than the cost of probing.

#### Sensitivity of the conclusions

Two quantities in the derivation are estimates rather than givens: the cost ratio and
the attacker bite rate β_attack. If the structural conclusions depended on their
exact values, the result would be fragile. They do not.

Sweeping **β_attack across [0.05, 0.99]** and the **divert-to-miss cost ratio from
0.5 to 128** leaves both structural facts intact throughout: the BAIT band remains
non-empty, and the divert threshold never falls below the cost-only boundary of
0.8163. Only the *width* of the band and the *level* of conservatism move.

![Both derived band edges plotted against the attacker base rate beta from 0.05 to 0.99, with the cost-only boundary of 0.8163 marked as a horizontal reference. The divert edge stays above the reference throughout and the band never closes.](../figures/beta-invariance.svg)

**Figure 12: Invariance of the band across β_attack** The upper edge stays above the
cost-only boundary for every value in the plausible range, and the band never closes.
Neither the existence of the third action nor the direction of the safety guarantee
is an artefact of the two estimated numbers.


The same sweeps are recorded as data. Table 30 is the β sweep stored in
`data/eval/beta_sweep.json`: a single bait whose benign bite rate is fixed at 0.0067
(the value measured for `B-IDOR-2`) and whose attack bite rate is varied over 13
points, five of which are the calibrated rates of the shipped baits. Table 31 is the
cost sweep stored in `data/eval/cost_sweep.json`: the full five-bait library, with the
ratio of the cost of diverting a benign user to the cost of missing an attacker varied
from 0.5 to 128 (the frozen table's ratio is 200/25 = 8). The automated test suite
checks the same two properties over a wider grid (β_attack from 0.05 to 0.99, the cost
ratio up to 128) every time it runs.

**Table 30: Sensitivity of the band to the attack bite rate (β_benign = 0.0067)**

| β_attack | Λ⁺ | PASS→BAIT edge | BAIT→DIVERT edge | Band width | Band non-empty | Divert edge ≥ 0.816327 |
|---|---:|---:|---:|---:|---|---|
| 0.1 | 14.93 | 0.34215 | 0.82305 | 0.4809 | yes | yes |
| 0.2 | 29.85 | 0.20635 | 0.8308 | 0.6244 | yes | yes |
| 0.3 | 44.78 | 0.14775 | 0.8387 | 0.6909 | yes | yes |
| 0.4 | 59.7 | 0.11505 | 0.8467 | 0.7317 | yes | yes |
| 0.5 | 74.63 | 0.09425 | 0.8549 | 0.7607 | yes | yes |
| 0.5125 (calibrated) | 76.49 | 0.09215 | 0.85595 | 0.7638 | yes | yes |
| 0.5632 (calibrated) | 84.06 | 0.08455 | 0.86015 | 0.7756 | yes | yes |
| 0.5797 (calibrated) | 86.52 | 0.08235 | 0.86155 | 0.7792 | yes | yes |
| 0.7 | 104.48 | 0.06915 | 0.8718 | 0.8026 | yes | yes |
| 0.7527 (calibrated) | 112.34 | 0.06465 | 0.87635 | 0.8117 | yes | yes |
| 0.7941 (calibrated) | 118.52 | 0.0615 | 0.87995 | 0.8185 | yes | yes |
| 0.8 | 119.4 | 0.06105 | 0.88045 | 0.8194 | yes | yes |
| 0.9 | 134.33 | 0.05465 | 0.88935 | 0.8347 | yes | yes |

**Table 31: Sensitivity of the band to the cost ratio (five-bait library)**

| Divert/miss cost ratio | Cost of a benign divert | Cost-only boundary | PASS→BAIT edge | BAIT→DIVERT edge | Band width | Band non-empty | Divert edge ≥ cost-only |
|---|---:|---:|---:|---:|---:|---|---|
| 0.5 | 12.5 | 0.217391 | 0.03105 | 0.30455 | 0.2735 | yes | yes |
| 1.0 | 25.0 | 0.357143 | 0.03335 | 0.4721 | 0.4388 | yes | yes |
| 2.0 | 50.0 | 0.526316 | 0.03795 | 0.64375 | 0.6058 | yes | yes |
| 4.0 | 100.0 | 0.689655 | 0.047 | 0.7841 | 0.7371 | yes | yes |
| 8.0 (frozen) | 200.0 | 0.816327 | 0.06465 | 0.8793 | 0.8146 | yes | yes |
| 16.0 | 400.0 | 0.898876 | 0.098 | 0.93585 | 0.8378 | yes | yes |
| 32.0 | 800.0 | 0.946746 | 0.1491 | 0.9669 | 0.8178 | yes | yes |
| 64.0 | 1600.0 | 0.972644 | 0.2349 | 0.9832 | 0.7483 | yes | yes |
| 128.0 | 3200.0 | 0.986133 | 0.36335 | 0.99155 | 0.6282 | yes | yes |

Two regularities in Table 30 are worth naming. The band widens monotonically as
β_attack rises, from 0.4809 at 0.1 to 0.8347 at 0.9, because a bait that attackers
take more often is a better instrument and is worth deploying over a wider range of
beliefs. And the lower edge at β_attack = 0.7527 is 0.06465, the shipped lower edge
exactly, because in the shipped library it is `B-IDOR-2` (β_attack 0.7527,
β_benign 0.0067) that sets the PASS→BAIT boundary; the shipped upper edge of 0.8793 is
set by `B-IDOR-1` instead, which is why no single row of this one-bait sweep reproduces
both edges. In Table 31 the cost-only boundary itself moves strongly with the ratio,
from 0.217391 to 0.986133, as it should, since a costlier false divert demands more
certainty before diverting; the divert edge moves with it and stays above it in every
row.

#### Behaviour against an adaptive adversary

An attacker who learns that probes exist can simply refuse them. The design's
response is not to claim this cannot happen, but to make the consequence bounded.

Each unrewarded exposure of the same bait decays its surviving information value by a
**survival discount**:

```
    V_k(p) = V(p) · (1 − β_attack)^k          k = number of prior unrewarded exposures
```

The reasoning is Bayesian: if a hostile session bites with probability β_attack when
shown a bait, then a session that has been shown it *k* times and never bitten is
progressively less likely to be the kind of session that would. As *k* grows, V_k(p)
falls geometrically toward zero. Once it is negligible, the effective cost of baiting
is its immediate cost, which Property 0 showed is strictly above passing, and the
three-action rule **collapses back to the two-action rule** the passive baseline
already implements.

![The value of information V(p) plotted against the number of prior unrewarded exposures k, decaying geometrically toward zero.](../figures/evsi-decay.svg)

**Figure 13: Value of information decaying over repeated unrewarded exposures** As
V falls toward zero the effective cost of baiting rises to its immediate cost, which
is strictly above passing, and the three-action rule collapses to the two-action rule.

> **Limiting-rule guarantee.** Against an adversary who refuses every probe, the
> policy converges to the passive two-action policy as exposures accumulate. It
> therefore cannot be *asymptotically* worse than the detector it is built on.

The guarantee is deliberately stated as a limiting property and not as per-session
dominance, because per-session dominance is false and Chapter 4 reports the cases
where it fails: 197 of 11,880 matched attack sessions go the other way, where the
probing arm defers a diversion that the passive arm would have made.

### 3.3.3 The Bait Library and the Invisibility Gate

#### What a bait is

A bait is a small piece of content added to a response that a real browser will never
display and that a client reading raw traffic will see. Every bait must satisfy four
rules, and the fourth is enforced mechanically:

| Rule | Meaning | Enforced by |
|---|---|---|
| **Plausible** | A bait that looks planted warns the attacker the site is defended | Design review |
| **Inert** | Following it must never grant real access or trigger real behaviour | Design and tests |
| **Unique** | Content is randomised per session, so no fixed string can be published and burn the bait permanently | Token suffix drawn from an RNG seeded with (seed, session id, bait id) in `build_bait`; name baits are fixed by construction (see below) |
| **Invisible** | Must hold a passing invisibility certificate before it may be served | Run-time certificate check |

#### The shipped library

**Table 32: The shipped bait library and its calibrated effectiveness**

| Bait | Category | Fires when | What is injected | Channel (code) | Bite signal | β_attack | β_benign | Λ⁺ |
|---|---|---|---|---|---|---:|---:|---:|
| `B-SQL-1` | sqli | A quote or comment character appears in a parameter | Verbose fake DB error naming a non-existent table | HTML comment | A later request referencing that table | 0.5632 | 0.0081 | 69.5 |
| `B-SQL-2` | sqli | Repeated malformed parameters | Fake column list inside an HTML comment | HTML comment | A query using any of those column names | 0.5125 | 0.0038 | 134.9 |
| `B-IDOR-1` | idor | Sequential identifier access detected | Unused extra field `ref_uid` in the JSON response | JSON field | Any request submitting that field | 0.7941 | 0.0192 | 41.4 |
| `B-IDOR-2` | idor | Object-reference tampering detected | Fake `internal_view` parameter named in an HTML comment | HTML comment | A request carrying that parameter | 0.7527 | 0.0067 | 112.3 |
| `B-AUTH-1` | auth | Several failed logins in one session | Failure message hints at `/auth/legacy/verify_{suffix}` | HTML comment | Any request to that path | 0.5797 | 0.0056 | 103.5 |
| ~~`B-AUTH-2`~~ | auth | Repeated OTP failures | Inert `mfa_debug_token` in the OTP failure response | JSON field | A request submitting that token | — | — | — |

The *Channel* column is the channel the code implements (`BAIT_SPECS` in
`adf/bait/baits.py`); the descriptive `location: error_text` in the YAML for `B-SQL-1`
and `B-AUTH-1` is the *kind* of text the payload imitates, and both are in fact
delivered as an HTML comment inserted before the closing `</body>` tag.
`B-SQL-2`'s rates are a **carried prior**, not a measurement: it was shown to no
attack session in the calibration round (fewer than the 30 required), and the
calibration report marks it "prior (rarely deployed / thin sample)". It is rarely
selected because the cost-optimal policy concentrates deployment on the
highest-value bait in each category.

`B-AUTH-2` is **withdrawn** and is listed only for completeness. Its channel requires
a JSON authentication response, and this target has none, `/login` and `/otp` both
return HTML, so it was shown to zero sessions while carrying a fabricated β_attack
of 0.45. Removing it is the correct action and is recorded here because a bait that
was designed, certified, and then withdrawn for lack of a surface is part of the
honest record.

#### Estimating the bite rates

Both rates come from a dedicated **calibration round** run before evaluation, using
the Jeffreys posterior mean of a Beta(½, ½) prior [39]:

```
    β̂ = (k + ½) / (n + 1)          floor: β̂_benign ≥ 0.0005
```

where *k* is the number of sessions that bit and *n* the number shown the bait. The
half in the numerator is what stops an observed zero from becoming a certainty: with
zero benign bites in 74 sessions, a naive estimate would give β_benign = 0 and hence
an infinite likelihood ratio, which is nonsense. The Jeffreys estimate gives
(0 + ½)/(74 + 1) = 0.0067.

Two properties of the resulting estimates matter:

1. **None of the deployed baits sits at the smoothing floor.** The five β_benign
   values in the library run from 0.0038 to 0.0192; the four that were measured
   (`B-SQL-1`, `B-IDOR-1`, `B-IDOR-2`, `B-AUTH-1`) come from samples of 25 to 88
   benign sessions, and the fifth, `B-SQL-2`, is the carried prior discussed above.
   A likelihood ratio computed against the floor would be a *bound* rather than a
   *measurement*, and it matters that none of them is.
2. **The estimate is deliberately unfavourable to the probe.** With zero benign
   bites observed, any smaller prior, or none at all, would push β_benign toward
   zero and the likelihood ratio toward infinity, making the probe look better. The
   Jeffreys choice is the conservative one.

A further property of the token design determines what evidence may legitimately be
carried across sessions. **Value baits**, where the bite signal is the client
submitting a planted *value*, carry a per-session suffix, so a token seen in
session B could only have come from session B, and cross-session reporting is valid.
**Name baits**, where the signal is the client using a planted parameter *name*,
do not, because the name is fixed. The implementation therefore reports cross-session
bites only for value baits, and Chapter 4's numbers respect that distinction.

#### The invisibility gate

The gate is built **before** any bait, and no bait may enter the library without a
passing certificate. For each candidate bait and each response it can inject into,
the gate performs four checks:

![The invisibility gate as a decision flowchart: a candidate bait must pass applicability, render-equality, parse and timing checks before a certificate is issued.](../figures/invisibility-gate.svg)

**Figure 14: The invisibility gate as a decision flowchart**

The first check deserves emphasis because it is counter-intuitive: the gate
**refuses a bait that applies to none of the corpus**. A bait that never fires cannot
be verified, and an unverifiable bait that nevertheless sits in the library is a
latent hazard.

**Table 33: Invisibility certificates for the deployed baits**

| Bait | Passed | Responses injected / tested | Median overhead (ms) | p95 overhead (ms) |
|---|:--:|---:|---:|---:|
| `B-SQL-1` | ✅ | 82 / 116 | 0.0116 | 0.0235 |
| `B-SQL-2` | ✅ | 82 / 116 | 0.0122 | 0.0212 |
| `B-IDOR-1` | ✅ | 34 / 116 | 0.1076 | 0.1263 |
| `B-IDOR-2` | ✅ | 82 / 116 | 0.0095 | 0.0168 |
| `B-AUTH-1` | ✅ | 82 / 116 | 0.0107 | 0.0213 |
| `B-AUTH-2` (withdrawn) | ✅ | 34 / 116 | 0.1163 | — |

The worst certified median overhead among deployed baits is **0.1076 ms** against a
ceiling of 0.5 ms, a factor of 4.6, and the worst 95th percentile is 0.1263 ms.
Four of the five baits sit between 41 and 53 times below the ceiling. These are the figures recorded in
the certificates that the freeze manifest hashes, so a reader can check them rather
than taking them on trust.

It should be stated plainly that the timing criterion is a **threshold on the
median**, not a formal equivalence test. A two-one-sided-tests procedure against a
pre-registered margin [70] would be the stronger claim, and it is named here as the
natural way to tighten the result rather than glossed over.

![One session request by request: suspicion accumulating, a probe placed, a bite, and the resulting diversion.](../figures/bait-lifecycle.svg)

**Figure 15: Bait life-cycle across one session** Note that the baited request is
*still forwarded* to the real application and still receives a real answer. The probe
adds information; it withholds nothing.

### 3.3.4 The Decoy Environment and the Fact Notebook

#### The problem a decoy must solve

Once a session is diverted, it must land somewhere that does not contradict itself.
If the decoy answers "user 1041 is Rakesh Malhotra" on one request and "user 1041 is
Priya Nair" two requests later, the deception has announced itself, and, per
Vetterl and Clayton [85], an attacker who can detect the deception is in a *better*
position than one who was never deceived, because they now know they are watched.

This is harder than it sounds because a decoy must generate content for a world that
does not exist, on demand, for arbitrary queries. Any generator that produces content
independently for each request will eventually contradict itself.

#### The Fact Notebook

The design separates **what the fake world contains** from **what generates it**.

The Fact Notebook is a **persistent key-value store with a precedence rule**. Every
entity the decoy has ever asserted, a user, a record, a file, a configuration value,
is written to it the first time it is needed, and a generated fact is **fixed on first
use**: on every subsequent request, the notebook is consulted *first*, and the
generator is never asked about a key the store already holds:

```
FUNCTION decoy_fact(kind, key):
    IF notebook.has(kind, key):
        RETURN notebook.get(kind, key)        # already asserted; must not change
    value ← generator.produce(kind, key)      # deterministic RNG or language model
    notebook.put(kind, key, value)            # precedence 0: generated or seeded
    RETURN notebook.get(kind, key)            # re-read, so concurrent callers agree
```

The consistency guarantee is a property of the **store**, not of the generator. This
is the design decision that makes the layer generator-agnostic: a deterministic
seeded generator and a language model both satisfy it, because neither is ever asked
the same question twice. The store is an *upsert* rather than a strictly write-once
table: a write replaces an existing row only when its precedence is at least that of
the row it replaces (generated and seeded facts carry precedence 0, a fact written
by the attacker's own actions carries 10). Generated facts are therefore stable not
because the database forbids a second write but because the access pattern is
read-before-write and the generator is deterministic, so even two concurrent first
requests for the same key produce the same value. Section 3.3.4 returns to the
data model.

![Decoy consistency with and without the Fact Notebook](../figures/diagrams/fig10-decoy-consistency.png)

**Figure 16: Decoy consistency with and without the Fact Notebook**

#### Target/decoy parity

Consistency of *content* is necessary but not sufficient. The decoy must also match
the real application's **surface**, or the difference itself becomes the tell. Parity
is enforced by tests rather than by inspection, and the tests assert equality in both
directions:

- **Route surfaces are identical.** A route present in the target but absent from the
  decoy would 404; a route present in the decoy but absent from the target is a tell.
  Both directions are asserted.
- **Status codes and content types match** on every shared path.
- **Unauthenticated access is gated identically**, the same redirect, the same code.
- **Bad logins are rejected identically**, including the message text.
- **The injectable surface matches**: a quote in a search parameter produces a 500
  with the same error shape in both.
- **Mundane files are byte-identical**, with exactly one deliberate exception: the
  decoy's `service.ini` contains a planted credential that the real one does not.
  That single asymmetry is the point of the decoy, and the test asserts it in both
  directions.

Crawler-facing files (`robots.txt`, `sitemap.xml`, `favicon.ico`) are served by both
applications. This is not cosmetic: an earlier version diverted a benign crawler
because 404s on these standard paths inflated its error ratio.

### 3.3.5 Tamper-Evident Logging and the Frozen Model

#### Hash-chained decision log

Every decision is written to an append-only store whose records are chained by hash,
following Schneier and Kelsey [69]:

```
    H_i = SHA256( H_{i−1} ‖ "\n" ‖ canonical_json(R_i without its integrity block) )
```

where R_i is the record (its timestamp is one of its fields), `canonical_json` is the
sorted-key, compact-separator serialisation of `adf/schema.py`, and H_{i−1} the
previous record's hash (64 zeros for the first record). A later edit to any record breaks the chain from that point onward and is
detectable by recomputation. Each record carries the request, the extracted features,
both axis scores, the fused belief, the action taken with the expected costs that
justified it, any bait injected with its certificate reference, any bite detected
with its likelihood ratio, and a labels block that the proxy deliberately leaves at
"unknown": ground-truth labels live in a separate sidecar file and are joined to the
log only when the evaluation dataset is built.

#### Session identity

Because evidence accumulates across a session, session identity is security-relevant.
The proxy mints a cookie on first contact. A coarse IP-plus-user-agent fingerprint
fallback exists and defaults to **off**, which is the honest default: enabling it by
default would let the framework claim robustness against session-resetting attackers
that the shipped configuration does not have. Section 4.3.8 reports a real tool that
exploits exactly this, and reports both what happens with the fallback off and what
happens with it on.

#### Fail-open

Scoring, pricing and injection all sit between the client and the real application, so
a fault in any of them is a fault in front of production traffic. The proxy therefore
**fails open**: if the feature extractor, the meter or the policy raises an exception,
the request is served normally, the fault is recorded with the decision marked
failed-open, and no session is diverted on the strength of a component that did not
run. Failing closed would turn a defect in the detector into an outage for legitimate
users, a worse failure than missing an attack, and the cost table already says so.

This leaves an obvious question about the evaluation: how should a failed-open request
count in a recall figure? The question was settled by checking rather than by ruling.
Across the **875,703 decisions recorded in the reported runs, the fail-open path was
taken zero times**, so no number in this report depends on the answer.

#### The frozen model

Before evaluation, a manifest hashes everything a decision depends on:

```
freeze():
    state ← {
      cost_table     : sha256(costs.yaml),
      features       : { version, sha256(ordered feature-name list) },
      meter          : sha256(trained meter weights),
      schema         : fingerprint(record schema),
      bait_library   : { calibrated?, sha256(per-bait β_attack, β_benign) },
      certificates   : { count, sha256(all invisibility certificates) }
    }
    REFUSE if not state.bait_library.calibrated     # no priors in a frozen model
    WRITE manifest ← state + { timestamp, policy version, seed }

require_frozen():                       # called before ANY reported number
    m ← load_manifest()
    RAISE if m is absent
    FOR each component c in m:
        RAISE if recompute(c) ≠ m[c]    # loud, and names which one moved
```

Two details carry the weight. The feature **list** is hashed, not merely its version
number, so reordering or renaming a feature invalidates a model trained against it,
turning the failure mode where weights and features drift out of step into a start-up
error rather than a silent misprediction. And the refusal is placed at the *reporting*
boundary: a developer may run the stack while iterating, but no tool will emit a
number against a model it cannot vouch for.

The cost table is protected more strictly still. Its loader verifies the hash on
**every load**, so a moved cost table stops every component that makes a decision, not
merely the reporting tools.

## 3.4 Design Constraints

The framework operates under constraints that are technical, legal, economic, ethical
and practical. Each shaped the architecture, and several ruled out designs that would
otherwise have been attractive.

### 1. Safety and non-interference constraints

The hardest constraint, and the one that most shaped the design, is that **the
defence must be invisible to legitimate users**. A security control that honest users
can perceive has not removed a cost; it has moved it. This produced three concrete
requirements:

- Injected content must not change the rendered page, enforced by the gate, not
  promised.
- Injected content must not add perceptible latency, median overhead is certified
  below 0.5 ms, and measured at 0.11 ms in the worst deployed case.
- Following a bait must never grant access or change state, baits are inert by
  design and by test.

### 2. Regulatory and privacy constraints

The framework observes user behaviour, which brings data-protection obligations under
regimes such as the GDPR. Three design responses follow. Features are computed from
request metadata rather than from content wherever possible. No behavioural biometric
requiring client-side instrumentation, mouse movement, keystroke dynamics, is
collected, even though the bot-detection literature [36] shows these are effective;
the privacy cost was judged too high for the benefit. And logs are structured so that
the audit trail can be retained while personal identifiers are minimised.

A deception system also raises a question the technical literature often skips: is it
*ethical* to lie to a visitor? The position taken here is that the deception is
proportionate because it is (a) inert, (b) invisible to anyone not probing the
application, and (c) triggered only by behaviour the visitor chose. A user who never
submits a token that appears only inside an HTML comment never encounters any of it.

### 3. Economic and computational constraints

The framework sits in the request path, so every millisecond is paid on every
request. This ruled out a design in which a language model is consulted during
scoring or during response generation: a model call inside a response would make the
decoy measurably slower than the real site, and a slow decoy is a detectable decoy.
The consequence is the architectural seam of Section 3.3.4, generation happens *outside*
the request path, and the notebook serves at database speed.

What that constraint actually costs is worth stating rather than assuming. The
priced decision is arithmetic on numbers the session record already holds. The
information term of Section 3.3.2 is a closed-form expression, a minimum over three straight
lines, a Bayes update, and a weighted sum of two more minima, so it is evaluated
directly instead of being estimated by sampling. Nothing in the decision path
iterates. The only component whose runtime is separately certified is bait injection,
where the invisibility gate refuses any bait exceeding the overhead budget; the worst
certified median among the five deployed baits is **0.1076 ms** (Section 3.3.3), which is
negligible against a database-backed page render.

What has **not** been measured is the end-to-end latency the framework adds to a
request under production load. Every timing figure in this report comes from the
certificate harness on a single machine, not from a loaded deployment, and no
throughput or concurrency testing was carried out. The design argument above is
therefore about why the cost *should* be small, not evidence that it is small at
scale. This is recorded again among the limitations in Section 4.6.

### 4. Fairness, safety and ethical constraints

A model that produces biased risk scores denies access unfairly. Three mitigations
apply. The two axes are inspectable, and the fusion weights are explicit rather than
learned. The removal of `mal_seq_id_run` and `mal_touched_sensitive` was in part a
fairness fix: those features penalised a *class of legitimate client* rather than a
behaviour. And the decision rule is fully explainable, for any session, the log
records the belief, the expected cost of each action, and which comparison decided it.

### 5. Implementation feasibility constraints

The system had to be buildable by a student team in a semester on a single laptop.
This favoured a Python stack (FastAPI [64], httpx, scikit-learn, SQLite) over a
distributed one, and favoured a **simulated adversary** over live traffic, since no
ethical source of real attack traffic against a live application was available. That
choice is the origin of the most significant limitation in Chapter 4, and it is
reported there rather than defended.

### 6. Evaluation-integrity constraints

Because the project makes a causal claim, the evaluation had to be designed to be
hard to fudge, a constraint on *method* rather than on the artefact:

- the model is frozen and hashed before evaluation, addressing data snooping [5];
- traffic is seeded and replayed so that arms differ only in the code path selected
  by one flag;
- the primary comparison was fixed before the runs and everything else is labelled
  exploratory;
- an industry-standard ruleset is replayed on identical traffic, addressing the
  inappropriate-baseline pitfall [5];
- the effect of the probe is identified by randomisation rather than inferred from
  a between-system comparison.

### 7. Social and political constraints

Deception technology is unevenly regulated and unevenly trusted. A defence that lies
to visitors invites reasonable questions about proportionality and about what happens
when it misfires. The design's answer is the cost table: the asymmetry between 200
for diverting a benign user and 25 for missing an attack is an explicit, auditable
statement that the system would rather miss eight attacks than wrongly divert one
real person.


### 8. Environmental constraints

The framework is software and has no manufacturing footprint; its environmental cost is
the energy used by computation. Two design choices keep that small. The detector is a
pair of logistic regressions, which train in seconds and score a request with one dot
product per axis, instead of a model that needs a graphics processor; and every
experiment ran on a single laptop with no cloud resources. The heaviest computation, the
99-seed evaluation, is run only against a frozen model and never inside a tuning loop,
because nothing is tuned against it; it was re-run only when a defect was found and
corrected (Section 5.2). The optional language-model components
(the decoy generator and the autonomous attackers) run small local models and are not
needed by the detector at all.

### 9. Health constraints

The system poses no physical risk to anyone. The only people involved are the
participants of the human deception study, whose sessions last about twenty minutes
(`docs/HUMAN_STUDY.md`). Following the project's safety rules (`SAFETY.md`), participants
are told that they are taking part in a security experiment, no personal data is
collected from them, and the study's sample size is stated plainly when it is reported.
Being briefly deceived about which version of a test application one is using is the
only intervention.

### 10. Manufacturability and deployability constraints

For software, "manufacturability" is the ability to build and deploy the same system
reliably. The framework is written in one language with pinned dependency versions
(`requirements.txt`), starts with one command (`python -m tools.run_stack`), and ships a
container image based on `python:3.11-slim`; its model, cost table and bait library are
frozen artefacts whose hashes are verified before any result is produced. The
constraint also exposed a defect, recorded rather than hidden: the Compose file's proxy
service refers to a module that does not exist, so that one service cannot start as
written (Section 3.8.7), while the launcher script used for every experiment is unaffected.

### 11. Professional constraints

The project's conduct is bounded by its safety rules (`SAFETY.md`): work only in an
isolated environment bound to 127.0.0.1; never deploy the vulnerable application on the
public internet; attack only the project's own instance; use no real data at any point;
keep the planted credential fake; keep the decoy isolated from the real application and
its database; and review logs before any dataset is released. Professional honesty in
reporting is a constraint of the same kind. The specification requires that a negative
result be reported as the finding rather than adjusted away, and the report follows it:
the failed success criteria and the measurement errors found during the work are
reported in Section 5.2 rather than omitted.

## 3.5 Analysis and Feature Finalisation Subject to Constraints

The constraints of Section 3.4 were not applied after the design; each of them removed or
shaped a feature. Table 34 traces every constraint to the features it affected and to
the decision that resulted, so that the finalised feature set can be read as the outcome
of the constraints rather than as a list of preferences.

**Table 34: Constraints, the features they affected, and the finalised decision**

| Constraint | Feature affected | Finalised decision |
|---|---|---|
| Safety and non-interference | Request handling | Forward every request first; score after; fail open on any error |
| Safety and non-interference | Diversion | Divert only above a derived edge, which lies above the highest benign belief in the corpus |
| Safety (invisibility) | Bait channels | Only HTML comments, unused JSON fields and response headers; `B-AUTH-2` withdrawn; every bait certified |
| Regulatory and privacy | Client-side signals | No scripts injected into pages and no behavioural biometrics; request-side features only |
| Regulatory and privacy | Data | Synthetic users and records only; labels kept in a sidecar file |
| Economic and computational | Detector | Two logistic heads scored from JSON weights, not a deep model |
| Fairness and ethics | Automation | Automation carries no weight in the belief, so automated but harmless clients are not punished |
| Implementation feasibility | Session identity | Cookie first; fingerprint fallback built but off by default |
| Evaluation integrity | Model and costs | Frozen before evaluation, hashed, verified before any number is reported |
| Evaluation integrity | Attribution of the effect | Randomised holdout inside the full system |
| Social and political | Deployment | No public deployment; a research prototype |
| Environmental | Computation | Single machine; no cloud; small local models only where needed |
| Health | Human study | Informed participants; no personal data; short sessions |
| Manufacturability | Packaging | Pinned dependencies, one-command start, frozen artefacts |
| Professional | Conduct and reporting | Safety rules enforced; negative results reported |

The finalised feature set that results is the one described in Section 3.3 and evaluated in
Chapter 4: a two-axis meter whose belief depends on malice alone; a three-action policy
whose band is derived from the frozen cost table and five certified baits; a decoy whose
facts are fixed on first use and which replays pages a session saw before diversion; a
hash-chained log; and a frozen, verified model. Every feature that was built but not
adopted, the language-model generator as the default, the fingerprint fallback, the
calibrated belief, is kept in the code and documented, so that the decision not to use
it can be revisited with evidence rather than rebuilt from nothing.

## 3.6 Alternative Designs

Three architectures were considered. They differ in what actions the defender has
available and in how the choice among them is made.

### 3.6.1 Design 1: Passive Two-Action Detector

**Structure.** Extract features, score, threshold, allow or block. Deception, if
present at all, is a separate honeypot reached only after a session has been judged
hostile.

**Advantages.** Simple, fast, stateless per decision, easy to explain, and the
industry norm. There is exactly one parameter to tune and its effect is monotone and
intuitive. It has no novel failure modes, because everything about it is understood.

**Limitations.** It inherits the dilemma of Section 3.1 in full. In the uncertain middle it
must choose between two bad options, and its only response to uncertainty is to move
the threshold, which trades one error for the other. Against valid-syntax attacks it
has no purchase at all, because the requests contain nothing anomalous.

**Measured outcome.** This design was built and is reported as baseline **B2**. It
achieves recall 0.889 with 4 benign diversions out of 7,920, a strong result that
nonetheless leaves a large share of user-interface IDOR sessions uncaught.

### 3.6.2 Design 2: Always-On Honeytokens

**Structure.** The two-action detector, plus honeytokens planted in every response
regardless of belief, following the standard honeytoken pattern [91], [11], [40].

**Advantages.** Simple to reason about. There is no decision to make, so there is no
decision to get wrong. Maximum coverage: every attacker sees every trap. It removes
the need for a policy entirely.

**Limitations.** Three, and they compound.

First, **cost**. Under the frozen table, showing a probe to a benign session costs 1
unit each time. With 90 % of benign sessions receiving probes on this corpus, a policy
that probes unconditionally accumulates that cost across every honest visitor for the
entire life of the deployment.

Second, **burn**. A token that every visitor sees will eventually be catalogued and
published. This is the honeytoken-fingerprinting result [76] applied at scale: the
tokens become known, and a known token is worse than no token because its absence
becomes informative.

Third, and most importantly, **it answers the wrong question**. The literature gap of
Section 2.4 is precisely that honeytokens are deployed without regard to belief. Building
that again would reproduce the gap rather than close it.

### 3.6.3 Design 3: Priced Three-Action Policy (Proposed)

**Structure.** The two-axis meter of Section 3.3.1 produces a belief. A cost-derived policy
selects among PASS, BAIT and DIVERT, where the BAIT band's two edges are computed
from a frozen cost table and measured bite likelihood ratios rather than chosen. A
bite updates the belief in log-odds space; repeated unrewarded exposures decay the
probe's value geometrically. A diverted session lands in a state-consistent decoy.

**Advantages.**

- The middle action exists **only because information has value**, so it cannot be
  reproduced by tuning a threshold, Property 0 proves the band is empty under cost
  alone.
- Both edges are **derived**, so there is no free parameter to accuse of having been
  fitted.
- The upper edge moves **upward** relative to the cost-only boundary, making the
  system *more* cautious about diverting honest users than the passive design.
- The rule **degrades gracefully**: against an adversary who refuses every probe, it
  provably converges to the passive rule rather than to something worse.
- Probing is **selective**, so the burn and cost problems of Design 2 are bounded.

**Limitations and costs.**

- Substantially more complex: a bait library, an invisibility gate, a certificate
  mechanism, a decoy, a fact store and a calibration round all have to exist.
- It introduces a **new failure surface**, injection into live responses, which is
  why the gate exists and why fail-open is mandatory.
- It requires a **calibration round** to measure bite rates, which is additional
  experimental work that a threshold-tuned system does not need.
- Its benefit depends on the attacker actually reading responses. Against a purely
  blind injection engine the probe is unreachable by construction, and Chapter 4
  reports exactly that.

**Table 35: Comparison of the three candidate designs**

| Criterion | Design 1: Passive | Design 2: Always-on tokens | Design 3: Priced policy |
|---|---|---|---|
| Actions available | 2 | 2 (+ passive tripwire) | **3** |
| Middle action exists | No | Not a decision | **Yes, derived** |
| Free parameters in the policy | 1 threshold | 0 (no policy) | **0 — both edges derived** |
| Cost to benign users | 0 | 1 unit per benign session, always | **1 unit, only when uncertain** |
| Token burn risk | n/a | **High** — every visitor sees them | Low — selective and per-session randomised |
| Behaviour vs. bait-aware adversary | n/a | Tokens ignored, no fallback | **Converges to Design 1** |
| Handles valid-syntax attacks | Poorly | Only if the attacker trips a token | **Yes — the probe creates the evidence** |
| Implementation complexity | Low | Low–medium | **High** |
| Requires calibration round | No | No | **Yes** |
| Reported as | Baseline **B2** | Not built (subsumed) | **B4**, the proposed system |

## 3.7 Best Design Selection

**Design 3, the priced three-action policy, is selected.** The justification is
developed below against the criteria that matter for this problem.

**It is the only candidate that addresses the identified gap.** Design 1 reproduces
the dilemma; Design 2 reproduces the literature's timing gap. Only Design 3 makes
deception an instrument of the decision rather than a consequence of it or a
constant background.

**Its middle action is not a tuned parameter.** This is the decisive argument. A
reviewer confronted with a three-action system will ask where the two extra numbers
came from, and for Design 3 the answer is arithmetic that the reviewer can redo:
given the cost table and β, the edges follow. Property 0 goes further, under cost
alone the band is *empty*, so the third action cannot be produced by threshold
tuning at all. That is a much stronger position than "we chose 0.3 and 0.7 and it
worked well".

**It improves safety rather than trading it away.** The usual objection to adding an
action is that it must cost something somewhere. Here the arithmetic moves the divert
threshold *up*, from 0.8163 to 0.8793, because a defender with a cheap way to resolve
uncertainty need not gamble. Chapter 4 measures the consequence: **zero benign
diversions out of 7,920**, against 4 for the passive design, on the same traffic.

**It fails gracefully.** The survival discount guarantees convergence to Design 1
against a bait-aware adversary. The system therefore cannot be *asymptotically* worse
than the detector it is built on, a bound Design 2 cannot offer, since an ignored
always-on token contributes nothing and has no fallback.

**Its cost is selective rather than constant.** Probing only in the uncertain band
bounds both the nuisance cost and the token-burn risk that make Design 2
unattractive at scale.

**Its added complexity is contained by construction.** The complexity is real and is
not minimised here. But it is confined behind three seams that are each independently
testable: the invisibility gate (a bait either holds a certificate or is not served),
the fact store (consistency is a property of the store, not the generator), and
fail-open (a fault in any scoring component degrades to plain forwarding). The system
has 371 automated tests, all of which must pass before a model can be frozen.

**Honest counter-argument.** Design 3's benefit depends on an attacker who reads
responses. Against a purely blind injection engine, the probe is unreachable, not
ineffective, but unreachable, because nothing ever reads the planted content.
Chapter 4 measures this directly rather than assuming it away: against an otherwise
identical attacker that ignores response bodies, the bite rate is 0.000 and the
divert rate is 0.000; against one that reads them, both rise to 0.950. That is a
statement about the attacker model, not about the probe, and it is reported as such.
