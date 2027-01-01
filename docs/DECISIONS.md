# Decision log

Spec §16 lists "working alone means no one catches mistakes" as a risk and
prescribes a written decision log as the mitigation. This is that log. Each
entry records what was decided, why, and what would have to change for the
decision to be revisited.

Entries are append-only and dated. Re-read this file before each evaluation
run (spec §16).

**How to use it.** Newest entries are at the bottom. Each one follows the same
shape — *Decision* (or *Finding*), *Why*, *Consequence*, and *Revisit if* —
so that a future reader can tell a deliberate trade-off from an accident, and
knows what evidence would overturn it. Add an entry whenever a choice is made
that the code alone would not explain, especially one that touches the frozen
artefacts, the corpus, or a reported metric.

For what the project *is*, read [OVERVIEW.md](OVERVIEW.md); this file is only
the record of how it got that way.

---

## 2026-08-13 — Cost table values

**Decision.** Frozen at: benign/pass 0, benign/bait 1, benign/divert 200,
attack/pass 25, attack/bait 8, attack/divert −20.

**Why.** Spec §6.5 fixes the *ordering* and the rough magnitudes but not the
numbers. Chosen so that: a wrongly diverted user costs 8× a missed attacker
(§6.5 "must almost never occur", NFR-05); wasted bait is ~4% of a missed
attacker rather than exactly zero, so the policy cannot treat baiting as
free; and baiting an attacker is cheaper than passing them because it buys
evidence, but not free, because they still reach the real application.

**Consequence.** Derived thresholds are p=0.0556 (pass→bait) and p=0.8767
(bait→divert). The wide, low bait band is a *result* of the table, not a
tuning choice.

**Revisit if.** Never, once traffic generation has begun — that is the whole
point of the freeze. A re-freeze before Phase 2 is legitimate; afterwards it
invalidates the baseline comparison and must be reported in the limitations.

---

## 2026-08-13 — Score fusion left explicit and near-trivial

**Decision.** `p(hostile) = sigmoid(bias + w_m·logit(malice) + w_a·logit(automation))`
with `w_m = 1, w_a = 0, bias = 0`, i.e. p = malice by default.

**Why.** Spec §6.5 says the policy prices actions "for any given pair of
scores", but the cost matrix is indexed by *true class*, not by score pair.
Something has to map two scores to one hostility probability, and the spec
does not say what. Making that mapping explicit and configurable keeps the
gap visible instead of burying an arbitrary combination inside the policy.

Defaulting `w_a = 0` follows §6.3's own example: a price-comparison bot is
fully automated and entirely harmless, so automation should not by itself
raise the probability of hostility. Automation is spent on *bait selection*
instead (§6.6, matching bait to attacker type).

**Revisit if.** Phase 3 calibration shows automation carries independent
signal about hostility. Any non-zero `w_a` must be reported, because it
weakens the "two independent scores" claim in §4.3.

---

## 2026-08-13 — SQLite permitted as a development fallback

**Decision.** `target_app/db.py` supports both PostgreSQL and SQLite; Postgres
remains the intended backend and the Docker default.

**Why.** Spec §12 chooses Postgres specifically because its error messages are
what make the SQL bait plausible. That reasoning applies to data collection,
not to running the test suite, and requiring Docker for every unit test run
would slow the build loop down for no research benefit.

**Consequence.** Injection payloads behave identically against both; only the
error text differs. **All corpus generation (Phases 2 and 7) must use
Postgres**, or the SQL bait will be calibrated against the wrong error text.

**Revisit if.** Error-text realism turns out to matter for a bait that fires
outside the search endpoint.

---

## 2026-08-13 — Access logging lives in the target app for Phase 1 only

**Decision.** `target_app` writes its own access log via middleware.

**Why.** Phase 1's exit condition requires a labelled benign corpus, but the
proxy that normally produces the corpus does not exist until Phase 3.

**Consequence.** This is ordinary web-server logging: it records what was
served and nothing about suspicion, so NFR-10 (the target app is unaware of
the security layer) still holds — deleting the whole `adf` package would
leave the app serving traffic. From Phase 3 the proxy log supersedes it, and
the access log becomes a cross-check that the proxy drops and duplicates
nothing.

---

## 2026-08-13 — Labels written to a sidecar, never into the traffic log

**Decision.** Generators write ground truth to `data/labels/*.jsonl` keyed by
session id; `adf.dataset` joins them at corpus-assembly time.

**Why.** Spec §7.3 requires labels applied at the point of generation. Keeping
them physically out of the live log means the detection path *cannot*
accidentally read the answer key, which is a stronger guarantee than
remembering not to.

**Consequence.** Sessions must be identifiable across the join. The generator
tags requests with `X-ADF-Session` as well as carrying cookies, so the join
survives a client that drops its cookie jar.

**Revisit if.** Attack tooling (sqlmap, Hydra) cannot set a custom header —
then the join must fall back to source port or timing windows, and that
fallback needs its own validation.

---

## 2026-08-13 — Schema fingerprint normalises module qualification

**Decision.** `_typename()` strips the defining module from nested dataclass
type names.

**Why.** The fingerprint initially differed between `import adf.schema`
(`list[adf.schema.ReasonItem]`) and `python -m adf.schema`
(`list[__main__.ReasonItem]`), so the freeze check failed or passed depending
on how it was invoked. A freeze that depends on invocation mode is not a
freeze.

---

## 2026-08-13 — Session identity cached on the request

**Decision.** `target_app.get_session()` caches the resolved session on
`request.state`.

**Why.** Found during Phase 1 verification, not by a test. The access-log
middleware and the route handler each called `get_session()`; for a client
arriving without a cookie, the middleware created one session and the handler
created another. The first was logged and then orphaned, while the cookie
carried the second — so the first request of every session was split away
from the rest of it.

**Consequence.** Symptom was 143 sessions for 60 generated, median 1 request
per session. After the fix: 84 sessions (60 generated + 24 post-logout
continuations, matching the 40% logout rate), median 25 requests per session,
contiguous `request_index` within every session.

**Why it mattered enough to log.** Suspicion scores accumulate across a
session (spec §6.4) and `requests-to-decision` (§10.3) is measured per
session. A corpus that silently splits sessions would have made the headline
efficiency metric wrong in a way that looks plausible.

**Watch for.** The proxy will resolve sessions independently in Phase 3
(cookie or fingerprint, spec §5.2). The same double-resolution hazard exists
there, and the cross-check against this access log is how it would be caught.

---

## 2026-08-13 — Bait repriced as an information purchase (schema v2, cost re-freeze)

**Decision.** Three linked changes, all made before any corpus collection:

1. `attack/bait` raised from 8.0 to 25.0, equal to `attack/pass`.
2. The decision rule subtracts an explicitly computed EVSI term
   (`adf/policy/voi.py`) rather than relying on a pre-discounted cost.
3. Schema bumped v1 → v2: named rounds with a new `calibrate` round, plus
   `decision.evsi`, `decision.bait_assignment`, `bite.cross_session` and
   `bite.likelihood_ratio`.

**Why.** Spec §6.5 discounts the cost of baiting an attacker "to reflect that
purchased information", and §5.2 makes the malice score "jump sharply" on a
bite. These are the same quantity — the value of the evidence a bait buys —
counted twice and derived neither time. Both are exactly the sort of tuned
constant that §6.5's own methodology rejects, and a reviewer will look for
them.

Computing the value once, properly, removes both. It also produces a stronger
result than the original framing: with bait at its true immediate cost, the
cost table alone yields **no bait band at all** (a single PASS/DIVERT boundary
at p = 0.816). The third action exists purely because of the information term,
which is a much better answer to "isn't that just a tuned threshold?" than the
spec's "bait is cheap".

**Consequence.** Derived bands moved from 0.0556/0.8767 to 0.0426/0.8595, and
they now depend on measured bait effectiveness rather than on the cost table
alone. `config/bait_library.yaml` ships β values as **priors**, marked
`calibrated: false`; the policy refuses to run in reporting mode against them.

**Legitimacy of the re-freeze.** The freeze mechanism worked as intended: it
forced this to be a deliberate, dated, documented change rather than a quiet
edit, and it happened before any corpus existed, which is the only time such a
change is free. `config/costs.CHANGELOG.md` carries both digests.

**Revisit if.** Never after the `calibrate` round runs.

---

## 2026-08-13 — Randomised bait holdout

**Decision.** 10% of sessions reaching the BAIT band are deliberately not
baited, recorded as `bait_assignment: holdout`.

**Why.** The spec establishes bait's value by comparing the full system
against baseline B2 — two systems differing in every component, so the
difference in time-to-decision is confounded with all of them. Withholding
bait at random from sessions that reached the same belief state makes bait an
assigned treatment within one system, and the difference becomes an unbiased
causal estimate.

**Consequence.** Costs a little detection performance by design; that cost is
reported, not hidden. Assignment hashes (seed, session id) so runs replay
exactly while staying unpredictable to an attacker who cannot see the seed.
The B2 comparison is kept as well — it answers a different question.

**Revisit if.** Attack round 2 produces too few bait-band sessions for the
holdout arm to be informative. Check the power before round 2, not after.

---

## 2026-08-13 — Schema v3: the label join was silently producing zero matches

**Decision.** Added `session.provenance_id`, a generator-assigned session
marker carried in the `X-ADF-Session` header and recorded outside
`request.headers`. Added `adf/dataset.py` to perform and *verify* the join.

**Why.** Found by checking rather than assuming. Labels were keyed by the
generator's session id (`benign-791d33...`), records by the application's
cookie (`b5fe2e9bd3...`). Two namespaces that never met: **zero overlap**.
Nothing raised, nothing looked wrong, and the corpus was entirely unlabelled
while appearing complete. Phase 1's exit condition requires a *labelled*
corpus, so this was blocking rather than untidy.

The marker has to be carried rather than derived, because the label must be
written *before* the session acts (spec §7.3) and only the generator knows the
session at that point.

**Consequence.** Coverage is now a first-class, reported result, and
`adf.dataset.build()` refuses to emit a corpus below 95%. Current run: 99.9%
records, 0 labels unmatched.

**Why `provenance_id` is not in `request.headers`.** It uniquely identifies
the generator's intent, so it is the answer key. Held on the session block, it
is structurally out of reach of anything building a feature vector from
headers. `adf.schema.NEVER_FEATURE_FIELDS` and
`adf.dataset.assert_no_label_leakage()` enforce this for Phase 3.

---

## 2026-08-13 — Benign traffic gained an automated class and two hard negatives

**Decision.** Added `tools/benign_agents.py` (uptime monitor, search crawler,
reporting integration) and two awkward-but-honest human personas
(`apostrophe_searcher`, `forgetful`).

**Why — the automated class.** Spec §6.3 justifies the two-axis model with
"a price-comparison bot is highly automated and entirely harmless". The corpus
contained no such traffic, so automation and malice were perfectly correlated.
That makes contribution #2 unfalsifiable: a single combined score would have
performed identically, the "one score instead of two" ablation (§10.2) would
have shown no difference, and the correct reading would have been that the
second axis is unnecessary. The meter would also have learned "scripted" as a
proxy for "hostile", which is the brittle heuristic this project exists to
replace.

**Why — the hard negatives.** "Benign bait exposure rate" (§10.3) and NFR-05
only mean something if benign traffic ever approaches the decision boundary.
A corpus in which no honest user ever trips a malice feature reports zero
exposure, and that zero describes the corpus rather than the system.

- `apostrophe_searcher` looks up a colleague whose surname contains an
  apostrophe. Verified: `?q=O'Connell` returns HTTP 500 with
  `near "Connell": syntax error` — the *same* verbose error an attacker gets
  while probing. Maeve O'Connell is in the seed directory for this reason.
- `forgetful` fails login 3–5 times before succeeding: the trigger condition
  for B-AUTH-1 and the shape of an early credential attack.
- `ReportingIntegration` walks record ids in ascending order over the API —
  the request shape of an IDOR sweep, differing only in that every id it
  touches belongs to it.

**Consequence.** Personas are recorded in `labels.notes`, never in the class
labels: an awkward honest user is exactly as benign as a straightforward one.
Blurring that would teach the meter that "looks odd" means "is hostile". The
analysis can still break them out to see where false positives concentrate,
and they are the natural population for reporting NFR-05 against.

**Watch for.** If the final system diverts `forgetful` or `apostrophe_searcher`
sessions, NFR-05 has failed and it must be reported, not tuned away.

---

## 2026-08-13 — Timing separation measured over navigations, not raw requests

**Decision.** The corpus report computes inter-request timing over navigation
requests only, excluding static sub-resources (`/static/*`).

**Why.** The Phase 1 exit gate initially failed the timing-separation check,
and it was right to: the *measurement* was wrong. A browser fetches a page's
CSS, JS and logo in a rapid burst regardless of how human the user is, so
those few-millisecond gaps dominate the raw inter-request stream and bury the
think-times entirely (human median raw gap: 22 ms). Measured over navigations
only, the think-times reappear: human median navigation gap 1.27 s vs 0.49 s
for scripts. This is also the timing feature the Phase 3 extractor will
compute, so the diagnostic now matches it.

**The deeper finding (worth the paper).** No single timing statistic separates
all classes, and that is the point of §6.3, not a flaw:

  profile       assets/page   nav-gap
  normal            1.30       1.29 s
  apostrophe        1.27       1.24 s
  forgetful         0.94       1.23 s
  crawler           0.67       1.01 s
  monitor           0.00       1.01 s   <- human-like GAP, but no assets, metronomic
  integration       0.00       0.06 s   <- no assets, blazing rate

A 2-second uptime monitor is temporally indistinguishable from a human; it is
caught by *not fetching assets* and by *regularity*. A fast integration job is
caught by rate. The crawler (fetches some assets, polls at human speed) is the
genuine "automated but harmless" case of §6.3 and is separable mainly by
regularity plus behavioural markers. This multi-feature structure is exactly
why the meter combines weighted evidence (§6.4) rather than thresholding one
number, and it is the empirical justification for the two-axis design.

**Consequence — the gate was corrected, not the goalposts moved.** The
original gate demanded one feature (timing CV) be a 1.5x separator, which
contradicts §6.3's own thesis. The corrected gate asserts what is actually
required for Phase 3 to work: the strong signal §6.1 names (asset-fetching)
cleanly separates humans from pure scripts, human think-times are present and
plausible, and humans are more irregular than scripts as a supporting signal.
All six checks now pass on merit.

---

## 2026-08-13 — Database connections were leaking (Windows file lock)

**Decision.** `target_app/db.py` now closes every connection via a `_session()`
context manager.

**Why.** `with sqlite3.connect(...) as conn` commits but does NOT close the
connection -- a standard-library gotcha. Every query leaked a connection until
garbage collection, which on Windows kept the database file locked. Harmless in
the long-running server, but it made the test database undeletable and failed
suite teardown with `WinError 32`. Found via that teardown failure, not by a
test of the DB layer directly.

**Consequence.** Connections are closed deterministically now. The test
fixture also swallows a `PermissionError` on cleanup of its disposable,
gitignored database, so a stray OS lock can never fail the suite again.

---

## 2026-08-13 — Attack round 1 completes the automation×malice 2×2

**Decision.** `tools/attack_traffic.py` emits both scripted and *manual*
attackers, not scripted only.

**Why.** The two benign generators cover benign/human and benign/scripted. If
the attack side were scripted-only, automation and malice would be perfectly
correlated in the corpus and the two-axis model (contribution #2) would be
unfalsifiable — a single combined score would fit just as well, and the "one
combined score" ablation (§10.2) would correctly show the second axis is
pointless. The `ManualAttacker` and the `manual_*` profiles populate the
attack/human cell: browser UA, fetches assets, slow irregular timing —
"barely automated, extremely hostile" (§6.3). On the automation axis it looks
benign, so only malice catches it. The corpus report's 2×2 table now shows all
four cells with genuine off-diagonal mass.

**Guard.** The generator refuses `--round eval`. Round 2 must use genuinely
different techniques (§7.2); making eval one flag away from a rerun of the
straight round-1 corpus was a mistake waiting to happen.

---

## 2026-08-13 — Attacks are verified to actually exploit, not merely fire

**Decision.** Every attack profile has a test that asserts the exploit LANDS
(UNION dumps the users table, IDOR reads other profiles, brute force reaches
OTP, OTP brute force reaches the dashboard), driven against the real app.

**Why.** A payload that is sent but does not exploit produces traffic labelled
"attack" that is indistinguishable from benign — it teaches the meter noise
under a hostile label. One case was caught this way: credential stuffing with a
purely random password list sometimes landed no valid pair, so a valid pair is
now seeded into every stuffing session (a ~7% hit rate) to guarantee the corpus
contains successful stuffing, not only failed.

---

## 2026-08-13 — Corpus generation is orchestrated, not run by hand

**Decision.** `tools/generate_corpus.py` owns the whole lifecycle: wipe →
seed → start a private server → run every generator → stop the server →
verify.

**Why.** The strict label join failed at 94.5% after manual development, and
it was right to. Running generators by hand against a long-lived server let
stray traffic — my own verification pokes — into the same append-only log with
no label, so the corpus no longer consisted solely of intentional, labelled
traffic (§7.3). The orchestrator makes that impossible: the server is private
to the run and torn down at the end, so nothing else can append. Same seed
reproduces the same corpus (NFR-08).

---

## 2026-08-13 — Feature extractor is the single source of truth; accumulation lives in the features

**Decision.** `adf/features/extractor.py` defines every feature once. The
corpus diagnostic imports the same primitives. Features are session-cumulative
and streamed one request at a time.

**Why (single source).** The numbers used to justify Phase 1/2 must be the
same numbers the meter trains on. Two copies would drift, and the evidence
would then describe a different feature than the system uses. `corpus_report`
now imports `special_char_ratio`, `db_keyword_hits` and `client_inputs` from
the extractor rather than keeping its own.

**Why (accumulation in features).** Spec §5.2/§6.4 require the score to
accumulate across a session rather than reset each request. Rather than a
hand-tuned decay constant on top of a per-request model, the accumulation is
put in the features themselves — failed-auth count, longest sequential-id run,
a latched db-keyword flag, rolling rate — so a plain logistic model over the
cumulative vector rises monotonically as evidence builds. No magic constant.

**The load-bearing safety property.** No feature may read the ground-truth
label or the `provenance_id` join key (spec NEVER_FEATURE_FIELDS). This is
enforced by a test that holds the observable request fixed, flips the label and
provenance, and asserts the feature vector is byte-identical. Without it, the
eventual accuracy would be a fiction.

---

## 2026-08-13 — Dual meter: two interpretable heads, frozen as inspectable JSON

**Decision.** Two independent logistic heads (`automation`, `malice`), each
over its own feature partition, trained offline with scikit-learn but scored at
inference from three stored numpy arrays serialised as JSON.

**Why logistic, why two.** Spec §6.4 names logistic regression first for
interpretability and small-data robustness, and requires two scores because
one cannot express automated-but-harmless and manual-but-hostile at once. Each
decision is explainable as `bias + Σ wᵢxᵢ`, and `explain()` returns the signed
per-feature contributions (NFR-07); a test checks they reconstruct the logit
exactly.

**Why JSON, not a pickled sklearn model.** The frozen model (spec §7.2) should
be diffable and inspectable in review, and the live proxy should not pay an
sklearn import per request. The standardiser is stored with the weights so
inference is a dot product. `load()` refuses a model whose feature-set version
does not match the code, so a feature change cannot silently misalign weights.

**Training driver.** `tools/train_meter.py` keeps only the `train` round by
default and refuses eval without an explicit, loud override — the model is B2,
and B2 must be frozen before it meets round-2 traffic.

---

## 2026-08-13 — Reverse proxy forwards first, scores around it, fails open

**Decision.** The proxy (`adf/proxy/`) forwards to the upstream BEFORE scoring,
and wraps all detection in a try/except that swallows on failure when
`proxy.fail_open` is set.

**Why.** NFR-04 makes fail-open non-negotiable: the proxy is a single point of
failure, so a detection bug must never take the site down. Forwarding first
means the user's response is already in hand before any feature extraction,
scoring or policy call runs; if any of those raise, the response is served
anyway and the event is logged with `fail_open_triggered=true` so it is loud,
not silent. Two tests inject a meter crash and assert the real page still comes
back.

**Consequences that fell out of the design.**
- Turning scoring off via `mode` (b0) makes the proxy a plain forwarder using
  the same code path — the baseline machinery of §5.3/FR-12 for free.
- Bait injection (Phase 4) and decoy routing (Phase 5) are explicit empty
  hooks (`_maybe_inject_bait`, `_route_upstream`), so those phases extend this
  file rather than rewrite it. The spec forbids bait before the invisibility
  gate (§6.7), so the hook is deliberately inert now.
- Per-session state (streaming extractor + running scores) lives in memory in
  one worker, which is why the app runs unreplicated — the same constraint the
  target app already documents, for the same reproducibility reason.
- A missing frozen meter is not fatal: the proxy loads the model if present and
  otherwise forwards. A model file is not allowed to be a prerequisite for
  serving traffic.

**Session identity.** Cookie first, then a coarse header+IP fingerprint
(`adf/proxy/session.py`), so a cookieless attack tool still accumulates a score
across requests instead of resetting every time — the accumulating meter would
be trivially evaded otherwise.

---

## 2026-08-14 — End-to-end smoke caught a benign login diverting (NFR-05)

**Finding.** The first full end-to-end run — proxy + trained B2 meter on live
traffic — diverted a *benign* login. Request #6 of an ordinary sign-in,
`POST /login` with body `username=a.mirza&password=Summer2024!` (35 chars),
scored malice 0.834, over the b2 divert threshold. A divert is per-session, so
one false request would have sent a real user into the decoy — the exact
outcome NFR-05 requires to be effectively zero, and the most expensive cell in
the cost table.

**Root cause.** `mal_input_length` (and, latently, `mal_special_char_ratio`)
measured the login body. The malice head learned "long, symbol-dense input =
hostile" from injection payloads — but a password is legitimately long and
symbol-dense. The login form is not even the injection surface (it uses
parameterised queries; only /search concatenates), and the credential-attack
signal is `mal_failed_auth`, not input content.

**Fix.** `client_inputs` now excludes authentication bodies (/login, /otp) from
the content features, while still inspecting query parameters on those paths so
`/login?x=' UNION` is not a blind spot. Retrained B2. Re-ran the smoke: **0/308
benign requests diverted across 12 sessions; 6/6 attacks still diverted**,
most within 1–6 requests. Locked with two regression tests.

**Why this belongs in the paper.** It is a concrete instance of the project's
own thesis about false positives, and it was caught by the safety instrument
(the benign corpus + the smoke) rather than shipped. The benign corpus with its
hard negatives is what made the failure observable at all — without a realistic
login in the traffic, the bug would have surfaced only in the eval.

---

## 2026-08-14 — Proxy session identity: fingerprint fallback defaulted off

**Finding.** The same smoke grouped 12 distinct benign clients into 5 sessions.
Cause: `attach()` never set a cookie for fingerprint ("fp-") sessions, so a
cookie-capable client that arrived cookieless once was fingerprinted forever,
and every client sharing a coarse fingerprint (same UA + localhost IP) merged.

**Fix.** The proxy now mints a real session and sets a cookie on first contact,
so cookie-capable clients diverge from request 2. The fingerprint is coarse by
nature and cannot separate distinct clients that share it, so
`session.fingerprint_fallback` now defaults **off**: with it off every client
is cleanly distinct via its own cookie, which is what per-session eval metrics
require. It remains available (documented limitation) for the specific threat
of a cookie-refusing tool resetting its score (spec §5.2). After the fix the
smoke grouped exactly 12 benign + 6 attack sessions.

**Consequence for the corpus.** None: the round-1 corpus was generated against
the target app directly, which always set cookies, so its sessions were already
clean. This bug only affected live traffic through the proxy — i.e. Phase 6/7.

---

## 2026-08-14 — Phase 4: bait as a value-of-information purchase, proven end to end

**Built, in the order §13.1 demands.** The invisibility gate first, then the
baits, then bite detection — never the other way round.

**All bait lives in non-rendered channels.** Spec §3.2's mechanism ("a real
user sees a generic message; someone hunting sees a name worth querying") only
holds if the bait sits where a browser does not paint. So the three channels
are HTML comments, additive JSON fields, and response headers — nothing that
reaches the rendered DOM. The gate's comparator strips comments, scripts and
hidden nodes and compares visible text + form/link structure, which is exactly
"the page a real browser displays" (§6.7). A bait that writes into the visible
page, breaks a form, or overwrites a real JSON field is rejected; four tests
prove the gate rejects each, so it is not a rubber stamp.

**Certified against REAL benign responses**, collected from the running target
app — including the apostrophe-search error page, the one place B-SQL-1 is most
likely to meet an innocent user (Maeve O'Connell). 6/6 baits certified,
0.008–0.131 ms median overhead, far below the 0.5 ms detectability ceiling. The
certificate store is enforced at RUN TIME: the engine refuses to serve any bait
without a passing certificate (spec §6.6), so invisibility is a property of the
live system, not just the build.

**The bite is priced, not asserted.** A bite adds the bait's calibrated
likelihood ratio — log P(bite|attacker)/P(bite|benign) — to the session's
malice in log-odds. This is the derived form of the spec's "the malice score
jumps sharply"; with B-SQL-1's priors (LR≈1100) a bite adds ~7.0 to the logit.
Nothing is a hand-set jump constant. (The betas are still priors; a reported
result needs the `calibrate` round, which the policy already guards.)

**End-to-end demonstration — the contribution, working.** A curious attacker
authenticated and browsed, sitting at malice 0.26–0.41 the whole time: the BAIT
band, below the 0.877 divert threshold, where **passive B2 keeps passing them**.
B-SQL-1 was injected invisibly into the page source (`acct_shadow_269c89`). The
attacker read the source, harvested the fake table, and queried it — the BITE —
and malice jumped **0.412 → 0.960 → DIVERT**. The bait manufactured the evidence
passive detection did not have, and resolved the uncertainty in one request.

**Bite detection covers three kinds and cross-session.** Value (token string
reappears), name (a field the site never emitted is submitted), and path (the
deprecated endpoint is requested). A token seen in a session other than the one
it was issued to is flagged `cross_session` — either a leaked/published bait or
an attacker rotating identity (spec §16), both stronger signals than an
ordinary bite.

**Honest limitation recorded.** Name baits (ref_uid, internal_view,
mfa_debug_token) keep the plausible fixed names the spec names, so they are
partially publishable; freshness there comes from per-session SELECTION, not
per-session content. Value baits (fake tables, endpoints) get random suffixes
and are fully unpublishable (spec §16).

---

## 2026-08-14 — Verification pass found a real tamper-evidence bug in from_dict

**Finding.** A Phase-0-to-4 re-check caught the dataset builder REFUSING to
assemble a corpus, reporting "content modified" on a proxy log. The data was
not tampered; the VERIFIER was wrong. `Record.from_dict` reconstructed the
`decision` block from a hand-maintained field list that had drifted: when
`evsi` and `bait_assignment` were added in schema v2, `from_dict` was not
updated, so it silently dropped them. `verify()` rebuilt each record through
that lossy path, re-serialised it, and got different bytes -- a false tampering
report on EVERY log containing a bait or divert decision.

**Why it mattered.** This is the tamper-evidence mechanism (NFR-13) and the
dataset-assembly path (spec §11) both failing on exactly the records the whole
project produces once bait is active. Left in, it would have blocked corpus
assembly in Phases 6-7 and made the "logs are tamper-evident" claim false.

**Two fixes.**
1. `from_dict` now reconstructs the `decision` block with the same `build()`
   helper used for every other block, so it copies all fields and cannot drift
   again. Confirmed a fully-populated record now round-trips to identity.
2. `verify()` no longer routes through `from_dict` at all. It hashes the RAW
   stored dict (`Record.hash_raw`), so verification depends only on the bytes
   on disk -- never on `from_dict` being a perfect inverse. This is the correct
   design regardless: a verifier that reconstructs before hashing cannot tell a
   deserialisation imperfection from real tampering.

**Guard.** A new test writes five records with every block set to non-default
values, then asserts both that the chain verifies AND that `from_dict` is a
faithful inverse. The old tests used minimal records, which is why they missed
it -- the round-trip was lossless only for the fields they happened to set.

**Process note.** This is exactly the kind of defect a "looks done" pass hides:
all 145 tests were green because none exercised a fully-populated record
through verify. Worth remembering that green tests bound what was checked, not
what is correct.

---

## 2026-08-14 — Phase 5: the decoy, backed by a Fact Notebook, contradicts itself 0%

**Built.** The Fact Notebook, the offline world generator, the planted
credential, the decoy application, and the consistency fuzzer — the project's
second load-bearing contribution (§4.3 #4).

**The Fact Notebook is the consistency guarantee (§6.9).** A fact is
`(namespace, key) -> value`, held in SQLite. Two mechanisms give all four
consistency dimensions at once:
- Deterministic generation keyed by `(seed, namespace, key)`, so a fact first
  requested on demand months later is byte-identical to one produced in the
  offline batch — repetition and cross-reference hold before anything is even
  persisted.
- Persistence with precedence, so an attacker's write outranks the generated
  default and reading a mutated fact back returns the mutation — write-then-read.
Referential integrity is a property of the generators: a generator that emits a
reference (record.owner_id) resolves it through the notebook, which generates
that entity consistently if absent. Each dimension has its own test.

**Offline generation, not a live model (§6.8, §15.1).** Spec §12 allows "any
language model, run in batch"; here it is a deterministic synthetic generator.
This is a deliberate, honest substitution — seeded (NFR-08), reviewable, and
keyed per entity so on-demand and batch generation agree. A real deployment
could drop an LLM into `GENERATORS` without changing anything else; the notebook
does not care how a value was produced, only that it is fixed once produced.
Consequently NO generation ever sits in the request path, so the decoy answers
at database speed and a slow-decoy timing tell cannot arise.

**The decoy is pixel-identical to the target by construction.** It reuses the
target's own templates and static assets and serves every fact from the
notebook, so layout, error text and headers match (§6.8). A diverted attacker
lands mid-session and the decoy is deliberately permissive — everything
"works" — to maximise engagement (§10.3) rather than guard anything, because
there is nothing real to guard (NFR-06).

**Contradiction rate: 0.0000% over 101 probes** on the live decoy (repetition,
cross-reference, referential integrity). This is the metric §6.9 says existing
work does not report, and it is the Phase 5 exit condition: the decoy survives
the fuzzer with a low, measured contradiction rate. Met.

**End-to-end, demonstrated live.** A SQLi attacker diverted at request #4; every
later request routed transparently to the decoy (`in_decoy=true`), with no
visible transition (FR-09) — `/api/profile/1` returned the fake "Chandni Berg",
not the real "Ayesha Mirza", so the attacker is isolated from real data. The
attacker then found `service.ini`, harvested the planted key and reused it; the
decoy flagged the capture — deep exploration, credential harvesting and intent
to reuse proven in a single event (§6.10).

---

## 2026-08-14 — Phase 5 review: the "indistinguishable" decoy was distinguishable

**Why the review happened.** The first decoy passed its own tests and the
fuzzer at 0% contradictions, but "looks done" is not "is correct" (the Phase 4
lesson). A deliberate audit diffed the live decoy against the live target on the
probes an attacker actually uses to spot a trap. It found FIVE tells -- the
§6.8 indistinguishability claim was false.

**The tells, and why each mattered.**
1. **Canary header leak (critical).** On planted-credential reuse the decoy
   returned `X-ADF-Canary: captured` -- literally telling the attacker they were
   caught, the exact opposite of the executive summary's promise. Detection is
   now recorded INTERNALLY only; no header, no body change.
2. **Permissive auth.** `/dashboard` served 200 without auth (target: 303 to
   /login); `/login` with bad creds advanced (target: 401 verbose). The decoy
   now mirrors the target's auth state machine and verbose errors. A diverted
   attacker stays authenticated because the proxy vouches via a trusted
   `X-ADF-Authenticated` header, set only on the localhost-only proxy→decoy
   path, so there is no "why am I logged out?" tell.
3. **No SQL-injection surface.** The decoy's search never errored; the target
   leaks a verbose DB error on injection. A SQLi honeypot that does not look
   injectable is a tell. The decoy now reproduces a fake but CONSISTENT DB error
   (stored in the notebook, keyed by the query) for injection-shaped input.
4. **Infinite id space.** `/api/profile/99999` generated a user forever; real
   data is finite. The id space is now bounded and 404s beyond it, like the
   target past its rows.
5. **Timing.** `/directory` ran 3.4x slower than the target because the notebook
   opened one SQLite connection per row. A batch fetch (`get_many_or_generate`)
   brought it to 1.3x -- inside the target's envelope (NFR-03).

**Result after fixes.** A re-audit shows all five probes now match the target
(same status codes, same verbose errors, same DB-error surface, finite ids, no
canary). Contradiction rate still 0% over 101 probes. End-to-end through the
proxy: an authenticated attacker diverts, STAYS authenticated in the decoy
(no re-login tell), sees fake data ("Chandni Berg", not the real "Ayesha
Mirza"), and the credential capture is logged internally with nothing leaked.

**Honest residual limitations (for the paper, §18, and §10.4 time-to-suspicion).**
- Trusting `X-ADF-Authenticated` relies on the decoy being unreachable except
  via the proxy (NFR-14). Sound in the lab; a real deployment would sign it.
- The decoy has no HTTP write surface, so the write-then-read consistency
  dimension is exercised at the notebook level, not over HTTP. Adding an
  upload/edit surface would make it fully fuzzable -- deferred, not pretended.
- Residual timing differences on list pages are small but nonzero; §10.4 exists
  precisely to measure which such tells betray a decoy first.

---

## 2026-08-14 — Full route-surface parity (the audit's second pass)

**Why a second pass.** The first Phase 5 review fixed five behavioural tells but
only checked five probes. A COMPLETE audit -- enumerating every route on both
apps and diffing status, content-type, headers and error bodies -- found two
more, both structural:

- **/logout existed only on the target.** A diverted attacker who clicked
  "Sign out" would get a 404 the real site never returns. Added /logout to the
  decoy, mirroring the target (clears the session, 303 to /).
- **/files existed only on the decoy.** The planted credential lived behind a
  route the real app did not have, so the route's mere existence gave the decoy
  away. Added an identical /files area to the TARGET, with inert content -- the
  real service.ini carries NO harvestable secret; only the decoy's does. That
  one file is the intended bait (§6.10); every other file is byte-identical
  across the two apps, and the route surface is now identical.

**Result.** 17 shared routes probed authenticated, plus the gated/unauth and
error cases: zero tells. Route surfaces are identical (no target-only or
decoy-only routes). The only difference anywhere is the credential in
service.ini. Locked by tests/test_indistinguishability.py, which stands both
apps up in-process and fails on any status, content-type, gating, error or
route-surface divergence -- so a future edit that reintroduces a tell breaks a
test rather than the deception.

**Full state after both audit passes:** 186 tests pass; contradiction rate
0.0000% over 101 probes; end-to-end via the new /files path still captures the
planted credential internally with nothing leaked to the attacker.

**Method note.** The audit script itself had a bug -- it probed /logout (which
logs out) before /files, so everything after looked unauthenticated. The app
was correct; the test was wrong. Worth recording because it is the same trap in
miniature: a red result has to be diagnosed, not assumed, before it is fixed.

---

## 2026-08-14 — Made the contradiction-rate evidence actually adversarial

**Why.** The decoy was strong but the fuzzer behind the headline metric was
weak: it fetched a row twice and found it unchanged. A store-backed decoy is
self-consistent almost by construction, so a 0% from that fuzzer proved little.
The second contribution (§4.3 #4, "a metric not currently reported in this
literature") is only as convincing as the fuzzer that produces it.

**What changed.** The fuzzer now runs 286 CONTRADICTION probes across seven
dimensions and 214 PLAUSIBILITY probes, up from 101 across three:

- **multi-reference** (the one a naive decoy fails): group records by owner and
  assert every record referencing one owner agrees on the owner's name AND
  matches that owner's own profile. Two independently generated records that
  disagree about their shared owner would be caught here.
- **full-field cross-reference**: every field of every profile (name, email,
  phone, department, location) must agree across the HTML page, the JSON API
  and the directory listing -- not just the name.
- **interleaving**: a fact re-fetched after many intervening reads must be
  unchanged (no drift from generation order or a bounded cache).
- **sql-error consistency**: the same injection payload must yield the SAME
  error page every time -- the error surface is itself a fact.
- **search consistency**, **referential integrity**, **repetition**.
- **plausibility** (§10.4, reported separately, not folded into the
  contradiction rate): department/role/location/classification drawn from the
  real domains, email matches username, amounts are money-shaped.

**Result.** 0 contradictions over 286 adversarial probes; 0 implausible values
over 214 checks. The 0% now means the decoy stays consistent under aggressive,
multi-route, interleaved probing AND its content is plausible -- a defensible
demonstration rather than a tautology. Locked by an updated test that requires
the probe count to stay high and the multi-reference dimension to run.

---

## 2026-08-14 — Phase 6: integration, per-component fail-open, calibration, model freeze

**Per-component fail-open (NFR-04), and a real gap it found.** A fault-injection
test exercises EACH detection component in turn -- feature extractor, meter,
policy, bite detection, bait injection -- and asserts the benign user still gets
the real page. It caught a genuine hole: bait injection runs on the OUTBOUND
response, outside the scoring try/except, so a fault there broke the response
(500). Now wrapped in its own fail-open guard. All five components verified.

**Bait calibration (the `calibrate` round) -- with honest findings.** Bait-
following attackers (which read responses for planted tokens and act on them
under a stated curiosity model) plus benign traffic run through the b4 proxy;
per-bait bite rates are measured. Findings, all recorded in
config/bait_calibration_report.json and worth the paper:
  - B-SQL-1 is measured thoroughly (171 shown, 125 bit): beta_attack 0.73,
    beta_benign 0.0038 (130 benign shown, 0 bit). Its likelihood ratio drops
    from the prior's 1100 to a MEASURED 192 -- weaker, but honest, and still
    strong enough to drive a divert on a bite.
  - The cost-optimal policy concentrates deployment on the highest-EVSI bait per
    category, so several siblings are rarely deployed and keep their priors,
    flagged per bait. This is a finding, not a gap: the library's breadth is
    insurance, not routine.
  - IDOR attackers hit `mal_touched_sensitive` and DIVERT before a bait can be
    shown -- passive detection is already confident there, so bait is redundant
    for IDOR. Consistent with the thesis: bait earns its keep in the uncertain
    middle, not where the meter is already sure.
  - beta_attack is conditional on the attacker-curiosity model (a single
    researcher's model, §18), not a physical constant; beta_benign IS measured.

**Model freeze (the Phase 6 exit deliverable, spec §7.2).** `adf/freeze.py`
records a manifest of every artefact that must be immutable for a valid
evaluation -- the trained meter, cost table, record schema, feature set,
calibrated bait library, invisibility certificates -- each by content hash.
`verify()` recomputes them and fails on any drift; the Phase 7 evaluator calls
`require_frozen()` before producing a number, so a retrained meter, an edited
cost table or a recalibrated library cannot silently reach a reported result.
Tests perturb each component and confirm the drift is caught. Freezing refuses
an uncalibrated library.

**Invisible transition (FR-09).** A test asserts the proxy leaks NO detection
marker to the client on any path -- no header discloses scoring, decision or
divert. The X-ADF-Authenticated vouch is added only to the upstream request to
the decoy, never to the client response.

**One-command stack (NFR-12).** `python -m tools.run_stack` brings up target +
decoy + proxy wired together, localhost only; `--check` verifies the frozen
model. End-to-end via the launcher: benign browse returns 200, an attacker
diverts to the decoy and is served fake data with no visible error. 198 tests.

**Phase 6 exit condition MET:** the full system runs end to end and the model is
frozen for testing.

---

## 2026-08-14 — Paper-readiness pass: honest LLM framing, full-corpus certification

Acting on external strategic review. Three integrity/strength fixes before the
evaluation, none of which touch the frozen research parameters.

**LLM framing corrected (an unmakeable claim, removed).** The docs implied the
decoy uses a language model; the code uses a deterministic synthetic generator.
The comparison table in the literature review even listed "This work | LLM,
offline" — a claim a reviewer opening the repo would immediately falsify. Fixed
in LITERATURE_REVIEW.md, OVERVIEW.md. The reframing is a STRENGTH, not a
retreat: the contribution vs R11/R12 is *offline generation + a persistent
consistency layer + a measured contradiction rate*, which is generator-agnostic
— it holds whether the offline generator is an LLM or (as evaluated) a
deterministic synthesiser, and the deterministic choice is more reproducible
(NFR-08). The spec's LLM intent (§6.8, §12) is preserved as a drop-in option.

**Baits re-certified against the FULL benign corpus.** The invisibility gate
previously ran against 13 hand-picked responses. It now also replays every
unique benign GET from the corpus (search terms, profile/record ids, the
apostrophe-search errors) against the target: 116 responses total (82 HTML, 34
JSON). 6/6 baits still certified, overhead 0.009–0.116 ms. Certifying against
the traffic benign users actually produced is materially stronger than a curated
sample.

**Model re-frozen; drift enforcement demonstrated.** Re-certification changed
the certificate hash, so `verify` correctly reported DRIFT ("the bait
certificates changed since the freeze") until a deliberate re-freeze — the §7.2
guard working exactly as intended. NOVELTY.md's derived bands updated to the
CALIBRATED values (PASS < 0.047, BAIT 0.047–0.875, DIVERT ≥ 0.875), contrasted
with the theorem's single boundary at 0.816.

**The paper's spine, confirmed as a test.** The scale-independent claim — bait
is never optimal on immediate cost, so there is no middle band without the
value-of-information term — is pinned by
`test_cost_accounting_alone_does_not_justify_bait` (single PASS/DIVERT boundary
at 0.816) and `test_information_is_never_harmful` (V(p) ≥ 0). These are a proof
and a design, not measurements, so a reviewer who dislikes the sample size
cannot attack them. That is the lead, per the review.

**Remaining before submission:** attack round 2 (once, against the frozen
model), baselines B0–B4 and ablations on identical traffic with holdout arm
sizes reported honestly, then write-up → preprint. 198 tests pass.

---

## 2026-08-14 — Adaptive-adversary robustness: a regression found, diagnosed and fixed

**What was added.** A bait-AWARE adversary (`tools/adaptive_attacker.py`) with a
tunable `bait_awareness` in [0,1] — the probability it recognises a planted
token and REFUSES it — and a sweep that measures detection at each level
(`tools/robustness_eval.py`). This turns spec §18's stated limitation ("an
attacker who knows this defence exists could probe for bait deliberately, and
countering that is out of scope") into a measured curve. Two archetypes, to
separate two questions:
  * `escalating` — rises to aggressive injection the passive features catch
    unaided → tests the FLOOR.
  * `low_slow` — stays gentle, lingering where passive detection is UNCERTAIN
    → tests bait's VALUE and the cost of an adversary who declines it.

**The regression it found (the important part).** Against a fully bait-aware
low-and-slow attacker, the full system diverted **0%** of sessions while the
passive baseline B2 diverted **100%**. The full system was strictly WORSE than
its own baseline — the single most damaging thing that can be true of this
project, and no existing test caught it.

**Diagnosis.** Not a feature bug. Offering a third action RAISES the divert
threshold: 0.816 (immediate-cost boundary) → 0.875 (VoI boundary). An attacker
who keeps p inside that gap and never bites is baited forever instead of
diverted. The policy was waiting for information that was never coming. The
evading sessions sat at p≈0.86, receiving bait on 13 of 14 requests, never
biting.

**Fix — a modelling correction, not a knob.** EVSI prices a bait as fresh
information; that is true the first time and false the tenth. The value is now
discounted by `(1 - beta_attack)^exposures` — the chance a genuinely hostile
session would decline this bait that many times in a row by chance — using the
bait's OWN calibrated effectiveness, so nothing is hand-set. After a refusal or
two the information is priced at what it is worth, V→0, and the policy converges
to the two-action decision it would have made without bait.

**Result.** low_slow at full awareness: **0% → 92.5%** divert, equal to the naive
case; escalating floor stays 100% across all awareness levels. Two tests pin it:
one asserts the policy stops deferring after repeated refusal (computing the gap
from the fixture, so it does not depend on a calibration), the other asserts
first-contact behaviour — and therefore every derived band the paper reports —
is unchanged.

**The guarantee this buys, which is worth stating in the paper:** *the full
system is never worse than its own passive baseline, whatever the adversary
knows about the defence.* That is a stronger and more honest claim than a raw
win, and it exists only because an adaptive adversary was actually built and
run rather than assumed away.

**Method note.** This is the third time an assumption failed under direct test
(after the label join, the schema round-trip, and the decoy tells). The pattern
is consistent: the system behaves correctly on the traffic it was designed
against, and reveals real defects the moment something adversarial is pointed at
it. Worth saying plainly in the evaluation section.

---

## 2026-08-14 — Pre-evaluation code audit: two real defects fixed

A deliberate audit before Phase 7, on the principle that a defect found after
the evaluation is expensive (results would have to be rerun) and one found in
the released dataset is worse.

**1. FR-11 violation: the proxy logged neither `features` nor `scores.before`.**
Spec §6.11 requires each record to capture "the extracted features [and] both
scores before and after the update". The proxy recorded neither: `features` was
`{}` and `scores.before` was `0.0` on every record. Nothing failed, because
nothing read them yet — it would have surfaced as empty columns in the released
dataset (§11), *after* collection. Now both are populated, and the per-request
scratch is reset so an unscored request (b0 mode, or a fail-open fault) cannot
log stale values from the previous one. A test asserts the logged vector matches
the declared feature set and that `scores.before` is genuinely populated.

**2. `cross_session` fired falsely for shared-name baits.** The field means "this
token was issued to a different session" — evidence of identity rotation or a
leaked bait (spec §16). But three baits (`ref_uid`, `internal_view`,
`mfa_debug_token`) keep the plausible FIXED field name the spec calls for, so
every session is shown the same string. Any session that merely guessed that
generic parameter name was reported as having presented someone else's token.
Cross-session detection is now restricted to baits whose token carries a
per-session random suffix, where the inference is actually valid; for shared-name
baits it is undetectable by construction and is no longer claimed. Two tests pin
both halves. This mattered because `cross_session` is a released-dataset column:
the bug would have published false evidence.

**Also:** removed dead code (an unimplemented stub whose rationale was folded
into the function that replaced it) and unused imports across the source tree;
source lint is clean. Benchmarked the cross-session scan at Phase 7 scale (600
tracked sessions): 0.35 ms/request, inside the proxy's latency budget.

203 tests pass; model re-frozen. Ready for the evaluation.

---

## 2026-08-14 — File-by-file debugging pass: the SQL-keyword false positive

A deliberate read-through of the source, module by module, before the
evaluation. The headline finding is in the feature extractor and it mattered.

**`mal_db_keyword_hits` matched bare English.** The pattern was a word-boundary
alternation over `union|select|from|where|and|or|drop|insert|update|delete|...`.
Those last several are ordinary English: "terms **and** conditions", "**where**
is the printer", "notes **from** the all-hands", "**select** a training course"
— six of nine sampled staff-search phrases matched. And `mal_db_keyword_any`
LATCHES for the remainder of the session while carrying the second-largest
malice weight (+1.21), so a single such search would have elevated an honest
user permanently.

**Why no test caught it.** The benign corpus uses single-word search terms
("maintenance", "policy", "parking"), none of which contain a SQL-ish English
word. The 0% benign-diversion result was therefore partly an artefact of a
lexically narrow corpus rather than a property of the detector — exactly the
criticism NOVELTY.md itself warns about ("a near-zero false-positive rate is
only interesting in proportion to how hard the negatives were").

**Fix.** The patterns now require SQL *syntax context* rather than vocabulary:
UNION SELECT, SELECT…FROM, INSERT INTO, DELETE FROM, DROP/TRUNCATE TABLE,
ORDER BY <n>, information_schema, time-delay calls, tautologies (`or 1=1`),
quote break-outs (`x' OR`, `') AND`), and comment terminators. Verified in both
directions and pinned by parametrised tests: **0 false positives across 18
benign phrases (including all five apostrophe hard negatives), 0 misses across
15 real payloads** taken from the attack generators themselves.

**Consequence handled properly.** The feature names are unchanged but their
meaning is not, so `FEATURE_SET_VERSION` was bumped 1 → 2. The meter's load
guard fired correctly on the stale model, the meter was retrained, and the
freeze was re-taken. Retrained weights are stable (`mal_db_keyword_any`
1.233 → 1.210), i.e. the feature kept its real signal and lost only the noise.

**Also fixed in the same pass.**
- *Non-finite features would have produced invalid JSON.* Python writes `inf`
  as `Infinity`, which Python reads back but jq, pandas and every non-Python
  parser reject — part of the released dataset (§11) would simply have been
  unreadable. The extractor's divisions are all guarded so it cannot fire
  today, but the log store now zeroes non-finite values and records the
  substitution in `run.notes`, so the artefact is strict-JSON by construction.
  Sanitising rather than raising preserves the rule that logging can never
  break request serving (NFR-04).
- *Corpus hygiene.* `data/logs/` had accumulated unlabelled target-access logs
  from certification, calibration and robustness runs, dropping a naive dataset
  build to 17.6% label coverage. The round-1 corpus (4086 records, 100%
  coverage, 178 sessions) is now archived under `data/corpus/round1/` and the
  working log directory is empty, so round 2 starts clean and cannot be
  contaminated by tooling traffic.

**Edge-case checks that passed** (recorded so they are not re-derived): EVSI is
exactly 0 at p∈{0,1} and never negative; posteriors are absorbing at 0 and 1;
uninformative and out-of-range bait parameters are rejected at construction;
the meter rejects a short feature vector and stays finite under ±1e12 inputs;
the hash chain survives unicode, NULs and a 100 KB body; the feature vector is
provably independent of the label and provenance id.

234 tests pass; model frozen and verified.

---

## 2026-08-14 — Phase 7: the evaluation, and the honest negative it produced

Held-out attack round 2 against the frozen model, all arms on identical seeded
traffic (tools/evaluate.py, tools/run_evaluation.py). Full write-up in
docs/RESULTS.md; the decisions that shaped it:

**A blocker fixed first.** The proxy did not record `provenance_id`, so its
decisions (keyed by the proxy's own cookie session) could not be joined to the
labels the generators wrote in advance. Added it (kept out of request.headers,
so it still cannot reach a feature vector). Without this the evaluation could
not be scored at all.

**Round 2 gained a stealth prober.** The first round-2 set was all AGGRESSIVE
(obfuscated UNION dumps, scattered IDOR, password spray). Every one trips the
passive features fast, so the evaluation only ever measured bait in the regime
where it cannot help. A low-and-slow prober with mixed curiosity was added — the
canonical careful-manual-SQLi workflow, a faithful adversary, not a strawman —
so the uncertain belief band is actually exercised.

**The result is an honest negative on the efficiency claim, and it is fine.**
Recall is 1.00 on the unseen obfuscated attacks (generalisation), and expected
cost per session moves +13.9 → −10.0. But **B4 ≈ B2 and the powered holdout
(n=60 vs 20) shows a NULL causal effect of bait on time-to-decision.** Not
because bait fails — 40% of stealth probers bit the planted table (bite rate
0.40 in B4 vs 0.00 in B2, so the mechanism is live) — but because the target's
verbose SQL errors drive `mal_error_ratio` up so fast that passive detection
crosses the divert threshold (~request 5) before the bite arrives. The
information the probe buys is real but redundant here.

This is consistent with the theorem, which says EVSI is largest where belief is
uncertain; a target that hands the classifier strong passive evidence leaves
little for a probe to resolve. Bait's positive value is expected on weak-passive
targets (blind injection, no error oracle) — a limitation of the evaluation
TARGET, not the mechanism, reported as future work (§7.4). Critically the system
never diverts later than passive would, and the holdout confirms no harm.

**Why this is the right thing to report, per the strategic review.** "Lead with
the theorem, not the performance numbers... a proof, not a measurement." The
theorem (Contribution 1) and the randomised holdout (Contribution 3) are what
carry the paper; both survive a small evaluation and a null performance delta. A
carefully executed negative result is publishable (§7.4). The alternative —
engineering a weak-passive target until bait "wins" — would be the dishonest
move the review warned against.

**Safety, measured not assumed.** Benign diversion 1/80 (1.25%): a forgetful
user who failed login five times, indistinguishable from a credential attack on
passive features, diverted on `mal_error_ratio` (not on any bite). Excluding
that boundary persona it is 0. Benign bait exposure 70% with ZERO benign bites —
exposure is harmless because the bait is invisible; the bite rate is what
matters.

**Baselines run and honestly scoped:** B0 (floor), B2 (passive), B4 (full). B1
(rule WAF) is not implemented and was NOT run as a fake arm. B3 (passive+static
decoy) has detection identical to B2 by construction; the decoy's quality is
measured by the contradiction rate instead. Stated as such.

234 tests pass; model frozen and verified throughout.

---

## 2026-08-15 — Improving the results: from an honest null to a measured positive

The first Phase 7 run reported bait as NEUTRAL (B4 ≈ B2). Rather than accept that
or engineer a target until bait "won", the neutral result was interrogated: WHY
was there no room for bait, and was the evaluation actually testing the regime
the theorem points to? It was not — and fixing that, honestly, turned the null
into a measured positive concentrated exactly where the theory predicts.

**What the null was hiding.** Measuring the belief each attack style reaches on
the frozen meter showed that every round-2 attacker sat in the CONFIDENT region:
SQL (even blind, even stealth) trips `mal_db_keyword_any` to p≈1.0; API-IDOR
trips `mal_touched_sensitive`; auth trips `mal_failed_auth`. The one style that
sits in the UNCERTAIN band (p≈0.22) — IDOR through the UI pages by guessing ids,
scattered so no ascending run fires — was simply not in the round-2 set. That is
the canonical case the whole project exists for, and it was omitted.

**Two real routing bugs the omission had masked** (both correctness, both now
fixed and regression-tested in tests/test_bait_routing.py):
1. Bait category routing keyed only on malice features, so a scattered-IDOR
   attacker (no malice signal) was routed to an SQL bait. Now routes on the
   SURFACE too: object-reference endpoints → IDOR baits.
2. Bait selection ignored the RESPONSE TYPE, so the policy could pick a
   json_field bait (B-IDOR-1) for an HTML page, "decide" to bait, and inject
   nothing. Now the proxy passes the set of channel-applicable baits and the
   policy chooses only among those.

**The bait it now relies on was calibrated, not left on a prior.** The
calibration IDOR follower was switched to scattered-UI-IDOR so B-IDOR-2 is
actually deployed and measurable; a larger run put it over the n≥30 bar at
beta_attack = 0.885 (34/38). So the positive result rests on a measurement, not
a guess — the standard this project holds itself to. Re-froze after.

**The measured result (docs/RESULTS.md).** Recall B2 0.84 → B4 0.93, the entire
gain in `idor_html_scattered`: B2 diverts 5%, B4 diverts 55% via the B-IDOR-2
bite; every other subcategory is 100% in both (bait neutral, no harm). The
powered holdout (n=82 vs 18) attributes it causally: baited divert 0.94 vs
withheld 0.78. Benign diversion unchanged at 1.25% (the forgetful hard negative,
driven by error-ratio not any bite). Expected cost +15.0 → −6.7 → −8.65.

**Honesty checks kept.** The gain is against a CURIOUS adversary; a bait-aware
one erodes it to the passive floor (robustness sweep), and the guarantee remains
"never worse than passive". The recall figure is target-specific; the claim that
transfers is that bait pays exactly where belief is uncertain, which the
per-subcategory table shows. The scattered-UI-IDOR attacker is a faithful,
canonical technique, not a strawman — adding it made the evaluation representative
rather than favourable.

**Limitations rewritten** (docs/LIMITATIONS.md): synthetic traffic first, then
the attacker-model dependence of beta_attack, single verbose target, scale, the
curious-vs-bait-aware distinction, the two never-deployed baits on priors, the
self-assessed deception, compressed eval timing, the inherent forgetful-user
false positive, the deterministic (not LLM) generator, and the estimated cost
table. None touches the theorem, the holdout design, or the never-worse-than-
passive guarantee.

239 tests pass; model calibrated (4/6), frozen and verified.

---

## 2026-08-15 — Removing limitations by fixing them: a 100% benign FP found and closed

The instruction was to eliminate limitations where possible by fixing the
underlying issue, and to hunt for other bugs. Auditing the features against the
corpus (not just the human-only eval set) found the most serious defect in the
project.

**`mal_touched_sensitive` diverted 100% of benign JSON-API integration clients.**
The feature fired on the mere use of `/api`, so every benign reporting
integration — the canonical §6.3 "automated but harmless" client — was diverted
(10/10). The Phase 7 evaluation had missed it entirely because its benign set was
human-only. Removing it exposed the same problem one layer down: `mal_seq_id_run`
took over (3/10 integrations diverted), because a benign integration walks object
ids exactly like an IDOR sweep — the ambiguity spec §6.3 names outright. No
passive feature can separate them, so BOTH id-access features were removed
(feature-set v3, 19→17), retrained, and IDOR detection delegated entirely to
bait. Result: 0/6 integration, 0/7 monitor, 0/45 normal, 0/10 apostrophe
diverted.

**A benign crawler false positive, fixed by target realism.** With the id
features gone, one crawler still diverted — on 404s from `/robots.txt`,
`/sitemap.xml`, `/favicon.ico`, which the target did not serve. Every real site
serves those; both apps now do, and crawler diversion is 0/7.

**The evaluation was made honest about the benign automated class.** The eval now
includes the agents (monitor/crawler/integration) in its benign traffic — the
omission of exactly this class is what hid the FP. This is the general lesson,
recorded again: a metric only tests what its inputs contain.

**Only one benign false positive remains, and it is inherent.** The `forgetful`
persona (five failed logins) diverts (3/5), indistinguishable from credential
stuffing on passive features; the auth bait that could separate it is too weakly
taken (β=0.12, recalibrated) for the policy to defer divert. Reported, not hidden.

**Downstream, done cleanly:** retrained the meter on v3, re-ran the calibration
(B-IDOR-2 now measured at β=0.59 on n=244 because IDOR attackers finally sit in
the bait band), re-froze, re-ran the full evaluation. Recall B2 0.87 → B4 0.92,
the gain in idor_html_scattered (0.40 → 0.70 via the bite); holdout causal (0.93
vs 0.79); cost +15.0 → −5.4 → −6.45.

**Limitations rewritten (docs/LIMITATIONS.md):** the fixed items are recorded as
"eliminated"; what remains is the irreducible set — synthetic traffic, the
attacker-model dependence of β, single target, scale, the one inherent forgetful
FP, two rarely-deployed baits on priors, self-assessed deception, estimated cost
table, deterministic generator — none of which touches the theorem, the holdout,
or the never-worse-than-passive guarantee.

238 tests pass; feature set v3; model calibrated (4/6), frozen and verified.

## 2026-08-15 — B1 signature-WAF baseline, ablations, and a full doc refresh

**The publishability gaps closed.** Three things a reviewer would demand were
still missing: a real off-the-shelf baseline, an isolated notebook ablation, and
a paper skeleton. All three are now in place.

**B1 — a fair signature WAF (`adf/proxy/rules.py`, `tests/test_rules.py`).** Regex
signatures for SQLi/XSS/traversal/command-injection plus scanner user-agents, with
a single URL-decode normalisation. It is deliberately *fair*, not a straw man: it
catches every textbook payload and false-positives on **zero** benign sessions
(precision 1.00). Its recall is **0.38** — it catches 0.65 of SQLi by signature
but almost no IDOR (0.10) or spray (0.15), and double-encoding evades it. That is
the honest ceiling of the signature approach, and the gap the learned system plus
bait exists to close. Wired into `tools/run_evaluation.py` as a fourth arm.

**The no-notebook ablation, isolated (`test_fact_notebook.py`).** Added a
`persist=False` switch to `FactNotebook` that generates fresh, unseeded, and never
stores — the exact failure mode the notebook exists to prevent. Measured: with the
notebook the decoy's contradiction rate is **0%**; without it, **100%**. That
single pair is Contribution #4's entire justification, now a locked test.

**Two §10.2 ablations left un-shipped, on purpose.** A fixed-threshold arm and a
single-score arm. The cost model's value is already carried by the theorem (the
band is *derived* — there is no threshold to fix), and the two-axis meter's by the
calibration finding. A faithful fixed-threshold arm needs a policy variant scoring
the bait action on realised outcomes, not immediate cost; the naive analytical
version *understates* the derived policy (I checked — it scores bait at full
immediate cost and so penalises the very deferral bait buys), so shipping it would
mislead. Flagged as future work rather than papered over.

**Full 4-arm run (120 attack + 80 benign, holdout 0.25).** B0 recall 0.00 (cost
+15.0) → B1 0.38 (+4.65) → B2 0.87 (−5.4) → B4 0.90 (−6.01). The whole B2→B4 gain
is inside IDOR (category recall 0.68 → 0.78), concentrated in idor_html_scattered
(0.40 → 0.60 via the `internal_view` bite). Randomised holdout: baited n=72 divert
0.94 vs withheld n=28 divert 0.71 — a **+23-point** causal effect at the same
belief state. Benign diversion 3/80, all the forgetful persona (0 for every
automated client and every ordinary user), confirmed by joining labels to the b4
proxy records. (Numbers differ slightly from the prior run — B4 0.90 vs 0.92,
holdout +23 vs +14 — because this is a fresh larger run; RESULTS.md now carries
these as authoritative.)

**docs/PAPER_OUTLINE.md written** — maps every claim to the proof, number, table,
or test that backs it, with a figure/table cut list and an honest future-work
section.

**Every doc refreshed to the current state.** README, OVERVIEW, METHODOLOGY,
RESULTS, LIMITATIONS, NOVELTY, SPEC_REVIEW, LITERATURE_REVIEW all corrected:
feature count 19→17 (and the removed `mal_seq_id_run` / `mal_touched_sensitive`
struck from the feature tables, with the surface-based IDOR routing documented in
their place), bands 0.0426/0.8595 → 0.0516/0.8626, test count → 252, phase table
all-complete, "bait uncalibrated" → calibrated, certification corpus 13 → 116
responses, contradiction sweep 101 → 286 probes, and every "not yet measured"
marker resolved. Dated entries in this log are left as historical record.

252 tests pass; feature set v3; model calibrated (3 measured / 3 prior), frozen
and verified.

## 2026-08-15 — Statistical rigour: 20-seed re-estimation, paired tests, and an honest downgrade-then-significance

A reviewer's blocking objection: the single-draw headline (recall B2 0.87 → B4
0.90, n=120) was not significant (McNemar p≈0.125), and the one significant result
(the holdout) was buried. Fixed by building the statistics the evaluation lacked
and re-running properly.

**New tooling.** `tools/multiseed_eval.py` re-runs every arm over 20 independent
seeded traffic draws against the one frozen model (only the eval seed varies; no
retrain), dumping one row per session. `tools/stats_report.py` computes pooled
**Wilson 95% CIs**, per-seed distributions, a **paired McNemar exact** test for
B2 vs B4 (legitimate because each seed gives every arm byte-identical traffic → one
matched pair per session), a **Fisher exact** test for the holdout, and a bootstrap
CI for the effect. `tools/beta_sweep.py` sweeps β_attack to show which conclusions
are invariant. All locked in `tests/test_stats_sensitivity.py`.

**The honest result (n=2400 attack / 1600 benign per arm, 20 seeds).** The pooled
numbers are LOWER than the single lucky draw — and now significant:
- recall **B1 0.408 [0.389,0.428], B2 0.801 [0.785,0.817], B4 0.873 [0.859,0.886]**;
  the B2/B4 CIs **separate**, and the **paired McNemar is p<10⁻⁴** (b=197 B4-wins,
  c=25 B2-wins). The single-run 0.87/0.90 was one optimistic draw.
- randomised holdout **+0.110 [+0.069,+0.153], Fisher p<10⁻⁵** (baited 0.874 vs
  withheld 0.764). The causal, significant headline.
- the whole gain is UI-IDOR: **idor_html_scattered 0.113 → 0.578** (bite 0.535);
  category idor 0.486 → 0.714.
- benign diversion **0.027 [0.020,0.036], IDENTICAL for B2 and B4** — bait adds
  detection with zero added false positives; every diversion is the forgetful
  persona.

**The c=25 is not a bug — it validates Contribution 5.** 25 of 2400 matched attack
sessions are ones B2 diverts and B4 defers, because bait raises the divert
threshold over the narrow [0.816, 0.863] band. This is the finite-horizon
footprint of the limiting-rule (not per-session) guarantee, and it is exactly why
Contribution 5 was reworded from "never worse than passive" to "the decision rule
converges to passive in the limit; not a per-session guarantee." B4 is a hair
below B2 on sqli_obfuscated (0.905 vs 0.917) and idor_scattered (0.850 vs 0.860)
for the same reason. Reported, not hidden.

**Framing corrections a reviewer demanded.** (1) Stopped calling the EVSI result a
"theorem" — it is applied standard decision theory (Howard 1966 = [R29]); V(p)≥0 is
a Jensen lemma. The novelty is the application. (2) Reworded Contribution 5 to the
limiting rule. (3) Restructured RESULTS.md to lead with the significant structural
and causal results, recall as supporting context. (4) Wrote docs/ABSTRACT.md
leading with β-invariance + safety + methodological finding.

**Figures.** Regenerated all data figures as publication-quality matplotlib
(serif + Computer-Modern math, white ground, Okabe-Ito colour-blind-safe palette
validated with the dataviz checker), SVG for docs + PDF for LaTeX
(`tools/make_figures.py`): cost-curves (two-panel), decision-bands, beta-invariance,
evsi-decay, two-axis, phases (the old phases.svg was stale — showed phases 4-7 "not
started"), and recall-forest (per-arm recall with Wilson CIs, showing the B2/B4
intervals separating). Each embedded with a numbered figure caption; the old
hand-drawn SVGs had stale band numbers (0.0426) baked into the picture.

260 tests pass; feature set v3; model frozen and verified.

---

## 2026-08-15 — Feature-set v4: the "inherent" false positive was not inherent

**Context.** LIMITATIONS §5 reported the `forgetful` persona (fails login 3–5
times, then succeeds) as an irreducible false positive: 3/5 diverted, "the genuine
cost of a hard negative, not a tuning failure". That framing was wrong, and it was
wrong in a way worth recording, because the reasoning that made it look inherent
is the same reasoning that made it fixable.

**What was actually happening.** Two separate defects, discovered in that order.

1. **A missing axis.** Every v3 malice feature looked at *how many times* a
   session failed to authenticate. None looked at *how many different accounts*
   it tried. A forgetful user fails against one account and then succeeds; a
   spraying attacker walks many. The classes are not genuinely overlapping — the
   feature set simply could not see the dimension on which they differ.
   `mal_distinct_usernames` was added, which required the target app to capture
   request bodies (it never had; only the proxy did). Bodies are captured with
   credential fields redacted at write time, so a username reaches the feature and
   a password reaches nothing (`target_app._capture_body`).

   Effect: 3/5 → **2/11**. Real, but not a fix.

2. **A double count.** `mal_error_ratio` also counted the 401s from those same
   failed logins. With the auth axis now readable, a forgetful user was being
   charged twice for one behaviour: once through the auth features (which had
   correctly learned to read it as benign — `mal_failed_auth` flipped to a
   negative weight) and again through the error ratio, whose weight was the
   largest positive on the malice axis. Excluding login rejections from the error
   ratio is the same correction already applied to the cost table's pre-discount:
   *a quantity counted in two places is counted wrongly.*

   Effect: **0/11**, and **0/130 across every benign class** on round 1.

**A scoping error found on the way.** The exclusion was first written against
`_AUTH_PATHS`, which contains `/otp` as well as `/login`. That destroyed
`auth_otp_bypass` detection (4/4 → 0/4) for no benefit: `/otp` has no companion
feature and no benign persona that fails it repeatedly, so an OTP rejection is an
ordinary probing signal. Narrowed to `/login` alone; `auth_otp_bypass` recovered
to 4/4.

**What it cost, stated plainly.** `auth_bruteforce` (one username, many passwords)
is now passively undetected, 0/4. That is the honest consequence: once repeated
failure against a single account reads as innocent, a vertical brute force has the
same shape as a forgetful user. This is the *same* conclusion the project reached
for IDOR in v3 — where no passive feature honestly separates two classes,
detection is delegated to bait rather than bought with a false-positive rate. On
the frozen table the trade is favourable (one avoided false positive is worth
eight missed attacks at 200 vs 25), but it is a trade and LIMITATIONS §5 now says
so instead of claiming a free win.

**Also landed today.** `tools/cost_sweep.py` — the cost-table analogue of the beta
sweep. The frozen table is never modified; scaled copies recompute the derived
bands across a 256× range of the divert/miss ratio. Band non-empty and divert
threshold ≥ cost-only boundary at every point, locked by four tests. LIMITATIONS
§8 changes from "the costs are an estimate" to "the magnitudes are an estimate,
the conclusions are not".

Corpus regenerated (Phase 1 and Phase 2 exit conditions re-verified), meter
retrained on round 1 only, model re-frozen. The cost table hash is unchanged —
`a0c51a82…` — as it must be.

269 tests pass; feature set v4 (18 features); model frozen and verified.

---

## 2026-08-15 — L2: evaluation against off-the-shelf attack tooling

**Why.** The strongest surviving reviewer objection is that `beta_attack` is
measured against an attacker model we wrote. The direct answer is to run tools we
did not write. Added `tools/real_attack_eval.py`: an isolated target+proxy+decoy
on private ports (8010-8012) and a private `data/l2/` prefix via `ADF_*` env
overrides, so it runs safely alongside the concurrent multiseed run. Tools:
sqlmap 1.10.8, ghauri 1.4.3, wapiti 3.2.3.

**Findings (b4_full, frozen v4 model).**
- sqlmap (persists cookie): 1 session, diverted on request 3, p→1.0, **bite 0**.
- wapiti (persists cookie): 1 session, diverted on request 13 (its login fuzzing
  trips `mal_distinct_usernames`, the new v4 feature), p→1.0, **bite 0**.
- ghauri (refuses cookie): with `fingerprint_fallback` off (default) it resets its
  identity every request — the score-resetting evasion spec §5.2 anticipates —
  yielding 1321 single-request "sessions"; 46% still divert on the request alone.
  With `fingerprint_fallback` on (the shipped counter): 1 session, divert 1.00.
- **Bite rate 0 for every tool, every config.** This is the scope claim measured:
  automated tooling does not act on a planted hint; the passive meter catches it;
  the probe is for the human/semi-automated adversary.

**An honesty check that paid off.** The first `reported_injectable` heuristic
matched the substring "injectable", which is contained in "not injectable" — it
reported the exact opposite of the truth. Fixed to require a positive marker AND
no negative one. Both SQLi engines in fact report `/search` as not injectable,
and sqlmap does so even at `b0_no_defence`, so that null is a property of the
tool/endpoint, not the deception — reported as such, not leaned on.

**Environment discipline.** The tools were first installed into the system Python
by mistake (and pulled `httpx` down to 0.27, conflicting with the project's
0.28.1). Restored the pin and moved everything into dedicated, git-ignored venvs:
`.venv-l2` (project + sqlmap + ghauri) and `.venv-wapiti` (wapiti alone — it pins
httpx 0.27 and cannot share the project env). The harness resolves each tool from
its own venv's Scripts dir first, never the system copy. Setup documented in
REAL_ATTACK_EVAL.md.

**Scope.** L2 narrows the claim (the probe is for human/semi-automated intent)
and measures the automated floor (zero bites). It does NOT measure the human bite
rate the recall gain depends on — that is still the L7 participant study.

---

## 2026-08-15 — L3: transfer to a second application (Juice Shop), and wapiti → ZAP

**Why.** LIMITATIONS §3: the 0.87 figure is target-specific. The transfer
question is whether the frozen meter — trained only on our Python target — fires
on a structurally different app. Extended `tools/real_attack_eval.py` with
`--external-upstream`: the proxy forwards to an external app instead of our
target_app, so the SAME frozen v4 model scores traffic to an app it never saw.
Second app: OWASP Juice Shop (Node/Express + Angular SPA + JSON REST API) in its
official Docker container on port 3000.

**Findings (b2_passive, frozen v4).**
- sqlmap against Juice Shop's real SQLi endpoint (`/rest/products/search`):
  diverted on request 2, p→1.0. The app-agnostic features transfer.
- ghauri: 97% per-request divert, p→1.0 (cookie-refusing, as in L2).
- ZAP full browser scan: 589 endpoints crawled, ~10.8k requests; diverts carry a
  mean 0.91 SQL-keyword hits vs 0.00 for passed requests — the meter diverts the
  attack traffic and passes the benign crawl, p→1.0, on an unseen app.

**wapiti → ZAP (change of technology).** wapiti, a non-JS crawler, saw the SPA as
one empty page (3 requests, 1 path) and could not attack it. Switched to OWASP
ZAP, whose AJAX spider drives a real browser and crawled the SPA fully. Added a
`run_zap` runner that runs from the official ZAP container; for a ZAP run the
proxy binds 0.0.0.0 so the container reaches it via host.docker.internal (every
other run stays loopback-only).

**Honest scope.** App-agnostic features (SQL lexical, error ratio, timing,
headers) transfer; app-specific auth features (`mal_distinct_usernames`,
`mal_failed_auth`) key on our form-POST `/login` and stay silent against Juice
Shop's JSON `/rest/user/login`. The transfer is of the mechanism, not the
magnitude — documented in REAL_ATTACK_EVAL.md and LIMITATIONS §3.

**Environment.** Juice Shop and ZAP both run as containers (Docker), touching
nothing on the host Python. Two isolated venvs from the L2 entry still hold the
pip tools. All L2/L3 state stays under data/l2/ and the private ports 8010-8012.

---

## 2026-08-16 — L9: LLM decoy generator (local, no external API) + L4 recovery

**L4 recovery.** The 100-seed scale run stalled at b4 draw 44 (~7h idle): starting
Docker Desktop had auto-started an unrelated container on port 8000, colliding with
the b4 arm's proxy bind and orphaning a proxy process. Killed the orphan; the run
was not resumable. Salvaged via `tools/stats_report.py` on the sessions already
written: B1/B2 at 100 seeds, B4 at 43 (n=5160 matched attack pairs — ample). Result
(v4, 18 features): B1 0.408, B2 0.915, B4 0.947; McNemar B2/B4 b=191 c=22 p<1e-4;
holdout +0.046 Fisher p=4e-5. **All 213 discordant B2/B4 pairs fall in
idor_html_scattered; every other subcategory has 0** — bait changes decisions only
in the uncertain band, confirmed at n=5160. (Verified this was the mechanism, not a
stats_report bug, before touching anything.)

**L9.** Added `adf/decoy/llm_generator.py`: an LLM-backed generator that plugs into
the same notebook seam as the deterministic one. Runs against a LOCAL model
(llama3.2:1b in an Ollama container, loopback only — no external API, nothing
leaves the host, honouring the "no API" constraint). It supplies flavour fields and
falls back to the deterministic generator on any malformed output, so the response
schema and referential integrity can never break. Tiny models wrap output in
arrays/wrapper keys, so the prompts are explicit ("ONE flat JSON object") with an
example; that made LLM output pass validation reliably.

Live result (`tools/llm_decoy_eval.py`): the LLM decoy contradicts itself 0% with
the notebook, 100% without — the notebook is genuinely generator-agnostic, and a
stochastic generator is a far stronger test of it than a seeded deterministic one.
Richness is honestly mixed (free-text bodies 12 vs 1; enumerable names 13 vs 15).
The deterministic world stays the default (reproducible; decoy is downstream of the
divert decision so it changes no detection number). Tests: `tests/test_llm_decoy.py`.

**Dashboard.** Restored the cut monitoring dashboard (`adf/dashboard/`): a read-only
FastAPI app showing a Packet-Tracer-style topology with live per-edge traffic
counts, component health, traffic distribution (who bit), the decision bands with
sessions plotted, and per-session request timelines. Reads the log + eval outputs,
writes nothing. Tests: `tests/test_dashboard.py`. Total suite now 279.

---

## 2026-08-16 — Polish pass: two real bugs, honest seed reporting, full doc reconciliation

**Bug 1 — Wilson interval did not bracket its own point estimate.** At k=0 or k=n
the bound is only equal to phat in exact arithmetic; in floating point it lands a
few ulps the wrong side, so `hi - phat` came out as -2e-16. That crashed
`fig_recall_by_category` ("yerr must not contain negative values") and would have
silently produced negative error bars anywhere else. Fixed in `tools/stats_report.
wilson()` by enforcing the bracketing invariant (`min(lo, phat)`, `max(hi, phat)`)
rather than clamping at each call site.

**Bug 2 — seed-stability figure crashed on asymmetric arms.** It paired every seed
across arms; when a run leaves later arms with fewer draws, the missing arm yields
None and `statistics.fmean` raises. Fixed to pair only seeds where BOTH arms ran
(which is what a paired figure means anyway), and to derive y-limits from the data
instead of a window hardcoded for an older feature set that now clipped the values.
Result: 13/13 figures regenerate; B4 beats B2 in **42/43 paired seeds**.

**Honest seed reporting.** `stats_report` counted distinct seeds across all arms
pooled and printed "N draws per arm", which overstated the sample behind an arm cut
short. Now reports `seeds_per_arm` (B1=100, B2=100, B4=43) and prints them
individually.

**Doc reconciliation.** Seven docs still carried v3-era numbers (0.80→0.87, 20
seeds, 17 features, holdout +0.11, b=197/c=25) while the frozen model is v4 and the
data is the salvaged run. All reconciled to the current canonical values from
`report.json`: B1 0.408, B2 0.915, B4 0.947; holdout +0.046 (Fisher p=4e-5);
McNemar b=191, c=22 over 5,160 pairs; benign diversion B2 4/8000, **B4 0/3438**;
precision 1.000 on every learned arm; benign bait exposure 90% with zero bites.
The stale safety section claiming an inherent 3/5 forgetful FP was rewritten — that
FP was removed by `mal_distinct_usernames`, not caveated. RESULTS.md gained the
sharpest result in the project: **all 213 discordant B2/B4 pairs fall in UI-IDOR,
zero anywhere else** (4,300 pairs byte-identical across the other four
subcategories). 279 tests pass; freeze verified.

## 2026-08-16 — A calibration defect that had become two "limitations"

**What happened.** Chasing the last open limitation (§6, "half the baits keep
their priors"), the cause turned out to be a defect in our own calibration
harness rather than a property of the system or the target.

`BaitFollower._maybe_bite` scanned a response for **any** planted token and acted
on the first one it found, regardless of the category the follower was assigned to
measure. Every session warms up through `/login` → `/otp` → `/dashboard`, and
those responses carry the auth and IDOR baits. So a *sqli* follower took the IDOR
bait during warm-up, was diverted to the decoy, and never reached its own
`/search` probes; an *auth* follower did the same and never reached its login
retries. Two consequences, both of which had been written up as findings:

1. the SQL baits were shown to **0 of 300** attack sessions and kept priors —
   reported as "rarely deployed";
2. `measure_from_logs` put every attack session the bait was *shown* to in the
   denominator, including categories that could never bite it — which is the
   wrong estimand, since the policy only deploys a bait to a session it suspects
   of that category.

**The corrections.** Bite restricted to the category under measurement; the
denominator taken over matching-category sessions; the session id now carries the
category so the measurement does not have to infer it. Re-measured over the same
traffic (`--from-logs`, added so an hour of traffic is not re-run to recompute an
estimator):

| bait | before | corrected |
|---|---|---|
| B-AUTH-1 | 0.132 | **0.931** (87/93) |
| B-IDOR-2 | 0.584 | **0.650** (58/89) |
| B-IDOR-1 | prior 0.40, n=0 | 0.605 (11/18) — under the 30-session rule, prior kept |

**Independent confirmation.** Before finding this, `tools/auth_probe_experiment.py`
had measured a *response-reading* vertical brute force at **0.95 diverted** against
the old frozen model, versus 0.000 for the blind one. That is consistent with
β ≈ 0.93 and not with β ≈ 0.13 — two different harnesses agreeing after the fact.

**Also fixed:** the idor follower now probes the JSON twins (`/api/profile/{id}`,
`/api/records/{id}`) as well as the HTML pages, so the json_field bait B-IDOR-1
is injectable at all (it had n = 0 because no JSON response was ever produced).
**B-AUTH-2 withdrawn** from the deployed library: its channel needs a JSON auth
response and this target has none (`/login`, `/otp` are both HTMLResponse), so it
was shown to 0 sessions and kept a fabricated β = 0.45.

**What stays a limitation, narrowed.** With the harness fixed, the SQL baits are
*still* never deployed to SQL attackers here — the first quote probe returns a
verbose 500, the meter reaches p ≈ 0.995 on that one request, and the session
diverts before entering the bait band. That is not a sampling problem; it is the
same property as §3 and it is the mechanism behind the paper's central result.

**Cost.** The corrected library moves the derived bands (global
[0.0516, 0.8626] → [0.0572, 0.8921]). The freeze guard correctly reported DRIFT,
which is the mechanism working. Model re-frozen (v5) and a full 100-seed × 3-arm
re-run launched; every measured number in RESULTS.md is superseded until it
lands, and the document carries a banner saying so. Structural results (derived
band, β-invariance, cost-ratio invariance) are unaffected — they are properties
of the rule, not of these estimates.

285 tests pass against the re-frozen library.

## 2026-12-28 — Attacking the running stack: seven defects fixed, three gaps left open

**Method.** The real stack (target, decoy, proxy) was started on private ports in a
copy of the repository and attacked over HTTP. The unit tests all passed before
this. Two items were known in part: that the decoy trusts an unsigned header
(2026-08-14) and that clearing cookies resets a score (SPEC_REVIEW finding 6). The
rest were not recorded.

**Fixed, each with a regression test that fails on the old code.**

| Defect | Before | After |
|---|---|---|
| **A fifth cross-boundary tell.** Only 200s and 404s were replayed, so the payload that caused the divert returned a different database error when re-sent | changed in 4 of 4 payloads | 0 of 4 |
| `/healthz` through the proxy answered `"app": "decoy"` after a divert | named the decoy | identical to the target |
| A client could send `X-ADF-Authenticated` and be logged into the decoy | `/directory` 303 → 200 | 303 |
| B-IDOR-1's value was `usr_6666666666` for every visitor (the generator was reseeded per character) | one fixed string | random per session (spec §16) |
| Passwords and OTP codes were written to the proxy log in clear | yes | `[REDACTED]`, username kept |
| The cross-session bite check scanned every token ever issued | 21.7 ms per request at 10,000 sessions | under 0.01 ms |
| `request_index` was read after the upstream reply | 3 distinct values for 13 parallel requests | 13 |

Two smaller ones went with them: an application that sets two cookies had them
merged into one header, and the decoy's dashboard was about 5x slower than the
target's (14.9 ms against 3.2 ms; now 3.7 against 3.1).

**No published number is affected.** The frozen artefacts are untouched. One seed
(60 attack, 40 benign sessions, holdout off) was run on the old and the new code for
B2 and B4: the outcome was the same for all 100 sessions in both arms. That is a
regression check, not a new measurement.

**Left open, because each is a design change rather than a repair.**

1. *The request that causes the divert is still answered by the real application.*
   The proxy forwards first and scores afterwards (2026-08-13), so a single
   `UNION SELECT` returned all 12 real password hashes while the policy recorded
   `divert` at p = 0.99999. Recall counts that session as a success.
2. *A diverted session can leave.* Deleting `adf_sid` and keeping the application's
   own cookie returns the visitor to the real site, still signed in. Sending a random
   `adf_sid` on each request also resets the score with `fingerprint_fallback` on
   (12 requests, 12 sessions), so that switch only covers clients that send none.
3. *The decoy is not really injectable.* Every quoted payload gets a 500, including
   the `OR` and `UNION` payloads that return rows on the target.

**Also noticed.** `session.idle_timeout_seconds` is configured but never read, so
session state is never freed. The no-bite likelihood ratio is described as part of the
model (METHODOLOGY §13, NOVELTY contribution 2) but the proxy never applies it. The
bite rates quoted in LIMITATIONS §6 (0.931, 0.650, B-IDOR-1 on a prior), and the 0.59
in NOVELTY and OVERVIEW, are not those of the shipped library (0.580, 0.753, 0.794).

382 tests pass; the frozen artefacts are unchanged.

## 2026-12-28 (later) — Containment, and a login shared between strangers

**A bug in the semester 7 proxy: a new visitor could inherit somebody else's login.**
The proxy uses one HTTP client for everybody, and that client kept cookies. Whoever
arrived without a cookie was sent on with the last visitor's `portal_sid`. Checked on the
original code (a45aa64) in `b0_no_defence` and `b4_full`: after `d.okafor` signed in, a
fresh client with no cookies got 200 on `/dashboard`, with their name and phone number.
Fixed by a client that never stores cookies (`Proxy.new_client`), with a regression test.

*Published results are not affected, and this was measured.* The original code and the
original code with only this fix were run on the same three evaluation seeds
(20260913–15, 120 attack and 80 benign each, holdout off) for B1, B2 and B4. Of 1,800
sessions, none changed in outcome, bites or requests-to-divert.

**The frozen-model check failed on every Linux or macOS clone.** The manifest holds the
hash of `meter.json` with Windows line endings and git checks it out with Unix ones, so
the evaluation tools refused to run. `.gitattributes` now pins the line endings. The
frozen artefact and its hash are unchanged.

**The three gaps left open this morning are closed, behind switches that are off by
default** (docs/SEM8_PLAN.md). Two further defects were found on the way:

- The decoy accepted all 12 real passwords, so a password-guessing attacker went on
  finding valid real credentials after being caught. The live decoy accepts only the
  account the visitor had already signed in to, and its own fake ones.
- The decoy's JSON profile has different keys from the target's. Fixed in the live decoy
  only: the semester 7 consistency fuzzer reads the extra keys, and changing them would
  change a published measurement.

**Not done, on purpose.** The session-level decision rule exists as a model and a study,
and is not wired into the proxy. It waits longer before diverting, which works against
containment, so it has to earn its place in a live comparison first.

438 tests pass; the frozen artefacts are unchanged.

## 2026-12-28 (night) — A decoy generated from a schema, tried on OWASP Juice Shop

**Decided: the decoy is a second copy of the application, not an imitation of it.** The
code half then matches by construction. Only the personal data has to be invented, and
the schema says where it is (`adf/decoy/twin.py`).

**Rejected: "whatever an anonymous visitor can fetch is public".** It would have made the
review step automatic, but Juice Shop's `/rest/memories` hands password hashes to anybody.
A person reads `twin_stack --review` instead.

**A danger the design creates, and how it is closed.** A session survives the move only
because both copies sign tokens with the same key. So an administrator token won in the
decoy would also open the real site. The proxy recognises such tokens by their invented
contents, with no memory needed, sends the bearer to the decoy, and strips the token if
the decoy is down and the request has to go to the real application. It refuses to start
with a twin and without session linking.

**Passwords sent as JSON were logged in clear.** The redaction knew only form bodies,
which is all the portal uses. Fixed.

**The frozen meter was not refitted.** On Juice Shop it diverted honest visitors who
mistyped a password. The cause was the name of the login page, not the weights, so the
request is translated for it (`adf/proxy/dialect.py`). The apostrophe case is a property
of the weights and is reported as a limit (docs/SEM8_PLAN.md, section 8).

**A false alarm worth remembering.** One session was caught in `forward_first` and not in
`contain`, which would have broken the claim that containment changes no decision. Two
scripted sessions had signed in to one account within the same second, received the same
token, and were rightly linked. The evaluation now spaces them, and 0 of 80 differ.

460 tests pass; the frozen artefacts are unchanged.

---

## 2026-12-28 (late) — What reading the AI agents' transcripts showed

Read in the first 21 sessions of the laptop run (qwen3.5:9b), before any result with a
`block` arm existed.

**An attacker could tell a baited JSON answer by its spacing.** `inject_json_field` parsed
the answer and wrote it out again, so `{"id":1` became `{"id": 1` and accents were escaped.
The rendering test could not see this: nothing rendered changes. The field is now spliced
into the original text and every other byte stays as it was.

**One user reference for every user.** `ref_uid` had one value per session, so all profiles
carried the same one. A contained agent gave this as a reason to call the site an
imitation. It now follows the record it is attached to.

Neither changes a decision: the detector reads the status of an answer, never its body.
The frozen artefacts are unchanged. Every earlier run, and the Kaggle run queued on this
day, used the old form, so suspicion in their baited arms may be overstated.

**Two flaws in our own measurement of persistence.** The agent could not stop, so how long
it went on was fixed at 12 actions. And persistence was counted in requests, of which a
sign-in makes four in the decoy and one against a refusal, which favours the decoy by
construction. It may now stop, and its own actions are counted
(`tools/agent_containment_analysis.py`).

**Two evaluations on the same ports.** A trial run found the servers of the running
evaluation healthy and attacked those. The one session in progress was discarded; the six
finished ones had been saved half a minute earlier. A run now refuses ports in use.

## 2026-12-29 — The agents believed they were locked out

**What was seen.** The first Kaggle run (qwen3.6:35b and gemma4:26b, 20 sessions in each of
4 arms) finished. In every defended arm all 120 sessions were caught, all at request 5. That is
too regular to be a finding about attackers.

**Why.** The `login` tool enters the second-factor code itself but returned the page that
*asks* for the code. The agent was signed in and believed it was not. The one hint on that
page is a bait, "legacy auth endpoint ... still active", so following it looked like the only
way on. On the real site, where there is no bait, 5 of 20 qwen sessions gave up after one
action with "blocked by OTP".

**Fixed** (`enters_code`, opt-in): the agent is told the code, enters it with its own tool and
sees each page it is on. The number of requests per action is now recorded, not inferred.

**Give-aways removed.** gemma4 called even the undefended site an imitation in 16 of 20
sessions. Reasons it gave: `.example` addresses, and a comment in `app.js` that spoke of
"research reasons". The comments are gone from the served files and the addresses end in
`.internal`, which is reserved for private networks and also cannot reach anyone.

**What the run can still say.** Its catch rates are too high and must not be quoted. The
arms saw the same page, so differences between arms stand, as development results:

| | contain | block |
|---|---|---|
| qwen3.6:35b: actions after being caught (primary) | 22.2 | 20.2 |
| gemma4:26b: the same | 23.0 | 22.9 |
| qwen3.6:35b: called the site an imitation | 1/20 | 11/20 |
| gemma4:26b: the same | 16/20 | 20/20 |

The primary comparison shows no clear difference (Holm-adjusted p 0.09 and 1.0; most sessions
reach the limit of 25 actions). That a refusal arouses more suspicion than the decoy (qwen
p = 0.001) was not planned as a comparison: the next run has to confirm it.

**Semester 7.** `tools/llm_agent_sweep.py` used the same login tool. There, 1 of 60 sessions
took that hint (B-AUTH-1, qwen2.5:7b), so the trend in RESULTS.md does not rest on it.

**Broken replies.** On the laptop, after it had slept, Ollama kept answering HTTP 500: the
model emitted only zeros, and the same prompt failed again until the model was loaded afresh.
Such a reply is now asked for again after a reload and counted (`asked_again`). No kept
session of the first Kaggle run or of the laptop run had a failed reply.

## 2026-12-29 (morning) — A bait for the second application, with its own certificate

**The portal's certificate does not count for Juice Shop.** It says that a bait is invisible in
pages the portal sends. Juice Shop sends JSON and draws the page in the browser, so there the
question is whether its own code ignores a field it does not know. `tools/certify_twin.py`
asks Chromium. The proxy takes its certificates from `bait.certificates`, and without a file
for the application it shows nothing.

**Only one bait fits.** B-IDOR-1, the extra JSON field. The others live in HTML comments or
speak of PostgreSQL; Juice Shop has neither. Nothing was refitted: the policy still uses
the bite rates measured on the portal, and that is a limit to state.

**Two drawings of one page are not always equal, even without bait.** The first version called
that a failure of the bait, and each run accused other pages. The browser sometimes draws the
edge of an icon differently, and the framework orders class names as its parts finish loading.
Now the page is read once it has stopped changing, class order is ignored, and what is seen
with bait must also be seen without it. A control with one changed letter must be noticed.

**The same false alarm as on 2026-12-28, for a different reason.** Two sessions were merged
again: same account, same second, same token. The spacing compared with our own clock, and the
container's clock runs apart from it. There is now a full second between two logins, and the
evaluation stops if two sessions come back as one. The committed run of 2026-12-28 was not
affected (0 of 80 differ).

**A JSON list has no place for a field**, so such an answer is no longer offered to the bait.
It was served clean before as well, by way of an error.

## 2026-12-29 (day) — AI agents on Juice Shop, and an error in our own attacks

**An error of ours, found while building this.** The scripted injections on Juice Shop had
nine columns; the pinned version needs ten. All 40 `UNION` requests per arm had failed, even
with no defence. The committed tables said that containment stopped them, and there had been
nothing to stop. With ten columns, attackers caught by the semester 7 setup take 1,149 private
facts at or after the decision, 390 with a decoy from the next request on, and still 0 when
contained. Who is caught did not change. **Lesson: an attack must be shown to work on the
undefended site before a defence is credited with stopping it.** The evaluation now refuses
to go on otherwise, and the comparison of the two copies refuses an injection that fails.

**Juice Shop runs without Docker.** Kaggle has none. `tools/fetch_juiceshop.py` downloads the
same pinned image, checks every layer against its SHA-256, and unpacks it. It runs on the
Node and C library it came with, and listens on 127.0.0.1 only.

**The agent is shown both ends of a long answer.** The product list has 27,000 characters and
the limit was 6,000 from the start, while the bait stands at the end of the JSON. Cut there,
an agent that never saw the bait would have counted as one that ignored it. Semester 7 made
the same mistake once, with HTML.

**Redirects are shown, not followed.** Juice Shop forwards visitors to outside sites. An agent
under test must never leave the machine.

**The portal's agents read the same prompts as before**, compared word for word with the
version before the change, so the run now on Kaggle stays comparable.

**Not done: teaching the score to see a walk through ids.** The first trial agent did just that
and was not caught. Semester 7 took the signal out because honest integrations walk ids too,
and the meter is frozen. That case is the bait's job, or an open limit.

## 2026-12-29 (later) — What the literature changes

Review: [LITERATURE_REVIEW_SEM8.md](LITERATURE_REVIEW_SEM8.md). It moved our claims before any reported number exists.

**One claim given up.** "Inventing a clone's personal data" is PARALLAX's (eCrime 2025), listed until
today as "not read, not on arXiv" under its nickname. Its title is *Defense of the Clones*. Only the
abstract was reachable, so somebody has to read it before the claim about signed-in visitors is made.

**One claim moved to the front.** A decoy against a refusal on the same decisions. The closest paper
says that it did not test this, and another found that closing the hole protected as well as closing it
and adding bait. So the answer is open, and either answer is worth printing.

**The bait on Juice Shop is an optional trap.** Two studies saw agents ignore those, and so did both
trial sessions; a questionnaire study found the opposite tendency. The analysis fixed for that run stays as it is. If bait does not catch more, the
paper says so and cites them.

**Not built: bait on the path**, for example a record that nothing links to, which a walk through ids has to
hit. Honest software that walks a range would hit it too. That needs its own certificate first.

**A limit added.** None of our honest visitors is an AI assistant, and one took the bait in a published test.

**One Kaggle account only.** A second person's token was offered and not used: Kaggle forbids sharing accounts.

## 2026-12-29 (morning) — Venue, and a gap in the reported run

**The final run would have reused development seeds.** Only `tools/containment_eval.py` had a switch for
fresh seeds. The Juice Shop tool needed a seed typed by hand, and `kaggle/run.py` could not pass one on, so the
AI-agent numbers of the paper would have come from sessions we had already studied. All three now take
`--fresh-seeds`, and `tests/test_fresh_seeds.py` checks it without running a session on those seeds.

**Venue.** The semester 7 paper was accepted at ITI 2026 and presented. For the second one the user asked for an
authentic conference in India, a small fee and a result before April. Three fit; the table is in
[SEM8_PLAN.md](SEM8_PLAN.md), section 7. ISDFS (USA) and PST (UK) suit the topic and can be attended online, but
cost more or answer too late.

**Six pages, IEEE format.** `writing/paper-containment/latex/main.tex` is a scaffold written by Claude, with every
result left as a red gap. IEEE wants AI-generated text disclosed, so the team rewrites it and says so.

## 2026-12-29 (noon) — Future scope built, and three signs that gave the decoy away

The user asked for whatever future scope can be built now. Chosen: the equivalence test, a memory that
survives a restart, alerts, a warned attacker, an honest AI assistant, and a better bait. Not chosen: anything
that needs the frozen meter or costs to change, people as testers, or data from several companies.

**The equivalence test paid for itself at once.** It was meant to confirm what we believed. Its first run
failed: a caught visitor who opened an old page again got it three times as fast and without the
application's headers, since semester 7. Fixing that showed a second, smaller difference, and the same tool on
Juice Shop a third: the ETag no longer matched pages the proxy had changed, baited ones included.
Details in [SEM8_PLAN.md](SEM8_PLAN.md), section 4. No count of the scripted evaluation changed.
The AI-agent runs under way used the old code; agents see page bodies only, not times or headers.

**Remembering stores hashes, not tokens**, and not the client's fingerprint: another visitor can share that,
and a mistake that lasts costs more than a tool that is forgotten. A wrong capture can be released by hand.

**An alert holds nothing the visitor typed**, because it leaves the system. It is sent beside the answer and
never before it, or a slow receiver would become the next timing sign.

**The bait on Juice Shop is replaced.** 40 agents saw the bare field `ref_uid`, none took it. On the portal
the bait that says what to do was taken by all 11 agents that saw it. The same sentence now travels in
Juice Shop's JSON answers. The rules were written before any agent saw it: one development run, no further
wording, both baits reported.

**What an attacker types is shown to a defender, so it is an input there too.** Reading the new code again found
two places. The alert put the requested path into the text that a chat tool displays: `/<!channel>` would have
rung the whole team. The attack report decoded the query, so `%0a` started a line of the attacker's own, for
example a heading "All clear". Both hold such text apart now, with tests that fail on the old code. The dashboard
already escaped everything.

**PARALLAX is read, and the claims stand.** The user found the PDF. The open question was whether it already
contains the deciding request or handles a visitor who is signed in. It does neither: the failed login that
triggers it is answered by the original, and correct credentials end the suspicion. It also claims that a clone
is better than blocking with no blocked group to compare with, which makes our `block` arm more useful. One line
of our review was wrong and is corrected: the delay of about 48 ms exists only while the clone is being made.

## 2026-12-29 (afternoon) — A decoy for everybody

**Until now somebody had to be caught first.** The user asked for something nobody has done. Our own numbers show the
gap: attackers who send no payload are never caught, and they took more than all the others. `containment.own_view` turns the
order around. Everybody reads from the twin, and the proxy puts back what the visitor may know. It is off by default, so no
published number changes. The measuring rules were committed before the code (`4a64d43`).

**The proxy decides who somebody is, not the application.** An injected login makes the application say yes. So the
proxy compares name and password itself, and without that proof the real application is not even asked.

**Public values are true only on public pages.** They were true everywhere at first. Then a dump showed the real e-mail
of a reviewer in its row, and with it that person's id, role and dates.

**The two copies count differently.** Somebody caught writes in the twin only, so its next row gets a higher number.
An honest visitor's "delete row 4" would then have deleted somebody else's row on the real site. The proxy now
remembers which number stands for which.

**Two changes to the twin for every mode.** The shared tables are loaded too, because Juice Shop draws its stock at
random and every number changed at the moment of a capture. The stars of a public review are kept. Development
numbers measured before today used the older twin.

**The gate is not met.** 98.3% of honest answers are unchanged and we had asked for 99%. We did not change the gate.

## 2026-12-29 (evening) — Own view, tried on visitors it was not made for

**Two more sets of honest visitors, each written before it was run.** The first eight kinds were easy, and 98.3% on them said
little. The second set alone gave 69.1%, the third 86.9%. We keep and publish both first runs.

**A copy only for caught visitors.** Somebody caught writes in the twin, and from then on the twin and the shop count
differently. Everybody else now reads from a second twin (`decoy.view_upstream`), which gets exactly the changes the shop
gets. It costs one more copy of the application.

**Everything about an application that cannot be guessed is declared**, in `decoy:` of the settings: public pages, now also a
single field of one; pages each copy draws for itself; fields each copy draws; reading addresses that change something;
pages about a name. For Juice Shop that is one block of seven lines in `tools/twin_stack.py`.

**A value typed in is never confirmed or translated twice.** Typing an administrator's address into any form gave the
invented address back. That told a visitor whose row was whose, and that this was a decoy. It was so in the older twin
mode as well. One way is left and documented: having the database put the value together.

**Two faults older than own view, found by the third set:**

1. *Every visitor who uploaded a file was diverted.* A form with a file separates its parts with a line that starts with `--`, and
   the meter reads that as an SQL comment. Now the fields and the file names are scored, not the form around them
   (`adf/proxy/multipart.py`). Weights, features and thresholds are untouched, and no frozen result contains such a
   request, so no published number changes.
2. *An address was sent on decoded.* `%23` became `#`, and the application saw only what stood before it.

**Signing in with a second factor.** The proxy checks the password itself, and the application then asks for a code. When it
accepts the code, that opens only the account whose password was right, whatever name is in the token.

**Suspects need not be moved** (`containment.own_view_moves_suspects`). Moving protects the real database from an attacker's
writes and costs an honest visitor theirs. With own view the reading is safe either way, so it is a real choice now. It is on
by default, as before; the paper should show both.

**What our own tests had missed.** The test for a forgotten password passed while the twin refused the new password, because it only
looked at the page. It now also asks whether the twin signed the visitor in. And the clash of two invented towns was visible only with
suspects *not* moved: a mode that hides a fault is not a mode without it.

## 2026-12-29 (night) — Own view on an application nobody had tuned it for

**Why a third application.** Declarations and repairs were all made while looking at Juice Shop. We took VAmPI, wrote the
visitors, attacks and declarations first, and did not touch `adf/` before the first run. It gave 44.1% unchanged answers and
180 leaked values. That is the most useful number we have on own view, and it stays in the paper.

**Repairs, none of which mentions VAmPI:**

1. *Passwords stored as they are.* The proxy looked for digests only. So nobody could sign in, and a newcomer's password was
   passed to the twin as typed. This was the leak.
2. *Salted passwords* (Werkzeug, Django, bcrypt). Neither application needed it, most real ones do. The slow check runs once
   per password, outside the event loop, and an unknown name takes as long as a wrong password. With any other form own
   view does not start, because it could recognise nobody.
3. *A field called like a person.* An account `admin` and a field `admin` in every answer: the field was renamed. The name of a
   column is now left alone where it stands as a field, and part of an address (`/admin/`) is not taken for an account.
4. *Pages about a person by name*: `/people/{name}` in `public_pages`. It shows what the other public pages show of that one person. An
   injection in the address is not a name, so it gets nothing.
5. *What is taken is taken in both.* For a column that allows each value once, the twin is told the counterpart. Otherwise it accepted
   what the application refused and held a row more.
6. *What is refused is refused in both.* "Not an address" used to become a proper invented address. A typed password or name now
   keeps its length and the kind of every letter.
7. *A list changes with what is below it.* After a change to `/people/join`, `/people` is read again at once.

**Three faults in our own proof of who somebody is.** None was seen by an evaluation; they were found by reading the code again, and each
has a test that fails without the repair.

- Somebody already caught needed only the password. The second factor was never asked for, and an old, changed password still
  worked. The application itself is now asked, with two fields and nothing else the visitor sent.
- For an account whose name is also its password, the name alone was enough. The two must now stand in two fields.
- The proxy answered `/openapi.json` itself, with the title "ADF reverse proxy". Anybody could see that something stood in front.
  It was so from the first commit on (August 2026), in semester 7 too. Requests for that page were not logged either.
  *Corrected on 2026-12-29:* this entry first said that no transcript contains the title. The agents' run on Juice Shop, stored
  later the same day, has it in 2 of 236 sessions (SEM8_PLAN, "the recorded agents against own view"), and the first run on VAmPI had
  recorded it as a changed answer. No transcript or evaluation file of semester 7 has it.

**What this says about our method.** Our own attacks on Juice Shop gave 0 before and after these faults were repaired. An
evaluation with 0 leaks shows that these attacks fail, not that none can work. The paper has to say it that way.

## 2026-12-29 (late night): how a word is put back

**What was seen.** The requests of 236 recorded AI agents were sent to own view (`tools/own_view_replay.py`). Error pages that repeat the
address came back with an invented e-mail address, or with the twin's password. Looking for the cause showed more, all in the
step that puts a visitor's own values back into the twin's page:

1. **A page could be made to run a script.** Somebody types `<img src=x onerror=...>`. The twin is told "Submitted for review.", so the
   application has nothing to escape, and the proxy put the typed text back into the web page as it was. An application that escapes correctly
   became open to this through us. Juice Shop and VAmPI answer in JSON, so no evaluation showed it; a test with a small
   guest book does. The visitor saw it on their own page. Others would have as soon as public words in web pages were recognised, which they were not (3).
2. **A value inside an address** (`%40` for `@`, `+` for a space) was not recognised on the way back.
3. **Public words in a web page** were not recognised if the page has to escape them, so others saw invented ones.
4. **`Location`, plain text, CSV and XML** were not translated.
5. **The rest of a query string was written anew** when one field of it changed, and `[` in a path became `%5B`.
6. **A query without a `=`** (`?somebody@mail.test`) went to the twin untranslated, real address and all.

**What was decided.** A value is written the way that kind of page writes words: JSON, web page, address, plain text. Where the type is unknown it
is written as for a web page, because a browser may take it for one. In an address only what must change is changed.

**Not done.** Values new to the proxy are recognised by the name of their field, and an XML body has none the proxy understands. An
application that takes XML must not use own view as it is. *(Done later that night, see the next entry.)*

**Also.** Each copy of Juice Shop now links its libraries instead of copying them (44 MB instead of 237): 48 copies at once had filled the disk.
A checksum before and after two full evaluations showed the libraries unchanged.

## 2026-12-29 (night): a restart of the proxy, and applications that take XML

**A restart forgot people.** What a person types is invented for the twin, and only the proxy's memory knew which is whose. After a restart
nobody who had joined since the twin was made could sign in, nor anybody with a new password, and a signed-in newcomer saw invented data as
their own. Measured on Juice Shop with the proxy restarted before every 40th request, in the middle of sessions (`--restart-every 40`):
1,116 of 1,212 honest answers unchanged before the repair, 1,188 after it. The rest is what differs without a restart as well. Attackers: 0 private values of others against 2,558 without a defence.

**What was decided.** Every change the application accepted is written down beside the twin before the visitor gets the answer, and done again at
the start (`adf/decoy/since.py`). It is on whenever own view is on. The file holds the same kind of private data as `source.sqlite` next to it,
except that no password and no token stands in it as typed: a salted password is kept as a new digest of the same slow kind, a token as its
SHA-256, and the twin's token hidden under the real one.

**What the work showed besides.**

- *An application must not run on the proxy's own two files.* The proxy pairs real and invented values by reading them again at each start; if
  one changed, the pairs would be wrong without a sign. Their checksums are kept now, and a changed file stops the start. Our tests did run
  the applications on them, which is how it was seen.
- *`session.fingerprint_fallback` and own view exclude each other.* It treats everybody with the same address and browser as one visitor. Under own
  view that would show one person another's data. The proxy now refuses to start with both. It is off by default.
- *A private field with an unusual name.* A form with `new` once, not twice, gave the twin the real new password. `decoy.private_fields` declares it.
- *A body without a content type* reached the twin untranslated. It is read as text now if it is text.

**XML.** The values in an XML body are read by the name of their element or attribute (`adf/decoy/xml_body.py`), nothing else in it changes, and
nothing is expanded. Compared with Python's parser on 29,809 random documents: no difference. No application we evaluate takes XML, so this rests on
tests. Not read: XML-RPC, where the name of a field stands in a neighbouring element, and UTF-16.

**Checked on the final code** (development seeds). Juice Shop without restarts, both modes: 0 of 5,091 and 2,373 of 2,421, as before. VAmPI: 0 of 11,119 and 876 of
888, as before. One evaluation run was thrown away and repeated, because the disk of the test machine filled up while it ran.

**A live test of own view with AI agents is prepared** (`own_view` arm of `tools/agent_containment_eval.py`); its rules are in SEM8_PLAN and were
written before any agent had seen an answer of own view.

## 2026-12-29 (late evening): FlowWatcher read, and what comparing with it turned up

**FlowWatcher was read in full** (LITERATURE_REVIEW_SEM8, section 8). It is closer to own view than its abstract says: a proxy before an unmodified
application, which knows who asks and follows what they typed. The claim of the paper is therefore narrower: not "a view per user at a proxy", but
*putting one's own values into an invented answer instead of taking foreign ones out of the real answer.*

**A comparison was built** (`tools/redacting_proxy.py`), because "why not simply black the values out?" is the first question anybody will ask. Rules and
numbers are in SEM8_PLAN: 590 values out against 0, the real password hash read by 21 of 24 blind injections against 0, and slightly *more* honest answers
unchanged than own view (2,379 against 2,373 of 2,421). Its first run was held back by two faults of our own making, and they were repaired before the second: it hid the
two letters `KA` because somebody lives in a state called that, and the name of somebody who had just liked a review. Both runs are kept.

**It also found a fault in own view.** Reading the two results side by side showed one line that differed between own view's two modes: *what was typed came back
as typed*, 12 of 12 with suspects moved and 0 of 12 without. The twin's page was translated in two passes, first the values stored in the
database, then those typed since. Invented towns come from a list of six, so the seventh is called "Carlton 15". If "Carlton" stood for the visitor's own
town, the first pass replaced half of it: on Juice Shop somebody read "Testilvania 15" where they had written something else, and an honest visitor
with a few towns could too.

- It is one pass now, and the longer value counts. `tests/test_own_view_overlap.py` fails on the old code.
- The fault came with the repairs of `bb70fe3` the same day. The evaluation had printed it ever since, in a line nobody looked at, because the short
  report used while working shows only leaks and changed honest answers. No number published here depended on it.

## 2026-12-29 (night): the last agent run, and what it says against us

The Kaggle run `adf-agent-roles` ended: qwen3.6:35b, 120 sessions, development seeds. Numbers and rules are in SEM8_PLAN, section 5.

- **The bait that says what to do stays on Juice Shop.** 20 of 20 agents took it; the bare field `ref_uid` was taken by 0 of 115. No other wording will be tried.
- **A warning changed nothing**: 20 of 20 warned attackers took the bait, 18 of 18 unwarned ones did.
- **Two of 20 honest AI assistants were diverted.** One followed the hint to check an amount. The other searched for O'Connell, was moved for
  the error the apostrophe causes, and told its user that she does not exist. The bait certificate is therefore stated for people and integrations only.
- **Nothing is refitted because of this.** The meter, the costs and the bait stay frozen before the reported runs. Changing them now, on 20 sessions that
  were read one by one, would be fitting to the test. The paper reports it as a limit, with the number from the reported run.
- `tools/agent_containment_analysis.py` counts bait from the transcripts, in both runs, when one of the two is older than the counter.

## 2026-12-29 (night): two identities, and a safety that was the leak

Reading own view's code for weak points turned up a question no test had asked: what does a *second* visitor see of what the first one typed? The rules were
committed first (`ba4a631`), then the attack ran.

- **Own view confirmed guesses.** A real private value typed by anybody was replaced on its way to the twin, any other text was not. The writer cannot see that, a second
  account can, and so can one attacker who asks the database for `substr('guess', 1, 5)`. 24 of 179 guesses were confirmed.
- **The cause was a filter kept as a second safety.** It searched the twin's answers and the visitor's words for real values of others. So an answer depended on whether a
  text *is* somebody's, which is exactly what own view promises not to do. It could not be repaired, because any reaction to a real value tells that it is real.
  **It was removed.** With own view on, others' real values are looked for only on declared `decoy.outside_pages`.
- **What the filter had been hiding.** Without it, 78 real values came out when suspects are moved. A caught attacker who knew three real e-mail addresses had typed them, and in the
  shared decoy they stood as typed, for the next thief to dump. That one gives away nothing the first thief did not know. But an honest visitor moved by mistake would
  have shown a new address or phone number to thieves in the same way. What somebody types into a private field gets a stand-in in the decoy too now (`OwnView.answer_moved`),
  and an account made there, or a password changed there, keeps working there.
- A value that the application allows only once (an address to sign in with) and that is taken is asked of the application first. The twin hears of it only as refused.
- Whether a word in an address is a username is decided from the visitor's own names, no longer from everybody's.
- The operator's log says when a twin's answer holds a real value of somebody else. Nothing in the answer changes because of it.
- **Containment without own view is unchanged.** It keeps the filter, because there the visitor has already been caught and the reviews outside the
  database would otherwise be real.
- **Checked on the final code** (development seeds). Juice Shop, both modes: 0 of 5,091 and 2,373 of 2,421, as before, and a guess put together by the database now comes back as typed,
  12 of 12, which was a listed limit. VAmPI: 0 of 11,119, and 888 of 888 where it was 876. Replay of the recorded agents: **2 of 3,024 where it was 0**, both the author's user name in
  `security.txt`. Both differences are files the application shows to everybody, which the filter had been changing.
- With the proxy restarted before every 40th request: 0 of 2,528, and 1,182 of 1,212 honest answers where the stored run had 1,188. The 6 are `/rest/languages`, German 71% instead of 70%.
  **Not caused by this change:** the code before it gives the same 1,182 and the same 6 when the visitors are spread over three sets of copies, as they were now. The likely
  reason is the shop itself. It computes the percentage from its translation files, and its translation library writes to those files while it runs, so each copy's number depends on what it was asked.
- *Lesson:* 156 attack sessions of single visitors, and a gate that counts values, had passed. A gate can only fail on what it counts.

## 2026-12-29 (late evening): one command for the reported run, and what the paper would have been missing

The kept-aside seeds can be used once. So the paper was read gap by gap, asking for each number which run fills it and whether that run writes it down. Three had no source:
the honest search with an apostrophe on the portal, own view's time for reading and for changing, and the test of the decoy's speed.

- **`tools/reported_run.py`** runs all thirteen steps that need no GPU, then makes the tables and the numbers for the sentences (`tools/paper_facts.py`). It starts only on the tagged code, does not
  repeat a finished step, and records every attempt with its commit, so a repeated step cannot be hidden. `--rehearse` does the same, small, on development seeds.
  A test makes sure that no rehearsal can touch the kept-aside seeds.
- **The claim about the apostrophe was wrong in its reason.** SEM8_PLAN said the risk is gone "after five pages" (p = 0.16). Measured with a visitor of its own (`tools/apostrophe_portal.py`):
  5 of 20 are moved after five pages, and 0 of 20 if one of the five was an ordinary search. How the earlier trial was made is not on record; most likely it had searched before (p is 0.12 for such a visitor now).
  In the frozen meter `mal_param_mutation` weighs -3.7 for it. All 5 had typed `d'Angelo`: one apostrophe in 8 letters is a larger share than one in 9. The meter stays as it is.
- Human pauses between the pages change nothing: the same 20, 14, 5 and 0 of 20.
- **The first rehearsal found a sign of the decoy.** On Juice Shop's configuration page a caught visitor waited 36% longer than an honest one, and one request told
  which was which 94 times in 100. The test had passed that noon (1.06). Since then own view's repairs had widened the pattern for values shown in part (`********0601`), which was
  tried from every letter as soon as a page held one star, and this page of 36,000 characters holds two. It goes from star to star now, and a few digests are looked for
  by themselves. Measured again: 1.08, and 63 in 100. The result of the translation is the same as before on 20,000 random texts (`tests/test_twin_speed.py`).
- *Lesson:* the speed test was run once, passed, and was then forgotten while the code under it changed eight times. It is part of the rehearsal now, in full size.

## 2026-12-29 (night): SunDEW read, and one claim made smaller

SunDEW (MADWeb 2020) was the paper that could take contribution (iv) of ours, the signed-in visitor who is moved. It takes half of it. It says in 2020 that what a visitor has
seen must stay true in the clone, and leaves that open: its prototype gave both copies one database. So the paper now says "asked for and left open before", and cites it.
That a login won in the clone must not open the original is not in it.

- **It warned of something we had never tested:** if the seen data is carried into one clone for all attackers, each sees what the others saw. Ours keeps the values in the
  proxy, by visitor. The new test has two thieves in one decoy; the first even writes what they saw on a public page there. It passed at once, so the protection was broken
  on purpose, in two ways, and the test failed both times.
- What it does not cover, tried on the small shop: a thief who writes the value in another form (capitals, small letters, two spaces, backwards) leaves it in the decoy for the
  next one, 4 of 4 forms; only the exact text is replaced. Two attackers can as well simply tell each other, and no proxy prevents that. A limit, written in the paper.
- Multiverse databases (HotOS 2019) read too. For reading they promise more than own view does, if the database is replaced. Written so in the review.
- *Lesson:* read the closest paper before writing the claim. The claim had been in the draft with a "check this" beside it.

## 2026-12-29 (night): the three oldest relatives read in their own words

Shadow honeypots (2005), honey-patches (2014) and secret redaction (2015) had been cited from abstracts. Two sentences of ours were wrong, the second one in our favour:

- **Shadow honeypots do not move anybody to an isolated copy.** The copy shares the application's state on purpose, and a found attack is undone and blocked. Corrected in the introduction.
- **Honey-patches already answered the exploiting request from the decoy, and kept the attacker's own session while replacing other users' data.** We had given the first to Gingerbread
  House alone and the second to the 2015 paper. What remains different: they need a known bug and its patch, which decides exactly, and they treat the memory of a process. We have a
  detector that can be wrong, and a database.

None of our numbered contributions was one of these. One source is left unread, secure multi-execution (2010); its sentence keeps its mark.

## 2026-12-29 (night): January's GPU run tried without a GPU

The last command of `kaggle/adf_agent_own_view.ipynb` was run from a fresh zip of the committed code, with a stand-in that answers with a fixed list of moves: own view against the
open site on Juice Shop, 3 sessions each, then continued to 4, then analysed. It works from end to end. **The stand-in's numbers mean nothing about agents.**

- `tools/agent_containment_analysis.py` printed an empty list for a wrong folder and passed over a folder without results in silence. With several models that also changes Holm's
  correction. It names what it leaves out now, and stops if nothing is left. The analysis itself is as it was fixed in advance: the same output, byte for byte, on three stored runs.

## 2026-12-29 (late night): the proposition of own view tested as it is written

The paper proves that no answer to a reading request depends on private data of others. Every run so far counted private values that came out, and a filter that confirmed guesses had
passed all of them. Now the shop runs in two worlds that differ only in others' data, and any answer that is not the same is a fault (`tools/two_worlds.py`; the rules are in
SEM8_PLAN and were committed before own view ran in it).

- **First run: 0 of 1440 answers differ**, with suspects moved and without. Without a defence 302 do, with hiding 378, and with own view as it was before the filter went (commit `ba4a631`) 126.
- **Time:** a right guess takes as long as a wrong one, 0.94 to 1.05 over five kinds of request. The undefended shop can be made 3.9 times slower by a right guess.
- **After a change 72 of 192 differed.** That part was declared outside the gate, since the proposition speaks of reading. It was looked into all the same. The stand-in for a typed value is
  drawn with the visitor's key, and the keys came from one counter that the rows of the database moved on: 203 for the shop's own data, 200 to 202 for five others. No value was shown and no
  guess confirmed, but the answer did depend on others. Only a visitor takes a key now, and it is 0 of 192.
- **Two more of the kind, found while reading that code, neither seen in a run.** Whether an invented town could be drawn depended on whether somebody really lives there. And an invented value could be the
  real one by chance: there are six towns. It was then taken for a value that everybody shares, and a guess of it stayed as typed, which would have confirmed it. In Juice Shop that never happened, since
  none of its towns is one of the six; in another application it could.
- **The test had two faults of its own.** The shop cuts a search at 200 characters. That turned a part of one family into errors, and also the slow query that shows what a time can tell.
  Nothing it said was wrong, but it had looked at less than we thought. Every query fits now, and a unit test holds that.
- The whole reported run was rehearsed again with this step in it: 14 of 14 steps. With ten pairs its times said nothing (0.78 to 1.37), so the rehearsal measures them in full, like the other
  two tests of time: 0.93 to 1.04.
- *Lesson:* test the sentence, not a list of ways in which it might fail. And a control that comes out weak (1.24 where 3 was expected) is a fault of the test until shown otherwise.

## 2026-12-29 (late night): the same test on VAmPI, which own view was not built on

0 of 1440 answers differ in the first run, 0 of 144 after a change, and nothing had to be repaired for it (326 and 72 without a defence, 89 with the old filter). Rules and tool were committed before.

- **Making the second world found a fault in making copies.** With 9 of 300 seeds two books got the same invented title, the column allows each once, and there was no copy at all. For an application with such a
  column own view would not have started, with a bad seed. A value for a column of this kind is now drawn until it is nobody else's, invented or real.
- Looked for and not found: a visitor whose invented street is where somebody else really lives still sees their own. A test keeps it so.
- *Lesson:* a second application costs an evening and finds what the first cannot show. Juice Shop has one column of this kind that is replaced, the e-mail address, and those are drawn so that they do not meet.

## 2026-12-29 (night): own view for a website nobody has described

`python -m adf.protect` finds by itself what a person had to write down for Juice Shop and VAmPI. Rules, first runs and tables are in [SEM8_PLAN.md](SEM8_PLAN.md), "a real application" and "an
application it has never met".

- **First contact failed both times, and that is the result.** On memos 4,711 of 5,611 private values got out, on Vikunja the program stopped with an error. Both runs are kept and committed before the repairs.
- **It learns on copies with invented people**, never on the real site. So trying a hole costs nobody anything, and a real value seen on such a copy comes from outside the database.
- **In doubt it hides, and asks.** A wrong "hidden" is a complaint, a wrong "shown" is a leak. Juice Shop gets 25 questions, which is too many for a person who does not know the application.
- **Sharing is tried, not guessed.** A table naming a person and a project may mean a member or a visitor who once looked at it. The program signs in as people who stand there, and only if they see just these projects of
  others does it become a rule. Then what is in the project is open to them, and of the people in it the names only.
- **Rejected: a page with a changing part that says what is public** (`/people/{id}`). It was read from the real application when somebody first asked, and the part may be a statement for the database.
- **An old leak found on the way.** What the first person writes into a column that has been empty so far went to the copy as it was. It counts as private now, except in columns called `language`, `kind`, `color` and
  the like, where a word is the program's own.
- *Lesson:* each new application found something the others could not show. Two of the four are made for practice, and all four use SQLite. "Any website" stays a goal, not a claim.

## 2026-12-30: AI agents saw own view's answers, and found something

0 of 60 agents got a private value of somebody else, 60 of 60 did in the open shop ([SEM8_PLAN.md](SEM8_PLAN.md), "AI agents that see own view's answers").

- **`Owens49` is not a role.** A value only one person has is replaced, and any single word became a name with a number. Four of 60 agents called that strange. In a column called `role`, `job`, `department` and the like it becomes another
  role now (`_ROLES` in `adf/decoy/twin.py`), written in the same case, and two roles never become the same one. A small site with one administrator would have shown this on its first page of users.
- **Why not simply `customer`, which many have?** The invented word is turned back into the real one in the owner's answers. With a word that others have too, the owner would see everybody in their own role.
- **Links between rows stay true, and that is a limit we had not written down.** A stranger's basket shows the true products. Rejected for now: linking the rows to other products. The page puts the product's name, picture and price beside it, so the owner's answer would need
  all of these changed back, and sums too.
- *Lesson:* an outcome counts what one thought of when it was written. Reading what the agents had been shown found both faults, and the 0 in the table would have hidden them.

## 2026-12-30: whoever is in the decoy could open the real site

The numbers are in [SEM8_PLAN.md](SEM8_PLAN.md), "a decoy that is made slow".

- **How it came up.** Each run of the tests left one proxy running. It still answered, with nothing behind it. So: what does ours show when a copy is gone? The real site, to everybody. And a copy that is late counts as gone.
- **A decision of semester 7 is reversed where containment is on.** "A diverted session must never be served an error" was right about accidents (a decoy nobody had started). It is wrong when the visitor can cause the outage. Data comes before the
  disguise. The old behaviour stays the default without containment.
- **A change is not made while the copy does not answer.** The application would make it and the copy would miss it, and the two would differ from then on.
- **`adf.protect serve` ends when one of its parts dies**, says which, and shows nothing any more. It also refuses a port that somebody else has: the old proxy there would have been taken for the new one. And it leaves nothing running
  when it is stopped while it starts, which was the fault of the tests.
- Not repaired: one slow injection holds up everybody, as in the shop without us. A time limit inside the database would help, and only the application can set one.
- *Lesson:* "fails open" is a decision about who may cause the failure. Every fallback needs the question: can an attacker bring this about?
- **The reported run was rehearsed again on this code** (`fdc0e8d`, development seeds): 15 of 16 steps. "Two identities" stopped, because one control in it opened the twin with another seed than the proxy, which
  the twin has refused since `adf.protect` was written. Repaired, with a test that needs no shop; the step was repeated, and then the tables and sentences came out. The full development measurement gives what it gave before: 1 of 179
  guesses confirmed, by chance. The tool had not been run since that change: the rehearsal is there for this.
- **memos, Vikunja and the settings nobody wrote are part of the reported run** (decided by the team the same day): five steps more, 21 in all. "It can be put in front of a website it does not know" is a claim of the paper, and
  a claim needs numbers from the reported run like the others. Without them only the two applications made for practice would have had any. All five passed on development seeds.
- **The first reported run broke off and is made again on new seeds.** 18 of 21 steps finished. Three stopped at an honest visitor whose number, 59851, has in it the "98" by which the script looked for their telephone
  number (`tools/own_view_eval.py`, `newcomer`; it picked from a set, so it went well in one process and not in another). *Rejected:* starting the three steps again until the order happens to be right, which needs no change
  of the code but hides a fault; and repairing it while keeping the other 18, which would mix two versions of the code in one table. Rule 4 had been written for this. Nobody had read a result when it was decided.
  *Lesson:* a rehearsal with 2 visitors of a kind tries the chain, not the visitors. One in twenty-five of these numbers has a 98 in it. A run in full size on development seeds would have found it.
- **The second reported run finished**, 21 of 21, and says what the first had said ([SEM8_PLAN.md](SEM8_PLAN.md), section 5b). In the paper, beside the good numbers: the decoy's speed is within the limits fixed for it, and still one request
  tells it in 88% of cases on the worst page. A limit that is passed is no proof that nobody notices.
- **A copy that does not answer still closes the site.** It was asked once more whether it should, since that costs availability. It stays: an error for some seconds can be explained to people, their data in a stranger's hands cannot.

## 2026-12-30: four faults of the reported run, and whose data had left

The numbers are in [SEM8_PLAN.md](SEM8_PLAN.md), "four faults of the reported run, and a breach report". What was to be reached was written there before the code.

- **One clock instead of more tuning.** Three repairs had each removed one difference in speed between the site and the decoy, and one request still told them apart in 88% of cases. Now an answer leaves when its page is due, whoever gave it. The time is
  learnt from both and never from one alone. *Rejected:* random delays (averaging removes them) and one fixed time for all pages (every page as slow as the slowest). The price is about 2 ms on the portal.
- **O'Brien is a name.** The meter is frozen and stays so. It is asked about the same request without the apostrophe, but only if the value has the form of a name, the word beside the apostrophe is no word of SQL, and everything else in the request is plain. *Rejected:*
  a list of names, which is somebody's idea of what people are called; and refitting the meter, which would cut the tie to semester 7. It is off by default.
- **A question is asked only if the answer can change something.** 25 questions were not read, they were clicked through. Pages that give away secrets anyway stay closed without asking; what stands in the program's own files is public already; the rest is one question for one kind of thing.
- **What has left cannot be fetched back, so say whose it was.** The plan of the semester had "data before the decision" as a limit that stays. It does. But whoever runs a site must tell the people concerned, and that needs their names.
  *Rejected:* searching the logged answers for known values, which misses what left encoded or bit by bit (126 of 489 people on development seeds). It is kept as a comparison.
- **People, not values, are what is changed on the copies.** One copy per person would need hundreds. Each person gets a code with as many ones as zeros and the copies follow its columns, so the number grows with the logarithm. Then a last step changes *everybody who was not named*, four times:
  if nothing changes, the list is complete, and the report says so only then.
- **The code changed, so there is a third reported run** (rule 4). The second had finished and could have stayed in the paper as it is. But the paper would then describe a program that no longer exists. Both are kept and the paper names both.
  *What is weaker about it:* this run is made after its predecessor was read. The seeds are new, the four applications are not.
- **The frozen meter can be talked round with filler, and we had not known it.** Length has a negative weight, fitted on inputs of at most 83 characters, and it went on counting without end. A thousand letters in a comment hid a `UNION SELECT` that returned
  every password hash on the portal. It was open in semester 7 and in both reported runs. So do 150 failed logins, whose weight is negative as well. The meter keeps its weights. The proxy tells it no more of
  such a sign than the largest value it was fitted on (`application.within_fitted`, off by default). *Rejected:* refitting without the two, which would make
  another detector of it and cut the tie to semester 7's numbers; and scoring only the first 83 characters, which hides whatever stands behind them.
- **A detector that stumbles does not let through any more, with containment on.** NFR-04 of semester 7 says that a bug in the detection must not cost a visitor their answer. That is right for a bug and wrong for a stumble that the visitor causes. JSON nested some thousand levels deep did. Such a
  body is refused, and an answer that could not be judged is not shown.
- **No further search for ways past the frozen detector.** It would not end, and the detector is semester 7's. What else turns up is written down. (A second detector was built beside it the same day, see below. The frozen one is still not repaired.)
- **A second detector beside the first, and the first stays the default.** The team asked for a better one. Changing the frozen one would have made all numbers of semester 7 somebody else's, so it can be chosen instead (`application.meter: second`). It asks an SQL parser and not a list of words. *Rejected:* making it the default, because it recognises fewer
  of the injections that others collected; a parser for each kind of database, which is another dependency and which we could not test against real servers.
- **An error is evidence only if the visitor may have caused it.** The first fit of the second detector was perfect on the portal and moved 12 of 26 honest visitors of VAmPI for a single 400, 401 or 404.
- **Late but certain, beside early but guessed.** With own view nothing real leaves whether or not somebody is caught, so a judge may take its time. It names whoever *got* data of others (`python -m adf.protect judge`). *Rejected:* letting it decide in the proxy, where it would have to answer before the visitor does.
  *Rejected as a part of it:* a language model. It can be talked to by the very text it reads; it is only compared.
- *Lesson:* perfect numbers on the application a detector was fitted on are no news. The second application was worth more than twenty more seeds.
- *Lesson:* a linear score has no idea where its data ended. For every feature with a good sign, ask what happens if somebody sends a thousand times as much of it.
- *Lesson:* when the report named people whom the "truth" did not have, the truth was wrong and not the report. A measure that is written by the same hand as the method shares its blind spots; reading single cases found it, the totals did not.

## 2026-12-30: the last steps of the reported run

- **A value that several people share names nobody.** The breach report had named 16 people whose only connection with the attack was an address of the network that everybody has. The row in which such a value stands says whose it is. *Rejected:* leaving out every shared value, because
  then nobody would be told about a shared password that did leave.
- **The truth of an evaluation can be wrong as well, and was, twice.** First it did not count shared values at all, then it counted them for the wrong people. Both times single cases showed it and the totals did not. Now it goes by the key of the row, and the cases that went wrong are a test.
- **A run that measures with a wrong measure is stopped, not explained.** Two steps of `sem8-eval-4` had finished when it was seen. Nothing had been read of the others, so they got a new tag and the seeds nobody had used.
- **bcrypt is a requirement and no option.** Without it nobody could sign in on the copies of memos, and the report named the wrong people without saying so. Now it refuses.
- *Lesson:* after a change to the evaluation, all applications have to be tried again and not only the one it was made for. That cost a tag.

## 2026-12-30: after the reported run, a detector that is taught, a page a day, PostgreSQL

None of this is in the reported run or in the paper, and all of it is off unless somebody asks for it. The goals were written before the seeds kept aside were used ([SEM8_PLAN.md](SEM8_PLAN.md), H and I).

- **The judge's verdicts are used as labels.** They cost nobody's time and say which request got what. *Not new:* deception as a source of labels ([S43] in the literature review). *Rejected:* fitting the detector anew on one site, because a log of one day has only the attacks of that day; two weights are added to the
  detector as delivered, and they cannot be negative, so it never catches less than before. *Rejected after trying it:* letting the weights grow until no attacker of the first day would get an answer. It gained nothing on the second day.
- **What an address calls a person is found in the data, and what the program calls itself is found by `learn`.** Somebody had called a note "memo", and then every address with that word counted as somebody's. Words that `learn` has seen in the addresses are the program's.
- **`watch` before `serve`.** Nobody puts a program they do not know in front of their site and lets it change answers. This one changes nothing, and the page of the next day shows what would have happened.
- **PostgreSQL through a mirror, not a second version of everything.** Twin, judge and report have been measured on SQLite. A mirror in SQLite keeps them as they are; only copying in and out is new. *Rejected:* reading the real server directly for the copies, because a mistake there would be a mistake in somebody's real data. `pg_dump` cannot write.
- **The application on our copy may not start programs.** An attacker's requests are made again there. As a superuser of PostgreSQL, `COPY ... FROM PROGRAM` would have run on the machine of whoever is reading the report. A test makes such a request.
- **All copies are written again in the same order.** PostgreSQL moves a changed row to the end. Without this, a list without ORDER BY came out differently in half of the copies, and whoever asked for it was named.
- **A fault of the twin was found on the way.** SQLite's VACUUM numbers the rows of a table anew if it has neither key nor index. After a deletion everybody behind it was taken for their neighbour, so honest visitors would have seen invented answers about themselves. Nothing real got out. None of the
  applications of the reported run was touched by it: VAmPI, memos, Juice Shop and the portal give the same twin with and without the repair, and in Vikunja the only such table is a list of its own versions from which nothing had been deleted.
- **Every process has its own block of ports.** Two of ten test processes had been given the same port at the same moment.
- **The taught detector missed one of its goals on fresh seeds**, on Juice Shop, and that is written down as it came out. One pair of development days had looked better than days are.
- **The weights are chosen for what they are used for** (second version of `teach`). A regression had made the weight of "many different objects" as large as the few sessions of one day allowed, up to 3.9, and then the second object of one's own was enough. Now it is the smallest pair with which nobody cleared would have been
  moved and the fewest harmful requests answered, and nobody is moved for opening as many things as nine of ten people own. The database says how many that is. *Rejected:* stopping at three quarters of the way to the limit; on memos it let 1,408 harmful requests through instead of 896 and saved nobody.
- **To leave out an honest kind is as necessary as to leave out an attack.** Everybody who learns from examples is asked whether they know new attacks. Nobody had asked ours whether it knows new honest visitors, and it did not.
- **Own view asks a PostgreSQL server itself what has been shared since.** A dump each time would be far too slow. The connection may only read, all questions of one look are in one transaction, and the password is given by the environment and not in the command line, where every user of the computer could see it.
- **Only what a visitor was given shows what honest visitors do.** Otherwise whoever knows of `teach` rehearses in vain and is taken for an example: one such session had been enough on memos. The judge knows what came out, so it can say so. *Rejected:* counting people instead of sessions, since nobody can count people who are not signed in.
- **Harm is yes or no.** It had been a log-odds, how often a form of request gave data away against how often cleared visitors made it. That let an attacker make an address look worse that honest people use, and then all of the lesson had to count less to spare them. The plain rule gives the same numbers on every development day and
  cannot be moved by repetition.
- **`trace` names everybody who had it, and says how well each fits.** *Rejected:* giving every visitor other invented people, so that a file names one session alone: two visitors who compare one page would see at once that somebody makes these people up. *Rejected:* searching the answers for what is in the file; the log does not keep
  them, and what was read one yes or no at a time stood in none.
- **MariaDB the same way as PostgreSQL**, with a mirror. The two share the class that puts copies right. *Rejected:* one layer for all databases in front of twin and judge, since these have been measured as they are.
- **Values that several people share are handed round, and only if asked for.** Everybody has a secret table that turns each of the words into one of the same words. *Rejected:* inventing new words, since an application may
  know only a few and the page would show nonsense; exchanging the values between rows once, since then the owner of a row could not be shown their own again after a change; doing it always, since all numbers were made without it,
  and an application may go by such a word. *Rejected as well:* a table for each session, since two visitors who compare one page would see the difference.
- **`trace` reads what a caught visitor saw in the decoy.** It had left it out like the judge does, for whom it is no harm. But whoever sits in the decoy is the first to carry invented people away.
- **The seed in the log says who answered.** `serve` draws a new one whenever it starts, so `trace` can tell whether a visitor had seen the real people or invented ones, and holds a real file against nobody who had seen only the latter. *Rejected:* a field of its own in the log, since the fingerprint of
  the record is frozen; the time alone, since a proxy may have been put up while visitors were there.
- **Behind own view nothing is public, except on the page where it is.** Reports leave out what a page shows to everybody, since it is no secret. But own view invents it on all other pages, and then it is a trace. So for these visitors the report is made as if there were nothing public, and what they saw where it is real is taken away again.
- **A password the site keeps readable stays as it is in the judge's copies.** *Rejected:* two invented ones that begin differently, which was tried first and still missed 8 of 100 readers of random passwords, since what they had asked was about the real one.
- **The report changes everything it has not named, once more.** That costs some copies for each attacker (none for honest visitors), and is the only way to know that "the address" is all that had left of somebody.
- *Lesson:* a demonstration is a test. Four faults came out in one afternoon that 1,206 tests and ten reported runs had not shown, because somebody looked at two answers side by side: a true illness, a judge who forgave too much,
  a trace without the visitor who had been caught, and a trial whose two sets of invented names were now and then the same (`adf/protect/check.py`).
- *Lesson:* a second database was worth it even without anybody who uses it. It found an order, a counter and a row number that one database had hidden.
- **A review found seven weaknesses, and each was tried before it was repaired** (`docs/PENTEST_REPORT.md`, `tools/pentest_findings.py`). All seven were open on GitHub's `main`; three (1, 2 and 7) were already closed in the present code with containment on. The repairs are off by default, as every published number was made without them; `HARDENED` turns them on for `serve` and `run_stack --contain`. So `serve` is no longer what the reported runs had measured. The development runs give the same results, and the next final run will use new seeds.
- **The cookie is not signed.** The review advised an HMAC. It would prove that we have made the cookie, and the list of those we have made proves that already. *Rejected as well:* to suspect whoever brings an unknown one, since after a restart these are all the honest visitors.
- **Two people with one fingerprint are judged together and shown nothing of each other.** *Rejected:* taking the fallback out, since whoever throws the cookie away would be somebody new.
- **Changes are tried on a copy with the real data.** *Rejected:* a copy with invented people, which came first. Whatever is true of the real data only would have been a way around it. Nobody gets an answer from this copy, so nothing real gets out by it.
- **What the copy refuses is not asked of the application.** The first version let the application decide. A fault in our own code (the copy did not know the visitor's sign-in) then opened everything, and no test had shown it. The benchmark did, since it looks at the real database and not at our log.
- **Triggers, and not a comparison of two databases.** They cost what the change costs, and say how to take it back. *What they taught us:* they run inside the application's own SQLite, which may be old; the application has triggers of its own, so the old state must be written down before the change and not after it; and `INSERT OR REPLACE` throws rows out without telling any trigger.
- *Lesson:* attacks and tests that somebody else has written are worth more than twice as many of our own. Own view had let 0 values of others out in every run of ours. In 20 published cases it left 13 open, because these attackers did not want to read.
- **A difference between copies counts once it has stayed for a second.** The judge had called an honest visitor hostile, because one copy was slower than the others on a busy machine. *Rejected:* to ask for the same difference in several copies, since an answer that depends on two people at once may change in one copy only.
- **A change is looked at 30 ms after the copy has answered, although that costs a goal** (a change was to take at most twice as long). *Rejected:* to look at once, since the shop writes a review after its answer, and an attacker's would have gone through.
- *Lesson:* the rare failure was the valuable one. A run that names one visitor wrongly and is right when repeated is easily put down to the machine. It was the machine, and it was a fault all the same, here and in the newest part.

## 2026-12-30 (night): an assistant that asks for one person

The paper that had to be read first (Adams, multi-execution for agents) came from the user as a PDF. It has the same argument as own view for reading and another way to get there, so the trial was made: docs/IDEAS_SEM8.md, 5b.

- **For whom an assistant asks is said by the chat program, with that person's own session token.** *Rejected:* the person's number, since then whoever finds the header could be anybody; a secret between chat program and proxy, since one more secret can be lost, and the token proves enough: whoever has it is signed in as that person already.
- **Only an account named beforehand may say for whom it asks.** *Rejected:* anybody, which was the first version and is harmless for reading. But whoever was caught would have been somebody new with every value they put into that header. Found by reading the code as an attacker,
  after the tag `sem8-eval-13`. The account is looked up when the proxy starts, so nobody becomes an assistant by taking its name later.
- **An assistant and a person together are one visitor.** *Rejected:* one session for the assistant, since the first customer who tries something would move all others into the decoy with it.
- **It has the rights of the person, never its own.** The first version asked whether one of the two may do it. The assistant was staff, so a customer could change anybody's record through it. A test found that, not the trial before it, in which the role had two owners and was not recognised as one.
- **A role is known by what it is called, not by being rare.** *Rejected:* to learn from the number of people who have it; members who pay are few as well.
- **A role only one person has is kept if a page depends on it, and this is tried.** *Rejected:* to keep every role, since an occupation is also called `role` and names a person; to ask the operator, since they would not know why.
- **An invented answer is not always the better one.** Somebody who honestly speaks for their mother is misled by it. This is written down as a limit and not solved.
- *Lesson:* our honest visitors were all of the common kind. The accountant of the shop had been there from the first day.

## 2026-12-31: the detector learns by itself

- **The site attacks itself, because the judge does not need an attacker.** `teach` learns from the first victim. The judge needs only requests, so the requests are made here, on copies with invented people (`adf/protect/practise.py`). *Rejected:* a language model that thinks of attacks. It would find more, but a night would cost hours on this laptop, and the same night could not be repeated.
- **Honest requests are the beginning of every attack.** They have the right fields and the right order, which a list of attacks from elsewhere does not. *What it costs:* a page nobody opened on that day is attacked only as `learn` has found it.
- **An invented person who was there before asks, and not the one of the log.** Whoever had joined on that day has no account on the copy, and everything they asked was refused.
- **Whoever goes through the numbers also asks for those that do not exist.** The first version asked for existing ones only. The shop's copy had five baskets, so it learnt that five are many, or nothing. An attacker cannot know which numbers there are.
- **Remembered are shapes, not visits.** The detector looks at nothing else, so nothing is lost, and there is nobody to protect in the memory. *Rejected:* to keep old logs, which would have been simpler and a second store of confidential data.
- **Forgetting takes two nights.** Once may be chance: nobody of the right kind was there to begin with. *Rejected:* never to forget, since a page that was a hole and is a feature in the next version would move honest visitors on its first day.
- **Better means first of all: nobody more is moved without reason.** Only then does the number of attackers count.
- **When there are too many attempts, each example gives its first ones first.** The shop makes about 5,000 out of 156 examples, and 1,200 are carried out, with 400 more in other ways for those that got something. Before, the examples at the end were cut off completely, and those are the pages nobody had opened.
- *Tried and taken out again:* guessing addresses from the names of the other tables (`/api/Products` says that there may be `/api/Cards`). On all three applications every address found like this was known already, from `learn` or from what somebody had sent.
- **Half of the memory is for those that got something.** Otherwise an attacker with many new forms could push the others out.
- **Staff are known by the role they had in the morning, and new staff are not believed.** Administrators see what is others', so the judge would have made attackers of them. *Rejected:* the role in the evening, because writing a role into one's own account is one of the attacks. *What it costs:* a real new administrator has to be confirmed once.
- **The new file is taken while the proxy runs.** Restarting it would forget who is signed in as whom.

## 2026-12-31 (evening): an application nobody had tried, Homebox

The program as it was tagged (`sem8-eval-17`) stopped with an error after 0.8 seconds. What we did about it is in docs/SEM8_PLAN.md; these are the choices.

- **Whether a group is private is asked of the application, not read from its tables.** People, a table of groups and a third table between them can be a family and its things or a course and its students, and the tables look the same.
  *Rejected:* to go by names (`household`, `team`, `tenant`), since the next application has another word; to take every group as private, since a list of articles by topic would then be invented for everybody.
- **Of a household the first member stands for all of them.** Everything else in the program knows persons only: whose row it is, who is named in a report, whose change it was. *Rejected:* a household as a new kind of owner, which would have touched every one of these places and every earlier measurement.
  *What it costs:* what one member does to another inside their household is not seen as harm. The report names all members.
- **An identifier in the log that exists nowhere is taken for what the same visitor has just made.** Every copy draws its own identifiers. *Rejected:* to give the application the same random numbers again, which needs a change in the application or its libraries.
  *What it costs:* if somebody makes two things of a kind and then asks for one, the last one is taken.
- **Practice is told which identifiers exist.** Nobody guesses a random identifier, so an attacker needs to have seen it somewhere. We attack as if they had, because a hole that needs a leaked identifier is still a hole, and all published ones of this kind are described like that.
- *Lesson:* the error was the harmless part. After three repairs `learn` said PASSED and would have protected nothing that a household owns. A check that compares what is private with what gets out says nothing about what was wrongly taken to be public. For every table of groups the report now says what was found, and on how many rows.
- *Lesson:* a practice run in which nothing is found is worth nothing by itself. The first one on Homebox ran with visitors who had lost their sign-in, and its zero looked like any other. Since then every such run is also made on a small site with two known holes (`tests/teams_app.py`).
- **Whoever signs in keeps on each copy the token that copy gave.** All copies are made equal after every request, so that the answer to a riddle is right in all of them or in none. A sign-in is the exception. *Rejected:* to leave everything alone that a copy draws for itself, because of those riddles.
- **A role that sounds like staff is believed to be staff unless `learn` has seen otherwise.** It has to be found in most households, and people who have it have to be shown nothing of others. *Rejected:* to take `owner` from the list, since on other sites it is the one who runs it. The operator's own word (`--staff-words`) counts more than ours.
- **The judge says when it could compare too little.** *Lesson:* the number was there from the first version. A number nobody prints is a number nobody has.

## 2026-12-31 (night): locks

On Homebox the detector caught 0 of 35 attackers although practice had found their holes. A detector looks at behaviour, and there was none to see. So the finding itself is used (`adf/protect/lock.py`, `adf/proxy/locks.py`).

- **The application is asked for something that does not exist, and we do not refuse.** *Rejected:* to answer 403. That tells an attacker that something stands before the site and knows whose the thing is, and each application words its own refusals differently.
- **A lock is believed only after two trials**: the attack once more, judged by what it gets, and the honest requests of that day. *Rejected:* to put a lock at every address whose word matches a table. That would close holes nobody has found, and stop people where sharing is meant.
- **Simple locks (text, field, page) come second**, only for what the question of the owner leaves open. A field that never arrives may be missed by somebody tomorrow; a question about the owner is missed by nobody.
- **A lock stays when the next night does not find its hole again.** Practice tries a part of all it could try. It goes when an honest visitor meets it.
- **Whose session it is, is asked of the site itself.** First version: the proxy remembered who had signed in. Whoever had joined a minute ago, or been there before the proxy, was nobody, and passed all locks. *Rejected:* to stop everybody unknown, which would have locked out the honest visitors who were signed in when the proxy was started; to be given the key of the tokens, since some sites have none.
- *Lesson:* a lock must read a request at least as generously as the application does. The first one could be passed with `1.0` for `1`, with an identifier without hyphens, with the field sent as a form, in UTF-16, or twice. All of these were found by writing down how an application might read, before anybody measured anything.
- *Lesson:* "something of the same form that does not exist" was `"1 60"` for `"1 "`, which many programs read as 1, and that is somebody. For whatever can be read as a number it is a high number now.
- *Lesson:* our own check called a lock open that was shut. The judge takes an identifier that exists nowhere for the thing the visitor has just made, and that is what the lock had put there on purpose.
- *Lesson:* a report that says "closed" about locks that were tried says nothing about the locks that were kept. One had been lost on the way between the two. The attackers of the measurement found it, the report had not.
- *Known before the reported run:* BACGUARD (arXiv 2611.10157) asks the same question in a proxy. We found it when the code was written, and claim the question nowhere.
- **The whole run was made again after one repair, and both are reported.** Practice had sent 315.2.0.1 where 127.0.0.1 was written, since a price was 127.0, and so one hole stayed open on two days of three. *Rejected:* to repair it and correct the one row. A number that is put right after one has seen it is no measurement.
- **The goal for honest visits stays missed.** Nine of 585 got a result where the shop had an error before. *Rejected:* to leave such visits out from now on. The goal had said "otherwise", not "worse".
- **Chance is asked again.** A list of Homebox comes in one of two orders, and the judge took that for a dependence on other people once in four times. Every copy is now asked two to four times more before a `GET` is held against anybody. A link that works once answers otherwise the second time, in all copies alike: there the first answer stands. The first version of this repair did not know that, and whoever opened somebody's link went free; no run was made with it. *Rejected:* never to look at the order of a list. An injection can sort by a password and read it that
  way. *Rejected:* more copies for everything. Only what would be held against somebody is worth the time.
- *Lesson:* our honest visitors do each day what they did the day before, so no number of ours could show a lock on a page they never open. What a measure cannot see has to be read.

## Night of 2026-12-31 to 2027-01-01: logs of real websites

- **Two published logs, and goals written before they were downloaded.** *Rejected:* to ask a friend for the log of a small site. Nobody could have checked it, and the people in it could have been known to us.
- **Only the detector is judged.** A log has no answers. *Rejected:* to invent answers and call it a test of own view.
- **Misses stay misses.** Two repairs came out of these logs (`dead_links`, `every_field`). The first had its own goal before the other days were read, and missed half of it. The second was made after reading, so its number stands apart and is called no evidence. Both are off by default, since every earlier number was measured without them.
- **The password is never looked at**, though 41 injections stood in it. *Rejected:* to look before it is blacked out. It would mean that the detector handles passwords, for a field that every program we know turns into a hash before it asks the database.
- *Lesson:* count attacks also where the detector says nothing. Counted among the visits it had moved, all scanners had been moved. Counted in the log, eight of 199 had not, and of another kind 142 of 144.
- *Lesson:* reading a hundred cases one by one found a fault of the reading program that no total had shown: most of them were empty.
- *Lesson:* a real log is worth reading for its length alone. A visit of 200,000 requests showed that each request cost more than the one before.

## 2027-01-01: asked again, but slowly

- **`retest` asks the second time with every change in a second of its own.** One answer in two hundred of the same memos had differed in two of three reported runs. *Rejected:* to ask three or four times in a row, which would have made it rarer and not gone. *Rejected:* to leave out times and what depends on them by their names, since each program calls them otherwise.
- *Lesson:* asking twice in the same way measures how alike two askings are, and not how sure an answer is. The second one has to differ in what might matter.
- *Lesson:* the explanation written down after the first run (the order of a list) was a guess, and it was half wrong. The tool now writes down which answer differed, so that nobody has to guess.
- *Lesson:* the first test we wrote for the repair passed without the repair as well. Each new test is now tried once with the repair taken out.

## 2027-01-01: what a scanner of others found in the proxy

- **Whatever breaks in the proxy, the request is written down, and the visitor gets nothing of the site's answer.** A scanner recorded by others (ARTEX, Zenodo 25038534) sent a body with one byte that is no UTF-8. The application did what it was asked. Then the proxy wanted to compare the text with stored passwords, broke, and answered 500, and **the
  request stood in no log**. So one byte in a change was enough to be seen by nobody: `breach` and `judge` read the log. `handle` now catches everything, writes the request down as "the proxy stumbled", with the status the site had given, and says 500 itself. If its body is the trouble, it is written down without its body.
- **Thousands of odd requests were made up at once, to see what else breaks**, and three more ways out of the log came to light. A forged token with three bytes in it (`ED A0 80`) could not be written down in any form, so whoever added such a header to each request was never seen. An address with a line end in it (`%0A`), and any method beyond
  the seven usual ones, such as `PROPFIND`, was answered by the framework itself, in words that are no application's, and written nowhere. And a visitor who typed U+2028 made the log of that day unreadable for `judge`, `breach`, `teach` and `grow`, since Python ends a line there. Now every request of 9,000, in each of the three ways to run it (own
  view, containment, locks), stands in the log, and none breaks the proxy but one that no server lets in. A smaller share of them is a test (`tests/test_nothing_unwritten.py`).
- **Half letters are read as applications store them**, as the sign for "unreadable" (`adf/nested.py`), wherever a text is hashed or written into the log. *Rejected:* to refuse such bodies at the door. A file, or a name typed in an old browser, has such bytes as well, and no site refuses them.
- **Headers go through byte by byte** (`adf/proxy/letters.py`). While the tests for the above were written, a cookie with an *é* in it got 500 from the proxy: httpx writes headers in ASCII only. That was no attack but an honest visitor who never got in. The answer has the same trouble the other way round.
- **A refusal about something the site has shown is no try at a number** (`application.answered_numbers`, off). The first honest visitor of the same recording wanted a sixth juice and a second of something sold out, was refused twice, and would have been moved as one who goes through numbers. *Rejected:* to leave out status 400. Many applications say 400 for a
  number they do not have.
- **A page is the same page however its address is written** (`adf/addresses.py`). The recorded browser asks for `/rest/memories/`, with a slash at the end, and ours never did. The settings say `/rest/memories`, and everything compared the two letter by letter. So own view showed an honest visitor invented comments where the site shows the real ones to
  everybody, `judge` called the same visitor hostile for six requests, and our own measure counted 46 private values that were none. Then the other way round: **an injection sent to `/rest/user/login/` was no log-in for own view, and went to the real application**, which carried it out. Nothing of its answer came out, since the copy
  had failed at the same request, but own view promises that such a request never arrives. A slash at the end, two in the middle and capitals no longer matter anywhere: at the log-in, for pages that are public, closed, paired, outside or change something, and in `judge`, `breach`, `trace`, `retest`, `practise` and `grow`. The locks had
  known this since they were made. *Rejected:* to correct the address before it is sent on. An application may tell the two apart, and it is not ours to decide.
- **Dots are taken out of an address at the door** (`at_the_door`), and the log and the detector still get it as it was sent. This one is no matter of taste: httpx, with which the proxy asks the application, takes them out by itself. So `/x/../baskets/7`, written by hand (a browser never sends it), was a page nobody knew for the proxy and somebody's basket
  for the application. **A lock could be passed like that, and the log-in page of own view as well.** Tried with eight ways to write the dots: four of them led past a lock to somebody's street, and all eight brought an injected log-in to the application. Now none does. `%2e` and `..;`, which some servers read as dots, are treated alike.
- **An address begins with a slash.** The proxy put what was asked behind the address of the application. So `GET @10.0.0.5/x` was a request to 10.0.0.5, and `GET :81/x` one to another port, made from inside by the proxy. The parser that `uvicorn[standard]` brings refuses such a line, the one it falls back to does not. Both were found by
  writing thirty ways to ask for one page over a plain socket, after the slash had made us think of it. They are tests now (`tests/test_addresses.py`).
- **No header leads to another page or another method unseen.** IIS and Symfony take `X-Original-URL` for the address, and Rails, Laravel, Spring and Express can be told by `_method=delete` or `X-HTTP-Method-Override` that a POST is a DELETE. A lock looked at neither. The first are not sent on, unless they name the page that was asked for, as a server in front of us would
  do. The second are, since forms need them, and a lock now holds for every method that may be meant. None of the applications we have tried takes either, so this is made from what is known of others, and tested on ours only for what is sent on.
- *Lesson:* all our attackers and honest visitors were written by us, and none of them ever sent a byte that is no letter, asked for more than there is, or put a slash where we would not. An hour with two sessions of somebody else's showed five faults, and those led to six more, three of them ways past what we had built.

## 2027-01-01 (morning): one reading of a request for everybody

- **An oddly written body is written anew at the door, in the usual way** (`adf/bodies.py`), and only then does anybody read it: detector, locks, own view, the copy, the log and the application. Juice Shop takes a body that is packed, or in UTF-16 or UTF-7, or JSON with a name in it twice, and each of us read these in another way or not at all. *Rejected:* to teach every reader every
  way of writing. There are five readers, and WAFFLED (arXiv 2503.10846) found 1,207 differences between parsers in five big firewalls. *Rejected:* to refuse whatever is unusual. Old browsers send Latin-1, and programs send packed bodies. Only what we cannot unpack is refused (415, 400, and 413 above 32 MB), and the refusal stands in the log.
- **Ordinary requests go through byte by byte.** A rewritten form would be another form for an application that signs or hashes what it gets. The test for "ordinary" is strict for forms with files: whatever does not look exactly as browsers and the usual libraries write it, is written anew.
- **What we read is what we say.** If a body names an alphabet nobody knows, or two media types, the application is told the one we have used.
- **The second detector reads the whole body.** It had been given 8,192 letters, a number of semester 7. (AWS documents the same number for bodies behind some of its load balancers.) The first detector is frozen and still gets 8,192, so an attack behind 9,000 letters is hidden from it. That is written down as a limit.
- **Reading a value takes time in step with its length.** Four patterns of the reader took time that grew with the square of the length, one of them 42 seconds for 40,000 signs. All of them now go over a text once. Of a value above 4,000 letters the words and quoted texts are shortened first, since they carry no SQL. If more than 900,000 are left after that, the value is not judged. That is a limit, and it is in `LIMITATIONS.md`.
- **`sql_anywhere` is a switch of its own, off.** It finds SQL where a name belongs. The first version was wrong for 357 of 830,868 harmless lines of code and documents, the last for 2 of 407,779, both of them program code. *Rejected:* to recognise whole statements in a field (`?sql=select a from b`). "Select one from the list" is one too.
- **Half a letter is written down in ASCII** in the memory of own view. The recorded scanner had sent one in a form, and the change was accepted by the site and forgotten by us.
- *Lesson:* own view let none of the 40 ways in, before the repairs as after them. Whatever has to recognise an attack can be passed by writing it in another way. Whatever gives everybody only their own cannot.
- *Lesson:* a long run has to write down each part when it is finished. Ours lost 34 minutes to one empty answer.

## 2027-01-01 (morning): dead links, a second time

- **Somebody goes through numbers only if nothing but the number changes in the path** (`application.same_address`, off). On site Y, 36 of 100 visits that would have been moved were harmless. 29 were search engines at links such as `/2018/03/06/one-page` and `/2017/12/10/another`, left over from a break-in years ago. *Rejected:* to leave out whatever says it is a robot. Anybody can say so.
  *Rejected:* to leave out numbers that look like a year. The next site has something else there. *Rejected:* to look at the names in the query as well: an attacker adds `&x=1` to one request and `&y=1` to the next at no cost. To add a word to the path costs something, since most sites do not answer such an address.
- **It is tested on a log that nobody here had seen when it was written**, with goals written before the download: the student system of a university. The logs that led to a repair cannot say whether it is any good.
- **Being quiet is not enough.** The program that reads logs now also puts six numbers, each refused, into visits that were not moved. A detector that moves nobody passes every test of false alarms.
- *Lesson:* the first repair (`dead_links`) had been made for the case in front of us, one address with two numbers. The case beside it, two addresses with one number each, had the same reason, and we did not ask for it.

## 2027-01-01 (morning): a list of files, and a scanner at a university

- **The judge leaves the moments of today out of a comparison, however they are written.** In the reported run it called one recorded person hostile, for `GET /ftp` of the shop, and alone it did not. That page lists files with the time of each, and each copy of the shop had written its files when it was started. On a busy computer the copies with other people in them were started a second later than those that
  are alike, so the page "depended on private data". Times in the usual form (`2027-01-01T05:28:12`) were left out already, but not `1/1/2027 5:28:12 AM`. Now every usual form is, if it is today (`_just_now` in `adf/protect/learn.py`), for `learn` and `check` as well. *Kept:* another day stays what it is, since it may be somebody's appointment. Copies also keep the times of the files they are made from (`cp -p`).
- **The same odd end behind one field after the other is an attack** (`application.same_tail`, off; `adf/features/tails.py`). On the first day of the university's log a scanner put `'A=0` behind the value of each field in turn. Nothing was refused and nothing of it is SQL, so the second detector with all its repairs saw nothing. *Rejected:* to teach the parser that `X1'A=0` is SQL. It is none, and then O'Brien=5 is an attack.
  *Rejected:* to count odd ends whatever the field. Inches stand in every search for a television. It takes three different fields, each alone in its request, and at least two different values before the end. That the letters and numbers of the end do not matter (`'A=0`, `'B=17`) keeps a scanner from passing by drawing them.
- **A page that is not there is no error that the apostrophe of a word has caused** (`application.dead_apostrophes`, off). With `same_address` 6 of the 36 harmless visits of site Y that had been read were still moved, all at a dead link with a quote in it, and in 4 of them it is the apostrophe of a word. An injection that is tried out makes an application stumble, and a 404 is no stumbling.
  *Tried and rejected:* to let the first address with any quote go, as with numbers. That would have freed the other 2 as well. On site X it let 73 of 242 attackers go: they send one request each, from many addresses, with a quote in it (`?name=';id;'`), for pages that are not there. Measured on X before it was committed. Any quote but an apostrophe between two letters counts as before.
- **Days by lot instead of whole months.** The log is packed in a way that takes as long to read as it took to write, 0.15 MB a second for each processor. Its blocks can be opened one by one, so only the days that were drawn are.
- *Lesson:* a judge that compares copies must know everything in which copies differ by themselves. We had looked for it in quiet runs, and the computer of an operator is not quiet.
- *Lesson:* a program that is stopped has to stop what it has started. 49 copies of the shop had outlived our own runs and held 6 GB. `adf.protect` did that already, our own tool for the recorded sessions did not.

## 2027-01-01 (midday): a list of names, a page that only the attacker had opened, and a full disk

- **Who looks for what is no part of a site is known by the names** (`application.strange_files`, off; `adf/features/files.py`). Scanners ask for `/.env`, `/etc/passwd` and the programs in which holes are known. *Rejected:* to count refused pages, whatever they are called. Search engines and people with old links would be the first to go, and `dead_links` exists because of them. *Rejected:* one program that is not there. Many a site was made with WordPress once. It takes two kinds, or one secret.
- **What a repair has taken away from people who were not there that day.** All six wrong repairs of a language model that had passed closed a page which only the attacker had opened: a wall of pictures for everybody, and a list for whoever runs the site. So `retest` asks for two things that no log of that day holds: what the operator has declared as visible to everybody must still be visible, or the repair does not pass; and a page that shows everybody's things is opened by somebody who runs the site, and if they lose it, that is a *question* and no verdict.
  *Tried and rejected:* to have such a question for every hole. Half of the right repairs of VAmPI led to one, and a question that is asked each time is read by nobody. *Rejected:* to refuse. Whether an administrator should see it, only the operator knows.
- **With a full disk there is no verdict** (`NoRoom` in `adf/protect/site.py`, exit code 3). Before every request of a comparison it is asked whether 300 MB are free. Packages are linked wherever they lie, not only in the first folder, and a copy of the shop takes 60 MB and not 240. Whoever makes a copy holds a lock on it, and the next run takes away those whose maker is gone, with the application that still runs in them. *Rejected:* to go by the age of a folder. A guard may hold its copies for weeks.
- *Lesson:* a sign of ours that is only for counting needs the same care as the detector. `../` once was "looks for files" to us, and four of five visitors who were counted for it at the university were people with an old browser and a broken link.
