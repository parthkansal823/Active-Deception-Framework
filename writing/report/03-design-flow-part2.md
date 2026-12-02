## 3.8 System Architecture Overview

The framework follows a **modular, layered architecture**. Each component has one
responsibility and communicates with its neighbours through a narrow interface, so
that components can be tested in isolation and disabled independently, which is what
makes the ablation study of Chapter 4 possible at all.

### 3.8.1 The layers

**Layer 1, Edge (reverse proxy).** The only component in the request path. It
terminates the client connection, establishes session identity, invokes the layers
below, forwards to the correct upstream, and, if the policy chose BAIT, injects
into the response on its way back. It is also the fail-open boundary: any exception
raised beneath it results in the request being served normally.

**Layer 2, Perception (feature extraction).** Converts the request, plus the
session's accumulated history, into the eighteen features of Tables 23 and 24. It is
strictly request-side: it never sees ground truth, and it never inspects the response
body. The feature set is versioned and its ordered name list is hashed into the
freeze manifest.

**Layer 3, Belief (dual meter).** Two logistic heads produce the automation and
malice scores; the fusion block produces the belief *p*. This layer also applies the
Bayesian log-odds update when a bite is detected on a later request.

**Layer 4, Decision (priced policy).** Computes the expected cost of each action,
computes the value of information for each *deployable* bait, subtracts it, and
returns the action with the least effective cost together with the reasons. This
layer owns the frozen cost table. It can be constructed to refuse an
uncalibrated bait library (`require_calibration=True`, exercised in the policy tests),
and the freeze step of Layer 6 always refuses one; the run-time default does not.

**Layer 5, Deception (bait engine, gate, decoy, notebook).** Selects and injects
baits, verifies certificates at run time, detects bites on subsequent requests, and,
for diverted sessions, serves the state-consistent decoy backed by the Fact
Notebook.

**Layer 6, Evidence (hash-chained log, freeze manifest).** Records every decision in
a tamper-evident store and guarantees that no reported number can be produced against
a model that has drifted.

![Layered system architecture](../figures/diagrams/fig11-layered-architecture.png)

**Figure 17: Layered system architecture**

### 3.8.2 Component responsibilities

**Table 36: Components of the framework and their responsibilities**

| Component | Responsibility |
|---|---|
| **Reverse proxy** | Sole request-path component; routes to target or decoy; injects on the response path; enforces fail-open |
| **Session manager** | Mints and tracks session identity; maintains per-session accumulated state |
| **Feature extractor** | Produces 18 versioned features from request and session history; never sees labels |
| **Dual meter** | Two logistic heads plus explicit fusion; owns the belief and its Bayesian updates |
| **Cost table** | Frozen, hashed, verified on every load; the sole source of the loss matrix |
| **EVSI calculator** | Computes V(p) per deployable bait, applies the survival discount |
| **Policy engine** | Selects the least-effective-cost action; records the comparison that decided it |
| **Bait library** | Holds the calibrated baits with their measured β_attack, β_benign |
| **Invisibility gate** | Issues certificates offline; the engine re-checks them at run time |
| **Bait engine** | Selects a bait by max V, injects it, detects bites on later requests |
| **Decoy application** | Serves a parity-matched fake world to diverted sessions |
| **Fact Notebook** | Entity store in which a generated fact is fixed on first use; the source of the consistency guarantee |
| **Log store** | Append-only, hash-chained; records every decision with its justification |
| **Freeze manifest** | Hashes every artefact a decision depends on; verified before reporting |

### 3.8.3 Evaluation arms

Because every component is separately switchable, the same binary serves as six
different systems selected by a single mode flag. This is what makes the comparison in
Chapter 4 a comparison of *systems* rather than of *samples*.

**Table 37: Evaluation arms and the components each enables**

| Arm | Rules | Scoring | Probe | Decoy | Purpose |
|---|:--:|:--:|:--:|:--:|---|
| **B0** no defence | – | – | – | – | Undefended traffic; the ceiling on attacker success |
| **B1** signature WAF | ✓ | – | – | – | The conventional baseline |
| **B2** passive | – | ✓ | – | – | The detector without the probe |
| **B3** static | – | ✓ | – | ✓ | Diversion without the priced middle action |
| **B4** full | – | ✓ | ✓ | ✓ | **The system of this report** |
| **B5** fixed edges | – | ✓ | ✓ | ✓ | B4 with hand-set band edges, for Section 4.4.3 |

B4 and B5 differ in exactly one function: B5 prices the probe at its immediate cost
and takes hand-set thresholds, where B4 subtracts the value of information and derives
them. Nothing else in the two paths differs, which is what makes the comparison in
Section 4.4.3 a test of *the derivation* rather than of two different systems.

An arm cannot leak capability into another by accident, because components are
constructed only in the modes that declare them: a mode without probing has no bait
engine object to call.

**A note on the word "diverted".** Throughout the evaluation, *diverted* means **the
policy decided to divert**, a detection event, counted identically in every arm.
Whether the session is then contained depends on whether that arm has a decoy: B4
routes it into one; B2 records the same decision and lets the request continue to the
real application, because B2 exists to measure the detector rather than the
containment. Recall is therefore comparable across arms by construction, and a recall
figure in this report is a claim about *deciding*, not about what the attacker
experienced afterwards.

This also explains why **B3 is implemented but not reported**. Its decision path is
identical to B2's, same features, same meter, same two-action rule, and the only
difference is where a diverted session is sent afterwards, which cannot change whether
the policy decided to divert it. Its recall would equal B2's by construction, and
reporting it as a separate row would suggest an independent measurement that does not
exist.

### 3.8.4 Overall system flow

![Overall system flow, including the randomised holdout](../figures/diagrams/fig12-overall-system-flow.png)

**Figure 18: Overall system flow, including the randomised holdout** The figure shows
the logical pipeline; in the code the request is forwarded first and a divert applies from
the next request (Algorithm 1, Figure 34). An unbitten bait changes only the exposure
count, not the belief. The holdout
branch is not a production feature; it is an experimental instrument built into the
treated arm so that the probe's causal effect can be identified. It is described in
Section 3.9 and analysed in Section 4.3.3.

### 3.8.5 Package and module structure

The six layers of Section 3.8.1 are a logical decomposition. Physically, the system is a single
Python 3.11 code base (the container image is built from `python:3.11-slim`) organised
into four top-level packages whose dependencies run in one direction only:

- `adf/`, the framework itself: everything that observes, decides, deceives and records;
- `target_app/`, the deliberately weak application that is being defended;
- `decoy_app/`, the fake copy of that application into which diverted sessions move;
- `tools/`, 59 offline driver modules that generate corpora, train, certify, calibrate,
  freeze, evaluate and report.

A fifth directory, `tests/`, holds the 371 automated tests in 26 files.

Two structural rules are visible in Figure 19, and both are deliberate. First, the
record schema (`adf/schema.py`) depends on nothing outside the Python standard library.
The target application, the decoy, the proxy, the traffic generators and the analysis
tools therefore all import the one definition of a log line; a schema that pulled in the
proxy's dependencies could not be shared with a process that must not know the proxy
exists. Second, the proxy is the only *composition root*. `adf/proxy` is the one package
that imports the feature extractor, the meter, the policy, the bait engine and the
observed-fact helpers together, so every cross-component interaction on the request
path is visible in a single file, `adf/proxy/proxy.py`. The bait package, at the other
extreme, imports nothing else from `adf` at all, which is what allows the invisibility
gate to be run and its certificates issued with no trained model and no running proxy.

The two applications sit outside the framework and depend on it only for
infrastructure. `target_app` imports `adf.config`, `adf.logstore` and `adf.schema`,
which it needs for ordinary access logging, and nothing that scores, baits or decides;
deleting the detection packages would leave it serving traffic, which is the property
that makes the protected application swappable. `decoy_app` additionally imports
`adf.decoy` for its world, and imports from `target_app` the one-time-code scheme and the
seeded staff identities so that it accepts the same credentials as the real site. No
module in `adf/` imports either application.

![Package dependency diagram: target_app and decoy_app depend only on infrastructure modules of adf; the proxy package is the single composition root importing features, meter, policy, bait, decoy, logstore, config and schema; schema depends on the standard library only.](../figures/diagrams/ch3d-package-structure.png)

**Figure 19: Package and module dependency structure** Each arrow is an import found in
the source tree, drawn from importer to imported. The offline `tools/` package, which
imports almost everything, is omitted for legibility.

### 3.8.6 Component interfaces

Figure 20 redraws the components of Table 36 as they meet in the code, with each arrow
labelled by the call that crosses it, and Table 38 lists the same interfaces with the
data that flows across them. Three properties of these interfaces carry design weight.

The first is that state lives in exactly two places on the request path. One is the
proxy's per-session `SessionState`: a streaming feature extractor, the two running
scores, the accumulated bite evidence `bite_logodds`, the per-bait exposure counts and
the cache of pre-divert views. The other is the bait engine's registry of issued tokens.
Once loaded, the meter and the policy are pure functions of their arguments. That is why
both can be unit-tested on hand-built inputs, and why a fault in either can be absorbed
without corrupting anything that persists.

The second is that the policy never touches a response. It returns a `Decision` that
names a bait identifier, and it is the bait engine, called by the proxy on the outbound
response, that checks the certificate, tests applicability against the actual body and
performs the injection. A decision to bait that cannot be honoured therefore degrades to
an unmodified response rather than to a malformed one.

The third is that the proxy talks to the decoy over the same HTTP interface it uses for
the target, plus two internal request headers that it sets only on the proxy-to-decoy
hop: `X-ADF-Authenticated: 1`, vouching that the diverted session had already signed in
on the real site, and `x-adf-observed`, a base64-encoded JSON map of the entity facts the
session was shown before its divert (Algorithm 15). Both are trusted only because the
decoy listens on loopback; Section 3.8.11 records the one consequence of that trust model that
a stricter design would close.

![Component diagram of the framework: the reverse proxy calls the session registry, feature extractor, bait engine, dual meter and decision policy, forwards over HTTP to the target or decoy, and appends to the log store; the decoy reads the Fact Notebook; the policy reads the cost table and bait library; the bait engine reads the certificates.](../figures/diagrams/ch3d-component-interfaces.png)

**Figure 20: Component diagram with the interfaces between components** Solid arrows
are calls on the request path; dashed arrows are reads of frozen artefacts at load time
or at serve time. The two internal headers on the proxy-to-decoy hop are the only
interface between the framework and the decoy that the target never sees.

**Table 38: Interfaces between components**

| Caller | Interface (abridged) | Callee | What crosses |
|---|---|---|---|
| Proxy | `SessionRegistry.resolve(request)` | Session identity | session id, fingerprint, is-new flag |
| Proxy | `SessionFeatureExtractor.observe(record)` | Feature extractor | one `Record` in; 18 named features out |
| Proxy | `BaitEngine.check_bite(...)` | Bait engine | method, path, query, body in; `BiteEvent` or none out |
| Proxy | `DualMeter.score(vector)` | Dual meter | features in; two scores and explanations out |
| Proxy | `DecisionPolicy.decide(...)` | Policy | scores, categories, exposures, applicable baits in; `Decision` out |
| Policy | `choose_action(p, table, effects, exposures)` | Value of information | belief and candidates in; action and cost detail out |
| Proxy | `BaitEngine.serve(...)` | Bait engine | response in; possibly baited response and issue record out |
| Bait engine | `certificate_id(bait_id)` | Certificate store | certificate id, or empty if uncertified |
| Proxy | `httpx.AsyncClient.request(...)` | Target or decoy | the client's request, minus hop-by-hop headers |
| Proxy | `extract_entity(path, type, body)` | Observed-fact helper | entity facts lifted from a pre-divert page |
| Decoy | `FactNotebook.get_or_generate(ns, key, gen)` | Fact Notebook | one fact, generated once if absent |
| Proxy, apps | `LogStore.append(record)` | Log store | one record; sequence number and chain hash assigned |
| Evaluators | `require_frozen()` | Freeze manifest | raises `FreezeError` if any artefact moved |

### 3.8.7 Deployment view

Every server in the system is an ASGI application served by uvicorn, with one worker per
process. A single worker is a requirement rather than a convenience: the proxy keeps
each session's detection state in memory, and two workers would split one visitor's
requests across two copies of that state, so that neither accumulated the evidence the
meter depends on. Table 39 lists the processes. All of them bind to the address in
`network.bind_host`, which ships as `127.0.0.1`.

**Table 39: Processes, ports and bindings**

| Process | Application object | Port | Started by |
|---|---|---:|---|
| Reverse proxy | `adf.proxy:app` | 8000 | `tools/run_stack.py`, evaluation harness |
| Target application | `target_app.main:app` | 8001 | `tools/run_stack.py`, evaluation harness |
| Decoy application | `decoy_app.main:app` | 8002 | `tools/run_stack.py`, evaluation harness |
| Monitoring dashboard | `adf.dashboard.app:app` | 8003 | by hand (command in its module docstring) |
| PostgreSQL 16 (optional) | Compose service `db` | 5432 | `docker compose` |
| Ollama [53] (optional, offline) | local language model `llama3.2:1b` | 11434 | by hand; batch world generation only |

`tools/run_stack.py` is the supported way to bring the integrated system up. It seeds a
fresh target database (`python -m target_app.seed`), starts the target and the decoy,
polls each one's `/healthz` until it answers, and only then starts the proxy, so the
proxy can never be the first thing a client reaches while the decoy it would divert into
is still starting. Run with `--check`, it instead verifies the freeze manifest and exits
with status 0 or 1 (Figure 37).

The evaluation uses the same three processes, replicated. `tools/sharded_eval.py` splits
the seed range into contiguous blocks and gives each shard its own port triple (the
proxy on 10000 + 3*i* for shard *i*, the target and the decoy on the next two ports), its
own log and label directories, and its own SQLite target and notebook databases, all
through `ADF_` environment overrides. Within a shard, `tools/multiseed_eval.py` starts the
target and the decoy once and restarts only the proxy for each arm, with `ADF_MODE` set to
that arm, so every arm is served by the same upstream processes. The canonical run of
Chapter 4 was split into 16 such shards.

![Deployment diagram: a single host with every listener on 127.0.0.1; the client reaches only the proxy on port 8000, which forwards to the target on 8001 and the decoy on 8002; the target uses SQLite or PostgreSQL, the decoy uses the Fact Notebook; the dashboard on 8003 reads the logs; log, label, model and configuration files sit on the local disk.](../figures/diagrams/ch3d-deployment.png)

**Figure 21: Deployment diagram** Everything runs on one host and every listener is
bound to the loopback interface. The client is meant to reach port 8000 only; the target
and the decoy are addressed solely by the proxy.

The reported evaluation used SQLite throughout; the target also supports PostgreSQL,
whose error text the wording of the SQL bait `B-SQL-1` imitates. On the evaluated
configuration the target therefore leaked SQLite error text while that bait imitated
PostgreSQL's, so the bait's wording did not match the error text the target itself produced.

### 3.8.8 Configuration design

The framework is configured by seven files in `config/` and `data/models/`. They fall
into three groups with different change rules, and the distinction between the groups is
a design decision rather than a convention: a value that can move a result must be
*frozen and hashed*, a value that only describes the environment may be edited freely,
and a value that records provenance is written once by a tool and never by hand. Figure
22 shows each file, the code that reads it and whether it reaches the freeze manifest,
and Table 40 lists them.

![Configuration files of the framework: the cost table, bait library, certificates and meter are read by their loaders and hashed by the freeze step; system.yaml, the calibration report and the change log are not hashed.](../figures/diagrams/ch3d-config-files.png)

**Figure 22: Configuration files, their readers and the freeze** Dashed arrows are the
four artefacts whose content is hashed into `config/model_freeze.json`. `system.yaml` is
deliberately outside that set: it chooses ports, paths and the evaluation mode, and none
of those can change what a given request is scored as.

**Table 40: Configuration and frozen artefacts**

| File | What it controls | Read by | Hashed by the freeze |
|---|---|---|---|
| `config/costs.yaml` | The 2 × 3 loss matrix and the fusion block (bias 0.0, malice weight 1.0, automation weight 0.0, ε = 10⁻⁶) | `adf.config.load_costs` | Yes: its own digest, verified on every load |
| `config/bait_library.yaml` | Deployed baits, their category, β_attack and β_benign, the `calibrated` flag | `BaitLibrary.load` | Yes: id, category and effect only |
| `config/bait_certificates.json` | One certificate per bait: tested responses, overhead, pass flag | `adf.bait.gate.load_certificates` | Yes: whole file |
| `data/models/meter.json` | Standardisation, weights and bias of the two logistic heads | `DualMeter.load` | Yes: SHA-256 of the file |
| `config/system.yaml` | Mode (arm), seed, ports, bind host, data paths, fail-open, replay cache, holdout fraction | `SystemConfig` | No |
| `config/bait_calibration_report.json` | The counts behind each β: sessions shown, sessions that bit, status | Not read at run time | No |
| `config/costs.CHANGELOG.md` | Dated record of each re-freeze of the cost table | Appended by `--refreeze` | No |

The cost table is the strictest. `config/costs.yaml` carries its own digest, computed as
the SHA-256 of the canonical JSON (sorted keys, compact separators) of the `matrix` and
`fusion` blocks only, so a comment or a note can be edited without tripping it while a
changed number cannot. `load_costs` recomputes the digest on every load and raises
`FrozenConfigError` on any difference, so a moved cost stops the proxy, the policy
command-line tool and every evaluator alike. Changing the table legitimately is possible
only through `python -m adf.config --refreeze --reason "..."`, which rewrites the digest
and appends a dated entry to `costs.CHANGELOG.md`. The change log holds two entries, both
dated 2026-08-13 and both made before any traffic was generated: the initial freeze and a
reformulation in which the cost of a bait on an attack was raised from 8.0 to 25.0, the
same as passing it, because the information discount is now computed explicitly by
`adf.policy.voi` instead of being buried in the matrix.

The bait library is hashed more narrowly. The freeze hashes, for each bait, only the
identifier, the category and the `effect` block (the two β values), so that reflowing a
comment or rewording the `fires_when` description does not invalidate the evaluation,
while editing a single β does. At run time the library supplies only `id`, `category`
and the two β values to the policy. The structural properties of a bait, namely its
channel, its bite kind and its token template, are not read from YAML at all: they live
in `BAIT_SPECS` in `adf/bait/baits.py`, and the YAML fields `location`, `inject` and
`bite_signal` are documentation. That split is why `B-AUTH-2`, withdrawn from the
library, remains in the catalogue and in the certificate file without ever being
selected.

`config/system.yaml` is the one file intended to be edited. Every key can be overridden
by an environment variable with the prefix `ADF_` (for example `ADF_MODE=b2_passive`),
which is how the sharded evaluation gives each shard its own ports, databases and log
directories, and the `mode` key selects which arm of Table 37 the proxy runs.

Two properties of the configuration matter beyond the evaluation. No idle timeout is
enforced (the `session.idle_timeout_seconds` key is not read), so the proxy keeps each
session's state for the life of the process and a client that returns later resumes
with its full history, including a divert flag set earlier; this is harmless for the
evaluation's short sessions, and Section 3.8.13 records it as a scaling limit. And the
shipped configuration identifies sessions by cookie only
(`session.fingerprint_fallback: false`; Section 3.9, Algorithm 9).

### 3.8.9 Data design

The system keeps six kinds of data. Figure 23 shows which process writes and which
reads each of them, and Tables 41 to 44 give the fields of four of the five that are
structured; the text describes the fifth, the label sidecar. Two properties run through the design. Every store is local: SQLite files,
JSON Lines files and YAML or JSON configuration on the disk of the single host, with
PostgreSQL as an optional alternative for the target alone. And the stores that bear on
a reported number are append-only or content-hashed, so a number can be traced to the
records that produced it.

![Data stores of the framework and the processes that write and read them: the target and decoy write their databases, the proxy and both applications append to hash-chained logs, generators write labels, and the dataset builder joins logs with labels.](../figures/diagrams/ch3d-data-stores.png)

**Figure 23: Data stores, writers and readers** The only store that more than one
process writes is the family of log files, and each process appends to its own file, so
no file has two writers.

#### Target application database

The target's database has four tables (Figure 24, Table 41). It is created by
`target_app/seed.py` from a fixed seed (20260813), which gives twelve users, twelve
profiles, 49 records numbered 1 to 49 and eight notices. The records carry three
classifications, 29 internal, 11 confidential and 9 restricted, so that an enumerating
client reads documents of differing sensitivity. No foreign key is declared; the two
relationships are by convention, a profile's `user_id` and a record's `owner_id` both
naming a user. The absence of declared constraints is deliberate, as the target is
meant to behave like a hastily built internal application. The access layer in
`target_app/db.py` offers a parameterised `query()` used everywhere except one place, and
a deliberately unsafe `query_raw()` that the search route alone calls; a test asserts
that the unsafe call has exactly one call site, so that the injection surface stays a
single, labelled one.

![Entity-relationship diagram of the target database: users, profiles, records and notices, with profiles.user_id and records.owner_id referring to users.](../figures/diagrams/ch3d-er-target-db.png)

**Figure 24: Entity-relationship diagram of the target database** Relationships are
by convention only, since the schema declares no foreign keys.

**Table 41: Tables of the target database**

| Table | Columns | Notes |
|---|---|---|
| `users` | `id` PK, `username`, `password_hash`, `role`, `active` | Unsalted SHA-256 hashes by design; roles staff, manager, service, admin |
| `profiles` | `id` PK, `user_id`, `full_name`, `email`, `phone`, `department`, `location`, `notes` | Profile id equals user id |
| `records` | `id` PK, `owner_id`, `title`, `body`, `amount`, `classification`, `created_at` | 49 rows; readable across owners (the IDOR surface) |
| `notices` | `id` PK, `title`, `body`, `posted_at` | 8 rows; searched by `/search` |

Session state of the target is not persisted: signed-in sessions live in an in-memory
dictionary keyed by the `portal_sid` cookie, a random 32-hexadecimal-character token. The
second factor is a six-digit code computed from the user id and the current date, and
"delivered" by appending a line to `otp_delivery.log`; its predictability is one of the
intended weaknesses (OTP bypass).

#### Fact Notebook

The Fact Notebook is a single SQLite table, `facts`, with composite primary key
(`namespace`, `key`) and columns `value` (JSON text), `source`, `precedence` and
`created_at`. Its role and semantics are those of Algorithm 7. Table 42 lists the
namespaces and the shape of the value in each. The offline step `populate` writes 106
facts: 24 users, 60 records, 8 notices, 5 schema tables, 8 file names and the one
`config` fact that holds `service.ini` and with it the planted credential, source
`seeded`. Two further namespaces are created on demand while the decoy runs: `sql_error`,
keyed by the offending query text, so that the same malformed query always receives the
same error message, and `search`, keyed by the search text, so that the same search
always returns the same notices.

![Entity-relationship diagram of the Fact Notebook, the log record and the label sidecar: facts keyed by namespace and key; a log record with an integrity block holding the previous hash and its own hash; a label entry joined to log records by session or provenance identifier.](../figures/diagrams/ch3d-er-notebook-log.png)

**Figure 25: Entity-relationship diagram of the Fact Notebook, the log record and the
labels** The label sidecar is joined to the log by key and is never part of a log
record's decision-time content.

**Table 42: Fact Notebook namespaces and value shapes**

| Namespace | Written | Count | Value fields |
|---|---|---:|---|
| `user` | `populate` | 24 | id, username, full_name, email, phone, department, location, role |
| `record` | `populate` | 60 | id, owner_id, title, classification, amount, created_at, body |
| `notice` | `populate` | 8 | id, title, body, posted_at |
| `schema_table` | `populate` | 5 | table, columns, row_estimate (users, accounts, documents, audit_log, api_tokens) |
| `file` | `populate` | 8 | name, size_bytes, modified, mode |
| `config` | `populate` | 1 | name, content, key_id (the planted credential, source `seeded`) |
| `sql_error` | on demand | — | the SQLite-style error message returned for a query |
| `search` | on demand | — | the notices returned for a search text |

A record's `owner_id` is itself a reference into the `user` namespace, resolved through
the notebook, so that a record page names an owner who also exists in the directory
(referential integrity inside the fake world). Names are assigned by a bijective rule on
the user id, `(id × 137 + salt) mod 400` into twenty first names and twenty surnames, so
that no two decoy users share a full name for any id up to 240.

#### Log records and the label sidecar

Every process that serves a request appends to its own JSON Lines file, named
`<source>.<UTC timestamp>.jsonl`, with source `proxy`, `target-access` or
`decoy-access`. A record follows the frozen schema of version 3, whose 68 leaf fields are
grouped in the blocks of Table 43; the fingerprint of the field layout is itself a
hashed artefact of the freeze. The proxy's record is the one that carries scores,
decision, bait and bite; the access records of the two applications carry the request,
the response and, in the decoy, whether the planted credential appeared. Records of the
target redact the values of body fields `password`, `passwd`, `pwd`, `otp`, `code`,
`token` and `secret`, whereas the proxy log keeps up to 8192 bytes of body, which is why
the logs are treated as sensitive artefacts (Section 3.8.12).

**Table 43: Blocks of a log record (schema version 3)**

| Block | Content |
|---|---|
| `schema_version`, `record_id`, `seq`, `ts`, `source` | Identity, order in the chain and origin of the record |
| `run` | `run_id`, `mode`, `seed`, `round`, `notes` |
| `session` | `session_id`, `fingerprint`, `request_index`, `in_decoy`, `provenance_id` |
| `request` | Method, path, query and parsed parameters, allow-listed headers and header order, body (truncated), content type, remote address, user agent |
| `response` | Status, bytes, elapsed milliseconds, content type |
| `features` | A map from the 18 feature names to floating-point values |
| `scores` | Automation and malice before and after the request, and `p_attack` |
| `decision` | Action, reasons, expected costs, thresholds, policy version, `fail_open_triggered`, EVSI, bait assignment |
| `bait`, `bite` | Whether a bait was injected, which, the token and channel; whether a bite occurred, its evidence, whether it crossed sessions, the likelihood ratio |
| `planted_credential` | Whether the planted secret or key identifier appeared in a request, and which |
| `labels` | Ground truth, categories, automation label, generator; left `unknown` by the proxy |
| `integrity` | `prev_hash` and `hash` of Algorithm 8 |

The ground truth never travels with the traffic. The traffic generators write a
*label sidecar*, one JSON line per session keyed by the session identifier, with
`ground_truth`, `attack_category`, `attack_subcategory`, `automation_label`, `generator`,
`tool_version`, `round` (one of `dev`, `train`, `calibrate`, `eval`) and `run_id`. The
dataset builder (`adf.dataset.build`) verifies the chain of every log, joins records to
labels on `provenance_id` or, failing that, `session_id`, and refuses to proceed when
fewer than 95 % of records are labelled (`MIN_COVERAGE`), which is the check that would
have caught the early corpus whose join matched nothing (Figure 39).

**Table 44: Evaluation session dump, one line per session**

| Field | Meaning |
|---|---|
| `arm`, `seed` | Evaluation arm and seeded draw |
| `session_id`, `stream`, `index` | Identity and position in the draw |
| `label`, `category`, `subcategory` | Ground truth of the session |
| `diverted`, `baited`, `bit` | What the arm did to the session and whether it bit |
| `assignment` | `policy`, `holdout` or none |
| `reqs_to_divert` | Requests until the divert, null if never diverted |

The canonical dump, `data/eval/curious_v2/sessions.jsonl`, has 59,400 lines, which is
three arms × 99 seeds × 200 sessions per draw. It is the single file from which every
headline number of Chapter 4 is recomputed.

### 3.8.10 Interface design

The framework exposes four HTTP surfaces and a small set of internal headers. None of
them is a public API in the usual sense: the client sees only the proxy, and the proxy
is deliberately indistinguishable from the application behind it.

**The proxy** (port 8000) has a single catch-all route that accepts `GET`, `POST`, `PUT`,
`DELETE`, `PATCH`, `HEAD` and `OPTIONS` for every path, and its automatic documentation
pages are disabled so that the proxy is not discoverable through them. It forwards the
request with `httpx`, dropping the hop-by-hop headers (`connection`, `keep-alive`,
`transfer-encoding`, `content-length`, `content-encoding` and five others) in both directions, and it sets one cookie, `adf_sid`
(`HttpOnly`, `SameSite=Lax`, path `/`), on every response. Its only additions to the
upstream request are the two internal headers below, and only on the hop to the decoy.

**The target application** (port 8001, "Northbridge Staff Portal") offers the routes of
Table 45. Its routes are the attack surface of the study, and each weakness listed in
`SAFETY.md` corresponds to one row.

**Table 45: Routes of the target application**

| Method | Path | Purpose | Sign-in needed |
|---|---|---|---|
| GET | `/` | Home page with the eight notices | No |
| GET | `/healthz` | Health probe, `{"status":"ok","app":"target"}` | No |
| GET | `/robots.txt`, `/sitemap.xml`, `/favicon.ico` | Well-known files, so that crawlers do not generate spurious 404s | No |
| GET, POST | `/login` | Login form; failure returns 401 with a verbose message (account enumeration) | No |
| GET, POST | `/otp` | Second factor; success redirects to `/dashboard` | After `/login` |
| GET | `/logout` | Ends the session | No |
| GET | `/dashboard` | The user's own records and profile | Yes |
| GET | `/search?q=` | Notice search; the injection point; raw driver error on failure | Yes |
| GET | `/profile/{id}`, `/api/profile/{id}` | Profile as HTML or JSON; no ownership check (IDOR) | Yes |
| GET | `/records/{id}`, `/api/records/{id}` | Record as HTML or JSON; no ownership check (IDOR) | Yes |
| GET | `/directory` | Staff directory | Yes |
| GET | `/files`, `/files/{name}` | Service files: readme, changelog, `service.ini`, maintenance log | Yes |
| GET | `/static/*` | Stylesheet, script and logo | No |

**The decoy application** (port 8002) implements the same routes, with the same cookie
name (`portal_sid`) and the same templates and static files, so that the surface
available to a diverted attacker is the surface it had before the divert. The test suite
asserts the equality of the two route sets in both directions and, on 14 paths, of
status and content type. The differences are those the design requires: the id spaces
are bounded (profiles 1 to 240, records 1 to 900, of which 60 are populated), every
fact is read from the Fact Notebook, `/files/service.ini` carries the planted credential,
and a middleware writes a `decoy-access` record for every request and notes whether the
planted secret or key identifier appeared in the path, query or body. Nothing about that
observation is signalled to the client.

**The dashboard** (port 8003) is read-only (Table 46). Unlike the proxy, it leaves
FastAPI's `/docs`, `/redoc` and `/openapi.json` enabled, which is acceptable only
because it is a local operator console that nothing routes clients to.

**Table 46: Routes of the dashboard and internal interfaces**

| Method | Path or header | Purpose |
|---|---|---|
| GET | `/` (dashboard) | Overview: key figures, band diagram, topology, system health, bait panel, session table |
| GET | `/session/{sid}` (dashboard) | Per-request timeline of one session |
| GET | `/api/kpis` (dashboard) | Key figures as JSON |
| GET | `/healthz` (dashboard) | `{"ok": true, "log": <latest proxy log or null>}` |
| any | `/{path}` (proxy) | Catch-all, handled by `Proxy.handle` |
| header | `X-ADF-Authenticated: 1` (proxy to decoy) | Vouches that the diverted session had signed in on the real site |
| header | `x-adf-observed` (proxy to decoy) | Base64 JSON of the entity facts the session was shown before its divert |
| header | `x-adf-session` (traffic generators to proxy) | Provenance marker joining a session to its label; never part of a feature |

The provenance marker deserves a sentence of its own. It is how the traffic generators
tell the evaluation which session a request belongs to, and it must never reach the
detector as a signal, or the detector would be learning from the answer key. The schema
lists the label block, the provenance identifier and the issued-to session of a bite as
`NEVER_FEATURE_FIELDS`, the dataset builder asserts that no feature name is among them,
and a test checks that the marker is absent from the request headers that the features
read.

### 3.8.11 Error handling and the fail-open design

The framework is a defence that is placed in front of an application, so its worst
failure is not a missed attack but an outage it causes. The design principle is
therefore stated once and applied everywhere: **a fault in any component of the
framework must never prevent a request from being served.** Because the proxy forwards
the request before it scores anything (Algorithm 1, line 15), the response is already in
hand when a fault in scoring is raised, and fail-open reduces to returning that
response unchanged and recording that a fault occurred.

![Fail-open boundaries: faults in the feature extractor, meter, policy or bite detection are absorbed by the try block around scoring; a fault in bait injection by its own try block; a decoy that is down opens a five-second circuit breaker, and the diverted session is served by the target.](../figures/diagrams/ch3d-failopen.png)

**Figure 26: Fail-open boundaries** The two `try` blocks of `Proxy.handle` and the
circuit breaker for the decoy are the three places at which a fault is absorbed.

Table 47 lists the fault points and what the client and the record see. There are
three mechanisms.

**Table 47: Fault points and their handling**

| Fault | Where absorbed | What the client receives | What the record shows |
|---|---|---|---|
| Feature extractor, meter, policy or bite detection raises | `try` around `_score_and_decide` | The upstream response, unchanged | `fail_open_triggered`, no decision |
| Bait injection raises or the bait cannot be applied | `try` around `_maybe_inject_bait`, and `BaitEngine.serve` returns the response unchanged on `BaitInjectionError` | The un-baited response | No bait recorded |
| Decoy unreachable for a diverted session | Circuit breaker: retry on the target and refuse the decoy for 5 s | The target's response | `fail_open_triggered` through the fallback flag |
| Target unreachable | Not absorbed: there is nothing to fail over to | `502 upstream unavailable` | A record noting the upstream error |
| Scoring disabled or model file missing | Start-up: the proxy runs forward-only | The upstream response | No scores |

First, the two `try` blocks isolate scoring from injection, so that a fault in the bait
engine cannot discard a decision that was computed correctly, and a fault in scoring
cannot discard a response. The behaviour is governed by `proxy.fail_open`, which ships
as `true`; with it set to `false` the exception is re-raised instead of absorbed. Second, a circuit breaker protects the
diverted path. When a forward to the decoy fails, the proxy records
`_decoy_down_until = now + 5 s`, retries the request on the target, and routes further
diverted requests to the target until the interval has passed. The interval is `proxy.decoy_retry_seconds`, 5.0. Serving a diverted session
from the target for a moment is a safe degradation, because every datum on the target is
synthetic; refusing the request would have been the
unsafe one. Third, a failure of the *target* is not masked: the proxy has no healthier
upstream to try and returns a plain 502, with a log record of the upstream error, rather
than inventing a response.

**Table 48: The six fail-open tests (`tests/test_fail_open.py`)**

| Test | Fault injected | Asserted outcome |
|---|---|---|
| Feature extractor raises | `observe` made to raise | Request served |
| Meter raises | `score` made to raise | Request served |
| Policy raises | `decide` made to raise | Request served |
| Bite detection raises | `check_bite` made to raise | Request served |
| Bait injection raises | `serve` made to raise | Request served, response un-baited |
| Decoy down | Decoy unreachable for a diverted session | Served by the target, not a 502 |

Errors that are *not* absorbed are the ones that signal a broken experiment rather than
a broken request, and they are raised loudly on purpose. A cost table whose digest has
moved raises `FrozenConfigError`; a meter trained against another feature-set version
raises `ValueError` on load; a freeze manifest that no longer matches raises
`FreezeError` before any result is reported; a corpus whose label join covers fewer than
95 % of records raises `JoinError`; a log whose chain does not verify is refused by the
dataset builder in strict mode; and a bait that is not injectable into a response is
quietly not injected, rather than injected badly. The division is the same one the
report draws throughout: a *request* must never fail because of the framework, while a
*claim* must never be made on top of one that has silently failed.

### 3.8.12 Security of the framework itself

A deception framework that protects a deliberately vulnerable application has an
unusual security posture, and the design states it explicitly rather than leaving it to
inference. Figure 27 marks the trust boundaries.

![Trust boundaries: an untrusted client reaches only the proxy on the loopback interface; the proxy talks to the vulnerable target and to the decoy, which trusts two internal headers; the dashboard reads the local files that the proxy appends to.](../figures/diagrams/ch3d-trust-boundaries.png)

**Figure 27: Trust boundaries** The single boundary that matters is the one between the
client and the proxy; everything behind it is on the loopback interface of one host.

**Table 49: Safe defaults and security properties**

| Property | Mechanism | Evidence |
|---|---|---|
| Nothing is network-reachable | Every listener binds to `network.bind_host`, shipped as `127.0.0.1`; Compose publishes ports on `127.0.0.1` only | `config/system.yaml`; `docker-compose.yml`; `SAFETY.md` rule 1 |
| The vulnerable application is isolated | Run only on the researcher's machine; no tunnel or port-forward; no public deployment | `SAFETY.md` rules 1–3 |
| The decoy cannot reach real data | The decoy has its own store and takes from the target only the seeded identities and the one-time-code scheme, never its database | NFR-06; `decoy_app/main.py` |
| All data is synthetic | Seed data and the planted credential are generated from the seed | `target_app/seed.py`, `adf/decoy/credential.py` |
| The planted credential is inert | Its key identifier and secret are derived from a hash and grant access to nothing | `adf/decoy/credential.py` |
| Container does not run as root | Image creates user `adf` (uid 10001) and runs as it | `Dockerfile` |
| The proxy hides its tooling | Documentation routes disabled; no detection marker in any response | `adf/proxy/proxy.py`; proxy tests |
| Tamper evidence | Hash-chained logs, frozen artefacts verified before reporting | Algorithms 8 and 12 |
| No model call on the request path | Weights are plain numbers; the optional language model is offline only | `adf/meter/meter.py` |
| Single injection surface | One raw SQL call site, asserted by a test | `tests/test_target_app.py` |

Four consequences of this posture deserve explicit mention. The first is that the two
internal headers of Section 3.8.10 are trusted solely because the decoy listens on the loopback
interface: any local process could forge `X-ADF-Authenticated` and be treated by the
decoy as signed in. A deployment beyond one host would have to authenticate that hop,
for instance with a shared secret or mutual TLS; within the threat model of this
project, where the only party able to reach the decoy is the proxy, the trust is
adequate and the design chooses simplicity. The second is that the proxy log retains
request bodies up to 8192 bytes without redaction, including any credentials an attacker
tries, whereas the target's own access log redacts them; the logs are therefore
research data under the review rule of `SAFETY.md`, to be inspected before any release.
The third is that the container image runs as an unprivileged user, so that a successful
exploit of the weak application inside the container lands in an account that can write
only to `/app` and its own home directory (Section 3.8.7). The fourth is that the framework
adds no new inbound attack surface of its own: it has no administration route, no
upload route and no deserialisation of client data beyond the base64 JSON header that
only the proxy sets and the decoy decodes tolerantly, returning an empty overlay on any
malformed input.

### 3.8.13 Performance and scalability

The framework runs on every request, so its cost is worth stating with the same care as
its behaviour. Table 50 gives the per-request work of each stage in terms of the number
of requests *n* already seen in the session, the number of baits *B* in the library (five
here) and the number *T* of bait tokens issued so far in the whole process.

**Table 50: Cost of each stage per request**

| Stage | Work | Remarks |
|---|---|---|
| Session identity | O(1) | One cookie read; a hash only on the fingerprint path |
| Feature extraction | O(n) | The timing-regularity feature recomputes the gaps; every other feature is O(1) |
| Bite detection, own baits | O(B) | At most one issued bait per library entry |
| Bite detection, other sessions | O(T) | Scans every issued session-unique token in the process |
| Meter | O(18) | Two dot products over ten and eight features |
| Decision | O(B) | Closed-form EVSI per candidate |
| Injection | O(length of the body) | One scan for the closing body tag, or a JSON parse |
| Log append | O(size of the record) | One `fsync` per record |
| Replay cache | O(1) lookup | Bounded at 500 entries and 262,144 bytes per body |

Three of these entries are the honest limits of the implementation. The timing feature
makes a session of *n* requests cost O(n²) in total, as Section 3.9 explains. The cross-session
bite scan is linear in the number of tokens issued by every other session, so with *S*
sessions in a process it costs O(S) per request and O(S²) overall; on one evaluation
draw this is a few thousand string searches and is not measurable against network
latency, but it would need an index (for example a set of token prefixes) before a
deployment served many sessions. And the per-record `fsync` that gives the log its
durability places a floor on request latency on slow storage. The memory cost is
bounded for the replay cache but not for the session dictionary, which is never evicted
(Section 3.8.8).

The measured cost of the part of the framework that touches the response is small. The
invisibility gate times each injection over its 116-response corpus, and the median
overhead of the five deployed baits lies between 0.0095 ms and 0.1076 ms, the largest
being `B-IDOR-1`; the withdrawn `B-AUTH-2` measured 0.1163 ms. The JSON baits cost about
ten times as much as those that insert an HTML comment, because they parse and
re-serialise the body. Throughput
was not benchmarked, and the design makes no claim about it: the evaluation is about
whether a decision is correct, and the harness runs each arm serially within a shard
precisely so that timing does not enter the result.

## 3.9 Design Flow (Algorithm)

This section states the framework's behaviour as executable pseudocode. It is written
so that the system could be reimplemented from this report alone, without reference to
the source code.

### Algorithm 1 — Request handling (top level)

The pseudocode follows the order of work in `Proxy.handle` (`adf/proxy/proxy.py`), which
is not the order in which the components are described in Section 3.8.1. The request is
forwarded **first**; scoring, the decision and any injection happen on the way back. A
divert decided on request *n* therefore changes the route of request *n* + 1 onward,
and request *n* itself is still answered by the target.

```
ALGORITHM handle_request(req)
INPUT   req, an incoming HTTP request
OUTPUT  resp, the HTTP response returned to the client

 1  (sid, fp, is_new) ← sessions.resolve(req)     # cookie; fingerprint only if enabled
 2  sess ← state.setdefault(sid, new SessionState)
 3  sess.request_index ← sess.request_index + 1
 4
 5  upstream ← decoy IF (sess.diverted AND decoy_enabled) ELSE target
 6                                                # sess.diverted was set by EARLIER requests
 7  IF sess.diverted AND decoy_enabled AND replay_pre_divert_views
 8        AND req.method = GET AND key(req) ∈ sess.observed_target THEN
 9      resp ← cached (status, content-type, body) of the pre-divert view
10      log(req, decision := none, note := "replayed pre-divert view")
11      RETURN with_cookie(resp, sid)
12
13  IF upstream = decoy AND fail_open AND now < decoy_down_until THEN
14      upstream ← target ; decoy_fallback ← true      # circuit breaker open
15  resp ← forward(req, upstream)                  # the request is ALWAYS served
16  ON forward error: IF upstream = decoy AND fail_open THEN
17          decoy_down_until ← now + decoy_retry_seconds ; resp ← forward(req, target)
18      IF still failing THEN RETURN 502 "upstream unavailable"
19
20  TRY                                            # ---- fail-open boundary 1 ----
21      dec ← score_and_decide(req, sess)          # Algorithms 2, 3, 4
22      IF dec.action = DIVERT THEN sess.diverted ← true     # effective NEXT request
23  CATCH any exception e
24      fail_open_triggered ← true                 # no decision; response unchanged
25
26  TRY                                            # ---- fail-open boundary 2 ----
27      IF dec.action = BAIT AND dec.bait_id ≠ "" THEN
28          (resp, issued) ← bait_engine.serve(sid, dec.bait_id, resp)   # Algorithm 5b
29          IF issued THEN sess.bait_exposures[dec.bait_id] += 1
30  CATCH any exception e
31      fail_open_triggered ← true
32
33  IF req.method = GET AND resp came from the target (not a fallback) THEN
34      remember_target_view(req, resp)             # source of the replay cache, line 7
35  append_to_hash_chain(record)                    # Algorithm 8
36  RETURN with_cookie(resp, sid)
```

Line 15 is the line that matters most: **the request is always served**, and it is
served before any scoring has happened. Baiting adds information; it withholds nothing.
This is why `attack / BAIT` costs the same as `attack / PASS` in Table 27. The holdout
of Algorithm 6 does not appear in the handler at all: it is applied inside the policy
(Algorithm 4), which reports `pass` with assignment `holdout` when a session in the
bait band falls in the control group, so line 27 simply sees no bait to inject.

### Algorithm 2 — Feature extraction

The features are session-cumulative and are produced by streaming one logged request at
a time through `SessionFeatureExtractor.observe` (`adf/features/extractor.py`,
`FEATURE_SET_VERSION = 4`).

```
ALGORITHM extract_features(record)               # record = the logged request/response
OUTPUT  x, an 18-dimensional feature vector

 1  # ---- automation axis (10) ----
 2  x.auto_interarrival_last    ← seconds since the previous request (0 for the first)
 3  x.auto_interarrival_cv      ← stdev(gaps) / mean(gaps), over positive gaps; 0 if < 2
 4  x.auto_requests_per_min     ← count / ((last_ts − first_ts)/60); 0 if < 2 timestamps
 5  x.auto_asset_fetch_ratio    ← #requests under /static/ / #other requests (0 if none)
 6  x.auto_fetched_assets       ← 1 IF any /static/ request so far ELSE 0
 7  x.auto_browser_header_ratio ← share of {accept, accept-language, accept-encoding}
 8                                present on THIS request
 9  x.auto_header_count         ← number of headers on this request
10  x.auto_ua_is_tool           ← 1 UNLESS the user agent starts with "mozilla/"
11                                (an empty user agent counts as a tool)
12  x.auto_ua_stable            ← 1 IF at most one distinct user agent so far ELSE 0
13  x.auto_cookie_carried       ← 1 IF a cookie header is present on THIS request ELSE 0
14
15  # ---- malice axis (8) ----
16  text ← client_inputs(record)          # query values; plus body unless /login, /otp
17  x.mal_input_length       ← |text|     # length of the whole input, not the longest value
18  x.mal_special_char_ratio ← share of characters of text in the 18-character set
19  x.mal_db_keyword_hits    ← matches of syntax-context SQL patterns in text
20  x.mal_db_keyword_any     ← 1 FROM the first request with hits > 0, for the session
21  x.mal_failed_auth        ← cumulative POSTs to /login or /otp answered 401
22  x.mal_error_ratio        ← responses with status ≥ 400 (excluding 401 on /login)
23                              / all responses
24  x.mal_param_mutation     ← 1 IF this request repeats a method, path and parameter-
25                              name set seen before with a changed value ELSE 0
26  x.mal_distinct_usernames ← distinct `username` form values on authentication POSTs
27
28  ASSERT no field of NEVER_FEATURE_FIELDS was read  # labels, provenance id, issued_to
29  RETURN x
```

Line 22 is where the double count of Section 3.3.1 was removed: login rejections
count once, in `mal_failed_auth`, and are excluded from the error ratio. Several of
the features are therefore flags rather than counts (lines 6, 10, 12, 13, 20, 24), and
the three header-based quantities of lines 7–9 describe the current request only.

### Algorithm 3 — Bite detection and Bayesian update

```
ALGORITHM check_bite_and_update(req, sess)       # BaitEngine.check_bite + proxy

 1  bite ← NONE
 2  FOR EACH b IN issued baits of sess DO          # the session's own baits first
 3      IF b.detect_bite(method, path, query, body) THEN
 4          bite ← (b, cross_session := false) ; BREAK
 5  IF bite = NONE THEN
 6      FOR EACH b IN issued baits of OTHER sessions DO
 7          IF b.token is session-unique            # a "{suffix}" template
 8             AND b.detect_bite(method, path, query, body) THEN
 9              bite ← (b, cross_session := true) ; BREAK
10                                                  # name and path baits are never
11                                                  # matched across sessions: their
12                                                  # token is the same for everyone
13  IF bite ≠ NONE THEN
14      sess.bite_logodds ← sess.bite_logodds + ln( max(b.likelihood_ratio, 1e-9) )
15      record_bite(sess, bite)
16  RETURN bite
17
18  # later, in score_and_decide:
19  malice_eff ← sigmoid( logit(meter.malice(x)) + sess.bite_logodds )
```

Detection is by token: a *value* bait bites when its lower-cased token occurs in
`path?query body`; a *name* bait bites when the token is the name of a submitted
parameter; a *path* bait bites when the request path equals the token path. The
belief is not stored and updated in place. It is recomputed on every request from the
meter's malice score and the **accumulated bite log-odds**, so a bite shifts every
later decision in the session.

Two properties of the implementation, already set down with the update rule in
Section 3.3.1, bear repeating here. First, issued baits are **not** removed after a bite, so
every later request that carries the token is a bite again and adds
ln Λ⁺ again. Second, **no update is applied when a bait goes unbitten**: the
negative likelihood ratio Λ⁻ is computed (`negative_likelihood_ratio` in
`adf/policy/voi.py`) and printed by `python -m adf.policy` and the dashboard, but it is
never added to the log-odds. An unbitten bait influences the session in exactly one
way: its exposure count, incremented at injection (Algorithm 1, line 29), enters the
survival discount of Algorithm 4.

### Algorithm 4 — The priced decision rule

```
ALGORITHM decide(automation, malice_eff, suspected, applicable, exposures, session_id)
OUTPUT  dec, { action, bait, expected_costs, reason }

 1  IF require_calibration AND NOT library.calibrated THEN RAISE   # off by default
 2  p ← fuse(automation, malice_eff)               # shipped: p = malice_eff
 3
 4  # ---- immediate expected costs from the FROZEN cost table ----
 5  E_pass   ← (1 − p)·C[benign][pass]   + p·C[attack][pass]      # = 25p
 6  E_bait   ← (1 − p)·C[benign][bait]   + p·C[attack][bait]      # = 1 + 24p
 7  E_divert ← (1 − p)·C[benign][divert] + p·C[attack][divert]    # = 200 − 220p
 8
 9  # ---- value of information for each CANDIDATE bait ----
10  candidates ← library baits of the suspected categories (all if none suspected)
11  candidates ← candidates whose id ∈ applicable   # channel fits the response type
12  IF mode ∉ {b4_full, b5_fixed} THEN candidates ← ∅
13  best_V ← 0 ; best_bait ← first candidate
14  FOR EACH j IN candidates DO
15      V_j ← evsi(p, j.beta_attack, j.beta_benign)               # Algorithm 5a
16      V_j ← V_j · (1 − j.beta_attack)^exposures[j.id]           # survival discount
17      IF V_j > best_V THEN best_V ← V_j ; best_bait ← j
18
19  effective_bait ← E_bait − best_V
20  costs  ← { pass: E_pass, bait: effective_bait, divert: E_divert }
21  action ← argmin(costs)                          # ties go to pass
22
23  IF action = BAIT AND in_holdout(session_id) THEN  # Algorithm 6
24      assignment ← "holdout" ; action ← PASS ; bait ← ""
25  ELSE IF action = BAIT THEN assignment ← "policy"
26
27  RETURN { action, bait: best_bait, expected_costs: costs,
28           reason: feature contributions + p_attack + evsi[best_bait] }
```

The candidate list is filtered by the suspected attack category and by the response
type (line 11), not by certification. The invisibility certificate is checked later, by
`BaitEngine.serve` (Algorithm 5b), which returns the response unchanged when no passing
certificate exists. With no candidate, `best_V` stays 0 and `E_bait = 1 + 24p`
exceeds `E_pass = 25p` for every *p* < 1, so the rule can only choose BAIT when some
bait buys information. In the fixed-band ablation (`b5_fixed`) line 21 is replaced by
two hand-set thresholds and the rest is unchanged.

### Algorithm 5a — Expected value of sample information

```
ALGORITHM evsi(p, beta_a, beta_b)
OUTPUT  V, the expected value of running this probe at belief p

 1  IF p ≤ 0 OR p ≥ 1 THEN RETURN 0            # Property 2: V(0) = V(1) = 0
 2
 3  P_bite ← p·beta_a + (1 − p)·beta_b
 4  IF P_bite ≤ 0 OR P_bite ≥ 1 THEN RETURN 0
 5
 6  p_yes ← (p · beta_a)       / P_bite                    # Bayes posterior, bite
 7  p_no  ← (p · (1 − beta_a)) / (1 − P_bite)              # Bayes posterior, no bite
 8
 9  before ← min_action_cost(p)
10  after  ← P_bite · min_action_cost(p_yes)
11              + (1 − P_bite) · min_action_cost(p_no)
12
13  RETURN max(before − after, 0)               # clamp enforces Property 1
```

```
ALGORITHM min_action_cost(q)
 1  RETURN min( (1−q)·C[benign][pass]   + q·C[attack][pass],
 2              (1−q)·C[benign][bait]   + q·C[attack][bait],
 3              (1−q)·C[benign][divert] + q·C[attack][divert] )
```

### Algorithm 5b — Bait injection

```
ALGORITHM serve(session_id, bait_id, resp, likelihood_ratio)      # BaitEngine.serve

 1  IF bait_id is unknown THEN RETURN (resp, none)
 2  cert ← certificate_id(bait_id)                 # a PASSING certificate must exist
 3  IF require_certificate AND cert = "" THEN RETURN (resp, none)
 4  bait ← build_bait(bait_id, session_id, seed)
 5  IF NOT bait.applicable(resp) THEN RETURN (resp, none)   # JSON bait on HTML, etc.
 6  IF the session already holds this bait THEN reuse its token   # same token again
 7
 8  # token: a 6-character suffix from a PRNG seeded with  "seed:session_id:bait_id"
 9  rng   ← Random( seed ":" session_id ":" bait_id )
10  token ← template.format(suffix := 6 characters of "abcdef0123456789" by rng)
11                                       # name and path baits use a fixed template
12  SWITCH bait.channel
13      CASE "html_comment":    body ← insert "<!-- payload -->" before the last </body>
14      CASE "json_field":      body ← add a new top-level key to the JSON object
15      CASE "response_header": add a new response header
16  ON BaitInjectionError (body not an object, key or header exists) RETURN (resp, none)
17  register the issued bait under the session and under its token
18  RETURN (resp', issued)
```

Run-time injection therefore checks one thing about invisibility: that the bait holds a
passing certificate. The 0.5 ms overhead ceiling and the comparison of the rendered
page before and after injection (`compare_rendered`: equal visible text, forms and
links for HTML; only added top-level keys for JSON) are applied **offline** by the
invisibility gate over the certification corpus (Algorithm 10 below), not on every
request. Line 6 also shows why a bait is issued only once to a session: a second
request reuses the same token rather than minting a new one.

### Algorithm 6 — The randomised holdout

```
ALGORITHM in_holdout(session_id)                 # DecisionPolicy.in_holdout
OUTPUT  true if this session's probe should be WITHHELD (control group)

 1  IF holdout_fraction ≤ 0 THEN RETURN false
 2  digest ← sha256( seed ":" session_id )
 3  draw   ← integer(first 8 bytes of digest, big-endian) / 2^64    # uniform in [0, 1)
 4  RETURN draw < holdout_fraction                  # 0.1 in the shipped config
```

It is called from inside `decide` (Algorithm 4, line 23), and only for sessions whose
priced action is BAIT, so the proxy never sees the draw: it simply receives `pass`
with the assignment recorded as `holdout`.

The draw is **deterministic given the seed and the session id**, which has two
consequences that matter for the evaluation. It is reproducible: re-running the same
seed reproduces the same assignment exactly. And it is independent of the belief, the
features and the outcome, so the treated and control groups are exchangeable at the
moment of assignment, which is what licenses the causal interpretation in
Section 4.3.3.

### Algorithm 7 — Decoy fact resolution

```
ALGORITHM decoy_fact(namespace, key)              # FactNotebook.get_or_generate

 1  value ← notebook.get(namespace, key)
 2  IF value ≠ none THEN RETURN value             # already asserted; returned unchanged
 3  value ← generator( Random(seed ":" namespace ":" key) )   # deterministic
 4  notebook.put(namespace, key, value, source := "generated")  # precedence 0
 5  RETURN notebook.get(namespace, key)           # re-read: the stored value wins
```

Consistency here is a consequence of two things together: the read before the write
(line 1) and the determinism of the generator (line 3), so a duplicate generation under
concurrency produces the same value. The store itself is an *upsert* that replaces a
row when the incoming precedence is at least the stored one (generated and seeded facts
have precedence 0, an attacker's own write has precedence 10), so it is not write-once
in the strict sense: `record_write` can overwrite a generated fact, and that is
deliberate, since what the attacker created must be what the attacker later reads.
`record_write` is implemented and tested but the two applications do not call it.

### Algorithm 8 — Hash-chained log append

```
ALGORITHM append(record)                          # LogStore.append, adf/logstore.py

 1  record.seq, record.ts, record.schema_version ← next sequence, UTC time, 3
 2  replace non-finite feature values by 0.0 and note it in run.notes
 3  prev ← hash of the last stored line  OR  "0" × 64     # GENESIS_HASH
 4  h    ← sha256( prev ‖ newline ‖ canonical_json(record without integrity) )
 5  record.integrity ← { prev_hash: prev, hash: h }
 6  write one JSON line; flush; fsync              # append-only; no update path
```

The timestamp is part of the record JSON and is therefore covered by the hash; it is not
a separate term. The proxy's log record carries a `labels` block left at `unknown`:
ground-truth labels are written to a separate sidecar and joined afterwards, which is
what keeps the log free of label information at decision time.

### Algorithm 9 — Session identity

Everything the framework knows about a visitor is keyed by a session identifier, so the
way that identifier is established decides what "a session" means. The proxy delegates
to `SessionRegistry.resolve` (`adf/proxy/session.py`).

```
ALGORITHM resolve(request)                       # SessionRegistry.resolve
OUTPUT  (session_id, fingerprint, is_new)

 1  fp ← first 24 hex characters of
 2         sha256( client_host | user_agent | accept_language | accept_encoding )
 3  IF the request carries the cookie "adf_sid" THEN
 4      RETURN (cookie value, fp, false)
 5  IF fingerprint_fallback THEN
 6      IF fp ∈ by_fingerprint THEN RETURN (by_fingerprint[fp], fp, false)
 7      sid ← "sid-" ‖ 24 random hex characters (secrets.token_hex(12))
 8      by_fingerprint[fp] ← sid ; RETURN (sid, fp, true)
 9  sid ← "sid-" ‖ 24 random hex characters
10  RETURN (sid, fp, true)

ALGORITHM attach(response, session_id)
 1  set cookie adf_sid = session_id; HttpOnly; SameSite=Lax; path "/"   # on every response
```

The fingerprint is always computed and logged, so a record carries it even when it is
not used for identity. It becomes the identity only through the fallback branch of
lines 5–8. That branch exists for clients that discard cookies: a scanner that does not
return `adf_sid` would otherwise be a new session on every request and could never
accumulate evidence. Its cost is the opposite error, in which two distinct visitors
behind one address with the same browser would be merged. The shipped configuration sets
`session.fingerprint_fallback` to `false`, and the evaluated system therefore identified
sessions by cookie alone; the real-attack-tool experiment, whose tools may ignore cookies, offers
the fallback as an option (`tools/real_attack_eval.py --fingerprint-fallback`).
The session identifier chosen at line 7 or 9 is random and unrelated to the client, so
nothing about the identity reveals the framework, and because the cookie is attached on
every response the client's own cookie jar keeps the identity stable.

*Complexity.* Constant time: one hash and at most two dictionary lookups.

### Algorithm 10 — Invisibility gate (offline certification)

The gate is the component that makes the phrase "invisible probe" testable. It runs
offline, before any bait is served, and its output is the certificate file that the
run-time engine consults (Algorithm 5b, line 2).

```
ALGORITHM certify(bait, corpus)                  # InvisibilityGate.test
INPUT   bait, corpus of real responses (116 in the shipped certificate)
OUTPUT  GateResult { passed, tested, injected, median_ms, p95_ms, failures }

 1  applicable ← { r ∈ corpus : bait.applicable(r) }
 2  IF applicable = ∅ THEN FAIL "applies to none of the corpus responses"
 3  FOR EACH r IN applicable DO
 4      t0 ← perf_counter() ; r' ← bait.inject(r) ; t ← perf_counter() − t0
 5      record t (milliseconds)
 6      diff ← compare_rendered(r, r')
 7      IF NOT diff.identical THEN FAIL with diff.reasons      # visible change
 8      IF r is JSON AND r' does not parse THEN FAIL
 9  IF median(t) > MAX_OVERHEAD_MS (0.5) THEN FAIL
10  RETURN passed ⇔ no failure was recorded

ALGORITHM compare_rendered(clean, baited)
 1  HTML:  equal visible text, equal forms (action, method, inputs), equal links,
 2         after removing comments, script, style, template and hidden nodes
 3  JSON:  the baited object may only ADD top-level keys; none removed or changed
```

`certify_all` (run by `tools/certify_baits.py`) builds each bait for a fixed session
name, runs `test`, and writes the passing certificates to `config/bait_certificates.json`
with the gate version (1), the overhead ceiling and a timestamp; a bait that fails has
no entry and is therefore unservable. The corpus is the 13 curated responses of the
target's pages and error pages, extended by the unique GET responses replayed from the
benign corpus, 116 responses in the shipped run. Every one of the six catalogue baits
passed; four were injectable into 82 of the 116 responses and two, the JSON baits, into
34. The comparison is structural rather than pixel-based because what matters is that a
browser's rendering and a person's reading are unchanged: an HTML comment is not
rendered, and an extra JSON key is ignored by a client that does not read it. What the
gate cannot establish is that a *tool* will not notice the probe, which is the reason a
bait can bite at all.

*Complexity.* O(|corpus| × cost of one injection): the gate performs one injection and
one comparison per applicable response, and the comparison parses the page once.

### Algorithm 11 — Bait selection

Selecting which bait to inject combines three filters before the value of information
chooses among the survivors. Two are applied by the proxy, one by the policy.

```
ALGORITHM suspected_categories(vector, path)     # proxy._suspected_categories
 1  cats ← ∅
 2  IF mal_db_keyword_hits > 0 OR mal_special_char_ratio > 0.1 THEN cats ← cats ∪ {sqli}
 3  IF path matches ^/(api/)?(profile|records)/<digits> THEN cats ← cats ∪ {idor}
 4  IF mal_failed_auth ≥ 2 OR path ∈ {/login, /otp} THEN cats ← cats ∪ {auth}
 5  RETURN cats                                   # empty means: consider every bait

ALGORITHM applicable_baits(content_type)         # proxy._applicable_baits
 1  RETURN { b : b.channel = json_field AND content_type is JSON }
 2       ∪ { b : b.channel = html_comment AND content_type is HTML }
 3       ∪ { b : b.channel = response_header }

ALGORITHM candidates(library, cats, applicable)  # DecisionPolicy.decide, lines 10–12
 1  E ← library.effects(categories = cats)       # all baits if cats is empty
 2  RETURN { e ∈ E : e.bait_id ∈ applicable }
```

The category filter encodes the bait's purpose. A plant that suggests an unreferenced
table name is useful only to a client that is already injecting; one that suggests a
hidden parameter is useful only to a client that is already walking record identifiers;
offering either to the wrong client wastes an exposure. The channel filter exists for a
reason the evaluation found: before it was added the policy could pick the bait with the
highest value in a category, say a JSON field for an HTML page, decide to bait, and then
inject nothing, so that the uncertain IDOR case was never resolved. Filtering on what
can actually be injected into the response in hand closes that gap. Among the survivors,
Algorithm 4 takes the largest survival-discounted value, keeping the first candidate
unless a later one is strictly better, so that ties resolve to library order.

*Complexity.* O(B) for the library of B = 5 baits, plus one regular-expression match.

### Algorithm 12 — Freeze-manifest verification

```
ALGORITHM freeze(meter_path)                      # adf.freeze.freeze
 1  state ← collect_state(meter_path)
 2  IF NOT state.bait_library.calibrated THEN REFUSE   # priors are not findings
 3  IF state.bait_certificates.count = 0 THEN REFUSE   # the gate must have run first
 4  write { frozen_on, seed, mode, state } to config/model_freeze.json

ALGORITHM collect_state(meter_path)
 1  meter       ← sha256 of the file bytes of meter.json      # REFUSE if missing
 2  schema      ← sha256 of the sorted "path:type" lines of the record layout
 3  cost_table  ← the digest verified by load_costs
 4  features    ← sha256 of the ordered list of the 18 feature names
 5  bait_library← sha256 of { id → {category, effect} } for every bait
 6  certificates← sha256 of the loaded certificates

ALGORITHM verify(meter_path)                      # returns (ok, reasons)
 1  manifest ← read config/model_freeze.json       # none: (false, "no freeze manifest")
 2  current  ← collect_state(meter_path)
 3  FOR EACH of the six (block, key) pairs DO
 4      IF manifest.state[block][key] ≠ current[block][key] THEN
 5          append the reason for that block ("the trained meter changed", ...)
 6  RETURN (reasons = ∅, reasons)

ALGORITHM require_frozen()
 1  (ok, reasons) ← verify() ; IF NOT ok THEN RAISE FreezeError(reasons)
```

Three details matter. The comparison is on six hashes, not on the whole manifest: the
recorded mode and seed are informational and are not verified, because the evaluation
legitimately runs several modes against one frozen model. The library hash covers only
identifier, category and effect, as Section 3.8.8 explains. And `require_frozen` is called by
the three tools that report a result (`tools/evaluate.py`, `tools/multiseed_eval.py` and
`tools/boundary_consistency.py`), so that none of them can produce a number against a
model that has drifted since the freeze. The proxy itself does not call it at start-up;
verification is a property of the evaluation and of `tools.run_stack --check`, not of a
request.

*Complexity.* Linear in the size of the artefacts hashed (a small JSON model, two small
configuration files and the schema layout); independent of any traffic.

### Algorithm 13 — Bite-rate calibration

The two numbers β_attack and β_benign of each bait are measured, not assumed.
`tools/calibrate_baits.py` runs a dedicated `calibrate` round, with attackers of
curiosity 0.3, 0.5, 0.7 and 0.9 and with benign sessions, through the proxy, and
counts for each bait the sessions it was shown to and the sessions that bit.

```
ALGORITHM estimate(bait)
 1  (a_shown, a_bit) ← attack sessions shown / that bit
 2  (b_shown, b_bit) ← benign sessions shown / that bit
 3  floor ← estimation.beta_benign_floor                       # 0.0005
 4  β_attack ← max( (a_bit + 0.5) / (a_shown + 1), 2 · floor )  # Jeffreys; floor if none shown
 5  β_benign ← max( (b_bit + 0.5) / (b_shown + 1), floor )
 6  IF β_benign ≥ β_attack THEN β_benign ← min(β_benign, β_attack / 2)
 7  IF a_shown < min_calibration_sessions (30) THEN flag "thin sample: prior kept"
 8  RETURN (β_attack, β_benign)
```

The estimator is the posterior mean under a Beta(½, ½) prior, the Jeffreys prior, which
never returns zero or one however few sessions bit and so cannot produce an infinite
likelihood ratio from a zero count (line 4). Line 6 is a guard against a bait that
looks as likely to be taken by a benign client as by an attacker: the policy rejects
such an effect, so the estimate is forced to respect the ordering that makes a bait an
instrument at all. Applying the rule to the counts of `config/bait_calibration_report.json`
gives, for `B-IDOR-2`, 138 bites in 183 attack sessions and none in 74 benign ones:
β_attack = 138.5 / 184 = 0.7527 and β_benign = 0.5 / 75 = 0.0067, so Λ⁺ = 112.3, the
figure used in the worked example of this section. For `B-SQL-1`, 102 bites in 181 and
none in 61 give 0.5632 and 0.0081. `B-SQL-2` was shown to no attack session during
calibration, falls under line 7 and keeps its prior values, which is why its entry is
marked as a prior in the report. `B-AUTH-2`, withdrawn, is the other bait for which this
procedure had nothing to measure, as Phase 4 records.

*Complexity.* O(B) arithmetic once the counts exist; the cost is in generating the
calibration traffic, which is offline.

### Algorithm 14 — Pre-divert replay

A diverted session must not notice the change of world. Its requests for a page that it
has already seen are therefore answered from a copy of what the target served, not by
the decoy, which could not be relied on to reproduce every byte.

```
ALGORITHM remember_target_view(req, resp, sess)   # proxy._remember_target_view
 1  IF req.method ≠ GET OR resp came from the decoy OR was a fallback THEN RETURN
 2  key ← "GET " ‖ path ‖ "?" ‖ query
 3  IF key ∈ sess.observed_target THEN RETURN      # the first view of a path wins
 4  IF resp.status = 200 AND content-type is HTML or JSON
 5     OR resp.status = 404 AND path matches ^/(api/)?(profile|records)/\d+ THEN
 6      IF |sess.observed_target| < 500 AND |resp.body| ≤ 262,144 THEN
 7          sess.observed_target[key] ← (status, content-type, body)
 8  e ← extract_entity(path, content-type, body)    # profile or record page, HTML or JSON
 9  IF e ≠ none THEN sess.observed_entities[e.namespace][e.id] ← e.fields

ALGORITHM replay(req, sess)                       # in Proxy.handle, before the forward
 1  IF sess.diverted AND decoy_enabled AND req.method = GET
 2     AND replay_pre_divert_views AND key(req) ∈ sess.observed_target THEN
 3      RETURN the cached (status, content-type, body)     # logged without a decision
```

Two kinds of pre-divert knowledge are therefore kept. *Whole pages* are replayed
byte for byte when the same URL is requested again, which covers the most common
cross-boundary check, re-reading a page after a few intervening requests. *Entity
facts*, the fields of a profile or a record, are carried to the decoy so that a page the
decoy generates for a related entity can agree with what the attacker has already seen
(Algorithm 15). The 404 case is included because the target's own answer for an id beyond
its rows is part of what the attacker has learned about the id space. POST requests are never
replayed: a write that follows a divert must reach the decoy, where it is recorded.

*Complexity.* O(1) per lookup; memory bounded by 500 entries per session of at most
262,144 bytes each.

### Algorithm 15 — Observed-fact overlay

```
ALGORITHM forward_to_decoy(req, sess)             # proxy side
 1  headers ← the client's headers minus hop-by-hop
 2  IF sess.authenticated THEN headers["X-ADF-Authenticated"] ← "1"
 3  headers["x-adf-observed"] ← base64( JSON( sess.observed_entities ) )

ALGORITHM entity_page(namespace, id)              # decoy side
 1  fact   ← notebook.get_or_generate(namespace, id, generator)    # Algorithm 7
 2  overlay← decode(header "x-adf-observed")       # {} on any malformed input
 3  RETURN apply_overlay(namespace, fact, overlay[namespace][id])  # observed fields win
```

The overlay answers a specific weakness. The decoy's fact for a record is generated
deterministically, so it is internally consistent, but it was not the record the
attacker was shown on the real site before the divert; an attacker who reads
`/records/12` on the target and `/records/12` again after the divert would see two
different owners. Because the proxy remembers the fields it saw (Algorithm 14) and the
decoy merges them over its own fabrication, the decoy's record 12 carries the same title,
owner and amount that the target's did. Facts the attacker never saw remain the decoy's
own and are fixed on first use by Algorithm 7. The authenticated header does a similar
job for the session itself: a visitor who had signed in on the real site would find the
decoy demanding a login if the decoy did not honour that signal. The design cost, noted
in Section 3.8.12, is that the decoy trusts both headers.

*Complexity.* O(|observed fields|) per page for the merge; the header is bounded by the
session's observed entities.

### Algorithm 16 — Derivation of the action bands

The two band edges, the belief at which BAIT becomes cheaper than PASS and the belief at
which DIVERT becomes cheaper than BAIT, are never typed in. They are computed from the
cost table and the calibrated library, and the dashboard and `python -m adf.policy`
print them.

```
ALGORITHM derive_bands(cost_table, effects, resolution = 20000)
 1  prev ← action_at(0) ; edges ← {}
 2  FOR i ← 1 TO resolution DO
 3      p ← i / resolution
 4      a ← choose_action(p, cost_table, effects, exposures = {}).action
 5      IF a ≠ prev THEN edges[prev→a] ← p ; prev ← a
 6  RETURN edges

ALGORITHM cost_only_boundary(cost_table)          # no probe: pass versus divert
 1  bisect on p in [0, 1] for  E_pass(p) = E_divert(p)    # 60 steps; 200 / 245 = 0.8163
```

With the frozen cost table and the calibrated library the sweep gives a PASS-to-BAIT edge
of 0.06465 and a BAIT-to-DIVERT edge of 0.8793; the cost-only boundary, the belief at
which diverting beats passing when no probe is available, is 200/245 = 0.8163. The
probe thus moves the divert edge *up*, from 0.8163 to 0.8793, and inserts a middle band
in which the system buys information instead of acting. That the edge is a consequence of
the costs and the calibrated β rather than a tuned constant is the claim that the
`b5_fixed` ablation tests: it uses `choose_action_fixed`, which shares the candidate
selection and the survival discount exactly but takes the action from hand-set edges, and
refuses to run when no edges are supplied.

*Complexity.* O(resolution × B): 20,000 evaluations of a closed-form rule, run once
and never on the request path.

### Worked example: one session end to end

| Req | Path | Features (abridged) | p before | Action | Event | p after |
|---:|---|---|---:|---|---|---:|
| 1 | `GET /` | browser headers, assets fetched | 0.020 | PASS | — | 0.020 |
| 2 | `GET /search?q=widget` | clean parameter | 0.031 | PASS | — | 0.031 |
| 3 | `GET /search?q=widget'` | special char ratio ↑, 500 seen | 0.163 | **BAIT** | `B-SQL-1` injected | 0.163 |
| 4 | `GET /records/1041` | id access | 0.163 | BAIT | already pending | 0.163 |
| 5 | `GET /records/1042` | sequential id | 0.476 | BAIT | `B-IDOR-2` injected | 0.476 |
| 6 | `GET /records/1043?internal_view=1` | **carries planted parameter** | 0.476 | DIVERT (from next request) | **BITE**, Λ⁺ = 112.3 | **0.990** |
| 7 | `GET /records/1044` | — | 0.990 | DIVERT | routed to decoy | 0.990 |

At request 6 the belief moves from 0.476 to 0.990 in a single step, because
log(112.3) = 4.72 is added to the log-odds. The probe did not detect the attack; it
*created the evidence* that let the passive meter's belief cross the divert edge. The
divert decided on request 6 is served from the decoy only from request 7 (Section 3.9,
Algorithm 1); the example is illustrative and its probabilities are not measured values.
This is the mechanism the entire report is about.

### What the algorithms cost

The framework runs on every request, so it is worth saying where the work actually
sits rather than leaving a reader to assume.

Algorithms 4, 5a, 6, 7 and 8 are constant work. The priced decision of Algorithm 4
evaluates three straight lines. The information term of Algorithm 5a is closed form,
so it is computed once per deployable bait and the shipped library holds five. The
holdout draw of Algorithm 6 is a deterministic hash of the session identifier. A
notebook lookup in Algorithm 7 is a single key read. Appending to the chain in
Algorithm 8 hashes one record. None of these grows with anything.

Algorithm 2 is the exception, and it is the honest place to look. Most of the
eighteen features read counters and sets that the session record maintains
incrementally, so they cost nothing extra per request. One does not. The
timing-regularity feature recomputes the gaps across every inter-arrival the session
has produced so far, which makes feature extraction linear in the length of the
session up to that point, and a session of *n* requests therefore costs *O(n²)* over
its lifetime instead of *O(n)*.

On this corpus that is invisible. Sessions average about twenty-three requests, so
the list being walked is a few dozen floating-point values. It would stop being
invisible against a client that holds one session open across thousands of requests,
and the remedy is the ordinary one of keeping a running sum and count instead of the
list itself. It is recorded here because a chapter that states its algorithms in full
should also state where they stop being cheap.

#### Summary of the algorithms and their cost

Table 51 gathers the sixteen algorithms with the module that implements each, whether it
runs on the request path, and its cost. Rows that are not on the request path run offline, once, or only in the evaluation.

**Table 51: The algorithms of this chapter**

| Algorithm | Implemented in | On request path | Cost |
|---|---|---|---|
| 1 Request handling | `adf/proxy/proxy.py` | Yes | O(1) plus the stages below |
| 2 Feature extraction | `adf/features/extractor.py` | Yes | O(n) per request, O(n²) per session |
| 3 Bite detection | `adf/bait/engine.py` | Yes | O(B) own, O(T) cross-session |
| 4 Priced decision | `adf/policy/engine.py`, `voi.py` | Yes | O(B) |
| 5a Value of information | `adf/policy/voi.py` | Yes | O(1) per bait |
| 5b Bait injection | `adf/bait/engine.py`, `channels.py` | Yes | O(body length) |
| 6 Holdout | `adf/policy/engine.py` | Yes | O(1) |
| 7 Decoy fact resolution | `adf/decoy/notebook.py` | Decoy only | O(1) per fact |
| 8 Log append | `adf/logstore.py` | Yes | O(record size) |
| 9 Session identity | `adf/proxy/session.py` | Yes | O(1) |
| 10 Invisibility gate | `adf/bait/gate.py` | No (offline) | O(corpus) |
| 11 Bait selection | `adf/proxy/proxy.py`, `engine.py` | Yes | O(B) |
| 12 Freeze verification | `adf/freeze.py` | No (evaluation) | O(artefact size) |
| 13 Bite-rate calibration | `tools/calibrate_baits.py` | No (offline) | O(B) after counting |
| 14 Pre-divert replay | `adf/proxy/proxy.py` | Yes, diverted only | O(1) |
| 15 Observed-fact overlay | `adf/decoy/observed.py` | Decoy only | O(fields) |
| 16 Band derivation | `adf/policy/voi.py` | No (reporting) | O(20,000 × B) |

Reading the table as a whole, the request path contains no step whose cost depends on
the size of the traffic seen so far except two: the timing feature of Algorithm 2 and the
cross-session scan of Algorithm 3. Both are named in Section 3.8.13 as the places that would
need attention under a heavier load, and neither is on the critical path of the reported
evaluation, in which a session lasts about twenty-three requests.

## 3.10 Flowcharts

### 3.10.1 Sequence Diagram (Step-by-Step Execution)

![Sequence diagram (step-by-step execution)](../figures/diagrams/fig13-sequence-diagram.png)

**Figure 28: Sequence diagram (step-by-step execution)** The proxy forwards to the
target (or, if an earlier request set the divert flag, to the decoy) before it scores
the request, so the action decided at step 14 takes effect from the next request. Step 9
adds the bite log-odds only when a bite is found: no update is applied for an unbitten
bait. The code-order view is Figure 34.

### 3.10.2 DFD Level 0 (Context Diagram)

![DFD Level 0 (context diagram)](../figures/diagrams/fig14-dfd-level-0.png)

**Figure 29: DFD Level 0 (context diagram)** From outside, the framework is a
transparent reverse proxy. The legitimate user and the attacker send the same kind of
request and receive responses that differ only in bytes neither a browser nor a human
ever renders.

### 3.10.3 DFD Level 1 (Detailed System Flow)

![DFD Level 1 (detailed system flow)](../figures/diagrams/fig15-dfd-level-1.png)

**Figure 30: DFD Level 1 (detailed system flow)** Process 8 closes the loop:
evidence created by a probe on an earlier request re-enters belief estimation on a
later one, as the likelihood ratio Λ⁺ of a bite. No flow carries a ratio for a bait
that was not bitten; an unbitten exposure only increases the count that drives the
survival discount.

### 3.10.4 Use Case Diagram

![Use case diagram](../figures/diagrams/fig16-use-case-diagram.png)

**Figure 31: Use case diagram** Only the attacker reaches "act on a planted token":
not because the framework prevents the legitimate user from doing so, but because the
token appears nowhere a browser renders. This was measured: among the benign sessions
that were shown a probe (7,098 of them), **zero** acted on one.

### 3.10.5 Class Diagram

![Class diagram](../figures/diagrams/fig17-class-diagram.png)

**Figure 32: Class diagram** The `Certificate` association on `Bait` is a hard
requirement rather than a convenience: a `Bait` without a passing `Certificate` cannot
be served, and the check happens at run time rather than at load time.

### 3.10.6 Session State Machine

![Session state machine](../figures/diagrams/fig18-session-state-machine.png)

**Figure 33: Session state machine** `Contained` is absorbing: once a session is
diverted it stays diverted for its lifetime, so an attacker cannot oscillate back into
the real application by behaving well for a few requests.

### 3.10.7 Activity Diagram of Request Handling

The sequence diagram of Figure 28 and the system flow of Figure 18 present the
framework's logic in the order in which its components are *explained*. Figure 34 is the
same behaviour in the order in which it *executes*, taken from `Proxy.handle` and
`_score_and_decide`. The two differ in one respect that is easy to miss and that the
evaluation depends on: the request is forwarded before any scoring happens, so a divert
decided on one request is felt from the next.

![Activity diagram of request handling in code order: resolve the session, choose the upstream from the divert flag set by earlier requests, replay a cached view if diverted, apply the circuit breaker, forward, then score, set the divert flag, inject a bait, remember the view and append the record.](../figures/diagrams/ch3d-activity-request.png)

**Figure 34: Activity diagram of request handling** Decision diamonds are the points at
which the path forks; the shaded boxes on the right are the exceptional branches. The
two `TRY` boxes are the fail-open boundaries of Section 3.8.11.

Three observations can be read from the diagram. The route is chosen from state set by
earlier requests, before the current request has been looked at. Every branch that
leaves the main column either returns early (the replay of a cached view) or rejoins it
(the circuit breaker, the bait injection), so there is one place where the record is
appended, which is what makes the log complete. And no branch withholds the response:
the only responses the client does not receive from the target or the decoy are the
cached replay of a page that the target itself once served, and the 502 for an upstream
that is not there.

### 3.10.8 Sequence: Probe, Bite and Belief Update

Figure 35 follows one attacker through the mechanism of the report: a request that
raises the belief into the bait band, a probe planted in the response, and a later
request that carries the probe's token and moves the belief across the divert edge.

![Sequence diagram of a probe, a bite and the belief update: the proxy forwards the request, scores it, the policy chooses a bait, the bait engine injects a token, a later request carries the token, the bait engine reports a bite, the proxy adds the log-odds, the policy diverts and the log records the decision.](../figures/diagrams/ch3d-seq-bite-update.png)

**Figure 35: Sequence diagram of a probe, a bite and the belief update** The belief is
never stored; it is recomputed at step 20 from the meter's malice score and the bite
log-odds accumulated by step 17.

The sequence has two halves. In the first, steps 1 to 11, a request whose features make
the meter suspicious is answered by the target, the policy finds that a bait is worth
more than it costs, and the bait engine adds the token to the outgoing body. Step 10
shows the only consequence of an *unbitten* bait: the exposure count rises. In the second
half, from step 12, the client acts on the token. The bait engine matches it
(step 15), the proxy adds ln Λ⁺ to the session's bite log-odds (step 17), and the
effective malice is the sigmoid of the meter's logit plus those log-odds (step 20), so
that the same features that were not enough to divert before now are. The divert flag
is set at step 23, after the current response has already been returned to the client by
the target, and it is the *next* request that goes to the decoy (Figure 36).

### 3.10.9 Sequence: Divert, Replay and the Decoy

Figure 36 shows what the client experiences once the flag is set. It is the sequence
that the consistency guarantee has to survive, because it crosses the boundary between
two worlds.

![Sequence diagram of a diverted session: a page seen before the divert is cached by the proxy; after the divert a request for the same URL is replayed from the cache; a request for an unseen record goes to the decoy with the two internal headers, the decoy reads the Fact Notebook and overlays the observed facts; every POST goes to the decoy.](../figures/diagrams/ch3d-seq-divert-replay.png)

**Figure 36: Sequence diagram of divert, replay and the decoy** Steps 8 to 10 involve
no upstream call at all; steps 11 to 17 involve the decoy and the Fact Notebook.

Three kinds of request exist after a divert, and each is handled differently. A GET for a
page the session saw before (step 8) is served from the proxy's cache and never touches
the decoy, so the page is byte-identical to the one the attacker saw. A GET for anything
else (step 11) goes to the decoy with the two internal headers; the decoy resolves the
fact through the notebook, so that asking again returns the same answer, and overlays the
fields the attacker was shown on the real site. A POST (step 18) always goes to the
decoy, so that a write made after the divert is made against the fake world.

### 3.10.10 Sequence: Start-up and Freeze Verification

Figure 37 shows the supported way to bring the system up and the two points at which
the freeze manifest is consulted.

![Sequence diagram of start-up: the operator runs the check, which recomputes six hashes and compares them with the manifest; run_stack seeds the database, starts the target and the decoy, polls their health endpoints, starts the proxy, which loads the meter and the policy; evaluators call require_frozen before reporting.](../figures/diagrams/ch3d-seq-startup-freeze.png)

**Figure 37: Sequence diagram of start-up and freeze verification** The proxy does not
verify the manifest when it starts; the check is a separate command and a precondition
of every evaluation.

The order of start-up is chosen so that the proxy is the last process to listen: the
target is seeded and started, the decoy is started, both are polled until their health
endpoint answers (up to 60 attempts 0.3 s apart), and only then is the proxy started and
polled in turn. If the meter file is missing or scoring is disabled by the selected mode,
the proxy's start-up code skips loading the model and the proxy runs forward-only, which
is also how the `b0_no_defence` arm is realised.

## 3.11 Implementation Plan

Implementation proceeded in eight phases. Each had a written exit condition that was
verified before the next began.

**Table 52: Development phases and their exit conditions**

| Phase | Objective | Exit condition | Verified by |
|---|---|---|---|
| 0 | Foundation | Cost table written, hashed, committed; label schema fixed; logging skeleton | Hash recorded in changelog; schema tests |
| 1 | Target app + benign corpus | Six corpus checks pass; hard negatives present | `generate_corpus` verification |
| 2 | Attack round 1 | 2 × 2 automation/malice coverage; label join verified non-empty | Provenance-id join coverage test |
| 3 | Detection engine (B2) | End-to-end on identical traffic; zero benign diversions among automated clients | Multi-seed smoke run |
| 4 | Bait library, **gate first** | Gate exists before any bait; every bait certified; bite rates calibrated | Certificate file; calibration report |
| 5 | Decoy + notebook + fuzzer | 0 % contradiction over 286 probes; full target/decoy parity | Consistency fuzzer; 19 parity tests |
| 6 | Integration, fail-open, freeze | Per-component fail-open verified; manifest frozen and verified | Fault-injection tests; freeze verify |
| 7 | Round 2, baselines, ablations | 99-seed evaluation; protocol pre-registered; ablations reported | Statistical report; figure digests |

![Phase pipeline: eight phases in sequence, each followed by the gate that must pass before the next phase starts.](../figures/diagrams/ch3d-phase-gates.png)

**Figure 38: Phase pipeline and its gates** A phase began only after the gate of the
previous one had passed; the gates are the exit conditions of Table 52.

**Table 53: Principal source files by phase**

| Phase | Principal artefacts | Tests that gate it (count) |
|---|---|---|
| 0 | `adf/config.py`, `adf/schema.py`, `adf/logstore.py`, `config/costs.yaml` | frozen artefacts (13), log store (11) |
| 1 | `target_app/`, benign generators, `adf/dataset.py` | target app (16), generators (8), dataset (9) |
| 2 | `tools/attack_traffic.py` | attack traffic (11) |
| 3 | `adf/features/`, `adf/meter/`, `adf/policy/`, `adf/proxy/` | features (52), meter (9), policy (26), proxy (13), rules (13) |
| 4 | `adf/bait/`, certification and calibration tools | gate (13), engine (10), routing (5), calibration (8) |
| 5 | `decoy_app/`, `adf/decoy/` | decoy (19), notebook (11), parity (19), LLM decoy (4) |
| 6 | `adf/freeze.py`, `tools/run_stack.py` | fail-open (6), freeze (6) |
| 7 | round-2 generator, sharded harness, statistics | round 2 (23), sensitivity (12), fixed arm (15), LLM agent (20) |

Each phase section below ends with a paragraph of the same four parts: the tasks, the
artefacts they produced, the tests that gated the phase and the evidence that closed
it. The test counts are those of the final suite of 371 tests in 26 files, counted by
file; a few files, for example the dashboard tests (19), are not tied to a single phase and
are not listed.

### Phase 0 — Foundation

**Objective.** Fix everything that must not move later.

**Detail.** The cost matrix of Table 27 was written, given a SHA-256 digest over its
matrix and fusion blocks, and committed with a dated changelog entry. The loader
verifies this digest on **every load** and raises `FrozenConfigError` on mismatch, so
a moved cost table stops every component that makes a decision. The record schema was
fixed at this point too, because retrofitting a schema after data collection is the
classic way to lose a corpus.

**Output.** A hashed cost table, a versioned record schema, and an append-only log
store with hash chaining.

**Tasks, artefacts, gates and evidence.** The tasks were the cost table with its digest,
the record schema, the log store and the configuration loader. The artefacts are
`config/costs.yaml`, `config/costs.CHANGELOG.md`, `adf/config.py`, `adf/schema.py`
(schema version 3, 68 leaf fields) and `adf/logstore.py`. The gating tests are
`tests/test_frozen_artefacts.py` (13 cases: schema fingerprint, cost-table hash current
and tampering rejected, exactly three actions) and `tests/test_logstore.py` (11: edit and
deletion detected, chain continues after a reopen). The exit evidence is the dated
change-log entry, 2026-08-13, recording the digest of the table before any traffic existed.

### Phase 1 — Target application and benign corpus

**Objective.** Build something worth defending and traffic worth defending it against.

**Detail.** The target is a FastAPI records application with deliberate weaknesses: an
SQL-injectable search, object-reference endpoints without ownership checks, and a
login flow that leaks account existence. The benign generator produces **80 sessions
per draw**: three-quarters simulated humans and one quarter automated-but-harmless
clients.

The composition of the benign set is the single most consequential decision in the
whole evaluation, because a safety metric measures only what its inputs contain. The
human quarter deliberately includes **hard negatives**, honest users who behave in
ways an attacker also behaves:

- a staff member searching for a colleague named *O'Connell* (apostrophe in a query);
- a user who has forgotten their password (repeated failed logins);
- a user who mistypes URLs (elevated 404 rate).

The automated quarter contains an uptime monitor, a search-engine crawler, and a
nightly reporting integration that walks record identifiers in ascending order. That
last client is not decoration: it produced the most useful finding in the project, and
it is the reason the benign numbers in Chapter 4 mean anything.

![How the labelled corpus is built and why the label-to-request join is verified rather than assumed.](../figures/corpus-pipeline.svg)

**Figure 39: Corpus construction and label-join verification** The refusal at the
coverage check exists because an early version of this project produced a corpus whose
label join matched **zero** requests, and nothing downstream noticed.

**Output.** A labelled, verified benign corpus with hard negatives.

**Tasks, artefacts, gates and evidence.** The tasks were the target application, the
database seed, two benign generators, the corpus verification report and the label join.
The artefacts are `target_app/` (the application, its templates and `seed.py`),
`tools/benign_traffic.py`, `tools/benign_agents.py`, `tools/generate_corpus.py`,
`tools/corpus_report.py` and `adf/dataset.py`. The gating tests are
`tests/test_target_app.py` (16 cases, asserting that the weaknesses are present),
`tests/test_traffic_generators.py` (8) and `tests/test_dataset.py` (9, covering the
refusal of a barely joined or tampered corpus). The exit evidence is the corpus report
for the generated corpus and the coverage figure of the join.

### Phase 2 — Attack round 1 (training corpus)

**Objective.** Produce hostile traffic with reliable labels, covering all four
quadrants of Figure 6.

**Detail.** Generators for SQL injection, object-reference walking and credential
attacks, deliberately spanning the automation/malice grid so that the meter cannot
learn "automated ⇒ hostile". Every session carries a provenance identifier that joins
to its ground-truth label, and the join coverage is asserted before the corpus is
emitted.

**Output.** Round-1 corpus, used **only** for training the meter. It is never used for
any reported result.

**Tasks, artefacts, gates and evidence.** The tasks were the attack generators for the
four quadrants, the provenance marker and the refusal to run against the evaluation
round. The artefacts are `tools/attack_traffic.py` (523 lines, twelve scenario types)
and its label file `data/labels/attack_labels.jsonl`. The gating tests are
`tests/test_attack_traffic.py` (11 cases: each attack really works against the target,
labels are correct, `--round eval` is refused) and the join tests of
`tests/test_dataset.py`. The exit evidence is that every attack category is present in
both the scripted and the human-like form and that the join covers the corpus.

### Phase 3 — Detection engine (baseline B2)

**Objective.** A working passive detector, which is both a component and a baseline.

**Detail.** Two logistic heads trained on round 1 with scikit-learn; explicit fusion
weights; the cost policy in two-action mode; the reverse proxy wired end to end. This
phase also established fail-open: the proxy serves normally if any scoring component
raises.

**Output.** Baseline **B2**, and the foundation on which B4 is built.

**Tasks, artefacts, gates and evidence.** The tasks were the feature extractor, the
trainer, the dual meter, the fusion and the three-way policy, the reverse proxy and the
rule baseline B1. The artefacts are `adf/features/`, `adf/meter/`, `adf/policy/`,
`adf/proxy/`, `tools/train_meter.py` and the trained `data/models/meter.json`. The gating
tests are `tests/test_features.py` (52 cases, including 15 benign phrases that must not
be flagged as SQL and 15 payloads that must), `tests/test_meter.py` (9),
`tests/test_policy.py` (26), `tests/test_proxy.py` (13) and `tests/test_rules.py` (13).
The exit evidence is an end-to-end run on identical traffic with no benign automated
client diverted.

### Phase 4 — Bait library, invisibility gate first

**Objective.** A calibrated bait library in which every bait is provably invisible.

**Detail.** The ordering is the requirement. The gate (Figure 14) was implemented
first, against a corpus of 116 real responses. Baits were then written and submitted
to it; a bait that failed any check was revised or discarded rather than accepted with
a caveat.

The **calibration round** then measured β_attack and β_benign for each bait by
deploying it against both hostile and benign traffic and counting bites, using the
Jeffreys estimator of Section 3.3.3. The freeze step refuses an uncalibrated library, and so does a policy
constructed with `require_calibration=True`, so this step cannot be skipped before a
result is reported.

During this phase `B-AUTH-2` was withdrawn, because the target has no JSON
authentication response and the bait was therefore shown to zero sessions while
carrying a fabricated β_attack of 0.45.

**Output.** Five deployed baits with measured effectiveness and passing certificates.

**Tasks, artefacts, gates and evidence.** The tasks were the gate, the catalogue, the
channels, the bait engine, the certification run and the calibration round. The
artefacts are `adf/bait/` (`baits.py`, `channels.py`, `engine.py`, `gate.py`),
`tools/certify_baits.py`, `tools/calibrate_baits.py`, `config/bait_library.yaml`,
`config/bait_certificates.json` and `config/bait_calibration_report.json`. The gating
tests are `tests/test_invisibility_gate.py` (13), `tests/test_bait_engine.py` (10),
`tests/test_bait_routing.py` (5) and `tests/test_calibration.py` (8). The exit evidence
is the certificate file (six certificates, 116 responses tested for each) and the
calibration report with the counts behind every β.

### Phase 5 — Decoy, Fact Notebook and consistency fuzzer

**Objective.** A fake world that cannot contradict itself, and evidence that it does
not.

**Detail.** The decoy is a second FastAPI application whose route surface is asserted
identical to the target's in both directions. The Fact Notebook is a SQLite store in which
a generated fact is fixed on first use. The **consistency fuzzer** is an adversarial prober that asks the same question
in different ways, revisits entities after intervening requests, and cross-references
answers across endpoints, seven probe types in total, several hundred probes per run.

A planted credential is placed in the decoy's `service.ini`, and a test asserts it is
absent from the real one, in both directions.

**Output.** A parity-matched decoy with a measured contradiction rate.

**Tasks, artefacts, gates and evidence.** The tasks were the decoy application, the
Fact Notebook, the offline world builder, the planted credential, the observed-fact
overlay and the fuzzer. The artefacts are `decoy_app/main.py`, `adf/decoy/`,
`tools/build_decoy_world.py` and the notebook `data/decoy/notebook.sqlite3` holding 106
offline facts. The gating tests are `tests/test_decoy.py` (19), `tests/test_fact_notebook.py`
(11), `tests/test_indistinguishability.py` (19, route-surface and response parity in both
directions) and `tests/test_llm_decoy.py` (4). The exit evidence is the fuzzer's report:
286 probes with no contradiction against the notebook, and a 100 % contradiction rate
when the notebook is disabled.

### Phase 6 — Integration, fail-open verification and model freeze

**Objective.** One system, verified to degrade safely, with every artefact hashed.

**Detail.** Six fault-injection tests (`tests/test_fail_open.py`) break, in turn, the feature
extractor, the meter, the policy, bite detection and bait injection, and take the
decoy down for a diverted session, and assert that the request is still served (for the
decoy case, by the target rather than with a 502). The freeze manifest is then written over the
meter, cost table, feature list, schema, bait library and certificates. Freezing
refuses if the bait library is uncalibrated.

**Output.** A frozen, hash-verified model.

**Tasks, artefacts, gates and evidence.** The tasks were the single-command start-up,
the fault-injection tests, the freeze and the verification. The artefacts are
`tools/run_stack.py`, `adf/freeze.py`, `tools/freeze_model.py` and
`config/model_freeze.json`, written on 2026-08-16 with the six hashes of Algorithm 12.
The gating tests are `tests/test_fail_open.py` (6) and `tests/test_freeze.py` (6), plus
the cost-table and schema checks of `tests/test_frozen_artefacts.py` (13). The exit
evidence is the output of `python -m tools.run_stack --check`, which reports the frozen
model as consistent, and the refusal of the freeze step on an uncalibrated library.

### Phase 7 — Attack round 2, baselines, ablations

**Objective.** Evaluate honestly against traffic the detector has never seen.

**Detail.** A second attack corpus, written after the detector was built and
deliberately unlike round 1, with **120 attack sessions per draw** across five
subcategories. Each arm runs over **99 independent seeded draws** against the one
frozen model. Within a seed, every arm sees byte-identical traffic.

![Evaluation harness and arm isolation](../figures/diagrams/fig20-evaluation-harness.png)

**Figure 40: Evaluation harness and arm isolation** Because a draw is serial, the
seed range is split across processes with disjoint seeds and separate ports, logs and
databases; the merge refuses to combine overlapping ranges so that a mistake in the
split fails loudly rather than double-counting sessions into every pooled proportion.

**Output.** The results of Chapter 4.

**Tasks, artefacts, gates and evidence.** The tasks were the held-out attack generator,
the sharded multi-seed harness, the statistics report, the ablation arms and the number
check. The artefacts are `tools/attack_traffic_round2.py`, `tools/multiseed_eval.py`,
`tools/sharded_eval.py`, `tools/stats_report.py`, `tools/check_doc_numbers.py` and the
dump `data/eval/curious_v2/sessions.jsonl` of 59,400 sessions. The gating tests are
`tests/test_round2_curiosity.py` (23), `tests/test_stats_sensitivity.py` (12),
`tests/test_fixed_threshold_arm.py` (15) and `tests/test_llm_agent_attacker.py` (20). The
exit evidence is that the freeze check passes before any number is produced, that the numbers
written in the documentation are checked against the dump by `check_doc_numbers`, and that
the full suite of 371 tests passes.
