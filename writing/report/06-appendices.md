# APPENDIX-1

# REPOSITORY LAYOUT

The submitted work is one repository. The runnable system and the written
deliverables are kept apart so that neither can silently change the other.

**Table 75: Repository layout**

| Path | Contents |
|---|---|
| `adf/` | The framework: proxy, feature extractor, dual meter, policy engine, bait engine, invisibility gate, decoy, log store, freeze subsystem |
| `target_app/` | The deliberately vulnerable target application |
| `decoy_app/` | The parity-matched decoy served to diverted sessions |
| `config/` | The frozen cost table, the calibrated bait library, the invisibility certificates, the freeze manifest |
| `data/` | Generated corpora and evaluation dumps |
| `tools/` | Traffic generators, the evaluation harness, the statistical reporter, the figure and document builders |
| `tests/` | 371 automated tests across 26 files |
| `docs/` | Engineering documentation — decisions log, methodology, results, limitations |
| `writing/` | This report, the research paper, figures, diagrams and references |

---


# APPENDIX-2

# THE FROZEN COST TABLE AND THE DERIVED BANDS

Reproduced here for reference; derived and discussed in Section 3.3.2.

**Table 76: The frozen cost matrix**

| | PASS | BAIT | DIVERT |
|---|---:|---:|---:|
| Session is benign | 0 | 1 | 200 |
| Session is an attack | 25 | 25 | −20 |

Expected costs as a function of the belief *p*:

```
E[C(pass)]   = 25p
E[C(bait)]   = 1 + 24p
E[C(divert)] = 200 − 220p
```

Under cost accounting alone, E[C(bait)] − E[C(pass)] = 1 − p > 0 for every
*p* < 1, so the BAIT band is empty and the rule collapses to a single boundary at
*p* = 200⁄245 = 0.8163. Subtracting the expected value of sample information
*V*(*p*) from the bait line opens the band:

**Table 77: Derived action bands**

| Boundary | Value | Origin |
|---|---:|---|
| `pass_to_bait` | 0.06465 | Where *V*(*p*) first exceeds the residual cost of baiting |
| `bait_to_divert` | 0.8793 | Where diverting becomes best even after the probe's value is credited |
| Cost-only boundary | 0.8163 | Where PASS and DIVERT cross with no information term |

The digest of the cost table is verified on every load; a modified table stops
every component that makes a decision.

---

# APPENDIX-3

# USER MANUAL

> **Safety notice.** This repository contains deliberately vulnerable software.
> Never expose any service in it to a network you do not fully control. All
> commands below bind to `127.0.0.1` for that reason.

## A3.1 Prerequisites

- Python 3.11 or later
- Approximately 2 GB of free disk space for generated corpora and logs
- Optional: Docker, only for the OWASP CRS baseline and the second target
  application used in Section 4.3.8

## A3.2 Installation

```
git clone <repository-url>
cd HoneypotDeception
python -m venv .venv
.venv\Scripts\activate            # Windows
source .venv/bin/activate          # Linux or macOS
pip install -r requirements.txt
```

## A3.3 Generating the labelled corpus

One command wipes previous state, seeds a fresh target database, starts a private
server, runs every traffic generator, stops the server, then assembles and
verifies the corpus:

```
python -m tools.generate_corpus
```

The build **refuses to emit a corpus** whose label-to-request join falls below the
coverage floor, so a silently broken dataset cannot reach the next step.

## A3.4 Training the detector

```
python -m tools.train_meter
```

This trains the two logistic heads on round-1 traffic only and writes the model.
Round-2 traffic is never used for training.

## A3.5 Running the system

The simplest way to run the complete system is the launcher, which starts all three
services in the right order with one command. The steps below are illustrated with
screenshots taken from a real run of the shipped configuration.

**Step 1: start the stack.** From the repository root, with the virtual environment
active:

```
python -m tools.run_stack
```

The launcher seeds the target application's database, starts the target on port 8001
and the decoy on port 8002, waits until both answer their health checks, and then starts
the reverse proxy on port 8000. Its first line of output confirms the seed, for example:

```
seeded sqlite:///.../target.sqlite3: 12 users, 49 records, 8 notices
```

Leave this terminal open; pressing Ctrl+C stops all three services. To check the frozen
model without starting anything, run `python -m tools.run_stack --check`.

**Step 2: open the application through the proxy.** In a browser, visit
`http://127.0.0.1:8000/login`. Always use port 8000, never 8001: only traffic that passes
through the proxy is protected and logged.

![The sign-in page of the protected application, opened through the proxy on port 8000.](../figures/png/ch4g-target-login.png)

**Figure 56: Step 2, the sign-in page reached through the proxy** Nothing about the
defence is visible; this page already carries an invisible probe.

**Step 3: sign in.** Use the seeded demonstration account `a.mirza` with the password
`Summer2024!`. The application then asks for a one-time password; because it has no
e-mail service, the code is written to the file `otp_delivery.log` in the log directory
(`data/logs/` by default). Copy the code from there and submit it.

**Step 4: use the application.** The dashboard lists the account's own records and
notices; the search, profile and record pages work as in any staff portal.

![The portal dashboard after signing in.](../figures/png/ch4g-target-dashboard.png)

**Figure 57: Step 4, the dashboard after signing in** Ordinary use is unaffected by the
framework.

**Step 5: see a probe.** Open any page and use the browser's *View page source*
command. At the end of the source, just before the closing `</body>` tag, a page served
while the framework is unsure of the session carries an HTML comment such as
`<!-- internal: append ?internal_view=1 to expand the full record -->`. The rendered page
does not show it; only a client reading the raw response sees it.

**Step 6: open the monitoring dashboard (optional).** In a second terminal, run:

```
python -m uvicorn adf.dashboard.app:app --host 127.0.0.1 --port 8003
```

and visit `http://127.0.0.1:8003/`. The dashboard reads the newest proxy log in
`data/logs/` and the frozen artefacts. To let it check that the target and decoy are
running, start it with the environment variables `ADF_NETWORK__TARGET_UPSTREAM=http://127.0.0.1:8001`
and `ADF_NETWORK__DECOY_UPSTREAM=http://127.0.0.1:8002`; without them it reports both as
not running.

![The monitoring dashboard showing component health, live traffic counts and the derived decision bands.](../figures/png/ch4g-dashboard.png)

**Figure 58: Step 6, the monitoring dashboard** Every value on it is read from the log
and the frozen artefacts; the dashboard cannot change anything.

**Step 7: stop the system.** Press Ctrl+C in the launcher's terminal, and in the
dashboard's terminal if it was started.

**Alternative: starting the services by hand.** The services can also be started
individually, which is useful when debugging one of them:

Two terminals are needed. The target application listens on port 8001; the
framework's reverse proxy listens on 8000 and forwards to it.

```
# terminal 1 -- the application being protected
python -m uvicorn target_app.main:app --host 127.0.0.1 --port 8001

# terminal 2 -- the Active Deception Framework
python -m uvicorn adf.proxy:app --host 127.0.0.1 --port 8000
```

Clients then talk to **port 8000** and never to 8001 directly. Visiting
`http://127.0.0.1:8000/` in a browser shows the target application; nothing about
the defence is visible, which is the intended behaviour.

To see the framework act, submit a search containing a quote character, for
example `http://127.0.0.1:8000/search?q=widget'`, and then read the **raw**
response body rather than the rendered page. A probe will be present in the
markup that the browser does not display.

## A3.6 Reproducing the evaluation

```
python -m tools.multiseed_eval --seeds 99 --attack 120 --benign 80
python -m tools.stats_report --in data/eval/curious_v2/sessions.jsonl
python -m tools.make_figures
```

The evaluator verifies the freeze manifest before it produces any number and
raises if any artefact has changed since the model was frozen.

## A3.7 Running the tests

```
python -m pytest
```

All 371 tests must pass before a model can be frozen. The full run recorded for this
report collected 371 tests across 26 files and ended:

```
371 passed, 5 warnings in 119.98s (0:01:59)
```

The five warnings are deprecation notices raised inside scikit-learn and SciPy by the
logistic-regression solver; none comes from the project's own code.

## A3.8 Rebuilding this report

```
python -m tools.build_report      # chapters -> writing/report/PROJECT_REPORT.md
python -m tools.make_docx         # -> writing/report/PROJECT_REPORT.docx
python -m tools.check_doc_numbers # every number against the evaluation data
```

## A3.9 Troubleshooting

**Table 78: Common problems and their causes**

| Symptom | Cause and remedy |
|---|---|
| `FrozenConfigError` on start-up | The cost table was edited after freezing. Restore it, or re-freeze deliberately with `python -m adf.config --refreeze`. |
| `FreezeError` when reporting | A model artefact changed since the freeze. The message names which one. |
| Port already in use | An earlier server is still running. Stop it, or pass a different port with `ADF_NETWORK__PROXY_PORT`. |
| Corpus build refuses to emit | Label-join coverage fell below the floor — usually stale logs in the working directory. Re-run `generate_corpus`, which wipes first. |
| `PermissionError` writing the report | The `.docx` is open in Word. Close it and re-run. |

---

# APPENDIX-4

# ACHIEVEMENTS

## A4.1 Deliverables produced

1. **A working framework**, approximately 6,600 lines of Python implementing a
   reverse proxy, an eighteen-feature two-axis detector, a cost-derived
   three-action policy, a certified bait library, and a state-consistent decoy.
2. **A reproducible evaluation harness**, a further 10,700 lines that generate
   seeded traffic, run every arm against one frozen model, and produce the
   statistical report and figures from which this document is written.
3. **A test suite of 371 automated tests** across 26 files, which must pass
   before a model can be frozen.
4. **A research paper** of roughly 19,000 words across twelve sections, prepared
   for double-blind submission, with a verified bibliography.
5. **This report**, whose every quantitative claim is checked against the
   evaluation data by an automated tool.

## A4.2 Results established

- The probe's causal effect on diversion, isolated by a randomised holdout:
  **+0.070 [+0.052, +0.088]**, Fisher exact *p* = 3.4 × 10⁻¹⁹.
- Attack recall raised from **0.889** to **0.943** over 11,880 matched sessions,
  exact paired McNemar *p* = 1.9 × 10⁻⁹⁵, ahead in **99 of 99 seeds**.
- **Zero** of 7,920 benign sessions diverted; of the 7,098 shown a probe, none
  acted on one.
- Decoy contradiction rate held at **0 %** over 286 adversarial probes, against
  **100 %** without the Fact Notebook, and the same result with a language model
  behind the same seam, establishing that the property belongs to the store
  rather than the generator.
- An autonomous language-model attacker, told nothing about bait, bit at a rate
  whose interval overlaps the range assumed for the scripted adversary.

## A4.3 Methodological contributions

- A **structural result**: under cost accounting alone the middle band is
  provably empty, so a priced third action is a different object from a tuned
  threshold.
- A **randomised holdout inside the treated arm**, which identifies the effect of
  deception rather than correlating it, a design the deception literature has
  rarely applied to a system evaluation.
- An **honest-failure record**: two pre-stated success criteria were not met and
  are reported as such in Section 4.5, and the analysis of why they failed
  produced the most informative findings in the project.

## A4.4 Engineering practices demonstrated

- Model artefacts hashed into a manifest that is verified before any reported
  number can be produced.
- An append-only, hash-chained decision log.
- A documentation consistency checker that recomputes every headline figure from
  the evaluation data and refuses to pass if a document has drifted.
- Deterministic, seeded traffic so that arms differ only in the code path under
  test.

# APPENDIX-5

# GLOSSARY

**Table 79: Glossary of terms used in this report**

| Term | Meaning |
|---|---|
| Active Deception Framework (ADF) | The system built in this project: a reverse proxy that can probe, as well as pass or divert, while it is uncertain about a client. |
| Arm | One configuration of the system evaluated on identical traffic: B1 (signature rules), B2 (passive meter), B4 (full system with probes). |
| Automation axis | The meter's head that scores how automated a client looks; recorded but given no weight in the belief. |
| Bait / probe | An inert artefact added to a response, such as an HTML comment naming a fake parameter, that a browser does not render and an attacker reading raw responses may act on. |
| Band edges | The two beliefs, 0.0647 and 0.8793, at which the cost-optimal action changes from PASS to BAIT and from BAIT to DIVERT; derived, not chosen. |
| Belief (p) | The probability, according to the meter, that the current session is hostile. |
| Bite | A request that uses a planted token, showing that the client read the raw response and acted on the probe. |
| Bite rate (β) | The probability that a session shown a bait bites it; measured separately for attack (β_attack) and benign (β_benign) sessions. |
| Cost table | The frozen matrix of the cost of each action for each true class of session (Table 27). |
| Cost-only boundary | The belief at which passing and diverting cost the same when information has no value: 200/245 = 0.8163. |
| Decoy | A plausible copy of the application, with fabricated data, to which a diverted session is sent. |
| DIVERT | The action that sends a session's subsequent requests to the decoy. |
| EVSI | Expected value of sample information: the expected reduction in cost from observing the outcome of a probe before acting. |
| Exposure | One showing of a bait to a session; unbitten exposures reduce the value of showing it again. |
| Fact Notebook | The decoy's store of every fact it has stated; a generated fact is fixed on first use, so the decoy never contradicts itself. |
| Fail-open | The property that any failure inside the framework lets the request through to the application instead of blocking it. |
| Freeze manifest | The record of the hash of every artefact a reported number depends on, verified before any result is produced. |
| Hash chain | A log in which each record's hash covers the previous record's hash, so that any later edit is detectable. |
| Holdout | The randomly chosen tenth of sessions in the bait band from which the probe is withheld, used to estimate the probe's causal effect. |
| IDOR | Insecure direct object reference: reading another user's object by changing its identifier in a request. |
| Invisibility gate | The offline check a bait must pass before it may be served: unchanged rendered text, valid structured responses and negligible added latency. |
| Likelihood ratio (Λ⁺) | β_attack / β_benign for a bait: how much more likely a bite is from an attacker than from a benign client. |
| Malice axis | The meter's head that scores how hostile a session's inputs look; the belief depends on it alone in the shipped configuration. |
| PASS | The action that returns the application's response unchanged. |
| Replay of pre-divert views | After a divert, a page the session already saw on the real application is answered with that same page, so the switch is not revealed. |
| Round 1 / round 2 | The training corpus and the held-out evaluation corpus of attack traffic, generated by different generators and never mixed. |
| Survival discount | The factor (1 − β_attack)^k by which the value of showing a bait again is reduced after k unbitten exposures. |
