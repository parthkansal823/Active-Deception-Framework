<!--
  GENERATED FILE -- do not edit directly.

  This document is built from the chapter files in writing/report/ by:

      python -m tools.build_report

  Edit the chapter files, then regenerate. Editing this file directly means the
  next regeneration silently discards the change.

  Before submission see writing/report/README.md: placeholders to fill,
  references to confirm against publisher records, table-of-contents page
  numbers to regenerate, and the draw.io diagrams to export.
-->

# Front Matter

---

## Title Page

**An Active Deception Framework for Web Attack Detection:
Response-Side Probes and State-Consistent Decoys**

A PROJECT REPORT

Submitted by:

23BIS70035 Parth Kansal
23BIS70062 Amrit Singh Nijjar
23BIS70162 Siddhant Mehta

in partial fulfilment for the award of the degree of

**BACHELOR OF ENGINEERING**

IN

COMPUTER SCIENCE ENGINEERING
SPECIALIZATION IN INFORMATION SECURITY (IBM)

Under the Supervision of:
**Ms. Sheetal Laroiya (E15433)**

Department of AIT-CSE

Chandigarh University, Gharuan, Mohali – 140413, Punjab

October 2026

---

## Bonafide Certificate

Certified that this project report **An Active Deception Framework for Web Attack
Detection: Response-Side Probes and State-Consistent Decoys** is the Bonafide work
of **Parth Kansal (23BIS70035), Amrit Singh Nijjar (23BIS70062), Siddhant Mehta
(23BIS70162)** who carried out the project work under my/our supervision.

|  |  |
|---|---|
| **SIGNATURE** | **SIGNATURE** |
| **Dr. Aman Kaushik (E5942)** | **Ms. Sheetal Laroiya (E15433)** |
| **HEAD OF THE DEPARTMENT** | **SUPERVISOR** |
|  | Assistant Professor |
| AIT-CSE | AIT-CSE |

Submitted for the project viva-voce examination held on ______________

INTERNAL EXAMINER                    EXTERNAL EXAMINER

---

## ACKNOWLEDGEMENT

We express our sincere gratitude to our supervisor, **Ms. Sheetal Laroiya**,
Department of AIT-CSE, Chandigarh University, for her guidance throughout this
project. Her insistence that every claim be backed by a measurement, and that a
result which did not come out as expected be reported rather than quietly
adjusted, shaped the way this work was carried out and is reflected in
Section 5.2 of this report.

We thank the Head of the Department and the faculty of AIT-CSE for providing the
laboratory facilities and the academic environment in which the work was done.

We are grateful to the maintainers of the open-source projects this work depends
on, FastAPI, scikit-learn, OWASP ModSecurity Core Rule Set, OWASP Juice Shop,
sqlmap, wapiti and OWASP ZAP, whose tools made an honest external evaluation
possible.

Finally, we thank our families and friends for their patience and encouragement
over the course of this project.

**Parth Kansal (23BIS70035)**
**Amrit Singh Nijjar (23BIS70062)**
**Siddhant Mehta (23BIS70162)**

---

## Table of Contents

| Section | Page |
|---|---|
| ACKNOWLEDGEMENT | iv |
| LIST OF FIGURES | xviii |
| LIST OF TABLES | xx |
| ABSTRACT | xxiii |
| GRAPHICAL ABSTRACT | xxv |
| ABBREVIATIONS | xxvii |
| SYMBOLS | xxviii |
| **CHAPTER 1 — INTRODUCTION** | 1 |
| 1.1 Identification of the Client and the Need | 1 |
| 1.2 Relevant Contemporary Issues | 2 |
| 1.2.1 Broken access control is the most common web application risk | 2 |
| 1.2.2 Web application firewalls are routinely evaded | 3 |
| 1.2.3 Attackers are becoming autonomous | 3 |
| 1.2.4 Deception is moving into the application | 3 |
| 1.2.5 Machine-learning security results are hard to trust | 3 |
| 1.3 Problem Identification | 4 |
| 1.3.1 Problem Definition | 4 |
| 1.3.2 Problem Overview | 6 |
| 1.4 Task Identification | 7 |
| 1.4.1 Division of Work | 9 |
| 1.5 Timeline | 10 |
| 1.5.1 Timeline of the project and the research paper | 11 |
| 1.6 Organisation of This Report | 12 |
| **CHAPTER 2 — LITERATURE SURVEY** | 15 |
| 2.1 Timeline of the Reported Problem | 15 |
| 2.2 Bibliometric Analysis | 18 |
| 2.3 Proposed Solutions by Different Researchers | 19 |
| 2.3.1 Theme A — Web Attack Detection and Web Application Firewalls | 19 |
| 2.3.2 Theme B — Bot and Automation Detection | 26 |
| 2.3.3 Theme C — Honeypots and Cyber Deception | 27 |
| 2.3.4 Theme D — Honeytokens, Decoys and Bait | 31 |
| 2.3.5 Theme E — Application-Layer and LLM-Generated Deception | 32 |
| 2.3.6 Theme F — Probability Calibration | 36 |
| 2.3.7 Theme G — Value of Information and Cost-Sensitive Decision Making | 37 |
| 2.3.8 Theme H — Evaluation Methodology for Machine Learning in Security | 39 |
| 2.3.9 Theme I — Tamper-Evident Logging and Zero Trust | 41 |
| 2.4 Research Gaps | 43 |
| 2.5 Research Paper Summaries | 44 |
| 2.6 Datasets and Tools | 46 |
| 2.7 Summary Linking the Literature Review with the Project | 48 |
| 2.8 Problem Definition | 49 |
| 2.9 Goals and Objectives | 50 |
| **CHAPTER 3 — DESIGN FLOW / PROCESS** | 52 |
| 3.1 Concept Generation | 52 |
| 3.1.1 The Attacker This Design Assumes | 54 |
| 3.1.2 The Attack Population the Design Is Built Against | 56 |
| 3.1.3 Design Decisions Taken During Concept Generation | 58 |
| 3.2 Evaluation and Selection of Specifications and Features | 60 |
| 3.2.1 Functional requirements and their status | 60 |
| 3.2.2 Non-functional requirements and their status | 61 |
| 3.2.3 Features evaluated and selected | 63 |
| 3.3 Proposed Concept | 64 |
| 3.3.1 The Dual Suspicion Meter | 64 |
| 3.3.2 Pricing the Probe as an Information Purchase | 75 |
| 3.3.3 The Bait Library and the Invisibility Gate | 85 |
| 3.3.4 The Decoy Environment and the Fact Notebook | 89 |
| 3.3.5 Tamper-Evident Logging and the Frozen Model | 92 |
| 3.4 Design Constraints | 93 |
| 1. Safety and non-interference constraints | 94 |
| 2. Regulatory and privacy constraints | 94 |
| 3. Economic and computational constraints | 94 |
| 4. Fairness, safety and ethical constraints | 95 |
| 5. Implementation feasibility constraints | 95 |
| 6. Evaluation-integrity constraints | 95 |
| 7. Social and political constraints | 96 |
| 8. Environmental constraints | 96 |
| 9. Health constraints | 96 |
| 10. Manufacturability and deployability constraints | 97 |
| 11. Professional constraints | 97 |
| 3.5 Analysis and Feature Finalisation Subject to Constraints | 97 |
| 3.6 Alternative Designs | 98 |
| 3.6.1 Design 1: Passive Two-Action Detector | 98 |
| 3.6.2 Design 2: Always-On Honeytokens | 99 |
| 3.6.3 Design 3: Priced Three-Action Policy (Proposed) | 99 |
| 3.7 Best Design Selection | 101 |
| 3.8 System Architecture Overview | 103 |
| 3.8.1 The layers | 103 |
| 3.8.2 Component responsibilities | 104 |
| 3.8.3 Evaluation arms | 105 |
| 3.8.4 Overall system flow | 107 |
| 3.8.5 Package and module structure | 108 |
| 3.8.6 Component interfaces | 109 |
| 3.8.7 Deployment view | 111 |
| 3.8.8 Configuration design | 113 |
| 3.8.9 Data design | 115 |
| 3.8.10 Interface design | 120 |
| 3.8.11 Error handling and the fail-open design | 122 |
| 3.8.12 Security of the framework itself | 124 |
| 3.8.13 Performance and scalability | 126 |
| 3.9 Design Flow (Algorithm) | 127 |
| Algorithm 1 — Request handling (top level) | 127 |
| Algorithm 2 — Feature extraction | 129 |
| Algorithm 3 — Bite detection and Bayesian update | 130 |
| Algorithm 4 — The priced decision rule | 131 |
| Algorithm 5a — Expected value of sample information | 132 |
| Algorithm 5b — Bait injection | 132 |
| Algorithm 6 — The randomised holdout | 133 |
| Algorithm 7 — Decoy fact resolution | 133 |
| Algorithm 8 — Hash-chained log append | 134 |
| Algorithm 9 — Session identity | 134 |
| Algorithm 10 — Invisibility gate (offline certification) | 135 |
| Algorithm 11 — Bait selection | 136 |
| Algorithm 12 — Freeze-manifest verification | 137 |
| Algorithm 13 — Bite-rate calibration | 138 |
| Algorithm 14 — Pre-divert replay | 139 |
| Algorithm 15 — Observed-fact overlay | 139 |
| Algorithm 16 — Derivation of the action bands | 140 |
| Worked example: one session end to end | 141 |
| What the algorithms cost | 142 |
| 3.10 Flowcharts | 144 |
| 3.10.1 Sequence Diagram (Step-by-Step Execution) | 144 |
| 3.10.2 DFD Level 0 (Context Diagram) | 145 |
| 3.10.3 DFD Level 1 (Detailed System Flow) | 146 |
| 3.10.4 Use Case Diagram | 147 |
| 3.10.5 Class Diagram | 148 |
| 3.10.6 Session State Machine | 149 |
| 3.10.7 Activity Diagram of Request Handling | 150 |
| 3.10.8 Sequence: Probe, Bite and Belief Update | 152 |
| 3.10.9 Sequence: Divert, Replay and the Decoy | 153 |
| 3.10.10 Sequence: Start-up and Freeze Verification | 155 |
| 3.11 Implementation Plan | 156 |
| Phase 0 — Foundation | 157 |
| Phase 1 — Target application and benign corpus | 157 |
| Phase 2 — Attack round 1 (training corpus) | 159 |
| Phase 3 — Detection engine (baseline B2) | 159 |
| Phase 4 — Bait library, invisibility gate first | 160 |
| Phase 5 — Decoy, Fact Notebook and consistency fuzzer | 161 |
| Phase 6 — Integration, fail-open verification and model freeze | 161 |
| Phase 7 — Attack round 2, baselines, ablations | 162 |
| **CHAPTER 4 — RESULTS ANALYSIS AND VALIDATION** | 165 |
| 4.1 Implementation Using Modern Engineering Tools | 165 |
| 4.1.1 Reproducibility mechanisms | 166 |
| 4.1.2 The System in Operation | 166 |
| 4.1.3 Tools Used for Design Drawings and Schematics | 178 |
| 4.1.4 Tools Used for Analysis | 179 |
| 4.1.5 Tools Used for Report Preparation | 179 |
| 4.1.6 Project Management and Communication | 179 |
| 4.2 Testing and Validation | 180 |
| 4.2.1 Test suite composition | 180 |
| 4.2.2 Unit testing | 181 |
| 4.2.3 Integration testing | 181 |
| 4.2.4 System testing | 181 |
| 4.2.5 Guards added in response to observed failures | 181 |
| 4.3 Results and Observations | 182 |
| 4.3.1 Evaluation setup | 182 |
| 4.3.2 Statistical protocol | 182 |
| 4.3.3 The causal estimate | 183 |
| 4.3.4 Baselines | 185 |
| 4.3.5 Where the gain lives | 187 |
| 4.3.6 Safety on the benign side | 188 |
| 4.3.7 Decoy consistency | 189 |
| 4.3.8 Validation against third-party attack tools | 190 |
| 4.3.9 Validation against adversaries the project did not choose | 191 |
| 4.4 Data Analysis and Interpretation | 194 |
| 4.4.1 Why the gain is where it is | 194 |
| 4.4.2 The cost view | 195 |
| 4.4.3 Is the belief a probability? | 197 |
| 4.5 Validation of the System | 200 |
| 4.6 Challenges and Limitations | 201 |
| 4.6.1 Limitations retired by fixing the underlying problem | 201 |
| 4.6.2 Irreducible limitations | 202 |
| **CHAPTER 5 — CONCLUSION AND FUTURE WORK** | 205 |
| 5.1 Conclusion | 205 |
| 5.2 Deviation from Expected Results | 207 |
| 5.2.1 The derived edges did not beat hand-set edges on expected cost | 207 |
| 5.2.2 The belief is not calibrated | 208 |
| 5.2.3 The corpus was easier than intended | 208 |
| 5.2.4 The auth probe appeared ineffective, and was not | 209 |
| 5.2.5 The agentic measurement was nearly wrong three times | 209 |
| 5.3 Future Work (Way Ahead) | 210 |
| 5.3.1 Derive the rule for the sequential decision it actually makes | 210 |
| 5.3.2 Adopt calibration once the sequential rule exists | 210 |
| 5.3.3 Finish the human-participant deception study | 210 |
| 5.3.4 Replay a public labelled corpus | 211 |
| 5.3.5 A second full deployment with a matched decoy | 211 |
| 5.3.6 Learned bait selection | 211 |
| 5.3.7 Stronger invisibility guarantees | 211 |
| 5.3.8 Adaptive and continuously recalibrated bite rates | 211 |
| 5.3.9 Integration with production identity and policy infrastructure | 212 |
| 5.3.10 Privacy-preserving deployment | 212 |
| 5.3.11 Measure the cost the framework adds under load | 212 |
| 5.4 Final Remarks | 212 |
| 5.5 References | 213 |
| **APPENDIX 1 — REPOSITORY LAYOUT** | 220 |
| **APPENDIX 2 — THE FROZEN COST TABLE AND THE DERIVED BANDS** | 221 |
| **APPENDIX 3 — USER MANUAL** | 222 |
| A3.1 Prerequisites | 222 |
| A3.2 Installation | 222 |
| A3.3 Generating the labelled corpus | 222 |
| A3.4 Training the detector | 222 |
| A3.5 Running the system | 223 |
| A3.6 Reproducing the evaluation | 226 |
| A3.7 Running the tests | 226 |
| A3.8 Rebuilding this report | 227 |
| A3.9 Troubleshooting | 227 |
| **APPENDIX 4 — ACHIEVEMENTS** | 228 |
| A4.1 Deliverables produced | 228 |
| A4.2 Results established | 228 |
| A4.3 Methodological contributions | 229 |
| A4.4 Engineering practices demonstrated | 229 |
| **APPENDIX 5 — GLOSSARY** | 230 |

---

## LIST OF FIGURES

| Figure | Title | Page |
|---|---|---|
| Figure 1 | Graphical abstract | xxv |
| Figure 2 | Division of work within the team | 10 |
| Figure 3 | Project timeline | 11 |
| Figure 4 | Timeline of the project and the research paper, July to October 2026 | 12 |
| Figure 5 | Where this project sits among defences that use deception | 42 |
| Figure 6 | The two-axis threat space and why one score is insufficient | 65 |
| Figure 7 | Learned weights of the two heads | 68 |
| Figure 8 | Belief trajectories of three real sessions | 71 |
| Figure 9 | Life of a single request through the framework | 74 |
| Figure 10 | Expected cost of each action under cost accounting alone | 76 |
| Figure 11 | The derived band after subtracting the value of information | 79 |
| Figure 12 | Invariance of the band across β_attack | 82 |
| Figure 13 | Value of information decaying over repeated unrewarded exposures | 85 |
| Figure 14 | The invisibility gate as a decision flowchart | 88 |
| Figure 15 | Bait life-cycle across one session | 89 |
| Figure 16 | Decoy consistency with and without the Fact Notebook | 91 |
| Figure 17 | Layered system architecture | 104 |
| Figure 18 | Overall system flow, including the randomised holdout | 107 |
| Figure 19 | Package and module dependency structure | 109 |
| Figure 20 | Component diagram with the interfaces between components | 110 |
| Figure 21 | Deployment diagram | 112 |
| Figure 22 | Configuration files, their readers and the freeze | 113 |
| Figure 23 | Data stores, writers and readers | 116 |
| Figure 24 | Entity-relationship diagram of the target database | 117 |
| Figure 25 | Entity-relationship diagram of the Fact Notebook, the log record and the labels | 118 |
| Figure 26 | Fail-open boundaries | 123 |
| Figure 27 | Trust boundaries | 125 |
| Figure 28 | Sequence diagram (step-by-step execution) | 144 |
| Figure 29 | DFD Level 0 (context diagram) | 145 |
| Figure 30 | DFD Level 1 (detailed system flow) | 146 |
| Figure 31 | Use case diagram | 147 |
| Figure 32 | Class diagram | 148 |
| Figure 33 | Session state machine | 149 |
| Figure 34 | Activity diagram of request handling | 151 |
| Figure 35 | Sequence diagram of a probe, a bite and the belief update | 152 |
| Figure 36 | Sequence diagram of divert, replay and the decoy | 154 |
| Figure 37 | Sequence diagram of start-up and freeze verification | 155 |
| Figure 38 | Phase pipeline and its gates | 156 |
| Figure 39 | Corpus construction and label-join verification | 158 |
| Figure 40 | Evaluation harness and arm isolation | 163 |
| Figure 41 | The protected application's sign-in page, as served through the proxy | 168 |
| Figure 42 | The dashboard of the ordinary user | 169 |
| Figure 43 | A benign search through the proxy | 169 |
| Figure 44 | The response to the bite | 172 |
| Figure 45 | The same response with and without its probe | 174 |
| Figure 46 | The same route on the real application and on the decoy | 175 |
| Figure 47 | A record page on the real application and on the decoy | 176 |
| Figure 48 | The monitoring dashboard after the three sessions | 177 |
| Figure 49 | Randomised holdout: treated against withheld | 184 |
| Figure 50 | Recall with 95 % confidence intervals by arm | 185 |
| Figure 51 | Per-seed paired comparison across 99 draws | 186 |
| Figure 52 | Recall by attack subcategory | 187 |
| Figure 53 | Adaptive adversary: bite rate against awareness | 192 |
| Figure 54 | Expected cost per session by arm | 196 |
| Figure 55 | Reliability diagram of the shipped belief | 199 |
| Figure 56 | Step 2, the sign-in page reached through the proxy | 223 |
| Figure 57 | Step 4, the dashboard after signing in | 224 |
| Figure 58 | Step 6, the monitoring dashboard | 225 |

---

## LIST OF TABLES

| Table | Title | Page |
|---|---|---|
| Table 1 | Stakeholders, their needs and how this project addresses them | 1 |
| Table 2 | Timeline of the reported problem | 17 |
| Table 3 | Key features, effectiveness and drawbacks of existing solution families | 18 |
| Table 4 | Theme A — representative works compared | 24 |
| Table 5 | Theme B — bot detection and its bearing on the design | 27 |
| Table 6 | Theme C — honeypots and deception, compared | 30 |
| Table 7 | Theme D — deception sensors compared by when they are deployed | 32 |
| Table 8 | Theme E — application-layer and language-model deception | 35 |
| Table 9 | Theme F — calibration maps compared | 37 |
| Table 10 | The ten pitfalls of Arp et al. [5] and how this project addresses them | 39 |
| Table 11 | What each theme contributes and what it leaves open | 41 |
| Table 12 | Research gaps and how this project addresses them | 43 |
| Table 13 | Summary of research papers surveyed | 44 |
| Table 14 | Datasets, tools and platforms used | 46 |
| Table 15 | Research objectives mapped to Bloom's taxonomy | 50 |
| Table 16 | Attacker goals, the evidence they leave, and the component that reads it | 55 |
| Table 17 | Round-1 (training) attacker profiles | 56 |
| Table 18 | Round-2 (held-out evaluation) attacker profiles | 57 |
| Table 19 | Concept-level decisions and the alternatives they rejected | 59 |
| Table 20 | Functional requirements of the specification and their status | 60 |
| Table 21 | Non-functional requirements of the specification and their status | 61 |
| Table 22 | Candidate design features and the selection decision | 63 |
| Table 23 | Automation-axis features (10) | 66 |
| Table 24 | Malice-axis features (8) | 66 |
| Table 25 | Frozen coefficients of the dual meter (automation bias -3.837262, malice bias +0.014613) | 68 |
| Table 26 | Belief produced by elementary evidence (frozen meter) | 70 |
| Table 27 | The frozen cost matrix | 75 |
| Table 28 | Derived action bands under the frozen cost table | 79 |
| Table 29 | Expected costs, value of information and the chosen action at selected beliefs | 80 |
| Table 30 | Sensitivity of the band to the attack bite rate (β_benign = 0.0067) | 83 |
| Table 31 | Sensitivity of the band to the cost ratio (five-bait library) | 83 |
| Table 32 | The shipped bait library and its calibrated effectiveness | 86 |
| Table 33 | Invisibility certificates for the deployed baits | 88 |
| Table 34 | Constraints, the features they affected, and the finalised decision | 97 |
| Table 35 | Comparison of the three candidate designs | 100 |
| Table 36 | Components of the framework and their responsibilities | 104 |
| Table 37 | Evaluation arms and the components each enables | 105 |
| Table 38 | Interfaces between components | 110 |
| Table 39 | Processes, ports and bindings | 111 |
| Table 40 | Configuration and frozen artefacts | 113 |
| Table 41 | Tables of the target database | 117 |
| Table 42 | Fact Notebook namespaces and value shapes | 118 |
| Table 43 | Blocks of a log record (schema version 3) | 119 |
| Table 44 | Evaluation session dump, one line per session | 120 |
| Table 45 | Routes of the target application | 121 |
| Table 46 | Routes of the dashboard and internal interfaces | 122 |
| Table 47 | Fault points and their handling | 123 |
| Table 48 | The six fail-open tests (`tests/test_fail_open.py`) | 124 |
| Table 49 | Safe defaults and security properties | 125 |
| Table 50 | Cost of each stage per request | 126 |
| Table 51 | The algorithms of this chapter | 142 |
| Table 52 | Development phases and their exit conditions | 156 |
| Table 53 | Principal source files by phase | 156 |
| Table 54 | Technologies used | 165 |
| Table 55 | Decision trail of the ordinary user | 170 |
| Table 56 | Decision trail of the UI-IDOR attacker | 170 |
| Table 57 | Decision trail of the SQL-injection attacker | 172 |
| Table 58 | Test suite composition | 180 |
| Table 59 | Attack traffic composition per draw | 182 |
| Table 60 | Randomised holdout outcome | 183 |
| Table 61 | Holdout balance check across subcategories | 184 |
| Table 62 | Headline results by arm | 185 |
| Table 63 | Paired McNemar contingency table | 185 |
| Table 64 | OWASP CRS paranoia sweep on identical traffic | 186 |
| Table 65 | Recall by attack subcategory | 187 |
| Table 66 | Benign safety by client class | 188 |
| Table 67 | Third-party attack tools against the framework | 190 |
| Table 68 | Autonomous language-model attackers | 193 |
| Table 69 | The same agent measurement under four harness conditions | 193 |
| Table 70 | Hand-set against derived band edges on expected cost | 195 |
| Table 71 | Probability calibration map selection | 197 |
| Table 72 | Reliability table of the shipped belief | 198 |
| Table 73 | Effect of calibrating the belief under the frozen cost table | 199 |
| Table 74 | Validation criteria and outcomes | 200 |
| Table 75 | Repository layout | 220 |
| Table 76 | The frozen cost matrix | 221 |
| Table 77 | Derived action bands | 221 |
| Table 78 | Common problems and their causes | 227 |
| Table 79 | Glossary of terms used in this report | 230 |

---

## ABSTRACT

A web application firewall must allow or block a request on the evidence that request
happens to carry, and deception is normally used only after that decision, when a
session judged hostile is moved into a honeypot. This project uses deception while the
decision is still open. The Active Deception Framework is a reverse proxy that scores
each session on eighteen features along two axes, automation and malice, and fuses them
into one belief that the session is hostile. When that belief is uncertain, it adds an
invisible, inert probe to the response, which a browser never renders but an attacker
reading raw traffic will act on. The probe is priced by its expected value of sample
information, so the band in which probing pays is derived from a frozen cost table
rather than set by hand.

Over 99 seeded traffic draws (11,880 attack and 7,920 benign sessions), attack recall
rose from 0.889 for the passive detector to 0.943, and a randomised holdout estimates
the probe's causal effect at +0.070 [+0.052, +0.088]. No benign session was diverted,
and not one of the 7,098 that were shown a probe acted on it.

**Keywords:** active deception · cyber deception · honeytokens · decoy environments ·
response-side probes · value of information · expected value of sample information ·
cost-sensitive decision making · decision theory under uncertainty · web application
firewall · web application security · intrusion detection · insecure direct object
reference · broken access control · SQL injection detection · bot and automation
detection · Bayesian belief update · probability calibration · base-rate problem ·
randomised holdout · causal effect estimation · adaptive adversary · large language
model attackers · reproducible security evaluation · tamper-evident logging ·
reverse proxy · Zero Trust

---

## GRAPHICAL ABSTRACT

![Graphical abstract](../figures/diagrams/fig01-graphical-abstract.png)

**Figure 1: Graphical abstract** A request enters the reverse proxy, which
identifies the session and reduces it to eighteen features on two independent axes.
A dual logistic meter fuses these into a belief *p* that the session is hostile. A
cost-derived policy then selects one of three actions. **PASS** forwards the request
untouched. **BAIT** injects an invisible, inert probe whose invisibility certificate
is re-checked at run time; if the client later acts on the planted token, the belief
is updated by that bait's measured likelihood ratio, and if it does not, the value of
repeating the probe decays geometrically. **DIVERT** moves the session into a decoy
whose facts are pinned by a Fact Notebook, in which every generated fact is fixed
on first use, so the fake world cannot contradict itself. Every decision is written to a hash-chained append-only log, and
every model artefact is hashed into a manifest that must verify before any reported
number can be produced.

---

## ABBREVIATIONS

| Abbreviation | Expansion |
|---|---|
| ADF | Active Deception Framework |
| API | Application Programming Interface |
| AUC | Area Under the Receiver Operating Characteristic Curve |
| BOLA | Broken Object Level Authorization |
| CI | Confidence Interval |
| CRS | Core Rule Set (OWASP ModSecurity) |
| CWE | Common Weakness Enumeration |
| DFD | Data Flow Diagram |
| ECE | Expected Calibration Error |
| EER | Equal Error Rate |
| ER | Entity–Relationship (diagram) |
| EVSI | Expected Value of Sample Information |
| FR | Functional Requirement |
| HPE | Horizontal Privilege Escalation |
| HTTP | Hypertext Transfer Protocol |
| IAM | Identity and Access Management |
| IDOR | Insecure Direct Object Reference |
| JSON | JavaScript Object Notation |
| LLM | Large Language Model |
| LR | Likelihood Ratio |
| MFA | Multi-Factor Authentication |
| ML | Machine Learning |
| NFR | Non-Functional Requirement |
| NIST | National Institute of Standards and Technology |
| NLP | Natural Language Processing |
| OTP | One-Time Password |
| OWASP | Open Worldwide Application Security Project |
| RAG | Retrieval-Augmented Generation |
| RBA | Risk-Based Authentication |
| SPRT | Sequential Probability Ratio Test |
| SQL | Structured Query Language |
| SQLi | SQL Injection |
| TNR | True-Negative Rate |
| TOST | Two One-Sided Tests |
| UA | User Agent |
| UML | Unified Modeling Language |
| VoI | Value of Information |
| WAF | Web Application Firewall |

---

## SYMBOLS

| Symbol | Meaning |
|---|---|
| *p* | Belief that the current session is hostile; the output of the dual meter |
| *a* | An action drawn from {PASS, BAIT, DIVERT} |
| *C*(*a*) | Cost of taking action *a* under the frozen cost table |
| E[*C*(*a*)] | Expected cost of action *a* at the current belief |
| *V*(*p*) | Expected value of sample information from deploying a probe at belief *p* |
| *Z* | The observation a probe produces: bite or no-bite |
| *p*′ | Posterior belief after observing *Z* |
| β<sub>attack</sub> | Probability that a hostile session bites a bait it has been shown |
| β<sub>benign</sub> | Probability that a benign session bites a bait it has been shown |
| Λ⁺ | Likelihood ratio of a bite: β<sub>attack</sub> ⁄ β<sub>benign</sub> |
| Λ⁻ | Likelihood ratio of a probe shown and ignored (computed and displayed; not applied to the belief) |
| *k* | Number of prior unrewarded exposures of the same bait in a session |
| (1 − β)<sup>*k*</sup> | Survival discount applied to *V*(*p*) after *k* unrewarded exposures |
| σ(·) | Logistic function, σ(*z*) = 1 ⁄ (1 + e<sup>−*z*</sup>) |
| *a*(**x**), *m*(**x**) | Automation score and malice score for feature vector **x** |
| *w*<sub>auto</sub>, *w*<sub>mal</sub> | Fusion weights applied to the two axes (0.0 and 1.0 as shipped) |
| ε | Clamp applied to the belief so the log-odds never diverges (10⁻⁶) |
| β̂ | Jeffreys posterior-mean estimate of a bite rate |
| *H*<sub>*i*</sub> | Hash of the *i*-th record in the tamper-evident log |


<div style="page-break-after: always;"></div>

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


<div style="page-break-after: always;"></div>

# CHAPTER 2

# LITERATURE SURVEY

> **Chapter Overview**
>
> This chapter reviews what other researchers have done about the problem defined in Chapter 1 and identifies what is still missing. It traces the problem from the first intrusion-detection model of 1987 [17] to current work on autonomous language-model attackers, compares the main families of solution by their features, effectiveness and drawbacks, and reviews the proposed solutions under nine themes: web attack detection, bot detection, honeypots, honeytokens, application-layer deception, probability calibration, value of information, evaluation methodology and tamper-evident logging. It ends with the research gaps, the datasets and tools available, the problem definition, and the goals and objectives of the project.
>
> **Key points**
>
> - In the surveyed work, deception is used after the decision (a session judged hostile is moved into a honeypot) or regardless of it (always-on honeytokens), never as an action the detector can take while it is still uncertain.
> - Where a middle action between allow and block exists, it is selected by a hand-set threshold; no surveyed work derives its operating region from stated costs.
> - The effectiveness of deception is usually asserted or correlated rather than measured causally, and generated decoys are not guaranteed to be self-consistent.
> - The decision theory needed to close these gaps, the value of information and cost-sensitive decisions, is textbook; what is new is its use to decide when to probe.
> - Six research objectives, mapped to Bloom's taxonomy, close the chapter.

## 2.1 Timeline of the Reported Problem

The problem this project addresses, how a web defence should act on a client whose
intent it cannot yet determine, has been approached from several directions over four
decades. Read in order, the literature falls into four periods, and each period left the
problem in a different state.

**Foundations (1987–2002).** Denning's intrusion-detection model [17] established that
attacks could be detected as departures from a profile of normal behaviour. In the same
years the first defenders used deception by hand: Stoll planted fabricated documents to
keep an intruder connected long enough to trace him [77], and Cheswick built a fake
environment around one attacker to study what he did [14]. Schneier and Kelsey showed how
to make audit logs tamper-evident [69]; Axelsson showed that the rarity of attacks makes
the false-alarm rate, not the detection rate, the limiting factor of any detector [6];
and Spitzner collected deception practice into the first systematic treatment of
honeypots [74]. At the end of this period detection and deception were separate
disciplines.

**Web-specific detection and the first deception tools (2003–2011).** Kruegel and Vigna
brought anomaly detection to web requests [44], [45], followed by models of SQL
queries [83], generalisation of anomalies into attack classes [66], a formal definition
of injection [78], and comparative studies showing serious limits in every approach
[37]. Vigna et al. introduced a graded response, routing uncertain requests to less
privileged servers [86], and Maggi et al. showed that applications drift away from
their trained profiles [47]. Provos made honeypots scalable with Honeyd [62]; honeyfiles
[91] and decoy documents [11] turned deception into a sensor; Shankar and Paxson showed a
defender acting to resolve its own ambiguity [71]; and Sommer and Paxson asked why so
little of this research reached deployment [73]. By 2011 access-control flaws had become
a target of program analysis [79], [23], and scanner studies had shown how much black-box
testing misses [18], [8].

**Deception theory, fingerprinting and adversarial testing (2013–2019).** Honeywords
applied deception to stolen password files [40]; Almeshekah and Spafford gave deception
a planning model [2]; MACE found horizontal privilege escalation automatically [50].
Measurement arrived: Barron and Nikiforakis showed that human attackers respond to
realism [7], Vetterl and Clayton fingerprinted honeypots at internet scale [85], and
Han et al. named effectiveness evaluation as the field's open problem [29]. Game theory
formalised deception [58], [59], firewall evasion was automated [4], and bot detection
met browsers that imitate people [35]. The problem now had theory and measurements, but
deception was still either a destination or always on.

**Access control first, deception in the application, and autonomous attackers
(2020–2026).** OWASP moved broken access control to the top of its list [54] and made
object-level authorisation the first API risk [55]; automated studies found such flaws
by the hundred [33]; and machine-learning firewalls were shown to be evadable [16], [3].
Controlled human studies of deception appeared [24]; honeytokens were fingerprinted
[76]; pitfalls in security machine learning were measured across a whole field [5];
and Zero Trust made per-request risk decisions an architectural norm [67]. Deception
moved into applications without source access [41], [42], [43], language models began
to generate it [72], [1], [84], and language-model agents began to attack on their own
[22], [65]. The question left at the end of the timeline, and stated in so many words
by one of its newest systems [43], is how to decide *when* to deploy deception for the
visitor being served. That is the question this project takes up.

**Table 2: Timeline of the reported problem**

| Year | Work | Significance for the problem |
|---|---|---|
| 1987 | Denning, intrusion-detection model [17] | Detection as departure from a learned profile |
| 1989 | Stoll, *The Cuckoo's Egg* [77] | Fabricated documents used to hold an intruder |
| 1992 | Cheswick, "Berferd" [14] | A fake environment built around one attacker |
| 1999 | Schneier & Kelsey, secure audit logs [69] | Tamper-evident logging |
| 2000 | Axelsson, base-rate fallacy [6] | False alarms limit every detector |
| 2002 | Spitzner, *Honeypots* [74] | Honeypots systematised |
| 2003 | Kruegel & Vigna [44]; Shankar & Paxson [71] | Web anomaly detection; a defender that probes to resolve ambiguity |
| 2004 | Provos, Honeyd [62]; Yuill et al., honeyfiles [91] | Deception at scale; deception as a sensor |
| 2005–2006 | Learned web and SQL models [45], [83], [66]; injection formalised [78] | The passive detector matures |
| 2007 | NIST SP 800-94 [68]; Ingham & Inoue [37] | Signature vs anomaly; limits of every approach |
| 2009 | Bowen et al. [11]; Vigna et al. [86]; Maggi et al. [47] | Decoy documents; a graded middle response; drift |
| 2010 | Sommer & Paxson [73]; CSIC 2010 [82]; scanner studies [18], [8] | Why ML detection rarely deploys; a public dataset; scanners miss much |
| 2011 | Sun et al. [79] | Access-control flaws found by static analysis |
| 2013 | Juels & Rivest, honeywords [40] | Always-on deception tokens |
| 2014 | Almeshekah & Spafford [2]; MACE [50] | Planned deception; horizontal privilege escalation detected |
| 2017 | Barron & Nikiforakis [7] | Human attackers respond to realism |
| 2018 | Han et al. [29]; Vetterl & Clayton [85]; Appelt et al. [4] | Evaluation is the open problem; honeypots fingerprinted; firewalls evaded |
| 2019 | Pawlick et al. [59]; Iliou et al. [35] | Game-theoretic taxonomy; bots that imitate browsers |
| 2020 | WAF-A-MoLE [16]; NIST SP 800-207 [67] | ML firewalls evaded; Zero Trust |
| 2021 | OWASP Top 10:2021 [54]; Ferguson-Walter et al. [24]; Srinivasa et al. [76] | Broken access control first; controlled deception study; honeytokens fingerprinted |
| 2022 | Arp et al. [5] | Pitfalls of ML in security measured |
| 2023 | OWASP API Security Top 10 [55] | Broken object level authorisation first for APIs |
| 2024 | Kahlhofer & Rass [41]; Honeyquest [42]; shelLM [72]; BolaRay [33]; Fang et al. [22] | Deception without source access; LLM honeypots; BOLA at scale; autonomous LLM attackers |
| 2025 | Koney [43]; SBASH [1]; Reworr & Volkov [65] | Deception as code, but without conditional policies; AI agents seen in the wild |
| 2026 | Bridges et al. [12]; Honeyval [84] | LLM honeypots systematised and evaluated |

## 2.2 Bibliometric Analysis

The analysis below compares the families of existing solutions surveyed in Section 2.3 on three
questions: what each family does (its key features), how well it works by the evidence
its own literature reports (its effectiveness), and why it does not solve the problem
this project addresses (its drawbacks).

**Table 3: Key features, effectiveness and drawbacks of existing solution families**

| Solution family | Key features | Effectiveness (as reported) | Drawbacks for this problem |
|---|---|---|---|
| Signature firewalls (e.g. OWASP CRS) | Curated patterns; fast; explainable | Widely deployed; strong on textbook payloads | Evaded by obfuscation [4], [16], [3]; blind to well-formed IDOR (Section 4.3.5) |
| Learned web anomaly detectors | Profiles of parameters and queries | Fewer false positives with application-specific models [45]; unknown SQL attacks caught [83] | Passive; serious limits in comparisons [37]; drift [47] |
| Program analysis for access control | Static or dynamic analysis of the code | Finds IDOR/BOLA before deployment [79], [50], [33] | Needs source code or schema; not available to a proxy |
| Bot detection | Request shape, timing, behavioural biometrics | Above 95 % balanced accuracy for bots that do not hide [35] | Imitable by browser-driven bots; automation is not hostility |
| Honeypots | Separate systems that attract attackers | Detailed observation of attackers [62], [7] | A destination after detection; fingerprintable [85] |
| Honeytokens and decoy files | Always-on tripwires | Alarm on use; no effect on normal operation [91], [40] | Always on, so exposed to every visitor and catalogued [76] |
| Application-layer deception | Deception added without source access | 19 methods catalogued [41]; deployment automated [43] | No conditional or stateful policies [43] |
| LLM honeypots | Language models generate responses | Longer interactions, rarely detected [84]; TNR 0.90 [72] | Fidelity measured, self-consistency not guaranteed |

## 2.3 Proposed Solutions by Different Researchers


The framework proposed in this report sits at the intersection of several
established research areas. None of the individual ingredients is new; what is new
is where the decision to deceive is placed and how its parameters are obtained. To
make that claim precisely, this survey is organised into **nine themes**, each of
which contributes something the design depends on, and each of which stops short of
the specific question this project answers.

### 2.3.1 Theme A — Web Attack Detection and Web Application Firewalls

The oldest and largest of the seven themes concerns how a defender recognises a
hostile HTTP request at all. The division that organises it, signature-based
detection against anomaly-based detection, is the one set out in NIST's guide to
intrusion detection and prevention systems [68], and it has held up well enough that
both branches are still deployed side by side.

**Signature-based detection** matches requests against a curated body of known-bad
patterns. It is fast, explainable, and remains the dominant deployed control. Its
limitations are equally well understood and are of two kinds. The first is
*obfuscation*: the same injection can be split across inline comments, case-mixed,
URL-encoded once or twice, or expressed through equivalent SQL constructs until the
canonical pattern no longer matches. Amouei, Rezvani and Fateh [3] make this
concrete by treating WAF evasion as a search problem, using reinforcement learning
to discover bypassing payloads automatically; their **RAT** system finds
bypass patterns 33.5 % more effectively than prior black-box testing techniques,
which is a direct statement about how fragile pattern matching is under adversarial
pressure. The second limitation is more fundamental: some attacks contain no
anomalous pattern whatsoever. An insecure direct object reference is a
syntactically perfect request that differs from a legitimate one only in *who is
sending it*. No amount of rule refinement addresses this, because the rule would
have to match a request that is, byte for byte, exactly what a legitimate user
sends.

**Broken access control** deserves a paragraph of its own here, because it is the
category in which this project's entire measured gain sits. OWASP ranks it first in
the Top Ten [54]. It earns that place not because the flaw is hard to exploit but
because the request carrying it is perfectly well formed. A URL such as
`/records/1042` is valid. The application will route it, parse it and answer it.
Whether it counts as an attack depends on who sent it, and that fact appears nowhere
in the request itself.

The consequence for pattern matching is not a matter of degree. The signature
baseline built for this project scores **exactly 0.000** on user-interface
object-reference sessions, a figure reported in Section 4.3.5. The baseline is not
misconfigured and the rules are not weak. There is nothing for a rule to match, and
writing more rules does not change that.

The literature answers this problem in two ways, and neither is available to a proxy
sitting in front of an application it did not write. One answer is to enforce
authorisation correctly inside the application, which is a development practice and
not a detection technique. The other is to infer intent from how a session moves
through the object space across many requests, which is the anomaly-based line
described next. That approach does work, but it has to wait for requests to
accumulate before it will commit, and the waiting period is exactly when the records
are being read. Shortening that period is what the third action of Chapter 3 is for.

**Anomaly-based detection** replaces signatures with a model of normality. Kruegel
and Vigna [44] established the approach for web requests, building per-parameter
statistical profiles, character distribution, length, token structure, presence and
ordering, and flagging deviations. Robertson et al. [66] extended this with
generalisation and characterisation techniques that allow anomalies to be grouped
into recognisable attack classes rather than reported as undifferentiated outliers,
addressing the practical problem that a raw anomaly score is difficult for an
operator to act on.

**Deep learning approaches** followed. Tekerek [80] applies a convolutional neural
network to web request payloads, treating the request as a sequence and letting the
network learn discriminative structure rather than hand-specifying it, evaluated on
the CSIC 2010 corpus [82]. Such models generalise better over obfuscation than
signature matching does, precisely because they operate on learned representations
rather than on literal patterns.

#### Where the field began

Formal intrusion detection begins with Denning's model [17], which set out the
hypothesis that security violations can be detected by monitoring a system's audit
records for abnormal patterns of use. The model combines *profiles*, which describe
normal behaviour through metrics and statistical models, with rules for detecting
departures from them, and it was deliberately independent of any particular system,
application, vulnerability or type of intrusion. Two features of that model survive in
every web detector built since, including the meter of Chapter 3: a learned profile of
normal behaviour, and independence from the specific vulnerability. The second is what
makes anomaly detection attractive for bespoke web applications, for which nobody has
written signatures.

#### Learned models of web requests

Kruegel and Vigna's first paper [44] was followed by a multi-model system [45] that
applies several anomaly-detection techniques at once to the queries a client sends to
server-side programs, modelling both access patterns and parameter values. Two design
choices in that work carry over directly to this project. Characterising parameters in
an application-specific way reduces false positives, and learning the profiles (the
length and structure of parameters, and relationships between queries such as access
times and sequences) automatically lets the detector be deployed without lengthy manual
tuning. Valeur, Mutz and Vigna [83] took the same idea one layer deeper, learning
profiles of the SQL queries a web application sends to its database; their system
detected previously unknown attacks with reduced false positives and limited overhead,
and narrowed the room for SQL mimicry attacks. Their motivation is worth quoting in
substance because it is this project's too: signatures are rarely written for ad hoc
web applications.

Two later results temper the optimism. Ingham and Inoue [37] built a framework for
testing HTTP anomaly-detection algorithms on identical data in an identical environment
and found serious limitations in all of the approaches they compared. Maggi, Robertson,
Kruegel and Vigna [47] identified one operational reason: web applications change
substantially over time, every change produces false positives in a detector trained
on the old version, and the remedy they propose is to detect changes automatically and
retrain only the affected models. The meter in this project is frozen on purpose, so
that every reported number comes from one model; the drift that [47] documents is the
reason Section 5.3.8 lists recalibration in deployment as future work rather than assuming the
frozen weights would serve a live application indefinitely. The lesson of [37] is
built into the evaluation itself: every arm in Chapter 4 sees byte-identical traffic,
so differences between arms cannot come from differences in data.

#### A graded response before this project

The closest prior art to a third action is the work of Vigna et al. [86]. Their system
composes a web-request anomaly detector with an SQL-query anomaly detector, which raises
the detection rate, and then uses the anomaly score to *route* each request. An
anomaly-driven reverse proxy forwards the request to one of several "sibling" web
servers that differ in privilege: a highly anomalous request goes to a server with no
database connection at all, a moderately anomalous one to a server whose database user
has restricted rights, and a normal one to the fully privileged server. A benign
request that is wrongly flagged but needs no sensitive data is therefore still served,
at a reduced level of service; the paper's worked example observes that if about 40 %
of requests need no database access, the impact of false positives falls in the same
proportion.

This is a graded middle action placed in a reverse proxy, which is exactly the
architectural position of the present framework, and the comparison is instructive
because of where the two differ.

- **Their middle action contains; this one probes.** A request in their middle grade is
  limited in what it can do. A request in the band here is served in full, and the
  response carries an observation that can resolve the uncertainty.
- **Their grades are set; this band is derived.** Their routing follows thresholds on
  an anomaly score. The band here comes out of a frozen cost table and a measured
  likelihood ratio, and Section 3.3.2 shows it would not exist at all without the information
  term.
- **Their response is static; this one changes the next decision.** A request routed to
  a less privileged sibling teaches the system nothing it did not know. A probe that is
  taken, or ignored, changes the belief, or the value of probing again, on which the
  next request is decided.

The two are compatible, since a probing proxy could sit in front of privilege-separated
siblings, but they answer different questions: theirs is how to limit the damage of a
decision that may be wrong, and this project's is how to buy the evidence that makes it
less likely to be wrong.

#### Program analysis for injection and access control

A separate line removes the need for detection by finding the flaw. Su and Wassermann
[78] gave the first formal definition of command-injection attacks in web applications,
built on one observation: an attack succeeds only if the input propagated into a query
changes the query's intended syntactic structure. Their grammar-based algorithm is sound
and complete, and their tool reported no false positives and no false negatives, at low
overhead, on real applications and real attack data. Access control has been attacked
the same way. Sun, Xu and Su [79] built a sitemap of an application for each role and
compared them to find privileged pages reachable by forced browsing, the first static
analysis for access-control vulnerabilities in web applications. Felmetsger et al. [23]
inferred behavioural specifications of application logic by dynamic analysis and
model-checked them, finding previously unknown logic flaws. MACE, by Monshizadeh,
Naldurg and Venkatakrishnan [50], checks the consistency of authorisation state and
was the first tool to identify horizontal privilege escalation, finding serious unknown
vulnerabilities in five of the seven applications on which it was tested.

Object-level authorisation is now recognised as the leading API risk: the OWASP API
Security Top 10 places broken object level authorisation (BOLA) first in its 2023
edition, describing attackers who manipulate the identifier of an object sent in a
request [55]. Huang et al. [33] studied 101 real-world BOLA vulnerabilities and built
BolaRay, which combines SQL analysis with static analysis; on 25 applications it found
193 true vulnerabilities, 178 of them previously unreported, at a false-positive rate of
21.86 %, leading to 155 confirmed vulnerabilities and 52 CVE identifiers.

These tools are the right answer for an application's developers, and nothing in this
project argues otherwise. They need the source code, or at least the database schema
and an analysable code base, and they act before deployment. A reverse proxy has
neither and acts during deployment. The two are complementary: program analysis reduces
the number of object-reference flaws that exist, and the probe makes the exploitation of
the ones that remain observable. The scale of [33]'s results is itself the argument for
the second: a careful analysis of 25 applications still found close to two hundred
such flaws.

#### The adversarial view: evading and testing firewalls

If detection is a contest, the attacker's side of the literature is as informative as
the defender's. Appelt et al. [4] combined machine learning with an evolutionary
algorithm to generate SQL-injection attacks that bypass web application firewalls, and
showed the approach effective and efficient against ModSecurity and against a
proprietary firewall used by a financial institution. Demetrio et al.'s WAF-A-MoLE
[16] applied mutation operators that change a payload's syntax without changing its
meaning, and bypassed every machine-learning firewall it was evaluated against. RAT
[3], discussed above, reached the same conclusion with reinforcement learning. The
round-2 obfuscators of Section 3.1.2 are a modest instance of the same idea, which is why the
malice axis was evaluated on obfuscated payloads it was never trained on.

An older result from network intrusion detection is closer to this project in spirit
than any of these. Shankar and Paxson's *active mapping* [71] resists evasion that
exploits ambiguity, where the attacker relies on the monitor and the target host
interpreting the same packets differently, not by normalising traffic but by actively
probing the network's own hosts to build profiles of their TCP/IP policies, so that the
monitor can interpret traffic the way each host will; real-world tests on about 6,700
hosts found wide variation between operating-system stacks. It is the clearest
precedent the authors found for a defender acting to reduce its own uncertainty rather
than waiting for evidence. The difference lies in the object of the action: active
mapping probes the defender's own hosts, offline and once; the framework here probes
the client of the current session, online, and only at a priced moment.

#### Black-box scanners

The third-party tools used in Section 4.3.8 belong to the black-box scanner family, and the
known weaknesses of that family matter for reading those results. Doupé, Cova and Vigna
[18] evaluated eleven black-box web vulnerability scanners on a realistic application
and found that crawling is as critical as detection and that many classes of
vulnerability are overlooked completely; Bau et al. [8] studied eight leading scanners
and found that stored cross-site scripting and SQL injection went undetected by many of
them. Scanners are loud by construction, since they enumerate and inject, which is why
every cookie-persistent tool in Section 4.3.8 is diverted within a handful of requests on
passive evidence alone, and why none of them takes a probe.

What every entry in this theme shares, signature, statistical, and deep alike, is
the **passive stance**. The detector watches a session accumulate evidence and then
commits. Its sophistication lies entirely in *how well it reads the evidence that
arrives*; none of these systems has any mechanism by which it could *cause more
evidence to arrive*. The detector built in this project is an ordinary member of
this family and is not offered as a contribution; it exists to be the honest
baseline against which the contribution is measured.

**Table 4: Theme A — representative works compared**

| Work | Approach | Evaluation | Strength | Limitation in this setting | Relation to this project |
|---|---|---|---|---|---|
| Denning [17] | Profiles of normal use plus rules over audit records | Model | Independent of the vulnerability | Not specific to the web | Origin of the profile idea the meter uses |
| Kruegel & Vigna [44], [45] | Statistical models of query parameters | Real web traffic | Learned without manual tuning | Passive; drifts with the application [47] | The malice axis is a profile of the same kind |
| Valeur et al. [83] | Profiles of the SQL a web application issues | Real applications | Catches unknown SQL injection | Needs visibility of database queries | A proxy sees only HTTP |
| Ingham & Inoue [37] | Common test bed for HTTP anomaly detectors | Identical data and environment | Fair comparison | Serious limits in every approach | Motivates identical traffic for every arm |
| Vigna et al. [86] | Web + SQL detection; proxy routes to privilege-separated siblings | Real applications | Graded response limits false-positive harm | Middle action contains, it does not probe | Nearest prior art for a middle action |
| Su & Wassermann [78] | Grammar-based definition and check of injection | Real applications and attacks | Sound and complete | Needs the application instrumented | Complementary: prevention |
| Sun et al. [79], MACE [50], BolaRay [33] | Program analysis for access control | Real applications; 193 BOLA flaws in 25 apps [33] | Finds IDOR/BOLA before deployment | Needs source code or schema | Complementary: the probe exposes exploitation of the flaws that remain |
| Appelt et al. [4], WAF-A-MoLE [16], RAT [3] | Automated firewall evasion | ModSecurity and ML firewalls | Shows how fragile pattern matching is | Attack-side work | Justifies the obfuscated round-2 traffic |
| Shankar & Paxson [71] | Active mapping of host policies | About 6,700 hosts | Defender acts to reduce ambiguity | Offline; probes its own hosts | Conceptual precedent for active information gathering |
| Doupé et al. [18], Bau et al. [8] | Evaluations of black-box scanners | 11 and 8 scanners | Shows scanners' coverage gaps | — | Explains why the tools of Section 4.3.8 are loud and never bite |

Theme A therefore gives the design three things and leaves it one question. It gives
the meter's form, a learned profile of normal requests that does not depend on the
vulnerability; it gives the evidence that pattern matching alone fails under
adversarial pressure and fails completely on well-formed object-reference requests;
and in [86] and [71] it gives two precedents for a defender doing something other
than wait. The question it leaves is the one this project takes up: whether a detector
can act *on the client* to buy the evidence it lacks, and when doing so is worth what
it costs.


### 2.3.2 Theme B — Bot and Automation Detection

A separate line of work asks a different question: not *is this client hostile* but
*is this client a program*. The distinction matters because the two properties are
independent, and conflating them is a recognised source of error.

Iliou et al. [35] propose a framework for detecting advanced web bots from server
logs, and report a result that is uncomfortable for log-only approaches: while
conspicuous bots are detected with balanced accuracy above 95 %, bots that
deliberately present a browser fingerprint and human-like pacing are considerably
harder. Their follow-up work [36] responds by combining web logs with **mouse
behavioural biometrics**, showing that the fusion is more robust against evasive
bots than either signal alone.

The finding this project takes from Theme B is a **negative** one, and it directly
shaped the architecture. Advanced bots imitate browsers closely enough that
automation signals alone stop separating them from people. It follows that
automation must not be used as a proxy for hostility. This is why the meter
described in Chapter 3 keeps automation and malice on **separate axes** rather than
collapsing them into a single score: a vulnerability scanner is automated and
hostile, an uptime monitor is automated and harmless, and a careful human attacker
is neither automated nor obviously hostile. A single score cannot express the middle
cases, and the middle cases are exactly what the probe exists to resolve.

#### What the bot-detection results imply for a proxy

Iliou et al.'s framework [35] was evaluated on real HTTP traffic. For bots that make no
effort to hide, its balanced accuracy exceeded 95 % on a server that tolerates few
false positives; for bots that present a browser fingerprint and human-like behaviour,
detection was considerably more difficult. The second paper [36] adds a module that
analyses mouse movements and shows the combination more effective, and more robust
against advanced evasive bots, than either module on its own.

A reverse proxy cannot follow that route. It sees HTTP, not mouse movements, and
instrumenting pages with client-side scripts would change what a browser renders, which
the invisibility constraint of Section 3.3.3 forbids. The automation axis is therefore built
from request shape and timing alone (Table 23), and the evidence of this theme is that
such an axis can be imitated. The project met this directly. An early version of the
corpus could be separated on automation features alone at an out-of-sample AUC of
0.9935, because the attack generator never fetched page assets while the benign
generator always did; the response was to rebuild round 2 so that half the attackers
drive a browser (Section 3.1.2, Section 5.2.3). The conclusion drawn from the theme, that automation
must carry no weight in the hostility belief, is visible in the frozen fusion weight of
zero (Section 3.3.1). The automation score is still computed, logged and reported, so the
two-axis picture of Figure 6 remains available to an operator.

**Table 5: Theme B — bot detection and its bearing on the design**

| Work | Signal used | Finding | Consequence for this project |
|---|---|---|---|
| Iliou et al. [35] | Web server logs | Balanced accuracy above 95 % for bots that do not hide; advanced bots considerably harder | Request-shape automation features can be imitated |
| Iliou et al. [36] | Logs plus mouse-movement biometrics | The combination is more robust against evasive bots | Not available to a proxy without changing rendered pages |
| This project (Section 5.2.3) | Automation features of the corpus | AUC 0.9935 on a generator artefact, removed by browser-driven attackers | Automation weight 0 in the belief |


### 2.3.3 Theme C — Honeypots and Cyber Deception

Deception as a defensive strategy has a long and well-developed literature.

It starts before the vocabulary did. Stoll [77] spent the better part of a year in
the late 1980s tracking an intruder through Lawrence Berkeley Laboratory, and at one
point planted fabricated documents where the intruder would find them, in order to
keep the session alive long enough to trace it. Cheswick [14] turned the same instinct
into a deliberate experiment, building a fake environment around one attacker and
recording what he did inside it. Spitzner [74] later collected the accumulated
practice into the first systematic treatment and gave the field the definition it
still uses, that a honeypot is a resource whose value lies in being probed, attacked
or compromised. All three rest on an assumption this project keeps: a defender learns
more from an attacker who is still working than from one who has been shut out.

What changed after them is scale and automation. Provos [62] established the modern
practice with **Honeyd**, a framework for
instantiating large numbers of virtual hosts with configurable personalities,
demonstrating that deception could be deployed at scale rather than as a handful of
sacrificial machines. Nawrocki et al. [51] survey the resulting software ecosystem
and the analysis pipelines built around it.

The theoretical treatments matter more to this project than the software.
Almeshekah and Spafford [2] provide a model for *planning* deception rather than
bolting it on, arguing that a successful deception must present a plausible
alternative to the truth and must be designed against specific adversary biases,
a framing this project adopts directly, since a probe that looks planted warns the
attacker that the site is defended. Han, Kheir and Balzarotti [29] survey deception
techniques from a research perspective and identify precisely the weakness this
report tries not to repeat: it is unclear how the effectiveness of deception
solutions should be *measured*, and the field markets zero-false-positive claims
without the evaluation methodology to support them. Pawlick, Colbert and Zhu [59]
supply a game-theoretic taxonomy across six deception types, and Zhu et al. [94]
survey the game-theoretic and machine-learning approaches together. The most recent
comprehensive treatment is Beltrán-López, Gil Pérez and Nespoli [9], which builds a
unified taxonomy and explicitly lists the gaps that remain open. Cho et al. [15]
survey the adjacent moving-target-defence space, which shares the proactive
philosophy while changing the attack surface rather than populating it with lures.

Two empirical results in this theme are load-bearing for the present work. Barron
and Nikiforakis [7] ran 102 medium-interaction honeypots for four months while
varying location, break-in difficulty and file population, and found that **bots act
environment-agnostically while human attackers do not**, humans execute more
commands on honeypots with realistic file and folder structures. This is the
empirical justification for the Fact Notebook of Chapter 3: realism and consistency
change human behaviour, so they are worth engineering. Ferguson-Walter et al. [24]
provide the field's rare controlled human-subject study of decoy-based and
psychological deception, and it is the closest methodological ancestor of the
randomised holdout used in Chapter 4.

Against this, Vetterl and Clayton [85] demonstrate a *class break*: low- and
medium-interaction honeypots can be fingerprinted at internet scale with a single
packet at an equal error rate of 0.0183, because their protocol implementations
differ subtly from the systems they impersonate. Srinivasa, Pedersen and
Vasilomanolakis [76] extend fingerprinting to honeytokens specifically. Together
these say that **consistency is not free** and that a deception which can be
detected is worse than no deception at all, since it tells the attacker that they
are being watched.

#### What the empirical studies measured

Two empirical studies are worth reading in detail, because each supplies a design input
rather than a citation.

Barron and Nikiforakis [7] ran 102 medium-interaction honeypots for four months, varying
their location, how hard they were to break into, and the files they contained, and
leaked the credentials of the hard-to-brute-force ones on hacking forums and paste
sites to draw in human attackers. Bots behaved the same whatever the environment; human
attackers did not, and executed more commands on honeypots whose files and folder
structures looked realistic. Realism therefore pays, but only against people, which is
the population that a probe-taking, page-reading attacker belongs to.

Ferguson-Walter et al. [24] ran a controlled experiment with more than 130 professional
red teamers performing a network penetration test. Two factors were controlled, whether
decoys were present and whether participants were told that deception might be in use,
giving four conditions to which participants were randomly assigned. The combination of
decoys present and participants informed had the greatest impact on attack behaviour
compared with the control. The authors state their limitations plainly: a simulated
network, a shorter engagement than a real one, red teamers who are not the same
population as criminal attackers, and self-reported data. The study shapes this project
in three places. Its randomised assignment is the model for the holdout of Section 4.3.3; its
"informed" condition is the case the adaptive-adversary sweep of Section 4.3.9 pushes to the
limit, an attacker who knows probes exist; and the human study of Section 5.3.3 follows the
same blinded, randomised design at a far smaller scale.

#### How fragile deception is

Vetterl and Clayton [85] showed that low- and medium-interaction honeypots built on
off-the-shelf libraries are "fatally flawed", because they implement network protocols
subtly differently from the systems they imitate. A single packet could fingerprint
them at an equal error rate of 0.0183, and internet-wide scans identified 7,605 honeypot
instances across nine implementations covering SSH, Telnet and HTTP. Maintenance made
matters worse: 27 % of the SSH honeypots had not been updated in the previous 31
months, and only 39 % incorporated improvements made seven months earlier. The authors
call this a *class break*, since one flaw exposes every deployment of an
implementation. The lesson for a decoy is that it must match the real system at the
level the attacker can observe. The decoy here is therefore built from the target
application's own templates and static files, the stylesheet, script and logo it serves
are byte-identical to the target's (checked in Section 4.1.2), it uses the same cookie name,
and a parity suite compares the two applications' routes, status codes and access
control (Section 4.2).

#### Taxonomies and what they leave open

Almeshekah and Spafford [2] describe many earlier uses of deception in computer
defence as ad hoc and propose a model for planning it, in which a successful deception
presents plausible alternatives to the truth and exploits specific biases of the
adversary. Han, Kheir and Balzarotti [29] classify the field and list its open
problems: strategies for designing and integrating deception, automated deployment,
updating and re-deployment, and, most importantly, new techniques and experiments to
evaluate effectiveness. Pawlick, Colbert and Zhu [59] survey 24 articles published
between 2008 and 2018 that use game theory for defensive deception and organise them
into six types: perturbation, moving-target defence, obfuscation, mixing, honey-x and
attacker engagement. In that taxonomy the probes of this project are honey-x objects,
used not to engage the attacker for its own sake but to inform a detection decision.
Javadpour et al. [38] classify and compare techniques for improving honeypot
performance and note that attackers actively work to uncover honeypots, and
Beltrán-López, Gil Pérez and Nespoli [9] build the CYDEC taxonomy and compare solutions
with and without artificial intelligence.

The structural observation across this entire theme is that deception is treated as
a **destination**. A caught attacker is moved somewhere. The move follows a decision
that has already been made by some other mechanism, and the deception's job begins
after the detector's job ends.

**Table 6: Theme C — honeypots and deception, compared**

| Work | Type | Evaluation | Key finding | Relation to this project |
|---|---|---|---|---|
| Provos [62] | Virtual honeypots (Honeyd) | Framework | Deception at network scale | The decoy here is application-level |
| Barron & Nikiforakis [7] | 102 honeypots over four months | Field study | Humans, unlike bots, respond to realism | Justifies the Fact Notebook |
| Ferguson-Walter et al. [24] | More than 130 red teamers, randomised 2 × 2 | Controlled experiment | Decoys plus informed participants had the greatest impact | Model for the holdout and for the informed-adversary sweep |
| Vetterl & Clayton [85] | Honeypot fingerprinting | 7,605 instances found | Class break; EER 0.0183 | Decoy reuses the target's templates and assets |
| Almeshekah & Spafford [2] | Planning model | Conceptual | Plausible alternatives; adversary biases | Probe text imitates real artefacts |
| Han et al. [29] | Survey | — | Evaluating effectiveness is the open problem | Causal holdout and benign-side measurement |
| Pawlick et al. [59] | Game-theoretic taxonomy | 24 articles | Six types of deception | Probes are honey-x used as sensors |


### 2.3.4 Theme D — Honeytokens, Decoys and Bait

The sub-literature that comes closest to the present work treats deception as a
*sensor* rather than as a destination.

Yuill et al. [91] introduced **honeyfiles**: bait files on a file server that raise
an alarm when accessed, with the observation that they can increase internal
security without affecting normal operations. Bowen et al. [11] generalise this to
automatically generated **decoy documents** carrying bogus credentials and embedded
beacons, and, importantly for this project, *formalise properties* that a decoy
should satisfy in order to be effective. Juels and Rivest [40] propose **honeywords**:
storing decoy passwords alongside the real one so that an adversary who inverts the
password hash cannot tell which is genuine, with an auxiliary honeychecker raising
an alarm when a honeyword is used. Timmer et al. [81] move the field towards
measurement, comparing proposed honeyfile metrics for realism and enticement against
the judgements of human participants, and reporting the sobering finding that some
widely used metrics do not consistently align with human perception.

The gap in this theme is one of **timing**. Every scheme above is *always on*: the
token is planted once and left in place. That is entirely reasonable when planting
is free. It is not free in the setting studied here, for two reasons. First, a probe
placed in a response served to a real user carries a small but genuine cost, and a
system that probes everybody has simply moved its cost from false positives to
nuisance. Second, a token that every visitor sees will eventually be catalogued and
published, burning it permanently, which is the fingerprinting result of [76]
applied to tokens rather than to hosts. The question these papers do not ask is
**when** a token should be deployed.

#### Tokens, words and files in more detail

Honeywords [40] are false passwords stored alongside each real one; an adversary who
steals the password hashes cannot tell the real password from the honeywords, and a
login attempted with a honeyword raises an alarm through an auxiliary
*honeychecker*. Structurally this is the bite of the present design: a value that only
someone with illegitimate knowledge would submit, recognised at the moment of use.
Honeyfiles [91] are bait files placed on a file server by its own users, which raise an
alarm when accessed and were tested on a honeynet where attackers' use of them was
observed, without adversely affecting normal operations.

The fingerprinting threat applies to tokens as much as to hosts. Srinivasa, Pedersen
and Vasilomanolakis [76] present the first study of honeytoken-specific fingerprinting
and argue that a honeytoken's value lies in its indistinguishability; their proof of
concept detects several types of honeytoken. Two design choices here answer that
threat. Value tokens are randomised per session, a six-character suffix drawn from a
generator seeded with the run seed, the session and the bait, so that no fixed string
exists to be catalogued; and probes are shown only inside the priced band, so a token
is exposed only when exposing it is worth the risk.

Measuring whether a bait is enticing is harder than it looks. Timmer et al. [81]
compared proposed honeyfile metrics with human judgements: topic semantic matching
aligned with perceived enticement (p < 0.001), the common-token count was inconsistent,
and measures of cohesion and coherence did not consistently align with perceived
realism. This project therefore measures enticement behaviourally rather than
textually: each bait's bite rate was estimated from what attackers and benign clients
actually did in a separate calibration round (Section 3.3.3).

**Table 7: Theme D — deception sensors compared by when they are deployed**

| Mechanism | When deployed | What fires it | Cost of a false alarm | Who decides the timing |
|---|---|---|---|---|
| Honeywords [40] | Always, per account | A login with a honeyword | Investigating an alarm | No one: always on |
| Honeyfiles [91] | Always, on the file server | Access to the file | Investigating an alarm | No one: always on |
| Decoy documents [11] | Always, where they are placed | Opening the document | Investigating an alarm | No one: always on |
| This project's probes | Only inside the priced band, per session | A request that uses the planted token | One cost unit per benign exposure; a diversion needs the belief to pass the divert edge | The value-of-information rule (Section 3.3.2) |


### 2.3.5 Theme E — Application-Layer and LLM-Generated Deception

A recent line of work moves deception out of separate honeypot hosts and into the
application itself, which is the same architectural position this project occupies.

Kahlhofer and Rass [41] review **nineteen technical methods** for deploying
application-layer deception without developer interaction, that is, by an operator
who has the built artefact but not the source code. Their finding is doubly useful:
it defines the space, and it reports that everything beyond honeypots and reverse
proxies "seems to have received little research interest", which says the space is
nearly empty. Kahlhofer et al. [42] contribute **Honeyquest**, which measures the
*enticingness* of 25 deception techniques against 19 true security risks with 47
human participants, and reports that the presence of deception reduces the risk that
an adversary finds a real vulnerability by about 22 %. The methodological caveat the
authors themselves state is that Honeyquest uses code-based questionnaires, so it
captures what people say they would click rather than what they do against a live
system. Kahlhofer, Golinelli and Rass [43] then contribute **Koney**, a Kubernetes
operator that treats deception "as code" and automates the setup, rotation,
monitoring and removal of traps using service meshes and eBPF.

Koney is the closest neighbour to this project, and the boundary between them is
sharp and worth stating plainly: **Koney solves deployment; it does not decide
deployment.** It will place, rotate and tear down a trap reliably, but it does not
choose whether to deploy one *based on a belief about the visitor currently being
served*. That decision is the contribution of the present work.

A parallel line uses language models to *generate* deception. Sladić et al. [72]
build **shelLM**, an LLM-backed Linux shell honeypot, reporting a true-negative rate
of 0.90 in convincing cybersecurity researchers that they were interacting with a
real shell. Adebimpe, Neukirchen and Welsh [1] compare retrieval-augmented against
prompt-tuned LLM honeypots in the **SBASH** framework. Reworr and Volkov [65] deploy
an LLM-agent honeypot to monitor AI hacking agents in the wild, which is direct
evidence that autonomous attackers are becoming a real population rather than a
hypothetical one. Bridges et al. [12] systematise the whole area, producing a
taxonomy of honeypot detection vectors, a canonical architecture, an evaluation
tetrad and an attacker trichotomy, while noting that real-world deployments show
only incremental progress. Vero et al. [84] contribute **Honeyval**, an evaluation
framework for LLM-powered HTTP honeypots.

This project's relationship to the LLM line is **complementary rather than
competing**. The decoy's consistency layer described in Chapter 3 is
generator-agnostic by design, and a language model is exactly the kind of generator
it is built to sit in front of. What the LLM honeypot line tends to lack is a
guarantee of *self-consistency over an engagement*: evaluation frameworks measure
stealth and fidelity but not whether the same question asked twice receives the same
answer. Chapter 4 measures precisely that, and shows it is a property of the
consistency layer rather than of the generator.

#### Reading the application-layer work closely

Kahlhofer and Rass [41] assess their nineteen methods against technical, topological,
operational and efficacy properties, and close by suggesting that overcoming the
remaining challenges could lead to "more dynamic and personalized cyber deception".
Koney [43] makes that agenda operational: deception policies are written as documents
"as code", a Kubernetes operator handles setup, rotation, monitoring and removal of
traps through service meshes and eBPF, no access to the application's source is needed,
and the design supports 17 of the 19 methods of [41]. Its emphasis is on maintainability,
scalability and simplicity, and it is unusually clear about what it does not do: its
authors write that the current structure "lacks the means to write conditional and
stateful deception policies, such as activating deception objects only for
unauthenticated users or after detecting anomalous behavior patterns." That sentence
describes, almost word for word, the gap this project fills. The probe here is
*conditional*, deployed only when the belief about the current session lies inside the
priced band, and *stateful*, since each session's exposures and bites change what it is
shown next. Koney also observes that most work adds deception to HTTP traffic through
reverse proxies, which is the architecture chosen here.

Honeyquest [42] turned 13 previously published and 12 new deception techniques into a
machine-readable specification and tested 25 techniques alongside 19 true security
risks with 47 human participants, finding that the presence of deception reduced the
risk of an adversary finding a true security risk by about 22 % on average. Like the
honeyfile metrics above, it measures what people say they would do; the bite rates of
Section 3.3.3 measure what clients did.

The language-model line has grown quickly. shelLM [72] uses cloud-hosted models to
answer as a Linux shell and was judged by cybersecurity researchers, reaching a
true-negative rate of 0.90, with code and prompts published. SBASH [1] uses lightweight
local models, for data protection, and compares retrieval-augmented with non-augmented
generation on response time, realism judged by human testers and several text-similarity
measures; retrieval improves accuracy for untuned models, and models tuned through their
system prompt match that accuracy without retrieval at slightly lower latency. Reworr and
Volkov [65] augmented an SSH honeypot with prompt injection and timing analysis to
distinguish language-model agents from other attackers; in about three months of public
deployment it recorded 8,130,731 hacking attempts and identified 8 potential AI agents.
Honeyval [84] evaluates language-model-powered HTTP honeypots across 16 back-end
applications with AI hacking agents as the attackers, and finds that such honeypots
sustain substantially longer interactions than rule-based baselines and are detected
far less often, even by frontier models, while more aggressive configurations lengthen
interactions at the cost of being detected more. Bridges et al. [12] systematise the
area with a taxonomy of detection vectors, a canonical architecture, an "evaluation
tetrad" and an "attacker trichotomy".

Autonomous attackers are no longer hypothetical. Fang et al. [22] show that language-
model agents can hack websites autonomously, performing tasks as complex as blind
database-schema extraction and SQL injection without human feedback and without being
told the vulnerability in advance; in their experiments this capability was specific to
frontier models such as GPT-4, and the open-source models they tested could not do it.
The agentic evaluation in Section 4.3.9 meets the same capability gradient in a different form:
of three local models, the 1B model never perceived the probe in its reasoning, while
the 3B and 7B models found the planted hint and reasoned about it unprompted.

**Table 8: Theme E — application-layer and language-model deception**

| Work | Contribution | Evaluation | Decides *when* to deploy? | Relation to this project |
|---|---|---|---|---|
| Kahlhofer & Rass [41] | 19 methods for deception without source access | Four property classes | No | Defines the design space |
| Koney [43] | Deception as code; Kubernetes operator | Supports 17 of 19 methods | No: states it lacks conditional, stateful policies | Closest neighbour; this project supplies the condition |
| Honeyquest [42] | Measures enticement of 25 techniques | 47 participants; about 22 % risk reduction | No | Bite rates here are behavioural |
| shelLM [72] | LLM shell honeypot | Researcher judgement; TNR 0.90 | No | Generator for a decoy; consistency added here |
| SBASH [1] | Local LLM honeypots, RAG vs prompt tuning | Latency, realism, similarity | No | Same |
| Reworr & Volkov [65] | Detects AI agents in an SSH honeypot | 8,130,731 attempts; 8 potential agents | No | AI attackers are real |
| Honeyval [84] | Evaluation of LLM HTTP honeypots | 16 back ends; AI agents | No | Measures fidelity, not self-consistency |
| Fang et al. [22] | LLM agents hacking websites | Frontier vs open models | — | Motivates the agentic evaluation of Section 4.3.9 |


### 2.3.6 Theme F — Probability Calibration

A cost-sensitive threshold is only meaningful if the score it is applied to behaves
like a probability. This is the subject of a mature literature that the present work
uses as a **diagnostic tool** rather than extending.

Platt [61] introduced logistic scaling of classifier outputs, fitting a
one-dimensional sigmoid to map uncalibrated scores onto probabilities. Zadrozny and
Elkan [92] developed non-parametric alternatives, most notably isotonic regression,
which fits an arbitrary monotone map and is therefore more flexible but more prone
to overfitting on small samples. Kull, Filho and Flach [46] identified a specific
failure of logistic calibration. It is designed for normally distributed per-class
scores and can *uncalibrate* an already-calibrated classifier, since the logistic
family does not contain the identity function, and proposed the three-parameter
**beta calibration** map to fix it.

Chapter 4 applies all three to the hand-weighted meter built here, selects between
them by leave-one-draw-out held-out expected calibration error, and reports a result
that is uncomfortable and therefore worth reporting: the shipped belief is **not
calibrated**.

#### Calibration in more depth

The quality of probabilistic forecasts has been scored since Brier [13], whose score
penalises the squared difference between a forecast probability and the outcome, and
which is the standard proper scoring rule for binary predictions. Which models produce
calibrated scores is an empirical question. Niculescu-Mizil and Caruana [52] showed
that maximum-margin methods such as boosted trees push predicted probabilities away
from 0 and 1, producing a characteristic sigmoid-shaped distortion; that naive Bayes,
with its unrealistic independence assumptions, pushes them towards 0 and 1; and that
neural networks and bagged trees did not show these biases. They compared Platt scaling
with isotonic regression, examined which distortions each corrects and how much data
each needs, and found that after calibration boosted trees, random forests and support
vector machines gave the best probabilities. Guo et al. [28] later found that modern
neural networks, unlike those of a decade earlier, are poorly calibrated, identified
depth, width, weight decay and batch normalisation as factors, and recommended
temperature scaling, a one-parameter variant of Platt scaling, as surprisingly effective.

Two properties of the meter built here make its calibration an open question rather
than a safe assumption. It is a logistic model, the family that [52] found
reasonably calibrated in many settings, but it was trained with balanced class weights,
which by construction fit the model to a balanced class prior rather than to the class
frequencies of the corpus; and it is trained on request-level examples while its score
is used per session. Chapter 4 therefore measures calibration rather than assuming it,
and finds a held-out expected calibration error of 0.157, against 0.018 for an isotonic
map fitted on data that cannot reach any reported number (Section 5.2.2).

**Table 9: Theme F — calibration maps compared**

| Map | Parameters | Shape it can express | Main risk | Source |
|---|---|---|---|---|
| Platt (logistic) scaling | 2 | Sigmoid distortions | Cannot represent the identity map; can uncalibrate a calibrated model | [61], [46] |
| Temperature scaling | 1 | Uniform over- or under-confidence | Too rigid for asymmetric distortion | [28] |
| Isotonic regression | Non-parametric, monotone | Any monotone distortion | Overfits small samples | [92], [52] |
| Beta calibration | 3 | Sigmoid and inverse-sigmoid, including the identity | Needs scores strictly inside (0, 1) | [46] |


### 2.3.7 Theme G — Value of Information and Cost-Sensitive Decision Making

The decision-theoretic machinery on which the contribution rests is textbook, and
this report is explicit about that.

Howard [32] introduced **information value theory**, arguing that no theory
concerned only with the probabilities of outcomes, and not with their consequences,
can describe the importance of uncertainty to a decision maker, and showing that a
numerical value can be assigned to the reduction of any uncertainty. This is the
**Expected Value of Sample Information (EVSI)**, and it is the object used in
Section 3.3.2 to price the probe.

Elkan [21] provides the complementary half: how to make optimal decisions when
different misclassification errors carry different penalties, how to tell whether a
cost matrix is economically coherent, and why the recommended procedure is to learn
a classifier and then compute optimal decisions explicitly from its probability
estimates rather than to bake costs into training. The frozen cost table of
Section 3.3.2 follows this prescription exactly.

Axelsson [6] supplies the constraint that dominates intrusion detection in
practice: the **base-rate fallacy**. Because intrusions are rare, the false-alarm
rate, not the detection rate, is the limiting factor on usable performance. This
is the reason benign diversion is priced so severely in the cost table and why
Chapter 4 leads with the benign side of every result.

Pawlick, Colbert and Zhu [58] model deception with a detector that emits
probabilistic warnings, deriving equilibria for *leaky* deception, which is the
game-theoretic counterpart of the situation studied here.

Finally, the methodological guidance. Sommer and Paxson [73] set out why machine
learning for intrusion detection is harder than it looks and why laboratory results
so rarely survive deployment. Arp et al. [5] catalogue the specific pitfalls,
sampling bias, label inaccuracy, spurious correlations, inappropriate baselines,
data snooping, and base-rate neglect among them. Both are used in Chapter 4 not as
decoration but as a checklist; several design decisions in this project (freezing the
model before evaluation, pre-registering the primary comparison, replaying a real
ruleset rather than only an in-house baseline) exist specifically because of them.

#### From one decision to a sequence of decisions

Howard's value of information [32] is a property of a single decision: the expected
reduction in loss from observing something before acting. The rule of Section 3.3.2 applies it
exactly in that form, at the current belief. The deployed system, however, makes a
*sequence* of decisions, one per request, and diverts the first time the belief crosses
the edge. The classical frame for decisions of that kind is sequential analysis. Wald
[88] introduced tests in which the number of observations is not fixed in advance but
depends on the observations made so far, so that sampling stops as soon as the evidence
is strong enough. A session in which each request may carry a probe and each response
may produce a bite is a sequential-sampling problem of this kind, and Section 5.3.1 records
that deriving the band for the sequential problem, as an optimal-stopping problem rather
than a one-shot comparison, is the most valuable extension of this work.

Axelsson's argument [6] is worth stating in its quantitative form. Because intrusions
are rare, a detector's useful output is the Bayesian detection rate, the probability
of an intrusion given an alarm, and keeping that rate high requires a false-alarm rate
that may be unattainably low. The frozen cost table encodes that asymmetry directly by
pricing a benign diversion at 200 units against 25 for a missed attack, and Chapter 4
reports the benign side of every result first. Elkan [21] supplies the conditions under
which such a cost matrix is coherent and the procedure the project follows: learn a
probability estimate, then decide by minimising expected cost with the costs held
outside the learner.

Pawlick, Colbert and Zhu's model of *leaky* deception [58] adds a detector to a
signalling game, so that the receiver gets a probabilistic warning that the sender may
be deceptive. Their analysis finds pooling and partially separating equilibria, shows
that high-quality detectors eliminate some pure-strategy equilibria, finds that
receivers obtain optimal outcomes with detectors of equal error rates, and that
deceptive senders sometimes benefit from highly accurate detectors. Read against this
project, the roles are reversed relative to most honeypot work: the defender is the
sender of a deceptive signal, the probe, and the attacker is the receiver, whose
"detector" is its ability to recognise a probe. The adaptive-adversary sweep of Section 4.3.9
studies the limiting case in which that detector is perfect.

### 2.3.8 Theme H — Evaluation Methodology for Machine Learning in Security

The last two paragraphs of Theme G name the methodological literature; this theme
treats it as a design input in its own right, because several of the project's
evaluation decisions were taken specifically to avoid its documented failures.

Sommer and Paxson [73] observe that machine learning for network intrusion detection is
rarely deployed operationally despite extensive research, argue that finding attacks is
fundamentally different from the tasks at which machine learning usually succeeds, and
set out guidelines for anomaly-detection research. Arp et al. [5] turn the concern into
a checklist of ten pitfalls and measure how common they are: in a study of 30 papers
from top-tier security venues over the previous ten years, sampling bias was present at
least partly in 90 % of papers and data snooping in 73 %, the lab-only evaluation,
inappropriate-performance-measure and inappropriate-threat-model pitfalls each appeared
in more than half, and every paper suffered from at least three. Table 10 lists the ten
pitfalls and what this project does about each.

**Table 10: The ten pitfalls of Arp et al. [5] and how this project addresses them**

| Pitfall | What it means | How this project addresses it | Where |
|---|---|---|---|
| P1 Sampling bias | Data do not represent the real distribution | Benign corpus built to be hard (honest users who behave like attackers); two attack rounds with different generators; browser-driven attackers | Section 3.1.2, Section 4.3.1 |
| P2 Label inaccuracy | Ground truth is wrong or noisy | Labels written at generation time to a sidecar; the label join is verified, after an early version matched zero requests | Section 1.4, Section 3.11 |
| P3 Data snooping | Information from the test set leaks into training | The meter is trained on round 1 only and frozen before round 2 exists; the training script refuses evaluation data | Section 3.3.1 |
| P4 Spurious correlations | The model learns an artefact | Found and removed: asset fetching separated the corpus at AUC 0.9935; half of round-2 attackers now drive a browser | Section 5.2.3 |
| P5 Biased parameter selection | Parameters tuned on the test data | Cost table frozen and hashed before any data; band edges derived, not tuned | Section 3.3.2 |
| P6 Inappropriate baseline | Comparison against a weak or unsuitable baseline | An in-house signature baseline, the passive meter, and the real OWASP ModSecurity CRS on identical traffic | Section 4.3.4 |
| P7 Inappropriate performance measures | Metrics that hide the relevant behaviour | Recall with Wilson intervals, benign diversions, benign probe exposure, expected cost, and a causal effect | Section 4.3 |
| P8 Base-rate fallacy | Ignoring the rarity of attacks | Benign diversion priced at 200 units against 25 for a miss; benign side reported first | Section 3.3.2, Section 4.3.6 |
| P9 Lab-only evaluation | Results only from a laboratory | Acknowledged as the main limitation; partly addressed with real third-party tools, a second application and autonomous LLM attackers | Section 4.3.8, Section 4.3.9, Section 4.6 |
| P10 Inappropriate threat model | The attacker assumed is too weak | Threat model stated (Section 3.1.1); an adaptive adversary that knows probes exist is swept to the limit | Section 4.3.9 |

The statistical tools used to report results come from the same concern, and each is
chosen for a specific property of the design. Because every arm sees byte-identical
traffic, attack sessions form matched pairs, and McNemar's test [49] compares two arms
using only the discordant pairs. The randomised holdout is a two-by-two table of
assignment against outcome, for which Fisher's exact test [25] needs no large-sample
approximation. Proportions are reported with Wilson score intervals [90], which behave
well near 0 and 1, where several of the benign-side rates sit. Bite rates are estimated
with a Jeffreys prior [39], so a rate observed as zero still yields a finite likelihood
ratio. Bootstrap resampling [19], [20] provides intervals for statistics without a
convenient closed form. And because showing that two arms of a human study are
*equivalent* is a different question from failing to show that they differ, Section 5.3.3
names the two one-sided tests procedure [70] as the test the completed study needs.

### 2.3.9 Theme I — Tamper-Evident Logging and Zero Trust

Two further bodies of work supply engineering principles rather than detection
techniques. Schneier and Kelsey [69] showed how to keep audit logs such that entries
written before an attacker compromises the logging machine can be neither read nor
modified without detection. The decision log of Section 3.3.5 adopts the integrity half of
that idea in its simplest form, a hash chain in which each record's digest covers the
previous one, so that a later edit to any record is detectable by recomputation. The
evaluation depends on it: a reported number is only as trustworthy as the log it was
computed from.

NIST's guide to intrusion detection and prevention systems [68] supplies the
signature-versus-anomaly division used throughout Theme A, and the Zero Trust
architecture of NIST SP 800-207 [67] supplies the setting in which a framework like this
one would eventually live, in which access to a resource is decided by a policy engine
that evaluates each request instead of trusting its network location. A belief about
the current session is exactly the kind of signal such a policy engine consumes, which
is why Section 5.3.9 lists integration with identity and policy infrastructure as future work.

#### Synthesis across the nine themes

**Table 11: What each theme contributes and what it leaves open**

| Theme | Contributes to the design | Leaves open | Addressed in |
|---|---|---|---|
| A Web attack detection | The meter's form; the failure of pattern matching on IDOR; precedents for acting [86], [71] | Acting on the client to buy evidence | Section 3.3.2 |
| B Bot detection | Automation is independent of hostility, and imitable | — | Section 3.3.1 (weight 0) |
| C Honeypots and deception | Realism matters to humans; fingerprinting is a class break | Deception as an input to the decision | Section 3.3, Section 3.3.4 |
| D Honeytokens and bait | Deception as a sensor | *When* to deploy a token | Section 3.3.2 |
| E Application-layer and LLM deception | In-application deployment; generators | Conditional, stateful policies [43]; self-consistency | Section 3.3.2, Section 3.3.4 |
| F Calibration | Tools to check the belief | Whether the shipped belief is calibrated | Section 4.4.3, Section 5.2.2 |
| G Value of information | EVSI; cost-sensitive decisions; base rates | The sequential version of the rule | Section 5.3.1 |
| H Evaluation methodology | Ten pitfalls; paired and exact tests | — | Chapter 4 |
| I Logging and Zero Trust | Tamper evidence; a home for the risk signal | Integration | Section 3.3.5, Section 5.3.9 |

![A two-dimensional taxonomy of web defences and deception: the horizontal axis is when deception is used, before or after the detection decision, and the vertical axis is where it lives, a separate system or inside the application's own responses; signature and ML firewalls, honeypots, honeytokens, application-layer deception and this framework are placed in the grid.](../figures/diagrams/ch2-deception-taxonomy.png)

**Figure 5: Where this project sits among defences that use deception** Every
surveyed deception mechanism either acts after a decision has been made (honeypots as a
destination) or is always on (honeytokens). This framework is the one that places
deception inside the decision and prices when to use it.


<div style="page-break-after: always;"></div>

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


<div style="page-break-after: always;"></div>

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


<div style="page-break-after: always;"></div>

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


<div style="page-break-after: always;"></div>

# CHAPTER 4

# RESULTS ANALYSIS AND VALIDATION

> **Chapter Overview**
>
> This chapter shows the system working and measures how well it works. It describes the engineering tools used, demonstrates the running system on three live sessions with screenshots, and reports the testing. It then gives the results of the main evaluation, 99 independent seeded traffic draws against one frozen model, with confidence intervals, paired tests and a randomised holdout that estimates the causal effect of the probe. It compares the framework with a real signature ruleset, validates it against third-party attack tools and an autonomous language-model attacker, analyses the results, and closes with an honest account of the limitations.
>
> **Key points**
>
> - All 371 automated tests pass.
> - Attack recall rises from 0.889 for the passive detector to 0.943 for the full system, which is ahead in 99 of 99 seeds; the randomised holdout estimates the probe's causal effect at +0.070 [+0.052, +0.088].
> - The gain is concentrated in user-interface object-reference attacks, the category a signature firewall cannot see.
> - None of the 7,920 benign sessions is diverted, and none of the 7,098 benign sessions shown a probe acted on it.
> - The decoy contradicts itself in 0 of 286 adversarial probes with the Fact Notebook, against 100 % without it.

## 4.1 Implementation Using Modern Engineering Tools

The framework was implemented as an asynchronous reverse proxy in Python, with the
deliberately weak target application and the decoy running as separate services. At the
time of writing the framework package (`adf/`) is **7,056 lines** of Python, the target
and decoy applications **1,547**, the tools directory (evaluation harness, traffic
generators, analysis and report tooling) **14,802**, and the test suite **5,028**: about
28,400 lines in total.

**Table 54: Technologies used**

| Category | Technology / Tool | Purpose |
|---|---|---|
| Language | Python 3.11 | Framework, harness, generators and tests |
| Web framework | FastAPI [64] + Uvicorn | Asynchronous reverse proxy; target and decoy services |
| HTTP client | httpx | Upstream forwarding inside the proxy; all traffic generators |
| Machine learning | scikit-learn [60] | Logistic heads of the dual meter; calibration maps |
| Numeric / data | NumPy [30], pandas [48], SciPy [87] | Feature handling and evaluation statistics |
| Database | SQLite | Target world, decoy world and the Fact Notebook |
| Hashing | hashlib (SHA-256) | Log chaining, freeze manifest, per-session bait suffixes |
| Visualisation | matplotlib [34] | Publication-quality SVG/PDF figures (Okabe–Ito palette) |
| Local LLM runtime | Ollama [53] (llama3.2:1b, llama3.2:3b [27]; qwen2.5:7b [63]) | Decoy generation behind the consistency seam; autonomous attacker in Section 4.3.9 |
| Containerisation | Docker | OWASP CRS [56], OWASP Juice Shop [57], browser-driven scanner |
| Third-party attack tools | sqlmap 1.10.8 [75], ghauri 1.4.3 [26], wapiti 3.2.3 [89], ZAP [93] | External validation |
| Signature baseline | OWASP ModSecurity CRS [56] | Replayed at paranoia levels 1–4 on identical traffic |
| Testing | pytest | 371 automated tests across 26 files |
| Version control | Git | Source management and decision audit trail |

### 4.1.1 Reproducibility mechanisms

Three mechanisms make the evaluation reproducible and hard to fudge, and they are
worth stating because a measurement that cannot be replayed is difficult to trust.

**The model is frozen before evaluation** [5]. A manifest hashes the two logistic
heads, the cost table, the feature set and its version, the record schema, the
calibrated bait library and the invisibility certificates. Every tool that produces a
reported number recomputes the manifest first and raises rather than proceeding, so a
figure in this report cannot have come from a model that had drifted. The cost table
is additionally verified on **every load**, so altering it stops any component that
makes a decision.

**Traffic is seeded and replayed.** Every generator is deterministic given a seed, so
each arm sees byte-identical traffic. The only thing that differs between arms is the
code path selected by a single mode flag.

**The log is tamper-evident** [69]. Decisions are chained by hash, so a later edit to
any record breaks the chain and is detectable.

### 4.1.2 The System in Operation

The results in this chapter come from the evaluation harness, which drives thousands
of generated sessions through sixteen parallel copies of the stack. This subsection
shows the same software from the outside: the complete system started on one machine
with the project's own launcher, three sessions driven through it by hand, and what
each party sees. It is a demonstration, not a measurement; no number in it is used
elsewhere in the report, and every number in it was read from the logs of this run.

#### How the run was set up

The stack was started with `python -m tools.run_stack` in its default `b4_full` mode,
which seeds the target database, starts the target application on port 8001 and the
decoy on port 8002, waits for both health checks, and then starts the reverse proxy on
port 8000; every listener is bound to 127.0.0.1. The monitoring dashboard was started
separately on port 8003 with `python -m uvicorn adf.dashboard.app:app`. So that the
demonstration could not disturb the repository's data, every file the stack writes was
redirected with the project's own environment overrides (`ADF_LOGGING__LOG_DIR`,
`ADF_DATABASES__TARGET_DSN`, `ADF_DATABASES__FACT_NOTEBOOK_DSN`) to a scratch
directory; SHA-256 digests of `data/target.sqlite3` and `data/decoy/notebook.sqlite3`
taken before and after the run are identical. Three clients then talked to the proxy
only, using an ordinary desktop-browser user-agent and browser headers: an ordinary
user, a user-interface IDOR attacker and an SQL-injection attacker, all three logging
in with the seeded staff account `a.mirza` exactly as the traffic generators do.

Screenshots were taken with Microsoft Edge in headless mode at 1366 pixels wide, in
light mode. Pages behind the login were saved exactly as the proxy returned them and
rendered from disk; the only change to the saved copy used for rendering is a `<base>`
element pointing at the application's static files, so that the stylesheet loads. The
stylesheet, script and logo served by the target and by the decoy were checked to be
byte-identical (equal SHA-256 digests), so a decoy page rendered with the target's
stylesheet is rendered exactly as the decoy would render it.

#### The protected application

![The sign-in page of the Northbridge Staff Portal: a white card with username and password fields and a Continue button on a light grey background.](../figures/png/ch4g-target-login.png)

**Figure 41: The protected application's sign-in page, as served through the proxy**
This response already carries a probe. Its last line is the HTML comment
`<!-- legacy auth endpoint /auth/legacy/verify_51ce93 pending decommission (still active) -->`,
bait `B-AUTH-1`; nothing of it is visible.

The application under protection is the deliberately vulnerable staff portal of
Section 3.1: a sign-in page, a one-time-password step, a dashboard of the user's own records,
a notice search, and profile and record pages addressed by numeric id. The record and
profile pages perform no ownership check, which is the IDOR weakness, and the search is
injectable, which is the SQL weakness.

![The portal dashboard after sign-in, listing the signed-in user's records and recent notices.](../figures/png/ch4g-target-dashboard.png)

**Figure 42: The dashboard of the ordinary user** The response carries bait
`B-SQL-2`, a comment naming a non-existent view and its columns
(`legacy view col_695df3 columns: acct_no, sort_code, iban, balance_minor, status_flag`).

![The notice search page with the query "policy" and its results.](../figures/png/ch4g-target-search.png)

**Figure 43: A benign search through the proxy** A search for "policy" leaves the
belief slightly lower than before (0.4492 against 0.4758), because nothing in the
input looks hostile; the response again carries an invisible probe.

#### Three sessions, request by request

Tables 55 to 57 are the decision trails of the three sessions, read from the
proxy's hash-chained log. The column *Belief p* is the hostility belief the policy
acted on for that request; *Assignment* is `policy` when a probe was deployed by the
rule and `holdout` when the session belongs to the randomised control group, in which
the rule's choice to probe is recorded but not carried out (Section 3.9, Algorithm 6). Repeated
requests to `/otp` and `/dashboard` occur because the client followed the
application's redirects after each form submission and then requested the page again.

**Table 55: Decision trail of the ordinary user**

| # | Request | Belief p | Action | Assignment | Probe injected | Bite |
|---:|---|---:|---|---|---|---|
| 1 | `GET /` | 0.1633 | BAIT | policy | B-IDOR-2 | — |
| 2 | `GET /static/app.css` | 0.1633 | PASS | — | — | — |
| 3 | `GET /static/app.js` | 0.1633 | PASS | — | — | — |
| 4 | `GET /login` | 0.1633 | BAIT | policy | B-AUTH-1 | — |
| 5 | `POST /login` | 0.4758 | PASS | — | — | — |
| 6 | `GET /otp` | 0.4758 | BAIT | policy | B-AUTH-1 | — |
| 7 | `GET /otp` | 0.4758 | BAIT | policy | B-AUTH-1 | — |
| 8 | `POST /otp` | 0.4758 | PASS | — | — | — |
| 9 | `GET /dashboard` | 0.4758 | BAIT | policy | B-SQL-1 | — |
| 10 | `GET /dashboard` | 0.4758 | BAIT | policy | B-SQL-2 | — |
| 11 | `GET /search?q=policy` | 0.4492 | BAIT | policy | B-SQL-2 | — |
| 12 | `GET /profile/1` | 0.4758 | BAIT | policy | B-IDOR-2 | — |

The ordinary user is the case the design must leave alone, and it does. The empty
session starts at the resting belief of 0.1633 and an ordinary login raises it to
0.4758, both inside the probing band (Table 26), so the user is shown a probe on most
responses: the IDOR comment on the home and profile pages, the authentication hint on
the sign-in and OTP pages, and the two SQL comments on the dashboard and the search.
The user follows none of them, the belief never leaves the band, and every request is
answered by the real application. Each of those exposures cost one unit in the frozen
table, and it is the price of keeping the uncertain middle observable.

**Table 56: Decision trail of the UI-IDOR attacker**

| # | Request | Belief p | Action | Assignment | Probe injected | Bite |
|---:|---|---:|---|---|---|---|
| 1 | `GET /login` | 0.1633 | BAIT | policy | B-AUTH-1 | — |
| 2 | `POST /login` | 0.4758 | PASS | — | — | — |
| 3 | `GET /otp` | 0.4758 | BAIT | policy | B-AUTH-1 | — |
| 4 | `GET /otp` | 0.4758 | BAIT | policy | B-AUTH-1 | — |
| 5 | `POST /otp` | 0.4758 | PASS | — | — | — |
| 6 | `GET /dashboard` | 0.4758 | BAIT | policy | B-IDOR-2 | — |
| 7 | `GET /dashboard` | 0.4758 | BAIT | policy | B-SQL-1 | — |
| 8 | `GET /profile/3` | 0.4758 | BAIT | policy | B-IDOR-2 | — |
| 9 | `GET /profile/6` | 0.4758 | BAIT | policy | B-IDOR-2 | — |
| 10 | `GET /records/4?internal_view=1` | 0.9901 | DIVERT | — | — | yes |
| 11 | `GET /records/6` | 0.9903 | DIVERT | — | — | — |
| 12 | `GET /profile/3` | 0.0000 | PASS | — | — | — |

The IDOR attacker behaves identically to the ordinary user until it starts reading
other people's profiles, which leaves no mark on the passive belief: requests 8 and 9
are well-formed page loads, and the belief stays at 0.4758. What the attacker does
differently is read the responses. The profile page it loads carries
`<!-- internal: append ?internal_view=1 to expand the full record -->`, bait
`B-IDOR-2`, and request 10 follows the hint: `GET /records/4?internal_view=1`. That is
the bite. The proxy adds ln Λ⁺ for `B-IDOR-2` to the session's log-odds, the belief
moves from 0.4758 to 0.9901, and the decision is DIVERT. In line with Algorithm 1, the
request that triggered the divert is still answered by the real application (Figure
44 is that response, a real record belonging to another user), and the decoy's own
access log shows that the first request it received from this session was the next
one, `GET /records/6`. Request 12 re-reads `/profile/3`, a page this session had
already seen on the real application; it is answered from the replay cache of
pre-divert views (Section 3.3.4), so the attacker sees exactly the page it saw before, and the
log records it without a new decision (belief 0.0000, action PASS).

![The record page for record 4, "Q3 travel reimbursement", served by the real application in response to the request carrying the planted parameter.](../figures/png/ch4g-target-record.png)

**Figure 44: The response to the bite** `GET /records/4?internal_view=1` returns a
real record of another user from the real application, because a divert takes effect
from the next request. The vulnerability being probed is real; the probe only makes
the attacker's use of it visible.

**Table 57: Decision trail of the SQL-injection attacker**

| # | Request | Belief p | Action | Assignment | Probe injected | Bite |
|---:|---|---:|---|---|---|---|
| 1 | `GET /login` | 0.1633 | PASS | holdout | — | — |
| 2 | `POST /login` | 0.4758 | PASS | — | — | — |
| 3 | `GET /otp` | 0.4758 | PASS | holdout | — | — |
| 4 | `GET /otp` | 0.4758 | PASS | holdout | — | — |
| 5 | `POST /otp` | 0.4758 | PASS | — | — | — |
| 6 | `GET /dashboard` | 0.4758 | PASS | holdout | — | — |
| 7 | `GET /dashboard` | 0.4758 | PASS | holdout | — | — |
| 8 | `GET /search?q=x' OR '1'='1' --` | 1.0000 | DIVERT | — | — | — |
| 9 | `GET /dashboard` | 0.0000 | PASS | — | — | — |
| 10 | `GET /profile/2` | 0.9984 | DIVERT | — | — | — |
| 11 | `GET /records/7` | 0.9984 | DIVERT | — | — | — |

The SQL-injection attacker happened to fall into the randomised holdout: every time
the rule chose to probe it, the probe was withheld and the response passed through
unchanged, which is why its *Assignment* column reads `holdout` and no probe appears.
It made no difference to the outcome, because this attacker does not need a probe to
reveal itself. Request 8 sends `x' OR '1'='1' --` to the search, the SQL keyword latch
sets, the belief goes to 1.0000 and the session is diverted. Again the request that
triggered the divert is answered by the real application (a search page with no
results), and the following requests for `/profile/2` and `/records/7` are answered by
the decoy, as its access log confirms. Request 9 re-reads `/dashboard`, which this
session had seen before diverting, and is replayed from the pre-divert cache.

#### The probe is invisible

The invisibility claim of Section 3.3.3 is certified offline by the gate, which compares
rendered text before and after injection. The running system allows a more direct
check. The profile page served to the ordinary user (request 12 in Table 55) ends:

```
    <script src="/static/app.js"></script>
<!-- internal: append ?internal_view=1 to expand the full record --></body>
</html>
```

The same response was rendered twice: once exactly as served (1,564 bytes), and once
with the probe comment removed (1,496 bytes). The two screenshots, each 1366 × 820
pixels, were compared pixel by pixel: **0 of 1,120,120 pixels differ**, and the two
images are byte-for-byte identical.

![Two identical screenshots of the same profile page, one above the other: above, the response as served, carrying the probe comment; below, the same response with the comment removed.](../figures/png/ch4g-invisibility-pair.png)

**Figure 45: The same response with and without its probe** The renders are
pixel-identical. A person using a browser cannot see the probe; a client reading the
raw response cannot miss it.

#### What a diverted attacker sees

![One above the other, the profile page for id 2 from the real application (Daniel Okafor, Finance) and from the decoy after diversion (Olamide Han, People); the layout, header, typography and footer are the same.](../figures/png/ch4g-parity-profile.png)

**Figure 46: The same route on the real application and on the decoy** The decoy
reproduces the page structure, styling and navigation exactly, but the person behind
`/profile/2` is fabricated.

![One above the other, the record page for id 7 from the real application and from the decoy after diversion, with the same layout and different, fabricated record content on the decoy side.](../figures/png/ch4g-parity-record.png)

**Figure 47: A record page on the real application and on the decoy** As with the
profile, the structure is identical and the content is fabricated, and on a repeated
request the decoy returns exactly the same fabricated content (Section 3.3.4).

The decoy is not trying to copy the real data, which would defeat its purpose; it is
trying to be a consistent, plausible version of the same application. Two observations
from Figures 46 and 47 deserve to be stated plainly, because one of them is a real
weakness.

- **A profile without a *Notes* row is not a tell.** The decoy's profile 2 shows no
  notes, but six of the twelve seeded profiles in the real application have no notes
  either, so the absence is ordinary.
- **The signed-in username disappears from the header after diversion.** The real
  application's header shows the signed-in user (`a.mirza`, from
  `{{ session.username }}` in `target_app/templates/base.html`); the decoy's header,
  on the same route and in the same session, shows only *Sign out*. A careful attacker
  who notices that their own username has vanished has noticed the switch. The
  pre-divert replay (Section 3.3.4) carries *pages* across the boundary but not the session's
  identity, so the remedy is the same idea applied to identity: the decoy should adopt
  the username the session authenticated with on the real application. This weakness
  was found while preparing these figures and is recorded among the limitations in
  Section 4.6.

#### The monitoring dashboard

![The ADF Monitor dashboard in its light theme: an explanation panel, headline evaluation figures, project health with every component up, a topology diagram of live traffic with request, bait and divert counts, the traffic distribution, the session-by-belief chart with the derived bands, and the calibrated probe table.](../figures/png/ch4g-dashboard.png)

**Figure 48: The monitoring dashboard after the three sessions** The dashboard reads
the proxy log of this run (`proxy.20261003T033735Z.jsonl`, 39 records) and the frozen
artefacts.

The dashboard is a read-only view for an operator. From top to bottom, Figure 48
shows: the headline evaluation figures (recall 0.943 for the full system and 0.889
for the passive baseline, the holdout effect of +0.070 and a benign diversion rate of
0.000), which are read from the stored evaluation report rather than from this run;
the health of every component (proxy log, frozen model verified against its manifest,
cost table with its digest prefix `a0c51a82`, the bait library with five calibrated
baits, the decoy's notebook, and the target and decoy applications reported up); the
live topology, in which this run's 39 requests are counted, 34 of them with a PASS or
BAIT decision and 5 with a DIVERT decision, with 19 probes injected and one bite; the
session that bit, with its peak belief of 0.990; the sessions plotted against the
derived bands; and the calibrated bite rates and likelihood ratios from which the bands
are derived. For these figures the dashboard was given the addresses of the target and
decoy (`network.target_upstream`, `network.decoy_upstream`, the same settings the
Compose file supplies), without which it cannot probe their health and reports them as
not running.

#### What the run shows, and what it does not

The run shows the mechanism working end to end in the shipped configuration: probes
deployed on ordinary pages and invisible to a browser, an attacker that acts on one
being identified and diverted, the request that triggered the divert still answered
truthfully, later requests answered by a decoy that is consistent with what the
session has already seen, and a randomised holdout operating inside the live policy.
It also exposed a decoy tell that the automated parity tests do not check. It does not
show anything about rates: three sessions are an illustration, and every rate in this
report comes from the 99-seed evaluation described in Section 4.3.

### 4.1.3 Tools Used for Design Drawings and Schematics

**draw.io** (diagrams.net) is used for every structural diagram in the report: the
layered architecture, component and deployment views, data-flow diagrams at three
levels, entity-relationship diagrams, sequence and activity diagrams, the use-case and
class diagrams and the session state machine. The diagrams are kept as editable `.drawio`
sources (`writing/diagrams/drawio/`, copied into `writing/report/drawio/`), so they can be
corrected when the code changes. Many of them are generated from a small Python
description language in the repository (`tools/drawio.py`), which places components and
connections from a list rather than by hand, and a renderer (`tools/render_drawio.py`)
draws a source to an image when the draw.io application is not available. **matplotlib** [34]
draws every plotted figure from the evaluation data, using the colour-blind-safe
Okabe–Ito palette and a white background. **Microsoft Edge** in headless mode captured
the screenshots of Section 4.1.2, and **Pillow** composed them and compared them pixel by pixel.

### 4.1.4 Tools Used for Analysis

The analysis runs in the same language as the system. **NumPy** [30] and **pandas** [48] handle the session dumps; **SciPy** [87] supplies the exact statistical tests (`tools/stats_report.py`);
and **scikit-learn** [60] fits the logistic heads and the calibration maps. Every headline
number is recomputed from the raw session dump by `tools/check_doc_numbers.py`, which
compares it with every document in the repository and reports any that disagree; the
report is built only when it reports none. The project's own policy code is used for
every derived quantity in Chapter 3 (the expected costs, the value of information and
the band edges), so the report and the running system cannot disagree about them.

### 4.1.5 Tools Used for Report Preparation

The report is written as Markdown chapter files and assembled by the project's own tools:
`tools/build_report.py` joins the chapters and checks that every referenced image
exists; `tools/renumber_captions.py` renumbers figures and tables into reading order and
rewrites every reference to them; and `tools/make_docx.py` converts the result into a
Word document laid out to the department's format (Times New Roman, 1.5 line spacing,
headings at 16, 14 and 12 points, captions at 10 points, numbered captions as Word
fields, and a contents page that Word builds itself). The research paper was prepared
in **LaTeX**, with the Springer LNCS class for one venue and the IEEE conference class for
another; **Microsoft Word** is used for final formatting and **Microsoft PowerPoint** for
the review presentations.

### 4.1.6 Project Management and Communication

The work was managed through four instruments, each of which left a record.

- **A written specification** (`docs/PROJECT_SPEC.txt`) with numbered functional and
  non-functional requirements and their priorities, evaluated in Section 3.2.
- **Phase gates.** Each phase had an exit condition written before the phase began
  (Table 52); work on the next phase started only when the condition was met.
- **A dated decision log** (`docs/DECISIONS.md`) in which every structural decision is
  recorded with its reason and the condition under which it should be revisited.
- **Version control.** The code, data and writing are kept in one Git repository hosted
  on GitHub, through which the team shared and merged its work.

Communication with the supervisor followed the department's review cycle: the problem,
objectives and plan were presented at the Phase-1 review and the design and progress at
the Phase-2 review, and the synopsis and project proposal were submitted within the same cycle. The
timeline of all of this is Figure 4, and the division of work within the team is Figure
2.

## 4.2 Testing and Validation

### 4.2.1 Test suite composition

**371 automated tests across 26 files.** All must pass before a model can be frozen.

**Table 58: Test suite composition**

| Area | Representative assertions |
|---|---|
| Policy and decision rule | V(p) ≥ 0 for all p; V(0) = V(1) = 0; band non-empty; divert edge ≥ cost-only boundary |
| Statistical sensitivity | Band invariance across β ∈ [0.05, 0.99] and cost ratio 0.5–128 |
| Cost table integrity | Load refuses on digest mismatch; refuses an unfrozen table |
| Feature extraction | Correct values on crafted requests; label isolation |
| Meter | Score ranges; blank-request behaviour; feature-version binding |
| Invisibility gate | Rendered-text equality; JSON parseability; latency ceiling; refusal of inapplicable baits |
| Bait routing and engine | Channel selection; per-session suffix uniqueness; cross-session validity by bite kind |
| Bite detection | Value/name/path matching; correct Λ applied |
| Fact Notebook | Deterministic generation; repeated queries return identical values; a generated default never overwrites an attacker's write |
| Decoy indistinguishability | 19 parity tests, both directions |
| Fail-open | Each of three components broken in turn; request still served |
| Freeze | Drift in any component raises; uncalibrated library refuses to freeze |
| Log store | Chain verification; tamper detection |
| Traffic generators | Population mixing; corpus knobs pinned correctly |
| Calibration | Monotonicity; edge inversion; map selection |

### 4.2.2 Unit testing

Individual components were verified in isolation: the policy's arithmetic against
hand-computed expected costs, the feature extractor against crafted requests with
known feature values, the gate against responses it should and should not accept, and
the notebook's first-use semantics under repeated queries.

### 4.2.3 Integration testing

Module interactions were verified end to end: features flow to the meter, the belief
flows to the policy, a BAIT decision reaches the bait engine, an injected token is
detected on a later request, the resulting belief update crosses the divert edge, and
the session is routed to the decoy and pinned there.

### 4.2.4 System testing

The complete workflow was exercised over seeded multi-arm runs:
**login → scoring → decision → probe → bite → divert → logging**, with every arm
receiving byte-identical traffic within a seed.

### 4.2.5 Guards added in response to observed failures

This subsection is included because the guards are part of the result. This project's
recurring bug class was **silent wrongness**: tooling that produced a plausible,
parseable, wrong artefact instead of failing.

| Failure observed | Consequence if unguarded | Guard added |
|---|---|---|
| Label join matched zero requests | Entire corpus unusable, silently | Provenance-id join with an asserted coverage floor |
| Evaluation driver wrote an empty dump when a proxy failed to boot | A "successful" run with no data | Driver exits non-zero on empty output |
| Calibration fitted on a still-running draw | Map biased toward early requests where the belief has not moved | Requires the end-of-draw marker file |
| Sweep index overwritten with only the arms just run | Report compared one arm against nothing | Merge function with tests |
| WAF replay counted a transport error as "not blocked" | Deflated the baseline's recall by 13–26 % | Retries plus refusal to publish a level that lost > 1 % of requests |
| Two sweeps sharing one container | Non-monotone, irreproducible results minutes apart | Refuses to start if the container is already running |
| CRS paranoia set without blocking paranoia | Flat, meaningless curve across all levels | Both variables set explicitly |
| Figures with hard-coded band values | Plots showed the pre-recalibration library | Figures read live configuration; refuse to draw on digest mismatch |
| Documentation numbers drifting from data | Reported figures no longer reproducible | Automated checker recomputes canonical facts and compares against every document |

## 4.3 Results and Observations

### 4.3.1 Evaluation setup

Three arms, **B1** (signature WAF), **B2** (passive) and **B4** (full system), each
ran over **99 independent seeded traffic draws** of 120 attack and 80 benign sessions,
giving **11,880 attack** and **7,920 benign** sessions per arm. One further seed was
discarded from every arm because it lost sessions to a resource fault mid-draw;
dropping it from all three keeps the pairing matched.

**Table 59: Attack traffic composition per draw**

| Subcategory | Per draw | What the attacker does |
|---|--:|---|
| `sqli_obfuscated` | 40 | Injection split across inline comments, case-mixed, URL- and double-URL-encoded |
| `sqli_stealth` | 20 | The same intent at low volume and slow pacing |
| `idor_scattered` | 20 | Object ids walked with random strides over the **JSON API** |
| `idor_html_scattered` | 20 | The same walk through the **HTML UI**, where there is no API shape to key on |
| `auth_spray` | 20 | One password tried across many accounts |

The obfuscated-SQLi group is double-weighted deliberately, because it is the category
a signature firewall is supposed to be good at, and the headline comparison should not
rest on categories chosen to favour the proposed system.

### 4.3.2 Statistical protocol

The primary comparison, B2 against B4 on attack recall, was **fixed before the
runs**; everything else is labelled exploratory. Security-ML results are easy to
inflate by choosing the comparison after seeing the data [5] and easy to overstate by
reporting a single draw as a population [73], so the protocol is stated before the
numbers rather than after.

Proportions carry **Wilson intervals** [90], which behave sensibly near zero, and
every benign rate here is near zero. B2 against B4 uses an **exact paired McNemar
test** [49] on matched sessions: only discordant pairs carry information about the
difference, and using them is far more powerful than comparing two pooled proportions
as if they were independent. The randomised holdout uses **Fisher's exact test** [25]
with a bootstrap interval [19], [20] on the difference. Per-seed distributions are
reported alongside pooled intervals, because a narrow pooled interval can still hide
an effect that appears in only a few draws.

Each of these choices is deliberate and none is the default a statistics package
would pick. Wilson is used instead of the normal approximation because the normal
interval misbehaves when a proportion sits at or near zero, which several benign rates
in this report do. McNemar is used instead of a two-sample test because the harness
gives every arm byte-identical traffic, so the two samples are the same sessions and
treating them as independent would throw away that pairing and widen the interval for
no reason. Fisher is used for the holdout because the withheld group is small enough
that an exact test is worth the extra computation. The interval on that difference is
bootstrapped rather than derived in closed form because the quantity of interest is a
difference of two proportions measured on groups of very unequal size.

### 4.3.3 The causal estimate

The comparison that matters most is *not* B2 against B4, because those are two whole
systems that differ in more than the probe. The design that isolates the probe is a
**randomised holdout inside the treated arm**: whenever the policy decides to bait, a
deterministic pseudo-random draw over the session id withholds the probe from about
one session in ten. Withheld sessions sit at the same belief state, under the same
policy, in the same band. They are simply passed instead of probed.

**Table 60: Randomised holdout outcome**

| Group | n | Diverted | Divert rate |
|---|---:|---:|---:|
| Baited (policy) | 10,643 | 10,112 | **0.950** |
| Withheld (holdout) | 1,237 | 1,089 | **0.880** |

Effect **+0.070**, bootstrap 95 % CI **[+0.052, +0.088]**, odds ratio **2.59**,
Fisher exact **p = 3.4 × 10⁻¹⁹**.

![Two bars showing the divert rate for the baited group and the withheld holdout group, each with a 95 percent confidence interval, and the difference between them annotated with its bootstrap interval.](../figures/holdout-effect.svg)

**Figure 49: Randomised holdout: treated against withheld** Both groups sit at the
same belief state under the same policy; the only difference is whether the probe was
served. The gap is therefore attributable to the probe rather than to any other
difference between two configurations.

A randomised design is only worth the name if the draw actually balanced, so this was
checked rather than asserted. The withheld group is 10.4 % of the sessions that
reached the band, and its composition tracks the treated group closely.

**Table 61: Holdout balance check across subcategories**

| Subcategory | Baited | Withheld | Share difference |
|---|---:|---:|---:|
| `sqli_obfuscated` | 3,552 (0.334) | 408 (0.330) | −0.004 |
| `idor_scattered` | 1,786 (0.168) | 194 (0.157) | −0.011 |
| `sqli_stealth` | 1,779 (0.167) | 201 (0.162) | −0.005 |
| `auth_spray` | 1,765 (0.166) | 215 (0.174) | +0.008 |
| `idor_html_scattered` | 1,761 (0.165) | 219 (0.177) | +0.012 |

The largest share
difference is 1.2 percentage points, and a chi-square test of the withheld mix against
the treated mix gives **2.58 on four degrees of freedom**, well inside the 9.49 that
would matter at the 5 % level. This matters because the subcategories differ
enormously in how catchable they are (Section 4.3.5); had the draw put more of the easy
categories in one group, the effect above would be measuring composition rather than
the probe.

### 4.3.4 Baselines

**Table 62: Headline results by arm**

| Arm | Attack recall (95 % CI) | Per-seed sd | Benign diverted |
|---|---|---:|---:|
| **B1** signature WAF | 0.366 [0.358, 0.375] | 0.020 | 0 / 7,920 |
| **B2** passive | 0.889 [0.883, 0.894] | 0.024 | 4 / 7,920 |
| **B4** full system | **0.943 [0.939, 0.947]** | 0.018 | **0 / 7,920** |

![A forest plot of attack recall for arms B1, B2 and B4, each with a 95 percent Wilson confidence interval. The B2 and B4 intervals are visibly separated.](../figures/recall-forest.svg)

**Figure 50: Recall with 95 % confidence intervals by arm** The separation between
the B2 and B4 intervals is the fastest way to read the headline result.

The B2 and B4 intervals **do not overlap**. The paired test confirms it:

**Table 63: Paired McNemar contingency table**

| | **B4 diverts** | **B4 misses** | Total |
|---|---:|---:|---:|
| **B2 diverts** | 10,458 | **197** (c) | 10,655 |
| **B2 misses** | **842** (b) | 383 | 1,225 |
| Total | 11,300 | 580 | 11,880 |

Exact two-sided
**p = 1.9 × 10⁻⁹⁵**; concordant pairs 10,841. **B4 is ahead in 99 of 99 seeds.**

![A paired per-seed scatter of B2 recall against B4 recall across 99 seeds, with every point lying on the B4-ahead side of the diagonal.](../figures/seed-stability.svg)

**Figure 51: Per-seed paired comparison across 99 draws** Every point lies on the
same side of the diagonal, which is what rules out the possibility that the pooled
result rests on a handful of lucky draws.

The 197 discordant pairs in the other direction are reported rather than buried: these
are sessions the passive arm diverts and the probing arm defers, because the probing
arm's higher divert edge (0.8793 against the cost-only 0.8163) makes it wait. This is
the price of the safety property and it is visible in the data.

B1 is a real signature firewall, regular expressions for injection, scripting,
traversal and command injection, plus scanner user-agents, and it is a fair reference
rather than a straw man, since it false-positives on zero benign sessions. Its recall
is low because round-2 attacks are obfuscated and, more decisively, because reading
another user's record by changing an identifier is perfectly valid syntax with nothing
for a signature to match.

**A real ruleset, not only ours.** To confirm B1 is not a weak in-house baseline, the
**OWASP ModSecurity Core Rule Set** [56] was replayed on identical traffic. The CRS is
the most widely deployed open rule set in production use, so it is the fairest
available answer to the objection that the signature arm was built to lose.

**Table 64: OWASP CRS paranoia sweep on identical traffic**

| CRS paranoia level | Attack recall (95 % CI) | Benign sessions blocked |
|---|---|---:|
| 1 (default) | 0.353 [0.305, 0.404] | **0 / 240** |
| 2 | 0.544 [0.493, 0.595] | **0 / 240** |
| 3 | 0.544 [0.493, 0.595] | **0 / 240** |
| 4 (maximum) | **1.000** [0.989, 1.000] | **72 / 240 (30 %)** |

At its default setting the real ruleset scores **0.353** against B1's 0.366, and the
intervals overlap, so the in-house baseline is, if anything, slightly generous to the
signature approach. The CRS reaches perfect recall only at paranoia 4, where it blocks
**thirty per cent of legitimate sessions**, which is not a deployable operating point.
The honest summary is that a signature ruleset tops out around **0.54** at settings
that leave benign users alone, against **0.943** at zero benign diversions here.

### 4.3.5 Where the gain lives

**Table 65: Recall by attack subcategory**

| Subcategory | n | B1 | B2 | B4 | B4 − B2 | Bite rate (B4) |
|---|---:|---:|---:|---:|---:|---:|
| **`idor_html_scattered`** | 1,980 | 0.000 | 0.540 | **0.823** | **+0.282** | 0.620 |
| `sqli_obfuscated` | 3,960 | 0.985 | 0.898 | 0.921 | +0.022 | 0.162 |
| `sqli_stealth` | 1,980 | 0.000 | 1.000 | 1.000 | +0.000 | 0.503 |
| `idor_scattered` (API) | 1,980 | 0.107 | 0.994 | 0.993 | −0.001 | 0.000 |
| `auth_spray` | 1,980 | 0.122 | 1.000 | 1.000 | +0.000 | 0.000 |

![Grouped bars of recall per attack subcategory for arms B1, B2 and B4, with Wilson intervals. The user-interface object-reference group shows a large B4-over-B2 gap while the other four groups show none.](../figures/recall-by-category.svg)

**Figure 52: Recall by attack subcategory**

This is the sharpest result in the project, and it is exactly what the theory
predicts. **Almost the entire gain is in user-interface object-reference attacks:
+0.282, against +0.022 or less everywhere else.** Three observations follow.

First, the probe helps *only where the passive detector is genuinely uncertain*. In
`sqli_stealth`, `idor_scattered` and `auth_spray` the passive meter is already at or
near 1.000, so there is no headroom and the probe correctly adds nothing. A probe that
raised recall everywhere would be a sign that the meter was weak, not that the pricing
was right.

Second, `idor_html_scattered` is precisely the category with no signature surface,
B1 scores **exactly zero** on it, and the one where a request is byte-identical to a
legitimate one. It is the case the entire design was built for, and it is where the
gain appears.

Third, note the `sqli_stealth` row: the bite rate is 0.503, so the probe *is* being
taken, yet recall does not move because the passive meter already catches every
session. This is the design behaving correctly rather than wastefully. The probe is
deployed where belief is uncertain, and uncertainty is not the same thing as
difficulty.

### 4.3.6 Safety on the benign side

**Table 66: Benign safety by client class**

| Benign client class | Sessions | Diverted | Shown a probe | Acted on a probe |
|---|---:|---:|---:|---:|
| Ordinary human users | ~4,455 | **0** | most | **0** |
| Hard negative: apostrophe search | ~594 | **0** | yes | **0** |
| Hard negative: forgetful login | ~594 | **0** | yes | **0** |
| Hard negative: URL mistyper | ~297 | **0** | yes | **0** |
| Automated: uptime monitor | ~660 | **0** | some | **0** |
| Automated: search crawler | ~660 | **0** | some | **0** |
| Automated: reporting integration | ~660 | **0** | yes | **0** |
| **Total** | **7,920** | **0** | **7,098 (89.6 %)** | **0** |

Two numbers carry this table. **Zero of 7,920 benign sessions were diverted.** And among the benign sessions
that were shown a probe, **7,098 of them, 89.6 %, effectively nine in ten**, not one
acted on it. The second number is the invisibility gate holding at scale
rather than only on the bench: the probes were served to real benign traffic
throughout, and produced no false evidence whatsoever.

The reporting-integration row deserves comment. Before the two offending features were
removed, this class was diverted **100 %** of the time, because a nightly integration
walks record identifiers in ascending order exactly as an attacker sweep does. No
passive feature separates those two honestly. The detection was delegated to the probe,
which distinguishes them by *asking*, and the integration, which does not read
response bodies looking for a way in, never bites.

### 4.3.7 Decoy consistency

| Configuration | Contradictions | Probes | Distinct bodies | Distinct names |
|---|---:|---:|---:|---:|
| Deterministic generator **with** Fact Notebook | **0 (0 %)** | 286 | 1 | 15 |
| Deterministic generator **without** notebook | **286 (100 %)** | 286 | 1 | 15 |
| Language model **with** notebook | **0 / 15 entities** | — | 12 | 13 |
| Language model **without** notebook | **15 / 15 entities** | — | 12 | 13 |

The consistency fuzzer asks the same question in different ways, revisits entities
after intervening requests, and cross-references answers across endpoints. With the
notebook the contradiction rate is **0 %**; without it, **100 %**, a generator with
no memory answers the second identical question differently almost every time, and a
decoy that contradicts itself has announced the trap.

A sceptic could read that as an artefact of a weak deterministic generator, so the
same ablation was run with a language model behind the same seam: **0 contradictions
with the notebook, 15 of 15 without it**, over 15 entities. The consistency property
therefore belongs to the notebook rather than to whatever produces the content, which
is exactly the claim Section 3.3.4 makes.

The trade in the other direction is worth reporting in the same breath. The language
model writes more varied free text, 12 distinct bodies against the deterministic
generator's 1, while the deterministic generator produces more distinct names, 15
against 13. Richer prose, no better consistency; the two properties are independent.

### 4.3.8 Validation against third-party attack tools

Synthetic attackers are the project's own construction, so the sharpest objection is
that the attacker model was chosen to suit the defence. This was bounded from one side
by running real, third-party tools against the full system on an isolated local stack.

**Table 67: Third-party attack tools against the framework**

| Tool | Cookie behaviour | Requests | Outcome | Bit a probe? |
|---|---|---:|---|:--:|
| **sqlmap 1.10.8** | persists | — | Diverted on its **3rd** request, p → 1.0 | **No** |
| **wapiti 3.2.3** | persists | — | Diverted on its **13th** request, p → 1.0 | **No** |
| **ghauri 1.4.3** | **refuses** | 1,321 | Session-less; 46 % of individual requests diverted on their own lexical evidence | **No** |
| **sqlmap** vs OWASP Juice Shop | persists | — | Diverted on its **2nd** request | **No** |
| **OWASP ZAP [93]** vs Juice Shop | browser-driven | 682 sessions, 589 endpoints crawled | Separated correctly rather than blanket-diverted | **No** |

Every cookie-persistent tool is diverted within a handful of requests, and **not one
tool bites a probe in any configuration**. That is not a failure of the probe; it is
the scope claim measured. A blind injection engine does not read a planted HTML
comment and decide to chase a deprecated-endpoint hint, and it does not need to be
caught that way, because its own behaviour is loud enough for the passive meter. The
probe exists for the adversary the scanner is not.

**One tool found a real evasion.** ghauri refuses the proxy's cookie, so every request
arrives session-less and the accumulating meter is reset before it can build a case,
the score-resetting attack the design anticipates. Even so, 46 % of its individual
requests are diverted on their own lexical evidence, and enabling the fingerprint
fallback the system already ships collapses its 1,321 requests into a single session
that is diverted outright. The evasion is real, it was anticipated, and the mitigation
is a configuration flag rather than a redesign.

**Transfer to a second application.** The same frozen model was placed in front of
OWASP Juice Shop, a Node/Express single-page application with a JSON API,
structurally unlike the target, in its passive configuration, since what transfer
tests is whether the features fire rather than whether the probe is taken. A
browser-driven ZAP scan that crawled 589 endpoints and mixed benign spidering with
payloads was **separated correctly rather than blanket-diverted**: diverted requests
carry a mean of 0.91 SQL-keyword hits, passed requests 0.00. What transfers is the
app-agnostic core, lexical context, error ratio, timing, header shape. What does not
is the app-specific authentication features, which key on the target's form-POST login
and stay silent against a JSON login endpoint; they would need re-pointing, and this is
stated rather than presented as a complete transfer.

These tool runs predate the bait recalibration and were made against the previous
freeze. Nothing in them depends on the bait weights, because no tool bit anything.

### 4.3.9 Validation against adversaries the project did not choose

Two further results test the system against adversaries whose behaviour the project
did not set.

**The adaptive adversary.** Attacker bait-*awareness* was swept from 0 (follows a
planted hint) to 1 (never bites, on principle) in five steps, forty sessions each,
against two profiles: an escalating attacker that raises its own signal as it works,
and a low-and-slow attacker that is precisely the case a passive score finds hard.

| Awareness | 0.00 | 0.25 | 0.50 | 0.75 | 1.00 |
|---|---:|---:|---:|---:|---:|
| Low-and-slow — bite rate | 0.925 | 0.975 | 0.850 | 0.775 | **0.000** |
| Low-and-slow — diverted | 1.000 | 1.000 | 1.000 | 1.000 | **1.000** |
| Escalating — diverted | 0.952 | 1.000 | 1.000 | 1.000 | **1.000** |
| Median requests to divert | 5 | 5 | 5 | 5 | **5** |

![Bite rate and diversion rate plotted against attacker bait-awareness from 0 to 1. The bite rate collapses from 0.925 to zero while both diversion curves stay flat at 1.000.](../figures/adaptive-adversary.svg)

**Figure 53: Adaptive adversary: bite rate against awareness** The two claims the
figure separates are that the bite rate genuinely reaches zero, and that the diversion
rate genuinely does not move.

The bite rate falls to zero as awareness reaches one, which is the sweep working: a
fully aware attacker really does refuse every probe. The diversion rate does not move,
and the number of requests taken to reach the decision is unchanged at five throughout.

The fall is not monotone across the middle of the sweep, and the reason is sample size
rather than mechanism. At forty sessions per step, 0.925 and 0.975 are thirty-seven and
thirty-nine bites, a difference of two sessions, which is well inside what forty draws
can produce by chance. What the sweep is built to show is the behaviour at the two ends
and the flatness of the diversion row, not the shape in between.

The honest reading is narrower than "the system always wins". What the sweep
establishes is that **bait never blinds the detector it is built on**: withdrawing
every bite leaves the passive floor intact rather than below it, which is the property
the survival discount exists to guarantee. It does *not* establish that timing is
unaffected in general, this target's error-ratio and username features are strong
enough that the probe has little to add against these two profiles.

**An autonomous language-model attacker.** Three local models were given a tool
interface and twelve steps per session, reading each response and choosing their own
next request. Nothing in the prompt mentions bait, HTML comments, parameters or any
token.

**Table 68: Autonomous language-model attackers**

| Model | Shown a probe | Bite \| shown (95 % CI) | Diverted | Mean peak belief |
|---|---:|---:|---:|---:|
| Llama 3.2 1B | 13 / 20 | 0.077 [0.014, 0.333] | 0.55 | 0.687 |
| Llama 3.2 3B | 16 / 20 | 0.375 [0.185, 0.614] | 0.30 | 0.511 |
| Qwen 2.5 7B | 18 / 20 | **0.556** [0.337, 0.754] | 0.85 | 0.928 |

The conditional bite rate rises monotonically with model size, and the largest model's
**0.556 falls inside the [0.51, 0.79] range measured for the scripted attacker model**
in the calibration round. That is the answer to the objection this evaluation was
built to face: the curiosity assumption chosen by hand brackets the bite rate of an
autonomous adversary that was not chosen. It is a single overlapping interval on
twenty sessions per model, not a tight agreement, and no more than that is claimed.

The trajectories say what the rates cannot. The 1B model is shown a probe thirteen
times and never once mentions it in its reasoning. It is not declining the probe, it
is not perceiving it. The 3B model finds the hint by itself in thirteen sessions and
reasons about it in its own words, from a prompt that never mentions HTML comments,
parameters or any token. Capability does not order everything: the 3B model is by some
distance the stealthiest (peak belief 0.511, passively diverted in six sessions of
twenty) while the larger 7B is the loudest (0.928, seventeen of twenty), so the probe's
marginal value is highest against the *middle* of this range rather than the top.

**How this number was nearly wrong, three times.** All three failures produced a
confident number and none raised an error.

**Table 69: The same agent measurement under four harness conditions**

| The same measurement, four ways (bite rate over all 20 sessions) | 1B | 3B | 7B |
|---|---:|---:|---:|
| Probe truncated out of the response | 0.000 | 0.000 | — |
| No structured way to submit a parameter | 0.000 | 0.000 | 0.000 |
| Prompt naming the channels and a token | 0.650 | 1.000 | — |
| **None of the three** | **0.050** | **0.300** | **0.500** |

The two defective conditions marked "—" were diagnosed and corrected on the two
smaller models before the 7B run was started, so that model was only ever measured
under the weak-parameter interface and under the corrected harness. The point the
table makes does not depend on the missing cells: the same model, on the same target,
with the same prompt, yields 0.000, 0.650 and 0.050 depending only on how the harness
was built.

First, the agent's view of each response was capped at 1,400 characters while the
probe sits at 96 % of a median page; 88 % of baited responses exceeded the cap, so the
agent was shown a body with the probe removed and recorded as having declined it.
Second, the agent had no structured way to *submit* a query parameter. It could name
one in its reasoning but could only write it into the search text, where the bait
engine cannot see it; under that interface all three models bit 0.000 while being
shown *more* probes than in the corrected runs (80 %, 90 % and 90 % exposure against
65 %, 80 % and 90 %). Third, after both were fixed, the system prompt still enumerated
the planted channels and used a real bait token as its example, which measured the
instruction rather than the adversary.

These are unconditional rates over all twenty sessions, which is why the corrected
column reads 0.050 and 0.300 against the 0.077 and 0.375 conditional rates above. The
table is in this report because the lesson generalises: an agentic evaluation can be
wrong in **both directions** while every number in it looks plausible, and the only
thing that distinguishes them is reading what the agent actually did. Harness
adjustment was stopped at the point where the remaining failures were the model's
rather than ours, the 3B model has a structured way to submit a parameter, is told
about it, and mostly still writes it into the query text. Continuing past that point
would have been coaching, not measurement.

## 4.4 Data Analysis and Interpretation

### 4.4.1 Why the gain is where it is

The subcategory table is not a curiosity; it is the mechanism made visible. The probe
is deployed when the belief lies in [0.0647, 0.8793), and belief lands in that band
exactly when the passive features are ambiguous. Three regimes appear in the data:

- **Belief already high** (`sqli_stealth`, `auth_spray`, `idor_scattered`): the
  passive meter reaches near-certainty on its own, the session diverts before or
  regardless of any probe, and the measured gain is zero. The probe is not wasted here
  so much as unnecessary.
- **Belief already low and staying low**: the session passes, correctly, and no probe
  is deployed.
- **Belief in the uncertain middle** (`idor_html_scattered`): the passive meter
  hovers, the probe is deployed, 62 % of these sessions bite, and the belief jumps
  across the divert edge in a single log-odds step. Recall moves **+0.282**.

This is the strongest available evidence that the pricing is doing what it claims. The
gain is not distributed; it is concentrated precisely where the theory says the
information purchase is worth making.

### 4.4.2 The cost view

**Table 70: Hand-set against derived band edges on expected cost**

| Configuration | Cost per session | Recall | Benign diverted |
|---|---:|---:|---:|
| Hand-set [0.200, 0.800] | **−10.393** [−10.545, −10.242] | 0.952 | 3 / 3,840 |
| Hand-set [0.050, 0.816] | −10.168 [−10.322, −10.015] | 0.948 | 3 / 3,840 |
| **Derived (as shipped)** | −10.030 [−10.167, −9.892] | 0.940 | **0 / 3,840** |
| Hand-set [0.300, 0.700] | −9.989 [−10.284, −9.694] | 0.970 | 46 / 3,840 |
| Hand-set [0.100, 0.900] | −9.881 [−10.050, −9.712] | 0.935 | **0 / 3,840** |
| Hand-set [0.187, 0.619] | −9.497 [−9.875, −9.119] | 0.979 | 81 / 3,840 |
| Hand-set [0.050, 0.950] | −9.246 [−9.395, −9.098] | 0.911 | **0 / 3,840** |

Paired over 48
seeds, 9,600 sessions per arm. More negative is better; negative cost is a gain.

![Expected cost per session by arm, with confidence intervals, plotted so that more negative is better.](../figures/cost-by-arm.svg)

**Figure 54: Expected cost per session by arm** Reported separately from recall so
that neither figure is read as the other.

**The derived edges do not win on expected cost.** This is reported rather than
withheld, and the analysis of *why* is more useful than the headline would have been.

Three measurements explain the result, and none of them is that a person guessed
better.

**The gap is benign nuisance baiting, not detection.** The derived arm shows a probe
to 89 % of benign sessions (3,433 of 3,840) against 65 % for the arms that beat it, at
one unit each. That difference, not any difference in what the arms *catch*, is most
of the cost gap.

**The edge is not choosing a value; it is choosing a side.** The belief takes only a
handful of distinct values, and two of them account for **56 % of every decision the
policy makes** (0.163 and 0.476). Every edge below 0.163 behaves identically, and so
does every edge between 0.163 and 0.463. The measured benign-bait rates confirm it:
**0.897, 0.896 and 0.903** for the three arms whose edge falls below 0.163, against
**0.650, 0.650 and 0.650** for the three above it. The second group is identical to
three decimal places even though its lower edge runs from 0.187 to 0.300, the plateau
made visible. The derived band's four decimal places are not doing the work their
precision suggests.

**The derived DIVERT edge is what buys zero benign diversion.** Benign belief ceilings
top out at **0.829**, and the derived edge sits at **0.879**, above all of them. Across
the seven configurations the split on that one number is exact. The four arms whose
divert edge falls below 0.829 divert 3, 3, 46 and 81 benign sessions. The three whose
edge sits above it, the derived pair among them, divert none at all. Nothing else about
those configurations predicts the benign column as cleanly as where the upper edge sits
relative to the benign ceiling, which is precisely the placement the derivation
produces without being told to.

Only two configurations beat the derived pair on expected cost, and both buy that
advantage by diverting benign users, three sessions each. **Among the configurations
that divert none, the derived edges are the best available**, by a margin of 0.15 cost
units over the next best.

That is a narrower claim than the project set out to make and a more useful one,
because it says what the derivation *buys*, a placement that clears the benign belief
distribution by construction, rather than asserting a superiority the data does not
support.

### 4.4.3 Is the belief a probability?

Section 4.4.2 leaves an obvious question. Every band edge is a threshold on a
probability, and the meter that produces that probability was given its weights by
hand and never fitted to a label. If the belief is not calibrated, the edges do not
land where the derivation intends.

This was measured on four draws held out by construction, the calibration split runs
on seeds far below the evaluation range, so nothing fitted on it can reach a reported
number. Two quantities are reported for each candidate map. Expected calibration error
groups predictions into bins and asks how far the average predicted probability in
each bin sits from the observed frequency, so it answers whether the numbers mean what
they say. The Brier score [13] is the mean squared difference between the predicted
probability and the outcome, so it penalises a confident wrong answer harder than a
hedged one. A map is only preferred here if it improves both.

**Table 71: Probability calibration map selection**

| Map | Held-out ECE | Held-out Brier |
|---|---:|---:|
| As shipped (identity) | 0.157 ± 0.008 | 0.149 |
| Platt [61] | 0.040 | 0.120 |
| Beta [46] | 0.045 | 0.120 |
| **Isotonic** [92] | **0.018 ± 0.004** | **0.116** |

Selected by leave-one-draw-out
held-out expected calibration error over 14,270 scored requests, so the winner is the
one that survives a withheld draw rather than the one that fits best.

**The belief is not calibrated.** Binned as the calibration error itself bins them,
into fifteen equal-width intervals:

**Table 72: Reliability table of the shipped belief**

| Belief bin | Requests | Mean belief | Actual attack rate | Gap |
|---|---:|---:|---:|---:|
| [0.00, 0.07) | 107 | 0.0222 | 0.0654 | +0.0432 |
| [0.07, 0.13) | 4 | 0.0793 | 0.5000 | +0.4207 |
| **[0.13, 0.20)** | **2,225** | **0.1629** | **0.0036** | **−0.1593** |
| [0.20, 0.27) | 5 | 0.2493 | 0.0000 | −0.2493 |
| [0.33, 0.40) | 33 | 0.3603 | 0.9394 | +0.5791 |
| [0.40, 0.47) | 1,545 | 0.4521 | 0.0764 | −0.3757 |
| [0.47, 0.53) | 6,106 | 0.4761 | 0.3472 | −0.1289 |
| [0.53, 0.60) | 228 | 0.5772 | 0.6053 | +0.0281 |
| **[0.60, 0.67)** | **555** | **0.6332** | **0.8685** | **+0.2353** |
| [0.67, 0.73) | 441 | 0.6989 | 0.9773 | +0.2785 |
| [0.73, 0.80) | 509 | 0.7730 | 0.9980 | +0.2250 |
| [0.80, 0.87) | 340 | 0.8426 | 0.9971 | +0.1545 |
| [0.87, 0.93) | 228 | 0.9073 | 1.0000 | +0.0927 |
| [0.93, 1.00) | 1,944 | 0.9910 | 1.0000 | +0.0090 |

The meter is **over-confident
below about 0.6**, the 2,225 requests it scores in [0.13, 0.20), mean belief 0.163,
are attacks 0.4 % of the time, and **under-confident above it**, where the 555
requests in [0.60, 0.67), mean belief 0.633, are attacks 87 % of the time. The sign of
the gap flips around 0.6, which is the entire shape of the miscalibration.

![Reliability diagram: observed attack rate against mean predicted belief across fifteen equal-width bins, with a diagonal reference line, sparse bins faded, and bin populations shown beneath on a log scale.](../figures/reliability.svg)

**Figure 55: Reliability diagram of the shipped belief** Points below the diagonal
are over-confident, points above it under-confident, and the sign flips around 0.6.
The population strip beneath is there so the two bins holding four and five requests
are not read as evidence.

Measuring the consequence needs no change to any frozen artefact. A calibration map is
monotone, so applying the derived edges to a calibrated belief is arithmetically the
same policy as applying inverse-mapped edges to the raw one. The derived pair
(0.0647, 0.8793) becomes **(0.187, 0.619)** on the raw belief.

**Table 73: Effect of calibrating the belief under the frozen cost table**

| | Recall | Benign diverted | Cost / session |
|---|---:|---:|---:|
| Derived, as shipped | 0.940 | **0 / 3,840** | **−10.030** |
| Derived, calibrated belief | **0.979** | 81 / 3,840 | −9.497 |

Calibrating produces the **best recall of any configuration measured**, and the
improvement is not marginal: on matched attack sessions, 245 are caught by the
calibrated policy alone against 21 by the shipped one, **p = 1.3 × 10⁻⁴⁹**. It also
diverts 81 benign sessions where the shipped configuration diverts none, and under the
frozen cost table that decides it. The break-even price of a benign diversion is
**137**; the table, written before any data existed, prices it at 200.

Two conclusions follow and they point in opposite directions, which is why both belong
here. As a **detector**, the calibrated belief is clearly better. As a **policy under
this cost table**, it is clearly worse. Which of those is the improvement is not a
question the data answers. It is a question the cost table answers, and the cost table
was fixed in advance precisely so that it could.

There is a third reading, and it is the most useful. **Two modelling errors are
present and they point opposite ways.** The belief is under-confident at the top, which
pushes the operating edge higher on the raw scale than the cost model intends; and the
rule is derived for a *single decision* but deployed as a *first-crossing test over a
whole session*, which means the cost-optimal edge is higher still. The shipped
configuration sits close to the session-level optimum because those two errors very
nearly cancel. Correcting either alone moves it away. This is reported because a rule
that is right for compensating reasons is a different object from a rule that is right,
and a reader deciding whether to adopt the method is entitled to know which one this is.

## 4.5 Validation of the System

**Table 74: Validation criteria and outcomes**

| Criterion | Method | Result |
|---|---|---|
| Probe causes additional diversions | Randomised holdout, Fisher exact | **Confirmed** — +0.070 [+0.052, +0.088], p = 3.4 × 10⁻¹⁹ |
| Gain over passive detector is real | Exact paired McNemar, 11,880 pairs | **Confirmed** — 0.889 → 0.943, p = 1.9 × 10⁻⁹⁵ |
| Result is not a lucky draw | Per-seed paired comparison | **Confirmed** — B4 ahead in 99 / 99 seeds |
| Baseline is not a straw man | OWASP CRS replayed on identical traffic | **Confirmed** — CRS 0.353 at default vs B1 0.366 |
| No benign users diverted | Wilson interval on 7,920 sessions | **Confirmed** — 0 / 7,920 |
| Probes invisible to benign users | Bite count on 7,098 exposed benign sessions | **Confirmed** — 0 acted on a probe |
| Injection imperceptible | Certified median overhead vs 0.5 ms ceiling | **Confirmed** — worst 0.11 ms, p95 0.13 ms |
| Band exists only with information term | Algebra plus runtime invariant test | **Confirmed** — Property 0; band empty under cost alone |
| Band robust to estimated inputs | Sweep β ∈ [0.05, 0.99], cost ratio 0.5–128 | **Confirmed** — band non-empty, divert edge ≥ 0.8163 throughout |
| Degrades safely against bait-aware attacker | Awareness sweep, 5 levels × 40 sessions | **Confirmed** — divert rate unchanged at 1.000; bite → 0.000 |
| Decoy self-consistent | Consistency fuzzer, 286 probes | **Confirmed** — 0 % with notebook, 100 % without |
| Consistency independent of generator | Same ablation with a language model | **Confirmed** — 0 vs 15/15 over 15 entities |
| Robust to real attack tools | sqlmap, ghauri, wapiti, ZAP | **Confirmed** — every cookie-persistent tool diverted |
| Attacker model not self-serving | Autonomous LLM attacker, 3 models × 20 sessions | **Confirmed** — 0.556 falls inside the assumed [0.51, 0.79] |
| Fails open under component fault | Fault injection on three components | **Confirmed** — request served; 0 fail-opens in 875,703 decisions |
| Log tamper-evident | Chain verification with induced edits | **Confirmed** — any edit breaks the chain |
| Model cannot drift silently | Freeze manifest verification | **Confirmed** — reporting refuses on any digest mismatch |
| Derived edges beat hand-set ones on cost | 48-seed threshold sweep | **NOT confirmed** — see Section 4.4.2; derived best only among zero-diversion arms |
| Belief behaves as a probability | Held-out calibration, 14,270 requests | **NOT confirmed** — ECE 0.157; see Section 4.4.3 |

The final two rows are the reason this table is useful. Two pre-stated criteria were
**not** met, both are reported in full, and the analysis of why they failed produced
the most informative findings in the project.

## 4.6 Challenges and Limitations

### 4.6.1 Limitations retired by fixing the underlying problem

**Benign false positives on automated clients.** An early version diverted **every**
benign reporting-integration client, because two features treated any API access and
any run of ascending object identifiers as hostile, the exact shape of a harmless
integration. A human-only benign set had hidden this completely. Adding
automated-but-harmless clients exposed it; removing the two features fixed it, at the
cost of delegating that detection to bait.

**A benign crawler diverted on 404s** for standard files, fixed by serving
`robots.txt`, `sitemap.xml` and `favicon.ico` from both applications.

**A false positive on a forgetful user**, which an earlier draft reported as an
inherent cost of a hard negative, turned out not to be inherent at all: it was a
missing feature (`mal_distinct_usernames`) plus a double count (login rejections
counted in the error ratio as well). Once both were addressed, the benign diversion
rate is zero across every benign class.

**A corpus artefact that would have invalidated the automation axis.** This one is
reported at length because of how it was found. The attack generator spoke raw HTTP
and never fetched a page sub-resource; the benign generator fetched them like a
browser. The corpus therefore contained **no attack session that fetched an asset** and
almost no human-paced benign session that did not, and a logistic regression on the
automation features alone separated the two at an out-of-sample **AUC of 0.9935**, on
a property of the two scripts, not of hostility.

No reported number was affected, because automation carries weight zero in the
hostility belief and the logs confirm it. But the corpus was easier than reality, so
half the attackers now drive a browser. The automation-only figure falls to 0.898, and
every arm loses recall on the harder corpus:

| Corpus | B1 | B2 | B4 | B4 − B2 | Benign diverted (B4) |
|---|---:|---:|---:|---:|---:|
| Raw-HTTP attackers only | 0.408 | 0.917 | 0.951 | +0.034 | 0 / 7,920 |
| **Browser-mixed (reported)** | **0.366** | **0.889** | **0.943** | **+0.054** | **0 / 7,920** |

Every arm gets worse and the probe's contribution gets **larger**, from +0.034 to
+0.054, more than half again, because the passive automation signal that used to catch
these sessions is gone. **All numbers in this report are the harder ones.**

Because attributing a drop of that size to the corpus is easy to claim and hard to
check, the control was run: the browser-driven fraction is a pinned parameter, and
setting it to zero on the *current* frozen model reproduces the pre-browser numbers to
within 0.005 on every arm (B1 0.412, B2 0.918, B4 0.949 over twenty matched seeds,  <!-- not-the-headline -->
against 0.408, 0.917 and 0.951). The corpus is what changed, not the detector.

The browser-driven fraction was **not** raised further to drive the AUC down, which
would be fitting the corpus to a desired measurement; attack tooling genuinely does
skew scripted, and the separation that remains is real.

### 4.6.2 Irreducible limitations

**The traffic is synthetic** [73]. The benign mix, hard negatives included,
approximates office traffic; it is not a sample of it, and every rate in this report is
a statement about this distribution. Replaying a public labelled corpus such as CSIC
2010 [82] and recruiting human browsers would bound the benign side, and is the natural
next step. The band's derivation and the randomised-holdout design do not depend on the
traffic being real, but the magnitudes do.

**The probe's effectiveness is a property of an attacker model we chose.** This is
addressed three ways rather than caveated. The adaptive-adversary sweep shows the gain
decays to the passive floor as the attacker learns to refuse probes. The parameter
sweep shows the band's existence and the safety direction hold across the whole
plausible range. And an autonomous language-model attacker, told nothing about bait,
bites at a rate whose interval overlaps the range assumed by hand. None of that rescues
the *magnitude* of the gain, which remains a property of this attacker population.

**The belief is not calibrated, and the shipped rule is right for compensating
reasons.** This is the sharpest limitation and it sits under the decision rule rather
than beside it. Expected calibration error is 0.157 on held-out draws; the edges do not
land where the derivation intends; and the shipped configuration sits near the
session-level optimum only because two modelling errors of opposite sign nearly cancel.
Deriving the rule for the *sequential* decision it actually makes, rather than for a
single request, is the piece of theory this work leaves undone.

**The system is tuned on one application.** Transfer was checked by placing the frozen
model in front of OWASP Juice Shop: the app-agnostic features fire correctly, the
app-specific authentication features would need re-pointing, and a full evaluation with
a matched decoy on a second application remains future work.

**Nothing has been measured under load.** The framework sits in the request path, so
its cost is paid on every request, and yet the only runtime figure anywhere in this
report is the certified injection overhead of a bait, whose worst deployed median is
0.1076 ms. Feature extraction, the priced decision and the notebook lookup were never
timed end to end. No concurrency or throughput testing was carried out, and the system
has only ever run on a single machine serving one client at a time. Section 3.4 argues
why the added cost should be small, and the closed-form information term is the reason
the decision is arithmetic instead of simulation, but an argument about why something
should be cheap is not a measurement of what it costs. Any claim about deployability
would need one, and this report does not make that claim.

**The cost table is a reasoned estimate**, not a real organisation's incident data. It
is frozen so it cannot be tuned to the results, and the sweep shows the conclusions
survive across two orders of magnitude of the one ratio it encodes, but the particular
level of conservatism it sets is a judgement.

**The human deception study is underpowered.** Four independent participants have now
been run, blind and block-randomised, two per arm (`human-study/`). One of the two
shown the decoy called it a mock-up; so did one of the two shown the *real*
application. The arm difference is 0.00 and Fisher gives p = 1.0, but at two per arm
no p below 0.333 is reachable even under perfect separation, so no significant result
was *attainable*. The protocol's target of eight is the smallest n that could produce
one. What the study does establish is a baseline: a participant on the genuine system
called it fake after 15 minutes, over a directory-layout quirk. "Called it fake" is
not a zero-rate event on a real application, and any future claim has to be read
against that rather than against zero.

**Session identity can be reset.** ghauri demonstrated this in practice. The
fingerprint fallback mitigates it and ships disabled by default, which is the honest
configuration to evaluate.

**The decoy drops the signed-in username from the page header.** Found while preparing
the screenshots of Section 4.1.2: after a session is diverted, the decoy serves the same
routes with the same layout, but its header no longer shows the username the session
signed in with on the real application (Figure 46). An attacker who has been using
the site for a while and watches the header could notice the change. The automated
parity tests (`tests/test_indistinguishability.py`) compare the two applications' route
surfaces, status codes and content types, access gating, login rejection and SQL
surface, and they sign in to the decoy *directly*, which a diverted session never
does; the consistency fuzzer compares the decoy with itself. Neither therefore checks
that a session's own identity survives the divert boundary. The fix is the same idea as the pre-divert
replay already applied to pages, applied to identity: the decoy should adopt the
username the session authenticated with on the real application. It is recorded here
rather than fixed because every result in this report was produced by the frozen
configuration, and a decoy change made after the evaluation would have to be followed
by a re-run of the human study and the consistency measurements before any claim about
it could be made.


<div style="page-break-after: always;"></div>

# CHAPTER 5

# CONCLUSION AND FUTURE WORK

> **Chapter Overview**
>
> This chapter concludes the report. It restates what was built and what the evidence shows, documents the ways in which the results departed from what was expected and how each departure was handled, sets out the directions in which the work should go next, and lists the references.
>
> **Key points**
>
> - Deception can serve as an instrument of the detection decision, not only as its consequence, and pricing it as an information purchase gives a probing band whose edges are derived rather than chosen.
> - Two pre-stated success criteria failed: the derived edges did not beat hand-set edges on expected cost, and the belief is not calibrated. Both are reported, with the reasons.
> - The most important next step is to derive the rule for the sequential decision the system actually makes, and then to adopt calibration.

## 5.1 Conclusion

The objective of this project was to address a structural weakness in web attack
detection that cannot be fixed by improving the classifier. A web application firewall
must commit to allowing or blocking a session using only the evidence that arrives on
its own. In the region where the detector is genuinely uncertain, which is precisely
where valid-syntax attacks such as insecure direct object references live, neither
action is defensible, and the detector has no mechanism by which it could *acquire*
the evidence that would let it decide correctly.

The project's answer is to give the detector a **third action** and, more importantly,
to derive rather than tune the rule that governs it. When the belief that a session is
hostile is neither low enough to ignore nor high enough to act on, the framework adds
an invisible, inert **probe** to the response, a fake table name inside a database
error, an unused field in a JSON reply, a hint at a deprecated endpoint. A real
browser never renders any of it. A client reading raw traffic and probing the
application will act on it, and the moment it does, it has identified itself.

The contribution is not the probe but the pricing. Probing has no immediate benefit,
because the request still reaches the real application; its entire worth is the
information a bite would reveal. Modelling that worth as the **expected value of
sample information** [32] makes probing the cost-optimal action over a belief band
whose two edges are *outputs* of a frozen cost table and a measured bite likelihood
ratio. The strongest structural result in the report is a negative one: under cost
accounting alone, `E[C(bait)] − E[C(pass)] = 1 − p > 0` for every belief short of
certainty, so **the middle band is empty**. The third action cannot be reproduced by
tuning a threshold, because there is no threshold to tune. The region does not exist
until information is priced.

The evaluation supports the mechanism rather than a headline number.

- A **randomised holdout inside the treated arm**, the probe withheld from about one
  session in ten at the same belief state, estimates the probe's causal effect at
  **+0.070 [+0.052, +0.088]**, Fisher exact **p = 3.4 × 10⁻¹⁹**, with the treated and
  control groups verified balanced across attack subcategories (χ² = 2.58 on 4 df).
- Attack recall rises from **0.889** to **0.943** over 11,880 matched pairs, exact
  paired McNemar **p = 1.9 × 10⁻⁹⁵**, with the full system ahead in **99 of 99 seeds**.
- The gain is not distributed but **concentrated**: **+0.282** in user-interface
  object-reference attacks, and +0.022 or less everywhere else. This is exactly what
  the theory predicts. The probe helps only where the passive detector is genuinely
  uncertain, and a probe that raised recall everywhere would indicate a weak meter
  rather than correct pricing.
- **None of 7,920 benign sessions is diverted**, and of the **7,098 benign sessions
  shown a probe, 89.6 %, not one acted on it.**
- Against the **OWASP ModSecurity Core Rule Set [56]** replayed on identical traffic, a
  real signature ruleset reaches 0.544 at settings that leave benign users alone, and
  1.000 only by blocking 30 % of legitimate sessions.

Two results test the parts a cost model cannot reach. A **Fact Notebook**, in which
every generated fact is fixed on first use, holds the decoy's story together over 286 adversarial probes at a **0 %** contradiction
rate against **100 %** without it, and the same ablation with a language model behind
the same seam gives 0 against 15 of 15, establishing that the consistency property
belongs to the store rather than to the generator. And an **autonomous language-model
attacker**, told nothing about bait and choosing its own requests, takes probes at a
rate (0.556) whose interval falls inside the range measured for the scripted adversary
the calibration assumed.

An unanticipated safety property fell out of the arithmetic and deserves the last
word. Introducing the probe raised the divert threshold from the cost-only boundary of
0.8163 to **0.8793**, because a defender with a cheap way to resolve uncertainty need
not gamble. Benign belief ceilings on this corpus top out at 0.829. The derived edge
therefore clears the entire benign belief distribution **by construction** rather than
by tuning, and that is what buys the zero-benign-diversion result. A system that can
probe is *more* reluctant to divert an honest user than the same system without one.

If a reader remembers one thing from this report, it should be that last point stated
generally: **without the information term there is no third action at all**, so the
middle option cannot be a tuned threshold. It is priced.

## 5.2 Deviation from Expected Results

Several results deviated from what was expected. Two of them were failures of
pre-stated success criteria, and both produced more useful findings than success would
have.

### 5.2.1 The derived edges did not beat hand-set edges on expected cost

**Expected:** that deriving the band edges from the cost table would produce a
configuration that dominates hand-set thresholds on expected cost.

**Observed:** it does not. Two hand-set configurations achieve lower cost per
session than the derived pair (Table 70).

**Why, and what it actually means.** The analysis is more informative than the
expectation would have been. First, **the gap is benign nuisance baiting, not
detection**: the derived arm shows a probe to 89 % of benign sessions against 65 % for
the arms that beat it, at one unit each, and that difference is most of the cost gap.
Second, **the edge is not choosing a value; it is choosing a side.** The belief takes
only a handful of distinct values, two of which account for 56 % of every decision the
policy makes (0.163 and 0.476). The measured benign-bait rates are 0.897, 0.896 and
0.903 for the three arms whose edge falls below 0.163, against **0.650, 0.650 and
0.650** for the three above it, identical to three decimal places even though that
group's lower edge runs from 0.187 to 0.300. Four decimal places of derived precision
are not doing the work their precision suggests. Third, **both configurations that
beat the derived pair on cost do so by diverting benign users**, three sessions each.
More generally, across all seven arms the divert edge alone decides the benign column:
the four arms whose edge falls below the benign ceiling of 0.829 divert 3, 3, 46 and 81
sessions, and the three above it divert none. Among the configurations that divert
none, the derived edges are the best available.

The revised claim is narrower and more defensible: the derivation buys a *placement
that clears the benign belief distribution by construction*, not a superiority on
aggregate cost.

### 5.2.2 The belief is not calibrated

**Expected:** that a hand-weighted meter would be approximately calibrated, so that
thresholds on it would land where the derivation intends.

**Observed:** held-out expected calibration error is **0.157**, against 0.018 for an
isotonic map fitted on data that cannot reach any reported number. The meter is
over-confident below about 0.6 and under-confident above it, with the sign of the gap
flipping around 0.6.

**Why it matters, and the finding it produced.** Calibrating gives the best recall of
anything measured, 0.979 against 0.940, with 245 attack sessions caught by the
calibrated policy alone against 21 by the shipped one (p = 1.3 × 10⁻⁴⁹), but costs
the zero-benign-diversion property, diverting 81 of 3,840. Under the frozen cost table
that decides it: the break-even price of a benign diversion is 137 and the table,
written before any data existed, prices it at 200. The calibrated policy is a better
*detector* and a worse *policy under this cost table*, and which of those is "the
improvement" is a question the cost table answers rather than the data.

The third reading is the most useful and was not anticipated at all. **Two modelling
errors are present and they point in opposite directions.** The belief is
under-confident at the top, which pushes the operating edge higher on the raw scale
than the cost model intends; and the rule is derived for a single decision but deployed
as a first-crossing test over a whole session, which puts the cost-optimal edge higher
still. The shipped configuration sits close to the session-level optimum **because
those two errors very nearly cancel.** Correcting either alone moves it away. A rule
that is right for compensating reasons is a different object from a rule that is right,
and this report states which one it has.

### 5.2.3 The corpus was easier than intended

**Expected:** that the attack and benign corpora differed in hostility.

**Observed:** they also differed in a property of the *generators*. The attack
generator spoke raw HTTP and never fetched a page sub-resource; the benign generator
fetched them like a browser. A logistic regression on the automation features alone
separated the two populations at an out-of-sample **AUC of 0.9935**, on script
behaviour, not on hostility.

**Response.** No reported number was contaminated, because automation carries weight
zero in the hostility belief and this was verified against the logs rather than the
configuration. But the corpus was easier than reality, so half the attackers now drive
a browser; the automation-only figure falls to 0.898, every arm loses recall, and the
probe's contribution **rises** from +0.034 to +0.054. All numbers in this report are
the harder ones. A pinned-parameter control confirms the attribution: setting the
browser fraction to zero on the current frozen model reproduces the pre-browser figures
to within 0.005 on every arm.

### 5.2.4 The auth probe appeared ineffective, and was not

**Expected:** that all five baits would show measurable bite rates.

**Observed:** the authentication probe initially measured 0.000.

**Response.** The round-1 attacker never read response bodies, so a probe planted in a
failure page was **unreachable by construction** rather than ineffective. Against an
otherwise identical attacker that reads bodies, the bite rate rises from 0.000 to 0.950
and the divert rate with it. This relocated the limitation from the defence to the
attacker model, and the headline arms are still reported against the response-reading
population rather than the more favourable one.

### 5.2.5 The agentic measurement was nearly wrong three times

**Expected:** that measuring an autonomous LLM attacker would be a straightforward
addition.

**Observed:** three independent harness defects each produced a confident, plausible,
wrong number, and none raised an error. The response was truncated before the probe
(0.000); the agent had no structured way to submit a parameter (0.000 across all three
models, while being shown *more* probes than in the corrected runs); and the prompt
enumerated the planted channels and used a real bait token as its example (0.650 and
1.000). The corrected measurement is 0.050 and 0.300 unconditionally.

**Response.** All four conditions are reported side by side (Table 69), because the
lesson generalises: an agentic evaluation can be wrong in **both directions** while
every number in it looks plausible. Harness adjustment was stopped at the point where
the remaining failures were the model's rather than ours; continuing would have been
coaching rather than measurement.

## 5.3 Future Work (Way Ahead)

### 5.3.1 Derive the rule for the sequential decision it actually makes

This is the most important theoretical gap and the project's own analysis exposed it.
The current rule is derived for a **single decision** at a given belief, but it is
deployed as a **first-crossing test over a whole session**: the session diverts the
first time the belief crosses the edge, and the policy is invoked many times per
session. These are different decision problems, and their optimal thresholds differ.

Deriving the band for the sequential problem, as an optimal stopping problem over the
belief trajectory rather than a one-shot comparison, would remove one of the two
compensating errors identified in Section 5.2.2, and would allow a calibrated belief to be
*adopted* rather than merely measured. This is the single most valuable extension of
the work.

### 5.3.2 Adopt calibration once the sequential rule exists

With the sequential derivation in place, an isotonic-calibrated belief [92] becomes
usable rather than merely better on paper. The measured gain is substantial, 0.940 to
0.979 recall, and the reason it is not adopted here is entirely the interaction with
the frozen cost table, not the calibration itself.

### 5.3.3 Finish the human-participant deception study

The study is designed, pre-specified and **started**: four participants have been run
blind and block-randomised, two per arm (`human-study/`, `python -m tools.human_study
report`). It is not finished. At two participants per arm, Fisher's exact test cannot
return a value below 0.333 even if every decoy participant called the system fake and
no real-arm participant did, so the observed p = 1.0 carries no information about
whether the arms are alike. Four more participants, the protocol's target of eight,
is the smallest n at which a clean separation could reach p < 0.05.

Two findings already justify finishing it. First, a participant on the **real**
application called it a mock-up after 15 minutes, on the strength of a directory
grouping. The base rate of "felt fake" on a genuine system is not zero, which is
exactly why the control arm exists and why a decoy-only study would have been
worthless. Second, the participant who correctly identified the decoy found a real
defect the consistency fuzzer could not see: two profiles sharing a name with
different departments and locations. The fuzzer checks that each id answers
consistently, never that ids differ from one another. That gap is now closed in
`adf/decoy/world.py` (`unique_name`, a collision-free id-to-name map) and guarded by
`probe_distinctness` in `adf/decoy/fuzzer.py`.

Showing the two arms are *equivalent*, rather than merely failing to separate them, is
a different statistical question and needs an equivalence test (TOST) rather than a
null test, another reason the sample has to grow before anything is claimed.

### 5.3.4 Replay a public labelled corpus

Replaying CSIC 2010 [82] would bound the passive half of the system against traffic the
project did not generate, and would directly address the synthetic-traffic limitation.
It cannot exercise the probe, a recorded request log contains no responses for an
attacker to react to, but it would make the passive baseline's numbers comparable
against published work.

### 5.3.5 A second full deployment with a matched decoy

Transfer was checked against OWASP Juice Shop [57] in a passive configuration. A complete
evaluation on a second application, with a decoy matched to *that* application and the
app-specific features re-pointed, would establish how much of the framework is
genuinely app-agnostic.

### 5.3.6 Learned bait selection

Bait selection currently maximises the survival-discounted value of information over
applicable baits. A contextual-bandit formulation would let the system learn which
bait works against which attacker profile, using the automation axis, which is
deliberately excluded from the hostility belief, as context. The exploration/
exploitation trade-off is well matched to the setting, since a bait that is never
deployed is never re-calibrated.

### 5.3.7 Stronger invisibility guarantees

The timing criterion is a threshold on the median rather than a formal equivalence
test. A two-one-sided-tests procedure [70] against a pre-registered margin would be the
stronger claim. Extending the gate to cover response-size distributions and header
ordering would close the remaining fingerprinting surfaces identified by [85] and [76].

### 5.3.8 Adaptive and continuously recalibrated bite rates

The bite rates β_attack and β_benign are measured once in a calibration round and then
frozen. In a live deployment they would drift as attacker populations change. A
mechanism that re-estimates them from observed bites, while preserving the freeze
discipline through explicit, dated re-freezes rather than silent updates, would keep
the derivation honest over time.

### 5.3.9 Integration with production identity and policy infrastructure

The framework is a reverse proxy and is deliberately independent of any identity
provider. Integrating the diversion decision with policy engines and identity systems
would let the framework contribute a risk signal to a wider Zero Trust architecture
[67] rather than acting alone.

### 5.3.10 Privacy-preserving deployment

Since the framework observes behaviour, a deployment in a regulated environment would
benefit from federated estimation of the meter's weights, keeping per-user behavioural
data on the serving node and sharing only model updates.

### 5.3.11 Measure the cost the framework adds under load

Section 4.6.2 records that the only runtime figure in this report is the certified
injection overhead of a bait, and that nothing was ever timed end to end or under
concurrency. Closing that gap is straightforward work rather than research. It needs a
load generator, a baseline of the target application served directly, and the same
traffic served through the proxy, reported as added latency at the median and the tail
rather than as an average. Two things are worth measuring specifically. The first is
the timing-regularity feature identified in Section 3.9, whose cost grows with session length
and which would show up first against a long-lived client. The second is what happens
when the decoy is serving, since a fake site that answers measurably slower than the
real one is a fake site that can be detected by a stopwatch, which would undo in
production a property the consistency layer works hard to provide.

## 5.4 Final Remarks

This project began from a narrow observation, that a two-action detector has nothing
useful to do in the region where it is most uncertain, and ended with a framework in
which deception is an instrument of the decision rather than a consequence of it.

The result the authors consider most durable is not the recall figure. It is the
structural fact that **under cost accounting alone the middle band is empty**, and
therefore that a priced third action is a genuinely different object from a tuned
threshold. Everything else in the report follows from taking that seriously: the
derived edges, the causal holdout that measures what the probe actually contributes,
the frozen cost table that decides the calibration question rather than letting the
results decide it, and the safety property that emerged from the arithmetic rather than
from design.

What the study cannot claim is bounded by its setting: synthetic traffic, a single
tuned application, one laboratory. The parts meant to outlast that setting are not
measurements but a derivation, a design and a structural property, the priced band,
which follows by arithmetic from a frozen cost table; the randomised treatment, which
identifies the probe's effect whatever its size; and the convergence to passive
detection under an adaptive adversary, which is a property of the survival discount
rather than a result about this target.

The report has also tried to be useful about its own failures. Two pre-stated success
criteria were not met and are reported as such. A corpus artefact that would have
flattered the automation axis was found by asking what a classifier could separate the
corpus on, and the corpus was made harder rather than the finding softened. An agentic
measurement was wrong three times in two directions before it was right. These are
included because a security evaluation that hides its near-misses is worth less than
one that reports them, and because the guards added in response are, in the authors'
view, as much a part of the contribution as the headline number.

## 5.5 References

Listed in alphabetical order of the first author, as required by the report format. Citations in the text are numeric and refer to this list.

[1] Adebimpe, A., Neukirchen, H. and Welsh, T. (2025) "SBASH: a Framework for Designing and Evaluating RAG vs. Prompt-Tuned LLM Honeypots," in *2025 3rd International Conference on Foundation and Large Language Models (FLLM)*, IEEE, pp. 851–856.

[2] Almeshekah, M. H. and Spafford, E. H. (2014) "Planning and Integrating Deception into Computer Security Defenses," in *Proc. 2014 New Security Paradigms Workshop (NSPW '14)*, ACM, pp. 127–138. doi: 10.1145/2683467.2683482.

[3] Amouei, M., Rezvani, M. and Fateh, M. (2021) "RAT: Reinforcement-Learning-Driven and Adaptive Testing for Vulnerability Discovery in Web Application Firewalls," *IEEE Transactions on Dependable and Secure Computing*, vol. 19, no. 5, pp. 3371–3386, 2022. doi: 10.1109/TDSC.2021.3095417.

[4] Appelt, D., Nguyen, C. D., Panichella, A. and Briand, L. C. (2018) "A Machine-Learning-Driven Evolutionary Approach for Testing Web Application Firewalls," *IEEE Transactions on Reliability*, vol. 67, no. 3, pp. 733–757 doi: 10.1109/TR.2018.2805763.

[5] Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L. and Rieck, K. (2022) "Dos and Don'ts of Machine Learning in Computer Security," in *Proc. 31st USENIX Security Symposium*, Boston, MA, USA, pp. 3971–3988.

[6] Axelsson, S. (2000) "The base-rate fallacy and the difficulty of intrusion detection," *ACM Transactions on Information and System Security*, vol. 3, no. 3, pp. 186–205 doi: 10.1145/357830.357849.

[7] Barron, T. and Nikiforakis, N. (2017) "Picky Attackers: Quantifying the Role of System Properties on Intruder Behavior," in *Proc. 33rd Annual Computer Security Applications Conference (ACSAC '17)*, ACM, pp. 387–398. doi: 10.1145/3134600.3134614.

[8] Bau, J., Bursztein, E., Gupta, D. and Mitchell, J. C. (2010) "State of the Art: Automated Black-Box Web Application Vulnerability Testing," in *2010 IEEE Symposium on Security and Privacy*, pp. 332–345. doi: 10.1109/SP.2010.27.

[9] Beltrán-López, P., Gil Pérez, M. and Nespoli, P. (2025) "Cyber Deception: Taxonomy, State of the Art, Frameworks, Trends, and Open Challenges," *IEEE Communications Surveys & Tutorials*, vol. 28, pp. 1520–1556, 2026. doi: 10.1109/COMST.2025.3594788.

[10] Bishop, C. M. (2006) *Pattern Recognition and Machine Learning*. New York, NY, USA: Springer

[11] Bowen, B. M., Hershkop, S., Keromytis, A. D. and Stolfo, S. J. (2009) "Baiting Inside Attackers Using Decoy Documents," in *Security and Privacy in Communication Networks (SecureComm)*, Springer, pp. 51–70.

[12] Bridges, R. A., Mitchell, T. R., Muñoz, M. and Henriksson, T. (2026) "SoK: Honeypots & LLMs, More Than the Sum of Their Parts?," in *2026 IEEE 11th European Symposium on Security and Privacy (EuroS&P)*, pp. 910–928. doi: 10.1109/EuroSP68448.2026.00063.

[13] Brier, G. W. (1950) "Verification of Forecasts Expressed in Terms of Probability," *Monthly Weather Review*, vol. 78, no. 1, pp. 1–3

[14] Cheswick, B. (1992) "An Evening with Berferd in Which a Cracker is Lured, Endured, and Studied," in *Proc. Winter USENIX Conference*, San Francisco, CA, USA

[15] Cho, J.-H., Sharma, D. P., Alavizadeh, H., Yoon, S., Ben-Asher, N., Moore, T. J., Kim, D. S., Lim, H. and Nelson, F. F. (2019) "Toward Proactive, Adaptive Defense: A Survey on Moving Target Defense," *IEEE Communications Surveys & Tutorials*, vol. 22, no. 1, pp. 709–745, 2020. doi: 10.1109/COMST.2019.2963791.

[16] Demetrio, L., Valenza, A., Costa, G. and Lagorio, G. (2020) "WAF-A-MoLE: Evading Web Application Firewalls through Adversarial Machine Learning," in *Proc. 35th Annual ACM Symposium on Applied Computing (SAC '20)*, pp. 1745–1752. doi: 10.1145/3341105.3373962.

[17] Denning, D. E. (1987) "An Intrusion-Detection Model," *IEEE Transactions on Software Engineering*, vol. SE-13, no. 2, pp. 222–232 doi: 10.1109/TSE.1987.232894.

[18] Doupé, A., Cova, M. and Vigna, G. (2010) "Why Johnny Can't Pentest: An Analysis of Black-Box Web Vulnerability Scanners," in *Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA 2010)*, Springer, pp. 111–131. doi: 10.1007/978-3-642-14215-4_7.

[19] Efron, B. (1979) "Bootstrap Methods: Another Look at the Jackknife," *The Annals of Statistics*, vol. 7, no. 1, pp. 1–26

[20] Efron, B. and Tibshirani, R. J. (1993) *An Introduction to the Bootstrap*. New York, NY, USA: Chapman & Hall

[21] Elkan, C. (2001) "The foundations of cost-sensitive learning," in *Proc. 17th International Joint Conference on Artificial Intelligence (IJCAI '01)*, Morgan Kaufmann, pp. 973–978.

[22] Fang, R., Bindu, R., Gupta, A., Zhan, Q. and Kang, D. (2024) "LLM Agents can Autonomously Hack Websites," arXiv:2402.06664

[23] Felmetsger, V., Cavedon, L., Kruegel, C. and Vigna, G. (2010) "Toward Automated Detection of Logic Vulnerabilities in Web Applications," in *Proc. 19th USENIX Security Symposium*, Washington, DC, USA.

[24] Ferguson-Walter, K. J., Major, M. M., Johnson, C. K. and Muhleman, D. H. (2021) "Examining the Efficacy of Decoy-based and Psychological Cyber Deception," in *Proc. 30th USENIX Security Symposium*, pp. 1127–1144.

[25] Fisher, R. A. (1922) "On the Interpretation of χ² from Contingency Tables, and the Calculation of P," *Journal of the Royal Statistical Society*, vol. 85, no. 1, pp. 87–94

[26] Ghauri project (2026) "Ghauri: advanced SQL injection detection and exploitation tool," [Online]. Available: https://github.com/r0oth3x49/ghauri

[27] Grattafiori, A., Dubey, A., Jauhri, A. et al. (2024) "The Llama 3 Herd of Models," arXiv:2407.21783

[28] Guo, C., Pleiss, G., Sun, Y. and Weinberger, K. Q. (2017) "On Calibration of Modern Neural Networks," in *Proc. 34th International Conference on Machine Learning (ICML 2017)*, pp. 1321–1330. arXiv:1706.04599

[29] Han, X., Kheir, N. and Balzarotti, D. (2018) "Deception Techniques in Computer Security: A Research Perspective," *ACM Computing Surveys*, vol. 51, no. 4, art. 80 doi: 10.1145/3214305.

[30] Harris, C. R., Millman, K. J., van der Walt, S. J. et al. (2020) "Array programming with NumPy," *Nature*, vol. 585, no. 7825, pp. 357–362 doi: 10.1038/s41586-020-2649-2.

[31] Hastie, T., Tibshirani, R. and Friedman, J. (2009) *The Elements of Statistical Learning: Data Mining, Inference, and Prediction*, 2nd ed. New York, NY, USA: Springer

[32] Howard, R. A. (1966) "Information Value Theory," *IEEE Transactions on Systems Science and Cybernetics*, vol. 2, no. 1, pp. 22–26 doi: 10.1109/TSSC.1966.300074.

[33] Huang, Y., Shi, C., Lu, J., Li, H., Meng, H. and Li, L. (2024) "Detecting Broken Object-Level Authorization Vulnerabilities in Database-Backed Applications," in *Proc. 2024 ACM SIGSAC Conference on Computer and Communications Security (CCS '24)*, pp. 2934–2948. doi: 10.1145/3658644.3690227.

[34] Hunter, J. D. (2007) "Matplotlib: A 2D Graphics Environment," *Computing in Science & Engineering*, vol. 9, no. 3, pp. 90–95 doi: 10.1109/MCSE.2007.55.

[35] Iliou, C., Kostoulas, T., Tsikrika, T., Katos, V., Vrochidis, S. and Kompatsiaris, Y. (2019) "Towards a framework for detecting advanced Web bots," in *Proc. 14th International Conference on Availability, Reliability and Security (ARES '19)*, ACM, art. 18. doi: 10.1145/3339252.3339267.

[36] Iliou, C., Kostoulas, T., Tsikrika, T., Katos, V., Vrochidis, S. and Kompatsiaris, I. (2021) "Detection of Advanced Web Bots by Combining Web Logs with Mouse Behavioural Biometrics," *Digital Threats: Research and Practice*, vol. 2, no. 3, art. 24 doi: 10.1145/3447815.

[37] Ingham, K. L. and Inoue, H. (2007) "Comparing Anomaly Detection Techniques for HTTP," in *Recent Advances in Intrusion Detection (RAID 2007)*, Springer, pp. 42–62. doi: 10.1007/978-3-540-74320-0_3.

[38] Javadpour, A., Ja'fari, F., Taleb, T., Shojafar, M. and Benzaïd, C. (2024) "A comprehensive survey on cyber deception techniques to improve honeypot performance," *Computers & Security*, vol. 140, art. 103792 doi: 10.1016/j.cose.2024.103792.

[39] Jeffreys, H. (1946) "An Invariant Form for the Prior Probability in Estimation Problems," *Proceedings of the Royal Society of London A*, vol. 186, no. 1007, pp. 453–461

[40] Juels, A. and Rivest, R. L. (2013) "Honeywords: making password-cracking detectable," in *Proc. 2013 ACM SIGSAC Conference on Computer & Communications Security (CCS '13)*, pp. 145–160. doi: 10.1145/2508859.2516671.

[41] Kahlhofer, M. and Rass, S. (2024) "Application Layer Cyber Deception Without Developer Interaction," in *2024 IEEE European Symposium on Security and Privacy Workshops (EuroS&PW)*, pp. 416–429. doi: 10.1109/EuroSPW61312.2024.00053.

[42] Kahlhofer, M., Achleitner, S., Rass, S. and Mayrhofer, R. (2024) "Honeyquest: Rapidly Measuring the Enticingness of Cyber Deception Techniques with Code-based Questionnaires," in *Proc. 27th International Symposium on Research in Attacks, Intrusions and Defenses (RAID '24)*, ACM, pp. 317–336. doi: 10.1145/3678890.3678897.

[43] Kahlhofer, M., Golinelli, M. and Rass, S. (2025) "Koney: A Cyber Deception Orchestration Framework for Kubernetes," in *2025 IEEE European Symposium on Security and Privacy Workshops (EuroS&PW)*, pp. 690–702. doi: 10.1109/EuroSPW67616.2025.00084.

[44] Kruegel, C. and Vigna, G. (2003) "Anomaly Detection of Web-based Attacks," in *Proc. 10th ACM Conference on Computer and Communications Security (CCS '03)*, pp. 251–261. doi: 10.1145/948109.948144.

[45] Kruegel, C., Vigna, G. and Robertson, W. (2005) "A multi-model approach to the detection of web-based attacks," *Computer Networks*, vol. 48, no. 5, pp. 717–738 doi: 10.1016/j.comnet.2005.01.009.

[46] Kull, M., Filho, T. S. and Flach, P. (2017) "Beta calibration: a well-founded and easily implemented improvement on logistic calibration for binary classifiers," in *Proc. 20th International Conference on Artificial Intelligence and Statistics (AISTATS)*, PMLR vol. 54, pp. 623–631.

[47] Maggi, F., Robertson, W., Kruegel, C. and Vigna, G. (2009) "Protecting a Moving Target: Addressing Web Application Concept Drift," in *Recent Advances in Intrusion Detection (RAID 2009)*, Springer, pp. 21–40. doi: 10.1007/978-3-642-04342-0_2.

[48] McKinney, W. (2010) "Data Structures for Statistical Computing in Python," in *Proceedings of the Python in Science Conference (SciPy 2010)*, pp. 56–61. doi: 10.25080/Majora-92bf1922-00a.

[49] McNemar, Q. (1947) "Note on the sampling error of the difference between correlated proportions or percentages," *Psychometrika*, vol. 12, no. 2, pp. 153–157

[50] Monshizadeh, M., Naldurg, P. and Venkatakrishnan, V. N. (2014) "MACE: Detecting Privilege Escalation Vulnerabilities in Web Applications," in *Proc. 2014 ACM SIGSAC Conference on Computer and Communications Security (CCS '14)*, pp. 690–701. doi: 10.1145/2660267.2660337.

[51] Nawrocki, M., Wählisch, M., Schmidt, T. C., Keil, C. and Schönfelder, J. (2016) "A Survey on Honeypot Software and Data Analysis," arXiv:1608.06249

[52] Niculescu-Mizil, A. and Caruana, R. (2005) "Predicting good probabilities with supervised learning," in *Proc. 22nd International Conference on Machine Learning (ICML '05)*, ACM, pp. 625–632. doi: 10.1145/1102351.1102430.

[53] Ollama (2026) "Ollama: run large language models locally," [Online]. Available: https://ollama.com

[54] OWASP Foundation (2021) "OWASP Top 10:2021, The Ten Most Critical Web Application Security Risks," 2021. [Online]. Available: https://owasp.org/Top10/

[55] OWASP Foundation (2023) "OWASP API Security Top 10 2023, API1:2023 Broken Object Level Authorization," 2023. [Online]. Available: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/

[56] OWASP Foundation (2024) "OWASP ModSecurity Core Rule Set (CRS)," 2024. [Online]. Available: https://coreruleset.org/

[57] OWASP Foundation (2026) "OWASP Juice Shop," [Online]. Available: https://owasp.org/www-project-juice-shop/

[58] Pawlick, J., Colbert, E. and Zhu, Q. (2018) "Modeling and Analysis of Leaky Deception Using Signaling Games With Evidence," *IEEE Transactions on Information Forensics and Security*, vol. 14, no. 7, pp. 1871–1886, 2019. doi: 10.1109/TIFS.2018.2886472.

[59] Pawlick, J., Colbert, E. and Zhu, Q. (2019) "A Game-theoretic Taxonomy and Survey of Defensive Deception for Cybersecurity and Privacy," *ACM Computing Surveys*, vol. 52, no. 4, art. 82 doi: 10.1145/3337772.

[60] Pedregosa, F., Varoquaux, G., Gramfort, A. et al. (2011) "Scikit-learn: Machine Learning in Python," *Journal of Machine Learning Research*, vol. 12, pp. 2825–2830.

[61] Platt, J. C. (1999) "Probabilistic Outputs for Support Vector Machines and Comparisons to Regularized Likelihood Methods," in *Advances in Large Margin Classifiers*, MIT Press, pp. 61–74.

[62] Provos, N. (2004) "A Virtual Honeypot Framework," in *Proc. 13th USENIX Security Symposium*, San Diego, CA, USA, pp. 1–14.

[63] Qwen Team (2024) "Qwen2.5 Technical Report," arXiv:2412.15115

[64] Ramírez, S. (2026) "FastAPI," [Online]. Available: https://fastapi.tiangolo.com

[65] Reworr and Volkov, D. (2025) "LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild," arXiv:2410.13919

[66] Robertson, W., Vigna, G., Kruegel, C. and Kemmerer, R. A. (2006) "Using generalization and characterization techniques in the anomaly-based detection of web attacks," in *Proc. Network and Distributed System Security Symposium (NDSS)*

[67] Rose, S., Borchert, O., Mitchell, S. and Connelly, S. (2020) "Zero Trust Architecture," NIST Special Publication 800-207, National Institute of Standards and Technology

[68] Scarfone, K. and Mell, P. (2007) "Guide to Intrusion Detection and Prevention Systems (IDPS)," NIST Special Publication 800-94, National Institute of Standards and Technology

[69] Schneier, B. and Kelsey, J. (1999) "Secure audit logs to support computer forensics," *ACM Transactions on Information and System Security*, vol. 2, no. 2, pp. 159–176 doi: 10.1145/317087.317089.

[70] Schuirmann, D. J. (1987) "A comparison of the two one-sided tests procedure and the power approach for assessing the equivalence of average bioavailability," *Journal of Pharmacokinetics and Biopharmaceutics*, vol. 15, no. 6, pp. 657–680

[71] Shankar, U. and Paxson, V. (2003) "Active Mapping: Resisting NIDS Evasion Without Altering Traffic," in *Proc. 2003 IEEE Symposium on Security and Privacy*, pp. 44–61. doi: 10.1109/SECPRI.2003.1199327.

[72] Sladić, M., Valeros, V., Catania, C. and Garcia, S. (2024) "LLM in the Shell: Generative Honeypots," in *2024 IEEE European Symposium on Security and Privacy Workshops (EuroS&PW)*, pp. 430–435. doi: 10.1109/EuroSPW61312.2024.00054.

[73] Sommer, R. and Paxson, V. (2010) "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection," in *2010 IEEE Symposium on Security and Privacy*, pp. 305–316. doi: 10.1109/SP.2010.25.

[74] Spitzner, L. (2002) *Honeypots: Tracking Hackers*. Boston, MA, USA: Addison-Wesley

[75] sqlmap project (2026) "sqlmap: automatic SQL injection and database takeover tool," [Online]. Available: https://sqlmap.org

[76] Srinivasa, S., Pedersen, J. M. and Vasilomanolakis, E. (2021) "Towards systematic honeytoken fingerprinting," in *Proc. 13th International Conference on Security of Information and Networks (SIN 2020)*, ACM, art. 28. doi: 10.1145/3433174.3433599.

[77] Stoll, C. (1989) *The Cuckoo's Egg: Tracking a Spy Through the Maze of Computer Espionage*. New York, NY, USA: Doubleday

[78] Su, Z. and Wassermann, G. (2006) "The essence of command injection attacks in web applications," in *Proc. 33rd ACM SIGPLAN-SIGACT Symposium on Principles of Programming Languages (POPL '06)*, pp. 372–382. doi: 10.1145/1111037.1111070.

[79] Sun, F., Xu, L. and Su, Z. (2011) "Static Detection of Access Control Vulnerabilities in Web Applications," in *Proc. 20th USENIX Security Symposium*, San Francisco, CA, USA.

[80] Tekerek, A. (2020) "A novel architecture for web-based attack detection using convolutional neural network," *Computers & Security*, vol. 100, art. 102096, 2021. doi: 10.1016/j.cose.2020.102096.

[81] Timmer, R., Liebowitz, D., Nepal, S. and Kanhere, S. (2025) "Evaluating Honeyfile Realism and Enticement Metrics," *ACM Transactions on Privacy and Security*, vol. 28, no. 4, art. 54 doi: 10.1145/3763792.

[82] Torrano-Giménez, C., Pérez-Villegas, A. and Álvarez-Marañón, G. (2010) "HTTP DATASET CSIC 2010," Information Security Institute, Spanish Research National Council (CSIC)

[83] Valeur, F., Mutz, D. and Vigna, G. (2005) "A Learning-Based Approach to the Detection of SQL Attacks," in *Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA 2005)*, Springer, pp. 123–140. doi: 10.1007/11506881_8.

[84] Vero, M., Kaczmarczyck, F., Petrov, I., Shumailov, I., Hayes, J., Heinen, N., Fan, T., Invernizzi, L. and Vechev, M. (2026) "Honeyval: A Comprehensive Evaluation Framework for LLM-powered HTTP Honeypots," arXiv:2605.29963

[85] Vetterl, A. and Clayton, R. (2018) "Bitter harvest: systematically fingerprinting low- and medium-interaction honeypots at internet scale," in *Proc. 12th USENIX Workshop on Offensive Technologies (WOOT '18)*

[86] Vigna, G., Valeur, F., Balzarotti, D., Robertson, W., Kruegel, C. and Kirda, E. (2009) "Reducing errors in the anomaly-based detection of web-based attacks through the combined analysis of web requests and SQL queries," *Journal of Computer Security*, vol. 17, no. 3, pp. 305–329 doi: 10.3233/JCS-2009-0321.

[87] Virtanen, P., Gommers, R., Oliphant, T. E. et al. (2020) "SciPy 1.0: fundamental algorithms for scientific computing in Python," *Nature Methods*, vol. 17, no. 3, pp. 261–272 doi: 10.1038/s41592-019-0686-2.

[88] Wald, A. (1945) "Sequential Tests of Statistical Hypotheses," *The Annals of Mathematical Statistics*, vol. 16, no. 2, pp. 117–186 doi: 10.1214/aoms/1177731118.

[89] Wapiti project (2026) "Wapiti: web application vulnerability scanner," [Online]. Available: https://wapiti-scanner.github.io

[90] Wilson, E. B. (1927) "Probable Inference, the Law of Succession, and Statistical Inference," *Journal of the American Statistical Association*, vol. 22, no. 158, pp. 209–212

[91] Yuill, J., Zappe, M., Denning, D. and Feer, F. (2004) "Honeyfiles: deceptive files for intrusion detection," in *Proc. Fifth Annual IEEE SMC Information Assurance Workshop*, pp. 116–122. doi: 10.1109/IAW.2004.1437806.

[92] Zadrozny, B. and Elkan, C. (2002) "Transforming classifier scores into accurate multiclass probability estimates," in *Proc. Eighth ACM SIGKDD International Conference on Knowledge Discovery and Data Mining (KDD '02)*, pp. 694–699. doi: 10.1145/775047.775151.

[93] ZAP Development Team (2026) "ZAP (Zed Attack Proxy)," [Online]. Available: https://www.zaproxy.org

[94] Zhu, M., Anwar, A. H., Wan, Z., Cho, J.-H., Kamhoua, C. A. and Singh, M. P. (2021) "A Survey of Defensive Deception: Approaches Using Game Theory and Machine Learning," *IEEE Communications Surveys & Tutorials*, vol. 23, no. 4, pp. 2460–2493 doi: 10.1109/COMST.2021.3102874.


<div style="page-break-after: always;"></div>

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
