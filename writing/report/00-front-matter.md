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
