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


