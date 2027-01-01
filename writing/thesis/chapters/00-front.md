# Front Matter

## Title Page

{18b} Caught but Not Contained: Answering Attackers, and Everybody Else, from an Invented Copy of a Web Application

{14b} A PROJECT THESIS (SEMESTER 8)

{14bi} Submitted by

{14} 23BIS70035 Parth Kansal

{14} 23BIS70062 Amrit Singh Nijjar

{14} 23BIS70154 Niyati

{14} 23BIS70162 Siddhant Mehta

{14bi} in partial fulfilment for the award of the degree of

{16b} BACHELOR OF ENGINEERING

{14b} IN

{14} COMPUTER SCIENCE WITH SPECIALIZATION IN INFORMATION SECURITY

{14bi} Under the Supervision of

{14b} ______________________ (supervisor of semester 8: to be confirmed)

![Chandigarh University logo](../figures/png/cu-logo.jpg)

{14b} Chandigarh University, Gharuan, Mohali – 140413, Punjab

{14} Draft of 30 December 2026

## Bonafide Certificate

*To be signed. Names of the supervisor and of the head of the department are left open until they are confirmed for semester 8.*

Certified that this project thesis "**Caught but Not Contained: Answering Attackers, and Everybody Else, from an Invented Copy of a Web Application**" is the bonafide work of "**Parth Kansal (23BIS70035), Amrit Singh Nijjar (23BIS70062), Niyati (23BIS70154) and Siddhant Mehta (23BIS70162)**" who carried out the project work under my/our supervision.

|  |  |
|---|---|
| **SIGNATURE** | **SIGNATURE** |
| ______________________ | ______________________ |
| **HEAD OF THE DEPARTMENT** | **SUPERVISOR** |

Submitted for the project viva-voce examination held on ______________

|  |  |
|---|---|
| **INTERNAL EXAMINER** | **EXTERNAL EXAMINER** |

## Declaration

*To be read, changed where it is not right, and signed by the four authors.*

This thesis continues our project of semester 7. What was done there is named as such and is not claimed again. Numbers that come from runs on seeds kept aside, numbers from development and numbers from single trials are kept apart, and it is said each time which is which. Where a goal that was fixed beforehand was missed, it is reported as missed.

The use of AI tools for text and code has to be declared here in the form the department asks for: ______________________

## Acknowledgement

*To be written by the authors.*

## Table of Contents

## List of Figures

## List of Tables

## Abstract

Web attack detectors are judged by how many attackers they catch. That number hides what an attacker already had when they were caught. In our own system of semester 7 the request that proved an attack was still answered by the real application, and only the next one was sent to a decoy. A single injection returned every password hash while the log recorded a correct detection.

This thesis measures that leak at the attacker's end and closes it in four steps. First, two rules let the decoy answer the deciding request itself. They change who answers and never who is caught, for any detector that uses the answer in finitely many ways; we prove this and compare {{sum(PV[a].compared for a in PV)}} pairs of sessions without finding one difference. In the original order {{P.forward_first.caught_but_leaked_at_or_after_decision}} of {{P.forward_first.caught}} caught sessions on one application and {{say(S.forward_first.caught_but_leaked)}} on another still received private data; with the rules, none did.

Second, *own view* needs nobody to be caught. Every visitor is answered from a copy of the application in which everybody is invented, and a proxy puts back what is the visitor's own or public. The answer then does not depend on other people's private data, whatever the request contains. On three applications {{values_out("own_view_nobody_moved")[1] + values_out("own_view_vampi_nobody_moved")[1] + values_out("own_view_memos")[1]}} private values of others came out without a defence and none with it. A program finds the settings for a site by trying it, with at most {{max(asked("", a) for a in apps)}} questions to the operator.

Third, the time that own view wins is used. A report repeats a session on copies in which half of the people have other data and names whose data had left ({{every("breach", lambda s: s.attack.people_in_truth)}} people, none missing). A judge names the visitors whose answers depended on others' data ({{every("judge", lambda s: s.of_these_named)}} of {{every("judge", lambda s: s.obtained_others_data)}} attack sessions, {{every("judge", lambda s: s.honest_named)}} of {{every("judge", lambda s: s.honest_sessions)}} honest ones), teaches the detector its site, and tells from which visitor a found file can come. An attack also becomes a test of its own repair, with invented people only. At its first contact with 18 repairs by the makers of another application this test refused all 13 wrong ones, and also the 5 right ones: two of those were broken indeed, and three were our fault. Changes are tried on a further copy first: of 20 published attacks on a real application, {{BAC.bare.cases_changed_others}} changed other people's data on the bare site and {{BAC.tried.cases_changed_others}} with this.

Fourth, nobody has to be the first victim. At night the site attacks copies of itself, with invented people, and a judge says which attempts got something. A detector that has only practised in this way caught {{lesson("practice", "caught")}} of {{lesson("practice", "hostile")}} attack sessions, against {{lesson("second", "caught")}} as delivered. What is found is closed by *locks* in front of the site until somebody repairs the program: of {{guard("bare", "with_success")}} attack visits that succeed on four bare applications, {{guard("locks", "with_success")}} still do. On an application whose makers had published its holes, practice found three of the five that lie in its scope, and two that stand in no report.

The limits are stated with the same care. What had left before a decision stays lost without own view. The visitors were written by us or were language models; the detector was also tried on the logs of four real sites. On two of them it missed the goal of at most 1 harmless visit moved in 1,000, by far on one. Repaired from what those logs had shown, it would have moved {{f'{read("real/read_by_hand_university")["together"]["harmless_per_1000_visits"]:.2f}'}} in 1,000 at a university's system, in {{f"{university('visits'):,}"}} visits. The copy keeps what several people share and which row belongs to whom. A change takes up to four times as long, and the applications are those on which the system was repaired.

*Keywords:* web application security, cyber deception, data leakage, honeypots, noninterference, intrusion response, broken access control

## Graphical Abstract

![The whole work in one picture: one proxy, and four moments at which it acts](dia-overview)
**Figure: The whole work in one picture.** Each column is one moment at which something can be done for the people whose data is stored: before anybody is caught, when somebody is, when something is changed, and on the day after.

## Abbreviations

| Abbreviation | Meaning |
|---|---|
| API | Application programming interface |
| ATT&CK | MITRE's list of the techniques attackers use |
| BAC | Broken access control |
| CVE | Common Vulnerabilities and Exposures, the public list of holes |
| DFD | Data flow diagram |
| HMAC | Keyed hash with which a cookie or token is signed |
| HTTP | Hypertext transfer protocol |
| JSON | JavaScript object notation |
| JWT | JSON web token |
| LLM | Large language model |
| OWASP | Open Worldwide Application Security Project |
| RQ | Research question |
| SQL | Structured query language |
| SQLi | SQL injection |
| TOST | Two one-sided tests, a test of equivalence |
| WAF | Web application firewall |

## Symbols

| Symbol | Meaning |
|---|---|
| *t* | Number of a request within its session |
| *p* | Probability of an attack, as the detector gives it |
| *A* | The finite set of kinds of answer that the detector can tell apart |
| *D* | The database of the real application |
| *D* ~ *D*′ | Two databases that differ only in private values of others than visitor *v* |
| *T* | The invented copy (twin) |
| *S*(*v*) | The pairs (real value, stand-in) that belong to visitor *v* or are public |
| *n*, *C*(*n*, *n*/2) | Copies of the application; the number of halves they can be divided into |

## Contributions of this Thesis

1. **A measure of what a caught attacker already has**, taken at the attacker's end and split into before, at and after the decision (@sec:leak-measure, @sec:res-leak).
2. **Containment that changes no decision of the detector under it**, with a proof and a test on two detectors (@prop:decision, @sec:res-decision).
3. **Own view:** every reading request answered from an invented population, with the visitor's own values put back. Tested as a statement and not only by counting: the same requests against two databases that differ in others' data (@prop:reading, @sec:res-worlds).
4. **A program that finds the settings of own view for a site by trying it**, and names the holes it meets (@sec:learn).
5. **A breach report that names people without looking at what the answers contain**, and says itself whether it is complete (@prop:codes, @sec:res-breach).
6. **A judge that defines an attack by what it obtains**, and a detector that learns its site from the judge and can never become blinder than it was (@prop:teach, @sec:res-judge, @sec:res-teach).
7. **Changes that are carried out on a copy first**, tested with published attacks that are not ours (@prop:trial, @sec:res-bac).
8. **An attack that becomes a test of its own repair**, without anybody naming the attack, without a real person in it, and with dependence on others' data as the only criterion (@sec:retest, @sec:res-retest).
9. **A way of working that is reported with the results:** goals written down before each run, seeds used once, and a register of what went wrong (@sec:protocol, @sec:wrong).
