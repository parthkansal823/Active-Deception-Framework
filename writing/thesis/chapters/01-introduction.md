# Introduction

> **Chapter Overview**
> This chapter tells the story of one request: an injection that was recognised with a probability of 0.99999 and answered all the same. From it follow the seven research questions of the thesis, the statements that would make each of them fail, and the plan of the chapters.

## A correct detection that did not help {#sec:story}

In semester 7 we built a reverse proxy that stands in front of a web application, watches each visitor, and chooses for every request between three actions: let it *pass*, plant a *bait* in the answer, or *divert* the visitor to a decoy [@kansal2026pricing]. The proxy was measured as such systems usually are. It caught most attackers and moved no honest visitor on our own traffic.

Then we looked at one line of its log. Somebody had typed this into the search box of the portal:

```
x' UNION SELECT id, username, password_hash, role FROM users --
```

The log said: *divert*, *p* = 0.99999. In every statistic of semester 7 this session is a success. But the answer to that very request had come from the real application, and it held the password hash of every user. The proxy had forwarded the request, scored it together with its answer, and used the score to send the *next* request to the decoy. There was no need for a next request.

@fig:dia-two-orders shows the old order and the new one. The rest of this thesis grows out of the difference.

![The order of semester 7 and the order of this thesis](dia-two-orders)
**Figure: The request that proves an attack.** Left, the order of semester 7: the real answer has left before the score is used. Right, the order of this thesis: the decoy answers the same request, before or after the application has seen it.

## Why this matters more than it did

For a person who tries out injections by hand, one answer may cost little. Two things have changed.

- **Attackers have become fast.** Language-model agents find and exploit weaknesses in web applications without help [@fang2024websites; @zhu2025cvebench], and they have been reported in real intrusions [@blum2026artex]. Whoever acts in seconds needs one answer.
- **Many attacks do not look like attacks.** Broken access control is the first entry of the OWASP list [@owasp2021top]. Somebody who opens `/orders/7` and then `/orders/8` sends two correct requests. No word in them is suspicious, and honest software does the same.

So two things have to be asked of a defence that are not asked by its recall. *What did the attacker have when they were caught?* And: *what did those have who were never caught?*

## Research questions {#sec:questions}

![Seven questions, the part of the system that answers each, and the evidence](dia-questions)
**Figure: From questions to parts to evidence.** Each question has one part of the system and one experiment. A question without an experiment would be an opinion.

**Table: The research questions, and what would count as failure** {tab:questions}

| | Question | Statement that is tested | It fails if |
|---|---|---|---|
| RQ1 | What private data leaves before, at and after the decision, and does containment stop the last two? | No private fact of others leaves at or after the decision | one caught session still receives one |
| RQ2 | Can the deciding request be contained without changing what the detector decides? | The same sessions are caught at the same request, with and without | one pair of sessions differs |
| RQ3 | Can the data be protected when nobody is caught, and at what cost for honest visitors? | An answer does not depend on others' private data | two databases give two different answers |
| RQ4 | Whose data had left, and who was it? | Everybody concerned is named, and nobody without reason | one person is missing |
| RQ5 | What about requests that change something? | No row of somebody else is changed, and no honest change is stopped | one published attack still works, or one honest change is held |
| RQ6 | Does this fit a site that nobody prepared it for? | A program finds the settings, and what it cannot decide it hides | an unknown site leaks, or cannot be set up |
| RQ7 | Can a site find its own holes before an attacker does, and close them? | An attack that works on a copy gets nothing from the site, and no honest visit is stopped | half of the attacks still work, or more than 1 in 100 honest visits ends otherwise |

RQ1 and RQ2 are the subject of our second paper. RQ3 to RQ7 came up while we worked: each time the answer to one question left something open that could be measured.

## What is ours and what is not {#sec:notours}

Answering an attacker from a copy is an old idea. Shadow honeypots did it in 2005 [@anagnostakis2005shadow], honey-patches in 2014 [@araujo2014honeypatches], and in the last two years it was done for whole web applications [@tsouvalas2025parallax; @roh2026gingerbread]. We say so here and not in a footnote: **the arrangement is not our contribution.** What we add is measured at its edges: what leaves in the moment of the decision, what a copy must do for somebody who is signed in, what remains when the copy answers *everybody*, and what can be found out afterwards when nothing is urgent any more. @sec:claims lists claim by claim what we take from others.

## How the work went {#sec:timeline}

**Table: Stages of semester 8** {tab:stages}

| Stage | What was done | What it led to |
|---|---|---|
| 1 | The leak found in our own log, measured, and closed with two rules | Containment, the live decoy |
| 2 | A second application that was not ours, with a decoy made by a program | The twin, the dialect |
| 3 | AI agents attack both; the closest papers read in full | "Does a decoy do more than a refusal?" |
| 4 | A decoy for everybody, tried on four applications | Own view, `learn` |
| 5 | Three final runs, each on unused seeds; faults found, repaired, both results kept | One clock, second detector, limits of the first |
| 6 | What can be done when nothing is urgent | Breach report, judge, teaching, trace |
| 7 | Changes, databases other than SQLite, an assistant for customers | Trial copy, PostgreSQL and MariaDB, `--for-whom` |
| 8 | The site attacks itself, on copies; a fifth application whose holes others had published | Nights, tests of repairs, locks |

## Plan of the thesis

@sec:background sets out what others have done. @sec:model says what is protected against whom, and proves five short statements on which the design rests. Three chapters describe the design: containment and the decoy (@sec:containment), own view and the program that learns a site (@sec:ownview), the day after (@sec:dayafter); changes and assistants follow in @sec:changes. @sec:implementation shows how it is built and @sec:method how it was measured. Four chapters give the results. @sec:discussion says what they mean, what went wrong and what they do not show, and @sec:conclusion what comes next. The appendices hold the algorithms, the settings, the register of seeds and tags, and what is needed to repeat every number.

**What this chapter has shown.** A detector can be right and still too late. The thesis asks what an attacker has at each moment, and moves the protection step by step away from the decision of a detector.
