# Design I: Containment and the Decoy {#sec:containment}

> **Chapter Overview**
> The architecture as a whole, and then the first line of defence: what happens to one request, what a decoy has to do for somebody who is moved while signed in, what happens when the decoy does not answer, and why every answer leaves at the time it is due.

## The system at a glance

![Six layers: edge, detection, protection, copies, afterwards, evidence](dia-architecture)
**Figure: The layers.** Blue is what is needed in every mode, green what protects, orange what is stored. The detection layer is the frozen system of semester 7 with two detectors beside it that can be chosen instead.

Every part is a switch, and every switch is off by default. This is not modesty. All results of semester 7 were made with the old behaviour, and a result that can no longer be repeated is worth little. So a new part may only be added in a way that leaves the old path as it was, to the byte. Two sets of switches have a name in the code: `containment.ALL_ON`, with which the reported runs were made, and `containment.HARDENED`, which `serve` uses.

![Everything as data flow, level 0](dia-context)
**Figure: Data flow, level 0.** Only two arrows touch the real application: changes, and pages that come from files. Its database is read and never written by us.

![Data flow, level 1](dia-data-flow)
**Figure: Data flow, level 1.** Six processes and four stores. A change passes process 4 before it may reach the application; a reading request never gets there.

## What happens to one request {#sec:request}

![Flowchart of one request with containment](dia-request)
**Figure: One request.** The three green boxes are the three ways in which the decoy answers: the visitor was already there, Rule 1, and Rule 2.

Rule 1 asks the policy a question it was not made for: *would you divert whatever the application answers?* The proxy goes through all kinds of answer in *A* and requires *divert* for each. That costs nine evaluations of a small model and no further request. Rule 2 is needed because some decisions are caused by the answer: a probe looks harmless until it brings the database into trouble. The application has then run the request, but its answer is still in the hands of the proxy.

**Table: Why both rules** {tab:rules}

| | Rule 1, score first | Rule 2, withhold |
|---|---|---|
| Acts when | no answer could change the decision | the decision needed the answer |
| The application sees the request | no | yes |
| Protects | what is read *and* what is written | what is read |
| Costs | nine evaluations | one more request, to the decoy |

## Who is it? Following a session {#sec:session}

A decision is only worth something if it sticks. A visitor is recognised by three things: our own cookie, which is signed; the application's own cookie or token; and, once they are in the decoy, any *secret that exists only there*. If somebody presents a password, token or reset code that was invented, they have been in the decoy, whatever cookies they have deleted. Somebody caught stays caught when the proxy starts again; tokens are kept as hashes only (`adf/proxy/remember.py`).

![States of a session](dia-states)
**Figure: The life of a session.** A visitor can leave the decoy in one way only: a person releases them. What the judge finds a day later changes no state of that day.

## A copy with invented people {#sec:twin}

The first decoy was written by hand, page by page, for one portal. The second is made by a program for any application that keeps its data in a database. The code of a decoy is simply a second instance of the same program, so its pages, errors and weaknesses match, because they are the same. What has to be made is the data.

![Flowchart of making the copy](dia-the-copy)
**Figure: Making the invented copy.** In doubt a table is personal, because then the worst that can happen is that visitors see invented data where nothing had to be hidden.

**Table: What happens to a column** {tab:columns}

| Kind of column | Example | In the copy | Why |
|---|---|---|---|
| Key, reference | `orders.user_id` | stays | every link has to go on working |
| Date, flag, state | `created_at`, `is_paid` | stays | the program goes by it |
| Name, address, number | `email` | the invented person's | the same person in every table |
| Password | `password_hash` | the hash of an invented, weak password, made by the same method | whoever cracks and uses it has identified themselves |
| Free text | `notes.content` | another text of the same length and form | |
| Several rows share it | `role`, `diagnosis` | stays, or is mixed for each visitor (@sec:mixed) | names nobody, but says something about a row |
| One row has it alone, and pages depend on it | a role | stays, after a trial | or its owner could not open their own pages |

Afterwards an independent check searches the finished file for every private value of the original, whatever column it stands in. If one is found, the copy is not used.

## Moving somebody who is signed in {#sec:moving}

An attacker often has an account. When they are moved, they already know some true things, at least about themselves. If their own address suddenly is another one, the decoy is recognised at once.

![Sequence of a visitor who is moved](dia-moved-visitor)
**Figure: Moved while signed in.** What this session has seen stays true for this session and for no other. Steps 12 and 13 are the way back that must not exist.

The proxy writes down which private values a session has been shown, and puts back exactly these. Everything else that is real is exchanged on the way in and out. The session itself survives because both copies accept the same signed tokens. That is a danger of its own: an administrator's token that was *won in the decoy* would open the original. Such a token names an invented person. The proxy recognises it, keeps whoever has it in the decoy, and removes it from anything that goes to the original.

## A decoy that does not answer {#sec:closed}

What should happen if the decoy is down? In semester 7 the real application answered then, so that an outage would not give the decoy away. It sounds reasonable and is wrong, because *the caught visitor decides how long a request takes*. One injection that counts a few hundred million rows made the decoy miss its limit of ten seconds, and an ordinary dump right after it came from the original (@sec:res-slow). Now whoever belongs in the decoy gets an error and no value. With own view that is everybody. Closed, not open: this follows from the order of the goals in @tab:goals.

## One clock for everybody {#sec:clock}

The decoy and the original are two processes, and one of them is always a little quicker. Half a millisecond means nothing to a person. For a program one request was enough to tell them apart in {{100 * worst("reported_run_second/timing_portal")|.0f}}% of cases on the worst page, *although every page had passed a test of equivalence with limits of 0.80 to 1.25*.

Making both equally fast is hopeless. Making both equally late is not. The proxy keeps the recent times of each kind of page, from both sides together, and says when such a page is due: when nine out of ten were ready. What is ready earlier waits, up to 40 ms. What is late leaves at the next of a few fixed steps. The idea is that of predictive mitigation [@askarov2010predictive; @zhang2011predictive]; they hide *what* a secret is, we hide *who* answered.

![Flowchart of the clock](dia-one-clock)
**Figure: One clock.** Nothing in it knows who answered. The price is that everybody waits a little.

Other small signs were found by tests and closed: a page that had been read before came back from the proxy's memory three times as fast; an `ETag` did not match a page we had changed; the words of an error page repeated an address in its invented form.

## The detectors {#sec:detectors}

The first detector is that of semester 7 and stays the default. Two rules restate what it is told, both off by default. *Names:* a value that is nothing but words with one apostrophe between two letters, and no word of SQL beside it, is scored without the apostrophe, or every O'Brien would be moved. *Limits:* it is told no more of a good sign than it was fitted on. Long input and failed logins count in a visitor's favour, and they went on counting far beyond the 83 characters and 14 failures it had been fitted with.

The second detector asks a parser instead of a list of words. It pastes the input into a few typical places (`= '...'`, `LIKE '%...%'`, inside brackets, as a number) and lets a real SQL parser read the statement without running it. An input is dangerous if it leaves the quotes it is pasted into *and what comes out is still SQL*. `O'Brien` leaves the quotes and is no SQL. `x' OR '1'='1` is. Letters of filler change nothing about it. And no sign of an attack may ever speak for the visitor: every weight is at least 0.

**What real servers taught it.** The visitors on whom the second detector was made were ours. Logs of real servers showed eight things that none of them had ever done (@sec:res-real to @sec:res-university). Each became a switch of its own, and a switch is never judged by the log that led to it.

**Table: Eight switches, and where each comes from** {tab:switches}

| Switch | What it changes | What led to it |
|---|---|---|
| `dead_links` | One refused request is one try at a number, however many numbers its address has | A shop: a product that was gone, with two numbers in its address |
| `every_field` | The names of fields are looked at, and the log-in form but for the password | What a rule set had stopped on a real server |
| `answered_numbers` | A number that this visitor has been answered with before is no try at one | An honest visitor recorded by others, who wanted a sixth juice |
| `sql_anywhere` | SQL is known where a name belongs (`?sort=name AND (SELECT ...)`), not only a value | A public site |
| `same_address` | Numbers count together only if nothing else in the path changes | Another public site, full of dead links with dates in them |
| `same_tail` | The same odd end behind one field after the other is an attack, though it is no SQL and nothing was refused | A scanner at a university |
| `dead_apostrophes` | A page that is not there is no error that the apostrophe of a word has caused | The same public site: dead links with an apostrophe, `/what-did-jessie's-dad-do` |
| `strange_files` | Whoever asks for the secrets of a server (`/.env`, `/etc/passwd`), or for programs of two kinds that are not there, is an attacker | The university and both public sites: scanners that go through a list of names |

Nobody has to know eight switches: `application.meter: keen` is the second detector with all of them. In the tables *patient* is the second detector with the first three, *careful* with the first five, *watchful* with the first six, *calm* with the first seven and *keen* with all.

**What this chapter has shown.** Two rules close the gap of the deciding request. The harder work is around them: a visitor who is signed in, a token that was won, a decoy that is made slow, and the time of an answer.
