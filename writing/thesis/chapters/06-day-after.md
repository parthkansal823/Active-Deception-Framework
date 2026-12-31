# Design III: The Day After {#sec:dayafter}

> **Chapter Overview**
> With own view nothing real leaves, whether or not anybody is caught. So a verdict may come late and may cost more. This chapter uses the time: to say whose data had left, who took it, what the detector should learn from it, and where a found file comes from.

## Containment buys time

A detector that must decide before the answer leaves sees one request. It cannot see somebody who opens one record after the other, because honest software does the same. *A detector that may take until tomorrow can look at what a session obtained instead of what it looked like.* All four tools of this chapter work from two things only: the proxy's log, and a backup of the database from the start of the day.

## Whose data had left? {#sec:breach}

What leaves before a decision cannot be called back. But whoever runs a site has to tell the people concerned, and usually cannot say who they are. Searching the recorded answers for known values misses what left in hexadecimal or bit by bit.

So nobody looks for anything. The session's requests are made again on copies of the unmodified application, and in each copy the private values of half of the people are others (@prop:codes). Whoever's data an answer depends on, it changes in exactly their copies.

![Flowchart of the breach report](dia-breach)
**Figure: The breach report.** The lower half is the more important one: it tries to prove itself wrong, and only calls itself complete if it cannot.

The report says which people, which of their columns, by which request, whether the list is complete, and which answers it could not get again. It holds private data itself and is written so that only its owner can read it.

## Who was it? {#sec:judge}

The judge turns the question round. All sessions of a log are repeated together and in their order, on copies that go in step. A session is **hostile** if its answers, on pages that are not public, depend on private data of somebody else.

![Flowchart of the judge](dia-judge)
**Figure: The judge.** An attack is defined by what it obtains. For somebody who signed in, only the copies count in which their own data is unchanged: for every other person there is one among these in which that person's data is changed, since no half contains another.

**Table: Difficulties of repeating a day, and what is done about them** {tab:replay}

| Difficulty | Answer |
|---|---|
| Answers differ by themselves: times, random numbers | Some copies hold the same data; what differs among them says nothing |
| An injection writes something in some copies and not in others | After every change the databases are compared, the difference is held against whoever made it, and all copies are put right |
| Somebody types a victim's name at the login and fails | A login makes data one's own only if it worked |
| The application writes after it has answered | A difference counts only if it stays for a second |
| An administrator reads others' data by their office | They are named, and a person says once that they may (`--not-hostile`) |

## The judge teaches the detector {#sec:teach}

A detector that was fitted on one site learns what is unusual on *that* site. This was a result of ours before it was a problem (@sec:res-detectors). The judge's verdicts are labels that nobody has to write: *this request, on this site, obtained data of somebody else.*

![The loop: day, log, judge, weights, next day](dia-teaching)
**Figure: Learning from yesterday.** Of all weights that would have moved nobody who was cleared, those are taken which leave the fewest harmful requests answered.

Two numbers are learnt for each request. *Harm* is 1 if a request of this form has given somebody data of others and nobody who was cleared has made one. *Targets* is how many different things this session has asked for where data of others has been seen. Both weights are at least 0, so @prop:teach holds.

**Can it be misled?** Somebody who knows of it might do in vain today what they want to do tomorrow, be cleared, and so make it look like what honest people do. So only what a visitor was *given* counts: a request that was refused, or answered with nothing that is stored, is no example.

## A file was found {#sec:trace}

Later, a file turns up: in a forum, or in a mail to people who are told that their data is for sale. Is it from here, is it real, and who had it?

![Flowchart of trace](dia-trace)
**Figure: From a file to a visitor.** Invented people exist nowhere else. If one of them is in the file, it came through the guard.

`trace` says whose data is in the file, whether it is real or invented, and which visitors had *all* of it, the one with little else first. If nobody had all of it, it names the fewest who had it together. If something in it was had by nobody, it says that the file came another way. Having had it is not having published it, and the output says so.

If the guard was put up in the middle of a day, some visitors were answered with real people and later ones with invented people. The log says who answered whom. Without looking at that, real data would be held against somebody who had only ever seen invented people (@sec:res-trace).

## "It is repaired." Is it? {#sec:retest}

Own view keeps an attacker from other people's data, and the hole in the website is still there. Somebody repairs it and says so. The usual proof is to make the old request once more. If it fails, the hole counts as closed, and often it is not: only *that text* is refused now.

The log can do better, because the judge knows which request obtained what belongs to somebody else.

![Flowchart: an attack becomes a test](dia-retest)
**Figure: An attack becomes a test.** `holes` makes the test from the log, `retest` puts the repaired version through it. Nobody says at any point what the attack was, or what a right answer would be.

**1. Short.** A session may hold a hundred requests. One after the other is left out, as long as the last one still does what it did. What stays is mostly one request, or a sign-in and one request. If what was taken had been written by another visitor on the same day, that visitor's request stays in the test as well.

**2. Without anybody real.** The database of the test holds invented people, and the requests name them too. Whoever repairs the site need not see a patient to do so. What an honest visitor typed freely is replaced as well, because it may be about them.

**3. In many forms.** Beside the request that was used stand others that ask for the same: another person's number, the same in another notation, comments for spaces, each quote twice, a field given two times, another method, another address for the same page. They are taken from what testers generally try, and not from any repair we have seen.

**4. With honest visitors beside them.** What honest visitors asked that day is asked again. Otherwise the best repair would be to switch the page off.

**Table: What `retest` can say of a hole** {tab:retest-words}

| Word | Meaning |
|---|---|
| STILL OPEN | The old request still gets, or changes, what is somebody else's |
| NOT CLOSED | The old request fails, and another way to ask works |
| UNKNOWN | The test could not begin, for example because nobody can sign in any more |
| closed | Neither the old request nor any other way gets anything |

The question asked of an answer is the one of @prop:codes: *does it depend on private data of others?* So the test needs no list of right answers, and a repaired version may look quite different. For a request that changes something, the question is whose rows it touched (@sec:trialcopy).

**Forged tokens** need care. The log keeps what a token said and never the token, or the log itself would be a key. If the test signed in properly instead, it would find every version open. So it forges the token as an attacker does: without a signature, with the algorithm "none", with keys that are found in lists. If none of these works on the version that was attacked, there is no test, and the output says so.

A test can show that a hole is open. That it is closed it can only make likely: *there may be a way to ask that nobody has thought of.*

## The site attacks itself {#sec:practise}

What @sec:teach teaches has a price: somebody must have been the first victim. A kind of attack that did not come on the teaching day is not known on the next.

The judge does not need an attacker, though. It needs requests, and says of each what it got. So `practise` makes the requests itself. It takes an ordinary day on which perhaps nobody did anything wrong, takes one honest request of each kind, lets an invented person ask it on a copy, and then asks for what somebody would want who wants more than their own:

**Table: How the site is attacked on its copy** {tab:practise-ways}

| What an honest visitor asked | What is asked instead |
|---|---|
| Their own order, note or file | Somebody else's. If a file is named by its number and its name, both are changed |
| Something, after signing in | The same without having signed in, and with another method |
| Something of their own, by its number | Somebody else's, with the asking person written into it as its owner |
| A list | The same list with the names of columns as filters: whose it is, and in which state |
| Something they sent | The same with a rank or an owner written into it |
| Any field | A command to the database, and one that shows a table with secrets |
| One thing of a list | The list one level above it, and the pages `learn` has found and nobody opened |
| Whatever has worked | The same in the other ways of @sec:retest, and one thing of others after the next |

The question asked of each answer is the old one of @prop:codes: does it depend on private data of others? So nobody has to say for any page what a wrong answer looks like. That is what makes a machine enough here. With an attack that has a payload a filter can be trained on payloads, as GenWebSec does with two language models and a check written for each page [@babaey2026genwebsec]. Whoever opens the next person's record sends no payload.
Fuzzers for access control ask for other people's things too [@dharmaadi2025bacfuzz], and their list is read by a person. Here it is read by the detector.

The sessions that got something stand beside the honest ones of the day, and the lesson is that of @sec:teach with the same limits: nobody cleared would have been moved, and nothing the second detector catches is lost.

**What practice finds is also a hole that nobody has used yet.** `holes --practise` makes tests of it, as @sec:retest does of real attacks: the plainest request that shows the hole, with invented people, and the other ways to ask for the same. So whoever repairs the site need not wait for the first victim either, and `retest` says when it is done. On an application whose makers had not told us of any hole it found seven (@sec:res-fifth).

## Night after night {#sec:grow}

`grow` puts the parts of this chapter together, and leaves out the person.

![The loop of a night: judge, mark, attack, learn, compare](dia-grows)
**Figure: Night after night.** Nobody labels, chooses or confirms anything. `serve --grow 24` does this while it serves.

**It is marked before it learns.** The judge says who got something on that day. So the detector of that day has a mark each night, on visitors it had never seen: how many of these it would have missed, and whom it moved without reason. For somebody who was moved the judge asks the application for what the decoy was asked for. So a visitor who was moved wrongly is an example of honest behaviour on the next day, and not one of an attacker.

**It remembers, and it remembers nobody.** Of a visit stays its shape: the addresses and fields of the program, and in the place of each value a stand-in of the same kind, the same one for the same value. Nothing else is ever looked at by the detector. A visit that shows nothing new is not kept.

**It forgets what is no longer true.** What once gave data away is asked for again every night. If it is asked for in vain on two nights running, the hole has been closed, and the shape is forgotten. Otherwise an ordinary page of the next version could be taken for an attack.

**It cannot be made to forget by noise.** The memory has room for a number of shapes, and half of it is kept for those that got something. Whoever comes in a thousand new forms pushes out harmless ones only.

**It knows who works there.** An administrator opens what belongs to others all day, and the judge sees just that. So whoever had a higher rank in the database *in the morning* is no example of an attacker. The morning counts, since an attacker may have given themselves the rank during the day. Whoever has got one since the first night is not believed until a person says so (`--new-staff-is-right`).

**It does not get worse.** The new detector is compared with the old one on the day, the practice and everything remembered. First of all it must move no more honest visitors, then it must catch no fewer attackers, then it must not be later. Otherwise the old one stays. The one before is kept beside it.

Learning at run time who may open what has been tried from traffic alone [@lin2026crossevidence]. There a third of the honest requests were reported, because traffic does not say what is right. The judge can ask.

## One page a day

`python -m adf.protect day` puts all this on one page: who got data of others, whose, who has to be told, and what the detector would learn from it. Together with `watch`, which stands in front of a site and changes nothing, this is the way to begin without risk.

**What this chapter has shown.** Once an answer no longer leaks, the question "who is an attacker?" may be asked calmly, by what was obtained, and its answers can teach the fast detector.
