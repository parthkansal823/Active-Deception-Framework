# Discussion {#sec:discussion}

> **Chapter Overview**
> What the results mean together, what they do not show, what went wrong on the way, what the approach costs, whether it is right to answer people with invented data, and for whom all this could be of use.

## The answers, side by side

**Table: Seven questions, seven answers** {tab:answers}

| | Answer | Weakest point of the evidence |
|---|---|---|
| RQ1 | Of the caught sessions {{pct(P.forward_first.caught_but_leaked_at_or_after_decision, P.forward_first.caught)}} (portal) and {{say(S.forward_first.caught_but_leaked)}} (Juice Shop) still received private data. With containment none did | What left before the decision is untouched |
| RQ2 | Yes, no pair of sessions was decided differently | Holds while time does not enter the decision |
| RQ3 | Yes: 0 values of others out, 0 of 1,440 answers depend on others | Who owns which row stays true, 2% to 5% of honest answers change |
| RQ4 | 973 of 973 people named, 52 of 54 attackers | Needs log, backup and hours; names administrators too |
| RQ5 | 0 of 20 published attacks still change others' data, 0 of 162 honest visits held | Development run on one application; up to four times the time |
| RQ6 | Three to four questions at most, three databases | Three of five sites stopped it at first contact |
| RQ7 | {{guard("bare", "with_success") - guard("locks", "with_success")}} of {{guard("bare", "with_success")}} attack visits get nothing through locks made after a day without attacks | Practice finds only what lies beside an honest request |

**The common thread.** Each step moves the protection away from the decision of a detector. Containment still needs one and makes it effective at once. Own view needs none for reading. The trial copy needs none for changing. The judge needs none and gives its verdict to the detector. At the end the detector is no longer the wall. It says who should be looked at, and may be wrong.

In @fig:dia-overview, ask of each column whether it still works if the detector sees nothing. All but the second do.

## What the results do not show {#sec:limits}

**Table: Threats to validity** {tab:validity}

| Kind | Threat | How large we think it is |
|---|---|---|
| Of the measure | Own view's zeros count values that one row holds alone. Shared words, dates and who owns which row stay true | **Large** where few people share a site and know each other; named, partly repaired by mixing |
| Of the measure | A sum of facts does not say how bad each one is | Medium |
| Internal | Visitors, attacks and the defence were written by the same people | **Large.** BAC-BENCH, libinjection and the models reduce it for a part |
| Internal | The applications are those on which the system was repaired | **Large.** First-contact numbers are given beside the last |
| External | Scripts repeat a few behaviours, so 1,147 caught sessions are not 1,147 different attackers | Large for shares, small for "never" |
| External | Real visitors only for the detector, from the logs of four sites (@sec:res-real, @sec:res-others, @sec:res-university). Containment, own view and the judge met one person, two AI agents and three scanners that others had recorded; the locks met none of them | **Large**; nothing is claimed about people |
| External | Small databases, one computer, one place | Medium: `learn` copies the whole database |
| Of the conclusion | Many comparisons, and results read before the third run | Goals were written first, and every run is kept |

**What the design does not protect against**, even if every number is right:

- somebody who signs in with a stolen password sees what the owner sees;
- the page that says whether an account exists goes on saying so;
- a stolen administrator's account may do what administrators do;
- an attack on the proxy itself, or one that only wants to stop the site;
- data in files outside the database, except pages that were declared;
- WebSocket connections, which are not looked at.

**Where others are better.** A shadow honeypot [@anagnostakis2005shadow] answers a wrongly suspected visitor correctly, and containment does not. FlowWatcher [@muthukumaran2015flowwatcher] needs one application and we need two to four. A repaired application needs none of this: *own view is for the time until a hole is found and closed, and for holes nobody will find.*

## What went wrong {#sec:wrong}

Most of what is good in the design came from something that failed. The table lists the faults that changed the design or a number, not all we made.

**Table: A register of faults** {tab:wrong}

| What happened | How it was noticed | What it changed |
|---|---|---|
| The confirming request was answered with real data (semester 7) | Reading our own log | This thesis |
| Fitted on the portal, the second detector took any error for an attack: 12 of 26 honest visitors moved on VAmPI | A second application | An error counts only if what was typed may have caused it |
| VAmPI, first contact: 44.1% of honest answers unchanged, 180 values out | First run, reported | Passwords in more forms; people who join later |
| memos, first contact: 4,711 of 5,611 values out | First run, reported | References that no table declares; shared rows |
| Vikunja, first contact: stopped with an error | First run, reported | Several tables with a password; who was let in |
| **The filter behind own view confirmed guesses**, 24 of 179; 126 of 1,440 answers depended on others | Two identities, two worlds | The filter was removed: less code, more safety |
| The stand-in for a typed value depended on a count over others' data: 72 of 192 | Two worlds, after a change | Stand-ins are drawn without looking at data |
| A slow decoy opened the original: 50 values | Reading the code | Closed, not open |
| Pages from memory came three times as fast; one request told the decoy in 88% of cases | A test of speed; a second look at a passed test | One clock |
| 1,000 letters of filler hide an injection from the frozen meter | By accident, while testing something else | A limit on good signs, a second detector |
| The first reported run stopped: a test looked for "98" in a telephone number | The run itself | All seeds discarded, everything made again |
| The breach report named 16 people without reason, and the evaluation's truth had the same fault | Reported run | Both repaired, seven steps made again |
| The taught detector moved honest kinds that had not come on the first day | Leaving out honest kinds as well | A new rule for what may count |
| One session of nonsense blinded the lesson: 105 to 75 of 105 | Thinking as an attacker | Only what was *given* is an example |
| "Patient 3 has anxiety" was true under an invented name | Looking at the demonstration | Mixing, and an honest sentence about every zero |
| Real data was held against somebody who had seen invented people: every such file | Looking at the demonstration | `trace` asks who had answered |
| The role `Owens49` gave the decoy away | Four of 60 AI agents | Roles are replaced by roles |
| The trial copy with invented data could be led astray | Thinking as an attacker | It holds the real data and answers nobody |
| Applications write after they have answered: 9 of 86 changes | Counting on Juice Shop | Waiting, and looking twice |
| The only accountant could not open their own page | A trial with an assistant | `learn` signs in as such a person |
| Whoever had a rare role counted as staff | The repair of the line above | Only named roles |
| Any visitor could use the header of the assistant | Reading the code as an attacker | Only accounts named beforehand |
| `retest`, first contact: all 5 right repairs of Juice Shop refused, 3 of them for a page that remembers outside of the database | First run, reported | Honest visitors are asked first, and a difference counts if it is there twice |
| The first explanation of that was wrong, and so was the change made for it | Running it again | Taken out. The application's code was read before the second one |
| Two of 426 honest answers of the very same memos differed, and after the first repair again: a change in the same second as the one before it looks like no change there | Reported run, and a second one two runs later | `holes` and `retest` ask honest visitors twice, and the second time with every change in a second of its own |
| What an administrator may do was called an open hole in a repaired memos | The attackers' own client, which got nothing | Another way to ask is tried by people of the same rank |
| Homebox, first contact: stopped with an error, and after that repair PASSED though it would have protected none of the things | First run, reported; then asking Homebox with two people of two households | Random identifiers; whose a thing is may be a household's |
| A lock had been thrown away, and the hole behind it was called closed | The attackers' own client, which still got the files | The locks that are kept are tried once more, all together |
| One hole was found on one day of three: practice took a price of 127.0 for the start of 127.0.0.1 | Reported run | A number with a point is not looked for inside a longer one. Everything run again on new seeds |
| Five blind attacks counted as successful that had been told nothing | Reported run | What is read from its first letter on must stand at the beginning |
| A list with two entries of the same name came in two orders: one guest in four was called hostile, and a lock shut a harmless page | Looking at each lock by hand, after two runs had shown nothing | Every copy is asked again before a page is held against anybody |
| That repair let whoever opened somebody's one-time link go free: asked again, the page was gone in every copy, and that was taken for chance | Reading the code again after its own test had failed once in a run of the whole suite | If all copies say the same when asked again, and something else than at first, the first answer stands |
| One link that led nowhere was already two tries at a number, because the address had two. It would have moved 25 of 7,342 visits of customers | The log of a real shop, its first day | One refused request is one try. A switch, off until a site needs it |
| Every request of a visit was slower than the one before | The log of a real shop: one visitor of it kept a processor busy for minutes | Sums that are carried along instead of a list that is gone through |
| JSON was read as one text if nobody had said where people log in, and its own quotes looked like an attack | The log of a real shop, or rather a check made for it without the log-in page | Its values are read, whatever is known of the log-in |
| The detector looked at the values of fields and not at their names, and at the name in the log-in form and at nothing else there | Real requests that a rule set had stopped, read one by one | Every field but the password. A switch, off like the other |
| Our program had overlooked 1,427 forms in the log of stopped requests, and so 40% were recognised where it was 74% | Real requests, read one by one: most of them were empty | Both numbers are given |
| One byte that is no UTF-8 in a body: the application did what it was asked, the proxy broke, and the request stood in no log | Somebody else's scanner, recorded and asked again | Whatever breaks in the proxy, the request is written down, and nothing of the answer goes out |
| In no log either: every request with a certain forged token, addresses with a line end in them, and methods such as `PROPFIND`. And one letter, U+2028, made the log of a whole day unreadable | Odd requests, made up by the thousand after the line above | No text can stop the log. One route for every address and method |
| A visitor whose cookie had an *é* in it got an error from the proxy and never saw the site | Writing the test for the two lines above | Headers go through byte by byte |
| An injection sent to the log-in page with one slash more in its address was no log-in for own view, and the real application carried it out. Nothing of it came out | Looking at why `judge` had called an honest visitor of somebody else's hostile: their browser had sent such a slash | One function says which page is meant, for every part of the system |
| `/x/../baskets/7` went past a lock and brought somebody's data: the library with which the proxy asks the application takes the dots out by itself, after the proxy had looked at the address | Thinking as an attacker, after the line above | Dots are taken out at the door, before anybody looks |
| `GET @10.0.0.5/x` made the proxy ask another server, from inside | Thirty ways to ask for one page, over a plain socket | An address begins with a slash |
| Whoever wanted more of two things than the shop had was refused twice, and taken for somebody going through numbers | Somebody else's honest visitor, recorded | A refusal about what the site had shown is no try. A switch, off like the others |
| An injection behind 9,000 letters, or in a field given twice, was seen by no detector. Own view held | Thinking as an attacker: one injection written in 52 ways | One reading of a body for everybody, and the second detector reads all of it |
| A percent sign written over itself five hundred times stopped the detector, and one value kept the proxy busy for 1.5 seconds | Thinking as an attacker, after the line above | Every text is gone over once, and no value can stop the look at the others |
| A body with two types, the first a picture, was read by the shop only when it came through our proxy | The table of the 52 ways: it worked nowhere else | Of two headers with one name the first counts, as for the application |
| Half a letter in a form was accepted by the site and forgotten by own view | Somebody else's scanner, recorded and asked again | It is written down in ASCII and read again as it was typed |
| A long run lost all it had measured, 34 minutes, to one empty answer | The run itself | Every part is kept as soon as it is finished |
| A search engine at two dead links with a date in each was somebody going through numbers: 29 of 100 visits that were read | The log of a public site, read one by one | Numbers count together only if nothing else in the path changes. A switch, off like the others |
| A robot at one dead link, `/what-did-jessie's-dad-do`, was moved at its first request: a quote and a refusal were an error that the quote had caused | The log of a public site, once more: what was left of the 36 harmless visits | A page that is not there is no such error, if the quote is the apostrophe of a word. To let any first quote go was tried and thrown away: on the other site 73 of 242 attackers send one request and no second |
| A page that lists files says when each was written, and a copy writes its files when it is started. On a busy computer a person who had opened it was called hostile | Somebody else's recorded person: named in the reported run, and not when asked again alone | The moments of today are left out of a comparison, in whatever form they are written |
| A scanner that put the same odd end behind one field after the other was seen by no detector, once a dead link had stopped being a number | The log of a university, its first day | That is a sign of its own. A switch, off like the others |
| Six wrong repairs of a language model passed `retest`: they closed a page to everybody, and only the attacker had opened it that day | Asking each repaired application directly | What the operator has declared as visible must still be visible, and a page that shows everybody's things leads to a question |
| A right repair was refused once and passed each time after | Judging the same repairs again: the next attempt ended with a full disk | Smaller copies, no verdict without room, and what killed runs have left is taken away |
| We said that in 664 visits to a university somebody had looked for files. 125 visitors had. One `../` was enough for our sign, and old browsers make it out of a broken link | Reading the lines before a new switch was made from them | It takes two, and the number is corrected where it stood |

![How the faults of the register were noticed](faults)
**Figure: How faults were noticed.** Counted from the table. Tests that run at every change are not in it, since what they find never becomes a fault of this kind.

Three things repeat in this table. *A second application* finds what no test on the first one shows. *Looking at the output* found what counting could not, three times. And *more protection* was a hole in one case, where a filter was added because it could do no harm.

## What it costs

**Table: The price of each part** {tab:cost}

| Part | Copies running | Time | Work for a person |
|---|---|---|---|
| Containment | 1 | the deciding request {{P.contain.median_ms_deciding_request|.0f}} ms instead of {{P.forward_first.median_ms_deciding_request|.0f}} | settings of the login page |
| Own view | 2 | a page 28 ms instead of 24 | `learn`: about two minutes and up to four questions |
| Trial copy | 1 more | a change 50 to 153 ms instead of 13 to 96 | say what people may change of each other |
| Breach report | 7 to 25 for a while | 4 to 48 s for each session (median) | a backup from that day |
| Locks | none; for practice nine for a while | an answer {{slower(min)}} to {{slower(max)}} ms longer; practice 3 to 14 minutes a night | none |
| Judge, teaching | about 12 for a while | about as long as the traffic took without pauses | name administrators once |

One computer was enough for everything here. A site with a database of many gigabytes would need the copies to be made in another way, for instance on a file system that shares unchanged blocks.

## Is it right to answer people with invented data? {#sec:ethics}

- **Towards attackers** we see no wrong in it. They get what is nobody's. The invented people have addresses and numbers that belong to nobody, so that no real person is called.
- **Towards honest visitors** it needs care. Somebody who sees an invented person where they had a right to the real one is deceived, and may act on it. An honest assistant in our tests reported that a person did not exist, since it had been moved to the decoy by mistake. In a hospital, where people speak for each other, a refusal is better than an invention.
- **Towards those whose data is stored** it is the reason for all of it. The breach report exists so that they can be told.
- **Logs and copies** are themselves private data. The log holds what people typed, without passwords. Copies with real data exist while a report is made and are deleted afterwards. An operator has to say so in their privacy notice, and the law of their country decides about more than we can say here.
- **Our experiments** attacked only applications on our own computers. All people in them are invented. No attack was sent to anybody else's site.

## Who could use this {#sec:use}

**Table: Real-life use** {tab:use}

| Who | Which part | What they gain |
|---|---|---|
| A small clinic, school or shop with an old application that nobody repairs any more | Own view, trial copy | Holes stay, but give away invented people |
| Whoever has to report a breach within days | `breach`, `day` | Names of the people concerned instead of "all customers" |
| A security team | `judge`, `teach`, `trace` | A list of sessions that *obtained* something, not of alarms |
| A company with a chat assistant for customers | `--for-whom` | It cannot tell what it was never given |
| Whoever tests an application | `learn` | Names pages that give away others' data, without an attack |
| Teaching | `python -m demo` | The same attack, bare and guarded, side by side |

A careful beginning costs nothing: `watch` changes no answer at all and writes a log, and `day` says next morning what would have been worth stopping.

**What this chapter has shown.** The answers are clear where the design makes them so and weaker where only our own visitors speak. The register of faults is the best evidence we can give for how the numbers were found.
