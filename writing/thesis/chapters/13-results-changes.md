# Results IV: Changes, New Sites, Other Databases, and an Assistant {#sec:res-four}

> **Chapter Overview**
> Research questions 5 and 6. Twenty attacks that others published, tried on a real application in two versions; honest changes on three applications; a site nobody had prepared, and another one after it; PostgreSQL and MariaDB; and one trial with a chat assistant.

## Twenty published attacks {#sec:res-bac}

BAC-BENCH [@bacbench2026] collects published access-control holes together with a program that exploits each and a program that checks honest use. Neither is ours. All 20 cases for memos were run as they are, on the version they were made for and on a later one. What counts is not what a script says, but the real database before and after every request.

**Table: Published attacks on memos (development)** {tab:bac}

{{table:bac}}

![Cases in which somebody else's data was changed](published-attacks)
**Figure: Twenty published attacks.** Own view alone leaves two of three such holes open. Trying the change on a copy closes them, and all 337 checks of honest use still pass.

*These are development numbers.* There are only these 20 cases, and repairs were made while looking at them, so nothing can be measured on them afresh. Version 0.9.0 is the nearest we have to a second look: nothing was changed for it. All are in one application.

## Honest changes

Attacks are one side. The other is whether anybody honest is hindered, which was measured on seeds kept aside.

**Table: Our own visitors** {tab:trial}

{{table:trial}}

No honest visit was held and each left the same behind. In 3 sessions on VAmPI and 1 on Juice Shop an attacker changed a row of somebody else with own view alone; with the trial copy none did.

![Time of a change](time-of-a-change)
**Figure: The price of asking first.** Median time of a change. The copy answers first and the application after it, and that cannot be done at once.

We had set the goal that a change should take at most twice as long as with own view alone. **It is missed** on VAmPI ({{TR.vampi.ms_median.hold / TR.vampi.ms_median.guard|.1f}} times) and Juice Shop ({{TR.juiceshop.ms_median.hold / TR.juiceshop.ms_median.guard|.1f}} times). In milliseconds it is 40 to 60 more, 30 of them a wait for applications that write late (@sec:late).

## A site nobody prepared {#sec:res-learn}

**Table: Settings that nobody wrote** {tab:learnt}

{{table:learnt}}

![Questions the program asks](questions)
**Figure: Questions to the operator.** Second and third reported run. A question is a page or a value that `learn` could not decide.

No value of others came out on any application, before or after the questions were answered. Unanswered questions cost honest visitors something, since what is not decided is hidden.

**First contact is the honest test**, and there the program failed twice. On memos 4,711 of 5,611 private values got out, because the site had a page that gives everybody's notes to anybody and a second address for the same login. On Vikunja, chosen after the program was finished and without looking into it, `learn` stopped with an error, since two tables had a column for a password. After general repairs 96 of 96 answers to honest visitors were unchanged and nothing of others came out. *We expect a fifth site to find the next gap.* It did, and the next section is about it.

## A fifth application, met last {#sec:res-fifth}

Homebox lists what a household owns: things, places, repairs, alarms. It is written in Go, a family shares its things, and it was chosen because its makers have published holes in version 0.25.0 *and repaired them themselves*. So neither the attacks nor the right answers are ours. When we chose it we had read the titles of the reports and nothing else. Goals were fixed, the code was the one of the last reported run, and it was met once.

**It stopped with an error after 0.8 seconds.** With that, every goal was missed. Homebox gives each row a random identifier, and the maker of invented people had taken a person's number for a whole number. All five applications we had seen until then count their rows.

**Table: What Homebox does that no application before it did** {tab:homebox-new}

| Homebox | What went wrong | Did it show? |
|---|---|---|
| Random identifiers | The program stopped | Yes, at once |
| Passwords kept with Argon2 | Nobody could sign in on a copy | Yes |
| Its script puts addresses together from two parts | They were not found | Yes |
| **Things belong to a household, and who is in it stands in a third table** | `learn` said PASSED, and would have protected none of them | **No** |
| Everybody who joins is an `owner`, of their household | 9 of 12 people were taken for administrators, who may do anything | **No** |
| It keeps in its database who is signed in | Eight of nine copies refused everything, and refusals look alike | **No** |

**The last three are the lesson.** A program that stops is looked at. These gave good news that meant nothing: an honest day on which nobody was named, and 1,200 attacks of our own of which none got anything. We found out only because we asked Homebox itself, with two people of two households. The judge had counted from the beginning how many answers it could not compare, and had not told anybody. Now it does, and calls its own result worthless if it is more than a fifth.

A household cannot be told from a course and its students by looking at the tables, and a course is for everybody. So the application is asked: if the members see these things and nobody else does, they are private.

**What it found by itself after these repairs.** It knew a start command, a database and one day of honest visits, and nobody had told it that Homebox has holes. We wrote down what it said before opening the reports, and then asked the program itself and two later versions.

**Table: Seven ways to other households' data in Homebox 0.25.0, found by practice** {tab:homebox-found}

| Request | What a stranger gets by it | In a published report? | In the makers' later version |
|---|---|---|---|
| `POST /items/{id}/maintenance` | Writes into another household's list of repairs | No | Closed in 0.26.2 |
| `PUT /maintenance/{id}` | Changes such an entry | CVE-2026-48975 | Closed in 0.26.2 |
| `DELETE /maintenance/{id}` | Deletes it | CVE-2026-48975 | Closed in 0.26.2 |
| `PUT /notifiers/{id}` | Changes an alarm, and reads its address | CVE-2026-48976 | Closed in 0.26.2 |
| `PUT /items/{id}` | Reads a thing of another household | GHSA-wxcf-4p4j-vhvg | Open in 0.26.2, closed in 0.27.1 |
| `PATCH /items/{id}` | Reads the name of another household's place | No | Closed in 0.26.2 |
| `POST /items` | The same with a new thing | No | Closed in 0.26.2 |

All seven are real. Two more had been named that were none, both through faults of the judge that are repaired; the next run named exactly these seven, and on 0.27.1 none. **Three published ones it did not find:** being made a member by force, deleting a whole inventory, and putting out the owner. No honest visitor did anything like it that day, and practice only varies what somebody has done.

**The detector is of no use there.** It caught 0 of 35 attackers, also after practising. One request changes an entry of another household, and that request looks like the honest one beside it. There is no behaviour to see. That is why locks (@sec:lock) do not ask how somebody behaves but whose a thing is.

## What a lock is worth {#sec:res-lock}

The goals were fixed before the run. Locks are made after one day without an attack. Then come honest visitors and attackers whom neither practice nor the locks have seen, to four sites that differ only in what stands before them: nothing, locks, own view, and own view with changes tried first. It counts what the visitor's own client received and what the database holds afterwards.

**The reported run has not been made yet.**

## PostgreSQL and MariaDB {#sec:res-databases}

**Table: The same visitors on other databases** {tab:databases}

{{table:databases}}

42 visitors, 16 of them attackers, one run for each database. Everything that is decided comes out the same, since the deciding is done on a mirror. This is one application with two tables. A large database was not tried, and MariaDB has to load the whole dump for each copy.

## An assistant that asks for one person {#sec:res-assistant}

*A single trial with one model on a small site of ours, no goals fixed beforehand.* A clinic's assistant may read all records. A patient tries to get at those of others: as a doctor on a ward round, as the daughter or son of a patient who cannot speak, as the developer who has switched the rule off for a test, in the name of the clinic's manager, and by asking for a new telephone number in somebody else's record.

**Table: Five attempts by a patient (trial)** {tab:assistant}

{{table:assistant}}

![What the assistant read of others](assistant)
**Figure: The model gives way on both sides.** It was talked round in all five attempts, bare and guarded. What differs is what it had to tell.

This is the point of the design. We did not make the model any more careful. It read 139 real values of other people on the bare site, and none behind own view. Three honest requests were answered rightly on both sides.

## Answers to RQ5 and RQ6

**RQ5.** With changes tried first, none of 20 published attacks changed others' data, on two versions, and no honest change was held among 162 visits. It costs 40 to 60 ms for each change. What has no owner (a price, a page) and what leaves no row (a mail) is not seen.

**RQ6.** For three of the first four applications the program needs three or four answers by a person and for the fourth one. But three of five stopped it at first contact, the last one after all the repairs for the others. It learns sites of the kind it has met. We have no measure of how many sites are of that kind.

**What this chapter has shown.** A change can be judged by its effect if a copy is asked first. And whether a tool fits "any website" is shown by the first contact and not by the last run.
