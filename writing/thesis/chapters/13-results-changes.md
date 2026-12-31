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

**Measured again** on new households, with the program as it was then tagged. Practice made {{read("homebox")["practice"]["tried"]|,}} requests and named the same seven, and beside them the list of currencies, which is no hole (@sec:res-lock). On the makers' version 0.27.1 it made {{read("homebox")["later"]["tried"]|,}} and named {{len(read("homebox")["later"]["found"])}}. On a day with the published attacks the judge named {{named_at_homebox(False, 0)}} of {{named_at_homebox(False, 1)}} attack visits and {{named_at_homebox(True, 0)}} of {{named_at_homebox(True, 1)}} honest ones.

**The detector is of no use there.** It caught {{read("homebox")["arms"]["second"]["caught"]}} of {{read("homebox")["arms"]["second"]["hostile"]}} attack visits, and {{read("homebox")["arms"]["practice"]["caught"]}} after practising. The goal was half of them. One request changes an entry of another household, and that request looks like the honest one beside it. There is no behaviour to see. That is why locks (@sec:lock) do not ask how somebody behaves but whose a thing is.

## What a lock is worth {#sec:res-lock}

The goals were fixed before the run. Locks are made after one day without an attack. Then come honest visitors and attackers whom neither practice nor the locks have seen, to four sites that differ only in what stands before them: nothing, locks, own view, and own view with changes tried first. It counts what the visitor's own client received and what the database holds afterwards.

There were three runs. The first showed a fault in practice itself and the second one in the judge, and both are told below. Each was repaired, and everything was measured again on days, and in Homebox on households, that nobody had used. The tables show the third run, and @tab:guarded-runs all three.

**Table: The same visitors before four sites** {tab:guarded}

{{table:guarded}}

![Attack visits with success, and honest visits that ended as before](guarded)
**Figure: A lock against the holes that practice found.** Left less is better, right more. Most of what own view leaves are words that several people have.

**Locks stopped {{guard("bare", "with_success") - guard("locks", "with_success")}} of the {{guard("bare", "with_success")}} attack visits that had success on the bare sites.** They were made after a day on which nobody had attacked. They need no copy of the site while it serves, and an answer takes {{slower(min)}} to {{slower(max)}} ms longer.

**Own view and locks fail in different places.** Own view protects what one person has alone, whatever is asked, and what several share it shows. {{guard("held", "with_words_only")}} of the {{guard("held", "with_success")}} visits that remain when changes are tried first got nothing but such words, for instance that one household has a "Kitchen" too. The other {{guard("held", "with_success") - guard("held", "with_words_only")}} are a wall of photographs that is there for everybody. Without the trial, others' rows are changed as before. A lock knows only the holes that were found, but those it closes altogether, for reading and for changing, the shared words too. And because it leaves every other answer as it is, honest visitors see no invented names: own view changed something in {{guard("own view", "honest") - guard("own view", "alike")}} of their visits.

**Table: What still succeeds** {tab:guarded-still}

{{table:guarded-still}}

**Why these are left behind locks.** Each kind has one reason, and none of them is a lock that failed.

- *addresses* (memos) and *quiet reader* (Juice Shop): the page of a member and the wall of photographs show everybody to everybody. Honest visitors open them, and a lock that stops an honest visitor is thrown away. Whether such a page is meant to be open is a question for whoever runs the site.
- *files* (memos): the files themselves are shut. What is left is a list with their names, which was not found on any of these days. All nine visits got nothing but names that several people's files have.
- *forces in* (Homebox): anybody can make a stranger a member of their own household. No honest visitor of that day had used this page, and practice only varies what somebody has done.

**The goal for honest visitors was missed by the letter.** At most 1 visit in 100 was to end otherwise, and {{guard("locks", "honest") - guard("locks", "alike")}} of {{guard("locks", "honest")}} did ({{pct(guard("locks", "honest") - guard("locks", "alike"), guard("locks", "honest"))}}). All {{guard("locks", "mended")}} are a search for a word with an apostrophe, which the shop answers with an error and, behind the lock, with a result. No honest visitor was refused anything. We knew of this case before the run and left the goal as it was, since a goal that is changed when one sees the answer is none.

**Table: Three runs** {tab:guarded-runs}

{{table:guarded-runs}}

**What the first run showed.** In Homebox the hole in changing an alarm had been found on one day of three. The reason was a price. Practice never uses real values, so it replaces them by invented ones, and one repair in the database had cost 127.0. An honest visitor had written the address 127.0.0.1 into a form, and practice sent 315.2.0.1 in its place. Homebox refused that, practice took the page for one that nobody can use, and left it alone. *A test that fails for its own reasons looks exactly like a door that is shut.*

The first run also counted five blind attacks on Juice Shop as successful that had been given the same answer to every question. That was a fault of our measure, and it was to our disadvantage. All runs are kept.

**What neither of the first two runs could show.** A measure sees only what its visitors do. So we looked at every lock that shuts a whole page, on all days of both runs. All but one are right. The wrong one shut the list of currencies in Homebox, which is nobody's data, on one day of three in each run. No visitor of ours opens that page, and a real one would have found it gone. The reason is small: Homebox sorts the list by name, and two currencies have the same one, so their order is drawn anew each time. Three copies with the same data agreed by chance, others did not, and the judge took chance for dependence. It did so for 5 of 20 guests who had only opened that page. *Being accused by a judge that is wrong once in four times is worse than any attack we stopped.* Now a page is asked for again on every copy before it is held against anybody: 0 of 20, and an order that does depend on a password is still found. This was repaired after the second run, whose numbers stay as they are.

**So that the next one is seen by a number,** the evaluation has a new visitor since then. It opens every page the site is known to have, as a guest and signed in, before the bare site and before the locks. On the locks kept from the first two runs, {{len(pages(False))}} days in all, it found a page shut wrongly on {{pages_shut(True)}}: the two we had found by reading. It does not see pages with a number in their address.

**The third run was made with the repaired judge.** On {{len(pages(True))}} days it shut a page on {{pages_shut(False, True)}}, and {{pages_shut(True, True) or "none"}} of them wrongly. For Homebox alone that proves little: the fault had come on one day of three, so three days without it would happen by luck about three times in ten. The better evidence is the test with 20 guests. Behind the locks everything else came out as in the second run, to the visit.

**How far this goes.** Practice and most of these attackers were written by the same people, so it is no surprise that one finds what the other uses. Homebox is the exception: five of its seven kinds follow published reports, and locks stopped four of the five.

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

## Answers to RQ5, RQ6 and RQ7

**RQ5.** With changes tried first, none of 20 published attacks changed others' data, on two versions, and no honest change was held among 162 visits. It costs 40 to 60 ms for each change. What has no owner (a price, a page) and what leaves no row (a mail) is not seen.

**RQ6.** For three of the first four applications the program needs three or four answers by a person and for the fourth one. But three of five stopped it at first contact, the last one after all the repairs for the others. It learns sites of the kind it has met. We have no measure of how many sites are of that kind.

**RQ7.** Mostly. After one ordinary day practice had found the holes behind {{pct(guard("bare", "with_success") - guard("locks", "with_success"), guard("bare", "with_success"), 0)}} of the attack visits, and locks closed them without a copy of the site. The rest lies where no honest visitor went that day, or on pages that show everybody to everybody and that honest visitors open.

**What this chapter has shown.** A change can be judged by its effect if a copy is asked first. And whether a tool fits "any website" is shown by the first contact and not by the last run.
