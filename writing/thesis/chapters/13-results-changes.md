# Results IV: Changes, New Sites, Other Databases, and an Assistant {#sec:res-four}

> **Chapter Overview**
> Research questions 5 and 6. Twenty attacks that others published, tried on a real application in two versions; honest changes on three applications; a site nobody had prepared; PostgreSQL and MariaDB; and one trial with a chat assistant.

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

**First contact is the honest test**, and there the program failed twice. On memos 4,711 of 5,611 private values got out, because the site had a page that gives everybody's notes to anybody and a second address for the same login. On Vikunja, chosen after the program was finished and without looking into it, `learn` stopped with an error, since two tables had a column for a password. After general repairs 96 of 96 answers to honest visitors were unchanged and nothing of others came out. *We expect a fifth site to find the next gap.*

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

**RQ6.** For three of four applications the program needs three or four answers by a person and for the fourth one. But two of four stopped it at first contact. It learns sites of the kind it has met. We have no measure of how many sites are of that kind.

**What this chapter has shown.** A change can be judged by its effect if a copy is asked first. And whether a tool fits "any website" is shown by the first contact and not by the last run.
