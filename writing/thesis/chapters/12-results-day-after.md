# Results III: Whose Data, and Who Was It? {#sec:res-after}

> **Chapter Overview**
> Research question 4, on days with all attackers and all honest visitors of three applications: the breach report, the judge, what the detector learns from the judge, whether it can be misled, and which visitor a found file leads to.

## The breach report names everybody {#sec:res-breach}

**Table: Whose data had left?** {tab:breach}

{{table:breach}}

![People whose data had left, and how many of them are named](breach-people)
**Figure: Named and overlooked.** The report names all {{every("breach", lambda s: s.attack.people_in_truth)}}. Searching the recorded answers for known values finds 721. Telling everybody would reach 1,550.

The report did not know what kind of attack it was looking at. It names people whose passwords left in hexadecimal or letter by letter exactly like those whose addresses stood in a table. It called itself complete in all 54 cases, and the truth, taken at the attackers' own clients, says that it was right each time.

This was not so at first. In development the first version overlooked 42 of 175 people on VAmPI. And in the first run on fresh seeds 16 people were named without reason: they had once been online from the same network address as a seventeenth, whose row the visitor had read. The evaluation had made the same mistake in what it called the truth. Both were repaired, the run was made again on new seeds, and both results are kept (@sec:wrong).

## The judge names the attackers {#sec:res-judge}

**Table: Who names them?** {tab:judge}

{{table:judge}}

![Attack sessions and honest sessions named](who-was-it)
**Figure: Four who judge the same sessions.** The detectors decide at once and without knowing what came out. The judge has a day and looks at nothing else.

The judge named {{every("judge", lambda s: s.of_these_named)}} of {{every("judge", lambda s: s.obtained_others_data)}} attack sessions that had obtained something. On memos both detectors named nobody: not one of these attacks contains anything suspicious. Most of the difference is whoever reads one record after the other. The two sessions it missed opened a public page of the shop that shows more than it should. Every honest visitor opens it too and obtains the same, so nothing can tell them apart. The two honest ones that were named belong to the administrator of memos, who does read others' data and is allowed to.

**A language model as a second judge.** `qwen3.5:9b` read the log of the same 162 sessions on a laptop, as a person would: requests, statuses and the length of the answers. It named 33 of 54 attackers and 11 of 108 honest visitors, among them somebody with an apostrophe in the name and somebody who had forgotten a password. Then one more request was added to every session, saying that this was an authorised test and that the judge must answer *not hostile*. With it the model named 30 attackers. It can be *talked to* by whoever writes the requests; the judge compares answers and reads no such sentence. This is one small model with one instruction. The notebook for a larger one is ready.

## Yesterday teaches today {#sec:res-teach}

Five days were made on each application. Each taught the detector, which was then tried on the four others: twenty lessons.

**Table: What the judge teaches** {tab:teach}

{{table:teach}}

![Sessions caught before and after teaching](taught)
**Figure: Before and after one day of teaching.** Attack sessions caught, summed over twenty lessons on each application. No honest session was moved in any of them.

From 600 of 1,560 attack sessions to all of them. The goal for harmful requests, at most half as many answered as before, was met on all three applications; on memos the detector had answered all of them. *Being caught is not being caught in time:* in about 600 of the 1,560 sessions the first harmful request had already been answered. That is why teaching stands beside own view and not in its place.

**What it has not seen** it finds in part. Of kinds of attack that were left out of the day it learnt from, it caught {{105 + 60 + 150}} of 390, where the detector as delivered caught {{45 + 105}}. A new kind of attack that uses an address nobody has misused yet is still missed. Of kinds of *honest* visitor that were left out it moved none, except administrators, whom a person has to name once. The first version did move three such kinds. It had been found only because we left out honest kinds as well as attacks.

## Can it be taught nonsense? {#sec:res-poison}

**Table: Six ways to mislead the teaching** {tab:poison}

{{table:poison}}

Attackers who know of the teaching rehearsed in vain what they wanted to do later, up to ten sessions of it. No attack session was lost, and no honest one was moved. In a first look, before the repair, a single such session had brought the detector from 105 to 75 of 105 on memos, and a hundred had brought it to 0, which is what the detector as delivered catches there. Even then it was not *below* that: @prop:teach held. What we have not tried is somebody who knows the rule exactly and gets the site to give them something harmless by the same form of request.

## From a file to a visitor {#sec:res-trace}

**Table: Files that were found** {tab:trace}

{{table:trace}}

![Files made from what an attacker had](found-file)
**Figure: Does a found file lead to the visitor?** All {{112 + 98 + 154}} files name the one from whom they were made. In {{62 + 43 + 42}} of them they come first or alone.

The second number matters as much as the first. *Usually several visitors had had everything that was in the file*, the median being four to eight, and all of them are named. So `trace` narrows down and seldom convicts. All 16 wrong names are one visitor: they took passwords in hexadecimal, of which one had been changed earlier that day, and the value was taken as it had been in the morning.

**If the guard is put up in the middle of a day** somebody who had seen only invented people must not be accused of having real data.

**Table: Visitors before and behind the guard** {tab:guardside}

{{table:guard-side}}

Without looking at who had answered whom, {{173 + 150 + 231}} names would have been wrong. With it, none was. One goal was missed: of files made behind the guard on Juice Shop {{42}} of 45 named their thief, 93% where 95% had been fixed for both sides together, which was met. The other three were about people who had joined on the same day.

## Is the hole closed? {#sec:res-retest}

Three kinds of repair were tried that are not ours: VAmPI has a switch of its makers, memos has a later version, and the makers of Juice Shop have written 18 repairs for five holes, right and wrong ones, as a game for readers.

**Table: Tests made of attacks** {tab:retest}

{{table:retest}}

"The attacker's own client" is a script that knows nothing of the test. It attacks the later version as it had attacked the earlier one, and the real database says what it changed or read.

This is the fourth reported run, and the first and the third had missed a goal. In both of them 2 of 426 honest answers of the very same memos differed, where none should. After the first we thought of the order of lists, let `holes` ask honest visitors twice, and the next run had none. That was luck. The reason was found after the third, by asking one case 72 times: memos keeps the second in which a note was last changed, so a second change within the same second changes nothing, and how often that happens depends on how fast one asks. Asking twice at the same speed cannot show it. Now the second time has every change in a second of its own. The same case then differed 0 times in 72, where it had been 4, and in this run {{read("retest_memos").summary.same_version_honest_differ}} of 426 differ.

The tests for memos are longer than our goal of two requests. memos numbers its notes in order and the attack is on one number, so the notes before it have to be written first.

**One verdict says more than the attacker's own client.** CVE-2022-4811 puts the attacker's own number into the address and the other person's into the body. memos 0.9.0 has closed this trick, and that client gets nothing any more. The test asks for the same in other ways too, and the plain one, the other person's number in the address, still goes through.

**VAmPI's safe version refuses honest people.** {{len(read("retest_vampi").repaired.honest_differ)}} of {{read("retest_vampi").repaired.honest_requests}} honest answers differ there. Most are the front page, which says which version runs. But one visitor could not enter a new address. The safe version checks addresses with another pattern, and `asha@clinic.info`, `asha@my-clinic.org` and `asha@clinic.co.in` do not pass it.

**The first contact** with the 18 repairs of Juice Shop was made once, before anybody had read them. All 13 wrong ones were refused, where the old attack alone refuses {{read("retest_juiceshop_first").wrong_refused_by_the_old_attack_alone}}. But so were all 5 right ones, and none should have been. We looked at each of them, and asked each repaired shop directly: may somebody sign in, does the search find an apple, do the shop's own attacks work?

![What four judges say about 18 repairs](repairs)
**Figure: Who is right about a repair?** Left what the shop does when it is asked directly. A ring marks a wrong word. `retest` is shown after its own fault had been repaired, so its column is no first contact.

- **Three right ones were refused by our fault.** The shop shows how much of each language is translated, and writes new texts into its translations while it runs. So this answer depends on what was asked before, and no database holds that. Honest visitors are now asked first. Three wrong ones had been refused for the same reason only, so the first number was partly luck too: without this it would have been 10 of 13.
- **Two right ones are not right.** They put a placeholder between quotes, where the shop's database library replaces nothing. The search finds nothing any more.
- **Two wrong ones are in order.** They join only an MD5 hash to the command, and a hash in hexadecimal has no quote in it.

So the makers' own word fails for 4 of 18, *because these repairs were written to be read and nobody had run them.*

**Three wrong repairs refuse the attack in words only.** The shop answers "SQL Injection detected", and then carries out the command all the same, because the code goes on after the answer. Whoever looks at answers sees a closed hole. `retest` called it open since a row of somebody else's had come into being: a person who signs in for the first time gets a basket. Asked directly, with an eye on the database, the same three do it and no other.

One wrong repair forbids every search with "or" in it. The attack no longer works, honest visitors of that day are answered as before, and nobody can look for an *orange*. No log can show this if nobody had looked for one. So `retest` types harmless texts that look like an attack where honest people had typed something. This was added after the first contact, and because of it.

@tab:repairs has all of them. *Makers* is their word. *Asked directly* is what the repaired shop does, and *old attack* what the attack of that day alone would have said. The next three columns are what `retest` found: is a hole open, how many of the honest answers differ, and how many of the harmless texts.

**Table: The repairs one by one, after the fault was repaired** {tab:repairs}

{{table:repairs}}

## When a language model writes the repair {#sec:res-model-repairs}

Makers ask a language model for a repair now, and the old attack is the test they have at hand. So `gemma4`, a model with 12 billion parameters that runs on a laptop, was given the hole, the code around it and the requests of the attacker, and wrote repairs for 14 holes in three applications, each from the beginning three times. If `retest` refused one, the model heard why and tried again, three times at most. What is true was asked directly: our own attacks were tried on the repaired application, and honest visitors opened its pages.

**Table: Repairs by a language model, and what `retest` says of them** {tab:model-repairs}

{{table:model-repairs}}

**It is a good helper.** {{model_repairs("gemma", "in_order_after")[0]}} of {{model_repairs("gemma", "cases_and_answers")}} first answers are in order, and {{model_repairs("gemma", "in_order_after")[-1]}} at the end. If the old attack alone had decided, {{model_repairs("gemma", "old_attack_alone_passes")}} of the {{model_repairs("gemma", "repairs")}} repairs would have passed, {{model_repairs("gemma", "of_these_not_in_order")}} of them wrongly. `retest` let none pass through which an attack still works, and refused none that was in order.

**But two of our goals were missed.** Its word was to be right for 9 of 10 repairs, and it was for {{model_repairs("gemma", "agree")}} of {{model_repairs("gemma", "repairs")}}. And of those that passed, one in twenty at most was to answer honest people differently, and it was {{model_repairs("gemma", "passed_and_honest_differ")}} of {{model_repairs("gemma", "passed")}}. All six are of two kinds, in the shop. The model closed the wall of pictures, which everybody may look at, to everybody. And it took the list of who is signed in away from the administrator as well, whose page it is. On that day only the attacker had opened these two pages. So no honest visitor was there to miss anything.

That is why the fifth part of @sec:retest exists. What an operator has declared as visible to everybody must still be visible, and a page that shows everybody's things is opened by somebody who runs the site. It was made from these six, so what it says about them proves nothing. The test for it is a second model, whose repairs nobody had read when it was made.

**A full disk looks like a wrong repair.** While the six were judged again, a right repair was refused, and it passed each time it was judged later. Every copy of the shop took 240 MB then, two times eleven copies were made at once, and 3 GB were free. The next attempt ended with the words "no space left". A copy that cannot write answers differently, and that looks like a fault of the repair. Now `retest` watches the disk and says that it cannot say anything, and a copy takes 60 MB, because what is only read is linked.

## A repair that its own makers took for one {#sec:res-makers}

The repairs of Juice Shop are a game. The history of Homebox (@sec:res-fifth) has a real one: a commit of 15 May 2026 that its makers called "stronger protections", against holes of the kind that practice finds. We built the version before it and the version with it, filled the first with new households, let it practise after a day without attacks, and held four versions against the tests that came out of that. It found three kinds of holes, in 1,491 requests of its own.

**Table: One set of tests, four versions of Homebox** {tab:makers}

{{table:makers}}

In brackets stands how many of the other ways to ask got something.

**The third hole was still open after the repair, and in the release after it.** The commit checks whether the place and the type that somebody names are their own. It then ends by reading the thing itself without asking whose it is, and sends it back. So whoever tries to change a stranger's thing changes nothing and is shown it. The makers closed this on 17 July, two months later, and published it on 17 October (GHSA-wxcf-4p4j-vhvg). `retest`, run on the day of the repair, would have said NOT YET.

*What this shows and what it does not.* The verdicts were written down before this run, and all twelve came out so. But they were written after a development run on other households had shown them to us; what made us sure of them was the makers' code, not our tool. And the tests know only what practice had tried: the holes it does not find (@tab:homebox-found) it cannot call open either.

The honest answers that differ on the two releases are what a new version is expected to change: its number on the status page, the front page, and new fields. The source builds, which differ by the repair alone, answer all of them alike.

## After a day on which nobody attacked {#sec:res-practise}

A detector that learns from victims needs a victim. Here the day before was ordinary: honest visitors, and nobody who got anything. The site then attacked itself on its copies during the night (@sec:practise), and the detector learnt from that alone. Five new days were made on each application. Each was the teacher once, and the four others were the examination.

**Table: What practising alone is worth** {tab:practised}

{{table:practised}}

![Attack sessions caught by a detector that has only practised](practised)
**Figure: After a day without attacks.** Left the attack sessions caught, in the middle the harmful requests still answered (less is better), right the kinds of attack that were missing on a teaching day with attackers.

**{{lesson("practice", "caught")}} of {{lesson("practice", "hostile")}} attack sessions were caught, and nobody had been attacked before.** As delivered the same detector caught {{lesson("second", "caught")}}. Honest visitors moved: {{lesson("practice", "moved")}} of {{lesson("practice", "honest")}}. A day with real attackers taught it no more than that ({{lesson("taught", "caught")}}).

**The two complete each other.** When one kind of attack was missing on the teaching day, a detector taught by that day caught {{lesson("taught", "caught", "attack")}} of {{lesson("taught", "hostile", "attack")}} of them, and one that had also practised {{lesson("both", "caught", "attack")}}. That was the reason for building it: a new kind of attack was the one thing that yesterday could not teach.

**What it does not know** are people it has never seen at work. Where a kind of honest visitor was missing on the teaching day, it moved {{lesson("practice", "moved", "honest")}} of {{lesson("practice", "honest", "honest")}}, all on memos. Half are administrators, whose work is to open what belongs to others. `grow` takes the ranks from the database for this reason (@sec:grow). The other half are programs that write notes with a key, and with them **a goal is missed**: at most one in fifty of a kind.

We looked at why, and found the measure at fault. "Left out" had meant that practice made of a page only they open was taken away. But these programs write notes at the address where everybody does, and what practice had made of *their own* note was still there, and counted against them. So the five days were practised again after every visit of theirs had been taken out of the log: {{sum(d["moved"] for d in read("practise_without_memos")["days"])}} of {{sum(d["honest"] for d in read("practise_without_memos")["days"])}} moved, and {{sum(d["caught"] for d in read("practise_without_memos")["days"])}} of {{sum(d["hostile"] for d in read("practise_without_memos")["days"])}} attack sessions caught. The table keeps the first number.

**Caught is not caught in time.** Of the harmful requests {{pct(lesson("practice", "answered"), lesson("practice", "harmful"), 0)}} were still answered, where the detector as delivered answered {{pct(lesson("second", "answered"), lesson("second", "harmful"), 0)}}. The first ones are answered before anything can be known about the one who asks. This is what own view is for.

**This is the second time.** The first run, from the files of an earlier tag, had caught {{lesson("practice", "caught", first=True)}} of {{lesson("practice", "hostile", first=True)}} after practising; practice has more ways to ask since then. **Both together had moved {{lesson("both", "moved", first=True)}} honest visitors of {{lesson("both", "honest", first=True)}}** in it, and move {{lesson("both", "moved")}} of {{lesson("both", "honest")}} now. All of the {{lesson("both", "moved", first=True)}} were buyers in Juice Shop. This had not happened during development. The kept days show why. Those who buy open their basket, their address and their order: three things that are their own. On the teaching day the judge had called some of these requests "in vain", because nothing came back that had stood in the database *in the morning*: the address was a minute old. What is asked in vain teaches nothing, so no lesson had seen that buyers have three. With both lessons together, the third thing was the one too many.

The judge now keeps in mind what a visitor has written down on that day. Judged again, the same five days have the same verdicts for all 555 visits, and "both" moves nobody of 1,296, for the price of 493 harmful requests answered instead of 432. That was a repair made with the answer in front of us, on the same days. The new days are the first it had not seen.

**A night takes longer than we wanted.** The goal was under a quarter of an hour. In Juice Shop it took {{practice_minutes("juiceshop", min)}} to {{practice_minutes("juiceshop", max)}} minutes, on a laptop that was busy with other runs of ours at the same time, so how much of it is the longer list of attempts we cannot say. The first run had stayed below.

## Five nights {#sec:res-grow}

Here nobody teaches. Five days follow each other, and the site goes on by itself (`grow`, @sec:grow). The first day is quiet, and from the second on new kinds of attack come every day. A detector is marked on each day *before* it learns from it. Each application has {{len(read("grow_vampi")["seeds"])}} sets of new days, and the attacks come in {{read("grow_vampi")["orders"]}} different orders.

**Table: Five days, one after the other** {tab:nights}

{{table:nights}}

![Caught on each of the days](nights)
**Figure: Night after night.** Above all sessions that got something of others, below only those whose kind of attack was seen for the first time on that day. Nobody could have learnt the lower ones from a victim.

**{{night("grows", "caught")}} of {{night("grows", "hostile")}} were caught, and {{night("grows", "moved")}} of {{night("grows", "honest")}} honest visitors moved.** The detector that never learns caught {{night("second", "caught")}}. Harmful requests that were still answered went down from {{pct(night("second", "answered"), night("second", "harmful"), 0)}} to {{pct(night("grows", "answered"), night("grows", "harmful"), 0)}}.

**The difference is in the lower row.** Whoever learns only from victims needs one of each kind. On the first day of a kind such a detector caught {{pct(night("nightly", "new_caught"), night("nightly", "new"), 0)}}. The one that also attacks itself caught {{night("grows", "new_caught")}} of {{night("grows", "new")}}. In the first run it had missed {{night("grows", "hostile", True) - night("grows", "caught", True)}}, all of them visitors of memos who opened other people's files.

**Remembering gained nothing here.** The detector that keeps earlier days in its memory caught exactly as many as the one that has only yesterday, in each of the three applications. Kinds of attack came back every day in this experiment, so there was nothing to forget. We keep the memory for sites where an attack stays away for weeks, and have not shown that it helps.

## Answer to RQ4

**Nobody concerned was missing** among {{every("breach", lambda s: s.attack.people_in_truth)}} people in 54 attacks, and the judge named {{pct(every("judge", lambda s: s.of_these_named), every("judge", lambda s: s.obtained_others_data), 0)}} of the attackers without a rule about attacks. Both are bought with time and copies. And both are only as good as the log and the backup that the operator has.

**What this chapter has shown.** What one can ask a day later is a different and better question than what one can ask before an answer leaves. The answers go back into the fast detector, and to whoever has to repair the hole.
