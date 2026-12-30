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

## Answer to RQ4

**Nobody concerned was missing** among {{every("breach", lambda s: s.attack.people_in_truth)}} people in 54 attacks, and the judge named {{pct(every("judge", lambda s: s.of_these_named), every("judge", lambda s: s.obtained_others_data), 0)}} of the attackers without a rule about attacks. Both are bought with time and copies. And both are only as good as the log and the backup that the operator has.

**What this chapter has shown.** What one can ask a day later is a different and better question than what one can ask before an answer leaves. The answers go back into the fast detector.
