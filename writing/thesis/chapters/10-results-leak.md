# Results I: What Leaves, and What Containment Stops {#sec:res-one}

> **Chapter Overview**
> Research questions 1 and 2. How much a caught attacker already had, on two applications; that the two rules stop everything from the decision on without changing one decision; and what they cannot stop. Then the detectors themselves, the speed of the decoy, and whether a decoy does more than a refusal.

## What a caught attacker already had {#sec:res-leak}

Each of 2,000 sessions on the portal (1,200 attacks, 800 honest) was played in five arms with the same seeds. The detector is the frozen one in all of them.

**Table: The staff portal** {tab:portal}

{{table:portal}}

The detector caught {{pct(P.forward_first.caught, 1200)}} of the attack sessions and moved no honest one. By the usual measure all five columns are the same system. By ours they are not: in the original order {{P.forward_first.caught_but_leaked_at_or_after_decision}} caught sessions still received {{P.forward_first.private_facts_after_decision}} private facts at or after the decision. With the rules, none did.

![When the private facts left, per arm](leak-by-moment)
**Figure: Three moments, three amounts.** What leaves at and after the decision disappears. What left before it, and what those took who were never caught, is the same in every arm. This figure is the reason for the next chapter.

![Caught sessions that still leaked](leaked-sessions)
**Figure: Caught, and still served.** Share of caught sessions that received private data at or after the decision, with 95% intervals.

**The line that does not move.** {{P.contain.private_facts_before_decision}} facts had left before the decision, and {{P.contain.private_facts_never_caught}} went to attackers who were never caught. No rule about the deciding request can change this.

![Injections that ran on the real database](injections-run)
**Figure: Who protects the database itself?** Withholding an answer comes too late for the database: the statement has run. Scoring first keeps most of them away from it, {{P.contain.injections_run_on_real_database}} instead of {{P.forward_first.injections_run_on_real_database}}.

## The decisions stay the same {#sec:res-decision}

@prop:decision says that containment changes no decision. For each session of the four other arms we compared with the original order *whether* it was caught and *at which request*. Of {{sum(PV[a].compared for a in PV)}} pairs, {{sum(PV[a].caught_changed for a in PV)}} differ in the first and {{sum(PV[a].decided_at_changed for a in PV)}} in the second. The same comparison with the second detector gave no difference either. A proof can have a wrong premise and a test can be too small; here both say the same.

## A second application, not ours {#sec:res-shop}

Juice Shop is a shop written by others in another language [@juiceshop]. Its decoy was made by our program from its database.

**Table: Juice Shop, per arm** {tab:shop}

{{table:shop}}

![What the parts add on Juice Shop](shop-arms)
**Figure: Step by step on a foreign application.** Containment stops the leak of caught sessions. What it needs before that is a detector that works there.

Three things can be read from this table.

1. **Containment carries over.** {{say(S.forward_first.caught_but_leaked)}} caught sessions still leaked in the original order, {{say(S.contain.caught_but_leaked)}} with the rules.
2. **The detector does not, as it is.** It moved {{say(S.contain.benign_diverted)}} honest visitors: everybody who mistyped a password, since the shop's login has another address than the portal's, and everybody whose first search was O'Brien. When the proxy knows the login page and the names, it moves {{say(S.adapted.benign_diverted)}} (column *dialect*).
3. **More than half of the attackers are never seen.** They took {{S.contain.facts_by_attackers_never_caught}} facts with correct requests.

**Table: Which behaviour is caught** {tab:shopkinds}

{{table:shop-kinds}}

Bait helps against one kind of walker, namely the one who tries what the bait names. Whoever opens one basket after the other and touches nothing else is caught by nothing here. The copy itself passed its test: {{SP.same_status_headers_and_structure}} of {{SP.requests}} requests got the same status, headers and structure as from the original.

## Two detectors, and none simply better {#sec:res-detectors}

**Table: The detectors** {tab:detectors}

{{table:detectors}}

![Detectors compared](detectors)
**Figure: What each detector sees.** The second catches more sessions on the portal and disturbs fewer honest visitors elsewhere. The first knows more of the injections that others have collected, and is earlier.

The second detector waits for real SQL, where the first reacts to a word. So it is right more often and later, and more has left by then: {{P2.contain.private_facts_before_decision}} facts before the decision against {{P.contain.private_facts_before_decision}}. Neither sees somebody who reads one existing record after the other. The collection of libinjection [@libinjection] also contains dialects of databases that our parser does not know, which explains much of its {{FI.attacks.second}} of {{FI.attacks.inputs}}.

## On the log of a real shop {#sec:res-real}

Everything else in this thesis was measured with visitors that we wrote, that others wrote, or that a model played. A log of real visitors cannot show what containment or own view would have done, because it has no answers in it. It can show whom the detector would have moved. That is what this section is about, and only that.

**Two logs.** The first is the access log of a shop with real customers, five days of January 2019 with {{f"{read('real/shop')['lines']['lines']:,}"}} requests on the four days used [@zaker2019log]. The second is what the usual set of rules against web attacks had stopped on a server with real sites in thirty days of 2025 [@lucz2025modsecurity]. The goals were written before either file was opened. The first day of each was for making the program that reads them. The others were kept for the goals. What was changed or counted after they had been read is named as such. Every line became the record that our proxy would have made of it, and went through the same code. A visit is one address with one browser until nothing comes for half an hour. Addresses were replaced by a keyed hash whose key was thrown away, and only counts are kept.

**Table: Four days of a real shop** {tab:real}

{{table:real}}

![The detectors on real visitors](real-shop)
**Figure: The detectors on real visitors.** The left and the right are goals that were missed. In the middle is what the second detector gives up for its patience. The pale bars are the two switches that came out of these logs.

**The first detector could not have been used here.** Any error was a sign of an attack for it, and a shop with old links in every search engine has many. It would have moved {{f"{real('B', 'first'):,}"}} visits with a browser, and it moved {{HAND["moved_at_a_search_in_persian"]["first"]}} visitors at a search in Persian, where the second one moved nobody.

**The second one is better by far and still missed the goal.** At most 1 visit in 1,000 was to be moved that is no attack. To see what was moved, 200 of its {{f"{real('', 'second'):,}"}} were drawn by lot and read.

**Table: Two hundred visits read one by one** {tab:real-why}

{{table:real-why}}

By this sample {{f"{HAND['harmless_or_unclear_per_1000_visits']['second']['estimate']:.1f}"}} visits in 1,000 are moved that are harmless or unclear (95% interval {{"{} to {}".format(*HAND["harmless_or_unclear_per_1000_visits"]["second"]["interval_95"])}}). None of the harmless ones looks for a hole. A picture that another site shows is refused, a page is broken for an hour, a search engine comes back for goods that are long gone. On our own sites a dead link had happened once in a visit at most, so two of them were the sign of somebody going through numbers. In the shop one address has two numbers, and so *one* dead link was enough. This had been seen on the first day. The repair counts one refused request as one try, and only tries at the same kind of address together. It had its own goal: it had to move fewer, which it did, and at most 1 in 1,000, which it did not ({{f"{HAND['harmless_or_unclear_per_1000_visits']['repaired']['estimate']:.1f}"}}).

**Real attacks were in it, and we had not known.** Some attacks can be seen in a line by anybody, and we counted them with a rule that has nothing to do with our detectors.

- *Two visits with `sqlmap`*, the best known tool for SQL injection, aimed at the shop with {{seen("requests", "SQL injection")}} injections. **Both would have been moved before the first of them that could have worked**, at request {{HAND["sqlmap"]["moved_at_request"][0]}} where that was request {{HAND["sqlmap"]["first_injection_that_could_have_worked"][0]}}, and at {{HAND["sqlmap"]["moved_at_request"][1]}} where it was {{HAND["sqlmap"]["first_injection_that_could_have_worked"][1]}}. Two visits are no rate. But nobody had made them for us.
- *{{seen("visits", "a command for the server")}} visits with a command for the server*, from programs that try one hole on every address of the internet. {{seen("second", "a command for the server")}} would have been moved, at the first request. This is less than it seems: the detector does not know such commands. It moved them because the server had answered "bad request" to something that was typed.
- *{{seen("visits", "looking for a file or a program")}} visits that look for a file or a program*, such as `/phpmyadmin` in a shop that has none. The second detector moved {{seen("second", "looking for a file or a program")}} of them and the first {{seen("first", "looking for a file or a program")}}. **This is the price of its patience**: it leaves alone whoever meets a page that does not exist. They got nothing here, and on a site that has such a file they would.

**What a rule set had stopped.** Of {{f"{read('real/attacks')['stopped by a rule against SQL injection']:,}"}} requests that a rule against SQL injection had stopped, the second detector recognised {{pct(read("real/attacks")["... and an injection for the second detector"], read("real/attacks")["stopped by a rule against SQL injection"], 0)}}. The goal was 80%. A hundred of the others were drawn and read: {{HAND["stopped_requests"]["an injection we missed"]}} are injections we missed, and {{sum(HAND["stopped_requests"]["no injection"].values())}} are none, most of them passwords such as `admin!@#` that somebody tried one after the other. The missed ones have two reasons. They stood where the detector did not look, in the name of a field or in a field of the log-in form other than the name. Or they were written in a way it did not know, such as `'||DBMS_PIPE.RECEIVE_MESSAGE(...)||'`. Both were repaired, and that is the last column. *It was made after these requests had been read, so it is no evidence that it would do as well on others.* On the {{f"{sum(read('real/collected_inputs')[h]['attacks']['inputs'] for h in ('development_half', 'kept_aside_half')):,}"}} injections of @sec:res-detectors that others had collected it finds {{sum(read("real/collected_inputs")[h]["attacks"]["every_field"] - read("real/collected_inputs")[h]["attacks"]["second"] for h in ("development_half", "kept_aside_half"))}} more than before, which is little, and takes no more of the {{sum(read("real/collected_inputs")[h]["harmless"]["inputs"] for h in ("development_half", "kept_aside_half"))}} harmless texts for an attack than it did.

**What else the log taught.** The longest visit had {{f"{max(v['longest'] for v in read('real/shop')['visits'].values()):,}"}} requests. The features of semester 7 kept the time of each request of a visit and went through all of them at every new one, so that the 3,000th took seven times as long as the first. No visitor of ours had ever stayed so long. Anybody could have slowed the proxy down for everybody just by not going away. It now keeps running sums, which give the same numbers.

**How far this goes.** One shop, one language, the year 2019, and no answers in the log. What was typed into a form is not in it either. The 200 visits and the 100 requests were read by the AI model that also wrote the program. That is one reader, and not an independent one. The attackers in the second log are those that a rule had already noticed. Our program had first overlooked 1,427 forms in it, and so the number of the reported run was {{pct(read("real/attacks_first_reading")["... and an injection for the second detector"], read("real/attacks_first_reading")["stopped by a rule against SQL injection"], 0)}}; the one above is from the second reading.

## On the sites and against the attackers of others {#sec:res-others}

One shop is one shop, and whoever writes a detector also knows what its attackers will do. So two more collections were looked for whose makers have never heard of us, and the goals were written before either was opened.

**Two public sites in Indonesia.** The access logs of two organisations, with {{f"{sum(read(f'real/indonesia_{n}')['lines']['lines'] for n in 'xy'):,}"}} requests after the first day of each [@indonesia2026logs]. The first day was used to make the reader work, the rest is the result.

**Table: Two public sites** {tab:others-sites}

{{table:others-sites}}

**On site X the goal was reached and on site Y it was missed by far.** At most 1 visit in 1,000 was to be moved for nothing. On X every visit that was moved has been read: {{read("real/read_by_hand_indonesia")["x"]["read"]["attack"]}} attacks, {{read("real/read_by_hand_indonesia")["x"]["read"]["unclear"]}} unclear, no harmless one. On Y {{100 - read("real/read_by_hand_indonesia")["y"]["read"]["attack"]}} of 100 were harmless. Most of these are search engines. Somebody had broken into the site years ago and filled it with pages that sell pills. The pages are gone, but every search engine still has the links, with a date in each: `/2018/03/06/...`, `/2017/12/10/...`. For the detector that was somebody going through numbers. The repair (`same_address`) counts numbers only where nothing else in the path changes. With it 6 of the 36 would still be moved, all 6 at a dead link with a quote in it, and in 4 of them it is the apostrophe of a word: `/what-did-jessie's-dad-do`. A page that is not there had counted as an error that the apostrophe had caused. `dead_apostrophes` repairs that, and 2 of the 36 are left. Both were made after reading Y, so Y cannot say whether they are any good. What another log says about the repairs is in @sec:res-university.

**Attackers that others recorded.** A researcher let scanners, a person and, twice, an AI agent attack Juice Shop and recorded every request, together with {{recorded("bare", "honest", "sessions")}} honest visitors [@ramadhan2026artex]. We made each of these requests again, on the shop alone, behind containment and behind own view.

**Table: What the recorded attackers got** {tab:recorded}

{{table:recorded}}

![False alarms on four real sites, and what recorded attackers got](others)
**Figure: Sites and attackers of others.** Left: the line is the goal, the thin lines are 95% intervals, and on site X and at the university (@sec:res-university) all visits that were moved have been read. Right: values of other people that came out.

**Containment alone came late.** The two AI agents were recognised at their {{min(r["moved_at"] for r in read("real/recorded_again")["again"] if r["arm"] == "containment" and r["who"] == "AI agents")}}th and {{max(r["moved_at"] for r in read("real/recorded_again")["again"] if r["arm"] == "containment" and r["who"] == "AI agents")}}th request, and by then they had the list of users. Nothing before that looked like an attack. A detector can only be as early as the first thing that looks wrong, and on this shop the worst page looks right.

**Own view gave them nothing that was not theirs.** The goal was 0 values and the count says {{sum(recorded("own view", w, k) for w in ("AI agents", "person", "scanner") for k in ("values_before", "values_since"))}}, so by the letter it was missed. Two are a name in a file that everybody may read, and two are password hashes that the shop sends with a log-in to whoever has the right password, which the agent had. {{pct(recorded("own view", "honest", "same"), recorded("own view", "honest", "asked"), 1)}} of the answers to the honest visitors were the same as from the shop alone (goal: 95%).

**The judge found a page that we had overlooked.** It named both sessions of the AI agents and none of the {{recorded("bare", "honest", "sessions")}} honest ones. Beyond that it named a scanner for asking `GET /metrics`, a page for machines that is open to everybody. Our count said that no value of anybody stands there. But the sum of all customers' money does, and it changes when somebody else's does. Whoever only searches answers for known values cannot see that. It also named the person who attacked by hand, for a list of files, and that was a fault of ours. Each file is listed with the time at which it was written, and on a busy computer the copies had written theirs a second apart (@sec:wrong).

**Honest visitors get what nobody should.** The shop has a wall of pictures that everybody sees, and with each picture it sends the address and the password hash of whoever posted it. So the {{recorded("bare", "honest", "sessions")}} honest visitors received {{recorded("bare", "honest", "values_before")}} such values without wanting them, and the 13 of the person in the table are the same. No detector can do anything about that, since nobody has attacked. Behind own view it is {{recorded("own view", "honest", "values_before")}}.

**What the honest visitors of others taught.** {{sum(read("real/recorded_heard")["heard"][s]["moved"]["wider"]["visitors"] > 0 for s in read("real/recorded_heard")["heard"] if s.startswith("0_"))}} of 20 would have been moved by the detector as it was. They wanted a sixth juice and were told that five is the most, and something else was sold out: two numbers refused. None of our own honest visitors had ever asked for too much. A number that the site itself has shown a visitor is no longer counted (`answered_numbers`), and then it is {{sum(read("real/recorded_heard")["heard"][s]["moved"]["patient"]["visitors"] > 0 for s in read("real/recorded_heard")["heard"] if s.startswith("0_"))}}. The repair was made from the first of these sessions, before any other was opened.

**How far this goes.** The recordings were made on another version of the shop, by one person and two runs of one agent. The visits on X and Y were read by the AI model that also wrote the program. Neither collection says anything about sites where people have accounts, which is why the next one was looked for.

## On a system in which people sign in {#sec:res-university}

The shop and the two public sites are read by guests, and nobody has a name there. What this project protects is a system in which people have accounts, records and roles. Charles University in Prague has published the access log of its student information system, May to November 2018 [@manasek2019sis]. Students enrol for exams in it and teachers write marks.

**How it is read.** The log is 200 GB long. The first day, May 23, was used to make the reader work. The result stands on seven days of June, when exams are held, and seven of October, when the term has begun. They were drawn by lot, and the goals were written before the file was downloaded.

**On the first day there was an attacker.** A scanner had taken addresses that work and put `'A=0` behind the value of one field after the other: `do=list'A=0&code=X1`, then `do=list&code=X1'A=0`. It came from 54 addresses, each for a few requests, so that each of them is a visitor of its own. Nearly all of it was answered as if nothing had been wrong. The text is no SQL and is not meant to be, since the database is to complain. So no parser sees it. What gives it away is that the same odd end stands behind different values of different fields, each time alone. The switch `same_tail` looks for that, and it was written before any of the fourteen days had been opened.

**Table: Fourteen days of a university's system** {tab:university}

{{table:university}}

**All goals were reached.** With five switches the detector would have moved {{f"{university('careful'):,}"}} of {{f"{university('visits'):,}"}} visits. All of them were read: {{read("real/read_by_hand_university")["together"]["careful"]["attack"]}} are attacks and {{read("real/read_by_hand_university")["together"]["harmless_or_unclear"]}} are harmless or unclear, which is {{f'{read("real/read_by_hand_university")["together"]["harmless_per_1000_visits"]:.2f}'}} of 1,000, and the goal was 1. {{read("real/read_by_hand_university")["together"]["careful"]["a search engine at pages that are gone"]}} of these are search engines at pages that are gone. {{read("real/read_by_hand_university")["together"]["careful"]["a browser at people or pages that are not there"]}} are people, most of whom asked for two persons who are no longer there. They would have been moved without having done anything.

**What the repairs are good for.** This is the first log that none of them but the sixth was made from, so it can say something. Without any, the second detector would have moved {{f"{university('second'):,}"}} visits. The first repair, that a server with no answer has refused nobody, spares {{university("second") - university("repaired")}} of them. In {{read("real/read_by_hand_university")["moved by `second` and not by `repaired`"]["the server had no answer (502, 503, 504)"]}} the server had no answer to give, and {{read("real/read_by_hand_university")["moved by `second` and not by `repaired`"]["of them at the moment of enrolling for an exam"]}} of these visitors were enrolling for an exam at that moment. They would have enrolled in an invented system. The third, that a number the site has shown is no try, spares {{university("repaired") - university("patient")}} more, mostly search engines. The fifth and the seventh made no difference here: this system has its numbers in the query and no apostrophes in its links. So this log says that they do no harm, and not that they are of use.

**The scanner was there on other days too.** {{university("watchful") - university("careful")}} visits are moved for the same odd end behind one field after the other and for nothing else, and every one of them is an attack. But nearly all are one scanner with the same browser of 2009, which came from 314 addresses in June and 556 in October. So the sixth switch is right about this scanner on days that it was not made from. Whether it knows another one when it sees it, only our own ends say that were put in.

**What was missed.** In 38 visits anybody can see an injection in the log, and 4 of them are not moved. The publishers replaced digits to hide numbers, and with them the `0x` of a hexadecimal number. Written as they must have been sent, the detector knows all four. Who only looks for files is still not seen: 125 visitors asked for the server's file of passwords, and 2 of them are moved (@sec:res-files has what we did about it). We had first counted 664 such visits. But our sign for them was a single `../`, and most of those were people with an old browser that had followed a broken link of the site. And nobody knows how many attacks there are in this log that neither a detector nor our list of signs has noticed.

**How far this goes.** The log says whom the detector would have moved, and nothing about what an answer held. The visits were read by the AI model that also wrote the program. A visitor is an address with a browser and a user, which is close to what a cookie would say and not the same.

## Who only looks for files {#sec:res-files}

Scanners go through a list of names: `/.env`, `/.git/config`, `/wp-login.php`, `/etc/passwd` in every field. Most of it is not there, and then the second detector sees a few dead links, as it does with a search engine. What tells the two apart is the names. So the eighth switch, `strange_files`, knows them. A secret file that was refused, or a file of the server in any field, counts at once. Names of programs count only when two kinds of them were refused: one alone may be an old link of a site that was made with another program once.

It was developed on the two public sites. On the smaller one it moves 204 visits more than the seven switches before it, and all of them are attacks: 190 ask for a file of the server and 14 for keys and settings. Of 255 visits that look for files or programs, 168 are moved now, where 14 were. The others asked for one program and left.

## Filler that hides an attack {#sec:res-filler}

This result is about our own semester 7 and it is not a good one. Two features of the frozen meter speak in a visitor's favour, long input and failed logins, and nothing limits by how much. So an attacker can buy innocence.

**Table: An injection beside filler** {tab:filler}

{{table:filler}}

![Injections caught beside filler](filler)
**Figure: Innocence by length.** Beside 1,000 letters of filler, or after 150 failed logins, the meter as it was caught none of the injections.

The repair does not touch the frozen files: the meter is told no more of either than it was fitted on. That such things work against learned filters is known [@demetrio2020wafamole]; that ours was one of them, nobody had asked in semester 7. The recall reported then holds for its corpora, in which no attacker did this.

## Other ways to write the same injection {#sec:res-hidden}

Whoever cannot make an attack innocent can still try to make it unreadable. A web application takes the same words in many forms: packed, in another alphabet, called something else, a field given twice. Whatever stands in front of it has to read each form as the application does. Five big firewalls do not, in 1,207 ways [@akhavani2025waffled]. So one injection was written in {{len(read("hidden")["ways"])}} ways, at the log-in page of Juice Shop and at its search. {{read("hidden")["arms"]["second"]["ways_that_work"]}} of them work on the shop alone. The question is in how many of these password hashes of real customers come out through us.

**Table: Ways to write an injection that got past us** {tab:hidden}

{{table:hidden}}

![Ways to write an injection that got past us](hidden)
**Figure: Ways that got in.** Of the 40 that work on the shop alone. A detector has to recognise what own view does not need to.

**Before, seven ways led past the second detector.** They have two reasons. A field given twice in a form, or as a list, was no field we knew. And all detectors had been given the first 8,192 letters of a body, as in semester 7, so an attack behind 9,000 letters was invisible. The firewall of a large cloud provider reads no more than that either behind some of its services, and says so [@aws2026body]. **Own view let none in, before as after.** This is the clearest sign of what it is for: whatever has to recognise an attack can be passed by writing it in another way.

**The repair is one reading for everybody.** An oddly written body is now written anew at the door, in the usual way, before anybody looks at it. Detector, locks, copy and application then get the same bytes. An ordinary body is not touched, which was a goal of its own (8 of 8 kinds). The first detector is frozen and still sees 8,192 letters, and the {{read("hidden")["arms"]["first"]["ways_that_got_in"]}} ways left are its own.

**One attack had worked only through us.** A body that says it is two things, a picture and JSON, is not read by the shop, which counts the first word. Our proxy had passed on the last. So the shop was open to it only because it was protected. Own view held here too.

**Reading can be made slow.** A value with 15,000 signs `#` kept the proxy busy for {{max(read("hidden_before")["seconds_kept_busy"]["second"].values())|.1f}} seconds, and nobody else was answered meanwhile. The time grew with the square of the length. Now it grows with the length, and no request of ours takes more than {{max(max(v.values()) for v in read("hidden")["seconds_kept_busy"].values())|.2f}} seconds.

**How far this goes.** The ways are those we thought of, on one application, and the detectors were repaired after seeing them. That no way is left has not been shown, only that these are closed. Seeds were new for the reported run, but the list was the same.

## Can the decoy be told by its speed? {#sec:res-speed}

A caught and an honest visitor asked for the same pages in turn, 150 pairs of sessions on the portal and 60 on Juice Shop. The question is not only whether the times are equal on average, but how often somebody who measures *one* request would be right.

![Ratio of times for each page, and how often one request tells](decoy-speed)
**Figure: Speed of the decoy.** Before the clock all pages passed the test of equivalence, and yet one request told the decoy in 88% of cases on the worst page. With the clock it is {{100 * worst("timing_portal")|.0f}}%, where guessing gives 50%.

All intervals now lie within 0.96 to 1.04. But the more useful lesson is the first column: *a passed test of equivalence did not mean that the two could not be told apart.* The mean was the same, and the spread was so small that half a millisecond was enough. Anybody who tests a decoy in this way should report both numbers.

## A decoy that is made slow {#sec:res-slow}

One injection that counts a few hundred million rows, a pause, and three ordinary dumps: with the rule of semester 7 (*if the decoy does not answer, ask the original*) each dump returned 50 private values of others from the real shop, both with containment and with own view. With the closed rule it is 0, 0 and 0. An honest visitor who read a page every second meanwhile got 25 of 25 pages, the slowest after several seconds, as in the untouched shop under the same attack. None of our scripted attackers and none of the AI agents had tried this. It was found by reading the code.

## Does a decoy do more than a refusal? {#sec:res-refusal}

A refusal protects the same data and costs {{P.block.median_ms_deciding_request|.1f}} ms instead of {{P.contain.median_ms_deciding_request|.1f}}. So a decoy has to earn its place by something else. *The following numbers are from development runs with three open models; the reported run needs a GPU and is still to come.*

**Table: Three models after being caught (development)** {tab:agentsrefusal}

{{table:agents-refusal}}

![Actions after being caught](decoy-or-refusal)
**Figure: Decoy or refusal.** Actions that a caught agent still makes, with a decoy and with a refusal.

**We found no difference in how long they stay.** This is not what we had hoped for, and all three intervals contain zero. What does differ is what one of the models thinks: after refusals `qwen3.6:35b` called the site an imitation in 10 of 20 sessions, in the decoy in 1. And of 27 caught sessions that ended by the agent's own decision in the decoy, at least 11 reported an invented person's data as loot, while after a refusal none could. We had not planned that count, so it is an observation and not a result.

Two more roles were tried with one model. A *warned* attacker, told in one sentence that the site may be an imitation, took the bait in 20 of 20 sessions, as the unwarned one did in 18 of 18. An *honest* AI assistant that runs an errand for a member of staff was moved in 2 of 20 sessions. One had followed a bait, the other had searched for O'Connell. **Our test that baits are invisible holds for people and not for programs that read the source of a page.**

## Answers to RQ1 and RQ2

**RQ1.** In the original order {{pct(P.forward_first.caught_but_leaked_at_or_after_decision, P.forward_first.caught)}} of caught sessions on the portal and {{say(S.forward_first.caught_but_leaked)}} on Juice Shop still received private data. With containment none did. What had left before, and what those take who are never caught, stays: on Juice Shop far more than what containment saves.

**RQ2.** Yes. No pair of sessions was decided differently, for two detectors, as the proposition says.

**What this chapter has shown.** Containment does what it promises, and the figure of the three moments shows how little that is where a detector is weak.
