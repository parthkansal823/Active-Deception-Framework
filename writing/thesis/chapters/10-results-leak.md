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

## Filler that hides an attack {#sec:res-filler}

This result is about our own semester 7 and it is not a good one. Two features of the frozen meter speak in a visitor's favour, long input and failed logins, and nothing limits by how much. So an attacker can buy innocence.

**Table: An injection beside filler** {tab:filler}

{{table:filler}}

![Injections caught beside filler](filler)
**Figure: Innocence by length.** Beside 1,000 letters of filler, or after 150 failed logins, the meter as it was caught none of the injections.

The repair does not touch the frozen files: the meter is told no more of either than it was fitted on. That such things work against learned filters is known [@demetrio2020wafamole]; that ours was one of them, nobody had asked in semester 7. The recall reported then holds for its corpora, in which no attacker did this.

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
