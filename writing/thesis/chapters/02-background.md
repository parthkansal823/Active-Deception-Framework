# Background and Related Work {#sec:background}

> **Chapter Overview**
> What semester 7 left us, five lines of work that come close to ours, the four systems that come closest, and a list of what we do not claim.

## What semester 7 left us {#sec:sem7}

The system of semester 7 has seven parts: a proxy, a session identity, 18 features, a *meter* that turns them into two beliefs (is it a script, is it hostile), a *policy* that prices each action, a library of baits, and a decoy. Three things in it matter here.

- **The decision.** Every mistake has a price, and the action with the lowest expected cost is taken. Bait is worth its price where the belief is uncertain, since it buys information [@kansal2026pricing].
- **The freeze.** The weights of the meter, the cost table and the effects of the baits were fixed before the final experiments. They are files with a fingerprint, and a test fails if one changes. Everything in this thesis runs *on top of* these files and changes none of them.
- **The gap.** The order of @sec:story.

**Table: What was there, and what is new** {tab:sem7}

| | Semester 7 | Semester 8 |
|---|---|---|
| Question | When is a bait worth its price? | What does the attacker have, and whose is it? |
| Deciding request | Answered by the real application | Answered by the decoy |
| Decoy | Written by hand for one portal | Made by a program from the database of any application |
| Who reads from it | Whoever is caught | Whoever is caught, or everybody |
| Detector | One, frozen | The same, a second one that asks a parser, and one that is taught |
| After an attack | A log that cannot be changed unnoticed | Names of the people concerned, of the visitor, and of where a file came from |
| Applications | Our portal | The portal, Juice Shop, VAmPI, memos, Vikunja |
| Databases | SQLite | SQLite, PostgreSQL, MariaDB |

## Moving an attacker to a copy

*Shadow honeypots* [@anagnostakis2005shadow] run suspicious requests on an instrumented copy that shares the state of the original. If the detector was wrong, the request is still answered correctly. This is a better answer to false alarms than ours, and we say so again in @sec:limits. *Honey-patches* [@araujo2014honeypatches] rewrite a security patch so that whoever triggers the repaired bug goes on in an unrepaired decoy, the triggering request included; a later version finds the secrets in the memory of the process by following their flow [@araujo2015redaction]. A patch decides exactly, but only for a bug that is known.

*SunDEW* [@sahin2020sundew] brings the idea to web applications. It asks that what a visitor has already seen should stay true after the move, and leaves this open. *PARALLAX* [@tsouvalas2025parallax] clones a running application, finds sensitive data by name, entropy or a language model, and moves a visitor from the request *after* the suspicious one. *Gingerbread House* [@roh2026gingerbread] does it against language-model agents, includes the confirming request, and names three open points: telling clients apart, honest traffic, and a comparison with blocking.

## Decoys beside the real path

Other work leaves the real application in reach and puts traps next to it. With AgentSnare [@wang2026agentsnare] and AgentTrap [@wang2026agenttrap] many targets were still exploited. An agent with a real leak in reach ignored optional traps [@ghifiardi2026optional]. Over 675 attacks, decoys lowered success from 81% to 73%, and to 68% when they were built from the attack path [@alasiri2026delay]. In questionnaires models choose traps more often than people do [@prinos2026honeyquest]. A maze of invented records exists as well, but only visitors who follow a trap enter it [@webmaze2026].

Does the attacker notice? Agents who are told what gives a honeypot away recognise 97% of them, and 19% without that advice [@cordeiro2026rouxii]. For us this is the strongest reason to look for a defence that *does not depend on being believed*.

## A view for each reader

The oldest formulation is noninterference: what a low user sees must not depend on what high users do [@goguen1982policies]. Secure multi-execution runs a program once per level of secrecy [@devriese2010noninterference]. *Jacqueline* [@yang2016jacqueline] gives each viewer their own version of a page, if the application is written in its framework. *Multiverse databases* [@marzoev2019multiverse] give each user a database of their own, if the application is moved to them. *Cover stories* [@cuppens2001cover] are lies which an administrator inserts for readers without clearance.

*FlowWatcher* [@muthukumaran2015flowwatcher] is the closest system to own view. It is a proxy in front of an unmodified application too, it knows who asks, and follows what each user typed. It lets the real application answer and removes other users' values. SQL injection is outside its threat model. The difference is one of direction, and @fig:dia-own-view-read will show it: FlowWatcher takes out of the real answer what is foreign; own view puts into an invented answer what is one's own. If the first knows too little, a real value passes. If the second knows too little, an invented one does.

## Finding out what an answer depends on

Running something again with one thing changed is a classic. TightLip [@yumerefendi2007tightlip] runs a second process with scrubbed data and compares what the two send. Rail [@chen2014rail] repeats requests on the repaired application and needs the repair. PolicyReplay [@fabbri2010policyreplay] and the auditing of a Hippocratic database [@agrawal2004hippocratic] repeat queries. XRay [@lecuyer2014xray] uses accounts with overlapping halves of a mailbox to find out what an advertisement depends on. We take from these the repetition and the overlapping halves. What we did not find is the combination on an unmodified web application, with *people* as what is changed.

When a file with data is found, Papadimitriou and Garcia-Molina [@papadimitriou2011leakage] compute who is guilty, if it is known what each partner was given. A visitor was given nothing, so in our case that has to be found out first.

Deception as a teacher of detectors is *crook-sourcing* [@araujo2021crook]: whoever triggers a honey-patch is surely an attacker, and a detector learns from them. The label needs a known hole. Ours needs none: it asks whether an answer depended on somebody else's data.

## Time, detectors, and assistants

Hiding a secret that shows in how long an answer takes is *predictive mitigation* [@askarov2010predictive; @zhang2011predictive]. We use it to hide who answered. That a list of words is a poor detector of SQL injection was shown long ago; the statement has to be parsed [@su2006essence], and token patterns are a fast approximation [@libinjection]. That a learned filter can be talked round by rewriting an injection is known as well [@demetrio2020wafamole], and @sec:res-filler shows that our own could. Another way past a filter is a body that the filter and the application read differently: 1,207 such differences were found in five firewalls that are sold or widely used [@akhavani2025waffled]. @sec:res-hidden asks the same of us.

Language models can be told the wrong thing by whoever writes to them. That a model cannot tell what it was never given is the argument of a preprint of August 2026, which applies secure multi-execution to agents [@adams2026multiexecution]. There the tool with secrets is taken away. We leave it and let it answer with invented people.

## The closest systems side by side

**Table: The closest systems** {tab:closest}

| | Is the confirming request itself moved? | Honest visitors in the test | Compared with a refusal? | What is counted |
|---|---|---|---|---|
| Shadow honeypots [@anagnostakis2005shadow] | yes | false alarms of two detectors, all answered rightly | no | attacks found, slowdown |
| Honey-patches [@araujo2014honeypatches] | yes, for a known bug | speed only | protects like the patch, by design | slowdown |
| SunDEW [@sahin2020sundew] | not stated | not measured | argued | who sets off which trap |
| PARALLAX [@tsouvalas2025parallax] | no, from the next on | not measured | argued | requests in the wild, cloning time |
| Gingerbread House [@roh2026gingerbread] | yes | one link crawler | named as open | real target compromised |
| FlowWatcher [@muthukumaran2015flowwatcher] | (hides values, moves nobody) | not measured in kind | – | published faults closed, time |
| **This thesis** | yes, or its answer is withheld | up to 25 kinds per application, failures reported | yes | **private facts before, at and after the decision; answers that depend on others** |

## What we do not claim {#sec:claims}

**Table: Ideas we use and whose they are** {tab:notours}

| Idea | Whose |
|---|---|
| Sending an attacker to a copy, also with the triggering request | [@anagnostakis2005shadow], [@araujo2014honeypatches], [@roh2026gingerbread] |
| Cloning a web application and inventing its data | [@tsouvalas2025parallax] |
| Keeping the attacker's own data while removing others' | [@araujo2014honeypatches], in process memory |
| A proxy that knows who asks and follows typed values | [@muthukumaran2015flowwatcher] |
| An answer that is independent of a secret by construction | [@goguen1982policies], [@devriese2010noninterference] |
| Repeating with something changed; overlapping halves | [@yumerefendi2007tightlip], [@chen2014rail], [@lecuyer2014xray] |
| Teaching a detector by deception | [@araujo2021crook] |
| Answering only when an answer is due | [@askarov2010predictive], [@zhang2011predictive] |
| Exchanging values between rows | [@dalenius1982swapping]; that a uniform group gives its members away: [@machanavajjhala2006diversity] |
| Asking agents about the real site as a control | [@vero2026honeyval] |
| Making old requests again on a version with a patch and one without | [@kim2012poirot], to find earlier break-ins |
| That the old attack alone says too little about a repair | [@yu2026patch], [@chen2026blocked], both for programs in C |
| Leaving out what a failure does not need | [@zeller2002simplifying] |

What we searched, with which words and when, is in `docs/LITERATURE_REVIEW_SEM8.md`. A search cannot show that nobody did a thing. Several papers were read in part or as an abstract only, and that review says which.

**What this chapter has shown.** The arrangement is old, and each single tool of ours has a parent. Open were the moment of the decision, the signed-in visitor, a comparison on equal decisions, and a copy that answers everybody.
