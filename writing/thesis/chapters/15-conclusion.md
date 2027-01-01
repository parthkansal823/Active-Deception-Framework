# Conclusion and Future Work {#sec:conclusion}

> **Chapter Overview**
> What has been learnt, in one page, and what should come next, sorted by whether it is planned, possible or open.

## Conclusion

We began with a detector that was right and too late. The request that proved an attack was answered with every password hash, and the log called it a success.

**First**, that request can be contained without touching the detector. Two rules decide who answers and not who is caught. In {{sum(PV[a].compared for a in PV)}} pairs of sessions no decision changed, and no caught attacker received private data from the decision on. But the measure that showed this also showed its limit: on an application that was not ours, more left through attackers who were never caught.

**Second**, reading can be protected without catching anybody. If everybody is answered from an invented copy and gets only their own values back, an answer does not depend on other people's data. We tested this statement itself, with two databases, and not only by counting what came out. Counting had overlooked a fault in our own system that the statement found.

**Third**, if nothing real leaves, a verdict may take its time. It can then rest on what somebody obtained and not on what they looked like. This names the people concerned, the visitor, and the source of a found file, and it teaches the fast detector what is dangerous on this site.

**Fourth**, a change can be judged by its effect if a copy is asked first. So can a repair. Trying repairs that others had written, and that nobody had run, showed that a word about a repair is worth little: the makers' own was wrong for 4 of 18, and three repaired shops told the attacker that the attack had been detected while they carried it out.

**Fifth**, nobody has to be the first victim. Asking a copy for what is somebody else's, in every way we know, finds holes before an attacker does. They teach the detector, they become tests for whoever repairs the site, and until then a lock closes them. On an application whose makers had not told us of any hole this found seven, two of which stand in no report. It also showed where detection ends: there the attack was one ordinary request, and no detector of ours saw it. Asking whose a thing is did.

What connects the five is a question that we would put to any system that reports a recall: **what did the attacker have when you caught them, and what did those have whom you did not catch?**

## What comes next

**Table: Future work** {tab:future}

| | What | Why | State |
|---|---|---|---|
| 1 | AI agents on seeds kept aside, on both applications, five arms | The numbers of @sec:res-refusal and @sec:res-agents are from development | Written down and tagged; needs a GPU |
| 2 | A larger language model as a second judge | Ours had 9 billion parameters | Notebook ready |
| 3 | A sixth application, nobody of us having seen it | First contact is the only honest test of RQ6, and the fifth stopped the program | Open |
| 4 | Repairs written by a language model, tried with `retest` and written again until they hold | The test of @sec:retest needs no person to judge, so it can say "not yet" by itself | Done for 14 holes and a small model (@sec:res-model-repairs); larger ones are open |
| 5 | Real traffic for the whole system, with `watch` first | The logs of four sites judged the detector only (@sec:res-real to @sec:res-university), and each showed something that our own visitors had never done | Needs an operator who agrees |
| 6 | A study with people as attackers | "Is it believed?" was asked of models only | Needs time and consent |
| 7 | Copies of large databases that share unchanged blocks | `learn` copies everything | Open |
| 8 | Changes that leave no row: mails, payments | The trial copy sees rows only | Open; the mail would have to be held back |
| 9 | Search in what people have written | The copy holds other text, so a search for one's own words misses | Open; part of the loss on memos |
| 10 | Refuse instead of invent, for each page | In some places an invention does more harm than an error | Small |

**A question that stays open.** Own view keeps who owns which row. To hide it, the copy would have to invent relations as well, and yet a visitor's own ones must be true. We do not know how much of an application survives that.

> *Take care of what an answer depends on, and you need not know who is asking.*
