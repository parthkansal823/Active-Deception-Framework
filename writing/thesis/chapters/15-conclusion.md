# Conclusion and Future Work {#sec:conclusion}

> **Chapter Overview**
> What has been learnt, in one page, and what should come next, sorted by whether it is planned, possible or open.

## Conclusion

We began with a detector that was right and too late. The request that proved an attack was answered with every password hash, and the log called it a success.

**First**, that request can be contained without touching the detector. Two rules decide who answers and not who is caught. In {{sum(PV[a].compared for a in PV)}} pairs of sessions no decision changed, and no caught attacker received private data from the decision on. But the measure that showed this also showed its limit: on an application that was not ours, more left through attackers who were never caught.

**Second**, reading can be protected without catching anybody. If everybody is answered from an invented copy and gets only their own values back, an answer does not depend on other people's data. We tested this statement itself, with two databases, and not only by counting what came out. Counting had overlooked a fault in our own system that the statement found.

**Third**, if nothing real leaves, a verdict may take its time. It can then rest on what somebody obtained and not on what they looked like. This names the people concerned, the visitor, and the source of a found file, and it teaches the fast detector what is dangerous on this site.

**Fourth**, a change can be judged by its effect if a copy is asked first.

What connects the four is a question that we would put to any system that reports a recall: **what did the attacker have when you caught them, and what did those have whom you did not catch?**

## What comes next

**Table: Future work** {tab:future}

| | What | Why | State |
|---|---|---|---|
| 1 | AI agents on seeds kept aside, on both applications, five arms | The numbers of @sec:res-refusal and @sec:res-agents are from development | Written down and tagged; needs a GPU |
| 2 | A larger language model as a second judge | Ours had 9 billion parameters | Notebook ready |
| 3 | A fifth and sixth application, nobody of us having seen them | First contact is the only honest test of RQ6 | Open |
| 4 | An attack becomes a test: the session that the judge names, shortened to the requests that matter, checks every later version of the site | A hole is closed only when somebody has tried | An idea, being built |
| 5 | Real traffic, with `watch` first | No generator has the tail of real people | Needs an operator who agrees |
| 6 | A study with people as attackers | "Is it believed?" was asked of models only | Needs time and consent |
| 7 | Copies of large databases that share unchanged blocks | `learn` copies everything | Open |
| 8 | Changes that leave no row: mails, payments | The trial copy sees rows only | Open; the mail would have to be held back |
| 9 | Search in what people have written | The copy holds other text, so a search for one's own words misses | Open; part of the loss on memos |
| 10 | Refuse instead of invent, for each page | In some places an invention does more harm than an error | Small |

**A question that stays open.** Own view keeps who owns which row. To hide it, the copy would have to invent relations as well, and yet a visitor's own ones must be true. We do not know how much of an application survives that.

> *Take care of what an answer depends on, and you need not know who is asking.*
