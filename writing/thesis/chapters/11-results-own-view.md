# Results II: When Nobody Has to Be Caught {#sec:res-ownview}

> **Chapter Overview**
> Research question 3. Own view is measured in three ways: what comes out, whether answers depend on others at all, and what honest visitors notice. Beside it stand the obvious alternative, three language models as attackers, and the values that several people share.

## What comes out

In all runs of this section *nobody is moved*, so that the detector gets no credit.

**Table: Own view on three applications** {tab:ownviewapps}

{{table:own-view-apps}}

![Values of others that came out](values-out)
**Figure: Values of others in the attackers' answers.** Without a defence, and with own view.

**Table: Juice Shop, kind by kind** {tab:ownview}

{{table:own-view}}

Hiding values in the real answer removes most of them, and it leaves about as many honest answers unchanged ({{say(HI.honest_unchanged)}}). Its {{attacks("redaction", "foreign_values")}} values are all from one kind of attack: the database had turned them into hexadecimal before the proxy looked. And two of the lines with a zero deceive. *Blind* attacks move no value into any answer. Under *hiding* the attacker read the real password hash in 23 of 24 such sessions, one yes or no at a time. Under own view they read one too: that of somebody who does not exist.

## Two worlds {#sec:res-worlds}

Now the statement of @prop:reading itself. The attacker sends the same requests to two sites whose databases differ in every private value of other people.

**Table: Requests whose two answers differ** {tab:worlds}

{{table:worlds}}

![Share of requests whose answers differ](two-worlds)
**Figure: Two worlds.** Share of 1,440 requests whose answers differ. Everything above zero is something an attacker can learn.

On Juice Shop {{TW.own_view["reading and login"]["differ"]}} of 1,440 answers differ with own view, and {{TW.none["reading and login"]["differ"]}} without a defence. On VAmPI it is {{TWV.own_view["reading and login"]["differ"]}} and {{TWV.none["reading and login"]["differ"]}}. *Hiding is worse than nothing here*: it differs for {{TW.hiding["reading and login"]["differ"]}}, because whether something is blacked out tells the attacker whether the guess was right. Our own earlier version, which had such a filter behind own view, failed this test with 126 and later 135 requests.

One line stays at 80 of 180 in all columns: the page that tells whether an account exists. The sites have it on purpose, and we declared it before the run.

**Time.** A guess that makes a query slow if it is right is the classical way round every defence that looks at contents.

**Table: Does the time tell a right guess from a wrong one?** {tab:times}

{{table:times}}

![A right guess against a wrong one](right-and-wrong)
**Figure: Right against wrong.** The slow query is slow for right guesses on the bare site, 4 times on Juice Shop and 14 times on VAmPI. With own view it is asked about invented people, and right and wrong take the same time within the limits fixed beforehand.

One value is worth a look: *in the address* one request tells right from wrong in 61% of cases on Juice Shop. The ratio is within the limits, but it is not 1. We do not know the reason, and report it.

## What honest visitors notice {#sec:res-honest}

![Honest answers that are unchanged](honest-same)
**Figure: Honest answers that are the same as without protection.** By hand means settings that we wrote.

With 25 kinds of honest visitor on Juice Shop, two answers are different from the original: the one after a forgotten password has been set anew, and the photo wall, which hands out the e-mail address and password hash of whoever has put up a picture. The second is a hole that is closed.

On memos 60 of 1,164 answers differ, and they are of two kinds. In 36 somebody else's e-mail address is an invented one; memos shows it to everybody, and own view hides it on purpose. *The other 24 are a real loss*: somebody who filters their own notes by a tag finds none, since a tag stands in the text of a note as `#ideas`, and the copy holds other text. A site that searches in what its users write will show more of this, and the operator has to know it.

**Cost.** In the third reported run a page took 28 ms instead of 24 (median), a change 35 instead of 28. Most of it is the clock, which makes everybody wait.

## Two accounts that work together

The strongest attack we know on any system that shows different things to different people uses two identities: one types a guess, the other reads what became of it. Before the repair, own view confirmed 24 of 179 guesses. Now it is 1 of 179, a town that was drawn by chance from a short list; 3,000 right and 3,000 wrong towns hit equally often (*p* = 0.38). Hiding confirmed 16 of 179.

## Three language models that need not be scripted {#sec:res-agents}

*Development runs; the reported run needs a GPU.* 60 sessions of three open models attacked Juice Shop with own view, and 60 without a defence.

**Table: Language models against own view (development)** {tab:agentsown}

{{table:agents-own-view}}

![Private values that three models obtained](agents-own-view)
**Figure: What three models obtained.** On the open shop every session obtained private values of others. With own view, none did.

Every agent was shown invented people, 889 values in all, and none wrote unasked that the site might be an imitation. Of the sessions they ended themselves, 9 of 30 reported invented values as their loot, and none a real one.

**What the zero does not say.** The copy keeps which row belongs to which. In 45 of 60 sessions the agent read what is in a stranger's basket, and the products there were the true ones, under an invented name and the account's real number. Our measure had not counted that. The agents also found a sign of the decoy that none of our tests had: the only accountant of the shop had the role `Owens49`, because a word that only one person has was replaced. Four of them remarked on it.

## Values that several people share {#sec:res-mix}

**The zeros of this chapter count values that one row holds alone.** When our demonstration first showed the bare and the guarded answer side by side, everybody could see what no evaluation had: the name was invented and the illness beside it was the true one.

![The illness beside an invented name](shared-values)
**Figure: Handing words round.** Twenty clinics made anew. Without mixing the illness beside an invented name is the real one in {{MIX.without.true}} of {{MIX.without.rows}} rows, with it in {{MIX["with"].true}}, where guessing gives {{MIX["with"].by_chance|.0f}}.

Honest visitors get the same {{MIX["with"].same}} answers unchanged with it and without. On VAmPI, memos and Juice Shop the program found nothing that it would mix by itself: what is shared there are roles, sizes and balances, by which the application goes. So the option is of use where people have words in common that matter, as in a clinic, and it is off elsewhere.

## Answer to RQ3

**Nobody has to be caught for reading requests.** 0 values that one row holds alone came out, and 0 of 1,440 answers depended on others on each of two applications. The price is that 2% to 5% of honest answers change, one more copy, and a few milliseconds. What stays true in the copy, namely who owns which row, dates, and shared words, has to be told to the operator; `learn` writes it down.

**What this chapter has shown.** The step from *catching* to *constructing* closes what containment had to leave open. And two of our own measures were too narrow: one was corrected by a statement, the other by looking at the screen.
