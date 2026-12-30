# Design IV: Changes, and an Assistant that Asks for One Person {#sec:changes}

> **Chapter Overview**
> Own view keeps what is read from leaving. A change still reached the real application. Here it is carried out on a copy first, and refused by what it would do. The same proxy then helps a chat assistant that has one account for all customers.

## What own view leaves open

Of 46 published access-control holes in BAC-BENCH [@bacbench2026], 32 do not read anything: by our reading of their descriptions they delete or alter what belongs to others. Own view sends every change on to the real application, and so it leaves these open. When we first measured it, others' data was changed in {{BAC.guard.cases_changed_others}} of {{BAC.bare.cases}} published attacks, own view or not. This was new to us.

## Try it on a copy first {#sec:trialcopy}

![Flowchart of a change](dia-change)
**Figure: A request that changes something.** Nothing is guessed from the request. A number in the address, one hidden in the body, a statement that changes a whole table: what counts is what it did.

Triggers in the trial copy write down every row that is inserted, changed or deleted, what it referred to, and the statement that takes it back. This costs as much as the change itself, however large the database is. Three things are not a visitor's to do: change a row that belongs to somebody else, create a row in somebody else's name, and give themselves the rank of those who run the site. If one of them happens, the real application never hears of the request, the copy is put right, and the visitor goes on in the decoy.

**Why this copy holds real data.** Its first version held invented people like all others. Then somebody thought it through as an attacker: *delete the notes of whoever has this address*. In a copy where nobody has this address nothing happens, and in the original everything does. So the copy is the only one with real data, and the only one that never answers anybody.

## Applications that write after they have answered {#sec:late}

Of 86 changes on Juice Shop, 9 were written up to 19 ms *after* the answer had been sent. When the copy was looked at at once, there was nothing to be seen yet, and the change went on. So the copy is looked at 30 ms after its answer, longer if the application has been late before, sooner if it never was in 20 changes, and once more when the original has answered as well. This is the third premise of @prop:trial, and it is the one that costs time.

## What one person may change of another

Sending a message, sharing a thing, resetting a forgotten password: some changes of others' rows are right. They have to be declared (`--may-change message, user.password@/reset`). Whoever is not sure begins with `--try-changes watch`: nothing is held, and what would have been held is written down. Whoever runs the site may change everything of others. This is decided by their role in the real database, and here a careless rule was a hole of its own: at first anybody with an *unusual* role counted as staff, a paying member included (@sec:wrong).

## An assistant that cannot tell what it never knew {#sec:assistant}

A company's chat assistant signs in as itself and may read every customer's record. A customer talks it into somebody else's. The site has no hole here. What gives way is the assistant.

![Sequence of the assistant](dia-assistant)
**Figure: Asking for one person.** The model never sees the header and cannot change it. It gets the one customer's data as it is and invented people everywhere else, whatever its own rank.

The chat program says in a header for whom it asks, with that customer's own session token as the proof. The answer is then made as for that customer (the corollary of @prop:reading). So the model can still be talked into anything, but it was never told anything true about others.

**Who may use the header?** In the first version, everybody. This looked harmless, since a header only ever *narrows* what one sees. But every pair of account and customer is a visitor of its own, so whoever had been caught could have become a new visitor with every other header value. We found it by reading our own code as an attacker would. Now the header counts only from the accounts that the operator has named.

**The price is honesty towards somebody honest.** Somebody who really may speak for their mother gets an invented telephone number and is not told. Where that happens, a refusal is better than a decoy.

**What this chapter has shown.** What a change would do can be known before it is done, if a copy with the same data is asked. And a view for one person is useful to more than people.
