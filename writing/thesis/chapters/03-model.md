# Threat Model and Five Propositions {#sec:model}

> **Chapter Overview**
> Who attacks, what is private, what is trusted. Then five short statements with proofs. Each says what a part of the system promises, under which condition, and what lies outside the promise. The experiments of the later chapters test the conditions, not only the results.

## Who attacks, and what they may do

The attacker reaches the application only through the proxy. They may hold one or more ordinary accounts, send any request, keep or delete any cookie, use several browsers at once, and know that deception exists, own view included. They do not control the proxy, its computer, or the operator's account.

![Who is trusted with what](dia-trust)
**Figure: Trust boundaries.** Everything left of the proxy is untrusted, honest visitors included, because the proxy cannot know beforehand who is honest. Two boxes on the right hold real data. One of them never answers anybody.

**Private** is what only its owner or the operator should read: password hashes, contact details, records, payment data, notes. **Public** is what the application shows to anybody who opens a page. **Own** is what belongs to the visitor who asks. A **fact** is one private value of one person.

## What is wanted, and what is not promised

**Table: Goals and non-goals** {tab:goals}

| Wanted, in this order | Not promised |
|---|---|
| Private facts of others do not leave | Protection against denial of service |
| Honest visitors are not disturbed | Protection of the proxy's own computer |
| What others own is not changed | That nobody can tell a decoy from the original |
| The people concerned can be named | That a stolen password is noticed at the door |
| The attacker does not learn of being caught | That a person who wipes every trace is recognised again |

The order is meant. Where two goals conflict, the first one wins: if the copy does not answer, visitors get an error and no value (@sec:closed).

## Containment changes no decision {#sec:p1}

A detector turns the history of a session, the request and the application's answer into a decision. The answer is unknown before the request is forwarded. But it matters in few ways only: whether it was a refused login, another error or neither, and of what type it is. This gives a finite set *A* of kinds of answer that the detector can tell apart, nine in our system.

- **Rule 1 (score first).** If the decision is *divert* for *every* kind of answer in *A*, the decoy answers, and the application never sees the request.
- **Rule 2 (withhold).** Otherwise the application answers. If the decision, made with the real answer, is *divert*, that answer is dropped and the decoy answers.

**Proposition: Containment changes no decision** {prop:decision}

*Take the same detector with and without Rules 1 and 2, on the same requests of a session. If time does not enter the decision, both divert the same sessions at the same request.*

*Proof.* Up to the first *divert* both versions have sent the same requests to the same application. So its state, its answers and the history of the session are the same. Suppose Rule 1 applies at request *t*. The decision is *divert* for every kind in *A*, and the real answer is of one of these kinds. So the version without the rules diverts at *t* as well. Suppose Rule 1 does not apply. Then the application answers in both versions, both see the same answer and decide alike, and Rule 2 acts only if that decision is *divert*. ∎

*Outside it.* The errors of the detector stay: whoever it takes for an attacker wrongly is still moved. If time entered the decision, the premise would have to be checked anew. And one mechanism adds something on purpose: a session is also followed by the application's own login token, so a caught attacker who deletes our cookie stays caught.

## An answer that does not depend on others {#sec:p2}

Let *D* be the real database and *T* the invented copy made from it. For a visitor *v* let *S*(*v*) be the pairs of real value and stand-in for what is *v*'s own or public. Write *D* ~ *D*′ if the two differ only in private values of people other than *v*.

**Proposition: Reading is independent of others** {prop:reading}

*Let D ~ D′, and let the invented copies made from both be the same. With own view, every reading request of v gets the same answer in both.*

*Proof.* A reading request is not sent to the real application. The answer is computed from three things: the request, the copy *T*, and *S*(*v*). The request is the same. *T* is the same by assumption. *S*(*v*) holds only values of *v* and public ones, which are the same in *D* and *D*′. ∎

The proof is short because the design is. It covers a blind injection, which never shows a value and from which a filter has nothing to remove. It is noninterference [@goguen1982policies] by construction, not by a check of the program.

*Outside it.*

1. What the copy keeps on purpose: keys, dates, roles, words that several people share, the form of a value, and that two values are equal.
2. Changes: the real application is asked, and its yes or no is one bit.
3. The pages that tell whether an account exists, such as the login.
4. Time, unless it is shown to be independent as well (@sec:res-worlds).

The second assumption, *the copies are the same*, is a real condition on the program that makes the copy. An early version of ours violated it, and only a test of the proposition itself could show it (@sec:wrong).

**Corollary.** A program or language model that reads only through own view for visitor *v* can be talked into anything and still cannot tell a private fact of somebody else, since it never had one. This is what @sec:assistant uses.

## Who is concerned: codes made of halves {#sec:p4}

Take *n* copies of the application, *n* even. Give every person a set of *n*/2 of the copies, no two people the same set. In the copies of their set, a person's private values are replaced by others. Repeat the requests of a session on all copies and compare the answers.

**Proposition: Halves tell people apart** {prop:codes}

*Let an answer depend on the private data of exactly one person, and let it change whenever their data is changed. Then the copies in which it changes are exactly that person's set, and no other person has it. n copies serve C(n, n/2) people. If answers depend on several people, everybody whose set lies inside the changed copies is a candidate, and nobody concerned is missing from the candidates.*

*Proof.* The answer changes in a copy if and only if the person's data is changed there, that is, in the copies of their set. All sets have the same size, so none contains another, and sets are given once each. There are *C*(*n*, *n*/2) of them. With several people, the answer differs in every copy where the data of any of them is changed, so each one's set is contained in the set of changed copies. ∎

Eight copies tell 70 people apart, 12 tell 924 and 20 tell 184,756. The candidates can be too many, so the opposite is tried afterwards: *everybody who is not named* gets other values, four times. If no answer changes, the answers do not depend on anybody who is not named, and the report calls itself **complete**.

![How overlapping halves tell people apart](copies-needed)
**Figure: Codes made of halves.** Left, 36 people in 8 copies: each changes in a half of their own. Right, how many people *n* copies can tell apart.

*Outside it.* The premise "it changes whenever their data is changed" can fail by chance for an answer of one bit: with four other values it stays the same in all of them once in 16 times. A reading of many bits fails in this way much more seldom.

## A copy that is asked first {#sec:p5}

A request that changes something is carried out on a *trial copy* that holds the same data as the real application. Triggers write down which rows it touched. The references between the tables say whose they are.

**Proposition: What the trial copy refuses is not done** {prop:trial}

*Let the trial copy be in the same state as the real application when a request arrives, let the application be deterministic up to values it draws, and let everything it writes be written before the copy is looked at. If the request would change a row that belongs to somebody else, the real application never receives it.*

*Proof.* Under these conditions the copy touches the rows that the application would touch. The trigger of each table notes the row, and the row's owner is found by the same references. If one owner is another person, the request is not forwarded. ∎

*Outside it.* Each condition is one that a real application can break, and we met all three. A copy with *invented* data is not in the same state: a condition that is true of real data only does nothing in the copy and everything in the original. So the copy holds the real data and answers nobody. Applications write after they have answered (@sec:late). And whoever can put a statement of their own into a change may let it ask whether it runs in a copy.

## Teaching that cannot blind {#sec:p3}

The second detector adds the evidence *x* of a session with weights *w* ≥ 0 and diverts above a limit. Teaching adds two more terms with weights of at least 0, learnt from yesterday's log.

**Proposition: What is taught only adds** {prop:teach}

*Whatever stands in the log from which it learns, the taught detector diverts every session that the detector as delivered would have diverted, no later than it.*

*Proof.* The score of the taught detector is the score as delivered plus two products of a weight of at least 0 and a count of at least 0. It is never smaller. ∎

So an attacker who writes nonsense into the log can at worst make the lesson worthless. Whether they can do even that was tried (@sec:res-poison).

**What this chapter has shown.** Five promises, each with its condition: decisions stay the same, reading does not depend on others, everybody concerned is a candidate, a refused change is not done, and a lesson cannot blind. The next chapters build what keeps the conditions true.
