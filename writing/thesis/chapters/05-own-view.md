# Design II: Own View, and a Program that Learns a Site {#sec:ownview}

> **Chapter Overview**
> Everything so far waits for a decision. This chapter turns the arrangement round: everybody is answered from the copy, and the proxy puts back what is the visitor's own. Then it shows how a program finds out by itself what is public, who shares what with whom, and how one signs in.

## The idea in one paragraph

Do not look for the attacker first. Every reading request is answered by the invented copy, whoever sends it. The proxy puts back two things: the visitor's own values, and what the site shows to anybody, the latter only on the pages that do so. An honest visitor sees the normal site. In an attacker's answers everybody else is invented. Nobody has to be caught, and nobody has to be deceived: an attacker who knows all of this learns no more.

![Sequence of a reading request](dia-own-view-read)
**Figure: A request that reads.** The real application on the right is never asked. That is the whole argument of @prop:reading.

## Who a visitor is

It must not be the application that says who somebody is, because an injection can make it say *signed in* to anybody. The proxy compares name and password itself with what is stored (bcrypt, plain digests and passwords kept as they are), and remembers which token the application then gave. Whoever gets in without the right password is nobody, and has no own values.

The *pairs* of a visitor are found by the references between the tables: every row that belongs to them, directly or through another row. For each private value in these rows there is a pair of real value and stand-in. In a request the real values are exchanged for the stand-ins, in an answer the other way round.

## Why not simply hide foreign values? {#sec:whynothide}

It is the obvious alternative, and FlowWatcher [@muthukumaran2015flowwatcher] does it: let the real application answer, and black out what belongs to others. @tab:hiding says why we do not, and @sec:res-ownview measures it.

**Table: Two directions** {tab:hiding}

| | Hide what is foreign | Own view |
|---|---|---|
| Who answers | the real application | the invented copy |
| The proxy | takes something out | puts something in |
| If it knows too little | a real value passes | an invented value passes |
| A value the database has changed first (hexadecimal, half of it) | passes | was invented before |
| A yes-or-no question about a secret | is answered | is answered about an invented person |
| Needs | one application | a second copy |

Our own first version had both: own view, and a filter behind it as a second safety. The filter broke the proposition. Whether a text was replaced depended on whether it *was* somebody's, and so an attacker could try guesses. The second safety was the hole (@sec:wrong). It is gone.

## Requests that change something

A change goes to the real application and to the copy, with a stand-in for each private value in it, and the visitor gets the copy's answer. Three copies are kept apart: one that everybody reads from and that must get exactly the changes the original gets, one for whoever is caught, and one for trials (@sec:trialcopy). If caught visitors wrote into the first, the numbers of its rows would run apart from the original, and an honest visitor's "delete row 4" would mean another row.

## Shared things {#sec:shared}

People share. A note can be visible to all members, a project can have other members. Two declarations say so, and both are read from the application's own database at the moment of the request, not from the copy: a column that says for whom a row is (`shared.py`), and a table that names a person and a thing they have been let into (`let_in.py`). Of the people in a shared project one sees the names and nothing more. An address or a password is never opened by this.

**A family shares everything.** In some programs nothing belongs to a person at all. Things belong to a household, a team or a firm, and a third table says who is in it. A course and its students look exactly like that in the tables, and a course is for everybody. So `learn` asks the application, as two people of one group and one of another: if the members see these things and the stranger does not, they are private to the group. From then on the first member stands for all of them when it is asked whose a thing is, and what is invented for others is not invented for a member.

Who runs the site is asked in the same way. In Homebox everybody who joins gets the rank `owner`, of their own household. A rank that sounds like staff counts as staff, unless it is found in most groups and people who have it are shown nothing of others.

## Values that several people share {#sec:mixed}

The copy replaces what one row holds alone, and leaves what several rows hold, because such a value names nobody. This is right about the value and wrong about the row. In a clinic, *"patient 3 has anxiety"* stayed true under an invented name, and whoever knows from elsewhere who patient 3 is has learnt it. All our counts had missed this, since they count values that one row holds.

![Three rows: what is stored, what a stranger reads, what the owner reads](dia-mixing)
**Figure: Handing words round.** Everybody has a table of their own that turns each word into another of the same words. What a stranger reads is drawn without looking at what stands there. The owner's table is read backwards for them.

Exchanging values between rows is old in statistics [@dalenius1982swapping]. New here is that it happens in a running application and is undone for one reader. It stays off unless asked for, and `learn --mix` tries each column first and leaves out those where honest visitors would see something wrong.

## Settings that nobody writes {#sec:learn}

Own view must know which pages are public, which addresses change something, how one signs in, and who has let whom into what. For the first two applications we wrote this by hand. Whoever protects a third would have to do so again, and a list with a gap leaks or breaks. So a program does it.

![Flowchart of learn](dia-learn)
**Figure: What `learn` does.** It works on copies filled with invented people, never on the real site. What it cannot decide, it hides and asks.

It compares what is shown to nobody, to one person and to another. What both see and no secret is, is *public*. What only those see who stand together in a table is *shared*. What it cannot decide becomes a question with the answers yes and no, and until the operator says yes, it is hidden. Then it attacks its own result: does anything of others come out, is anything of one's own missing? `serve` refuses to start if that trial was not passed.

**Table: Rules of the program** {tab:learnrules}

| Rule | Why |
|---|---|
| It contains no word that is there for one of our test applications, and a test looks for such words | or it would only know what it was built on |
| When in doubt it hides | a hidden value annoys, a leaked one harms |
| A page that also gives away secrets is named as a hole and stays closed, without a question | nobody can answer 25 questions with care |
| What stands in the program's own files and is shown to everybody was published with it | saves most questions |
| One question for the same thing on several pages | |

On the way it finds holes. It named the page of memos that gives everybody's private notes to anybody, the debugging page of VAmPI, and a page of Juice Shop that hands out password hashes, without having been told that there are any.

## Other databases

The thinking is done on SQLite, for every database. The operator's server is dumped once, by a program that only reads. The dump becomes a template on a server of our own in a temporary folder, and a mirror in SQLite with the same rows, keys and rules. What is changed in the mirror is written into copies made from the template.

![One dump, two forms of it](dia-databases)
**Figure: PostgreSQL and MariaDB.** Everything that decides works on the mirror, so that one implementation serves three databases.

Two peculiarities cost most of the work. PostgreSQL puts a changed row behind the others, so a list without an order would accuse whoever asked for it; copies are therefore written in the same order. And an attacker's requests are repeated on these copies, while PostgreSQL lets a superuser start programs; so the application gets a role that may not.

**What this chapter has shown.** Own view replaces a decision by a construction. What it needs to know about a site can be found by trying the site, and what cannot be found is hidden.
