# Implementation {#sec:implementation}

> **Chapter Overview**
> How it is built, how it is used, what it stores, how it is tested. The chapter is for whoever wants to change the program or to run it.

## Components

![Use cases](dia-use-cases)
**Figure: Use cases.** The operator has thirteen commands; `day`, which puts the reports on one page, is not drawn. The visitors have none, and three of them do not know that they use the system.

![Packages](dia-packages)
**Figure: Packages.** The upper three were written in semester 8, except for parts of `adf/proxy` and `adf/decoy`. The frozen packages of semester 7 are below; nothing in them was changed for this thesis.

**Table: The parts of semester 8** {tab:modules}

| Part | File | What it does |
|---|---|---|
| Containment | `adf/proxy/containment.py` | Rule 1, Rule 2 and the two sets of switches |
| Clock | `adf/proxy/clock.py` | When an answer is due |
| Dialect, names | `adf/proxy/dialect.py`, `names.py` | Restate a request for the frozen detector |
| Which page | `adf/addresses.py` | One page is one page, however its address is written; dots and other hosts stay outside |
| Which body | `adf/bodies.py` | An oddly written body is written anew at the door, so that everybody reads the same |
| Letters | `adf/proxy/letters.py`, `adf/nested.py` | Bytes that are no letters pass through, and can be written down |
| Own view | `adf/proxy/ownview.py` | Who somebody is, their pairs, the exchange |
| Shared things | `adf/proxy/shared.py`, `adf/decoy/let_in.py` | For whom a row is, who was let in |
| Trial copy | `adf/proxy/trial.py` | Which rows a change touches, and whose they are |
| Copy | `adf/decoy/twin.py`, `mixed.py`, `since.py` | The plan of a copy, shared words, what came later |
| Running database | `adf/decoy/live.py` | SQLite, PostgreSQL, MariaDB, reading only |
| Learning a site | `adf/protect/learn.py`, `check.py` | Finds the settings, and tries them |
| Serving | `adf/protect/serve.py` | Starts the copies and the proxy, hardened |
| Report, judge | `adf/protect/breach.py`, `judge.py` | Whose data, and who was it |
| Teaching | `adf/protect/teach.py`, `adf/features/taught.py` | Learns two weights from the judge |
| Practice | `adf/protect/practise.py` | Attacks the site on copies, out of honest requests |
| Nights | `adf/protect/grow.py` | Marks, remembers, forgets, and keeps the better detector |
| Repairs | `adf/protect/retest.py`, `ways.py`, `forge.py` | Tests out of attacks, other ways to ask, forged tokens |
| Locks | `adf/protect/lock.py`, `adf/proxy/locks.py` | Makes them out of what practice finds; asks whose a thing is |
| Tracing | `adf/protect/trace.py` | Where a found file comes from |
| Second detector | `adf/meter/sql_shape.py`, `adf/features/second.py` | Asks a parser |

## Where it runs

`serve` starts the copies and the proxy as ordinary programs on the operator's own computer and stops them again. The application goes on running as before, but only the proxy is reached from outside.

![Deployment](dia-deployment)
**Figure: Deployment.** One computer, one port to the outside. Copy 3 is there only with `--try-changes`.

## From the first contact to a protected site

```
python -m adf.protect learn --start "./board --port {port} --data {data}" \
                            --database /var/board/board.db --out site
python -m adf.protect watch --site site --application http://127.0.0.1:5230 --port 8080
python -m adf.protect day   --site site --database backup.db --out today.html
python -m adf.protect serve --site site --application http://127.0.0.1:5230 --port 8080 \
                            --taught --try-changes hold
```

The start command and the database are all that a person has to give. `{port}` and `{data}` are filled in for each copy. The demonstration (`python -m demo`) shows a clinic with two real holes twice, side by side, once bare and once behind the guard; every answer in it is a live one.

## What is stored

![What is stored](dia-records)
**Figure: Records.** The log is chained: each record holds the hash of the one before, so that a line cannot be removed unnoticed.

The log holds requests with their bodies, because without them nothing can be repeated. Passwords, tokens and signatures do not get into it: of a signed token its contents are kept without the signature, which no longer opens anything. The folder that `learn` writes and the reports hold private data and are readable by their owner only.
With locks two small tables are added: a digest of each token the site has given out, and a digest of each session with the account it belongs to. Neither opens anything, and without them everybody would be a stranger after a restart.

## Languages and libraries

Python 3.11, FastAPI and httpx for the proxy, SQLite for all reasoning about data. The second detector uses SQLite as its parser too, so no parser of our own has to be trusted. No model runs inside the defence. The language models of this thesis are attackers, or a second opinion on a log.

## Tests {#sec:tests}

**Table: What the automatic tests cover** {tab:tests}

| Kind | Example | Why it is there |
|---|---|---|
| Frozen files | Fingerprints of the meter, the cost table, the record format | Semester 7 must stay repeatable |
| Rules | Rule 1 fires only if every kind of answer leads to *divert* | The premise of @prop:decision |
| Attacks | A dump, a blind reading, a forged token, a slow query, a deep JSON body | Each fault we found has one that fails on the old code |
| Odd requests | 150 at a time out of pieces that broke something once, in each of the three ways to run it | None may be missing in the log, and none may break the proxy |
| Honest visitors | O'Brien, a mistyped password, a changed e-mail address | A repair may not cost them anything |
| Applications | A small board, a clinic, VAmPI, memos | The whole path, over HTTP |
| Mutations | A wrong setting must make the program's own trial fail | A trial that never fails says nothing |
| Documents | Numbers in the documents against the result files | Text goes stale faster than code |

The whole suite has 1,905 tests and passes. It runs in several parts at the same time in six to ten minutes. A repair is accepted only with a test that fails without it.

**What this chapter has shown.** The operator gives a command and a database; the rest is found, tried and written down. Everything new is a switch that is off.
