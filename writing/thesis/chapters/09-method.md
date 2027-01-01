# Method of Evaluation {#sec:method}

> **Chapter Overview**
> How the numbers of the next four chapters came about: written goals before each run, seeds that are used once, a truth that is taken at the visitor's own end, and what counts as an honest visitor.

## Fixed in advance {#sec:protocol}

![Flowchart of the protocol](dia-protocol)
**Figure: The way of every number.** The program refuses to start the final run on code that differs from the tag, and refuses to repeat a finished step.

Before each run we wrote down what is measured, what has to come out, and what counts as failure. Development used one set of seeds. The final run used seeds nobody had looked at, once. If a fault was found after a final run and the code changed, there was a new tag, new seeds, and *both* results are reported. This happened several times, and @sec:wrong lists each case.

Three kinds of number appear in this thesis, and the text says which:

- **reported:** one run on seeds kept aside, with tagged code;
- **development:** while building, on seeds that were looked at;
- **trial:** one try, to see whether an idea is worth anything.

## The applications

**Table: Applications** {tab:apps}

| | Portal | Juice Shop [@juiceshop] | VAmPI [@vampi] | memos [@memos] | Vikunja [@vikunja] |
|------|-----|-----|-----|-----|-----|
| What it is | staff portal, ours | shop, vulnerable on purpose | API for books, vulnerable on purpose | notes, in real use | to-do lists for teams, in real use |
| Written in | Python | Node, Angular | Python | Go, React | Go, Vue |
| Passwords | digest | MD5 | as they are | bcrypt | bcrypt |
| Its hole | SQL injection, others' records | many | SQL injection, others' books, a debugging page | everybody's private notes on one page | none known to us |
| Role here | the detector was fitted on it | containment, own view | first test elsewhere | first real one | never seen before the program was finished |

## The visitors {#sec:visitors}

**Honest visitors were chosen to be difficult.** They mistype passwords, search for O'Brien, paste long texts, change their address, reset a forgotten password, export their data, upload files, use a second factor, and run programs that ask for hundreds of records in order. Each kind of visitor was committed before own view had met it, and tried first between two untouched copies only, so that a difference is not blamed on us wrongly.

**Attackers** inject (openly, blind, in hexadecimal, in a header, at the login), walk through other people's records, forge tokens, read by writing, use public pages that show too much, work with two accounts, hide an injection behind filler, make the decoy slow, and try to mislead the teaching. Twenty attacks were written by others (BAC-BENCH), and so were {{FI.attacks.inputs}} injections and {{FI.harmless.inputs}} harmless texts from the collection of libinjection [@libinjection], half of which was set aside unseen. Three open language models attack without a script.

**Real visitors stand in logs that others published**: of a shop, of what a rule set had stopped (@sec:res-real), of two public sites (@sec:res-others) and of a university (@sec:res-university). They judge the detectors and nothing else, because a log does not say what an answer held. **Attackers of others** stand in a collection with every answer, so their requests could be made again in front of each defence (@sec:res-others).

**What they are not:** people who knew of the experiment. No person has judged the decoy, and we make no claim about what people believe.

## The truth is taken at the visitor's end {#sec:leak-measure}

Our measure must not come from the system it measures. So the visitor's own client writes down what it received, and this is compared with what is in the real database.

- A **leak** is a private value of somebody else in an answer that arrived. For each request of a caught session it is known whether it came before, at or after the decision. The three are counted apart.
- For **own view** each request is also sent to an untouched copy, and the answers are compared. An answer is *unchanged* if it is the same apart from clocks and numbers that each copy draws.
- For the **breach report and the judge**, the truth is whose values the client had received, also encoded ones, since the client knows what it asked for.
- For **changes**, the truth is the real database before and after every request.

## Two worlds: testing the statement itself {#sec:worlds}

Counting values that come out finds only what somebody thought of counting. The filter that confirmed guesses (@sec:whynothide) passed every count. So @prop:reading was tested as it stands.

![Two worlds](dia-two-worlds)
**Figure: Two worlds.** The application runs with its own database, and with one in which every private value of others is another of the same form. Both get the same invented copy and the same requests, among them right and wrong guesses. The answers must be the same to the byte.

The test must also be able to fail. So it was run without a defence, with values hidden, and with the version of own view that still had the filter. All three failed it.

## Statistics {#sec:stats}

- Shares are given with 95% intervals after Wilson [@wilson1927interval]. Where sessions repeat a few behaviours they are not independent, and no interval is given.
- *No difference* is never concluded from a large *p*. Whether the decoy can be told by its speed is a test of **equivalence**, two one-sided tests of 5% each [@schuirmann1987tost], with the usual limits of 0.80 to 1.25 for a ratio. Beside it stands how often *one request* is guessed rightly, because a test of equivalence can be passed by something that is easily told apart.
- Containment is compared in pairs: the same visitor with the same seed, in every arm.
- Three models are three comparisons, and *p* is adjusted after Holm [@holm1979procedure].

## What a reader should distrust

**Table: Where our own measurements could mislead** {tab:distrust}

| Danger | What was done | What remains |
|---|---|---|
| Visitors written by the authors of the defence | Three sets, each committed before use; attacks of others; models that choose for themselves | Still mostly ours |
| Repaired until it worked | First-run numbers are given beside the last | The applications are those it was repaired on |
| Our measure sees too little | Two worlds; searching with a second counter | Data outside the database |
| Our own evaluation has a fault | The truth and the system are written apart; surprising numbers are looked into, good ones as well | Faults of the evaluation were found several times (@sec:wrong) |
| Many runs, the best one shown | One final run for each tag, every attempt written down | |

**What this chapter has shown.** A number here has a goal that was older than it, a seed that was used once, and a truth that did not come from the system.
