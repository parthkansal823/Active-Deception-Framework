# Semester 8, explained end to end

The short way in. No earlier document is needed. The long ones are [SEM8_METHODOLOGY.md](SEM8_METHODOLOGY.md) (how it works, with proofs), [SEM8_RESULTS.md](SEM8_RESULTS.md) (every table and graph) and the thesis itself ([PDF](../writing/thesis/THESIS.pdf), [Word](../writing/thesis/THESIS.docx)). Semester 7 is explained in [OVERVIEW.md](OVERVIEW.md).

| If you want to know | Read |
|---|---|
| what this is about, in ten minutes | this page |
| what every part does, and why it may be trusted | [SEM8_METHODOLOGY.md](SEM8_METHODOLOGY.md) |
| what was measured | [SEM8_RESULTS.md](SEM8_RESULTS.md) |
| what was fixed before each run, and every run | [SEM8_PLAN.md](SEM8_PLAN.md) |
| what does not work | [LIMITATIONS.md](LIMITATIONS.md) |
| what others did first | [LITERATURE_REVIEW_SEM8.md](LITERATURE_REVIEW_SEM8.md) |
| ideas, tried and not tried | [IDEAS_SEM8.md](IDEAS_SEM8.md) |

## 1. In one paragraph

A program stands in front of a website. Semester 7 taught it to recognise attackers and to send them into a fake copy of the site. But the request that gave an attacker away had already been answered by the real site, sometimes with every password in it. Semester 8 first closes that gap, then asks a harder question: *what about the attackers nobody recognises?* The answer is to serve **everybody** from a copy in which all other people are invented, and to put only a visitor's own data back. Then nobody has to be recognised, and there is time to find out afterwards who it was, whose data had left, and what the detector should learn from it.

![The whole work in one picture](../writing/thesis/figures/dia-overview.png)

## 2. The story, with a guard at a door

In semester 7 a guard watches the visitors of an office. When somebody opens a drawer that is not theirs, the guard leads them into a second office that looks the same, with invented files.

The mistake: the guard let them take the file they were just holding.

![Old order and new order](../writing/thesis/figures/dia-two-orders.png)

**Containment** takes that file out of their hand. But the guard has to notice something first, and a person who quietly opens one drawer after the other looks like any clerk.

**Own view** changes the office instead of the guard. Everybody is given a room of their own in which their own file is real and all others are invented. A clerk who only needs their own file notices nothing. A thief can open every drawer.

**The day after**, the office goes through its log at leisure: who opened drawers that were not theirs, whose files were in them, and what the guard should look out for tomorrow.

## 3. Six parts, one after the other

### 3.1 Containment: the deciding request

![What happens to one request](../writing/thesis/figures/dia-request.png)

If the answer could not change the decision, the decoy answers at once. Otherwise the real answer is held back until the decision is there. Who is caught does not change by this, only who answers.

### 3.2 Own view: nobody has to be caught

![A reading request with own view](../writing/thesis/figures/dia-own-view-read.png)

The real application is not asked for a page. So the answer cannot depend on other people's data, whatever somebody types.

### 3.3 Learning a site

![What learn does](../writing/thesis/figures/dia-learn.png)

A program tries the site on copies with invented people: how one signs in, what is public, who shares what with whom. What it cannot decide it hides and asks about.

### 3.4 Changes are tried on a copy first

![A change](../writing/thesis/figures/dia-change.png)

Reading was protected, deleting was not. Now a change is carried out on a copy with the same data, and refused if it touches what belongs to somebody else.

### 3.5 The day after: report, judge, teacher

| ![The breach report](../writing/thesis/figures/dia-breach.png) | ![The judge](../writing/thesis/figures/dia-judge.png) |
|---|---|
| **Whose data had left?** The requests are made again on copies in which half of the people have other data. Whose data an answer depends on, it changes in exactly their copies. | **Who was it?** Whoever's answers depended on somebody else's data, on a page that is not public. |

![The judge teaches the detector](../writing/thesis/figures/dia-teaching.png)

### 3.6 A file was found

![Where does a file come from](../writing/thesis/figures/dia-trace.png)

## 4. Results at a glance

| Question | Without | With | Where |
|---|---|---|---|
| Caught attackers who still got private data, portal | {{P.forward_first.caught_but_leaked_at_or_after_decision}} of {{P.forward_first.caught}} | **0** | containment |
| ... on Juice Shop | {{say(S.forward_first.caught_but_leaked)}} | **0 of 21** | containment |
| Private values of others that got out, three applications | {{values_out("own_view_nobody_moved")[1] + values_out("own_view_vampi_nobody_moved")[1] + values_out("own_view_memos")[1]}} | **0** | own view |
| Answers that depend on other people's data, of 1,440 | {{TW.none["reading and login"]["differ"]}} and {{TWV.none["reading and login"]["differ"]}} | **0 and 0** | own view |
| Published attacks that change others' data, of 20 | {{BAC.bare.cases_changed_others}} | **0** | changes tried first |
| Attack sessions caught on a day after a lesson, of 1,560 | 600 | **1,560** | teaching |
| People concerned who are named, of {{every("breach", lambda s: s.attack.people_in_truth)}} | 721 by searching | **973** | breach report |
| Attackers named, and honest visitors named | 20 of 54, 12 of 108 | **52 of 54, 2 of 108** | judge |

![When the private facts left](../writing/thesis/figures/leak-by-moment.png)

![Published attacks](../writing/thesis/figures/published-attacks.png)

![Who names the attackers](../writing/thesis/figures/who-was-it.png)

The last but one line needs a remark: the detector decides at once and the judge a day later, so this is no race between equals.

## 5. Try it

```bash
python -m demo                      # a clinic with two holes, bare and guarded, side by side: http://127.0.0.1:8500
```

| I want to | Command |
|---|---|
| look at my site without changing anything | `python -m adf.protect learn ...`, then `watch`, and `day` next morning |
| protect it | `python -m adf.protect serve --site site --application http://...` |
| ... changes as well | `serve --try-changes watch`, after some days `--try-changes hold` |
| know whose data had left | `python -m adf.protect breach` |
| know who it was | `python -m adf.protect judge` |
| make the detector better at my site | `python -m adf.protect teach`, then `serve --taught` |
| know where a file came from | `python -m adf.protect trace --leak file.csv` |
| have the hole repaired, and know that it is | `python -m adf.protect holes`, then `retest --start "<the repaired version>"` |
| let a chat assistant ask for one customer | `serve --for-whom HEADER --assistant ACCOUNT` |

![Deployment](../writing/thesis/figures/dia-deployment.png)

The full commands are in the [README](../README.md#protect-your-own-website-semester-8).

## 6. What it cannot do

| Limit | Why |
|---|---|
| Who owns which row stays true | The copy keeps the links between rows, or nothing would work |
| What several people share stays true, unless it is mixed | Such a value names nobody, but it says something about a row |
| 2% to 5% of honest answers are different | Mostly where a page shows other people; on memos also a search in one's own notes |
| A change takes up to four times as long | The copy is asked first, and some applications write after they have answered |
| Three of five sites stopped it at first contact | It knows what it has met |
| A stolen password works | Whoever has it is that person, for any program |
| Nothing was measured with real visitors | All of them were written by us, by others for benchmarks, or were language models |

## 7. Questions you will be asked, and the short answers

**Is it a honeypot?** No. A honeypot waits beside the site. This answers everybody who comes to the site.

**Why keep a detector at all?** It is the only part that can stop somebody while they try. But the data no longer depends on it.

**Do honest visitors see invented data?** Of other people, yes. Of themselves, no.

**What is new and what is not?** Answering attackers from a copy is from 2005. What we add: the measure of what had left, the proof that containment changes no decision, a copy for everybody with one's own data put back, the report and the judge that look at what answers depend on, and the changes tried first. [NOVELTY.md](NOVELTY.md) has it line by line.

**What went wrong?** Twenty-two things that changed the design are listed in the thesis, chapter 14. The best one: a filter that was added for more safety was itself the hole.

![How the faults were noticed](../writing/thesis/figures/faults.png)

**Is the paper the same as this?** No. The paper covers containment and own view. The rest came afterwards.

## 8. Where is what

![Packages](../writing/thesis/figures/dia-packages.png)

| Folder | What |
|---|---|
| `adf/proxy/` | containment, clock, own view, trial copy |
| `adf/decoy/` | the invented copy, mixing, the running database |
| `adf/protect/` | the commands |
| `demo/` | the clinic |
| `tools/*_eval.py` | one program for each experiment |
| `data/eval/` | results, each with its seed |
| `writing/thesis/` | the thesis, its chapters, 52 figures, and the diagrams as draw.io files |
