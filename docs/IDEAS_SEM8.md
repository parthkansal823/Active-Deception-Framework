# New ideas for semester 8, with a first test

Written on 2026-12-29 by Claude after a web and arXiv search. **Nothing here is built.** The numbers are from
two throwaway trials on Juice Shop with five sessions of each kind, on development seeds. They say that an idea
is worth building, and nothing more.

## 1. The decoy as the detector (recommended)

**The gap it aims at.** In our own Juice Shop runs the frozen detector misses the attackers that send no payload. They took
584 private values in 48 sessions, more than everybody we caught. It also diverts every honest visitor who
searches for something like `o'saft`.

**The idea.** We already run a second copy of the application in which every person is invented. Send each reading
request to that copy as well, and look at what *it* answers before the real answer leaves. Three signs, none of
which needs training:

1. **Somebody else's data.** Every invented value occurs once, so a value in the answer names the table, the column and
   the person it belongs to. No access to the application's code is needed.
2. **A login that cannot succeed.** Nobody knows the invented passwords. A login that works on the copy went around the password.
3. **The two answers differ in shape.** The copies differ only in their secrets. If the number of results differs,
   the answer depended on a secret, even if it shows none. That is how blind injection reads data.

If a sign appears, the copy's answer is served. It is already there, and it is the decoy.

**First trial: our existing scripts.**

| | Moved | Real private values out before |
|---|---|---|
| Six kinds of attacker | 30 of 30 | at most 1 |
| Four kinds of honest visitor, apostrophes included | 0 of 20 | |

**Second trial: visitors chosen to break it.**

| | Sign 1 and 2 | With sign 3 | With "a row that belongs to somebody else" |
|---|---|---|---|
| Blind injection, 21 requests | 0 of 5 | 5 of 5, after 1 to 6 questions | 5 of 5 |
| Walking through baskets | 0 of 5 | 0 of 5 | 5 of 5, at the first foreign basket |
| **Honest: reads the public customer feedback** | **5 of 5 wrongly** | 5 of 5 | 5 of 5 |
| **Honest: signs in and opens their own account page** | 0 of 15 | **15 of 15 wrongly** | 15 of 15 |

**What the second trial teaches.** Feedback is personal by the schema and public on the site, so the method needs an allowance
learned from honest visitors (split conformal prediction gives one with a stated error rate, if future honest
visitors resemble the ones it was set on). The account page differed because an honest login
fails on the copy, where the password is another one; the proxy has to sign the visitor in there too.

**Known limits before we start.** Staff who may see everybody need their own allowance, and on our staff portal, where
colleagues see each other, sign 1 may be worth little. Attacks that only write or destroy are not seen. Writing
requests cannot simply be sent twice. The copy ages as the real data changes. The application does twice the work. One
person with many accounts can stay under any allowance above zero.

**Whose idea is it?** The principle is old: TightLip (NSDI 2007) ran a process beside a copy with scrubbed data and
compared the outputs, inside the operating system. Shadow honeypots (2005) let a copy look at a suspicious request
first, to find memory errors. Blockaid (2022) proves the same property from a written policy. A 2026 preprint
learns at the proxy who may see what (arXiv 2611.00738), with 33.65% false alarms on simulated traffic. Not found: a
*decoy with invented people* used as this oracle at a proxy, with its own answer as the containment. The search cannot
prove that nobody did it. TightLip and Blockaid must be read before anything is claimed.

## 2. Recognised by what they know

Give every caught session its own invented passwords and addresses. Whoever later uses one, from a new network address, without
cookies, or as another agent of the same team, is that attacker, and is moved on the first request. It closes our
limit "a visitor who deletes every cookie is new". Gingerbread House names the gap: "an attacker that changes
identity would start over as a new client". Per-attacker tokens exist in a patent (US 10609048); a measurement was not found.
Small to build: today all caught visitors share one set of invented values.

## 3. An attacker with two identities

One identity behaves, the other attacks, and they compare answers. Differences reveal the decoy. No measurement was found.
It is the strongest attack on *every* system that moves visitors, ours included, and a paper that reports it on itself is
more credible. Small to build, as an evaluation.

## Not recommended

| Idea | Why not |
|---|---|
| Making the attacker's AI waste tokens | Done in 2026: tarpit against blocking, 210 runs |
| Injecting instructions into the attacker's AI | Done (Mantis, 2024), and stronger agents resist it |
| Counting objects per session | Sold as a product (Cloudflare API Shield) |

## A warning for the present paper

The tarpit preprint (*Cost Asymmetry and Dilution by Decoys*, Research Square, December 2026) **compares deception with
blocking**, which we list as our first claim. By its abstract it is one model and a tarpit, not a copy of the
application. The full text could not be opened from here. It must be read before we write "nobody compared this".
