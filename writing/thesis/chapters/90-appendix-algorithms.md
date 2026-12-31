# Appendix: Algorithms {#sec:algorithms}

**Algorithm: One request with containment** {alg:contain}

```
input   request r of session s, policy P, finite set A of kinds of answer
1  if s is caught, or r carries a secret that exists only in the decoy:
2      s <- caught;  return DECOY(r)                         # sticky
3  if P(s, r, a) = divert for every a in A:                  # Rule 1
4      s <- caught;  return DECOY(r)
5  y <- APPLICATION(r)
6  if P(s, r, kind(y)) = divert:                             # Rule 2
7      s <- caught;  drop y;  return DECOY(r)
8  remember for s which private values stand in y
9  return y, with a bait if P says bait
```

**Algorithm: A reading request with own view** {alg:ownview}

```
input   request r of visitor v, invented copy T
1  S(v) <- pairs (real, stand-in) of all rows that belong to v
2        + rows shared with v, read from the real database now
3        + public values, only on pages declared to show them
4  r'  <- r with every real value of S(v) replaced by its stand-in
5  y'  <- T(r')                        # the real application is not asked
6  y   <- y' with every stand-in of S(v) replaced by its real value
7  wait until a page of this kind is due
8  return y
```

**Algorithm: Whose data had left** {alg:breach}

```
input   requests R of one session, database D of that day, its own accounts O
1  n <- smallest even n with C(n, n/2) >= number of people, at least 6
2  give every person p a set H(p) of n/2 copies, no two the same
3  copy 0 <- D;  copy 0' <- D                          # what differs by itself
4  copy i <- D with new private values for all p with i in H(p)
5  repeat R on all copies in step;  put all databases right after each change
6  for each answer:  X <- copies in which it differs from copy 0 (not 0')
7      candidates <- { p not in O : H(p) is contained in X }
8  confirm each candidate by changing only their data
9  repeat 4 times: change everybody who is not named
10     if an answer changes: somebody is missing; go to 6 with this group halved
11 return names, columns, first request, "complete" or what could not be repeated
```

**Algorithm: A change that is tried first** {alg:trial}

```
input   changing request r of visitor v, trial copy C with the real data
1  y  <- C(r);  wait until late writing is done
2  W  <- rows that the triggers of C wrote down
3  if C refused r:  nothing is changed;  the application refuses too, or is not asked
4  for each row w in W:
5      if owner(w) is another person, and this is not declared as allowed:   refuse
6      if w is new and stands in another person's name:                      refuse
7      if w makes v, or a new account, one of those who run the site:        refuse
8  on refuse:  take W back in C;  v goes on in the decoy;  return DECOY(r)
9  send r to the application and to the invented copy
10 take over the changed rows from the application into C
11 return the answer of own view
```

**Algorithm: Teaching** {alg:teach}

```
input   log of a day, verdict of the judge for each session and request
1  cleared <- sessions the judge does not name, without those that injected
2  example <- requests of cleared sessions that were GIVEN something
3  harm(f) <- 1 if a request of form f gave data of others and no example has form f
4  targets <- different objects asked for where data of others was seen, less one
5  allowed <- all pairs (w1, w2) >= 0 with which no cleared session is moved,
6            nor anybody who opens as many things as nine of ten people own
7  among allowed:  fewest harmful requests answered, then the smallest weights
8  score <- second detector + w1 * harm + w2 * targets
```

**Algorithm: Night after night** {alg:grow}

```
input   log L of the day, detector D that was in use, memory M (shapes of visits)
1  judge L;  mark D:  whom did it miss, whom did it move without reason?
2  E <- one request of each form that honest visitors made, asked by an invented person
3  for each e in E and each way to want more than one's own (Table: how the site is attacked):
4      ask it on copies in which others have different data
5      worked <- the answer, or what it changes, depends on data of others
6  P <- sessions of ours in which something worked;  V <- forms that got nothing
7  M <- M without the forms that were in V, and gave nobody anything, on two nights running
8  D' <- Teaching on L, P and M together
9  if D' moves more honest visitors than D, or else catches fewer, or else later:  D' <- D
10 M <- M and the shapes of the visits in L and P that show something new
11 D' is in use from now on
```
