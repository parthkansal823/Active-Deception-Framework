# Appendix: Commands and Settings {#sec:commands}

**Table: The commands of `python -m adf.protect`** {tab:commands}

| Command | Needs | Gives | Touches the real site? |
|---|---|---|---|
| `learn` | start command, database | a folder with settings, trial, holes | reads its database once |
| `check` | that folder | repeats the trial | no |
| `watch` | the folder, the application | a log | passes requests on, unchanged |
| `serve` | the folder, the application | the guarded site | sends it changes only |
| `breach` | log, backup | names of the people concerned | no |
| `judge` | log, backup | names of the visitors | no |
| `teach` | log, backup | two weights and a list of forms | no |
| `grow` | log | a detector that has learnt from the day and from attacking the site on copies, and what it remembers | no |
| `day` | log, backup | one page of all that | no |
| `trace` | a file, log, backup | whose data it is, and who had it | no |
| `lock` | log | attacks the site on copies, and makes a lock for each hole that works | the proxy takes them |
| `holes` | log, backup | tests made of the attacks, with invented people only. `--practise`: also of holes nobody has used yet | no |
| `retest` | those tests, start command of the repaired version | which holes are closed, and what else has changed | no |

**Table: Options of `serve`** {tab:options}

| Option | Effect | Default |
|---|---|---|
| `--taught` | uses what `teach` or `grow` has learnt | off |
| `--grow HOURS` | learns by itself, so often | off |
| `--only-locks` | no copies: what `lock` has closed is closed, everything else is the application's | off |
| `--try-changes watch` / `hold` | writes down, or holds, changes to what is others' | off |
| `--may-change` | what people may change of each other | nothing |
| `--staff-words` | roles that run the site, beside admin, staff, moderator | none |
| `--for-whom HEADER --assistant ACCOUNT` | a program asks for one person | off |

**Table: Options of `grow`** {tab:options-grow}

| Option | Effect | Default |
|---|---|---|
| `--every HOURS` | again and again | once |
| `--without-practice` | learns from visitors only | practises |
| `--staff-words` | roles whose work it is to see everybody, beside admin, staff, moderator | none |
| `--new-staff-is-right` | whoever has got such a role since the first night is allowed to | is not believed |
| `--not-hostile SESSION` | this visitor was allowed to see what they saw | none |

**Table: Settings of the proxy that are new in semester 8** {tab:settings}

| Setting (`config/system.yaml`) | Effect | Hardened set |
|---|---|---|
| `containment.score_before_forward` | Rule 1 | on |
| `containment.withhold_response` | Rule 2 | on |
| `containment.link_sessions` | follows the application's token and secrets of the decoy | on |
| `containment.remember_file` | who was caught stays so after a restart | chosen by the operator |
| `containment.own_view` | everybody is answered from the copy | by `serve` |
| `containment.closed_without_decoy` | an error instead of the original | on |
| `containment.one_clock` | an answer leaves when it is due | on |
| `containment.forgive_links` | one prepared link moves nobody | on |
| `containment.keep_app_cookie` | the application's cookie stays the same when somebody is moved | on |
| `application.meter` | `first`, `second` or `taught` | chosen by the operator |
| `application.taught_again_seconds` | how often to look for a newer taught detector | 10, by `serve --taught` |
| `application.names_with_apostrophe` | O'Brien is a name | on |
| `application.within_fitted` | no more of a good sign than was fitted on | on |

All are off in the default configuration, with which every number of semester 7 can be made again.
