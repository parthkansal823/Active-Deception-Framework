# Project report — assembly guide

**The assembled document is [`writing/report/PROJECT_REPORT.md`](PROJECT_REPORT.md).** That
is the file to convert and hand in.

It is *generated* from the chapter files in this directory, so it must not be edited
directly — edit a chapter, then rebuild:

```bash
python -m tools.build_report
```

The build rewrites image paths for the new directory depth, inserts a page break
between chapters, and fails if any referenced image is missing. Keeping one generated
copy rather than two hand-maintained ones is deliberate: two copies of a
thirty-eight-thousand-word document drift, and drift silently.

The chapters are written as separate files because they are easier to edit and review
that way. Read them in order; they assemble into a single document with the same
chapter structure as the department's report template.

| Order | File | Contents |
|---|---|---|
| 1 | `00-front-matter.md` | Title page, bonafide certificate, table of contents, abstract, graphical abstract, list of figures, list of tables, list of abbreviations |
| 2 | `01-introduction.md` | Chapter 1 — Introduction |
| 3 | `02-literature-survey.md` | Chapter 2, Section 2.1 — the literature survey by theme |
| 4 | `02-literature-survey-part2.md` | Chapter 2, Section 2.4 onward — research gaps, paper summaries, datasets and tools, problem definition, objectives |
| 5 | `03-design-flow-part1.md` | Chapter 3, Section 3.1–3.7 — concept, specifications, proposed concept, constraints, alternatives, selection |
| 6 | `03-design-flow-part2.md` | Chapter 3, Section 3.8–3.11 — architecture, algorithms, flowcharts, implementation plan |
| 7 | `04-results.md` | Chapter 4 — Results Analysis and Validation |
| 8 | `05-conclusion.md` | Chapter 5 — Conclusion, Future Work, References |
| 9 | `06-appendices.md` | Appendices — repository layout, cost table, user manual, achievements, glossary |

Chapters 2 and 3 are each split across two files only because of their length. There
is no break in the numbering: `02-literature-survey-part2.md` begins at Section 2.4 and
`03-design-flow-part2.md` begins at Section 3.8.

## Size

<!-- STATS:BEGIN -->
Generated from the files on disk; refresh after any edit.

| | Count |
|---|---:|
| Words (assembled report) | 79,563 |
| Numbered tables | 79 |
| Numbered figures | 58 (32 plotted from data, 26 draw.io diagrams) |
| Numbered algorithms | 17 |
| References | 94 |
| Pages (Word, A4, Times New Roman 12 pt, 1.5 spacing) | 259 |

| Chapter file | Words |
|---|---:|
| `00-front-matter.md` | 5,087 |
| `01-introduction.md` | 4,693 |
| `02-literature-survey.md` | 11,273 |
| `02-literature-survey-part2.md` | 3,087 |
| `03-design-flow-part1.md` | 17,209 |
| `03-design-flow-part2.md` | 17,206 |
| `04-results.md` | 12,347 |
| `05-conclusion.md` | 5,974 |
| `06-appendices.md` | 2,598 |
<!-- STATS:END -->

## Figures

**Everything in one place:** every image the report uses is copied into
`writing/report/images/`, the editable draw.io source of every diagram into
`writing/report/drawio/`, and `writing/report/FIGURES.md` lists each figure with its
image and source. Export an edited diagram into `images/` under the same name; the
asset sync copies whichever file is newer to where the report reads it.

Figures come from two sources.

- **Plotted figures** are drawn from the evaluation data by scripts and live in
  `writing/figures/` (SVG) with PNG copies in `writing/figures/png/`. Regenerate them with
  `python -m tools.make_figures` and `python -m tools.make_report_figures`;
  `make_figures` refuses to draw from a results file whose recorded digests no longer
  match `config/`, so a plotted figure is either current or absent.
- **Structural diagrams** (architecture, sequence, activity, ER, DFD, use case, class,
  state) are draw.io sources in `writing/diagrams/drawio/`. Open each in draw.io
  (app.diagrams.net or the desktop app), tidy the layout if needed, and export it as PNG
  to `writing/figures/diagrams/<same name>.png`; the report already references that
  path. Until a diagram is exported the build lists it as pending, and the Word
  converter puts a visible placeholder where it belongs.

<!-- DIAGRAMS:BEGIN -->
26 draw.io diagrams are referenced by the report; 0 need exporting.

| Source | Export as | State |
|---|---|---|
| `writing/diagrams/drawio/fig01-graphical-abstract.drawio` | `writing/figures/diagrams/fig01-graphical-abstract.png` | exported |
| `writing/diagrams/drawio/ch2-deception-taxonomy.drawio` | `writing/figures/diagrams/ch2-deception-taxonomy.png` | exported |
| `writing/diagrams/drawio/fig10-decoy-consistency.drawio` | `writing/figures/diagrams/fig10-decoy-consistency.png` | exported |
| `writing/diagrams/drawio/fig11-layered-architecture.drawio` | `writing/figures/diagrams/fig11-layered-architecture.png` | exported |
| `writing/diagrams/drawio/fig12-overall-system-flow.drawio` | `writing/figures/diagrams/fig12-overall-system-flow.png` | exported |
| `writing/diagrams/drawio/ch3d-package-structure.drawio` | `writing/figures/diagrams/ch3d-package-structure.png` | exported |
| `writing/diagrams/drawio/ch3d-component-interfaces.drawio` | `writing/figures/diagrams/ch3d-component-interfaces.png` | exported |
| `writing/diagrams/drawio/ch3d-deployment.drawio` | `writing/figures/diagrams/ch3d-deployment.png` | exported |
| `writing/diagrams/drawio/ch3d-config-files.drawio` | `writing/figures/diagrams/ch3d-config-files.png` | exported |
| `writing/diagrams/drawio/ch3d-data-stores.drawio` | `writing/figures/diagrams/ch3d-data-stores.png` | exported |
| `writing/diagrams/drawio/ch3d-er-target-db.drawio` | `writing/figures/diagrams/ch3d-er-target-db.png` | exported |
| `writing/diagrams/drawio/ch3d-er-notebook-log.drawio` | `writing/figures/diagrams/ch3d-er-notebook-log.png` | exported |
| `writing/diagrams/drawio/ch3d-failopen.drawio` | `writing/figures/diagrams/ch3d-failopen.png` | exported |
| `writing/diagrams/drawio/ch3d-trust-boundaries.drawio` | `writing/figures/diagrams/ch3d-trust-boundaries.png` | exported |
| `writing/diagrams/drawio/fig13-sequence-diagram.drawio` | `writing/figures/diagrams/fig13-sequence-diagram.png` | exported |
| `writing/diagrams/drawio/fig14-dfd-level-0.drawio` | `writing/figures/diagrams/fig14-dfd-level-0.png` | exported |
| `writing/diagrams/drawio/fig15-dfd-level-1.drawio` | `writing/figures/diagrams/fig15-dfd-level-1.png` | exported |
| `writing/diagrams/drawio/fig16-use-case-diagram.drawio` | `writing/figures/diagrams/fig16-use-case-diagram.png` | exported |
| `writing/diagrams/drawio/fig17-class-diagram.drawio` | `writing/figures/diagrams/fig17-class-diagram.png` | exported |
| `writing/diagrams/drawio/fig18-session-state-machine.drawio` | `writing/figures/diagrams/fig18-session-state-machine.png` | exported |
| `writing/diagrams/drawio/ch3d-activity-request.drawio` | `writing/figures/diagrams/ch3d-activity-request.png` | exported |
| `writing/diagrams/drawio/ch3d-seq-bite-update.drawio` | `writing/figures/diagrams/ch3d-seq-bite-update.png` | exported |
| `writing/diagrams/drawio/ch3d-seq-divert-replay.drawio` | `writing/figures/diagrams/ch3d-seq-divert-replay.png` | exported |
| `writing/diagrams/drawio/ch3d-seq-startup-freeze.drawio` | `writing/figures/diagrams/ch3d-seq-startup-freeze.png` | exported |
| `writing/diagrams/drawio/ch3d-phase-gates.drawio` | `writing/figures/diagrams/ch3d-phase-gates.png` | exported |
| `writing/diagrams/drawio/fig20-evaluation-harness.drawio` | `writing/figures/diagrams/fig20-evaluation-harness.png` | exported |
<!-- DIAGRAMS:END -->

## Checking the numbers

Every quantitative claim in the report is checked against the evaluation data by an
automated tool, which recomputes the canonical facts and compares them against every
document in `README.md`, `docs/`, `writing/paper/` and `writing/report/`:

```bash
python -m tools.check_doc_numbers
```

A clean run prints `no disagreements found`. If a number is edited during formatting
and drifts from the data, this catches it. A line that legitimately quotes a different
measurement — a control run, a superseded figure named on purpose — carries the marker
`<!-- not-the-headline -->` and is skipped; there are two such lines in the report and
both are explained in the surrounding text.

## Before submission

1. **Fill in the placeholders** in `00-front-matter.md`: co-author roll numbers,
   supervisor name and employee code, HOD name and code, month and year.
2. **Confirm the title** against the registered project title.
3. **Re-confirm references [44]–[60]** against publisher records. References [1]–[43]
   were each verified during the research-paper work and their verification log is in
   `writing/paper/REFERENCE_VERIFICATION.md`; the classical and standards works added for
   this report were not put through the same process and should be checked before
   submission rather than accepted from the list.
4. **Regenerate the table of contents page numbers** once the document is formatted —
   the numbers in `00-front-matter.md` are estimates from the draft, not measured
   positions.
5. **Export the draw.io diagrams** listed under Figures as PNG, under the names shown.
6. **Rebuild** with `python -m tools.build_report` after any chapter edit, and
   re-run `python -m tools.check_doc_numbers` before converting.

## Relationship to the research paper

`writing/paper/` contains a separate, much shorter treatment of the same work written for
a double-blind conference submission (roughly 19,000 words across twelve sections).
The two documents share their data and their claims but not their structure or their
audience: the paper argues a contribution to reviewers who know the field, while this
report explains a system end to end to examiners who may not. Where they differ in
emphasis, the paper is terser and the report is more explanatory; where they state a
number, they state the same number, and `check_doc_numbers` enforces that.
