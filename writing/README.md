# Writing

Everything that gets submitted. The runnable system lives outside this folder, at
the repository root; nothing in here is imported or executed by it.

| Folder | What it holds |
|---|---|
| `report-formatted/` | **The current report source.** Eight chapter files (updated Nov 2026) that build `../PROJECT_REPORT_FORMATTED.docx` in the department format. Edit these. |
| `report/` | An earlier report draft and its chapter files, kept for reference, plus the assembled `PROJECT_REPORT.md` and the boxed-algorithm source (`ALGORITHMS.txt`). The build tools default to this folder. |
| `paper/latex/` | The research paper — the LNCS LaTeX source `iti2026.tex` ("Pricing Deception", ITI 2026), `refs.bib`, and the `llncs` template. |
| `paper-containment/` | The second paper, *Caught but Not Contained* (semester 8): `latex/main.tex` is the paper in IEEE format, with marked gaps where the AI agents' run is still to come; `DRAFT.md` is the longer text behind it; `refs.bib` serves both. |
| `thesis/` | **The thesis of semester 8.** `THESIS.pdf`, `.docx` and `.md` are built from `chapters/`; edit those. `figures/` has the graphs and diagrams, `diagrams/` the draw.io sources. |
| `planning/` | Working documents behind the above: the deadline abstract, the paper outline, and the content brief. Not submitted. |
| `figures/` | Every rendered figure: `*.svg` at the top, `pdf/` and `png/` beside them, and `diagrams/` for draw.io exports. |
| `diagrams/` | The `.drawio` sources for the structural diagrams. See `diagrams/README.md`. |
| `archive/` | Superseded deliverables — the earlier synopses and proposal. Kept for the record. |

## The two documents

They share their data and their claims but not their structure or their audience.
The **paper** argues a contribution to reviewers who already know the field; the
**report** explains the system end to end to examiners who may not. Where they state
a number, they state the same number, and `tools/check_doc_numbers.py` enforces that
against the evaluation data on disk.

## Rebuilding the report

Run these from the **repository root**, not from this folder:

```bash
python -m tools.make_figures          # the plotted figures -> writing/figures/
python -m tools.make_report_figures   # reliability + adaptive adversary
python -m tools.make_drawio           # the .drawio sources -> writing/diagrams/
python -m tools.build_report  --src writing/report-formatted --out writing/report-formatted/PROJECT_REPORT.md
python -m tools.make_docx     --src writing/report-formatted/PROJECT_REPORT.md --out writing/report-formatted/PROJECT_REPORT.docx
python -m tools.check_doc_numbers     # every number against the evaluation data
```

## Rebuilding the thesis

```bash
python -m tools.thesis_figures        # the graphs, from data/eval/
python -m tools.thesis_diagrams       # the diagrams: draw.io, PDF and PNG
python -m tools.build_thesis          # THESIS.md, .pdf, .docx and docs/SEM8_OVERVIEW, _METHODOLOGY, _RESULTS
```

No number of a result is typed in a chapter: `{{P.contain.caught}}` or `{{table:portal}}` is read from the result files each time, and `tests/test_thesis.py` fails when
something changed and was not built again. The PDF needs pandoc (`pip install pypandoc_binary`) and pdflatex. In the Word file, right-click the table of contents and choose *Update Field*.

**Still to be filled in by the authors:** the supervisor's name, the signatures, the acknowledgement, and the declaration on AI tools (`chapters/00-front.md` and `front.tex`).

## About the report of semester 7

`build_report` reports which draw.io diagrams have not been exported yet and treats
that as pending rather than as an error; any *other* missing image is a hard failure.
`make_docx` puts a visible note in the document wherever an export is still missing,
so the Word file is never quietly short of a figure.

The large built binaries (`PROJECT_REPORT_FORMATTED.docx`/`.pdf`, the slide decks and
the superseded `AP_PROJECT_REPORT_*` drafts) are regenerable and are **not tracked** —
see the repository `.gitignore`. The sources that produce them are.
