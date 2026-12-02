# Report — current source

**This is the live source for the project report.** The eight chapter files here
build the department-format `../PROJECT_REPORT_FORMATTED.docx`. Edit a chapter, then
rebuild from the **repository root**:

```bash
python -m tools.build_report --src writing/report-formatted --out writing/report-formatted/PROJECT_REPORT.md
python -m tools.make_docx    --src writing/report-formatted/PROJECT_REPORT.md --out writing/report-formatted/PROJECT_REPORT.docx
```

The built `.docx` is not tracked (regenerable). The sibling `../report/` folder holds
an earlier draft and the boxed-algorithm source; see `../README.md` for the full map.
