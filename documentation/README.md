# The Separ paper

`main.tex` is the paper about Separ **3.1.0**: a host-based, pre-execution command mediation layer
and behavioural monitor for Linux, with an explain-only local assistant and a desktop. Its
detection rules and weights are those of the evaluated tag `v2.4`; versions 3.0 and 3.1 added the
desktop, the assistant and the installers without changing a decision. About eight pages plus a
one-column appendix.

Every number in the paper is a macro from `numbers.tex`, and every chart is a PDF in `figures/`.
Both are generated from the committed evaluation data, so a later version or a pilot only needs
new data and:

```bash
make -C documentation numbers figures pdf overleaf-zip   # or: make -C documentation all
```

| File | What it is | Made by |
|---|---|---|
| `main.tex` | the manuscript (two-column, natbib/plainnat) | by hand; no typed numbers |
| `numbers.tex` | one `\newcommand` per number: counts, percentages, Wilson 95 % intervals, thresholds, seed, version, the control tables | `scripts/paper_numbers.py` (tested by `tests/test_paper_numbers.py`) |
| `figures/fig_*.pdf` | the charts (and PNG copies in `docs/img/`) | `make_figures.py` |
| `references.bib` | the bibliography | by hand |
| `separ-paper-overleaf.zip` | `main.tex`, `numbers.tex`, `references.bib`, the charts and the flowchart, for Overleaf | `make overleaf-zip` |
| `diagrams.tex`, `diagrams/` | the older level-by-level diagram book (not part of the paper); `diagrams/separ-flow.tex` is the paper's flowchart, shared with the IT guides | by hand |

Inputs of the generators: `docs/evaluation/v2.4-seed-335384967.jsonl` (the variants),
`docs/evaluation/lab-reference-run-v2.4.json` (the Attack Lab, from `scripts/lab_reference_run.py`),
`docs/evaluation/falco-baseline-v2.4.json` (the measured Falco baseline), the golden
catalog in `tests/golden/`, the privacy audit (`refmon.audit`, run by the script),
`docs/variant-seeds.md` and the default policy. Facts about commands, files and identifiers are in
`docs/it-facts.md`.
