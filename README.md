# AEGIS — Document Malware Detector

**Adversarially-robust Explainable Guard via Independent Subspaces.**
A robust, explainable detector for malicious PDF documents, with a formal bound on its
clean false-positive rate. This repository is the PDF reference implementation of the method in
the author's PhD work (Paper 3).

Unlike a static demo, this app runs the **real pipeline on files you upload**: it extracts features
from the raw bytes, scores two independent views, converts each score into a split-conformal
p-value, and flags the file if *either* view rejects it. Verdict, per-view p-values and SHAP
explanations are computed on the spot.

---

## Quick start

```bash
git clone https://github.com/<your-username>/aegis.git
cd aegis
python -m venv .venv && source .venv/bin/activate      # optional
pip install -r requirements.txt
python run.py
```

Then open **http://127.0.0.1:7860** and drop in a PDF. The first request takes a few seconds while
the detector is rebuilt from the bundled feature table; after that, classification is immediate.

### Command line

```bash
python -m aegis.cli classify sample.pdf     # verdict + per-view p-values + SHAP
python -m aegis.cli attack   sample.pdf     # budget-20 add-only evasion attack (needs pikepdf)
```

---

## What it does

For each uploaded PDF, AEGIS forms **two independent feature views**:

- **general** — size, pages, metadata length, images, header version, encryption, …
- **structural** — object / stream / xref counts and the risky name tokens `/JS`, `/OpenAction`,
  `/Launch`, `/AcroForm`, `/EmbeddedFile`, `/XFA`, …

Each view is scored by a histogram gradient-boosted model (with selected features constrained to be
**one-way / monotone**, so adding content can only make a file look *more* suspicious, never less).
Each score becomes a **split-conformal p-value** — the fraction of held-out clean files that look at
least as suspicious. A view rejects when `p ≤ α`, and the file is flagged if **either** view rejects.
Because of the union bound, the clean false-positive rate is at most `α_general + α_structural = ε`
(here **ε = 1%**). SHAP shows which features drove each view's score.

The feature roles (off / free / one-way) and the split of the ε budget between the two views are
chosen by an **NSGA-II multi-objective search** that trades clean detection against detection *after*
an add-only, veto-aware evasion attacker. This app loads the pre-registered **"rob"** (robustness-leaning)
design.

The optional **attack** endpoint reproduces the budget-20 add-only attacker on a real file: it
appends benign-looking objects, streams, pages, images, metadata and padding (via `pikepdf`) but
never removes the payload, and reports whether the file is still caught.

---

## Repository layout

```
aegis/
  detector.py      rebuilds the fold-0 "rob" detector; classify() / attack()
  extract.py       raw-PDF feature extractor (pdfid-style counts + pypdf fields)
  cveto.py         conformal p-values, view models, cross-view veto
  real_edits.py    add-only PDF edits used by the attack demo
  cli.py           command-line interface
server/
  app.py           Flask app: /api/classify, /api/attack
  static/index.html   the web UI
data/
  features_all.csv     features of 5,000 real CIC-Evasive-PDFMal2022 PDFs
  nsga_chosen.json     the NSGA-II designs (per fold); this app uses fold-0 "rob"
run.py             launches the web app
```

---

## Data & provenance

The bundled `features_all.csv` holds features extracted by the project's own validated extractor
from the real **CIC-Evasive-PDFMal2022** PDF corpus (2,500 malicious / 2,500 benign), labelled by
folder. The detector is rebuilt deterministically from this table at startup using the leakage-free,
identity-grouped fold-0 split; the two view models are trained on the training partition and the
conformal thresholds calibrated on a disjoint clean partition.

Reference metrics were computed with `scikit-learn==1.9.1`; other recent versions reproduce the same
behaviour closely, but pin to 1.9.1 if you need bit-for-bit identical thresholds.

---

## Scope & limitations

- **PDF only.** This is the reference implementation. The method applies to Word and Excel (OLE)
  files in the thesis; adding them here means wiring an Office feature extractor (`oletools`) and the
  Office feature tables into `detector.py`.
- **Research code, not an antivirus.** It demonstrates the method on a specific corpus and operating
  point; it is not hardened for production use. Do not use it as your only line of defence.
- At ε = 1% the clean false-positive rate is *bounded*, not zero; expect occasional benign files to be
  flagged, as the guarantee allows.
- Open malicious PDFs only in a safe, isolated environment.

---

## Citation

D. Sharma and M. H. Devare, "AEGIS — A Conformal Cross-View Veto with Multi-Objective One-Way Features
for Robust Document Malware Detection," submitted to *Journal of Information Security and
Applications* (Elsevier), 2026.

## License

MIT — see [LICENSE](LICENSE). You are free to change this to a licence that suits your institution.
