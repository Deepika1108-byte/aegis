# AEGIS — Document Malware Detector

**Adversarially-robust Explainable Guard via Independent Subspaces.**
A robust, explainable detector for malicious **PDF, Word and Excel** documents, with a formal bound
on its clean false-positive rate. This repository implements the method from the author's PhD work
(Paper 3).

Unlike a static demo, this app runs the **real pipeline on files you upload**: it extracts features
from the raw bytes, scores two independent views, converts each score into a split-conformal
p-value, and flags the file if *either* view rejects it. Verdict, per-view p-values and SHAP
explanations are computed on the spot.

Supported file types: **PDF**, and legacy **OLE** Word (`.doc`) and Excel (`.xls`). (Modern OOXML
`.docx`/`.xlsx` is not supported yet.)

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
python -m aegis.cli classify sample.pdf          # PDF, .doc or .xls -> verdict + p-values + SHAP
python -m aegis.cli attack   sample.pdf          # budget-20 add-only evasion attack (PDF; needs pikepdf)
python -m aegis.cli selftest-office  /dir/of/real/office/files   # validate the Word/Excel extractor
```

---

## Deploy a live URL

GitHub **Pages cannot host this** — Pages serves static files only, and this app needs Python to run
the detector. Deploy it to a free Python host instead; both options below run the full pipeline
(PDF + Word + Excel) straight from this repo.

**Hugging Face Spaces (recommended — free, 16 GB RAM, handles all three detectors):**
1. huggingface.co → **New Space** → SDK **Docker**.
2. Push this repo to the Space's git remote (or point the Space at this GitHub repo). The `Dockerfile`
   is detected automatically; the app serves on port 7860.
3. Open the Space URL (`https://huggingface.co/spaces/<you>/aegis`).

**Render (one-click from GitHub via `render.yaml`):**
1. render.com → **New → Blueprint** → pick `Deepika1108-byte/aegis`. It reads `render.yaml`.
2. Deploy on the **Free** plan → you get `https://aegis-xxxx.onrender.com`.
3. Note: the free tier has 512 MB RAM (enough for PDF; loading Word *and* Excel may need a larger
   instance) and sleeps after ~15 min idle, so the first visit takes ~1 min to wake.

On any host the first request is slow while the detector is built from the bundled data; after that
it's immediate. (Local production run: `gunicorn server.app:app -b 0.0.0.0:7860 -w 1 -t 300`.)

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

**Normalisation (on by default).** Packing a PDF's objects into compressed object streams hides
`/JavaScript` and `/OpenAction` from raw-byte keyword counts without changing what the file does.
The live detector therefore re-saves every PDF with its object streams unpacked (`pikepdf`) before
extracting features, and its conformal thresholds are set on *normalised* clean calibration files
(`data/features_normalised.csv`, built with `tools/make_normalised_features.py`); the view models are
unchanged. On the real CIC-Evasive-PDFMal2022 files (seed 0, five folds) this keeps the clean FPR at
0.5% and catches 96.8% of caught malware after an object-stream + add-only attack, against 19.6%
without it. Set `AEGIS_NORMALISE=0` to run the original detector of the paper.

### Word & Excel

For OLE `.doc`/`.xls` files the two views are **structure** (container and metadata, from `olefile`)
and **macro** (VBA code features from `olevba`, plus keyword counts). Each gets its own conformal
threshold and the same cross-view veto applies, at ε = 5%.

A note on fidelity, in the interest of honesty: the **structure (`s_`)** and **macro (`m_`)** features
are produced by the *identical* code that built the training table, so they match by construction.
The **keyword (`k_`)** features — counts of `auto_open`, `shell`, `createobject`, `chr`, … — were
originally supplied by the source dataset's own feature file and are **reproduced here** with
`olevba`. Before relying on the Word/Excel verdicts (e.g. for a demo), validate that reproduction:

```bash
python -m aegis.cli selftest-office  /path/to/real/office/files
```

Point it at a folder of the real Koutsokostas et al. dataset files (Zenodo record 4559436). It
re-extracts features live and compares them, by filename, to the bundled training rows — reporting
how closely `s_`/`m_` (should be ~100%) and `k_` match. The Word and Excel detectors themselves were
rebuilt from the bundled tables and reproduce the paper's accuracy (Word ≈ 99%, Excel ≈ 95–96%).

---

## Repository layout

```
aegis/
  route.py            picks the detector for an uploaded file (PDF / .doc / .xls)
  detector.py         PDF: rebuilds the fold-0 "rob" detector; classify() / attack()
  extract.py          raw-PDF feature extractor (pdfid-style counts + pypdf fields)
  office_detector.py  Word/Excel: rebuilds the fold-0 "rob" detector; classify()
  office_extract.py   OLE feature extractor (structure + macro + reproduced keywords)
  selftest.py         validates the live Office features against the training rows
  cveto.py            conformal p-values, view models, cross-view veto
  real_edits.py       add-only PDF edits used by the attack demo
  cli.py              command-line interface
server/
  app.py              Flask app: /api/classify, /api/attack
  static/index.html   the web UI
data/
  features_all.csv    features of 5,000 real CIC-Evasive-PDFMal2022 PDFs
  nsga_chosen.json    PDF NSGA-II designs; this app uses fold-0 "rob"
  office/             office_raw_twoview.csv, benign/maliciousFeatures.csv, nsga_word/excel.json
run.py                launches the web app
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

- **File types:** PDF and legacy OLE `.doc`/`.xls`. Modern OOXML `.docx`/`.xlsx` is not supported yet.
- **Word/Excel keyword features are reproduced, not original.** The `s_`/`m_` features match the
  training extractor exactly; the `k_` keyword features are recomputed with `olevba`. Validate them
  with `selftest-office` before relying on Word/Excel verdicts (see above).
- **Research code, not an antivirus.** It demonstrates the method on a specific corpus and operating
  point; it is not hardened for production use. Do not use it as your only line of defence.
- **Word/Excel files without macros are not scored.** Every benign `.doc`/`.xls` in the training
  corpus carries a VBA project, so the detector learned "no VBA" as a malicious sign and flagged
  ordinary macro-free files (for example, files saved from LibreOffice). An OLE file with no VBA, no
  Excel 4.0 (XLM) macros, no embedded OLE objects (`ObjectPool`) and no encryption is now reported
  **Benign** without scoring, with a note saying so. In the training corpus this gate lets through 4 of
  12,918 malicious OLE files (0.03%) and none of the files that carry XLM macros, embedded objects or
  encryption. Threats without macros (DDE fields, document exploits) remain out of scope.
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
