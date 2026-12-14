"""Build data/features_normalised.csv: the model's feature vector of every bundled PDF after
normalisation (object streams unpacked), used to set the conformal thresholds of the live detector.

    python tools/make_normalised_features.py --pdfdir RAW_MALICIOUS --bendir RAW_BENIGN

Files are matched to data/features_all.csv by name (malicious: SHA-256; benign: original name),
with or without a .pdf extension.
"""
import argparse, os, sys, warnings, logging
import pandas as pd
warnings.filterwarnings("ignore"); logging.getLogger("pypdf").setLevel(logging.CRITICAL)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from aegis.detector import _load, DATA, AegisPDF  # noqa: E402
from aegis.extract import normalise_bytes  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--pdfdir", required=True); ap.add_argument("--bendir", required=True)
a = ap.parse_args()
paths = {}
for d in (a.pdfdir, a.bendir):
    for root, _, files in os.walk(d):
        for f in files:
            k = f[:-4] if f.lower().endswith(".pdf") else f
            paths.setdefault(k.lower(), os.path.join(root, f))
X, y, ids = _load()
cols = list(X.columns)
vec = AegisPDF.__new__(AegisPDF); vec.cols = cols; vec.normalised = False   # plain extractor
rows, miss = [], 0
for i, k in enumerate(ids):
    p = paths.get(str(k).lower())
    if p is None:
        miss += 1; continue
    raw, ok = normalise_bytes(open(p, "rb").read())
    x, _ = vec._vector(raw)
    rows.append([k, "Malicious" if y[i] else "Benign", int(ok)] + list(x))
    if (i + 1) % 500 == 0:
        print(f"  {i + 1}/{len(ids)}", flush=True)
out = pd.DataFrame(rows, columns=["Fine name", "Class", "normalised_ok"] + cols)
out.to_csv(os.path.join(DATA, "features_normalised.csv"), index=False)
print(f"wrote {len(out)} rows ({miss} files not found; {int((out.normalised_ok == 0).sum())} could not be normalised)")
