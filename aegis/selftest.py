"""Validate the live Office extractor against the bundled training rows.

The structure (s_) and macro (m_) features use the identical code that built the
training table, so they should match exactly. The keyword (k_) features are
reproduced here with olevba; this tool measures how closely that reproduction
matches the dataset's original k_ values, on real files you provide.

Usage:
    python -m aegis.cli selftest-office  /path/to/real/office/files

Point it at a folder of the real Koutsokostas et al. dataset files (download once
from Zenodo record 4559436). Files are matched to training rows by filename.
"""
import os
import numpy as np
import pandas as pd

from .office_detector import ODATA
from .office_extract import extract_office


def _reference():
    d = pd.read_csv(os.path.join(ODATA, "office_raw_twoview.csv"), low_memory=False)
    d = d[d["error"].isna()]
    kb = pd.read_csv(os.path.join(ODATA, "benignFeatures.csv"))
    km = pd.read_csv(os.path.join(ODATA, "maliciousFeatures.csv"))
    k = pd.concat([kb, km], ignore_index=True)
    k.columns = [c.strip() for c in k.columns]
    k = k.drop_duplicates("filename").set_index("filename")
    k.columns = ["k_" + c.replace(" ", "_").replace(".", "_") for c in k.columns]
    d = d.join(k, on="filename")
    return d.drop_duplicates("filename").set_index("filename")


def run(dirpath, tol=1e-6, max_files=500):
    ref = _reference()
    files = []
    for root, _, names in os.walk(dirpath):
        for n in names:
            files.append(os.path.join(root, n))
    files = files[:max_files]
    groups = {"s_": [0, 0], "m_": [0, 0], "k_": [0, 0]}  # [matches, comparisons]
    k_absdiff = []
    k_mismatch = {}
    matched = 0
    for path in files:
        name = os.path.basename(path)
        if name not in ref.index:
            continue
        try:
            data = open(path, "rb").read()
            got = extract_office(name, data)
        except Exception:
            continue
        row = ref.loc[name]
        matched += 1
        for col, val in got.items():
            if col not in ref.columns:
                continue
            g = col[:2]
            if g not in groups:
                continue
            try:
                a = float(val)
                b = float(row[col])
            except Exception:
                continue
            if np.isnan(a) and np.isnan(b):
                ok = True
            elif np.isnan(a) or np.isnan(b):
                ok = False
            else:
                ok = abs(a - b) <= tol + 1e-4 * abs(b)
            groups[g][0] += int(ok)
            groups[g][1] += 1
            if g == "k_" and not (np.isnan(a) or np.isnan(b)):
                k_absdiff.append(abs(a - b))
                if not ok:
                    k_mismatch[col] = k_mismatch.get(col, 0) + 1

    print(f"\n  matched {matched} file(s) to training rows (of {len(files)} scanned)\n")
    if matched == 0:
        print("  No filenames matched. Give a folder of the real dataset files "
              "(their names must match the training rows).\n")
        return
    for g, label in [("s_", "structure (s_)"), ("m_", "macro (m_)"), ("k_", "keyword (k_)")]:
        hit, tot = groups[g]
        if tot:
            print(f"  {label:16s}: {hit}/{tot} values match exactly ({100*hit/tot:.1f}%)")
    if k_absdiff:
        arr = np.array(k_absdiff)
        print(f"\n  keyword (k_) mean abs difference: {arr.mean():.3f}  (median {np.median(arr):.3f})")
        if k_mismatch:
            top = sorted(k_mismatch.items(), key=lambda x: -x[1])[:8]
            print("  most-divergent k_ columns:", ", ".join(f"{c}({n})" for c, n in top))
    print("\n  s_/m_ should be ~100% (identical code). If k_ is high too, the live "
          "Office detector matches the paper's model closely; if k_ is low, tell the\n"
          "  author so the keyword reproduction can be adjusted before relying on it.\n")
