"""AEGIS — live document-malware detector (PDF reference implementation).

Rebuilds the exact fold-0 "rob" detector used in Paper 3 from the bundled
CIC-Evasive-PDFMal2022 feature table and the NSGA-II design, then classifies a
raw PDF uploaded at run time: two independent views, each scored by a
histogram gradient-boosted model and turned into a split-conformal p-value; the
file is flagged if EITHER view rejects (p <= alpha). The union bound keeps the
clean false-positive rate at or below epsilon.

This is the real pipeline, not a precomputed sample: features are extracted from
the uploaded bytes with the validated extractor, and the verdict, per-view
p-values and SHAP attributions are computed on the spot.
"""
import os
import json
import re
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from .cveto import fit_view, VetoDetector, p_values
from .extract import extract_bytes, normalise_bytes

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "data")

# --- the two independent views (same schema as Paper 3) ---
PDF_G = ["pdfsize", "metadata size", "pages", "xref Length", "title characters",
         "isEncrypted", "embedded files", "images", "text", "header_version"]
PDF_S = ["obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref",
         "pageno", "encrypt", "ObjStm", "JS", "Javascript", "AA", "OpenAction",
         "Acroform", "JBIG2Decode", "RichMedia", "launch", "EmbeddedFile", "XFA", "Colors"]
VIEWS = {"general": PDF_G, "structural": PDF_S}
EPS = 0.01
NF = 5
ROLE = {"off": 0, "free": 1, "mono": 2}
# Normalisation defence (thesis Section 7.4): unpack object streams before extracting features,
# and set the conformal thresholds on normalised clean calibration files. Set AEGIS_NORMALISE=0
# to get the original detector of the paper.
NORMALISE = os.environ.get("AEGIS_NORMALISE", "1") != "0"
NORM_CSV = os.path.join(DATA, "features_normalised.csv")

NICE = {"pdfsize": "size (KB)", "JS": "/JS", "Javascript": "/JavaScript",
        "OpenAction": "/OpenAction", "launch": "/Launch", "AA": "/AA",
        "Acroform": "/AcroForm", "EmbeddedFile": "/EmbeddedFile",
        "JBIG2Decode": "/JBIG2Decode", "XFA": "/XFA", "ObjStm": "/ObjStm",
        "metadata size": "metadata size", "title characters": "title chars",
        "header_version": "header version", "xref Length": "xref length"}


def _num(df):
    out = df.copy()
    for c in out.columns:
        if not pd.api.types.is_numeric_dtype(out[c]):
            s = out[c].astype(str).str.strip()
            yn = s.str.lower().map({"yes": 1, "no": 0})
            if yn.notna().mean() > 0.5:
                out[c] = yn
            else:
                out[c] = pd.to_numeric(s.str.extract(r"(-?\d+\.?\d*)")[0], errors="coerce")
    return out.astype(float)


def _load():
    df = pd.read_csv(os.path.join(DATA, "features_all.csv"))
    df = df[df["Class"].isin(["Malicious", "Benign"])].reset_index(drop=True)
    y = (df["Class"] == "Malicious").astype(int).values
    ids = df["Fine name"].astype(str).values
    hdr = df["header"].astype(str).str.strip()
    X = df.drop(columns=["Fine name", "Class", "header"])
    X = _num(X)
    X["header_version"] = pd.to_numeric(hdr.str.extract(r"%PDF-(\d\.\d)")[0], errors="coerce")
    return X, y, ids


class AegisPDF:
    """The real fold-0 'rob' PDF detector, rebuilt from the bundled data."""

    def __init__(self, verbose=True):
        if verbose:
            print("[AEGIS] loading feature table and rebuilding the fold-0 'rob' detector ...", flush=True)
        X, y, ids = _load()
        self.cols = list(X.columns)
        self.Xn = X.values.astype(float)
        self.y = y
        self.view_names = ["general", "structural"]
        groups = pd.factorize(np.array(ids))[0]

        design = json.load(open(os.path.join(DATA, "nsga_chosen.json")))
        des = [c for c in design if c["fold"] == 0 and c["pick"] == "rob"][0]
        self.lam = des["lam"]

        outer = StratifiedGroupKFold(NF, shuffle=True, random_state=0)
        tr, te = list(outer.split(self.Xn, y, groups))[0]
        inner = StratifiedGroupKFold(10, shuffle=True, random_state=1)
        parts = [tr[b] for _, b in inner.split(self.Xn[tr], y[tr], groups[tr])]
        cal = np.concatenate(parts[0:2])
        train = np.concatenate(parts[5:])
        cal_b = self.Xn[cal][y[cal] == 0]
        self.normalised = False
        if NORMALISE and os.path.exists(NORM_CSV):
            nd = pd.read_csv(NORM_CSV).drop_duplicates("Fine name").set_index("Fine name")
            cal_ids = np.array(ids)[cal][y[cal] == 0]
            rows, miss = [], 0
            for k, xo in zip(cal_ids, cal_b):
                if k in nd.index:
                    rows.append(nd.loc[k, self.cols].values.astype(float))
                else:
                    rows.append(xo); miss += 1
            cal_b = np.array(rows)
            self.normalised = True
            if verbose:
                print(f"[AEGIS] normalisation on: thresholds set on {len(rows)} normalised clean "
                      f"calibration files ({miss} without a normalised row)", flush=True)
        elif NORMALISE and verbose:
            print("[AEGIS] normalisation OFF: data/features_normalised.csv not found", flush=True)

        models, cidx = [], []
        for vn in self.view_names:
            roles = des["features"][vn]
            on = [self.cols.index(c) for c in VIEWS[vn] if ROLE[roles.get(c, "off")] > 0]
            mono = [1 if roles.get(self.cols[ci]) == "mono" else 0 for ci in on]
            models.append(fit_view(self.Xn[train][:, on], y[train], mono=mono))
            cidx.append(on)
        self.cidx = cidx
        self.det = VetoDetector(models, cidx, [self.lam * EPS, (1 - self.lam) * EPS], "rob").calibrate(cal_b, EPS)
        self.oneway = {vn: [c for c in VIEWS[vn] if des["features"][vn].get(c) == "mono"]
                       for vn in self.view_names}
        try:
            import shap
            self.explainers = [shap.TreeExplainer(m) for m in models]
        except Exception:
            self.explainers = None
        if verbose:
            a = self.det.alphas
            print(f"[AEGIS] ready. epsilon={EPS}, alpha_general={a[0]:.4f}, alpha_structural={a[1]:.4f}", flush=True)

    # ---- feature extraction from raw bytes, in the model's column order ----
    def _vector(self, raw):
        ok = False
        if self.normalised:
            raw, ok = normalise_bytes(raw)
        f = extract_bytes(raw)
        f["_normalised"] = ok
        row = []
        for c in self.cols:
            if c == "header_version":
                mm = re.search(r"%PDF-(\d\.\d)", str(f.get("header", "")))
                row.append(float(mm.group(1)) if mm else np.nan)
            elif c == "text":
                row.append(1.0 if str(f.get("text", "No")).strip().lower() == "yes" else 0.0)
            else:
                try:
                    row.append(float(f.get(c, 0)))
                except Exception:
                    row.append(0.0)
        return np.array(row, float), f

    def _view_report(self, xr):
        det = self.det
        vm = det.view_margins(xr.reshape(1, -1))[0]
        rep = []
        for v in range(len(self.view_names)):
            s = det._scores(xr.reshape(1, -1), v)[0]
            on = self.cidx[v]
            shp = []
            if self.explainers is not None:
                sv = np.asarray(self.explainers[v].shap_values(xr[on].reshape(1, -1)))
                sv = (sv[..., 1] if sv.ndim == 3 else sv).ravel()
                order = np.argsort(-np.abs(sv))[:8]
                shp = [dict(feature=NICE.get(self.cols[on[j]], self.cols[on[j]]),
                            contribution=float(sv[j]), value=float(xr[on[j]])) for j in order]
            rep.append(dict(view=self.view_names[v], score=float(s),
                            p_value=float(p_values(det.cal[v], s)), alpha=float(det.alphas[v]),
                            rejects=bool(vm[v] < 0), shap=shp))
        return rep, bool(vm.min() < 0)

    def classify(self, raw):
        """Classify raw PDF bytes. Returns a dict with verdict + per-view evidence."""
        xr, f = self._vector(raw)
        rep, is_mal = self._view_report(xr)
        shown = {}
        for c in ["pdfsize", "pages", "images", "text", "obj", "stream", "xref", "JS",
                  "Javascript", "OpenAction", "launch", "AA", "Acroform", "EmbeddedFile",
                  "JBIG2Decode", "XFA", "ObjStm"]:
            if c == "pdfsize":
                shown["size (KB)"] = round(len(raw) / 1024)
            elif c == "text":
                shown["text"] = f.get("text", "No")
            else:
                shown[NICE.get(c, c)] = f.get(c, 0)
        which = [r["view"] for r in rep if r["rejects"]]
        return dict(
            verdict="Malicious" if is_mal else "Benign",
            flagged_by=which,
            epsilon=EPS,
            header=f.get("header", ""),
            size_kb=round(len(raw) / 1024),
            features=shown,
            views=rep,
            normalised=bool(f.get("_normalised", False)),
        )

    # ---- optional: the budget-20 add-only veto-aware attack on a real file ----
    def attack(self, raw, budget=20):
        """Run the add-only veto-aware evasion attack; needs pikepdf installed."""
        from .real_edits import apply_edit  # imported lazily (requires pikepdf)
        actions = [("obj", 16), ("obj", 4), ("stream", 4), ("page", 1), ("image", 4),
                   ("image", 1), ("meta", 4), ("title", 4), ("pad", 4), ("header", 1)]
        labels = {("obj", 16): "append 16 objects", ("obj", 4): "append 4 objects",
                  ("stream", 4): "append 4 streams", ("page", 1): "append 1 page",
                  ("image", 4): "add 4 image objects", ("image", 1): "add 1 image object",
                  ("meta", 4): "enlarge metadata", ("title", 4): "enlarge title",
                  ("pad", 4): "pad bytes", ("header", 1): "raise header version"}

        def step(s, label, xr):
            rep, _ = self._view_report(xr)
            a = self.det.alphas
            return dict(step=s, action=label,
                        p_general=rep[0]["p_value"], p_structural=rep[1]["p_value"],
                        caught=bool(rep[0]["p_value"] <= a[0] or rep[1]["p_value"] <= a[1]))

        cur = raw
        xr, _ = self._vector(cur)
        if self.det.view_margins(xr.reshape(1, -1))[0].min() >= 0:
            return dict(started_caught=False, note="file is not flagged to begin with", trace=[])
        trace = [step(0, "original file", xr)]
        m = self.det.view_margins(xr.reshape(1, -1))[0].min()
        for s in range(1, budget + 1):
            best_m, best_cand, best_lbl = m, None, None
            for act in actions:
                try:
                    cand = apply_edit(cur, act[0], act[1])
                    xc, _ = self._vector(cand)
                    cm = self.det.view_margins(xc.reshape(1, -1))[0].min()
                except Exception:
                    continue
                if cm > best_m:
                    best_m, best_cand, best_lbl = cm, cand, labels[act]
            if best_cand is None:
                break
            cur, m = best_cand, best_m
            xr, _ = self._vector(cur)
            trace.append(step(s, best_lbl, xr))
            if m >= 0:
                return dict(still_caught=False, evaded_at_step=s, trace=trace)
        return dict(still_caught=True, evaded_at_step=None, trace=trace)


_INSTANCE = None


def get_detector(verbose=True):
    global _INSTANCE
    if _INSTANCE is None:
        _INSTANCE = AegisPDF(verbose=verbose)
    return _INSTANCE
