"""AEGIS Office detector (Word .doc / Excel .xls, OLE).

Rebuilds the fold-0 "rob" conformal cross-view veto detector for Word or Excel
from the bundled two-view feature table + keyword table, then classifies a raw
OLE Office file uploaded at run time. Two views: structure (s_*) and macro
(m_* + k_*). See office_extract.py for how live features are produced.
"""
import os
import json
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from .cveto import fit_view, VetoDetector, p_values
from .office_extract import extract_office

HERE = os.path.dirname(os.path.abspath(__file__))
ODATA = os.path.join(HERE, "..", "data", "office")
EPS = 0.05
NF = 5
ROLE = {"off": 0, "free": 1, "mono": 2}
DROP = ["filename", "label", "s_is_ole", "s_is_zip", "s_is_word", "s_is_excel", "m_vba_stomping"]


def nice(c):
    if c.startswith("s_"):
        return "struct: " + c[2:].replace("_", " ")
    if c.startswith("m_"):
        return "macro: " + c[2:].replace("_", " ")
    if c.startswith("k_"):
        return "kw: " + c[2:].replace("_", " ")
    return c


def _load(fmt):
    d = pd.read_csv(os.path.join(ODATA, "office_raw_twoview.csv"), low_memory=False)
    d = d[d["error"].isna()].drop(columns=["error", "m_parse_error"], errors="ignore")
    d = d[(d.s_is_word == 1) if fmt == "word" else ((d.s_is_excel == 1) & (d.s_is_word != 1))]
    kb = pd.read_csv(os.path.join(ODATA, "benignFeatures.csv"))
    km = pd.read_csv(os.path.join(ODATA, "maliciousFeatures.csv"))
    k = pd.concat([kb, km], ignore_index=True)
    k.columns = [c.strip() for c in k.columns]
    k = k.drop_duplicates("filename").set_index("filename")
    k.columns = ["k_" + c.replace(" ", "_").replace(".", "_") for c in k.columns]
    d = d.join(k, on="filename")
    y = d["label"].astype(int).values
    ids = d["filename"].astype(str).str.replace(r"\.\w+$", "", regex=True).values
    X = d.drop(columns=[c for c in DROP if c in d]).astype(float).reset_index(drop=True)
    return X, y, ids


def _load_ooxml():
    """OOXML (.docx/.xlsx, ZIP container) rows + macro view only.

    The structure view is OLE-specific (olefile) and is all-NaN for OOXML, so it is
    excluded; the macro view (olevba m_* + k_*) is container-agnostic and fully
    populated for these files. Validated separately (see Paper3 results)."""
    d = pd.read_csv(os.path.join(ODATA, "office_raw_twoview.csv"), low_memory=False)
    d = d[d["error"].isna()].drop(columns=["error", "m_parse_error"], errors="ignore")
    d = d[d.s_is_zip == 1]
    kb = pd.read_csv(os.path.join(ODATA, "benignFeatures.csv"))
    km = pd.read_csv(os.path.join(ODATA, "maliciousFeatures.csv"))
    k = pd.concat([kb, km], ignore_index=True)
    k.columns = [c.strip() for c in k.columns]
    k = k.drop_duplicates("filename").set_index("filename")
    k.columns = ["k_" + c.replace(" ", "_").replace(".", "_") for c in k.columns]
    d = d.join(k, on="filename")
    y = d["label"].astype(int).values
    ids = d["filename"].astype(str).str.replace(r"\.\w+$", "", regex=True).values
    macro_cols = [c for c in d.columns
                  if (c.startswith("m_") or c.startswith("k_")) and c != "m_vba_stomping"]
    X = d[macro_cols].astype(float).reset_index(drop=True)
    return X, y, ids


class AegisOffice:
    def __init__(self, fmt, verbose=True):
        assert fmt in ("word", "excel")
        self.fmt = fmt
        if verbose:
            print(f"[AEGIS] rebuilding the fold-0 'rob' {fmt} detector ...", flush=True)
        X, y, ids = _load(fmt)
        self.cols = list(X.columns)
        self.Xn = X.values.astype(float)
        self.y = y
        self.view_names = ["structure", "macro"]
        self.VIEWS = {"structure": [c for c in self.cols if c.startswith("s_")],
                      "macro": [c for c in self.cols if c.startswith("m_") or c.startswith("k_")]}
        groups = pd.factorize(np.array(ids))[0]

        design = json.load(open(os.path.join(ODATA, f"nsga_{fmt}.json")))
        des = [c for c in design if c["fold"] == 0 and c["pick"] == "rob"][0]
        self.lam = des["lam"]

        outer = StratifiedGroupKFold(NF, shuffle=True, random_state=0)
        tr, te = list(outer.split(self.Xn, y, groups))[0]
        inner = StratifiedGroupKFold(10, shuffle=True, random_state=1)
        parts = [tr[b] for _, b in inner.split(self.Xn[tr], y[tr], groups[tr])]
        cal = np.concatenate(parts[0:2])
        train = np.concatenate(parts[5:])
        cal_b = self.Xn[cal][y[cal] == 0]

        models, cidx = [], []
        for vn in self.view_names:
            roles = des["features"][vn]
            on = [self.cols.index(c) for c in self.VIEWS[vn] if ROLE[roles.get(c, "off")] > 0]
            mono = [1 if roles.get(self.cols[ci]) == "mono" else 0 for ci in on]
            models.append(fit_view(self.Xn[train][:, on], y[train], mono=mono))
            cidx.append(on)
        self.cidx = cidx
        self.det = VetoDetector(models, cidx, [self.lam * EPS, (1 - self.lam) * EPS], "rob").calibrate(cal_b, EPS)
        self.oneway = {vn: [nice(c) for c in self.VIEWS[vn] if des["features"][vn].get(c) == "mono"][:10]
                       for vn in self.view_names}
        try:
            import shap
            self.explainers = [shap.TreeExplainer(m) for m in models]
        except Exception:
            self.explainers = None
        if verbose:
            a = self.det.alphas
            print(f"[AEGIS] {fmt} ready. epsilon={EPS}, alpha_structure={a[0]:.4f}, alpha_macro={a[1]:.4f}", flush=True)

    def vector(self, name, data):
        """Feature vector (in model column order) from a raw Office file."""
        f = extract_office(name, data)
        return np.array([float(f.get(c, np.nan)) if f.get(c, None) is not None else np.nan
                         for c in self.cols], float), f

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
                shp = [dict(feature=nice(self.cols[on[j]]), contribution=float(sv[j]),
                            value=(None if np.isnan(xr[on[j]]) else float(xr[on[j]]))) for j in order]
            rep.append(dict(view=self.view_names[v], score=float(s),
                            p_value=float(p_values(det.cal[v], s)), alpha=float(det.alphas[v]),
                            rejects=bool(vm[v] < 0), shap=shp))
        return rep, bool(vm.min() < 0)

    def classify(self, name, data):
        xr, f = self.vector(name, data)
        rep, is_mal = self._view_report(xr)
        shown = {}
        for c in ["m_has_vba", "m_n_modules", "m_olevba_autoexec", "m_olevba_suspicious",
                  "m_olevba_ioc", "s_has_vba_storage", "s_n_streams", "k_auto_open",
                  "k_workbook_open", "k_shell", "k_createobject", "k_chr"]:
            if c in f and f.get(c) is not None:
                v = f[c]
                shown[nice(c)] = int(v) if isinstance(v, (int, float)) and float(v).is_integer() else v
        which = [r["view"] for r in rep if r["rejects"]]
        return dict(
            verdict="Malicious" if is_mal else "Benign",
            flagged_by=which, epsilon=EPS, format=self.fmt,
            features=shown, views=rep,
        )


class AegisOOXML(AegisOffice):
    """Macro-view conformal detector for modern OOXML (.docx / .xlsx).

    OOXML is a ZIP/OOXML container, not OLE, so the structure view does not apply;
    this detector uses the single container-agnostic macro view (olevba m_* + k_*),
    which runs identically on .doc/.xls and .docx/.docm/.xlsx/.xlsm. The whole
    epsilon budget goes to the one view (clean FPR <= epsilon by the same conformal
    rule). Validated separately with leakage-free grouped 5-fold CV:
    accuracy 94.1%, TPR 93.8%, FPR 5.0% (eps=0.05, n=2717)."""

    def __init__(self, verbose=True):
        self.fmt = "ooxml"
        if verbose:
            print("[AEGIS] rebuilding the OOXML macro-view detector ...", flush=True)
        X, y, ids = _load_ooxml()
        self.cols = list(X.columns)
        self.Xn = X.values.astype(float)
        self.y = y
        self.view_names = ["macro"]
        self.VIEWS = {"macro": list(self.cols)}
        groups = pd.factorize(np.array(ids))[0]

        outer = StratifiedGroupKFold(NF, shuffle=True, random_state=0)
        tr, te = list(outer.split(self.Xn, y, groups))[0]
        inner = StratifiedGroupKFold(10, shuffle=True, random_state=1)
        parts = [tr[b] for _, b in inner.split(self.Xn[tr], y[tr], groups[tr])]
        cal = np.concatenate(parts[0:3])     # 30% calibration (larger -> stable conformal threshold)
        train = np.concatenate(parts[3:])    # 70% train (OOXML uses no NSGA split, unlike OLE)
        cal_b = self.Xn[cal][y[cal] == 0]

        on = list(range(len(self.cols)))           # all macro features, free roles
        model = fit_view(self.Xn[train][:, on], y[train])
        self.cidx = [on]
        self.det = VetoDetector([model], [on], [EPS], "ooxml-macro").calibrate(cal_b, EPS)
        self.oneway = {"macro": []}
        try:
            import shap
            self.explainers = [shap.TreeExplainer(model)]
        except Exception:
            self.explainers = None
        if verbose:
            print(f"[AEGIS] OOXML ready. epsilon={EPS}, alpha_macro={self.det.alphas[0]:.4f}", flush=True)
