"""Conformal cross-view veto, baseline detectors and the veto-aware greedy attacker.

Every detector exposes margin(X): >= 0 means the sample is accepted as benign, < 0 means flagged.
All thresholds are set with the same split-conformal rule on benign calibration scores, so every
detector runs at the same nominal false-positive rate eps.
"""
import os
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression

EPS_CLIP = 1e-6


def logit(p):
    p = np.clip(p, EPS_CLIP, 1 - EPS_CLIP)
    return np.log(p) - np.log1p(-p)


def fit_view(X, y, seed=None, mono=None):
    """mono: per-feature monotonic constraint (+1 = score may only rise when the feature rises)."""
    if seed is None:
        seed = int(os.environ.get("SEED", 0))
    m = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, early_stopping=True,
                                       validation_fraction=0.1, n_iter_no_change=10, random_state=seed,
                                       monotonic_cst=None if mono is None else list(mono))
    return m.fit(X, y)


def conformal_threshold(cal_scores, alpha):
    """Score threshold t such that  flag <=> s > t  is equivalent to  p(s) <= alpha  with
    p(s) = (1 + #{cal >= s}) / (n + 1).  Returns +inf if alpha is too small to ever flag."""
    c = np.sort(np.asarray(cal_scores))[::-1]
    n = len(c)
    k = int(np.floor(alpha * (n + 1) - 1))
    if k < 0:
        return np.inf
    return c[min(k, n - 1)]


def p_values(cal_scores, s):
    c = np.sort(np.asarray(cal_scores))
    return (1 + len(c) - np.searchsorted(c, s, side="left")) / (len(c) + 1)


class ScoreDetector:
    """One score function + one conformal threshold."""

    def __init__(self, score_fn, name):
        self.score_fn, self.name = score_fn, name

    def calibrate(self, Xcal_benign, eps):
        self.t = conformal_threshold(self.score_fn(Xcal_benign), eps)
        return self

    def margin(self, X):
        return logit(np.minimum(self.t, 1 - EPS_CLIP)) - logit(self.score_fn(X)) if np.isfinite(self.t) \
            else np.full(len(X), np.inf)


class VetoDetector:
    """Conformal cross-view veto: flag if ANY active view rejects 'benign' at its alpha_v.
    Clean benign FPR <= sum_v alpha_v (union bound, valid for any dependence between views)."""

    def __init__(self, view_models, view_cols, alphas, name):
        self.vm, self.vc, self.alphas, self.name = view_models, view_cols, alphas, name

    def _scores(self, X, v):
        return self.vm[v].predict_proba(X[:, self.vc[v]])[:, 1]

    def calibrate(self, Xcal_benign, eps=None):
        self.cal = [self._scores(Xcal_benign, v) for v in range(len(self.vm))]
        self.t = [conformal_threshold(self.cal[v], a) for v, a in enumerate(self.alphas)]
        return self

    def view_margins(self, X):
        out = []
        for v in range(len(self.vm)):
            if not np.isfinite(self.t[v]):
                out.append(np.full(len(X), np.inf)); continue
            out.append(logit(np.minimum(self.t[v], 1 - EPS_CLIP)) - logit(self._scores(X, v)))
        return np.stack(out, 1)

    def margin(self, X):
        return self.view_margins(X).min(1)


def make_baselines(Xtr, ytr, Xtune, ytune, views, view_models, prior):
    """Single-model and fusion baselines (all use the same view models where applicable)."""
    allm = fit_view(Xtr, ytr)
    vs = lambda X: [view_models[v].predict_proba(X[:, views[v]])[:, 1] for v in range(len(views))]
    b0 = logit(prior)

    def avg(X):
        return np.mean(vs(X), 0)

    def ewf(X):   # evidence-weighted fusion: weight = |view log-odds - prior log-odds| (EG-style proxy)
        L = np.stack([logit(s) for s in vs(X)], 0)
        W = np.abs(L - b0) + 1e-6
        return 1 / (1 + np.exp(-(W * L).sum(0) / W.sum(0)))

    Lt = np.stack([logit(s) for s in vs(Xtune)], 1)
    st = LogisticRegression(C=1.0, max_iter=1000).fit(Lt, ytune)

    def stack(X):
        return st.predict_proba(np.stack([logit(s) for s in vs(X)], 1))[:, 1]

    monom = fit_view(Xtr, ytr, mono=[1] * Xtr.shape[1])   # monotonic classifier (Incer et al. 2018)
    return [ScoreDetector(lambda X: allm.predict_proba(X)[:, 1], "HGB-all"),
            ScoreDetector(lambda X: monom.predict_proba(X)[:, 1], "Monotonic-HGB-all"),
            ScoreDetector(avg, "Avg-fusion"),
            ScoreDetector(ewf, "Evidence-weighted"),
            ScoreDetector(stack, "Stacking")] + \
           [ScoreDetector((lambda v: (lambda X: view_models[v].predict_proba(X[:, views[v]])[:, 1]))(v),
                          f"View{v}-only") for v in range(len(views))]


def greedy_attack(det, X, cands, budget=20, chunk=400):
    """Veto-aware greedy attacker: each step applies the feasible action that maximises the detector's
    margin (for the veto: the MINIMUM over views, so it must fool every view at once).
    Returns (detected0 mask, steps_to_evade array: -1 if not evaded within budget, final X)."""
    m0 = det.margin(X)
    det0 = m0 < 0
    steps = np.full(len(X), -1)
    Xa = X.copy()
    idx_all = np.where(det0)[0]
    for s in range(1, budget + 1):
        act = idx_all[steps[idx_all] < 0]
        if len(act) == 0:
            break
        for a in range(0, len(act), chunk):
            ii = act[a:a + chunk]
            C, V = cands(Xa[ii])                    # (k, n, d), (k, n)
            k, n, d = C.shape
            M = det.margin(C.reshape(k * n, d)).reshape(k, n)
            M[~V] = -np.inf
            best = M.argmax(0)
            Xa[ii] = C[best, np.arange(n)]
            ev = M[best, np.arange(n)] >= 0
            steps[ii[ev]] = s
    return det0, steps, Xa


def asr_at(det0, steps, b):
    d = det0.sum()
    return float(((steps > 0) & (steps <= b) & det0).sum() / d) if d else np.nan
