# -*- coding: utf-8 -*-
"""train_url_v4_compare.py — Sızıntısız split'te 6 algoritmanın adil kıyası.

Kural: model ve eşik seçimi YALNIZCA val üzerinde. Test seti tek kez, en sonda.
Metrikler: ROC-AUC, PR-AUC, recall@FPR<=1%, FPR@recall>=95%, F1, Brier, ECE, tek-satır gecikme.
"""
import os, sys, json, time, math
import numpy as np
import joblib
from sklearn.metrics import roc_auc_score, average_precision_score, roc_curve, brier_score_loss
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.utils.class_weight import compute_sample_weight

BASE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(BASE, "url_v4_model_compare.json")
ART = os.path.join(BASE, "..", "models", "url_v4_best.pkl")

def ece(y, p, bins=15):
    y = np.asarray(y); p = np.asarray(p)
    edges = np.linspace(0, 1, bins + 1)
    tot = 0.0
    for i in range(bins):
        m = (p >= edges[i]) & (p < edges[i + 1] if i < bins - 1 else p <= 1.0)
        if m.sum() == 0: continue
        tot += m.mean() * abs(y[m].mean() - p[m].mean())
    return float(tot)

def recall_at_fpr(y, p, max_fpr=0.01):
    fpr, tpr, thr = roc_curve(y, p)
    ok = fpr <= max_fpr
    if not ok.any(): return 0.0, 1.0
    i = int(np.argmax(np.where(ok, tpr, -1)))
    return float(tpr[i]), float(thr[i])

def fpr_at_recall(y, p, min_recall=0.95):
    fpr, tpr, thr = roc_curve(y, p)
    ok = tpr >= min_recall
    if not ok.any(): return 1.0, 0.0
    i = int(np.argmin(np.where(ok, fpr, 2)))
    return float(fpr[i]), float(thr[i])

def point_metrics(y, p, thr):
    pr = (p >= thr).astype(int)
    tp = int(((y == 1) & (pr == 1)).sum()); tn = int(((y == 0) & (pr == 0)).sum())
    fp = int(((y == 0) & (pr == 1)).sum()); fn = int(((y == 1) & (pr == 0)).sum())
    rec = tp / max(1, tp + fn); fpr = fp / max(1, fp + tn); prec = tp / max(1, tp + fp)
    return {"precision": round(prec, 4), "recall": round(rec, 4), "fpr": round(fpr, 4),
            "f1": round(2 * prec * rec / max(1e-9, prec + rec), 4), "tp": tp, "tn": tn, "fp": fp, "fn": fn}

def full_eval(y, p, thr):
    rec1, thr1 = recall_at_fpr(y, p, 0.01)
    fpr95, _ = fpr_at_recall(y, p, 0.95)
    return {"n": int(len(y)), "pos_rate": round(float(np.mean(y)), 4),
            "roc_auc": round(float(roc_auc_score(y, p)), 4),
            "pr_auc": round(float(average_precision_score(y, p)), 4),
            "recall_at_fpr1": round(rec1, 4), "thr_at_fpr1": round(float(thr1), 4),
            "fpr_at_recall95": round(fpr95, 4),
            "brier": round(float(brier_score_loss(y, p)), 4), "ece": round(ece(y, p), 4),
            "@thr": point_metrics(y, p, thr)}

def choose_thr(y, p, max_fpr=0.01):
    """Val'de FPR<=1% iken recall'u maksimize eden eşik; bulunamazsa en iyi F1."""
    fpr, tpr, thr = roc_curve(y, p)
    ok = fpr <= max_fpr
    if ok.any():
        cand = [(tpr[i], -fpr[i], thr[i]) for i in range(len(thr)) if ok[i]]
        cand.sort(reverse=True)
        return float(cand[0][2]), "recall@FPR<=1%"
    best = max(((2 * t * (1 - f) / max(1e-9, t + 1 - f), t, thr[i])
                for i, (t, f) in enumerate(zip(tpr, fpr))), default=(0, 0, 0.5))
    return float(best[2]), "best_f1_fallback"

def latency_ms(predict_fn, x1, n=200):
    predict_fn(x1)
    ts = []
    for _ in range(n):
        t0 = time.perf_counter(); predict_fn(x1); ts.append((time.perf_counter() - t0) * 1000)
    ts.sort()
    return {"p50": round(ts[len(ts) // 2], 3), "p95": round(ts[int(n * 0.95)], 3)}

def main():
    d = np.load(os.path.join(BASE, "url_v4_grouped.npz"))
    Xtr, ytr = d["Xtr"].astype(np.float32), d["ytr"].astype(int)
    Xva, yva = d["Xva"].astype(np.float32), d["yva"].astype(int)
    Xte, yte = d["Xte"].astype(np.float32), d["yte"].astype(int)
    print(f"train {Xtr.shape} val {Xva.shape} test {Xte.shape} | val pos {yva.mean():.3f} test pos {yte.mean():.3f}", flush=True)

    results = {}
    fitted = {}
    def run(name, fit_fn, predict_fn):
        print(f"\n=== {name} ===", flush=True)
        t0 = time.time()
        model = fit_fn()
        fit_s = time.time() - t0
        pva = predict_fn(model, Xva)
        pte = predict_fn(model, Xte)
        thr, how = choose_thr(yva, pva)
        res = {"fit_s": round(fit_s, 1), "thr": thr, "thr_rule": how,
               "val": full_eval(yva, pva, thr), "test": full_eval(yte, pte, thr),
               "latency_1row_ms": latency_ms(lambda x: predict_fn(model, x), Xte[:1])}
        # kalibrasyon (isotonic val'de öğrenilir, test'te ölçülür)
        iso = IsotonicRegression(out_of_bounds="clip").fit(pva, yva)
        pte_c = iso.predict(pte)
        res["test_calibrated"] = {"brier": round(float(brier_score_loss(yte, pte_c)), 4),
                                  "ece": round(ece(yte, pte_c), 4),
                                  "brier_raw": res["test"]["brier"], "ece_raw": res["test"]["ece"]}
        results[name] = res
        fitted[name] = (model, iso, thr)
        print(f"  fit {fit_s:.1f}s | val PR-AUC {res['val']['pr_auc']:.4f} | test PR-AUC {res['test']['pr_auc']:.4f} "
              f"| recall@FPR1 {res['test']['recall_at_fpr1']:.4f} | FPR {res['test']['@thr']['fpr']:.4f} "
              f"| p50 {res['latency_1row_ms']['p50']}ms", flush=True)

    import lightgbm as lgb
    run("LightGBM",
        lambda: lgb.LGBMClassifier(n_estimators=600, learning_rate=0.06, num_leaves=63,
                                   subsample=0.9, colsample_bytree=0.9, class_weight="balanced",
                                   random_state=42, n_jobs=8, verbose=-1).fit(Xtr, ytr),
        lambda m, X: m.predict_proba(X)[:, 1])

    import xgboost as xgb
    run("XGBoost",
        lambda: xgb.XGBClassifier(n_estimators=600, learning_rate=0.06, max_depth=8,
                                  subsample=0.9, colsample_bytree=0.9, tree_method="hist",
                                  scale_pos_weight=float((ytr == 0).sum() / max(1, (ytr == 1).sum())),
                                  random_state=42, n_jobs=8, eval_metric="logloss").fit(Xtr, ytr),
        lambda m, X: m.predict_proba(X)[:, 1])

    from catboost import CatBoostClassifier
    run("CatBoost",
        lambda: CatBoostClassifier(iterations=600, learning_rate=0.08, depth=8,
                                   auto_class_weights="Balanced", random_seed=42,
                                   thread_count=8, verbose=False).fit(Xtr, ytr),
        lambda m, X: m.predict_proba(X)[:, 1])

    run("RandomForest",
        lambda: RandomForestClassifier(n_estimators=200, min_samples_leaf=5, max_features="sqrt",
                                       n_jobs=8, random_state=42, class_weight="balanced_subsample").fit(Xtr, ytr),
        lambda m, X: m.predict_proba(X)[:, 1])

    run("HistGradientBoosting",
        lambda: HistGradientBoostingClassifier(max_iter=400, learning_rate=0.08, max_leaf_nodes=63,
                                               class_weight="balanced", random_state=42).fit(Xtr, ytr),
        lambda m, X: m.predict_proba(X)[:, 1])

    # ── SEÇİM: val PR-AUC + val recall@FPR1 ──────────────────────
    def key(n):
        r = results[n]["val"]
        return (r["pr_auc"], r["recall_at_fpr1"])
    best_name = max(results, key=key)
    print(f"\nSEÇİLEN MODEL (val PR-AUC): {best_name}", flush=True)

    model, iso, thr = fitted[best_name]
    joblib.dump({"model": model, "calibrator": iso, "threshold": float(thr), "name": best_name,
                 "features": "url_v4_grouped", "metrics": results[best_name]}, ART)
    print("KAYDEDİLDİ:", ART, flush=True)

    # gerçekçi prior (test pozitif oranı %10'a indirilerek) — dağıtım önceli tahmini
    rng = np.random.default_rng(5)
    pos_idx = np.where(yte == 1)[0]; neg_idx = np.where(yte == 0)[0]
    n_pos = min(len(pos_idx), int(len(neg_idx) * 0.111))
    sub = np.concatenate([rng.choice(pos_idx, n_pos, replace=False), neg_idx])
    p_all = fitted[best_name][0].predict_proba(Xte)[:, 1]
    real = point_metrics(yte[sub], p_all[sub], thr)
    results["realistic_prior_10pct"] = {"model": best_name, "thr": thr, **real}
    print(f"Gerçekçi prior (%10 pozitif): precision {real['precision']:.4f} recall {real['recall']:.4f} "
          f"FPR {real['fpr']:.4f}", flush=True)

    results["selection"] = {"best": best_name, "rule": "val PR-AUC (eşzamanlı recall@FPR1)",
                            "splits": {"train": int(len(ytr)), "val": int(len(yva)), "test": int(len(yte))}}
    json.dump(results, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("KAYDEDİLDİ:", OUT, flush=True)

if __name__ == "__main__":
    main()
