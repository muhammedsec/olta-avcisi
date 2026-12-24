# -*- coding: utf-8 -*-
"""train_url_v41_compare.py — v4.1 (hard-negative'li) veri setinde booster kıyası.

v4'te tüm boosterlar aynı PR-AUC'a ulaştı ve RF 25ms ile elendi.
Burada amaç: hard-negative'lerin gerçek site path'lerindeki FPR'ı düşürüp düşürmediği.
"""
import os, sys, json, time
import numpy as np
import joblib
from sklearn.isotonic import IsotonicRegression
from train_url_v4_compare import full_eval, choose_thr, point_metrics, latency_ms

BASE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(BASE, "url_v41_model_compare.json")
ART = os.path.join(BASE, "..", "models", "url_v41_best.pkl")

def main():
    d = np.load(os.path.join(BASE, "url_v41_grouped.npz"))
    Xtr, ytr = d["Xtr"].astype(np.float32), d["ytr"].astype(int)
    Xva, yva = d["Xva"].astype(np.float32), d["yva"].astype(int)
    Xte, yte = d["Xte"].astype(np.float32), d["yte"].astype(int)
    print(f"train {Xtr.shape} val {Xva.shape} test {Xte.shape} | val pos {yva.mean():.3f} test pos {yte.mean():.3f}", flush=True)

    # ürün açısından kritik test dilimleri (kaynak etiketleri)
    rows = json.load(open(os.path.join(BASE, "url_v41_test.json"), encoding="utf-8"))["test"]
    src = np.array([r["source"] for r in rows])

    import lightgbm as lgb, xgboost as xgb
    from catboost import CatBoostClassifier

    results, fitted = {}, {}
    def run(name, model, X=None):
        print(f"\n=== {name} ===", flush=True)
        t0 = time.time(); model.fit(Xtr if X is None else X, ytr); fit_s = time.time() - t0
        pva_raw, pte_raw = model.predict_proba(Xva)[:, 1], model.predict_proba(Xte)[:, 1]
        # kalibrasyon val'de öğrenilir, test'te ölçülür
        iso = IsotonicRegression(out_of_bounds="clip").fit(pva_raw, yva)
        pva, pte = iso.predict(pva_raw), iso.predict(pte_raw)
        thr, rule = choose_thr(yva, pva, 0.01)
        res = {"fit_s": round(fit_s, 1), "thr": thr, "rule": rule,
               "val": full_eval(yva, pva, thr), "test": full_eval(yte, pte, thr),
               "test_raw": {"brier": full_eval(yte, pte_raw, choose_thr(yva, pva_raw, 0.01)[0])["brier"],
                            "ece": full_eval(yte, pte_raw, choose_thr(yva, pva_raw, 0.01)[0])["ece"]},
               "latency_1row_ms": latency_ms(lambda x: model.predict_proba(x), Xte[:1])}
        # ürün dilimleri
        for name_s, mask in (("typosquat", src == "typosquat-synth"),
                             ("hardneg_paths", src == "hardneg-paths"),
                             ("tr_trusted_paths", src == "tr-trusted-paths"),
                             ("popular_paths", src == "popular-paths"),
                             ("sgb", src == "sgb")):
            if mask.sum() == 0:
                continue
            res[f"slice_{name_s}"] = point_metrics(yte[mask], pte[mask], thr)
        results[name] = res; fitted[name] = (model, iso, thr)
        ts = res.get("slice_typosquat", {}).get("recall")
        hp = res.get("slice_hardneg_paths", {}).get("fpr")
        print(f"  test PR-AUC {res['test']['pr_auc']:.4f} | rec@FPR1 {res['test']['recall_at_fpr1']:.4f} "
              f"| FPR {res['test']['@thr']['fpr']:.4f} | Brier {res['test']['brier']:.4f} "
              f"ECE {res['test']['ece']:.4f} | p50 {res['latency_1row_ms']['p50']}ms "
              f"| typosquat rec {ts} | hardneg FPR {hp}", flush=True)

    run("LightGBM", lgb.LGBMClassifier(n_estimators=600, learning_rate=0.06, num_leaves=63,
                                       subsample=0.9, colsample_bytree=0.9, class_weight="balanced",
                                       random_state=42, n_jobs=8, verbose=-1))
    run("CatBoost", CatBoostClassifier(iterations=600, learning_rate=0.08, depth=8,
                                       auto_class_weights="Balanced", random_seed=42,
                                       thread_count=8, verbose=False))
    run("XGBoost", xgb.XGBClassifier(n_estimators=600, learning_rate=0.06, max_depth=8,
                                     subsample=0.9, colsample_bytree=0.9, tree_method="hist",
                                     scale_pos_weight=float((ytr == 0).sum() / max(1, (ytr == 1).sum())),
                                     random_state=42, n_jobs=8, eval_metric="logloss"))

    # SEÇİM (yalnız val; test seçimde kullanılmaz):
    # 1) val PR-AUC'u en iyiden 0.0005'ten fazla düşük olanları ele
    # 2) kalanlar arasında val recall@FPR1 yüksek, sonra gecikme düşük olanı seç
    # (test dilimleri yalnız RAPOR edilir)
    best_pr = max(results[k]["val"]["pr_auc"] for k in results)
    cand = [k for k in results if results[k]["val"]["pr_auc"] >= best_pr - 0.0005]
    bn = max(cand, key=lambda k: (results[k]["val"]["recall_at_fpr1"], -results[k]["latency_1row_ms"]["p50"]))
    print(f"\nadaylar (val PR-AUC >= {best_pr - 0.0005:.4f}): {cand} → SEÇİLEN: {bn}", flush=True)
    model, iso, thr = fitted[bn]
    joblib.dump({"model": model, "calibrator": iso, "threshold": float(thr), "name": bn,
                 "dataset": "v4.1-grouped", "metrics": results[bn]}, ART)
    print("KAYDEDİLDİ:", ART, flush=True)

    # gerçekçi prior (%10 pozitif)
    rng = np.random.default_rng(5)
    pi, ni = np.where(yte == 1)[0], np.where(yte == 0)[0]
    sub = np.concatenate([rng.choice(pi, min(len(pi), int(len(ni) * 0.111)), replace=False), ni])
    p = iso.predict(model.predict_proba(Xte)[:, 1])
    results["realistic_prior_10pct"] = {"model": bn, "thr": thr, **point_metrics(yte[sub], p[sub], thr)}
    print("gerçekçi prior:", results["realistic_prior_10pct"], flush=True)

    json.dump(results, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("KAYDEDİLDİ:", OUT, flush=True)

if __name__ == "__main__":
    main()
