# -*- coding: utf-8 -*-
"""train_mail_v6_platt.py — tek LinearSVC + Platt kalibrasyonu (3 model yerine 1).

Neden: CalibratedClassifierCV(cv=3) her tahminde 3 SVC çalıştırıyor (~4ms). SVC'nin kararı
tek boyutlu bir skor olduğu için Platt (lojistik) kalibrasyonu tek modelle aynı işi yapar.
Aynı split, aynı özellikler; yalnız kalibrasyon yöntemi değişir.
"""
import os, sys, json, time
import numpy as np
import joblib
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
from ml_eval import full_eval, choose_thr, ece
from train_v5 import nums
from train_mail_v6_ensemble import load, cluster, bucket_of

OUT = os.path.join(BASE, "mail_v6_platt.json")
ART = os.path.join(BASE, "..", "models", "mail_v6_best.pkl")
MAXLEN = 4000


def main():
    m6 = json.load(open(os.path.join(BASE, "mail_v6_metrics.json"), encoding="utf-8"))
    salt, thr_c = m6["split_salt"], m6["cluster_threshold"]
    print("split:", salt, thr_c, flush=True)

    texts, y, srcs = load()
    seen, keep = set(), []
    for i, t in enumerate(texts):
        if t in seen:
            continue
        seen.add(t); keep.append(i)
    texts = [texts[i] for i in keep]; y = y[keep]; srcs = srcs[keep]

    roots = cluster(texts, thr_c)
    b = np.array([bucket_of(r, salt) for r in roots])
    tr, va, te = np.where(b == 0)[0], np.where(b == 1)[0], np.where(b == 2)[0]
    print(f"train {len(tr)} val {len(va)} test {len(te)} | pos test {int(y[te].sum())}", flush=True)

    char = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2,
                           max_features=300000, sublinear_tf=True)
    word = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=100000, sublinear_tf=True)
    sc = StandardScaler()
    Ctr = char.fit_transform([texts[i] for i in tr]); Wtr = word.fit_transform([texts[i] for i in tr])
    Ntr = sc.fit_transform(np.array([nums(texts[i]) for i in tr]))
    Xtr = hstack([Ctr, Wtr, Ntr]).tocsr()

    def feat(ix):
        return hstack([char.transform([texts[i] for i in ix]),
                       word.transform([texts[i] for i in ix]),
                       sc.transform(np.array([nums(texts[i]) for i in ix]))]).tocsr()

    Xva, Xte = feat(va), feat(te)
    ytr, yva, yte = y[tr], y[va], y[te]

    t0 = time.time()
    svc = LinearSVC(class_weight="balanced", C=1.0, max_iter=20000, tol=1e-3).fit(Xtr, ytr)
    print(f"SVC eğitimi: {time.time()-t0:.1f}s", flush=True)

    d_va = svc.decision_function(Xva).reshape(-1, 1)
    d_te = svc.decision_function(Xte).reshape(-1, 1)
    platt = LogisticRegression().fit(d_va, yva)
    p_va = platt.predict_proba(d_va)[:, 1]
    p_te = platt.predict_proba(d_te)[:, 1]

    thr, rule = choose_thr(yva, p_va, 0.01)
    res = {"model": "LinearSVC+Platt", "threshold": thr, "threshold_rule": rule,
           "val": full_eval(yva, p_va, thr), "test": full_eval(yte, p_te, thr),
           "test_calibrated": {"brier": round(float(brier_score_loss(yte, p_te)), 4),
                               "ece": round(ece(yte, p_te), 4)}}
    print(f"VAL  PR-AUC {res['val']['pr_auc']:.4f} | TEST PR-AUC {res['test']['pr_auc']:.4f} "
          f"| recall {res['test']['@thr']['recall']:.4f} FPR {res['test']['@thr']['fpr']:.4f} "
          f"| Brier {res['test_calibrated']['brier']:.4f} ECE {res['test_calibrated']['ece']:.4f}", flush=True)

    # harici külliyat (aynı split dışı)
    ext = {}
    hp = os.path.join(BASE, "uci_holdout.json")
    if os.path.exists(hp):
        from train_mail_v6 import maybe_b64, prep
        rows = json.load(open(hp, encoding="utf-8"))
        hx = [prep(maybe_b64(r["text"]) or r["text"]) for r in rows]
        hy = np.array([int(r["label"]) for r in rows])
        Xh = hstack([char.transform(hx), word.transform(hx),
                     sc.transform(np.array([nums(t) for t in hx]))]).tocsr()
        ph = platt.predict_proba(svc.decision_function(Xh).reshape(-1, 1))[:, 1]
        ext["uci_holdout"] = full_eval(hy, ph, thr)
        print(f"UCI holdout: PR-AUC {ext['uci_holdout']['pr_auc']:.4f} "
              f"rec {ext['uci_holdout']['@thr']['recall']:.4f} FPR {ext['uci_holdout']['@thr']['fpr']:.4f}", flush=True)

    # gecikme (tek çağrı, sıcak)
    x1 = Xte[:1]
    svc.decision_function(x1)
    lat = []
    for _ in range(200):
        t0 = time.perf_counter()
        d = svc.decision_function(x1).reshape(-1, 1)
        platt.predict_proba(d)
        lat.append((time.perf_counter() - t0) * 1000)
    lat.sort()
    res["latency_ms"] = {"p50": round(lat[len(lat) // 2], 3), "p95": round(lat[int(len(lat) * .95)], 3)}
    print(f"tahmin gecikmesi: p50 {res['latency_ms']['p50']} ms", flush=True)

    joblib.dump({"kind": "svc_platt", "svc": svc, "platt": platt,
                 "char": char, "word": word, "scaler": sc,
                 "threshold": float(thr), "name": "svc_platt", "max_len": MAXLEN,
                 "metrics": res}, ART)
    json.dump({**res, "external": ext,
               "reference_3fold": {"test_pr_auc": m6["models"]["LinearSVC+Platt"]["test"]["pr_auc"],
                                   "test_recall": m6["models"]["LinearSVC+Platt"]["test"]["@thr"]["recall"],
                                   "test_fpr": m6["models"]["LinearSVC+Platt"]["test"]["@thr"]["fpr"]}},
              open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("KAYDEDİLDİ:", ART, "|", OUT, flush=True)


if __name__ == "__main__":
    main()
