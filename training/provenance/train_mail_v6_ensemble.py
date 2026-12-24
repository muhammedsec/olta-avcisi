# -*- coding: utf-8 -*-
"""train_mail_v6_ensemble.py — v6 split'inde kalibre edilmiş ensemble.

Tasarım:
  - Her bileşen train içinde 3-fold CV ile kalibre edilir (val/test'e sızmaz)
  - Ensemble = kalibre olasılıkların ortalaması (soft voting)
  - Eşik val'de FPR<=1% kuralıyla; test tek kez ölçülür
Bileşenler: LogisticRegression, LinearSVC, ComplementNB, SGD(modified_huber)
"""
import os, sys, json, base64, re, hashlib, time
import numpy as np
import joblib
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.svm import LinearSVC
from sklearn.naive_bayes import ComplementNB
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import brier_score_loss

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
from ml_eval import full_eval, choose_thr, ece
from train_v5 import nums

MAXLEN = 4000

def maybe_b64(t):
    s = re.sub(r"\s+", "", t or "")
    if len(s) < 60 or not re.fullmatch(r"[A-Za-z0-9+/=]+", s):
        return None
    try:
        dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=False).decode("utf-8")
    except Exception:
        return None
    return dec if sum(1 for ch in dec if ch.isprintable() or ch in "\n\r\t") / max(1, len(dec)) >= 0.95 else None

def prep(t):
    return (t or "").replace("__URL__", " ")[:MAXLEN]

def load():
    texts, ys, srcs = [], [], []
    for line in open(os.path.join(BASE, "train_v5.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        t = r["text"]
        if r.get("source") == "uci-tr":
            t = maybe_b64(t) or t
        texts.append(prep(t)); ys.append(int(r["label"])); srcs.append(r["source"])
    return texts, np.array(ys), np.array(srcs)

class DSU:
    def __init__(self, n): self.p = list(range(n))
    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]; x = self.p[x]
        return x
    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb: self.p[rb] = ra

def cluster(texts, threshold=0.85, chunk=400):
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=200000,
                          sublinear_tf=True, norm="l2", dtype=np.float32)
    X = vec.fit_transform(texts); Xt = X.T.tocsr(); n = X.shape[0]
    dsu = DSU(n)
    for s in range(0, n, chunk):
        e = min(s + chunk, n)
        S = (X[s:e] @ Xt).toarray()
        for i in range(S.shape[0]):
            for j in np.where(S[i] >= threshold)[0]:
                g = s + i
                if j > g: dsu.union(g, int(j))
    return [dsu.find(i) for i in range(n)]

def bucket_of(g, salt):
    h = hashlib.md5((salt + "|" + str(g)).encode()).hexdigest()
    x = int(h[:8], 16) / 0xFFFFFFFF
    return 0 if x < 0.70 else (1 if x < 0.85 else 2)

def main():
    m6 = json.load(open(os.path.join(BASE, "mail_v6_metrics.json"), encoding="utf-8"))
    salt, thr_c = m6["split_salt"], m6["cluster_threshold"]
    print("split:", salt, thr_c, flush=True)

    texts, y, srcs = load()
    seen, keep = set(), []
    for i, t in enumerate(texts):
        if t in seen: continue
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
    Xtr_nb = hstack([Ctr, Wtr]).tocsr()

    def feat(ix):
        return (hstack([char.transform([texts[i] for i in ix]),
                        word.transform([texts[i] for i in ix]),
                        sc.transform(np.array([nums(texts[i]) for i in ix]))]).tocsr(),
                hstack([char.transform([texts[i] for i in ix]),
                        word.transform([texts[i] for i in ix])]).tocsr())
    Xva, Xva_nb = feat(va); Xte, Xte_nb = feat(te)
    ytr, yva, yte = y[tr], y[va], y[te]

    comps = {
        "lr": (CalibratedClassifierCV(LogisticRegression(class_weight="balanced", C=1.0, max_iter=3000),
                                      method="sigmoid", cv=3), False),
        "svc": (CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=1.0, max_iter=20000, tol=1e-3),
                                       method="sigmoid", cv=3), False),
    }
    fitted, res = {}, {}
    for name, (clf, is_nb) in comps.items():
        t0 = time.time()
        try:
            clf.fit(Xtr_nb if is_nb else Xtr, ytr)
        except Exception as e:
            print(f"  {name} HATA: {e}", flush=True); continue
        pva = clf.predict_proba(Xva_nb if is_nb else Xva)[:, 1]
        pte = clf.predict_proba(Xte_nb if is_nb else Xte)[:, 1]
        thr, rule = choose_thr(yva, pva, 0.01)
        res[name] = {"fit_s": round(time.time() - t0, 1), "thr": thr, "rule": rule,
                     "val": full_eval(yva, pva, thr), "test": full_eval(yte, pte, thr)}
        fitted[name] = (clf, is_nb, pva, pte)
        print(f"  {name:<4} {res[name]['fit_s']:5.1f}s | val PR-AUC {res[name]['val']['pr_auc']:.4f} "
              f"| test PR-AUC {res[name]['test']['pr_auc']:.4f} rec {res[name]['test']['@thr']['recall']:.4f} "
              f"FPR {res[name]['test']['@thr']['fpr']:.4f}", flush=True)

    ens_va = np.mean([v[2] for v in fitted.values()], axis=0)
    ens_te = np.mean([v[3] for v in fitted.values()], axis=0)
    thr, rule = choose_thr(yva, ens_va, 0.01)
    res["ensemble_mean"] = {"thr": thr, "rule": rule,
                            "val": full_eval(yva, ens_va, thr),
                            "test": full_eval(yte, ens_te, thr),
                            "test_calibrated": {
                                "brier": round(float(brier_score_loss(yte, ens_te)), 4),
                                "ece": round(ece(yte, ens_te), 4)}}
    print(f"  ENS  val PR-AUC {res['ensemble_mean']['val']['pr_auc']:.4f} "
          f"| test PR-AUC {res['ensemble_mean']['test']['pr_auc']:.4f} "
          f"rec {res['ensemble_mean']['test']['@thr']['recall']:.4f} "
          f"FPR {res['ensemble_mean']['test']['@thr']['fpr']:.4f} "
          f"ECE {res['ensemble_mean']['test_calibrated']['ece']:.4f}", flush=True)

    bn = max(res, key=lambda k: (res[k]["val"]["pr_auc"], res[k]["val"]["recall_at_fpr1"]))
    print(f"\nSEÇİLEN: {bn}", flush=True)

    # harici külliyat
    ext = {}
    hp = os.path.join(BASE, "uci_holdout.json")
    if os.path.exists(hp):
        rows = json.load(open(hp, encoding="utf-8"))
        hx = [prep(maybe_b64(r["text"]) or r["text"]) for r in rows]
        hy = np.array([int(r["label"]) for r in rows])
        Xh = hstack([char.transform(hx), word.transform(hx),
                     sc.transform(np.array([nums(t) for t in hx]))]).tocsr()
        Xh_nb = hstack([char.transform(hx), word.transform(hx)]).tocsr()
        if bn == "ensemble_mean":
            ph = np.mean([c.predict_proba(Xh_nb if is_nb else Xh)[:, 1]
                          for (c, is_nb, _, _) in fitted.values()], axis=0)
        else:
            c, is_nb, _, _ = fitted[bn]
            ph = c.predict_proba(Xh_nb if is_nb else Xh)[:, 1]
        ext["uci_holdout"] = full_eval(hy, ph, res[bn]["thr"])
        print(f"UCI holdout: PR-AUC {ext['uci_holdout']['pr_auc']:.4f} "
              f"rec {ext['uci_holdout']['@thr']['recall']:.4f} FPR {ext['uci_holdout']['@thr']['fpr']:.4f}", flush=True)

    # kaydet: seçilen neyse onu (ensemble ya da tek model) — eşiği de ona göre
    if bn == "ensemble_mean":
        comps_sel, thr_sel, kind = fitted, res["ensemble_mean"]["thr"], "ensemble"
    else:
        comps_sel, thr_sel, kind = {bn: fitted[bn]}, res[bn]["thr"], "single"
    joblib.dump({"kind": kind, "components": {k: v[0] for k, v in comps_sel.items()},
                "nb_flags": {k: v[1] for k, v in comps_sel.items()},
                "char": char, "word": word, "scaler": sc,
                "threshold": float(thr_sel), "name": bn, "selected": bn, "max_len": MAXLEN,
                "metrics": json.loads(json.dumps(res[bn], default=str))},
                os.path.join(BASE, "..", "models", "mail_v6_best.pkl"))
    print(f"KAYDEDİLDİ: models/mail_v6_best.pkl ({kind}: {bn}, eşik {thr_sel:.4f})", flush=True)

    json.dump({"selected": bn, "all": res, "external": ext,
               "split": {"train": int(len(tr)), "val": int(len(va)), "test": int(len(te))}},
              open(os.path.join(BASE, "mail_v6_ensemble.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print("KAYDEDİLDİ: mail_v6_ensemble.json", flush=True)

if __name__ == "__main__":
    main()
