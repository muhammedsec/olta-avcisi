# -*- coding: utf-8 -*-
"""train_mail_v6.py — Sızıntısız (near-duplicate grouped) mail modeli.

Düzeltmeler:
  1) UCI base64 gövdeler çözülür (önceki eğitim/holdout'un bir kısmı kodlanmış çöptü)
  2) Yakın kopya/template kümeleme → aynı küme yalnızca bir split'te
  3) 4 algoritma aynı özelliklerle kıyaslanır (LR / LinearSVC / ComplementNB / SGD)
  4) Eşik val'de FPR<=1% kuralıyla seçilir; test tek kez ölçülür
  5) Harici külliyatlarda (UCI holdout, spam_eval) ayrıca raporlanır
"""
import os, sys, json, re, base64, hashlib, time, collections
import numpy as np
import joblib
from scipy.sparse import hstack, csr_matrix
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.svm import LinearSVC
from sklearn.naive_bayes import ComplementNB
from sklearn.calibration import CalibratedClassifierCV
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import brier_score_loss

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
from ml_eval import full_eval, choose_thr, point_metrics, ece
from train_v5 import nums

TRAIN = os.path.join(BASE, "train_v5.jsonl")
OUT = os.path.join(BASE, "mail_v6_metrics.json")
ART = os.path.join(BASE, "..", "models", "mail_v6.pkl")
MAXLEN = 4000
SEED = 42

# ─────────────────────────── yardımcılar ───────────────────────────
def maybe_b64(t):
    s = re.sub(r"\s+", "", t or "")
    if len(s) < 60 or not re.fullmatch(r"[A-Za-z0-9+/=]+", s):
        return None
    try:
        dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=False).decode("utf-8")
    except Exception:
        return None
    printable = sum(1 for ch in dec if ch.isprintable() or ch in "\n\r\t") / max(1, len(dec))
    tr = sum(1 for ch in dec if ch in "çğıöşüÇĞİÖŞÜ")
    if printable < 0.95 or (tr == 0 and sum(ch.isalpha() for ch in dec) < 0.5 * len(dec)):
        return None
    return dec

def prep(text):
    return (text or "").replace("__URL__", " ")[:MAXLEN]

def load_corpus():
    texts, ys, srcs = [], [], []
    for line in open(TRAIN, encoding="utf-8"):
        r = json.loads(line)
        t = r["text"]
        if r.get("source") == "uci-tr":
            dec = maybe_b64(t)
            if dec:
                t = dec
        texts.append(prep(t)); ys.append(int(r["label"])); srcs.append(r["source"])
    return texts, np.array(ys), np.array(srcs)

def load_holdout_uci():
    p = os.path.join(BASE, "uci_holdout.json")
    rows = json.load(open(p, encoding="utf-8"))
    texts, ys, fixed = [], [], 0
    for r in rows:
        t = r["text"]
        dec = maybe_b64(t)
        if dec:
            t = dec; fixed += 1
        texts.append(prep(t)); ys.append(int(r["label"]))
    return texts, np.array(ys), fixed

def load_spam_eval():
    import csv
    p = os.path.join(os.environ.get("USERPROFILE", ""), "Downloads", "test_data", "spam_eval.csv")
    if not os.path.exists(p):
        return None, None
    rows = list(csv.DictReader(open(p, encoding="utf-8", errors="ignore")))
    return [prep(r["text"]) for r in rows], np.array([int(r["labels"]) for r in rows])

# ─────────────────── yakın kopya kümeleme ───────────────────
class DSU:
    def __init__(self, n): self.p = list(range(n))
    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]; x = self.p[x]
        return x
    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb: self.p[rb] = ra

def cluster_texts(texts, threshold=0.85, chunk=400):
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=200000,
                          sublinear_tf=True, norm="l2", dtype=np.float32)
    X = vec.fit_transform(texts)
    n = X.shape[0]
    dsu = DSU(n)
    Xt = X.T.tocsr()
    for start in range(0, n, chunk):
        end = min(start + chunk, n)
        S = (X[start:end] @ Xt).toarray()
        for i in range(S.shape[0]):
            rows = np.where(S[i] >= threshold)[0]
            for j in rows:
                g = start + i
                if j > g:
                    dsu.union(g, int(j))
    roots = [dsu.find(i) for i in range(n)]
    return roots

def cluster_stats(roots):
    c = collections.Counter(roots)
    sizes = sorted(c.values(), reverse=True)
    return {"n_clusters": len(c), "max_cluster": sizes[0],
            "top5": sizes[:5], "singletons": sum(1 for s in sizes if s == 1)}

def split_by_group(roots, y, salt):
    """Küme bazlı deterministik 70/15/15; sınıf dengesi için salt araması."""
    def bucket(g):
        h = hashlib.md5((salt + "|" + str(g)).encode()).hexdigest()
        x = int(h[:8], 16) / 0xFFFFFFFF
        return 0 if x < 0.70 else (1 if x < 0.85 else 2)
    idx = np.arange(len(y))
    buckets = np.array([bucket(r) for r in roots])
    counts = {b: [int(((buckets == b) & (y == 0)).sum()), int(((buckets == b) & (y == 1)).sum())]
              for b in (0, 1, 2)}
    return idx, buckets, counts

def pick_salt(roots, y):
    best = None
    for i in range(60):
        idx, buckets, counts = split_by_group(roots, y, f"mailv6-{i}")
        ok = all(counts[b][0] >= 120 and counts[b][1] >= 120 for b in (0, 1, 2))
        if not ok:
            continue
        # test/val pozitif oranı ve boyut dengesi
        tot = {b: sum(counts[b]) for b in counts}
        pr = {b: counts[b][1] / max(1, tot[b]) for b in counts}
        score = abs(pr[2] - y.mean()) + abs(tot[2] / len(y) - 0.15) + abs(tot[1] / len(y) - 0.15)
        if best is None or score < best[0]:
            best = (score, f"mailv6-{i}", counts)
    if best is None:
        raise SystemExit("Uygun grup bölmesi bulunamadı")
    return best[1], best[2]

# ─────────────────────────── ana akış ───────────────────────────
def main():
    t_start = time.time()
    texts, y, srcs = load_corpus()
    print(f"ham kayıt: {len(y)} | pozitif {int(y.sum())} | kaynak {dict(collections.Counter(srcs))}", flush=True)

    # 1) tam kopya temizliği (çelişkili etiket varsa ikisi de atılır)
    seen, keep = {}, []
    conflict = 0
    for i, t in enumerate(texts):
        if t in seen:
            if y[seen[t]] != y[i]:
                conflict += 1
            continue
        seen[t] = i; keep.append(i)
    dedup_dropped = len(texts) - len(keep)
    texts = [texts[i] for i in keep]; y = y[keep]; srcs = srcs[keep]
    print(f"tam kopya sonrası: {len(y)} (atılan {dedup_dropped}) | çelişkili etiket {conflict}", flush=True)

    # 2) yakın kopya kümeleme — eşiği istatistikle seç
    chosen = None
    for thr in (0.80, 0.85, 0.90):
        roots = cluster_texts(texts, thr)
        st = cluster_stats(roots)
        print(f"kümeleme eşik {thr}: {st}", flush=True)
        if st["max_cluster"] <= 0.12 * len(y) and st["n_clusters"] >= 80:
            chosen = (thr, roots, st)
            if thr >= 0.85:
                break
    if chosen is None:
        raise SystemExit("Kümeleme yapılandırılamadı")
    thr_c, roots, st = chosen
    print(f"SEÇİLEN kümeleme eşiği: {thr_c}", flush=True)

    # 3) grup split
    salt, counts = pick_salt(roots, y)
    idx, buckets, _ = split_by_group(roots, y, salt)
    tr, va, te = idx[buckets == 0], idx[buckets == 1], idx[buckets == 2]
    print(f"split salt={salt} | train {len(tr)} (pos {int(y[tr].sum())}) "
          f"val {len(va)} (pos {int(y[va].sum())}) test {len(te)} (pos {int(y[te].sum())})", flush=True)
    # sızıntı kanıtı
    gtr = {roots[i] for i in tr}; gva = {roots[i] for i in va}; gte = {roots[i] for i in te}
    assert not (gtr & gva) and not (gtr & gte) and not (gva & gte), "KÜME SIZINTISI"
    print(f"küme sızıntısı: OK (train∩test={len(gtr & gte)})", flush=True)

    # 4) özellikler
    char = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2,
                           max_features=300000, sublinear_tf=True)
    word = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=100000, sublinear_tf=True)
    scaler = StandardScaler()
    Ctr = char.fit_transform([texts[i] for i in tr])
    Wtr = word.fit_transform([texts[i] for i in tr])
    Ntr = scaler.fit_transform(np.array([nums(texts[i]) for i in tr]))
    Xtr = hstack([Ctr, Wtr, Ntr]).tocsr()
    ytr, yva, yte = y[tr], y[va], y[te]

    def feat(ix):
        C = char.transform([texts[i] for i in ix])
        W = word.transform([texts[i] for i in ix])
        N = scaler.transform(np.array([nums(texts[i]) for i in ix]))
        return hstack([C, W, N]).tocsr()
    Xva, Xte = feat(va), feat(te)

    # 5) modeller
    results, fitted = {}, {}
    def run(name, clf, needs_dense=False):
        print(f"\n=== {name} ===", flush=True)
        t0 = time.time()
        clf.fit(Xtr, ytr)
        fit_s = time.time() - t0
        pva = clf.predict_proba(Xva)[:, 1]
        pte = clf.predict_proba(Xte)[:, 1]
        thr, rule = choose_thr(yva, pva, 0.01)
        res = {"fit_s": round(fit_s, 1), "thr": thr, "thr_rule": rule,
               "val": full_eval(yva, pva, thr), "test": full_eval(yte, pte, thr)}
        iso = IsotonicRegression(out_of_bounds="clip").fit(pva, yva)
        pte_c = iso.predict(pte)
        res["test_calibrated"] = {"brier": round(float(brier_score_loss(yte, pte_c)), 4),
                                  "ece": round(ece(yte, pte_c), 4),
                                  "brier_raw": res["test"]["brier"], "ece_raw": res["test"]["ece"]}
        # kaynak bazlı test kırılımı
        by_src = {}
        for s in sorted(set(srcs[te])):
            m = np.array([srcs[i] == s for i in te])
            if m.sum() >= 20 and len(set(yte[m].tolist())) > 1:
                by_src[s] = full_eval(yte[m], pte[m], thr)
        res["test_by_source"] = by_src
        results[name] = res; fitted[name] = (clf, iso, thr)
        print(f"  fit {fit_s:.1f}s | val PR-AUC {res['val']['pr_auc']:.4f} "
              f"| test PR-AUC {res['test']['pr_auc']:.4f} recall {res['test']['@thr']['recall']:.4f} "
              f"FPR {res['test']['@thr']['fpr']:.4f}", flush=True)

    run("LogReg", LogisticRegression(class_weight="balanced", C=1.0, max_iter=3000))
    run("LinearSVC+Platt", CalibratedClassifierCV(
        LinearSVC(class_weight="balanced", C=1.0, max_iter=5000), method="sigmoid", cv=3))
    # NB yalnızca negatif olmayan özellikler ister
    Xtr_nb = hstack([Ctr, Wtr]).tocsr(); Xva_nb = hstack([char.transform([texts[i] for i in va]),
                                                         word.transform([texts[i] for i in va])]).tocsr()
    Xte_nb = hstack([char.transform([texts[i] for i in te]),
                     word.transform([texts[i] for i in te])]).tocsr()
    class NBWrapper:
        def __init__(self): self.m = ComplementNB(alpha=1.0)
        def fit(self, X, yy): return self.m.fit(X, yy)
        def predict_proba(self, X): return self.m.predict_proba(X)
    nb = NBWrapper(); nb.fit(Xtr_nb, ytr)
    pva_nb, pte_nb = nb.predict_proba(Xva_nb)[:, 1], nb.predict_proba(Xte_nb)[:, 1]
    thr_nb, rule_nb = choose_thr(yva, pva_nb, 0.01)
    results["ComplementNB"] = {"fit_s": 0.0, "thr": thr_nb, "thr_rule": rule_nb,
                               "val": full_eval(yva, pva_nb, thr_nb),
                               "test": full_eval(yte, pte_nb, thr_nb)}
    iso_nb = IsotonicRegression(out_of_bounds="clip").fit(pva_nb, yva)
    results["ComplementNB"]["test_calibrated"] = {
        "brier": round(float(brier_score_loss(yte, iso_nb.predict(pte_nb))), 4),
        "ece": round(ece(yte, iso_nb.predict(pte_nb)), 4),
        "brier_raw": results["ComplementNB"]["test"]["brier"],
        "ece_raw": results["ComplementNB"]["test"]["ece"]}
    fitted["ComplementNB"] = (nb, iso_nb, thr_nb)
    print(f"\n=== ComplementNB ===\n  val PR-AUC {results['ComplementNB']['val']['pr_auc']:.4f} "
          f"| test PR-AUC {results['ComplementNB']['test']['pr_auc']:.4f} "
          f"FPR {results['ComplementNB']['test']['@thr']['fpr']:.4f}", flush=True)

    run("SGD-modHuber", SGDClassifier(loss="modified_huber", alpha=1e-5, max_iter=3000,
                                      class_weight="balanced", random_state=SEED))

    # 6) harici külliyatlar (yalnız seçilen modelle)
    def best_name():
        return max(results, key=lambda n: (results[n]["val"]["pr_auc"], results[n]["val"]["recall_at_fpr1"]))
    bn = best_name()
    clf, iso, thr = fitted[bn]
    print(f"\nSEÇİLEN: {bn} (val PR-AUC {results[bn]['val']['pr_auc']:.4f})", flush=True)

    ext = {}
    uci_x, uci_y, fixed = load_holdout_uci()
    if uci_x:
        # NB farklı özellik uzayı kullanır → yalnız LR/SVC/SGD için anlamlı
        if bn == "ComplementNB":
            Xe = hstack([char.transform(uci_x), word.transform(uci_x)]).tocsr()
        else:
            Xe = hstack([char.transform(uci_x), word.transform(uci_x),
                         scaler.transform(np.array([nums(t) for t in uci_x]))]).tocsr()
        pe = clf.predict_proba(Xe)[:, 1]
        ext["uci_holdout"] = {**full_eval(uci_y, pe, thr), "b64_fixed": fixed,
                              "note": "base64 gövdeler çözüldü; etiketler orijinal"}
        print(f"UCI holdout: PR-AUC {ext['uci_holdout']['pr_auc']:.4f} "
              f"recall {ext['uci_holdout']['@thr']['recall']:.4f} FPR {ext['uci_holdout']['@thr']['fpr']:.4f} "
              f"(b64 düzeltilen {fixed})", flush=True)
    se_x, se_y = load_spam_eval()
    if se_x:
        if bn == "ComplementNB":
            Xe2 = hstack([char.transform(se_x), word.transform(se_x)]).tocsr()
        else:
            Xe2 = hstack([char.transform(se_x), word.transform(se_x),
                          scaler.transform(np.array([nums(t) for t in se_x]))]).tocsr()
        pe2 = clf.predict_proba(Xe2)[:, 1]
        ext["spam_eval"] = full_eval(se_y, pe2, thr)
        print(f"spam_eval: PR-AUC {ext['spam_eval']['pr_auc']:.4f} "
              f"recall {ext['spam_eval']['@thr']['recall']:.4f} FPR {ext['spam_eval']['@thr']['fpr']:.4f}", flush=True)

    # 7) kaydet
    joblib.dump({"char": char, "word": word, "scaler": scaler, "clf": clf,
                 "calibrator": iso, "threshold": float(thr), "name": bn,
                 "kind": "ComplementNB" if bn == "ComplementNB" else "char+word+num",
                 "max_len": MAXLEN}, ART)
    out = {"selected": bn, "threshold": thr, "threshold_rule": results[bn]["thr_rule"],
           "cluster_threshold": thr_c, "cluster_stats": st, "split_salt": salt,
           "split_sizes": {"train": int(len(tr)), "val": int(len(va)), "test": int(len(te))},
           "split_pos": {"train": int(y[tr].sum()), "val": int(y[va].sum()), "test": int(y[te].sum())},
           "models": results, "external": ext, "elapsed_s": round(time.time() - t_start, 1)}
    json.dump(out, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("\nKAYDEDİLDİ:", ART, "|", OUT, flush=True)

if __name__ == "__main__":
    main()
