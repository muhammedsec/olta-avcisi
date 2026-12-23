# -*- coding: utf-8 -*-
"""
train_url.py — URL modelini yeniden eğit ve url_trees.json formatına dışa aktar.

Adımlar:
  1. features.jsonl (38 özellik, extract_features.cjs çıktısı) yüklenir.
  2. Stratified train/val/test ayrımı (val: izotonik kalibrasyon, test: dürüst ölçüm).
  3. LightGBM (gbdt, binary) eğitilir.
  4. Ağaçlar inference.js'in beklediği düz global-dizine düzleştirilir (feature/-1, threshold,
     left, right, value, roots).
  5. İzotonik kalibrasyon val üzerinde uydurulur.
  6. models/url_trees.json üretilir.
"""
import json, os, sys, base64, struct, math
import numpy as np
import lightgbm as lgb
from sklearn.model_selection import train_test_split
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import roc_auc_score, average_precision_score

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.abspath(__file__))
FEAT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "data", "features.jsonl")
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "models", "url_trees.json")
if not os.path.isabs(FEAT):
    FEAT = os.path.join(ROOT, FEAT)
if not os.path.isabs(OUT):
    OUT = os.path.join(ROOT, OUT)
os.makedirs(os.path.dirname(OUT), exist_ok=True)

SEED = 42
N_TREES = 600
NUM_LEAVES = 63
LEARNING_RATE = 0.1
MIN_CHILD = 20


def b64(fmt, arr):
    raw = struct.pack("<%d%s" % (len(arr), fmt), *arr)
    return base64.b64encode(raw).decode("ascii")


def load():
    X, y, urls = [], [], []
    for line in open(FEAT, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        X.append(r["feat"])
        y.append(1 if r["label"] == "phish" else 0)
        urls.append(r["url"])
    X = np.asarray(X, dtype=np.float32)
    y = np.asarray(y, dtype=np.int8)
    return X, y, urls


def main():
    X, y, urls = load()
    print("veri: X=%s  phish=%d benign=%d" % (X.shape, int(y.sum()), int((y == 0).sum())))

    # train / (val+test) / test ayrımı (stratified)
    X_tr, X_rt, y_tr, y_rt = train_test_split(X, y, test_size=0.30, stratify=y, random_state=SEED)
    X_val, X_te, y_val, y_te = train_test_split(X_rt, y_rt, test_size=0.50, stratify=y_rt, random_state=SEED)

    scale = (y_tr == 0).sum() / max(1, (y_tr == 1).sum())
    print("train=%d (pos ağırlık %.3f)  val=%d  test=%d" % (
        len(y_tr), scale, len(y_val), len(y_te)))

    model = lgb.LGBMClassifier(
        objective="binary", boosting_type="gbdt", metric="auc",
        n_estimators=N_TREES, num_leaves=NUM_LEAVES, learning_rate=LEARNING_RATE,
        min_child_samples=MIN_CHILD, subsample=1.0, colsample_bytree=1.0,
        scale_pos_weight=scale, random_state=SEED, n_jobs=-1, verbose=-1,
    )
    model.fit(X_tr, y_tr, eval_set=[(X_val, y_val)], eval_metric="auc",
              callbacks=[lgb.early_stopping(50, verbose=False)])

    # raw skor = ağaç yaprak değerleri toplamı (inference.js 'predictTrees' karşılığı)
    raw_tr = model.predict(X_tr, raw_score=True)
    raw_val = model.predict(X_val, raw_score=True)
    raw_te = model.predict(X_te, raw_score=True)

    def sig(x):
        return 1.0 / (1.0 + math.e ** (-np.clip(x, -50, 50)))

    p_val = sig(raw_val)
    p_tr = sig(raw_tr)
    p_te = sig(raw_te)

    # izotonik kalibrasyon (val üzerinde)
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    iso.fit(p_val, y_val)
    grid = np.linspace(0.0, 1.0, 200, dtype=np.float64)
    cal_y = iso.predict(grid)

    def apply_cal(p):
        return iso.predict(np.clip(p, 0, 1))

    # threshold: kalibre olasılık 0.5'e çeviren raw-sigmoid değeri
    thresh = 0.5
    best = None
    for p in np.linspace(0.0, 1.0, 5000):
        c = float(iso.predict([p])[0])
        if c >= 0.5:
            thresh = p
            break

    auc_tr = roc_auc_score(y_tr, p_tr)
    auc_val = roc_auc_score(y_val, p_val)
    auc_te_raw = roc_auc_score(y_te, p_te)
    y_pred_cal = apply_cal(p_te)
    auc_te = roc_auc_score(y_te, y_pred_cal)
    ap_te = average_precision_score(y_te, p_te)

    print("\nAUC (raw sigmoid): train=%.4f  val=%.4f  test=%.4f" % (auc_tr, auc_val, auc_te_raw))
    print("AUC (kalibre)    : test=%.4f   AP=%.4f" % (auc_te, ap_te))
    print("thresh (kalibre 0.5) = %.4f" % thresh)

    # ağaçları düzleştir
    dump = model.booster_.dump_model()
    feature, threshold, left, right, value, roots = [], [], [], [], [], []

    for tree in dump["tree_info"]:
        node = tree["tree_structure"]
        roots.append(len(feature))
        _flatten(node, feature, threshold, left, right, value)

    n_nodes = len(feature)
    print("düzleştirilmiş düğüm: %d (%d ağaç)" % (n_nodes, len(roots)))

    out = {
        "kind": "lightgbm_trees",
        "n_features": X.shape[1],
        "n_trees": len(roots),
        "n_nodes": n_nodes,
        "feature_names": [],
        "threshold": float(thresh),
        "model_name": "LightGBM",
        "arrays": {
            "feature": {"b64": b64("i", feature)},
            "threshold": {"b64": b64("f", threshold)},
            "left": {"b64": b64("i", left)},
            "right": {"b64": b64("i", right)},
            "value": {"b64": b64("f", value)},
            "roots": {"b64": b64("i", roots)},
        },
        "calibration": {
            "kind": "isotonic",
            "x": b64("f", list(grid.astype(np.float32))),
            "y": b64("f", list(cal_y.astype(np.float32))),
        },
        "meta": {
            "trained_on": "phishing.army + openphish + popular + spamassassin-ham (Nazario HARİÇ)",
            "seed": SEED, "n_train": len(y_tr), "n_val": len(y_val), "n_test": len(y_te),
            "auc_test_raw": round(auc_te_raw, 5), "auc_test_cal": round(auc_te, 5),
            "trees": len(roots), "num_leaves": NUM_LEAVES, "has_at_sign_fixed": True,
        },
    }

    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f)
    print("\n[OK] %s (%d bayt)" % (OUT, os.path.getsize(OUT)))
    print("     NOT: eklentiye kopyalamadan önce models/ altında test et.")


def _flatten(node, feature, threshold, left, right, value):
    """LightGBM tree_structure'u global düz diziye yazar (inference.js ile birebir)."""
    idx = len(feature)
    feature.append(-1)
    threshold.append(0.0)
    left.append(-1)
    right.append(-1)
    value.append(0.0)

    if "leaf_value" in node:
        feature[idx] = -1
        value[idx] = float(node["leaf_value"])
        return idx

    feature[idx] = int(node["split_feature"])
    threshold[idx] = float(node["threshold"])
    l_idx = _flatten(node["left_child"], feature, threshold, left, right, value)
    r_idx = _flatten(node["right_child"], feature, threshold, left, right, value)
    left[idx] = l_idx
    right[idx] = r_idx
    return idx


if __name__ == "__main__":
    main()