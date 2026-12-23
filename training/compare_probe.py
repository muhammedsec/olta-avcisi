# -*- coding: utf-8 -*-
"""
compare_probe.py — eski model vs yeniden eğitilen modeller, held-out Nazario 2025
URL probu üzerinde AUC karşılaştırması (etiket sızıntısı yok).

inference.js 'predictTrees' + izotonik kalibrasyon birebir Python eşleniği.
"""
import json, os, sys, base64, struct
import numpy as np
from sklearn.metrics import roc_auc_score, average_precision_score

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(ROOT)
DATA = os.path.join(ROOT, "data")


def dec(b64, dtype):
    raw = base64.b64decode(b64)
    return np.frombuffer(raw, dtype=dtype).copy()


def load_model(path):
    m = json.load(open(path, encoding="utf-8"))
    feature = dec(m["arrays"]["feature"]["b64"], np.int32)
    threshold = dec(m["arrays"]["threshold"]["b64"], np.float32)
    left = dec(m["arrays"]["left"]["b64"], np.int32)
    right = dec(m["arrays"]["right"]["b64"], np.int32)
    value = dec(m["arrays"]["value"]["b64"], np.float32)
    roots = dec(m["arrays"]["roots"]["b64"], np.int32)
    cal_x = dec(m["calibration"]["x"], np.float32)
    cal_y = dec(m["calibration"]["y"], np.float32)
    return {"feature": feature, "threshold": threshold, "left": left, "right": right,
            "value": value, "roots": roots, "cal_x": cal_x, "cal_y": cal_y}


def sigmoid(x):
    return 1.0 / (1.0 + np.exp(-np.clip(x, -50, 50)))


def isotonic(cal_x, cal_y, p):
    return np.interp(np.clip(p, 0, 1), cal_x, cal_y)


def predict(model, X):
    feature, threshold, left, right = model["feature"], model["threshold"], model["left"], model["right"]
    value, roots = model["value"], model["roots"]
    raw = np.zeros(X.shape[0], dtype=np.float64)
    for root in roots:
        i = np.full(X.shape[0], int(root), dtype=np.int64)
        done = np.zeros(X.shape[0], dtype=bool)
        for _ in range(64):
            if done.all():
                break
            f = feature[i]
            is_leaf = f < 0
            leaf_mask = is_leaf & ~done
            raw[leaf_mask] += value[i[leaf_mask]]
            done |= is_leaf
            if done.all():
                break
            xv = X[np.arange(X.shape[0]), f]
            go_left = xv <= threshold[i]
            i = np.where(is_leaf, i, np.where(go_left, left[i], right[i]))
    p = sigmoid(raw)
    return isotonic(model["cal_x"], model["cal_y"], p)


def load_probe():
    X, y = [], []
    for line in open(os.path.join(DATA, "probe_temporal_features.jsonl"), encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        X.append(r["feat"])
        y.append(1 if r["label"] == "phish" else 0)
    return np.asarray(X, dtype=np.float32), np.asarray(y)


def main():
    X, y = load_probe()
    print("probe: %d (%d phish 2025, %d benign SA-ham)" % (len(y), int(y.sum()), int((y == 0).sum())))

    old = load_model(os.path.join(PROJ, "extension", "models", "url_trees.json"))
    temporal = load_model(os.path.join(ROOT, "models", "url_trees_temporal.json"))
    domain_only = load_model(os.path.join(ROOT, "models", "url_trees_domainonly.json"))

    for name, m in (("üretim (3.5.3)", old), ("temporal (Nazario 23-24)", temporal),
                    ("domain-only (phishing.army)", domain_only)):
        p = predict(m, X)
        auc = roc_auc_score(y, p)
        ap = average_precision_score(y, p)
        print("  %-26s AUC=%.4f  AP=%.4f" % (name, auc, ap))


if __name__ == "__main__":
    main()