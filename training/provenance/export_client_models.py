# -*- coding: utf-8 -*-
"""export_client_models.py — Modelleri tarayıcıya (JS) taşınacak formata aktarır.

Çıktılar (extension/models/):
  url_trees.json   : LightGBM ağaçları (düz dizi) + izotonik kalibrasyon
  mail_linear.json : TF-IDF sözlükleri (char/word) + idf + SVC katsayıları + Platt + scaler

Amaç: sunucusuz (client-side) çalışma için model boyutu ve içerik envanteri.
"""
import os, sys, json, base64, time
import numpy as np
import joblib

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BASE)
DATA = os.path.join(ROOT, "data")
MODELS = os.path.join(ROOT, "models")
OUT = os.path.join(ROOT, "extension", "models")
os.makedirs(OUT, exist_ok=True)


def b64(arr, dtype):
    return base64.b64encode(np.asarray(arr, dtype=dtype).tobytes()).decode("ascii")


def export_url():
    art = joblib.load(os.path.join(MODELS, "url_v41_best.pkl"))
    booster = art["model"].booster_
    dump = booster.dump_model()
    trees = dump["tree_info"]

    feats, thrs, lefts, rights, values, roots, defaults = [], [], [], [], [], [], []
    for t in trees:
        roots.append(len(feats))
        stack = [(t["tree_structure"], -1)]  # (node, parent_index)
        # önce düğümleri genişlik önceliğiyle yerleştir, sonra çocuk bağlarını düzelt
        idx_map = {}

        def place(node):
            i = len(feats)
            idx_map[id(node)] = i
            if "leaf_value" in node and "split_feature" not in node:
                feats.append(-1); thrs.append(0.0); lefts.append(-1); rights.append(-1)
                values.append(float(node["leaf_value"])); defaults.append(0)
            else:
                feats.append(int(node["split_feature"]))
                thrs.append(float(node["threshold"]))
                values.append(0.0)
                defaults.append(1 if node.get("default_left", False) else 0)
                lefts.append(-1); rights.append(-1)
                place(node["left_child"]); lefts[i] = idx_map[id(node["left_child"])]
                place(node["right_child"]); rights[i] = idx_map[id(node["right_child"])]
            return i

        place(t["tree_structure"])

    meta = {
        "kind": "lightgbm_trees",
        "n_features": int(booster.num_feature()),
        "n_trees": len(trees),
        "n_nodes": len(feats),
        "feature_names": art.get("features") or [],
        "threshold": float(art["threshold"]),
        "model_name": art.get("name"),
        "arrays": {
            "feature": {"b64": b64(feats, np.int32), "dtype": "int32"},
            "threshold": {"b64": b64(thrs, np.float32), "dtype": "float32"},
            "left": {"b64": b64(lefts, np.int32), "dtype": "int32"},
            "right": {"b64": b64(rights, np.int32), "dtype": "int32"},
            "value": {"b64": b64(values, np.float32), "dtype": "float32"},
            "roots": {"b64": b64(roots, np.int32), "dtype": "int32"},
        },
    }
    iso = art.get("calibrator")
    if iso is not None:
        meta["calibration"] = {"kind": "isotonic",
                               "x": b64(iso.X_thresholds_, np.float32),
                               "y": b64(iso.y_thresholds_, np.float32)}
    path = os.path.join(OUT, "url_trees.json")
    json.dump(meta, open(path, "w", encoding="utf-8"), ensure_ascii=False)
    print(f"URL  : {path} | {os.path.getsize(path)/1024/1024:.2f} MB | düğüm {len(feats)} | ağaç {len(trees)}")
    return meta


def export_mail():
    art = joblib.load(os.path.join(MODELS, "mail_v6_best.pkl"))
    if art.get("kind") != "svc_platt":
        raise SystemExit("mail modeli svc_platt değil; önce train_mail_v6_platt.py çalıştırın")

    char, word, sc = art["char"], art["word"], art["scaler"]
    svc, platt = art["svc"], art["platt"]

    def vocab(v):
        items = sorted(v.vocabulary_.items(), key=lambda kv: kv[1])
        return [t for t, _ in items]

    meta = {
        "kind": "tfidf_linear",
        "max_len": int(art.get("max_len", 4000)),
        "threshold": float(art["threshold"]),
        "n_features": int(svc.coef_.shape[1]),
        "char": {"n": len(char.vocabulary_), "ngram": list(char.ngram_range),
                 "tokens": vocab(char), "idf": b64(char.idf_, np.float32)},
        "word": {"n": len(word.vocabulary_), "ngram": list(word.ngram_range),
                 "tokens": vocab(word), "idf": b64(word.idf_, np.float32)},
        "numeric": {"mean": b64(sc.mean_, np.float32), "scale": b64(sc.scale_, np.float32)},
        "svc": {"coef": b64(svc.coef_.ravel(), np.float32), "intercept": float(svc.intercept_[0])},
        "platt": {"coef": float(platt.coef_[0][0]), "intercept": float(platt.intercept_[0])},
    }
    path = os.path.join(OUT, "mail_linear.json")
    json.dump(meta, open(path, "w", encoding="utf-8"), ensure_ascii=False)
    print(f"MAIL : {path} | {os.path.getsize(path)/1024/1024:.2f} MB | "
          f"char {len(char.vocabulary_)} + word {len(word.vocabulary_)} + num 12 = {svc.coef_.shape[1]}")
    return meta


if __name__ == "__main__":
    t0 = time.time()
    export_url()
    export_mail()
    print(f"bitti: {time.time()-t0:.1f}s")
