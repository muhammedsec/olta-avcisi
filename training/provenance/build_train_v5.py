# -*- coding: utf-8 -*-
"""build_train_v5.py — train_v4 + UCI %70 (train) ; UCI %30 → uci_holdout.json."""
import json, os, random
from collections import Counter

BASE = os.path.dirname(os.path.abspath(__file__))
TRAIN_V4 = os.path.join(BASE, "train_v4.jsonl")
TR_REAL = os.path.join(BASE, "tr_real_test.json")
OUT_TRAIN = os.path.join(BASE, "train_v5.jsonl")
OUT_HOLD = os.path.join(BASE, "uci_holdout.json")
seed = 42
random.seed(seed)

def main():
    base = [json.loads(l) for l in open(TRAIN_V4, encoding="utf-8")]
    print("train_v4:", len(base))

    real = json.load(open(TR_REAL, encoding="utf-8"))
    uci = real["uci"]  # 824 temiz gerçek TR (text, label)
    print("UCI (temiz):", len(uci))

    # stratified %70/%30
    by_lab = {0: [], 1: []}
    for r in uci:
        by_lab[r["label"]].append(r)
    uci_train, uci_test = [], []
    for lab, rows in by_lab.items():
        random.shuffle(rows)
        cut = int(len(rows) * 0.7)
        uci_train += rows[:cut]
        uci_test += rows[cut:]
    print(f"UCI train: {len(uci_train)} | test: {len(uci_test)}")

    # v5 = v4 + UCI train
    v5 = list(base)
    for r in uci_train:
        v5.append({"text": " ".join(r["text"].split())[:4000], "label": int(r["label"]), "source": "uci-tr"})
    random.shuffle(v5)

    with open(OUT_TRAIN, "w", encoding="utf-8") as f:
        for r in v5:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    with open(OUT_HOLD, "w", encoding="utf-8") as f:
        json.dump(uci_test, f, ensure_ascii=False, indent=1)

    print("TOPLAM v5:", len(v5), "| label:", dict(Counter(r["label"] for r in v5)))
    print("source:", dict(Counter(r["source"] for r in v5)))
    print("KAYDEDILDI:", OUT_TRAIN, "|", OUT_HOLD)

if __name__ == "__main__":
    main()
