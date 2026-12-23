# -*- coding: utf-8 -*-
"""headroom.py — karantinayi saf skor esigine alsak ne olur (dev/test)."""
import json, os, sys
sys.stdout.reconfigure(encoding="utf-8")
import hashlib
def _splitbit(s):
    return int(hashlib.md5(s.encode('utf-8')).hexdigest()[:8], 16) % 2

B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results.jsonl"), encoding="utf-8") if l.strip()]

def split(r):
    if r["track"] == "real_phish":
        return "dev" if r["source"] in ("nazario-2023", "nazario-2024") else "test"
    return "dev" if _splitbit(r["id"]) == 0 else "test"

real = [r for r in rows if r["track"] in ("real_phish", "real_ham")]

print("=== MEVCUT band (karantina) vs SAF SKOR ESiGI ===")
def prf(xs, pred):
    xs = [r for r in xs if r["band"] != "insufficient"]
    pos = sum(1 for r in xs if r["track"] == "real_phish")
    neg = sum(1 for r in xs if r["track"] == "real_ham")
    tp = sum(1 for r in xs if r["track"] == "real_phish" and pred(r))
    fp = sum(1 for r in xs if r["track"] == "real_ham" and pred(r))
    P = tp / (tp + fp) if tp + fp else 0.0
    R = tp / pos
    F = 2 * P * R / (P + R) if P + R else 0.0
    return P, R, F, fp, neg

print("  bugunku urun karantina bandi:")
for sp in ("dev", "test", "all"):
    xs = [r for r in real if sp == "all" or split(r) == sp]
    P, R, F, fp, neg = prf(xs, lambda r: r["band"] == "quarantine")
    print("    %-4s  P=%.3f  R=%.3f  F1=%.3f  FP=%d/%d" % (sp, P, R, F, fp, neg))

print("  saf skor esigiyle karantina (skor >= T):")
for T in (62, 63, 64, 65):
    row = []
    for sp in ("dev", "test", "all"):
        xs = [r for r in real if sp == "all" or split(r) == sp]
        P, R, F, fp, neg = prf(xs, lambda r, T=T: (r["score"] or 0) >= T)
        row.append("R=%.3f(FP%d)" % (R, fp))
    print("    T=%2d  %s" % (T, "  ".join("%-4s %s" % (sp, row[i]) for i, sp in enumerate(["dev", "test", "all"]))))

print()
print("=== karantina = skor>=T seçilse mevcut gate'a göre kaç phish daha karantinaya girer, kaç ham FP ürer (T ÜZERİNDE ek) ===")
cur_tp = sum(1 for r in real if r["track"] == "real_phish" and r["band"] == "quarantine")
for T in (60, 62, 64):
    tp = sum(1 for r in real if r["track"] == "real_phish" and (r["score"] or 0) >= T and r["band"] != "quarantine")
    fp = sum(1 for r in real if r["track"] == "real_ham" and (r["score"] or 0) >= T and r["band"] != "quarantine")
    print("  T=%2d : +%d phish (toplam R=%.3f), +%d ham FP" % (T, tp, (cur_tp + tp) / 400, fp))