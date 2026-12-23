# -*- coding: utf-8 -*-
"""frontier.py — ham'in URL skoru ne kadar temiz, phish nerede duruyor."""
import json, os, sys, collections
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results_final.jsonl"), encoding="utf-8") if l.strip()]
man = {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(B, "corpus", "manifest.jsonl"), encoding="utf-8") if l.strip()}
for r in rows:
    r["note"] = man.get(r["id"], {}).get("note", "")
    r["nf"] = len(r.get("url_flags") or [])

def sub(track):
    return [r for r in rows if r["track"] == track]

print("=== GERCEK HAM: URL skoru dagilimi (FP tavani) ===")
for thr in [70, 80, 85, 90, 95]:
    for need in [1, 2]:
        n = sum(1 for r in sub("real_ham") if (r["url_score"] or 0) >= thr and r["nf"] >= need)
        print("  url>=%d & bayrak>=%d : %d/300" % (thr, need, n))

print("\n=== SENTETIK MESRU: URL skoru ===")
for thr in [80, 85, 90, 95]:
    for need in [1, 2]:
        n = sum(1 for r in sub("synth_legit") if (r["url_score"] or 0) >= thr and r["nf"] >= need)
        print("  url>=%d & bayrak>=%d : %d/100" % (thr, need, n))

print("\n=== GERCEK PHISH: URL tarafi (kacis tavani) ===")
ph = sub("real_phish")
for thr in [80, 85, 90, 95]:
    for need in [1, 2]:
        n = sum(1 for r in ph if (r["url_score"] or 0) >= thr and r["nf"] >= need)
        q = sum(1 for r in ph if (r["url_score"] or 0) >= thr and r["nf"] >= need and r["band"] == "quarantine")
        print("  url>=%d & bayrak>=%d : %3d/400  (bugun karantinada: %d)" % (thr, need, n, q))

print("\n=== PHISH: skor 55-65 bandinda olanlar (esigi gecmeye en yakin) ===")
near = [r for r in ph if 55 <= (r["score"] or 0) < 65]
print("  n=%d  bunlarin url>=80: %d  bayrak>=1: %d  text>=0.8: %d" % (
    len(near), sum(1 for r in near if (r["url_score"] or 0) >= 80),
    sum(1 for r in near if r["nf"] >= 1), sum(1 for r in near if (r["text_prob"] or 0) >= 0.8)))

print("\n=== HAM: url>=80 olan varsa kimler ===")
for r in sub("real_ham"):
    if (r["url_score"] or 0) >= 80:
        print("  url=%5.1f nf=%d score=%5.1f links=%d text=%.2f | %s" % (
            r["url_score"], r["nf"], r["score"] or 0, r["links"], r["text_prob"] or 0, (r["note"] or "")[:46]))
