# -*- coding: utf-8 -*-
"""grid.py — URL kaniti x model skoru izgarasi (phish/ham)."""
import json, os, sys, collections
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
name = sys.argv[1] if len(sys.argv) > 1 else "results_atfix.jsonl"
rows = [json.loads(l) for l in open(os.path.join(B, name), encoding="utf-8") if l.strip()]

def nf(r):
    return len(r.get("url_flags") or [])

print("=== URL skoru x bayrak sayisi ===")
print("%-10s %-6s %-6s %-6s %-6s" % ("url", "0", "1", "2", "3+"))
for lo, hi in [(95, 101), (90, 95), (80, 90), (70, 80), (50, 70), (0, 50)]:
    line = []
    for k in range(3):
        p = sum(1 for r in rows if r["track"] == "real_phish" and lo <= (r["url_score"] or 0) < hi and nf(r) == k)
        h = sum(1 for r in rows if r["track"] == "real_ham" and lo <= (r["url_score"] or 0) < hi and nf(r) == k)
        line.append("%d/%d" % (p, h))
    p = sum(1 for r in rows if r["track"] == "real_phish" and lo <= (r["url_score"] or 0) < hi and nf(r) >= 3)
    h = sum(1 for r in rows if r["track"] == "real_ham" and lo <= (r["url_score"] or 0) < hi and nf(r) >= 3)
    line.append("%d/%d" % (p, h))
    print("%-10s %-6s %-6s %-6s %-6s" % ("%d-%d" % (lo, hi), *line))

print("\n=== Bayrak turleri: phish / ham ===")
c = collections.Counter()
for r in rows:
    if r["track"] in ("real_phish", "real_ham"):
        for f in (r.get("url_flags") or []):
            c[(f, r["track"])] += 1
keys = sorted({k[0] for k in c})
for k in keys:
    print("  %-34s phish=%3d ham=%3d" % (k, c[(k, "real_phish")], c[(k, "real_ham")]))

print("\n=== Bayraksiz ama url>=90 olan phish (model tek basina) ===")
z = [r for r in rows if r["track"] == "real_phish" and (r["url_score"] or 0) >= 90 and nf(r) == 0]
print("  n=%d  text_prob>=0.7: %d" % (len(z), sum(1 for r in z if (r["text_prob"] or 0) >= 0.7)))
zh = [r for r in rows if r["track"] == "real_ham" and (r["url_score"] or 0) >= 90 and nf(r) == 0]
print("  ham n=%d" % len(zh))

print("\n=== Skor 55-64 arasi phish (esige en yakin) ===")
near = [r for r in rows if r["track"] == "real_phish" and 55 <= (r["score"] or 0) < 65]
print("  n=%d  bayrak>=1: %d  url>=90: %d  text>=0.9: %d" % (
    len(near), sum(1 for r in near if nf(r) >= 1),
    sum(1 for r in near if (r["url_score"] or 0) >= 90),
    sum(1 for r in near if (r["text_prob"] or 0) >= 0.9)))
