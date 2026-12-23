# -*- coding: utf-8 -*-
import json, os, sys, collections
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results.jsonl"), encoding="utf-8") if l.strip()]

print("=== POLITIKA DAGILIMI ===")
for t in ["real_phish", "real_ham", "synth_legit"]:
    c = collections.Counter((r.get("policy") or "(yok)") for r in rows if r["track"] == t)
    print("\n--", t)
    for k, v in c.most_common(8):
        print("   %3d  %s" % (v, k[:100]))

print("\n=== dbHit (display-brand) ETKISI ===")
for t in ["real_phish", "real_ham", "synth_legit"]:
    sub = [r for r in rows if r["track"] == t]
    hit = [r for r in sub if r.get("display_brand_hit")]
    print("  %-14s n=%3d  dbHit=%3d (%.1f%%)  dbHit&warn=%3d  dbHit&quar=%3d" % (
        t, len(sub), len(hit), 100*len(hit)/max(1,len(sub)),
        sum(1 for r in hit if r["band"] == "warning"),
        sum(1 for r in hit if r["band"] == "quarantine")))

print("\n=== ESIK TARAMASI (REAL: nazario vs SA ham) ===")
real = [r for r in rows if r["track"] in ("real_phish", "real_ham") and r["score"] is not None]
print("  esik |   TP  FP   FN   TN |  prec  recall    F1    FPR")
for thr in [55, 60, 65, 70, 75, 80, 85, 90]:
    tp = sum(1 for r in real if r["label"] == 1 and r["score"] >= thr)
    fp = sum(1 for r in real if r["label"] == 0 and r["score"] >= thr)
    fn = sum(1 for r in real if r["label"] == 1 and r["score"] < thr)
    tn = sum(1 for r in real if r["label"] == 0 and r["score"] < thr)
    p = tp/(tp+fp) if tp+fp else 0
    rc = tp/(tp+fn) if tp+fn else 0
    f = 2*p*rc/(p+rc) if p+rc else 0
    print("  %4d | %4d %3d %4d %4d | %.3f  %.3f  %.3f  %.3f" % (thr, tp, fp, fn, tn, p, rc, f, fp/(fp+tn)))

print("\n=== CRUDE: URL skoru yuksek ama kacanlar ===")
cs = [r for r in rows if r["track"] == "synth_crude" and (r["score"] or 0) < 65]
print("  kacan=%d | url>=90 olan=%d | flags>=2 olan=%d | text<0.7 olan=%d | links==1 olan=%d" % (
    len(cs), sum(1 for r in cs if (r.get("url_score") or 0) >= 90),
    sum(1 for r in cs if len(r.get("url_flags") or []) >= 2),
    sum(1 for r in cs if (r.get("text_prob") or 0) < 0.7),
    sum(1 for r in cs if r.get("links") == 1)))

print("\n=== EN YAVAS 3 (tekrar) ===")
for r in sorted(rows, key=lambda x: -(x.get("ms") or 0))[:3]:
    print("  %.0f ms | links=%d | %s | %s" % (r["ms"], r["links"], r["track"], (r["note"] or "")[:60]))
