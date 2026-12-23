# -*- coding: utf-8 -*-
"""causes.py — kacislarin nedensel dokumu (rapor icin)."""
import json, os, sys, collections
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results.jsonl"), encoding="utf-8") if l.strip()]
man = {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(B, "corpus", "manifest.jsonl"), encoding="utf-8") if l.strip()}
for r in rows:
    r["note"] = man.get(r["id"], {}).get("note", "")
    r["tokens"] = len((r.get("reasons") or [""])[0].split())  # yer tutucu

def pct(a, b):
    return "%d/%d (%.0f%%)" % (a, b, 100.0 * a / b) if b else "0/0"

print("=== GERCEK PHISH: 400'un nerede kaybedildi ===")
ph = [r for r in rows if r["track"] == "real_phish"]
miss = [r for r in ph if r["band"] in ("safe", "insufficient")]
q = [r for r in ph if r["band"] == "quarantine"]
w = [r for r in ph if r["band"] == "warning"]
print("  karantina=%d  uyari=%d  kacan=%d" % (len(q), len(w), len(miss)))
print("  kacanlarda links==0            : %s" % pct(sum(1 for r in miss if r["links"] == 0), len(miss)))
print("  kacanlarda text_prob >= 0.80   : %s" % pct(sum(1 for r in miss if (r["text_prob"] or 0) >= 0.8), len(miss)))
print("  kacanlarda text_prob >= 0.80 & links>0 : %s" % pct(
    sum(1 for r in miss if (r["text_prob"] or 0) >= 0.8 and r["links"] > 0), len(miss)))
print("  kacanlarda url_score >= 80     : %s" % pct(sum(1 for r in miss if (r["url_score"] or 0) >= 80), len(miss)))
print("  kacanlarda url_score >= 80 & flags<2 : %s" % pct(
    sum(1 for r in miss if (r["url_score"] or 0) >= 80 and len(r.get("url_flags") or []) < 2), len(miss)))
print("  kacanlarda display_brand_hit   : %s" % pct(sum(1 for r in miss if r.get("display_brand_hit")), len(miss)))
print("  kacan score dagilimi: <20=%d 20-40=%d 40-55=%d 55-65=%d" % (
    sum(1 for r in miss if (r["score"] or 0) < 20), sum(1 for r in miss if 20 <= (r["score"] or 0) < 40),
    sum(1 for r in miss if 40 <= (r["score"] or 0) < 55), sum(1 for r in miss if 55 <= (r["score"] or 0) < 65)))

print("\n=== %%%% text_prob dagilimi (tum gercek phish) ===")
bins = collections.Counter()
for r in ph:
    p = r["text_prob"] or 0
    bins[min(9, int(p * 10)) / 10.0] += 1
for k in sorted(bins):
    print("  p>=%.1f : %3d" % (k, bins[k]))

print("\n=== SEN DIYET: 'text yuksek ama kisa' ornekleri (ilk 6) ===")
short = [r for r in miss if (r["text_prob"] or 0) >= 0.8 and r["links"] > 0]
for r in short[:6]:
    print("  p=%.2f links=%d url=%.0f score=%.1f  %s" % (
        r["text_prob"], r["links"], r["url_score"] or 0, r["score"] or 0, (r["note"] or "")[:58]))

print("\n=== CRUDE: 100'un nerede kaybedildi ===")
cr = [r for r in rows if r["track"] == "synth_crude"]
cm = [r for r in cr if r["band"] in ("safe", "insufficient")]
print("  karantina=%d uyari=%d kacan=%d" % (
    sum(1 for r in cr if r["band"] == "quarantine"),
    sum(1 for r in cr if r["band"] == "warning"), len(cm)))
print("  kacanlarda url_score>=95 & flags<=1 : %s" % pct(
    sum(1 for r in cm if (r["url_score"] or 0) >= 95 and len(r.get("url_flags") or []) <= 1), len(cm)))
print("  kacanlarda url_score<50             : %s" % pct(sum(1 for r in cm if (r["url_score"] or 0) < 50), len(cm)))
print("  kacanlarda text_prob<0.7            : %s" % pct(sum(1 for r in cm if (r["text_prob"] or 0) < 0.7), len(cm)))

print("\n=== HAM: tek uyari ===")
for r in [x for x in rows if x["track"] == "real_ham" and x["band"] != "safe"]:
    print("  %-12s score=%5s p=%s links=%d %s" % (r["band"], r["score"], r["text_prob"], r["links"], (r["note"] or "")[:50]))
    for x in (r["reasons"] or [])[:3]:
        print("      ", x[:120])
