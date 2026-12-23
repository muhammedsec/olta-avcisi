# -*- coding: utf-8 -*-
import json, os, sys, collections, statistics
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results.jsonl"), encoding="utf-8") if l.strip()]
man = {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(B, "corpus", "manifest.jsonl"), encoding="utf-8") if l.strip()}
for _r in rows:
    _r["note"] = man.get(_r["id"], {}).get("note", "")

def q(v, p):
    v = sorted(v)
    return v[min(len(v)-1, int(p*(len(v)-1)))]

print("=== SKOR DAGILIMI (track) ===")
for t in ["real_phish", "real_ham", "synth_realistic", "synth_crude", "synth_legit"]:
    s = [r["score"] for r in rows if r["track"] == t and r["score"] is not None]
    print("%-16s n=%4d  min=%5.1f  p25=%5.1f  med=%5.1f  p75=%5.1f  p90=%5.1f  p99=%5.1f  max=%5.1f" % (
        t, len(s), min(s), q(s,.25), q(s,.5), q(s,.75), q(s,.9), q(s,.99), max(s)))
    bins = collections.Counter()
    for x in s:
        bins[min(90, int(x//10)*10)] += 1
    print("   bantlar:", {k: bins[k] for k in sorted(bins)})

print("\n=== EN YAVAS 6 MAIL ===")
for r in sorted(rows, key=lambda x: -(x.get("ms") or 0))[:6]:
    print("  %8.1f ms | links=%2d | score=%5.1f | %s | %s" % (r["ms"], r["links"], r["score"] or -1, r["track"], (r["note"] or "")[:60]))

print("\n=== GERCEK PHISH: safe/insufficient ornekleri ===")
bad = [r for r in rows if r["track"] == "real_phish" and (r["score"] is None or r["score"] < 65)]
for r in bad[:12]:
    print("  score=%5s band=%-12s links=%2d text=%s | %s" % (
        r["score"], r["band"], r["links"], r["text_prob"], (r["note"] or "")[:70]))
    print("      ", " · ".join((r["reasons"] or [])[:3])[:150])

print("\n=== GERCEK PHISH: 65-79 arasi ornek (uyari bandi) ===")
mid = [r for r in rows if r["track"] == "real_phish" and r["score"] is not None and 65 <= r["score"] < 80]
for r in mid[:6]:
    print("  score=%5.1f links=%2d text=%s | %s" % (r["score"], r["links"], r["text_prob"], (r["note"] or "")[:60]))
    print("      ", " · ".join((r["reasons"] or [])[:4])[:170])

print("\n=== CRUDE SAFE ornekleri (neden kacti) ===")
cs = [r for r in rows if r["track"] == "synth_crude" and (r["score"] or 0) < 65]
for r in cs[:10]:
    print("  score=%5.1f links=%2d text=%s url=%s | %s" % (r["score"], r["links"], r["text_prob"], r["url_score"], r["note"][:60]))
    print("      ", " · ".join((r["reasons"] or [])[:3])[:150])

print("\n=== HAM: score>=65 ornekleri ===")
hw = [r for r in rows if r["track"] == "real_ham" and r["score"] is not None and r["score"] >= 65]
for r in hw[:8]:
    print("  score=%5.1f links=%2d text=%s url=%s | %s" % (r["score"], r["links"], r["text_prob"], r["url_score"], (r["note"] or "")[:40]))
    print("      ", " · ".join((r["reasons"] or [])[:4])[:170])

print("\n=== INSUFFICIENT dagilimi ===")
c = collections.Counter(r["track"] for r in rows if r["band"] == "insufficient")
print(" ", dict(c))
