# -*- coding: utf-8 -*-
"""rest.py — kalan kacislarin ortak ozelligi."""
import json, os, sys, collections, re
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
name = sys.argv[1] if len(sys.argv) > 1 else "results_v6.jsonl"
rows = [json.loads(l) for l in open(os.path.join(B, name), encoding="utf-8") if l.strip()]

def nf(r):
    return len(r.get("url_flags") or [])

def ta(r):
    return r.get("text_adjusted") or 0

def host(u):
    m = re.match(r"^[a-z]+://([^/?#]+)", u or "", re.I)
    return (m.group(1).split("@")[-1].split(":")[0].lower() if m else "")

for track in ("real_phish", "synth_crude"):
    xs = [r for r in rows if r["track"] == track]
    miss = [r for r in xs if r["band"] in ("safe", "insufficient")]
    print("=== %s: n=%d kacan=%d ===" % (track, len(xs), len(miss)))
    print("  url>=90 & nf=0 : %d" % sum(1 for r in miss if (r["url_score"] or 0) >= 90 and nf(r) == 0))
    print("  url<90 & nf=0  : %d" % sum(1 for r in miss if (r["url_score"] or 0) < 90 and nf(r) == 0))
    print("  nf>=1          : %d" % sum(1 for r in miss if nf(r) >= 1))
    print("  textAdj>=0.7   : %d" % sum(1 for r in miss if ta(r) >= 0.7))
    print("  links=0        : %d" % sum(1 for r in miss if r["links"] == 0))
    print("  score dagilimi : <20=%d 20-40=%d 40-55=%d 55-65=%d" % (
        sum(1 for r in miss if (r["score"] or 0) < 20),
        sum(1 for r in miss if 20 <= (r["score"] or 0) < 40),
        sum(1 for r in miss if 40 <= (r["score"] or 0) < 55),
        sum(1 for r in miss if 55 <= (r["score"] or 0) < 65)))
    h = collections.Counter(host(r.get("top_url")) for r in miss)
    print("  en cok gecen host:")
    for k, v in h.most_common(8):
        print("     %-40s %d" % (k or "(yok)", v))
    print("  ornekler:")
    for r in miss[:8]:
        print("     url=%3.0f adj=%.2f nf=%d d=%3d links=%2d | %s" % (
            r["url_score"] or 0, ta(r), nf(r), r["rule_delta"] or 0, r["links"], (r.get("top_url") or "")[:74]))
    print()
