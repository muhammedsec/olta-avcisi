# -*- coding: utf-8 -*-
"""inc.py — P6 tipi kuralin MEVCUT motora gore ARTIMLI kazanci."""
import json, os, re, sys
sys.stdout.reconfigure(encoding="utf-8")
import hashlib
def _splitbit(s):
    return int(hashlib.md5(s.encode('utf-8')).hexdigest()[:8], 16) % 2

B = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.abspath(os.path.join(B, "..", "..", "extension"))
POP = set(json.load(open(os.path.join(EXT, "data", "popular.json"), encoding="utf-8")))
rows = [json.loads(l) for l in open(os.path.join(B, "results_v6.jsonl"), encoding="utf-8") if l.strip()]

def host(u):
    m = re.match(r"^[a-z]+://([^/?#]+)", u or "", re.I)
    return (m.group(1).split("@")[-1].split(":")[0].lower() if m else "")

def in_pop(h):
    h = (h or "").lower()
    if h.startswith("www."):
        h = h[4:]
    p = h.split(".")
    c = {h}
    if len(p) >= 2:
        c.add(".".join(p[-2:]))
    if len(p) >= 3:
        c.add(".".join(p[-3:]))
    return any(x in POP for x in c)

def split(r):
    if r["track"] == "real_phish":
        return "dev" if r["source"] in ("nazario-2023", "nazario-2024") else "test"
    return "dev" if _splitbit(r["id"]) == 0 else "test"

for tmin in (0.4, 0.5, 0.6):
    print("textAdj>=%.1f & url>=95 & populer degil :" % tmin)
    for sp in ("dev", "test"):
        tp = fp = P = 0
        for r in rows:
            if r["track"] not in ("real_phish", "real_ham") or split(r) != sp:
                continue
            pos = r["track"] == "real_phish"
            if pos:
                P += 1
            if r["band"] == "quarantine":
                continue
            if (r["url_score"] or 0) >= 95 and (r.get("text_adjusted") or 0) >= tmin and not in_pop(host(r.get("top_url"))):
                if pos:
                    tp += 1
                else:
                    fp += 1
        print("   %-4s +TP=%3d  +R=%.3f  +FP=%d" % (sp, tp, tp / P, fp))

print()
print("=== textAdj 0.4-0.7 arasi, url>=95, populer degil: ham detay ===")
for r in rows:
    if r["track"] == "real_ham" and r["band"] != "quarantine" and (r["url_score"] or 0) >= 95 \
       and 0.4 <= (r.get("text_adjusted") or 0) < 0.7 and not in_pop(host(r.get("top_url"))):
        print("   adj=%.2f | %s" % (r.get("text_adjusted") or 0, (r.get("top_url") or "")[:90]))
