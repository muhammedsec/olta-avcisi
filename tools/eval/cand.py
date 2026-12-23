# -*- coding: utf-8 -*-
"""cand.py — v4 uzerine ek karantina adaylari (dev/test)."""
import json, os, sys
sys.stdout.reconfigure(encoding="utf-8")
import hashlib
def _splitbit(s):
    return int(hashlib.md5(s.encode('utf-8')).hexdigest()[:8], 16) % 2

B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results_v4.jsonl"), encoding="utf-8") if l.strip()]

STRONG = {"IP adresi", "Punycode/IDN", "şüpheli TLD", "marka taklidi", "path'te marka",
          "enjeksiyon/panel yolu", "çalıştırılabilir dosya", "arşiv indirme",
          "@ işareti", "aşırı tire"}

def fl(r):
    return r.get("url_flags") or []

def ns(r):
    return sum(1 for f in fl(r) if f in STRONG or f.startswith("sinyal:"))

def ta(r):
    return r.get("text_adjusted") or 0

def split(r):
    if r["track"] == "real_phish":
        return "dev" if r["source"] in ("nazario-2023", "nazario-2024") else "test"
    return "dev" if _splitbit(r["id"]) == 0 else "test"

def ev(name, pred):
    print(name)
    for sp in ("dev", "test"):
        tp = fp = P = 0
        for r in rows:
            if r["track"] not in ("real_phish", "real_ham") or split(r) != sp:
                continue
            pos = r["track"] == "real_phish"
            if pos:
                P += 1
            if pred(r) and r["band"] != "quarantine":
                if pos:
                    tp += 1
                else:
                    fp += 1
        print("   %-4s +TP=%3d  R+=%.3f  +FP=%d" % (sp, tp, tp / P, fp))

ev("S1 url>=90 + guclu>=1 + textAdj>=0.5", lambda r: (r["url_score"] or 0) >= 90 and ns(r) >= 1 and ta(r) >= 0.5)
ev("S2 url>=95 + bayrak>=1 + textAdj>=0.5", lambda r: (r["url_score"] or 0) >= 95 and len(fl(r)) >= 1 and ta(r) >= 0.5)
ev("S3 url>=90 + bayrak>=2 + textAdj>=0.4", lambda r: (r["url_score"] or 0) >= 90 and len(fl(r)) >= 2 and ta(r) >= 0.4)
ev("S4 url>=80 + guclu>=2 + textAdj>=0.7", lambda r: (r["url_score"] or 0) >= 80 and ns(r) >= 2 and ta(r) >= 0.7)
ev("S5 url>=90 + bayrak>=1 + ruleDelta>=20", lambda r: (r["url_score"] or 0) >= 90 and len(fl(r)) >= 1 and (r["rule_delta"] or 0) >= 20)
ev("S6 url>=95 + textAdj>=0.9", lambda r: (r["url_score"] or 0) >= 95 and ta(r) >= 0.9)
