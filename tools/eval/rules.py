# -*- coding: utf-8 -*-
"""rules.py — aday karantina kurallarini TP/FP olarak olc (dev/test ayri)."""
import json, os, sys
sys.stdout.reconfigure(encoding="utf-8")
import hashlib
def _splitbit(s):
    return int(hashlib.md5(s.encode('utf-8')).hexdigest()[:8], 16) % 2

B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results_atfix.jsonl"), encoding="utf-8") if l.strip()]

STRONG = {"Punycode/IDN", "şüpheli TLD", "aşırı tire", "path'te marka", "arşiv indirme",
          "@ işareti", "IP adresi", "marka taklidi", "çalıştırılabilir dosya",
          "enjeksiyon/panel yolu"}

def fl(r):
    return r.get("url_flags") or []

def strong(r):
    return sum(1 for f in fl(r) if f in STRONG or f.startswith("sinyal:"))

def split(r):
    if r["track"] == "real_phish":
        return "dev" if r["source"] in ("nazario-2023", "nazario-2024") else "test"
    if r["track"] == "real_ham":
        h = _splitbit(r["id"])
        return "dev" if h == 0 else "test"
    return None

def ev(name, pred):
    print("\n%s" % name)
    for sp in ("dev", "test", "all"):
        tp = fp = 0
        P = H = 0
        for r in rows:
            if r["track"] not in ("real_phish", "real_ham"):
                continue
            if sp != "all" and split(r) != sp:
                continue
            pos = r["track"] == "real_phish"
            if pos:
                P += 1
            else:
                H += 1
            if pred(r):
                if pos:
                    tp += 1
                else:
                    fp += 1
        rec = tp / P if P else 0
        fpr = fp / H if H else 0
        print("  %-4s TP=%3d/%3d R=%.3f  FP=%2d/%3d FPR=%.3f" % (sp, tp, P, rec, fp, H, fpr))

def n(r):
    return len(fl(r))

ev("A: url>=95 & 0 bayrak & p>=0.5", lambda r: (r["url_score"] or 0) >= 95 and n(r) == 0 and (r["text_prob"] or 0) >= 0.5)
ev("B: url>=95 & >=1 bayrak (her tur)", lambda r: (r["url_score"] or 0) >= 95 and n(r) >= 1)
ev("C: url>=95 & >=1 guclu bayrak", lambda r: (r["url_score"] or 0) >= 95 and strong(r) >= 1)
ev("D: url>=90 & >=1 bayrak & p>=0.5", lambda r: (r["url_score"] or 0) >= 90 and n(r) >= 1 and (r["text_prob"] or 0) >= 0.5)
ev("E: url>=90 & >=2 bayrak", lambda r: (r["url_score"] or 0) >= 90 and n(r) >= 2)
ev("A+B", lambda r: ((r["url_score"] or 0) >= 95 and n(r) == 0 and (r["text_prob"] or 0) >= 0.5) or ((r["url_score"] or 0) >= 95 and n(r) >= 1))
ev("A+C", lambda r: ((r["url_score"] or 0) >= 95 and n(r) == 0 and (r["text_prob"] or 0) >= 0.5) or ((r["url_score"] or 0) >= 95 and strong(r) >= 1))
ev("A+E", lambda r: ((r["url_score"] or 0) >= 95 and n(r) == 0 and (r["text_prob"] or 0) >= 0.5) or ((r["url_score"] or 0) >= 90 and n(r) >= 2))
ev("A+C+D", lambda r: ((r["url_score"] or 0) >= 95 and n(r) == 0 and (r["text_prob"] or 0) >= 0.5) or ((r["url_score"] or 0) >= 95 and strong(r) >= 1) or ((r["url_score"] or 0) >= 90 and n(r) >= 1 and (r["text_prob"] or 0) >= 0.5))
