# -*- coding: utf-8 -*-
"""pop.py — 'bilinmeyen domainde hassas yol' kuralini olc (dev/test)."""
import json, os, re, sys
sys.stdout.reconfigure(encoding="utf-8")
import hashlib
def _splitbit(s):
    return int(hashlib.md5(s.encode('utf-8')).hexdigest()[:8], 16) % 2

B = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.abspath(os.path.join(B, "..", "..", "extension"))
POP = set(json.load(open(os.path.join(EXT, "data", "popular.json"), encoding="utf-8")))
rows = [json.loads(l) for l in open(os.path.join(B, "results_v6.jsonl"), encoding="utf-8") if l.strip()]

SENS = re.compile(r"/(hesap|giris|giriş|odeme|ödeme|dogrula|doğrula|sifre|şifre|login|signin|sign-in|"
                  r"verify|account|secure|update|confirm|wallet|cuzdan|banka|kart|payment|billing)(/|$|\?|\.|-)", re.I)

def host(u):
    m = re.match(r"^[a-z]+://([^/?#]+)", u or "", re.I)
    return (m.group(1).split("@")[-1].split(":")[0].lower() if m else "")

def in_pop(h):
    h = (h or "").lower()
    if h.startswith("www."):
        h = h[4:]
    p = h.split(".")
    cands = {h}
    if len(p) >= 2:
        cands.add(".".join(p[-2:]))
    if len(p) >= 3:
        cands.add(".".join(p[-3:]))
    return any(c in POP for c in cands)

def sens_path(r):
    return bool(SENS.search(r.get("top_url") or ""))

def unknown_host(r):
    return not in_pop(host(r.get("top_url")))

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
            if pred(r):
                if pos:
                    tp += 1
                else:
                    fp += 1
        print("   %-4s TP=%3d  R=%.3f  FP=%2d" % (sp, tp, tp / P, fp))

print("toplam hassas-yol:", sum(1 for r in rows if sens_path(r) and r["track"] == "real_phish"),
      "/", sum(1 for r in rows if sens_path(r) and r["track"] == "real_ham"), "(phish/ham)")
print()
ev("P1 hassas yol + populer olmayan host", lambda r: sens_path(r) and unknown_host(r))
ev("P2 P1 + url>=50", lambda r: sens_path(r) and unknown_host(r) and (r["url_score"] or 0) >= 50)
ev("P3 P1 + url>=80", lambda r: sens_path(r) and unknown_host(r) and (r["url_score"] or 0) >= 80)
ev("P4 P1 + textAdj>=0.4", lambda r: sens_path(r) and unknown_host(r) and (r.get("text_adjusted") or 0) >= 0.4)
ev("P5 populer olmayan host + url>=95", lambda r: unknown_host(r) and (r["url_score"] or 0) >= 95)
ev("P6 populer olmayan host + url>=95 + textAdj>=0.4",
   lambda r: unknown_host(r) and (r["url_score"] or 0) >= 95 and (r.get("text_adjusted") or 0) >= 0.4)

print()
print("=== P1 ham isabetleri ===")
for r in rows:
    if r["track"] == "real_ham" and sens_path(r) and unknown_host(r):
        print("   %s" % (r.get("top_url") or "")[:100])
print()
print("=== P1 phish ama su an safe ===")
for r in rows:
    if r["track"] == "real_phish" and r["band"] in ("safe", "insufficient") and sens_path(r) and unknown_host(r):
        print("   url=%3.0f adj=%.2f | %s" % (r["url_score"] or 0, r.get("text_adjusted") or 0, (r.get("top_url") or "")[:84]))
