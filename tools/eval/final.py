# -*- coding: utf-8 -*-
"""final.py — gelistirme/dogrulama ayrimi ile bant metrikleri."""
import json, os, sys
sys.stdout.reconfigure(encoding="utf-8")
import hashlib
def _splitbit(s):
    return int(hashlib.md5(s.encode('utf-8')).hexdigest()[:8], 16) % 2

B = os.path.dirname(os.path.abspath(__file__))
name = sys.argv[1] if len(sys.argv) > 1 else "results.jsonl"
rows = [json.loads(l) for l in open(os.path.join(B, name), encoding="utf-8") if l.strip()]

def split(r):
    if r["track"] == "real_phish":
        return "gelistirme" if r["source"] in ("nazario-2023", "nazario-2024") else "dogrulama"
    return "gelistirme" if _splitbit(r["id"]) == 0 else "dogrulama"

def metrics(xs):
    # metrics.py ile aynı sözleşme: "insufficient" karar değildir, matrise girmez.
    xs = [r for r in xs if r["band"] != "insufficient"]
    pos = sum(1 for r in xs if r["label"] == 1)
    neg = sum(1 for r in xs if r["label"] == 0)
    tp = sum(1 for r in xs if r["label"] == 1 and r["band"] == "quarantine")
    fp = sum(1 for r in xs if r["label"] == 0 and r["band"] == "quarantine")
    fn = pos - tp
    tn = neg - fp
    tpw = sum(1 for r in xs if r["label"] == 1 and r["band"] in ("quarantine", "warning"))
    fpw = sum(1 for r in xs if r["label"] == 0 and r["band"] in ("quarantine", "warning"))
    P = tp / (tp + fp) if tp + fp else 0.0
    R = tp / pos if pos else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    return dict(n=len(xs), tp=tp, fp=fp, P=P, R=R, F1=F,
                FPR=fp / neg if neg else 0.0,
                Rw=tpw / pos if pos else 0.0,
                FPRw=fpw / neg if neg else 0.0)

real = [r for r in rows if r["track"] in ("real_phish", "real_ham")]
print("| Küme | n | Karantina P | Karantina R | F1 | FPR | Uyarı+ R | Uyarı+ FPR |")
print("|---|---|---|---|---|---|---|---|")
for nm, xs in (("Geliştirme (2023+2024, ham yarısı)", [r for r in real if split(r) == "gelistirme"]),
               ("Doğrulama (2025, ham yarısı)", [r for r in real if split(r) == "dogrulama"]),
               ("REAL (tümü)", real)):
    m = metrics(xs)
    print("| %s | %d | %.3f | %.3f | %.3f | %.3f | %.3f | %.3f |" % (
        nm, m["n"], m["P"], m["R"], m["F1"], m["FPR"], m["Rw"], m["FPRw"]))
