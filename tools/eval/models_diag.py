# -*- coding: utf-8 -*-
"""models_diag.py — hangi model güçlü, darboğaz nerede."""
import json, os, sys, re
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results.jsonl"), encoding="utf-8") if l.strip()]

def auc(scores, labels):
    xs = sorted(zip(scores, labels), key=lambda t: t[0])
    pos = sum(labels)
    neg = len(labels) - pos
    rank_sum = 0
    for i, (_, l) in enumerate(xs, 1):
        if l == 1:
            rank_sum += i
    return (rank_sum - pos * (pos + 1) / 2) / (pos * neg) if pos and neg else float("nan")

real = [r for r in rows if r["track"] in ("real_phish", "real_ham") and r["score"] is not None]
lab = [1 if r["track"] == "real_phish" else 0 for r in real]

print("=== MODEL SEL ZIMNEN AUC (gercek 700) ===")
print("  text_prob      : %.3f" % auc([r.get("text_prob") or 0 for r in real], lab))
print("  text_adjusted  : %.3f" % auc([r.get("text_adjusted") or 0 for r in real], lab))
print("  url_score      : %.3f" % auc([(r.get("url_score") or 0) for r in real], lab))
print("  score (final)  : %.3f" % auc([r.get("score") or 0 for r in real], lab))

ph = [r for r in real if r["track"] == "real_phish"]
print()
print("=== text_prob dagilimi (400 phish) ===")
for lo in (0.0, 0.3, 0.5, 0.7, 0.85, 0.9, 0.95):
    print("  p>=%.2f : %3d" % (lo, sum(1 for r in ph if (r["text_prob"] or 0) >= lo)))

print()
print("=== text_prob<0.5 olan phish: url skoru ne diyor ===")
low = [r for r in ph if (r["text_prob"] or 0) < 0.5]
print("  n=%d  bunlarin url>=90: %d" % (len(low), sum(1 for r in low if (r["url_score"] or 0) >= 90)))

# HTML-only mi? raw EML'den content-type bak
print()
print("=== HTML-only / plain varligi (phish) ===")
htmlonly = plain = both = neither = 0
for r in ph:
    p = os.path.join(B, "corpus", r["id"].replace("/", os.sep))
    try:
        raw = open(p, "rb").read().decode("latin1")
    except Exception:
        continue
    has_html = re.search(r"content-type:\s*text/html", raw, re.I) is not None
    has_plain = re.search(r"content-type:\s*text/plain", raw, re.I) is not None
    if has_html and not has_plain:
        htmlonly += 1
    elif has_plain and not has_html:
        plain += 1
    elif has_html and has_plain:
        both += 1
    else:
        neither += 1
print("  html-only=%d  plain-only=%d  ikisi=%d  hicbiri=%d (n=%d)" % (htmlonly, plain, both, neither, htmlonly+plain+both+neither))