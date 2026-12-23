# -*- coding: utf-8 -*-
"""metrics.py — urun karari (band) uzerinden metrikler + skor esigi taramasi."""
import json, os, sys, math, random, collections
sys.stdout.reconfigure(encoding="utf-8")

BASE = os.path.dirname(os.path.abspath(__file__))
RES_NAME = sys.argv[1] if len(sys.argv) > 1 else "results.jsonl"
SUFFIX = "" if RES_NAME == "results.jsonl" else "_" + os.path.splitext(os.path.basename(RES_NAME))[0].replace("results_", "")
rows = [json.loads(l) for l in open(os.path.join(BASE, RES_NAME), encoding="utf-8") if l.strip()]
man = {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(BASE, "corpus", "manifest.jsonl"), encoding="utf-8") if l.strip()}
for r in rows:
    r["note"] = man.get(r["id"], {}).get("note", "")

random.seed(7)
DECIDED = {"safe", "warning", "quarantine"}


def dec(r, level):
    """Urun karari: quarantine | warning (uyari ve ustu)."""
    b = r["band"]
    if b == "quarantine":
        return 1
    if b == "warning":
        return 1 if level == "warn" else 0
    return 0


def confusion(sub, level):
    tp = fp = tn = fn = unk = 0
    for r in sub:
        if r["band"] not in DECIDED:
            unk += 1
            continue
        p = dec(r, level)
        if r["label"] == 1:
            tp += p; fn += (1 - p)
        else:
            fp += p; tn += (1 - p)
    return tp, fp, tn, fn, unk


def prf(tp, fp, tn, fn):
    p = tp / (tp + fp) if (tp + fp) else 0.0
    rc = tp / (tp + fn) if (tp + fn) else 0.0
    f = 2 * p * rc / (p + rc) if (p + rc) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return p, rc, f, fpr


def auc(sub):
    pos = [r["score"] for r in sub if r["label"] == 1 and r["score"] is not None]
    neg = [r["score"] for r in sub if r["label"] == 0 and r["score"] is not None]
    if not pos or not neg:
        return None
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
    ranks, i = {}, 0
    while i < len(allv):
        j = i
        while j + 1 < len(allv) and allv[j + 1][0] == allv[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1
        for k in range(i, j + 1):
            ranks.setdefault(allv[k][0], avg)
        i = j + 1
    rsum = sum(ranks[v] for v in pos)
    n1, n0 = len(pos), len(neg)
    return (rsum - n1 * (n1 + 1) / 2.0) / (n1 * n0)


def boot(sub, level, metric, iters=800):
    vals, n = [], len(sub)
    for _ in range(iters):
        s = [sub[random.randrange(n)] for _ in range(n)]
        tp, fp, tn, fn, _u = confusion(s, level)
        p, rc, f, fpr = prf(tp, fp, tn, fn)
        vals.append({"precision": p, "recall": rc, "f1": f, "fpr": fpr}[metric])
    vals.sort()
    return vals[int(.025 * iters)], vals[int(.975 * iters)]


def pct(v, q):
    v = sorted(v)
    return v[max(0, min(len(v) - 1, int(round(q * (len(v) - 1)))))] if v else None


def evaluate(name, sub, note=""):
    o = {"name": name, "n": len(sub), "note": note,
         "pos": sum(r["label"] for r in sub), "neg": sum(1 - r["label"] for r in sub)}
    for level, tag in [("quar", "quarantine"), ("warn", "warning_or_above")]:
        tp, fp, tn, fn, unk = confusion(sub, level)
        p, rc, f, fpr = prf(tp, fp, tn, fn)
        o[tag] = {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "unknown": unk,
                  "precision": round(p, 4), "recall": round(rc, 4), "f1": round(f, 4),
                  "fpr": round(fpr, 4),
                  "ci_f1": [round(x, 4) for x in boot(sub, level, "f1")],
                  "ci_recall": [round(x, 4) for x in boot(sub, level, "recall")],
                  "ci_fpr": [round(x, 4) for x in boot(sub, level, "fpr")]}
    _a = auc(sub)
    o["auc"] = round(_a, 4) if _a is not None else None
    ms = [r["ms"] for r in sub if r.get("ms")]
    o["latency_ms"] = {"p50": round(pct(ms, .5), 2), "p95": round(pct(ms, .95), 2),
                       "p99": round(pct(ms, .99), 2), "max": round(max(ms), 1)}
    o["band_counts"] = dict(collections.Counter(r["band"] for r in sub))
    return o


def sel(*tracks):
    return [r for r in rows if r["track"] in tracks]


sets = [
    ("REAL (ana metrik)", sel("real_phish", "real_ham"),
     "Nazario gercek phishing (2023-2025) vs SpamAssassin gercek ham"),
    ("SYNTH-REALISTIC", sel("synth_realistic", "synth_legit"),
     "OpenPhish URL'li saglam sentetik vs elle yazilmis mesru TR"),
    ("SYNTH-CRUDE", sel("synth_crude", "synth_legit"),
     "phishing.army domainli dandik sentetik vs elle yazilmis mesru TR"),
    ("SYNTH-BIRLESIK", sel("synth_realistic", "synth_crude", "synth_legit"),
     "iki sentetik pozitif ailesi birlikte"),
    ("TUMU", rows, "butun korpus (bilgi amacli)"),
]

out = {"sets": [], "tracks": {}, "sources": {}, "diagnostics": {}, "score_sweep": []}
for name, sub, note in sets:
    out["sets"].append(evaluate(name, sub, note))
for t in ["real_phish", "real_ham", "synth_realistic", "synth_crude", "synth_legit"]:
    out["tracks"][t] = evaluate(t, sel(t))
for src in sorted(set(r["source"] for r in rows)):
    sub = [r for r in rows if r["source"] == src]
    if len(sub) >= 20:
        out["sources"][src] = evaluate(src, sub)

# skor esigi taramasi (sadece analitik; urun band kullanir)
real = [r for r in rows if r["track"] in ("real_phish", "real_ham") and r["score"] is not None]
for thr in [55, 60, 65, 70, 75, 80, 85, 90]:
    tp = sum(1 for r in real if r["label"] == 1 and r["score"] >= thr)
    fp = sum(1 for r in real if r["label"] == 0 and r["score"] >= thr)
    fn = sum(1 for r in real if r["label"] == 1 and r["score"] < thr)
    tn = sum(1 for r in real if r["label"] == 0 and r["score"] < thr)
    p, rc, f, fpr = prf(tp, fp, tn, fn)
    out["score_sweep"].append({"thr": thr, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                               "precision": round(p, 3), "recall": round(rc, 3),
                               "f1": round(f, 3), "fpr": round(fpr, 3)})

fnl = [r for r in sel("real_phish") if r["band"] in ("safe", "insufficient")]
fpw = [r for r in sel("real_ham") if dec(r, "warn") == 1]
quar_ham = [r for r in sel("real_ham") if r["band"] == "quarantine"]


def rfreq(lst, k=8):
    c = collections.Counter()
    for r in lst:
        for x in r.get("reasons", []):
            c[x.split(":")[0][:70]] += 1
    return c.most_common(k)


out["diagnostics"] = {
    "real_phish_below_warning": len(fnl),
    "real_phish_below_warning_no_link": sum(1 for r in fnl if r.get("links", 0) == 0),
    "real_phish_insufficient": sum(1 for r in fnl if r["band"] == "insufficient"),
    "real_ham_warned": len(fpw),
    "real_ham_quarantined": len(quar_ham),
    "display_brand_hit_ham": sum(1 for r in sel("real_ham") if r.get("display_brand_hit")),
    "display_brand_hit_phish": sum(1 for r in sel("real_phish") if r.get("display_brand_hit")),
    "warn_but_score_below_65": sum(1 for r in rows if r["band"] == "warning" and (r["score"] or 0) < 65),
    "crude_missed": sum(1 for r in sel("synth_crude") if r["band"] in ("safe", "insufficient")),
    "crude_missed_url90": sum(1 for r in sel("synth_crude")
                              if r["band"] in ("safe", "insufficient") and (r.get("url_score") or 0) >= 90),
    "crude_missed_one_link": sum(1 for r in sel("synth_crude")
                                 if r["band"] in ("safe", "insufficient") and r.get("links") == 1),
    "policy_phish": collections.Counter(r.get("policy") or "(yok)" for r in sel("real_phish")).most_common(6),
    "policy_ham": collections.Counter(r.get("policy") or "(yok)" for r in sel("real_ham")).most_common(4),
    "slowest": [{"ms": round(r["ms"], 1), "track": r["track"], "links": r["links"],
                 "note": (r["note"] or "")[:60]} for r in sorted(rows, key=lambda x: -(x.get("ms") or 0))[:3]],
}

with open(os.path.join(BASE, "metrics%s.json" % SUFFIX), "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False, indent=2)


def n(x, d=3):
    return ("%." + str(d) + "f") % x


L = []
L.append("# Olta Avcısı — Deneysel Değerlendirme\n")
L.append("**Korpus:** %d EML (%d pozitif / %d negatif) · **Model:** mail_linear + mail_aux (maks birleşim) + url_trees (LightGBM) · "
         "**Karar:** ürün bantları (safe / warning / quarantine / insufficient)\n" % (
             len(rows), sum(r["label"] for r in rows), sum(1 - r["label"] for r in rows)))
L.append("## 1. Ana tablo\n")
L.append("| Set | n | Karantina P | Karantina R | F1 | FPR | Uyarı+ R | Uyarı+ FPR | AUC |")
L.append("|---|---|---|---|---|---|---|---|---|")
for s in out["sets"]:
    q, w = s["quarantine"], s["warning_or_above"]
    L.append("| %s | %d | %s | %s | %s | %s | %s | %s | %s |" % (
        s["name"], s["n"], n(q["precision"]), n(q["recall"]), n(q["f1"]), n(q["fpr"]),
        n(w["recall"]), n(w["fpr"]), n(s["auc"]) if s["auc"] is not None else "—"))
L.append("\n## 2. Bant dağılımı\n")
L.append("| Track | n | quarantine | warning | safe | insufficient |")
L.append("|---|---|---|---|---|---|")
for t in ["real_phish", "real_ham", "synth_realistic", "synth_crude", "synth_legit"]:
    b = out["tracks"][t]["band_counts"]
    L.append("| %s | %d | %d | %d | %d | %d |" % (t, out["tracks"][t]["n"], b.get("quarantine", 0),
                                                 b.get("warning", 0), b.get("safe", 0), b.get("insufficient", 0)))
L.append("\n## 3. Kaynak bazında (gerçek veri)\n")
L.append("| Kaynak | n | poz | Karantina R | Uyarı+ R | Uyarı+ FPR |")
L.append("|---|---|---|---|---|---|")
for k, s in out["sources"].items():
    L.append("| %s | %d | %d | %s | %s | %s |" % (k, s["n"], s["pos"],
        n(s["quarantine"]["recall"]), n(s["warning_or_above"]["recall"]), n(s["warning_or_above"]["fpr"])))
L.append("\n## 4. Gecikme (Node, tek çekirdek)\n")
L.append("| Set | p50 | p95 | p99 | max |")
L.append("|---|---|---|---|---|")
for s in out["sets"]:
    l = s["latency_ms"]
    L.append("| %s | %s ms | %s ms | %s ms | %s ms |" % (s["name"], l["p50"], l["p95"], l["p99"], l["max"]))
L.append("\n## 5. Bootstrap %95 GA (karantina)\n")
L.append("| Set | F1 | GA | Recall | GA | FPR | GA |")
L.append("|---|---|---|---|---|---|---|")
for s in out["sets"]:
    q = s["quarantine"]
    L.append("| %s | %s | %s–%s | %s | %s–%s | %s | %s–%s |" % (
        s["name"], n(q["f1"]), n(q["ci_f1"][0]), n(q["ci_f1"][1]),
        n(q["recall"]), n(q["ci_recall"][0]), n(q["ci_recall"][1]),
        n(q["fpr"]), n(q["ci_fpr"][0]), n(q["ci_fpr"][1])))
L.append("\n## 6. Skor eşiği taraması (analitik)\n")
L.append("| Eşik | TP | FP | FN | TN | Precision | Recall | F1 | FPR |")
L.append("|---|---|---|---|---|---|---|---|---|")
for s in out["score_sweep"]:
    L.append("| %d | %d | %d | %d | %d | %s | %s | %s | %s |" % (
        s["thr"], s["tp"], s["fp"], s["fn"], s["tn"], n(s["precision"]), n(s["recall"]), n(s["f1"]), n(s["fpr"])))
d = out["diagnostics"]
L.append("\n## 7. Teşhis\n")
L.append("- Gerçek phishing'te uyarı altında kalan: **%d/400** (bunun %d'i `insufficient`, %d'i linksiz)" % (
    d["real_phish_below_warning"], d["real_phish_insufficient"], d["real_phish_below_warning_no_link"]))
L.append("- Gerçek ham'da uyarı alan: **%d/300**, karantinaya düşen: **%d**" % (d["real_ham_warned"], d["real_ham_quarantined"]))
L.append("- `display_brand_hit` : gerçek ham'da **%d/300**, gerçek phishing'te **%d/400**" % (
    d["display_brand_hit_ham"], d["display_brand_hit_phish"]))
L.append("- Bandı `warning` olup skoru 65'in altında olan: **%d** (bant ile skor ayrışıyor)" % d["warn_but_score_below_65"])
L.append("- Sentetik dandik kaçan: **%d/100**, bunların %d'sinde URL ≥90, %d'sinde tek link" % (
    d["crude_missed"], d["crude_missed_url90"], d["crude_missed_one_link"]))
L.append("\n### Gerçek phishing politikaları\n")
for k, v in d["policy_phish"]:
    L.append("- %d × %s" % (v, k))
L.append("\n### Gerçek ham politikaları\n")
for k, v in d["policy_ham"]:
    L.append("- %d × %s" % (v, k))
L.append("\n### En yavaş 3\n")
for s in d["slowest"]:
    L.append("- %.1f ms · %s · links=%d · %s" % (s["ms"], s["track"], s["links"], s["note"]))

with open(os.path.join(BASE, "REPORT%s.md" % SUFFIX), "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")
print("\n".join(L))
print("\n[OK] metrics%s.json + REPORT%s.md" % (SUFFIX, SUFFIX))
