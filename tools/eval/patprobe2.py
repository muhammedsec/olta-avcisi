# -*- coding: utf-8 -*-
"""patprobe2.py — path-embedded domain desenini siki tanimla ve olc."""
import json, os, re, sys
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results_v4.jsonl"), encoding="utf-8") if l.strip()]

FILE_EXT = {"html", "htm", "php", "asp", "aspx", "jsp", "cgi", "pl", "py", "rb", "sh",
            "json", "xml", "txt", "pdf", "zip", "rar", "gz", "tar", "js", "css", "png",
            "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "mp4", "mp3"}

def split_url(u):
    m = re.match(r"^([a-z][a-z0-9+.-]*):\/\/([^\/?#]+)([^?#]*)(?:\?([^#]*))?", u or "", re.I)
    if not m:
        return None
    host = m.group(2).split("@")[-1].split(":")[0].lower()
    return host, m.group(3) or "", m.group(4) or ""

def reg(host):
    p = host.split(".")
    if len(p) >= 3 and p[-2] in ("com", "net", "org", "gov", "edu", "co", "ac") and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:]) if len(p) >= 2 else host

def path_domain(u):
    x = split_url(u)
    if not x:
        return False
    host, path, _q = x
    h = reg(host)
    for seg in path.split("/"):
        seg = seg.strip().lower()
        if seg.count(".") < 1 or len(seg) < 5 or len(seg) > 64:
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,6}", seg):
            continue
        tld = seg.rsplit(".", 1)[-1]
        if tld in FILE_EXT:
            continue
        if reg(seg) == h:
            continue
        return True
    return False

def count(track, fn):
    xs = [r for r in rows if r["track"] == track and fn(r.get("top_url"))]
    return len(xs), xs

p, px = count("real_phish", path_domain)
h, hx = count("real_ham", path_domain)
print("path_domain (siki): phish=%d ham=%d" % (p, h))
safe = [r for r in px if r["band"] == "safe"]
print("  bunlarin safe olani: %d  quarantine: %d  warning: %d" % (
    len(safe), sum(1 for r in px if r["band"] == "quarantine"), sum(1 for r in px if r["band"] == "warning")))
print("  ham isabetleri:")
for r in hx:
    print("    ", (r.get("top_url") or "")[:100])
print("  ornek phish:")
for r in [x for x in px if x["band"] == "safe"][:10]:
    print("    url=%3.0f p=%.2f %s" % (r["url_score"] or 0, r["text_prob"] or 0, (r.get("top_url") or "")[:96]))
