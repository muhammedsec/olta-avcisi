# -*- coding: utf-8 -*-
"""patprobe.py — aday yapisal URL desenlerinin phish/ham oranini olc."""
import json, os, re, sys, base64
sys.stdout.reconfigure(encoding="utf-8")
B = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(B, "results_v4.jsonl"), encoding="utf-8") if l.strip()]

TLDS = r"(?:com|net|org|info|biz|xyz|top|club|online|site|shop|store|icu|vip|live|ru|cn|br|in|tr|de|uk|io|co|me|cc|ws|su|pl|cz|cl|au|ca|fr|it|nl|se|no|fi|dk|es|pt|gr|ro|hu|bg|ua|kz|az|ir|iq|sa|ae|eg|ma|tn|za|mx|ar|pe|ve|ec|uy|py|bo)"
RE_PATH_DOMAIN = re.compile(r"[a-z0-9][a-z0-9-]{1,62}\." + TLDS + r"(?:[/:?#]|$)", re.I)

def parts(u):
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
    x = parts(u)
    if not x:
        return False
    host, path, q = x
    h = reg(host)
    for mm in RE_PATH_DOMAIN.finditer(path + "/" + q):
        cand = mm.group(0).rstrip("/:?#").lower()
        if reg(cand) != h:
            return True
    return False

def redir_b64(u):
    x = parts(u)
    if not x:
        return False
    for v in re.split(r"[&;]", x[2]):
        v = v.split("=", 1)[-1]
        if len(v) < 16:
            continue
        v2 = v.replace("%3D", "=").replace("%2F", "/")
        v2 += "=" * (-len(v2) % 4)
        try:
            d = base64.b64decode(v2, validate=False).decode("latin1")
        except Exception:
            continue
        if re.match(r"^https?://", d, re.I):
            return True
    return False

BUCKETS = ("r2.dev", "ipfs.io", "dweb.link", "arweave.net", "workers.dev", "pages.dev",
           "web.app", "firebaseapp.com", "vercel.app", "netlify.app", "github.io")

def bucket(u):
    x = parts(u)
    if not x:
        return False
    return any(x[0] == b or x[0].endswith("." + b) for b in BUCKETS)

def long_slug(u):
    x = parts(u)
    if not x:
        return False
    for seg in x[1].split("/"):
        if len(seg) >= 24 and re.fullmatch(r"[A-Za-z0-9_\-]+", seg or ""):
            return True
    return False

PATS = [("path_domain", path_domain), ("redir_b64", redir_b64), ("bucket", bucket), ("long_slug", long_slug)]

print("%-14s %-6s %-6s %-6s" % ("desen", "phish", "ham", "phish>=90"))
for name, fn in PATS:
    p = sum(1 for r in rows if r["track"] == "real_phish" and fn(r.get("top_url")))
    h = sum(1 for r in rows if r["track"] == "real_ham" and fn(r.get("top_url")))
    p90 = sum(1 for r in rows if r["track"] == "real_phish" and (r["url_score"] or 0) >= 90 and fn(r.get("top_url")))
    print("%-14s %-6d %-6d %-6d" % (name, p, h, p90))

print()
print("=== birlikte ===")
for combo in (("path_domain", "redir_b64"), ("path_domain", "redir_b64", "bucket"), ("path_domain", "redir_b64", "bucket", "long_slug")):
    pred = lambda u: any(fn(u) for nm, fn in PATS if nm in combo)
    p = sum(1 for r in rows if r["track"] == "real_phish" and pred(r.get("top_url")))
    h = sum(1 for r in rows if r["track"] == "real_ham" and pred(r.get("top_url")))
    safe = sum(1 for r in rows if r["track"] == "real_phish" and r["band"] == "safe" and pred(r.get("top_url")))
    print("  %-40s phish=%3d ham=%2d  (bunlarin safe olani=%d)" % ("+".join(combo), p, h, safe))

print()
print("=== ham isabet ornekleri ===")
for r in rows:
    if r["track"] == "real_ham":
        hit = [nm for nm, fn in PATS if fn(r.get("top_url"))]
        if hit:
            print("  %-16s %s" % (",".join(hit), (r.get("top_url") or "")[:96]))
