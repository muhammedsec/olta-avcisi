# -*- coding: utf-8 -*-
"""
nazario_urls.py — Nazario mbox'larından URL'leri yıl etiketiyle çıkar.
Çıktı: data/nazario_urls.tsv  (url<TAB>year)
Eğitim için path-zengin gerçek phishing kaynağı; zamansal ayrım (temporal split)
yapılabilmesi için yıl kaydı tutulur.
"""
import mailbox, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(os.path.dirname(ROOT), "tools", "eval", "_raw")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA, exist_ok=True)

URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.I)

FILES = {
    "nazario_2023.mbox": "2023",
    "nazario_2024.mbox": "2024",
    "nazario_2025.mbox": "2025",
    "nazario_2.mbox": "2024",  # bilinmeyen dönem; 2024 grubuna kat (NOT: doğrula)
}


def clean(u):
    u = u.strip().rstrip(".,;:!?)")
    u = u.split("#")[0]  # #jose@monkey.org gibi anonimleştirme fragment'ını at
    if len(u) < 10 or " " in u or "@" in u:
        return None
    return u


def main():
    seen = {}
    for fn, year in FILES.items():
        p = os.path.join(RAW, fn)
        if not os.path.exists(p):
            continue
        mb = mailbox.mbox(p)
        n_urls = 0
        for m in mb:
            parts = m.walk() if m.is_multipart() else [m]
            for part in parts:
                pl = part.get_payload(decode=True)
                if not pl:
                    continue
                for u in URL_RE.findall(pl.decode("latin1", "replace")):
                    cu = clean(u)
                    if cu and cu not in seen:
                        seen[cu] = year
                        n_urls += 1
        print("%-22s -> %d tekil URL (yıl %s)" % (fn, n_urls, year))

    out = os.path.join(DATA, "nazario_urls.tsv")
    with open(out, "w", encoding="utf-8") as f:
        f.write("url\tyear\n")
        for url, year in sorted(seen.items(), key=lambda kv: (kv[1], kv[0])):
            f.write("%s\t%s\n" % (url, year))

    from collections import Counter
    print("\nnazario_urls.tsv: %d URL" % len(seen))
    print("yıl dağılımı:", dict(Counter(seen.values())))


if __name__ == "__main__":
    main()