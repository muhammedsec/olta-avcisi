# -*- coding: utf-8 -*-
"""
build_dataset.py — URL modeli için etiketli URL veri setini üret.

Kaynaklar (hepsi çevrimdışı, tools/eval/_raw ve mevcut korpustan):
  phish  : phishing.army blok listesi (146.748 domain) + OpenPhish feed (300 URL)
  benign : popular.json (10.036 domain) + SpamAssassin ham korpusundan çıkarılan URL'ler

Çıktı   : data/url_dataset.tsv  (url<TAB>label<TAB>source)

Dikkat  : Nazario mbox'ları bu sete KASITLI dahil edilmez. Böylece
          tools/eval'deki REAL (Nazario) kümesi, yeniden eğitilen model için
          temiz bir genelleme testi olur (etiket sızıntısı yok).
"""
import json, os, re, sys
import email
import email.policy

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(ROOT)
RAW = os.path.join(PROJ, "tools", "eval", "_raw")
CORPUS = os.path.join(PROJ, "tools", "eval", "corpus")
DATA = os.path.join(ROOT, "data")
EXT = os.path.join(PROJ, "extension")
os.makedirs(DATA, exist_ok=True)

URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.I)


def clean_url(u):
    u = u.strip().rstrip(".,;:!?)")
    if len(u) < 10 or " " in u:
        return None
    return u


def popular_benign():
    pop = json.load(open(os.path.join(EXT, "data", "popular.json"), encoding="utf-8"))
    out = []
    for d in pop:
        if d and isinstance(d, str):
            out.append(("https://" + d.rstrip("/.") + "/", "benign", "popular"))
    return out


def sa_ham_benign():
    """Kurulu korpustaki real_ham EML'lerinden URL çıkar."""
    out = []
    ham_dir = os.path.join(CORPUS, "real_ham")
    for fn in os.listdir(ham_dir):
        p = os.path.join(ham_dir, fn)
        try:
            raw = open(p, "rb").read()
        except Exception:
            continue
        try:
            msg = email.message_from_bytes(raw, policy=email.policy.default)
        except Exception:
            continue
        parts = msg.walk() if msg.is_multipart() else [msg]
        for part in parts:
            try:
                payload = part.get_payload(decode=True)
            except Exception:
                payload = None
            body = payload if isinstance(payload, bytes) else str(part.get_payload()).encode("utf-8", "replace")
            for u in URL_RE.findall(body.decode("latin1", "replace")):
                cu = clean_url(u)
                if cu:
                    out.append((cu, "benign", "spamassassin-ham"))
    return out


def phishing_army_phish(limit_hint=60000):
    out = []
    for line in open(os.path.join(RAW, "phishing_army.txt"), encoding="utf-8", errors="replace"):
        d = line.strip()
        if not d or d.startswith("#"):
            continue
        # blok listesi domain/alt-alan; kök URL olarak etiketle (yol yok, gerçekçi değil ama etiketsiz)
        if not re.fullmatch(r"[a-z0-9.-]+", d, re.I):
            continue
        out.append(("http://" + d + "/", "phish", "phishing-army"))
        if len(out) >= limit_hint:
            break
    return out


def openphish_phish():
    out = []
    for line in open(os.path.join(RAW, "openphish.txt"), encoding="utf-8", errors="replace"):
        u = line.strip()
        if not u or u.startswith("#"):
            continue
        cu = clean_url(u)
        if cu:
            out.append((cu, "phish", "openphish"))
    return out


def main():
    rows = []
    phish = phishing_army_phish()
    phish += openphish_phish()
    benign = popular_benign()
    benign += sa_ham_benign()

    # tekil URL'lere indir (label çakışmasında phish kazanır: aynı host iki listede olmaz ama güvenli olsun)
    seen = {}
    for url, label, src in benign:
        if url not in seen:
            seen[url] = (label, src)
    for url, label, src in phish:
        seen[url] = (label, src)  # phish öncelikli

    out_path = os.path.join(DATA, "url_dataset.tsv")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("url\tlabel\tsource\n")
        for url, (label, src) in sorted(seen.items()):
            f.write("%s\t%s\t%s\n" % (url, label, src))

    n_p = sum(1 for v in seen.values() if v[0] == "phish")
    n_b = sum(1 for v in seen.values() if v[0] == "benign")
    print("url_dataset.tsv yazıldı")
    print("  toplam   : %d" % len(seen))
    print("  phish    : %d" % n_p)
    print("  benign   : %d" % n_b)
    print("  kaynaklar: %s" % {s: sum(1 for v in seen.values() if v[1] == s)
                          for s in sorted({v[1] for v in seen.values()})})


if __name__ == "__main__":
    main()