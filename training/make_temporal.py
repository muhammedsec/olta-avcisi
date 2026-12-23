# -*- coding: utf-8 -*-
"""
make_temporal.py — zamansal ayrımlı URL eğitim/prob seti üret.

TRAIN  : phish = phishing.army + openphish + nazario 2023 + nazario 2024
         benign = popular.json (SA-ham KASITLI hariç → prob için temiz tutulur)
PROBE  : phish = nazario 2025 (1228 URL)   benign = spamassassin-ham (1156 URL)
         → URL-düzeyinde AUC'yu etiket sızıntısı olmadan ölçmek için.
"""
import json, os, re, sys
import email, email.policy

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(ROOT)
RAW = os.path.join(PROJ, "tools", "eval", "_raw")
CORPUS = os.path.join(PROJ, "tools", "eval", "corpus")
DATA = os.path.join(ROOT, "data")
EXT = os.path.join(PROJ, "extension")
os.makedirs(DATA, exist_ok=True)
URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.I)


def clean(u):
    u = u.strip().rstrip(".,;:!?)").split("#")[0]
    return u if (len(u) >= 10 and " " not in u and "@" not in u) else None


def popular():
    pop = json.load(open(os.path.join(EXT, "data", "popular.json"), encoding="utf-8"))
    return [("https://" + d.rstrip("/.") + "/", "benign") for d in pop if isinstance(d, str) and d]


def army():
    out = []
    for line in open(os.path.join(RAW, "phishing_army.txt"), encoding="utf-8", errors="replace"):
        d = line.strip()
        if not d or d.startswith("#") or not re.fullmatch(r"[a-z0-9.-]+", d, re.I):
            continue
        out.append(("http://" + d + "/", "phish"))
        if len(out) >= 60000:
            break
    return out


def openphish():
    out = []
    for line in open(os.path.join(RAW, "openphish.txt"), encoding="utf-8", errors="replace"):
        u = clean(line.strip())
        if u and not line.startswith("#"):
            out.append((u, "phish"))
    return out


def nazario(years):
    out = []
    for line in open(os.path.join(DATA, "nazario_urls.tsv"), encoding="utf-8"):
        parts = line.strip().split("\t")
        if len(parts) == 2 and parts[1] in years and parts[0] != "url":
            out.append((parts[0], "phish"))
    return out


def sa_ham():
    out = []
    for fn in os.listdir(os.path.join(CORPUS, "real_ham")):
        p = os.path.join(CORPUS, "real_ham", fn)
        try:
            msg = email.message_from_bytes(open(p, "rb").read(), policy=email.policy.default)
        except Exception:
            continue
        parts = msg.walk() if msg.is_multipart() else [msg]
        for part in parts:
            try:
                body = part.get_payload(decode=True)
            except Exception:
                body = None
            raw = body if isinstance(body, bytes) else str(part.get_payload()).encode("utf-8", "replace")
            for u in URL_RE.findall(raw.decode("latin1", "replace")):
                cu = clean(u)
                if cu:
                    out.append((cu, "benign"))
    return out


def write(path, rows):
    seen = set()
    with open(path, "w", encoding="utf-8") as f:
        f.write("url\tlabel\n")
        for url, label in rows:
            if url in seen:
                continue
            seen.add(url)
            f.write("%s\t%s\n" % (url, label))
    return len(seen)


def main():
    train = army() + openphish() + nazario({"2023", "2024"}) + popular()
    probe = nazario({"2025"}) + sa_ham()

    nt = write(os.path.join(DATA, "train_temporal.tsv"), train)
    np_ = write(os.path.join(DATA, "probe_temporal.tsv"), probe)

    cp = Counter(l for _, l in train)
    cpr = Counter(l for _, l in probe)
    print("train_temporal.tsv : %d (%s)" % (nt, dict(cp)))
    print("probe_temporal.tsv : %d (%s)" % (np_, dict(cpr)))


from collections import Counter

if __name__ == "__main__":
    main()