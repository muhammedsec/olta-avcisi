# -*- coding: utf-8 -*-
"""Korpus indirici — yalnizca kamuya acik beslemeler. Zararli URL'ler ASLA ziyaret edilmez."""
import os, sys, ssl, urllib.request, time
sys.stdout.reconfigure(encoding="utf-8")

BASE = r"C:\Users\pentester\Desktop\oltaavcisi\tools\eval"
RAW = os.path.join(BASE, "_raw")
os.makedirs(RAW, exist_ok=True)

ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/157.0.0.0"}

SOURCES = [
    ("openphish.txt", "https://openphish.com/feed.txt"),
    ("phishing_army.txt", "https://phishing.army/download/phishing_army_blocklist_extended.txt"),
    ("nazario_2025.mbox", "https://monkey.org/~jose/phishing/phishing-2025"),
    ("nazario_2024.mbox", "https://monkey.org/~jose/phishing/phishing-2024"),
    ("nazario_2023.mbox", "https://monkey.org/~jose/phishing/phishing-2023"),
    ("nazario_2.mbox", "https://monkey.org/~jose/phishing/phishing2.mbox"),
    ("sa_easy_ham.tar.bz2", "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2"),
    ("sa_hard_ham.tar.bz2", "https://spamassassin.apache.org/old/publiccorpus/20030228_hard_ham.tar.bz2"),
]

for name, url in SOURCES:
    dst = os.path.join(RAW, name)
    if os.path.exists(dst) and os.path.getsize(dst) > 1024:
        print("[SKIP] %-24s %8.1f KB" % (name, os.path.getsize(dst) / 1024))
        continue
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=90, context=ctx) as r, open(dst, "wb") as f:
            total = 0
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                f.write(chunk)
                total += len(chunk)
        magic = open(dst, "rb").read(4)
        print("[OK]   %-24s %8.1f KB  %5.1fs  magic=%r" % (name, total / 1024, time.time() - t0, magic))
    except Exception as e:
        print("[FAIL] %-24s %s: %s" % (name, type(e).__name__, str(e)[:120]))
