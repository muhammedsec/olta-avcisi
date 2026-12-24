# -*- coding: utf-8 -*-
"""build_url_dataset_v4.py — SIZINTISIZ (grouped) URL veri seti.

Önceki v3tr'nin bilinen kusurları:
  1) tr_test_doms[:600] hem negatif eğitime hem teste giriyordu (satır 131 vs 214)
  2) Split URL bazlı rastgeleydi → aynı domainin farklı path'leri iki tarafta
  3) Typosquat üretimi marka bazlı olduğu halde bölme marka bazlı değildi

v4 kuralı:
  - Grup anahtarı = kayıtlı domain (eTLD+1); typosquat'larda marka grubu ("brand:<ad>")
  - Bir grup YALNIZCA bir split'te bulunur (train / val / test)
  - Aynı URL birden fazla kaynakta varsa tek kayıt
  - Test seti bu betikten sonra DONDURULUR; eğitim ayarı test üzerinden yapılmaz
"""
import csv, json, os, random, sys, hashlib
import numpy as np

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
from url_features_v3 import build_vector_v3, FEATURE_NAMES_V3, _POPULAR, TR_TRUSTED

REF = r"C:\Users\pentester\Desktop\genel\TeknoFest2027Projesi\PhishGuard_AI\analyzerBackend\ml\dataset"
DUZ = os.path.join(REF, "d\u00fczg\u00fcnUrller")
OUT_NPZ = os.path.join(BASE, "url_v4_grouped.npz")
OUT_TEST = os.path.join(BASE, "url_v4_test.json")
OUT_META = os.path.join(BASE, "url_v4_meta.json")
META_ONLY = "--meta-only" in sys.argv
V41 = "--v41" in sys.argv
if V41:
    OUT_NPZ = os.path.join(BASE, "url_v41_grouped.npz")
    OUT_TEST = os.path.join(BASE, "url_v41_test.json")
    OUT_META = os.path.join(BASE, "url_v41_meta.json")

# ── TR marka kökleri (gerçek domainler negatif; typosquat'ları pozitif) ──
TR_ROOTS = ["garanti.com.tr","garantibbva.com.tr","ziraatbank.com.tr","isbank.com.tr","akbank.com",
    "yapikredi.com.tr","vakifbank.com.tr","halkbank.com.tr","qnb.com.tr","denizbank.com","teb.com.tr",
    "ingbank.com.tr","odeabank.com.tr","papara.com","trendyol.com","hepsiburada.com","n11.com",
    "sahibinden.com","getir.com","yemeksepeti.com","ptt.gov.tr","aras.com.tr","yurticikargo.com",
    "mngkargo.com.tr","turkcell.com.tr","vodafone.com.tr","turktelekom.com.tr","turkishairlines.com",
    "pegasus.com","turkiye.gov.tr","meb.gov.tr","sgk.gov.tr","gib.gov.tr","saglik.gov.tr","osym.gov.tr",
    "tubitak.gov.tr","aa.com.tr","hurriyet.com.tr","ntv.com.tr","sabah.com.tr","milliyet.com.tr",
    "instagram.com","facebook.com","whatsapp.com","netflix.com","spotify.com","google.com","youtube.com",
    "microsoft.com","apple.com","github.com","amazon.com.tr","ziraat.com.tr","isbank.com","garan.com.tr"]

# Türkiye'de yaygın iki seviyeli son ekler
TR_SUFFIX2 = {"com.tr", "gov.tr", "org.tr", "edu.tr", "net.tr", "k12.tr", "av.tr", "bel.tr",
              "pol.tr", "mil.tr", "tsk.tr", "biz.tr", "info.tr", "name.tr", "tv.tr", "gen.tr",
              "web.tr", "dr.tr", "edu.tr", "k12.tr"}

def norm(u):
    u = (u or "").strip().lower()
    u = u.replace("hxxps://", "https://").replace("hxxp://", "http://").replace("[.]", ".")
    if u and not u.startswith(("http://", "https://")):
        u = "http://" + u
    return u

from urllib.parse import urlparse

def host_of(u):
    try:
        h = urlparse(norm(u)).hostname or ""
        return h[4:] if h.startswith("www.") else h
    except Exception:
        return ""

def registered_domain(host):
    """eTLD+1 (TR iki seviyeli son ekler dahil)."""
    if not host or "." not in host:
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TR_SUFFIX2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])

def typo_variants(dom):
    """Marka kökünden tipik typosquat domainleri + path'ler (yalnızca eğitim verisi üretir)."""
    base = dom.split(".")[0]
    tld = ".".join(dom.split(".")[1:])
    v = {base + "aaa", base + "tr", base + "1", base + "-login", "login-" + base,
         base + "-giris", base + "-dogrulama", base + "-guvenlik", base + "online"}
    if len(base) > 4:
        v.add(base[:-1]); v.add(base[0] + base)
    v.add(base.replace("i", "1").replace("a", "4").replace("e", "3"))
    v.add(base.replace("i", "l"))
    return {x + "." + tld for x in v if len(x) > 3 and x != base}

def split_assign(groups, salt="v4"):
    """Grup anahtarını deterministik olarak train/val/test'e ata; sınıf dengesini kontrol et."""
    def bucket(g):
        h = hashlib.md5((salt + "|" + g).encode("utf-8")).hexdigest()
        x = int(h[:8], 16) / 0xFFFFFFFF
        return "train" if x < 0.70 else ("val" if x < 0.85 else "test")
    return bucket

def _featurize_chunk(urls):
    """Multiprocessing worker: URL listesi → (n, 38) float32 matris."""
    from url_features_v3 import build_vector_v3 as _bv, FEATURE_NAMES_V3 as _FN
    out = np.zeros((len(urls), len(_FN)), dtype="float32")
    for i, u in enumerate(urls):
        v = _bv(u)
        if v:
            out[i] = v
    return out

def main():
    random.seed(13)
    recs = []          # (url, label, source, group)
    seen = set()

    def add(u, label, source, group=None):
        u = norm(u)
        if not u or " " in u or "." not in host_of(u):
            return
        if u in seen:
            return
        seen.add(u)
        recs.append((u, int(label), source, group or registered_domain(host_of(u))))

    # ── POZİTİFLER ────────────────────────────────────────────────
    sgb = json.load(open(os.path.join(BASE, "sgb_urls.json"), encoding="utf-8"))
    for m in sgb["urls"]:
        add(m.get("url"), 1, "sgb")

    usom_p = os.path.join(REF, "phishUrls", "usom.txt")
    if os.path.exists(usom_p):
        for line in open(usom_p, encoding="utf-8", errors="ignore"):
            line = line.strip()
            if line and not line.startswith("#"):
                add(line, 1, "usom")

    for fn in ["openphish.txt"]:
        p = os.path.join(REF, "phishUrls", fn)
        if os.path.exists(p):
            for line in open(p, encoding="utf-8", errors="ignore"):
                if line.strip():
                    add(line, 1, "openphish")

    op_local = os.path.join(BASE, "openphish_feed.txt")
    if os.path.exists(op_local):
        for line in open(op_local, encoding="utf-8", errors="ignore"):
            line = line.strip()
            if line and not line.startswith("#"):
                add(line, 1, "openphish-local")

    ds_p = os.path.join(REF, "randomdataset", "Dataset.csv")
    ds_rows = list(csv.DictReader(open(ds_p, encoding="utf-8", errors="ignore")))
    for r in ds_rows:
        if r.get("label") == "1":
            add(r.get("url"), 1, "labeled-dataset")

    # ── NEGATİFLER ────────────────────────────────────────────────
    for fn in ["turk2.txt", "turk3.txt", "turksiteler.txt"]:
        p = os.path.join(DUZ, fn)
        if os.path.exists(p):
            for line in open(p, encoding="utf-8", errors="ignore"):
                u = line.strip()
                if u.startswith("http") and "." in host_of(u):
                    add(u, 0, "tr-legit")

    for d in TR_ROOTS:
        add("https://" + d + "/", 0, "tr-brands")

    tranco_p = None
    for fn in os.listdir(DUZ):
        if fn.lower().startswith("tranco"):
            tranco_p = os.path.join(DUZ, fn); break
    tr_doms, glob_doms = [], []
    if tranco_p:
        for line in open(tranco_p, encoding="utf-8", errors="ignore"):
            parts = line.strip().split(",")
            if len(parts) < 2 or not parts[0].isdigit():
                continue
            rank, dom = int(parts[0]), parts[1].strip().lower()
            if not dom or " " in dom:
                continue
            if dom.endswith(".tr"):
                tr_doms.append(dom)
                add("https://" + dom + "/", 0, "tranco-tr")
            elif rank <= 200000:
                glob_doms.append(dom)
                add("https://" + dom + "/", 0, "global-popular")

    base_ds_legit = [norm(r.get("url")) for r in ds_rows if r.get("label") == "0"]
    random.shuffle(base_ds_legit)
    ds_cap = len(base_ds_legit) if V41 else 30000
    for u in base_ds_legit[:ds_cap]:
        add(u, 0, "labeled-dataset")

    # popüler domainlerde gerçek path'ler (path varlığı = kötü öğrenilmesin)
    PATHS = ["/login", "/account", "/settings", "/password_reset", "/signin", "/giris",
             "/hesabim", "/siparislerim", "/destek", "/help", "/profile", "/security",
             "/orders", "/contact", "/search", "/about", "/tr", "/en"]
    pop_list = sorted(_POPULAR)
    for d in random.sample(pop_list, min(70, len(pop_list))):
        for pth in random.sample(PATHS, 10):
            add("https://" + d + pth, 0, "popular-paths")

    TR_PATHS = ["/login", "/login/login.php", "/banka/bankaaktarim.php", "/giris", "/giris.php",
                "/hesap/giris", "/bireysel", "/kurumsal", "/tr", "/musteri", "/hesabim",
                "/sifre", "/odeme", "/sube", "/kart"]
    for d in sorted(TR_TRUSTED):
        for pth in TR_PATHS:
            add("https://" + d + pth, 0, "tr-trusted-paths")

    # ── TYPOSQUAT (pozitif, marka grubu) ──────────────────────────
    TYPO_PATHS = ["/login", "/login/login.php", "/giris", "/verify", "/hesap", "/banka/send.php"]
    typo = []
    for d in sorted(TR_TRUSTED):
        brand = "brand:" + d.split(".")[0]
        for vd in typo_variants(d):
            for pth in random.sample(TYPO_PATHS, 2):
                u = norm("https://" + vd + pth)
                if u not in seen:
                    seen.add(u)
                    typo.append((u, 1, "typosquat-synth", brand))
    # gerçek marka domainleri de aynı marka grubuna düşsün (bölme marka bazlı olsun)
    recs = [(u, lab, src, ("brand:" + u.split("//")[1].split("/")[0].split(".")[0])
             if src == "tr-brands" else g) for (u, lab, src, g) in recs]
    recs += typo

    # ── v4.1 EK: HARD NEGATİFLER ──────────────────────────────────
    # Amaç: "path'te /login geçiyor" veya "domain'de tire/rakam var" kısayolunu kırmak.
    # Aynı path'ler hem meşru hem zararlı domainlerde görülsün ki model bağlama baksın.
    if V41:
        HARD_PATHS = ["/login", "/login.php", "/giris", "/giris.php", "/hesabim", "/sifre",
                      "/odeme", "/account", "/signin", "/signup", "/wp-admin/", "/wp-login.php",
                      "/index.php", "/search?q=test", "/tr/", "/en/", "/contact", "/about",
                      "/destek", "/kargo-takip", "/siparislerim", "/profil", "/ayarlar",
                      "/password-reset", "/verify", "/campaign", "/kampanya", "/blog/"]
        legit_hosts = [host_of(u) for u in base_ds_legit[:ds_cap]]
        legit_hosts = [h for h in legit_hosts if h]
        added_before = len(recs)
        for h in random.sample(legit_hosts, min(25000, len(legit_hosts))):
            for pth in random.sample(HARD_PATHS, 2):
                add("https://" + h + pth, 0, "hardneg-paths")
        for d in random.sample(glob_doms, min(15000, len(glob_doms))):
            for pth in random.sample(HARD_PATHS, 2):
                add("https://" + d + pth, 0, "hardneg-paths")
        for d in tr_doms:
            for pth in random.sample(HARD_PATHS, 3):
                add("https://" + d + pth, 0, "hardneg-paths")
        for d in TR_ROOTS:
            for pth in random.sample(HARD_PATHS, 4):
                add("https://" + d + pth, 0, "hardneg-paths")
        # pazarlama/tracking görünümlü meşru URL'ler (click.email.<marka>...)
        for d in random.sample(glob_doms, min(4000, len(glob_doms))):
            add(f"https://click.email.{d}/ls/click?upn=abc123&utm_source=newsletter", 0, "hardneg-tracking")
        # şema karışıklığı: aynı meşru sitelerin http varyantı
        for h in random.sample(legit_hosts, min(8000, len(legit_hosts))):
            add("http://" + h + "/", 0, "hardneg-http")
        print(f"v4.1 hard negatif: +{len(recs)-added_before}", flush=True)

    print(f"toplam kayıt: {len(recs)} | pozitif {sum(l for _, l, _, _ in recs)} | grup {len({g for *_, g in recs})}", flush=True)

    # ── GRUP BAZLI BÖLME (sınıf dengesi için salt araması) ────────
    groups = sorted({g for *_, g in recs})
    best = None
    for i in range(40):
        salt = f"v4-{i}"
        bucket = split_assign(groups, salt)
        cnt = {"train": [0, 0], "val": [0, 0], "test": [0, 0]}
        for u, lab, src, g in recs:
            b = bucket(g)
            cnt[b][lab] += 1
        ok = all(cnt[s][0] >= 1500 and cnt[s][1] >= 1500 for s in ("train", "val", "test"))
        if not ok:
            continue
        # test pozitif oranı makul aralıkta mı
        pr_test = cnt["test"][1] / max(1, sum(cnt["test"]))
        score = abs(pr_test - 0.55) + abs(cnt["test"][0] / max(1, sum(cnt["train"])) - 0.15)
        if best is None or score < best[0]:
            best = (score, salt, dict(cnt))
    if best is None:
        raise SystemExit("Uygun bölme bulunamadı")
    score, salt, cnt = best
    bucket = split_assign(groups, salt)
    print(f"split salt={salt} | {cnt}", flush=True)

    split_recs = {"train": [], "val": [], "test": []}
    for u, lab, src, g in recs:
        split_recs[bucket(g)].append({"url": u, "label": lab, "source": src, "group": g})

    # ── ÖZELLİK ÇIKARIMI ──────────────────────────────────────────
    meta = {
        "salt": salt, "features": FEATURE_NAMES_V3,
        "counts": {s: {"n": len(split_recs[s]), "pos": int(sum(r["label"] for r in split_recs[s])),
                       "groups": len({r["group"] for r in split_recs[s]})} for s in split_recs},
        "source_counts": {s: {src: sum(1 for r in split_recs[s] if r["source"] == src)
                              for src in {r["source"] for r in split_recs[s]}} for s in split_recs},
        "groups": {s: sorted({r["group"] for r in split_recs[s]}) for s in split_recs},
        "note": "Grup = kayıtlı domain; typosquat'larda marka grubu. Gruplar split'ler arasında paylaşılmaz.",
    }
    json.dump(meta, open(OUT_META, "w", encoding="utf-8"), ensure_ascii=False)
    # sızıntı kontrolü: grup kümeleri ayrık mı?
    gtr, gva, gte = set(meta["groups"]["train"]), set(meta["groups"]["val"]), set(meta["groups"]["test"])
    assert not (gtr & gva) and not (gtr & gte) and not (gva & gte), "GRUP SIZINTISI!"
    print(f"grup sızıntısı kontrolü: OK (train∩val={len(gtr & gva)}, train∩test={len(gtr & gte)}, val∩test={len(gva & gte)})", flush=True)

    if META_ONLY:
        print("--meta-only: özellik çıkarımı atlandı", flush=True)
        return

    def featurize(items, tag):
        # Bellek-verimli + paralel: işçi süreçler URL parçalarını matrise çevirir
        from multiprocessing import Pool
        n = len(items)
        urls = [it["url"] for it in items]
        yv = np.zeros(n, dtype="int8")
        for i, it in enumerate(items):
            yv[i] = it["label"]
        X = np.zeros((n, len(FEATURE_NAMES_V3)), dtype="float32")
        chunk = 4000
        chunks = [(s, min(s + chunk, n)) for s in range(0, n, chunk)]
        workers = min(6, os.cpu_count() or 2)
        print(f"  {tag}: {n} URL, {len(chunks)} parça, {workers} işçi", flush=True)
        with Pool(workers) as pool:
            jobs = [(s, e, pool.apply_async(_featurize_chunk, (urls[s:e],))) for s, e in chunks]
            for k, (s, e, job) in enumerate(jobs):
                X[s:e] = job.get()
                if (k + 1) % 25 == 0:
                    print(f"  {tag}: {e}/{n}", flush=True)
        return X, yv

    print("özellik çıkarımı...", flush=True)
    Xtr, ytr = featurize(split_recs["train"], "train")
    Xva, yva = featurize(split_recs["val"], "val")
    Xte, yte = featurize(split_recs["test"], "test")

    np.savez_compressed(OUT_NPZ, Xtr=Xtr, ytr=ytr, Xva=Xva, yva=yva, Xte=Xte, yte=yte)
    print(f"KAYDEDİLDİ: {OUT_NPZ} | train {Xtr.shape} val {Xva.shape} test {Xte.shape}", flush=True)

    json.dump({"test": split_recs["test"],
               "val": [{"url": r["url"], "label": r["label"]} for r in split_recs["val"]]},
              open(OUT_TEST, "w", encoding="utf-8"), ensure_ascii=False)
    meta = {
        "salt": salt, "features": FEATURE_NAMES_V3,
        "counts": {s: {"n": len(split_recs[s]), "pos": int(sum(r["label"] for r in split_recs[s])),
                       "groups": len({r["group"] for r in split_recs[s]})} for s in split_recs},
        "source_counts": {s: {src: sum(1 for r in split_recs[s] if r["source"] == src)
                              for src in {r["source"] for r in split_recs[s]}} for s in split_recs},
        "note": "Grup = kayıtlı domain; typosquat'larda marka grubu. Gruplar split'ler arasında paylaşılmaz.",
    }
    json.dump(meta, open(OUT_META, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(meta["counts"], ensure_ascii=False), flush=True)
    print("KAYDEDİLDİ:", OUT_TEST, "|", OUT_META, flush=True)

if __name__ == "__main__":
    main()
