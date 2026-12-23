# -*- coding: utf-8 -*-
"""build_person_names.py — Türkçe kişi adı + soyadı stoplist'i üretir.

Kaynaklar:
  - Adlar : https://github.com/niyazikemer/turkce_isimler  (turkce_isim.csv, ~14k)
  - Soyad : https://github.com/tarikbahar/Turkish_names_and_surnames_dataset (soyisim listesi, ~1.8k)
            + elle yaygın soyadı eki (veri seti yalnız eski/nadir soyadlarını içeriyor)
Çıktı: extension/data/tr_person_names.json  (ASCII'ye normalize, küçük harf token'lar)

Neden: brand_tokens.json (Majestic .tr SLD'leri, ~550k token) Mehmet/Selin/Kaya gibi
yaygın kişi adlarını da içeriyor; display-name marka eşleşmesi bu token'larda yanlış
ateşliyordu ("Mehmet Kaya" → "mehmet" marka sanılıp +15 display-name spoof).
Bu dosya registry-tier marka eşleşmesinden kişi adı/soyadını dışlar.
"""
import io, json, os, ssl, sys, urllib.request

sys.stdout.reconfigure(encoding="utf-8")
ROOT = r"C:\Users\pentester\Desktop\oltaavcisi"
OUT = os.path.join(ROOT, "extension", "data", "tr_person_names.json")
UA = {"User-Agent": "olta-avcisi-build"}

URL_NAMES = "https://raw.githubusercontent.com/niyazikemer/turkce_isimler/master/turkce_isim.csv"
URL_SUR = "https://raw.githubusercontent.com/tarikbahar/Turkish_names_and_surnames_dataset/master/Turkce_soyisimler_listesi.txt"

TR_MAP = {"ı": "i", "ş": "s", "ğ": "g", "ü": "u", "ö": "o", "ç": "c",
          "İ": "i", "Ş": "s", "Ğ": "g", "Ü": "u", "Ö": "o", "Ç": "c",
          "â": "a", "î": "i", "û": "u"}

# Yaygın Türk soyadları (veri seti eki) — ASCII normalize, küçük harf
EXTRA_SURNAMES = """
yilmaz kaya demir sahin celik yildiz yildirim ozturk aydin ozdemir arslan dogan kilic aslan
cetin kara koc kurt ozkan simsek polat korkmaz cakir erdogan gunes bulut aksoy turan bozkurt
avci taskin kose karatas sen kocaman tunc ay oner ates toprak bal tas acar guclu ozlu ozer
ozcan ozsahin ozgun ozel ozbey ozbirk ozcelik ozdas ozden ozdogan ozdurmus ozek ozenc ozgul
ozkazanc ozmen oznar ozsen oztas ozum ozunal ozus ozylmaz pehlivan sari saygili seker selcuk
sevgi sezer sezgin solak sonmez soylu soyuncu sunbul suslu tan taner tanrikulu taskiran
tasdemir tatli tek tekin temel tepe terzi tokat toker topaloglu topcu torun tugrul tuncel
tuncer turgut turk turkay turkcan turkel turkmen turkoglu turkseven turksoy ugurlu ulu uluc
uludag uluhan ulusoy ulutas uncu unlu unal uner unver uyanik uygun uysal uz uzay uzcan uzun
uzuner uzunlar uzunoglu uzunsar ucar ucer uclu ucmak uctu ucur ucuncu yalcin yalin yaman
yanar yardimci yavuz yayla yazici yener yerlikaya yetis yigit yucel yuksel yurt yurtseven
zengin zorlu akin akbas akgun aksu aktas altun altin ari arikan avsar ayhan bas basar basaran
bayram bilgin bilir bora budak comert coskun cakmak caliskan ciftci cimen demirci deniz duman
duran dursun dundar ekinci elmas er erdem eren ergin erkan erol ersoy erturk erten esen genç
genc gok gokce gonul gul guler gultekin gumus gunduz gungor gurbuz gursoy guven guzel han
isik inan ince ipek kabak kahraman kandemir karadag karagoz karakaya karakus karaoglu karasu
kavak kayabasi kazan keser keskin kirdar kirimli koca kocabiyik kocak kocaoglu konuk korkut
kozan koksal koroglu kum kurban kus kutuk memis mert meric metin misirli mutlu nalbant nazli
nergiz ocak okyar olgun onat onay oral orman ortak ozan oksuz olmez onal oncel ors oz ozay
ozberk ozbek ozbey ozdal ozdil ozen ozgen ozgur ozkaya ozkurt ozsoy ozunlu pala parlak pekcan
peker pinar saatci sabancı sabancı sadak saglam sagir sak salman samanci sandikci sarica
sarioglu savas seckin sefer selim sert siddik sik solmaz sonay songul sogut subasi sultan
sunar sungu surucu sahinkaya sanli satir senay sengul senocak sirin tasci tektaş tektas
tercan topal toraman tore tufan tuna turhan turker uçak ucak uçan ucan ulku umit unsal ustun
ucuncu ulgen ulker ulku urkmez uzum varli vatan vural yalın yaln yanci yele yenen
""".split()

# Yaygın kadın/erkek adları (veri seti eki — garanti)
EXTRA_NAMES = """
ali veli ahmet mehmet mustafa huseyin hasan ibrahim ismail osman yusuf murat omer ramazan
halil suleyman abdullah fatih emre serkan kemal hakan recep ilyas kadir salih selim sinan
volkan onur tolga baris burak deniz mert can cem umut ugur kaan arda efe enes furkan berk
berkay kerem taha cengiz ergun ferhat gokhan ilker levent metin oguz orhan ozan ridvan sedat
serdar tarik tayfun tuncay ufuk yavuz yigit yunus zafer zeki ayse fatma emine hatice zeynep
elif meryem serife zehra sultan hanife merve havva rabia esra busra ozlem yasemin sibel derya
selin ebru sevil seda gizem ceren irem pinar burcu gamze hulya filiz canan melisa medine nur
nurgul sevval zumra asli aslihan beyza buse damla duygu ece eda gokce hilal ipek kubra melike
neslihan nihan nilufer pelin sena sila tugba yagmur yeliz zeliha
""".split()


def trnorm(s):
    s = "".join(TR_MAP.get(c, c) for c in str(s or ""))
    return s.lower().strip()


def norm_token(s):
    t = trnorm(s)
    return "".join(c for c in t if "a" <= c <= "z")


def fetch(url):
    ctx = ssl.create_default_context()
    r = urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=40, context=ctx)
    return r.read()


def decode_text(raw):
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", "replace")
    return raw.decode("utf-8", "replace")


def main():
    names, surnames = set(), set()

    names_txt = decode_text(fetch(URL_NAMES))
    for i, line in enumerate(names_txt.splitlines()):
        line = line.strip()
        if not line or (i == 0 and line.lower().startswith("name,")):
            continue
        t = norm_token(line.split(",")[0].strip())
        if len(t) >= 3:
            names.add(t)

    sur_txt = decode_text(fetch(URL_SUR))
    for line in sur_txt.splitlines():
        line = line.strip()
        if not line:
            continue
        t = norm_token(line.split(",")[0].strip())
        if len(t) >= 3:
            surnames.add(t)

    for w in EXTRA_NAMES:
        names.add(w)
    for w in EXTRA_SURNAMES:
        surnames.add(w)

    # aynı token hem ad hem soyad olabilir (kaya, demir...) — birleşik küme de yazılır
    data = {
        "meta": {
            "kaynak": "niyazikemer/turkce_isimler + tarikbahar/Turkish_names_and_surnames_dataset + elle yaygın ek",
            "amac": "brand_tokens registry-tier display-name eşleşmesinden kişi adı/soyadı dışlama (FP önleme)",
            "isim_sayisi": len(names),
            "soyisim_sayisi": len(surnames),
            "not": "ASCII normalize küçük harf token; veri, kod değil",
        },
        "names": sorted(names),
        "surnames": sorted(surnames),
    }
    with io.open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    print("yazildi:", OUT, "|", os.path.getsize(OUT), "B | isim:", len(names), "| soyisim:", len(surnames))
    for probe in ["mehmet", "selin", "mustafa", "osman", "elif", "merve", "emine", "kaya", "sahin", "ozturk",
                  "simsek", "korkmaz", "trendyol", "akbank", "garanti", "amazon"]:
        print("  %-10s isim=%s soyisim=%s" % (probe, probe in names, probe in surnames))


if __name__ == "__main__":
    main()
