# -*- coding: utf-8 -*-
"""zipsync.py — dist zip içeriği ile extension/ klasörünü karşılaştır."""
import hashlib, json, os, sys, zipfile

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXT = os.path.join(ROOT, "extension")
zips = sorted([f for f in os.listdir(os.path.join(ROOT, "dist")) if f.endswith(".zip")],
              key=lambda f: os.path.getmtime(os.path.join(ROOT, "dist", f)))
zp = os.path.join(ROOT, "dist", zips[-1])
print("zip:", zips[-1])

z = zipfile.ZipFile(zp)
diff, missing, extra = [], [], []
zset = set(z.namelist())
folder = []
for dirpath, _dirs, files in os.walk(EXT):
    for f in files:
        p = os.path.join(dirpath, f)
        rel = os.path.relpath(p, EXT).replace("\\", "/")
        folder.append(rel)

fset = set(folder)
for rel in sorted(fset):
    p = os.path.join(EXT, rel)
    b = open(p, "rb").read()
    if rel not in zset:
        missing.append(rel)
        continue
    zb = z.read(rel)
    if hashlib.sha256(b).hexdigest() != hashlib.sha256(zb).hexdigest():
        diff.append(rel)

for rel in sorted(zset - fset):
    extra.append(rel)

print("klasörde olup zipte olmayan :", len(missing), missing[:5])
print("zipte olup klasörde olmayan :", len(extra), extra[:5])
print("içerik farklı               :", len(diff), diff[:20])