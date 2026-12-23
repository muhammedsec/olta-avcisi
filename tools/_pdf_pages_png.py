# -*- coding: utf-8 -*-
import pymupdf, sys, os
sys.stdout.reconfigure(encoding="utf-8")
pdf = r"C:\Users\pentester\Desktop\oltaavcisi\OltaAvcisi_Proje_Raporu_v3_2026.pdf"
out = r"C:\Users\pentester\AppData\Local\Temp\opencode\rep_png"
os.makedirs(out, exist_ok=True)
d = pymupdf.open(pdf)
print("pages", len(d))
for i in [0, 2, 6, 10]:
    pix = d[i].get_pixmap(dpi=105)
    p = os.path.join(out, "p%02d.png" % (i + 1))
    pix.save(p)
    print(p, pix.width, pix.height)
