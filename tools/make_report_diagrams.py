"""Generate report figures (no external services, no malware content)."""
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Polygon

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "assets"
OUT.mkdir(parents=True, exist_ok=True)

NAVY = "#16324f"
BLUE = "#2f6690"
LIGHT = "#eaf2f8"
TEAL = "#1f7a6b"
AMBER = "#b26a00"
RED = "#a61b29"
GREY = "#5b6770"
FONT = "DejaVu Sans"


def box(ax, x, y, w, h, title, body="", fc=LIGHT, ec=BLUE, tc=NAVY, title_fs=8.8, body_fs=7.3):
    ax.add_patch(FancyBboxPatch((x, y), w, h,
                                boxstyle="round,pad=0.010,rounding_size=0.018",
                                linewidth=1.25, edgecolor=ec, facecolor=fc))
    ax.text(x + w / 2, y + h * 0.70, title, ha="center", va="center",
            fontsize=title_fs, fontweight="bold", color=tc, family=FONT)
    if body:
        ax.text(x + w / 2, y + h * 0.34, body, ha="center", va="center",
                fontsize=body_fs, color="#243746", family=FONT, linespacing=1.25)


def arrow(ax, start, end, color=BLUE, lw=1.5):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=12,
                                 linewidth=lw, color=color, shrinkA=0, shrinkB=0))


def diamond(ax, x, y, w, h, text, fc="#fff4e0", ec=AMBER):
    pts = [(x + w / 2, y + h), (x + w, y + h / 2), (x + w / 2, y), (x, y + h / 2)]
    ax.add_patch(Polygon(pts, closed=True, facecolor=fc, edgecolor=ec, linewidth=1.3))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=8.2,
            color=NAVY, family=FONT, fontweight="bold", linespacing=1.15)


def label(ax, x, y, text, color=GREY):
    ax.text(x, y, text, fontsize=7.7, color=color, family=FONT, ha="center", va="center",
            bbox=dict(boxstyle="round,pad=0.16", fc="white", ec="none", alpha=0.95))


def architecture():
    fig, ax = plt.subplots(figsize=(13.5, 9.2))
    ax.set_xlim(0, 1); ax.set_ylim(-0.03, 1); ax.axis("off")
    fig.patch.set_facecolor("white")

    ax.text(0.5, 0.975, "OltaAvcısı 3.4.0 — Yerel e-posta ve ek analizi mimarisi",
            ha="center", va="top", fontsize=15.5, fontweight="bold", color=NAVY, family=FONT)
    ax.text(0.5, 0.938, "Hiçbir ek çalıştırılmaz, hiçbir dosya yüklenmez; karar cihazda üretilir.",
            ha="center", va="top", fontsize=9.2, color=GREY, family=FONT, style="italic")

    # Row 1: sources
    box(ax, 0.04, 0.80, 0.27, 0.10, "Gmail API",
        "OAuth · attachmentId\nMIME ağacı · ek indirme")
    box(ax, 0.365, 0.80, 0.27, 0.10, ".eml dosyası",
        "RFC822 · ekler · başlıklar\n40 MB sınırı")
    box(ax, 0.69, 0.80, 0.27, 0.10, "DOM / webmail görünümü",
        "kısmi içerik · ek adları\ndurum: partial", fc="#f4f1e8", ec=AMBER)

    # Row 2: email layer
    box(ax, 0.10, 0.625, 0.80, 0.115, "E-posta katmanı",
        "PGEML / PGGmail.prepareMail · başlık güveni (beyan ≠ alıcı kanıtı)\n"
        "SPF/DKIM/DMARC/ARC · görünen ad · Reply-To · URL · metin modeli",
        fc="#e6f2ef", ec=TEAL)
    arrow(ax, (0.175, 0.80), (0.30, 0.74))
    arrow(ax, (0.50, 0.80), (0.50, 0.74))
    arrow(ax, (0.825, 0.80), (0.70, 0.74), color=AMBER)

    # Row 3: attachment path
    box(ax, 0.04, 0.455, 0.27, 0.105, "Ek istemcisi",
        "attachment_client.js\nmesaj → offscreen")
    box(ax, 0.365, 0.455, 0.27, 0.105, "Offscreen belge",
        "analysis_host.js\nkuyruk 4 · 25 sn watchdog")
    box(ax, 0.69, 0.455, 0.27, 0.105, "Worker",
        "attachment_worker.mjs\nparser + YARA + QR")
    arrow(ax, (0.50, 0.625), (0.50, 0.56))
    arrow(ax, (0.31, 0.507), (0.365, 0.507))
    arrow(ax, (0.635, 0.507), (0.69, 0.507))

    # Row 4: parser + YARA
    box(ax, 0.04, 0.285, 0.56, 0.115, "Parser 3.0.0 — bounded statik inceleme",
        "ZIP/OOXML · RTF · OLE/CFB · PDF · LNK · HTML/SVG · ISO/OneNote\n"
        "gerçek bayt/nesne/derinlik/süre bütçesi · coverage + errors",
        fc="#eef4fb")
    box(ax, 0.64, 0.285, 0.32, 0.115, "YARA-X 1.25.0 WASM",
        "79 kural · MIT/DRL lisansları\nhash + sürüm doğrulama · rollback",
        fc="#fdf0e6", ec=AMBER)
    arrow(ax, (0.32, 0.455), (0.32, 0.40))
    arrow(ax, (0.80, 0.455), (0.80, 0.40), color=AMBER)

    # Row 5: risk + scoring
    box(ax, 0.04, 0.135, 0.56, 0.10, "Yetenek modeli + risk",
        "exec · macro · OLE · altChunk · DDE · LNK · PDF · smuggling\n"
        "grup maksimumu + kombinasyon tabanı; risk ordinal, olasılık değil")
    box(ax, 0.64, 0.135, 0.32, 0.10, "E-posta skoru",
        "metin + URL + kural + ek\nband: safe / warning / insufficient / quarantine")
    arrow(ax, (0.32, 0.285), (0.32, 0.235))
    arrow(ax, (0.80, 0.285), (0.80, 0.235))

    # Row 6: UI
    box(ax, 0.10, 0.025, 0.80, 0.075, "Sonuç — band + durum + kanıt",
        "complete / partial / unsupported / error · coverage · CVE bağlamı (confirmed=false)",
        fc="#f7f7f7", ec=GREY)
    arrow(ax, (0.32, 0.135), (0.32, 0.10))
    arrow(ax, (0.80, 0.135), (0.80, 0.10))

    # footer note
    ax.text(0.5, 0.005,
            "Not: “complete” yalnız desteklenen profilin bittiğini söyler; dosyanın temiz olduğunu değil.",
            ha="center", fontsize=7.8, color=GREY, family=FONT, style="italic")

    fig.savefig(OUT / "olta-architecture.png", dpi=220, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def decision():
    fig, ax = plt.subplots(figsize=(11.5, 10.2))
    ax.set_xlim(0, 1); ax.set_ylim(-0.03, 1); ax.axis("off")
    fig.patch.set_facecolor("white")
    ax.text(0.50, 0.985, "Ek karar akışı — “temiz” demeden önce hangi kontroller?",
            ha="center", va="top", fontsize=14.5, fontweight="bold", color=NAVY, family=FONT)

    # start
    box(ax, 0.32, 0.895, 0.36, 0.060, "Ek / dosya geldi", "ham bayt + ad + MIME")
    arrow(ax, (0.50, 0.895), (0.50, 0.855))

    # type decision
    diamond(ax, 0.355, 0.765, 0.29, 0.085, "Tür destekli mi?")
    label(ax, 0.700, 0.842, "hayır")
    arrow(ax, (0.645, 0.807), (0.745, 0.807), color=RED)
    box(ax, 0.745, 0.775, 0.235, 0.065, "unsupported / partial",
        "risk: null (kanıt yoksa)", fc="#fbe9ea", ec=RED, title_fs=7.8, body_fs=6.8)
    label(ax, 0.465, 0.750, "evet")
    arrow(ax, (0.50, 0.765), (0.50, 0.720))

    # parser
    box(ax, 0.25, 0.645, 0.50, 0.075, "Bütçeli statik parser",
        "ZIP · OOXML · RTF · OLE/CFB · PDF · LNK · SVG · QR", fc="#e6f2ef", ec=TEAL)
    arrow(ax, (0.50, 0.645), (0.50, 0.605))

    # YARA decision
    diamond(ax, 0.355, 0.515, 0.29, 0.085, "YARA eşleşti mi?")
    label(ax, 0.700, 0.592, "evet")
    arrow(ax, (0.645, 0.557), (0.745, 0.557), color=RED)
    box(ax, 0.745, 0.520, 0.235, 0.075, "Tespit / avcılık",
        "detection → malicious\nhunting → suspicious", fc="#fbe9ea", ec=RED, title_fs=7.8, body_fs=6.6)
    label(ax, 0.405, 0.515, "hayır")
    arrow(ax, (0.50, 0.515), (0.50, 0.470))

    # risk
    box(ax, 0.25, 0.390, 0.50, 0.078, "Yetenek riski + kombinasyon tabanları",
        "exec · macro · OLE · altChunk · DDE · LNK · PDF · smuggling", fc="#eef4fb")
    arrow(ax, (0.50, 0.390), (0.50, 0.350))

    # risk >= 85
    diamond(ax, 0.355, 0.260, 0.29, 0.085, "risk ≥ 85?")
    label(ax, 0.700, 0.322, "evet")
    arrow(ax, (0.645, 0.302), (0.745, 0.302), color=RED)
    box(ax, 0.745, 0.270, 0.235, 0.060, "quarantine", "", fc="#fbe9ea", ec=RED, title_fs=9.5)
    label(ax, 0.405, 0.260, "hayır")
    arrow(ax, (0.50, 0.260), (0.50, 0.215))

    # risk >= 40
    diamond(ax, 0.355, 0.125, 0.29, 0.080, "risk ≥ 40?")
    label(ax, 0.700, 0.182, "evet")
    arrow(ax, (0.645, 0.165), (0.745, 0.165), color=AMBER)
    box(ax, 0.745, 0.135, 0.235, 0.060, "warning", "", fc="#fff4e0", ec=AMBER, title_fs=9.5)
    label(ax, 0.405, 0.125, "hayır")
    arrow(ax, (0.50, 0.125), (0.50, 0.085))

    # final
    box(ax, 0.18, 0.025, 0.64, 0.060, "Tarama tamam mı?",
        "hayır → insufficient   ·   evet → safe (kanıt yok)", fc="#f7f7f7", ec=GREY)
    ax.text(0.50, -0.012,
            "Her durumda status + coverage + gerekçe gösterilir; risk 0 tek başına “temiz” değildir.",
            ha="center", fontsize=7.8, color=GREY, family=FONT, style="italic")

    fig.savefig(OUT / "olta-decision.png", dpi=220, bbox_inches="tight", facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    architecture()
    decision()
    print("Wrote", OUT / "olta-architecture.png")
    print("Wrote", OUT / "olta-decision.png")
