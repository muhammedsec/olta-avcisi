// lib/fusion.js — metin + URL + kural füzyonu (Python fusion_score birebir)
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGFusion = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function fuse(textProb, urlScore, ruleDelta, urlEvidence) {
    const tp = Math.max(0, Math.min(1, Number(textProb) || 0));
    const us = Number(urlScore) || 0;
    const rd = Number(ruleDelta) || 0;
    const base = tp * 100;
    const reasons = [];
    let pts = 0;

    if (us) {
      const add = Math.min(25, us * 0.25);
      pts += add;
      reasons.push(`URL analizi: ${Math.round(us)}/100 → +${Math.round(add)}`);
    }

    const delta = Math.max(-25, Math.min(25, rd));
    if (delta) {
      pts += delta;
      reasons.push(`E-posta kuralları: ${delta > 0 ? "+" : ""}${Math.round(delta)}`);
    }

    let total = Math.max(0, Math.min(100, base + pts));
    let floor = 0;
    // Taban yalnız KANIT varsa (istihbarat kaydı). Model-only yüksek skor tek başına
    // karantinaya zorlamaz; aksi hâlde tek bir yanlış pozitif maili karantinaya atıyordu.
    if (urlEvidence) {
      if (us >= 92) {
        floor = Math.max(floor, 82);
        reasons.push("URL kanıtı kesin (istihbarat) → karantina tabanı");
      } else if (us >= 80) {
        floor = Math.max(floor, 68);
        reasons.push("URL kanıtı güçlü (istihbarat) → uyarı tabanı");
      }
    }
    if (delta >= 20 && tp >= 0.55) {
      floor = Math.max(floor, 68);
      reasons.push("Metin + güçlü kural birlikte → uyarı tabanı");
    }
    total = Math.max(total, floor);

    const band = total >= 80 ? "quarantine" : (total >= 65 ? "warning" : "safe");
    return { score: Math.round(total * 10) / 10, base: Math.round(base * 10) / 10,
      extra: Math.round(pts * 10) / 10, band, reasons };
  }

  return { fuse };
});
