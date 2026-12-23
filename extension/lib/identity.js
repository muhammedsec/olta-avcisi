// lib/identity.js — Kimlik güveni: BIMI/VMC + kanal bütünlüğü (içerikten bağımsız)
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGIdentity = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  /**
   * @param {object} mail  PGEML.parse çıktısı (domains, auth)
   * @param {object} bimiMap  regDomain -> BGBIMI.lookup sonucu
   * @returns {{score:number,label:string,entity:string,verified:boolean,details:object}}
   */
  let MANIFEST = {};

  function init(manifest) {
    MANIFEST = (manifest && manifest.brands) || {};
    return { brands: Object.keys(MANIFEST).length };
  }

  function manifestLookup(host) {
    const h = String(host || "").toLowerCase().replace(/\.+$/, "");
    if (!h) return null;
    for (const [reg, b] of Object.entries(MANIFEST)) {
      if (h === reg || h.endsWith("." + reg) || (b.domains || []).some((d) => h === d || h.endsWith("." + d))) {
        return { domain: reg, name: b.name || "", source: "official-manifest" };
      }
    }
    return null;
  }

  function score(mail, bimiMap) {
    const domains = (mail && mail.domains) || {};
    const auth = (mail && mail.auth) || {};
    const entries = Object.values(bimiMap || {});
    const verified = entries.find((e) => e && e.verified && e.san_ok !== false);
    const present = entries.find((e) => e && e.present);

    let s = 0;
    let label = "kimlik bilinmiyor";
    let entity = "";
    let isVerified = false;

    const man = manifestLookup(domains.from);
    if (verified) {
      s = 1.0;
      isVerified = true;
      label = "VMC doğrulandı";
      entity = verified.legal_name || "";
    } else if (man) {
      s = 0.9;
      label = "resmî domain manifesti";
      entity = man.name || "";
    } else if (present) {
      s = 0.3;
      label = "BIMI kaydı var (VMC doğrulanmadı)";
    }

    // Kanal bütünlüğü: DMARC+DKIM+SPF pass
    if (auth.dmarc && auth.dkim && auth.spf) {
      s = Math.max(s, 0.3);
      if (!verified && !man) label = present ? "BIMI + DMARC pass" : "DMARC/DKIM/SPF pass (marka kanıtı yok)";
    }

    // Alignment: From domain, DKIM d= veya BIMI kaynağı ile hizalı mı?
    const from = (domains.from || "").toLowerCase();
    const aligned = !!from && (
      (domains.dkim || []).some((d) => d === from || d.endsWith("." + from)) ||
      (present && present.source && (present.source === from || present.source.endsWith("." + from))) ||
      (verified && (verified.san || []).includes(from))
    );
    if (aligned && s > 0) s = Math.min(1, s + 0.1);
    if (s >= 1) s = 1;

    return {
      score: Math.round(s * 100) / 100,
      label,
      entity,
      verified: isVerified,
      details: {
        from_domain: from,
        manifest: man ? man.domain : null,
        dkim_domains: domains.dkim || [],
        return_path: domains.return_path || "",
        auth,
        bimi: entries.map((e) => ({
          domain: e.domain, present: !!e.present, verified: !!e.verified,
          source: e.source || "", legal_name: e.legal_name || "",
        })),
      },
    };
  }

  return { init, score, manifestLookup };
});
