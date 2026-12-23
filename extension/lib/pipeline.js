// lib/pipeline.js — Sunucusuz uçtan uca analiz: metin + URL + istihbarat + kurallar + füzyon
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGPipeline = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const EXEC_EXTS = new Set([".exe",".sh",".jar",".apk",".scr",".msi",".bat",".cmd",".ps1",".vbs",".js",
    ".zip",".rar",".7z",".gz",".tar",".docm",".xlsm",".hta",".lnk",".iso",".img"]);
  const TRACKING_LABELS = new Set(["cl","click","email","links","track","go","t","e","m","mail"]);

  let INF = null;
  let POPULAR = new Set();
  let BRAND_TOKENS_SET = null;   // F-brand: genişletilebilir TR marka token seti (veri)
  let READY = false;

  function init(opts) {
    INF = opts.inference;
    POPULAR = new Set(opts.popular || []);
    BRAND_TOKENS_SET = opts.brandTokens || null;
    READY = true;
    return { ready: true, popular: POPULAR.size, brand_tokens: BRAND_TOKENS_SET ? BRAND_TOKENS_SET.size : 0 };
  }

  function isReady() { return READY; }

  function hostOf(url) {
    try {
      const u = /^https?:\/\//i.test(url) ? url : "https://" + url;
      return new URL(u).hostname.toLowerCase();
    } catch { return ""; }
  }

  function inPopular(host) {
    let h = String(host || "").toLowerCase();
    if (h.startsWith("www.")) h = h.slice(4);
    const parts = h.split(".");
    const cands = new Set([h]);
    if (parts.length >= 2) cands.add(parts.slice(-2).join("."));
    if (parts.length >= 3) cands.add(parts.slice(-3).join("."));
    for (const c of cands) if (POPULAR.has(c)) return true;
    return false;
  }

  function urlExtension(u) {
    // Python threat_intel._norm tüm URL'yi küçük harfe çevirir; aynısını yapıyoruz
    let s = String(u || "").trim().toLowerCase();
    s = s.replace(/hxxps:\/\//g, "https://").replace(/hxxp:\/\//g, "http://").replace(/\[\.\]/g, ".");
    if (s && !/^https?:\/\//.test(s)) s = "http://" + s;
    try {
      const p = new URL(s);
      const m = (p.pathname || "").toLowerCase().match(/(\.[a-z0-9]{2,5})$/);
      return m ? m[1] : "";
    } catch { return ""; }
  }

  function refReasons(f) {
    const r = [];
    if (!f.has_https) r.push("HTTPS yok");
    if (f.has_at_sign) r.push("URL'de @ işareti var");
    if (f.has_ip) r.push("Domain yerine IP adresi var");
    if (f.hyphen_count >= 2) r.push(`Domain'de ${f.hyphen_count} tire var`);
    if (f.subdomain_count >= 2) r.push(`Derin subdomain (${f.subdomain_count})`);
    if (f.digit_count >= 3) r.push(`Domain'de ${f.digit_count} rakam var`);
    if (f.keyword_count >= 1) r.push("Domain'de phishing anahtar kelimesi");
    if (f.url_length >= 80) r.push(`Uzun URL (${f.url_length})`);
    if (f.has_suspicious_tld) r.push("Şüpheli TLD");
    if (f.path_depth >= 4) r.push(`Derin URL yolu (${f.path_depth})`);
    if (f.url_entropy >= 35) r.push(`Yüksek entropy (${f.url_entropy})`);
    if (f.has_brand_impersonation) r.push("Marka taklidi (domain)");
    if (f.has_free_hosting) r.push("Ücretsiz hosting platformu");
    return r;
  }

  function v3Reasons(f) {
    const r = [];
    if (f.has_cms_path) r.push("Hacklenmiş site izi (wp-/db-config)");
    if (f.has_exec_ext) r.push("Çalıştırılabilir dosya indirme");
    if (f.has_inj_path) r.push("Enjeksiyon/panel yolu");
    if (f.path_brand_hit) r.push("Path'te marka taklidi");
    if (f.path_tr_kw) r.push("Path'te giriş/ödeme kelimesi");
    if (f.short_alnum_seg) r.push("Kısa rastgele yol");
    if (f.is_punycode) r.push("Punycode/IDN domain");
    if (f.is_shortener) r.push("URL kısaltıcı");
    if (f.has_script_ext) r.push("Script dosyası (.php/.asp)");
    return r;
  }

  function verdictOf(score) {
    return score >= 60 ? "phishing" : (score >= 35 ? "suspicious" : "safe");
  }

  const BRAND_SUFFIX = /(finans|kasa|banka|bank|kredi|odeme|destek|portal|hesap|giris|kampanya|promosyon|sube|mobil|yatirim|invest|sigorta|kart|fatura|iade|kargo|siparis|guvenlik|dogrulama|login|secure)/i;

  function brandRisk(f, url) {
    if (!f) return false;
    const brands = (root.PGUrlFeatures && root.PGUrlFeatures.BRANDS) || [];
    let host = "";
    try {
      const p = root.PGUrlFeatures._helpers && root.PGUrlFeatures._helpers.parseUrl
        ? root.PGUrlFeatures._helpers.parseUrl(url) : null;
      host = p ? p.host : new URL(url).hostname.toLowerCase();
    } catch { return false; }
    const parts = host.replace(/^www\./, "").split(".").filter(Boolean);
    if (parts.length < 2) return false;
    let sld = parts[parts.length - 2];
    if (parts.length >= 3 && ["tr","uk","au","br","jp","kr"].includes(parts[parts.length - 1]) &&
        ["com","net","org","gov","edu","co","ac"].includes(parts[parts.length - 2])) {
      sld = parts[parts.length - 3];
    }
    if (brands.some((b) => b && b === sld)) return false; // official brand domain
    const tokens = sld.split(/[^a-z0-9]+/).filter(Boolean);
    if (brands.some((b) => b && tokens.includes(b))) return true;
    if (f.has_brand_impersonation && f.brand_typo_dist != null && f.brand_typo_dist <= 2) return true;
    if (brands.some((b) => b && b.length >= 3 && sld.startsWith(b) &&
        BRAND_SUFFIX.test(sld.slice(b.length)))) return true;
    // Popüler/resmî altyapı değilse marka öneki + uzun rastgele kuyruk (vakiflarasadasfas).
    if (f.has_brand_impersonation && !inPopular(host) &&
        brands.some((b) => b && b.length >= 5 && sld.startsWith(b) && sld.length >= b.length + 8)) {
      return true;
    }
    const sub = parts.slice(0, -2).join(".");
    if (brands.some((b) => b && b.length >= 3 && sub.split(/[^a-z0-9]+/).includes(b))) return true;
    return false;
  }

  // ── URL kanonikleştirme: yalnız güvenilir sarmalayıcıları çöz ──
  // 1) /CL\d+/<encoded target> (Stripe vb.) → asıl hedef.
  // 2) /unsubscribe|preferences|opt-out → opak query/JWT fragment ve uzun token segmentlerini at.
  // Bilinmeyen /ls/click ve query redirect sarmalayıcılarına DOKUNULMAZ (phishing gizlemesini koru).
  function canonicalizeUrl(raw) {
    let s = String(raw || "").trim();
    s = s.replace(/^hxxps:\/\//i, "https://").replace(/^hxxp:\/\//i, "http://").replace(/\[\.\]/g, ".");
    const hasScheme = /^https?:\/\//i.test(s);
    const parse = (x) => {
      try { const u = new URL(/^https?:\/\//i.test(x) ? x : "https://" + x); return u.hostname ? u : null; } catch { return null; }
    };
    const u = parse(s);
    if (!u) return { effective: raw, tracker: false, unsubscribe: false, wrapper: null };
    let effective = hasScheme ? s : "https://" + s;
    let tracker = false, unsubscribe = false, wrapper = null;
    // 1) Yol içi sarmalayıcı: /CL0/https:%2F%2F...
    const segs = u.pathname.split("/").filter(Boolean);
    for (let i = 0; i < segs.length - 1; i++) {
      if (/^CL\d+$/i.test(segs[i])) {
        let dec = segs[i + 1];
        try { dec = decodeURIComponent(dec); } catch { /* ham */ }
        const dt = parse(dec);
        if (dt && dt.hostname && dt.hostname.includes(".")) { effective = dec; wrapper = u.hostname; tracker = true; break; }
      }
    }
    let eu = parse(effective) || u;
    if (/\/(unsubscribe|preferences?|opt-?out|remove)(\/|$)/i.test((eu.pathname || "") + " " + (u.pathname || ""))) unsubscribe = true;
    if (unsubscribe) {
      eu.hash = "";
      eu.search = "";
      const parts = eu.pathname.split("/");
      const idx = parts.findIndex((seg) => /^(unsubscribe|preferences?|opt-?out|remove)$/i.test(seg));
      if (idx >= 0) {
        const kept = parts.slice(0, idx + 1);
        const next = parts[idx + 1];
        if (next && next.length <= 4 && /^\d+$/.test(next)) kept.push(next);
        eu.pathname = kept.join("/") || "/";
      }
      effective = eu.toString();
    }
    return { effective, tracker, unsubscribe, wrapper };
  }

  function analyzeUrl(url) {
    if (!READY) throw new Error("pipeline hazır değil");
    const cinfo = canonicalizeUrl(url);
    const target = cinfo.effective || url;
    const vec = root.PGUrlFeatures.extract(target);
    if (!vec) return { url, score: null, verdict: "invalid", reasons: ["Geçersiz URL"] };
    const f = root.PGUrlFeatures.features(target);
    const rule = Math.trunc(root.PGMailRules.ruleScore(f, target));
    const prob = INF.urlProbability(vec);
    let score = Math.round(Math.min(100, Math.max(0, 100 * prob)) * 10) / 10;
    if (rule >= 20) score = Math.round(Math.min(100, score + 8) * 10) / 10;

    // Yapısal dış kural: şüpheli TLD + derin subdomain + giriş/ödeme yolu.
    // Model kök-domain'i "meşru" öğrense bile bu kombinasyon uyarı tabanına çıkar.
    const structuralStrong = !!f.has_suspicious_tld && f.subdomain_count >= 2 &&
      (f.path_tr_kw || f.path_brand_hit || f.has_brand_impersonation || f.subdomain_brand_hit);
    if (structuralStrong) score = Math.max(score, 80);

    const intelA = root.PGIntel.check(url);
    const intelB = target !== url ? root.PGIntel.check(target) : null;
    const listed = !!(intelA.listed || (intelB && intelB.listed));
    const intel = { listed, sources: Array.from(new Set([...(intelA.sources || []), ...((intelB && intelB.sources) || [])])) };
    const intelReasons = [];

    // Marka taklidi (domain/subdomain/typo) model düşük kalsa bile uyarı tabanı.
    const brandHit = brandRisk(f, target);
    if (brandHit) {
      score = Math.max(score, 75);
      intelReasons.push("Marka taklidi (domain/subdomain/typo)");
    }

    // Popüler/resmî altyapıda marka adı geçmesi tek başına taklit değildir:
    // login.microsoftonline.com, googleapis.com, amazonaws.com gibi.
    const hostForPopular = hostOf(target);
    if (inPopular(hostForPopular) && f.has_brand_impersonation &&
        !f.has_ip && !f.is_punycode && !f.has_suspicious_tld &&
        !f.has_exec_ext && !f.has_at_sign) {
      score = Math.min(score, 34);
      intelReasons.push("Popüler/resmî altyapı — marka adı gürültüsü bastırıldı");
    }

    const ext = urlExtension(target);
    const dl = EXEC_EXTS.has(ext);

    if (intel.listed) {
      score = Math.max(score, 92);
      intelReasons.push("Tehdit istihbaratı: Yerel istihbarat kaydı (kanıt)");
    }
    if (dl) {
      if (intel.listed) score = Math.max(score, 96);
      else intelReasons.push(`İndirme dosyası (${ext}) — istihbaratta kayıt yok, yapısal analiz geçerli`);
    }

    const host = hostOf(target);
    if (cinfo.tracker || cinfo.unsubscribe) {
      intelReasons.push(cinfo.tracker
        ? "Takip/yonlendirme sarmalayıcı — hedef URL'ye göre puanlandı"
        : "Abonelikten çıkma URL'si — canonical URL'ye göre puanlandı");
    } else if (host.split(".").slice(0, -2).some((l) => TRACKING_LABELS.has(l))) {
      intelReasons.push("Tracking/redirect host (bilgi amaçlı, puan düşürülmedi)");
    }

    return {
      url, effective_url: target, tracker: !!cinfo.tracker, unsubscribe: !!cinfo.unsubscribe,
      wrapper: cinfo.wrapper || null,
      score, rule_score: rule, model_prob: Math.round(prob * 10000) / 10000,
      model_prob_calibrated: Math.round(prob * 10000) / 10000,
      model: "v4.1-grouped-LightGBM", verdict: verdictOf(score),
      reasons: intelReasons.concat(v3Reasons(f), refReasons(f)),
      features: f, intel: { listed: intel.listed, sources: intel.sources, download: dl },
    };
  }

  function analyzeUrls(urls, senderDomain) {
    const results = (urls || []).map((u) => analyzeUrl(u));
    const sd = senderDomain ? root.PGMailRules.registeredDomain(senderDomain) : "";
    for (const r of results) {
      if (r.score == null) continue;
      const targ = r.effective_url || r.url;
      const ud = root.PGMailRules.registeredDomain(hostOf(targ));
      if (sd && ud && ud === sd) {
        const trusted = inPopular(ud);
        if (trusted || r.score < 35) {
          r.same_domain = true;
          r.raw_score = r.score;
          r.score = Math.round(r.score * 0.5 * 10) / 10;
          r.verdict = verdictOf(r.score);
        }
      }
      // Takip/unsubscribe sarmalayıcısı aynı kuruluş alan adındaysa veya popüler altyapıdaysa
      // (Stripe CL0, Proton unsubscribe, OpenAI email tracker) yapısal risk tavanı uygula.
      if ((r.unsubscribe || r.wrapper) && !(r.intel && r.intel.listed)) {
        const th = hostOf(targ);
        const treg = root.PGMailRules.registeredDomain(th);
        const sameOrg = !!(sd && treg && treg === sd) && (inPopular(treg) || inPopular(th));
        if (sameOrg && r.score > 15) {
          r.raw_score_before_tracker = r.score;
          r.score = 15;
          r.verdict = verdictOf(r.score);
          r.tracker_capped = true;
        }
      }
    }
    const valid = results.filter((r) => r.score != null);
    const maxScore = valid.length ? Math.max(...valid.map((r) => r.score)) : 0;
    const top = valid.length ? valid.reduce((a, b) => (b.score > a.score ? b : a)) : null;
    const evidence = valid.some((r) => (r.intel && r.intel.listed));
    return { max_score: maxScore, verdict: verdictOf(maxScore), top, urls: results, evidence };
  }

  function analyzeMail(mail, opts) {
    if (!READY) throw new Error("pipeline hazır değil");
    const subject = mail.subject || "";
    const sender = mail.from || "";
    const body = mail.body || "";
    // Defanged link'leri de yakala: hxxp://, [.] gibi yazımlar URL modeline girsin.
    const bodyLinks = (body.match(/hxxps?:\/\/[^\s<>")]+/gi) || []).map((u) =>
      u.replace(/[.,;:!?]+$/, "").replace(/^hxxp/i, "http").replace(/\[\.\]/g, "."));
    const links = Array.from(new Set([...(mail.links || []), ...bodyLinks].filter(Boolean)));
    const headers = mail.headers || {};

    // Ek analizi (PGAttachments) çağıran tarafından async hesaplanır; burada senkron tüketilir.
    const att = (opts && opts.attachment) || mail.attachment || null;
    if (att) {
      for (const u of (att.urls || [])) if (u && !links.includes(u)) links.push(u);
      for (const u of (att.qr_urls || [])) if (u && !links.includes(u)) links.push(u);
    }

    const text = subject + "\n" + root.PGMailRules.maskPii(root.PGMailRules.cleanBody(body));
    const tp = INF.mailProbability(text);

    const sd = root.PGMailRules._domainOf(sender);
    const ua = links.length
      ? analyzeUrls(links, sd)
      : { max_score: 0, urls: [], top: null, verdict: "none", evidence: false };

    // Başlık doğrulaması ÖNCE: kurallara auth/popülerlik kanıtı ctx olarak geçilir (F-parite genel yamalar)
    const hdr = root.PGHeaders ? root.PGHeaders.analyze(headers, sender, {
      source: mail.source, header_list: mail.header_list, provenance: mail.header_provenance,
    }) : null;
    const senderDom = root.PGMailRules._domainOf(sender);
    const senderDomReg = root.PGMailRules.registeredDomain(senderDom || "");
    const senderReg = senderDomReg;
    const fromPopular = !!(senderReg && inPopular(senderReg));
    const authOkHdr = !!(hdr && hdr.trusted === true && hdr.available && hdr.auth.spf === true && hdr.auth.dkim === true &&
      (hdr.auth.dmarc === true || hdr.aligned) && !hdr.strong);
    const er = root.PGMailRules.emailRules(
      { subject, from: sender, body, headers }, ua,
      { fromPopular, authOk: authOkHdr, brandTokens: (opts && opts.brandTokens) || BRAND_TOKENS_SET });
    let ruleDelta = er.delta + ((hdr && hdr.available) ? hdr.delta : 0);
    // ARC pass ile doğrulanmış forward: mail_rules'un auth-fail cezasını geri al.
    if (hdr && hdr.trusted === true && hdr.available && hdr.auth.arc === true &&
        (hdr.auth.spf === false || hdr.auth.dkim === false || hdr.auth.dmarc === false)) {
      ruleDelta -= 15;
    }

    // DMARC pass + alignment tek başına kimlik kanıtıdır (0.3); VMC/BIMI varsa daha yükseği kullanılır.
    let identity = authOkHdr ? ((opts && opts.identity) || 0) : 0;
    if (!identity && hdr && hdr.trusted === true && hdr.available && hdr.auth.dmarc === true && hdr.aligned) identity = 0.3;

    // Kanıt-ağırlıklı skorlama (domain listesi karar vermez)
    const senderPop = !!(senderReg && inPopular(senderReg));
    const sc = root.PGScoring.scoreMail({
      textProb: tp, text, ruleDelta, urls: ua,
      identity,
      headers: hdr,
      mail_from_domain: senderDomReg,
      mail_from_popular: senderPop,
      display_brand_hit: !!(er && er.display_brand_hit),
      display_brand: (er && er.display_brand) || null,
      display_brand_tier: (er && er.display_brand_tier) || null,
      relay_legit: !!(er && er.legit_relay),
      auth_domain: senderDomReg || null,
      attachmentRisk: (att && att.max_risk) || 0,
      attachmentReasons: (att && att.reasons) || [],
      attachmentStatus: att ? (att.status || "partial") :
        ((mail.attachments || []).length ? "partial" : (mail.attachment_input_status || "complete")),
      attachmentVerdict: att && att.verdict,
      bodyStatus: mail.body_input_status,
    });
    const attachmentErrors = ((att && att.errors) || mail.attachment_input_errors || [])
      .map((e) => typeof e === "string" ? e : (e.message || e.reason || JSON.stringify(e)));
    const reasons = attachmentErrors.concat(sc.reasons, er.reasons || []);
    const urlReasons = [];
    const seen = new Set();
    for (const u of ua.urls) for (const r of (u.reasons || [])) {
      if (seen.has(r)) continue;
      seen.add(r);
      if (urlReasons.length < 6) urlReasons.push(r);
    }
    return {
      score: sc.score, band: sc.band, policy: sc.policy,
      insufficient: !!sc.insufficient,
      mail_from_domain: senderDom,
      mail_from_popular: senderPop,
      identity,
      display_brand_hit: !!(er && er.display_brand_hit),
      display_brand: (er && er.display_brand) || null,
      display_brand_tier: (er && er.display_brand_tier) || null,
      text_prob: Math.round(tp * 10000) / 10000, text_model: "v6-svc_platt",
      text_adjusted: sc.components.text_adjusted, tokens: sc.components.tokens,
      url_score: sc.components.url_score, url_score_raw: sc.components.url_score_raw,
      rule_delta: sc.components.rule_delta,
      header_available: !!(hdr && hdr.available),
      headers: hdr,
      attachment_risk: att && att.max_risk == null ? null : (sc.components.attachment_risk || 0),
      attachment_status: sc.components.attachment_status,
      analysis_status: mail.body_input_status && mail.body_input_status !== "complete" ? "partial" : sc.components.attachment_status,
      body_status: mail.body_input_status || "complete",
      body_errors: mail.body_input_errors || [],
      attachment_verdict: sc.components.attachment_verdict,
      attachment_errors: attachmentErrors,
      attachment_coverage: att && att.coverage,
      yara: att && att.yara,
      attachments: (att && att.items) || [],
      qr_urls: (att && att.qr_urls) || [],
      attachment_urls: (att && att.urls) || [],
      reasons, url_reasons: urlReasons,
      top_url: sc.components.best_url || (ua.top && ua.top.url) || null,
      _debug: sc.components,
    };
  }

  return { init, isReady, analyzeUrl, analyzeUrls, analyzeMail, canonicalizeUrl };
});
