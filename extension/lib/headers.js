// lib/headers.js — Mail başlık analizi: SPF/DKIM/DMARC/ARC + alignment + spoof
// Ham başlıklar yalnızca beyandır; alıcı kanıtı olmadan kimlik doğrulamaz.
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGHeaders = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  // ESP'ler kendi domainleriyle DKIM imzalar; From domaini ile hizasız olması tek başına spoof değildir.
  const ESP = new Set([
    "amazonses.com", "sendgrid.net", "mailgun.org", "mcsv.net", "rsgsv.net",
    "salesforce.com", "hubspotemail.net", "mailchimp.com", "sparkpostmail.com",
    "mandrillapp.com", "mailjet.com", "postmarkapp.com", "sendinblue.com",
    "brevo.com", "constantcontact.com", "exacttarget.com", "createsend.com",
  ]);

  function reg(host) {
    const d = String(host || "").toLowerCase().replace(/\.$/, "");
    if (root.PGMailRules && typeof root.PGMailRules.registeredDomain === "function") {
      return root.PGMailRules.registeredDomain(d);
    }
    // PSL yokken tam host karşılaştır: a.github.io ile b.github.io aynı kimlik değil.
    return d;
  }

  function domainOfEmail(s) {
    const m = String(s || "").match(/@([A-Za-z0-9._-]+\.[A-Za-z]{2,})/);
    return m ? m[1].toLowerCase() : "";
  }

  function pickAuth(raw, name) {
    const re = new RegExp("(?:^|;)\\s*" + name + "(?:/\\d+)?\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror)(?=\\s|;|$)", "gi");
    const values = Array.from(String(raw || "").matchAll(re), (m) => m[1].toLowerCase());
    // Konuşlandırma bozuk/karışık ise pass, fail sinyalini gizleyemez.
    if (values.some((v) => ["fail", "softfail", "permerror"].includes(v))) return false;
    return values.includes("pass") ? true : null;
  }

  function results(raw) {
    const parsed = cleanAuth(raw);
    const text = parsed === null ? String(raw || "") : parsed;
    return { spf: pickAuth(text, "spf"), dkim: pickAuth(text, "dkim"),
      dmarc: pickAuth(text, "dmarc"), arc: pickAuth(text, "arc") };
  }

  function cleanAuth(raw) {
    // RFC yorumları (Gmail SPF açıklaması dahil) ve tırnak içindeki sahte
    // '; arc=pass' gibi metinler method sonucu olarak yorumlanmamalı.
    let text = "", depth = 0, quoted = false, escaped = false;
    for (const c of String(raw || "")) {
      if (escaped) { escaped = false; continue; }
      if ((depth || quoted) && c === "\\") { escaped = true; continue; }
      if (depth) {
        if (c === "(") depth++;
        else if (c === ")") depth--;
      } else if (quoted) {
        if (c === '"') quoted = false;
      } else if (c === "(") { depth = 1; text += " "; }
      else if (c === '"') { quoted = true; text += " quoted "; }
      else if (c === ")") return null;
      else text += c;
    }
    return depth || quoted || escaped ? null : text;
  }

  function unfold(value) {
    return String(value || "").replace(/\r?\n[\t ]+/g, " ").trim();
  }

  function headerEntries(headers) {
    return Object.entries(headers || {}).flatMap(([name, value]) =>
      (Array.isArray(value) ? value : [value]).map((v) => ({ name: name.toLowerCase(), value: unfold(v) })));
  }

  function receiverResult(entries, context) {
    const list = context && context.header_list;
    const internal = context && context.receiver_auth_verified === true;
    if (!internal && !(context && context.source === "gmail-api" && Array.isArray(list))) return "";
    // Source/provenance are INTERNAL caller metadata, never values from an EML/DOM.
    // Gmail API transport alone does not verify arbitrary sender-supplied A-R.
    let boundary = entries;
    if (Array.isArray(list)) {
      if (!list.every((h) => h && typeof h.name === "string" && typeof h.value === "string")) return "";
      boundary = list.map((h) => ({ name: h.name.toLowerCase(), value: unfold(h.value) }));
    }
    const auth = boundary.filter((h) => h.name === "authentication-results");
    const mapped = entries.filter((h) => h.name === "authentication-results");
    // No guessing which duplicate/mixed receiver boundary is authoritative.
    if (auth.length !== 1 || mapped.length !== 1 || auth[0].value !== mapped[0].value) return "";
    const raw = auth[0].value;
    if (/[\r\n\0]/.test(raw) || !/^mx\.google\.com\s*;/i.test(raw)) return "";
    const parsed = cleanAuth(raw);
    if (parsed === null) return "";
    const clauses = parsed.split(";").slice(1).map((s) => s.trim()).filter(Boolean);
    if (!clauses.length || clauses.some((s) => !/^(?:none|[a-z][a-z0-9_-]*(?:\/\d+)?\s*=\s*[a-z][a-z0-9_-]*)(?=\s|$)/i.test(s))) return "";
    // Gmail A-R'de birden fazla DKIM imzası (ör. ESP + gönderen domaini) normaldir;
    // her imza için ayrı dkim=pass satırı gelir. Diğer yöntemlerde çoklu kayıt
    // (ör. iki dmarc=...) belirsizlik/spoof sinyali sayılmaya devam eder.
    for (const name of ["spf", "dmarc", "arc"]) {
      if ((parsed.match(new RegExp(";\\s*" + name + "(?:/\\d+)?\\s*=", "gi")) || []).length > 1) return "";
    }
    return parsed;
  }

  function resultDomains(raw, method, properties) {
    const domains = [];
    for (const clause of String(raw || "").split(";")) {
      if (!new RegExp("^\\s*" + method + "(?:/\\d+)?\\s*=\\s*pass(?=\\s|$)", "i").test(clause)) continue;
      for (const property of properties) {
        const re = new RegExp("(?:^|\\s)" + property.replace(/\./g, "\\.") + "\\s*=\\s*(?:[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]*@)?([A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+)(?=\\s|$)", "gi");
        for (const match of clause.matchAll(re)) domains.push(match[1].toLowerCase());
      }
    }
    return Array.from(new Set(domains));
  }

  function analyze(headers, from, context) {
    const entries = headerEntries(headers);
    const h = {};
    for (const { name, value } of entries) h[name] = h[name] ? h[name] + "; " + value : value;

    // ARC-A-R geçmiş alıcının beyanıdır; güncel alıcı sonucuyla birleştirilmez.
    const authRaw = h["authentication-results"] || h["arc-authentication-results"] || "";
    const dkimRaw = h["dkim-signature"] || "";
    const spfRaw = h["received-spf"] || "";
    const available = !!(authRaw || dkimRaw || spfRaw || h["return-path"]);

    if (!available) {
      return {
        available: false,
        auth: { spf: null, dkim: null, dmarc: null, arc: null, trusted: false }, trusted: false,
        delta: 0, reasons: [], strong: false, summary: "başlık yok",
        from_domain: "", return_path_domain: "", dkim_domains: [],
        aligned: false, esp_only: false,
      };
    }

    const trustedRaw = receiverResult(entries, context);
    const trusted = !!trustedRaw;
    const verifiedAuth = results(trustedRaw);
    const reportedAuth = results(authRaw);
    if (reportedAuth.spf === null && spfRaw) {
      reportedAuth.spf = /^pass\b/i.test(spfRaw.trim()) ? true : (/fail/i.test(spfRaw) ? false : null);
    }
    // Ne Received-SPF ne de ARC-A-R, güvenilir A-R içindeki boşluğu doldurabilir.
    const auth = { ...(trusted ? verifiedAuth : reportedAuth), trusted };

    // Kimlik doğrulaması HİÇBİR kanal yok (tüm none/neutral) — spoof-generator profili.
    // ÖNEMLİ: Yalnız Authentication-Results/SPF başlığı MEVCUTKEN hepsi none ise geçerli.
    // Başlık hiç yoksa (internal/bulk mail, forwarded-stripped) bu spoof profili DEĞİLDİR —
    // o durumda mail_rules'un newsletter/bulk karşı-kanıtı devreye girer.
    const authAllNone = !!(authRaw || spfRaw || dkimRaw) &&
      auth.spf === null && auth.dkim === null && auth.dmarc === null;

    const fromDom = domainOfEmail(from || h["from"] || "");
    const fromReg = reg(fromDom);
    const returnDom = domainOfEmail(h["return-path"] || "");
    const returnMismatch = !!(returnDom && fromReg && reg(returnDom) !== fromReg);

    // DKIM-Signature d=domain
    const dkimDoms = Array.from(new Set(
      (dkimRaw.match(/(?:^|[;\s])d=([A-Za-z0-9._-]+\.[A-Za-z]{2,})/gi) || [])
        .map((x) => x.replace(/^[;\s]*d=/i, "").toLowerCase())
    ));

    // Authentication-Results header.i=@domain / header.d=domain
    const authDoms = Array.from(new Set([
      ...(authRaw.match(/header\.i\s*=\s*@?([A-Za-z0-9._-]+\.[A-Za-z]{2,})/gi) || [])
        .map((x) => x.split(/[=@]/).pop().toLowerCase()),
      ...(authRaw.match(/header\.d\s*=\s*([A-Za-z0-9._-]+\.[A-Za-z]{2,})/gi) || [])
        .map((x) => x.split("=").pop().toLowerCase()),
    ]));

    const alignedDoms = Array.from(new Set([...dkimDoms, ...authDoms]));
    const reportedAligned = !!(fromReg && alignedDoms.some((d) => reg(d) === fromReg));
    // d= yalnız iddiadır. Yalnız alıcının dkim=pass yanındaki domain kimlik kanıtıdır.
    const verifiedDkim = resultDomains(trustedRaw, "dkim", ["header.d", "header.i"]);
    const verifiedSpf = resultDomains(trustedRaw, "spf", ["smtp.mailfrom"]);
    const verifiedDmarc = resultDomains(trustedRaw, "dmarc", ["header.from"]);
    const aligned = !!(fromReg && [...verifiedDkim, ...verifiedSpf, ...verifiedDmarc].some((d) => reg(d) === fromReg));
    const signatureAligned = !!(fromReg && dkimDoms.some((d) => reg(d) === fromReg));
    // Ham A-R içindeki eşleşen header.d, ayrı DKIM domain uyuşmazlığını gizleyemez.
    const signatureMismatch = dkimDoms.length > 0 && !signatureAligned && !aligned;
    const espOnly = signatureMismatch && dkimDoms.every((d) => ESP.has(reg(d)));

    // Alignment sapmaları skora eklenir; saf SPF/DKIM/DMARC fail zaten mail_rules'ta +15.
    let delta = 0;
    const reasons = [];
    if (returnMismatch) {
      delta += 10;
      reasons.push(`Origin uyuşmazlığı: asıl gönderen (Return-Path/zarf) ${returnDom} ≠ From ${fromReg} — gönderen alanı maskelenmiş olabilir`);
    }
    if (signatureMismatch && !espOnly) {
      delta += 15;
      reasons.push(`DKIM imzasında beyan edilen domain From ile hizalı değil (d=${dkimDoms.join(", ")}) — imza başlığı tek başına doğrulama değildir`);
    }

    if (authAllNone) {
      delta += 15;
      reasons.push("Kimlik doğrulaması hiç yok (SPF/DKIM/DMARC = none) — gönderen kimliği hiçbir kanalla doğrulanamadı (spoof/generator profili)");
    }

    if (auth.dmarc === false) reasons.push("DMARC fail — From alanındaki domain spooflanmış olabilir (gönderen doğrulanamadı)");
    else if (auth.dkim === false && auth.spf === false) reasons.push("DKIM ve SPF fail — gönderen sunucu yetkili değil (origin spoof)");
    else if (auth.spf === false) reasons.push("SPF fail — sunucu zarf göndereni (MAIL FROM) için yetkili değil; SPF görünen From alanını doğrulamaz");
    else if (auth.dkim === false) reasons.push("DKIM fail — imza doğrulanamadı");

    if (trusted && verifiedAuth.dmarc === true && aligned) reasons.push("Alıcı DMARC pass + alignment bildirdi — domain kimliği doğrulandı; içerik güvenliği garantisi değildir");
    else if (auth.dmarc === true) reasons.push(trusted ? "Alıcı DMARC pass bildirdi (yerel hizalama kanıtı yok)" : "Başlık DMARC pass beyan ediyor — alıcı kanıtı yok, kimlik doğrulanmadı");
    if (!trusted) reasons.push("Başlık doğrulama sonuçları güvenilmeyen beyanlardır (alıcı kaynağı doğrulanmadı)");
    if (dkimDoms.length && !verifiedDkim.length) reasons.push("DKIM d= yalnız imza domaini iddiasıdır; doğrulanmış dkim=pass sonucu ile ilişkilendirilmedi");

    // ARC pass: güvenilir bir forwarder zinciri doğruladıysa DMARC fail tek başına
    // spoof sayılmaz (mailing list / forward false positive'ini azaltır).
    const arcOk = trusted && verifiedAuth.arc === true;
    if (arcOk && (auth.dmarc === false || auth.spf === false || auth.dkim === false)) {
      reasons.push("ARC pass — yönlendirme zinciri doğrulandı (spoof olarak işaretlenmedi)");
    }

    // Güçlü spoof: DMARC fail, SPF+DKIM birlikte fail veya alignment sapması + auth fail.
    const strong = !arcOk && (auth.dmarc === false ||
      (auth.spf === false && auth.dkim === false) ||
      (returnMismatch && (auth.spf === false || auth.dkim === false)) ||
      (signatureMismatch && !espOnly && verifiedAuth.dmarc !== true &&
        (auth.dkim === false || auth.spf === false)));

    const mark = (v) => (v === true ? "✓" : v === false ? "✗" : "?");
    const summary = `SPF ${mark(auth.spf)} · DKIM ${mark(auth.dkim)} · DMARC ${mark(auth.dmarc)}` +
      (auth.arc === true ? " · ARC ✓" : "") +
      (aligned ? " · hizalı" : (reportedAligned ? " · hizalama beyanı" : ((dkimDoms.length || authDoms.length) ? " · hizalama yok" : ""))) +
      (trusted ? " · alıcı kanıtı" : " · doğrulanmamış beyan");

    return {
      available: true, auth, trusted, verified_auth: verifiedAuth, reported_auth: reportedAuth,
      from_domain: fromDom, return_path_domain: returnDom,
      dkim_domains: dkimDoms, verified_dkim_domains: verifiedDkim,
      aligned, reported_aligned: reportedAligned, esp_only: espOnly,
      auth_all_none: authAllNone,
      delta: Math.max(-10, Math.min(30, delta)),
      reasons, strong, summary,
    };
  }

  return { analyze, domainOfEmail, reg };
});
