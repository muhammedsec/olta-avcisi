// lib/adapters.js — Webmail adaptörleri: Gmail + Proton Mail + genel yedek
// Saf DOM mantığı; chrome API'si kullanmaz (Node/jsdom ile test edilebilir).
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGAdapters = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  function txt(el) {
    if (!el) return "";
    const t = (typeof el.innerText === "string" && el.innerText) || el.textContent || "";
    return t.replace(/\u00a0/g, " ").trim();
  }

  function pick(doc, selectors) {
    for (const s of selectors) {
      try {
        const el = doc.querySelector(s);
        if (el) return el;
      } catch { /* geçersiz seçici */ }
    }
    return null;
  }

  function pickAll(doc, selectors) {
    const out = [];
    for (const s of selectors) {
      try { out.push(...doc.querySelectorAll(s)); } catch { /* yok say */ }
    }
    return out;
  }

  const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/;

  function emailFrom(el) {
    if (!el) return "";
    const direct = el.getAttribute && (el.getAttribute("email") || el.getAttribute("data-email"));
    if (direct) {
      const dm = String(direct).match(EMAIL_RE);
      if (dm) return dm[0];
    }
    // title / aria-label "Ad <adres>" biçiminde olabilir → içinden yalnız adresi al
    for (const attr of ["title", "aria-label"]) {
      const v = el.getAttribute && el.getAttribute(attr);
      if (v && String(v).includes("@")) {
        const vm = String(v).match(EMAIL_RE);
        if (vm) return vm[0];
      }
    }
    const m = txt(el).match(EMAIL_RE);
    if (m) return m[0];
    const a = (el.matches && el.matches('a[href^="mailto:"]'))
      ? el
      : (el.querySelector && el.querySelector('a[href^="mailto:"]'));
    if (a) {
      const href = (a.getAttribute("href") || "").replace(/^mailto:/i, "").split("?")[0];
      let decoded = href;
      try { decoded = decodeURIComponent(href); } catch { /* ham href */ }
      const hm = decoded.match(EMAIL_RE);
      if (hm) return hm[0];
    }
    return "";
  }

  // Proton arayüz rozetleri gönderen satırının metnine karışır:
  // "Sıfır erişim şifrelemesi ile kaydedildi Powerlife <info@...>" → görünen ad "Powerlife".
  const SENDER_UI_BADGE = /(?:sıfır erişim şifrelemesi ile kaydedildi|sifir erisim sifrelemesi ile kaydedildi|zero-access encryption|end-to-end encrypted|uçtan uca şifreli)/gi;

  // Görünen ad temizliği: adres, UI rozetleri ve süs parantezlerini ayır
  // ("Trendyol Kargo <a@b>" → "Trendyol Kargo"; "Trendyol Kargo<>" → "Trendyol Kargo")
  function cleanSenderName(name, email) {
    let n = String(name || "");
    if (email) n = n.split(email).join(" ");
    n = n.replace(SENDER_UI_BADGE, " ").replace(/<[^>]*>/g, " ").replace(/[<>]/g, " ").replace(/\s+/g, " ").trim();
    return n;
  }

  // Alıcı alanı ("Kime: Siz <...>", "To: ...", recipient pill) gönderen sanılmasın:
  // Outlook okuma bölmesinde alıcı başlığı da adres içerir ve title/aria-label
  // seçicilerine takılıyordu (canlı testte from = "Kime:Siz <kendi adresim>").
  // 3.5.12: yalnız öğenin kendi metni değil, 3 seviyeye kadar ebeveynin aria-label/
  // data-testid işareti de dikkate alınır ("Kime: Siz" sarmalayıcısı içindeki pill).
  const RECIPIENT_RE = /^\s*(?:kime|to|alıcı|alici|recipient)\s*[:\-]/i;
  function isRecipientField(el) {
    if (!el) return false;
    try {
      const t = txt(el).slice(0, 140);
      if (RECIPIENT_RE.test(t)) return true;
      const al = String((el.getAttribute && (el.getAttribute("aria-label") || el.getAttribute("title"))) || "");
      if (RECIPIENT_RE.test(al)) return true;
      // Kendi data-testid/class'ı recipient ise ve sender değilse (Proton'un
      // "recipients:sender" öğesi sender içerdiği için dışarıda kalır).
      const ownId = String((el.getAttribute && el.getAttribute("data-testid")) || "").toLowerCase();
      const ownCls = String(el.className || "").toLowerCase();
      if ((/recipient/.test(ownId) || /recipient/.test(ownCls)) && !/sender/.test(ownId + " " + ownCls)) return true;
      // Ebeveyn zinciri: yalnız "Kime: ..." / "To: ..." etiketli sarmalayıcı (3 seviye).
      // (Genel "recipient" kapsayıcısına bakılmaz; Proton'un "recipients:sender" öğesini yanlışlıkla dışlamamak için.)
      let p = el.parentElement, depth = 0;
      while (p && depth < 3) {
        const pa = String((p.getAttribute && (p.getAttribute("aria-label") || p.getAttribute("title"))) || "");
        if (RECIPIENT_RE.test(pa)) return true;
        // Doğrudan ebeveyn "Kime: Siz" gibi kısa bir etiket sarmalayıcısıysa (metin
        // etiketiyle, aria-label olmadan) alıcı pill'i dışarıda kalsın. Gönderen +
        // alıcıyı birlikte içeren geniş başlık kapsayıcıları bu koşula girmez.
        if (depth === 0) {
          const pt = txt(p).replace(/\s+/g, " ");
          if (pt.length <= 60 && RECIPIENT_RE.test(pt) && !/(gönderen|gonderen|sender|from)\s*[:\-]/i.test(pt)) return true;
        }
        p = p.parentElement; depth++;
      }
    } catch { /* yok say */ }
    return false;
  }

  // Eklentinin kendi banner'ı sayfa içeriği sanılmasın (özellikle genel adaptör [role=main] içinde):
  function isExtensionUi(el) {
    try { return !!(el && el.closest && el.closest('#pgtr-banner, [data-pgtr-banner]')); } catch { return false; }
  }

  // Görünen ad: önce elemanda ad+adres metninden, yoksa title/aria-label "Ad <adres>"ten
  function senderNameOf(el, email) {
    let name = cleanSenderName(txt(el), email);
    if (name && !name.includes("@")) return name;
    for (const attr of ["title", "aria-label"]) {
      const v = el && el.getAttribute && el.getAttribute(attr);
      if (!v) continue;
      const cleaned = cleanSenderName(String(v), email);
      if (cleaned && !cleaned.includes("@") && cleaned.length <= 80) return cleaned;
    }
    return name;
  }

  function plausibleSenderName(nm) {
    return !!(nm && nm.length >= 2 && nm.length <= 80 && !nm.includes("@") &&
      !/[<>]/.test(nm) && !/\d{1,2}[:.]\d{2}/.test(nm));
  }

  // Gönderen çözümleme: ad ve adres her zaman aynı elemanda olmaz (Proton adı ayrı
  // elemanda tutar, Outlook adresi yalnız title'da olabilir). Havuzdaki ilk ad+adres
  // birlikte gelen elemanı döndür; yoksa ad ve adresi ayrı elemanlardan birleştir.
  function resolveSender(rootEl, emailSelectors, nameSelectors) {
    const pool = (rootEl && rootEl.querySelectorAll) ? pickAll(rootEl, emailSelectors).slice(0, 40) : [];
    const seen = new Set();
    let email = "", name = "";
    for (const el of pool) {
      if (seen.has(el)) continue;
      seen.add(el);
      if (isExtensionUi(el)) continue;
      if (isRecipientField(el)) continue;
      const em = emailFrom(el);
      if (!em) {
        if (!name) {
          const nm = senderNameOf(el, "");
          if (plausibleSenderName(nm)) name = nm;
        }
        continue;
      }
      if (!email) email = em;
      const nm = senderNameOf(el, em);
      if (plausibleSenderName(nm)) return { name: nm, email: em, full: `${nm} <${em}>` };
    }
    if (email && !name && nameSelectors && nameSelectors.length && rootEl && rootEl.querySelectorAll) {
      for (const el of pickAll(rootEl, nameSelectors).slice(0, 20)) {
        if (isExtensionUi(el)) continue;
        if (isRecipientField(el)) continue;
        const nm = senderNameOf(el, email);
        if (plausibleSenderName(nm)) { name = nm; break; }
      }
    }
    const full = (email && name) ? `${name} <${email}>` : (email || name);
    return { name, email, full };
  }

  function toFrom(nameEl, emailEl) {
    const email = emailFrom(emailEl) || emailFrom(nameEl);
    const name = senderNameOf(nameEl, email);
    if (email && name && !name.includes("@") && name.length <= 80) return `${name} <${email}>`;
    return email || name;
  }

  function visibleDocs(doc) {
    const docs = [doc];
    for (const ifr of doc.querySelectorAll("iframe")) {
      try {
        const cd = ifr.contentDocument;
        if (cd && cd.body) docs.push(cd);
      } catch { /* sandbox/çapraz origin */ }
    }
    return docs;
  }

  function readIframeFallback(ifr) {
    // contentDocument erişilemiyorsa srcdoc içeriğini ayrıştır
    const srcdoc = ifr.getAttribute && ifr.getAttribute("srcdoc");
    if (!srcdoc) return null;
    try {
      const owner = ifr.ownerDocument || root.document;
      const d = owner.implementation.createHTMLDocument("mail");
      d.documentElement.innerHTML = srcdoc;
      return d.body;
    } catch {
      return null;
    }
  }

  // Yalnızca gövde elemanına (ve içindeki iframe'lere) ait linkler — Gmail/Proton UI linkleri karışmaz
  function collectLinkEls(els, base) {
    const anchors = [];
    for (const el of els) {
      if (!el) continue;
      if (el.tagName === "IFRAME") {
        let d = null;
        try { d = el.contentDocument; } catch { d = null; }
        if (d && d.body) anchors.push(...Array.from(d.body.querySelectorAll("a[href]")));
        if (!d || !d.body || !d.body.querySelector("a[href]")) {
          const fb = readIframeFallback(el);
          if (fb) anchors.push(...Array.from(fb.querySelectorAll("a[href]")));
        }
      } else if (el.querySelectorAll) {
        anchors.push(...Array.from(el.querySelectorAll("a[href]")));
        for (const ifr of el.querySelectorAll("iframe")) {
          let d = null;
          try { d = ifr.contentDocument; } catch { d = null; }
          if (d && d.body) anchors.push(...Array.from(d.body.querySelectorAll("a[href]")));
          if (!d || !d.body || !d.body.querySelector("a[href]")) {
            const fb = readIframeFallback(ifr);
            if (fb) anchors.push(...Array.from(fb.querySelectorAll("a[href]")));
          }
        }
      }
    }
    const raw = anchors.map((a) => a.getAttribute("href")).filter(Boolean);
    return (root.PGUtil ? root.PGUtil.extractLinks(raw, base, 60)
      : raw.filter((h) => /^https?:\/\//i.test(h)).slice(0, 60));
  }

  function bodyTextFrom(bodyEl, base) {
    if (!bodyEl) return { body: "", links: [] };
    let body = txt(bodyEl);
    if (bodyEl.tagName === "IFRAME") {
      let inner = null;
      try { inner = bodyEl.contentDocument && bodyEl.contentDocument.body; } catch { inner = null; }
      if (!inner) inner = readIframeFallback(bodyEl);
      if (inner) body = txt(inner) || body;
    }
    return { body, links: collectLinkEls([bodyEl], base) };
  }

  // ─────────────────────────── Gmail ───────────────────────────
  // Gmail: thread içinde birden fazla gövde olabilir; görünen/açık olanı seç.
  function gmailOpenBody(doc) {
    const bodies = Array.from(doc.querySelectorAll("div.a3s")).filter((el) => txt(el).trim().length > 0);
    if (!bodies.length) return null;
    // Önce açık (aiL) olan; birden fazlaysa en sonuncusu (thread'de en alttaki açık mesaj)
    const open = bodies.filter((el) => el.classList.contains("aiL"));
    const pool = open.length ? open : bodies;
    return pool[pool.length - 1];
  }

  function gmailContainer(bodyEl) {
    if (!bodyEl) return null;
    try {
      return bodyEl.closest("[data-message-id], [data-legacy-message-id], .adn, .gs") || bodyEl.parentElement;
    } catch {
      return bodyEl.parentElement;
    }
  }

  const gmail = {
    id: "gmail",
    label: "Gmail",
    matches: (host) => host === "mail.google.com",
    canQuarantine: true,
    read(doc, loc) {
      const warnings = [];
      const subject = txt(pick(doc, ["h2.hP", "h2[data-thread-perm-id]", ".ha h2"]));
      const bodyEl = gmailOpenBody(doc);
      const container = gmailContainer(bodyEl);
      const senderEl = pick(container || doc, ["span.gD[email]", "span.gD", "[data-hovercard-id]"])
        || pick(doc, ["span.gD[email]", "span.gD", "[data-hovercard-id]"]);
      const msgEl = (container && (container.getAttribute("data-message-id") || container.getAttribute("data-legacy-message-id")))
        ? container
        : pick(doc, ["[data-message-id]", "[data-legacy-message-id]"]);
      const messageId = msgEl
        ? (msgEl.getAttribute("data-message-id") || msgEl.getAttribute("data-legacy-message-id"))
        : null;
      if (!subject) warnings.push("konu bulunamadı");
      if (!bodyEl) warnings.push("gövde bulunamadı");
      const { body, links } = bodyTextFrom(bodyEl, "https://mail.google.com");
      const valid = !!(subject && bodyEl && body.trim());
      if (!valid) warnings.push("açık mail algılanmadı");
      return {
        adapter: "gmail", subject, from: toFrom(senderEl, senderEl),
        body, links, messageId, canQuarantine: true, warnings, valid,
        anchor: bodyEl, container,
      };
    },
    diagnose(doc) {
      const counts = {};
      for (const sel of ["h2.hP", "div.a3s", "div.a3s.aiL", "span.gD[email]", "[data-message-id]"]) {
        try { counts[sel] = doc.querySelectorAll(sel).length; } catch { counts[sel] = -1; }
      }
      const bodyEl = gmailOpenBody(doc);
      return {
        adapter: "gmail", counts,
        body_found: !!bodyEl, body_len: bodyEl ? txt(bodyEl).length : 0,
        container_found: !!gmailContainer(bodyEl),
        url: (doc.location && doc.location.href || "").split("#")[0],
      };
    },
  };

  // ─────────────────────────── Proton Mail ───────────────────────────
  // Proton E2E şifreli: içerik yalnız tarayıcıda çözülür; okuma DOM/iframe üzerinden yapılır.
  const proton = {
    id: "proton",
    label: "Proton Mail",
    matches: (host) => /(^|\.)proton\.me$/.test(host) || /(^|\.)protonmail\.com$/.test(host),
    canQuarantine: false,
    read: async function (doc, loc) {
      const warnings = [];
      const subject = txt(pick(doc, [
        '[data-testid="conversation-header:subject"]',
        '[data-testid="message-header-subject"]',
        '[data-testid="message-header:subject"]',
        '[data-testid^="conversation-header"] h1',
        "h1.message-header-subject",
        ".message-header h1",
        "h1",
      ]))
        // Proton UI parazit temizliği (thread sayacı / genel başlık metni)
        .replace(/^\s*\[\d+\]\s*/, "")
        .replace(/^Yazışmada \d+ ileti var\s*/i, "");
      const sLines = subject.split("\n").map((s) => s.trim()).filter(Boolean);
      const subjectClean = sLines.length > 1 ? sLines[sLines.length - 1] : (sLines[0] || "");

      // Proton adı ve adresi ayrı elemanlarda tutabilir (recipients:sender ad,
      // message-header-sender-address yalnız adres). resolveSender ikisini birleştirir.
      const protonSenderSels = [
        '[data-testid="recipients:sender"]',
        '[data-testid="message-header-sender-address"]',
        '[data-testid="message-header-from"]',
        '[data-testid="message-header:sender"]',
        '[data-testid*="sender-name" i]',
        '[data-testid*="sender:name" i]',
        '[data-testid^="message-view"] a[href^="mailto:"]',
        '.message-header a[href^="mailto:"]',
        'a[href^="mailto:"]',
      ];
      const protonNameSels = [
        '[data-testid="recipients:sender"]',
        '[data-testid="message-header-sender-name"]',
        '[data-testid="message-header:name"]',
        '[data-testid*="sender-name" i]',
        '[data-testid*="sender:name" i]',
        '[data-testid*="sender" i]',
        '[data-testid*="from" i]',
      ];
      const from = resolveSender(doc, protonSenderSels, protonNameSels).full;

      const bodyEl = pick(doc, [
        '[data-testid="content-iframe"]',
        '[data-testid^="message-content"] iframe',
        '[data-testid^="message-view"] iframe',
        '[data-testid^="message-content"]',
        ".message-content",
        "iframe[srcdoc]",
        'iframe[title="E-posta içeriği"]',
        "iframe[title]",
      ]);
      if (!bodyEl) warnings.push("gövde bulunamadı (Proton arayüzü değişmiş olabilir)");

      let body = "", links = [], pendingIframe = false;
      if (bodyEl) {
        if (bodyEl.tagName === "IFRAME") {
          let innerDoc = null;
          try { innerDoc = bodyEl.contentDocument; } catch { innerDoc = null; }
          if (innerDoc && innerDoc.body && txt(innerDoc.body)) {
            body = txt(innerDoc.body);
            links = collectLinkEls([bodyEl], "https://mail.proton.me");
          } else {
            const fb = readIframeFallback(bodyEl);
            if (fb) {
              body = txt(fb);
              links = collectLinkEls([bodyEl], "https://mail.proton.me");
            } else {
              pendingIframe = true;
              warnings.push("gövde iframe'i henüz yüklenmedi");
            }
          }
        } else {
          body = txt(bodyEl);
          links = collectLinkEls([bodyEl], "https://mail.proton.me");
        }
      }

      // ── Proton mesaj kimliği: DOM data-message-id ÖNCE (gerçek MESSAGE ID → 1 API çağrısı),
      // yoksa URL'deki conversation ID (→ conversation fallback 2 çağrı). ID base64 padding
      // içerebilir (==) → = da kabul et.
      let messageId = null;
      let messageIdType = "conversation";
      const idEl = pick(doc, ["[data-message-id]"]);
      if (idEl) {
        const v = (idEl.getAttribute("data-message-id") || "").trim();
        if (/^[A-Za-z0-9_=-]{8,}$/.test(v)) { messageId = v; messageIdType = "message"; }
      }
      if (!messageId) {
        const m = (loc && loc.pathname || "").match(/\/(?:inbox|all|trash|spam|archive|sent|drafts)\/([A-Za-z0-9_=-]{8,})/);
        if (m) messageId = m[1];
      }

      const valid = !!(subjectClean && body.trim());
      if (!valid && !warnings.length) warnings.push("açık mail algılanmadı");
      const anchor = bodyEl && bodyEl.tagName === "IFRAME"
        ? (bodyEl.closest('[data-testid^="message-content"]') || bodyEl.parentElement)
        : bodyEl;
      return {
        adapter: "proton", subject: subjectClean, from, body, links, messageId,
        messageIdType,
        canQuarantine: false, warnings, valid, anchor,
        pending_iframe: pendingIframe,
      };
    },
  };

  // ─────────────────────────── Genel yedek ───────────────────────────
  // Outlook (outlook.live.com / outlook.office.com) ve diğer webmailler (Yandex, GMX...)
  // için sezgisel okuma. outlook.* hostları manifest'te content script'e kayıtlıdır.
  const generic = {
    id: "generic",
    label: "Genel webmail",
    matches: () => true,
    canQuarantine: false,
    read(doc, loc) {
      const warnings = ["genel adaptör: sezgisel okuma"];
      // Ana okuma bölgesi: gezinme/kenar çubuklarını dışarıda bırak (Outlook okuma bölmesi).
      const region = pick(doc, ['[role="main"]', "main", '[aria-label*="İleti"]', '[aria-label*="Message"]']) || doc;

      const subject = txt(pick(region, ['[data-testid*="subject" i]', '[aria-label*="Konu"]', "h1", "h2", '[role="heading"]']))
        || (doc.title || "").split(" - ")[0];

      // Gönderen: bölge içi gönderen (ad+adres / ayrı ad+adres / çıplak adres) →
      // belge geneli gönderen → "Ad <adres>" veya adres içeren metin.
      // Outlook adresi yalnız title'da tutabilir, adı da ayrı elemanda gösterebilir;
      // adres hiç yoksa görünen ad korunur (from boş kalmaz).
      const senderSels = ['[data-testid*="sender" i]', '[data-testid*="from" i]',
        '[aria-label*="Gönderen"]', '[aria-label*="From"]', '[class*="sender" i]',
        '[title*="@"]', '[aria-label*="@"]', '[data-email]', '[data-hovercard-id]',
        'a[href^="mailto:"]'];
      const senderNameSels = ['[data-testid*="sender-name" i]', '[data-testid*="senderName" i]',
        '[data-testid*="sender" i][title]', '[data-testid*="from" i][title]',
        '[aria-label*="Gönderen"]', '[aria-label*="From"]'];
      const rSender = resolveSender(region, senderSels, senderNameSels);
      let from = rSender.full;
      if (!from || !from.includes("@") || !rSender.name) {
        const dSender = resolveSender(doc, senderSels, senderNameSels);
        if (dSender.email) {
          const nm = dSender.name || rSender.name;
          const cand = nm ? `${nm} <${dSender.email}>` : dSender.email;
          // bölgede ad+adres birlikte bulunduysa onu ezme
          if (!from || !from.includes("<")) from = cand;
        } else if (!from && dSender.full) {
          from = dSender.full;
        }
      }
      if (!from || !from.includes("@")) {
        for (const el of Array.from(region.querySelectorAll("span, div, b, strong, a")).slice(0, 600)) {
          if (isExtensionUi(el)) continue;
          if (isRecipientField(el)) continue;
          const t = txt(el);
          if (!t || t.length > 120) continue;
          if (/^.{1,60}?\s*<[^<>@\s]+@[^<>@\s]+\.[a-z]{2,}>$/i.test(t)) {
            const cand = toFrom(el, el);
            if (cand && cand.includes("@")) { from = cand; break; }
          }
          if (t.length <= 80 && /^[^@\s<>]+@[^@\s<>]+\.[a-z]{2,}$/i.test(t)) { from = t; break; }
        }
      }

      // Gövde: ana alan içindeki en büyük yaprak metin bloğu
      let best = null, bestLen = 0;
      for (const el of region.querySelectorAll("div, article, section, td")) {
        if (isExtensionUi(el)) continue;
        if (el.closest && el.closest('nav, aside, [role="navigation"], [role="complementary"]')) continue;
        const t = txt(el);
        if (t.length < 80 || t.length > 30000) continue;
        // iç içe aynı metni tekrar saymayı azalt: çocuklarında daha büyük varsa atla
        if (el.querySelector && el.querySelector("div, article, section")) continue;
        if (t.length > bestLen) { bestLen = t.length; best = el; }
      }
      const ifr = pick(region, ["iframe[srcdoc]", "iframe"]) || pick(doc, ["iframe[srcdoc]", "iframe"]);
      if (bestLen < 40 && ifr) {
        let d = null;
        try { d = ifr.contentDocument; } catch { d = null; }
        if (!d) {
          const fb = readIframeFallback(ifr);
          if (fb) { best = fb; bestLen = txt(fb).length; }
        } else if (d.body) {
          best = d.body; bestLen = txt(d.body).length;
        }
      }
      const body = txt(best);
      const links = best ? collectLinkEls([best], (loc && loc.origin) || "https://localhost") : [];
      const valid = !!(subject && body.trim().length > 0);
      return {
        adapter: "generic", subject, from, body, links,
        messageId: null, canQuarantine: false, warnings, valid, anchor: best,
      };
    },
  };

  const ALL = [gmail, proton, generic];

  function detect(loc) {
    const host = ((loc && loc.hostname) || "").toLowerCase();
    for (const a of ALL) {
      if (a.id !== "generic" && a.matches(host)) return a;
    }
    return generic;
  }

  function attachmentCandidates(doc) {
    const sels = [
      '[data-testid="attachment"]', "div.aQH", "[download_url]",
      '[data-testid^="attachment"]', '[data-testid*="attachment"]',
      'a[download]', '[aria-label*=".pdf"]', '[aria-label*=".exe"]',
    ];
    const re = /[\w .()\-]{1,80}\.(exe|scr|msi|bat|cmd|ps1|vbs|vbe|js|jar|apk|pdf|html?|zip|rar|7z|docm?|xlsm?|pptm?|iso|img|lnk)\b/i;
    const out = [];
    const seen = new Set();
    for (const sel of sels) {
      let els = [];
      try { els = Array.from(doc.querySelectorAll(sel)); } catch { continue; }
      for (const el of els) {
        const raw = (el.getAttribute("data-tooltip") || el.getAttribute("download_url") ||
          el.getAttribute("aria-label") || el.textContent || "").trim();
        const m = raw.match(re);
        if (!m) continue;
        const name = m[0].trim();
        if (seen.has(name)) continue;
        seen.add(name);
        if (out.length < 8) out.push({ name, sel });
      }
    }
    return out;
  }

  function diagnose(loc, doc) {
    const a = detect(loc);
    const d = (a && a.diagnose) ? a.diagnose(doc || root.document) : { adapter: a.id };
    d.adapter_detected = a.id;
    d.host = ((loc && loc.hostname) || "").toLowerCase();
    d.path = (loc && loc.pathname) || "";
    const iframes = Array.from((doc || root.document).querySelectorAll("iframe"));
    d.iframes = iframes.length;
    d.iframes_accessible = iframes.filter((f) => {
      try { return !!(f.contentDocument && f.contentDocument.body); } catch { return false; }
    }).length;
    d.attachment_candidates = attachmentCandidates(doc || root.document);
    return d;
  }

  function read(loc, doc) {
    const a = detect(loc);
    const out = a.read(doc || root.document, loc || root.location);
    // Proton read async olabilir (API enrichment) → Promise ise label/host'u ÇÖZÜLMÜŞ
    // sonuca ekle (Promise objesine değil — aksi halde popup "undefined" görür).
    if (out && typeof out.then === "function") {
      return out.then((res) => {
        if (res) {
          res.adapterLabel = a.label;
          res.host = ((loc && loc.hostname) || "").toLowerCase();
        }
        return res;
      });
    }
    out.adapterLabel = a.label;
    out.host = ((loc && loc.hostname) || "").toLowerCase();
    return out;
  }

  // ─────────────────────────── DOM eylemleri (3.5.12) ───────────────────────────
  // Gmail/Outlook Web için OAuth/API gerektirmeyen "Spam'e taşı" ve "Geri al":
  // kullanıcının açık e-postasındaki yerleşik Spam/Gereksiz düğmesine programatik
  // tıklama. Yalnız toolbar/okuma bölgesindeki görünür düğmeler seçilir; "Spam
  // değil / Not junk" gibi geri-alma düğmeleri dışarıda bırakılır.
  const SPAM_ACTION_RE = /(report\s+spam|mark\s+(?:as\s+)?spam|move\s+to\s+spam|junk\s+e-?mail|report\s+junk|move\s+to\s+junk|mark\s+(?:as\s+)?junk|^(?:junk|spam)$|spam(?:'?[ae])?\s+taşı|spam\s+olarak\s+(?:bildir|işaretle)|spam'?e\s+gönder|gereksiz(?:'?[ae])?\s+taşı|gereksiz\s+e-?postaya?\s+taşı|gereksiz\s+olarak\s+(?:işaretle|bildir)|istenmeyen\s+e-?postaya?\s+taşı|^(?:gereksiz|istenmeyen(?:\s+e-?posta)?)$)/i;
  const SPAM_NEG_RE = /(not\s+spam|not\s+junk|unspam|spam\s+değil|gereksiz\s+değil|junk\s+değil|istenmeyen\s+değil)/i;
  const UNDO_ACTION_RE = /^(?:undo|geri\s+al|iade\s+et|vazgeç)(?:\s|\(|$)/i;
  const MORE_ACTION_RE = /^(?:more(?:\s+(?:actions|options|commands))?|daha\s+fazla(?:\s+(?:işlem|seçenek|komut))?|diğer(?:\s+(?:işlemler|seçenekler))?|\.\.\.|…)$/i;
  const REPORT_MENU_RE = /^(?:report|report\s+message|bildir|şikayet\s+et)$/i;

  function attrLabels(el) {
    const out = [];
    try {
      for (const a of ["aria-label", "title", "data-tooltip"]) {
        const v = el.getAttribute && el.getAttribute(a);
        if (v && String(v).trim()) out.push(String(v).replace(/\s+/g, " ").trim());
      }
      const t = String(el.textContent || "").replace(/\s+/g, " ").trim();
      if (t && t.length <= 80) out.push(t);
    } catch { /* yok say */ }
    return out;
  }

  function styleVisible(el) {
    try {
      const win = el.ownerDocument && el.ownerDocument.defaultView;
      const cs = win && win.getComputedStyle ? win.getComputedStyle(el) : null;
      if (cs && (cs.display === "none" || cs.visibility === "hidden" || cs.opacity === "0")) return false;
      if (el.disabled || (el.getAttribute && el.getAttribute("aria-disabled") === "true")) return false;
      if (el.closest && el.closest('#pgtr-banner, [data-pgtr-banner]')) return false;
      return true;
    } catch { return true; }
  }

  function clickElement(el) {
    if (!el) return false;
    try { el.scrollIntoView && el.scrollIntoView({ block: "center", inline: "nearest" }); } catch { /* yok */ }
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || root;
    const o = { bubbles: true, cancelable: true, view: win };
    try { el.dispatchEvent(new win.MouseEvent("mousedown", o)); } catch { /* yok */ }
    try { el.dispatchEvent(new win.MouseEvent("mouseup", o)); } catch { /* yok */ }
    try { el.click(); return true; } catch {
      try { el.dispatchEvent(new win.MouseEvent("click", o)); return true; } catch { return false; }
    }
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async function waitFor(fn, timeoutMs, stepMs) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      let v = null;
      try { v = fn(); } catch { v = null; }
      if (v) return v;
      if (Date.now() >= deadline) return null;
      await sleep(stepMs || 80);
    }
  }

  function searchScopes(doc, scoped) {
    const scopes = [];
    try {
      const tb = doc.querySelector('[gh="mtb"]');
      const main = doc.querySelector('[role="main"]');
      if (scoped && tb) scopes.push(tb);
      if (scoped && main) scopes.push(main);
      if (doc.body) scopes.push(doc.body);
      else scopes.push(doc);
    } catch { /* yok */ }
    return scopes;
  }

  function labelMatches(el, re, rejectRe) {
    const labels = attrLabels(el);
    if (!labels.length) return null;
    if (!labels.some((l) => re.test(l))) return null;
    if (rejectRe && labels.some((l) => rejectRe.test(l))) return null;
    return labels.find((l) => re.test(l)) || labels[0];
  }

  // Toolbar/okuma bölgesindeki görünür düğme: rol=link kapsam dışı (klasör linkleri).
  function findActionButton(doc, re, scoped, rejectRe) {
    if (!doc || !doc.querySelectorAll) return null;
    const sel = 'button, [role="button"], [role="menuitem"]';
    for (const scope of searchScopes(doc, scoped)) {
      let els = [];
      try { els = Array.from(scope.querySelectorAll(sel)); } catch { continue; }
      for (const el of els.slice(0, 800)) {
        if (!styleVisible(el)) continue;
        const hit = labelMatches(el, re, rejectRe);
        if (hit) return { el, label: hit };
      }
    }
    return null;
  }

  // Açılan menüdeki (Outlook Junk / More) eşleşen öğeyi bulur.
  function findMenuItem(doc, re, rejectRe) {
    if (!doc || !doc.querySelectorAll) return null;
    const roots = [];
    try {
      for (const s of ['[role="menu"]', '[role="listbox"]', '[data-app-section="ContextMenu"]', '[class*="contextMenu" i]', '[class*="menu" i]']) {
        const el = doc.querySelector(s);
        if (el && !roots.includes(el)) roots.push(el);
      }
    } catch { /* yok */ }
    for (const mr of roots) {
      let items = [];
      try { items = Array.from(mr.querySelectorAll('button, [role="menuitem"], [role="button"], li')); } catch { continue; }
      for (const el of items.slice(0, 200)) {
        if (!styleVisible(el)) continue;
        const hit = labelMatches(el, re, rejectRe);
        if (hit) return { el, label: hit };
      }
    }
    return null;
  }

  function menuOpen(doc) {
    try {
      return !!doc.querySelector('[role="menu"], [role="listbox"], [data-app-section="ContextMenu"]');
    } catch { return false; }
  }

  // "Spam'e taşı": Gmail'de "Report spam" / "Spam olarak bildir" düğmesine tıklar.
  // Outlook Web'de "Junk" düğmesi doğrudan taşır ya da menü açarsa menüdeki
  // "Move to Junk / Report junk / Gereksiz'e taşı" öğesine tıklar.
  async function quarantineDom(doc, provider) {
    const d = doc || root.document;
    if (!d || !d.querySelectorAll) return { ok: false, error: "belge yok" };
    const prov = provider || "dom";
    // Toolbar geç çizilebilir: 1,4 sn'ye kadar düğmeyi bekle.
    let hit = await waitFor(() => findActionButton(d, SPAM_ACTION_RE, true, SPAM_NEG_RE), 1400, 90);

    // Düğme yoksa: More/Diğer menüsünden "Report spam" / "Report junk" ara (Outlook/Gmail dar görünüm).
    if (!hit) {
      const more = findActionButton(d, MORE_ACTION_RE, true, null);
      if (more) {
        try { clickElement(more.el); } catch { /* yok */ }
        const mi = await waitFor(() => findMenuItem(d, SPAM_ACTION_RE, SPAM_NEG_RE), 900, 90);
        if (mi) {
          if (!clickElement(mi.el)) return { ok: false, error: "menü öğesine tıklanamadı" };
          return { ok: true, action: String(mi.label || "spam").slice(0, 60), provider: prov, dest: "spam" };
        }
        // menüyü kapat (tekrar tıkla / Escape)
        try { clickElement(more.el); } catch { /* yok */ }
        try {
          const win = d.defaultView || root;
          d.dispatchEvent(new win.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
        } catch { /* yok */ }
      }
      // Outlook yeni arayüz: "Report / Bildir" düğmesi → menüde "Report junk / Report spam".
      if (prov === "outlook") {
        const rep = findActionButton(d, REPORT_MENU_RE, true, SPAM_NEG_RE);
        if (rep) {
          try { clickElement(rep.el); } catch { /* yok */ }
          const rmi = await waitFor(() => findMenuItem(d, SPAM_ACTION_RE, SPAM_NEG_RE), 900, 90);
          if (rmi) {
            if (!clickElement(rmi.el)) return { ok: false, error: "menü öğesine tıklanamadı" };
            return { ok: true, action: String(rmi.label || "spam").slice(0, 60), provider: prov, dest: "spam" };
          }
          try { clickElement(rep.el); } catch { /* yok */ }
        }
      }
      return { ok: false, error: "Spam/Gereksiz düğmesi bulunamadı — görünümde yoksa maili elle Spam'e taşıyın" };
    }

    const clicked = String(hit.label || "spam").slice(0, 60);
    const hadMenuBefore = menuOpen(d);
    if (!clickElement(hit.el)) return { ok: false, error: "düğmeye tıklanamadı" };

    // Gmail'de "Report spam / Spam olarak bildir" doğrudan taşır; menü beklemeden dön.
    const mayOpenMenu = prov === "outlook" || /(junk|gereksiz|istenmeyen)/i.test(clicked);
    if (!mayOpenMenu) {
      return { ok: true, action: clicked, provider: prov, dest: "spam" };
    }

    // Outlook "Junk" düğmesi menü açabilir: menü görünürse eşleşen öğeyi tıkla.
    // Menü hiç açılmadıysa düğme doğrudan taşımıştır (Outlook'un iki varyantı da desteklenir).
    const mi = await waitFor(() => {
      if (!menuOpen(d)) return null;
      return findMenuItem(d, SPAM_ACTION_RE, SPAM_NEG_RE);
    }, 650, 80);
    if (mi) {
      if (!clickElement(mi.el)) return { ok: false, error: "menü öğesine tıklanamadı" };
      return { ok: true, action: String(mi.label || clicked).slice(0, 60), provider: prov, dest: "spam" };
    }
    // Menü açıldı ama eşleşen öğe yoksa: yanlış bir şeye tıklamadık; hata bildir.
    if (!hadMenuBefore && menuOpen(d)) {
      return { ok: false, error: "Açılan menüde Spam/Gereksiz öğesi bulunamadı" };
    }
    return { ok: true, action: clicked, provider: prov, dest: "spam" };
  }

  // "Geri al": Gmail/Outlook'un işlem sonrası gösterdiği "Undo / Geri al" bildirim
  // düğmesine tıklar. Bildirim penceresi kapandıysa hata döner (elle klasörden taşı).
  async function undoDom(doc) {
    const d = doc || root.document;
    if (!d || !d.querySelectorAll) return { ok: false, error: "belge yok" };
    const hit = await waitFor(() => findActionButton(d, UNDO_ACTION_RE, false, null), 900, 90);
    if (!hit) return { ok: false, error: "Geri alma penceresi kapandı — maili Spam/Gereksiz klasöründen geri taşıyın" };
    if (!clickElement(hit.el)) return { ok: false, error: "Geri al düğmesine tıklanamadı" };
    return { ok: true };
  }

  return { detect, read, diagnose, adapters: { gmail, proton, generic },
    quarantineDom, undoDom,
    _helpers: { txt, pick, pickAll, emailFrom, isRecipientField, cleanSenderName } };
});
