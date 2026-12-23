// content.js — Gmail + Proton Mail: açık maili analiz eder, banner + eylemler gösterir.
(() => {
  "use strict";

  const BANNER_ID = "pgtr-banner";
  const DEBOUNCE = 200;   // F-perf: 450 → 200 (banner gecikmesi yarıya)
  const ADVICE_MIN_SCORE = 80;   // bu skor ve üzeri: otomatik işlem yok; net "sahte mail" yönlendirmesi göster
  const U = window.PGUtil;
  const A = window.PGAdapters;

  let state = { key: null, analyzing: false, mail: null, result: null, oauth: false, autoFetched: null };
  let timer = null;
  let schedFirst = 0;

  async function readMail() {
    try {
      const m = await A.read(location, document);
      if (!m || !m.valid) return null;   // açık mail yok (gelen kutusu listesi vb.)
      return m;
    } catch {
      return null;
    }
  }

  function visibleAttachmentSignals() {
    return Array.from(document.querySelectorAll('[download], [data-attachment-id], [data-tooltip*="ownload"]'))
      .slice(0, 100).map(n => [n.getAttribute("download"), n.getAttribute("data-attachment-id"), n.textContent]);
  }

  function keyOf(m) {
    return U.hashKey(JSON.stringify({ adapter: m.adapter, id: m.messageId, subject: m.subject,
      from: m.from, body: m.body || "", links: m.links || [], headers: m.headers || {},
      attachments: m.attachments || [], attachmentCount: m.attachmentCount,
      visibleAttachments: visibleAttachmentSignals() }));
  }

  function removeBanner() {
    const b = document.getElementById(BANNER_ID);
    if (b) b.remove();
  }

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function makeBanner(result, mail) {
    const band = result.band || "safe";
    const root = el("div", "pgtr-banner pgtr-" + band);
    root.id = BANNER_ID;
    root.dataset.pgtrKey = state.key || "";

    const head = el("div", "pgtr-head");
    head.style.background = U.bandColor(band);
    const title = el("div", "pgtr-title");
    title.appendChild(el("span", "pgtr-dot", "●"));
    title.appendChild(el("span", null, U.bandLabel(band)));
    title.appendChild(el("span", "pgtr-score", `${Math.round(result.score || 0)}/100`));
    head.appendChild(title);

    const actions = el("div", "pgtr-actions");
    const toggle = el("button", "pgtr-btn pgtr-ghost", "Neden?");
    actions.appendChild(toggle);
    const reBtn = el("button", "pgtr-btn pgtr-ghost", "Yeniden");
    actions.appendChild(reBtn);
    const copyBtn = el("button", "pgtr-btn pgtr-ghost", "Kopyala");
    actions.appendChild(copyBtn);
    head.appendChild(actions);
    root.appendChild(head);

    // Yüksek risk (>= 80): otomatik taşıma/silme YOK; kullanıcıya net, kısa bildirim adımları gösterilir.
    if (Number(result.score || 0) >= ADVICE_MIN_SCORE) {
      const advice = el("div", "pgtr-advice");
      const aTitle = el("div", "pgtr-advice-title");
      aTitle.appendChild(el("span", "pgtr-advice-badge", "DİKKAT"));
      aTitle.appendChild(el("span", null, "Bu mail sizi kandırmak için hazırlanmış sahte bir e-posta!"));
      advice.appendChild(aTitle);
      const aText = el("div", "pgtr-advice-text");
      aText.appendChild(document.createTextNode("Aldırış etmeyin, linke tıklamayın. Üstteki üç nokta (⋮) menüsünden veya üst çubuktan "));
      aText.appendChild(el("b", null, "“Phishing / Kimlik avı olarak bildir”"));
      aText.appendChild(document.createTextNode(" deyin. Bu seçenek yoksa "));
      aText.appendChild(el("b", null, "“Spam olarak bildir”"));
      aText.appendChild(document.createTextNode(" ya da silin."));
      advice.appendChild(aText);
      root.appendChild(advice);
    }

    const meta = el("div", "pgtr-meta");
    const tp = result.text_prob != null ? Math.round(result.text_prob * 100) : null;
    meta.textContent = [
      `${mail.adapterLabel || mail.adapter}`,
      tp != null ? `metin %${tp}` : null,
      result.url_score != null ? `link ${Math.round(result.url_score)}/100` : null,
      result.rule_delta ? `kural ${result.rule_delta > 0 ? "+" : ""}${result.rule_delta}` : null,
      result.headers && result.headers.available ? `başlık ${result.headers.summary}` : null,
      result.text_model ? `model ${result.text_model}` : null,
    ].filter(Boolean).join(" · ");
    root.appendChild(meta);

    const detail = el("div", "pgtr-detail");
    const reasons = Array.from(new Set((result.reasons || []).concat(result.url_reasons || [])));
    const list = el("ul");
    (reasons.length ? reasons : ["Belirgin risk sinyali yok."]).slice(0, 8)
      .forEach((r) => list.appendChild(el("li", null, r)));
    detail.appendChild(list);
    if ((mail.warnings || []).length) {
      detail.appendChild(el("div", "pgtr-warn", "Not: " + mail.warnings.join("; ")));
    }
    if (result.top_url) {
      const u = el("div", "pgtr-url");
      u.appendChild(el("span", null, "En riskli link: "));
      u.appendChild(el("span", "pgtr-url-val", U.truncate(result.top_url, 120)));
      detail.appendChild(u);
    }
    root.appendChild(detail);

    toggle.addEventListener("click", () => {
      const open = detail.classList.toggle("pgtr-open");
      toggle.textContent = open ? "Kapat" : "Neden?";
    });

    reBtn.addEventListener("click", () => {
      reBtn.disabled = true;
      reBtn.textContent = "Analiz…";
      analyze(true).finally(() => {
        reBtn.disabled = false;
        reBtn.textContent = "Yeniden";
      });
    });

    copyBtn.addEventListener("click", async () => {
      const report = {
        adapter: mail.adapter, host: mail.host, subject: mail.subject, from: mail.from,
        links: mail.links, score: result.score, band: result.band,
        text_prob: result.text_prob, url_score: result.url_score,
        reasons: reasons, warnings: mail.warnings,
      };
      try {
        await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
        copyBtn.textContent = "Kopyalandı ✓";
        setTimeout(() => { copyBtn.textContent = "Kopyala"; }, 1800);
      } catch {
        copyBtn.textContent = "Kopyalanamadı";
      }
    });

    return root;
  }

  function render(result, mail) {
    removeBanner();
    const banner = makeBanner(result, mail);
    const anchor = mail.anchor;
    if (anchor && anchor.parentElement) {
      anchor.parentElement.insertBefore(banner, anchor);
    } else if (document.body) {
      banner.classList.add("pgtr-fixed");
      document.body.appendChild(banner);
    }
  }

  function renderAuthRequired() {
    removeBanner();
    const bodyEl = document.querySelector("div.a3s.aiL") || document.querySelector("div.a3s");
    const root = el("div", "pgtr-banner pgtr-error");
    root.id = BANNER_ID;
    const head = el("div", "pgtr-head");
    head.style.background = "#6c757d";
    head.appendChild(el("div", "pgtr-title", "OltaAvcısı: giriş gerekli"));
    root.appendChild(head);
    root.appendChild(el("div", "pgtr-meta", "Analiz için Google veya Demo oturumu açın (eklenti simgesi → giriş)."));
    const box = el("div", "pgtr-actions");
    const btn = el("button", "pgtr-btn pgtr-ghost", "Giriş yap");
    btn.addEventListener("click", () => chrome.runtime.sendMessage({ type: "OPEN_OPTIONS" }));
    box.appendChild(btn);
    root.appendChild(box);
    if (bodyEl && bodyEl.parentElement) bodyEl.parentElement.insertBefore(root, bodyEl);
    else if (document.body) { root.classList.add("pgtr-fixed"); document.body.appendChild(root); }
  }

  function renderError(text) {
    removeBanner();
    const mail = state.mail || null;
    if (!document.body) return;
    const root = el("div", "pgtr-banner pgtr-error");
    root.id = BANNER_ID;
    const head = el("div", "pgtr-head");
    head.style.background = "#6c757d";
    head.appendChild(el("div", "pgtr-title", "OltaAvcısı: analiz motoru yüklenemedi"));
    root.appendChild(head);
    root.appendChild(el("div", "pgtr-meta", text || "Analiz motoru yüklenemedi; sayfayı yenileyip tekrar deneyin."));
    const box = el("div", "pgtr-actions");
    const retry = el("button", "pgtr-btn pgtr-ghost", "Tekrar dene");
    retry.addEventListener("click", () => analyze(true));
    box.appendChild(retry);
    root.appendChild(box);

    const anchor = mail && mail.anchor;
    if (anchor && anchor.parentElement) anchor.parentElement.insertBefore(root, anchor);
    else { root.classList.add("pgtr-fixed"); document.body.appendChild(root); }
  }

  async function refreshOauth() {
    // F-06 düzeltmesi: ölü CHECK_SERVER yerine gerçek AUTH_STATUS protokolü.
    // state.oauth = oturum açık VE Gmail API erişimi var (karantina butonu buna bağlı).
    try {
      const st = await chrome.runtime.sendMessage({ type: "AUTH_STATUS" });
      state.oauth = !!(st && st.ok && st.loggedIn && st.api);
    } catch {
      state.oauth = false;
    }
  }

  // ─────────── HIZ KATMANI (F-perf) ───────────
  // 1) WARMUP: content script inject edilir edilmez motor arka planda ısınır
  //    (kullanıcı listede gezinirken model load biter → mail açınca banner ~ms)
  // 2) İki fazlı analiz: faz-1 DOM verdict ANINDA banner'da; faz-2 Proton header'ları
  //    gelince banner sessizce güncellenir. sessionStorage cache → aynı mail tekrar
  //    açılırsa header fetch'siz anında.
  const P_HDR_CACHE = "pgtr-ph:";        // sessionStorage prefix (tab ömrü)

  function cacheHdrGet(id) {
    try {
      const v = sessionStorage.getItem(P_HDR_CACHE + id);
      if (!v) return null;
      const o = JSON.parse(v);
      if (Date.now() - o.ts > 10 * 60 * 1000) { sessionStorage.removeItem(P_HDR_CACHE + id); return null; }
      return o.headers;
    } catch { return null; }
  }
  function cacheHdrSet(id, headers) {
    try { sessionStorage.setItem(P_HDR_CACHE + id, JSON.stringify({ ts: Date.now(), headers })); } catch { /* kota */ }
  }

  const AUTO_FILE_RE = /\.(zip|rar|7z|exe|msi|js|vbs|ps1|bat|cmd|docx?|xlsx?|pptx?|pdf|lnk|iso|img)(?:$|[?#])/i;

  async function autoFetchTopLink(mail, result, key) {
    if (!result || !result.top_url || state.autoFetched === key) return;
    // Gizlilik/test anahtarı: kapalıysa dosya linki için hiç ağ isteği yapılmaz.
    try {
      const st = await chrome.storage.local.get("settings");
      if (st && st.settings && st.settings.autoFetchLinkContent === false) return;
    } catch { /* okunamazsa varsayılan açık */ }
    let url = result.top_url;
    try { url = U.unwrapRedirect(url) || url; } catch { /* ham URL */ }
    if (!/^https?:\/\//i.test(url) || !AUTO_FILE_RE.test(url)) return;
    state.autoFetched = key;
    try {
      const r = await chrome.runtime.sendMessage({ type: "FETCH_AND_ANALYZE_URL", url });
      if (!r || !r.ok || state.key !== key) return;
      const x = r.result || {};
      if (x.band === "quarantine" || Number(x.score) >= 85) {
        state.result = { ...state.result, band: "quarantine", score: Math.max(Number(state.result && state.result.score) || 0, 95),
          policy: "link i?eri?i: " + (x.policy || x.band),
          reasons: (state.result && state.result.reasons || []).concat([
            `Link i?eri?i: ${x.policy || x.band} (${x.score}/100, ${x.elapsed_ms} ms)`
          ]) };
        render(state.result, mail);
      } else {
        const hint = document.getElementById("hint");
        if (hint) {
          hint.classList.remove("hidden");
          hint.textContent = `Link i?eri?i: ${U.bandLabel(x.band)} ? ${x.score == null ? "?" : x.score}/100 ? ${x.policy || ""} ? ${x.elapsed_ms} ms`;
        }
      }
    } catch { /* otomatik fetch ba?ar?s?z; banner korunur */ }
  }

  // Yerleşik filtre sinyali: webmail'in kendi uyarı şeridi görünür metinde var mı?
  // Yalnız DOM okunur, hiçbir istek atılmaz. Eşleşen ifade kayda geçer (elle doğrulanır).
  const NATIVE_WARN = [
    "why is this message in spam", "be careful with this message",
    "similar to messages that were detected by our spam filters",
    "this message seems dangerous", "you don't often get email from",
    "this sender failed our fraud detection", "report this message as phishing",
    "bu ileti spam", "dikkatli olun", "benzer iletiler", "tehlikeli görünüyor",
    "potentially suspicious", "this email may be a phishing", "phishing attempt"
  ];
  function nativeWarningSignals() {
    try {
      const scope = document.querySelector('[role="main"]') || document.body;
      const raw = (scope && scope.innerText) || "";
      if (!raw) return null;
      const t = raw.slice(0, 60000).toLowerCase();
      for (const p of NATIVE_WARN) { if (t.indexOf(p) >= 0) return p; }
    } catch { /* okunamazsa yok */ }
    return null;
  }

  async function analyze(force) {
    if (state.analyzing) return null;
    const t0 = performance.now();
    const mail = await readMail();
    if (!mail) return null;
    const key = keyOf(mail);
    if (state.key !== key) state.autoFetched = null;
    state.analyzing = true;
    state.mail = mail;
    let hdrMs = 0;

    // Proton header hazırlığı: cache → background fetch. faz-1'i bekletmeyiz.
    let headersReady = false;
    if (mail.adapter === "proton" && mail.messageId) {
      const cached = cacheHdrGet(mail.messageId);
      if (cached) { mail.api_headers = cached; headersReady = true; }
    }

    try {
      const payload = U.buildPayload({
        subject: mail.subject, from: mail.from, body: mail.body,
        links: mail.links, headers: mail.headers || mail.api_headers || {},
        message_id: mail.messageId, adapter: mail.adapter,
        native_warning: nativeWarningSignals(),
        attachments: mail.attachments || [], attachmentCount: mail.attachmentCount || 0,
        visibleAttachments: visibleAttachmentSignals(),
      });
      const resp = await chrome.runtime.sendMessage({ type: "ANALYZE_MAIL", payload, force: !!force });
      if (!resp) return null;
      if (!resp.ok && resp.error === "auth_required") {
        renderAuthRequired();
        return null;
      }
      if (resp.ok) {
        try {
          const ms = Math.round(performance.now() - t0);
          console.info("[OltaAvcısı]", {
            adapter: mail.adapter, band: resp.result.band, ms,
            subjectLen: (mail.subject || "").length, links: (mail.links || []).length,
            headers: !!(resp.result.headers && resp.result.headers.available),
          });
        } catch { /* yok say */ }
        state.key = key;
        state.result = resp.result;
        render(resp.result, mail);
        autoFetchTopLink(mail, resp.result, key);
        const domMs = performance.now() - t0;

        // ── FAZ 2: header fetch paralelde → gelince banner'ı sessizce güncelle ──
        if (mail.adapter === "proton" && mail.messageId && !headersReady) {
          const tH = performance.now();
          try {
            const ph = await chrome.runtime.sendMessage({ type: "FETCH_PROTON_HEADERS", id: mail.messageId, idType: mail.messageIdType || "conversation" });
            hdrMs = Math.round(performance.now() - tH);
            if (ph && ph.ok && ph.headers) {
              cacheHdrSet(mail.messageId, ph.headers);
              mail.api_headers = ph.headers;
              // aynı mail hâlâ açıkken ikinci geçiş (force: cache bypass, header'lı)
              if (keyOf(mail) === key && state.result) {
                const p2 = U.buildPayload({
                  subject: mail.subject, from: mail.from, body: mail.body,
                  links: mail.links, headers: mail.api_headers,
                  message_id: mail.messageId, adapter: mail.adapter,
                  native_warning: nativeWarningSignals(),
                  // 3.5.10: faz-2 faz-1'in ek/uyarı alanlarını kaybediyordu (Proton'da attach
                  // kanıtıyla karantinaya giren mail, faz-2'de güvenli görünebiliyordu).
                  attachments: mail.attachments || [], attachmentCount: mail.attachmentCount || 0,
                  visibleAttachments: visibleAttachmentSignals(),
                });
                const r2 = await chrome.runtime.sendMessage({ type: "ANALYZE_MAIL", payload: p2, force: true });
                if (r2 && r2.ok) {
                  const r2ms = Math.round(performance.now() - t0);
                  console.info("[OltaAvcısı] faz-2 (header'lı)", { band: r2.result.band, toplam_ms: r2ms, header_ms: hdrMs });
                  state.result = r2.result;
                  render(r2.result, mail);
                }
              }
            } else if (ph && !ph.ok) {
              console.info("[OltaAvcısı] header fetch başarısız:", (ph.error || "").slice(0, 80), "| stage:", ph.stage || "-");
            }
          } catch { /* faz-2 sessiz */ }
        }
        return resp.result;
      }
      renderError(resp.error || "bilinmeyen hata");
      return null;
    } catch (e) {
      renderError(String(e).slice(0, 140));
      return null;
    } finally {
      state.analyzing = false;
    }
  }

  function schedule() {
    const now = Date.now();
    if (!schedFirst) schedFirst = now;
    // F-perf (3.5.10): sürekli DOM mutasyonu (yüklenen ekler, uzantı düğümleri) debounce'u
    // sürekli sıfırlıyor, banner 2,5 sn'lik aralık yoklamasına kadar gecikiyordu. İlk
    // mutasyondan en geç 600 ms sonra analiz tetiklenir.
    const wait = (now - schedFirst) > 600 ? 40 : DEBOUNCE;
    clearTimeout(timer);
    timer = setTimeout(async () => {
      schedFirst = 0;
      const mail = await readMail();
      if (!mail) {
        // Gelen kutusu / farklı görünüm: eski banner kalmasın
        removeBanner();
        state.key = null;
        return;
      }
      const banner = document.getElementById(BANNER_ID);
      const stale = !banner || banner.dataset.pgtrKey !== state.key || keyOf(mail) !== state.key;
      if (stale) analyze(false);
    }, wait);
  }

  const obs = new MutationObserver(schedule);
  function start() {
    if (document.body) obs.observe(document.body, { childList: true, subtree: true });
    else setTimeout(start, 400);
  }
  start();

  // F-06 ek: auth durum değişimini storage üzerinden dinle (popup login/logout anında UI güncellensin)
  if (chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && changes.auth_session) {
        refreshOauth().then(() => { if (state.mail) analyze(true); });
      }
    });
  }

  // Proton/Gmail SPA yönlendirmeleri: hash + popstate + düşük maliyetli aralık
  window.addEventListener("hashchange", schedule);
  window.addEventListener("popstate", schedule);
  window.addEventListener("focus", schedule);
  document.addEventListener("load", schedule, true);   // iframe içeriği yüklenince
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") schedule();
  });
  setInterval(async () => {
    const mail = await readMail();
    if (mail && keyOf(mail) !== state.key) analyze(false);
  }, 2500);

  chrome.runtime.onMessage.addListener((msg, _s, sendResponse) => {
    if (msg.type === "ANALYZE_CURRENT") {
      analyze(true).then((r) => sendResponse({ ok: !!r, result: r }));
      return true;
    }
    if (msg.type === "DIAGNOSE") {
      try {
        const d = A.diagnose(location, document);
        d.has_banner = !!document.getElementById(BANNER_ID);
        d.banner_key = (document.getElementById(BANNER_ID) || {}).dataset
          ? document.getElementById(BANNER_ID).dataset.pgtrKey : null;
        sendResponse({ ok: true, diag: d });
      } catch (e) {
        sendResponse({ ok: false, error: String(e).slice(0, 160) });
      }
      return false;
    }

    if (msg.type === "WHOAMI") {
      (async () => {
        const m = await readMail();
        sendResponse({
          ok: !!m,
          adapter: m ? m.adapter : null,
          adapterLabel: m ? m.adapterLabel : null,
          subjectLen: m ? (m.subject || "").length : 0,
          bodyLen: m ? (m.body || "").length : 0,
          links: m ? (m.links || []).length : 0,
          messageId: m ? m.messageId : null,
          canQuarantine: m ? m.canQuarantine : false,
          has_api_headers: !!(m && m.api_headers && Object.keys(m.api_headers).length > 3),
          warnings: m ? m.warnings : ["mail okunamadı"],
        });
      })();
      return true;
    }
    if (msg.type === "OAUTH_CHANGED") {
      refreshOauth().then(() => { if (state.mail) analyze(true); });
      return false;
    }
    return false;
  });

  // F-perf: motoru content script inject edilir edilmez ISIT — SW wake + model load
  // kullanıcı listede gezinirken biter; mail açıldığında banner ~ms içinde hazırdır.
  // 3.5.10: MV3 service worker ~30 sn boşta uyur; kullanıcı sekmede etkileşirken (tıklama,
  // tuş, odak) 15 sn'de bir WARMUP gönderilir → mail açıldığında SW soğuk uyanmaz.
  let lastWarm = 0;
  function warm() {
    const now = Date.now();
    if (now - lastWarm < 15000) return;
    lastWarm = now;
    try { chrome.runtime.sendMessage({ type: "WARMUP" }).catch(() => {}); } catch { /* yok say */ }
  }
  warm();
  for (const evName of ["pointerdown", "keydown", "focus"]) {
    document.addEventListener(evName, warm, { capture: true, passive: true });
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") warm();
  });
  refreshOauth();
  setTimeout(() => analyze(false), 400);   // 1200 → 400 (motor sıcakken erken ilk analiz)
})();
