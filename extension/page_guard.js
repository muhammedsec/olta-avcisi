// page_guard.js — URL Analyzer modu: sayfa DOM'unu analiz eder, sağ altta risk rozeti gösterir.
(() => {
  "use strict";
  if (!/^https?:$/.test(location.protocol)) return;
  if (/^(mail\.google\.com|mail\.proton\.me|mail\.protonmail\.com|outlook\.live\.com|outlook\.office\.com|outlook\.office365\.com)$/i.test(location.hostname)) return;

  const BADGE_ID = "olta-site-badge";
  let lastUrl = location.href;
  let analyzing = false;

  function colorOf(band) {
    return band === "danger" ? "#dc3545" : band === "suspicious" ? "#fd7e14" : "#198754";
  }
  function labelOf(band) {
    return band === "danger" ? "Yüksek risk" : band === "suspicious" ? "Şüpheli" : "Güvenli";
  }

  function removeBadge() {
    const b = document.getElementById(BADGE_ID);
    if (b) b.remove();
  }

  function render(r) {
    removeBadge();
    const wrap = document.createElement("div");
    wrap.id = BADGE_ID;
    wrap.style.cssText = "all:initial;position:fixed;right:14px;bottom:14px;z-index:2147483647;" +
      "font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;";

    const pill = document.createElement("button");
    pill.type = "button";
    pill.style.cssText = "all:unset;cursor:pointer;display:flex;align-items:center;gap:7px;" +
      "background:#0b1b2a;color:#fff;border-radius:999px;padding:7px 12px;font-size:12px;" +
      "box-shadow:0 6px 18px rgba(0,0,0,.22);border:1px solid rgba(255,255,255,.12);";
    const dot = document.createElement("span");
    dot.style.cssText = `width:9px;height:9px;border-radius:50%;background:${colorOf(r.band)};flex:0 0 auto;`;
    pill.appendChild(dot);
    const txt = document.createElement("span");
    txt.textContent = `Site riski: ${Math.round(r.score)}/100`;
    pill.appendChild(txt);
    const tag = document.createElement("span");
    tag.textContent = labelOf(r.band);
    tag.style.cssText = `font-size:10.5px;font-weight:700;color:${colorOf(r.band)};`;
    pill.appendChild(tag);

    const panel = document.createElement("div");
    panel.style.cssText = "display:none;margin-top:8px;max-width:320px;background:#fff;color:#16202a;" +
      "border:1px solid #e3e9ef;border-radius:10px;padding:9px 11px;font-size:11.5px;line-height:1.45;" +
      "box-shadow:0 8px 24px rgba(0,0,0,.16);";
    const ul = document.createElement("ul");
    ul.style.cssText = "margin:0 0 0 16px;padding:0;";
    (r.reasons || []).slice(0, 5).forEach((x) => {
      const li = document.createElement("li");
      li.textContent = x;
      ul.appendChild(li);
    });
    panel.appendChild(ul);

    pill.addEventListener("click", () => {
      panel.style.display = panel.style.display === "none" ? "block" : "none";
    });

    wrap.appendChild(pill);
    wrap.appendChild(panel);
    document.documentElement.appendChild(wrap);
  }

  async function run() {
    if (analyzing) return;
    try {
      const st = await chrome.storage.local.get("settings");
      if (!(st.settings && st.settings.urlAnalyzerEnabled)) return;
    } catch { return; }

    analyzing = true;
    try {
      const data = window.PGPage ? window.PGPage.extract(document, location) : null;
      if (!data) return;

      // 1) Hızlı sonuç: URL + DOM
      const fast = await chrome.runtime.sendMessage({ type: "ANALYZE_PAGE", data });
      if (fast && fast.ok) render(fast);

      // 2) Ham HTML karşılaştırması (fetch) — hazır olunca rozeti güncelle
      let cloak = null;
      if (window.PGCloak) {
        try { cloak = await window.PGCloak.analyze(data.url, data); } catch { cloak = null; }
      }
      if (cloak && cloak.available) {
        const full = await chrome.runtime.sendMessage({ type: "ANALYZE_PAGE", data, cloak });
        if (full && full.ok) render(full);
      }
    } catch { /* sessiz */ } finally {
      analyzing = false;
    }
  }

  run();

  // Ayar kapatılınca eski rozeti hemen kaldır (yeni navigasyon bekleme).
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local" || !changes.settings) return;
      const next = changes.settings.newValue || {};
      if (!next.urlAnalyzerEnabled) removeBadge();
    });
  } catch { /* yok */ }

  setInterval(() => {
    if (location.href !== lastUrl) {
      lastUrl = location.href;
      run();
    }
  }, 1500);
})();
