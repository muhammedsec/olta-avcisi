// options.js — oturum, URL Analyzer, tarama ayarları, motor durumu.
const $ = (id) => document.getElementById(id);

async function getSettings() {
  const r = await chrome.runtime.sendMessage({ type: "GET_SETTINGS" });
  return (r && r.settings) || {};
}

async function saveSettings(patch) {
  const r = await chrome.runtime.sendMessage({ type: "SET_SETTINGS", settings: patch });
  return r && r.settings;
}

async function refreshAuth() {
  let a = { loggedIn: false, api: false, oauth_configured: false };
  try { a = await chrome.runtime.sendMessage({ type: "AUTH_STATUS" }); } catch { /* yok */ }
  const on = !!a.loggedIn;
  const configured = !!a.oauth_configured;
  $("auth-state").textContent = on ? "Bağlı" : (configured ? "Bağlı değil" : "Yapılandırılmadı");
  $("auth-state").style.color = on ? "#198754" : "#b42318";
  $("auth-email").textContent = a.email || "—";
  $("auth-mode").textContent = a.mode === "google" ? "Google (Chrome)"
    : (a.mode === "google-web" ? "Google (Web)" : (a.mode === "demo" ? "Demo" : "—"));
  $("login-google").classList.toggle("hidden", on);
  $("login-demo").classList.toggle("hidden", on);
  $("logout").classList.toggle("hidden", !on);
  $("auth-hint").textContent = on
    ? "Gelişmiş özellikler açık: tarama, ek analizi ve karantina Gmail API ile çalışır."
    : configured
      ? "Google ile bağlanınca tarama/ek/karantina açılır. Analiz her zaman çalışır."
      : "Chrome'da getAuthToken çalışır. Brave/Arc'da Web OAuth Client ID gerekir.";
}

async function refreshEngine() {
  let l = { ok: false };
  try { l = await chrome.runtime.sendMessage({ type: "LOCAL_STATUS" }); } catch { /* yok */ }
  if (l && l.ok) {
    $("mail-model").textContent = l.mail_model;
    $("url-model").textContent = l.url_model;
    $("load-ms").textContent = l.load_ms + " ms";
  } else {
    $("mail-model").textContent = "yükleniyor…";
  }
}

async function load() {
  const s = await getSettings();
  $("auto-scan").checked = !!s.autoScan;
  $("scan-minutes").value = s.scanMinutes || 15;
  $("scan-max").value = s.scanMax || 10;
  $("scan-query").value = s.scanQuery || "is:unread in:inbox";
  $("auto-quarantine").checked = !!s.autoQuarantine;
  $("auto-fetch-link").checked = s.autoFetchLinkContent !== false;   // default AÇIK
  $("url-enabled").checked = !!s.urlAnalyzerEnabled;
  $("tmview-live").checked = !!s.tmviewLive;
  $("test-record").checked = !!s.testRecord;
  await refreshTestCount();

  try {
    const st = await chrome.storage.local.get("web_client_id");
    $("web-client-id").value = st.web_client_id || "";
  } catch { /* yok */ }
  try {
    const st = await chrome.storage.local.get("mb_auth_key");
    $("mb-auth-key").value = st.mb_auth_key || "";
  } catch { /* yok */ }
  try {
    $("redirect-uri").textContent = chrome.identity.getRedirectURL();
  } catch { $("redirect-uri").textContent = "—"; }

  await refreshAuth();
  await refreshEngine();
}

$("save-btn").addEventListener("click", async () => {
  await saveSettings({
    autoScan: $("auto-scan").checked,
    scanMinutes: Math.max(5, Number($("scan-minutes").value) || 15),
    scanMax: Math.max(1, Math.min(50, Number($("scan-max").value) || 10)),
    scanQuery: $("scan-query").value.trim() || "is:unread in:inbox",
    autoQuarantine: $("auto-quarantine").checked,
    autoFetchLinkContent: $("auto-fetch-link").checked,
    urlAnalyzerEnabled: $("url-enabled").checked,
  });
  $("save-status").textContent = "Kaydedildi ✓";
  $("save-status").style.color = "#198754";
  setTimeout(() => { $("save-status").textContent = ""; }, 2500);
});

$("url-enabled").addEventListener("change", async () => {
  const on = $("url-enabled").checked;
  // Host izinleri manifestte zorunlu olarak verildi; ayr?ca opsiyonel izin istemiyoruz.
  if (on) { /* already granted by host_permissions */ }
  await saveSettings({ urlAnalyzerEnabled: on });
  $("url-hint").textContent = on
    ? "Açık: http(s) sayfalarda site riski rozeti görünür."
    : "Kapalı: yalnız manuel 'Bu sayfayı analiz et' çalışır.";
  $("url-hint").style.color = on ? "#198754" : "#6b7684";
});

async function refreshTestCount() {
  try {
    const st = await chrome.storage.local.get("test_records");
    const n = (st.test_records || []).length;
    $("test-count").textContent = n ? n + " kayıt" : "kayıt yok";
  } catch { $("test-count").textContent = ""; }
}

$("test-record").addEventListener("change", async () => {
  await saveSettings({ testRecord: $("test-record").checked });
});

$("test-export").addEventListener("click", async () => {
  try {
    const st = await chrome.storage.local.get("test_records");
    const arr = st.test_records || [];
    const blob = new Blob([JSON.stringify(arr, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "oltaavcisi-test-" + new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-") + ".json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  } catch { /* yok */ }
  refreshTestCount();
});

$("test-clear").addEventListener("click", async () => {
  await chrome.storage.local.set({ test_records: [] });
  await refreshTestCount();
});

$("tmview-live").addEventListener("change", async () => {
  const on = $("tmview-live").checked;
  if (on) {
    // Gizlilik: izin opsiyonel — kapalıyken tmdn.org izni hiç istenmez/verilmez.
    // https://*/* host izni zaten verildi; ayr?ca opsiyonel izin istemiyoruz.
  } else {
  }
  await saveSettings({ tmviewLive: on });
  $("tmview-hint").textContent = on
    ? "Açık: cache-miss görünen-ad adayları resmi sicile tek kelime olarak sorulur; tescil teyidi kimlik uyumsuzluğunu güçlendirir. Sonuçlar 30 gün cihazda cache'lenir."
    : "Kapalı (varsayılan): analiz %100 cihazda. 550.000 marka token'lık yerel sicil kullanılır.";
  $("tmview-hint").style.color = on ? "#198754" : "#6b7684";
});

$("save-web-client").addEventListener("click", async () => {
  const v = $("web-client-id").value.trim();
  await chrome.storage.local.set({ web_client_id: v });
  $("web-client-status").textContent = v ? "Kaydedildi ✓" : "Temizlendi";
  $("web-client-status").style.color = "#198754";
  refreshAuth();
});

$("save-mb-key").addEventListener("click", async () => {
  const v = $("mb-auth-key").value.trim();
  await chrome.storage.local.set({ mb_auth_key: v });
  $("mb-key-status").textContent = v ? "Kaydedildi ✓" : "Temizlendi";
  $("mb-key-status").style.color = "#198754";
});

$("login-google").addEventListener("click", async () => {
  $("login-google").disabled = true;
  try {
    const r = await chrome.runtime.sendMessage({ type: "LOGIN_GOOGLE" });
    if (!r || !r.ok) {
      const e = (r && r.error) || "";
      $("auth-hint").textContent = (e.includes("web_client_id_missing") || e.includes("chrome_identity_failed"))
        ? "Brave/Arc: Ayarlar → OAuth Client ID girin (code+PKCE, masaüstü tipi)."
        : "Google girişi başarısız: " + (e || "client_id tanımlı değil");
      $("auth-hint").style.color = "#b42318";
    }
  } finally {
    $("login-google").disabled = false;
    refreshAuth();
  }
});

$("login-demo").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "LOGIN_DEMO" });
  refreshAuth();
});

$("logout").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "LOGOUT" });
  refreshAuth();
});

load();
