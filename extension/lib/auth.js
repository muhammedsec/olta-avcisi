// lib/auth.js — Oturum: Chrome getAuthToken + Brave/Arc için launchWebAuthFlow (code + PKCE + state)
// F-03 düzeltmesi: implicit flow KALDIRILDI. Authorization-code + PKCE (S256) + tek-kullanımlık
// state doğrulaması + refresh-token ile yenileme. Token'lar chrome.storage.session'da tutulur
// (tarayıcı kapanınca silinir); yenilenemiyorsa tekrar login gerekir.
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGAuth = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const KEY = "auth_session";
  const WEB_KEY = "web_client_id";
  const STATE_KEY = "oauth_state";      // tek-kullanımlık, session storage
  const SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.modify",
  ];

  async function read() {
    const st = await chrome.storage.local.get(KEY);
    return st[KEY] || null;
  }

  async function write(s) {
    await chrome.storage.local.set({ [KEY]: s });
    return s;
  }

  async function getWebClientId() {
    const st = await chrome.storage.local.get(WEB_KEY);
    return (st[WEB_KEY] || "").trim();
  }

  async function setWebClientId(id) {
    await chrome.storage.local.set({ [WEB_KEY]: String(id || "").trim() });
    return { ok: true };
  }

  async function status() {
    const s = await read();
    if (!s) return { loggedIn: false };
    // google-web token'ları session storage'da; expire olmuşsa API kapalı sayılır (refresh dener)
    let tokenOk = true;
    if (s.mode === "google-web") {
      try {
        const sess = await chrome.storage.session.get(["pg_oauth_tokens"]);
        const t = (sess.pg_oauth_tokens || {}).access_token;
        tokenOk = !!t;
      } catch { tokenOk = true; }
    }
    return {
      loggedIn: true,
      mode: s.mode,
      api: s.mode !== "local" ? tokenOk : false,
      email: s.email || "",
      since: s.since || 0,
      token_present: s.mode === "demo" || s.mode === "local" ? true
        : s.mode === "google-web" ? tokenOk : !!s.has_token,
      web_client: !!(await getWebClientId()),
    };
  }

  function getAuthToken(interactive) {
    return new Promise((resolve, reject) => {
      if (!chrome.identity || !chrome.identity.getAuthToken) {
        reject(new Error("chrome.identity yok"));
        return;
      }
      chrome.identity.getAuthToken({ interactive: !!interactive }, (token) => {
        const err = chrome.runtime.lastError;
        if (err || !token) reject(new Error((err && err.message) || "token alınamadı"));
        else resolve(token);
      });
    });
  }

  async function profileEmail(token) {
    try {
      const res = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/profile", {
        headers: { Authorization: "Bearer " + token },
      });
      if (!res.ok) return "";
      const j = await res.json();
      return j.emailAddress || "";
    } catch { return ""; }
  }

  // ────────────── F-03: code + PKCE (S256) + state ──────────────
  function b64url(buf) {
    const bytes = new Uint8Array(buf);
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function randomToken(len) {
    const buf = new Uint8Array(len);
    crypto.getRandomValues(buf);
    return b64url(buf);
  }

  async function sha256b64url(text) {
    const data = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest("SHA-256", data);
    return b64url(digest);
  }

  async function sessionTokens() {
    const st = await chrome.storage.session.get(["pg_oauth_tokens"]);
    return st.pg_oauth_tokens || null;
  }

  async function setSessionTokens(obj) {
    await chrome.storage.session.set({ pg_oauth_tokens: obj });
  }

  async function clearSessionTokens() {
    await chrome.storage.session.remove("pg_oauth_tokens");
  }

  // Google token endpoint: public client (PKCE) + varsa client_secret
  async function tokenEndpointPost(params) {
    const res = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(params).toString(),
    });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(j.error || "token_exchange_failed");
      err.detail = (j.error_description || "").slice(0, 120);
      throw err;
    }
    return j;
  }

  async function loginGoogleWeb(interactive) {
    const cid = await getWebClientId();
    if (!cid) throw new Error("web_client_id_missing");
    const redirect = chrome.identity.getRedirectURL();

    const state = randomToken(16);
    const verifier = randomToken(32);           // 43+ karakter base64url
    const challenge = await sha256b64url(verifier);
    await chrome.storage.session.set({
      [STATE_KEY]: { state, verifier, created: Date.now() },
    });

    const params = new URLSearchParams({
      client_id: cid,
      redirect_uri: redirect,
      response_type: "code",
      scope: SCOPES.join(" "),
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
      access_type: "offline",
      prompt: interactive ? "consent" : "none",
    });
    const url = "https://accounts.google.com/o/oauth2/v2/auth?" + params.toString();
    const resp = await chrome.identity.launchWebAuthFlow({ url, interactive: !!interactive });
    if (!resp) throw new Error("auth_cancelled");

    // Redirect: https://<id>.chromiumapp.org/?code=..&state=.. (code akışı query'de gelir)
    const u = new URL(resp);
    const q = u.searchParams;
    const returnedState = q.get("state") || "";
    const stored = (await chrome.storage.session.get([STATE_KEY]))[STATE_KEY] || {};
    // Tek kullanımlık state: okumazdan tüket
    await chrome.storage.session.remove(STATE_KEY);
    if (!stored.state || returnedState !== stored.state) {
      throw new Error("oauth_state_mismatch");   // login-CSRF koruması
    }
    const code = q.get("code");
    if (!code) throw new Error(q.get("error") || "no_code");

    const ex = await tokenEndpointPost({
      code,
      client_id: cid,
      redirect_uri: redirect,
      grant_type: "authorization_code",
      code_verifier: stored.verifier,
    });
    await setSessionTokens({
      access_token: ex.access_token,
      refresh_token: ex.refresh_token || null,
      expires_at: Date.now() + Math.max(60, (ex.expires_in || 3600) - 60) * 1000,
      issued: Date.now(),
    });
    const email = await profileEmail(ex.access_token);
    return write({ mode: "google-web", email, since: Date.now(), has_token: true });
  }

  async function googleWebToken(interactive) {
    const sess = await sessionTokens();
    const cid = await getWebClientId();
    if (!cid) throw new Error("web_client_id_missing");
    if (sess && sess.access_token && sess.expires_at && Date.now() < sess.expires_at) {
      return sess.access_token;
    }
    if (!sess || !sess.refresh_token) {
      // refresh yok → sessiz login; interactive değilse başarısız
      const s2 = await loginGoogleWeb(!!interactive).catch(() => null);
      const n = await sessionTokens();
      if (n && n.access_token) return n.access_token;
      if (s2) throw new Error("token_expired");
      throw new Error("token_expired");
    }
    const ex = await tokenEndpointPost({
      refresh_token: sess.refresh_token,
      client_id: cid,
      grant_type: "refresh_token",
    });
    const next = { ...sess, access_token: ex.access_token,
      expires_at: Date.now() + Math.max(60, (ex.expires_in || 3600) - 60) * 1000 };
    await setSessionTokens(next);
    return next.access_token;
  }

  async function loginGoogle() {
    // 1) Chrome yerel akışı (Brave'de yok → düş)
    try {
      const token = await getAuthToken(true);
      const email = await profileEmail(token);
      return write({ mode: "google", email, since: Date.now(), has_token: true });
    } catch (e) {
      // 2) Brave/Arc: code+PKCE launchWebAuthFlow
      const cid = await getWebClientId();
      if (cid) return loginGoogleWeb(true);
      const err = new Error("chrome_identity_failed");
      err.detail = String(e.message || e);
      err.hint = "Brave/Arc kullanıyorsanız Ayarlar → Web OAuth Client ID girin (code+PKCE).";
      throw err;
    }
  }

  async function loginDemo() {
    await clearSessionTokens();
    return write({ mode: "demo", email: "demo@oltaavcisi.local", since: Date.now(), has_token: false });
  }

  async function loginLocal() {
    await clearSessionTokens();
    return write({ mode: "local", email: "", since: Date.now(), has_token: false });
  }

  async function token(interactive) {
    const s = await read();
    if (!s) throw new Error("auth_required");
    if (s.mode === "demo") return "demo-token";
    if (s.mode === "local") throw new Error("local_mode_no_api");
    if (s.mode === "google-web") return googleWebToken(!!interactive);
    return getAuthToken(!!interactive);
  }

  async function logout() {
    const s = await read();
    try {
      if (s && s.mode === "google") {
        const t = await getAuthToken(false).catch(() => null);
        if (t) await new Promise((r) => chrome.identity.removeCachedAuthToken({ token: t }, r));
      }
      if (s && s.mode === "google-web") {
        const sess = await sessionTokens();
        if (sess && sess.access_token) {
          try {
            await fetch("https://oauth2.googleapis.com/revoke?token=" +
              encodeURIComponent(sess.access_token), { method: "POST" });
          } catch { /* yok say */ }
        }
        await clearSessionTokens();
      }
    } catch { /* yok say */ }
    await chrome.storage.local.remove(KEY);
    return { loggedIn: false };
  }

  async function cacheTokenRemoved(t) {
    if (t && t !== "demo-token") {
      try { await new Promise((r) => chrome.identity.removeCachedAuthToken({ token: t }, r)); } catch { /* yok say */ }
    }
  }

  return {
    status, loginGoogle, loginDemo, loginLocal, logout, token, cacheTokenRemoved,
    getWebClientId, setWebClientId, _read: read,
  };
});
