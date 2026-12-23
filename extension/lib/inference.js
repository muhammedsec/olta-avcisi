// lib/inference.js — Tarayıcı içi model çıkarımı (saf JS, WASM/ağ yok)
// İçerik: TF-IDF (char_wb 3-5 + word 1-2) → LinearSVC → Platt; LightGBM ağaçları → izotonik.
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGInference = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const URGENCY = ["acil", "hemen", "son tarih", "son ödeme", "askıya", "kapatıl", "doğrula",
    "dogrula", "24 saat", "30 dakika", "bugün", "yarın", "son şans", "gecikme", "ceza", "kesinti",
    "bloke", "iptal", "urgent", "immediately", "verify", "suspend", "within 24", "son gün"];
  const MONEY = ["tl", "₺", "$", "€", "tutar", "ödeme", "odeme", "iade", "fatura", "borç", "borc",
    "transfer", "iban", "ücret", "ucret"];
  const TR_CHARS = "çğıöşüÇĞİÖŞÜ";
  const DE_CHARS = "äöüßÄÖÜ";

  // ─────────────────────────── yardımcılar ───────────────────────────
  function decodeB64(b64, dtype) {
    const bin = (typeof atob === "function")
      ? atob(b64)
      : Buffer.from(b64, "base64").toString("binary");
    const len = bin.length;
    const buf = new ArrayBuffer(len);
    const bytes = new Uint8Array(buf);
    for (let i = 0; i < len; i++) bytes[i] = bin.charCodeAt(i);
    return dtype === "int32" ? new Int32Array(buf) : new Float32Array(buf);
  }

  function sigmoid(x) { return 1 / (1 + Math.exp(-x)); }

  function isUpperChar(c) {
    return c.toUpperCase() === c && c.toLowerCase() !== c;
  }

  function numericFeatures(text) {
    const chars = Array.from(text);
    let letters = 0, upper = 0, digits = 0, tr = 0, de = 0;
    for (const c of chars) {
      if (/\p{L}/u.test(c)) { letters++; if (isUpperChar(c)) upper++; }
      if (/\p{Nd}/u.test(c)) digits++;
      if (TR_CHARS.includes(c)) tr++;
      if (DE_CHARS.includes(c)) de++;
    }
    const words = text.split(/\s+/).filter(Boolean).length;
    const low = text.toLowerCase();
    let urg = 0, mon = 0;
    for (const k of URGENCY) { let i = 0; while ((i = low.indexOf(k, i)) !== -1) { urg++; i += k.length; } }
    for (const k of MONEY) { let i = 0; while ((i = low.indexOf(k, i)) !== -1) { mon++; i += k.length; } }
    const reply = /^(re:|ynt:|fw:)/.test(low) ? 1 : 0;
    const n = Math.max(1, text.length);
    return [
      text.length, words, upper / Math.max(1, letters), (text.match(/!/g) || []).length,
      (text.match(/\?/g) || []).length, digits / n, urg, mon,
      tr / n, de / n, reply,
    ];
  }

  // sklearn _char_wb_ngrams birebir portu
  function charWbNgrams(text, minN, maxN) {
    const doc = text.replace(/\s\s+/g, " ");
    const out = [];
    for (const raw of doc.split(/\s+/)) {
      if (!raw) continue;
      const w = " " + raw + " ";
      const wLen = w.length;
      for (let n = minN; n <= maxN; n++) {
        let offset = 0;
        out.push(w.slice(0, n));            // sklearn: kelime n'den kısaysa kısa n-gram
        while (offset + n < wLen) {
          offset += 1;
          out.push(w.slice(offset, offset + n));
        }
        if (offset === 0) break;
      }
    }
    return out;
  }

  // sklearn token_pattern (?u)\b\w\w+\b yaklaşımı
  function wordTokens(text) {
    return text.match(/[\p{L}\p{N}_]{2,}/gu) || [];
  }

  // ─────────────────────────── TF-IDF ───────────────────────────
  function makeVectorizer(spec) {
    const tokens = spec.tokens;
    const map = new Map();
    for (let i = 0; i < tokens.length; i++) map.set(tokens[i], i);
    return {
      map,
      idf: decodeB64(spec.idf, "float32"),
      minN: spec.ngram[0],
      maxN: spec.ngram[1],
      n: spec.n,
    };
  }

  function tfidf(vec, text, kind, counts, touched) {
    // counts/touched: yeniden kullanılan tamponlar (310k indeks için sıfırlama maliyeti yok)
    let t = 0;
    const add = (ngram) => {
      const idx = vec.map.get(ngram);
      if (idx === undefined) return;
      if (counts[idx] === 0) touched[t++] = idx;
      counts[idx]++;
    };

    if (kind === "char") {
      const ns = charWbNgrams(text, vec.minN, vec.maxN);
      for (let i = 0; i < ns.length; i++) add(ns[i]);
    } else {
      const toks = wordTokens(text);
      for (let i = 0; i < toks.length; i++) add(toks[i]);
      for (let i = 0; i + 1 < toks.length; i++) add(toks[i] + " " + toks[i + 1]);
    }

    let norm = 0;
    for (let i = 0; i < t; i++) {
      const idx = touched[i];
      const tf = 1 + Math.log(counts[idx]);     // sublinear_tf
      const w = tf * vec.idf[idx];
      counts[idx] = w;
      norm += w * w;
    }
    norm = Math.sqrt(norm) || 1;
    for (let i = 0; i < t; i++) counts[touched[i]] /= norm;
    return t;
  }

  function dot(coef, offset, counts, touched, t) {
    let s = 0;
    for (let i = 0; i < t; i++) {
      const idx = touched[i];
      s += coef[offset + idx] * counts[idx];
    }
    return s;
  }

  // ─────────────────────────── LightGBM ───────────────────────────
  function makeTrees(meta) {
    const a = meta.arrays;
    return {
      nFeatures: meta.n_features,
      feature: decodeB64(a.feature.b64, "int32"),
      threshold: decodeB64(a.threshold.b64, "float32"),
      left: decodeB64(a.left.b64, "int32"),
      right: decodeB64(a.right.b64, "int32"),
      value: decodeB64(a.value.b64, "float32"),
      roots: decodeB64(a.roots.b64, "int32"),
      threshold01: meta.threshold,
      calib: meta.calibration ? {
        x: decodeB64(meta.calibration.x, "float32"),
        y: decodeB64(meta.calibration.y, "float32"),
      } : null,
    };
  }

  function predictTrees(m, x) {
    let raw = 0;
    for (let t = 0; t < m.roots.length; t++) {
      let i = m.roots[t];
      // koruma: bozuk modelde sonsuz döngü olmasın
      for (let guard = 0; guard < 64; guard++) {
        const f = m.feature[i];
        if (f < 0) { raw += m.value[i]; break; }
        i = x[f] <= m.threshold[i] ? m.left[i] : m.right[i];
      }
    }
    return 1 / (1 + Math.exp(-raw));
  }

  function isotonic(cal, p) {
    const xs = cal.x, ys = cal.y;
    if (p <= xs[0]) return ys[0];
    if (p >= xs[xs.length - 1]) return ys[ys.length - 1];
    let lo = 0, hi = xs.length - 1;
    while (hi - lo > 1) {
      const mid = (lo + hi) >> 1;
      if (xs[mid] <= p) lo = mid; else hi = mid;
    }
    const span = xs[hi] - xs[lo] || 1;
    return ys[lo] + (ys[hi] - ys[lo]) * ((p - xs[lo]) / span);
  }

  // ─────────────────────────── API ───────────────────────────
  function buildMail(mailMeta) {
    const char = makeVectorizer(mailMeta.char);
    const word = makeVectorizer(mailMeta.word);
    const nFeat = mailMeta.n_features;
    return {
      char, word,
      nChar: char.n, nWord: word.n,
      mean: decodeB64(mailMeta.numeric.mean, "float32"),
      scale: decodeB64(mailMeta.numeric.scale, "float32"),
      coef: decodeB64(mailMeta.svc.coef, "float32"),
      intercept: mailMeta.svc.intercept,
      plattA: mailMeta.platt.coef,
      plattB: mailMeta.platt.intercept,
      threshold: mailMeta.threshold,
      maxLen: mailMeta.max_len || 4000,
      countsC: new Float32Array(nFeat),
      touchedC: new Int32Array(Math.min(20000, nFeat)),
      countsW: new Float32Array(nFeat),
      touchedW: new Int32Array(Math.min(20000, nFeat)),
      // tfidf_linear_aux: 12 sayısal özellik kullanılmaz (katsayıları 0) → hesaplamayı atla
      useNumeric: mailMeta.kind !== "tfidf_linear_aux",
    };
  }

  function predictMail(m, text) {
    const t = String(text || "").replace(/__URL__/g, " ").slice(0, m.maxLen);
    const tl = t.toLowerCase();   // sklearn TfidfVectorizer(lowercase=True)
    const tc = tfidf(m.char, tl, "char", m.countsC, m.touchedC);
    const tw = tfidf(m.word, tl, "word", m.countsW, m.touchedW);
    let d = m.intercept;
    d += dot(m.coef, 0, m.countsC, m.touchedC, tc);
    d += dot(m.coef, m.nChar, m.countsW, m.touchedW, tw);
    if (m.useNumeric) {
      const num = numericFeatures(t);
      for (let i = 0; i < num.length; i++) {
        let z = (num[i] - m.mean[i]) / (m.scale[i] || 1);
        // OOD koruması: ALL-CAPS oranı (index 2) tek başına modeli
        // "her şey phishing" moduna sokmasın; diğer sayısal özellikler parity'de kalır.
        if (i === 2) z = Math.max(-2, Math.min(2, z));
        d += m.coef[m.nChar + m.nWord + i] * z;
      }
    }
    for (let i = 0; i < tc; i++) m.countsC[m.touchedC[i]] = 0;
    for (let i = 0; i < tw; i++) m.countsW[m.touchedW[i]] = 0;
    return 1 / (1 + Math.exp(-(m.plattA * d + m.plattB)));
  }

  // ── Dil-duyarlı metin füzyonu (3.5.11) ──
  // Birincil model (mail_linear) Türkçe ve genel phishing'te güçlü; ancak meşru İngilizce
  // iş postalarını (fatura, sipariş, ekstre, bülten) 0.82–0.99 skorlayabiliyor. İkincil
  // model (mail_aux) meşru şablonlarla eğitildiği için İngilizce iş metinlerine düşük
  // (0.14–0.39) verir. Füzyon:
  //   • Türkçe metin  : max(birincil, ikincil)  — birincil model taşır.
  //   • İngilizce/diğer: ikincil < 0.45 ise birincil yüksek skoru bastırılır (p = ikincil);
  //                       ikincil >= 0.45 ise max(birincil, ikincil) korunur.
  // Ölçüm: doğrulama kümesinde yüksek-güven phish kaybı yok (>=0.85: 106→106), >=0.7: 151→150;
  // fuzz meşru varyasyonlarda text_prob>=0.7: 119→63. Ayrıntı: docs/EVAL_RESULTS.md §10.
  const TR_GROUPS = [
    ["sifre", "şifre"], ["dogrula", "doğrula"], ["dogrulama", "doğrulama"], ["lutfen", "lütfen"],
    ["musteri", "müşteri"], ["sayin", "sayın"], ["odeme", "ödeme"], ["siparis", "sipariş"],
    ["guvenlik", "güvenlik"], ["basvuru", "başvuru"], ["iletisim", "iletişim"], ["hesap"],
    ["hesabin", "hesabın"], ["hesabiniz", "hesabınız"], ["merhaba"], ["fatura"], ["kargo"],
    ["banka"], ["kart"], ["bilgi"], ["icin", "için"], ["tikla", "tıkla"], ["baglanti", "bağlantı"],
    ["gonder", "gönder"], ["kontrol"], ["kullan"], ["yapmaniz", "yapmanız"], ["guncelle", "güncelle"],
    ["bildirim"], ["siparisin", "siparişin"], ["kargonuz"], ["musterimiz", "müşterimiz"],
  ];
  function looksTurkish(text) {
    const t = String(text || "");
    // Türkçeye özgü harfler (Almanca'daki ä/ö/ü/ß ile karışmaması için ö/ü ayrı ele alınır).
    const trSpecific = (t.match(/[çğışÇĞİŞ]/g) || []).length;
    if (trSpecific >= 2) return true;
    if ((t.match(/[öüÖÜ]/g) || []).length >= 3 && !/[äÄß]/.test(t)) return true;
    // Aksansız (ASCII) Türkçe: yaygın Türkçe kök/kelimelerden en az 3 farklı grup.
    const low = t.toLowerCase();
    let hits = 0;
    for (const g of TR_GROUPS) if (g.some((w) => low.includes(w))) hits++;
    return hits >= 3;
  }
  const AUX_VETO = 0.45;

  function fromJSON(urlMeta, mailMeta, auxMeta) {
    const url = urlMeta ? makeTrees(urlMeta) : null;
    const mail = mailMeta ? buildMail(mailMeta) : null;
    const aux = auxMeta ? buildMail(auxMeta) : null;

    return {
      urlProbability(features) {
        if (!url) throw new Error("URL modeli yüklenmedi");
        const raw = predictTrees(url, features);
        return url.calib ? isotonic(url.calib, raw) : raw;
      },
      mailProbability(text) {
        if (!mail) throw new Error("Mail modeli yüklenmedi");
        const p = predictMail(mail, text);
        if (!aux) return p;
        const q = predictMail(aux, text);
        if (looksTurkish(text)) return q > p ? q : p;
        if (q < AUX_VETO) return q;      // İngilizce/diğer: ikincil model düşükse birincili bastır
        return q > p ? q : p;
      },
      mailProbabilityBase(text) {
        if (!mail) throw new Error("Mail modeli yüklenmedi");
        return predictMail(mail, text);
      },
      mailProbabilityAux(text) {
        if (!aux) throw new Error("İkincil mail modeli yüklenmedi");
        return predictMail(aux, text);
      },

      mailDebug(text) {
        const t = String(text || "").replace(/__URL__/g, " ").slice(0, mail.maxLen);
        const tl = t.toLowerCase();
        const tc = tfidf(mail.char, tl, "char", mail.countsC, mail.touchedC);
        const tw = tfidf(mail.word, tl, "word", mail.countsW, mail.touchedW);
        let normC = 0, normW = 0;
        const firstC = [], firstW = [];
        for (let i = 0; i < tc; i++) { const idx = mail.touchedC[i]; const v = mail.countsC[idx]; normC += v*v; if (i < 5) firstC.push([idx, +v.toFixed(6), mail.char.idf ? 0 : 0]); }
        for (let i = 0; i < tw; i++) { const idx = mail.touchedW[i]; const v = mail.countsW[idx]; normW += v*v; if (i < 5) firstW.push([idx, +v.toFixed(6)]); }
        let d = mail.intercept;
        d += dot(mail.coef, 0, mail.countsC, mail.touchedC, tc);
        d += dot(mail.coef, mail.nChar, mail.countsW, mail.touchedW, tw);
        const num = numericFeatures(t);
        let dz = 0;
        for (let i = 0; i < num.length; i++) { dz += mail.coef[mail.nChar + mail.nWord + i] * ((num[i] - mail.mean[i]) / (mail.scale[i] || 1)); }
        for (let i = 0; i < tc; i++) mail.countsC[mail.touchedC[i]] = 0;
        for (let i = 0; i < tw; i++) mail.countsW[mail.touchedW[i]] = 0;
        return { tc, tw, normC: +Math.sqrt(normC).toFixed(6), normW: +Math.sqrt(normW).toFixed(6),
                 decision: +d.toFixed(6), numericPart: +dz.toFixed(6), firstC, firstW, num };
      },
      mailDecision(text) {
        // hata ayıklama için ham skor (Platt öncesi)
        const t = String(text || "").replace(/__URL__/g, " ").slice(0, mail.maxLen);
        const tl = t.toLowerCase();   // sklearn TfidfVectorizer(lowercase=True)
        const tc = tfidf(mail.char, tl, "char", mail.countsC, mail.touchedC);
        const tw = tfidf(mail.word, tl, "word", mail.countsW, mail.touchedW);
        let d = mail.intercept;
        d += dot(mail.coef, 0, mail.countsC, mail.touchedC, tc);
        d += dot(mail.coef, mail.nChar, mail.countsW, mail.touchedW, tw);
        const num = numericFeatures(t);
        for (let i = 0; i < num.length; i++) {
          d += mail.coef[mail.nChar + mail.nWord + i] * ((num[i] - mail.mean[i]) / (mail.scale[i] || 1));
        }
        for (let i = 0; i < tc; i++) mail.countsC[mail.touchedC[i]] = 0;
        for (let i = 0; i < tw; i++) mail.countsW[mail.touchedW[i]] = 0;
        return d;
      },
      meta: { url: !!url, mail: !!mail, aux: !!aux },
    };
  }

  return { fromJSON, numericFeatures, charWbNgrams, wordTokens, sigmoid, looksTurkish };
});
