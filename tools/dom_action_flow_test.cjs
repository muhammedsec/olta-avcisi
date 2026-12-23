// dom_action_flow_test.cjs — content.js yüksek risk yönlendirmesi ve otomatik taşıma olmadığının uçtan uca testi
const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

const ROOT = path.join(__dirname, "..");
const utilSrc = fs.readFileSync(path.join(ROOT, "extension/lib/util.js"), "utf8");
const adaptersSrc = fs.readFileSync(path.join(ROOT, "extension/lib/adapters.js"), "utf8");
const contentSrc = fs.readFileSync(path.join(ROOT, "extension/content.js"), "utf8");

function makeChrome(win, result) {
  win.__msgs = [];
  return {
    runtime: {
      sendMessage: async (msg) => {
        win.__msgs.push(msg.type);
        if (msg.type === "AUTH_STATUS") return { ok: true, loggedIn: false, api: false };
        if (msg.type === "ANALYZE_MAIL") return { ok: true, result };
        return { ok: true };
      },
      onMessage: { addListener: () => {} },
    },
    storage: {
      local: { get: async () => ({ settings: { autoFetchLinkContent: false } }), set: async () => {} },
      onChanged: { addListener: () => {} },
    },
  };
}

async function runCase(name, url, html, result, expectAdvice) {
  const dom = new JSDOM(html, { url, runScripts: "outside-only", pretendToBeVisual: true });
  const win = dom.window;
  win.chrome = makeChrome(win, result);
  win.console.info = () => {};
  win.__clicked = "";
  Array.from(win.document.querySelectorAll('[role="button"], button')).forEach((b) => {
    b.addEventListener("click", () => { win.__clicked = b.id || b.getAttribute("aria-label") || "button"; });
  });
  win.eval(utilSrc);
  win.eval(adaptersSrc);
  win.eval(contentSrc);
  await new Promise((r) => setTimeout(r, 1200));
  const clicked = win.__clicked || "";
  const banner = win.document.getElementById("pgtr-banner");
  const bannerText = banner ? banner.textContent : "";
  const advice = banner ? banner.querySelector(".pgtr-advice") : null;
  const adviceText = advice ? advice.textContent : "";
  const hasMove = /SPAM'A TAŞINDI|Geri al|Karantinaya al/.test(bannerText);
  const wroteAudit = win.__msgs.some((x) => /AUDIT|MOVE|QUARANTINE/.test(x));
  const copyOk = !advice || (/kandırmak/.test(adviceText) && /Phishing \/ Kimlik avı olarak bildir/.test(adviceText) && /Spam olarak bildir/.test(adviceText));
  const pass = clicked === "" && !hasMove && !wroteAudit && !!advice === expectAdvice && copyOk;
  console.log((pass ? "PASS " : "FAIL ") + name + " | clicked=" + (clicked || "-") + " | advice=" + (advice ? "var" : "yok") +
    " | tasima=" + (hasMove ? "VAR" : "yok") + " | msgs=" + win.__msgs.join(","));
  dom.window.close();
  return pass;
}

(async () => {
  const gmail = `<body>
    <div gh="mtb"><div role="button" aria-label="Spam olarak bildir" data-tooltip="Spam olarak bildir" id="rs">!</div>
      <div role="button" aria-label="Spam değil" id="ns">!</div></div>
    <div role="main">
      <h2 class="hP">Hesabınız geçici olarak kısıtlandı</h2>
      <span class="gD" email="info@powerlife.com.tr">Akbank Güvenlik</span>
      <div class="a3s aiL" data-message-id="18c0ffee1234">Hesabınız geçici olarak kısıtlandı. Kimliğinizi doğrulamak için
        <a href="https://akbank-guvenlik-dogrulama.example/giris">buraya tıklayın</a>. Acil işlem gereklidir.</div>
    </div></body>`;
  const outlook = `<body><div role="main">
    <h1>Hesabınız geçici olarak kısıtlandı</h1>
    <div class="recip-row"><span>Kime: Siz</span> <span title="test@example.com">Siz</span></div>
    <div class="sender-row"><span title="info@powerlife.com.tr">Akbank Güvenlik</span></div>
    <div class="toolbar"><button aria-label="Junk" id="junk">Junk</button><button aria-label="Not junk" id="notjunk">Not junk</button></div>
    <div class="body">Hesabınız geçici olarak kısıtlandı. Kimliğinizi doğrulamak için acil işlem yapmanız gerekiyor. Bu ileti güvenlik biriminden gönderilmiştir.</div>
  </div></body>`;
  const res = (score, band) => ({
    band, score, reasons: ["test gerekcesi"], text_prob: 0.9895, url_score: 97.4, rule_delta: 15,
  });
  const cases = [
    ["Gmail yüksek risk (94,6) yönlendirme gösterir, tıklama yapmaz", "https://mail.google.com/mail/u/0/#inbox/18c0ffee", gmail, res(94.6, "quarantine"), true],
    ["Outlook yüksek risk (81,8) yönlendirme gösterir, tıklama yapmaz", "https://outlook.live.com/mail/0/inbox/id/18c0ffee", outlook, res(81.8, "warning"), true],
    ["Gmail eşik 80: yönlendirme açılır", "https://mail.google.com/mail/u/0/#inbox/18c0ffee", gmail, res(80, "warning"), true],
    ["Gmail eşik altı 79,9: yönlendirme yok", "https://mail.google.com/mail/u/0/#inbox/18c0ffee", gmail, res(79.9, "warning"), false],
    ["Gmail güvenli 20,4: yönlendirme yok", "https://mail.google.com/mail/u/0/#inbox/18c0ffee", gmail, res(20.4, "safe"), false],
  ];
  let pass = 0, fail = 0;
  for (const [name, url, html, result, exp] of cases) {
    let ok = false;
    try { ok = await runCase(name, url, html, result, exp); } catch (e) { console.log("FAIL " + name + " | " + e.message); }
    if (ok) pass++; else fail++;
  }
  console.log(`SONUÇ: ${pass} PASS / ${fail} FAIL`);
  process.exit(fail ? 1 : 0);
})();
