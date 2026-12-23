// adapter_test.js — Gmail / Proton / genel adaptör testleri (jsdom ile)
const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

require("../extension/lib/util.js");            // globalThis.PGUtil
const A = require("../extension/lib/adapters.js");

let pass = 0, fail = 0;
async function t(name, fn) {
  try { await fn(); console.log("  PASS " + name); pass++; }
  catch (e) { console.log("  FAIL " + name + " — " + e.message); fail++; }
}
function ok(cond, msg) { if (!cond) throw new Error(msg || "koşul sağlanmadı"); }

function load(file, url) {
  const html = fs.readFileSync(path.join(__dirname, "fixtures", file), "utf8");
  return new JSDOM(html, { url });
}

// read() hem doğrudan sonuç hem Promise döndürebilir; content.js gibi bekle.
async function main() {
  console.log("[1] Adaptör seçimi");
  await t("gmail host", () => ok(A.detect({ hostname: "mail.google.com" }).id === "gmail"));
  await t("proton host", () => ok(A.detect({ hostname: "mail.proton.me" }).id === "proton"));
  await t("protonmail host", () => ok(A.detect({ hostname: "mail.protonmail.com" }).id === "proton"));
  await t("bilinmeyen host → generic", () => ok(A.detect({ hostname: "mail.example.com" }).id === "generic"));
  await t("outlook.live.com → generic", () => ok(A.detect({ hostname: "outlook.live.com" }).id === "generic"));
  await t("outlook.office.com → generic", () => ok(A.detect({ hostname: "outlook.office.com" }).id === "generic"));

  console.log("[2] Gmail okuma");
  await t("konu/gönderen/gövde/link/mesaj id", async () => {
    const dom = load("gmail.html", "https://mail.google.com/mail/u/0/#inbox/abc");
    const result = A.read(dom.window.location, dom.window.document);
    ok(result && typeof result.then !== "function", "Gmail senkron API");
    const m = await result;
    ok(m.adapter === "gmail", "adapter " + m.adapter);
    ok(m.subject.includes("askıya alındı"), "konu: " + m.subject);
    ok(m.from.includes("guvenlik@garanti-dogrulama.xyz"), "from: " + m.from);
    ok(m.body.includes("24 saat"), "gövde");
    ok(m.links.includes("https://garanti-dogrulama.xyz/giris"), "yönlendirme çözülmedi: " + m.links);
    ok(m.links.includes("https://www.trendyol.com/siparislerim"), "düz link yok");
    ok(m.messageId === "19a2b3c4d5e6f7a8", "messageId: " + m.messageId);
    ok(m.canQuarantine === true, "karantina");
  });

  console.log("[3] Proton okuma (div gövde)");
  await t("konu/gönderen/gövde/link/url id", async () => {
    const dom = load("proton.html", "https://mail.proton.me/u/0/inbox/abc123def456");
    const result = A.read(dom.window.location, dom.window.document);
    ok(result && typeof result.then === "function", "Proton async API");
    const m = await result;
    ok(m.adapterLabel === "Proton Mail", "çözülmüş adapterLabel: " + m.adapterLabel);
    ok(m.host === "mail.proton.me", "çözülmüş host: " + m.host);
    ok(m.valid === true, "valid");
    ok(m.adapter === "proton", "adapter " + m.adapter);
    ok(m.subject.includes("IBAN"), "konu: " + m.subject);
    ok(m.from.includes("muhasebe@ornekfirma.com"), "from: " + m.from);
    ok(m.body.includes("tedarikçi"), "gövde");
    ok(m.links.includes("https://ornekfirma-odeme.xyz/iban"), "link: " + m.links);
    ok(m.messageId === "abc123def456", "messageId: " + m.messageId);
    ok(m.canQuarantine === false, "Proton'da API karantina yok");
  });

  console.log("[4] Proton okuma (iframe/srcdoc gövde)");
  await t("iframe içeriği srcdoc'tan okunur", async () => {
    const dom = load("proton_iframe.html", "https://mail.proton.me/u/0/inbox/deadbeef1234");
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.valid === true, "valid");
    ok(m.adapter === "proton", "adapter " + m.adapter);
    ok(m.subject.includes("Kargonuz"), "konu: " + m.subject);
    ok(m.body.includes("Kargonuz dağıtımda"), "gövde: " + JSON.stringify(m.body.slice(0, 80)));
    ok(m.links.includes("http://ptt-kargo-takip.top/odeme.php"), "link: " + m.links);
  });

  console.log("[5] Genel webmail yedeği");
  await t("h1 + mailto + büyük metin bloğu", async () => {
    const dom = load("generic.html", "https://mail.example.com/inbox/1");
    const result = A.read(dom.window.location, dom.window.document);
    ok(result && typeof result.then !== "function", "Genel adaptör senkron API");
    const m = await result;
    ok(m.adapter === "generic", "adapter " + m.adapter);
    ok(m.subject.includes("Toplantı"), "konu: " + m.subject);
    ok(m.from.includes("ali@ornek.com"), "from: " + m.from);
    ok(m.body.length > 50, "gövde uzunluğu " + m.body.length);
    ok(m.links.includes("https://ornek.com/notlar"), "link: " + m.links);
  });

  console.log("[6] Gelen kutusu (açık mail yok)");
  await t("valid=false → analiz edilmez", async () => {
    const dom = load("gmail_inbox.html", "https://mail.google.com/mail/u/0/#inbox");
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.valid === false, "valid: " + m.valid);
    ok(m.warnings.includes("açık mail algılanmadı"), "uyarı: " + m.warnings);
  });

  console.log("[7] Gmail thread (birden fazla mesaj)");
  await t("açık mesaj seçilir, alıntı değil", async () => {
    const dom = load("gmail_thread.html", "https://mail.google.com/mail/u/0/#inbox/abc");
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.valid === true, "valid");
    ok(m.messageId === "msg-open", "id: " + m.messageId);
    ok(m.from.includes("mail.turkishairlines.com"), "from: " + m.from);
    ok(m.body.includes("Miles&Smiles"), "gövde: " + m.body.slice(0, 40));
    ok(m.links.includes("https://www.turkishairlines.com/"), "link: " + m.links);
  });

  console.log("[8] Proton gerçek DOM (content-iframe)");
  await t("iframe gövdesi + anchor", async () => {
    const dom = load("proton_real.html", "https://mail.proton.me/u/15/inbox/abc");
    const ifr = dom.window.document.querySelector('[data-testid="content-iframe"]');
    ifr.contentDocument.body.innerHTML = '<p>Your HTB streak is in danger. Continue: <a href="https://app.hackthebox.com/streak">HTB</a></p>';
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.valid === true, "valid");
    ok(m.subject.includes("HTB"), "subject: " + m.subject);
    ok(m.from.includes("noreply@m.hackthebox.com"), "from: " + m.from);
    ok(m.body.includes("streak"), "body");
    ok(m.links.includes("https://app.hackthebox.com/streak"), "links: " + m.links);
    ok(m.messageId === "HTBMSGID123==", "id: " + m.messageId);
    ok(m.anchor && m.anchor.getAttribute("data-testid") === "message-content:body", "anchor");
  });

  console.log("[9] Dayanıklılık");
  await t("boş belge çökmez", async () => {
    const dom = new JSDOM("<body></body>", { url: "https://mail.proton.me/u/0/inbox/x" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.adapter === "proton");
    ok(m.valid === false, "boş belge analiz edilmemeli");
    ok(Array.isArray(m.warnings) && m.warnings.length > 0, "uyarı beklenir");
  });
  await t("bozuk iframe çökmez", async () => {
    const dom = new JSDOM('<body><h1 data-testid="message-header-subject">X</h1><iframe></iframe></body>',
      { url: "https://mail.proton.me/u/0/inbox/x" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(typeof m.body === "string");
    ok(m.valid === false, "boş iframe analiz edilmemeli");
  });

  console.log("[10] Outlook benzeri DOM (generic)");
  await t("ana bölge + gönderen + gövde + link", async () => {
    const html = `<body>
      <nav role="navigation">Inbox Sent Drafts</nav>
      <div role="main">
        <h1>Faturanız hazır</h1>
        <div data-testid="sender">Garanti BBVA <span>destek@garantibbva.com.tr</span></div>
        <div class="body">Sayın müşterimiz, hesabınızda olağan dışı bir hareket tespit ettik ve güvenlik nedeniyle hesabınızı geçici olarak kısıtladık. Lütfen kimliğinizi doğrulayın: <a href="https://evil.example/login">İncele</a></div>
      </div>
    </body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/x" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.adapter === "generic", "adapter: " + m.adapter);
    ok(m.subject.includes("Faturanız"), "subject: " + m.subject);
    ok(m.from.includes("destek@garantibbva.com.tr"), "from: " + m.from);
    ok(m.body.includes("olağan dışı"), "body: " + m.body.slice(0, 50));
    ok(m.links.includes("https://evil.example/login"), "link: " + m.links);
    ok(m.messageId === null, "id null");
  });

  console.log("[11] Proton ayrı ad/adres elemanları (pilot düzeltmesi)");
  await t("ad ve adres ayrı elemanda → birleştirilir", async () => {
    const html = `<body><article data-testid="message-view-0" data-message-id="PILOTMSG123==">
      <h1 data-testid="conversation-header:subject">Kargonuz yolda</h1>
      <span data-testid="recipients:sender">Trendyol Kargo</span>
      <span data-testid="message-header-sender-address">info@powerlife.com.tr</span>
      <div data-testid="message-content:body">Kargonuz dağıtıma çıktı.</div>
    </article></body>`;
    const dom = new JSDOM(html, { url: "https://mail.proton.me/u/0/inbox/pilot" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Trendyol Kargo <info@powerlife.com.tr>", "from: " + m.from);
  });
  await t("ad ayrı elemanda, gönderen linki yalnız adres → ad korunur", async () => {
    const html = `<body><article data-testid="message-view-1">
      <h1 data-testid="conversation-header:subject">Kargonuz yolda</h1>
      <a data-testid="recipients:sender" href="mailto:info@powerlife.com.tr">info@powerlife.com.tr</a>
      <span data-testid="message-header-sender-name">Trendyol Kargo</span>
      <div data-testid="message-content:body">Kargonuz dağıtıma çıktı.</div>
    </article></body>`;
    const dom = new JSDOM(html, { url: "https://mail.proton.me/u/0/inbox/pilot2" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Trendyol Kargo <info@powerlife.com.tr>", "from: " + m.from);
  });

  console.log("[12] Outlook/genel gönderen ayrıştırma (pilot düzeltmesi)");
  await t("çift parantezli isim temizlenir", async () => {
    const html = `<body><div role="main">
      <h1>Kargo bildirimi</h1>
      <div data-testid="sender">Trendyol Kargo&lt;&gt;info@powerlife.com.tr</div>
      <div class="body">Kargonuz teslim edilemedi, yeniden planlayın ve adresinizi doğrulayın: <a href="https://kargo-takip.example/onay">Takip</a>. Bu bir deneme gövdesidir, yeterince uzun metin içerir.</div>
    </div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/p1" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Trendyol Kargo <info@powerlife.com.tr>", "from: " + m.from);
    ok(!m.from.includes("<>"), "çift parantez kalmadı");
  });
  await t("adres DOM'da yoksa görünen ad korunur (from boş kalmaz)", async () => {
    const html = `<body><div role="main">
      <h1>İş teklifi</h1>
      <div data-testid="sender">Mehmet Kaya</div>
      <div class="body">Merhaba, yarınki toplantı için hazırladığım dosyaları ekte paylaşıyorum, uygun olduğunuzda dönüş yapabilirsiniz.</div>
    </div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/p2" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Mehmet Kaya", "from: " + JSON.stringify(m.from));
  });
  await t("adres title'da, ad metinde → 'Ad <adres>'", async () => {
    const html = `<body><div role="main">
      <h1>Kargo bildirimi</h1>
      <div data-testid="sender" title="Trendyol Kargo <info@powerlife.com.tr>">Trendyol Kargo</div>
      <div class="body">Kargonuz teslim edilemedi, yeniden planlayın ve adresinizi doğrulayın: <a href="https://kargo-takip.example/onay">Takip</a>. Bu bir deneme gövdesidir, yeterince uzun metin içerir.</div>
    </div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/p3" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Trendyol Kargo <info@powerlife.com.tr>", "from: " + m.from);
  });

  console.log("[13] Proton rozet temizliği + Outlook alıcı alanı dışlama (3.5.10)");
  await t("Proton 'Sıfır erişim şifrelemesi' rozeti görünen addan temizlenir", async () => {
    const html = `<body><article data-testid="message-view-0" data-message-id="PILOTMSG123==">
      <h1 data-testid="conversation-header:subject">Banka hesabı değişikliği</h1>
      <span data-testid="recipients:sender">Sıfır erişim şifrelemesi ile kaydedildi Powerlife &lt;info@powerlife.com.tr&gt;</span>
      <div data-testid="message-content:body">Merhaba, hesap bilgilerimiz aşağıdadır.</div>
    </article></body>`;
    const dom = new JSDOM(html, { url: "https://mail.proton.me/u/0/inbox/x" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Powerlife <info@powerlife.com.tr>", "from: " + m.from);
  });
  await t("Outlook 'Kime:Siz' alıcı alanı gönderen sanılmaz", async () => {
    const html = `<body><div role="main">
      <h1>Fatura hatırlatması</h1>
      <div aria-label="Kime: Siz"><span title="test@example.com">Kime:Siz</span></div>
      <div data-testid="sender">Powerlife Finans <span title="info@powerlife.com.tr">info@powerlife.com.tr</span></div>
      <div class="body">${"Sayın iş ortağımız, bu döneme ait faturanız hazırdır. Ödemenizi aşağıdaki banka hesabımıza yapabilirsiniz. ".repeat(3)}</div>
    </div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/x" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Powerlife Finans <info@powerlife.com.tr>", "from: " + m.from);
    ok(!/Kime|outlook\.com/i.test(m.from), "alıcı sızmadı: " + m.from);
  });
  await t("Outlook'ta alıcı adresi tek e-posta olsa bile from'a girmez", async () => {
    const html = `<body><div role="main">
      <h1>Ödeme talebi</h1>
      <div aria-label="Kime: Siz"><span title="test@example.com">Kime:Siz</span></div>
      <span data-testid="sender">Powerlife Muhasebe</span>
      <div class="body">${"Sayın müşterimiz, sipariş ödemeniz için banka hesabımızı kullanabilirsiniz. ".repeat(3)}</div>
    </div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/y" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Powerlife Muhasebe", "from: " + JSON.stringify(m.from));
  });

  console.log("[14] DOM Spam taşıma / Geri al + canlı Proton/Outlook düzeltmeleri (3.5.12)");
  await t("Proton canlı rozet metni tam olarak temizlenir", async () => {
    const html = `<body><article data-testid="message-view-0">
      <h1 data-testid="conversation-header:subject">Hesabınız kısıtlandı</h1>
      <span data-testid="recipients:sender">Sıfır erişim şifrelemesi ile kaydedildi Akbank Güvenlik &lt;info@powerlife.com.tr&gt;</span>
      <div data-testid="message-content:body">Merhaba, hesabınız kısıtlandı.</div>
    </article></body>`;
    const dom = new JSDOM(html, { url: "https://mail.proton.me/u/0/inbox/x" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from === "Akbank Güvenlik <info@powerlife.com.tr>", "from: " + m.from);
  });
  await t("Outlook 'Kime: Siz' sarmalayıcısı içindeki alıcı pill'i dışlanır", async () => {
    const html = `<body><div role="main">
      <h1>Siparişiniz kargoya verildi</h1>
      <div aria-label="Kime: Siz"><span title="test@example.com">Siz</span></div>
      <div data-testid="sender">Powerlife Sipariş <span title="info@powerlife.com.tr">info@powerlife.com.tr</span></div>
      <div class="body">${"Sayın müşterimiz, siparişiniz kargoya verilmiştir. Teslimat 2-3 iş günü içinde yapılacaktır. ".repeat(3)}</div>
    </div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/k" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from.includes("info@powerlife.com.tr"), "from: " + m.from);
    ok(!/Kime|outlook\.com/i.test(m.from), "alıcı sızmadı: " + m.from);
  });
  await t("Outlook 'Kime: Siz' etiketi aria-label'sız düz metin sarmalayıcıda da dışlanır", async () => {
    const html = `<body><div role="main">
      <h1>Hesabınız kısıtlandı</h1>
      <div class="recip-row"><span>Kime: Siz</span> <span title="test@example.com">Siz</span></div>
      <div class="sender-row"><span title="info@powerlife.com.tr">Akbank Güvenlik</span></div>
      <div class="body">${"Hesabınız geçici olarak kısıtlandı, kimliğinizi doğrulayın. ".repeat(4)}</div>
    </div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/k2" });
    const m = await A.read(dom.window.location, dom.window.document);
    ok(m.from.includes("info@powerlife.com.tr"), "from: " + m.from);
    ok(!/Kime|outlook\.com/i.test(m.from), "alıcı sızmadı: " + m.from);
  });
  await t("Gmail 'Report spam' düğmesine tıklar; 'Spam değil' düğmesine dokunmaz", async () => {
    const html = `<body><div gh="mtb">
      <div role="button" aria-label="Spam değil" data-tooltip="Spam değil" id="notspam">Spam değil</div>
      <div role="button" aria-label="Spam olarak bildir" data-tooltip="Spam olarak bildir" id="report">!</div>
    </div><div role="main"><p>mail</p></div></body>`;
    const dom = new JSDOM(html, { url: "https://mail.google.com/mail/u/0/#inbox/abc" });
    const d = dom.window.document;
    let clicked = "";
    d.getElementById("notspam").addEventListener("click", () => { clicked = "notspam"; });
    d.getElementById("report").addEventListener("click", () => { clicked = "report"; });
    const r = await A.quarantineDom(d, "gmail");
    ok(r.ok === true, "sonuç: " + JSON.stringify(r));
    ok(clicked === "report", "tıklanan: " + clicked);
  });
  await t("Gmail İngilizce 'Report spam' + 'Undo' ile geri al", async () => {
    const html = `<body><div gh="mtb">
      <div role="button" aria-label="Report spam" data-tooltip="Report spam" id="rs">!</div>
    </div><div role="alert"><span role="button" id="undo">Undo</span></div></body>`;
    const dom = new JSDOM(html, { url: "https://mail.google.com/mail/u/0/#inbox/abc" });
    const d = dom.window.document;
    let clicked = "";
    d.getElementById("rs").addEventListener("click", () => { clicked = "report"; });
    const r = await A.quarantineDom(d, "gmail");
    ok(r.ok === true && clicked === "report", "taşıma: " + JSON.stringify(r));
    let undone = false;
    d.getElementById("undo").addEventListener("click", () => { undone = true; });
    const u = await A.undoDom(d);
    ok(u.ok === true && undone === true, "geri al: " + JSON.stringify(u));
  });
  await t("Outlook 'Junk' düğmesi menü açarsa 'Move to Junk Email' öğesine tıklar", async () => {
    const html = `<body><div role="main">
      <button aria-label="Junk" id="junk">Junk</button>
      <div class="body">${"Sayın müşterimiz, hesabınız kısıtlandı. ".repeat(4)}</div>
    </div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/z" });
    const d = dom.window.document;
    let menuClicked = false;
    d.getElementById("junk").addEventListener("click", () => {
      const menu = d.createElement("div");
      menu.setAttribute("role", "menu");
      menu.innerHTML = '<button role="menuitem" id="mj">Move to Junk Email</button>';
      d.body.appendChild(menu);
      menu.querySelector("#mj").addEventListener("click", () => { menuClicked = true; });
    });
    const r = await A.quarantineDom(d, "outlook");
    ok(r.ok === true, "sonuç: " + JSON.stringify(r));
    ok(menuClicked === true, "menü öğesi tıklanmadı");
  });
  await t("Yalnız 'Not junk' varsa taşıma yapmaz (yanlış düğme engeli)", async () => {
    const html = `<body><div role="main"><button aria-label="Not junk">Not junk</button></div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/n" });
    let clicked = false;
    dom.window.document.querySelector("button").addEventListener("click", () => { clicked = true; });
    const r = await A.quarantineDom(dom.window.document, "outlook");
    ok(r.ok === false && clicked === false, "sonuç: " + JSON.stringify(r));
  });
  await t("Gmail Türkçe 'Spam olarak bildir' düğmesini bulur", async () => {
    const html = `<body><div gh="mtb"><div role="button" aria-label="Spam olarak bildir" data-tooltip="Spam olarak bildir" id="rs">!</div></div></body>`;
    const dom = new JSDOM(html, { url: "https://mail.google.com/mail/u/0/#inbox/t" });
    const d = dom.window.document;
    let clicked = false;
    d.getElementById("rs").addEventListener("click", () => { clicked = true; });
    const r = await A.quarantineDom(d, "gmail");
    ok(r.ok === true && clicked === true, "sonuç: " + JSON.stringify(r));
  });
  await t("Outlook 'Junk' düğmesi doğrudan taşırsa (menüsüz) başarılı sayılır", async () => {
    const html = `<body><div role="main"><button aria-label="Junk" id="j">Junk</button></div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/d" });
    const d = dom.window.document;
    let clicked = false;
    d.getElementById("j").addEventListener("click", () => { clicked = true; });
    const r = await A.quarantineDom(d, "outlook");
    ok(r.ok === true && clicked === true, "sonuç: " + JSON.stringify(r));
  });
  await t("Outlook 'More' menüsünden 'Report junk' öğesine tıklar", async () => {
    const html = `<body><div role="main"><button aria-label="More" id="more">...</button></div></body>`;
    const dom = new JSDOM(html, { url: "https://outlook.live.com/mail/0/inbox/id/m" });
    const d = dom.window.document;
    let clicked = false;
    d.getElementById("more").addEventListener("click", () => {
      const menu = d.createElement("div");
      menu.setAttribute("role", "menu");
      menu.innerHTML = '<button role="menuitem" id="rj">Report junk</button><button role="menuitem">Block sender</button>';
      d.body.appendChild(menu);
      menu.querySelector("#rj").addEventListener("click", () => { clicked = true; });
    });
    const r = await A.quarantineDom(d, "outlook");
    ok(r.ok === true && clicked === true, "sonuç: " + JSON.stringify(r));
  });
  await t("Gmail klasör linki 'Spam' düğme sanılmaz (rol=link kapsam dışı)", async () => {
    const html = `<body><div role="navigation"><a role="link" href="#spam">Spam</a></div><div role="main">mail</div></body>`;
    const dom = new JSDOM(html, { url: "https://mail.google.com/mail/u/0/#inbox/l" });
    let nav = false;
    dom.window.document.querySelector("a").addEventListener("click", () => { nav = true; });
    const r = await A.quarantineDom(dom.window.document, "gmail");
    ok(r.ok === false && nav === false, "sonuç: " + JSON.stringify(r));
  });

  console.log(`\nSONUÇ: ${pass} PASS / ${fail} FAIL`);
  process.exitCode = fail ? 1 : 0;
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
