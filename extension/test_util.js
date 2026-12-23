// test_util.js — Node ile eklenti yardımcılarının birim testi (DOM gerekmez)
const assert = require("assert");
const U = require("./lib/util.js");

let pass = 0, fail = 0;
function t(name, fn) {
  try { fn(); console.log("  PASS " + name); pass++; }
  catch (e) { console.log("  FAIL " + name + " — " + e.message); fail++; }
}

console.log("[1] Yönlendirme çözme");
t("google /url?q=", () => {
  const out = U.unwrapRedirect("https://www.google.com/url?q=https%3A%2F%2Fornek.com%2Fa&sa=D");
  assert.strictEqual(out, "https://ornek.com/a");
});
t("gmail google.com.tr /url", () => {
  const out = U.unwrapRedirect("https://mail.google.com/url?q=https://x.test/y");
  assert.strictEqual(out, "https://x.test/y");
});
t("facebook l.php?u=", () => {
  const out = U.unwrapRedirect("https://l.facebook.com/l.php?u=https%3A%2F%2Ff.test%2F");
  assert.strictEqual(out, "https://f.test/");
});
t("outlook safelinks", () => {
  const out = U.unwrapRedirect("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fo.test%2Fp");
  assert.strictEqual(out, "https://o.test/p");
});
t("düz link değişmez", () => {
  assert.strictEqual(U.unwrapRedirect("https://a.test/b"), "https://a.test/b");
});
t("bozuk link çökmez", () => {
  assert.strictEqual(U.unwrapRedirect("::::"), "::::");
});

console.log("[2] Link çıkarma");
t("tekrarları temizler + limit", () => {
  const anchors = [
    { href: "https://a.test/1" }, { href: "https://a.test/1" },
    { href: "https://www.google.com/url?q=https%3A%2F%2Fb.test%2F2" },
    { href: "mailto:x@y.z" }, { href: "https://c.test/3" }, { href: "https://d.test/4" },
  ];
  const out = U.extractLinks(anchors, "https://mail.google.com", 3);
  assert.deepStrictEqual(out, ["https://a.test/1", "https://b.test/2", "https://c.test/3"]);
});
t("metinden link", () => {
  const out = U.linksFromText("bak https://x.test/a, ve (https://y.test/b).");
  assert.deepStrictEqual(out, ["https://x.test/a", "https://y.test/b"]);
});

console.log("[3] Yardımcılar");
t("hashKey aynı girdi aynı çıktı", () => {
  assert.strictEqual(U.hashKey("abc"), U.hashKey("abc"));
  assert.notStrictEqual(U.hashKey("abc"), U.hashKey("abd"));
});
t("band eşikleri", () => {
  assert.strictEqual(U.bandFromScore(80), "quarantine");
  assert.strictEqual(U.bandFromScore(79.9), "warning");
  assert.strictEqual(U.bandFromScore(65), "warning");
  assert.strictEqual(U.bandFromScore(64.9), "safe");
  assert.strictEqual(U.bandFromScore(null), "safe");
});
t("payload kırpma", () => {
  const p = U.buildPayload({ subject: "s", from: "f", body: "x".repeat(50000), links: Array(100).fill("u") }, 4000);
  assert.strictEqual(p.body.length, 4000);
  assert.strictEqual(p.links.length, 40);
  assert.strictEqual(U.safeDomain("a@b.com"), "b.com");
});

console.log(`\nSONUÇ: ${pass} PASS / ${fail} FAIL`);
process.exit(fail ? 1 : 0);
