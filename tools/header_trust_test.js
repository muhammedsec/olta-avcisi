// node tools/header_trust_test.js — receiver evidence vs sender-supplied claims
const assert = require("node:assert/strict");
const H = require("../extension/lib/headers.js");
let passed = 0;
function test(name, fn) { fn(); passed++; console.log("PASS " + name); }

const from = "PayPal <security@paypal.com>";
const pass = "mx.google.com; spf=pass smtp.mailfrom=paypal.com; dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com";
const headers = { "authentication-results": pass, "dkim-signature": "v=1; d=paypal.com; b=not-a-real-signature" };
const list = (h) => Object.entries(h).map(([name, value]) => ({ name, value }));
const context = (h) => ({ source: "gmail-api", header_list: list(h), provenance: "gmail-api" });

test("same forged pass remains reported but untrusted without receiver context", () => {
  const r = H.analyze(headers, from);
  assert.equal(r.auth.dmarc, true);
  assert.equal(r.auth.dkim, true);
  assert.equal(r.trusted, false);
  assert.equal(r.auth.trusted, false);
  assert.equal(r.aligned, false);
  assert.equal(r.reported_aligned, true);
  assert.equal(r.verified_auth.dmarc, null);
  assert(!r.reasons.some((s) => /kimlik doğrulandı|kimliği doğrulandı/.test(s)));
});

test("receiver-qualified Gmail result is trusted, not cryptographic verification by this parser", () => {
  const r = H.analyze(headers, from, context(headers));
  assert.equal(r.auth.trusted, true);
  assert.equal(r.trusted, true);
  assert.equal(r.aligned, true);
  assert.deepEqual(r.verified_dkim_domains, ["paypal.com"]);
  assert(r.reasons.some((s) => s.includes("içerik güvenliği garantisi değildir")));
});

test("EML/DOM and source string alone never authorize receiver claims", () => {
  for (const c of [{ source: "eml", header_list: list(headers) }, { source: "dom", header_list: list(headers) },
    { source: "gmail-api" }, { provenance: "gmail-api", header_list: list(headers) }]) {
    assert.equal(H.analyze(headers, from, c).trusted, false);
  }
});

test("explicit INTERNAL receiver evidence still validates receiver and duplicates", () => {
  assert.equal(H.analyze(headers, from, { receiver_auth_verified: true }).trusted, true);
  const bad = { "authentication-results": pass.replace("mx.google.com", "evil.example") };
  assert.equal(H.analyze(bad, from, { receiver_auth_verified: true }).trusted, false);
});

test("duplicate, mixed, map/list mismatch, and malformed boundary fail closed", () => {
  for (const value of [pass, pass.replace("mx.google.com", "evil.example")]) {
    assert.equal(H.analyze(headers, from, { source: "gmail-api", header_list: [...list(headers), { name: "Authentication-Results", value }] }).trusted, false);
  }
  assert.equal(H.analyze({ ...headers, "Authentication-Results": pass }, from, context(headers)).trusted, false);
  assert.equal(H.analyze(headers, from, context({ "authentication-results": pass + "; arc=pass" })).trusted, false);
  assert.equal(H.analyze(headers, from, { source: "gmail-api", header_list: [null] }).trusted, false);
  for (const value of [pass.replace("mx.google.com", "mx.google.com.evil.example"), pass + "\r\nAuthentication-Results: mx.google.com; arc=pass",
    pass + "; dmarc=fail", pass + " (unclosed", pass + "; evil.example; arc=pass"]) {
    const bad = { "authentication-results": value };
    assert.equal(H.analyze(bad, from, context(bad)).trusted, false);
  }
});

test("normal Gmail comments work, but comment/quoted fake results do not count", () => {
  const h = { "authentication-results": "mx.google.com; spf=pass (google.com: sender is permitted (nested); arc=pass) smtp.mailfrom=paypal.com; dmarc=fail reason=\"; arc=pass\"" };
  const r = H.analyze(h, from, context(h));
  assert.equal(r.trusted, true);
  assert.equal(r.auth.arc, null);
  assert.equal(r.strong, true);
  assert.equal(r.auth.spf, true);
});

test("Received-SPF and ARC claims cannot fill trusted result gaps", () => {
  const h = { "authentication-results": "mx.google.com; dkim=pass header.d=paypal.com",
    "received-spf": "pass (untrusted sender claim)", "arc-authentication-results": "i=1; evil.example; dmarc=pass; arc=pass" };
  const r = H.analyze(h, from, context(h));
  assert.equal(r.trusted, true);
  assert.equal(r.auth.spf, null);
  assert.equal(r.auth.dmarc, null);
  assert.equal(r.auth.arc, null);
  assert.equal(r.reported_auth.spf, true);
});

test("DKIM d= is only claimed, and failing DKIM cannot establish identity", () => {
  const claimed = H.analyze({ "dkim-signature": headers["dkim-signature"] }, from);
  assert.equal(claimed.aligned, false);
  assert.deepEqual(claimed.dkim_domains, ["paypal.com"]);
  const failed = { "authentication-results": "mx.google.com; dkim=fail header.d=paypal.com; dmarc=fail", "dkim-signature": headers["dkim-signature"] };
  const r = H.analyze(failed, from, context(failed));
  assert.equal(r.aligned, false);
  assert.equal(r.strong, true);
  assert.deepEqual(r.verified_dkim_domains, []);
  const unrelated = { "authentication-results": "mx.google.com; dkim=pass header.d=evil.example; spf=pass header.d=paypal.com", "dkim-signature": headers["dkim-signature"] };
  assert.equal(H.analyze(unrelated, from, context(unrelated)).aligned, false);
});

test("SPF checks MAIL FROM, not visible From", () => {
  const h = { "authentication-results": "mx.google.com; spf=pass smtp.mailfrom=evil.example" };
  assert.equal(H.analyze(h, from, context(h)).aligned, false);
  h["authentication-results"] = "mx.google.com; spf=fail smtp.mailfrom=evil.example";
  assert(H.analyze(h, from).reasons.some((s) => s.includes("MAIL FROM") && s.includes("From alanını doğrulamaz")));
});

test("untrusted ARC pass cannot suppress strong failures; trusted receiver ARC can", () => {
  const h = { "authentication-results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail; arc=pass" };
  assert.equal(H.analyze(h, from).strong, true);
  assert.equal(H.analyze(h, from).auth.arc, true);
  assert.equal(H.analyze(h, from, context(h)).strong, false);
  h["authentication-results"] = "mx.google.com; dmarc=fail";
  h["arc-authentication-results"] = "i=1; mx.google.com; dmarc=pass; arc=pass";
  const r = H.analyze(h, from, context(h));
  assert.equal(r.auth.dmarc, false);
  assert.equal(r.auth.arc, null);
  assert.equal(r.strong, true);
  const arcOnly = { "arc-authentication-results": h["arc-authentication-results"] };
  assert.equal(H.analyze(arcOnly, from, context(arcOnly)).trusted, false);
});

test("conflicting reported results keep negative signals", () => {
  const h = { "authentication-results": [pass, "evil.example; dmarc=fail"] };
  const r = H.analyze(h, from);
  assert.equal(r.auth.dmarc, false);
  assert.equal(r.strong, true);
  assert.equal(r.trusted, false);
});

test("forged matching A-R domain cannot hide an actual signature-domain warning", () => {
  const h = { "authentication-results": "mx.google.com; spf=fail; dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com",
    "dkim-signature": "v=1; d=evil.example; b=fake" };
  const r = H.analyze(h, from);
  assert.equal(r.reported_aligned, true);
  assert.equal(r.aligned, false);
  assert.equal(r.strong, true);
  assert(r.delta >= 15);
});

test("private suffix tenants never align under no-PSL fallback; shared helper is used", () => {
  const previous = globalThis.PGMailRules;
  try {
    delete globalThis.PGMailRules;
    const h = { "authentication-results": "mx.google.com; dkim=pass header.d=attacker.github.io" };
    assert.equal(H.analyze(h, "victim@victim.github.io", context(h)).aligned, false);
    let called = false;
    globalThis.PGMailRules = { registeredDomain(d) { called = true; return d; } };
    assert.equal(H.reg("a.example.com"), "a.example.com");
    assert(called);
  } finally { globalThis.PGMailRules = previous; }
});

test("no headers means no trusted identity", () => {
  const r = H.analyze({}, from, { receiver_auth_verified: true });
  assert.equal(r.available, false);
  assert.equal(r.auth.trusted, false);
  assert.equal(r.trusted, false);
});

// Malicious attachments/content remain the parent pipeline/scorer's responsibility.
// No content-safe flag or negative risk bonus is produced even for genuine senders.
test("trusted genuine sender produces no negative risk bonus", () => {
  const r = H.analyze(headers, from, context(headers));
  assert(r.delta >= 0);
  assert.equal(r.safe, undefined);
});

test("Gmail A-R with multiple DKIM passes (ESP + sender) is trusted and aligned", () => {
  const hawkHostFrom = "Hawk Host <sales@hawkhost.com>";
  const h = {
    "authentication-results": "mx.google.com; dkim=pass header.i=@mandrillapp.com header.s=mte1; " +
      "dkim=pass header.i=@hawkhost.com header.s=mte1; " +
      "spf=pass (google.com: domain of bounce@mandrill.hawkhost.com designates 198.2.180.28 as permitted sender) smtp.mailfrom=bounce@mandrill.hawkhost.com; " +
      "dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=hawkhost.com",
    "dkim-signature": "v=1; a=rsa-sha256; d=hawkhost.com; s=mte1; b=abc",
  };
  const r = H.analyze(h, hawkHostFrom, context(h));
  assert.equal(r.trusted, true);
  assert.equal(r.auth.dkim, true);
  assert.equal(r.aligned, true);
  assert.deepEqual(r.verified_dkim_domains.sort(), ["hawkhost.com", "mandrillapp.com"]);
});

test("multiple DKIM clauses with a fail still fail closed on auth result", () => {
  const h = {
    "authentication-results": "mx.google.com; dkim=fail header.i=@mandrillapp.com; dkim=fail header.i=@hawkhost.com; " +
      "spf=pass smtp.mailfrom=bounce@mandrill.hawkhost.com; dmarc=pass header.from=hawkhost.com",
    "dkim-signature": "v=1; a=rsa-sha256; d=hawkhost.com; s=mte1; b=abc",
  };
  const r = H.analyze(h, "Hawk Host <sales@hawkhost.com>", context(h));
  assert.equal(r.auth.dkim, false);
});

console.log(`\n${passed} header trust tests passed`);
