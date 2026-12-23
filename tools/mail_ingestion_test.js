"use strict";
// In-memory fixtures only: no network, mailbox writes, or attachment execution.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const eml = require("../extension/lib/eml.js");
const gmailSource = fs.readFileSync(path.join(__dirname, "../extension/lib/gmail.js"), "utf8");
const b64 = (s) => Buffer.from(s).toString("base64");
const url64 = (s) => Buffer.from(s).toString("base64url");
const h = (name, value) => ({ name, value });
const text = (mimeType, value) => ({ mimeType, body: { data: url64(value) } });
const attachment = (filename, attachmentId, size = 3) => ({ filename, mimeType: "application/octet-stream", body: { attachmentId, size } });
const message = (parts) => ({ id: "m/1", threadId: "t", payload: { mimeType: "multipart/mixed", headers: [h("Subject", "Türkçe ✓")], parts } });

function gmailMock(handler, immediateTimeout = false) {
  const calls = [], tokens = [], removed = [];
  const context = {
    module: { exports: {} }, TextDecoder, TextEncoder, AbortController, URLSearchParams, atob, btoa,
    setTimeout: immediateTimeout ? (fn) => { queueMicrotask(fn); return 1; } : setTimeout,
    clearTimeout: immediateTimeout ? () => {} : clearTimeout,
    PGAuth: { token: async (interactive) => { tokens.push(interactive); return "token"; },
      cacheTokenRemoved: async (token) => removed.push(token), status: async () => ({ loggedIn: true, mode: "google" }) },
    fetch: async (url, opts) => {
      assert.ok(url.startsWith("https://gmail.googleapis.com/gmail/v1/users/me/"));
      assert.equal(opts.method, undefined, "ingestion performs GET only");
      assert.equal(opts.redirect, "error");
      calls.push({ url, opts });
      return handler(url, opts, calls.length);
    },
  };
  vm.runInNewContext(gmailSource, context);
  return { api: context.module.exports, calls, tokens, removed };
}
const response = (data, status = 200) => new Response(JSON.stringify(data), { status });
const errorCodes = (mail) => mail.attachment_input_errors.map((e) => e.code);

async function gmailTests() {
  const mock = gmailMock((url) => {
    if (url.endsWith("/regular")) return response({ data: url64(Buffer.from([0, 255, 128])), size: 3 });
    throw new Error("unexpected download");
  });
  const msg = message([{ mimeType: "multipart/related", parts: [{ mimeType: "multipart/alternative", parts: [
    text("text/plain", "Merhaba dünya ✓"), text("text/html", '<a href="https://hidden.example/?a=1&amp;b=2">Giriş</a>'),
  ] }] }, attachment("report.bin", "regular"), {
    mimeType: "image/png", headers: [h("Content-Disposition", "inline"), h("Content-ID", "<logo>")],
    body: { data: url64(Buffer.from([251, 255, 0])), size: 3 },
  }, { ...text("text/plain", "SECRET ATTACHMENT https://not-body.example"), filename: "notes.txt" }]);
  const sync = mock.api.toMail(msg);
  assert.equal(sync.attachment_input_status, "partial");
  assert.ok(errorCodes(sync).includes("not_downloaded"));
  assert.equal(mock.calls.length, 0);
  const mail = await mock.api.prepareMail(msg);
  assert.equal(mail.subject, "Türkçe ✓");
  assert.equal(mail.body, "Merhaba dünya ✓");
  assert.ok(mail.links.includes("https://hidden.example/?a=1&b=2"));
  assert.equal(mail.attachments.length, 3);
  assert.equal(mail.attachment_input_status, "complete");
  assert.equal(mail.attachments[0].data, "AP+A");
  assert.equal(mail.attachments[1].data, "+/8A");
  assert.equal(mail.attachments[1].inline, true);
  assert.equal(mail.attachments[1].content_id, "logo");
  assert.equal(mail.source, "gmail-api");
  assert.equal(mail.header_list.length, 1);
  assert.equal(mail.links.some((u) => u.includes("not-body")), false);
  assert.ok(mock.calls[0].url.endsWith("/messages/m%2F1/attachments/regular"));
  assert.equal(JSON.stringify(msg).includes('"status"'), false, "source message stays unchanged");

  const failures = gmailMock((url) => {
    if (url.endsWith("/missing")) return response({ error: { message: "not found" } }, 404);
    if (url.endsWith("/oversize")) return response({ data: url64("12345"), size: 5 });
    if (url.endsWith("/bad")) return response({ data: "%%%" });
    if (url.endsWith("/empty-result")) return response({ size: 2 });
    throw new Error("declared large attachment should not download");
  });
  const partial = await failures.api.prepareMail(message([
    attachment("missing.bin", "missing", 2), attachment("oversize.bin", "oversize", 2),
    attachment("bad.bin", "bad", 2), attachment("no-data.bin", "empty-result", 2),
    attachment("large.bin", "do-not-download", 17 * 1024 * 1024),
    { filename: "absent.bin", mimeType: "application/octet-stream", body: {} },
  ]), { maxAttachmentBytes: 4 });
  assert.equal(partial.attachment_input_status, "partial");
  assert.equal(partial.attachments.length, 6);
  assert.ok(errorCodes(partial).includes("download_failed"));
  assert.ok(errorCodes(partial).includes("invalid_base64"));
  assert.ok(errorCodes(partial).includes("missing_data"));
  assert.equal(partial.attachments.every((a) => !Object.hasOwn(a, "data")), true);
  assert.equal(failures.calls.length, 4);

  const never = gmailMock(() => { throw new Error("no fetch expected"); });
  const inline = (n = 3) => ({ filename: "inline.bin", mimeType: "application/octet-stream", body: { data: url64("x".repeat(n)), size: n } });
  const total = await never.api.prepareMail(message([inline(), inline()]), { totalBytes: 4 });
  assert.equal(total.attachments[0].status, "complete");
  assert.equal(total.attachments[1].status, "size_limit");
  const count = await never.api.prepareMail(message(Array.from({ length: 32 }, () => inline(1))));
  assert.equal(count.attachments.length, 32);
  assert.equal(count.attachments.filter((a) => a.status === "complete").length, 30);
  assert.equal(count.attachments[31].status, "count_limit");
  let deep = text("text/plain", "unreachable");
  for (let i = 0; i < 20; i++) deep = { mimeType: "multipart/mixed", parts: [deep] };
  assert.ok(errorCodes(never.api.toMail({ payload: deep })).includes("mime_depth_limit"));
  assert.ok(errorCodes(never.api.toMail(message(Array.from({ length: 1001 }, () => text("text/plain", "x"))))).includes("mime_part_limit"));
  assert.equal(never.api.toMail(message([{ ...text("text/plain", "ignored"), body: { data: "AB==" } }])).body_input_status, "partial");
  assert.equal(never.api.toMail({ payload: text("text/html", '<a href=https://html.example/path>go</a>') }).links[0], "https://html.example/path");
  assert.equal(never.api.toMail({ payload: text("text/plain", "") }).attachment_input_status, "complete");
  assert.equal(never.api.toMail({ snippet: "legacy snippet" }).body, "legacy snippet");
  assert.equal(never.api.toMail({ ...message([inline()]), snippet: "attachment filename must not become body" }).body, "");
  assert.equal(never.api.toMail(message([inline(1)])).attachments[0].data, "eA==");

  const remoteBody = gmailMock(() => response({ data: url64("Uzaktaki gövde"), size: 16 }));
  const bodyMail = await remoteBody.api.prepareMail({ id: "body", payload: { mimeType: "text/plain", body: { attachmentId: "body-id", size: 16 } } });
  assert.equal(bodyMail.body, "Uzaktaki gövde");
  assert.equal(bodyMail.body_input_status, "complete");

  const unauthorized = gmailMock(() => response({ error: { message: "unauthorized" } }, 401));
  const authMail = await unauthorized.api.prepareMail(message([attachment("auth.bin", "auth")]));
  assert.equal(authMail.attachments[0].status, "download_failed");
  assert.deepEqual(unauthorized.tokens, [false, false]);
  assert.equal(unauthorized.removed.length, 1);
  const timeout = gmailMock(() => new Promise(() => {}), true);
  const timed = await timeout.api.prepareMail(message([attachment("timeout.bin", "timeout")]));
  assert.equal(timed.attachments[0].error_detail, "gmail_timeout");
  assert.equal(timeout.calls[0].opts.signal.aborted, true);
  const tooLarge = gmailMock(() => new Response("unused", { headers: { "Content-Length": String(49 * 1024 * 1024) } }));
  const oversizedResponse = await tooLarge.api.prepareMail(message([attachment("large-response.bin", "large-response")]));
  assert.equal(oversizedResponse.attachments[0].error_detail, "gmail_response_too_large");
  assert.equal(tooLarge.calls[0].opts.signal.aborted, true);

  for (const demo of never.api.demoMessages()) assert.ok(never.api.toMail(demo).body);
}

function multipart(headers, boundary, children) {
  return headers + `\r\nContent-Type: multipart/mixed; boundary="${boundary}"\r\n\r\n` +
    `ignored preamble\r\n--${boundary}\r\n` + children.join(`\r\n--${boundary}\r\n`) + `\r\n--${boundary}--\r\nignored epilogue`;
}
function emlTests() {
  const plain = "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64("Merhaba dünya ✓");
  const html = 'Content-Type: text/html; charset=UTF-8\r\n\r\n<a href=https://hidden.example/?x=1&amp;y=2>giriş</a>';
  const image = 'Content-Type: image/png\r\nContent-Disposition: inline\r\nContent-ID: <logo>\r\nContent-Transfer-Encoding: base64\r\n\r\n+/8A';
  const file = "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*0*=UTF-8''%C3%B6deme%20; filename*1*=%E2%9C%93.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nAP+A";
  const note = 'Content-Type: text/plain\r\nContent-Disposition: attachment; filename="=?UTF-8?B?' + b64("notlar ✓.txt") + '?="\r\n\r\nSECRET ATTACHMENT';
  const raw = multipart('From: =?UTF-8?Q?G=C3=B6nderen?= <sender@example.com>\r\nSubject: =?UTF-8?B?' + b64("Ödeme") + '?=\r\n =?UTF-8?Q?_=E2=9C=93?=\r\nAuthentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass\r\nAuthentication-Results: receiver.example; spf=fail', "outer", [
    multipart("", "middle", [multipart("", "inner", [plain, html]).replace(/^\r\n/, "")]).replace(/^\r\n/, ""), image, file, note,
  ]);
  const mail = eml.parse(raw);
  assert.equal(mail.subject, "Ödeme ✓");
  assert.ok(mail.from.startsWith("Gönderen"));
  assert.equal(mail.body, "Merhaba dünya ✓");
  assert.ok(mail.links.includes("https://hidden.example/?x=1&y=2"));
  assert.equal(mail.attachments.length, 3);
  assert.equal(mail.attachments[0].inline, true);
  assert.equal(mail.attachments[0].data, "+/8A");
  assert.equal(mail.attachments[1].filename, "ödeme ✓.bin");
  assert.equal(mail.attachments[2].filename, "notlar ✓.txt");
  assert.equal(mail.attachment_input_status, "complete");
  assert.equal(mail.raw_headers.filter((h) => h.name.toLowerCase() === "authentication-results").length, 2);
  assert.ok(mail.headers["authentication-results"].includes("\n"));
  assert.equal(mail.auth_claims.spf, true);
  assert.equal(mail.auth.spf, false);
  assert.equal(mail.auth.validated, false);
  assert.equal(mail.header_provenance.authentication_validated, false);
  assert.equal(mail.source, "eml");
  assert.ok(mail.raw_header_block.includes("\r\nAuthentication-Results:"));

  for (const data of ["%%%", "AB==", "A", "AA=A", "AA==junk"]) {
    const bad = eml.parse('Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n' + data);
    assert.equal(bad.attachments[0].status, "invalid_base64", data);
    assert.equal(Object.hasOwn(bad.attachments[0], "data"), false);
    assert.equal(bad.attachment_input_status, "partial");
  }
  const badBody = eml.parse("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n%%%" );
  assert.equal(badBody.body_input_status, "partial");
  const small = eml.parse(raw, { maxAttachmentBytes: 2 });
  assert.equal(small.attachments[0].status, "size_limit");
  const capped = eml.parse(raw, { maxAttachments: 1 });
  assert.equal(capped.attachments[2].status, "count_limit");
  const total = eml.parse(raw, { totalBytes: 4 });
  assert.equal(total.attachments[0].status, "complete");
  assert.equal(total.attachments[1].status, "size_limit");
  const latin = eml.parse("Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=E9");
  assert.equal(latin.body, "Café");
  const utf8 = eml.parse("Subject: Doğrudan UTF-8\r\n\r\nTürkçe gövde");
  assert.equal(utf8.subject, "Doğrudan UTF-8");
  assert.equal(utf8.body, "Türkçe gövde");
  const binary = eml.parse("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n\u0000\u00ff\r\n\u0080");
  assert.equal(binary.attachments[0].data, Buffer.from([0, 255, 13, 10, 128]).toString("base64"));
  const trailing = eml.parse(multipart("", "spaces", ["Content-Type: text/plain\r\n\r\n  keep trailing  "]).replace(/^\r\n/, ""));
  assert.ok(trailing.body.includes("keep trailing"));
  const boundary = eml.parse(multipart("", "exact", ["Content-Type: text/plain\r\n\r\nkeep --exact embedded\r\n--exact-nope\r\nend"]).replace(/^\r\n/, ""));
  assert.ok(boundary.body.includes("--exact-nope"));
  let deep = plain;
  for (let i = 0; i < 20; i++) deep = multipart("", "d" + i, [deep]).replace(/^\r\n/, "");
  assert.ok(errorCodes(eml.parse(deep)).includes("mime_depth_limit"));
}

(async () => {
  await gmailTests();
  emlTests();
  console.log("mail_ingestion_test: Gmail + EML fixtures passed (mocked, read-only, in memory)");
})().catch((error) => { console.error(error); process.exitCode = 1; });
