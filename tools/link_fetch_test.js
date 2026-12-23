"use strict";
const assert = require("node:assert/strict");
const zlib = require("node:zlib");
const fs = require("node:fs");
const path = require("node:path");
require("../extension/lib/attachments.js");
global.PGFetchIntel = { lookup: async () => ({ mb: { status: "hash_not_found" }, tf: { status: "no_result" } }) };
require("../extension/lib/link_fetch.js");

function crc32(buf) { let c = ~0; for (const b of buf) { c ^= b; for (let k=0;k<8;k++) c = (c>>>1) ^ (0xedb88320 & -(c&1)); } return ~c>>>0; }
function zipStored(name, data) {
  const nb=Buffer.from(name), d=Buffer.from(data), crc=crc32(d);
  const lh=Buffer.alloc(30); lh.writeUInt32LE(0x04034b50,0); lh.writeUInt16LE(20,4); lh.writeUInt16LE(0,6); lh.writeUInt16LE(0,8);
  lh.writeUInt32LE(crc,14); lh.writeUInt32LE(d.length,18); lh.writeUInt32LE(d.length,22); lh.writeUInt16LE(nb.length,26);
  const local=Buffer.concat([lh,nb,d]);
  const ch=Buffer.alloc(46); ch.writeUInt32LE(0x02014b50,0); ch.writeUInt16LE(20,4); ch.writeUInt16LE(20,6); ch.writeUInt16LE(0,8); ch.writeUInt16LE(0,10);
  ch.writeUInt32LE(crc,16); ch.writeUInt32LE(d.length,20); ch.writeUInt32LE(d.length,24); ch.writeUInt16LE(nb.length,28); ch.writeUInt32LE(0,42);
  const central=Buffer.concat([ch,nb]);
  const e=Buffer.alloc(22); e.writeUInt32LE(0x06054b50,0); e.writeUInt16LE(1,8); e.writeUInt16LE(1,10); e.writeUInt32LE(central.length,12); e.writeUInt32LE(local.length,16);
  return Buffer.concat([local,central,e]);
}

(async () => {
  assert.throws(() => PGFetchAnalyze._safeUrl("http://127.0.0.1/a"), /özel\/yerel/);
  assert.throws(() => PGFetchAnalyze._safeUrl("http://192.168.1.2/a"), /özel\/yerel/);
  assert.equal(PGFetchAnalyze._safeUrl("https://example.com/a.zip").hostname, "example.com");

  const zip = zipStored("payload.exe", Buffer.from("MZ fake"));
  const listing = await PGFetchAnalyze._zipList(new Uint8Array(zip));
  assert.equal(listing.entries.length, 1);
  assert.equal(listing.entries[0].name, "payload.exe");
  assert.equal(listing.entries[0].executable, true);
  assert.match(listing.entries[0].sha256, /^[a-f0-9]{64}$/);

  const html = PGFetchAnalyze._htmlSignals(new TextEncoder().encode(
    '<html><body><form action="https://evil.example/login"><input type="password" name="p"></form></body></html>'));
  assert.equal(html.risk, 90);
  assert.ok(html.indicators.includes("password-form"));

  const known = await PGFetchAnalyze._hash(new Uint8Array([97,98,99]));
  assert.equal(known, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  console.log("PASS link fetch: SSRF guard, ZIP entry hash/executable, HTML password form, SHA-256");
})();
