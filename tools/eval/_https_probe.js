// _https_probe.js — URL modelinin http/https kısayolunu ölç.
"use strict";
const fs = require("fs"), path = require("path");
const EXT = path.resolve(__dirname, "../../extension");
["util", "url_features", "mail_rules", "headers", "scoring", "intel", "inference", "pipeline", "eml"]
  .forEach((m) => require(path.join(EXT, "lib", m + ".js")));
const J = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
globalThis.PGPipeline.init({
  inference: globalThis.PGInference.fromJSON(J(path.join(EXT, "models/url_trees.json")), J(path.join(EXT, "models/mail_linear.json"))),
  popular: J(path.join(EXT, "data/popular.json")),
  brandTokens: new Set(J(path.join(EXT, "data/brand_tokens.json")).tokens),
});

const urls = [
  "http://enigmail.mozdev.org",
  "https://enigmail.mozdev.org",
  "http://monkeygirl.blogspot.com/",
  "https://monkeygirl.blogspot.com/",
  "http://www.dilbert.com/comics/dilbert/daily_dilbert/html/login.html",
  "https://www.dilbert.com/comics/dilbert/daily_dilbert/html/login.html",
  "http://nl.com.com/servlet/url_login?email=a@b.com&brand=cnet",
  "https://nl.com.com/servlet/url_login?email=a@b.com&brand=cnet",
  "http://www.cnet.com/subscription/0-16335-7-8494915.html",
  "https://www.cnet.com/subscription/0-16335-7-8494915.html",
  "http://example.org/haber/2026/ocak",
  "https://example.org/haber/2026/ocak",
  "http://ziraatbank.com.tr/",
  "https://ziraatbank.com.tr/",
];
console.log("%-72s %6s %6s", "URL", "http", "https");
for (let i = 0; i < urls.length; i += 2) {
  const a = globalThis.PGPipeline.analyzeUrl(urls[i]);
  const b = globalThis.PGPipeline.analyzeUrl(urls[i + 1]);
  console.log("%-72s %6.1f %6.1f", urls[i].replace(/^https?:\/\//, "").slice(0, 70), a.score, b.score);
}
