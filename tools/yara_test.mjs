import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { resolve, dirname, join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { createYaraEngine, validateManifest } from '../extension/lib/yara_engine.mjs';
import { checkManifest, splitRules } from './update_yara.mjs';
import initWasm, { Compiler } from '../extension/vendor/yara-x/yara_x_js.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const EXT = resolve(ROOT, 'extension');
const loadAsset = path => readFile(resolve(EXT, path));
const encode = text => new TextEncoder().encode(text);
const manifest = JSON.parse(await loadAsset('data/yara_manifest.json'));
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const flags = process.argv.slice(2);
const browser = flags.includes('--browser');
const artifactPaths = [];
for (let i = 0; i < flags.length; i++) {
  if (flags[i] === '--artifact') {
    if (!flags[i + 1]) throw Error('--artifact requires a path');
    artifactPaths.push(resolve(flags[++i]));
  } else if (flags[i] !== '--browser') throw Error('Usage: node tools/yara_test.mjs [--browser] [--artifact path]');
}

// Inert text contains search tokens only, never an executable specimen.
const positives = [
  ['Olta_Script_Encoded_Persistence', 'fromCharCode ExpandEnvironmentStrings CopyFile CreateTextFile /xml .Run('],
  ['Olta_Script_Download_Execute', 'MSXML2.XMLHTTP ADODB.Stream SaveToFile WScript.Shell .Run('],
  ['Olta_Office_External_Template', '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" TargetMode="External" Target="https://example.invalid/template.dotx"/></Relationships>'],
  ['Olta_Office_DDE_Command', '<w:instrText> DDEAUTO cmd.exe </w:instrText>'],
  ['Olta_VBA_Autoexec_Download', 'AutoOpen URLDownloadToFile WScript.Shell'],
  ['Olta_PDF_Script_Launch', '%PDF-1.7 /OpenAction /JavaScript app.launchURL']
];

test('official engine, complete inventory, integrity and memory cache', async () => {
  const loads = new Map();
  const engine = createYaraEngine({ loadAsset: async path => {
    loads.set(path, (loads.get(path) ?? 0) + 1);
    return loadAsset(path);
  }, wasmBytes: await loadAsset('vendor/yara-x/yara_x_js_bg.wasm') });
  try {
    const promise = engine.initialize();
    assert.equal(engine.initialize(), promise);
    const state = await promise;
    assert.equal(state.status, 'ready', JSON.stringify(state.errors));
    assert.equal(state.version, '1.25.0');
    assert.equal(state.ruleCount, manifest.ruleCount);
    assert.equal(state.timeoutEnforced, false);
    assert.equal(state.requiresWorkerDeadline, true);
    assert.deepEqual(state.errors, []);
    assert.ok(state.warnings.every(w => w.message.includes('warning[text_as_hex]')), JSON.stringify(state.warnings));
    const before = [...loads.entries()];
    for (const [identifier, text] of positives) {
      for (const bytes of [encode(text), new Uint8Array(Buffer.from(text, 'utf16le'))]) {
        // PDF magic is intentionally byte anchored, UTF-16 PDF is not a PDF.
        if (identifier === 'Olta_PDF_Script_Launch' && bytes[1] === 0) continue;
        const result = await engine.scanArtifact(bytes, { path: 'archive.docx!word/document.xml', kind: 'extracted' });
        assert.equal(result.status, 'complete', JSON.stringify(result));
        assert.equal(result.outcome, 'matched');
        const match = result.matches.find(m => m.identifier === identifier);
        assert.ok(match, identifier);
        assert.equal(match.family, null);
        assert.equal(match.type, 'hunting');
        assert.equal(match.verdict, 'suspicious');
        assert.notEqual(match.confidence, 'high');
        assert.equal(match.license, 'MIT');
        assert.equal(match.source.sha256.length, 64);
        assert.ok(match.category && match.metadata.severity && match.metadata.category);
        assert.deepEqual(match.cves, []);
        assert.ok(match.patterns.every(p => p.matches.length <= 3));
        assert.equal(result.kind, 'extracted');
        assert.equal(result.path, 'archive.docx!word/document.xml');
      }
    }
    assert.deepEqual([...loads.entries()], before, 'Scanning recompiles or fetches rules');
  } finally { await engine.dispose(); }
  assert.equal((await engine.initialize()).status, 'unavailable');
  assert.equal((await engine.scanArtifact(encode('hello'))).status, 'unavailable');
});

test('clean/near-miss data, names and extensions never establish a family', async () => {
  const engine = createYaraEngine({ loadAsset });
  try {
    for (const text of ['', 'hello world', 'XWorm malware analysis report', 'String.fromCharCode(65)',
      'WScript.Shell', '<w:instrText>DDEAUTO ordinary text</w:instrText>', '%PDF-1.7 /JavaScript',
      'MSXML2.XMLHTTP ADODB.Stream SaveToFile',
      '<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" TargetMode="Internal" Target="https://example.invalid/"/>']) {
      const result = await engine.scanArtifact(encode(text), { path: 'XWorm.js', kind: 'raw' });
      assert.equal(result.status, 'complete', JSON.stringify(result));
      assert.equal(result.outcome, 'no_match');
      assert.deepEqual(result.matches, []);
    }
    const repeated = Array(40).fill(positives[0][1]).join('\n');
    const result = await engine.scanArtifact(encode(repeated));
    assert.equal(result.status, 'complete');
    assert.equal(result.outcome, 'matched');
    assert.ok(result.matches.every(m => m.patterns.every(p => p.matches.length <= 3)));
    const oversized = await engine.scanArtifact(new Uint8Array(manifest.limits.maxArtifactBytes + 1));
    assert.equal(oversized.status, 'skipped_limit');
    assert.equal(oversized.bytesScanned, 0);
    assert.equal((await engine.scanArtifact('not bytes')).status, 'error');
  } finally { await engine.dispose(); }
});

test('hash mismatch, missing WASM and policy errors fail coverage explicitly', async () => {
  for (const broken of ['rule', 'wasm', 'manifest']) {
    const engine = createYaraEngine({ loadAsset: async path => {
      if (broken === 'rule' && path === manifest.files[0].path) return encode('changed');
      if (broken === 'wasm' && path.endsWith('.wasm')) throw Error('Missing WASM fixture');
      if (broken === 'manifest' && path === 'data/yara_manifest.json') return encode('{}');
      return loadAsset(path);
    } });
    try {
      const state = await engine.initialize();
      assert.equal(state.status, 'unavailable');
      assert.ok(state.errors.length);
      const result = await engine.scanArtifact(encode('hello'));
      assert.equal(result.status, 'unavailable');
      assert.ok(result.errors.length);
      assert.deepEqual(result.matches, []);
    } finally { await engine.dispose(); }
  }
  const invalid = structuredClone(manifest);
  invalid.files[0].path = '../../remote.yar';
  assert.throws(() => validateManifest(invalid));
});

test('per-rule compilation identifies the failed rule without activating it', async () => {
  const candidate = structuredClone(manifest);
  const file = candidate.files.find(f => f.sourceId === 'olta');
  const bytes = encode(`rule ${file.ruleIds[0]} { condition: and }`);
  file.sha256 = digest(bytes);
  file.bytes = bytes.length;
  const activeBefore = await loadAsset('data/yara_manifest.json');
  await assert.rejects(checkManifest(candidate, { files: new Map([[file.path, bytes]]) }), /rule_compile_error/);
  assert.deepEqual(await loadAsset('data/yara_manifest.json'), activeBefore);
});

test('rule count/identity mismatch is rejected', async () => {
  const candidate = structuredClone(manifest);
  const file = candidate.files.find(f => f.sourceId === 'olta');
  const bytes = encode('rule unexpected_rule { condition: true }');
  file.sha256 = digest(bytes);
  file.bytes = bytes.length;
  await assert.rejects(checkManifest(candidate, { files: new Map([[file.path, bytes]]) }), /identity\/count/);
});

test('standalone extraction ignores commented rules and literal braces', () => {
  const source = 'import "dotnet"\n/* rule ignored { condition: true } */\n' +
    'rule real_one { strings: $a = /ab{2,5}c/ $b = "url://a/{b}" condition: $a and $b }\n' +
    'rule real_two { condition: true }';
  const rules = splitRules(source);
  assert.deepEqual(rules.map(r => r.identifier), ['real_one', 'real_two']);
  assert.ok(rules[0].preamble.includes('import "dotnet"'));
  assert.ok(rules[0].block.endsWith('}'));
});

test('scanner pattern storage cap and occurrence-count semantics', async () => {
  await initWasm({ module_or_path: await loadAsset('vendor/yara-x/yara_x_js_bg.wasm') });
  const compiler = new Compiler();
  let rules;
  let scanner;
  try {
    compiler.addSource('rule occurrence_test { strings: $a = "abc" condition: #a > 10 }');
    rules = compiler.build();
    scanner = rules.scanner();
    scanner.setMaxMatchesPerPattern(3);
    const result = scanner.scan(encode('abc'.repeat(30)));
    assert.equal(result.matches.length, 0, 'Upstream semantics changed; re-review storage cap');
    scanner.setMaxMatchesPerPattern(manifest.limits.maxStoredMatchesPerPattern ?? 4096);
    assert.equal(scanner.scan(encode('abc'.repeat(30))).matches.length, 1);
  } finally { scanner?.free(); rules?.free(); compiler.free(); }
});

test('reviewed family coverage, author attribution and conservative verdicts', async () => {
  const wanted = ['XWorm', 'Remcos', 'AgentTesla', 'FormBook', 'Lumma'];
  for (const family of wanted) assert.ok(manifest.files.some(f => f.family === family), family);
  assert.ok(manifest.ruleCount <= 128, 'Inventory exceeded reviewed runtime budget');
  const report = JSON.parse(await loadAsset(manifest.discoveryReport.path));
  const reviewedSources = [...report.sources, ...(report.retainedSources ?? [])];
  assert.equal(reviewedSources.length, 4);
  assert.ok(reviewedSources.reduce((n, s) => n + s.inventory.ruleFiles, 0) > 800);
  assert.equal(reviewedSources.flatMap(s => s.rules).filter(r => r.status === 'imported').length,
    manifest.files.filter(f => ['signaturebase', 'embee', 'malgamy', 'inquest'].includes(f.sourceId)).length);
  assert.equal(reviewedSources.flatMap(s => s.rules).filter(r => r.status === 'skippedLicensing').length, 1);
  assert.equal(report.totals.unsupportedCompile, 0);
  // Inert Remcos banner strings test metadata propagation only, not specimen
  // sensitivity or claimed family ground truth. No executable bytes are built.
  const engine = createYaraEngine({ loadAsset });
  try {
    const result = await engine.scanArtifact(encode('Watchdog module activated\nRemcos restarted by watchdog!\n BreakingSecurity.net'));
    const matched = result.matches.find(m => m.identifier === 'win_remcos_rat_unpacked');
    assert.ok(matched, JSON.stringify(result));
    assert.equal(matched.family, 'Remcos');
    assert.equal(matched.author, 'Matthew @ Embee_Research');
    assert.equal(matched.license, 'DRL-1.1');
    assert.equal(matched.type, 'hunting');
    assert.equal(matched.verdict, 'suspicious');
    assert.ok(matched.attribution.includes('Matthew @ Embee_Research'));
    assert.equal(matched.source.upstreamSha256.length, 64);
    assert.deepEqual(matched.cves, []);
    // An Equation+launcher string is not a confirmed CVE. Use an inert header
    // and text-only structural fixture, not exploit bytes or an execution chain.
    const equation = new Uint8Array([...Buffer.from('d0cf11e0a1b11ae1', 'hex'), ...encode(' Microsoft Equation 3.0 ordinary educational material')]);
    const negative = await engine.scanArtifact(equation, { path: 'equation.doc', kind: 'raw' });
    assert.ok(negative.matches.every(m => m.cves.length === 0 && m.verdict !== 'malicious'));
  } finally { await engine.dispose(); }
});

for (const path of artifactPaths) {
  test('static original artifact: ' + path, async () => {
    const engine = createYaraEngine({ loadAsset });
    try {
      const bytes = await readFile(path);
      const result = await engine.scanArtifact(bytes, { path, kind: 'raw' });
      assert.ok(['complete', 'skipped_limit'].includes(result.status), JSON.stringify(result));
      console.log(JSON.stringify({ artifact: path, bytes: bytes.length, sha256: digest(bytes), status: result.status,
        elapsedMs: result.elapsedMs, matches: result.matches.map(m => ({ identifier: m.identifier, family: m.family,
          verdict: m.verdict, confidence: m.confidence, author: m.author, cves: m.cves, patterns: m.patterns })) }, null, 2));
    } finally { await engine.dispose(); }
  });
}

// A real module Worker under a strict CSP, using Chrome's CDP pipe. The only
// HTTP server is a loopback test harness; production uses extension URLs.
async function browserWorkerTest() {
  const tempBase = process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, 'Temp/opencode') : ROOT;
  const profile = await mkdtemp(join(tempBase, 'olta-yara-browser-'));
  const requests = [];
  const workerSource = `import {initialize,scanArtifact,dispose} from '/extension/lib/yara_engine.mjs';
    self.onmessage = async () => { try {
      const initialized = await initialize();
      const clean = await scanArtifact(new TextEncoder().encode('hello world'), {path:'XWorm.js',kind:'raw'});
      const suspicious = await scanArtifact(new TextEncoder().encode(${JSON.stringify(positives[0][1])}), {path:'inner.txt',kind:'extracted'});
      const large = await scanArtifact(new Uint8Array(${manifest.limits.maxArtifactBytes}).fill(65), {path:'large.txt',kind:'raw'});
      const repeatedXml = await scanArtifact(new TextEncoder().encode('<w:instrText>ordinary</w:instrText>'.repeat(32000)), {path:'word/document.xml',kind:'extracted'});
      await dispose(); self.postMessage({initialized,clean,suspicious,large,repeatedXml});
    } catch(error) { self.postMessage({error:String(error)}); } };`;
  const harness = `window.runYara = () => new Promise((resolve,reject) => {
    const worker = new Worker('/worker.mjs', {type:'module'});
    const timer = setTimeout(() => {worker.terminate();reject(Error('worker deadline'));}, 20000);
    worker.onerror = e => {clearTimeout(timer);worker.terminate();reject(Error(e.message));};
    worker.onmessage = e => {clearTimeout(timer);worker.terminate();resolve(e.data);};worker.postMessage('run');
  });`;
  const server = createServer(async (request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1');
    requests.push(url.pathname);
    response.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'");
    try {
      if (url.pathname === '/') {
        response.setHeader('Content-Type', 'text/html');
        response.end('<!doctype html><script src="/harness.js"></script>');
      } else if (url.pathname === '/harness.js' || url.pathname === '/worker.mjs') {
        response.setHeader('Content-Type', 'text/javascript');
        response.end(url.pathname === '/worker.mjs' ? workerSource : harness);
      } else if (url.pathname.startsWith('/extension/')) {
        const local = resolve(ROOT, '.' + url.pathname);
        if (!local.startsWith(EXT + '\\') && !local.startsWith(EXT + '/')) throw Error('Outside extension');
        const bytes = await readFile(local);
        response.setHeader('Content-Type', ({ '.mjs': 'text/javascript', '.js': 'text/javascript', '.wasm': 'application/wasm', '.json': 'application/json' })[extname(local)] ?? 'text/plain');
        response.end(bytes);
      } else { response.statusCode = 404; response.end(); }
    } catch { response.statusCode = 404; response.end(); }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const executable = process.env.CHROME_PATH ?? 'C:/Program Files/Google/Chrome/Application/chrome.exe';
  const chrome = spawn(executable, ['--headless=new', '--no-first-run', '--no-default-browser-check',
    '--disable-background-networking', '--disable-component-update', '--disable-sync',
    '--remote-debugging-pipe', `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });
  let sequence = 0;
  let buffer = '';
  let stderr = '';
  const pending = new Map();
  const cdp = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => { pending.delete(id); reject(Error('CDP timeout: ' + method + ' ' + stderr.slice(-800))); }, 25000);
    pending.set(id, { resolve, reject, timer });
    chrome.stdio[3].write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + '\0');
  });
  chrome.stderr.on('data', bytes => { stderr += bytes.toString(); });
  chrome.on('error', error => { for (const p of pending.values()) { clearTimeout(p.timer); p.reject(error); } pending.clear(); });
  chrome.stdio[4].on('data', bytes => {
    buffer += bytes.toString();
    let index;
    while ((index = buffer.indexOf('\0')) >= 0) {
      const text = buffer.slice(0, index);
      buffer = buffer.slice(index + 1);
      if (!text) continue;
      const message = JSON.parse(text);
      const request = pending.get(message.id);
      if (request) {
        clearTimeout(request.timer); pending.delete(message.id);
        if (message.error) request.reject(Error(JSON.stringify(message.error))); else request.resolve(message.result);
      }
    }
  });
  try {
    const version = await cdp('Browser.getVersion');
    const { targetId } = await cdp('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp('Target.attachToTarget', { targetId, flatten: true });
    await cdp('Page.enable', {}, sessionId);
    await cdp('Page.navigate', { url: `http://127.0.0.1:${server.address().port}/` }, sessionId);
    const evaluated = await cdp('Runtime.evaluate', { expression: `(async()=>{
      if(document.readyState!=='complete')await new Promise(r=>addEventListener('load',r,{once:true}));
      return await window.runYara();})()`, awaitPromise: true, returnByValue: true }, sessionId);
    assert.equal(evaluated.exceptionDetails, undefined, JSON.stringify(evaluated));
    const result = evaluated.result.value;
    assert.equal(result.error, undefined, JSON.stringify(result));
    assert.equal(result.initialized.status, 'ready', JSON.stringify(result));
    assert.equal(result.clean.status, 'complete');
    assert.equal(result.clean.outcome, 'no_match');
    assert.equal(result.suspicious.matches[0].verdict, 'suspicious');
    assert.equal(result.suspicious.matches[0].family, null);
    assert.equal(result.large.status, 'complete');
    assert.equal(result.large.outcome, 'no_match');
    assert.ok(result.large.elapsedMs < 15000, 'Maximum-size benign scan exceeded 15s budget');
    assert.equal(result.repeatedXml.status, 'complete');
    assert.equal(result.repeatedXml.outcome, 'no_match');
    assert.ok(result.repeatedXml.elapsedMs < 15000);
    assert.ok(requests.includes('/extension/vendor/yara-x/yara_x_js_bg.wasm'));
    console.log(JSON.stringify({ browser: version.product, moduleWorker: true, strictWasmCsp: true,
      extensionOriginTested: false, localAssetRequests: requests.length,
      initialized: { status: result.initialized.status, ruleCount: result.initialized.ruleCount, elapsedMs: result.initialized.elapsedMs },
      clean: { status: result.clean.status, outcome: result.clean.outcome, elapsedMs: result.clean.elapsedMs },
      suspicious: { status: result.suspicious.status, outcome: result.suspicious.outcome, elapsedMs: result.suspicious.elapsedMs },
      large: { status: result.large.status, bytes: result.large.bytesScanned, elapsedMs: result.large.elapsedMs },
      repeatedXml: { status: result.repeatedXml.status, bytes: result.repeatedXml.bytesScanned, elapsedMs: result.repeatedXml.elapsedMs } }, null, 2));
  } finally {
    for (const p of pending.values()) clearTimeout(p.timer);
    chrome.kill();
    await new Promise(resolve => server.close(resolve));
    // Chromium can hold Windows profile files briefly; leaving only this unique
    // temporary profile on failure is preferable to broad cleanup.
    await rm(profile, { recursive: true, force: true }).catch(() => {});
  }
}

if (browser) test('Chrome module Worker runs packaged JS/WASM under strict CSP', { timeout: 60000 }, browserWorkerTest);
