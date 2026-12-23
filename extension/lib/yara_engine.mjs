// The only executable dependency is the packaged, pinned YARA-X binding.
import initWasm, { Compiler } from '../vendor/yara-x/yara_x_js.js';

const ROOT = new URL('../', import.meta.url);
const MANIFEST = 'data/yara_manifest.json';
const VERSION = '1.25.0';
const decoder = new TextDecoder('utf-8', { fatal: true });
const message = error => String(error?.message ?? error).slice(0, 1600);
const issue = (code, error, extra = {}) => ({ code, message: message(error), ...extra });
const safePath = path => typeof path === 'string' &&
  /^(?:data\/yara\/bundles\/[a-zA-Z0-9_-]+\/|vendor\/yara-x\/)[a-zA-Z0-9_.-]+$/.test(path) &&
  !path.includes('..');

export async function sha256(bytes) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), n => n.toString(16).padStart(2, '0')).join('');
}

// Lexical masking only (never evaluation): keep positions/newlines while
// removing strings, regex and comments so commented rules are not inventory.
export function maskYaraSource(source) {
  const chars = source.split('');
  let last = '';
  for (let i = 0; i < source.length;) {
    const start = i;
    let end = i;
    if (source.startsWith('//', i)) {
      end = source.indexOf('\n', i);
      if (end < 0) end = source.length;
    } else if (source.startsWith('/*', i)) {
      const close = source.indexOf('*/', i + 2);
      if (close < 0) throw Error('Unterminated source comment');
      end = close + 2;
    } else if (source[i] === '"' || (source[i] === '/' && last === '=')) {
      const quote = source[i];
      let inClass = false;
      end = i + 1;
      for (; end < source.length; end++) {
        if (source[end] === '\\') { end++; continue; }
        if (quote === '/' && source[end] === '[') inClass = true;
        if (quote === '/' && source[end] === ']') inClass = false;
        if (source[end] === quote && !inClass) { end++; break; }
      }
      if (end > source.length || source[end - 1] !== quote) throw Error('Unterminated source literal');
    }
    if (end > start) {
      for (let j = start; j < end; j++) if (chars[j] !== '\n' && chars[j] !== '\r') chars[j] = ' ';
      i = end;
    } else {
      if (!/\s/.test(source[i])) last = source[i];
      i++;
    }
  }
  return chars.join('');
}

export function validateManifest(manifest) {
  if (manifest?.schemaVersion !== 1 || manifest.engine?.version !== VERSION ||
      manifest.engine?.name !== '@virustotal/yara-x') throw Error('Unsupported YARA manifest/engine');
  const l = manifest.limits;
  if (!l || !Number.isInteger(l.maxArtifactBytes) || l.maxArtifactBytes < 1 || l.maxArtifactBytes > 32 * 1024 ** 2 ||
      !Number.isInteger(l.timeoutMs) || l.timeoutMs < 1 || l.timeoutMs > 1000 ||
      !Number.isInteger(l.maxMatchesPerPattern) || l.maxMatchesPerPattern < 1 || l.maxMatchesPerPattern > 16 ||
      !Number.isInteger(l.maxReportedMatches) || l.maxReportedMatches < 1 || l.maxReportedMatches > 128) {
    throw Error('Invalid resource limits');
  }
  if (l.maxStoredMatchesPerPattern !== undefined &&
      (!Number.isInteger(l.maxStoredMatchesPerPattern) || l.maxStoredMatchesPerPattern < 32 || l.maxStoredMatchesPerPattern > 8192)) {
    throw Error('Invalid pattern storage limit');
  }
  const sources = new Map((manifest.sources ?? []).map(s => [s.id, s]));
  if (!sources.size || sources.size !== manifest.sources.length || manifest.files?.length > 128 || !manifest.files?.length) {
    throw Error('Invalid source/rule inventory');
  }
  const paths = new Set();
  const identities = new Set();
  const checkAsset = asset => {
    if (!safePath(asset?.path) || !/^[a-f0-9]{64}$/.test(asset.sha256) ||
        !Number.isInteger(asset.bytes) || asset.bytes < 1 || asset.bytes > 8 * 1024 ** 2 || paths.has(asset.path)) {
      throw Error('Invalid or duplicate asset: ' + asset?.path);
    }
    paths.add(asset.path);
  };
  for (const asset of manifest.engine.files ?? []) checkAsset(asset);
  if (!(manifest.engine.files ?? []).some(a => a.path === 'vendor/yara-x/yara_x_js_bg.wasm') ||
      !(manifest.engine.files ?? []).some(a => a.path === 'vendor/yara-x/yara_x_js.js') ||
      !(manifest.engine.files ?? []).some(a => a.path === 'vendor/yara-x/LICENSE')) throw Error('Missing engine assets');
  for (const source of sources.values()) {
    if (!source.id || !source.name || !source.license || !source.revision) throw Error('Missing source provenance');
    checkAsset(source.licenseFile);
  }
  checkAsset(manifest.cveMap);
  if (manifest.discoveryReport) checkAsset(manifest.discoveryReport);
  let count = 0;
  let totalBytes = 0;
  for (const file of manifest.files) {
    checkAsset(file);
    totalBytes += file.bytes;
    if (!file.path.endsWith('.yar') || file.bytes > 512 * 1024 || !sources.has(file.sourceId) ||
        !/^\w+$/.test(file.namespace) || file.ruleIds?.length !== 1 ||
        !['family_signature', 'structural'].includes(file.classification) ||
        !['low', 'medium', 'high'].includes(file.confidence) ||
        (file.classification === 'structural' && file.family)) throw Error('Invalid rule policy: ' + file.path);
    for (const id of file.ruleIds) {
      const key = `${file.namespace}:${id}`;
      if (!/^\w+$/.test(id) || identities.has(key)) throw Error('Duplicate/invalid rule identity: ' + key);
      identities.add(key);
      count++;
    }
  }
  for (const source of sources.values()) {
    if (source.ruleCount !== manifest.files.filter(f => f.sourceId === source.id).length) throw Error('Source rule count mismatch');
  }
  if (count !== manifest.ruleCount || totalBytes > 2 * 1024 ** 2) throw Error('Rule inventory count/size mismatch');
  return manifest;
}

export function manifestAssets(manifest) {
  return [...manifest.engine.files, ...manifest.sources.map(s => s.licenseFile), manifest.cveMap,
    ...(manifest.discoveryReport ? [manifest.discoveryReport] : []), ...manifest.files];
}

async function browserLoadAsset(path) {
  const url = new URL(path, ROOT);
  // No runtime remote requests, including redirects to remote hosts.
  if (url.protocol !== ROOT.protocol || url.host !== ROOT.host || !url.href.startsWith(ROOT.href)) {
    throw Error('Asset is outside the packaged extension');
  }
  const response = await fetch(url, { redirect: 'error', credentials: 'omit', cache: 'no-cache' });
  if (!response.ok) throw Error(`Asset ${path}: HTTP ${response.status}`);
  return new Uint8Array(await response.arrayBuffer());
}

// A factory permits isolated tests and explicit resource lifetime. The default
// singleton below is the integration API. loadAsset is for Node/browser tests.
export function createYaraEngine({ loadAsset = browserLoadAsset, wasmBytes } = {}) {
  let pending;
  let compiled;
  let manifest;
  let mappings = {};
  let diagnostics = [];
  let warnings = [];
  const policy = new Map();
  let closed = false;

  async function checked(asset) {
    const data = new Uint8Array(await loadAsset(asset.path));
    if (data.byteLength !== asset.bytes || await sha256(data) !== asset.sha256) {
      throw Error('Asset hash/size mismatch: ' + asset.path);
    }
    return data;
  }

  function initialize() {
    if (closed) return Promise.resolve({ status: 'unavailable', errors: [issue('disposed', 'Engine has been disposed')] });
    if (pending) return pending;
    pending = (async () => {
      const started = performance.now();
      try {
        manifest = validateManifest(JSON.parse(decoder.decode(await loadAsset(MANIFEST))));
        // Verify all shipped assets, including license notices, before compiling.
        const assets = new Map(await Promise.all(manifestAssets(manifest).map(async a => [a.path, await checked(a)])));
        const wasmAsset = manifest.engine.files.find(a => a.path.endsWith('.wasm'));
        const bytes = wasmBytes ? new Uint8Array(wasmBytes) : assets.get(wasmAsset.path);
        if (bytes.byteLength !== wasmAsset.bytes || await sha256(bytes) !== wasmAsset.sha256) throw Error('WASM input hash mismatch');
        await initWasm({ module_or_path: bytes });
        const cveData = JSON.parse(decoder.decode(assets.get(manifest.cveMap.path)));
        if (cveData.schemaVersion !== 1 || !cveData.mappings || typeof cveData.mappings !== 'object') throw Error('Invalid CVE mapping');
        mappings = cveData.mappings;
        const sources = new Map(manifest.sources.map(s => [s.id, s]));
        // Each file contains exactly one rule. Separate compilers isolate errors;
        // any failure makes the complete inventory unavailable, never silently partial.
        for (const file of manifest.files) {
          const compiler = new Compiler();
          let rules;
          try {
            const source = decoder.decode(assets.get(file.path));
            const declared = [...maskYaraSource(source).matchAll(/^\s*(?:(?:private|global)\s+)*rule\s+(\w+)\b/gm)].map(m => m[1]);
            if (declared.length !== 1 || declared[0] !== file.ruleIds[0]) throw Error('Rule identity/count differs from manifest');
            compiler.addSource(source);
            warnings.push(...compiler.warnings.map(w => ({ path: file.path, message: w })));
            rules = compiler.build();
          } catch (error) {
            diagnostics.push(issue('rule_compile_error', error, { path: file.path, rule: file.ruleIds[0] }));
          } finally {
            rules?.free();
            compiler.free();
          }
        }
        if (diagnostics.length) throw Error('One or more rules failed compilation');
        const compiler = new Compiler();
        try {
          for (const file of manifest.files) {
            compiler.newNamespace(file.namespace);
            compiler.addSource(decoder.decode(assets.get(file.path)));
            policy.set(`${file.namespace}:${file.ruleIds[0]}`, { ...file, source: sources.get(file.sourceId) });
          }
          compiled = compiler.build();
        } finally { compiler.free(); }
        return { status: 'ready', engine: manifest.engine.name, version: VERSION, bundleVersion: manifest.bundleVersion,
          timeoutEnforced: false, requiresWorkerDeadline: true,
          ruleCount: manifest.ruleCount, errors: [], warnings, elapsedMs: performance.now() - started };
      } catch (error) {
        compiled?.free();
        compiled = undefined;
        diagnostics.push(issue('initialize_failed', error));
        return { status: 'unavailable', errors: diagnostics, warnings, elapsedMs: performance.now() - started };
      }
    })();
    return pending;
  }

  async function scanArtifact(bytes, { path = '', kind = 'raw' } = {}) {
    const started = performance.now();
    const base = { path: String(path).slice(0, 1024), kind: String(kind).slice(0, 80), matches: [], errors: [] };
    if (!(bytes instanceof Uint8Array)) return { ...base, status: 'error', errors: [issue('invalid_input', 'Expected Uint8Array')] };
    const state = await initialize();
    if (state.status !== 'ready' || closed || !compiled) return { ...base, status: 'unavailable', errors: state.errors?.length ? state.errors : [issue('disposed', 'Engine has been disposed')] };
    base.engine = '@virustotal/yara-x';
    base.engineVersion = VERSION;
    base.bundleVersion = manifest.bundleVersion;
    base.ruleCount = manifest.ruleCount;
    base.timeoutEnforced = false;
    base.requiresWorkerDeadline = true;
    base.bytesScanned = 0;
    if (bytes.byteLength > manifest.limits.maxArtifactBytes) {
      return { ...base, status: 'skipped_limit', errors: [issue('artifact_limit', `Artifact exceeds ${manifest.limits.maxArtifactBytes} bytes`)] };
    }
    let scanner;
    try {
      scanner = compiled.scanner();
      scanner.setTimeoutMs(manifest.limits.timeoutMs);
      // The native cap also affects #pattern conditions, not just output.
      // Imported count rules currently require >10; never apply the 3-result
      // presentation cap to matching semantics.
      const storageCap = manifest.limits.maxStoredMatchesPerPattern ?? 4096;
      scanner.setMaxMatchesPerPattern(storageCap);
      const result = scanner.scan(bytes);
      // Retain stronger signatures if a polyglot triggers many hunting rules.
      const ranked = [...(result.matches ?? [])].sort((a, b) => {
        const priority = match => {
          const p = policy.get(`${match.namespace}:${match.identifier}`);
          return p?.classification === 'family_signature' && p.confidence === 'high' ? 2 : p?.family ? 1 : 0;
        };
        return priority(b) - priority(a);
      });
      const matches = ranked.slice(0, manifest.limits.maxReportedMatches).map(match => {
        const p = policy.get(`${match.namespace}:${match.identifier}`);
        if (!p) throw Error('Unmapped rule returned by scanner');
        const metadata = { severity: p.severity ?? 'medium', category: p.category ?? p.classification,
          ...Object.fromEntries((match.metadata ?? []).map(m => [m.identifier, m.value])) };
        // CVEs are reviewed associations only; rule metadata alone cannot invent one.
        const cves = (mappings[`${match.namespace}:${match.identifier}`] ?? []).filter(c =>
          /^CVE-\d{4}-\d{4,}$/.test(c.id) && c.evidence && c.reference && c.metadataSource &&
          /^[a-f0-9]{64}$/.test(c.metadataSha256 ?? '') && c.metadataRevision
        ).map(c => ({ ...c, status: 'candidate_association', evidenceLevel: 'rule_association', confirmed: false }));
        return {
          identifier: match.identifier, namespace: match.namespace, tags: match.tags ?? [], metadata,
          classification: p.classification, type: p.classification === 'family_signature' && p.confidence === 'high' ? 'detection' : 'hunting',
          verdict: p.classification === 'family_signature' && p.confidence === 'high' ? 'malicious' : 'suspicious', family: p.family ?? null,
          confidence: p.confidence, severity: p.severity ?? 'medium', category: p.category ?? p.classification,
          confidenceBasis: p.confidenceBasis ?? (p.classification === 'structural' ? 'Static combination of primitives; benign use is possible' : 'Third-party family signature matched; attribution requires corroboration'),
          author: metadata.author ?? metadata.Author ?? p.author ?? p.source.name,
          attribution: `${metadata.author ?? metadata.Author ?? p.author ?? p.source.name} — ${p.license ?? p.source.license} — ${p.url ?? p.source.repository ?? p.path}`,
          source: { id: p.source.id, name: p.source.name, url: p.url ?? p.source.repository ?? null,
            revision: p.source.revision, rulePath: p.path, sha256: p.sha256, license: p.license ?? p.source.license,
            upstreamSha256: p.upstreamSha256 ?? p.sha256, transform: p.transform ?? 'none' },
          license: p.license ?? p.source.license, cves, confirmedExploitation: false,
          cveStatus: cves.length ? 'candidate_association' : 'not_assessed',
          patterns: (match.patterns ?? []).filter(pat => pat.matches?.length).slice(0, 64).map(pat => ({
            identifier: pat.identifier, kind: pat.kind,
            matches: pat.matches.slice(0, manifest.limits.maxMatchesPerPattern).map(m => ({ offset: m.offset, length: m.length }))
          }))
        };
      });
      const errors = (result.errors ?? []).map(e => issue('scan_error', e));
      const timedOut = errors.some(e => /time.?out|timed out/i.test(e.message));
      return { ...base, status: result.valid ? 'complete' : (timedOut ? 'timeout' : 'error'),
        outcome: result.valid ? (matches.length ? 'matched' : 'no_match') : 'incomplete',
        valid: !!result.valid, matches, errors, warnings: result.warnings ?? [], bytesScanned: bytes.byteLength,
        truncated: (result.matches?.length ?? 0) > manifest.limits.maxReportedMatches,
        elapsedMs: performance.now() - started };
    } catch (error) {
      return { ...base, status: /time.?out|timed out/i.test(message(error)) ? 'timeout' : 'error', errors: [issue('scan_failed', error)], elapsedMs: performance.now() - started };
    } finally { scanner?.free(); }
  }

  async function dispose() {
    closed = true;
    if (pending) await pending;
    compiled?.free();
    compiled = undefined;
    policy.clear();
  }

  return { initialize, scanArtifact, dispose };
}

const localEngine = createYaraEngine();
export const initialize = localEngine.initialize;
export const scanArtifact = localEngine.scanArtifact;
export const dispose = localEngine.dispose;
