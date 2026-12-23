// Build-time only. Network input is allowlisted, pinned YARA data and notices.
import { readFile, writeFile, mkdir, rename, rm } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';
import initWasm, { Compiler } from '../extension/vendor/yara-x/yara_x_js.js';
import { createYaraEngine, validateManifest, maskYaraSource } from '../extension/lib/yara_engine.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const EXT = resolve(ROOT, 'extension');
const MANIFEST = resolve(EXT, 'data/yara_manifest.json');
const PREVIOUS = resolve(EXT, 'data/yara/previous_manifest.json');
const LOCK_PATH = resolve(EXT, 'data/yara/update.lock');
const CATALOG_PATH = resolve(EXT, 'data/yara/source_catalog.json');
const DISCOVERY_PATH = resolve(EXT, 'data/yara/discovery_report.json');
const BASELINE = 'data/yara/bundles/20261127-v1/';
const RL_COMMIT = 'e0a0be54aa1e11ccfd6854e4f19e9476f328fd84';
const RL_BASE = `https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/${RL_COMMIT}/`;
const ENGINE_FILES = {
  'yara_x_js.js': 'c8f1cf9d7112facf3269ef01dc94e373252bd0c8611cde3a0b1adfbb43730673',
  'yara_x_js_bg.wasm': '70ae51aa75699b46241156b60f785f0677405ecf99861cca835bb1ac1499028b',
  'yara_x_js.d.ts': '7f3899f2bc207d2304e78c14b587ac7bf148570c3f0eb314773d863cdaf494d6',
  'LICENSE': 'fdf05444c9178e662fa28810d94a1fa6ec32d7be798241c98094213317265880'
};
const RL_RULES = [
  ['backdoor/ByteCode.MSIL.Backdoor.AsyncRAT.yara', 'e8f58a326ea72c929c1556a699fd348fb39b26df97111403a58598ad59ea0158', 'ByteCode_MSIL_Backdoor_AsyncRAT', 'AsyncRAT'],
  ['backdoor/ByteCode.MSIL.Backdoor.NjRAT.yara', '3dc65ad7d050ad3f82340ec6e10be54adb5e02dfab50540423e9443090939a59', 'ByteCode_MSIL_Backdoor_NjRAT', 'NjRAT'],
  ['trojan/Win32.Trojan.Emotet.yara', '990a5f92fcd4ff544c3fe1dc281f52238120216e49138ccf98da849217102347', 'Win32_Trojan_Emotet', 'Emotet'],
  ['trojan/Win32.Trojan.Dridex.yara', 'cf5557eea1de1792c0d53cbfa489ceb858facf0a7d2875ebc05afdaa4fe1d352', 'Win32_Trojan_Dridex', 'Dridex'],
  ['trojan/Win32.Trojan.TrickBot.yara', 'e21ede0f6afe8e3a2c1375fff72030b73a344ab1ab3d5cb8d511349e8fc2d963', 'Win32_Trojan_TrickBot', 'TrickBot'],
  ['infostealer/Win32.Infostealer.StealC.yara', 'be63d6aecc38d123fb74fcc36a2ef15d647c41b2525c1f42d096bf73977bfa76', 'Win32_Infostealer_StealC', 'StealC']
];
const OWN_RULES = [
  ['script_encoded_persistence.yar', 'Olta_Script_Encoded_Persistence', 'medium', 'script_persistence'],
  ['script_download_execute.yar', 'Olta_Script_Download_Execute', 'medium', 'script_downloader'],
  ['office_remote_template.yar', 'Olta_Office_External_Template', 'low', 'office_external_template'],
  ['office_dde_command.yar', 'Olta_Office_DDE_Command', 'medium', 'office_dde'],
  ['vba_autoexec_download.yar', 'Olta_VBA_Autoexec_Download', 'medium', 'vba_downloader'],
  ['pdf_launch_script.yar', 'Olta_PDF_Script_Launch', 'medium', 'pdf_active_content']
];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const load = async path => new Uint8Array(await readFile(resolve(EXT, path)));

async function descriptor(path, expected) {
  const bytes = await readFile(resolve(EXT, path));
  const sha256 = hash(bytes);
  if (expected && sha256 !== expected) throw Error(`Pinned hash mismatch: ${path}`);
  return { path, bytes: bytes.length, sha256 };
}

async function allowed(url) {
  const suffixes = new Set(['LICENSE', ...RL_RULES.map(r => 'yara/' + r[0])]);
  if (typeof url !== 'string') return false;
  if (url.startsWith(RL_BASE) && suffixes.has(url.slice(RL_BASE.length))) return true;
  const catalog = await readCatalog();
  return catalog.sources.some(source =>
    [source.licensePath, ...source.files.map(f => f[0])].some(path => url === upstreamURL(source, path)));
}

async function download(url, expected) {
  if (!await allowed(url)) throw Error(`Source URL not allowlisted: ${url}`);
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(20000) });
  if (!response.ok) throw Error(`Download HTTP ${response.status}: ${url}`);
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > 512 * 1024) throw Error('Source exceeds download limit');
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks);
  if (hash(bytes) !== expected) throw Error(`Downloaded hash mismatch: ${url}`);
  return bytes;
}

async function readCatalog() {
  const catalog = JSON.parse(await readFile(CATALOG_PATH));
  if (catalog.schemaVersion !== 1 || !Array.isArray(catalog.sources) || catalog.sources.length > 32) throw Error('Invalid source catalog');
  const ids = new Set();
  for (const source of catalog.sources) {
    if (!/^[a-z][a-z0-9_]*$/.test(source.id) || ids.has(source.id) ||
        !/^[\w.-]+\/[\w.-]+$/.test(source.repository) || !/^[a-f0-9]{40}$/.test(source.revision) ||
        !['MIT', 'DRL-1.1'].includes(source.license) || !Array.isArray(source.files) || source.files.length > 128) throw Error('Invalid reviewed source');
    ids.add(source.id);
    for (const [path, sha] of [[source.licensePath, source.licenseSha256], ...source.files]) {
      if (typeof path !== 'string' || !/^[\w./ -]+$/.test(path) || path.includes('..') || path.startsWith('/') || !/^[a-f0-9]{64}$/.test(sha)) throw Error('Invalid pinned source file');
    }
  }
  return catalog;
}

function upstreamURL(source, path) {
  return `https://raw.githubusercontent.com/${source.repository}/${source.revision}/${path.split('/').map(encodeURIComponent).join('/')}`;
}

// Mask comments/strings/regex while preserving indices, then balance only rule
// braces. Regex quantifiers, quoted braces and commented-out rules cannot become
// declarations. Do not evaluate source, expand includes, or invent helper rules.
export function splitRules(source) {
  const masked = maskYaraSource(source);
  const declarations = [...masked.matchAll(/^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+(\w+)\b/gm)];
  const preamble = source.slice(0, declarations[0]?.index ?? source.length);
  const rules = [];
  for (const declaration of declarations) {
    const open = masked.indexOf('{', declaration.index);
    if (open < 0) throw Error('Rule body missing');
    let depth = 1;
    let end = open + 1;
    for (; end < masked.length && depth; end++) {
      if (masked[end] === '{') depth++;
      if (masked[end] === '}') depth--;
    }
    if (depth) throw Error('Unbalanced rule body');
    const block = source.slice(declaration.index, end);
    rules.push({ identifier: declaration[1], block, preamble,
      private: /\bprivate\s+rule\b/.test(declaration[0]),
      startByte: Buffer.byteLength(source.slice(0, declaration.index)),
      endByte: Buffer.byteLength(source.slice(0, end)) });
  }
  return rules;
}

function licenseException(text, inherited) {
  const explicit = [...text.matchAll(/\b(?:license|licence|malpedia_license)\s*=\s*"([^"]+)"/gi)].map(m => m[1]);
  const unsupported = explicit.find(value => !/^(MIT(?:\s|$)|(?:Detection Rule License|DRL)[\s-]*(?:\(DRL\)\s*)?1\.1\b)/i.test(value));
  if (unsupported) return 'Explicit license: ' + unsupported;
  if (explicit.some(value => /^MIT\b/i.test(value) ? inherited !== 'MIT' : inherited !== 'DRL-1.1')) {
    return 'Per-rule license differs from source default; requires a separate reviewed license group';
  }
  if (/\b(?:BSD License|[23]-Clause BSD|GPL(?:v|[- ])?[23]|CC[- ]BY|Creative Commons|non-commercial|noncommercial)\b/i.test(text)) {
    return 'Per-file license/usage exception outside reviewed MIT/DRL policy';
  }
  return null;
}

async function fetchTree(source) {
  const url = `https://api.github.com/repos/${source.repository}/git/trees/${source.revision}?recursive=1`;
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(20000) });
  if (!response.ok) throw Error(`Tree HTTP ${response.status}: ${source.repository}`);
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > 4 * 1024 ** 2) throw Error('Tree response exceeds limit');
  const tree = JSON.parse(bytes);
  if (tree.truncated || !Array.isArray(tree.tree)) throw Error('Incomplete repository tree');
  return { tree, sha256: hash(bytes), url };
}

export async function discoverReviewed({ sourceIds } = {}) {
  const catalog = await readCatalog();
  if (sourceIds?.some(id => !catalog.sources.some(s => s.id === id))) throw Error('Unknown catalog source');
  await initWasm({ module_or_path: await load('vendor/yara-x/yara_x_js_bg.wasm') });
  const report = { schemaVersion: 1, generatedAt: new Date().toISOString(), catalogSha256: hash(await readFile(CATALOG_PATH)),
    engine: '@virustotal/yara-x@1.25.0', policy: catalog.policy, sources: [],
    excludedRepositories: catalog.excludedRepositories, coverageGaps: catalog.coverageGaps,
    totals: { repositories: 0, discoveredRuleFiles: 0, reviewedFiles: 0, candidateRules: 0, imported: 0,
      skippedLicensing: 0, skippedPolicy: 0, unsupportedCompile: 0, dependencyOnly: 0 } };
  const artifacts = [];
  const sources = [];
  for (const source of catalog.sources.filter(s => !sourceIds || sourceIds.includes(s.id))) {
    const { tree, sha256, url } = await fetchTree(source);
    const discovered = tree.tree.filter(f => f.type === 'blob' && /\.(?:yar|yara|rule)$/i.test(f.path));
    const paths = new Set(discovered.map(f => f.path));
    const licenseBytes = await download(upstreamURL(source, source.licensePath), source.licenseSha256);
    const sr = { id: source.id, repository: source.repository, revision: source.revision,
      inventory: { url, sha256, gitTree: tree.sha, ruleFiles: discovered.length },
      review: source.review, reviewedFiles: source.files.length,
      notSelectedFiles: discovered.filter(f => !source.files.some(([path]) => path === f.path)).map(f => f.path), rules: [] };
    report.sources.push(sr);
    report.totals.repositories++;
    report.totals.discoveredRuleFiles += discovered.length;
    report.totals.reviewedFiles += source.files.length;
    sources.push({ source, licenseBytes });
    for (const [path, expected] of source.files) {
      if (!paths.has(path)) throw Error('Pinned candidate missing from tree: ' + path);
      const upstream = upstreamURL(source, path);
      const bytes = await download(upstream, expected);
      const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      const exception = licenseException(text, source.license);
      const rules = splitRules(text);
      if (!rules.length) throw Error('No rules parsed: ' + path);
      for (const rule of rules) {
        const row = { path, identifier: rule.identifier, upstreamSha256: expected, startByte: rule.startByte, endByte: rule.endByte };
        report.totals.candidateRules++;
        if (exception) {
          row.status = 'skippedLicensing'; row.reason = exception;
        } else if (rule.private) {
          row.status = 'dependencyOnly'; row.reason = 'Private helper is not a standalone detection; dependent rules must compile independently';
        } else if (source.skipRules?.[rule.identifier] || /^\s*include\s+/m.test(text)) {
          row.status = 'skippedPolicy'; row.reason = source.skipRules?.[rule.identifier] ?? 'Includes are not fetched or expanded';
        } else {
          const author = rule.block.match(/\bauthor\s*=\s*"([^"]+)"/i)?.[1] ?? source.defaultAuthor;
          if (!author) {
            row.status = 'skippedPolicy'; row.reason = 'No author attribution';
          } else {
            const header = `// Source: ${upstream}\n// License: ${source.license}; author: ${author}\n// Transformation: standalone extraction; original rule body and preamble retained.\n`;
            const extracted = Buffer.from(header + rule.preamble + '\n' + rule.block + '\n');
            const compiler = new Compiler();
            let compiled;
            try {
              compiler.addSource(extracted.toString());
              row.warnings = compiler.warnings;
              compiled = compiler.build();
              row.status = 'imported'; row.author = author; row.license = source.license;
              const family = source.families?.[rule.identifier];
              const conditions = maskYaraSource(rule.block).split(/\bcondition\s*:/).at(-1);
              if (/#[A-Za-z_]\w*\s*(?:==|!=|<=|>=|<|>)\s*(\d{4,})/.test(conditions)) {
                throw Error('Occurrence-count threshold requires a dedicated storage-cap review');
              }
              artifacts.push({ bytes: extracted, sourceId: source.id, namespace: source.id,
                ruleIds: [rule.identifier], url: upstream, upstreamSha256: expected,
                upstreamRange: { startByte: rule.startByte, endByte: rule.endByte },
                transform: 'standalone-v1', license: source.license, author,
                confidence: 'medium', severity: 'medium', family: family ?? null,
                category: family ? 'family_research_signature' : 'document_script_hunting',
                classification: family ? 'family_signature' : 'structural',
                confidenceBasis: family ? 'Published research signature; historical/unpacked variants; no positive specimen validation in this build'
                  : 'Published structural/hunting rule; possible benign use and no confirmed exploitation' });
            } catch (error) {
              row.status = 'unsupportedCompile'; row.reason = String(error.message ?? error).slice(0, 2400);
            } finally { compiled?.free(); compiler.free(); }
          }
        }
        report.totals[row.status]++;
        sr.rules.push(row);
      }
    }
  }
  return { report, artifacts, sources };
}

async function importReviewed({ sourceIds } = {}) {
  const currentBytes = await readFile(MANIFEST);
  const current = validateManifest(JSON.parse(currentBytes));
  await checkManifest(current);
  // Discovery/compile/licensing failures are reported, but transport/hash errors
  // abort the update rather than silently publishing a smaller inventory.
  const { report, artifacts, sources } = await discoverReviewed({ sourceIds });
  if (!artifacts.length) throw Error('Discovery yielded no reviewed rules');
  const bundle = `reviewed_${Date.now()}_${randomBytes(4).toString('hex')}`;
  const directory = resolve(EXT, 'data/yara/bundles', bundle);
  await mkdir(directory, { recursive: false });
  let activated = false;
  try {
    const next = structuredClone(current);
    const pathFor = name => `data/yara/bundles/${bundle}/${name}`;
    const put = async (name, bytes) => {
      const path = pathFor(name);
      await writeFile(resolve(EXT, path), bytes);
      return { path, bytes: bytes.length, sha256: hash(bytes) };
    };
    // Preserve the already-reviewed original RL + local baseline; added sources
    // are regenerated from the catalog, preventing duplication on later refreshes.
    next.files = [];
    next.sources = [];
    const regenerated = new Set(sources.map(s => s.source.id));
    for (const source of current.sources.filter(s => !regenerated.has(s.id))) {
      const files = current.files.filter(f => f.sourceId === source.id);
      const clone = structuredClone(source);
      const lic = source.id === 'reversinglabs'
        ? await download(RL_BASE + 'LICENSE', source.licenseFile.sha256) : await load(source.licenseFile.path);
      clone.licenseFile = await put('LICENSE.' + source.id, lic);
      next.sources.push(clone);
      for (const file of files) {
        const bytes = file.url && !file.transform ? await download(file.url, file.sha256) : await load(file.path);
        const suffix = hash(Buffer.from(file.ruleIds[0])).slice(0, 10);
        next.files.push({ ...file, ...await put(`${source.id}_${file.ruleIds[0]}_${suffix}.yar`, bytes) });
      }
    }
    for (const { source, licenseBytes } of sources) {
      next.sources.push({ id: source.id, name: source.name, repository: 'https://github.com/' + source.repository,
        revision: source.revision, license: source.license, review: source.review,
        licenseFile: await put('LICENSE.' + source.id, licenseBytes), ruleCount: artifacts.filter(a => a.sourceId === source.id).length });
    }
    for (const { bytes, ...artifact } of artifacts) {
      const suffix = hash(Buffer.from(artifact.ruleIds[0])).slice(0, 10);
      next.files.push({ ...artifact, ...await put(`${artifact.sourceId}_${artifact.ruleIds[0]}_${suffix}.yar`, bytes) });
    }
    next.cveMap = await put('cve_map.json', await load(current.cveMap.path));
    if (sourceIds && current.discoveryReport) {
      const prior = JSON.parse(new TextDecoder().decode(await load(current.discoveryReport.path)));
      report.retainedSources = [...prior.sources, ...(prior.retainedSources ?? [])].filter(s => !regenerated.has(s.id));
      report.retainedRuleCount = next.files.filter(f => !regenerated.has(f.sourceId) && !['reversinglabs', 'olta'].includes(f.sourceId)).length;
      report.scope = 'Selected-source refresh; see retainedSources for previous reviewed decisions';
    }
    next.discoveryReport = await put('discovery_report.json', Buffer.from(JSON.stringify(report, null, 2) + '\n'));
    next.ruleCount = next.files.length;
    next.limits.maxStoredMatchesPerPattern = 4096;
    next.bundleVersion = bundle;
    next.createdAt = new Date().toISOString();
    next.previousBundleVersion = current.bundleVersion;
    next.policy.coverage = 'Reviewed local MIT/DRL family and document/script subset; detailed source coverage and exclusions in discovery report. Generic and unvalidated family rules are hunting-only.';
    const result = await checkManifest(next);
    await activate(next, currentBytes);
    activated = true;
    await atomicWrite(DISCOVERY_PATH, JSON.stringify(report, null, 2) + '\n');
    return { action: 'import-reviewed', ...result, discovery: report.totals, previousGood: current.bundleVersion };
  } finally { if (!activated) await rm(directory, { recursive: true, force: true }); }
}

export async function checkManifest(manifest, { files = new Map() } = {}) {
  validateManifest(manifest);
  const engine = createYaraEngine({ loadAsset: async path => {
    if (path === 'data/yara_manifest.json') return new TextEncoder().encode(JSON.stringify(manifest));
    return files.get(path) ?? await load(path);
  } });
  try {
    const result = await engine.initialize();
    if (result.status !== 'ready') throw Error(JSON.stringify(result.errors));
    return result;
  } finally { await engine.dispose(); }
}

async function atomicWrite(path, bytes) {
  await mkdir(dirname(path), { recursive: true });
  const temporary = `${path}.tmp-${randomBytes(6).toString('hex')}`;
  try {
    await writeFile(temporary, bytes, { flag: 'wx' });
    await rename(temporary, path);
  } finally { await rm(temporary, { force: true }); }
}

// The sole activation point is one atomic manifest replacement. Existing bundle
// directories and vendor code are immutable; failed updates leave active intact.
async function activate(manifest, previousBytes) {
  if (previousBytes) await atomicWrite(PREVIOUS, previousBytes);
  await atomicWrite(MANIFEST, JSON.stringify(manifest, null, 2) + '\n');
}

async function bootstrap() {
  try { await readFile(MANIFEST); throw Error('Manifest already exists; use --check or --refresh'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  const files = [];
  for (const [remote, sha, id, family] of RL_RULES) {
    const path = BASELINE + remote.split('/').at(-1).replace(/\.yara$/, '.yar');
    const bytes = await download(RL_BASE + 'yara/' + remote, sha);
    await writeFile(resolve(EXT, path), bytes);
    files.push({ ...await descriptor(path, sha), namespace: 'reversinglabs', ruleIds: [id], sourceId: 'reversinglabs',
      url: RL_BASE + 'yara/' + remote, confidence: 'high', severity: 'high', category: 'malware_family', family, classification: 'family_signature' });
  }
  const licensePath = BASELINE + 'LICENSE.reversinglabs';
  const licenseHash = '8ac378a5a6716e1aef984c2ea50cbeb28d9a2f0a871846875245f71a02d023fc';
  await writeFile(resolve(EXT, licensePath), await download(RL_BASE + 'LICENSE', licenseHash));
  for (const [name, id, confidence, category] of OWN_RULES) {
    files.push({ ...await descriptor(BASELINE + name), namespace: 'olta', ruleIds: [id], sourceId: 'olta',
      confidence, severity: confidence === 'low' ? 'low' : 'medium', category, classification: 'structural' });
  }
  const engineFiles = [];
  for (const [name, sha] of Object.entries(ENGINE_FILES)) engineFiles.push(await descriptor('vendor/yara-x/' + name, sha));
  engineFiles.push(await descriptor('vendor/yara-x/PROVENANCE.json'));
  const manifest = {
    schemaVersion: 1, bundleVersion: '20261127-v1', createdAt: '2026-11-27T00:00:00Z', ruleCount: files.length,
    engine: { name: '@virustotal/yara-x', version: '1.25.0', license: 'BSD-3-Clause',
      gitHead: 'ae2d36586f36726d268d634437ec23c701d941f2',
      npmIntegrity: 'sha512-EGTlU1zsvXbpgn5o5iXxIq8p8CwTrb2R6BI6MwWGCIzeECPvKqUGpr3sREqghpzt/pn75yz3bJStlgMdGZv9Fg==', files: engineFiles },
    limits: { maxArtifactBytes: 16 * 1024 ** 2, timeoutMs: 250, timeoutEnforcedByWasm: false,
      requiresWorkerDeadline: true, maxMatchesPerPattern: 3, maxReportedMatches: 32 },
    sources: [
      { id: 'reversinglabs', name: 'ReversingLabs YARA Rules', repository: 'https://github.com/reversinglabs/reversinglabs-yara-rules',
        revision: RL_COMMIT, license: 'MIT', licenseFile: await descriptor(licensePath, licenseHash), ruleCount: RL_RULES.length },
      { id: 'olta', name: 'OltaAvcisi structural attachment rules', revision: '20261127-v1', license: 'MIT',
        licenseFile: await descriptor(BASELINE + 'LICENSE.olta'), ruleCount: OWN_RULES.length }
    ],
    files, cveMap: await descriptor(BASELINE + 'cve_map.json'),
    policy: { noMatchMeansSafe: false, extensionBasedFamilyAttribution: false, structuralRulesAreMalicious: false,
      cveResult: 'Reviewed rule associations only; exploitation is never confirmed by YARA alone',
      coverage: 'Six focused payload family signatures and six structural document/script rules; no XWorm signature. Raw and caller-extracted bytes require separate scan calls.' }
  };
  const result = await checkManifest(manifest);
  await activate(manifest);
  return { action: 'bootstrap', ...result };
}

async function refresh({ sourceIds } = {}) {
  const active = JSON.parse(await readFile(MANIFEST));
  if (active.discoveryReport || sourceIds) return importReviewed({ sourceIds });
  const previousBytes = await readFile(MANIFEST);
  const current = validateManifest(JSON.parse(previousBytes));
  // Verify the current inventory before deriving a new one. Repairing a broken
  // package requires restoring the checked-in files, not blessing changed bytes.
  await checkManifest(current);
  const bundle = `update_${Date.now()}_${randomBytes(4).toString('hex')}`;
  const directory = resolve(EXT, 'data/yara/bundles', bundle);
  await mkdir(directory, { recursive: false });
  let activated = false;
  try {
    const next = structuredClone(current);
    const dataAssets = [...next.sources.map(s => s.licenseFile), next.cveMap, ...next.files];
    for (const asset of dataAssets) {
      const oldPath = asset.path;
      const basename = oldPath.split('/').at(-1);
      const newPath = `data/yara/bundles/${bundle}/${basename}`;
      const bytes = asset.url ? await download(asset.url, asset.sha256)
        : asset === next.sources.find(s => s.id === 'reversinglabs')?.licenseFile
          ? await download(RL_BASE + 'LICENSE', asset.sha256) : await load(oldPath);
      if (hash(bytes) !== asset.sha256) throw Error('Source hash mismatch: ' + oldPath);
      await writeFile(resolve(EXT, newPath), bytes);
      asset.path = newPath;
    }
    next.bundleVersion = bundle;
    next.createdAt = new Date().toISOString();
    next.previousBundleVersion = current.bundleVersion;
    const result = await checkManifest(next);
    await activate(next, previousBytes);
    activated = true;
    return { action: 'refresh', ...result, previousGood: current.bundleVersion };
  } finally {
    if (!activated) await rm(directory, { recursive: true, force: true });
  }
}

async function rollback() {
  const previous = await readFile(PREVIOUS);
  const manifest = JSON.parse(previous);
  const result = await checkManifest(manifest);
  // Keep previous good as a durable recovery point, even if active is damaged.
  await atomicWrite(MANIFEST, previous);
  return { action: 'rollback', ...result };
}

export async function main(args = process.argv.slice(2)) {
  const mode = args[0] ?? '--check';
  const selected = args[1] === '--source' && args[2] ? args[2].split(',') : undefined;
  if ((args.length > 1 && !(['--discover', '--check', '--refresh'].includes(mode) && selected && args.length === 3)) ||
      !['--check', '--bootstrap', '--refresh', '--rollback', '--discover', '--import-reviewed'].includes(mode)) {
    throw Error('Usage: node tools/update_yara.mjs [--check|--refresh|--discover] [--source id,...] or --rollback|--import-reviewed');
  }
  if (mode === '--check') {
    const manifest = JSON.parse(await readFile(MANIFEST));
    if (selected) {
      if (selected.some(id => !manifest.sources.some(s => s.id === id))) throw Error('Unknown installed source');
      manifest.sources = manifest.sources.filter(s => selected.includes(s.id));
      manifest.files = manifest.files.filter(f => selected.includes(f.sourceId));
      manifest.ruleCount = manifest.files.length;
    }
    return { action: 'check', scope: selected ?? 'all', ...await checkManifest(manifest) };
  }
  await mkdir(dirname(LOCK_PATH), { recursive: true });
  await writeFile(LOCK_PATH, String(process.pid), { flag: 'wx' });
  try {
    if (mode === '--discover') {
      const { report } = await discoverReviewed({ sourceIds: selected });
      await atomicWrite(DISCOVERY_PATH, JSON.stringify(report, null, 2) + '\n');
      return { action: 'discover', ...report.totals, report: 'extension/data/yara/discovery_report.json' };
    }
    if (mode === '--import-reviewed') return importReviewed();
    return mode === '--bootstrap' ? await bootstrap() : mode === '--rollback' ? await rollback() : await refresh({ sourceIds: selected });
  } finally { await rm(LOCK_PATH, { force: true }); }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().then(result => console.log(JSON.stringify(result, null, 2))).catch(error => {
    console.error('YARA update rejected; active manifest was not replaced:', error.message);
    process.exitCode = 1;
  });
}
