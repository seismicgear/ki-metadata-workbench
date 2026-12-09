'use strict';
const { join, basename, posix } = require('node:path');
const { readdir } = require('node:fs/promises');
const { absolute, openFile, directoryInventory } = require('./pq-files.cjs');
const { verifyRelease, verifyRootStatement, positive } = require('./pq-release.cjs');
const { parseCanonical, canonicalBytes, exactObject, isSha256, isSha512,
  requireAuthority, authorityRejected } = require('./pq-wire.cjs');

const JSON_LIMIT = 16 * 1024 * 1024;
const FILE_LIMIT = 4 * 1024 * 1024 * 1024;
const TOTAL_LIMIT = 32 * 1024 * 1024 * 1024;
const PRODUCT = 'metadata', PACKAGE = 'ki-metadata-workbench';
const APP_ID = 'industries.kuykendall.metadata';
const KINDS = new Set(['application','executable','library','runtime','tool',
  'configuration','license','source','profile','asset']);

function relative(value, empty = false) {
  requireAuthority(typeof value === 'string' && value.length <= 1024 &&
    !/[\x00-\x1f\x7f\\:]/.test(value) && (empty && value === '' ||
    value.length > 0 && !value.startsWith('/') && value.split('/').every(part => part && part !== '.' && part !== '..')));
  return value;
}
function filename(value) {
  relative(value); requireAuthority(basename(value) === value && !value.includes('/')); return value;
}
function fileIdentity(value, { path = false, maximum = FILE_LIMIT, extra = [] } = {}) {
  requireAuthority(exactObject(value, ['fileName','bytes','sha256','sha512', ...extra]) &&
    Number.isSafeInteger(value.bytes) && value.bytes > 0 && value.bytes <= maximum &&
    isSha256(value.sha256) && isSha512(value.sha512));
  (path ? relative : filename)(value.fileName); return value;
}
function identities(values, maximum, options) {
  requireAuthority(Array.isArray(values) && values.length > 0 && values.length <= maximum);
  const names = new Set();
  for (const value of values) {
    fileIdentity(value, options); requireAuthority(!names.has(value.fileName)); names.add(value.fileName);
  }
  return values;
}
function common(value, version) {
  requireAuthority(value.product === PRODUCT && value.packageName === PACKAGE &&
    value.appId === APP_ID && value.version === version && value.architecture === 'x64');
}
function inventory(value, row, version) {
  requireAuthority(exactObject(value, ['schema','schemaVersion','product','packageName','appId','version',
    'platform','architecture','files','directories','entryPoints','tools']) &&
    value.schema === 'ki.metadata.runtime-inventory.v1' && value.schemaVersion === 1 &&
    value.platform === row.platform && ['win32','linux'].includes(value.platform));
  common(value, version);
  requireAuthority(Array.isArray(value.files) && value.files.length > 0 && value.files.length <= 32768 &&
    Array.isArray(value.directories) && value.directories.length > 0 && value.directories.length <= 32768);
  const paths = new Map(), folded = new Set(), directories = new Set();
  const collision = path => value.platform === 'win32' ? path.toLowerCase() : path;
  let total = 0;
  for (const path of value.directories) {
    relative(path, true); const key = collision(path);
    requireAuthority(!folded.has(key)); folded.add(key); directories.add(path);
  }
  requireAuthority(directories.has(''));
  for (const row of value.files) {
    requireAuthority(exactObject(row, ['path','bytes','sha256','sha512','kind','role','link']) &&
      Number.isSafeInteger(row.bytes) && row.bytes >= 0 && row.bytes <= FILE_LIMIT &&
      isSha256(row.sha256) && isSha512(row.sha512) && KINDS.has(row.kind) &&
      (row.role === null || typeof row.role === 'string' && /^[a-z][a-z0-9:-]{0,127}$/.test(row.role)));
    relative(row.path); const key = collision(row.path);
    requireAuthority(!folded.has(key)); folded.add(key); paths.set(row.path, row);
    total += row.bytes; requireAuthority(Number.isSafeInteger(total) && total <= TOTAL_LIMIT);
    requireAuthority(row.link === null || typeof row.link === 'string' && row.link.length > 0 &&
      row.link.length <= 4096 && !/[\x00-\x1f\x7f\\:]/.test(row.link) && !row.link.startsWith('/'));
  }
  for (const path of [...directories, ...paths.keys()]) {
    if (path) requireAuthority(directories.has(posix.dirname(path) === '.' ? '' : posix.dirname(path)));
  }
  for (const [path, row] of paths) {
    if (row.link !== null) {
      const target = posix.normalize(posix.join(posix.dirname(path), row.link));
      relative(target); requireAuthority(paths.has(target) && paths.get(target).link === null);
    }
  }
  const entry = value.entryPoints;
  requireAuthority(exactObject(entry, ['electron','native','application','preload']) &&
    entry.application === 'resources/app.asar' && entry.preload === 'electron/preload.cjs');
  const suffix = value.platform === 'win32' ? '.exe' : '';
  requireAuthority(entry.electron === (value.platform === 'win32' ? 'KI Metadata Workbench.exe' : PACKAGE) &&
    entry.native === 'resources/bin/ki-meta' + suffix);
  for (const role of ['electron','native','application']) {
    const row = paths.get(entry[role]);
    requireAuthority(row && row.link === null && row.role === role &&
      row.kind === (role === 'application' ? 'application' : 'executable'));
  }
  requireAuthority(Array.isArray(value.tools) && value.tools.length === 3);
  const tools = new Set();
  for (const tool of value.tools) {
    requireAuthority(exactObject(tool, ['name','binary','root']) &&
      ['exiftool','ffmpeg','ffprobe'].includes(tool.name) && !tools.has(tool.name));
    tools.add(tool.name); relative(tool.binary); relative(tool.root);
    const expected = tool.name === 'exiftool' ? 'resources/bin/exiftool/exiftool' + suffix :
      'resources/bin/' + tool.name + suffix;
    requireAuthority(tool.binary === expected && tool.root ===
      (tool.name === 'exiftool' ? 'resources/bin/exiftool' : 'resources/bin') &&
      directories.has(tool.root) && paths.get(tool.binary)?.role === 'tool:' + tool.name &&
      paths.get(tool.binary)?.link === null);
  }
}
function documentShape(document, authority, channel, minimumReleaseEpoch) {
  requireAuthority(exactObject(document, ['schemaVersion','authority','product','packageName','appId',
    'productName','version','channel','platform','architecture','publishedAt','expiresAt','releaseEpoch',
    'minimumReleaseEpoch','minimumAcceptedEpoch','source','packages','runtimeInventory','provenance','evidence']) &&
    document.schemaVersion === 1 && document.channel === channel && document.platform === 'multi' &&
    document.productName === 'KI Metadata Workbench' && /^\d+\.\d+\.\d+$/.test(document.version));
  common(document, document.version);
  positive(minimumReleaseEpoch); positive(document.releaseEpoch); positive(document.minimumReleaseEpoch);
  requireAuthority(document.releaseEpoch >= minimumReleaseEpoch &&
    document.minimumReleaseEpoch <= document.releaseEpoch &&
    exactObject(document.minimumAcceptedEpoch, ['rootEpoch','issuerEpoch','trustEpoch']));
  for (const key of ['rootEpoch','issuerEpoch','trustEpoch']) {
    positive(document.minimumAcceptedEpoch[key]);
    requireAuthority(document.minimumAcceptedEpoch[key] <= authority.policy[key]);
  }
  requireAuthority(exactObject(document.source, ['revision','lockfiles']) &&
    /^[a-f0-9]{40}$/.test(document.source.revision));
  identities(document.source.lockfiles, 16, {path: true, maximum: JSON_LIMIT});
  requireAuthority(document.source.lockfiles.length === 3 &&
    ['package-lock.json','native/Cargo.lock','vendor/manifest.json'].every(
      name => document.source.lockfiles.some(row => row.fileName === name)));
  identities(document.packages, 8, {extra:['id','format']});
  const prefix = 'KI-Metadata-Workbench-' + document.version;
  const expected = new Map([
    ['portable', [prefix + '-Windows-x64-Portable.exe','portable']],
    ['nsis', [prefix + '-Windows-x64-Setup.exe','nsis']],
    ['source', [prefix + '-Source.zip','zip']],
    ['appimage', [prefix + '-Linux-x64.AppImage','appimage']],
    ['deb', [prefix + '-Linux-x64.deb','deb']],
  ]);
  requireAuthority(document.packages.length === expected.size);
  for (const row of document.packages) {
    const match = expected.get(row.id);
    requireAuthority(match && row.fileName === match[0] && row.format === match[1]); expected.delete(row.id);
  }
  requireAuthority(expected.size === 0);
  fileIdentity(document.runtimeInventory, {maximum: JSON_LIMIT});
  requireAuthority(document.runtimeInventory.fileName === 'PQC_RUNTIME_INVENTORY.json');
  fileIdentity(document.provenance, {maximum: JSON_LIMIT});
  requireAuthority(document.provenance.fileName === 'BUILD_PROVENANCE.json');
  identities(document.evidence, 32, {maximum: JSON_LIMIT});
}

async function verifyReleaseFiles({authority, channel, minimumReleaseEpoch, release, checkpoint,
  inventorySet, artifacts}) {
  const held = [], names = new Set(), fileNames = new Set(); let directory, closed = false, total = 0;
  const close = async () => {
    if (closed) return; closed = true;
    const results = await Promise.allSettled(held.map(file => file.close()));
    if (results.some(result => result.status === 'rejected')) throw authorityRejected();
  };
  try {
    [release, checkpoint, inventorySet, artifacts].forEach(absolute);
    requireAuthority(['stable','beta','employee'].includes(channel));
    directory = await directoryInventory(artifacts);
    const selected = async (path, expected, maximum) => {
      requireAuthority(held.length < 64);
      const file = await openFile(path, {maximum, ...(expected ? {
        bytes:expected.bytes,sha256:expected.sha256,sha512:expected.sha512} : {})});
      held.push(file); total += file.bytes;
      requireAuthority(total <= TOTAL_LIMIT); return file;
    };
    const packet = await selected(release, null, 1024 * 1024);
    const root = await selected(checkpoint, null, 256 * 1024);
    const envelope = parseCanonical(await packet.read(1024 * 1024), 1024 * 1024);
    const rootEnvelope = parseCanonical(await root.read(256 * 1024), 256 * 1024);
    const verified = verifyRelease(envelope, authority, {product:PRODUCT, channel});
    verifyRootStatement(authority, 'release-checkpoint', verified.bytes, rootEnvelope);
    const document = verified.document;
    documentShape(document, authority, channel, minimumReleaseEpoch);
    const setLease = await selected(inventorySet, document.runtimeInventory, JSON_LIMIT);
    if (inventorySet !== join(artifacts, document.runtimeInventory.fileName)) {
      await selected(join(artifacts, document.runtimeInventory.fileName), document.runtimeInventory, JSON_LIMIT);
    }
    const set = parseCanonical(await setLease.read(JSON_LIMIT), JSON_LIMIT);
    requireAuthority(exactObject(set, ['schema','schemaVersion','product','packageName','appId','version',
      'architecture','inventories']) && set.schema === 'ki.metadata.runtime-inventory-set.v1' && set.schemaVersion === 1);
    common(set, document.version);
    identities(set.inventories, 16, {maximum:JSON_LIMIT, extra:['platform']});
    const platforms = new Set();
    const selectArtifact = async (row, maximum) => {
      filename(row.fileName); requireAuthority(!names.has(row.fileName)); names.add(row.fileName);
      fileNames.add(row.fileName); return selected(join(artifacts, row.fileName), row, maximum);
    };
    for (const row of set.inventories) {
      requireAuthority(['win32','linux'].includes(row.platform) &&
        new RegExp('^PQC_RUNTIME_INVENTORY-' + row.platform + '-[a-z0-9-]+-x64\\.json$').test(row.fileName));
      platforms.add(row.platform);
      const file = await selectArtifact(row, JSON_LIMIT);
      inventory(parseCanonical(await file.read(JSON_LIMIT), JSON_LIMIT), row, document.version);
    }
    requireAuthority(platforms.size === 2);
    for (const row of document.packages) await selectArtifact(row, FILE_LIMIT);
    await selectArtifact(document.provenance, JSON_LIMIT);
    for (const row of document.evidence) await selectArtifact(row, JSON_LIMIT);
    fileNames.add(document.runtimeInventory.fileName);
    for (const name of ['PQC_RELEASE.json','PQC_RELEASE_ROOT.json','PQC_RELEASE_REQUEST.json',
      'PQC_RELEASE.ed25519.sig','PQC_RELEASE.ml-dsa-87.sig','SHA256SUMS.txt','SHA512SUMS.txt']) fileNames.add(name);
    const entries = await readdir(artifacts, {withFileTypes:true});
    requireAuthority(entries.length <= 64 && entries.every(entry => entry.isFile() && fileNames.has(entry.name)));
    const checkCurrent = async () => {
      requireAuthority(!closed);
      verifyRelease(envelope, authority, {product:PRODUCT, channel});
      verifyRootStatement(authority, 'release-checkpoint', verified.bytes, rootEnvelope);
      await directory.checkCurrent();
      for (const file of held) await file.checkCurrent();
    };
    await checkCurrent();
    // The caller retains its independently selected authority/floor lease.
    return Object.freeze({document,packetSha256:packet.sha256,packetSha512:packet.sha512,checkCurrent,close});
  } catch {
    await close().catch(() => {}); throw authorityRejected();
  }
}
module.exports = Object.freeze({verifyReleaseFiles});
