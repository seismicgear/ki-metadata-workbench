'use strict';
const { constants } = require('node:fs');
const { open, lstat, realpath, readdir, mkdir, unlink, rename, rmdir } = require('node:fs/promises');
const { dirname, resolve, isAbsolute, parse, join } = require('node:path');
const { createHash, randomBytes, timingSafeEqual } = require('node:crypto');
const { canonicalBytes, parseCanonical, digestBytes, isSha256, isSha512,
  requireAuthority, authorityRejected } = require('./pq-wire.cjs');

const MAX_FILE = 4 * 1024 * 1024 * 1024;
let windowsCustody;
const windowsAclCache = new Map();
function setWindowsCustody(verifier) {
  requireAuthority(process.platform === 'win32' && typeof verifier === 'function' && !windowsCustody);
  windowsCustody = verifier;
}
function equalPath(left, right) {
  const clean = value => value.replace(/^\\\\\?\\/, '');
  return process.platform === 'win32'
    ? clean(left).toLowerCase() === clean(right).toLowerCase() : left === right;
}
function absolute(path) {
  requireAuthority(typeof path === 'string' && isAbsolute(path) && path.length <= 4096 &&
    !path.includes('\0') && equalPath(resolve(path), path));
  if (process.platform === 'win32') requireAuthority(/^(?:\\\\\?\\)?[A-Za-z]:[\\/]/.test(path));
  return path;
}
function metadata(stat) {
  return [stat.dev, stat.ino, stat.mode, stat.uid, stat.gid, stat.nlink, stat.size,
    stat.mtimeNs, stat.ctimeNs, stat.birthtimeNs].map(String).join(':');
}
async function pathState(path, { directory = false, privateFile = false, bootstrap = false, ancestor = false } = {}) {
  absolute(path);
  const parents = [];
  let part = path;
  for (let depth = 0; ; depth++) {
    requireAuthority(depth <= 128);
    const info = await lstat(part, { bigint: true });
    requireAuthority(!info.isSymbolicLink() && (part === path ? directory ? info.isDirectory() : info.isFile() : info.isDirectory()));
    if (process.platform !== 'win32') {
      const uid = BigInt(process.geteuid());
      requireAuthority(info.uid === uid || info.uid === 0n);
      const mode = Number(info.mode) & 0o7777;
      const stickyRoot = info.isDirectory() && info.uid === 0n && (mode & 0o1000) !== 0;
      requireAuthority((mode & 0o022) === 0 || stickyRoot);
      if (part === path && privateFile) {
        requireAuthority(info.uid === uid && (mode & 0o077) === 0 &&
          (directory || info.nlink === 1n));
      }
    }
    parents.push({ path: part, stat: info,
      identity: [info.dev, info.ino, info.mode, info.uid, info.gid].map(String).join(':') });
    if (part === parse(part).root) break;
    part = dirname(part);
  }
  requireAuthority(equalPath(await realpath(path), path));
  if (process.platform === 'win32' && !bootstrap) {
    requireAuthority(windowsCustody);
    const custodyKey = [path,directory,privateFile,ancestor].join(':');
    const custodyIdentity = parents.map(row => row.identity + ':' + row.stat.ctimeNs).join('|');
    if (windowsAclCache.get(custodyKey) !== custodyIdentity) {
      await windowsCustody(path, { directory, privateFile, ancestor });
      if (windowsAclCache.size >= 65536) windowsAclCache.clear();
      windowsAclCache.set(custodyKey, custodyIdentity);
    }
  }
  return parents;
}
async function hashes(handle, length, signal) {
  const sha256 = createHash('sha256'), sha512 = createHash('sha512');
  const buffer = Buffer.alloc(Math.min(1024 * 1024, Math.max(1, length)));
  let position = 0;
  try {
    while (position < length) {
      signal?.throwIfAborted();
      const { bytesRead } = await handle.read(buffer, 0, Math.min(buffer.length, length - position), position);
      requireAuthority(bytesRead > 0);
      sha256.update(buffer.subarray(0, bytesRead)); sha512.update(buffer.subarray(0, bytesRead));
      position += bytesRead;
    }
    return { sha256: sha256.digest('hex'), sha512: sha512.digest('hex') };
  } finally { buffer.fill(0); }
}
class FileLease {
  #handle; #parents; #snapshot; #closed = false; #private; #bootstrap;
  constructor(path, handle, parents, digest, options) {
    this.path = path; this.bytes = Number(parents[0].stat.size);
    this.sha256 = digest.sha256; this.sha512 = digest.sha512;
    this.#handle = handle; this.#parents = parents; this.#snapshot = metadata(parents[0].stat);
    this.#private = options.privateFile === true; this.#bootstrap = options.bootstrap === true;
    Object.freeze(this);
  }
  async checkCurrent() {
    requireAuthority(!this.#closed);
    const parents = await pathState(this.path, { privateFile: this.#private, bootstrap: this.#bootstrap });
    requireAuthority(metadata(await this.#handle.stat({ bigint: true })) === this.#snapshot &&
      metadata(parents[0].stat) === this.#snapshot && parents.length === this.#parents.length);
    for (let index = 1; index < parents.length; index++) {
      requireAuthority(parents[index].identity === this.#parents[index].identity);
    }
  }
  async read(maximum, { signal } = {}) {
    signal?.throwIfAborted(); await this.checkCurrent();
    requireAuthority(Number.isSafeInteger(maximum) && maximum >= 0 && maximum <= 128 * 1024 * 1024 && this.bytes <= maximum);
    const bytes = Buffer.alloc(this.bytes);
    try {
      let position = 0;
      while (position < bytes.length) {
        signal?.throwIfAborted();
        const { bytesRead } = await this.#handle.read(bytes, position, Math.min(1024 * 1024, bytes.length - position), position);
        requireAuthority(bytesRead > 0); position += bytesRead;
      }
      const digest = digestBytes(bytes);
      requireAuthority(digest.sha256 === this.sha256 && digest.sha512 === this.sha512);
      await this.checkCurrent(); return bytes;
    } catch (error) { bytes.fill(0); throw error; }
  }
  async close() { if (!this.#closed) { this.#closed = true; await this.#handle.close(); } }
}
async function openFile(path, options = {}) {
  let handle;
  try {
    const maximum = options.maximum ?? MAX_FILE;
    requireAuthority(Number.isSafeInteger(maximum) && maximum >= 0 && maximum <= MAX_FILE);
    const parents = await pathState(path, options);
    const length = Number(parents[0].stat.size);
    requireAuthority(Number.isSafeInteger(length) && length <= maximum &&
      (options.bytes === undefined || options.bytes === length));
    handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    requireAuthority(metadata(await handle.stat({ bigint: true })) === metadata(parents[0].stat));
    const digest = await hashes(handle, length, options.signal);
    requireAuthority((options.sha256 === undefined || isSha256(options.sha256) && options.sha256 === digest.sha256) &&
      (options.sha512 === undefined || isSha512(options.sha512) && options.sha512 === digest.sha512));
    const lease = new FileLease(path, handle, parents, digest, options);
    await lease.checkCurrent(); return lease;
  } catch (error) {
    await handle?.close().catch(() => {});
    if (error?.name === 'AbortError') throw error;
    throw authorityRejected();
  }
}
async function readSelected(selection, maximum, options = {}) {
  requireAuthority(selection && isSha256(selection.sha256) &&
    (selection.sha512 === undefined || isSha512(selection.sha512)));
  const lease = await openFile(selection.path, { ...options, ...selection, maximum });
  try { return await lease.read(maximum, options); } finally { await lease.close(); }
}
async function assertPrivateDirectory(path) { await pathState(path, { directory: true, privateFile: true }); }
async function createPrivateDirectory(path) {
  absolute(path);
  if(process.platform==='win32'){
    requireAuthority(windowsCustody);
    await windowsCustody(path,{directory:true,privateFile:true,create:true,exclusive:true});
  }else{
    await pathState(dirname(path),{directory:true,ancestor:true});
    await mkdir(path,{mode:0o700});
  }
  await assertPrivateDirectory(path);await syncDirectory(dirname(path));
}
async function syncDirectory(path) {
  if (process.platform === 'win32') return;
  const handle = await open(path, constants.O_RDONLY | (constants.O_DIRECTORY ?? 0) | (constants.O_NOFOLLOW ?? 0));
  try { await handle.sync(); } finally { await handle.close(); }
}
async function createSecretFile(path,{privateParent=false}={}){
  absolute(path);
  if(privateParent)await assertPrivateDirectory(dirname(path));
  let handle;
  if(process.platform==='win32'){
    requireAuthority(windowsCustody);
    await windowsCustody(path,{privateFile:true,create:true,exclusive:true});
    const before=await lstat(path,{bigint:true});
    handle=await open(path,constants.O_RDWR|(constants.O_NOFOLLOW??0));
    try{requireAuthority(before.size===0n&&before.nlink===1n&&
      metadata(before)===metadata(await handle.stat({bigint:true})));
      await pathState(path,{privateFile:true});}
    catch(error){await handle.close();throw error;}
  }else{
    await pathState(dirname(path),{directory:true,ancestor:true});
    handle=await open(path,constants.O_RDWR|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),0o600);
    try{await pathState(path,{privateFile:true});}
    catch(error){await handle.close();throw error;}
  }
  return handle;
}
async function writeSecretNew(path,bytes){
  requireAuthority(bytes instanceof Uint8Array&&bytes.length>0&&bytes.length<=4*1024*1024);
  const handle=await createSecretFile(path);
  try{await handle.writeFile(bytes);await handle.sync();}
  finally{await handle.close();}
  await pathState(path,{privateFile:true});await syncDirectory(dirname(path));
}
async function writeNew(path, bytes) {
  absolute(path);requireAuthority(bytes instanceof Uint8Array&&bytes.length>0&&bytes.length<=4*1024*1024);
  const handle=await createSecretFile(path,{privateParent:true});
  try{await handle.writeFile(bytes);await handle.sync();}
  finally{await handle.close();}
  await pathState(path,{privateFile:true});await syncDirectory(dirname(path));
}
async function readPrivate(path, maximum = 4 * 1024 * 1024) {
  const lease = await openFile(path, { privateFile: true, maximum });
  try { return await lease.read(maximum); } finally { await lease.close(); }
}
async function optionalPrivate(path, maximum = 4 * 1024 * 1024) {
  try { await lstat(path); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  return readPrivate(path, maximum);
}
async function replacePrivate(path, expectedSha256, bytes) {
  const prior = await optionalPrivate(path);
  requireAuthority((prior ? digestBytes(prior).sha256 : null) === expectedSha256);
  const temporary = join(dirname(path), '.ki-metadata-' + randomBytes(24).toString('hex') + '.pending');
  await writeNew(temporary, bytes);
  const current = await optionalPrivate(path);
  requireAuthority((current ? digestBytes(current).sha256 : null) === expectedSha256);
  await rename(temporary, path); await syncDirectory(dirname(path));
}
async function removeExact(path, hash) {
  const bytes = await readPrivate(path, 65536);
  requireAuthority(digestBytes(bytes).sha256 === hash);
  await unlink(path); await syncDirectory(dirname(path));
}
function names(lock) {
  absolute(lock);
  return { gate: lock + '.gate', writer: lock + '.writer', readers: lock + '.readers', stop: lock + '.stop' };
}
async function ensureReaderDirectory(path) {
  try { await createPrivateDirectory(path); }
  catch (error) { try { await assertPrivateDirectory(path); } catch { throw error; } }
}
async function has(path) {
  try { await lstat(path); return true; } catch (error) { if (error?.code === 'ENOENT') return false; throw error; }
}
async function gate(lock, recoverySha256) {
  requireAuthority(recoverySha256 === undefined || isSha256(recoverySha256));
  const path = names(lock).gate;
  const bytes = canonicalBytes({ schema: 'ki.metadata.custody-gate.v1', nonce: randomBytes(32).toString('hex'), pid: process.pid,
    ...(recoverySha256 ? { recoverySha256 } : {}) });
  let acquired = false;
  for (let attempt = 0; attempt < 32; attempt++) {
    try { await writeNew(path, bytes); acquired = true; break; }
    catch (error) {
      if (error?.code !== 'EEXIST' || attempt === 31) throw authorityRejected();
      await new Promise(resolve => setTimeout(resolve, 5 + Math.min(attempt, 15)));
    }
  }
  requireAuthority(acquired);
  const hash = digestBytes(bytes).sha256;
  return { async check() { requireAuthority(digestBytes(await readPrivate(path, 65536)).sha256 === hash); },
    async close() { await removeExact(path, hash); } };
}
async function denyStopped(lock) { requireAuthority(!await has(names(lock).stop)); }
async function acquireReader(lock, binding) {
  const paths = names(lock); await assertPrivateDirectory(dirname(lock));
  await ensureReaderDirectory(paths.readers);
  const held = await gate(lock); let path, hash;
  try {
    await denyStopped(lock); requireAuthority(!await has(paths.writer));
    const count = await readdir(paths.readers); requireAuthority(count.length < 2048);
    path = join(paths.readers, randomBytes(32).toString('hex') + '.json');
    const bytes = canonicalBytes({ schema: 'ki.metadata.custody-reader.v1', version: 1,
      pid: process.pid, nonce: randomBytes(32).toString('hex'), binding });
    hash = digestBytes(bytes).sha256;
    await writeNew(path, bytes); await held.check();
  } finally { await held.close(); }
  let closed = false;
  return Object.freeze({
    async checkCurrent() {
      requireAuthority(!closed); await denyStopped(lock);
      requireAuthority(!await has(paths.writer) && digestBytes(await readPrivate(path, 65536)).sha256 === hash);
    },
    async close() { if (!closed) { await removeExact(path, hash); closed = true; } },
  });
}
async function acquireWriter(lock, { recoverySha256 } = {}) {
  requireAuthority(recoverySha256 === undefined || isSha256(recoverySha256));
  const paths = names(lock); await assertPrivateDirectory(dirname(lock));
  await ensureReaderDirectory(paths.readers);
  const held = await gate(lock,recoverySha256); let hash, acquired = false;
  try {
    requireAuthority(!await has(paths.writer) && (await readdir(paths.readers)).length === 0);
    const bytes = canonicalBytes({ schema: 'ki.metadata.custody-writer.v1', nonce: randomBytes(32).toString('hex'), pid: process.pid,
      ...(recoverySha256 ? {recoverySha256} : {}) });
    await writeNew(paths.writer, bytes); hash = digestBytes(bytes).sha256; acquired = true;
    await held.check();
  } finally { await held.close(); }
  requireAuthority(acquired); let closed = false;
  return Object.freeze({
    async checkCurrent() {
      requireAuthority(!closed && digestBytes(await readPrivate(paths.writer, 65536)).sha256 === hash &&
        (await readdir(paths.readers)).length === 0);
    },
    async close() { if (!closed) { await removeExact(paths.writer, hash); closed = true; } },
  });
}
async function publishStop(lock, statement) {
  const paths = names(lock), bytes = canonicalBytes(statement, 65536);
  const existing = await optionalPrivate(paths.stop, 65536);
  if (existing) requireAuthority(existing.equals(bytes));
  else await writeNew(paths.stop, bytes);
  return digestBytes(bytes).sha256;
}
async function clearStop(lock, expectedSha256) { await removeExact(names(lock).stop, expectedSha256); }
async function custodySnapshot(lock) {
  const paths = names(lock), result = { lock, gate: null, writer: null, stop: null, readers: [] };
  for (const name of ['gate', 'writer', 'stop']) {
    const bytes = await optionalPrivate(paths[name], 65536);
    if (bytes) result[name] = { sha256: digestBytes(bytes).sha256, value: parseCanonical(bytes, 65536) };
  }
  if (await has(paths.readers)) {
    await assertPrivateDirectory(paths.readers);
    const entries = (await readdir(paths.readers)).sort(); requireAuthority(entries.length <= 2048);
    for (const name of entries) {
      requireAuthority(/^[a-f0-9]{64}\.json$/.test(name));
      const bytes = await readPrivate(join(paths.readers, name), 65536);
      result.readers.push({ name, sha256: digestBytes(bytes).sha256, value: parseCanonical(bytes, 65536) });
    }
  }
  return result;
}
async function recoverCustody(lock, expectedSnapshot, verifyOwner, { resume = false, recoverySha256 } = {}) {
  await verifyOwner();
  const current = await custodySnapshot(lock);
  if (!resume) requireAuthority(canonicalBytes(current).equals(canonicalBytes(expectedSnapshot)));
  else {
    requireAuthority(current.lock === expectedSnapshot.lock && current.stop &&
      current.stop.sha256 === expectedSnapshot.stop?.sha256 &&
      current.readers.every(row => expectedSnapshot.readers.some(old => row.name === old.name && row.sha256 === old.sha256)));
    for (const name of ['gate','writer']) requireAuthority(!current[name] ||
      current[name].sha256 === expectedSnapshot[name]?.sha256 ||
      recoverySha256 && current[name]?.value?.recoverySha256 === recoverySha256);
  }
  const paths = names(lock);
  requireAuthority(expectedSnapshot.stop);
  for (const row of current.readers) await removeExact(join(paths.readers, row.name), row.sha256);
  for (const name of ['gate', 'writer']) if (current[name]) await removeExact(paths[name], current[name].sha256);
  await verifyOwner();
  // Stop remains until a separately authorized monotone state recovery completes.
}
async function directoryInventory(path, { allowLinks = false } = {}) {
  const state = await pathState(path, { directory: true });
  const rows = [];
  for (const entry of await readdir(path, { withFileTypes: true })) {
    requireAuthority(entry.isDirectory() || entry.isFile() || allowLinks && entry.isSymbolicLink());
    rows.push([entry.name, entry.isDirectory() ? 'directory' : entry.isSymbolicLink() ? 'link' : 'file']);
  }
  requireAuthority(rows.length <= 32768);
  rows.sort((a,b) => Buffer.compare(Buffer.from(a[0]), Buffer.from(b[0])));
  const identity = state[0].identity, bytes = canonicalBytes(rows);
  return Object.freeze({ path, async checkCurrent() {
    const now = await pathState(path, { directory: true }); requireAuthority(now[0].identity === identity);
    const current = [];
    for (const entry of await readdir(path, { withFileTypes: true })) {
      requireAuthority(entry.isDirectory() || entry.isFile() || allowLinks && entry.isSymbolicLink());
      current.push([entry.name, entry.isDirectory() ? 'directory' : entry.isSymbolicLink() ? 'link' : 'file']);
    }
    current.sort((a,b) => Buffer.compare(Buffer.from(a[0]), Buffer.from(b[0])));
    requireAuthority(current.length <= 32768 && canonicalBytes(current).equals(bytes));
  } });
}

module.exports = Object.freeze({ createSecretFile, writeSecretNew, setWindowsCustody, absolute, FileLease, openFile, readSelected, assertPrivateDirectory, createPrivateDirectory, syncDirectory, writeNew, readPrivate, replacePrivate, denyStopped, acquireReader, acquireWriter, publishStop, clearStop, custodySnapshot, recoverCustody, directoryInventory });
