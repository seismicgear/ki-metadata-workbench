'use strict';
const { createHash, timingSafeEqual } = require('node:crypto');
const { TextDecoder } = require('node:util');

const KI_RELEASE_SUITE = 'Ed25519+ML-DSA-87';
const KI_ROOT_SUITE = 'Ed25519+ML-DSA-87+SLH-DSA-SHA2-256s';
const MAX_AUTHORITY_BYTES = 4 * 1024 * 1024;
const MAX_CANONICAL_BYTES = 32 * 1024 * 1024;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function string(value) {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const low = value.charCodeAt(++index);
      if (!(low >= 0xdc00 && low <= 0xdfff)) throw new Error('Invalid canonical string');
    } else if (code >= 0xdc00 && code <= 0xdfff) throw new Error('Invalid canonical string');
  }
  return JSON.stringify(value);
}

// This is the shared KI release canonicalization: UTF-8 key ordering,
// safe integer values and UTF-8, without a trailing line feed.
function canonicalBytes(value, maximum = MAX_AUTHORITY_BYTES) {
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_CANONICAL_BYTES) {
    throw new Error('Invalid canonical byte bound');
  }
  let count = 0;
  const write = (value, depth) => {
    if (++count > (maximum > MAX_AUTHORITY_BYTES ? 1000000 : 100000) || depth > 32) throw new Error('Canonical object exceeds its bound');
    if (value === null) return 'null';
    if (typeof value === 'string') return string(value);
    if (typeof value === 'boolean') return value ? 'true' : 'false';
    if (typeof value === 'number') {
      if (!Number.isSafeInteger(value) || Object.is(value, -0)) throw new Error('Canonical safe integer required');
      return String(value);
    }
    if (Array.isArray(value)) {
      if (value.length > 32768) throw new Error('Canonical array exceeds its bound');
      return '[' + value.map(entry => write(entry, depth + 1)).join(',') + ']';
    }
    if (!value || typeof value !== 'object' ||
        ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new Error('Canonical object required');
    const keys = Object.keys(value).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    if (keys.length > 32768) throw new Error('Canonical object exceeds its bound');
    return '{' + keys.map(key => string(key) + ':' + write(value[key], depth + 1)).join(',') + '}';
  };
  const result = Buffer.from(write(value, 0), 'utf8');
  if (result.length > maximum) throw new Error('Canonical bytes exceed their bound');
  return result;
}

function parseCanonical(bytes, maximum = MAX_AUTHORITY_BYTES) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > maximum) {
    throw new Error('Canonical wire bound');
  }
  const value = JSON.parse(utf8.decode(bytes));
  const encoded = canonicalBytes(value, maximum);
  if (encoded.length !== bytes.length || !timingSafeEqual(encoded, bytes)) {
    throw new Error('Noncanonical or duplicate-key authority document');
  }
  return value;
}

function digestBytes(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new Error('Digest bytes required');
  return { sha256: createHash('sha256').update(bytes).digest('hex'),
    sha512: createHash('sha512').update(bytes).digest('hex') };
}
function isSha256(value) { return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value); }
function isSha512(value) { return typeof value === 'string' && /^[a-f0-9]{128}$/.test(value); }
function base64Bytes(value, maximum) {
  if (typeof value !== 'string' || !Number.isSafeInteger(maximum) || maximum < 1 ||
      value.length > Math.ceil(maximum / 3) * 4 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error('Bounded canonical base64 required');
  }
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length > maximum || bytes.toString('base64') !== value) throw new Error('Canonical base64 required');
  return bytes;
}

function authorityRejected() {
  const error = new Error('Current native authority rejected the operation');
  error.code = 'WORKBENCH_AUTHORITY_REJECTED';
  return error;
}
function requireAuthority(value) { if (!value) throw authorityRejected(); }
function exactObject(value, names) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
}

module.exports = Object.freeze({ KI_RELEASE_SUITE, KI_ROOT_SUITE, MAX_AUTHORITY_BYTES, canonicalBytes, parseCanonical, digestBytes, isSha256, isSha512, base64Bytes, authorityRejected, requireAuthority, exactObject });
