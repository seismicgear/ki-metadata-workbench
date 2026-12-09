'use strict';
const { createPublicKey, createPrivateKey, generateKeyPairSync, sign, verify,
  randomBytes, hkdfSync, createCipheriv, createDecipheriv, timingSafeEqual } = require('node:crypto');
const { canonicalBytes, parseCanonical, base64Bytes, digestBytes, exactObject, requireAuthority,
  authorityRejected, KI_RELEASE_SUITE, KI_ROOT_SUITE } = require('./pq-wire.cjs');

const ALGORITHMS = Object.freeze({
  classical: Object.freeze({ name: 'ed25519', signatureBytes: 64 }),
  postQuantum: Object.freeze({ name: 'ml-dsa-87', signatureBytes: 4627 }),
  hashBased: Object.freeze({ name: 'slh-dsa-sha2-256s', signatureBytes: 29792 }),
});
const LEAVES = Object.freeze(['classical', 'postQuantum']);
const ROOTS = Object.freeze([...LEAVES, 'hashBased']);
const CAPSULE_DOMAIN = Buffer.from('KI-METADATA-SIGNING-CUSTODY\0v1\0');
const PRIVATE_MAGIC = Buffer.from('KIOCRKEY1');

function requireCryptoProvider() {
  requireAuthority(process.release?.name === 'node' && process.versions.node === '24.24.0' &&
    process.versions.openssl === '3.5.10');
}
function urlBytes(value, maximum) {
  requireAuthority(typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value) &&
    value.length <= Math.ceil(maximum / 3) * 4);
  const bytes = Buffer.from(value, 'base64url');
  requireAuthority(bytes.length <= maximum && bytes.toString('base64url') === value);
  return bytes;
}
function publicKey(role, record) {
  requireCryptoProvider();
  requireAuthority(ALGORITHMS[role] && exactObject(record, ['keyId', 'publicSpki']));
  const der = urlBytes(record.publicSpki, 16384);
  requireAuthority(digestBytes(der).sha256 === record.keyId);
  try {
    const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
    requireAuthority(key.asymmetricKeyType === ALGORITHMS[role].name);
    const encoded = key.export({ type: 'spki', format: 'der' });
    requireAuthority(encoded.length === der.length && timingSafeEqual(encoded, der));
    return key;
  } catch { throw authorityRejected(); }
}
function publicRecord(key, role) {
  requireCryptoProvider();
  const publicPart = key.type === 'public' ? key : createPublicKey(key);
  requireAuthority(publicPart.asymmetricKeyType === ALGORITHMS[role]?.name);
  const der = publicPart.export({ type: 'spki', format: 'der' });
  return { keyId: digestBytes(der).sha256, publicSpki: der.toString('base64url') };
}
function verifySignatures(bytes, signatures, records, { root = false, standard = false } = {}) {
  requireCryptoProvider();
  requireAuthority(bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= 4 * 1024 * 1024);
  const roles = root ? ROOTS : LEAVES;
  requireAuthority(exactObject(signatures, roles));
  let accepted = true;
  for (const role of roles) {
    try {
      const expected = ALGORITHMS[role].signatureBytes;
      const signature = standard ? base64Bytes(signatures[role], expected) : urlBytes(signatures[role], expected);
      const key = publicKey(role, records[role]);
      accepted = verify(null, bytes, key, signature) && signature.length === expected && accepted;
    } catch { accepted = false; }
  }
  requireAuthority(accepted);
}
function signBytes(bytes, keys, { root = false, standard = false } = {}) {
  requireCryptoProvider();
  requireAuthority(bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= 4 * 1024 * 1024);
  const signatures = {};
  for (const role of root ? ROOTS : LEAVES) {
    const key = keys[role];
    requireAuthority(key?.type === 'private' && key.asymmetricKeyType === ALGORITHMS[role].name);
    const signature = sign(null, bytes, key);
    requireAuthority(signature.length === ALGORITHMS[role].signatureBytes);
    signatures[role] = signature.toString(standard ? 'base64' : 'base64url');
  }
  return signatures;
}
function generateSigningKeys({ root = false } = {}) {
  requireCryptoProvider();
  const keys = {}, records = {};
  for (const role of root ? ROOTS : LEAVES) {
    const { privateKey } = generateKeyPairSync(ALGORITHMS[role].name);
    keys[role] = privateKey; records[role] = publicRecord(privateKey, role);
  }
  return { keys, records };
}
function packKeys(keys, root) {
  const parts = [PRIVATE_MAGIC], privateParts = [];
  try {
    for (const role of ROOTS) {
      const key = keys[role];
      requireAuthority(role === 'hashBased' && !root ? !key : key?.asymmetricKeyType === ALGORITHMS[role].name);
      const der = key ? key.export({ type: 'pkcs8', format: 'der' }) : Buffer.alloc(0);
      requireAuthority(der.length <= 32768);
      privateParts.push(der);
      const length = Buffer.alloc(4); length.writeUInt32BE(der.length);
      parts.push(length, der);
    }
    return Buffer.concat(parts);
  } finally { for (const bytes of privateParts) bytes.fill(0); }
}
function unpackKeys(bytes, records, root) {
  requireAuthority(bytes.length >= PRIVATE_MAGIC.length + 12 &&
    bytes.subarray(0, PRIVATE_MAGIC.length).equals(PRIVATE_MAGIC));
  let offset = PRIVATE_MAGIC.length;
  const keys = {};
  for (const role of ROOTS) {
    requireAuthority(offset + 4 <= bytes.length);
    const length = bytes.readUInt32BE(offset); offset += 4;
    requireAuthority(length <= 32768 && offset + length <= bytes.length);
    if (role === 'hashBased' && !root) requireAuthority(length === 0);
    else {
      requireAuthority(length > 0);
      const key = createPrivateKey({ key: bytes.subarray(offset, offset + length), format: 'der', type: 'pkcs8' });
      const record = publicRecord(key, role);
      requireAuthority(record.keyId === records[role]?.keyId && record.publicSpki === records[role]?.publicSpki);
      keys[role] = key;
    }
    offset += length;
  }
  requireAuthority(offset === bytes.length);
  return keys;
}
function sealSigningKeys(keys, unlock, binding, { root = false } = {}) {
  requireCryptoProvider();
  requireAuthority(unlock instanceof Uint8Array && unlock.length === 32);
  const salt = randomBytes(32), nonce = randomBytes(12);
  const context = { schema: 'ki.metadata.signing-custody.v1', version: 1,
    suite: root ? KI_ROOT_SUITE : KI_RELEASE_SUITE, binding };
  const aad = canonicalBytes(context, 65536);
  const key = Buffer.from(hkdfSync('sha512', unlock, salt, Buffer.concat([CAPSULE_DOMAIN, aad]), 32));
  let plaintext;
  try {
    plaintext = packKeys(keys, root);
    const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return canonicalBytes({ context, salt: salt.toString('base64'), nonce: nonce.toString('base64'),
      ciphertext: ciphertext.toString('base64'), tag: cipher.getAuthTag().toString('base64') }, 262144);
  } finally { key.fill(0); plaintext?.fill(0); }
}
function openSigningKeys(encoded, unlock, binding, records, { root = false } = {}) {
  requireCryptoProvider();
  requireAuthority(unlock instanceof Uint8Array && unlock.length === 32);
  const capsule = parseCanonical(encoded, 262144);
  requireAuthority(exactObject(capsule, ['context', 'salt', 'nonce', 'ciphertext', 'tag']));
  const expected = { schema: 'ki.metadata.signing-custody.v1', version: 1,
    suite: root ? KI_ROOT_SUITE : KI_RELEASE_SUITE, binding };
  const aad = canonicalBytes(expected, 65536);
  requireAuthority(canonicalBytes(capsule.context, 65536).equals(aad));
  const salt = base64Bytes(capsule.salt, 32), nonce = base64Bytes(capsule.nonce, 12);
  const tag = base64Bytes(capsule.tag, 16), ciphertext = base64Bytes(capsule.ciphertext, 131072);
  requireAuthority(salt.length === 32 && nonce.length === 12 && tag.length === 16);
  const key = Buffer.from(hkdfSync('sha512', unlock, salt, Buffer.concat([CAPSULE_DOMAIN, aad]), 32));
  let plaintext, partial, final;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    decipher.setAAD(aad); decipher.setAuthTag(tag);
    partial = decipher.update(ciphertext);
    final = decipher.final();
    plaintext = Buffer.concat([partial, final]);
    return unpackKeys(plaintext, records, root);
  } catch { throw authorityRejected(); }
  finally { key.fill(0); plaintext?.fill(0); partial?.fill(0); final?.fill(0); }
}

module.exports = Object.freeze({ ALGORITHMS, requireCryptoProvider, publicKey, publicRecord, verifySignatures, signBytes, generateSigningKeys, sealSigningKeys, openSigningKeys });
