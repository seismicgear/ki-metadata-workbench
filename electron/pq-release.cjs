'use strict';
const { randomBytes } = require('node:crypto');
const { canonicalBytes, parseCanonical, base64Bytes, digestBytes, exactObject,
  requireAuthority, KI_RELEASE_SUITE, KI_ROOT_SUITE, isSha256, isSha512 } = require('./pq-wire.cjs');
const { publicKey, publicRecord, verifySignatures, signBytes } = require('./pq-crypto.cjs');

const ROOT_ROLES = ['classical', 'postQuantum', 'hashBased'];
const LEAF_ROLES = ['classical', 'postQuantum'];
const ROOT_DOMAIN = Buffer.from('KI-STORE-RELEASE-ISSUER-DELEGATION\0v1\0');
const CHECKPOINT_DOMAIN = Buffer.from('KI-METADATA-ROOT-STATEMENT\0v1\0');
function nowSeconds() { return Math.floor(Date.now() / 1000); }
function positive(value) { requireAuthority(Number.isSafeInteger(value) && value > 0); return value; }
function identifiers(values) {
  requireAuthority(Array.isArray(values) && values.length <= 256);
  const ids = new Set();
  for (const value of values) {
    requireAuthority(typeof value === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(value) && !ids.has(value)); ids.add(value);
  }
  return ids;
}
function identifier(value) { return typeof value === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(value); }
function rootFingerprint(roots) {
  const fields = ['schema','scopeId','epoch','revokedKeyIds','classical','postQuantum','hashBased'];
  requireAuthority(exactObject(roots, fields) && roots.schema === 'ki.release-offline-roots.v1' &&
    /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(roots.scopeId));
  positive(roots.epoch); identifiers(roots.revokedKeyIds);
  const ordered = Object.fromEntries(fields.map(field => [field, roots[field]]));
  return digestBytes(Buffer.from(JSON.stringify(ordered) + '\n')).sha256;
}
function rootRecords(roots) {
  const result = {};
  for (const role of ROOT_ROLES) {
    const value = roots[role];
    requireAuthority(typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value));
    const bytes = Buffer.from(value, 'base64url');
    requireAuthority(bytes.toString('base64url') === value && bytes.length <= 16384);
    result[role] = { keyId: digestBytes(bytes).sha256, publicSpki: value };
    publicKey(role, result[role]);
  }
  return result;
}
function requirePolicySuccessor(previous, policy) {
  requireAuthority(exactObject(policy, ['schema','tenant','scopeId','rootsSha256','certificateSha256',
    'rootEpoch','issuerEpoch','trustEpoch','revokedKeyIds']) &&
    policy.schema === 'ki.store.release-policy.v1' && identifier(policy.tenant) &&
    identifier(policy.scopeId) && isSha256(policy.rootsSha256) && isSha256(policy.certificateSha256));
  for (const name of ['rootEpoch','issuerEpoch','trustEpoch']) positive(policy[name]);
  const revoked = identifiers(policy.revokedKeyIds);
  if (!previous) return;
  requirePolicySuccessor(null, previous);
  for (const name of ['schema','tenant','scopeId']) requireAuthority(previous[name] === policy[name]);
  for (const name of ['rootEpoch','issuerEpoch','trustEpoch']) requireAuthority(policy[name] >= previous[name]);
  requireAuthority(previous.rootEpoch !== policy.rootEpoch || previous.rootsSha256 === policy.rootsSha256);
  requireAuthority(previous.issuerEpoch !== policy.issuerEpoch || previous.certificateSha256 === policy.certificateSha256);
  requireAuthority(previous.trustEpoch !== policy.trustEpoch || canonicalBytes(previous).equals(canonicalBytes(policy)));
  for (const key of previous.revokedKeyIds) requireAuthority(revoked.has(key));
}
function validateReleaseAuthority({ roots, certificate, policy }, { tenantId, scopeId }, { ownerRootOnly = false } = {}) {
  requirePolicySuccessor(null, policy);
  requireAuthority(policy.tenant === tenantId && policy.scopeId === scopeId &&
    rootFingerprint(roots) === policy.rootsSha256 && roots.scopeId === scopeId &&
    roots.epoch === policy.rootEpoch && exactObject(certificate, ['grant','approvals']) &&
    digestBytes(canonicalBytes(certificate)).sha256 === policy.certificateSha256);
  const grant = certificate.grant;
  requireAuthority(exactObject(grant, ['schema','suite','issuer','realm','purpose','audience','tenant','scopeId',
    'rootsSha256','rootEpoch','issuerEpoch','notBefore','expiresAt','products','channels','classical','postQuantum']) &&
    grant.schema === 'ki.store.release-issuer.v1' && grant.suite === KI_RELEASE_SUITE &&
    grant.issuer === 'https://store.kuykendall.industries' && grant.realm === 'customer' &&
    grant.purpose === 'release-manifest' && grant.audience === 'ki-product-distribution');
  for (const name of ['tenant','scopeId','rootsSha256','rootEpoch','issuerEpoch']) requireAuthority(grant[name] === policy[name]);
  const time = nowSeconds(); positive(grant.notBefore); positive(grant.expiresAt);
  requireAuthority(grant.notBefore <= time && grant.expiresAt > grant.notBefore && (ownerRootOnly || time < grant.expiresAt));
  for (const name of ['products','channels']) {
    requireAuthority(Array.isArray(grant[name]) && grant[name].length > 0 && grant[name].length <= 64 &&
      grant[name].every(identifier) && new Set(grant[name]).size === grant[name].length);
  }
  requireAuthority(grant.channels.every(value => ['stable','beta','employee'].includes(value)));
  const retired = new Set([...roots.revokedKeyIds, ...policy.revokedKeyIds]);
  const rootKeys = rootRecords(roots);
  for (const role of ROOT_ROLES) requireAuthority(!retired.has(rootKeys[role].keyId));
  const edDer = Buffer.from(roots.classical, 'base64url');
  const rawEd = edDer.subarray(edDer.length - 32);
  requireAuthority(!retired.has('wv-' + Buffer.from(digestBytes(rawEd).sha256, 'hex').toString('base64url').slice(0,32)));
  const bytes = Buffer.concat([ROOT_DOMAIN, canonicalBytes({ rootSuite: KI_ROOT_SUITE, grant })]);
  verifySignatures(bytes, certificate.approvals, rootKeys, { root: true });
  const records = {};
  for (const role of LEAF_ROLES) {
    publicKey(role, grant[role]); records[role] = grant[role];
    requireAuthority((ownerRootOnly || !retired.has(grant[role].keyId)) &&
      !ROOT_ROLES.some(rootRole => roots[rootRole] === grant[role].publicSpki));
  }
  return Object.freeze({ roots, certificate, policy, grant, records, rootKeys });
}
function releaseBinding(authority) {
  const { policy: p, grant: g } = authority;
  return { domain: 'KI-STORE-RELEASE-MANIFEST', version: 2, suite: KI_RELEASE_SUITE,
    issuer: g.issuer, realm: g.realm, purpose: g.purpose, audience: g.audience,
    tenant: g.tenant, scopeId: g.scopeId, rootsSha256: p.rootsSha256,
    certificateSha256: p.certificateSha256, rootEpoch: g.rootEpoch, issuerEpoch: g.issuerEpoch,
    trustEpoch: p.trustEpoch, classicalKeyId: g.classical.keyId, postQuantumKeyId: g.postQuantum.keyId };
}
function instant(value) {
  requireAuthority(typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value));
  const milliseconds = Date.parse(value);
  requireAuthority(Number.isFinite(milliseconds) && new Date(milliseconds).toISOString().replace('.000Z','Z') === value);
  return milliseconds / 1000;
}
function verifyRelease(envelope, authority, { product = 'metadata', channel }) {
  requireAuthority(exactObject(envelope, ['schemaVersion','payload','signatures']) && envelope.schemaVersion === 2);
  const bytes = base64Bytes(envelope.payload, 192000), document = parseCanonical(bytes, 192000);
  requireAuthority(document.schemaVersion === 1 && document.product === product && document.channel === channel &&
    authority.grant.products.includes(product) && authority.grant.channels.includes(channel) &&
    canonicalBytes(document.authority).equals(canonicalBytes(releaseBinding(authority))));
  const published = instant(document.publishedAt), expires = instant(document.expiresAt), now = nowSeconds();
  requireAuthority(published >= authority.grant.notBefore && published <= now + 300 &&
    expires > now && expires > published && expires <= authority.grant.expiresAt);
  verifySignatures(bytes, envelope.signatures, authority.records, { standard: true });
  return { document, bytes, expiresAt: expires };
}
function issueRelease(document, authority, keys) {
  requireAuthority(canonicalBytes(document.authority).equals(canonicalBytes(releaseBinding(authority))));
  const bytes = canonicalBytes(document, 192000);
  const envelope = { schemaVersion: 2, payload: bytes.toString('base64'),
    signatures: signBytes(bytes, keys, { standard: true }) };
  verifyRelease(envelope, authority, { product: document.product, channel: document.channel });
  return envelope;
}
function rootStatementContext(authority, purpose, payload, { issuedAt = nowSeconds(), expiresAt, nonce = randomBytes(32).toString('hex') } = {}) {
  requireAuthority(identifier(purpose) && /^[a-f0-9]{64}$/.test(nonce));
  const time = nowSeconds(); expiresAt ??= Math.min(authority.grant.expiresAt, time + 900);
  requireAuthority(Number.isSafeInteger(issuedAt) && issuedAt >= authority.grant.notBefore &&
    issuedAt <= time + 300 && Number.isSafeInteger(expiresAt) && expiresAt > time &&
    expiresAt > issuedAt && expiresAt <= authority.grant.expiresAt);
  const digest = digestBytes(payload);
  return { schema: 'ki.metadata.root-statement.v1', version: 1, suite: KI_ROOT_SUITE,
    issuer: authority.grant.issuer, audience: 'ki-metadata-workbench', tenant: authority.policy.tenant,
    scopeId: authority.policy.scopeId, purpose, rootEpoch: authority.policy.rootEpoch,
    issuerEpoch: authority.policy.issuerEpoch, trustEpoch: authority.policy.trustEpoch,
    rootsSha256: authority.policy.rootsSha256, issuedAt, expiresAt, nonce,
    payloadSha256: digest.sha256, payloadSha512: digest.sha512 };
}
function signRootStatement(authority, purpose, payload, keys, options) {
  const context = rootStatementContext(authority, purpose, payload, options);
  const bytes = Buffer.concat([CHECKPOINT_DOMAIN, canonicalBytes(context)]);
  return { context, signatures: signBytes(bytes, keys, { root: true }) };
}
function verifyRootStatement(authority, purpose, payload, envelope, { historical = false } = {}) {
  requireAuthority(exactObject(envelope, ['context','signatures']));
  const context = envelope.context;
  requireAuthority(exactObject(context, ['schema','version','suite','issuer','audience','tenant','scopeId',
    'purpose','rootEpoch','issuerEpoch','trustEpoch','rootsSha256','issuedAt','expiresAt','nonce',
    'payloadSha256','payloadSha512']));
  for (const name of ['rootEpoch','issuerEpoch','trustEpoch','issuedAt','expiresAt']) positive(context[name]);
  const digest = digestBytes(payload);
  requireAuthority(context.schema === 'ki.metadata.root-statement.v1' && context.version === 1 &&
    context.suite === KI_ROOT_SUITE && context.issuer === authority.grant.issuer && context.audience === 'ki-metadata-workbench' &&
    context.tenant === authority.policy.tenant && context.scopeId === authority.policy.scopeId && context.purpose === purpose &&
    context.rootsSha256 === authority.policy.rootsSha256 && context.rootEpoch === authority.policy.rootEpoch &&
    context.issuerEpoch <= authority.policy.issuerEpoch && context.trustEpoch <= authority.policy.trustEpoch &&
    (historical || context.issuedAt >= authority.grant.notBefore) && context.issuedAt <= nowSeconds() + 300 &&
    context.expiresAt > context.issuedAt && /^[a-f0-9]{64}$/.test(context.nonce) &&
    context.payloadSha256 === digest.sha256 && context.payloadSha512 === digest.sha512);
  if (!historical) requireAuthority(context.expiresAt > nowSeconds() &&
    context.issuerEpoch === authority.policy.issuerEpoch && context.trustEpoch === authority.policy.trustEpoch);
  verifySignatures(Buffer.concat([CHECKPOINT_DOMAIN, canonicalBytes(context)]),
    envelope.signatures, authority.rootKeys, { root: true });
}


function signOwnerRootStatement(authority,purpose,payload,keys,{expiresAt,nonce=randomBytes(32).toString('hex')}={}){
  requireAuthority(['owner-enroll','owner-activate','owner-rotate','owner-revoke','owner-recover',
    'custody-recovery','archive-custody-recovery'].includes(purpose));
  const issuedAt=nowSeconds();expiresAt??=issuedAt+900;
  requireAuthority(Number.isSafeInteger(expiresAt)&&expiresAt>issuedAt&&expiresAt<=issuedAt+86400&&
    /^[a-f0-9]{64}$/.test(nonce));
  const digest=digestBytes(payload);
  const context={schema:'ki.metadata.root-statement.v1',version:1,suite:KI_ROOT_SUITE,
    issuer:authority.grant.issuer,audience:'ki-metadata-workbench',tenant:authority.policy.tenant,
    scopeId:authority.policy.scopeId,purpose,rootEpoch:authority.policy.rootEpoch,
    issuerEpoch:authority.policy.issuerEpoch,trustEpoch:authority.policy.trustEpoch,
    rootsSha256:authority.policy.rootsSha256,issuedAt,expiresAt,nonce,
    payloadSha256:digest.sha256,payloadSha512:digest.sha512};
  const envelope={context,signatures:signBytes(Buffer.concat([CHECKPOINT_DOMAIN,canonicalBytes(context)]),keys,{root:true})};
  verifyRootStatement(authority,purpose,payload,envelope);return envelope;
}

module.exports = Object.freeze({ signOwnerRootStatement, nowSeconds, positive, rootFingerprint, rootRecords, requirePolicySuccessor, validateReleaseAuthority, releaseBinding, verifyRelease, issueRelease, rootStatementContext, signRootStatement, verifyRootStatement });
