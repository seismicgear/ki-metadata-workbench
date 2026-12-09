'use strict';
const { randomBytes } = require('node:crypto');
const { dirname, join, basename } = require('node:path');
const { lstat } = require('node:fs/promises');
const { canonicalBytes, parseCanonical, digestBytes, exactObject, requireAuthority, authorityRejected,
  isSha256, isSha512, KI_RELEASE_SUITE, KI_ROOT_SUITE } = require('./pq-wire.cjs');
const { openFile, readPrivate, writeNew, createSecretFile, createPrivateDirectory, assertPrivateDirectory,
  syncDirectory, replacePrivate, acquireWriter, publishStop, clearStop, custodySnapshot, recoverCustody,
  denyStopped, absolute } = require('./pq-files.cjs');
const { FAMILIES, ISSUER_DOMAIN, selectedFile, loadSelection, authorityMaterial, policySuccessor,
  issueStatement, verifyStatement, sealFloor, openFloor, inside, validateNativeAuthority } = require('./pq-domain.cjs');
const { releaseBinding, rootFingerprint, rootRecords, issueRelease, verifyRelease,
  signRootStatement, verifyRootStatement, positive, nowSeconds, validateReleaseAuthority } = require('./pq-release.cjs');
const { requireCryptoProvider, generateSigningKeys, sealSigningKeys, openSigningKeys,
  publicKey, signBytes, verifySignatures } = require('./pq-crypto.cjs');
const { openInstalledTree } = require('./pq-runtime.cjs');
const { verifyReleaseFiles } = require('./pq-distribution.cjs');
const { initializeArchiveState } = require('./pq-archive.cjs');

const MAX_PLAN = 4 * 1024 * 1024;
const RELEASE_DOMAIN = Buffer.from('KI-STORE-RELEASE-ISSUER-DELEGATION\0v1\0');
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const OPERATIONS = new Set(['enroll','activate','rotate','revoke','recover']);
const RELEASE_FIELDS = ['schemaVersion','authority','product','packageName','appId','productName',
  'version','channel','platform','architecture','publishedAt','expiresAt','releaseEpoch',
  'minimumReleaseEpoch','minimumAcceptedEpoch','source','packages','runtimeInventory','provenance','evidence'];

function options(args, names, required = names) {
  requireAuthority(Array.isArray(args) && args.length <= 64 && args.every(value =>
    typeof value === 'string' && value.length > 0 && value.length <= 4096 && !value.includes('\0')));
  const value = Object.create(null);
  for (let index = 0; index < args.length; index += 2) {
    const name = args[index];
    requireAuthority(name.startsWith('--') && names.includes(name.slice(2)) &&
      !Object.hasOwn(value, name.slice(2)) && index + 1 < args.length);
    value[name.slice(2)] = args[index + 1];
  }
  requireAuthority(required.every(name => Object.hasOwn(value, name)));
  return value;
}
function selector(args, name) { return selectedFile({path:absolute(args[name]),sha256:args[name + '-sha256']}); }
function seconds(value) {
  requireAuthority(typeof value === 'string' && /^[1-9][0-9]{0,15}$/.test(value));
  return positive(Number(value));
}
function identifier(value) { return typeof value === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(value); }
function same(left, right) { return canonicalBytes(left, 16 * 1024 * 1024).equals(canonicalBytes(right, 16 * 1024 * 1024)); }
async function exists(path) {
  try { await lstat(path); return true; } catch (error) { if (error?.code === 'ENOENT') return false; throw error; }
}
async function closeAll(values) {
  const results = await Promise.allSettled(values.filter(Boolean).reverse().map(value => value.close()));
  requireAuthority(results.every(result => result.status === 'fulfilled'));
}
async function ensurePrivateDirectory(path) {
  if (await exists(path)) await assertPrivateDirectory(path);
  else await createPrivateDirectory(path);
}
async function publish(path, bytes, check) {
  absolute(path); requireAuthority(bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= 16 * 1024 * 1024);
  await check();
  if (await exists(path)) {
    const current = await openFile(path,{maximum:bytes.length});
    try { requireAuthority((await current.read(bytes.length)).equals(bytes)); await check(); }
    finally { await current.close(); }
    return {path,bytes:bytes.length,...digestBytes(bytes)};
  }
  const handle = await createSecretFile(path);
  try { await check(); await handle.writeFile(bytes); await handle.sync(); }
  finally { await handle.close(); }
  await syncDirectory(dirname(path)); await check();
  return {path,bytes:bytes.length,...digestBytes(bytes)};
}
function family(value) { requireAuthority(FAMILIES.includes(value)); return value; }
function signingBinding(selection, familyName, root, records) {
  return {schema:'ki.metadata.signing-key-binding.v1',version:1,ownerId:selection.ownerId,
    installationId:selection.installationId,family:familyName,purpose:root?'offline-root':'issuer',
    suite:root?KI_ROOT_SUITE:KI_RELEASE_SUITE,records};
}
async function selectedJson(selected, held, maximum = MAX_PLAN, privateFile = false) {
  const file = await openFile(selected.path,{...selected,maximum,privateFile}); held.push(file);
  return {file,value:parseCanonical(await file.read(maximum),maximum)};
}
async function keysFor(custody, selection, familyName, records, root, held) {
  const chosen = await selectedJson(selectedFile(custody),held,262144,true), value = chosen.value;
  requireAuthority(exactObject(value,['schema','version','ownerId','installationId','family','kind',
    'binding','records','capsule','unlock']) && value.schema === 'ki.metadata.signing-key-selection.v1' &&
    value.version === 1 && value.ownerId === selection.ownerId && value.installationId === selection.installationId &&
    value.family === familyName && value.kind === (root?'offline-root':'issuer') && same(value.records,records));
  const binding = signingBinding(selection,familyName,root,records);
  requireAuthority(same(value.binding,binding));
  const capsuleSelection = selectedFile(value.capsule), unlockSelection = selectedFile(value.unlock);
  requireAuthority(capsuleSelection.path !== unlockSelection.path &&
    dirname(capsuleSelection.path) !== dirname(unlockSelection.path) &&
    !inside(capsuleSelection.path,selection.release.appRoot) && !inside(unlockSelection.path,selection.release.appRoot));
  const capsule = await openFile(capsuleSelection.path,{...capsuleSelection,maximum:262144,privateFile:true});
  held.push(capsule);
  const unlockFile = await openFile(unlockSelection.path,{...unlockSelection,maximum:32,privateFile:true});
  held.push(unlockFile);
  const unlock = await unlockFile.read(32);
  try {
    requireAuthority(unlock.length === 32);
    return openSigningKeys(await capsule.read(262144),unlock,binding,records,{root});
  } finally { unlock.fill(0); }
}
async function context(selected, bootstrapCheck, {material = true, ownerRootOnly = false} = {}) {
  const held = [], loaded = await loadSelection(selected); held.push(loaded.file);
  let authorities;
  try {
    if (material) { authorities = await authorityMaterial(loaded.selection,{ownerRootOnly}); held.push(authorities); }
    const check = async () => {
      await bootstrapCheck();
      for (const lease of held) await lease.checkCurrent();
    };
    await check();
    return {loaded,selection:loaded.selection,authorities:authorities?.authorities,held,check,
      async close(){await closeAll(held);}};
  } catch { await closeAll(held).catch(()=>{}); throw authorityRejected(); }
}
async function readFloor(selection, key, {missing = false} = {}) {
  if (!await exists(selection.custody.floorFile)) {
    requireAuthority(missing); return {floor:null,bytes:null,sha256:null};
  }
  const bytes = await readPrivate(selection.custody.floorFile,262144);
  return {floor:openFloor(bytes,key,selection),bytes,sha256:digestBytes(bytes).sha256};
}
async function floorKey(selection, held) {
  const chosen = selectedFile(selection.custody.floorKey);
  requireAuthority(dirname(chosen.path) !== dirname(selection.custody.floorFile));
  const file = await openFile(chosen.path,{...chosen,maximum:32,privateFile:true}); held.push(file);
  const key = await file.read(32); requireAuthority(key.length === 32); return key;
}
async function keygen(args, supplied) {
  const parsed = options(args,['plan','plan-sha256']);
  const ctx = await context(supplied.selected,supplied.bootstrapCheck,{material:false});
  const temporary = [];
  try {
    const {value:plan} = await selectedJson(selector(parsed,'plan'),ctx.held,65536,true);
    requireAuthority(exactObject(plan,['schema','version','ownerId','installationId','family','kind',
      'capsulePath','unlockPath','publicPath','selectionPath']) &&
      plan.schema === 'ki.metadata.key-generation.v1' && plan.version === 1 &&
      plan.ownerId === ctx.selection.ownerId && plan.installationId === ctx.selection.installationId);
    family(plan.family); requireAuthority(['issuer','offline-root'].includes(plan.kind));
    const paths = [plan.capsulePath,plan.unlockPath,plan.publicPath,plan.selectionPath];
    requireAuthority(new Set(paths).size === paths.length);
    for (const path of paths) { absolute(path); requireAuthority(!inside(path,ctx.selection.release.appRoot) && !await exists(path)); }
    requireAuthority(dirname(plan.unlockPath) !== dirname(plan.capsulePath));
    await ctx.check();
    const root = plan.kind === 'offline-root', generated = generateSigningKeys({root});
    const binding = signingBinding(ctx.selection,plan.family,root,generated.records);
    const unlock = randomBytes(32); temporary.push(unlock);
    const capsule = sealSigningKeys(generated.keys,unlock,binding,{root});
    const publicBytes = canonicalBytes({schema:'ki.metadata.signing-public-keys.v1',version:1,
      ownerId:ctx.selection.ownerId,installationId:ctx.selection.installationId,
      family:plan.family,kind:plan.kind,records:generated.records});
    const publicIdentity = await publish(plan.publicPath,publicBytes,ctx.check);
    const unlockIdentity = await publish(plan.unlockPath,unlock,ctx.check);
    const capsuleIdentity = await publish(plan.capsulePath,capsule,ctx.check);
    const selected = {schema:'ki.metadata.signing-key-selection.v1',version:1,
      ownerId:ctx.selection.ownerId,installationId:ctx.selection.installationId,family:plan.family,
      kind:plan.kind,binding,records:generated.records,capsule:capsuleIdentity,unlock:unlockIdentity};
    const selectionIdentity = await publish(plan.selectionPath,canonicalBytes(selected),ctx.check);
    return {created:true,public:publicIdentity,custody:selectionIdentity};
  } finally { for (const bytes of temporary) bytes.fill(0); await ctx.close(); }
}
async function createFloorKey(args, supplied) {
  const parsed = options(args,['output']);
  const ctx = await context(supplied.selected,supplied.bootstrapCheck,{material:false});
  let key;
  try {
    absolute(parsed.output);
    requireAuthority(parsed.output === ctx.selection.custody.floorKey.path && !await exists(parsed.output) &&
      dirname(parsed.output) !== dirname(ctx.selection.custody.floorFile));
    // The resulting public digest is selected by a later explicit owner configuration.
    key = randomBytes(32);
    return {created:true,selection:await publish(parsed.output,key,ctx.check)};
  } finally { key?.fill(0); await ctx.close(); }
}
async function bindPublicArtifacts(document, artifacts, held) {
  absolute(artifacts);
  requireAuthority(exactObject(document,RELEASE_FIELDS) && document.product === 'metadata' &&
    document.packageName === 'ki-metadata-workbench' && document.appId === 'industries.kuykendall.metadata' &&
    document.productName === 'KI Metadata Workbench' && document.platform === 'multi' &&
    document.architecture === 'x64' && /^\d+\.\d+\.\d+$/.test(document.version));
  positive(document.releaseEpoch);positive(document.minimumReleaseEpoch);
  requireAuthority(document.minimumReleaseEpoch <= document.releaseEpoch &&
    exactObject(document.source,['revision','lockfiles']) && /^[a-f0-9]{40}$/.test(document.source.revision));
  const names = new Set(); let total = 0;
  const take = async (row, maximum) => {
    requireAuthority(row && typeof row.fileName === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$/.test(row.fileName) &&
      Number.isSafeInteger(row.bytes) && row.bytes > 0 && row.bytes <= maximum &&
      isSha256(row.sha256) && isSha512(row.sha512) && !names.has(row.fileName));
    names.add(row.fileName);
    const file = await openFile(join(artifacts,row.fileName),{maximum,...row});
    held.push(file); total += file.bytes; requireAuthority(total <= 32*1024*1024*1024); return file;
  };
  requireAuthority(document.runtimeInventory.fileName === 'PQC_RUNTIME_INVENTORY.json');
  const file = await take(document.runtimeInventory,16*1024*1024), set = parseCanonical(await file.read(16*1024*1024),16*1024*1024);
  requireAuthority(set.schema === 'ki.metadata.runtime-inventory-set.v1' && set.schemaVersion === 1 &&
    set.version === document.version && set.product === document.product && set.packageName === document.packageName &&
    set.appId === document.appId && set.architecture === 'x64' &&
    Array.isArray(set.inventories) && set.inventories.length >= 2 && set.inventories.length <= 16);
  const platforms = new Set();
  for (const row of set.inventories) {
    requireAuthority(['win32','linux'].includes(row.platform)); platforms.add(row.platform);
    const current = await take(row,16*1024*1024), inventory = parseCanonical(await current.read(16*1024*1024),16*1024*1024);
    requireAuthority(inventory.schema === 'ki.metadata.runtime-inventory.v1' && inventory.schemaVersion === 1 &&
      inventory.platform === row.platform && inventory.version === document.version &&
      inventory.product === document.product && inventory.packageName === document.packageName &&
      inventory.appId === document.appId && inventory.architecture === 'x64');
  }
  requireAuthority(platforms.size === 2 && Array.isArray(document.packages) && document.packages.length === 5 &&
    new Set(document.packages.map(row=>row.id)).size === 5 &&
    ['portable','nsis','source','appimage','deb'].every(id=>document.packages.some(row=>row.id===id)));
  for (const row of document.packages) await take(row,4*1024*1024*1024);
  requireAuthority(document.provenance.fileName === 'BUILD_PROVENANCE.json');
  await take(document.provenance,16*1024*1024);
  requireAuthority(Array.isArray(document.evidence) && document.evidence.length > 0 && document.evidence.length <= 32);
  for (const row of document.evidence) await take(row,16*1024*1024);
}
async function releaseIssue(args, supplied) {
  const parsed = options(args,['draft','draft-sha256','output']), ctx = await context(supplied.selected,supplied.bootstrapCheck);
  try {
    const {value:draft} = await selectedJson(selector(parsed,'draft'),ctx.held,MAX_PLAN,true);
    requireAuthority(exactObject(draft,['schema','version','document','custody','artifacts']) &&
      draft.schema === 'ki.metadata.release-draft.v1' && draft.version === 1);
    const authority = ctx.authorities.release, document = {...draft.document,
      authority:releaseBinding(authority),minimumAcceptedEpoch:Object.fromEntries(
        ['rootEpoch','issuerEpoch','trustEpoch'].map(key=>[key,authority.policy[key]]))};
    await bindPublicArtifacts(document,draft.artifacts,ctx.held);
    requireAuthority(!inside(parsed.output,ctx.selection.release.appRoot));
    let packet;
    if (await exists(parsed.output)) {
      const {value:existing} = await selectedJson({path:absolute(parsed.output)},ctx.held,1024*1024);
      const verified = verifyRelease(existing,authority,{product:'metadata',channel:document.channel});
      requireAuthority(same(verified.document,document)); packet=existing;
    } else {
      const keys = await keysFor(draft.custody,ctx.selection,'release',authority.records,false,ctx.held);
      await ctx.check(); packet=issueRelease(document,authority,keys);
    }
    const result = await publish(parsed.output,canonicalBytes(packet,1024*1024),ctx.check);
    return {issued:true,product:'metadata',version:document.version,releaseEpoch:document.releaseEpoch,packet:result};
  } finally { await ctx.close(); }
}
async function releaseEndorse(args, supplied) {
  const parsed = options(args,['release','release-sha256','custody','custody-sha256','expires-at','output']);
  const ctx = await context(supplied.selected,supplied.bootstrapCheck);
  try {
    const {value:packet} = await selectedJson(selector(parsed,'release'),ctx.held,1024*1024);
    const verified = verifyRelease(packet,ctx.authorities.release,{product:'metadata',channel:ctx.selection.release.channel});
    requireAuthority(verified.document.minimumReleaseEpoch <= verified.document.releaseEpoch);
    const expiry=seconds(parsed['expires-at']);let checkpoint;
    if(await exists(parsed.output)){
      checkpoint=(await selectedJson({path:absolute(parsed.output)},ctx.held,262144)).value;
      verifyRootStatement(ctx.authorities.release,'release-checkpoint',verified.bytes,checkpoint);
      requireAuthority(checkpoint.context.expiresAt===expiry);
    }else{
      const keys=await keysFor(selector(parsed,'custody'),ctx.selection,'release',ctx.authorities.release.rootKeys,true,ctx.held);
      await ctx.check();checkpoint=signRootStatement(ctx.authorities.release,'release-checkpoint',verified.bytes,keys,{expiresAt:expiry});
    }
    const result = await publish(parsed.output,canonicalBytes(checkpoint),ctx.check);
    return {endorsed:true,purpose:'release-checkpoint',packet:result};
  } finally { await ctx.close(); }
}
async function statementIssue(args, supplied) {
  const parsed=options(args,['draft','draft-sha256','output']),ctx=await context(supplied.selected,supplied.bootstrapCheck);
  try{
    const {value:draft}=await selectedJson(selector(parsed,'draft'),ctx.held,8*1024*1024,true);
    requireAuthority(exactObject(draft,['schema','version','family','purpose','payload','custody','issuedAt','expiresAt'])&&
      draft.schema==='ki.metadata.statement-draft.v1'&&draft.version===1&&
      ['tool','preset','archive'].includes(draft.family)&&identifier(draft.purpose));
    const authority=ctx.authorities[draft.family];let packet;
    if(await exists(parsed.output)){
      const existing=await openFile(absolute(parsed.output),{maximum:16*1024*1024});ctx.held.push(existing);
      const bytes=await existing.read(16*1024*1024);
      const verified=verifyStatement(authority,draft.family,draft.purpose,bytes);
      requireAuthority(same(verified.payload,draft.payload)&&verified.context.issuedAt===draft.issuedAt&&
        verified.context.expiresAt===draft.expiresAt);
      packet=parseCanonical(bytes,16*1024*1024);
    }else{
      const keys=await keysFor(draft.custody,ctx.selection,draft.family,authority.records,false,ctx.held);
      await ctx.check();packet=issueStatement(authority,draft.family,draft.purpose,draft.payload,keys,
        {issuedAt:draft.issuedAt,expiresAt:draft.expiresAt});
    }
    const result=await publish(parsed.output,canonicalBytes(packet,16*1024*1024),ctx.check);
    return {issued:true,family:draft.family,purpose:draft.purpose,packet:result};
  }finally{await ctx.close();}
}
async function issuerEndorse(args,supplied){
  const parsed=options(args,['draft','draft-sha256','custody','custody-sha256','output']);
  const ctx=await context(supplied.selected,supplied.bootstrapCheck,{material:false});
  try{
    const {value:draft}=await selectedJson(selector(parsed,'draft'),ctx.held,262144,true);
    requireAuthority(exactObject(draft,['schema','version','family','grant'])&&
      draft.schema==='ki.metadata.issuer-draft.v1'&&draft.version===1);
    const name=family(draft.family),grant=draft.grant;
    const {value:roots}=await selectedJson(ctx.selection[name].roots,ctx.held);
    const rootKeys=rootRecords(roots),rootsSha256=rootFingerprint(roots);
    const retired=new Set(roots.revokedKeyIds);
    for(const key of Object.values(rootKeys))requireAuthority(!retired.has(key.keyId));
    let previousPolicy;
    if(await exists(ctx.selection[name].policy.path)){
      previousPolicy=(await selectedJson(ctx.selection[name].policy,ctx.held)).value;
      policySuccessor(null,previousPolicy,name);
      requireAuthority(previousPolicy.rootsSha256===rootsSha256&&previousPolicy.scopeId===roots.scopeId&&
        previousPolicy.rootEpoch===roots.epoch);
      for(const key of previousPolicy.revokedKeyIds)retired.add(key);
    }else requireAuthority(!await exists(ctx.selection.custody.floorFile));
    requireAuthority(grant.suite===KI_RELEASE_SUITE&&grant.scopeId===roots.scopeId&&
      grant.rootsSha256===rootsSha256&&grant.rootEpoch===roots.epoch&&identifier(grant.tenant)&&
      Number.isSafeInteger(grant.issuerEpoch)&&grant.issuerEpoch>=1&&
      (!previousPolicy||grant.tenant===previousPolicy.tenant&&grant.issuerEpoch>=previousPolicy.issuerEpoch));
    publicKey('classical',grant.classical);publicKey('postQuantum',grant.postQuantum);
    for(const key of [grant.classical,grant.postQuantum])requireAuthority(!retired.has(key.keyId)&&
      !Object.values(rootKeys).some(root=>root.keyId===key.keyId));
    const bytes=Buffer.concat([name==='release'?RELEASE_DOMAIN:ISSUER_DOMAIN,
      canonicalBytes(name==='release'?{rootSuite:KI_ROOT_SUITE,grant}:{family:name,rootSuite:KI_ROOT_SUITE,grant})]);
    let certificate;
    if(await exists(parsed.output)){
      certificate=(await selectedJson({path:absolute(parsed.output)},ctx.held,262144)).value;
      requireAuthority(exactObject(certificate,['grant','approvals'])&&same(certificate.grant,grant));
    }else{
      const keys=await keysFor(selector(parsed,'custody'),ctx.selection,name,rootKeys,true,ctx.held);
      await ctx.check();certificate={grant,approvals:signBytes(bytes,keys,{root:true})};
    }
    verifySignatures(bytes,certificate.approvals,rootKeys,{root:true});
    const policy={schema:name==='release'?'ki.store.release-policy.v1':'ki.metadata.authority-policy.v1',
      ...(name==='release'?{}:{family:name}),tenant:grant.tenant,scopeId:grant.scopeId,rootsSha256,
      certificateSha256:digestBytes(canonicalBytes(certificate)).sha256,rootEpoch:roots.epoch,
      issuerEpoch:grant.issuerEpoch,trustEpoch:previousPolicy?.trustEpoch??1,
      revokedKeyIds:[...retired].sort()};
    if(name==='release')validateReleaseAuthority({roots,certificate,policy},{tenantId:grant.tenant,scopeId:grant.scopeId});
    else validateNativeAuthority({roots,certificate,policy},name);
    return {endorsed:true,family:name,certificate:await publish(parsed.output,canonicalBytes(certificate),ctx.check)};
  }finally{await ctx.close();}
}
async function stop(args,supplied){
  const parsed=options(args,['operation-id','scope'],['operation-id']);
  requireAuthority(UUID.test(parsed['operation-id'])&&(!parsed.scope||['global','archive'].includes(parsed.scope)));
  const ctx=await context(supplied.selected,supplied.bootstrapCheck,{material:false});
  try{
    const lock=parsed.scope==='archive'?join(ctx.selection.custody.controlDirectory,'archive-state'):ctx.selection.custody.lockFile;
    const statement={schema:'ki.metadata.owner-stop.v1',version:1,ownerId:ctx.selection.ownerId,
      installationId:ctx.selection.installationId,operationId:parsed['operation-id'],scope:parsed.scope||'global',
      selectionSha256:ctx.loaded.file.sha256};
    await ctx.check();const sha256=await publishStop(lock,statement);await ctx.check();
    return {stopped:true,scope:statement.scope,sha256};
  }finally{await ctx.close();}
}
async function snapshotCommand(args,supplied){
  const parsed=options(args,['scope','output'],['output']);
  requireAuthority(!parsed.scope||['global','archive'].includes(parsed.scope));
  const ctx=await context(supplied.selected,supplied.bootstrapCheck,{material:false});
  try{
    const scope=parsed.scope||'global',lock=scope==='archive'?join(ctx.selection.custody.controlDirectory,'archive-state'):
      ctx.selection.custody.lockFile;
    const snapshot=await custodySnapshot(lock);
    requireAuthority(snapshot.stop);
    const document={schema:'ki.metadata.custody-recovery-request.v1',version:1,ownerId:ctx.selection.ownerId,
      installationId:ctx.selection.installationId,selectionSha256:ctx.loaded.file.sha256,scope,snapshot};
    return {prepared:true,request:await publish(parsed.output,canonicalBytes(document),ctx.check)};
  }finally{await ctx.close();}
}

function ownerIntent(plan) {
  requireAuthority(exactObject(plan,['schema','version','ownerId','installationId','operationId','operation',
    'selectionSha256','expectedFloorSha256','expectedGeneration','targetFloor','previousSelection',
    'expectedStopSha256','approvals']) && plan.schema==='ki.metadata.owner-operation.v1' && plan.version===1 &&
    UUID.test(plan.operationId) && OPERATIONS.has(plan.operation) && isSha256(plan.selectionSha256) &&
    (plan.expectedFloorSha256===null || isSha256(plan.expectedFloorSha256)) &&
    Number.isSafeInteger(plan.expectedGeneration) && plan.expectedGeneration>=0 &&
    (plan.expectedStopSha256===null || isSha256(plan.expectedStopSha256)));
  const {approvals,...intent}=plan;
  return {intent,bytes:canonicalBytes(intent),approvals};
}
async function priorAuthorities(plan, previous, ctx) {
  if(!previous)return null;
  const selected=plan.previousSelection?selectedFile(plan.previousSelection):ctx.loaded.selected;
  const loaded=await loadSelection(selected);ctx.held.push(loaded.file);
  requireAuthority(loaded.selection.ownerId===ctx.selection.ownerId&&
    loaded.selection.installationId===ctx.selection.installationId&&
    same(loaded.selection.custody.floorKey,ctx.selection.custody.floorKey)&&
    loaded.selection.custody.floorFile===ctx.selection.custody.floorFile&&
    loaded.selection.custody.lockFile===ctx.selection.custody.lockFile&&
    loaded.selection.custody.controlDirectory===ctx.selection.custody.controlDirectory);
  const material=await authorityMaterial(loaded.selection,{ownerRootOnly:true});ctx.held.push(material);
  for(const name of FAMILIES)requireAuthority(same(material.authorities[name].policy,previous.policies[name]));
  return material.authorities;
}
function verifyOwnerApprovals(plan, prior, ctx){
  const {bytes,approvals}=ownerIntent(plan);
  requireAuthority(exactObject(approvals,FAMILIES));
  for(const name of FAMILIES){
    requireAuthority(exactObject(approvals[name],['current','previous']));
    verifyRootStatement(ctx.authorities[name],'owner-'+plan.operation,bytes,approvals[name].current);
    const changed=prior&&!same(prior[name].policy,ctx.authorities[name].policy);
    if(changed||approvals[name].previous!==null){
      requireAuthority(prior);
      verifyRootStatement(prior[name],'owner-'+plan.operation,bytes,approvals[name].previous);
    }
  }
}
async function targetFloor(operation,operationId,previous,ctx){
  requireAuthority(OPERATIONS.has(operation)&&UUID.test(operationId));
  requireAuthority(operation==='enroll'?previous===null:previous!==null);
  if(previous){
    for(const name of FAMILIES)policySuccessor(previous.policies[name],ctx.authorities[name].policy,name);
    requireAuthority(previous.pendingOperation===null||operation==='recover');
  }
  const admitted=await openInstalledTree({selected:ctx.loaded.selected});ctx.held.push(admitted);
  const release=admitted.release;
  positive(release.releaseEpoch);positive(release.minimumReleaseEpoch);
  requireAuthority(release.releaseEpoch>=release.minimumReleaseEpoch&&
    (!previous||release.releaseEpoch>=previous.releaseEpoch));
  const packetSelection=selectedFile(ctx.selection.release.packet);
  const packet=await openFile(packetSelection.path,{...packetSelection,maximum:1024*1024});ctx.held.push(packet);
  const result={schema:'ki.metadata.security-floor.v1',version:1,ownerId:ctx.selection.ownerId,
    installationId:ctx.selection.installationId,generation:previous?previous.generation+1:1,
    releaseEpoch:release.releaseEpoch,artifactSha256:packet.sha256,artifactSha512:packet.sha512,
    policies:Object.fromEntries(FAMILIES.map(name=>[name,ctx.authorities[name].policy])),
    archive:previous?previous.archive:{enabled:false,keyId:'uninitialized',generation:1},
    lastOperationId:operationId,pendingOperation:null};
  positive(result.generation);
  if(operation==='activate'&&previous){
    for(const name of FAMILIES)requireAuthority(same(previous.policies[name],result.policies[name]));
  }
  if(operation==='revoke'){
    requireAuthority(FAMILIES.some(name=>result.policies[name].revokedKeyIds.some(
      key=>!previous.policies[name].revokedKeyIds.includes(key))));
  }
  return result;
}
async function prepareOperation(args,supplied){
  const parsed=options(args,['operation','operation-id','previous-selection','previous-selection-sha256','output'],
    ['operation','operation-id','output']);
  requireAuthority(OPERATIONS.has(parsed.operation)&&UUID.test(parsed['operation-id'])&&
    Boolean(parsed['previous-selection'])===Boolean(parsed['previous-selection-sha256']));
  const ctx=await context(supplied.selected,supplied.bootstrapCheck);let key;
  try{
    key=await floorKey(ctx.selection,ctx.held);
    const previous=await readFloor(ctx.selection,key,{missing:parsed.operation==='enroll'});
    const target=await targetFloor(parsed.operation,parsed['operation-id'],previous.floor,ctx);
    const snapshot=await custodySnapshot(ctx.selection.custody.lockFile);
    requireAuthority(parsed.operation==='recover'?Boolean(snapshot.stop):!snapshot.stop);
    const plan={schema:'ki.metadata.owner-operation.v1',version:1,ownerId:ctx.selection.ownerId,
      installationId:ctx.selection.installationId,operationId:parsed['operation-id'],operation:parsed.operation,
      selectionSha256:ctx.loaded.file.sha256,expectedFloorSha256:previous.sha256,
      expectedGeneration:previous.floor?.generation??0,targetFloor:target,
      previousSelection:parsed['previous-selection']?selector(parsed,'previous-selection'):null,
      expectedStopSha256:parsed.operation==='recover'?snapshot.stop.sha256:null,approvals:{}};
    if(previous.floor)await priorAuthorities(plan,previous.floor,ctx);
    return {prepared:true,operation:plan.operation,plan:await publish(parsed.output,canonicalBytes(plan),ctx.check)};
  }finally{key?.fill(0);await ctx.close();}
}
async function applyOperation(operation,args,supplied){
  const parsed=options(args,['plan','plan-sha256']),ctx=await context(supplied.selected,supplied.bootstrapCheck);
  let key,writer;
  try{
    const {file:planFile,value:plan}=await selectedJson(selector(parsed,'plan'),ctx.held,MAX_PLAN,true);
    const {intent}=ownerIntent(plan);
    requireAuthority(plan.operation===operation&&plan.ownerId===ctx.selection.ownerId&&
      plan.installationId===ctx.selection.installationId&&plan.selectionSha256===ctx.loaded.file.sha256);
    key=await floorKey(ctx.selection,ctx.held);
    await assertPrivateDirectory(dirname(ctx.selection.custody.floorFile));
    await assertPrivateDirectory(dirname(ctx.selection.custody.lockFile));
    await assertPrivateDirectory(ctx.selection.custody.controlDirectory);
    const operations=join(ctx.selection.custody.controlDirectory,'owner-operations');
    await ensurePrivateDirectory(operations);
    writer=await acquireWriter(ctx.selection.custody.lockFile);ctx.held.push(writer);
    const journalPath=join(operations,plan.operationId+'.json');
    let journal,current=await readFloor(ctx.selection,key,{missing:operation==='enroll'}),previous;
    if(await exists(journalPath)){
      journal=parseCanonical(await readPrivate(journalPath,MAX_PLAN),MAX_PLAN);
      requireAuthority(exactObject(journal,['schema','version','operationId','planSha256','intentSha256','previous','target'])&&
        journal.schema==='ki.metadata.owner-operation-journal.v1'&&journal.version===1&&
        journal.operationId===plan.operationId&&journal.planSha256===planFile.sha256&&
        journal.intentSha256===digestBytes(canonicalBytes(intent)).sha256&&
        (journal.previous===null||typeof journal.previous==='string')&&typeof journal.target==='string');
      const priorBytes=journal.previous===null?null:Buffer.from(journal.previous,'base64');
      requireAuthority(priorBytes===null?plan.expectedFloorSha256===null:
        priorBytes.toString('base64')===journal.previous&&digestBytes(priorBytes).sha256===plan.expectedFloorSha256);
      previous=priorBytes?openFloor(priorBytes,key,ctx.selection):null;
      requireAuthority((previous?.generation??0)===plan.expectedGeneration);
    }else{
      requireAuthority(current.sha256===plan.expectedFloorSha256&&
        (current.floor?.generation??0)===plan.expectedGeneration);
      previous=current.floor;
    }
    const prior=await priorAuthorities(plan,previous,ctx);
    verifyOwnerApprovals(plan,prior,ctx);
    const target=await targetFloor(operation,plan.operationId,previous,ctx);
    requireAuthority(same(target,plan.targetFloor));
    if(previous?.pendingOperation){
      requireAuthority(operation==='recover'&&UUID.test(previous.pendingOperation.operationId));
      const pendingJournal=parseCanonical(await readPrivate(join(operations,previous.pendingOperation.operationId+'.json'),MAX_PLAN),MAX_PLAN);
      const pendingBytes=Buffer.from(pendingJournal.target,'base64');
      requireAuthority(pendingBytes.toString('base64')===pendingJournal.target&&
        digestBytes(pendingBytes).sha256===previous.pendingOperation.targetSha256);
      const pendingTarget=openFloor(pendingBytes,key,ctx.selection);
      requireAuthority(target.releaseEpoch>=pendingTarget.releaseEpoch&&target.generation>=pendingTarget.generation);
      for(const name of FAMILIES)policySuccessor(pendingTarget.policies[name],target.policies[name],name);
    }
    const snapshot=await custodySnapshot(ctx.selection.custody.lockFile);
    requireAuthority(plan.expectedStopSha256===null?!snapshot.stop:
      operation==='recover'&&(snapshot.stop?.sha256===plan.expectedStopSha256||
        !snapshot.stop&&current.floor?.lastOperationId===plan.operationId&&same(current.floor,target)));
    const targetBytes=sealFloor(target,key),targetSha256=digestBytes(targetBytes).sha256;
    if(journal)requireAuthority(journal.target===targetBytes.toString('base64'));
    else{
      journal={schema:'ki.metadata.owner-operation-journal.v1',version:1,operationId:plan.operationId,
        planSha256:planFile.sha256,intentSha256:digestBytes(canonicalBytes(intent)).sha256,
        previous:current.bytes?current.bytes.toString('base64'):null,target:targetBytes.toString('base64')};
      await ctx.check();await writeNew(journalPath,canonicalBytes(journal,MAX_PLAN));
    }
    if(current.sha256!==targetSha256){
      const pending={...(previous||target),pendingOperation:{operationId:plan.operationId,
        planSha256:planFile.sha256,targetSha256,previousSha256:plan.expectedFloorSha256}};
      const pendingBytes=sealFloor(pending,key),pendingSha256=digestBytes(pendingBytes).sha256;
      requireAuthority(current.sha256===plan.expectedFloorSha256||current.sha256===pendingSha256);
      await ctx.check();verifyOwnerApprovals(plan,prior,ctx);await writer.checkCurrent();
      if(current.sha256!==pendingSha256){
        await replacePrivate(ctx.selection.custody.floorFile,current.sha256,pendingBytes);
        current={floor:pending,bytes:pendingBytes,sha256:pendingSha256};
      }
      if(operation==='enroll')await initializeArchiveState(ctx.selection,key);
      await ctx.check();verifyOwnerApprovals(plan,prior,ctx);await writer.checkCurrent();
      await replacePrivate(ctx.selection.custody.floorFile,pendingSha256,targetBytes);
    }
    await ctx.check();verifyOwnerApprovals(plan,prior,ctx);await writer.checkCurrent();
    if(plan.expectedStopSha256!==null&&(await custodySnapshot(ctx.selection.custody.lockFile)).stop)
      await clearStop(ctx.selection.custody.lockFile,plan.expectedStopSha256);
    return {applied:true,operation,operationId:plan.operationId,generation:target.generation,
      releaseEpoch:target.releaseEpoch,floorSha256:targetSha256};
  }finally{key?.fill(0);await ctx.close();}
}
async function recovery(args,supplied){
  const parsed=options(args,['plan','plan-sha256']),ctx=await context(supplied.selected,supplied.bootstrapCheck,{ownerRootOnly:true});
  try{
    const {file,value:plan}=await selectedJson(selector(parsed,'plan'),ctx.held,MAX_PLAN,true);
    requireAuthority(exactObject(plan,['schema','version','ownerId','installationId','operationId',
      'selectionSha256','scope','snapshot','approvals'])&&plan.schema==='ki.metadata.custody-recovery.v1'&&
      plan.version===1&&plan.ownerId===ctx.selection.ownerId&&plan.installationId===ctx.selection.installationId&&
      UUID.test(plan.operationId)&&plan.selectionSha256===ctx.loaded.file.sha256&&['global','archive'].includes(plan.scope));
    const lock=plan.scope==='archive'?join(ctx.selection.custody.controlDirectory,'archive-state'):ctx.selection.custody.lockFile;
    requireAuthority(plan.snapshot.lock===lock&&plan.snapshot.stop);
    const {approvals,...intent}=plan,bytes=canonicalBytes(intent,MAX_PLAN);
    const names=plan.scope==='archive'?['archive']:FAMILIES;
    requireAuthority(exactObject(approvals,names));
    const verify=async()=>{
      await ctx.check();
      for(const name of names)verifyRootStatement(ctx.authorities[name],'custody-recovery',bytes,approvals[name]);
    };
    await verify();
    await recoverCustody(lock,plan.snapshot,verify,{resume:true,recoverySha256:file.sha256});
    await verify();
    return {recovered:true,scope:plan.scope,operationId:plan.operationId,stopped:true};
  }finally{await ctx.close();}
}
async function endorseIntent(args,supplied){
  const parsed=options(args,['draft','draft-sha256','family','custody','custody-sha256','expires-at','output','previous'],
    ['draft','draft-sha256','family','custody','custody-sha256','expires-at','output']);
  requireAuthority(parsed.previous===undefined||parsed.previous==='true');
  const ctx=await context(supplied.selected,supplied.bootstrapCheck,{ownerRootOnly:true});let key;
  try{
    const {value:plan}=await selectedJson(selector(parsed,'draft'),ctx.held,MAX_PLAN,true);
    const name=family(parsed.family);let bytes,purpose,authority=ctx.authorities[name];
    if(plan.schema==='ki.metadata.owner-operation.v1'){
      const parsedPlan=ownerIntent(plan);bytes=parsedPlan.bytes;purpose='owner-'+plan.operation;
      requireAuthority(plan.ownerId===ctx.selection.ownerId&&plan.installationId===ctx.selection.installationId&&
        plan.selectionSha256===ctx.loaded.file.sha256);
      if(parsed.previous==='true'){
        key=await floorKey(ctx.selection,ctx.held);
        const previous=await readFloor(ctx.selection,key);
        requireAuthority(previous.sha256===plan.expectedFloorSha256&&previous.floor.generation===plan.expectedGeneration);
        authority=(await priorAuthorities(plan,previous.floor,ctx))[name];
      }
    }else{
      requireAuthority(plan.schema==='ki.metadata.custody-recovery.v1'&&parsed.previous===undefined&&
        plan.ownerId===ctx.selection.ownerId&&plan.installationId===ctx.selection.installationId&&
        plan.selectionSha256===ctx.loaded.file.sha256&&(plan.scope==='global'||plan.scope==='archive'&&name==='archive'));
      const {approvals,...intent}=plan;bytes=canonicalBytes(intent,MAX_PLAN);purpose='custody-recovery';
    }
    const expiry=seconds(parsed['expires-at']);let approval;
    if(await exists(parsed.output)){
      approval=(await selectedJson({path:absolute(parsed.output)},ctx.held,262144)).value;
      requireAuthority(approval.context.expiresAt===expiry);
    }else{
      const keys=await keysFor(selector(parsed,'custody'),ctx.selection,name,authority.rootKeys,true,ctx.held);
      await ctx.check();
      const {signOwnerRootStatement}=require('./pq-release.cjs');
      approval=signOwnerRootStatement(authority,purpose,bytes,keys,{expiresAt:expiry});
    }
    verifyRootStatement(authority,purpose,bytes,approval);
    return {endorsed:true,family:name,purpose,previous:parsed.previous==='true',
      approval:await publish(parsed.output,canonicalBytes(approval),ctx.check)};
  }finally{key?.fill(0);await ctx.close();}
}
async function ownerCommand(args,supplied){
  requireCryptoProvider();
  requireAuthority(Array.isArray(args)&&args.length>0&&args.length<=65&&
    supplied&&typeof supplied.bootstrapCheck==='function');
  selectedFile(supplied.selected);
  requireAuthority(supplied.anchor?.authoritySelection?.path===supplied.selected.path&&
    supplied.anchor.authoritySelection.sha256===supplied.selected.sha256);
  await supplied.bootstrapCheck();
  const [command,...rest]=args;
  if(command==='keygen')return keygen(rest,supplied);
  if(command==='create-floor-key')return createFloorKey(rest,supplied);
  if(command==='issue-release')return releaseIssue(rest,supplied);
  if(command==='endorse-release')return releaseEndorse(rest,supplied);
  if(command==='issue-statement')return statementIssue(rest,supplied);
  if(command==='endorse-issuer')return issuerEndorse(rest,supplied);
  if(command==='stop')return stop(rest,supplied);
  if(command==='snapshot-custody')return snapshotCommand(rest,supplied);
  if(command==='prepare-operation')return prepareOperation(rest,supplied);
  if(OPERATIONS.has(command))return applyOperation(command,rest,supplied);
  if(command==='recover-custody')return recovery(rest,supplied);
  if(command==='endorse-intent')return endorseIntent(rest,supplied);
  throw authorityRejected();
}

module.exports=Object.freeze({ownerCommand});
