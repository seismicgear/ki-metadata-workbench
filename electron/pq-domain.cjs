'use strict';
const {createHmac,timingSafeEqual}=require('node:crypto');
const {dirname,resolve,sep,isAbsolute}=require('node:path');
const {canonicalBytes,parseCanonical,digestBytes,base64Bytes,exactObject,requireAuthority,authorityRejected,
  KI_RELEASE_SUITE,KI_ROOT_SUITE,isSha256,isSha512}=require('./pq-wire.cjs');
const {openFile,readSelected,readPrivate,acquireReader,acquireWriter,writeNew,replacePrivate,denyStopped,
  publishStop,clearStop,custodySnapshot,recoverCustody,absolute}=require('./pq-files.cjs');
const {validateReleaseAuthority,rootFingerprint,rootRecords,verifyRootStatement,requirePolicySuccessor,positive,nowSeconds}=require('./pq-release.cjs');
const {publicKey,verifySignatures,signBytes}=require('./pq-crypto.cjs');
const FAMILIES=['release','tool','preset','archive'];
const NATIVE_POLICY='ki.metadata.authority-policy.v1';
const ISSUER_DOMAIN=Buffer.from('KI-METADATA-ISSUER-DELEGATION\0v1\0');
const STATEMENT_DOMAIN=Buffer.from('KI-METADATA-SIGNED-STATEMENT\0v1\0');
const FLOOR_DOMAIN=Buffer.from('KI-METADATA-SECURITY-FLOOR\0v1\0');
function selectedFile(value){requireAuthority(value&&isAbsolute(value.path)&&isSha256(value.sha256)&&
  (value.sha512===undefined||isSha512(value.sha512)));absolute(value.path);return value;}
function inside(path,root){const norm=value=>process.platform==='win32'?resolve(value).toLowerCase():resolve(value);
  const a=norm(path),b=norm(root);return a===b||a.startsWith(b+sep);}
function frozen(value){if(value&&typeof value==='object'&&!Object.isFrozen(value)){for(const item of Object.values(value))frozen(item);Object.freeze(value);}return value;}
function identifier(value){return typeof value==='string'&&/^[A-Za-z0-9._:-]{1,128}$/.test(value);}
function validateSelection(value){
  requireAuthority(value&&value.schema==='ki.metadata.owner-selection.v1'&&value.version===1&&
    identifier(value.ownerId)&&/^[a-f0-9-]{36}$/.test(value.installationId)&&value.bootstrap&&value.custody);
  for(const name of ['node','entry','client','custody'])selectedFile(value.bootstrap[name]);
  absolute(value.bootstrap.anchorPath);
  requireAuthority(exactObject(value.custody,['floorFile','lockFile','floorKey','controlDirectory']));
  for(const name of ['floorFile','lockFile','controlDirectory'])absolute(value.custody[name]);
  selectedFile(value.custody.floorKey);
  for(const family of FAMILIES){
    const domain=value[family];requireAuthority(domain);
    for(const name of ['roots','certificate','policy'])selectedFile(domain[name]);
  }
  for(const name of ['packet','checkpoint','inventorySet','inventory'])selectedFile(value.release[name]);
  absolute(value.release.appRoot);
  selectedFile(value.tool.statement);selectedFile(value.archive.statement);
  requireAuthority(identifier(value.archive.currentKeyId)&&value.archive.keys&&typeof value.archive.keys==='object'&&
    Object.keys(value.archive.keys).length<=64);
  for(const [keyId,row]of Object.entries(value.archive.keys)){
    requireAuthority(identifier(keyId)&&exactObject(row,['selection','generation','retired']));selectedFile(row.selection);positive(row.generation);
    requireAuthority(typeof row.retired==='boolean'&&!inside(row.selection.path,value.release.appRoot)&&
      row.selection.path!==value.custody.floorKey.path&&dirname(row.selection.path)!==dirname(value.custody.floorFile));
  }
  requireAuthority(value.archive.currentKeyId==='uninitialized'&&Object.keys(value.archive.keys).length===0||
    value.archive.keys[value.archive.currentKeyId]&&!value.archive.keys[value.archive.currentKeyId].retired);
  for(const path of [value.custody.floorFile,value.custody.lockFile,value.custody.floorKey.path,
    value.custody.controlDirectory,...Object.values(value.bootstrap).map(row=>typeof row==='string'?row:row.path),
    ...FAMILIES.flatMap(family=>['roots','certificate','policy'].map(name=>value[family][name].path))]){
    requireAuthority(!inside(path,value.release.appRoot));
  }
  return value;
}
function configuredSelection(){return selectedFile({path:process.env.KI_WORKBENCH_AUTHORITY_FILE,
  sha256:process.env.KI_WORKBENCH_AUTHORITY_SHA256});}
async function loadSelection(selected=configuredSelection()){
  const file=await openFile(selected.path,{...selected,maximum:4*1024*1024});
  try{return {selected,file,selection:frozen(validateSelection(parseCanonical(await file.read(4*1024*1024))))};}
  catch(error){await file.close();throw authorityRejected();}
}
function revoked(values){requireAuthority(Array.isArray(values)&&values.length<=1024&&new Set(values).size===values.length&&
  values.every(value=>typeof value==='string'&&/^[A-Za-z0-9_-]{16,64}$/.test(value)));return new Set(values);}
function policySuccessor(previous,policy,family){
  if(family==='release'){requirePolicySuccessor(previous,policy);return;}
  requireAuthority(exactObject(policy,['schema','family','tenant','scopeId','rootsSha256','certificateSha256',
    'rootEpoch','issuerEpoch','trustEpoch','revokedKeyIds'])&&policy.schema===NATIVE_POLICY&&policy.family===family&&
    identifier(policy.tenant)&&/^[a-f0-9-]{36}$/.test(policy.scopeId)&&isSha256(policy.rootsSha256)&&isSha256(policy.certificateSha256));
  for(const key of ['rootEpoch','issuerEpoch','trustEpoch'])positive(policy[key]);revoked(policy.revokedKeyIds);
  if(previous){
    policySuccessor(null,previous,family);
    requireAuthority(previous.tenant===policy.tenant&&previous.scopeId===policy.scopeId);
    for(const key of ['rootEpoch','issuerEpoch','trustEpoch'])requireAuthority(policy[key]>=previous[key]);
    requireAuthority(policy.rootEpoch>previous.rootEpoch||policy.rootsSha256===previous.rootsSha256);
    requireAuthority(policy.issuerEpoch>previous.issuerEpoch||policy.certificateSha256===previous.certificateSha256);
    for(const key of previous.revokedKeyIds)requireAuthority(policy.revokedKeyIds.includes(key));
    if(!canonicalBytes(previous).equals(canonicalBytes(policy)))requireAuthority(policy.trustEpoch>previous.trustEpoch);
  }
}
function validateNativeAuthority(material,family,{ownerRootOnly=false}={}){
  const {roots,certificate,policy}=material;policySuccessor(null,policy,family);
  requireAuthority(rootFingerprint(roots)===policy.rootsSha256&&roots.scopeId===policy.scopeId&&roots.epoch===policy.rootEpoch&&
    exactObject(certificate,['grant','approvals'])&&digestBytes(canonicalBytes(certificate)).sha256===policy.certificateSha256);
  const grant=certificate.grant;
  requireAuthority(exactObject(grant,['schema','family','suite','issuer','displayName','tenant','scopeId','audience',
    'rootEpoch','issuerEpoch','rootsSha256','notBefore','expiresAt','purposes','classical','postQuantum'])&&
    grant.schema==='ki.metadata.issuer.v1'&&grant.family===family&&grant.suite===KI_RELEASE_SUITE&&
    typeof grant.issuer==='string'&&grant.issuer.length>0&&grant.issuer.length<=2048&&
    typeof grant.displayName==='string'&&grant.displayName.length>0&&grant.displayName.length<=256&&
    grant.audience==='ki-metadata-workbench');
  for(const key of ['tenant','scopeId','rootEpoch','issuerEpoch','rootsSha256'])requireAuthority(grant[key]===policy[key]);
  positive(grant.notBefore);positive(grant.expiresAt);
  requireAuthority(grant.notBefore<=nowSeconds()&&grant.expiresAt>grant.notBefore&&(ownerRootOnly||grant.expiresAt>nowSeconds())&&
    Array.isArray(grant.purposes)&&grant.purposes.length>0&&grant.purposes.length<=16&&grant.purposes.every(identifier));
  const rootKeys=rootRecords(roots),retired=new Set([...revoked(roots.revokedKeyIds),...revoked(policy.revokedKeyIds)]);
  for(const key of Object.values(rootKeys))requireAuthority(!retired.has(key.keyId));
  verifySignatures(Buffer.concat([ISSUER_DOMAIN,canonicalBytes({family,rootSuite:KI_ROOT_SUITE,grant})]),
    certificate.approvals,rootKeys,{root:true});
  const records={classical:grant.classical,postQuantum:grant.postQuantum};
  for(const [role,key]of Object.entries(records)){
    publicKey(role,key);requireAuthority((ownerRootOnly||!retired.has(key.keyId))&&!Object.values(rootKeys).some(root=>root.keyId===key.keyId));
  }
  return frozen({roots,certificate,policy,grant,rootKeys,records});
}
async function authorityMaterial(selection,{ownerRootOnly=false}={}){
  const held=[],authorities={};
  try{
    for(const family of FAMILIES){
      const material={};
      for(const name of ['roots','certificate','policy']){
        const selected=selection[family][name],file=await openFile(selected.path,{...selected,maximum:4*1024*1024});held.push(file);
        material[name]=parseCanonical(await file.read(4*1024*1024));
      }
      authorities[family]=family==='release'?validateReleaseAuthority(material,
        {tenantId:material.policy.tenant,scopeId:material.policy.scopeId},{ownerRootOnly}):validateNativeAuthority(material,family,{ownerRootOnly});
    }
    const seen=new Set();
    for(const family of ['release','tool','preset']){
      for(const record of Object.values(authorities[family].rootKeys)){
        requireAuthority(!seen.has(record.keyId));seen.add(record.keyId);
      }
    }
    return {authorities,async checkCurrent(){
      for(const file of held)await file.checkCurrent();
      for(const authority of Object.values(authorities))requireAuthority(authority.grant.notBefore<=nowSeconds()&&
        (ownerRootOnly||authority.grant.expiresAt>nowSeconds()));
    },async close(){let failed=false;for(const file of held.reverse())try{await file.close();}catch{failed=true;}if(failed)throw authorityRejected();}};
  }catch(error){for(const file of held.reverse())await file.close().catch(()=>{});throw authorityRejected();}
}
function statementContext(authority,family,purpose,bytes,{issuedAt=nowSeconds(),expiresAt}={}){
  requireAuthority(authority.grant.purposes.includes(purpose));
  expiresAt??=Math.min(authority.grant.expiresAt,issuedAt+86400);
  requireAuthority(Number.isSafeInteger(issuedAt)&&issuedAt>=authority.grant.notBefore&&issuedAt<=nowSeconds()+300&&
    Number.isSafeInteger(expiresAt)&&expiresAt>nowSeconds()&&expiresAt<=authority.grant.expiresAt&&expiresAt>issuedAt);
  const digest=digestBytes(bytes);
  return {schema:'ki.metadata.statement-context.v1',version:1,family,purpose,suite:KI_RELEASE_SUITE,
    issuer:authority.grant.issuer,audience:'ki-metadata-workbench',tenant:authority.policy.tenant,scopeId:authority.policy.scopeId,
    rootsSha256:authority.policy.rootsSha256,certificateSha256:authority.policy.certificateSha256,
    rootEpoch:authority.policy.rootEpoch,issuerEpoch:authority.policy.issuerEpoch,trustEpoch:authority.policy.trustEpoch,
    classicalKeyId:authority.records.classical.keyId,postQuantumKeyId:authority.records.postQuantum.keyId,
    issuedAt,expiresAt,payloadBytes:bytes.length,payloadSha256:digest.sha256,payloadSha512:digest.sha512};
}
function verifyStatement(authority,family,purpose,packetBytes,{historical=false}={}){
  const maximum=family==='preset'?8*1024*1024:4*1024*1024;
  const packet=parseCanonical(packetBytes,maximum);
  requireAuthority(exactObject(packet,['schema','version','context','payload','signatures'])&&
    packet.schema==='ki.metadata.signed-statement.v1'&&packet.version===1);
  const bytes=base64Bytes(packet.payload,maximum),payload=parseCanonical(bytes,maximum),context=packet.context;
  const expected=statementContext(authority,family,purpose,bytes,{issuedAt:context.issuedAt,
    expiresAt:historical?Math.max(nowSeconds()+1,context.expiresAt):context.expiresAt});
  if(historical){expected.expiresAt=context.expiresAt;requireAuthority(Number.isSafeInteger(context.expiresAt)&&context.expiresAt>context.issuedAt);}
  requireAuthority(canonicalBytes(context).equals(canonicalBytes(expected)));
  verifySignatures(Buffer.concat([STATEMENT_DOMAIN,canonicalBytes(context)]),packet.signatures,authority.records);
  return {payload,context,packetSha256:digestBytes(packetBytes).sha256,packetSha512:digestBytes(packetBytes).sha512};
}
function issueStatement(authority,family,purpose,payload,keys,options={}){
  const bytes=canonicalBytes(payload,family==='preset'?8*1024*1024:2*1024*1024),context=statementContext(authority,family,purpose,bytes,options);
  const packet={schema:'ki.metadata.signed-statement.v1',version:1,context,payload:bytes.toString('base64'),
    signatures:signBytes(Buffer.concat([STATEMENT_DOMAIN,canonicalBytes(context)]),keys)};
  verifyStatement(authority,family,purpose,canonicalBytes(packet,family==='preset'?8*1024*1024:4*1024*1024));return packet;
}
function floorMac(payload,key){return createHmac('sha512',key).update(FLOOR_DOMAIN).update(canonicalBytes(payload)).digest();}
function sealFloor(payload,key){requireAuthority(key.length===32);return canonicalBytes({payload,mac:floorMac(payload,key).toString('base64url')});}
function openFloor(bytes,key,selection){
  const envelope=parseCanonical(bytes,262144);requireAuthority(exactObject(envelope,['payload','mac'])&&typeof envelope.mac==='string');
  const signature=Buffer.from(envelope.mac,'base64url');requireAuthority(signature.length===64&&signature.toString('base64url')===envelope.mac&&
    timingSafeEqual(signature,floorMac(envelope.payload,key)));
  const floor=envelope.payload;
  requireAuthority(exactObject(floor,['schema','version','ownerId','installationId','generation','releaseEpoch','artifactSha256',
    'artifactSha512','policies','archive','lastOperationId','pendingOperation'])&&floor.schema==='ki.metadata.security-floor.v1'&&
    floor.version===1&&floor.ownerId===selection.ownerId&&floor.installationId===selection.installationId&&
    isSha256(floor.artifactSha256)&&isSha512(floor.artifactSha512));
  positive(floor.generation);positive(floor.releaseEpoch);
  requireAuthority(exactObject(floor.policies,FAMILIES)&&floor.archive&&typeof floor.archive.enabled==='boolean'&&
    identifier(floor.archive.keyId)&&Number.isSafeInteger(floor.archive.generation)&&floor.archive.generation>0);
  return floor;
}
async function openCurrent({selected,reader=true,allowStopped=false}={}){
  const loaded=await loadSelection(selected);let material,custody,floorFile,keyFile,key;
  try{
    if(reader)custody=await acquireReader(loaded.selection.custody.lockFile,
      {installationId:loaded.selection.installationId,configurationSha256:loaded.file.sha256});
    if(!allowStopped)await denyStopped(loaded.selection.custody.lockFile);
    material=await authorityMaterial(loaded.selection);
    const keySelection=loaded.selection.custody.floorKey;
    keyFile=await openFile(keySelection.path,{...keySelection,privateFile:true,maximum:32});key=await keyFile.read(32);requireAuthority(key.length===32);
    floorFile=await openFile(loaded.selection.custody.floorFile,{privateFile:true,maximum:262144});
    const floor=frozen(openFloor(await floorFile.read(262144),key,loaded.selection));
    requireAuthority(allowStopped||floor.pendingOperation===null);
    for(const family of FAMILIES){
      policySuccessor(floor.policies[family],material.authorities[family].policy,family);
      if(!allowStopped)requireAuthority(canonicalBytes(floor.policies[family]).equals(canonicalBytes(material.authorities[family].policy)));
    }
    requireAuthority(floor.archive.keyId==='uninitialized'&&!floor.archive.enabled||loaded.selection.archive.keys[floor.archive.keyId]);
    let closed=false;
    const current={...loaded,authorities:material.authorities,floor,floorSha256:floorFile.sha256,
      async checkCurrent(){
        requireAuthority(!closed);if(!allowStopped)await denyStopped(loaded.selection.custody.lockFile);
        await loaded.file.checkCurrent();await material.checkCurrent();await keyFile.checkCurrent();await floorFile.checkCurrent();
        await custody?.checkCurrent();requireAuthority(allowStopped||floor.pendingOperation===null);
      },
      async close(){
        if(closed)return;closed=true;key.fill(0);
        const failures=[];for(const value of [floorFile,keyFile,material,custody,loaded.file])try{await value?.close();}catch(error){failures.push(error);}
        if(failures.length)throw authorityRejected();
      }};
    await current.checkCurrent();return current;
  }catch(error){
    key?.fill(0);for(const value of [floorFile,keyFile,material,custody,loaded.file])await value?.close().catch(()=>{});
    throw authorityRejected();
  }
}
module.exports=Object.freeze({FAMILIES,ISSUER_DOMAIN,STATEMENT_DOMAIN,selectedFile,configuredSelection,validateSelection,
  loadSelection,authorityMaterial,validateNativeAuthority,policySuccessor,statementContext,verifyStatement,issueStatement,
  sealFloor,openFloor,openCurrent,inside,frozen});
