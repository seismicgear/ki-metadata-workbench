'use strict';
const {randomBytes,createCipheriv,createDecipheriv,createHmac,hkdfSync,timingSafeEqual}=require('node:crypto');
const {lstat,unlink}=require('node:fs/promises');
const {join,dirname,resolve,isAbsolute}=require('node:path');
const {canonicalBytes,parseCanonical,digestBytes,base64Bytes,exactObject,requireAuthority,authorityRejected,isSha256,isSha512}=require('./pq-wire.cjs');
const {openFile,readPrivate,writeNew,writeSecretNew,replacePrivate,createPrivateDirectory,assertPrivateDirectory,acquireWriter,syncDirectory}=require('./pq-files.cjs');
const {verifyStatement,inside}=require('./pq-domain.cjs');
const MAGIC=Buffer.from('KIMETAKEY2');
const MAXIMUM=1024*1024*1024*1024;
function digest(value){
  requireAuthority(exactObject(value,['bytes','sha256','sha512','blake3'])&&Number.isSafeInteger(value.bytes)&&
    value.bytes>=0&&value.bytes<=MAXIMUM&&isSha256(value.sha256)&&isSha512(value.sha512)&&isSha256(value.blake3));
}
function id(value){requireAuthority(typeof value==='string'&&/^[A-Za-z0-9._:-]{1,256}$/.test(value));return value;}
function b64(value,length){
  requireAuthority(typeof value==='string');const bytes=Buffer.from(value,'base64url');
  requireAuthority(bytes.length===length&&bytes.toString('base64url')===value);return bytes;
}
function encrypt(key,context,plaintext){
  requireAuthority(key.length===32);
  const salt=randomBytes(32),nonce=randomBytes(12),aad=canonicalBytes(context,65536);
  const derived=Buffer.from(hkdfSync('sha512',key,salt,Buffer.concat([Buffer.from('KI-METADATA-OWNER-CUSTODY\0v2\0'),aad]),32));
  try{const cipher=createCipheriv('aes-256-gcm',derived,nonce,{authTagLength:16});cipher.setAAD(aad);
    const ciphertext=Buffer.concat([cipher.update(plaintext),cipher.final()]);
    return {schema:'ki.metadata.owner-capsule.v2',version:2,context,salt:salt.toString('base64url'),
      nonce:nonce.toString('base64url'),ciphertext:ciphertext.toString('base64url'),tag:cipher.getAuthTag().toString('base64url')};
  }finally{derived.fill(0);}
}
function decrypt(key,context,capsule,maximum){
  requireAuthority(exactObject(capsule,['schema','version','context','salt','nonce','ciphertext','tag'])&&
    capsule.schema==='ki.metadata.owner-capsule.v2'&&capsule.version===2&&
    canonicalBytes(capsule.context,65536).equals(canonicalBytes(context,65536))&&typeof capsule.ciphertext==='string');
  const salt=b64(capsule.salt,32),nonce=b64(capsule.nonce,12),tag=b64(capsule.tag,16);
  const ciphertext=Buffer.from(capsule.ciphertext,'base64url');
  requireAuthority(ciphertext.length<=maximum&&ciphertext.toString('base64url')===capsule.ciphertext);
  const aad=canonicalBytes(context,65536),derived=Buffer.from(hkdfSync('sha512',key,salt,
    Buffer.concat([Buffer.from('KI-METADATA-OWNER-CUSTODY\0v2\0'),aad]),32));
  let partial,final;
  try{const cipher=createDecipheriv('aes-256-gcm',derived,nonce,{authTagLength:16});cipher.setAAD(aad);cipher.setAuthTag(tag);
    partial=cipher.update(ciphertext);final=cipher.final();return Buffer.concat([partial,final]);
  }catch{throw authorityRejected();}finally{derived.fill(0);partial?.fill(0);final?.fill(0);}
}
async function exists(path){try{await lstat(path);return true;}catch(error){if(error.code==='ENOENT')return false;throw error;}}
async function writeExact(path,bytes,secret=false){
  try{await (secret?writeSecretNew:writeNew)(path,bytes);}
  catch(error){if(!await exists(path))throw error;const old=await readPrivate(path);try{requireAuthority(old.equals(bytes));}finally{old.fill(0);}}
}
async function openArchive(runtime,tools){
  const state=runtime.state,selection=state.selection;
  const policyFile=await openFile(selection.archive.statement.path,{...selection.archive.statement,maximum:4*1024*1024});
  const verified=verifyStatement(state.authorities.archive,'archive','archive-policy',await policyFile.read(4*1024*1024));
  const policy=verified.payload;
  requireAuthority(policy.schema==='ki.metadata.archive-policy.v1'&&policy.version===1&&
    policy.ownerId===selection.ownerId&&policy.installationId===selection.installationId&&
    typeof policy.allowOwnerEnrollment==='boolean'&&typeof policy.allowSameOwnerRecovery==='boolean'&&
    typeof policy.allowHistoryRead==='boolean'&&typeof policy.allowConfirmedRestore==='boolean'&&
    typeof policy.allowExclusiveExport==='boolean'&&Number.isSafeInteger(policy.maximumBytes)&&
    policy.maximumBytes>0&&policy.maximumBytes<=MAXIMUM);
  const keyFile=await openFile(selection.custody.floorKey.path,{...selection.custody.floorKey,privateFile:true,maximum:32});
  const floorKey=await keyFile.read(32);requireAuthority(floorKey.length===32);
  const base=selection.custody.controlDirectory;
  const statePath=join(base,'archive-state.json'),markerPath=join(base,'archive-state.floor'),
    journalPath=join(base,'archive-transition.json'),lockPath=join(base,'archive-state');
  const scope={ownerId:selection.ownerId,installationId:selection.installationId};
  let closed=false,sequence=Promise.resolve();
  function context(purpose){return {schema:'ki.metadata.archive-custody.v2',version:2,...scope,purpose};}
  function encodeControl(value,purpose){return canonicalBytes(encrypt(floorKey,context(purpose),canonicalBytes(value)),4*1024*1024);}
  function decodeControl(bytes,purpose){
    const plain=decrypt(floorKey,context(purpose),parseCanonical(bytes),2*1024*1024);
    try{return parseCanonical(plain,2*1024*1024);}finally{plain.fill(0);}
  }
  async function current(){
    requireAuthority(!closed);await runtime.checkCurrent();await tools.checkCurrent();await policyFile.checkCurrent();await keyFile.checkCurrent();
    requireAuthority(verified.context.expiresAt>Math.floor(Date.now()/1000));
  }
  function empty(){return {schema:'ki.metadata.archive-state.v2',version:2,...scope,revision:1,
    generation:state.floor.archive.generation,enabled:false,currentKeyId:'uninitialized',keys:{},operations:{},lastOperationId:null};}
  function validate(value){
    requireAuthority(value&&value.schema==='ki.metadata.archive-state.v2'&&value.version===2&&
      value.ownerId===scope.ownerId&&value.installationId===scope.installationId&&Number.isSafeInteger(value.revision)&&value.revision>0&&
      Number.isSafeInteger(value.generation)&&value.generation>=state.floor.archive.generation&&typeof value.enabled==='boolean'&&
      value.keys&&Object.keys(value.keys).length<=64&&value.operations&&Object.keys(value.operations).length<=64);
    id(value.currentKeyId);
    if(value.enabled)requireAuthority(value.keys[value.currentKeyId]);
    for(const [keyId,row]of Object.entries(value.keys)){
      requireAuthority(isSha256(keyId)&&Number.isSafeInteger(row.generation)&&row.generation>0&&row.generation<=value.generation&&
        row.capsule&&isAbsolute(row.capsule.path)&&isSha256(row.capsule.sha256)&&isSha512(row.capsule.sha512));
    }
    return value;
  }
  async function readControl({allowPending=false}={}){
    await current();
    const markerBytes=await exists(markerPath)?await readPrivate(markerPath):null;
    const marker=markerBytes&&decodeControl(markerBytes,'marker');
    const encoded=await exists(statePath)?await readPrivate(statePath):null;
    requireAuthority(encoded&&marker);
    const value=validate(decodeControl(encoded,'state'));
    requireAuthority(marker&&marker.ownerId===scope.ownerId&&marker.installationId===scope.installationId&&
      marker.maximumGeneration<=value.generation&&marker.revision<=value.revision&&
      (digestBytes(encoded).sha256===marker.stateSha256||
        allowPending&&digestBytes(encoded).sha256===marker.pendingSha256));
    if(!allowPending)requireAuthority(marker.pendingSha256===null&&marker.revision===value.revision);
    return {value,encoded,marker,markerBytes};
  }
  async function resume(){
    if(!await exists(journalPath))return;
    const bytes=await readPrivate(journalPath),journal=decodeControl(bytes,'journal');
    requireAuthority(journal.context.artifactSha512===runtime.context.artifactSha512&&
      journal.context.generation===runtime.context.generation&&journal.ownerId===scope.ownerId&&
      journal.installationId===scope.installationId);
    const newState=validate(journal.next),newBytes=Buffer.from(journal.nextEncoded,'base64');
    requireAuthority(newBytes.toString('base64')===journal.nextEncoded&&
      canonicalBytes(decodeControl(newBytes,'state')).equals(canonicalBytes(newState)));
    const markerBytes=await exists(markerPath)?await readPrivate(markerPath):null;
    const marker=markerBytes&&decodeControl(markerBytes,'marker');
    const targetHash=digestBytes(newBytes).sha256;
    if(marker?.pendingSha256===null&&marker.stateSha256===targetHash){
      await unlink(journalPath);await syncDirectory(base);return;
    }
    requireAuthority(!marker&&journal.previousSha256===null||marker&&(
      marker.pendingSha256===targetHash||marker.pendingSha256===null&&marker.stateSha256===journal.previousSha256&&
      marker.maximumGeneration<=newState.generation&&marker.revision<newState.revision));
    for(const row of journal.files){
      requireAuthority(isAbsolute(row.path)&&typeof row.encoded==='string');
      const fileBytes=Buffer.from(row.encoded,'base64');
      try{requireAuthority(fileBytes.toString('base64')===row.encoded);await writeExact(row.path,fileBytes,true);}
      finally{fileBytes.fill(0);}
    }
    const currentBytes=await exists(statePath)?await readPrivate(statePath):null;
    const currentHash=currentBytes?digestBytes(currentBytes).sha256:null;
    requireAuthority(currentHash===journal.previousSha256||currentHash===targetHash);
    if(currentHash!==targetHash)await replacePrivate(statePath,currentHash,newBytes);
    const complete={schema:'ki.metadata.archive-state-floor.v2',version:2,...scope,
      maximumGeneration:newState.generation,revision:newState.revision,stateSha256:targetHash,pendingSha256:null};
    await replacePrivate(markerPath,markerBytes?digestBytes(markerBytes).sha256:null,encodeControl(complete,'marker'));
    await current();await unlink(journalPath);await syncDirectory(base);
  }
  async function transition(prior,next,files=[]){
    requireAuthority(next.revision===prior.value.revision+1&&next.generation>=prior.value.generation);
    validate(next);requireAuthority(files.length<=4);
    const nextBytes=encodeControl(next,'state'),targetHash=digestBytes(nextBytes).sha256;
    const journal={schema:'ki.metadata.archive-transition.v2',version:2,...scope,context:runtime.context,
      previousSha256:prior.encoded?digestBytes(prior.encoded).sha256:null,next,nextEncoded:nextBytes.toString('base64'),
      files:files.map(row=>({path:row.path,encoded:row.bytes.toString('base64')}))};
    requireAuthority(!await exists(journalPath));
    await writeNew(journalPath,encodeControl(journal,'journal'));
    const marker={schema:'ki.metadata.archive-state-floor.v2',version:2,...scope,
      maximumGeneration:Math.max(prior.value.generation,next.generation),revision:prior.value.revision,
      stateSha256:prior.encoded?digestBytes(prior.encoded).sha256:null,pendingSha256:targetHash};
    await replacePrivate(markerPath,prior.markerBytes?digestBytes(prior.markerBytes).sha256:null,encodeControl(marker,'marker'));
    await resume();
  }
  async function exclusive(callback){
    const task=async()=>{
      await current();const held=await acquireWriter(lockPath);
      try{await resume();await held.checkCurrent();const result=await callback();await current();await held.checkCurrent();return result;}
      finally{await held.close();}
    };
    const result=sequence.then(task,task);sequence=result.catch(()=>{});return result;
  }
  function capsuleContext(keyId,generation){return {schema:'ki.metadata.archive-kek.v2',version:2,...scope,keyId,generation};}
  async function archiveKey(control,keyId){
    const row=control.keys[keyId];requireAuthority(row);
    const held=await openFile(row.capsule.path,{...row.capsule,privateFile:true,maximum:65536});
    try{
      const bytes=await held.read(65536);
      const key=decrypt(floorKey,capsuleContext(keyId,row.generation),parseCanonical(bytes,65536),32);
      requireAuthority(key.length===32&&digestBytes(key).sha256===keyId);await held.checkCurrent();return key;
    }finally{await held.close();}
  }
  function recoveryBytes(key,keyId,generation,operationId){
    const header=canonicalBytes({schema:'ki.metadata.owner-recovery-key.v2',version:2,...scope,keyId,generation,operationId},65536);
    const length=Buffer.alloc(4);length.writeUInt32BE(header.length);
    const body=Buffer.concat([MAGIC,length,header,key]);
    const tag=createHmac('sha512',floorKey).update(Buffer.from('KI-METADATA-RECOVERY-KEY\0v2\0')).update(body).digest();
    return Buffer.concat([body,tag]);
  }
  function recoverBytes(bytes){
    requireAuthority(bytes.length>=MAGIC.length+4+32+64&&bytes.subarray(0,MAGIC.length).equals(MAGIC));
    const length=bytes.readUInt32BE(MAGIC.length),offset=MAGIC.length+4;
    requireAuthority(length>0&&length<=65536&&bytes.length===offset+length+32+64);
    const body=bytes.subarray(0,bytes.length-64),tag=bytes.subarray(bytes.length-64);
    requireAuthority(timingSafeEqual(createHmac('sha512',floorKey).update(Buffer.from('KI-METADATA-RECOVERY-KEY\0v2\0'))
      .update(body).digest(),tag));
    const header=parseCanonical(bytes.subarray(offset,offset+length),65536),key=Buffer.from(bytes.subarray(offset+length,offset+length+32));
    try{requireAuthority(header.schema==='ki.metadata.owner-recovery-key.v2'&&header.version===2&&
      header.ownerId===scope.ownerId&&header.installationId===scope.installationId&&isSha256(header.keyId)&&
      digestBytes(key).sha256===header.keyId&&Number.isSafeInteger(header.generation)&&header.generation>0);
      return {header,key};}catch(error){key.fill(0);throw error;}
  }
  function outsideData(path,session){
    requireAuthority(typeof path==='string'&&isAbsolute(path)&&!inside(path,selection.release.appRoot)&&
      !inside(path,session.dataDirectory)&&!inside(path,selection.custody.controlDirectory));
  }
  function binding(value,control,session,{historical=false}={}){
    requireAuthority(exactObject(value,['schema','owner_id','device_id','purpose','operation_id','generation','source','output','payload',
      'cleanup_policy_sha512','tool_policy_sha512','backup_relationship','engine_artifact_sha512','tools'])&&
      value.schema==='ki.metadata.protected-archive.v2'&&value.owner_id===scope.ownerId&&value.device_id===scope.installationId&&
      ['original-backup','history','snapshot','audit'].includes(value.purpose)&&Number.isSafeInteger(value.generation)&&value.generation>0&&
      value.generation<=control.generation&&isSha512(value.cleanup_policy_sha512)&&
      isSha512(value.tool_policy_sha512)&&isSha512(value.engine_artifact_sha512)&&
      (historical||value.tool_policy_sha512===tools.policySha512&&value.engine_artifact_sha512===runtime.context.artifactSha512)&&
      Array.isArray(value.tools)&&value.tools.length<=64);
    id(value.operation_id);requireAuthority(typeof value.backup_relationship==='string'&&
      value.backup_relationship.length>0&&value.backup_relationship.length<=256&&!/[\x00-\x1f\x7f]/.test(value.backup_relationship));
    digest(value.source);digest(value.payload);
    if(value.output!==null)digest(value.output);
    requireAuthority(value.payload.bytes<=policy.maximumBytes);
    const seen=new Set();
    for(const tool of value.tools){
      requireAuthority(exactObject(tool,['name','sha256','sha512','bytes'])&&['exiftool','ffmpeg','ffprobe'].includes(tool.name)&&
        isSha256(tool.sha256)&&isSha512(tool.sha512)&&Number.isSafeInteger(tool.bytes)&&tool.bytes>0);
      const identity=tool.name+':'+tool.sha512;requireAuthority(!seen.has(identity));seen.add(identity);
      if(!historical&&session.seenTools)requireAuthority(session.seenTools.has(identity));
    }
  }
  async function status(){
    await current();
    try{
      if(await exists(journalPath))await exclusive(async()=>null);
      const {value}=await readControl();
      let available=false;
      if(value.keys[value.currentKeyId]){
        try{const key=await archiveKey(value,value.currentKeyId);key.fill(0);available=true;}catch{}
      }
      return {enabled:value.enabled,ownerId:scope.ownerId,deviceId:scope.installationId,keyId:value.currentKeyId,
        generation:value.generation,toolPolicySha512:tools.policySha512,canRecover:policy.allowSameOwnerRecovery,
        recoveryRequired:value.enabled&&!available,pendingOperation:Object.entries(value.operations).sort(([a],[b])=>a.localeCompare(b))
          .map(([operationId,row])=>({operationId,method:row.action==='migrate-begin'?'archive_migrate':
            row.input.kind==='restore-export'?'archive_restore_export':'archive_export'}))[0]??null};
    }catch(error){
      await current();
      return {enabled:true,ownerId:scope.ownerId,deviceId:scope.installationId,keyId:'unavailable',
        generation:state.floor.archive.generation,toolPolicySha512:tools.policySha512,canRecover:policy.allowSameOwnerRecovery,
        recoveryRequired:true,pendingOperation:'owner-recovery-required'};
    }
  }
  async function create(params,session){
    await current();const {value}=await readControl();binding(params.binding,value,session);
    requireAuthority(params.binding.generation===value.generation&&
      (value.enabled||policy.allowExclusiveExport&&['snapshot','audit'].includes(params.binding.purpose))&&
      (!session.readOnly||['snapshot','audit'].includes(params.binding.purpose)));
    const key=await archiveKey(value,value.currentKeyId),dek=randomBytes(32);
    try{
      const wrappedKey=encrypt(key,{schema:'ki.metadata.archive-key-wrap.v2',version:2,keyId:value.currentKeyId,binding:params.binding},dek);
      await current();return {keyId:value.currentKeyId,dek:dek.toString('base64url'),wrappedKey,generation:value.generation};
    }finally{key.fill(0);dek.fill(0);}
  }
  async function open(params,session){
    await current();const {value}=await readControl();binding(params.binding,value,{...session,seenTools:null},{historical:true});
    const header=params.header;
    requireAuthority(header&&header.schema==='ki.metadata.protected-archive.v2'&&header.suite==='AES-256-GCM-SHA512-CHUNKS-v2'&&
      header.chunk_bytes===1048576&&canonicalBytes(header.binding).equals(canonicalBytes(params.binding))&&
      value.keys[header.key_id]?.generation===params.binding.generation);
    b64(header.nonce_prefix,4);
    requireAuthority(['history','audit'].includes(params.binding.purpose)?policy.allowHistoryRead:
      policy.allowConfirmedRestore&&!session.readOnly);
    const key=await archiveKey(value,header.key_id);
    let dek;
    try{dek=decrypt(key,{schema:'ki.metadata.archive-key-wrap.v2',version:2,keyId:header.key_id,binding:params.binding},header.wrapped_key,32);
      requireAuthority(dek.length===32);await current();return {dek:dek.toString('base64url')};}
    finally{key.fill(0);dek?.fill(0);}
  }
  async function control(params,session){
    const {action,ownerInput:input}=params;requireAuthority(input&&typeof input==='object');id(input.operationId);
    const exportAction=['export-begin','export-finish'].includes(action);
    requireAuthority(!session.readOnly||exportAction&&input.kind!=='restore-export');
    return exclusive(async()=>{
      const prior=await readControl(),value=prior.value;
      if(action==='enable'){
        requireAuthority(policy.allowOwnerEnrollment);
        if(value.enabled&&value.lastOperationId===input.operationId)return {enabled:true,keyId:value.currentKeyId,
          generation:value.generation,recoveryFile:input.recoveryFile};
        requireAuthority(!value.enabled);
        outsideData(input.custodyDirectory,session);outsideData(input.recoveryFile,session);
        requireAuthority(!inside(input.recoveryFile,input.custodyDirectory));
        const directory=join(input.custodyDirectory,'ki-metadata-'+scope.installationId);
        if(!await exists(directory))await createPrivateDirectory(directory);else await assertPrivateDirectory(directory);
        const key=randomBytes(32),keyId=digestBytes(key).sha256,generation=value.generation+1;
        let capsule,recovery;
        try{
          capsule=canonicalBytes(encrypt(floorKey,capsuleContext(keyId,generation),key),65536);
          recovery=recoveryBytes(key,keyId,generation,input.operationId);
          const path=join(directory,'key-'+keyId+'.json');
          const next={...value,revision:value.revision+1,generation,enabled:true,currentKeyId:keyId,lastOperationId:input.operationId,
            keys:{...value.keys,[keyId]:{generation,capsule:{path,...digestBytes(capsule)},retired:false}}};
          await transition(prior,next,[{path,bytes:capsule},{path:input.recoveryFile,bytes:recovery}]);
          return {enabled:true,keyId,generation,recoveryFile:input.recoveryFile};
        }finally{key.fill(0);capsule?.fill(0);recovery?.fill(0);}
      }
      if(action==='export-recovery'){
        requireAuthority(value.enabled&&policy.allowSameOwnerRecovery);outsideData(input.output,session);
        const key=await archiveKey(value,value.currentKeyId);
        let bytes;
        try{bytes=recoveryBytes(key,value.currentKeyId,value.generation,input.operationId);
          await writeExact(input.output,bytes,true);await current();
          return {output:input.output,keyId:value.currentKeyId,generation:value.generation,bytes:bytes.length,...digestBytes(bytes)};}
        finally{key.fill(0);bytes?.fill(0);}
      }
      if(action==='import-recovery'){
        requireAuthority(policy.allowSameOwnerRecovery);outsideData(input.input,session);
        const bytes=await readPrivate(input.input,131072);let recovered;
        try{
          recovered=recoverBytes(bytes);const row=value.keys[recovered.header.keyId];
          requireAuthority(row&&row.retired!==true&&recovered.header.keyId===value.currentKeyId&&
            row.generation===recovered.header.generation&&recovered.header.generation===value.generation);
          const capsule=canonicalBytes(encrypt(floorKey,capsuleContext(recovered.header.keyId,row.generation),recovered.key),65536);
          try{
            const nextPath=join(dirname(row.capsule.path),'recovered-'+input.operationId+'.json');
            const next={...value,revision:value.revision+1,lastOperationId:input.operationId,keys:{...value.keys,
              [recovered.header.keyId]:{...row,capsule:{path:nextPath,...digestBytes(capsule)}}}};
            await transition(prior,next,[{path:nextPath,bytes:capsule}]);
            return {recovered:true,keyId:recovered.header.keyId,generation:value.generation};
          }finally{capsule.fill(0);}
        }finally{bytes.fill(0);recovered?.key.fill(0);}
      }
      if(action==='migrate-begin'||action==='export-begin'){
        if(Object.hasOwn(value.operations,input.operationId)){
          requireAuthority(canonicalBytes(value.operations[input.operationId]).equals(canonicalBytes({action,input})));
          return {authorized:true,operationId:input.operationId,generation:value.generation};
        }
        if(action==='migrate-begin')requireAuthority(value.enabled&&input.migrationOnly===true&&
          Number.isSafeInteger(input.limit)&&input.limit>0&&input.limit<=64);
        else requireAuthority(policy.allowExclusiveExport&&typeof input.output==='string'&&isAbsolute(input.output)&&
          !await exists(input.output)&&['history','audit','restore-export'].includes(input.kind));
        requireAuthority(Object.keys(value.operations).length<64);
        const next={...value,revision:value.revision+1,lastOperationId:input.operationId,
          operations:{...value.operations,[input.operationId]:{action,input}}};
        await transition(prior,next);return {authorized:true,operationId:input.operationId,generation:value.generation};
      }
      if(action==='migrate-finish'||action==='export-finish'){
        const operation=value.operations[input.operationId];requireAuthority(operation&&operation.action===action.replace('finish','begin'));
        if(action==='migrate-finish')requireAuthority(Number.isSafeInteger(input.completed)&&input.completed>=0&&
          input.completed<=operation.input.limit&&Number.isSafeInteger(input.remaining)&&input.remaining>=0);
        else requireAuthority(input.output===operation.input.output&&(isSha512(input.headerSha512)||isSha512(input.payloadSha512)));
        const operations={...value.operations};delete operations[input.operationId];
        await transition(prior,{...value,revision:value.revision+1,lastOperationId:input.operationId,operations});
        return {completed:true,operationId:input.operationId,generation:value.generation};
      }
      throw authorityRejected();
    });
  }
  return Object.freeze({status,create,open,control,checkCurrent:current,async close(){
    if(closed)return;closed=true;floorKey.fill(0);await keyFile.close();await policyFile.close();
  }});
}

async function initializeArchiveState(selection,floorKey){
  requireAuthority(floorKey instanceof Uint8Array&&floorKey.length===32&&selection.archive.currentKeyId==='uninitialized'&&
    Object.keys(selection.archive.keys).length===0);
  const base=selection.custody.controlDirectory;
  await assertPrivateDirectory(base);
  const scope={ownerId:selection.ownerId,installationId:selection.installationId};
  const state={schema:'ki.metadata.archive-state.v2',version:2,...scope,revision:1,generation:1,
    enabled:false,currentKeyId:'uninitialized',keys:{},operations:{},lastOperationId:null};
  const encode=(value,purpose)=>canonicalBytes(encrypt(floorKey,
    {schema:'ki.metadata.archive-custody.v2',version:2,...scope,purpose},canonicalBytes(value)));
  const lock=await acquireWriter(join(base,'archive-state'));
  try{
    const statePath=join(base,'archive-state.json'),markerPath=join(base,'archive-state.floor');
    if(await exists(markerPath)){
      const markerBytes=await readPrivate(markerPath),markerPlain=decrypt(floorKey,
        {schema:'ki.metadata.archive-custody.v2',version:2,...scope,purpose:'marker'},parseCanonical(markerBytes),2*1024*1024);
      try{const marker=parseCanonical(markerPlain),actual=await readPrivate(statePath);
        requireAuthority(marker.ownerId===scope.ownerId&&marker.installationId===scope.installationId&&
          marker.pendingSha256===null&&marker.stateSha256===digestBytes(actual).sha256);return;
      }finally{markerPlain.fill(0);}
    }
    let encoded;
    if(await exists(statePath)){
      encoded=await readPrivate(statePath);
      const previous=decrypt(floorKey,{schema:'ki.metadata.archive-custody.v2',version:2,...scope,purpose:'state'},
        parseCanonical(encoded),2*1024*1024);
      try{requireAuthority(previous.equals(canonicalBytes(state)));}finally{previous.fill(0);}
    }else{encoded=encode(state,'state');await writeNew(statePath,encoded);}
    const marker={schema:'ki.metadata.archive-state-floor.v2',version:2,...scope,maximumGeneration:1,revision:1,
      stateSha256:digestBytes(encoded).sha256,pendingSha256:null};
    await writeNew(markerPath,encode(marker,'marker'));await lock.checkCurrent();
  }finally{await lock.close();}
}

module.exports=Object.freeze({openArchive,initializeArchiveState});
