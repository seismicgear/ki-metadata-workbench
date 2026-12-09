'use strict';
// This file is installed outside the application by the independently selected
// bootstrap installer. No application module is imported before bundle admission.
const fs=require('node:fs/promises');
const {constants}=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {spawn}=require('node:child_process');
const {TextDecoder}=require('node:util');
const UTF8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const CJS_NAMES=Object.freeze(['pq-wire.cjs','pq-crypto.cjs','pq-files.cjs','pq-release.cjs',
  'pq-domain.cjs','pq-runtime.cjs','pq-tools.cjs','pq-archive.cjs','pq-rpc.cjs',
  'pq-broker.cjs','pq-owner.cjs','pq-distribution.cjs']);
const CAP=4*1024*1024;
function rejected(){const error=new Error('Protected workbench authority rejected the operation');
  error.code='WORKBENCH_AUTHORITY_REJECTED';return error;}
function need(value){if(!value)throw rejected();}
function hash(value,algorithm='sha256'){return crypto.createHash(algorithm).update(value).digest('hex');}
function digest(value){return {sha256:hash(value),sha512:hash(value,'sha512')};}
function hex(value,count){return typeof value==='string'&&new RegExp('^[a-f0-9]{'+count+'}$').test(value);}
function samePath(a,b){
  const clean=value=>path.resolve(value).replace(/^\\\\\?\\/,'');
  return process.platform==='win32'?clean(a).toLowerCase()===clean(b).toLowerCase():clean(a)===clean(b);
}
function absolute(value){need(typeof value==='string'&&path.isAbsolute(value)&&value.length<=4096&&
  !/[\0\r\n]/.test(value)&&samePath(value,path.resolve(value)));
  if(process.platform==='win32')need(/^(?:\\\\\?\\)?[A-Za-z]:[\\/]/.test(value));return value;}
function meta(stat){return [stat.dev,stat.ino,stat.mode,stat.uid,stat.gid,stat.nlink,stat.size,
  stat.mtimeNs,stat.ctimeNs,stat.birthtimeNs].map(String).join(':');}
function parentIdentity(stat){return [stat.dev,stat.ino,stat.mode,stat.uid,stat.gid].map(String).join(':');}
async function parentsFor(file){
  absolute(file);const rows=[];
  for(let current=file,depth=0;;depth++){
    need(depth<=128);const stat=await fs.lstat(current,{bigint:true});
    need(!stat.isSymbolicLink()&&(current===file?stat.isFile()&&stat.nlink===1n:stat.isDirectory()));
    if(process.platform!=='win32'){
      const owner=BigInt(process.geteuid()),mode=Number(stat.mode)&0o7777;
      need(stat.uid===owner||stat.uid===0n);
      const rootSticky=stat.isDirectory()&&stat.uid===0n&&(mode&0o1000)!==0;
      need((mode&0o022)===0||rootSticky);
    }
    rows.push({path:current,stat});
    if(current===path.parse(current).root)break;
    current=path.dirname(current);
  }
  need(samePath(await fs.realpath(file),file));return rows;
}
async function retained(identity,{maximum,read=false}){
  need(identity&&hex(identity.sha256,64)&&(identity.sha512===undefined||hex(identity.sha512,128)));
  const parents=await parentsFor(identity.path),length=Number(parents[0].stat.size);
  need(Number.isSafeInteger(length)&&length>0&&length<=maximum&&
    (identity.bytes===undefined||identity.bytes===length));
  const handle=await fs.open(identity.path,constants.O_RDONLY|(constants.O_NOFOLLOW??0));
  const expected=meta(parents[0].stat);let closed=false,bytes;
  const chunk=Buffer.alloc(Math.min(1024*1024,length));
  try{
    need(meta(await handle.stat({bigint:true}))===expected);
    const sha256=crypto.createHash('sha256'),sha512=crypto.createHash('sha512');
    if(read)bytes=Buffer.alloc(length);
    let offset=0;
    while(offset<length){
      const result=await handle.read(chunk,0,Math.min(chunk.length,length-offset),offset);
      need(result.bytesRead>0);
      sha256.update(chunk.subarray(0,result.bytesRead));sha512.update(chunk.subarray(0,result.bytesRead));
      if(bytes)chunk.copy(bytes,offset,0,result.bytesRead);
      offset+=result.bytesRead;
    }
    need(sha256.digest('hex')===identity.sha256);
    const actual512=sha512.digest('hex');need(identity.sha512===undefined||identity.sha512===actual512);
    const lease={path:identity.path,bytes:length,sha256:identity.sha256,sha512:actual512,
      value:bytes,
      async checkCurrent(){
        need(!closed);const now=await parentsFor(identity.path);
        need(meta(now[0].stat)===expected&&meta(await handle.stat({bigint:true}))===expected&&now.length===parents.length);
        for(let index=1;index<now.length;index++)need(parentIdentity(now[index].stat)===parentIdentity(parents[index].stat));
      },
      async close(){if(closed)return;closed=true;bytes?.fill(0);await handle.close();}
    };
    await lease.checkCurrent();return Object.freeze(lease);
  }catch(error){bytes?.fill(0);await handle.close().catch(()=>{});throw rejected();}
  finally{chunk.fill(0);}
}
function parse(bytes){try{return JSON.parse(UTF8.decode(bytes));}catch{throw rejected();}}
function selectedEnv(){
  return {path:absolute(process.env.KI_WORKBENCH_AUTHORITY_FILE),
    sha256:process.env.KI_WORKBENCH_AUTHORITY_SHA256};
}
function provider(){
  need(process.release?.name==='node'&&process.versions.node==='24.24.0'&&process.versions.openssl==='3.5.10'&&
    process.config?.variables?.node_shared_openssl===false&&process.execArgv.length===0);
  for(const name of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','OPENSSL_CONF',
    'OPENSSL_MODULES','OPENSSL_ENGINES','LD_PRELOAD','LD_LIBRARY_PATH','DYLD_INSERT_LIBRARIES','DYLD_LIBRARY_PATH',
    'ELECTRON_RUN_AS_NODE'])need(process.env[name]===undefined);
}
async function bootstrap(){
  provider();process.umask(0o077);
  const held=[];let closed=false;
  try{
    const anchorSelection={path:absolute(process.env.KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE),
      sha256:process.env.KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256};
    const anchorFile=await retained(anchorSelection,{maximum:CAP,read:true});held.push(anchorFile);
    const anchor=parse(anchorFile.value);
    need(anchor&&anchor.schema==='ki.metadata.bootstrap-anchor.v1'&&anchor.version===1&&
      typeof anchor.ownerId==='string'&&typeof anchor.installationId==='string'&&
      Array.isArray(anchor.modules)&&anchor.modules.length===CJS_NAMES.length+1);
    const selected=selectedEnv();
    need(anchor.authoritySelection?.path===selected.path&&anchor.authoritySelection.sha256===selected.sha256&&
      hex(anchor.authoritySelection.sha512,128));
    const folder=path.dirname(anchor.entry?.path||'');
    need(samePath(anchor.entry?.path||'',__filename)&&path.basename(anchor.entry.path)==='pq-entry.cjs'&&
      path.basename(anchor.client?.path||'')==='pq-client.cjs'&&samePath(path.dirname(anchor.client.path),folder)&&
      samePath(anchor.node?.path||'',process.execPath));
    const entries=[anchor.node,anchor.entry,anchor.client,...anchor.modules];
    const unique=new Set(),moduleNames=new Set();
    let helper;
    for(const identity of entries){
      absolute(identity?.path);need(hex(identity.sha256,64)&&hex(identity.sha512,128)&&
        Number.isSafeInteger(identity.bytes)&&identity.bytes>0&&!unique.has(identity.path));
      unique.add(identity.path);
      let maximum=CAP;
      if(identity===anchor.node)maximum=512*1024*1024;
      else if(identity!==anchor.entry&&identity!==anchor.client){
        const name=path.basename(identity.path);need(samePath(path.dirname(identity.path),folder)&&!moduleNames.has(name));
        moduleNames.add(name);
        if(name===(process.platform==='win32'?'ki-meta-custody.exe':'ki-meta-custody')){
          helper=identity;maximum=128*1024*1024;
        }else need(CJS_NAMES.includes(name));
      }
      const file=await retained(identity,{maximum});held.push(file);
    }
    need(helper&&CJS_NAMES.every(name=>moduleNames.has(name)));
    const selectedFile=await retained(anchor.authoritySelection,{maximum:CAP,read:true});held.push(selectedFile);
    const selection=parse(selectedFile.value);
    need(selection?.ownerId===anchor.ownerId&&selection.installationId===anchor.installationId&&
      samePath(selection.bootstrap?.anchorPath||'',anchorSelection.path));
    for(const name of ['node','entry','client']){
      const expected=selection.bootstrap?.[name],actual=anchor[name];
      need(expected&&samePath(expected.path,actual.path)&&expected.sha256===actual.sha256&&expected.sha512===actual.sha512);
    }
    const custody=selection.bootstrap?.custody;
    need(custody&&samePath(custody.path,helper.path)&&custody.sha256===helper.sha256&&custody.sha512===helper.sha512);
    let checking;
    async function check(){
      need(!closed);
      if(checking)return checking;
      const operation=(async()=>{provider();for(const file of held)await file.checkCurrent();need(!closed);})();
      checking=operation;try{await operation;}finally{if(checking===operation)checking=null;}
    }
    async function custodyCheck(target,options={}){
      await check();absolute(target);
      const mode=options.create?(options.directory?'create-private-directory':'create-private-file'):
        options.ancestor?'verify-ancestor-directory':options.privateFile?
          options.directory?'verify-private-directory':'verify-private-file':
          options.directory?'verify-directory':'verify-file';
      const child=spawn(helper.path,['custody',mode,target],{stdio:['ignore','pipe','pipe'],env:{},windowsHide:true,shell:false});
      let bytes=Buffer.alloc(0),overflow=false;
      const timer=setTimeout(()=>{overflow=true;child.kill();},10000);
      child.stdout.on('data',chunk=>{
        if(bytes.length+chunk.length>4096){overflow=true;chunk.fill(0);child.kill();return;}
        const next=Buffer.concat([bytes,chunk]);bytes.fill(0);chunk.fill(0);bytes=next;
      });
      child.stderr.on('data',chunk=>chunk.fill(0));
      try{
        const code=await new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',resolve);});
        need(code===0&&!overflow&&bytes.equals(Buffer.from('{"ok":true}\n')));await check();
      }finally{clearTimeout(timer);bytes.fill(0);}
    }
    // On Windows the independently installed helper establishes the native DACL
    // checks before any protected module or candidate code is required.
    if(process.platform==='win32')for(const file of held)await custodyCheck(file.path);
    const wire=require('./pq-wire.cjs');
    need(wire.canonicalBytes(anchor).equals(anchorFile.value));
    need(wire.canonicalBytes(selection).equals(selectedFile.value));
    const files=require('./pq-files.cjs');
    if(process.platform==='win32')files.setWindowsCustody(custodyCheck);
    require('./pq-crypto.cjs').requireCryptoProvider();
    require('./pq-domain.cjs').validateSelection(selection);
    const result=Object.freeze({anchor,anchorSelection,selected,selection,bootstrapCheck:check,
      async close(){
        if(closed)return;closed=true;await checking?.catch(()=>{});
        let failed=false;for(const file of held.reverse())try{await file.close();}catch{failed=true;}
        if(failed)throw rejected();
      }});
    await check();return result;
  }catch(error){closed=true;for(const file of held.reverse())await file.close().catch(()=>{});throw rejected();}
}
function options(args,required,optional=[]){
  need(args.length%2===0&&args.length<=64);const values={};
  for(let index=0;index<args.length;index+=2){
    const name=args[index];need(required.includes(name)||optional.includes(name));
    need(!Object.hasOwn(values,name)&&typeof args[index+1]==='string'&&args[index+1].length<=4096&&!args[index+1].includes('\0'));
    values[name]=args[index+1];
  }
  need(required.every(name=>Object.hasOwn(values,name)));return values;
}
function selectedArguments(args,boot){
  const split=args.indexOf('--'),head=split<0?args:args.slice(0,split),tail=split<0?[]:args.slice(split+1);
  const values=options(head,['--selection','--selection-sha256']);
  need(samePath(values['--selection'],boot.selected.path)&&values['--selection-sha256']===boot.selected.sha256);
  return tail;
}
function runArguments(args){
  need(args.length<=1002);let literal=false;const result=[];
  for(const arg of args){
    need(typeof arg==='string'&&arg.length>0&&arg.length<=4096&&!/[\0\r\n]/.test(arg));
    if(!literal&&arg==='--'){literal=true;result.push(arg);continue;}
    if(!literal&&arg==='--inspect-only'){result.push(arg);continue;}
    need(path.isAbsolute(arg));result.push(arg);
  }
  need(result.filter(arg=>arg!=='--'&&arg!=='--inspect-only').length<=1000);return result;
}
function desktopEnvironment(boot,nonce){
  const environment={};
  for(const name of ['HOME','USERPROFILE','APPDATA','LOCALAPPDATA','SystemRoot','SystemDrive','WINDIR','TEMP','TMP',
    'XDG_CONFIG_HOME','XDG_DATA_HOME','XDG_CACHE_HOME','XDG_STATE_HOME','XDG_RUNTIME_DIR','DISPLAY','WAYLAND_DISPLAY',
    'DBUS_SESSION_BUS_ADDRESS','XAUTHORITY','LANG','LC_ALL','LC_CTYPE','LC_MESSAGES','TZ']){
    const value=process.env[name];if(value!==undefined){need(value.length<=4096&&!value.includes('\0'));environment[name]=value;}
  }
  Object.assign(environment,{KI_WORKBENCH_AUTHORITY_FILE:boot.selected.path,
    KI_WORKBENCH_AUTHORITY_SHA256:boot.selected.sha256,KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE:boot.anchorSelection.path,
    KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256:boot.anchorSelection.sha256,KI_WORKBENCH_LAUNCH_NONCE:nonce});
  if(process.env.KI_READ_ONLY==='1')environment.KI_READ_ONLY='1';
  return environment;
}
async function runDesktop(boot,args){
  const {openRuntime}=require('./pq-runtime.cjs'),{openTools}=require('./pq-tools.cjs'),
    {openArchive}=require('./pq-archive.cjs'),{startBroker}=require('./pq-broker.cjs');
  let runtime,tools,archive,broker,executable,application,child,childFinished,timer,closing=false;
  let failed=false,checking=false,killer;
  const signals=[];
  async function stop(){
    if(closing)return;closing=true;
    await broker?.close().catch(()=>{failed=true;});
    if(child&&child.exitCode===null&&child.signalCode===null){
      child.kill('SIGTERM');
      killer=setTimeout(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');},5000);
    }
  }
  try{
    runtime=await openRuntime({selected:boot.selected});tools=await openTools(runtime);archive=await openArchive(runtime,tools);
    broker=await startBroker({runtime,tools,archive,...boot});
    executable=await runtime.resource('electron');application=await runtime.resource('application');
    await boot.bootstrapCheck();await runtime.checkCurrent();
    const hello=await broker.createGuiCapability();
    child=spawn(executable.path,runArguments(args),{stdio:['pipe','pipe','pipe'],windowsHide:false,shell:false,
      cwd:boot.selection.release.appRoot,env:desktopEnvironment(boot,hello.launchNonce)});
    childFinished=new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',resolve);});
    void childFinished.catch(()=>{});
    child.stdout.on('data',chunk=>chunk.fill(0));child.stderr.on('data',chunk=>chunk.fill(0));
    const ready=Buffer.from(JSON.stringify(hello)+'\n');
    need(ready.length<=65536);
    await new Promise((resolve,reject)=>{child.once('error',reject);child.stdin.write(ready,error=>{
      ready.fill(0);error?reject(error):resolve();});});
    // Parent stdin remains open for the application lifetime. Its disappearance
    // closes the public client channel and every native capability.
    for(const name of ['SIGINT','SIGTERM']){const callback=()=>{void stop();};process.once(name,callback);signals.push([name,callback]);}
    timer=setInterval(()=>{
      if(checking||closing)return;checking=true;
      void (async()=>{await boot.bootstrapCheck();await runtime.checkCurrent();await tools.checkCurrent();await archive.checkCurrent();
        await executable.checkCurrent();await application.checkCurrent();})()
        .catch(async()=>{failed=true;await stop();}).finally(()=>{checking=false;});
    },250);
    const code=await childFinished;
    need(!failed);return Number.isInteger(code)?code:1;
  }finally{
    clearInterval(timer);clearTimeout(killer);for(const [name,callback]of signals)process.off(name,callback);
    await stop();await childFinished?.catch(()=>{});clearTimeout(killer);
    for(const item of [application,executable,archive,tools,runtime])await item?.close().catch(()=>{failed=true;});
  }
}
async function verifyDistribution(boot,args){
  const values=options(args,['--selection','--selection-sha256','--release','--checkpoint','--inventory-set','--artifacts']);
  need(samePath(values['--selection'],boot.selected.path)&&values['--selection-sha256']===boot.selected.sha256);
  for(const name of ['--release','--checkpoint','--inventory-set','--artifacts'])absolute(values[name]);
  const {loadSelection,authorityMaterial,openCurrent}=require('./pq-domain.cjs');
  const {verifyReleaseFiles}=require('./pq-distribution.cjs');
  let state,material,loaded,verified;
  try{
    let existing=true;
    try{await fs.lstat(boot.selection.custody.floorFile);}catch(error){if(error.code==='ENOENT')existing=false;else throw error;}
    if(existing)state=await openCurrent({selected:boot.selected});
    else{
      loaded=await loadSelection(boot.selected);material=await authorityMaterial(loaded.selection);
      // Initial intake is read-only. Owner-selected packet pins remain mandatory
      // until a separately rooted enrollment operation creates the execution floor.
      for(const [flag,name]of [['--release','packet'],['--checkpoint','checkpoint'],['--inventory-set','inventorySet']]){
        need(samePath(values[flag],loaded.selection.release[name].path));
        const identity=loaded.selection.release[name];
        const file=await retained(identity,{maximum:name==='inventorySet'?32*1024*1024:4*1024*1024});
        try{await file.checkCurrent();}finally{await file.close();}
      }
    }
    const authority=state?state.authorities.release:material.authorities.release;
    verified=await verifyReleaseFiles({authority,channel:boot.selection.release.channel,
      minimumReleaseEpoch:state?.floor.releaseEpoch??1,release:values['--release'],checkpoint:values['--checkpoint'],
      inventorySet:values['--inventory-set'],artifacts:values['--artifacts']});
    await boot.bootstrapCheck();await state?.checkCurrent();await material?.checkCurrent();await loaded?.file.checkCurrent();
    await verified.checkCurrent();
    return {verified:true,product:'metadata',version:verified.document.version,releaseEpoch:verified.document.releaseEpoch,
      packetSha256:verified.packetSha256,packetSha512:verified.packetSha512};
  }finally{
    for(const item of [verified,state,material,loaded?.file])await item?.close().catch(()=>{});
  }
}
async function main(args){
  need(args.length>0&&args.length<=128);const boot=await bootstrap();
  try{
    const [command,...tail]=args;
    if(command==='run')return await runDesktop(boot,selectedArguments(tail,boot));
    if(command==='native'){
      const values=options(tail,['--session','--session-sha256']);
      const descriptorSelection={path:absolute(values['--session']),sha256:values['--session-sha256']};
      need(hex(descriptorSelection.sha256,64));
      return await require('./pq-broker.cjs').runNativeSession({descriptorSelection,...boot});
    }
    let result;
    if(command==='verify-release')result=await verifyDistribution(boot,tail);
    else if(command==='owner')result=await require('./pq-owner.cjs').ownerCommand(selectedArguments(tail,boot),boot);
    else if(command==='issue-release'||command==='endorse-release')
      result=await require('./pq-owner.cjs').ownerCommand(args,boot);
    else throw rejected();
    await boot.bootstrapCheck();
    const encoded=require('./pq-wire.cjs').canonicalBytes(result);
    await new Promise((resolve,reject)=>process.stdout.write(Buffer.concat([encoded,Buffer.from('\n')]),error=>error?reject(error):resolve()));
    return 0;
  }finally{await boot.close();}
}
if(require.main===module){
  main(process.argv.slice(2)).then(code=>{process.exitCode=Number.isInteger(code)?code:0;},
    ()=>{process.stderr.write('Protected workbench authority rejected the operation.\n');process.exitCode=77;});
}
module.exports=Object.freeze({main});
