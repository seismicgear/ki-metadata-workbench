'use strict';
const {constants}=require('node:fs');
const {open,lstat,realpath,readdir,mkdir,chmod,rename,unlink,link}=require('node:fs/promises');
const {createHash}=require('node:crypto');
const path=require('node:path');
const {spawn}=require('node:child_process');

const MODULES=['pq-wire.cjs','pq-crypto.cjs','pq-files.cjs','pq-release.cjs','pq-domain.cjs',
  'pq-runtime.cjs','pq-tools.cjs','pq-archive.cjs','pq-rpc.cjs','pq-broker.cjs','pq-owner.cjs','pq-distribution.cjs'];
const INJECTION=['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED',
  'OPENSSL_CONF','OPENSSL_MODULES','LD_PRELOAD','LD_LIBRARY_PATH','DYLD_INSERT_LIBRARIES','DYLD_LIBRARY_PATH',
  'PYTHONHOME','PYTHONPATH','ELECTRON_RUN_AS_NODE','ELECTRON_EXTRA_LAUNCH_ARGS','CHROME_DEVEL_SANDBOX'];
const MAX_JSON=4*1024*1024,MAX_BINARY=512*1024*1024;
function rejected(){const error=new Error('Protected bootstrap installation rejected.');error.code='WORKBENCH_AUTHORITY_REJECTED';return error;}
function need(value){if(!value)throw rejected();}
function same(a,b){const clean=value=>path.resolve(value).replace(/^\\\\\?\\/,'');
  return process.platform==='win32'?clean(a).toLowerCase()===clean(b).toLowerCase():clean(a)===clean(b);}
function absolute(value){need(typeof value==='string'&&path.isAbsolute(value)&&same(value,path.resolve(value))&&value.length<=4096&&!value.includes('\0'));return value;}
function inside(value,root){const rel=path.relative(root,value);return rel===''||!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep);}
function separate(a,b){need(!inside(a,b)&&!inside(b,a));}
function digest(bytes){return {sha256:createHash('sha256').update(bytes).digest('hex'),sha512:createHash('sha512').update(bytes).digest('hex')};}
function snapshot(s){return [s.dev,s.ino,s.mode,s.uid,s.gid,s.nlink,s.size,s.mtimeNs,s.ctimeNs,s.birthtimeNs].map(String).join(':');}
function directoryIdentity(s){return [s.dev,s.ino,s.mode,s.uid,s.gid].map(String).join(':');}
async function exists(file){try{await lstat(file);return true;}catch(error){if(error.code==='ENOENT')return false;throw error;}}
async function parents(file,{directory=false,privateFile=false}={}){
  absolute(file);const rows=[];let cursor=file;
  for(let depth=0;;depth++){
    need(depth<128);const stat=await lstat(cursor,{bigint:true});
    need(!stat.isSymbolicLink()&&(depth===0?(directory?stat.isDirectory():stat.isFile()):stat.isDirectory()));
    if(depth===0&&!directory)need(stat.nlink===1n);
    if(process.platform!=='win32'){
      need(stat.uid===0n||stat.uid===BigInt(process.geteuid()));
      const mode=Number(stat.mode)&0o7777;
      need((mode&0o022)===0||depth>0&&stat.uid===0n&&(mode&0o1000)!==0);
      if(depth===0&&privateFile)need(stat.uid===BigInt(process.geteuid())&&(mode&0o077)===0);
    }
    rows.push({path:cursor,stat,identity:directoryIdentity(stat)});
    if(cursor===path.parse(cursor).root)break;cursor=path.dirname(cursor);
  }
  need(same(await realpath(file),file));return rows;
}
async function heldFile(selected,maximum=MAX_JSON,{privateFile=false}={}){
  need(selected&&/^[a-f0-9]{64}$/.test(selected.sha256)&&
    (selected.sha512===undefined||/^[a-f0-9]{128}$/.test(selected.sha512)));
  const chain=await parents(selected.path,{privateFile}),initial=snapshot(chain[0].stat);
  const length=Number(chain[0].stat.size);
  need(Number.isSafeInteger(length)&&length>=0&&length<=maximum&&(selected.bytes===undefined||selected.bytes===length));
  const handle=await open(selected.path,constants.O_RDONLY|(constants.O_NOFOLLOW||0));
  const chunk=Buffer.alloc(1024*1024);let closed=false;
  try{
    need(snapshot(await handle.stat({bigint:true}))===initial);
    const a=createHash('sha256'),b=createHash('sha512');let offset=0;
    while(offset<length){const row=await handle.read(chunk,0,Math.min(chunk.length,length-offset),offset);
      need(row.bytesRead>0);a.update(chunk.subarray(0,row.bytesRead));b.update(chunk.subarray(0,row.bytesRead));offset+=row.bytesRead;}
    const hashes={sha256:a.digest('hex'),sha512:b.digest('hex')};
    need(hashes.sha256===selected.sha256&&(selected.sha512===undefined||hashes.sha512===selected.sha512));
    const lease={path:selected.path,bytes:length,...hashes,handle,
      async checkCurrent(){
        need(!closed);const current=await parents(selected.path,{privateFile});
        need(current.length===chain.length&&snapshot(current[0].stat)===initial&&snapshot(await handle.stat({bigint:true}))===initial);
        for(let index=1;index<chain.length;index++)need(current[index].identity===chain[index].identity);
      },
      async read(max=MAX_JSON){
        need(length<=max&&max<=32*1024*1024);await this.checkCurrent();const bytes=Buffer.alloc(length);let position=0;
        try{while(position<length){const row=await handle.read(bytes,position,length-position,position);need(row.bytesRead>0);position+=row.bytesRead;}
          const actual=digest(bytes);need(actual.sha256===hashes.sha256&&actual.sha512===hashes.sha512);await this.checkCurrent();return bytes;}
        catch(error){bytes.fill(0);throw error;}
      },
      async close(){if(!closed){closed=true;await handle.close();}}
    };
    await lease.checkCurrent();return Object.freeze(lease);
  }catch(error){await handle.close().catch(()=>{});throw rejected();}finally{chunk.fill(0);}
}
async function custody(helper,mode,file){
  if(process.platform!=='win32')return;
  await helper.checkCurrent();
  await new Promise((resolve,reject)=>{
    const child=spawn(helper.path,['custody',mode,file],{stdio:['ignore','pipe','pipe'],windowsHide:true,shell:false,env:{}});
    let output=Buffer.alloc(0),size=0,done=false;
    const timer=setTimeout(()=>{child.kill();finish(false);},30000);
    function finish(ok){if(done)return;done=true;clearTimeout(timer);output.fill(0);ok?resolve():reject(rejected());}
    child.stdout.on('data',bytes=>{
      if(done){bytes.fill(0);return;}
      size+=bytes.length;if(size>65536){bytes.fill(0);child.kill();finish(false);return;}
      const next=Buffer.concat([output,bytes]);output.fill(0);bytes.fill(0);output=next;
    });
    child.stderr.on('data',bytes=>{size+=bytes.length;bytes.fill(0);if(size>65536){child.kill();finish(false);}});
    child.once('error',()=>finish(false));
    child.once('close',code=>finish(code===0&&output.toString('utf8')==='{"ok":true}\n'));
  });
  await helper.checkCurrent();
}
async function syncDirectory(directory){
  if(process.platform==='win32')return;
  const handle=await open(directory,constants.O_RDONLY|(constants.O_DIRECTORY||0)|(constants.O_NOFOLLOW||0));
  try{await handle.sync();}finally{await handle.close();}
}
async function privateDirectory(directory,helper){
  if(!await exists(directory)){
    await parents(path.dirname(directory),{directory:true});
    if(process.platform==='win32')await custody(helper,'create-private-directory',directory);
    else await mkdir(directory,{mode:0o700});
    await syncDirectory(path.dirname(directory));
  }
  await parents(directory,{directory:true,privateFile:true});
  await custody(helper,'verify-private-directory',directory);
}
async function emptyPrivateFile(file,helper,{parentPrivate=true}={}){
  await parents(path.dirname(file),{directory:true,privateFile:parentPrivate});
  await custody(helper,parentPrivate?'verify-private-directory':'verify-directory',path.dirname(file));
  if(process.platform==='win32'){
    await custody(helper,'create-private-file',file);
    const before=await lstat(file,{bigint:true});
    const handle=await open(file,constants.O_RDWR|(constants.O_NOFOLLOW||0));
    try{need(before.size===0n&&snapshot(before)===snapshot(await handle.stat({bigint:true})));return handle;}
    catch(error){await handle.close();throw error;}
  }
  return open(file,constants.O_RDWR|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW||0),0o600);
}
async function writePrivate(file,bytes,helper,{executable=false,parentPrivate=true}={}){
  const handle=await emptyPrivateFile(file,helper,{parentPrivate});
  try{await handle.writeFile(bytes);await handle.sync();}finally{await handle.close();}
  if(executable&&process.platform!=='win32')await chmod(file,0o700);
  await parents(file,{privateFile:true});await custody(helper,'verify-private-file',file);await syncDirectory(path.dirname(file));
}
async function copyPrivate(source,destination,helper,{executable=false}={}){
  await source.checkCurrent();
  if(await exists(destination)){
    let previous;
    try{previous=await heldFile({path:destination,bytes:source.bytes,sha256:source.sha256,sha512:source.sha512},MAX_BINARY,{privateFile:true});
      await custody(helper,'verify-private-file',destination);
      if(executable&&process.platform!=='win32')await chmod(destination,0o700);
      return;
    }catch(error){
      // Only a declared file in this plan's private, journaled staging tree may
      // be removed as an interrupted copy. Installed bundles are never adopted.
      await parents(destination,{privateFile:true});await custody(helper,'verify-private-file',destination);
      await previous?.close();previous=null;await unlink(destination);
    }finally{await previous?.close();}
  }
  const output=await emptyPrivateFile(destination,helper),chunk=Buffer.alloc(1024*1024);
  try{
    let offset=0;
    while(offset<source.bytes){
      const row=await source.handle.read(chunk,0,Math.min(chunk.length,source.bytes-offset),offset);need(row.bytesRead>0);
      let written=0;while(written<row.bytesRead){const result=await output.write(chunk,written,row.bytesRead-written,offset+written);need(result.bytesWritten>0);written+=result.bytesWritten;}
      offset+=row.bytesRead;chunk.fill(0);
    }
    await output.sync();await source.checkCurrent();
  }finally{chunk.fill(0);await output.close();}
  if(executable&&process.platform!=='win32')await chmod(destination,0o700);
  const checked=await heldFile({path:destination,bytes:source.bytes,sha256:source.sha256,sha512:source.sha512},MAX_BINARY,{privateFile:true});
  try{await custody(helper,'verify-private-file',destination);await checked.checkCurrent();}finally{await checked.close();}
}
async function publishLauncher(file,bytes,helper,planHash,approved){
  const temporary=path.join(path.dirname(file),'.'+path.basename(file)+'.pending-'+planHash);
  const expected={...digest(bytes),bytes:bytes.length};
  if(await exists(file)&&await exists(temporary)){
    const a=await lstat(file,{bigint:true}),b=await lstat(temporary,{bigint:true});
    if(a.isFile()&&b.isFile()&&!a.isSymbolicLink()&&!b.isSymbolicLink()&&a.dev===b.dev&&a.ino===b.ino&&a.nlink===2n&&b.nlink===2n){
      await parents(path.dirname(file),{directory:true});await custody(helper,'verify-directory',path.dirname(file));
      await unlink(temporary);await syncDirectory(path.dirname(file));
    }
  }
  if(await exists(file)){
    const prior=await heldFile({path:file,...expected},MAX_JSON,{privateFile:true});
    try{await custody(helper,'verify-private-file',file);}finally{await prior.close();}
    return;
  }
  if(await exists(temporary)){
    let prior;
    try{prior=await heldFile({path:temporary,...expected},MAX_JSON,{privateFile:true});await custody(helper,'verify-private-file',temporary);}
    catch{await parents(temporary,{privateFile:true});await custody(helper,'verify-private-file',temporary);await unlink(temporary);}
    finally{await prior?.close();}
  }
  if(!await exists(temporary))await writePrivate(temporary,bytes,helper,{executable:true,parentPrivate:false});
  if(process.platform!=='win32')await chmod(temporary,0o700);
  await approved();
  try{await link(temporary,file);}
  catch(error){if(error.code!=='EEXIST')throw error;
    const prior=await heldFile({path:file,...expected},MAX_JSON,{privateFile:true});
    try{await custody(helper,'verify-private-file',file);}finally{await prior.close();}}
  await unlink(temporary);await syncDirectory(path.dirname(file));
  const installed=await heldFile({path:file,...expected},MAX_JSON,{privateFile:true});
  try{await custody(helper,'verify-private-file',file);}finally{await installed.close();}
}
function shell(value){return "'"+value.replaceAll("'","'\\''")+"'";}
function powershell(value){return "'"+value.replaceAll("'","''")+"'";}
function launcher(plan,anchor,anchorHash,command){
  const environment={KI_WORKBENCH_AUTHORITY_FILE:plan.authoritySelection.path,
    KI_WORKBENCH_AUTHORITY_SHA256:plan.authoritySelection.sha256,
    KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE:path.join(plan.destinationRoot,'bootstrap-anchor.json'),
    KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256:anchorHash.sha256};
  for(const value of [anchor.node.path,anchor.entry.path,...Object.values(environment)])need(!/[\r\n\0]/.test(value));
  if(process.platform==='win32')return Buffer.from("$ErrorActionPreference = 'Stop'\r\n"+
    INJECTION.map(name=>'$env:'+name+' = $null').join('\r\n')+'\r\n'+
    Object.entries(environment).map(([name,value])=>'$env:'+name+' = '+powershell(value)).join('\r\n')+'\r\n'+
    '& '+powershell(anchor.node.path)+' '+powershell(anchor.entry.path)+' '+powershell(command)+
    ' --selection '+powershell(plan.authoritySelection.path)+' --selection-sha256 '+powershell(plan.authoritySelection.sha256)+
    ' -- @args\r\nexit $LASTEXITCODE\r\n');
  return Buffer.from('#!/bin/sh\nset -eu\numask 077\nunset '+INJECTION.join(' ')+'\n'+
    Object.entries(environment).map(([name,value])=>'export '+name+'='+shell(value)).join('\n')+'\n'+
    'exec '+shell(anchor.node.path)+' '+shell(anchor.entry.path)+' '+shell(command)+
    ' --selection '+shell(plan.authoritySelection.path)+' --selection-sha256 '+shell(plan.authoritySelection.sha256)+
    ' -- "$@"\n');
}
async function install(options){
  need(process.execArgv.length===0&&INJECTION.every(name=>!process.env[name])&&['win32','linux'].includes(process.platform));
  process.umask(0o077);
  const held=[];let loaded,material;
  try{
    const planFile=await heldFile({path:options['--plan'],sha256:options['--plan-sha256']});held.push(planFile);
    let raw=await planFile.read(),plan;
    try{plan=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}finally{raw.fill(0);}
    need(plan&&plan.schema==='ki.metadata.bootstrap-install.v1'&&plan.version===1&&
      typeof plan.ownerId==='string'&&typeof plan.installationId==='string'&&plan.sources&&
      Array.isArray(plan.sources.modules)&&plan.sources.modules.length===MODULES.length+1);
    absolute(plan.destinationRoot);absolute(plan.launcherDirectory);separate(plan.destinationRoot,plan.launcherDirectory);
    const nativeName=process.platform==='win32'?'ki-meta-custody.exe':'ki-meta-custody';
    const nodeName=process.platform==='win32'?'node.exe':'node';
    const sourceRoot=path.dirname(absolute(plan.sources.entry.path));
    need(path.basename(plan.sources.entry.path)==='pq-entry.cjs'&&same(plan.sources.client.path,path.join(sourceRoot,'pq-client.cjs')));
    const modules=new Map();
    for(const row of plan.sources.modules){
      need(row&&typeof row.name==='string'&&[...MODULES,nativeName].includes(row.name)&&!modules.has(row.name));
      if(row.name!==nativeName)need(same(row.selection.path,path.join(sourceRoot,row.name)));
      modules.set(row.name,row.selection);
    }
    need(MODULES.every(name=>modules.has(name))&&modules.has(nativeName));
    const sources=new Map();
    for(const [name,selected]of [['pq-entry.cjs',plan.sources.entry],['pq-client.cjs',plan.sources.client],
      ...modules,[nodeName,plan.sources.node]]){
      need(/^[a-f0-9]{64}$/.test(selected.sha256)&&/^[a-f0-9]{128}$/.test(selected.sha512));
      const file=await heldFile(selected,name===nodeName?MAX_BINARY:name===nativeName?128*1024*1024:MAX_JSON);
      held.push(file);sources.set(name,file);
    }
    const helper=sources.get(nativeName);
    for(const file of held)await custody(helper,'verify-file',file.path);
    await custody(helper,'verify-directory',sourceRoot);
    for(const file of held)await file.checkCurrent();
    // These are independently pinned sources. Candidate modules are never
    // loaded by the installer, even when they carry matching-looking metadata.
    const wire=require(path.join(sourceRoot,'pq-wire.cjs'));
    const fileApi=require(path.join(sourceRoot,'pq-files.cjs'));
    if(process.platform==='win32')fileApi.setWindowsCustody((file,value)=>{
      need(!value.ancestor||value.directory);
      const mode=value.create?(value.directory?'create-private-directory':'create-private-file'):
        value.ancestor?'verify-ancestor-directory':value.privateFile?(value.directory?'verify-private-directory':'verify-private-file'):
          value.directory?'verify-directory':'verify-file';
      return custody(helper,mode,file);
    });
    const domain=require(path.join(sourceRoot,'pq-domain.cjs'));
    const release=require(path.join(sourceRoot,'pq-release.cjs'));
    need(wire.exactObject(plan,['schema','version','ownerId','installationId','destinationRoot','launcherDirectory','authoritySelection','sources'])&&
      wire.exactObject(plan.sources,['node','entry','client','modules']));
    const canonicalPlan=wire.canonicalBytes(plan);need(digest(canonicalPlan).sha256===planFile.sha256);
    need(/^[a-f0-9]{64}$/.test(plan.authoritySelection.sha256)&&/^[a-f0-9]{128}$/.test(plan.authoritySelection.sha512));
    loaded=await domain.loadSelection(plan.authoritySelection);
    need(loaded.selection.ownerId===plan.ownerId&&loaded.selection.installationId===plan.installationId&&
      loaded.file.sha256===plan.authoritySelection.sha256&&loaded.file.sha512===plan.authoritySelection.sha512);
    const candidate=loaded.selection.release.appRoot;
    separate(plan.destinationRoot,candidate);separate(plan.launcherDirectory,candidate);separate(sourceRoot,candidate);
    for(const file of held)need(!inside(file.path,candidate)&&!inside(file.path,plan.destinationRoot));
    need(!inside(plan.authoritySelection.path,candidate)&&!inside(plan.authoritySelection.path,plan.destinationRoot));
    material=await domain.authorityMaterial(loaded.selection);
    const approvalFile=await heldFile({path:options['--approval'],sha256:options['--approval-sha256']});held.push(approvalFile);
    raw=await approvalFile.read();let approval;
    try{approval=wire.parseCanonical(raw);}finally{raw.fill(0);}
    need(wire.exactObject(approval,['payload','checkpoint'])&&wire.canonicalBytes(approval.payload).equals(canonicalPlan));
    async function approved(){
      for(const file of held)await file.checkCurrent();
      await loaded.file.checkCurrent();await material.checkCurrent();
      release.verifyRootStatement(material.authorities.archive,'bootstrap-install',canonicalPlan,approval.checkpoint);
    }
    await approved();
    const located=name=>{const file=sources.get(name);return {path:path.join(plan.destinationRoot,name),bytes:file.bytes,sha256:file.sha256,sha512:file.sha512};};
    const anchor={schema:'ki.metadata.bootstrap-anchor.v1',version:1,ownerId:plan.ownerId,installationId:plan.installationId,
      node:located(nodeName),entry:located('pq-entry.cjs'),client:located('pq-client.cjs'),
      modules:[...modules.keys()].sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b))).map(located),
      authoritySelection:plan.authoritySelection};
    const anchorBytes=wire.canonicalBytes(anchor),anchorHash=digest(anchorBytes);
    const expected=loaded.selection.bootstrap;
    need(same(expected.anchorPath,path.join(plan.destinationRoot,'bootstrap-anchor.json')));
    for(const [key,name]of [['node',nodeName],['entry','pq-entry.cjs'],['client','pq-client.cjs'],['custody',nativeName]]){
      const selected=expected[key],installed=located(name);
      need(same(selected.path,installed.path)&&selected.sha256===installed.sha256&&selected.sha512===installed.sha512&&
        (selected.bytes===undefined||selected.bytes===installed.bytes));
    }
    const parent=path.dirname(plan.destinationRoot);
    if(!await exists(parent))await privateDirectory(parent,helper);
    await parents(parent,{directory:true});await custody(helper,'verify-directory',parent);
    const stage=plan.destinationRoot+'.pending-'+planFile.sha256;
    const journal=stage+'.json';
    if(await exists(journal)){
      const file=await heldFile({path:journal,sha256:planFile.sha256},MAX_JSON,{privateFile:true});
      try{await custody(helper,'verify-private-file',journal);}finally{await file.close();}
    }else{
      // The journal itself is private. Existing protected parent permissions
      // remain unchanged; the new staging directory is owner-only.
      await writePrivate(journal,canonicalPlan,helper,{parentPrivate:false});
    }
    if(!await exists(plan.destinationRoot)){
      await privateDirectory(stage,helper);
      const expectedStage=new Set([...sources.keys(),'bootstrap-anchor.json']);
      for(const entry of await readdir(stage,{withFileTypes:true}))need(entry.isFile()&&!entry.isSymbolicLink()&&expectedStage.has(entry.name));
      for(const [name,file]of sources)await copyPrivate(file,path.join(stage,name),helper,{executable:name===nodeName||name===nativeName});
      const anchorPath=path.join(stage,'bootstrap-anchor.json');
      if(await exists(anchorPath)){
        try{const file=await heldFile({path:anchorPath,...anchorHash},MAX_JSON,{privateFile:true});await file.close();}
        catch{await parents(anchorPath,{privateFile:true});await custody(helper,'verify-private-file',anchorPath);await unlink(anchorPath);await writePrivate(anchorPath,anchorBytes,helper);}
      }else await writePrivate(anchorPath,anchorBytes,helper);
      await approved();await syncDirectory(stage);need(!await exists(plan.destinationRoot));
      await rename(stage,plan.destinationRoot);await syncDirectory(parent);
    }
    await parents(plan.destinationRoot,{directory:true,privateFile:true});
    await custody(helper,'verify-private-directory',plan.destinationRoot);
    const expectedNames=new Set([...sources.keys(),'bootstrap-anchor.json']);
    const actual=await readdir(plan.destinationRoot,{withFileTypes:true});
    need(actual.length===expectedNames.size&&actual.every(row=>row.isFile()&&!row.isSymbolicLink()&&expectedNames.has(row.name)));
    for(const [name,selected]of sources){
      const file=await heldFile({path:path.join(plan.destinationRoot,name),bytes:selected.bytes,sha256:selected.sha256,sha512:selected.sha512},MAX_BINARY,{privateFile:true});
      try{await custody(helper,'verify-private-file',file.path);
        if(process.platform!=='win32'&&(name===nodeName||name===nativeName))need((Number((await lstat(file.path)).mode)&0o100)!==0);
      }finally{await file.close();}
    }
    const installedAnchor=await heldFile({path:path.join(plan.destinationRoot,'bootstrap-anchor.json'),...anchorHash},MAX_JSON,{privateFile:true});
    await installedAnchor.close();
    if(!await exists(plan.launcherDirectory))await privateDirectory(plan.launcherDirectory,helper);
    await parents(plan.launcherDirectory,{directory:true});await custody(helper,'verify-directory',plan.launcherDirectory);
    const launchers=[];
    for(const [name,command]of [['ki-metadata-workbench','run'],['ki-metadata-owner','owner']]){
      const file=path.join(plan.launcherDirectory,name+(process.platform==='win32'?'.ps1':''));
      const bytes=launcher(plan,anchor,anchorHash,command);
      try{
        await approved();
        await publishLauncher(file,bytes,helper,planFile.sha256,approved);
        launchers.push(file);
      }finally{bytes.fill(0);}
    }
    await approved();await unlink(journal);await syncDirectory(parent);
    return {installed:true,anchor:{path:path.join(plan.destinationRoot,'bootstrap-anchor.json'),bytes:anchorBytes.length,...anchorHash},launchers};
  }finally{
    let failure;
    for(const file of [material,loaded?.file,...held.reverse()])try{await file?.close();}catch(error){failure??=error;}
    if(failure)throw failure;
  }
}
if(require.main===module){
  const args=process.argv.slice(2),options={};
  try{
    need(args.length===8);
    for(let index=0;index<args.length;index+=2){need(['--plan','--plan-sha256','--approval','--approval-sha256'].includes(args[index])&&!Object.hasOwn(options,args[index]));options[args[index]]=args[index+1];}
    void install(options).then(result=>process.stdout.write(JSON.stringify(result)+'\n'),
      ()=>{process.stderr.write('bootstrap_install_rejected\n');process.exitCode=77;});
  }catch{process.stderr.write('bootstrap_install_rejected\n');process.exitCode=77;}
}
module.exports=Object.freeze({install});
