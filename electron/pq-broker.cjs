'use strict';
// Local capability broker. Signature authority and recovery KEKs remain in the
// independently installed Node supervisor; only fresh per-archive DEKs reach Rust.
const net=require('node:net');
const {spawn}=require('node:child_process');
const {randomBytes}=require('node:crypto');
const {chmod,lstat,unlink}=require('node:fs/promises');
const {join,dirname,isAbsolute,resolve,sep}=require('node:path');
const {TextDecoder}=require('node:util');
const {canonicalBytes,parseCanonical,digestBytes,exactObject,isSha256,isSha512,
  requireAuthority,authorityRejected}=require('./pq-wire.cjs');
const {openFile,writeNew,assertPrivateDirectory,syncDirectory,absolute}=require('./pq-files.cjs');
const {verifyStatement,frozen,inside}=require('./pq-domain.cjs');
const rpc=require('./pq-rpc.cjs');
const MIB=1024*1024,GUI_MAX=16*MIB,NATIVE_MAX=4*MIB;
const TOOLS=['exiftool','ffmpeg','ffprobe'];
const ENVIRONMENT=['KI_DATA_DIR','KI_FFMPEG','KI_FFPROBE','KI_EXIFTOOL','KI_TOOL_SELECTIONS','KI_READ_ONLY'];
const TOOL_ENV={exiftool:'KI_EXIFTOOL',ffmpeg:'KI_FFMPEG',ffprobe:'KI_FFPROBE'};
const TOKEN=/^[a-f0-9]{64}$/;
const utf8=new TextDecoder('utf-8',{fatal:true});
function token(){return randomBytes(32).toString('hex');}
function same(a,b,maximum=4*MIB){return canonicalBytes(a,maximum).equals(canonicalBytes(b,maximum));}
function object(value){return value!==null&&typeof value==='object'&&!Array.isArray(value);}
function pathValue(value){requireAuthority(typeof value==='string'&&value.length>0&&value.length<=4096&&
  isAbsolute(value)&&!/[\0\r\n]/.test(value));return absolute(value);}
function pathEqual(a,b){const normalize=value=>process.platform==='win32'?resolve(value).toLowerCase():resolve(value);
  return normalize(a)===normalize(b);}
function identity(value){requireAuthority(exactObject(value,['path','bytes','sha256','sha512'])&&
  Number.isSafeInteger(value.bytes)&&value.bytes>0&&value.bytes<=4*1024*MIB&&isSha256(value.sha256)&&isSha512(value.sha512));
  pathValue(value.path);return value;}
function publicIdentity(value){return {path:value.path,bytes:value.bytes,sha256:value.sha256,sha512:value.sha512};}
function selected(value){requireAuthority(exactObject(value,['path','sha256'])&&isSha256(value.sha256));pathValue(value.path);return value;}
function environment(value){
  requireAuthority(exactObject(value,ENVIRONMENT)&&ENVIRONMENT.every(name=>typeof value[name]==='string'&&value[name].length<=65536)&&
    ['0','1'].includes(value.KI_READ_ONLY));
  pathValue(value.KI_DATA_DIR);
  for(const name of TOOLS)pathValue(value[TOOL_ENV[name]]);
  requireAuthority(Buffer.byteLength(value.KI_TOOL_SELECTIONS,'utf8')<=65536);
  const saved=JSON.parse(value.KI_TOOL_SELECTIONS);
  requireAuthority(object(saved)&&Object.keys(saved).every(name=>TOOLS.includes(name)));
  for(const row of Object.values(saved))identity(row);
  return {saved,values:frozen(structuredClone(value))};
}
async function writeBytes(stream,bytes){
  requireAuthority(!stream.destroyed&&stream.writable);
  await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>finish(authorityRejected()),30000);
    function finish(error){clearTimeout(timer);stream.off('error',failed);error?reject(authorityRejected()):resolve();}
    function failed(){finish(authorityRejected());}
    stream.once('error',failed);stream.write(bytes,finish);
  });
}
// One line is processed at a time. Backpressure applies before the next request
// is admitted, and buffered partial lines are bounded and erased on every exit.
async function consumeLines(stream,maximum,onLine){
  let buffer=Buffer.alloc(65536),used=0;
  function append(bytes){
    const limit=typeof maximum==='function'?maximum():maximum;
    requireAuthority(used+bytes.length<=limit);
    if(used+bytes.length>buffer.length){
      const next=Buffer.alloc(Math.min(limit,Math.max(used+bytes.length,buffer.length*2)));
      buffer.copy(next,0,0,used);buffer.fill(0);buffer=next;
    }
    bytes.copy(buffer,used);used+=bytes.length;
  }
  try{
    for await(const chunk of stream){
      try{
        let offset=0;
        for(;;){
          const end=chunk.indexOf(10,offset);
          if(end<0){append(chunk.subarray(offset));break;}
          append(chunk.subarray(offset,end));requireAuthority(used>0);
          const line=Buffer.from(buffer.subarray(0,used));buffer.fill(0,0,used);used=0;
          try{await onLine(line);}finally{line.fill(0);}
          offset=end+1;if(offset===chunk.length)break;
        }
      }finally{chunk.fill(0);}
    }
    requireAuthority(used===0);
  }finally{buffer.fill(0);}
}
function peekNonce(line){
  requireAuthority(line.length<=65536);
  const frame=JSON.parse(utf8.decode(line));
  requireAuthority(typeof frame.payload==='string'&&frame.payload.length<=65536);
  const bytes=Buffer.from(frame.payload,'base64');
  try{
    requireAuthority(bytes.length<=49152&&bytes.toString('base64')===frame.payload);
    const payload=parseCanonical(bytes,65536);
    requireAuthority(TOKEN.test(payload.launchNonce));return payload.launchNonce;
  }finally{bytes.fill(0);}
}
async function listenLocal(directory,onConnection){
  await assertPrivateDirectory(directory);
  const endpoint=process.platform==='win32'?'\\\\.\\pipe\\ki-metadata-'+token():
    join(directory,'b-'+randomBytes(10).toString('hex')+'.sock');
  if(process.platform!=='win32')requireAuthority(Buffer.byteLength(endpoint)<=103);
  const sockets=new Set();
  const server=net.createServer({allowHalfOpen:false},onConnection);
  await new Promise((resolve,reject)=>{server.once('error',reject);
    server.listen({path:endpoint,readableAll:false,writableAll:false},()=>{server.off('error',reject);resolve();});});
  server.on('error',()=>{for(const socket of sockets)socket.destroy();});
  server.on('connection',socket=>{sockets.add(socket);socket.once('close',()=>sockets.delete(socket));});
  let snapshot=null,closed=false;
  try{
    if(process.platform!=='win32'){
      await chmod(endpoint,0o600);snapshot=await lstat(endpoint,{bigint:true});
      requireAuthority(snapshot.isSocket()&&snapshot.uid===BigInt(process.geteuid())&&(Number(snapshot.mode)&0o077)===0);
    }
    await assertPrivateDirectory(directory);
  }catch(error){server.close();for(const socket of sockets)socket.destroy();throw authorityRejected();}
  return {
    endpoint,
    async checkCurrent(){
      requireAuthority(!closed&&server.listening);await assertPrivateDirectory(directory);
      if(snapshot){
        const now=await lstat(endpoint,{bigint:true});
        requireAuthority(now.isSocket()&&now.dev===snapshot.dev&&now.ino===snapshot.ino&&
          now.uid===snapshot.uid&&now.mode===snapshot.mode);
      }
    },
    async close(){
      if(closed)return;closed=true;for(const socket of sockets)socket.destroy();
      await new Promise(resolve=>server.close(()=>resolve()));
      if(snapshot){
        try{const now=await lstat(endpoint,{bigint:true});
          requireAuthority(now.isSocket()&&now.dev===snapshot.dev&&now.ino===snapshot.ino);
          await unlink(endpoint);await syncDirectory(directory);
        }catch(error){if(error?.code!=='ENOENT')throw authorityRejected();}
      }
    }
  };
}
async function serveCapability(socket,lookup,dispatch,check,onDisconnect){
  let record=null,sequence=0,authenticated=false;
  socket.setTimeout(10000,()=>socket.destroy());
  try{
    await consumeLines(socket,()=>record?Math.ceil(record.maximum*4/3)+65536:65536,async line=>{
      const candidate=record||lookup(peekNonce(line));
      requireAuthority(candidate&&!candidate.closed&&(!candidate.socket||candidate.socket===socket));
      const request=rpc.decode(candidate.key,'request',line,sequence+1,{maximum:candidate.maximum});
      requireAuthority(exactObject(request,['method','params','launchNonce','context'])&&
        typeof request.method==='string'&&request.method.length<=64&&object(request.params)&&
        request.launchNonce===candidate.launchNonce&&same(request.context,candidate.context));
      if(!record){record=candidate;record.socket=socket;authenticated=true;}
      sequence++;socket.setTimeout(35000,()=>socket.destroy());
      let response;
      try{await check(record);response={ok:true,result:await dispatch(record,request.method,request.params)};
        await check(record);
      }catch(error){
        await check(record);response={ok:false,error:'WORKBENCH_AUTHORITY_REJECTED'};
      }
      const bytes=rpc.encode(record.key,'response',sequence,response,{maximum:record.maximum});
      try{await writeBytes(socket,bytes);}finally{bytes.fill(0);}
      socket.setTimeout(0);
    });
  }catch{}finally{
    socket.destroy();
    if(authenticated&&record.socket===socket){record.socket=null;await onDisconnect(record).catch(()=>{});}
  }
}
async function startBroker({runtime,tools,archive,anchor,anchorSelection,bootstrapCheck}){
  requireAuthority(runtime&&tools&&archive&&typeof bootstrapCheck==='function');
  selected(anchorSelection);selected({path:anchor.authoritySelection.path,sha256:anchor.authoritySelection.sha256});
  const context=frozen(structuredClone(runtime.context)),directory=pathValue(runtime.state.selection.custody.controlDirectory);
  requireAuthority(context.installationId===anchor.installationId&&context.ownerId===anchor.ownerId);
  const capabilities=new Map(),leases=new Map(),tasks=new Set();
  let local,closed=false,closing=null,guiCreated=false,monitor=null,checking=null;
  async function current(){
    requireAuthority(!closed);await bootstrapCheck();await runtime.checkCurrent();await tools.checkCurrent();
    await archive.checkCurrent();if(local)await local.checkCurrent();requireAuthority(!closed);
  }
  function addCapability(role,nonce=token()){
    requireAuthority(capabilities.size<16&&!capabilities.has(nonce));
    const cap={role,key:randomBytes(32),launchNonce:nonce,context,maximum:role==='gui'?GUI_MAX:NATIVE_MAX,
      socket:null,closed:false,leases:new Set(),native:null};
    capabilities.set(nonce,cap);return cap;
  }
  async function revoke(cap){
    if(!cap||cap.closed)return;cap.closed=true;cap.socket?.destroy();cap.key.fill(0);capabilities.delete(cap.launchNonce);
    const failures=[];
    for(const id of [...cap.leases])try{await dropLease(id,cap);}catch(error){failures.push(error);}
    if(cap.native&&!cap.native.closed)try{await cap.native.close();}catch(error){failures.push(error);}
    if(failures.length)throw authorityRejected();
  }
  function keepLease(owner,value,check,close){
    requireAuthority(!owner.closed&&owner.leases.size<64&&leases.size<128);
    const id=token();leases.set(id,{owner,value,check,close});owner.leases.add(id);return id;
  }
  async function dropLease(id,owner){
    const held=leases.get(id);requireAuthority(held&&held.owner===owner);
    leases.delete(id);owner.leases.delete(id);await held.close();
  }
  async function checkCapability(cap){
    requireAuthority(!cap.closed);await current();
    if(cap.native)await cap.native.check();
  }
  async function prepareNative(owner,params){
    requireAuthority(exactObject(params,['binary','environment']));pathValue(params.binary);
    const parsed=environment(params.environment),values=parsed.values;
    const binary=await runtime.resource('native'),heldTools=[],views=[];
    let file,descriptorFile,descriptorPath,nativeCap,retained,leaseId;
    try{
      requireAuthority(pathEqual(params.binary,binary.path));
      requireAuthority(!inside(values.KI_DATA_DIR,runtime.state.selection.release.appRoot)&&
        !inside(values.KI_DATA_DIR,directory)&&!inside(directory,values.KI_DATA_DIR)&&
        !inside(values.KI_DATA_DIR,dirname(anchorSelection.path)));
      file=await openFile(binary.path,{...publicIdentity(binary),maximum:4*1024*MIB});
      const effective={};
      for(const name of TOOLS){
        const path=values[TOOL_ENV[name]];
        let expected=parsed.saved[name];
        if(!expected){const view=await runtime.resource('tool:'+name);views.push(view);expected=publicIdentity(view);}
        requireAuthority(pathEqual(path,expected.path));
        const lease=await tools.admit({name,path,identity:expected});heldTools.push(lease);
        effective[name]=publicIdentity(lease);
      }
      const nonce=token();nativeCap=addCapability('native',nonce);
      descriptorPath=join(directory,'native-'+nonce+'.json');
      const descriptor={
        schema:'ki.metadata.native-session.v1',version:1,launchNonce:nonce,parentPid:process.pid,
        upstream:{endpoint:local.endpoint,capability:nativeCap.key.toString('base64url')},
        selection:{path:anchor.authoritySelection.path,sha256:anchor.authoritySelection.sha256},
        anchorSelection,context,controlDirectory:directory,binary:publicIdentity(file),
        environment:values,effectiveTools:effective
      };
      const bytes=canonicalBytes(descriptor,262144);
      let descriptorDigest;
      try{descriptorDigest=digestBytes(bytes);await writeNew(descriptorPath,bytes);
        descriptorFile=await openFile(descriptorPath,{...descriptorDigest,privateFile:true,maximum:262144});
      }finally{bytes.fill(0);}
      const admissions=new Map(),session={readOnly:values.KI_READ_ONLY==='1',dataDirectory:values.KI_DATA_DIR,seenTools:new Set()};
      retained={
        closed:false,activated:false,descriptorSelection:{path:descriptorPath,sha256:descriptorDigest.sha256},
        session,effective,admissions,
        async check(){
          requireAuthority(!this.closed&&!owner.closed);await binary.checkCurrent();await file.checkCurrent();
          await descriptorFile.checkCurrent();for(const view of views)await view.checkCurrent();
          for(const tool of heldTools)await tool.checkCurrent();
          for(const tool of admissions.values())await tool.checkCurrent();
        },
        async close(){
          if(this.closed)return;this.closed=true;
          nativeCap.closed=true;nativeCap.socket?.destroy();nativeCap.key.fill(0);capabilities.delete(nativeCap.launchNonce);
          let failed=false;
          for(const item of [...admissions.values(),...heldTools,...views,binary,file])try{await item.close();}catch{failed=true;}
          admissions.clear();
          try{await descriptorFile.checkCurrent();await descriptorFile.close();await unlink(descriptorPath);await syncDirectory(directory);}
          catch{failed=true;}
          if(failed)throw authorityRejected();
        }
      };
      nativeCap.native=retained;
      leaseId=keepLease(owner,retained,()=>retained.check(),()=>retained.close());
      await retained.check();
      return {leaseId,descriptor:retained.descriptorSelection,launchNonce:nonce};
    }catch(error){
      if(leaseId&&leases.has(leaseId)){await dropLease(leaseId,owner).catch(()=>{});}
      else if(retained)await retained.close().catch(()=>{});
      else{
        if(nativeCap){nativeCap.closed=true;nativeCap.key.fill(0);capabilities.delete(nativeCap.launchNonce);}
        for(const item of [...heldTools,...views,binary,file,descriptorFile])await item?.close().catch(()=>{});
        if(descriptorFile&&descriptorPath)await unlink(descriptorPath).catch(()=>{});
      }
      throw authorityRejected();
    }
  }
  async function dispatch(cap,method,params){
    if(method==='check'){requireAuthority(exactObject(params,[]));return {current:true,context};}
    if(cap.role==='gui'){
      if(method==='lease-check'||method==='lease-close'){
        requireAuthority(exactObject(params,['leaseId'])&&TOKEN.test(params.leaseId));
        const held=leases.get(params.leaseId);requireAuthority(held&&held.owner===cap);
        if(method==='lease-check'){await held.check();return {current:true};}
        await dropLease(params.leaseId,cap);return {closed:true};
      }
      if(method==='tool-select'){
        requireAuthority(exactObject(params,['name','path'])&&TOOLS.includes(params.name));pathValue(params.path);
        const tool=await tools.admit(params);
        try{const leaseId=keepLease(cap,tool,()=>tool.checkCurrent(),()=>tool.close());
          return {leaseId,...publicIdentity(tool)};}catch(error){await tool.close();throw error;}
      }
      if(method==='policy-verify'){
        requireAuthority(exactObject(params,['packet'])&&typeof params.packet==='string'&&params.packet.length<=Math.ceil(8*MIB*4/3)+4);
        const bytes=Buffer.from(params.packet,'base64');let retained=false;
        try{
          requireAuthority(bytes.length>0&&bytes.length<=8*MIB&&bytes.toString('base64')===params.packet);
          const authority=runtime.state.authorities.preset;
          const verified=verifyStatement(authority,'preset','organization-policy',bytes);
          const check=async()=>{requireAuthority(Math.floor(Date.now()/1000)<verified.context.expiresAt);
            await runtime.checkCurrent();};
          const leaseId=keepLease(cap,verified,check,async()=>bytes.fill(0));retained=true;
          return {leaseId,pack:verified.payload,publisher:authority.grant.displayName,
            receipt:{schema:'ki.metadata.organization-policy-origin.v1',version:1,publisher:authority.grant.displayName,
              scopeId:verified.context.scopeId,epoch:verified.context.trustEpoch,generation:context.generation,
              classicalKeyId:verified.context.classicalKeyId,postQuantumKeyId:verified.context.postQuantumKeyId,
              packetSha512:verified.packetSha512}};
        }finally{if(!retained)bytes.fill(0);}
      }
      if(method==='native-prepare')return prepareNative(cap,params);
      throw authorityRejected();
    }
    const native=cap.native;requireAuthority(native&&!native.closed);
    if(method==='native-open'){
      requireAuthority(exactObject(params,['descriptor'])&&!native.activated&&same(params.descriptor,native.descriptorSelection));
      native.activated=true;return {current:true,context};
    }
    requireAuthority(native.activated);
    if(method==='native-close'){requireAuthority(exactObject(params,[]));return {closed:true};}
    if(method==='tool-admit'){
      requireAuthority(exactObject(params,['name','path','bytes','sha256','sha512','argsDigest'])&&
        TOOLS.includes(params.name)&&isSha512(params.argsDigest)&&native.admissions.size<32);
      const claimed=identity({path:params.path,bytes:params.bytes,sha256:params.sha256,sha512:params.sha512});
      requireAuthority(same(claimed,native.effective[params.name]));
      const tool=await tools.admit({name:params.name,path:params.path,identity:claimed,argsDigest:params.argsDigest});
      const admissionId=token();native.admissions.set(admissionId,tool);
      native.session.seenTools.add(params.name+':'+tool.sha512);
      return {admissionId,environment:tool.environment,workingDirectory:tool.workingDirectory,toolPolicySha512:tool.toolPolicySha512};
    }
    if(method==='tool-release'){
      requireAuthority(exactObject(params,['admissionId'])&&TOKEN.test(params.admissionId));
      const tool=native.admissions.get(params.admissionId);requireAuthority(tool);
      native.admissions.delete(params.admissionId);await tool.close();return {released:true};
    }
    if(method==='archive-status'){requireAuthority(exactObject(params,[]));return archive.status();}
    if(method==='archive-create')return archive.create(params,native.session);
    if(method==='archive-open')return archive.open(params,native.session);
    if(method==='archive-control')return archive.control(params,native.session);
    throw authorityRejected();
  }
  async function close(){
    if(closing)return closing;closed=true;clearInterval(monitor);
    closing=(async()=>{
      let failed=false;
      for(const cap of [...capabilities.values()])try{await revoke(cap);}catch{failed=true;}
      try{await local?.close();}catch{failed=true;}
      if(failed)throw authorityRejected();
    })();return closing;
  }
  await current();
  try{
    local=await listenLocal(directory,socket=>{
      if(closed||tasks.size>=32){socket.destroy();return;}
      const task=serveCapability(socket,nonce=>capabilities.get(nonce),dispatch,checkCapability,revoke);
      tasks.add(task);void task.finally(()=>tasks.delete(task));
    });
    monitor=setInterval(()=>{
      if(checking||closed)return;
      checking=current().catch(()=>close()).finally(()=>{checking=null;});
      void checking.catch(()=>{});
    },1000);monitor.unref();
    return Object.freeze({
      endpoint:local.endpoint,
      async createGuiCapability(){
        requireAuthority(!guiCreated);await current();guiCreated=true;
        const cap=addCapability('gui');
        return {version:1,parentPid:process.pid,endpoint:local.endpoint,capability:cap.key.toString('base64url'),
          launchNonce:cap.launchNonce,selection:{path:anchor.authoritySelection.path,sha256:anchor.authoritySelection.sha256},context};
      },
      close
    });
  }catch(error){await close().catch(()=>{});throw authorityRejected();}
}

async function runNativeSession({descriptorSelection,anchor,anchorSelection,bootstrapCheck}){
  selected(descriptorSelection);selected(anchorSelection);
  requireAuthority(typeof bootstrapCheck==='function');
  let descriptorFile,binary,upstream,local,child,monitor,checking,pending,outputTask,inputTask;
  let stopping=false,failed=false,exited=false,exitStatus=null,resolveExit;
  const exit=new Promise(resolve=>{resolveExit=resolve;});
  const nativeKey=randomBytes(32),connections=new Set();
  let descriptor,cap;
  async function current(){
    requireAuthority(!stopping);await bootstrapCheck();await descriptorFile.checkCurrent();await binary.checkCurrent();
    if(local)await local.checkCurrent();
    const response=await upstream.request('check');
    requireAuthority(response?.current===true&&same(response.context,descriptor.context)&&!stopping);
  }
  function rejectPending(){
    if(pending){const held=pending;pending=null;clearTimeout(held.timer);held.reject(authorityRejected());}
  }
  function stop(){
    if(stopping)return;stopping=true;rejectPending();clearInterval(monitor);
    // Closing the private authority channel makes active native effects cancel.
    // Keep the engine and its process-tree owners alive while they reap tools.
    for(const socket of connections)socket.destroy();
    child?.stdin.end();process.stdin.destroy();
  }
  const interrupted=()=>{failed=true;stop();};
  try{
    await bootstrapCheck();
    descriptorFile=await openFile(descriptorSelection.path,{sha256:descriptorSelection.sha256,privateFile:true,maximum:262144});
    const bytes=await descriptorFile.read(262144);
    try{descriptor=frozen(parseCanonical(bytes,262144));}finally{bytes.fill(0);}
    requireAuthority(exactObject(descriptor,['schema','version','launchNonce','parentPid','upstream','selection','anchorSelection',
      'context','controlDirectory','binary','environment','effectiveTools'])&&
      descriptor.schema==='ki.metadata.native-session.v1'&&descriptor.version===1&&TOKEN.test(descriptor.launchNonce)&&
      descriptor.launchNonce===process.env.KI_WORKBENCH_LAUNCH_NONCE&&Number.isSafeInteger(descriptor.parentPid)&&descriptor.parentPid>0&&
      same(descriptor.anchorSelection,anchorSelection)&&
      descriptor.selection.path===anchor.authoritySelection.path&&descriptor.selection.sha256===anchor.authoritySelection.sha256&&
      descriptor.context.installationId===anchor.installationId&&descriptor.context.ownerId===anchor.ownerId&&
      process.env.KI_WORKBENCH_AUTHORITY_FILE===descriptor.selection.path&&
      process.env.KI_WORKBENCH_AUTHORITY_SHA256===descriptor.selection.sha256&&
      process.env.KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE===anchorSelection.path&&
      process.env.KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256===anchorSelection.sha256);
    selected(descriptor.selection);identity(descriptor.binary);environment(descriptor.environment);
    pathValue(descriptor.controlDirectory);
    requireAuthority(pathEqual(dirname(descriptorSelection.path),descriptor.controlDirectory)&&
      exactObject(descriptor.upstream,['endpoint','capability'])&&
      typeof descriptor.upstream.endpoint==='string'&&descriptor.upstream.endpoint.length<=4096&&
      typeof descriptor.upstream.capability==='string'&&exactObject(descriptor.effectiveTools,TOOLS));
    for(const name of TOOLS){
      identity(descriptor.effectiveTools[name]);
      requireAuthority(pathEqual(descriptor.effectiveTools[name].path,descriptor.environment[TOOL_ENV[name]]));
    }
    if(process.platform==='win32')requireAuthority(descriptor.upstream.endpoint.startsWith('\\\\.\\pipe\\ki-metadata-'));
    else requireAuthority(pathEqual(dirname(descriptor.upstream.endpoint),descriptor.controlDirectory));
    await assertPrivateDirectory(descriptor.controlDirectory);
    binary=await openFile(descriptor.binary.path,{...descriptor.binary,maximum:4*1024*MIB});
    upstream=await rpc.connect({...descriptor.upstream,launchNonce:descriptor.launchNonce,context:descriptor.context,
      parentPid:descriptor.parentPid,maximum:NATIVE_MAX});
    const opened=await upstream.request('native-open',{descriptor:descriptorSelection});
    requireAuthority(opened?.current===true&&same(opened.context,descriptor.context));
    cap={key:nativeKey,launchNonce:descriptor.launchNonce,context:descriptor.context,maximum:NATIVE_MAX,socket:null,closed:false};
    const allowed=new Set(['check','tool-admit','tool-release','archive-status','archive-create','archive-open','archive-control']);
    local=await listenLocal(descriptor.controlDirectory,socket=>{
      if(stopping||connections.size>=4){socket.destroy();return;}
      connections.add(socket);socket.once('close',()=>connections.delete(socket));
      void serveCapability(socket,nonce=>nonce===cap.launchNonce?cap:null,
        async(record,method,params)=>{requireAuthority(allowed.has(method));return upstream.request(method,params);},
        current,async()=>{if(!exited){failed=true;stop();}});
    });
    await current();
    const env=Object.assign(Object.create(null),descriptor.environment,{
      KI_WORKBENCH_AUTHORITY_FILE:descriptor.selection.path,KI_WORKBENCH_AUTHORITY_SHA256:descriptor.selection.sha256,
      KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE:anchorSelection.path,KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256:anchorSelection.sha256,
      KI_WORKBENCH_LAUNCH_NONCE:descriptor.launchNonce
    });
    child=spawn(binary.path,['serve'],{env,cwd:dirname(binary.path),shell:false,windowsHide:true,stdio:['pipe','pipe','pipe']});
    child.once('error',()=>{failed=true;exited=true;resolveExit();stop();});
    child.once('exit',(code,signal)=>{exited=true;exitStatus=signal===null&&Number.isSafeInteger(code)?code:1;
      if(exitStatus!==0)failed=true;resolveExit();stop();});
    let stderrBytes=0;
    child.stderr.on('data',bytes=>{stderrBytes+=bytes.length;bytes.fill(0);
      if(stderrBytes>MIB){failed=true;stop();}});
    child.stderr.on('error',interrupted);
    child.stdin.on('error',()=>{if(!exited){failed=true;stop();}});
    process.once('SIGTERM',interrupted);process.once('SIGINT',interrupted);
    outputTask=consumeLines(child.stdout,32*MIB,async line=>{
      requireAuthority(pending);
      const response=JSON.parse(utf8.decode(line)),held=pending;
      requireAuthority(response&&same(response.id,held.id)&&
        (exactObject(response,['id','result'])||exactObject(response,['id','error'])&&typeof response.error==='string'));
      pending=null;clearTimeout(held.timer);held.resolve(Buffer.from(line));
    }).catch(()=>{failed=true;stop();});
    function requestNative(value,initial=false){
      requireAuthority(!pending&&!exited&&!stopping);
      return new Promise((resolve,reject)=>{
        const timer=initial?setTimeout(()=>{failed=true;stop();},15000):null;
        pending={id:value.id,resolve,reject,timer};
        const request=Buffer.from(JSON.stringify(value)+'\n','utf8');
        writeBytes(child.stdin,request).catch(()=>{failed=true;stop();}).finally(()=>request.fill(0));
      });
    }
    const ready=await requestNative({id:0,method:'authority_start',params:{
      version:1,endpoint:local.endpoint,capability:nativeKey.toString('base64url'),parentPid:process.pid,
      selection:descriptor.selection,context:descriptor.context,launchNonce:descriptor.launchNonce
    }},true);
    try{const response=JSON.parse(utf8.decode(ready));requireAuthority(exactObject(response,['id','result'])&&response.id===0);}
    finally{ready.fill(0);}
    await current();
    monitor=setInterval(()=>{
      if(checking||stopping)return;
      checking=current().catch(()=>{failed=true;stop();}).finally(()=>{checking=null;});
    },500);monitor.unref();
    inputTask=consumeLines(process.stdin,32*MIB,async line=>{
      const request=JSON.parse(utf8.decode(line));
      requireAuthority(exactObject(request,['id','method','params'])&&Number.isSafeInteger(request.id)&&request.id>0&&
        typeof request.method==='string'&&request.method.length>0&&request.method.length<=64&&request.method!=='authority_start'&&
        object(request.params)&&line.length<=(request.method==='archive_export'?32*MIB:16*MIB));
      await current();
      const response=await requestNative(request);
      try{await current();const bytes=Buffer.concat([response,Buffer.from('\n')]);
        try{await writeBytes(process.stdout,bytes);}finally{bytes.fill(0);}
      }finally{response.fill(0);}
    }).then(()=>stop(),()=>{failed=true;stop();});
    await Promise.race([exit,inputTask]);
  }catch(error){failed=true;stop();}
  finally{
    stop();clearInterval(monitor);
    if(child&&!exited){
      let timeout;
      await Promise.race([exit,new Promise(resolve=>{timeout=setTimeout(resolve,15000);})]);clearTimeout(timeout);
      if(!exited){
        failed=true;child.kill('SIGKILL');
        await Promise.race([exit,new Promise(resolve=>{timeout=setTimeout(resolve,10000);})]);clearTimeout(timeout);
      }
      if(!exited)failed=true;
    }
    child?.stdout.destroy();child?.stderr.destroy();child?.stdin.destroy();
    await Promise.allSettled([outputTask,inputTask,checking].filter(Boolean));
    process.off('SIGTERM',interrupted);process.off('SIGINT',interrupted);
    if(cap)cap.closed=true;
    try{await local?.close();}catch{failed=true;}
    nativeKey.fill(0);
    if(upstream){
      if(exited)await upstream.request('native-close').catch(()=>{});
      await upstream.close().catch(()=>{});
    }
    try{await binary?.close();}catch{failed=true;}
    try{await descriptorFile?.close();}catch{failed=true;}
  }
  return failed||!exited?1:(exitStatus??1);
}
module.exports=Object.freeze({startBroker,runNativeSession});
