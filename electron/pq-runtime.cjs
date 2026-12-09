'use strict';
const {lstat,readdir,readlink,realpath}=require('node:fs/promises');
const path=require('node:path');
const {TextDecoder}=require('node:util');
const {openCurrent,loadSelection,authorityMaterial,frozen}=require('./pq-domain.cjs');
const {openFile,directoryInventory,absolute}=require('./pq-files.cjs');
const {verifyRelease,verifyRootStatement,positive,nowSeconds}=require('./pq-release.cjs');
const {parseCanonical,digestBytes,exactObject,isSha256,isSha512,requireAuthority,authorityRejected}=require('./pq-wire.cjs');

const DOCUMENT_LIMIT=4*1024*1024;
const INVENTORY_LIMIT=32*1024*1024;
const FILE_LIMIT=4*1024*1024*1024;
const TOTAL_LIMIT=64*1024*1024*1024;
const ITEM_LIMIT=32768;
const KINDS=new Set(['executable','application','library','license','runtime']);
const TOOLS=['exiftool','ffmpeg','ffprobe'];
const utf8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
function samePath(a,b){const clean=value=>path.resolve(value).replace(/^\\\\\?\\/,'');
  return process.platform==='win32'?clean(a).toLowerCase()===clean(b).toLowerCase():clean(a)===clean(b);}
function relative(value,{empty=false}={}){
  requireAuthority(typeof value==='string'&&value.length<=2048);
  if(empty&&value==='')return value;
  requireAuthority(value.length>0&&!value.startsWith('/')&&!/[\\:\x00-\x1f\x7f]/.test(value));
  const parts=value.split('/');
  requireAuthority(parts.every(part=>part&&part!=='.'&&part!=='..'));
  if(process.platform==='win32')requireAuthority(parts.every(part=>!/[. ]$/.test(part)&&
    !/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i.test(part)));
  return value;
}
function inside(file,root){
  const rel=path.relative(root,file);
  return rel!==''&&!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep);
}
function metadata(stat){return [stat.dev,stat.ino,stat.mode,stat.uid,stat.gid,stat.nlink,stat.size,
  stat.mtimeNs,stat.ctimeNs,stat.birthtimeNs].map(String).join(':');}
function identity(value,{maximum=FILE_LIMIT}={}){
  requireAuthority(value&&Number.isSafeInteger(value.bytes)&&value.bytes>=0&&value.bytes<=maximum&&
    isSha256(value.sha256)&&isSha512(value.sha512));return value;
}
function matches(actual,expected){return actual.bytes===expected.bytes&&actual.sha256===expected.sha256&&actual.sha512===expected.sha512;}
async function boundedEach(values,action){
  for(let start=0;start<values.length;start+=8){
    const results=await Promise.allSettled(values.slice(start,start+8).map(action));
    const failure=results.find(result=>result.status==='rejected');if(failure)throw failure.reason;
  }
}
function parentOf(value){const index=value.lastIndexOf('/');return index<0?'':value.slice(0,index);}
function baseOf(value){return value.slice(value.lastIndexOf('/')+1);}
function common(value,version){
  requireAuthority(value.product==='metadata'&&value.packageName==='ki-metadata-workbench'&&
    value.appId==='industries.kuykendall.metadata'&&value.version===version&&
    value.architecture==='x64'&&process.arch==='x64');
}
function inventorySet(value,version){
  requireAuthority(exactObject(value,['schema','schemaVersion','product','packageName','appId','version','architecture','inventories'])&&
    value.schema==='ki.metadata.runtime-inventory-set.v1'&&value.schemaVersion===1);
  common(value,version);
  requireAuthority(Array.isArray(value.inventories)&&value.inventories.length>=2&&value.inventories.length<=16);
  const names=new Set(),platforms=new Set();
  for(const row of value.inventories){
    requireAuthority(exactObject(row,['platform','fileName','bytes','sha256','sha512'])&&
      ['win32','linux'].includes(row.platform));
    relative(row.fileName);requireAuthority(!row.fileName.includes('/')&&!names.has(row.fileName));
    identity(row,{maximum:INVENTORY_LIMIT});requireAuthority(row.bytes>0);
    names.add(row.fileName);platforms.add(row.platform);
  }
  requireAuthority(platforms.has('win32')&&platforms.has('linux'));return value;
}
function inventoryDocument(value,version){
  requireAuthority(exactObject(value,['schema','schemaVersion','product','packageName','appId','version','platform',
    'architecture','files','directories','entryPoints','tools'])&&
    value.schema==='ki.metadata.runtime-inventory.v1'&&value.schemaVersion===1&&value.platform===process.platform&&
    ['win32','linux'].includes(value.platform));
  common(value,version);
  requireAuthority(Array.isArray(value.files)&&value.files.length>0&&value.files.length<=ITEM_LIMIT&&
    Array.isArray(value.directories)&&value.directories.length>0&&value.directories.length<=ITEM_LIMIT);
  const entries=new Map(),directories=new Set(),folded=new Set(),roles=new Map();let total=0;
  const unique=value=>{
    const key=process.platform==='win32'?value.toLowerCase():value;
    requireAuthority(!folded.has(key));folded.add(key);
  };
  for(const directory of value.directories){relative(directory,{empty:true});unique(directory);directories.add(directory);}
  requireAuthority(directories.has(''));
  for(const row of value.files){
    requireAuthority(exactObject(row,['path','bytes','sha256','sha512','kind','role','link']));
    relative(row.path);unique(row.path);identity(row);total+=row.bytes;
    requireAuthority(total<=TOTAL_LIMIT&&KINDS.has(row.kind)&&(row.role===null||['electron','native','application',...TOOLS.map(name=>'tool:'+name)].includes(row.role))&&
      (row.link===null||typeof row.link==='string'&&row.link.length>0&&row.link.length<=4096&&!row.link.includes('\0')));
    if(row.link!==null){
      const bytes=Buffer.from(row.link,'utf8');try{requireAuthority(matches({bytes:bytes.length,...digestBytes(bytes)},row));}finally{bytes.fill(0);}
    }
    if(row.role!==null){requireAuthority(!roles.has(row.role));roles.set(row.role,row.path);}
    entries.set(row.path,row);
  }
  for(const directory of directories)if(directory)requireAuthority(directories.has(parentOf(directory)));
  for(const row of entries.values())requireAuthority(directories.has(parentOf(row.path)));
  requireAuthority(exactObject(value.entryPoints,['electron','native','application','preload']));
  for(const role of ['electron','native','application']){
    const file=relative(value.entryPoints[role]),row=entries.get(file);
    requireAuthority(row&&row.role===role&&row.link===null&&roles.get(role)===file);
  }
  requireAuthority(value.entryPoints.application==='resources/app.asar'&&value.entryPoints.preload==='electron/preload.cjs'&&
    entries.get(value.entryPoints.application).kind==='application');
  for(const role of ['electron','native'])requireAuthority(entries.get(value.entryPoints[role]).kind==='executable');
  requireAuthority(Array.isArray(value.tools)&&value.tools.length===TOOLS.length);
  const toolNames=new Set();
  for(const tool of value.tools){
    requireAuthority(exactObject(tool,['name','binary','root'])&&TOOLS.includes(tool.name)&&!toolNames.has(tool.name));
    relative(tool.binary);relative(tool.root,{empty:true});toolNames.add(tool.name);
    const row=entries.get(tool.binary);
    requireAuthority(row&&row.role==='tool:'+tool.name&&row.kind==='executable'&&directories.has(tool.root)&&
      (tool.root===''||tool.binary.startsWith(tool.root+'/')));
  }
  const children=new Map([...directories].map(name=>[name,new Map()]));
  for(const directory of directories)if(directory)children.get(parentOf(directory)).set(baseOf(directory),'directory');
  for(const row of entries.values())children.get(parentOf(row.path)).set(baseOf(row.path),row.link===null?'file':'link');
  return {document:frozen(value),entries,directories,roles,children};
}
async function installationMaterial(selected){
  const loaded=await loadSelection(selected);let material,closed=false;
  try{
    material=await authorityMaterial(loaded.selection);
    return {...loaded,authorities:material.authorities,
      async checkCurrent(){requireAuthority(!closed);await loaded.file.checkCurrent();await material.checkCurrent();},
      async close(){if(closed)return;closed=true;let failed=false;
        for(const value of [material,loaded.file])try{await value.close();}catch{failed=true;}
        if(failed)throw authorityRejected();}
    };
  }catch(error){await material?.close().catch(()=>{});await loaded.file.close().catch(()=>{});throw authorityRejected();}
}
async function openAdmission({selected,installOnly=false}={}){
  let state;const held=[],directoryLeases=[],files=new Map(),links=new Map(),views=new Set();
  let closed=false,checking=null,closing=null;
  try{
    state=installOnly?await installationMaterial(selected):await openCurrent({selected});
    const selection=state.selection.release,root=absolute(selection.appRoot);
    requireAuthority(['win32','linux'].includes(process.platform));
    async function selectedJson(selector,maximum){
      requireAuthority(selector&&isSha256(selector.sha256));
      const file=await openFile(selector.path,{...selector,maximum});held.push(file);
      const bytes=await file.read(maximum);
      try{return {file,value:parseCanonical(bytes,maximum)};}finally{bytes.fill(0);}
    }
    const packet=await selectedJson(selection.packet,DOCUMENT_LIMIT);
    if(!installOnly)requireAuthority(packet.file.sha256===state.floor.artifactSha256&&packet.file.sha512===state.floor.artifactSha512);
    const release=verifyRelease(packet.value,state.authorities.release,{product:'metadata',channel:selection.channel});
    positive(release.document.releaseEpoch);positive(release.document.minimumReleaseEpoch);
    requireAuthority(release.document.minimumReleaseEpoch<=release.document.releaseEpoch&&
      (installOnly||state.floor.releaseEpoch>=release.document.minimumReleaseEpoch&&release.document.releaseEpoch>=state.floor.releaseEpoch)&&
      typeof release.document.version==='string'&&/^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/.test(release.document.version));
    const checkpoint=await selectedJson(selection.checkpoint,DOCUMENT_LIMIT);
    // This verifies a static release checkpoint. Current issuer/root policy,
    // release expiry, Stop and the monotone acceptance floor remain mandatory.
    verifyRootStatement(state.authorities.release,'release-checkpoint',release.bytes,checkpoint.value,{historical:true});
    const published=release.document.runtimeInventory;
    requireAuthority(exactObject(published,['fileName','bytes','sha256','sha512'])&&published.fileName==='PQC_RUNTIME_INVENTORY.json');
    identity(published,{maximum:INVENTORY_LIMIT});
    const set=await selectedJson(selection.inventorySet,INVENTORY_LIMIT);
    requireAuthority(matches(set.file,published));
    inventorySet(set.value,release.document.version);
    const selectedInventory=await selectedJson(selection.inventory,INVENTORY_LIMIT);
    const selectedRows=set.value.inventories.filter(row=>row.platform===process.platform&&
      row.fileName===path.basename(selection.inventory.path)&&matches(selectedInventory.file,row));
    requireAuthority(selectedRows.length===1);
    const index=inventoryDocument(selectedInventory.value,release.document.version);
    const inventory=index.document;
    const fold=value=>process.platform==='win32'?value.toLowerCase():value;
    const canonicalPaths=new Map([...index.entries.keys()].map(value=>[fold(value),value]));
    const full=relativePath=>path.resolve(root,...relativePath.split('/'));
    for(const directory of index.directories){
      const actual=full(directory);
      requireAuthority(directory===''?samePath(actual,root):inside(actual,root));
      const lease=await directoryInventory(actual,{allowLinks:true});
      const current=await readdir(actual,{withFileTypes:true}),expected=index.children.get(directory);
      requireAuthority(current.length===expected.size&&current.length<=ITEM_LIMIT);
      for(const entry of current){
        const kind=entry.isDirectory()?'directory':entry.isSymbolicLink()?'link':entry.isFile()?'file':null;
        requireAuthority(kind!==null&&expected.get(entry.name)===kind);
      }
      await lease.checkCurrent();directoryLeases.push(lease);
    }
    const ordinary=[...index.entries.values()].filter(row=>row.link===null);
    await boundedEach(ordinary,async row=>{
      const actual=full(row.path);requireAuthority(inside(actual,root));
      const before=await lstat(actual,{bigint:true});
      requireAuthority(before.isFile()&&!before.isSymbolicLink());
      const file=await openFile(actual,{...row,maximum:FILE_LIMIT});
      try{
        requireAuthority(matches(file,row)&&metadata(before)===metadata(await lstat(actual,{bigint:true})));
        await file.checkCurrent();files.set(row.path,{row,path:actual,metadata:metadata(before)});
      }finally{await file.close();}
    });
    for(const row of index.entries.values())if(row.link!==null){
      const actual=full(row.path),before=await lstat(actual,{bigint:true});
      requireAuthority(before.isSymbolicLink()&&inside(actual,root));
      const raw=await readlink(actual,{encoding:'buffer'});let target;
      try{requireAuthority(raw.length<=4096&&raw.length===row.bytes&&matches({bytes:raw.length,...digestBytes(raw)},row));
        const text=utf8.decode(raw);requireAuthority(text===row.link&&!path.isAbsolute(text));
        target=path.resolve(path.dirname(actual),text);
      }finally{raw.fill(0);}
      requireAuthority(inside(target,root)&&samePath(await realpath(actual),target));
      const relativeTarget=canonicalPaths.get(fold(path.relative(root,target).split(path.sep).join('/')));
      requireAuthority(files.has(relativeTarget)&&metadata(before)===metadata(await lstat(actual,{bigint:true})));
      links.set(row.path,{row,path:actual,target:relativeTarget,metadata:metadata(before)});
    }
    async function currentFile(snapshot){
      const stat=await lstat(snapshot.path,{bigint:true});
      requireAuthority(stat.isFile()&&!stat.isSymbolicLink()&&metadata(stat)===snapshot.metadata);
    }
    async function currentLink(snapshot){
      const stat=await lstat(snapshot.path,{bigint:true});
      requireAuthority(stat.isSymbolicLink()&&metadata(stat)===snapshot.metadata);
      const bytes=await readlink(snapshot.path,{encoding:'buffer'});
      try{requireAuthority(bytes.length===snapshot.row.bytes&&matches({bytes:bytes.length,...digestBytes(bytes)},snapshot.row)&&utf8.decode(bytes)===snapshot.row.link);}
      finally{bytes.fill(0);}
      requireAuthority(samePath(await realpath(snapshot.path),files.get(snapshot.target).path));
    }
    async function checkCurrent(){
      requireAuthority(!closed);
      if(checking)return checking;
      const operation=(async()=>{
        await state.checkCurrent();requireAuthority(nowSeconds()<release.expiresAt);
        for(const file of held)await file.checkCurrent();
        await boundedEach(directoryLeases,lease=>lease.checkCurrent());
        await boundedEach([...files.values()],currentFile);
        await boundedEach([...links.values()],currentLink);
        await state.checkCurrent();requireAuthority(!closed&&nowSeconds()<release.expiresAt);
      })();
      checking=operation;
      try{await operation;}finally{if(checking===operation)checking=null;}
    }
    async function resource(pathOrRole){
      requireAuthority(!closed&&typeof pathOrRole==='string'&&pathOrRole.length>0&&pathOrRole.length<=4096);
      let selectedPath=index.roles.get(pathOrRole);
      if(selectedPath===undefined){
        if(path.isAbsolute(pathOrRole)){requireAuthority(inside(pathOrRole,root));
          selectedPath=path.relative(root,pathOrRole).split(path.sep).join('/');}
        else selectedPath=relative(pathOrRole);
      }
      selectedPath=canonicalPaths.get(fold(selectedPath));
      const link=links.get(selectedPath),snapshot=files.get(link?link.target:selectedPath);
      requireAuthority(snapshot);await checkCurrent();
      let ended=false;const operations=new Set();
      async function current(){
        requireAuthority(!closed&&!ended);await state.checkCurrent();
        requireAuthority(nowSeconds()<release.expiresAt);
        if(link)await currentLink(link);await currentFile(snapshot);
      }
      const view=Object.freeze({path:snapshot.path,bytes:snapshot.row.bytes,sha256:snapshot.row.sha256,
        sha512:snapshot.row.sha512,kind:index.entries.get(selectedPath).kind,
        checkCurrent:current,
        read(maximum,{signal}={}){
          const operation=(async()=>{
            signal?.throwIfAborted();await current();
            requireAuthority(Number.isSafeInteger(maximum)&&maximum>=0&&maximum<=128*1024*1024&&snapshot.row.bytes<=maximum);
            const file=await openFile(snapshot.path,{...snapshot.row,maximum,signal});let bytes;
            try{bytes=await file.read(maximum,{signal});await current();return bytes;}
            catch(error){bytes?.fill(0);throw error;}finally{await file.close();}
          })();
          operations.add(operation);void operation.then(()=>operations.delete(operation),()=>operations.delete(operation));return operation;
        },
        async close(){if(ended)return;ended=true;await Promise.allSettled([...operations]);views.delete(view);}
      });
      views.add(view);return view;
    }
    const context=installOnly?null:frozen({installationId:state.selection.installationId,ownerId:state.selection.ownerId,
      releaseEpoch:state.floor.releaseEpoch,generation:state.floor.generation,
      artifactSha256:state.floor.artifactSha256,artifactSha512:state.floor.artifactSha512});
    const surface={release:frozen(release.document),inventory,checkCurrent,
      close(){
        if(closing)return closing;
        closed=true;
        closing=(async()=>{
          await checking?.catch(()=>{});
          await Promise.allSettled([...views].map(view=>view.close()));
          let failed=false;
          for(const file of held.slice().reverse())try{await file.close();}catch{failed=true;}
          try{await state.close();}catch{failed=true;}
          if(failed)throw authorityRejected();
        })();
        return closing;
      }};
    const runtime=Object.freeze(installOnly?surface:{...surface,state,context,resource});
    await checkCurrent();return runtime;
  }catch(error){
    closed=true;
    for(const file of held.reverse())await file.close().catch(()=>{});
    await state?.close().catch(()=>{});
    if(error?.name==='AbortError')throw error;
    throw authorityRejected();
  }
}
async function openRuntime({selected}={}){return openAdmission({selected});}
// This read-only pre-admission result cannot execute resources or create a
// runtime context. The owner lifecycle separately authorizes and advances its floor.
async function openInstalledTree({selected}={}){return openAdmission({selected,installOnly:true});}
module.exports=Object.freeze({openRuntime,openInstalledTree});
