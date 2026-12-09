'use strict';
const path=require('node:path');
const {lstat,readlink,realpath,opendir}=require('node:fs/promises');
const {TextDecoder}=require('node:util');
const {openFile,directoryInventory,absolute}=require('./pq-files.cjs');
const {verifyStatement,frozen}=require('./pq-domain.cjs');
const {digestBytes,exactObject,isSha256,isSha512,requireAuthority,authorityRejected}=require('./pq-wire.cjs');
const NAMES=new Set(['exiftool','ffmpeg','ffprobe']);
const MAX_FILES=8192,MAX_BYTES=16*1024*1024*1024,MAX_FILE=2*1024*1024*1024;
const utf8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
function samePath(a,b){
  const clean=p=>path.resolve(p).replace(/^\\\\\?\\/,'');
  return process.platform==='win32'?clean(a).toLowerCase()===clean(b).toLowerCase():clean(a)===clean(b);
}
function relative(value,{empty=false}={}){
  requireAuthority(typeof value==='string'&&value.length<=2048);
  if(empty&&value==='')return value;
  requireAuthority(value.length>0&&!value.startsWith('/')&&!/[\\:\x00-\x1f\x7f]/.test(value));
  const parts=value.split('/');
  requireAuthority(parts.every(v=>v&&v!=='.'&&v!=='..'));
  if(process.platform==='win32')requireAuthority(parts.every(v=>!/[. ]$/.test(v)&&!/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i.test(v)));
  return value;
}
function inside(file,root,{equal=false}={}){
  const rel=path.relative(root,file);
  return equal&&rel===''||rel!==''&&!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep);
}
function identity(value){
  requireAuthority(value&&Number.isSafeInteger(value.bytes)&&value.bytes>=0&&value.bytes<=MAX_FILE&&isSha256(value.sha256)&&isSha512(value.sha512));
  return value;
}
function matches(a,b){return a.bytes===b.bytes&&a.sha256===b.sha256&&a.sha512===b.sha512;}
function metadata(stat){return [stat.dev,stat.ino,stat.mode,stat.uid,stat.gid,stat.nlink,stat.size,stat.mtimeNs,stat.ctimeNs,stat.birthtimeNs].map(String).join(':');}
function parentOf(value){const i=value.lastIndexOf('/');return i<0?'':value.slice(0,i);}
function baseOf(value){return value.slice(value.lastIndexOf('/')+1);}
function environmentDefinition(value){
  requireAuthority(value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length<=16);
  for(const [key,item] of Object.entries(value)){
    requireAuthority(typeof item==='string'&&item.length<=4096&&!item.includes('\0')&&(item.length>0||['PERL5LIB','EXIFTOOL_HOME'].includes(key)));
    if(['LANG','LC_ALL','LC_CTYPE','LC_NUMERIC'].includes(key))requireAuthority(/^[A-Za-z0-9_.@-]{1,64}$/.test(item));
    else if(key==='TZ')requireAuthority(item==='UTC');
    else if(['OMP_THREAD_LIMIT','OMP_NUM_THREADS'].includes(key))requireAuthority(/^[1-8]$/.test(item));
    else if(key==='PERL5LIB'){const pieces=item.split(path.delimiter);requireAuthority(pieces.length>0&&pieces.length<=16);for(const v of pieces)relative(v,{empty:true});}
    else if(key==='EXIFTOOL_HOME')relative(item,{empty:true});
    else throw authorityRejected();
  }
}
function treeIndex(row){
  requireAuthority(Array.isArray(row.files)&&row.files.length>0&&row.files.length<=MAX_FILES&&
    Array.isArray(row.directories)&&row.directories.length>0&&row.directories.length<=MAX_FILES);
  const files=new Map(),directories=new Set(),folded=new Set();let total=0;
  const unique=name=>{const key=process.platform==='win32'?name.toLowerCase():name;requireAuthority(!folded.has(key));folded.add(key);};
  for(const directory of row.directories){relative(directory,{empty:true});unique(directory);directories.add(directory);}
  requireAuthority(directories.has(''));
  for(const file of row.files){
    requireAuthority(exactObject(file,['path','bytes','sha256','sha512','link']));relative(file.path);identity(file);unique(file.path);
    total+=file.bytes;requireAuthority(total<=MAX_BYTES&&(file.link===null||typeof file.link==='string'&&file.link.length>0&&file.link.length<=4096&&!file.link.includes('\0')));
    if(file.link!==null){
      const bytes=Buffer.from(file.link,'utf8');
      try{requireAuthority(matches({bytes:bytes.length,...digestBytes(bytes)},file));}finally{bytes.fill(0);}
    }
    files.set(file.path,file);
  }
  const executable=files.get(row.binary);requireAuthority(executable&&executable.link===null&&matches(executable,row));
  for(const directory of directories)if(directory)requireAuthority(directories.has(parentOf(directory)));
  const children=new Map([...directories].map(name=>[name,new Map()]));
  for(const directory of directories)if(directory)children.get(parentOf(directory)).set(baseOf(directory),'directory');
  for(const file of files.values()){
    requireAuthority(directories.has(parentOf(file.path)));
    children.get(parentOf(file.path)).set(baseOf(file.path),file.link===null?'file':'link');
  }
  return {files,directories,children};
}
function policyDocument(value){
  requireAuthority(exactObject(value,['schema','version','tools'])&&value.schema==='ki.metadata.tool-policy.v1'&&value.version===1&&
    Array.isArray(value.tools)&&value.tools.length>0&&value.tools.length<=64);
  const seen=new Set();let files=0;
  for(const row of value.tools){
    const base=['name','source','binary','bytes','sha256','sha512','environment','workingDirectory'];
    requireAuthority(exactObject(row,row.source==='tree'?[...base,'files','directories']:base)&&NAMES.has(row.name)&&['release','tree'].includes(row.source));
    relative(row.binary);identity(row);requireAuthority(row.bytes>0);
    environmentDefinition(row.environment);if(row.workingDirectory!==null)relative(row.workingDirectory,{empty:true});
    const id=row.name+'\0'+row.source+'\0'+row.binary+'\0'+row.sha512;
    requireAuthority(!seen.has(id));seen.add(id);
    if(row.source==='tree'){const index=treeIndex(row);files+=index.files.size;requireAuthority(files<=MAX_FILES);}
  }
  return frozen(value);
}
async function boundedEach(values,action){
  for(let i=0;i<values.length;i+=4){
    const results=await Promise.allSettled(values.slice(i,i+4).map(action));
    const failure=results.find(v=>v.status==='rejected');if(failure)throw failure.reason;
  }
}
async function directoryEntries(directory){
  const result=new Map();const handle=await opendir(directory);
  try{
    for await(const entry of handle){
      requireAuthority(result.size<MAX_FILES);
      const kind=entry.isDirectory()?'directory':entry.isSymbolicLink()?'link':entry.isFile()?'file':null;
      requireAuthority(kind!==null&&!result.has(entry.name));result.set(entry.name,kind);
    }
  }finally{await handle.close().catch(error=>{if(error?.code!=='ERR_DIR_CLOSED')throw error;});}
  return result;
}
async function openTree(root,row,current){
  absolute(root);const index=treeIndex(row),directories=[],files=new Map(),links=new Map();let closed=false;
  const full=name=>path.resolve(root,...name.split('/'));
  for(const [name,expected] of index.children){
    const target=full(name);requireAuthority(inside(target,root,{equal:true}));
    const actual=await directoryEntries(target);
    requireAuthority(actual.size===expected.size&&[...actual].every(([name,kind])=>expected.get(name)===kind));
    const lease=await directoryInventory(target,{allowLinks:true});await lease.checkCurrent();directories.push(lease);
  }
  await boundedEach([...index.files.values()].filter(v=>v.link===null),async file=>{
    await current();const target=full(file.path);requireAuthority(inside(target,root));
    const before=await lstat(target,{bigint:true});requireAuthority(before.isFile()&&!before.isSymbolicLink());
    const lease=await openFile(target,{...file,maximum:MAX_FILE});
    try{
      requireAuthority(matches(lease,file)&&metadata(before)===metadata(await lstat(target,{bigint:true})));
      await lease.checkCurrent();files.set(file.path,{path:target,metadata:metadata(before),row:file});
    }finally{await lease.close();}
  });
  for(const file of index.files.values())if(file.link!==null){
    const target=full(file.path),before=await lstat(target,{bigint:true});
    requireAuthority(before.isSymbolicLink()&&inside(target,root));
    const raw=await readlink(target,{encoding:'buffer'});let destination;
    try{
      requireAuthority(raw.length<=4096&&matches({bytes:raw.length,...digestBytes(raw)},file)&&utf8.decode(raw)===file.link);
      requireAuthority(!path.isAbsolute(file.link));destination=path.resolve(path.dirname(target),file.link);
    }finally{raw.fill(0);}
    requireAuthority(inside(destination,root)&&samePath(await realpath(target),destination));
    const to=path.relative(root,destination).split(path.sep).join('/');
    requireAuthority(files.has(to)&&metadata(before)===metadata(await lstat(target,{bigint:true})));
    links.set(file.path,{path:target,metadata:metadata(before),row:file,to});
  }
  async function checkCurrent(){
    requireAuthority(!closed);await current();
    await boundedEach(directories,v=>v.checkCurrent());
    await boundedEach([...files.values()],async value=>{
      const now=await lstat(value.path,{bigint:true});
      requireAuthority(now.isFile()&&!now.isSymbolicLink()&&metadata(now)===value.metadata);
    });
    await boundedEach([...links.values()],async value=>{
      const now=await lstat(value.path,{bigint:true});requireAuthority(now.isSymbolicLink()&&metadata(now)===value.metadata);
      const bytes=await readlink(value.path,{encoding:'buffer'});
      try{requireAuthority(bytes.length<=4096&&matches({bytes:bytes.length,...digestBytes(bytes)},value.row)&&utf8.decode(bytes)===value.row.link);}
      finally{bytes.fill(0);}
      requireAuthority(samePath(await realpath(value.path),files.get(value.to).path));
    });
    await current();requireAuthority(!closed);
  }
  await checkCurrent();
  return {root,index,checkCurrent,async close(){closed=true;files.clear();links.clear();directories.length=0;}};
}
function environmentFor(row,root,directories){
  const result={};
  for(const [key,value] of Object.entries(row.environment)){
    if(key==='PERL5LIB'||key==='EXIFTOOL_HOME'){
      const names=key==='PERL5LIB'?value.split(path.delimiter):[value];
      result[key]=names.map(name=>{relative(name,{empty:true});requireAuthority(directories.has(name));const selected=path.resolve(root,...name.split('/'));requireAuthority(inside(selected,root,{equal:true}));return selected;}).join(path.delimiter);
    }else result[key]=value;
  }
  const relativeCwd=row.workingDirectory??'';
  requireAuthority(directories.has(relativeCwd));const workingDirectory=path.resolve(root,...relativeCwd.split('/'));
  requireAuthority(inside(workingDirectory,root,{equal:true}));
  return {environment:frozen(result),workingDirectory};
}
async function openTools(runtime){
  let statement;let closed=false,checking=null;const leases=new Set(),trees=new Map(),opening=new Map(),references=new Map();
  try{
    requireAuthority(runtime?.state?.selection?.tool?.statement&&runtime.state.authorities?.tool&&runtime.inventory&&typeof runtime.resource==='function');
    await runtime.checkCurrent();
    const selected=runtime.state.selection.tool.statement;
    statement=await openFile(selected.path,{...selected,maximum:4*1024*1024});
    const bytes=await statement.read(4*1024*1024);let verified;
    try{verified=verifyStatement(runtime.state.authorities.tool,'tool','tool-policy',bytes);}finally{bytes.fill(0);}
    const policy=policyDocument(verified.payload),policySha512=statement.sha512;
    async function current(){
      requireAuthority(!closed);await runtime.checkCurrent();await statement.checkCurrent();
      requireAuthority(Math.floor(Date.now()/1000)<verified.context.expiresAt&&!closed);
    }
    async function tree(root,row){
      const key=root+'\0'+row.sha512+'\0'+row.binary;
      if(trees.has(key))return trees.get(key);
      if(opening.has(key))return opening.get(key);
      if(trees.size+opening.size>=16){const unused=[...trees].find(([,value])=>(references.get(value)??0)===0);requireAuthority(unused);trees.delete(unused[0]);await unused[1].close();references.delete(unused[1]);}
      requireAuthority(trees.size+opening.size<16);
      const promise=openTree(root,row,current);opening.set(key,promise);
      try{const result=await promise;requireAuthority(!closed);trees.set(key,result);return result;}
      finally{opening.delete(key);}
    }
    async function admit({name,path:chosen,identity:stored,argsDigest}={}){
      requireAuthority(!closed&&NAMES.has(name));absolute(chosen);
      requireAuthority(argsDigest===undefined||isSha512(argsDigest));
      if(stored!==undefined){
        identity(stored);requireAuthority(typeof stored.path==='string'&&samePath(absolute(stored.path),chosen));
      }
      await current();
      let view,executable,inventory;let ended=false;
      try{
        const candidate=await openFile(chosen,{maximum:MAX_FILE});
        executable=candidate;if(stored!==undefined)requireAuthority(matches(candidate,stored));
        const rows=policy.tools.filter(row=>row.name===name&&matches(candidate,row));
        requireAuthority(rows.length>0);
        let selectedRow,root,relativeDirectories;
        for(const row of rows){
          if(row.source==='release'){
            const expected=runtime.inventory.tools.filter(v=>v.name===name&&v.binary===row.binary);
            if(expected.length!==1)continue;
            const resource=await runtime.resource('tool:'+name);
            if(!samePath(resource.path,chosen)||!matches(resource,row)){await resource.close();continue;}
            view=resource;root=path.resolve(runtime.state.selection.release.appRoot,...expected[0].root.split('/'));
            relativeDirectories=new Set(runtime.inventory.directories.filter(v=>expected[0].root===''||v===expected[0].root||v.startsWith(expected[0].root+'/'))
              .map(v=>expected[0].root===''?v:v===expected[0].root?'':v.slice(expected[0].root.length+1)));
            selectedRow=row;break;
          }
          let derived=chosen;for(let depth=row.binary.split('/').length;depth>0;depth--)derived=path.dirname(derived);
          if(!samePath(path.resolve(derived,...row.binary.split('/')),chosen))continue;
          inventory=await tree(derived,row);root=derived;relativeDirectories=inventory.index.directories;selectedRow=row;break;
        }
        requireAuthority(selectedRow&&root&&relativeDirectories);if(inventory)references.set(inventory,(references.get(inventory)??0)+1);const settings=environmentFor(selectedRow,root,relativeDirectories);
        async function checkCurrent(){
          requireAuthority(!ended&&!closed);await current();await view?.checkCurrent();await inventory?.checkCurrent();await executable.checkCurrent();
          requireAuthority(matches(executable,selectedRow));if(stored!==undefined)requireAuthority(matches(executable,stored)&&samePath(executable.path,stored.path));
        }
        const lease=Object.freeze({path:executable.path,bytes:executable.bytes,sha256:executable.sha256,sha512:executable.sha512,
          environment:settings.environment,workingDirectory:settings.workingDirectory,toolPolicySha512:policySha512,checkCurrent,
          async close(){if(ended)return;ended=true;leases.delete(lease);if(inventory)references.set(inventory,Math.max(0,(references.get(inventory)??1)-1));let failed=false;try{await executable.close();}catch{failed=true;}try{await view?.close();}catch{failed=true;}if(failed)throw authorityRejected();}
        });
        await checkCurrent();leases.add(lease);return lease;
      }catch(error){if(inventory)references.set(inventory,Math.max(0,(references.get(inventory)??1)-1));await executable?.close().catch(()=>{});await view?.close().catch(()=>{});throw authorityRejected();}
    }
    async function checkCurrent(){
      if(checking)return checking;
      const operation=(async()=>{await current();await boundedEach([...leases],v=>v.checkCurrent());await current();})();
      checking=operation;try{await operation;}finally{if(checking===operation)checking=null;}
    }
    async function close(){
      if(closed)return;closed=true;await checking?.catch(()=>{});await Promise.allSettled([...opening.values()]);
      let failed=false;for(const lease of [...leases])try{await lease.close();}catch{failed=true;}
      for(const tree of trees.values())try{await tree.close();}catch{failed=true;}
      try{await statement.close();}catch{failed=true;}if(failed)throw authorityRejected();
    }
    await checkCurrent();return Object.freeze({policySha512,admit,checkCurrent,close});
  }catch(error){closed=true;await statement?.close().catch(()=>{});throw authorityRejected();}
}
module.exports=Object.freeze({openTools});
