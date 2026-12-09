'use strict';
const fs=require('node:fs/promises');
const {constants}=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {authorityRejected,requireAuthority,isSha256,isSha512}=require('./pq-wire.cjs');
let api;
async function checkedFile(selected,maximum,{read=false}={}){
  requireAuthority(selected&&path.isAbsolute(selected.path)&&isSha256(selected.sha256)&&
    (selected.sha512===undefined||isSha512(selected.sha512)));
  let cursor=selected.path;
  for(let count=0;;count++){
    requireAuthority(count<128);const info=await fs.lstat(cursor);
    requireAuthority(!info.isSymbolicLink()&&(cursor===selected.path?info.isFile():info.isDirectory()));
    if(process.platform!=='win32')requireAuthority((info.uid===process.geteuid()||info.uid===0)&&
      ((info.mode&0o022)===0||cursor!==selected.path&&info.uid===0&&(info.mode&0o1000)!==0));
    if(cursor===path.parse(cursor).root)break;cursor=path.dirname(cursor);
  }
  const before=await fs.lstat(selected.path,{bigint:true});
  const identity=stat=>[stat.dev,stat.ino,stat.size,stat.mode,stat.uid,stat.gid,stat.nlink,stat.mtimeNs,stat.ctimeNs].map(String).join(':');
  requireAuthority(Number.isSafeInteger(Number(before.size))&&before.size>=0n&&before.size<=BigInt(maximum));
  const handle=await fs.open(selected.path,constants.O_RDONLY|(constants.O_NOFOLLOW??0));
  let value;const chunk=Buffer.alloc(1024*1024);
  try{
    requireAuthority(identity(await handle.stat({bigint:true}))===identity(before));
    const length=Number(before.size),sha256=crypto.createHash('sha256'),sha512=crypto.createHash('sha512');
    if(read)value=Buffer.alloc(length);let offset=0;
    while(offset<length){
      const row=await handle.read(chunk,0,Math.min(chunk.length,length-offset),offset);
      requireAuthority(row.bytesRead>0);const piece=chunk.subarray(0,row.bytesRead);
      sha256.update(piece);sha512.update(piece);if(value)piece.copy(value,offset);offset+=row.bytesRead;piece.fill(0);
    }
    const a=sha256.digest('hex'),b=sha512.digest('hex');
    requireAuthority(identity(await handle.stat({bigint:true}))===identity(before)&&
      identity(await fs.lstat(selected.path,{bigint:true}))===identity(before)&&
      a===selected.sha256&&(selected.sha512===undefined||b===selected.sha512));
    return value;
  }catch(error){value?.fill(0);throw error;}finally{chunk.fill(0);try{await handle.close();}catch(error){value?.fill(0);throw error;}}
}
async function protectedApi(){
  if(api)return api;
  api=(async()=>{
    const anchorSelection={path:process.env.KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE,
      sha256:process.env.KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256};
    const bytes=await checkedFile(anchorSelection,4*1024*1024,{read:true});
    let anchor;
    try{anchor=JSON.parse(bytes.toString('utf8'));}finally{bytes.fill(0);}
    requireAuthority(anchor.schema==='ki.metadata.bootstrap-anchor.v1'&&anchor.version===1&&
      anchor.authoritySelection?.path===process.env.KI_WORKBENCH_AUTHORITY_FILE&&
      anchor.authoritySelection?.sha256===process.env.KI_WORKBENCH_AUTHORITY_SHA256&&
      Array.isArray(anchor.modules)&&anchor.modules.length<=128);
    // The independently installed launcher verifies the application before it
    // starts Electron. This facade only consumes that launcher's private pipe.
    await checkedFile(anchor.client,4*1024*1024);
    const helper=process.platform==='win32'?'ki-meta-custody.exe':'ki-meta-custody';
    for(const selected of anchor.modules){
      const name=path.basename(selected.path);requireAuthority(name===helper||/^pq-[a-z-]+\.cjs$/.test(name));
      await checkedFile(selected,name===helper?128*1024*1024:4*1024*1024);
    }
    const client=require(anchor.client.path);
    requireAuthority(typeof client.connectFromParent==='function');
    return client.connectFromParent({anchor,anchorSelection});
  })().catch(()=>{throw authorityRejected();});
  return api;
}
async function acquireRuntime(){return (await protectedApi()).acquireRuntime();}
async function openNativeSession(options){return (await protectedApi()).openNativeSession(options);}
module.exports=Object.freeze({acquireRuntime,openNativeSession});
