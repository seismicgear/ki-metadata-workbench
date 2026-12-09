'use strict';
const fs=require('node:fs/promises');
const {constants}=require('node:fs');
const path=require('node:path');
const {randomUUID}=require('node:crypto');
const MAX_JSON=64*1024*1024;
const snapshot=s=>[s.dev,s.ino,s.mode,s.uid,s.gid,s.nlink,s.size,s.mtimeNs,s.ctimeNs].map(String).join(':');
async function entry(file){try{return await fs.lstat(file,{bigint:true});}catch(error){if(error.code==='ENOENT')return null;throw error;}}
function regular(stat){if(!stat?.isFile()||stat.isSymbolicLink()||stat.nlink!==1n)throw Error('Local data must be an ordinary file.');}
async function readJson(file,fallback,{maximum=MAX_JSON}={}){
  if(!Number.isSafeInteger(maximum)||maximum<1||maximum>MAX_JSON)throw Error('Invalid local-data limit.');
  const before=await entry(file);if(!before)return fallback;regular(before);
  if(before.size>BigInt(maximum))throw Error('Local data exceeds its size limit.');
  const held=await fs.open(file,constants.O_RDONLY|(constants.O_NOFOLLOW||0));let bytes;
  try{
    const initial=await held.stat({bigint:true});regular(initial);
    if(snapshot(initial)!==snapshot(before))throw Error('Local data changed during access.');
    bytes=Buffer.alloc(Number(initial.size));let offset=0;
    while(offset<bytes.length){const row=await held.read(bytes,offset,bytes.length-offset,offset);
      if(!row.bytesRead)throw Error('Local data changed during access.');offset+=row.bytesRead;}
    const after=await entry(file);regular(after);
    if(snapshot(initial)!==snapshot(after)||snapshot(initial)!==snapshot(await held.stat({bigint:true})))throw Error('Local data changed during access.');
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  }finally{bytes?.fill(0);await held.close();}
}
async function atomicJson(file,value,{beforePublish}={}){
  const bytes=Buffer.from(JSON.stringify(value,null,2),'utf8');
  if(bytes.length>MAX_JSON){bytes.fill(0);throw Error('Local data exceeds its size limit.');}
  const parent=path.dirname(file),temporary=path.join(parent,'.ki-data-'+randomUUID()+'.tmp');
  let held,created=false;
  try{
    const before=await entry(file);if(before)regular(before);
    const directory=await fs.lstat(parent,{bigint:true});
    if(!directory.isDirectory()||directory.isSymbolicLink()||await fs.realpath(parent)!==path.resolve(parent))throw Error('Choose an ordinary local-data directory.');
    const directoryId=s=>[s.dev,s.ino,s.mode,s.uid,s.gid].map(String).join(':');
    held=await fs.open(temporary,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW||0),0o600);created=true;
    await held.writeFile(bytes);await held.sync();await held.close();held=null;
    const current=await entry(file);if(current)regular(current);
    if((before===null)!==(current===null)||(before&&snapshot(before)!==snapshot(current))||
      directoryId(directory)!==directoryId(await fs.lstat(parent,{bigint:true})))throw Error('Local data changed before it could be saved.');
    if(beforePublish)await beforePublish();
    await fs.rename(temporary,file);created=false;
    if(process.platform!=='win32'){const directoryHandle=await fs.open(parent,constants.O_RDONLY|(constants.O_DIRECTORY||0)|(constants.O_NOFOLLOW||0));
      try{await directoryHandle.sync();}finally{await directoryHandle.close();}}
  }finally{bytes.fill(0);if(held)await held.close();if(created)await fs.unlink(temporary).catch(error=>{if(error.code!=='ENOENT')throw error;});}
}
module.exports={readJson,atomicJson};
