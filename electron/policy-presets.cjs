'use strict';
const path=require('node:path');
const {createHash}=require('node:crypto');
const {readJson,atomicJson}=require('./local-store.cjs');
const {validatePresetPack}=require('./security.cjs');
const PACK_LIMIT=8*1024*1024;
const STORE_LIMIT=48*1024*1024;
const digest=bytes=>createHash('sha512').update(bytes).digest('hex');
function decode(value){
  if(typeof value!=='string'||value.length>Math.ceil(PACK_LIMIT/3)*4||!/^[A-Za-z0-9+/]*={0,2}$/.test(value))throw Error('Invalid stored organization policy.');
  const bytes=Buffer.from(value,'base64');
  if(bytes.length>PACK_LIMIT||bytes.toString('base64')!==value){bytes.fill(0);throw Error('Invalid stored organization policy.');}
  return bytes;
}
function createPolicyPresets({directory,authority}){
  const file=path.join(directory,'organization-presets.json');
  let writes=Promise.resolve();
  async function records(){
    const stored=await readJson(file,{schema:'ki.metadata.organization-presets.v1',version:1,packets:[]},{maximum:STORE_LIMIT});
    if(!stored||stored.schema!=='ki.metadata.organization-presets.v1'||stored.version!==1||!Array.isArray(stored.packets)||stored.packets.length>64)throw Error('Invalid organization-policy store.');
    let total=0;const seen=new Set();
    for(const packet of stored.packets){
      const bytes=decode(packet);try{total+=bytes.length;const id=digest(bytes);if(seen.has(id)||total>32*1024*1024)throw Error('Organization policies exceed their limits.');seen.add(id);}
      finally{bytes.fill(0);}
    }
    return stored;
  }
  async function selected(packet){
    const bytes=decode(packet);let verified;
    try{
      verified=await authority.verifyOrganizationPolicy(bytes);
      const id=digest(bytes);
      if(typeof verified.publisher!=='string'||verified.publisher.length>512)throw Error('Invalid policy publisher.');
      const rows=validatePresetPack(verified.pack).map((row,index)=>({...row,id:'org-'+id+':'+index,
        organization:{publisher:verified.publisher,packetSha512:id,epoch:verified.receipt.epoch,generation:verified.receipt.generation}}));
      await verified.checkCurrent();return {rows,verified,id};
    }catch(error){await verified?.close();throw error;}finally{bytes.fill(0);}
  }
  async function list(){
    await authority.checkCurrent();
    const stored=await records(),rows=[],rejected=[];
    for(const packet of stored.packets){
      let value;
      try{value=await selected(packet);if(rows.length+value.rows.length>500)throw Error('Organization presets exceed their limit.');await value.verified.checkCurrent();rows.push(...value.rows);}
      catch{const bytes=decode(packet);try{rejected.push(digest(bytes));}finally{bytes.fill(0);}}
      finally{await value?.verified.close();}
    }
    await authority.checkCurrent();return {rows,rejected};
  }
  function serialize(action){const next=writes.then(action,action);writes=next.catch(()=>{});return next;}
  async function importPacket(bytes,{confirm,localCount=0}){
    if(!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>PACK_LIMIT)throw Error('Organization policy exceeds its size limit.');
    const encoded=bytes.toString('base64');
    return serialize(async()=>{
      await authority.checkCurrent();const value=await selected(encoded);
      try{
        const stored=await records();
        if(stored.packets.includes(encoded))return true;
        const current=await list();
        if(!Number.isSafeInteger(localCount)||localCount<0||localCount+current.rows.length+value.rows.length>500)throw Error('The preset collection is limited to 500 templates.');
        if(stored.packets.length>=64)throw Error('The organization-policy collection is full.');
        if(!await confirm({publisher:value.verified.publisher,count:value.rows.length,packetSha512:value.id}))return false;
        const next={...stored,packets:[...stored.packets,encoded]};
        if(Buffer.byteLength(JSON.stringify(next),'utf8')>STORE_LIMIT)throw Error('The organization-policy collection exceeds its size limit.');
        await atomicJson(file,next,{beforePublish:async()=>{await authority.checkCurrent();await value.verified.checkCurrent();}});
        return true;
      }finally{await value.verified.close();}
    });
  }
  async function remove(ids){
    if(!Array.isArray(ids)||ids.length>64||ids.some(id=>typeof id!=='string'||!/^[a-f0-9]{128}$/.test(id)))throw Error('Invalid organization policy selection.');
    return serialize(async()=>{
      await authority.checkCurrent();const wanted=new Set(ids),stored=await records();
      const packets=stored.packets.filter(packet=>{const bytes=decode(packet);try{return !wanted.has(digest(bytes));}finally{bytes.fill(0);}});
      await atomicJson(file,{...stored,packets},{beforePublish:()=>authority.checkCurrent()});
    });
  }
  return Object.freeze({list,importPacket,remove});
}
module.exports={createPolicyPresets};
