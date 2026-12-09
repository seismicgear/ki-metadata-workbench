'use strict';
const net=require('node:net');
const {createHmac,timingSafeEqual}=require('node:crypto');
const {canonicalBytes,parseCanonical,requireAuthority,authorityRejected}=require('./pq-wire.cjs');
const MAX_PAYLOAD=4*1024*1024,MAX_FRAME=6*1024*1024;
function mac(key,direction,sequence,payload){
  requireAuthority(key.length===32&&Number.isSafeInteger(sequence)&&sequence>0);
  const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(sequence));
  return createHmac('sha512',key).update(Buffer.from('KI-METADATA-BROKER\0v1\0'+direction+'\0'))
    .update(counter).update(payload).digest();
}
function encode(key,direction,sequence,payload,{maximum=MAX_PAYLOAD}={}){
  requireAuthority(maximum>=MAX_PAYLOAD&&maximum<=16*1024*1024);
  const bytes=canonicalBytes(payload,maximum);
  return Buffer.concat([Buffer.from(JSON.stringify({version:1,sequence,payload:bytes.toString('base64'),
    mac:mac(key,direction,sequence,bytes).toString('base64url')})),Buffer.from('\n')]);
}
function decode(key,direction,line,expected,{maximum=MAX_PAYLOAD}={}){
  requireAuthority(maximum>=MAX_PAYLOAD&&maximum<=16*1024*1024&&line.length<=Math.ceil(maximum*4/3)+65536);
  const frame=JSON.parse(line.toString('utf8'));
  requireAuthority(frame&&Object.keys(frame).sort().join(',')==='mac,payload,sequence,version'&&
    frame.version===1&&frame.sequence===expected&&typeof frame.payload==='string'&&typeof frame.mac==='string');
  const bytes=Buffer.from(frame.payload,'base64'),signature=Buffer.from(frame.mac,'base64url');
  requireAuthority(bytes.length<=maximum&&bytes.toString('base64')===frame.payload&&
    signature.toString('base64url')===frame.mac&&signature.length===64&&timingSafeEqual(mac(key,direction,expected,bytes),signature));
  return parseCanonical(bytes,maximum);
}
function readLines(socket,onLine,onClose,{maximum=MAX_FRAME}={}){
  requireAuthority(maximum>=MAX_FRAME&&maximum<=24*1024*1024);
  let buffer=Buffer.alloc(0),done=false;
  const stop=error=>{if(done)return;done=true;buffer.fill(0);buffer=Buffer.alloc(0);onClose(error||authorityRejected());};
  socket.on('data',chunk=>{
    if(done){chunk.fill(0);return;}
    if(buffer.length+chunk.length>maximum){chunk.fill(0);socket.destroy();stop();return;}
    const next=Buffer.concat([buffer,chunk]);buffer.fill(0);chunk.fill(0);buffer=next;
    for(;;){const offset=buffer.indexOf(10);if(offset<0)break;
      const line=Buffer.from(buffer.subarray(0,offset)),rest=Buffer.from(buffer.subarray(offset+1));buffer.fill(0);buffer=rest;
      Promise.resolve(onLine(line)).catch(()=>socket.destroy()).finally(()=>line.fill(0));
    }
  });
  socket.once('error',stop);socket.once('close',()=>stop());
}
async function connect({endpoint,capability,launchNonce,context,parentPid,maximum=MAX_PAYLOAD}){
  requireAuthority(maximum>=MAX_PAYLOAD&&maximum<=16*1024*1024);
  requireAuthority(typeof endpoint==='string'&&endpoint.length<=4096&&
    /^[a-f0-9]{64}$/.test(launchNonce)&&typeof capability==='string');
  const key=Buffer.from(capability,'base64url');requireAuthority(key.length===32&&key.toString('base64url')===capability);
  const socket=net.createConnection(endpoint);
  await new Promise((resolve,reject)=>{socket.once('connect',resolve);socket.once('error',reject);});
  let sequence=0,closed=false,pending=null,queue=Promise.resolve();
  readLines(socket,line=>{
    requireAuthority(pending);
    const response=decode(key,'response',line,pending.sequence,{maximum});
    const current=pending;pending=null;clearTimeout(current.timer);
    requireAuthority(response&&typeof response.ok==='boolean');
    if(response.ok===true)current.resolve(response.result);else current.reject(authorityRejected());
  },()=>{
    closed=true;key.fill(0);
    if(pending){clearTimeout(pending.timer);pending.reject(authorityRejected());pending=null;}
  },{maximum:Math.max(MAX_FRAME,Math.ceil(maximum*4/3)+65536)});
  const client=Object.freeze({
    context,launchNonce,parentPid,
    request(method,params={}){
      const task=async()=>{
        requireAuthority(!closed&&sequence<Number.MAX_SAFE_INTEGER);
        const id=++sequence;
        return new Promise((resolve,reject)=>{
          const timer=setTimeout(()=>{socket.destroy();reject(authorityRejected());},30000);
          pending={sequence:id,resolve,reject,timer};
          const bytes=encode(key,'request',id,{method,params,launchNonce,context},{maximum});
          socket.write(bytes,error=>{bytes.fill(0);if(error){clearTimeout(timer);socket.destroy();reject(authorityRejected());}});
        });
      };
      const result=queue.then(task,task);queue=result.catch(()=>{});return result;
    },
    async close(){if(closed)return;closed=true;socket.end();socket.destroy();key.fill(0);}
  });
  return client;
}
module.exports=Object.freeze({MAX_PAYLOAD,MAX_FRAME,mac,encode,decode,readLines,connect});
