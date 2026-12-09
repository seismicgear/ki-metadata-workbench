'use strict';
const {canonicalBytes,requireAuthority,authorityRejected}=require('./pq-wire.cjs');
const {connect}=require('./pq-rpc.cjs');
const {isAbsolute}=require('node:path');
function frozen(value){if(value&&typeof value==='object'&&!Object.isFrozen(value)){for(const row of Object.values(value))frozen(row);Object.freeze(value);}return value;}
async function helloFromStdin(){
  return new Promise((resolve,reject)=>{
    let bytes=Buffer.alloc(0),done=false;
    const timer=setTimeout(()=>finish(),10000);
    function finish(value){if(done)return;done=true;clearTimeout(timer);process.stdin.off('data',data);process.stdin.off('end',end);
      bytes.fill(0);value?resolve(value):reject(authorityRejected());}
    function end(){finish();}
    function data(chunk){
      if(bytes.length+chunk.length>65536){chunk.fill(0);finish();return;}
      const next=Buffer.concat([bytes,chunk]);bytes.fill(0);chunk.fill(0);bytes=next;
      const index=bytes.indexOf(10);if(index<0)return;
      try{requireAuthority(index===bytes.length-1);finish(JSON.parse(bytes.subarray(0,index).toString('utf8')));}catch{finish();}
    }
    process.stdin.on('data',data);process.stdin.once('end',end);process.stdin.resume();
  });
}
async function connectFromParent({anchor,anchorSelection}){
  const hello=await helloFromStdin();
  requireAuthority(hello.version===1&&hello.parentPid===process.ppid&&
    hello.launchNonce===process.env.KI_WORKBENCH_LAUNCH_NONCE&&
    hello.selection?.path===anchor.authoritySelection.path&&hello.selection?.sha256===anchor.authoritySelection.sha256&&
    hello.context?.installationId===anchor.installationId&&hello.context?.ownerId===anchor.ownerId);
  const rpc=await connect({...hello,maximum:16*1024*1024}),context=frozen(structuredClone(hello.context));
  const active=new Set();
  async function current(){
    const result=await rpc.request('check');
    requireAuthority(result.current===true&&canonicalBytes(result.context).equals(canonicalBytes(context)));
  }
  async function lease(kind,params){
    await current();const result=await rpc.request(kind,params);
    requireAuthority(typeof result.leaseId==='string'&&/^[a-f0-9]{64}$/.test(result.leaseId));
    active.add(result.leaseId);let closed=false;
    return Object.freeze({...result,
      async checkCurrent(){requireAuthority(!closed);await current();
        const state=await rpc.request('lease-check',{leaseId:result.leaseId});requireAuthority(state.current===true);},
      async close(){if(!closed){closed=true;active.delete(result.leaseId);await rpc.request('lease-close',{leaseId:result.leaseId});}}
    });
  }
  const api=Object.freeze({
    async acquireRuntime(){
      await current();let closed=false;
      return Object.freeze({context,
        async checkCurrent(){requireAuthority(!closed);await current();},
        async admitTool(name,path){requireAuthority(!closed&&['exiftool','ffmpeg','ffprobe'].includes(name)&&isAbsolute(path));
          return lease('tool-select',{name,path});},
        async verifyOrganizationPolicy(bytes){
          requireAuthority(!closed&&Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=8*1024*1024);
          const copy=Buffer.from(bytes);
          try{return await lease('policy-verify',{packet:copy.toString('base64')});}finally{copy.fill(0);}
        },
        async close(){closed=true;}
      });
    },
    async openNativeSession({binary,env}){
      requireAuthority(typeof binary==='string'&&isAbsolute(binary)&&env&&typeof env==='object');
      const allowed=['KI_DATA_DIR','KI_FFMPEG','KI_FFPROBE','KI_EXIFTOOL','KI_TOOL_SELECTIONS','KI_READ_ONLY'];
      requireAuthority(Object.keys(env).every(name=>allowed.includes(name))&&['0','1'].includes(env.KI_READ_ONLY));
      const session=await lease('native-prepare',{binary,environment:env});
      requireAuthority(session.descriptor&&isAbsolute(session.descriptor.path)&&/^[a-f0-9]{64}$/.test(session.descriptor.sha256));
      const environment={KI_WORKBENCH_AUTHORITY_FILE:anchor.authoritySelection.path,
        KI_WORKBENCH_AUTHORITY_SHA256:anchor.authoritySelection.sha256,
        KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE:anchorSelection.path,
        KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256:anchorSelection.sha256,
        KI_WORKBENCH_LAUNCH_NONCE:session.launchNonce};
      return Object.freeze({executable:anchor.node.path,args:Object.freeze([anchor.entry.path,'native','--session',
        session.descriptor.path,'--session-sha256',session.descriptor.sha256]),environment:Object.freeze(environment),
        checkCurrent:()=>session.checkCurrent(),close:()=>session.close()});
    }
  });
  await current();
  process.once('beforeExit',()=>{void rpc.close();});
  return api;
}
module.exports=Object.freeze({connectFromParent});
