'use strict';
const {spawn}=require('node:child_process');
const {openNativeSession}=require('./pq-authority.cjs');
const REQUEST_LIMIT=16*1024*1024;
const ARCHIVE_REQUEST_LIMIT=32*1024*1024;
const RESPONSE_LIMIT=32*1024*1024;
const QUEUE_LIMIT=32*1024*1024;
const PENDING_LIMIT=64;
class CoreBridge {
  constructor(binary,env){
    this.binary=binary;this.env=Object.freeze({...env});this.pending=new Map();
    this.sequence=0;this.process=null;this.session=null;this.starting=null;
    this.buffer='';this.queuedBytes=0;this.queue=[];this.sending=false;
    this.closed=false;this.closing=null;this.generation=0;this.releases=new WeakMap();
  }
  async start(){
    if(this.closed)throw Error('The native session is closed.');
    if(this.process)return;
    if(this.starting)return this.starting;
    const generation=++this.generation;
    this.starting=(async()=>{
      const session=await openNativeSession({binary:this.binary,env:this.env});
      let child;
      try{
        await session.checkCurrent();
        if(this.closed||generation!==this.generation)throw Error('The native session is closed.');
        child=spawn(session.executable,session.args,{stdio:['pipe','pipe','pipe'],windowsHide:true,shell:false,env:session.environment});
        this.session=session;this.process=child;this.buffer='';
        // Document bytes never enter error messages or retained stderr.
        child.stderr.on('data',chunk=>chunk.fill(0));
        child.once('error',()=>this.stop(Error('The protected native engine could not be started.'),child));
        child.once('close',()=>{
          if(this.process===child){this.process=null;this.buffer='';this.fail(Error('The native engine closed. Inspect the file and history before retrying a save.'));}
          void this.release(session).catch(()=>this.fail(Error('The protected native session could not be released.')));
        });
        void this.receive(child,session).catch(()=>this.stop(Error('The native engine response or authority was rejected.'),child));
        await session.checkCurrent();
      }catch(error){
        if(child)child.kill();else await session.close();
        if(this.process===child)this.process=null;
        throw error;
      }
    })();
    try{await this.starting;}finally{this.starting=null;}
  }
  release(session){
    const prior=this.releases.get(session);if(prior)return prior;
    if(this.session===session)this.session=null;
    const promise=Promise.resolve().then(()=>session.close());
    this.releases.set(session,promise);return promise;
  }
  async receive(child,session){
    const decoder=new TextDecoder('utf-8',{fatal:true});
    for await(const chunk of child.stdout){
      try{
        if(this.closed||this.process!==child)continue;
        this.buffer+=decoder.decode(chunk,{stream:true});
      }finally{chunk.fill(0);}
      if(Buffer.byteLength(this.buffer,'utf8')>RESPONSE_LIMIT)throw Error('Native response exceeded the limit.');
      let end;
      while((end=this.buffer.indexOf('\n'))>=0){
        const line=this.buffer.slice(0,end);this.buffer=this.buffer.slice(end+1);
        if(!line)throw Error('Empty native response.');
        const response=JSON.parse(line);
        if(!response||!Number.isSafeInteger(response.id)||response.id<1)throw Error('Invalid native response.');
        const job=this.pending.get(response.id);
        if(!job||!job.sent)throw Error('Unexpected native response.');
        await session.checkCurrent();
        if(this.closed||this.process!==child||this.pending.get(response.id)!==job)throw Error('The native session changed.');
        this.pending.delete(response.id);
        if(Object.hasOwn(response,'error'))job.reject(Error(typeof response.error==='string'?response.error.slice(0,2048):'Native operation failed.'));
        else if(Object.hasOwn(response,'result'))job.resolve(response.result);
        else {job.reject(Error('Invalid native response.'));throw Error('Invalid native response.');}
      }
    }
    const rest=decoder.decode();
    if(rest||this.buffer)throw Error('Incomplete native response.');
  }
  fail(error){
    for(const job of this.pending.values()){job.bytes?.fill(0);job.bytes=null;job.reject(error);}
    this.pending.clear();this.queue=[];this.queuedBytes=0;this.buffer='';
  }
  stop(error,child=this.process){
    if(child&&this.process!==child)return;
    this.fail(error);
    if(child){child.stdin.destroy();child.kill();}
  }
  call(method,params={}){
    if(this.closed)return Promise.reject(Error('The native session is closed.'));
    if(typeof method!=='string'||!method||method.length>64||this.pending.size>=PENDING_LIMIT)return Promise.reject(Error('Too many native operations are pending.'));
    if(!Number.isSafeInteger(this.sequence+1))return Promise.reject(Error('Start a new native session.'));
    const id=++this.sequence;let bytes;
    try{bytes=Buffer.from(JSON.stringify({id,method,params})+'\n','utf8');}
    catch{return Promise.reject(Error('Invalid native request.'));}
    if(bytes.length>(method==='archive_export'?ARCHIVE_REQUEST_LIMIT:REQUEST_LIMIT)||this.queuedBytes+bytes.length>QUEUE_LIMIT){
      bytes.fill(0);return Promise.reject(Error('The native request queue exceeds its byte limit.'));
    }
    return new Promise((resolve,reject)=>{
      this.pending.set(id,{resolve,reject,bytes,sent:false});this.queue.push(id);this.queuedBytes+=bytes.length;
      void this.send().catch(()=>this.stop(Error('The native request or current authority was rejected.')));
    });
  }
  async send(){
    if(this.sending)return;this.sending=true;
    try{
      await this.start();
      while(this.queue.length){
        const id=this.queue.shift(),job=this.pending.get(id);if(!job)continue;
        const child=this.process,session=this.session;
        if(!child||!session||this.closed)throw Error('The native session is closed.');
        await session.checkCurrent();
        if(this.process!==child||this.session!==session||this.closed)throw Error('The native session changed.');
        const bytes=job.bytes;job.sent=true;
        try{await new Promise((resolve,reject)=>child.stdin.write(bytes,error=>error?reject(error):resolve()));}
        finally{bytes.fill(0);if(job.bytes){this.queuedBytes-=bytes.length;job.bytes=null;}}
      }
    }finally{this.sending=false;}
  }
  close(){
    if(this.closing)return this.closing;
    this.closed=true;this.generation++;this.fail(Error('The native session was closed.'));
    this.closing=(async()=>{
      await this.starting?.catch(()=>{});
      const child=this.process,session=this.session;
      if(child){
        await new Promise(resolve=>{
          let done=false;const finish=()=>{if(done)return;done=true;clearTimeout(timer);resolve();};
          const timer=setTimeout(()=>{child.kill('SIGKILL');},5000);timer.unref?.();
          child.once('close',finish);child.stdin.destroy();child.kill();
          if(child.exitCode!==null||child.signalCode!==null)finish();
        });
      }
      this.process=null;this.buffer='';
      if(session)await this.release(session);
    })();
    return this.closing;
  }
}
module.exports={CoreBridge};
