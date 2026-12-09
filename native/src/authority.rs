//! Authenticated, owner-local authority session. No root or recovery keys enter this process.
use anyhow::{bail, Context as _, Result};
use base64::{Engine as _, engine::general_purpose::{STANDARD,URL_SAFE_NO_PAD}};
use ring::hmac;
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256,Sha512};
use std::{fs::File,io::{Read,Write},path::{Path,PathBuf},sync::{Mutex,OnceLock},time::{Duration,Instant}};
use zeroize::Zeroizing;
use crate::custody::FileLease;

const MAX_FRAME:usize=4*1024*1024;
static SESSION:OnceLock<Mutex<Client>>=OnceLock::new();
static TOOL_USES:OnceLock<Mutex<(Option<String>,Vec<ToolUse>)>>=OnceLock::new();
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolUse{pub name:String,pub sha256:String,pub sha512:String,pub bytes:u64}
pub(crate) fn begin_request()->Result<()>{let mut v=TOOL_USES.get_or_init(||Mutex::new((None,Vec::new()))).lock().map_err(|_|anyhow::anyhow!("Tool identity scope failed"))?;*v=(None,Vec::new());Ok(())}
pub(crate) fn record_tool(policy:&str,tool:ToolUse)->Result<()>{if !hex(policy,128){bail!("Tool policy identity is missing");}let mut v=TOOL_USES.get_or_init(||Mutex::new((None,Vec::new()))).lock().map_err(|_|anyhow::anyhow!("Tool identity scope failed"))?;if v.0.as_ref().is_some_and(|p|p!=policy){bail!("Tool policy changed within the operation");}v.0=Some(policy.into());if !v.1.contains(&tool){if v.1.len()>=64{bail!("Tool identity scope exceeds its bound");}v.1.push(tool);}Ok(())}
pub(crate) fn tool_uses(policy:&str)->Result<Vec<ToolUse>>{let v=TOOL_USES.get_or_init(||Mutex::new((None,Vec::new()))).lock().map_err(|_|anyhow::anyhow!("Tool identity scope failed"))?;if v.0.as_ref().is_some_and(|p|p!=policy){bail!("Tool policy changed before archive publication");}Ok(v.1.clone())}

#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Context{
    pub installation_id:String,pub owner_id:String,pub release_epoch:u64,pub generation:u64,
    pub artifact_sha256:String,pub artifact_sha512:String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection{path:PathBuf,sha256:String}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
struct Start{version:u32,endpoint:String,capability:String,parent_pid:u32,selection:Selection,context:Context,launch_nonce:String}
#[derive(Deserialize)]
struct Pin{path:PathBuf,sha256:String,sha512:String,#[serde(default)]bytes:Option<u64>}
#[derive(Deserialize)]
#[serde(rename_all="camelCase")]
struct Anchor{schema:String,version:u32,installation_id:String,owner_id:String,node:Pin,entry:Pin,client:Pin,modules:Vec<Pin>,authority_selection:Pin}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame{version:u32,sequence:u64,payload:String,mac:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply{ok:bool,#[serde(default)]result:Value,#[serde(default)]error:Option<String>}
pub(crate) fn canonical(value:&Value)->Result<Vec<u8>>{
    fn valid(v:&Value,depth:usize)->Result<()>{
        if depth>48{bail!("Authority object nesting exceeds its bound");}
        match v{
            Value::Number(n)=>{if n.as_u64().map(|n|n<=9_007_199_254_740_991).or_else(||n.as_i64().map(|n|n>=-9_007_199_254_740_991)).unwrap_or(false){}else{bail!("Authority numbers must be safe integers");}}
            Value::Array(a)=>{if a.len()>32768{bail!("Authority array exceeds its bound");}for v in a{valid(v,depth+1)?;}}
            Value::Object(o)=>{if o.len()>4096{bail!("Authority object exceeds its bound");}for (k,v) in o{if k.len()>8192{bail!("Authority key exceeds its bound");}valid(v,depth+1)?;}}
            _=>{}
        }Ok(())
    }
    valid(value,0)?;let b=serde_json::to_vec(value)?;if b.len()>MAX_FRAME{bail!("Authority object exceeds its bound");}Ok(b)
}
fn hex(v:&str,n:usize)->bool{v.len()==n&&v.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))}
fn env(name:&str)->Result<String>{std::env::var(name).ok().filter(|v|!v.is_empty()).context("Protected authority selection is missing")}
fn pin(pin:&Pin)->Result<FileLease>{
    if !hex(&pin.sha256,64)||!hex(&pin.sha512,128){bail!("Authority artifact pin rejected");}
    let mut lease=FileLease::open(&pin.path,false,2*1024*1024*1024)?;
    if pin.bytes.is_some_and(|n|n!=lease.len()){bail!("Authority artifact length mismatch");}
    let (a,b)=lease.digests()?;if a!=pin.sha256||b!=pin.sha512{bail!("Authority artifact changed");}Ok(lease)
}
fn actual_parent()->Result<u32>{
    #[cfg(target_os="linux")] {return Ok(unsafe{libc::getppid()} as u32);}
    #[cfg(windows)] {
        use windows_sys::Win32::{Foundation::{CloseHandle,INVALID_HANDLE_VALUE},System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot,Process32FirstW,Process32NextW,PROCESSENTRY32W,TH32CS_SNAPPROCESS}};
        let h=unsafe{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)};if h==INVALID_HANDLE_VALUE{bail!("Authority parent unavailable");}
        let mut p:PROCESSENTRY32W=unsafe{std::mem::zeroed()};p.dwSize=std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found=None;let mut next=unsafe{Process32FirstW(h,&mut p)};let mut count=0;
        while next!=0&&count<65536{if p.th32ProcessID==std::process::id(){found=Some(p.th32ParentProcessID);break;}count+=1;next=unsafe{Process32NextW(h,&mut p)};}
        unsafe{CloseHandle(h);}return found.context("Authority parent unavailable");
    }
    #[cfg(not(any(target_os="linux",windows)))] {bail!("Protected local authority is unavailable on this platform");}
}
fn parent_image(pid:u32)->Result<PathBuf>{
    #[cfg(target_os="linux")] {return Ok(std::fs::read_link(format!("/proc/{pid}/exe"))?);}
    #[cfg(windows)] {
        use windows_sys::Win32::{Foundation::CloseHandle,System::Threading::{OpenProcess,QueryFullProcessImageNameW,PROCESS_QUERY_LIMITED_INFORMATION}};
        use std::os::windows::ffi::OsStringExt;
        let h=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid)};if h.is_null(){bail!("Authority parent image unavailable");}
        let mut b=vec![0u16;32768];let mut n=b.len() as u32;let ok=unsafe{QueryFullProcessImageNameW(h,0,b.as_mut_ptr(),&mut n)};unsafe{CloseHandle(h);}
        if ok==0{bail!("Authority parent image unavailable");}return Ok(std::ffi::OsString::from_wide(&b[..n as usize]).into());
    }
    #[cfg(not(any(target_os="linux",windows)))] {let _=pid;bail!("Protected local authority is unavailable on this platform");}
}
pub(crate) fn start(params:Value)->Result<Value>{
    if SESSION.get().is_some(){bail!("Authority session is already initialized");}
    let mut p:Start=serde_json::from_value(params)?;
    if p.version!=1||p.parent_pid==0||actual_parent()?!=p.parent_pid
        ||p.launch_nonce!=env("KI_WORKBENCH_LAUNCH_NONCE")?||!hex(&p.launch_nonce,64)
        ||p.context.generation==0||p.context.release_epoch==0
        ||p.context.generation>9_007_199_254_740_991||p.context.release_epoch>9_007_199_254_740_991
        ||!hex(&p.context.artifact_sha256,64)||!hex(&p.context.artifact_sha512,128){bail!("Protected authority startup rejected");}
    if p.selection.path!=PathBuf::from(env("KI_WORKBENCH_AUTHORITY_FILE")?)
        ||p.selection.sha256!=env("KI_WORKBENCH_AUTHORITY_SHA256")?{bail!("Authority selection mismatch");}
    let anchor_path=PathBuf::from(env("KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE")?);
    let anchor_sha=env("KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256")?;
    if !hex(&anchor_sha,64){bail!("Authority anchor pin rejected");}
    let mut anchor_lease=FileLease::open(&anchor_path,false,1024*1024)?;
    let anchor_bytes=Zeroizing::new(anchor_lease.read(1024*1024)?);
    if format!("{:x}",Sha256::digest(&anchor_bytes[..]))!=anchor_sha{bail!("Authority anchor changed");}
    let anchor:Anchor=serde_json::from_slice(&anchor_bytes)?;
    if anchor.schema!="ki.metadata.bootstrap-anchor.v1"||anchor.version!=1||anchor.installation_id!=p.context.installation_id
        ||anchor.owner_id!=p.context.owner_id||anchor.authority_selection.path!=p.selection.path
        ||anchor.authority_selection.sha256!=p.selection.sha256||anchor.modules.len()>128{bail!("Authority anchor context mismatch");}
    let image=std::fs::canonicalize(parent_image(p.parent_pid)?)?;
    if image!=std::fs::canonicalize(&anchor.node.path)?{bail!("Authority supervisor image mismatch");}
    let engine=std::env::current_exe()?;let data=crate::transaction::data_dir();
    for path in [&anchor_path,&p.selection.path,&anchor.node.path,&anchor.entry.path,&anchor.client.path]{
        if path.starts_with(engine.parent().context("Native installation path unavailable")?)||path.starts_with(&data){bail!("Authority custody must be outside the candidate and user data");}
    }
    let mut retained=vec![anchor_lease,pin(&anchor.node)?,pin(&anchor.entry)?,pin(&anchor.client)?,pin(&anchor.authority_selection)?];
    for module in &anchor.modules{retained.push(pin(module)?);}
    #[cfg(target_os="linux")]{
        let mut cmd=Vec::new();File::open(format!("/proc/{}/cmdline",p.parent_pid))?.take(65537).read_to_end(&mut cmd)?;
        let args:Vec<_>=cmd.split(|b|*b==0).filter(|v|!v.is_empty()).collect();
        if cmd.len()>65536||args.len()!=7||args[1]!=anchor.entry.path.as_os_str().as_encoded_bytes()||args[2]!=b"native"||args[3]!=b"--session"||args[5]!=b"--session-sha256"
            ||!Path::new(std::str::from_utf8(args[4]).map_err(|_|anyhow::anyhow!("Authority supervisor descriptor rejected"))?).is_absolute()
            ||!hex(std::str::from_utf8(args[6]).map_err(|_|anyhow::anyhow!("Authority supervisor descriptor pin rejected"))?,64){
            bail!("Authority supervisor entry mismatch");
        }
    }
    let capability=Zeroizing::new(URL_SAFE_NO_PAD.decode(&p.capability).map_err(|_|anyhow::anyhow!("Authority capability rejected"))?);
    if capability.len()!=32||URL_SAFE_NO_PAD.encode(&capability[..])!=p.capability{bail!("Authority capability rejected");}
    use zeroize::Zeroize;p.capability.zeroize();
    let stream=Stream::connect(&p.endpoint,p.parent_pid)?;
    let mut client=Client{stream,key:hmac::Key::new(hmac::HMAC_SHA512,&capability),sequence:0,context:p.context.clone(),launch_nonce:p.launch_nonce,parent:p.parent_pid,retained,poisoned:false};
    let result=client.call("check",json!({}))?;
    if result["current"]!=true||result["context"]!=serde_json::to_value(&client.context)?{bail!("Authority session is not current");}
    SESSION.set(Mutex::new(client)).map_err(|_|anyhow::anyhow!("Authority session was already initialized"))?;
    Ok(json!({"ready":true,"context":p.context}))
}
pub(crate) fn initialized()->bool{SESSION.get().is_some()}
pub(crate) fn context()->Result<Context>{Ok(SESSION.get().context("Protected authority startup is required")?.lock().map_err(|_|anyhow::anyhow!("Authority session failed"))?.context.clone())}
pub(crate) fn request(method:&str,params:Value)->Result<Value>{
    let mut c=SESSION.get().context("Protected authority startup is required")?.lock().map_err(|_|anyhow::anyhow!("Authority session failed"))?;
    let result=c.call(method,params);if result.is_err(){c.poisoned=true;}result
}
pub(crate) fn check_current()->Result<()>{
    let expected=serde_json::to_value(context()?)?;let response=request("check",json!({}))?;
    if response["current"]!=true||response["context"]!=expected{bail!("Protected authority is no longer current");}Ok(())
}
pub(crate) fn operation_id()->Result<String>{
    use ring::rand::SecureRandom;let mut b=[0u8;32];ring::rand::SystemRandom::new().fill(&mut b).map_err(|_|anyhow::anyhow!("Protected random source unavailable"))?;
    Ok(b.iter().map(|b|format!("{b:02x}")).collect())
}
pub(crate) fn sha512(value:&Value)->Result<String>{Ok(format!("{:x}",Sha512::digest(canonical(value)?)))}
struct Client{stream:Stream,key:hmac::Key,sequence:u64,context:Context,launch_nonce:String,parent:u32,retained:Vec<FileLease>,poisoned:bool}
impl Client{
    fn call(&mut self,method:&str,params:Value)->Result<Value>{
        if self.poisoned||actual_parent()?!=self.parent{bail!("Protected authority session is closed");}
        for p in &self.retained{p.check()?;}
        self.sequence=self.sequence.checked_add(1).filter(|n|*n<=9_007_199_254_740_991).context("Authority sequence exhausted")?;
        let bytes=Zeroizing::new(canonical(&json!({"method":method,"params":params,"launchNonce":self.launch_nonce,"context":self.context}))?);
        let mut input=Zeroizing::new(b"KI-METADATA-BROKER\0v1\0request\0".to_vec());input.extend_from_slice(&self.sequence.to_be_bytes());input.extend_from_slice(&bytes);
        let mac=hmac::sign(&self.key,&input);
        let frame=Frame{version:1,sequence:self.sequence,payload:STANDARD.encode(&bytes[..]),mac:URL_SAFE_NO_PAD.encode(mac.as_ref())};
        let mut wire=Zeroizing::new(serde_json::to_vec(&frame)?);if wire.len()+1>MAX_FRAME{bail!("Authority frame exceeds its bound");}wire.push(b'\n');
        self.stream.send(&wire)?;let reply=Zeroizing::new(self.stream.receive(MAX_FRAME)?);
        let frame:Frame=serde_json::from_slice(&reply).map_err(|_|anyhow::anyhow!("Authority response rejected"))?;
        if frame.version!=1||frame.sequence!=self.sequence{bail!("Authority response sequence mismatch");}
        let encoded_payload=Zeroizing::new(frame.payload);
        let payload=Zeroizing::new(STANDARD.decode(encoded_payload.as_bytes()).map_err(|_|anyhow::anyhow!("Authority response rejected"))?);
        if STANDARD.encode(&payload[..])!=*encoded_payload{bail!("Authority response encoding rejected");}
        let tag=URL_SAFE_NO_PAD.decode(&frame.mac).map_err(|_|anyhow::anyhow!("Authority response authentication failed"))?;
        if tag.len()!=64||URL_SAFE_NO_PAD.encode(&tag)!=frame.mac{bail!("Authority response authentication failed");}
        let mut expected=Zeroizing::new(b"KI-METADATA-BROKER\0v1\0response\0".to_vec());expected.extend_from_slice(&self.sequence.to_be_bytes());expected.extend_from_slice(&payload);
        hmac::verify(&self.key,&expected,&tag).map_err(|_|anyhow::anyhow!("Authority response authentication failed"))?;
        let value:Value=serde_json::from_slice(&payload).map_err(|_|anyhow::anyhow!("Authority response rejected"))?;
        if canonical(&value)?!=*payload{bail!("Authority response is not canonical");}
        let response:Reply=serde_json::from_value(value).map_err(|_|anyhow::anyhow!("Authority response rejected"))?;
        if !response.ok{let _=response.error;bail!("Protected authority rejected the operation");}
        for p in &self.retained{p.check()?;}Ok(response.result)
    }
}
enum Stream{
    #[cfg(unix)] Unix(std::os::unix::net::UnixStream,Vec<File>),
    #[cfg(windows)] Pipe(File),
}
impl Stream{
    fn connect(endpoint:&str,parent:u32)->Result<Self>{
        if endpoint.len()>4096||endpoint.contains('\0'){bail!("Authority endpoint rejected");}
        #[cfg(target_os="linux")]{
            use std::os::fd::AsRawFd;
            let path=Path::new(endpoint);let parents=crate::custody::parent_leases(path,true)?;
            use std::os::unix::fs::{MetadataExt,FileTypeExt};
            let meta=std::fs::symlink_metadata(path)?;
            if !meta.file_type().is_socket()||meta.uid()!=unsafe{libc::geteuid()}||meta.mode()&0o077!=0{bail!("Authority socket custody rejected");}
            let socket=std::os::unix::net::UnixStream::connect(path)?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;socket.set_write_timeout(Some(Duration::from_secs(3)))?;
            let mut cred:libc::ucred=unsafe{std::mem::zeroed()};let mut len=std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            if unsafe{libc::getsockopt(socket.as_raw_fd(),libc::SOL_SOCKET,libc::SO_PEERCRED,&mut cred as *mut _ as *mut _,&mut len)}!=0
                ||cred.pid as u32!=parent||cred.uid!=unsafe{libc::geteuid()}{bail!("Authority socket peer mismatch");}
            return Ok(Self::Unix(socket,parents));
        }
        #[cfg(windows)]{
            use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
            use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId,SetNamedPipeHandleState,PIPE_NOWAIT,PIPE_READMODE_BYTE};
            if !endpoint.starts_with(r"\\.\pipe\ki-metadata-")||endpoint[4..].contains(".."){bail!("Authority pipe endpoint rejected");}
            let file=std::fs::OpenOptions::new().read(true).write(true).share_mode(0).custom_flags(0x00100000|0x00010000).open(endpoint)?;
            let mut pid=0;if unsafe{GetNamedPipeServerProcessId(file.as_raw_handle(),&mut pid)}==0||pid!=parent{bail!("Authority pipe peer mismatch");}
            let mode=PIPE_NOWAIT|PIPE_READMODE_BYTE;if unsafe{SetNamedPipeHandleState(file.as_raw_handle(),&mode,std::ptr::null(),std::ptr::null())}==0{bail!("Authority pipe mode rejected");}
            return Ok(Self::Pipe(file));
        }
        #[cfg(not(any(target_os="linux",windows)))] {let _=(endpoint,parent);bail!("Protected authority transport unavailable");}
    }
    fn send(&mut self,bytes:&[u8])->Result<()>{
        let end=Instant::now()+Duration::from_secs(3);let mut rest=bytes;
        while !rest.is_empty(){
            if Instant::now()>=end{bail!("Authority transport deadline exceeded");}
            let r=match self{
                #[cfg(unix)] Self::Unix(s,_)=>s.write(rest),
                #[cfg(windows)] Self::Pipe(s)=>s.write(rest),
            };
            match r{Ok(0)=>bail!("Authority transport closed"),Ok(n)=>rest=&rest[n..],
                Err(e) if e.kind()==std::io::ErrorKind::WouldBlock||e.raw_os_error()==Some(232)=>std::thread::sleep(Duration::from_millis(5)),
                Err(_)=>bail!("Authority transport closed")}
        }Ok(())
    }
    fn receive(&mut self,maximum:usize)->Result<Vec<u8>>{
        let end=Instant::now()+Duration::from_secs(3);let mut out=Vec::new();let mut b=[0u8;8192];
        loop{
            if Instant::now()>=end{bail!("Authority transport deadline exceeded");}
            let r=match self{
                #[cfg(unix)] Self::Unix(s,_)=>s.read(&mut b),
                #[cfg(windows)] Self::Pipe(s)=>s.read(&mut b),
            };
            match r{
                Ok(0)=>bail!("Authority transport closed"),
                Ok(n)=>{if let Some(end)=b[..n].iter().position(|v|*v==b'\n'){if end+1!=n||out.len()+end>maximum{bail!("Authority frame rejected");}out.extend_from_slice(&b[..end]);b.fill(0);return Ok(out);}if out.len()+n>maximum{bail!("Authority frame exceeds its bound");}out.extend_from_slice(&b[..n]);b[..n].fill(0);}
                Err(e) if e.kind()==std::io::ErrorKind::WouldBlock||e.raw_os_error()==Some(232)=>std::thread::sleep(Duration::from_millis(5)),
                Err(_)=>bail!("Authority transport closed"),
            }
        }
    }
}
