use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::{fs, io::{Read,Write,Cursor,Seek}, path::{Path,PathBuf}};
use anyhow::Context as _;
use serde_json::{json,Value};
use base64::{Engine as _,engine::general_purpose::{STANDARD,URL_SAFE_NO_PAD}};
use ring::{aead,rand::{SecureRandom,SystemRandom}};
use zeroize::{Zeroize,Zeroizing};
use crate::{authority,custody,model::SaveResult};
use sha2::{Digest, Sha256, Sha512};

pub(crate) const FORMAT: &str = "ki.metadata.protected-archive.v2";
pub(crate) const CHUNK_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Digests {
    pub bytes: u64,
    pub sha256: String,
    pub sha512: String,
    pub blake3: String,
}

pub(crate) fn digests(path:&Path)->Result<Digests>{
    let mut file=custody::FileLease::media(path,MAX_ARCHIVE_BYTES)?;
    let result=digest_reader(file.reader()?)?;file.check()?;Ok(result)
}
fn digest_reader(input:&mut dyn Read)->Result<Digests>{
    let mut a=Sha256::new();let mut b=Sha512::new();let mut c=blake3::Hasher::new();
    let mut count=0u64;let mut buffer=Zeroizing::new(vec![0u8;CHUNK_BYTES]);
    loop{let n=input.read(&mut buffer)?;if n==0{break;}count=count.checked_add(n as u64).context("Archive size overflow")?;
        if count>MAX_ARCHIVE_BYTES{bail!("Archive source exceeds its bound");}
        a.update(&buffer[..n]);b.update(&buffer[..n]);c.update(&buffer[..n]);buffer[..n].fill(0);authority::check_current()?;
    }
    Ok(Digests{bytes:count,sha256:format!("{:x}",a.finalize()),sha512:format!("{:x}",b.finalize()),blake3:c.finalize().to_hex().to_string()})
}
pub(crate) fn bytes_digest(bytes:&[u8])->Digests{Digests{bytes:bytes.len() as u64,sha256:format!("{:x}",Sha256::digest(bytes)),sha512:format!("{:x}",Sha512::digest(bytes)),blake3:blake3::hash(bytes).to_hex().to_string()}}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub schema: String,
    pub owner_id: String,
    pub device_id: String,
    pub purpose: String,
    pub operation_id: String,
    pub generation: u64,
    pub source: Digests,
    pub output: Option<Digests>,
    pub payload: Digests,
    pub cleanup_policy_sha512: String,
    pub tool_policy_sha512: String,
    pub engine_artifact_sha512: String,
    pub tools: Vec<authority::ToolUse>,
    pub backup_relationship: String,
}
impl Binding {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.schema != FORMAT || !matches!(self.purpose.as_str(), "original-backup" | "history" | "snapshot" | "audit")
            || self.generation == 0 || self.generation > 9_007_199_254_740_991 {
            bail!("Protected archive context is invalid");
        }
        for value in [&self.owner_id, &self.device_id, &self.operation_id, &self.backup_relationship] {
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                bail!("Protected archive context is invalid");
            }
        }
        fn hex(value: &str, count: usize) -> bool {
            value.len() == count && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        }
        for value in [&self.cleanup_policy_sha512, &self.tool_policy_sha512, &self.engine_artifact_sha512] {
            if !hex(value, 128) { bail!("Protected archive context digest is invalid"); }
        }
        if self.tools.len()>64||self.tools.iter().any(|t|!matches!(t.name.as_str(),"ffmpeg"|"ffprobe"|"exiftool")||!hex(&t.sha256,64)||!hex(&t.sha512,128)||t.bytes==0||t.bytes>2*1024*1024*1024){bail!("Archive tool identity rejected");}
        for value in std::iter::once(&self.source).chain(self.output.iter()).chain(std::iter::once(&self.payload)) {
            if value.bytes > MAX_ARCHIVE_BYTES || !hex(&value.sha256,64) || !hex(&value.sha512,128)
                || !hex(&value.blake3,64) { bail!("Protected archive payload digest is invalid"); }
        }
        Ok(())
    }
}

const MAGIC:&[u8;8]=b"KIMARC02";
const SUITE:&str="AES-256-GCM-SHA512-CHUNKS-v2";
const MAX_HEADER:usize=64*1024;
const MAX_RECORD:usize=24*1024*1024;
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Header{
    pub schema:String,pub suite:String,pub chunk_bytes:usize,pub nonce_prefix:String,pub binding:Binding,pub key_id:String,pub wrapped_key:Value,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryRecord{
    schema:String,pub record:SaveResult,pub backup_header_sha512:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")] original_journal_base64:Option<String>,
}
pub(crate) fn status()->Result<Value>{
    let answer=authority::request("archive-status",json!({}))?;
    if !answer.is_object()||!answer["enabled"].is_boolean(){bail!("Protected archive configuration is unavailable");}
    let mut status=serde_json::Map::new();for name in ["enabled","ownerId","deviceId","keyId","generation","toolPolicySha512","canRecover","recoveryRequired"]{if let Some(value)=answer.get(name){status.insert(name.into(),value.clone());}}
    if let Some(pending)=answer.get("pendingOperation"){if pending["operationId"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=256)&&pending["method"].as_str().is_some_and(|s|s.len()<=128){status.insert("pendingOperation".into(),json!({"operationId":pending["operationId"],"method":pending["method"]}));}}
    let mut status=Value::Object(status);
    let dir=crate::transaction::data_dir().join("history");let mut legacy=0u64;let mut protected=false;let mut count=0usize;
    if dir.exists(){for e in fs::read_dir(&dir)?{count+=1;if count>10000{bail!("History inventory exceeds its bound");}let p=e?.path();match p.extension().and_then(|x|x.to_str()){Some("json")=>legacy+=1,Some("kiarc")=>protected=true,_=>{}}}}
    if (protected||crate::transaction::data_dir().join("protected-recovery.json").exists())&&status["enabled"]!=true{
        status["recoveryRequired"]=json!(true);status["canRecover"]=json!(true);
    }
    status["legacyCount"]=json!(legacy);
    if status["enabled"]==true{
        let context=authority::context()?;
        if status["ownerId"]!=context.owner_id||status["deviceId"]!=context.installation_id
            ||status["generation"].as_u64().filter(|n|*n>0&&*n<=9_007_199_254_740_991).is_none()
            ||status["keyId"].as_str().filter(|s|!s.is_empty()&&s.len()<=256).is_none()
            ||status["toolPolicySha512"].as_str().filter(|s|s.len()==128&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))).is_none(){
            bail!("Protected archive configuration context is invalid");
        }
    }
    Ok(status)
}
pub(crate) fn enabled()->Result<bool>{let s=status()?;if s["recoveryRequired"]==true{bail!("Existing protected data requires explicit custody recovery");}Ok(s["enabled"]==true)}
pub(crate) fn binding(purpose:&str,operation:&str,source:Digests,output:Option<Digests>,payload:Digests,policy:&Value,relationship:&str)->Result<Binding>{
    let state=status()?;if state["enabled"]!=true{bail!("Protected recovery is not enabled");}
    let result=Binding{schema:FORMAT.into(),owner_id:state["ownerId"].as_str().context("Archive owner unavailable")?.into(),
        device_id:state["deviceId"].as_str().context("Archive device unavailable")?.into(),purpose:purpose.into(),operation_id:operation.into(),
        generation:state["generation"].as_u64().context("Archive generation unavailable")?,source,output,payload,
        cleanup_policy_sha512:authority::sha512(policy)?,tool_policy_sha512:state["toolPolicySha512"].as_str().context("Tool policy unavailable")?.into(),
        engine_artifact_sha512:authority::context()?.artifact_sha512,tools:authority::tool_uses(state["toolPolicySha512"].as_str().context("Tool policy unavailable")?)?,
        backup_relationship:relationship.into()};
    result.validate()?;Ok(result)
}
pub(crate) fn header_digest(header:&Header)->Result<String>{authority::sha512(&serde_json::to_value(header)?)}
fn validate_header(header:&Header)->Result<[u8;4]>{
    header.binding.validate()?;
    if header.schema!=FORMAT||header.suite!=SUITE||header.chunk_bytes!=CHUNK_BYTES||header.key_id.is_empty()||header.key_id.len()>256
        ||authority::canonical(&header.wrapped_key)?.len()>32*1024{bail!("Protected archive header rejected");}
    let bytes=URL_SAFE_NO_PAD.decode(&header.nonce_prefix).map_err(|_|anyhow::anyhow!("Protected archive nonce rejected"))?;
    if bytes.len()!=4||URL_SAFE_NO_PAD.encode(&bytes)!=header.nonce_prefix{bail!("Protected archive nonce rejected");}
    Ok(bytes.try_into().map_err(|_|anyhow::anyhow!("Protected archive nonce rejected"))?)
}
fn read_header(input:&mut dyn Read)->Result<Header>{
    let mut magic=[0u8;8];input.read_exact(&mut magic).map_err(|_|anyhow::anyhow!("Protected archive is incomplete"))?;
    if &magic!=MAGIC{bail!("A protected archive is required; plaintext decoding is migration-only");}
    let mut length=[0u8;4];input.read_exact(&mut length)?;let n=u32::from_be_bytes(length) as usize;
    if n==0||n>MAX_HEADER{bail!("Protected archive header exceeds its bound");}
    let mut b=vec![0u8;n];input.read_exact(&mut b)?;
    let value:Value=serde_json::from_slice(&b).map_err(|_|anyhow::anyhow!("Protected archive header rejected"))?;
    if authority::canonical(&value)?!=b{bail!("Protected archive header is not canonical");}
    let header:Header=serde_json::from_value(value).map_err(|_|anyhow::anyhow!("Protected archive header rejected"))?;
    validate_header(&header)?;Ok(header)
}
fn key(mut value:Value)->Result<Zeroizing<Vec<u8>>>{
    let text=match value["dek"].take(){Value::String(text)=>Zeroizing::new(text),_=>bail!("Archive data key unavailable")};
    let mut decoded=Zeroizing::new(URL_SAFE_NO_PAD.decode(text.as_bytes()).map_err(|_|anyhow::anyhow!("Archive data key rejected"))?);
    if decoded.len()!=32||URL_SAFE_NO_PAD.encode(&decoded[..])!=*text{decoded.zeroize();bail!("Archive data key rejected");}
    Ok(decoded)
}
fn cipher(key:&[u8])->Result<aead::LessSafeKey>{Ok(aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM,key).map_err(|_|anyhow::anyhow!("Archive cipher unavailable"))?))}
fn nonce(prefix:[u8;4],index:u64)->aead::Nonce{let mut n=[0u8;12];n[..4].copy_from_slice(&prefix);n[4..].copy_from_slice(&index.to_be_bytes());aead::Nonce::assume_unique_for_key(n)}
fn aad(header:&[u8],index:u64,length:u32,final_chunk:bool)->Vec<u8>{
    let mut out=b"KI-METADATA-ARCHIVE-CHUNK\0v2\0".to_vec();out.extend_from_slice(header);out.extend_from_slice(&index.to_be_bytes());out.extend_from_slice(&length.to_be_bytes());out.push(u8::from(final_chunk));out
}
fn seal(input:&mut dyn Read,destination:&Path,context:Binding)->Result<Header>{
    context.validate()?;authority::check_current()?;
    if destination.exists(){let (actual,header)=open_to(destination,&context.purpose,&mut std::io::sink())?;
        let mut expected=context.clone();if header.binding.generation<=context.generation{expected.generation=header.binding.generation;}
        if header.binding!=expected||actual!=context.payload{bail!("Existing recovery output does not match this operation");}return Ok(header);}
    let mut answer=authority::request("archive-create",json!({"binding":context}))?;
    let key_id=answer["keyId"].as_str().context("Archive key identity unavailable")?.to_owned();
    if answer["generation"].as_u64()!=Some(context.generation){bail!("Archive generation changed");}
    let wrapped_key=answer["wrappedKey"].take();if !wrapped_key.is_object(){bail!("Archive key capsule unavailable");}
    let secret=key(answer)?;let cipher=cipher(&secret)?;
    let mut prefix=[0u8;4];SystemRandom::new().fill(&mut prefix).map_err(|_|anyhow::anyhow!("Archive nonce source unavailable"))?;
    let header=Header{schema:FORMAT.into(),suite:SUITE.into(),chunk_bytes:CHUNK_BYTES,nonce_prefix:URL_SAFE_NO_PAD.encode(prefix),binding:context,key_id,wrapped_key};
    validate_header(&header)?;let header_bytes=authority::canonical(&serde_json::to_value(&header)?)?;
    if header_bytes.len()>MAX_HEADER{bail!("Protected archive header exceeds its bound");}
    let header_hash=Sha512::digest(&header_bytes);let parent=destination.parent().context("Archive output parent is missing")?;
    let mut output=custody::prepare_temp(parent,".kiarc")?;
    output.write_all(MAGIC)?;output.write_all(&(header_bytes.len() as u32).to_be_bytes())?;output.write_all(&header_bytes)?;
    let mut index=0u64;let mut count=0u64;let mut a=Sha256::new();let mut b=Sha512::new();let mut c=blake3::Hasher::new();
    let mut buffer=Zeroizing::new(vec![0u8;CHUNK_BYTES]);
    loop{
        authority::check_current()?;let mut n=0usize;
        while n<CHUNK_BYTES{let amount=input.read(&mut buffer[n..])?;if amount==0{break;}n+=amount;}
        if n==0{break;}count=count.checked_add(n as u64).context("Archive size overflow")?;
        if count>header.binding.payload.bytes{bail!("Archive source changed");}
        a.update(&buffer[..n]);b.update(&buffer[..n]);c.update(&buffer[..n]);
        let tag=cipher.seal_in_place_separate_tag(nonce(prefix,index),aead::Aad::from(aad(&header_hash,index,n as u32,false)),&mut buffer[..n])
            .map_err(|_|anyhow::anyhow!("Archive encryption failed"))?;
        output.write_all(&(n as u32).to_be_bytes())?;output.write_all(&buffer[..n])?;output.write_all(tag.as_ref())?;
        buffer[..n].fill(0);index+=1;
    }
    let actual=Digests{bytes:count,sha256:format!("{:x}",a.finalize()),sha512:format!("{:x}",b.finalize()),blake3:c.finalize().to_hex().to_string()};
    if actual!=header.binding.payload{bail!("Archive source changed before encryption completed");}
    let tag=cipher.seal_in_place_separate_tag(nonce(prefix,index),aead::Aad::from(aad(&header_hash,index,0,true)),&mut [])
        .map_err(|_|anyhow::anyhow!("Archive final authentication failed"))?;
    output.write_all(&0u32.to_be_bytes())?;output.write_all(tag.as_ref())?;output.flush()?;output.as_file().sync_all()?;
    // Verify the exact durable encrypted bytes and plaintext digest before
    // publishing the backup or permitting an original-file replacement.
    output.as_file_mut().rewind()?;
    let checked=read_header(output.as_file_mut())?;
    if checked!=header{bail!("Archive header changed during write");}
    let verified=decrypt(output.as_file_mut(),&header,&secret,&mut std::io::sink())?;
    if verified!=header.binding.payload{bail!("Archive restoration round trip failed");}
    authority::check_current()?;let temp=output.into_temp_path();custody::publish(temp,destination)?;authority::check_current()?;Ok(header)
}
fn decrypt(input:&mut dyn Read,header:&Header,secret:&[u8],output:&mut dyn Write)->Result<Digests>{
    let prefix=validate_header(header)?;let cipher=cipher(secret)?;let header_hash=Sha512::digest(authority::canonical(&serde_json::to_value(header)?)?);
    let mut index=0u64;let mut count=0u64;let mut a=Sha256::new();let mut b=Sha512::new();let mut c=blake3::Hasher::new();
    loop{
        authority::check_current()?;let mut length=[0u8;4];input.read_exact(&mut length).map_err(|_|anyhow::anyhow!("Protected archive is incomplete"))?;
        let n=u32::from_be_bytes(length) as usize;if n>CHUNK_BYTES||count+n as u64>header.binding.payload.bytes{bail!("Protected archive chunk rejected");}
        let mut buffer=Zeroizing::new(vec![0u8;n+16]);input.read_exact(&mut buffer).map_err(|_|anyhow::anyhow!("Protected archive is incomplete"))?;
        let plain=cipher.open_in_place(nonce(prefix,index),aead::Aad::from(aad(&header_hash,index,n as u32,n==0)),&mut buffer)
            .map_err(|_|anyhow::anyhow!("Protected archive authentication failed"))?;
        if n==0{let mut extra=[0u8;1];if input.read(&mut extra)?!=0{bail!("Protected archive contains trailing data");}break;}
        a.update(&plain);b.update(&plain);c.update(&plain);output.write_all(plain)?;count+=n as u64;index+=1;
        if index>MAX_ARCHIVE_BYTES/CHUNK_BYTES as u64+1{bail!("Protected archive chunk count rejected");}
    }
    let actual=Digests{bytes:count,sha256:format!("{:x}",a.finalize()),sha512:format!("{:x}",b.finalize()),blake3:c.finalize().to_hex().to_string()};
    if actual!=header.binding.payload{bail!("Protected archive payload digest mismatch");}
    authority::check_current()?;Ok(actual)
}
pub(crate) fn seal_file(source:&Path,destination:&Path,context:Binding)->Result<Header>{
    let mut input=custody::FileLease::media(source,MAX_ARCHIVE_BYTES)?;let result=seal(input.reader()?,destination,context)?;input.check()?;Ok(result)
}
pub(crate) fn seal_bytes(bytes:&[u8],destination:&Path,context:Binding)->Result<Header>{
    if bytes.len()>MAX_RECORD||bytes_digest(bytes)!=context.payload{bail!("Protected record exceeds its bound or digest");}
    seal(&mut Cursor::new(bytes),destination,context)
}
pub(crate) fn peek(path:&Path)->Result<Header>{
    let mut file=custody::FileLease::open(path,true,MAX_ARCHIVE_BYTES+32*1024*1024)?;
    let h=read_header(file.reader()?)?;file.check()?;Ok(h)
}
pub(crate) fn open_to(path:&Path,purpose:&str,output:&mut dyn Write)->Result<(Digests,Header)>{
    authority::check_current()?;let mut input=custody::FileLease::open(path,true,MAX_ARCHIVE_BYTES+32*1024*1024)?;
    let header=read_header(input.reader()?)?;
    if header.binding.purpose!=purpose{bail!("Protected archive purpose mismatch");}
    let secret=key(authority::request("archive-open",json!({"header":header,"binding":header.binding}))?)?;
    let payload=decrypt(input.file_reader_at_current(),&header,&secret,output)?;
    input.check()?;authority::check_current()?;Ok((payload,header))
}
pub(crate) fn open_bytes(path:&Path,purpose:&str,maximum:usize)->Result<(Zeroizing<Vec<u8>>,Header)>{
    let h=peek(path)?;if h.binding.payload.bytes>maximum as u64{bail!("Protected record exceeds its bound");}
    let mut output=Zeroizing::new(Vec::with_capacity(h.binding.payload.bytes as usize));let (_,actual)=open_to(path,purpose,&mut *output)?;
    if h!=actual{bail!("Protected record changed");}Ok((output,actual))
}
pub(crate) fn history_bytes(record:&SaveResult,backup:Option<&Header>,legacy:Option<&[u8]>)->Result<Zeroizing<Vec<u8>>>{
    let payload=HistoryRecord{schema:"ki.metadata.history.v2".into(),record:record.clone(),backup_header_sha512:backup.map(header_digest).transpose()?,
        original_journal_base64:legacy.map(|b|STANDARD.encode(b))};
    let out=Zeroizing::new(serde_json::to_vec(&payload)?);if out.len()>MAX_RECORD{bail!("Protected history record exceeds its bound");}Ok(out)
}
pub(crate) fn read_history(path:&Path)->Result<(HistoryRecord,Header)>{
    let (bytes,header)=open_bytes(path,"history",MAX_RECORD)?;
    let value:HistoryRecord=serde_json::from_slice(&bytes).map_err(|_|anyhow::anyhow!("Protected history record rejected"))?;
    if value.schema!="ki.metadata.history.v2"{bail!("Protected history version rejected");}
    let legacy_record=if let Some(original)=&value.original_journal_base64{let raw=Zeroizing::new(STANDARD.decode(original).map_err(|_|anyhow::anyhow!("Preserved legacy record rejected"))?);header.binding.backup_relationship==format!("legacy-record:{:x}",Sha512::digest(&raw[..]))&&bytes_digest(&raw)==header.binding.source}else{false};
    if (!legacy_record&&value.record.before.etag!=header.binding.source.blake3)
        ||header.binding.output.as_ref().is_some_and(|v|v.blake3!=value.record.after.etag){bail!("Protected history media relationship mismatch");}
    Ok((value,header))
}
fn validate_operation(value:&str)->Result<()>{
    if value.is_empty()||value.len()>256||!value.bytes().all(|c|c.is_ascii_alphanumeric()||b"_-".contains(&c)){bail!("Recovery operation identity rejected");}Ok(())
}
fn control(action:&str,owner_input:Value)->Result<Value>{
    authority::check_current()?;let value=authority::request("archive-control",json!({"action":action,"ownerInput":owner_input}))?;
    authority::check_current()?;Ok(value)
}
fn string<'a>(p:&'a Value,key:&str)->Result<&'a str>{p[key].as_str().context("Recovery input is missing")}
fn fields(p:&Value,allowed:&[&str])->Result<()>{
    let o=p.as_object().context("Recovery input must be an object")?;
    if o.keys().any(|k|!allowed.contains(&k.as_str())){bail!("Unknown recovery option");}Ok(())
}
fn separate_key_path(path:&Path)->Result<()>{
    if !path.is_absolute()||path.starts_with(crate::transaction::data_dir())
        ||path.components().any(|c|c.as_os_str()==".ki-backups"||c.as_os_str()=="history"){bail!("Recovery keys must be kept separately from protected archives and history");}
    let _parents=custody::parent_leases(path,true)?;Ok(())
}
fn receipt(operation:&str,completed:u64,remaining:u64,value:&Value)->Result<Value>{
    let mut receipt=json!({"operationId":operation,"completed":completed,"remaining":remaining,"receiptSha512":authority::sha512(value)?});
    if let Some(state)=value["state"].as_str().filter(|s|s.len()<=128){receipt["state"]=json!(state);}
    if value["requiresOwnerSignature"]==true{receipt["requiresOwnerSignature"]=json!(true);}
    Ok(receipt)
}
pub(crate) fn dispatch(method:&str,p:Value)->Result<Value>{
    if method=="archive_status"{fields(&p,&[])?;return status();}
    if method!="archive_export"&&std::env::var("KI_READ_ONLY").as_deref()==Ok("1"){bail!("Inspect-only mode blocks recovery mutations");}
    let operation=string(&p,"operationId")?.to_owned();validate_operation(&operation)?;
    match method{
        "archive_enable"=>{
            fields(&p,&["custodyDirectory","recoveryFile","operationId"])?;
            if status()?["recoveryRequired"]==true{bail!("Recover existing custody before enabling protected recovery");}
            let dir=Path::new(string(&p,"custodyDirectory")?);let recovery=Path::new(string(&p,"recoveryFile")?);
            separate_key_path(&dir.join("key"))?;separate_key_path(recovery)?;
            let history=crate::transaction::data_dir().join("history");
            if history.exists(){custody::protect_owned_directory(&history)?;}else{custody::private_directory(&history)?;}
            let result=control("enable",p)?;
            if result["enabled"]!=true&&status()?["enabled"]!=true{bail!("Protected recovery enrollment was not completed");}
            let marker=crate::transaction::data_dir().join("protected-recovery.json");
            if !marker.exists(){custody::write_new(&marker,&authority::canonical(&json!({"schema":"ki.metadata.protected-recovery.v2","ownerId":authority::context()?.owner_id,"deviceId":authority::context()?.installation_id}))?)?;}
            receipt(&operation,1,status()?["legacyCount"].as_u64().unwrap_or(0),&result)
        }
        "archive_export_recovery"|"archive_import_recovery"=>{
            let exporting=method=="archive_export_recovery";fields(&p,&[if exporting{"output"}else{"input"},"operationId"])?;
            separate_key_path(Path::new(string(&p,if exporting{"output"}else{"input"})?))?;
            let result=control(if exporting{"export-recovery"}else{"import-recovery"},p)?;
            receipt(&operation,1,0,&result)
        }
        "archive_migrate"=>{
            fields(&p,&["migrationOnly","limit","operationId"])?;
            if p["migrationOnly"]!=true{bail!("Plaintext migration requires its explicit migration-only selector");}
            let limit=p["limit"].as_u64().filter(|n|*n>0&&*n<=64).context("Migration batch must contain1 to64 records")?;
            migrate(&operation,limit as usize)
        }
        "archive_export"=>{
            fields(&p,&["output","kind","operationId","content","format"])?;
            let output=Path::new(string(&p,"output")?);let kind=string(&p,"kind")?;let mut payload=Zeroizing::new(Vec::new());
            let (purpose,format)=match kind{
                "history"=>{if p.get("content").is_some()||p.get("format").is_some(){bail!("History export does not accept supplied record contents");}
                    *payload=serde_json::to_vec(&json!({"schema":"ki.metadata.history-record-export.v2","records":crate::transaction::history()?,"containsOriginalBackupBytes":false}))?;
                    ("snapshot","json")},
                "audit"=>{let format=string(&p,"format")?;if !matches!(format,"json"|"csv"){bail!("Audit export format rejected");}
                    payload.extend_from_slice(string(&p,"content")?.as_bytes());("audit",format)},
                _=>bail!("Protected export kind rejected"),
            };
            if payload.len()>MAX_RECORD{bail!("Protected export exceeds24 MiB");}
            let metadata=json!({"output":output,"kind":kind,"format":format,"operationId":operation,"payloadSha512":format!("{:x}",Sha512::digest(&payload[..]))});
            control("export-begin",metadata.clone())?;
            let d=bytes_digest(&payload);let context=binding(purpose,&operation,d.clone(),None,d,&json!({"kind":kind,"format":format}),"owner-export")?;
            let header=seal_bytes(&payload,output,context)?;
            control("export-finish",json!({"operationId":operation,"output":output,"headerSha512":header_digest(&header)?}))?;
            receipt(&operation,1,0,&serde_json::to_value(&header)?)
        }
        "archive_restore_export"=>{
            fields(&p,&["input","output","operationId"])?;let input=Path::new(string(&p,"input")?);let output=Path::new(string(&p,"output")?);
            if input==output||output.exists(){bail!("Protected export restoration requires a distinct new output");}
            let header=peek(input)?;if !matches!(header.binding.purpose.as_str(),"audit"|"snapshot"|"history")||header.binding.payload.bytes>MAX_RECORD as u64{bail!("Choose a bounded protected record export");}
            control("export-begin",json!({"operationId":operation,"input":input,"output":output,"kind":"restore-export","headerSha512":header_digest(&header)?}))?;
            let mut staging=custody::prepare_temp(output.parent().context("Restore output parent is missing")?,".restored")?;
            let (actual,opened)=open_to(input,&header.binding.purpose,&mut staging)?;
            if opened!=header{bail!("Protected export changed during restoration");}staging.flush()?;staging.as_file().sync_all()?;
            let temp=staging.into_temp_path();if digests(&temp)?!=actual{bail!("Restored export round trip failed");}
            authority::check_current()?;custody::publish(temp,output)?;
            control("export-finish",json!({"operationId":operation,"output":output,"payloadSha512":actual.sha512}))?;
            receipt(&operation,1,0,&json!({"header":header,"payload":actual}))
        }
        _=>bail!("Unknown protected recovery method"),
    }
}
fn legacy_paths()->Result<Vec<PathBuf>>{
    let dir=crate::transaction::data_dir().join("history");let mut paths=Vec::new();
    if dir.exists(){let mut count=0;for e in fs::read_dir(&dir)?{count+=1;if count>10000{bail!("History inventory exceeds its bound");}let p=e?.path();if p.extension().is_some_and(|x|x=="json"){paths.push(p);}}}
    paths.sort();Ok(paths)
}
fn migrate(operation:&str,limit:usize)->Result<Value>{
    if !enabled()?{bail!("Enable enrolled protected custody before migrating plaintext");}
    control("migrate-begin",json!({"operationId":operation,"migrationOnly":true,"limit":limit}))?;
    let mut completed=0u64;let mut total=0usize;
    for path in legacy_paths()?.into_iter().take(limit){
        authority::check_current()?;let mut old=custody::FileLease::media(&path,8*1024*1024)?;
        let raw=Zeroizing::new(old.read(8*1024*1024)?);total=total.checked_add(raw.len()).context("Migration size overflow")?;
        if total>64*1024*1024{break;}
        let mut record:SaveResult=serde_json::from_slice(&raw).map_err(|_|anyhow::anyhow!("Legacy history requires an intact record"))?;
        let legacy_hash=format!("{:x}",Sha512::digest(&raw[..]));let id=format!("{:x}",Sha512::digest(format!("KI-METADATA-MIGRATION\0{operation}\0{legacy_hash}").as_bytes()));
        let destination=path.with_extension("kiarc");
        if destination.exists(){
            let (ready,header)=read_history(&destination)?;
            if header.binding.operation_id!=id||ready.original_journal_base64.as_deref()!=Some(STANDARD.encode(&raw[..]).as_str()){
                bail!("An existing migrated record belongs to a different operation");
            }
            if let Some(raw_name)=&record.backup{
                let raw_path=PathBuf::from(raw_name);
                if raw_path.exists(){
                    let sealed=PathBuf::from(ready.record.backup.as_ref().context("Migrated backup relationship missing")?);
                    let (payload,backup)=open_to(&sealed,"original-backup",&mut std::io::sink())?;
                    if ready.backup_header_sha512.as_deref()!=Some(header_digest(&backup)?.as_str())||payload.blake3!=record.before.etag||digests(&raw_path)?!=payload{bail!("Migrated backup relationship mismatch");}
                    authority::check_current()?;fs::remove_file(&raw_path)?;custody::sync_parent(&raw_path)?;
                }
            }
            old.check()?;authority::check_current()?;drop(old);fs::remove_file(&path)?;custody::sync_parent(&path)?;completed+=1;continue;
        }
        let mut backup_header=None;let mut raw_backup=None;
        let source=if let Some(name)=record.backup.clone(){
            let original=PathBuf::from(name);let parent=original.parent().context("Legacy backup parent is missing")?;
            if parent.file_name().is_none_or(|s|s!=".ki-backups"){bail!("Legacy original backup relationship rejected");}
            if parent.exists(){custody::protect_owned_directory(parent)?;}
            let mut target=original.as_os_str().to_os_string();target.push(".kiarc");let target=PathBuf::from(target);
            if !target.exists()&&!original.exists(){record.warnings.push("The original backup is unavailable. Protected migration preserved the exact legacy journal; restoration remains unavailable.".into());bytes_digest(&raw)}else{
            let header=if target.exists(){let (_,h)=open_to(&target,"original-backup",&mut std::io::sink())?;h}else{
                let d=digests(&original)?;if d.blake3!=record.before.etag{bail!("Legacy original backup changed");}
                let bind=binding("original-backup",&id,d.clone(),None,d,&json!({"migration":"explicit-plaintext-v1","journalSha512":legacy_hash}),&format!("legacy:{legacy_hash}"))?;
                seal_file(&original,&target,bind)?
            };
            if header.binding.payload.blake3!=record.before.etag{bail!("Migrated backup belongs to a different source");}
            let source=header.binding.payload.clone();record.backup=Some(crate::transaction::path_text(&target));backup_header=Some(header);
            if original.exists(){raw_backup=Some((original,source.clone()));}source}
        }else{
            // A copy-only legacy record may outlive its source. Preserve the
            // exact old record as encrypted history without inventing a new
            // SHA-512 media identity for a missing historical file.
            let source_path=Path::new(&record.before.path);
            if source_path.exists(){let d=digests(source_path)?;if d.blake3==record.before.etag{d}else{bytes_digest(&raw)}}else{bytes_digest(&raw)}
        };
        let output=Path::new(&record.output);let output_digest=if output.exists(){let d=digests(output)?;if d.blake3==record.after.etag{Some(d)}else{None}}else{None};
        record.journal=Some(crate::transaction::path_text(&destination));let payload=history_bytes(&record,backup_header.as_ref(),Some(&raw))?;
        let relationship=backup_header.as_ref().map(header_digest).transpose()?.unwrap_or_else(||if source==bytes_digest(&raw){format!("legacy-record:{legacy_hash}")}else{format!("legacy:{legacy_hash}")});
        let bind=binding("history",&id,source,output_digest,bytes_digest(&payload),&json!({"migration":"explicit-plaintext-v1","journalSha512":legacy_hash}),&relationship)?;
        seal_bytes(&payload,&destination,bind)?;let (restored,_)=read_history(&destination)?;
        if serde_json::to_vec(&restored.record)?!=serde_json::to_vec(&record)?{bail!("Legacy history restoration failed");}
        old.check()?;
        if let Some((path,digest))=raw_backup{
            if digests(&path)?!=digest{bail!("Legacy backup changed before plaintext cleanup");}
            authority::check_current()?;fs::remove_file(&path)?;custody::sync_parent(&path)?;
        }
        old.check()?;authority::check_current()?;drop(old);fs::remove_file(&path)?;custody::sync_parent(&path)?;
        completed+=1;
    }
    let remaining=legacy_paths()?.len() as u64;let result=control("migrate-finish",json!({"operationId":operation,"completed":completed,"remaining":remaining}))?;
    receipt(operation,completed,remaining,&result)
}
