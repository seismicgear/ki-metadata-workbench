use crate::{audio, images, model::*, tools, video, formats, extended, documents,archive,authority,custody};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::{collections::BTreeMap, fs::{self,File}, io::{Read,Write}, path::{Path,PathBuf}, time::{SystemTime,UNIX_EPOCH}};


pub(crate) fn path_text(path: &Path) -> String {
    let value = path.to_string_lossy();
    #[cfg(windows)] {
        if let Some(rest) = value.strip_prefix(r"\\?\UNC\") { return format!(r"\\{}", rest); }
        if let Some(rest) = value.strip_prefix(r"\\?\") { return rest.to_owned(); }
    }
    value.into_owned()
}

pub fn data_dir()->PathBuf { std::env::var_os("KI_DATA_DIR").map(PathBuf::from).unwrap_or_else(||std::env::temp_dir().join("ki-metadata-workbench")) }
pub fn hash(path:&Path)->Result<String> { let mut f=File::open(path)?;let mut h=blake3::Hasher::new();let mut b=[0;65536];loop{let n=f.read(&mut b)?;if n==0{break}h.update(&b[..n]);}Ok(h.finalize().to_hex().to_string()) }
fn extension(path:&Path)->String {path.extension().and_then(|s|s.to_str()).unwrap_or("").to_ascii_lowercase()}
fn regular(path:&Path)->Result<PathBuf> {let m=fs::symlink_metadata(path)?;if !m.is_file()||m.file_type().is_symlink(){bail!("Choose a regular file, not a symlink or directory")}Ok(fs::canonicalize(path)?)}
pub fn inspect(path:&Path)->Result<Inspection> {
    inspect_mode(path,false)
}
pub fn inventory(path:&Path)->Result<Inspection> {
    inspect_mode(path,true)
}
fn inspect_mode(path:&Path,tolerant:bool)->Result<Inspection> {
    let path=regular(path)?;let ext=extension(&path);let m=fs::metadata(&path)?;
    let kind=formats::kind(&ext);
    let evidence=crate::evidence::fingerprint(&path)?;
    let mut d=Inspection{path:path_text(&path),name:path.file_name().context("Missing filename")?.to_string_lossy().into_owned(),kind:kind.into(),format:if ext.is_empty(){"UNKNOWN".into()}else{ext.to_uppercase()},size:m.len(),etag:evidence["blake3"].as_str().context("Missing fingerprint")?.into(),fields:BTreeMap::new(),raw:vec![],artwork:vec![],properties:json!({}),warnings:vec![],capabilities:Capabilities::default()};
    let inspection=(||->Result<()> {match kind {
        "audio"=>audio::inspect(&path,&mut d)?,
        "image" if formats::IMAGES.contains(&ext.as_str())=>images::inspect(&path,&mut d)?,
        "image"=>extended::inspect(&path,&mut d,true)?,
        "video"=>video::inspect(&path,&mut d)?,
        "document"=>{let result=if ext=="pdf"{documents::inspect_pdf(&path,&mut d)}else{documents::inspect_package(&path,&mut d,formats::OPENDOCUMENT.contains(&ext.as_str()))};
            if let Err(e)=result {d.capabilities=Capabilities::default();d.capabilities.writer="Document inspection only".into();d.warnings.push(format!("Document properties could not be opened: {e}. Editing is unavailable."));}},
        _=>extended::inspect(&path,&mut d,false)?,
    };Ok(())})();
    if let Err(e)=inspection {if !tolerant{return Err(e);}d.capabilities=Capabilities::default();d.capabilities.writer="File inspection only".into();d.warnings.push(format!("Metadata parser stopped: {e}. File fingerprints remain available; editing is disabled."));}
    if evidence["extension_status"]=="mismatch" {d.capabilities=Capabilities::default();d.capabilities.writer="Signature mismatch — inspection only".into();d.properties["inspection_only"]=json!(true);d.warnings.push(format!("The .{} extension does not match the leading-byte signature ({}). Editing is disabled. The signature alone does not validate the file.",ext,evidence["detected_type"].as_str().unwrap_or("unknown")));}
    d.properties["evidence"]=evidence;
    if d.kind=="other" {d.properties["inspection_only"]=json!(true);d.raw.insert(0,RawField{namespace:"File".into(),key:"BLAKE3".into(),value:d.etag.clone(),writable:false});}
    if hash(&path)?!=d.etag{bail!("The file changed while it was being inspected. Reload it.")}
    Ok(d)
}
fn validate(p:&Patch)->Result<()> {
    if p.fields.len()>80||p.raw.len()>500{bail!("Patch exceeds the field limit")}
    for (key,val) in p.fields.iter().map(|(k,v)|(k,v)).chain(p.raw.iter().map(|v|(&v.key,&v.value))){
        if key.len()>256||key.contains('\0'){bail!("Invalid metadata key")}
        if let Some(v)=val {if v.len()>1024*1024||v.contains('\0'){bail!("Metadata values must be NUL-free and at most 1 MiB")}}
    }
    Ok(())
}
fn verification(before:&Path,after:&Path,doc:&Inspection,out:&Inspection,policy:&Policy,allow:bool)->Result<Verification>{
    let kind=doc.kind.as_str();let adapter=doc.properties["adapter"].as_str().unwrap_or("");
    let strict=kind=="image"&&*policy==Policy::StripMetadata;
    let (method,detail,hashes):(&str,&str,Result<(String,String)>)=match adapter {
        "pdf"=>("BLAKE3: reachable PDF document objects excluding properties", "PDF page, resource and other reachable document objects matched after excluding Info/XMP and storage bookkeeping. The file was rewritten without incremental metadata history.", documents::pdf_hash(before).and_then(|b|documents::pdf_hash(after).map(|a|(b,a)))),
        "ooxml"|"opendocument"=>{let odf=adapter=="opendocument";("BLAKE3: every non-metadata document package member", "Every non-metadata package member has the same name, length and uncompressed bytes. Document properties were rewritten; document content was preserved.", documents::package_hash(before,odf).and_then(|b|documents::package_hash(after,odf).map(|a|(b,a))))},
        "exiftool"=>{
            let b=doc.properties["content_fingerprint"].as_str();let a=out.properties["content_fingerprint"].as_str();
            if b.is_none()&&a.is_none(){return Ok(Verification{status:"metadata_only".into(),method:"Requested metadata readback".into(),before:None,after:None,detail:"Requested fields were reread successfully. This format has no qualified image-payload fingerprint, so the output is a copy and original replacement is disabled.".into()});}
            ("SHA-256 image payload + BLAKE3 rendering-tag inventory", "ExifTool's main image-data hash and inspected rendering tags matched. Embedded previews, thumbnails and every private container structure are outside this check.", b.zip(a).map(|(b,a)|(b.to_owned(),a.to_owned())).context("Image payload fingerprint disappeared during save"))
        },
        _ if strict=>("BLAKE3: complete image/animation container with the strict metadata removal rules applied", "Encoded image/animation data and retained rendering structures matched, without recompression. A complete output scan found no removable metadata blocks or trailing bytes. EXIF orientation and ICC profiles are excluded and removed.", images::privacy_payload_hash(before).and_then(|b|images::privacy_payload_hash(after).map(|a|(b,a)))),
        _ if kind=="image"=>("BLAKE3: image container excluding known descriptive blocks, plus orientation", "Protected image bytes and orientation matched; this is not a semantic audit of every metadata block.", images::payload_hash(before).and_then(|b|images::payload_hash(after).map(|a|(b,a)))),
        _=>("SHA-256: demuxed A/V packet payloads", "A/V compressed packet bytes matched. Timing, headers, other stream types and perceptual equivalence are outside this check.", tools::stream_hashes(before).and_then(|b|tools::stream_hashes(after).map(|a|(b,a))))
    };
    match hashes {
        Ok((b,a))=>{if a!=b {bail!("Media verification failed: protected content changed. No output was committed.")}
            Ok(Verification{status:"matched".into(),method:method.into(),before:Some(b),after:Some(a),detail:detail.into()})},
        Err(e)=>{if !allow||strict||!matches!(kind,"audio"|"video"){bail!("Verification unavailable: {e}. No output was committed.")}
            Ok(Verification{status:"unverified".into(),method:method.into(),before:None,after:None,detail:e.to_string()})}
    }
}
fn stamp()->String {format!("{}",SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos())}
struct PendingJournal{path:tempfile::TempPath,destination:PathBuf}
impl PendingJournal{
    fn publish(self,result:&mut SaveResult)->Result<()>{
        let retained=self.path.keep().map_err(|_|anyhow::anyhow!("Interrupted recovery record could not be retained"))?;
        let pending=path_text(&retained);result.journal=Some(pending.clone());
        authority::check_current()?;
        match tempfile::TempPath::from_path(retained).persist_noclobber(&self.destination){
            Ok(())=>{custody::sync_parent(&self.destination)?;result.journal=Some(path_text(&self.destination));Ok(())}
            Err(e)=>{let _retained=e.path.keep().map_err(|_|anyhow::anyhow!("Interrupted recovery record could not be retained"))?;
                result.journal=Some(pending);bail!("Media was committed; its recovery record remains at the retained pending history path");}
        }
    }
}
fn prepare_journal(result:&mut SaveResult,operation:&str,policy:&serde_json::Value,source:archive::Digests,output:archive::Digests,backup:Option<&archive::Header>,protected:bool)->Result<PendingJournal>{
    let dir=data_dir().join("history");
    if dir.exists(){custody::protect_owned_directory(&dir)?;}else{custody::private_directory(&dir)?;}
    let suffix=if protected{"kiarc"}else{"json"};
    let destination=dir.join(format!("{}-{}.{}",stamp(),operation,suffix));result.journal=Some(path_text(&destination));
    if destination.exists(){bail!("Recovery journal output already exists");}
    let mut persisted=result.clone();
    for art in persisted.before.artwork.iter_mut().chain(persisted.after.artwork.iter_mut()){art.data_url=None;}
    if persisted.after.properties["privacy_verified"]==json!(true)||persisted.after.properties["cleanup_applied"]==json!(true){
        persisted.before.fields.clear();persisted.before.raw.clear();persisted.before.warnings.clear();persisted.before.properties=json!({});persisted.before.artwork.clear();
    }
    let pending=dir.join(format!(".pending-{}.{}",operation,suffix));
    if pending.exists(){bail!("This operation already has a pending recovery record");}
    if protected{
        let payload=archive::history_bytes(&persisted,backup,None)?;
        let relationship=backup.map(archive::header_digest).transpose()?.unwrap_or_else(||format!("copy:{}",output.sha512));
        let binding=archive::binding("history",operation,source,Some(output),archive::bytes_digest(&payload),policy,&relationship)?;
        archive::seal_bytes(&payload,&pending,binding)?;
    }else{
        let bytes=zeroize::Zeroizing::new(serde_json::to_vec_pretty(&persisted)?);custody::write_new(&pending,&bytes)?;
    }
    Ok(PendingJournal{path:tempfile::TempPath::from_path(pending),destination})
}
fn original_backup(source:&Path,name:&str,operation:&str,source_digest:&archive::Digests,output_digest:Option<archive::Digests>,policy:&serde_json::Value,protected:bool)->Result<(String,Option<archive::Header>)>{
    let dir=source.parent().context("Missing source folder")?.join(".ki-backups");
    if dir.exists(){custody::protect_owned_directory(&dir)?;}else{custody::private_directory(&dir)?;}
    let path=dir.join(format!("{}-{}{}",stamp(),name,if protected{".kiarc"}else{""}));
    let header=if protected{
        let binding=archive::binding("original-backup",operation,source_digest.clone(),output_digest,source_digest.clone(),policy,operation)?;
        Some(archive::seal_file(source,&path,binding)?)
    }else{
        let mut original=custody::FileLease::media(source,archive::MAX_ARCHIVE_BYTES)?;
        let mut file=custody::private_file(&path)?;std::io::copy(original.reader()?,&mut file)?;file.sync_all()?;drop(file);original.check()?;
        if archive::digests(&path)?!=*source_digest{bail!("Backup verification failed; original remains unchanged");}None
    };
    custody::sync_parent(&path)?;authority::check_current()?;Ok((path_text(&path),header))
}

pub fn save(request:SaveRequest)->Result<SaveResult> {
    authority::check_current()?;
    if std::env::var("KI_READ_ONLY").as_deref()==Ok("1"){bail!("Inspect-only mode blocks original edits");}
    validate(&request.patch)?;
    if request.replace_original&&request.allow_unverified{bail!("Unverified writes are copy-only. Disable replacement or enable verification.")}
    let source=regular(Path::new(&request.path))?;let before=inspect(&source)?;
    if request.replace_original && before.properties["copy_only"]==json!(true){bail!("This format supports copies only because no content fingerprint is available");}
    if before.etag!=request.expected_etag{bail!("The source changed since it was loaded. Reload before saving; your original was not modified.")}
    let policy=match request.patch.policy{Policy::Keep=>"keep",Policy::ClearDescriptive=>"clear_descriptive",Policy::Privacy=>"privacy",Policy::StripMetadata=>"strip_metadata"};
    if !before.capabilities.policies.iter().any(|p|p==policy){bail!("This cleanup policy is not supported for {}",before.format)}
    if request.patch.policy==Policy::StripMetadata&&(!request.patch.fields.is_empty()||!request.patch.raw.is_empty()||!matches!(request.patch.artwork,ArtworkEdit::Keep)) {
        bail!("Strip image metadata cannot be combined with field, raw-tag or artwork edits")
    }
    if before.kind=="video"&&!request.accept_remux{bail!("Acknowledge the video-remux warning before saving.")}
    for field in request.patch.fields.keys(){if !before.capabilities.fields.contains(field){bail!("Field {field} is not supported by this writer")}}
    let out=if request.replace_original{source.clone()}else{PathBuf::from(request.output.as_ref().context("A destination is required for Save Copy")?)};
    let parent=fs::canonicalize(out.parent().context("Missing destination folder")?)?;
    let destination=parent.join(out.file_name().context("Missing destination filename")?);
    if extension(&source)!=extension(&destination){bail!("Keep the original file extension. This editor does not transcode formats.")}
    if !request.replace_original&&(destination.exists()||destination==source){bail!("Save Copy never overwrites an existing file. Choose a new filename.")}
    let suffix=format!(".{}",extension(&source));
    let temp=tempfile::Builder::new().prefix(".ki-staging-").suffix(&suffix).tempfile_in(&parent)?;
    let staging=temp.into_temp_path();
    { let mut input=File::open(&source)?;let mut output=File::options().write(true).truncate(true).open(&staging)?;std::io::copy(&mut input,&mut output)?;output.sync_all()?; }
    let adapter=before.properties["adapter"].as_str().unwrap_or("");
    let mut warnings=match adapter {
        "pdf"=>documents::write_pdf(&staging,&request.patch)?,
        "ooxml"|"opendocument"=>documents::write_package(&staging,&request.patch,adapter=="opendocument")?,
        "exiftool"=>extended::write(&staging,&request.patch)?,
        _=>match before.kind.as_str(){"audio"=>audio::write(&staging,&request.patch)?,"image"=>images::write(&staging,&request.patch)?,"video"=>video::write(&source,&staging,&request.patch)?,_=>bail!("This file is inspection-only")},
    };
    File::options().write(true).open(&staging)?.sync_all()?;
    let mut after=inspect(&staging)?;
    if request.patch.policy==Policy::StripMetadata {
        images::verify_privacy(&staging)?;
        after.properties["privacy_verified"]=json!(true);
    }
    if after.capabilities.policies.is_empty() {bail!("The edited file could not be reinspected. No output committed.");}
    if request.patch.policy!=Policy::Keep {after.properties["cleanup_applied"]=json!(true);}
    if request.patch.policy!=Policy::Keep && matches!(adapter,"pdf"|"ooxml"|"opendocument") {
        let added=request.patch.fields.values().filter(|v|v.as_deref().map(|s|!s.is_empty()).unwrap_or(false)).count();
        if after.raw.len()>added || after.fields.keys().any(|k|!request.patch.fields.contains_key(k)) || after.properties["metadata_streams"].as_u64().unwrap_or(0)>0 {bail!("Document-property cleanup failed readback. No output committed.");}
        after.properties["document_properties_cleared"]=json!(true);
    }
    if request.patch.policy==Policy::Privacy && adapter=="exiftool" && after.raw.iter().any(|r| matches!(r.namespace.as_str(),"GPS"|"JUMBF"|"IPTC")) {bail!("Known private metadata remains after cleanup. No output committed.");}
    // Read-back is required. Do not silently report success when a format discards a field.
    for (field,value) in &request.patch.fields {
        let normalized=value.as_ref().map(|v|if field=="keywords" && (before.kind=="image") {v.split(';').map(str::trim).filter(|s|!s.is_empty()).collect::<Vec<_>>().join("; ")}else if field=="date"&&adapter=="exiftool"{extended::date_text(v)}else{v.clone()});
        let expected=normalized.as_deref().filter(|s|!s.is_empty());let actual=after.fields.get(field).map(String::as_str).filter(|s|!s.is_empty());
        if expected!=actual{bail!("Read-back check failed for {field}: requested {:?}, found {:?}. No output committed.",expected,actual)}
    }
    for edit in &request.patch.raw {
        let actual=after.raw.iter().find(|r|r.namespace==edit.namespace&&r.key==edit.key).map(|r|r.value.as_str());
        if actual.filter(|s|!s.is_empty())!=edit.value.as_deref().filter(|s|!s.is_empty()) {bail!("Raw-field read-back failed for {} / {}",edit.namespace,edit.key)}
    }
    match &request.patch.artwork {ArtworkEdit::Remove=>if !after.artwork.is_empty(){bail!("Artwork removal failed read-back")},ArtworkEdit::Replace{..}=>if after.artwork.len()!=1{bail!("Artwork replacement failed read-back")},_=>{}}
    let check=verification(&source,&staging,&before,&after,&request.patch.policy,request.allow_unverified)?;
    if hash(&source)?!=before.etag{bail!("The source changed during processing. Nothing was replaced.")}
    let source_digest=archive::digests(&source)?;let output_digest=archive::digests(&staging)?;
    if source_digest.blake3!=before.etag||output_digest.blake3!=after.etag{bail!("Media identity changed before backup");}
    let operation=authority::operation_id()?;let protected=archive::enabled()?;let policy_value=serde_json::to_value(&request.patch)?;
    let (backup,backup_header)=if request.replace_original{
        let (path,header)=original_backup(&source,&before.name,&operation,&source_digest,Some(output_digest.clone()),&policy_value,protected)?;
        (Some(path),header)
    }else{(None,None)};
    if hash(&source)?!=before.etag{bail!("Source changed immediately before commit; nothing replaced");}
    fs::set_permissions(&staging,fs::metadata(&source)?.permissions())?;
    after.path=path_text(&destination);after.name=destination.file_name().unwrap_or_default().to_string_lossy().into_owned();
    for r in &mut after.raw{if r.namespace=="System"{if r.key=="FileName"{r.value=after.name.clone();}else if r.key=="Directory"{r.value=path_text(&parent);}}}
    warnings.extend(after.warnings.clone());
    let mut result=SaveResult{saved_at_ms:Some(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64),output:after.path.clone(),backup,journal:None,verification:check,before,after,warnings};
    // The complete recovery material is durable and verified before replacing
    // the original. Failed custody or encryption leaves the original intact.
    let journal=prepare_journal(&mut result,&operation,&policy_value,source_digest,output_digest,backup_header.as_ref(),protected)?;
    authority::check_current()?;
    if hash(&source)?!=result.before.etag{bail!("Source changed at the final commit boundary");}
    if request.replace_original{staging.persist(&destination)?;}else{staging.persist_noclobber(&destination)?;}
    custody::sync_parent(&destination)?;
    if let Err(e)=journal.publish(&mut result){result.warnings.push(e.to_string());}
    authority::check_current()?;Ok(result)
}

pub fn history()->Result<Vec<SaveResult>>{
    authority::check_current()?;let protected=archive::enabled()?;let dir=data_dir().join("history");if !dir.exists(){return Ok(vec![]);}
    let mut paths=Vec::new();let mut count=0usize;
    for entry in fs::read_dir(&dir)?{count+=1;if count>10000{bail!("History inventory exceeds its bound");}let p=entry?.path();if extension(&p)==if protected{"kiarc"}else{"json"}{paths.push(p);}}
    paths.sort();paths.reverse();let mut rows=Vec::new();let mut total=0usize;
    for p in paths.into_iter().take(50){
        let mut row=if protected{
            let (record,header)=archive::read_history(&p)?;total=total.checked_add(header.binding.payload.bytes as usize).context("History size overflow")?;record.record
        }else{
            let mut input=custody::FileLease::media(&p,8*1024*1024)?;let bytes=zeroize::Zeroizing::new(input.read(8*1024*1024)?);
            total=total.checked_add(bytes.len()).context("History size overflow")?;
            serde_json::from_slice::<SaveResult>(&bytes).context("History record is invalid")?
        };
        if total>32*1024*1024{break;}
        row.journal=Some(path_text(&p));
        if p.file_name().is_some_and(|s|s.to_string_lossy().starts_with(".pending-")){
            row.warnings.push("This recovery record belongs to an interrupted publication. Restore checks the exact current output identity before changing any file.".into());
        }
        rows.push(row);
    }
    authority::check_current()?;Ok(rows)
}
pub fn restore(journal_path:&Path)->Result<Inspection>{
    authority::check_current()?;
    if std::env::var("KI_READ_ONLY").as_deref()==Ok("1"){bail!("Inspect-only mode blocks restoration");}
    let path=regular(journal_path)?;let root=fs::canonicalize(data_dir().join("history"))?;
    if path.parent()!=Some(root.as_path()){bail!("Restore requires a journal from this application's history");}
    let protected=archive::enabled()?;
    let (record,original_header_digest)=if protected{
        let (stored,_)=archive::read_history(&path)?;(stored.record,stored.backup_header_sha512)
    }else{
        if extension(&path)!="json"{bail!("Protected history requires its enrolled recovery custody");}
        let mut input=custody::FileLease::media(&path,8*1024*1024)?;let bytes=zeroize::Zeroizing::new(input.read(8*1024*1024)?);
        (serde_json::from_slice::<SaveResult>(&bytes)?,None)
    };
    let backup=regular(Path::new(record.backup.as_ref().context("This save did not replace an original; there is no original backup to restore")?))?;
    let target=regular(Path::new(&record.output))?;
    if hash(&target)?!=record.after.etag{bail!("The current file has newer changes; restore is blocked to protect them");}
    let current=inspect(&target)?;let current_digest=archive::digests(&target)?;let operation=authority::operation_id()?;
    let parent=target.parent().context("Missing restore parent")?;
    let mut restored=custody::prepare_temp(parent,&format!(".{}",extension(&target)))?;
    let restored_digest=if protected{
        let (payload,header)=archive::open_to(&backup,"original-backup",&mut restored)?;
        if original_header_digest.as_deref()!=Some(archive::header_digest(&header)?.as_str())||payload.blake3!=record.before.etag{bail!("Backup does not belong to this saved original");}
        payload
    }else{
        if hash(&backup)?!=record.before.etag{bail!("Backup has changed; restoration blocked");}
        let mut input=custody::FileLease::media(&backup,archive::MAX_ARCHIVE_BYTES)?;std::io::copy(input.reader()?,&mut restored)?;input.check()?;archive::digests(&backup)?
    };
    restored.flush()?;restored.as_file().sync_all()?;let temp=restored.into_temp_path();
    if archive::digests(&temp)?!=restored_digest||restored_digest.blake3!=record.before.etag{bail!("Restored complete original failed its digest check");}
    let mut after=inspect(&temp)?;
    if after.etag!=record.before.etag{bail!("Restored complete original failed readback");}
    after.path=path_text(&target);after.name=current.name.clone();
    let policy=json!({"action":"restore-complete-original","journalSha512":archive::digests(&path)?.sha512,"sourceBlake3":current.etag,"restoredBlake3":restored_digest.blake3});
    let (recovery,recovery_header)=original_backup(&target,&format!("before-restore-{}",current.name),&operation,&current_digest,Some(restored_digest.clone()),&policy,protected)?;
    let mut result=SaveResult{saved_at_ms:Some(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64),output:after.path.clone(),backup:Some(recovery),journal:None,
        verification:Verification{status:"matched".into(),method:"BLAKE3, SHA-256 and SHA-512: complete restored original".into(),before:Some(record.before.etag.clone()),after:Some(after.etag.clone()),detail:"The complete backup was restored. Protected archives require every chunk, the final authentication tag and the bound full-file digests.".into()},
        before:current,after:after.clone(),warnings:vec![]};
    let pending=prepare_journal(&mut result,&operation,&policy,current_digest,restored_digest,recovery_header.as_ref(),protected)?;
    if hash(&target)?!=result.before.etag{bail!("Current file changed while restoring");}
    fs::set_permissions(&temp,fs::metadata(&target)?.permissions())?;authority::check_current()?;
    temp.persist(&target)?;custody::sync_parent(&target)?;
    if let Err(e)=pending.publish(&mut result){after.warnings.push(e.to_string());}
    authority::check_current()?;Ok(after)
}

pub fn export_artwork(path:&Path,index:usize,output:&Path)->Result<()> {
    authority::check_current()?;
    let bytes=audio::artwork_bytes(path,index)?;let mut f=File::options().create_new(true).write(true).open(output)?;f.write_all(&bytes)?;f.sync_all()?;authority::check_current()?;Ok(())
}
#[cfg(test)] mod tests {use super::*;
    #[test] fn rejects_nul(){let mut p=Patch::default();p.fields.insert("title".into(),Some("a\0b".into()));assert!(validate(&p).is_err());}
    #[test] fn hash_detects_byte_changes(){let d=tempfile::tempdir().unwrap();let p=d.path().join("f");fs::write(&p,b"a").unwrap();let a=hash(&p).unwrap();fs::write(&p,b"b").unwrap();assert_ne!(a,hash(&p).unwrap());}
    #[test] fn unknown_files_are_inspect_only(){let d=tempfile::tempdir().unwrap();let p=d.path().join("f.exe");fs::write(&p,b"a").unwrap();assert!(inspect(&p).unwrap().capabilities.policies.is_empty());}
}
