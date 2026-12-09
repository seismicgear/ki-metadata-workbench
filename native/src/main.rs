mod authority; mod archive; mod custody; mod process;
mod model; mod audio; mod images; mod image_privacy; mod xmp; mod tools; mod video; mod transaction; mod formats; mod extended; mod documents; mod evidence; mod scan;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json,Value};
use zeroize::{Zeroize,Zeroizing};
use std::{io::{self,BufRead,Write},path::Path};
#[derive(Deserialize)] #[serde(deny_unknown_fields)] struct Request{id:Value,method:String,#[serde(default)]params:Value}
fn string<'a>(v:&'a Value,k:&str)->Result<&'a str>{v[k].as_str().with_context(||format!("Missing string: {k}"))}
fn dispatch(method:&str,p:Value)->Result<Value>{
    if method=="authority_start"{return authority::start(p);}
    authority::check_current()?;authority::begin_request()?;
    let result=dispatch_current(method,p)?;authority::check_current()?;Ok(result)
}
fn dispatch_current(method:&str,p:Value)->Result<Value>{if matches!(method,"save"|"restore")&&std::env::var("KI_READ_ONLY").as_deref()==Ok("1"){bail!("KI_READ_ONLY=1 blocks native file edits and restoration");}match method{
    "archive_status"|"archive_enable"|"archive_export_recovery"|"archive_import_recovery"|"archive_migrate"|"archive_export"|"archive_restore_export"=>archive::dispatch(method,p),
    "doctor"=>Ok(json!({"version":env!("CARGO_PKG_VERSION"),"ffmpeg":tools::status("ffmpeg"),"ffprobe":tools::status("ffprobe"),"data_dir":transaction::data_dir(),"native_audio":true,"native_images":true,"native_documents":true,"exiftool":tools::status("exiftool"),"formats":{"audio":formats::AUDIO,"images":formats::IMAGES,"extended_images":formats::EXTENDED_IMAGES,"video":formats::VIDEO,"office":formats::OFFICE,"opendocument":formats::OPENDOCUMENT,"documents":["pdf"],"other":"inspection"}})),
    "inspect"=>Ok(serde_json::to_value(transaction::inspect(Path::new(string(&p,"path")?))?)?),
    "inventory"=>Ok(serde_json::to_value(transaction::inventory(Path::new(string(&p,"path")?))?)?),
    "save"=>Ok(serde_json::to_value(transaction::save(serde_json::from_value(p)?)?)?),
    "history"=>Ok(serde_json::to_value(transaction::history()?)?),
    "restore"=>Ok(serde_json::to_value(transaction::restore(Path::new(string(&p,"journal")?))?)?),
    "export_artwork"=>{let index=p["index"].as_u64().context("Missing artwork index")? as usize;transaction::export_artwork(Path::new(string(&p,"path")?),index,Path::new(string(&p,"output")?))?;Ok(json!(true))},
    _=>bail!("Unknown method: {method}")}}
struct BoundedResponse{bytes:Zeroizing<Vec<u8>>}
impl Write for BoundedResponse{fn write(&mut self,bytes:&[u8])->io::Result<usize>{if self.bytes.len()+bytes.len()>32*1024*1024{return Err(io::Error::new(io::ErrorKind::InvalidData,"Native response exceeds32 MiB"));}self.bytes.extend_from_slice(bytes);Ok(bytes.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}
fn serve()->Result<()> {
    let mut input=io::stdin().lock();let mut output=io::stdout().lock();let mut buffer=Zeroizing::new(Vec::new());
    loop {buffer.zeroize();let mut oversized=false;
        loop {let available=input.fill_buf()?;if available.is_empty(){break}let take=available.iter().position(|b|*b==b'\n').map(|n|n+1).unwrap_or(available.len());
            if buffer.len()+take<=32*1024*1024{buffer.extend_from_slice(&available[..take]);}else{oversized=true}
            let done=available[take-1]==b'\n';input.consume(take);if done{break}}
        if buffer.is_empty()&&!oversized{break}
        let response=if oversized{json!({"id":null,"error":"Request exceeds32 MiB"})}else{match serde_json::from_slice::<Request>(&buffer){
            Ok(r) if r.method!="archive_export"&&buffer.len()>16*1024*1024=>json!({"id":r.id,"error":"Request exceeds16 MiB"}),
            Ok(r) if r.method=="authority_start"&&(r.id!=json!(0)||authority::initialized())=>json!({"id":r.id,"error":"Protected startup requires the initial reserved request"}),
            Ok(r)=>match std::panic::catch_unwind(std::panic::AssertUnwindSafe(||dispatch(&r.method,r.params))){Ok(Ok(result))=>json!({"id":r.id,"result":result}),Ok(Err(e))=>json!({"id":r.id,"error":format!("{e:#}")}),Err(_)=>json!({"id":r.id,"error":"Native parser failed. No successful commit is being reported; inspect the file and history before retrying."})},
            Err(e)=>json!({"id":null,"error":format!("Invalid request: {e}")})}};
        buffer.zeroize();let mut serialized=BoundedResponse{bytes:Zeroizing::new(Vec::new())};
        if serde_json::to_writer(&mut serialized,&response).is_err(){serialized.bytes.zeroize();serde_json::to_writer(&mut serialized,&json!({"id":response["id"],"error":"Native response exceeds32 MiB; retained recovery material is preserved"}))?;}
        output.write_all(&serialized.bytes)?;writeln!(&mut output)?;output.flush()?;
    }Ok(())
}
fn run()->Result<()> {if process::guardian_dispatch()?{return Ok(());}let args:Vec<String>=std::env::args().collect();if custody::command(&args[1..])?{return Ok(());}match args.get(1).map(String::as_str){
    Some("--version")|Some("version")=>{println!("ki-meta {}",env!("CARGO_PKG_VERSION"));Ok(())},
    Some("--help")|Some("help")=>{println!("KI Metadata Workbench {}\n\nki-meta inspect <file>\nki-meta inventory <file>\nki-meta scan [--recursive] [--full] [--include-paths] [--] <file-or-folder> ...\nki-meta request <request.json>\nki-meta doctor\nki-meta serve\n\ninventory returns read-only fingerprints even when metadata parsing fails. inspect preserves strict parser errors.\n\nscan writes one JSON record per file to stdout and diagnostics to stderr. It does not change source files. Default scan rows omit paths and metadata values; --full includes the complete inspection, including paths and values. Folders skip links and hidden directories. Maximum 1,000 files / 10,000 directory entries.\n",env!("CARGO_PKG_VERSION"));Ok(())},
    Some("scan")=>{authority::check_current()?;scan::run(&args[2..])},
    Some("inventory")=>{let path=args.get(2).context("Usage: ki-meta inventory <file>")?;println!("{}",serde_json::to_string_pretty(&dispatch("inventory",json!({"path":path}))?)?);Ok(())},
    None|Some("serve")=>serve(),Some("doctor")=>{println!("{}",serde_json::to_string_pretty(&dispatch("doctor",Value::Null)?)?);Ok(())},
    Some("inspect")=>{let path=args.get(2).context("Usage: ki-meta inspect <file>")?;println!("{}",serde_json::to_string_pretty(&dispatch("inspect",json!({"path":path}))?)?);Ok(())},
    Some("request")=>{let path=args.get(2).context("Usage: ki-meta request <request.json>")?;let req:Request=serde_json::from_slice(&std::fs::read(path)?)?;println!("{}",serde_json::to_string_pretty(&dispatch(&req.method,req.params)?)?);Ok(())},
    _=>bail!("Usage: ki-meta [serve | doctor | inspect <file> | scan [options] <paths...> | request <request.json> | --help]")}}
fn main(){if let Err(e)=run(){eprintln!("{e:#}");std::process::exit(1)}}
