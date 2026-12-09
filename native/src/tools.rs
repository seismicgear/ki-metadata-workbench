use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::{io::{Read, Write}, path::Path, process::{Command, Stdio}, thread, time::Duration};
use crate::{authority,custody,process::ProcessTree};
use zeroize::{Zeroize,Zeroizing};

pub fn executable(name: &str) -> String {
    let var = match name { "ffmpeg" => "KI_FFMPEG", "ffprobe" => "KI_FFPROBE", "exiftool" => "KI_EXIFTOOL", _ => "KI_UNKNOWN_TOOL" };
    std::env::var(var).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| {
        // The standalone CLI resolves the same bundled engines as the desktop app.
        let filename=format!("{name}{}",if cfg!(windows){".exe"}else{""});
        if let Some(dir)=std::env::current_exe().ok().and_then(|p|p.parent().map(Path::to_path_buf)) {
            let candidate=if name=="exiftool"{dir.join("exiftool").join(&filename)}else{dir.join(&filename)};
            if candidate.is_file(){return candidate.to_string_lossy().into_owned();}
        }
        name.to_string()
    })
}
fn read_bounded(mut reader: impl Read, maximum: u64) -> (Vec<u8>, bool) {
    let mut bytes = Vec::new(); let mut buf = [0u8; 8192]; let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = maximum.saturating_sub(bytes.len() as u64) as usize;
                bytes.extend_from_slice(&buf[..n.min(remaining)]);
                if n > remaining { truncated = true; }
                buf[..n].fill(0);
            }
        }
    }
    (bytes, truncated)
}
struct ToolAdmission{file:custody::FileLease,id:String}
impl ToolAdmission{
    fn current(&self)->Result<()>{self.file.check()?;authority::check_current()}
}
impl Drop for ToolAdmission{
    fn drop(&mut self){let _=authority::request("tool-release",json!({"admissionId":self.id}));}
}
pub fn run(name:&str,args:&[String],timeout:u64)->Result<Vec<u8>>{
    authority::check_current()?;
    if !matches!(name,"ffmpeg"|"ffprobe"|"exiftool")||args.len()>4096||args.iter().map(String::len).sum::<usize>()>8*1024*1024
        ||args.iter().any(|a|a.contains('\0'))||timeout==0||timeout>900{bail!("Media tool request exceeds its bound");}
    let selected=std::path::PathBuf::from(executable(name));
    if !selected.is_absolute(){bail!("Choose and enroll an absolute media-tool executable in Tools");}
    let mut file=custody::FileLease::open(&selected,false,2*1024*1024*1024)?;
    let (sha256,sha512)=file.digests()?;
    let admitted=authority::request("tool-admit",json!({"name":name,"path":selected,"sha256":sha256,"sha512":sha512,"bytes":file.len(),
        "argsDigest":authority::sha512(&json!(args))?}))?;
    let id=admitted["admissionId"].as_str().filter(|v|!v.is_empty()&&v.len()<=256).context("Media tool admission is missing")?.to_owned();
    authority::record_tool(admitted["toolPolicySha512"].as_str().context("Media tool policy identity is missing")?,authority::ToolUse{name:name.into(),sha256,sha512,bytes:file.len()})?;
    let admission=ToolAdmission{file,id};admission.current()?;
    let scratch_root=crate::transaction::data_dir().join("tool-scratch");
    if scratch_root.exists(){custody::protect_owned_directory(&scratch_root)?;}else{custody::private_directory(&scratch_root)?;}
    let scratch=tempfile::Builder::new().prefix("operation-").tempdir_in(&scratch_root)?;
    custody::protect_owned_directory(scratch.path())?;
    let mut command=Command::new(&selected);command.env_clear();
    let environment=admitted["environment"].as_object().context("Media tool public environment is missing")?;
    if environment.len()>64{bail!("Media tool environment exceeds its bound");}
    for (k,v) in environment{
        if k.is_empty()||k.len()>128||!k.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'_')
            ||k.starts_with("KI_")||k.starts_with("LD_")||k.starts_with("DYLD_")
            ||matches!(k.as_str(),"NODE_OPTIONS"|"NODE_PATH"|"PYTHONPATH"|"PYTHONHOME"|"PERL5OPT"|"RUBYOPT"|"RUBYLIB"|"BASH_ENV"|"ENV"){
            bail!("Media tool environment rejected");
        }
        let v=v.as_str().filter(|s|s.len()<=32768&&!s.contains('\0')).context("Media tool environment rejected")?;
        command.env(k,v);
    }
    let working_directory=std::path::PathBuf::from(admitted["workingDirectory"].as_str().context("Admitted tool working directory is missing")?);
    if !working_directory.is_absolute(){bail!("Admitted tool working directory must be absolute");}
    let _working_parents=custody::parent_leases(&working_directory.join("admission"),true)?;
    command.current_dir(&working_directory).env("HOME",scratch.path()).env("USERPROFILE",scratch.path())
        .env("TMPDIR",scratch.path()).env("TEMP",scratch.path()).env("TMP",scratch.path())
        .env("LC_ALL","C").env("OMP_THREAD_LIMIT","1");
    // ExifTool's existing UTF-8 argument transport is retained. Only the
    // independently admitted executable receives these private arguments.
    let input=if cfg!(windows)&&name=="exiftool"{
        if args.first().map(String::as_str)!=Some("-config")||args.get(1).map(String::as_str)!=Some(""){bail!("ExifTool calls must disable user configuration");}
        command.args(["-config","","-charset","UTF8","-charset","filename=UTF8","-@","-"]);
        Some(Zeroizing::new(exiftool_argfile(&args[2..])?))
    }else{command.args(args);None};
    command.stdin(if input.is_some(){Stdio::piped()}else{Stdio::null()}).stdout(Stdio::piped()).stderr(Stdio::piped());
    admission.current()?;let mut child=ProcessTree::spawn(&mut command).context("Admitted media tool could not be started")?;
    let input_thread=input.map(|bytes|{let mut stdin=child.stdin.take().expect("Piped tool stdin");thread::spawn(move||stdin.write_all(&bytes))});
    let stdout=child.stdout.take().context("Missing tool output pipe")?;
    let stderr=child.stderr.take().context("Missing tool diagnostic pipe")?;
    let out_thread=thread::spawn(move||read_bounded(stdout,16*1024*1024));
    let err_thread=thread::spawn(move||read_bounded(stderr,2*1024*1024));
    let deadline=std::time::Instant::now()+Duration::from_secs(timeout);
    let result=(||->Result<std::process::ExitStatus>{
        loop{
            admission.current()?;
            if let Some(status)=child.try_wait()?{return Ok(status);}
            if std::time::Instant::now()>=deadline{bail!("Media tool timed out; no successful commit is reported");}
            thread::sleep(Duration::from_millis(50));
        }
    })();
    let cleanup=child.kill().and_then(|_|child.wait().map(|_|()));
    let (mut stdout,truncated)=out_thread.join().map_err(|_|anyhow::anyhow!("Media output reader failed"))?;
    let (mut stderr,_)=err_thread.join().map_err(|_|anyhow::anyhow!("Media diagnostic reader failed"))?;
    stderr.zeroize();
    let input_result=input_thread.map(|writer|writer.join());
    if let Err(e)=cleanup{stdout.zeroize();return Err(e);}
    let status=match result{Ok(s)=>s,Err(e)=>{stdout.zeroize();return Err(e);}};
    if !status.success(){stdout.zeroize();bail!("Media tool failed; no successful commit is reported");}
    if let Some(result)=input_result{if !matches!(result,Ok(Ok(()))){stdout.zeroize();bail!("Media tool input transfer failed");}}
    if truncated{stdout.zeroize();bail!("Media tool output exceeds the inspection limit");}
    if let Err(e)=admission.current(){stdout.zeroize();return Err(e);}
    drop(child);scratch.close().context("Private media-tool scratch cleanup failed")?;drop(admission);
    Ok(stdout)
}
fn exiftool_argfile(args: &[String]) -> Result<Vec<u8>> {
    let mut input = String::new();
    for arg in args {
        if arg.contains('\0') { bail!("Tool arguments cannot contain a null byte"); }
        input.push_str("#[CSTR]");
        for ch in arg.chars() {
            match ch {
                '\\' => input.push_str("\\\\"),
                '\n' => input.push_str("\\n"),
                '\r' => input.push_str("\\r"),
                '\t' => input.push_str("\\t"),
                ch if ch.is_ascii_control() => input.push_str(&format!("\\x{:02x}", ch as u32)),
                ch => input.push(ch),
            }
        }
        input.push('\n');
    }
    Ok(input.into_bytes())
}
pub fn status(name: &str) -> Value {
    let args = if name == "exiftool" { vec!["-config".into(), "".into(), "-ver".into()] } else { vec!["-version".into()] };
    match run(name, &args, 10) {
        Ok(data) => json!({"available": true, "version": String::from_utf8_lossy(&data).lines().next().unwrap_or("")}),
        Err(error) => json!({"available": false, "version": "", "error": error.to_string()}),
    }
}
pub fn probe(path: &Path) -> Result<Value> {
    let data = run("ffprobe", &[
        "-protocol_whitelist".into(), "file,pipe".into(), "-format_whitelist".into(), "mov,matroska,webm,avi,asf,mp3,flac,wav,aiff,ogg".into(), "-v".into(), "error".into(), "-show_format".into(), "-show_streams".into(),
        "-show_chapters".into(), "-show_data_hash".into(), "sha256".into(),
        "-of".into(), "json".into(), "-i".into(), path.to_string_lossy().into_owned(),
    ], 120)?;
    serde_json::from_slice(&data).context("Invalid ffprobe JSON")
}
/// Hashes demuxed packet payloads only. This is deliberately not called a
/// decoded-picture, timing, watermark or render-equivalence verification.
pub fn stream_hashes(path: &Path) -> Result<String> {
    let data = run("ffmpeg", &[
        "-protocol_whitelist".into(), "file,pipe".into(), "-format_whitelist".into(), "mov,matroska,webm,avi,asf,mp3,flac,wav,aiff,ogg".into(), "-v".into(), "error".into(), "-nostdin".into(), "-i".into(), path.to_string_lossy().into_owned(),
        "-map".into(), "0:a?".into(), "-map".into(), "0:V?".into(),
        "-c".into(), "copy".into(), "-f".into(), "streamhash".into(),
        "-hash".into(), "sha256".into(), "-".into(),
    ], 900)?;
    let text = String::from_utf8(data)?;
    let lines: Vec<_> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    if lines.is_empty() { bail!("No audio/video packet hashes were produced"); }
    Ok(lines.join("\n"))
}
