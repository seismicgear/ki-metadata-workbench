//! Handle-bound custody for recovery files. These routines never adopt a key.
use anyhow::{bail, Context, Result};
use std::{fs::{self, File, Metadata, OpenOptions}, io::{Read, Seek, SeekFrom, Write}, path::{Component, Path, PathBuf}};
use sha2::{Digest, Sha256, Sha512};

pub(crate) struct FileLease { pub path:PathBuf, file:File, before:Metadata, parents:Vec<File> }
fn same_handle(a:&File,b:&File)->Result<bool>{
    #[cfg(windows)] {use std::os::windows::io::AsRawHandle;use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};let mut x:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};let mut y:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};if unsafe{GetFileInformationByHandle(a.as_raw_handle(),&mut x)}==0||unsafe{GetFileInformationByHandle(b.as_raw_handle(),&mut y)}==0{bail!("Recovery file identity unavailable");}return Ok(x.dwVolumeSerialNumber==y.dwVolumeSerialNumber&&x.nFileIndexHigh==y.nFileIndexHigh&&x.nFileIndexLow==y.nFileIndexLow);}
    #[cfg(not(windows))] {Ok(identity(&a.metadata()?,&b.metadata()?))}
}
fn ordinary(path:&Path,directory:bool)->Result<Metadata>{
    let m=fs::symlink_metadata(path)?;
    if m.file_type().is_symlink() || m.is_dir()!=directory || (!directory&&!m.is_file()) {bail!("Recovery custody requires an ordinary path");}
    #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if m.file_attributes()&0x400!=0{bail!("Recovery custody rejects reparse points");}}
    Ok(m)
}
fn absolute(path:&Path)->Result<()>{
    if !path.is_absolute() || path.components().any(|c|matches!(c,Component::ParentDir|Component::CurDir)) {bail!("Recovery custody requires an absolute normalized path");}
    Ok(())
}
pub(crate) fn same(a:&Metadata,b:&Metadata)->bool{
    #[cfg(unix)] {use std::os::unix::fs::MetadataExt;a.dev()==b.dev()&&a.ino()==b.ino()&&a.len()==b.len()&&a.mtime()==b.mtime()&&a.mtime_nsec()==b.mtime_nsec()&&a.ctime()==b.ctime()&&a.ctime_nsec()==b.ctime_nsec()}
    #[cfg(windows)] {use std::os::windows::fs::MetadataExt;a.creation_time()==b.creation_time()&&a.file_size()==b.file_size()&&a.last_write_time()==b.last_write_time()&&a.file_attributes()==b.file_attributes()}
    #[cfg(not(any(unix,windows)))] {let _=(a,b);false}
}
fn identity(a:&Metadata,b:&Metadata)->bool{
    #[cfg(unix)] {use std::os::unix::fs::MetadataExt;a.dev()==b.dev()&&a.ino()==b.ino()}
    #[cfg(windows)] {use std::os::windows::fs::MetadataExt;a.creation_time()==b.creation_time()&&a.file_attributes()==b.file_attributes()}
    #[cfg(not(any(unix,windows)))] {let _=(a,b);false}
}
fn security(path:&Path,m:&Metadata,private:bool,ancestor:bool)->Result<()>{
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        let uid=unsafe{libc::geteuid()};
        if m.uid()!=uid&&m.uid()!=0 {bail!("Recovery custody owner is not trusted");}
        if private && (m.uid()!=uid || m.mode()&0o077!=0) {bail!("Recovery custody must be private to its owner");}
        if !private && m.mode()&0o022!=0 && !(ancestor&&m.is_dir()&&m.mode()&0o1000!=0) {bail!("Recovery custody permits foreign replacement");}
        if !m.is_dir()&&m.nlink()!=1 {bail!("Recovery custody rejects hard links");}
        let _=path;
    }
    #[cfg(windows)] {windows::verify(path,private,ancestor)?;}
    #[cfg(not(any(unix,windows)))] {let _=(path,m,private,ancestor);bail!("Recovery custody is unavailable on this platform");}
    Ok(())
}
fn open_read(path:&Path,directory:bool)->Result<File>{
    let mut o=OpenOptions::new();o.read(true);
    #[cfg(unix)] {use std::os::unix::fs::OpenOptionsExt;o.custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|if directory{libc::O_DIRECTORY}else{0});}
    #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt;o.share_mode(if directory{1|2}else{1});o.custom_flags(0x00200000|if directory{0x02000000}else{0});}
    Ok(o.open(path)?)
}
pub(crate) fn parent_leases(path:&Path,protect:bool)->Result<Vec<File>>{
    absolute(path)?;let mut chain:Vec<_>=path.parent().context("Recovery path has no parent")?.ancestors().collect();chain.reverse();
    let mut out=Vec::new();
    for p in chain{
        let before=ordinary(p,true)?;if protect{security(p,&before,false,true)?;}
        let file=open_read(p,true)?;if !identity(&before,&file.metadata()?){bail!("Recovery parent changed");}out.push(file);
    }Ok(out)
}
impl FileLease{
    pub(crate) fn open(path:&Path,private:bool,maximum:u64)->Result<Self>{Self::open_inner(path,private,true,maximum)}
    pub(crate) fn media(path:&Path,maximum:u64)->Result<Self>{Self::open_inner(path,false,false,maximum)}
    fn open_inner(path:&Path,private:bool,protected:bool,maximum:u64)->Result<Self>{
        let parents=parent_leases(path,protected)?;let before=ordinary(path,false)?;
        if before.len()>maximum{bail!("Recovery input exceeds the size bound");}
        if protected{security(path,&before,private,false)?;}
        let file=open_read(path,false)?;
        if !same(&before,&file.metadata()?){bail!("Recovery input changed while opening");}
        Ok(Self{path:path.to_path_buf(),file,before,parents})
    }
    pub(crate) fn len(&self)->u64{self.before.len()}
    pub(crate) fn check(&self)->Result<()>{
        if !same(&self.before,&self.file.metadata()?)||!same(&self.before,&ordinary(&self.path,false)?)||!same_handle(&self.file,&open_read(&self.path,false)?)?{bail!("Recovery input changed");}
        let mut ancestors:Vec<_>=self.path.parent().context("Recovery path has no parent")?.ancestors().collect();ancestors.reverse();
        if ancestors.len()!=self.parents.len(){bail!("Recovery parents changed");}
        for (p,h) in ancestors.into_iter().zip(&self.parents){if !identity(&ordinary(p,true)?,&h.metadata()?)||!same_handle(h,&open_read(p,true)?)?{bail!("Recovery parent changed");}}
        Ok(())
    }
    pub(crate) fn read(&mut self,maximum:usize)->Result<Vec<u8>>{
        self.check()?;if self.len()>maximum as u64{bail!("Recovery input exceeds the read bound");}
        self.file.seek(SeekFrom::Start(0))?;let mut bytes=vec![0;self.len() as usize];self.file.read_exact(&mut bytes)?;self.check()?;Ok(bytes)
    }
    pub(crate) fn file_reader_at_current(&mut self)->&mut File{&mut self.file}
    pub(crate) fn reader(&mut self)->Result<&mut File>{self.check()?;self.file.seek(SeekFrom::Start(0))?;Ok(&mut self.file)}
    pub(crate) fn digests(&mut self)->Result<(String,String)>{
        self.check()?;self.file.seek(SeekFrom::Start(0))?;let mut a=Sha256::new();let mut b=Sha512::new();let mut buf=zeroize::Zeroizing::new(vec![0u8;1024*1024]);
        loop{let n=self.file.read(&mut buf)?;if n==0{break;}a.update(&buf[..n]);b.update(&buf[..n]);buf[..n].fill(0);}
        self.check()?;Ok((format!("{:x}",a.finalize()),format!("{:x}",b.finalize())))
    }
}
pub(crate) fn private_directory(path:&Path)->Result<()>{
    let _parents=parent_leases(path,true)?;
    if !path.exists(){
        let mut b=fs::DirBuilder::new();#[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;b.mode(0o700);}b.create(path)?;
        #[cfg(windows)] windows::protect(path,true)?;
    }
    let m=ordinary(path,true)?;security(path,&m,true,false)
}
pub(crate) fn protect_owned_directory(path:&Path)->Result<()>{
    let _parents=parent_leases(path,true)?;let m=ordinary(path,true)?;
    #[cfg(unix)] {use std::os::unix::fs::{MetadataExt,PermissionsExt};if m.uid()!=unsafe{libc::geteuid()}{bail!("Only an owned recovery directory can be protected");}fs::set_permissions(path,fs::Permissions::from_mode(0o700))?;}
    #[cfg(windows)] {let _=m;windows::protect(path,true)?;}
    security(path,&ordinary(path,true)?,true,false)
}
pub(crate) fn private_file(path:&Path)->Result<File>{
    let _parents=parent_leases(path,true)?;let mut o=OpenOptions::new();o.write(true).read(true).create_new(true);
    #[cfg(unix)] {use std::os::unix::fs::OpenOptionsExt;o.mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC);}
    #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt;o.share_mode(1);o.custom_flags(0x00200000);}
    let f=o.open(path)?;
    #[cfg(windows)] windows::protect(path,false)?;
    security(path,&ordinary(path,false)?,true,false)?;Ok(f)
}
pub(crate) fn sync_parent(path:&Path)->Result<()>{
    #[cfg(unix)] {open_read(path.parent().context("Recovery path has no parent")?,true)?.sync_all()?;}
    Ok(())
}
pub(crate) fn write_new(path:&Path,bytes:&[u8])->Result<()>{
    let mut f=private_file(path)?;f.write_all(bytes)?;f.sync_all()?;drop(f);sync_parent(path)
}
pub(crate) fn publish(temp:tempfile::TempPath,destination:&Path)->Result<()>{
    let _parents=parent_leases(destination,true)?;if destination.exists(){bail!("Recovery output already exists");}
    temp.persist_noclobber(destination).map_err(|_|anyhow::anyhow!("Recovery output could not be published without replacement"))?;
    sync_parent(destination)
}
pub(crate) fn prepare_temp(parent:&Path,suffix:&str)->Result<tempfile::NamedTempFile>{
    let _parents=parent_leases(&parent.join("pending"),true)?;
    let tmp=tempfile::Builder::new().prefix(".ki-protected-").suffix(suffix).tempfile_in(parent)?;
    #[cfg(windows)] windows::protect(tmp.path(),false)?;
    security(tmp.path(),&ordinary(tmp.path(),false)?,true,false)?;Ok(tmp)
}
pub(crate) fn command(args:&[String])->Result<bool>{
    if args.first().map(String::as_str)!=Some("custody"){return Ok(false);}
    if args.len()!=3{bail!("Custody requires one fixed mode and one absolute path");}
    let path=Path::new(&args[2]);absolute(path)?;
    match args[1].as_str(){
        "verify-file"=>{let lease=FileLease::open(path,false,1024*1024*1024*1024)?;lease.check()?;}
        "verify-private-file"=>{let lease=FileLease::open(path,true,1024*1024*1024*1024)?;lease.check()?;}
        "verify-directory"|"verify-private-directory"|"verify-ancestor-directory"=>{
            let _parents=parent_leases(path,true)?;let before=ordinary(path,true)?;
            security(path,&before,args[1]=="verify-private-directory",args[1]=="verify-ancestor-directory")?;
            let file=open_read(path,true)?;if !identity(&before,&file.metadata()?)||!same_handle(&file,&open_read(path,true)?)?{bail!("Custody directory changed");}
        }
        "create-private-file"=>{let file=private_file(path)?;file.sync_all()?;drop(file);sync_parent(path)?;}
        "create-private-directory"=>{if path.exists(){bail!("Private directory creation never adopts an existing path");}private_directory(path)?;sync_parent(path)?;}
        _=>bail!("Unknown custody mode"),
    }
    println!("{{\"ok\":true}}");Ok(true)
}

#[cfg(windows)]
mod windows{
    use super::*;
    use std::{ffi::c_void,os::windows::ffi::OsStrExt,ptr};
    use windows_sys::Win32::{Foundation::{CloseHandle,LocalFree},Security::{
        GetTokenInformation,TokenUser,TOKEN_QUERY,TOKEN_USER,GetAce,ACL,ACE_HEADER,ACCESS_ALLOWED_ACE,
        EqualSid,GetSecurityDescriptorDacl,
        Authorization::{GetNamedSecurityInfoW,SetNamedSecurityInfoW,SE_FILE_OBJECT,ConvertSidToStringSidW,ConvertStringSecurityDescriptorToSecurityDescriptorW,ConvertStringSidToSidW},
        OWNER_SECURITY_INFORMATION,DACL_SECURITY_INFORMATION,PROTECTED_DACL_SECURITY_INFORMATION,
    },System::{SystemServices::{ACCESS_ALLOWED_ACE_TYPE,ACCESS_DENIED_ACE_TYPE},Threading::{GetCurrentProcess,OpenProcessToken}}};
    struct Local(*mut c_void);impl Drop for Local{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
    fn wide(p:&Path)->Result<Vec<u16>>{let v:Vec<u16>=p.as_os_str().encode_wide().collect();if v.contains(&0){bail!("Invalid recovery path");}Ok(v.into_iter().chain(Some(0)).collect())}
    fn user()->Result<Vec<u8>>{
        let mut token=ptr::null_mut();if unsafe{OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)}==0{bail!("Recovery owner unavailable");}
        let mut n=0;unsafe{GetTokenInformation(token,TokenUser,ptr::null_mut(),0,&mut n);}
        if n==0||n>65536{unsafe{CloseHandle(token);}bail!("Recovery owner token rejected");}
        let mut b=vec![0u8;n as usize];let ok=unsafe{GetTokenInformation(token,TokenUser,b.as_mut_ptr().cast(),n,&mut n)};unsafe{CloseHandle(token);}
        if ok==0{bail!("Recovery owner token rejected");}Ok(b)
    }
    fn sid(text:&str)->Result<Local>{
        let s:Vec<u16>=text.encode_utf16().chain(Some(0)).collect();let mut p=ptr::null_mut();
        if unsafe{ConvertStringSidToSidW(s.as_ptr(),&mut p)}==0{bail!("Recovery trustee rejected");}Ok(Local(p))
    }
    fn trusted(s:*mut c_void,current:*mut c_void,system:&Local,admins:&Local,installer:&Local)->bool{
        [current,system.0,admins.0,installer.0].into_iter().any(|x|unsafe{EqualSid(s,x)}!=0)
    }
    pub(super) fn verify(path:&Path,private:bool,ancestor:bool)->Result<()>{
        let mut p=wide(path)?;let mut owner=ptr::null_mut();let mut acl=ptr::null_mut::<ACL>();let mut sd=ptr::null_mut();
        if unsafe{GetNamedSecurityInfoW(p.as_mut_ptr(),SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&mut owner,ptr::null_mut(),&mut acl,ptr::null_mut(),&mut sd)}!=0{bail!("Recovery ACL unavailable");}
        let _sd=Local(sd);let u=user()?;let current=unsafe{std::ptr::read_unaligned(u.as_ptr() as *const TOKEN_USER).User.Sid};
        let system=sid("S-1-5-18")?;let admins=sid("S-1-5-32-544")?;
        let installer=sid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")?;
        if owner.is_null()||acl.is_null()||!trusted(owner,current,&system,&admins,&installer)||(private&&unsafe{EqualSid(owner,current)}==0){bail!("Recovery owner is not trusted");}
        let count=unsafe{(*acl).AceCount};if count>4096{bail!("Recovery ACL exceeds the bound");}
        for i in 0..count{
            let mut a=ptr::null_mut();if unsafe{GetAce(acl,i as u32,&mut a)}==0{bail!("Recovery ACL rejected");}
            let h=unsafe{&*(a as *const ACE_HEADER)};
            if h.AceFlags&0x08!=0{continue;} // INHERIT_ONLY: no rights on this object.
            if h.AceType==ACCESS_DENIED_ACE_TYPE as u8{continue;}
            if h.AceType!=ACCESS_ALLOWED_ACE_TYPE as u8{bail!("Recovery ACL contains an unsupported grant");}
            if (h.AceSize as usize)<std::mem::size_of::<ACCESS_ALLOWED_ACE>(){bail!("Recovery ACL rejected");}
            let entry=unsafe{&*(a as *const ACCESS_ALLOWED_ACE)};let who=(&entry.SidStart as *const u32).cast_mut().cast();
            if trusted(who,current,&system,&admins,&installer){continue;}
            // Ancestors may grant ordinary create/read access. Replacement of
            // an existing owned child and ownership/DACL changes are rejected.
            let mask=if private{u32::MAX}else if ancestor{0x10000000|0x00010000|0x00040000|0x00080000|0x40}
                else{0x10000000|0x40000000|0x00010000|0x00040000|0x00080000|0x2|0x4|0x10|0x40|0x100};
            if entry.Mask&mask!=0{bail!("Recovery ACL permits foreign access or replacement");}
        }Ok(())
    }
    pub(super) fn protect(path:&Path,_directory:bool)->Result<()>{
        let mut p=wide(path)?;let mut owner=ptr::null_mut();let mut old=ptr::null_mut();
        if unsafe{GetNamedSecurityInfoW(p.as_mut_ptr(),SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,&mut owner,ptr::null_mut(),ptr::null_mut(),ptr::null_mut(),&mut old)}!=0{bail!("Recovery owner unavailable");}
        let _old=Local(old);let u=user()?;let current=unsafe{std::ptr::read_unaligned(u.as_ptr() as *const TOKEN_USER).User.Sid};
        if owner.is_null()||unsafe{EqualSid(owner,current)}==0{bail!("Only current-owned recovery paths can be protected");}
        let mut text=ptr::null_mut();if unsafe{ConvertSidToStringSidW(current,&mut text)}==0{bail!("Recovery owner unavailable");}
        let _text=Local(text.cast());let mut n=0usize;while n<256&&unsafe{*text.add(n)}!=0{n+=1;}if n==256{bail!("Recovery owner rejected");}
        let value=String::from_utf16(unsafe{std::slice::from_raw_parts(text,n)})?;
        let s:Vec<u16>=format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{value})").encode_utf16().chain(Some(0)).collect();
        let mut sd=ptr::null_mut();if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(s.as_ptr(),1,&mut sd,ptr::null_mut())}==0{bail!("Recovery ACL could not be created");}
        let _sd=Local(sd);let mut present=0;let mut defaulted=0;let mut acl=ptr::null_mut();
        if unsafe{GetSecurityDescriptorDacl(sd,&mut present,&mut acl,&mut defaulted)}==0||present==0||acl.is_null(){bail!("Recovery ACL rejected");}
        if unsafe{SetNamedSecurityInfoW(p.as_mut_ptr(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,ptr::null_mut(),ptr::null_mut(),acl,ptr::null_mut())}!=0{bail!("Recovery ACL could not be applied");}
        verify(path,true,false)
    }
}
