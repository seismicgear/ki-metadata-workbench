use anyhow::{anyhow, Result};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};

pub struct ProcessTree {
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
    inner: platform::Tree,
}

impl ProcessTree {
    pub fn spawn(command: &mut Command) -> Result<Self> {
        let mut inner = platform::Tree::spawn(command)
            .map_err(|_| anyhow!("NATIVE_GUARDIAN_FAILED"))?;
        Ok(Self {
            stdin: inner.child.stdin.take(),
            stdout: inner.child.stdout.take(),
            stderr: inner.child.stderr.take(),
            inner,
        })
    }
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        self.inner.try_wait().map_err(|_| anyhow!("NATIVE_GUARDIAN_FAILED"))
    }
    pub fn kill(&mut self) -> Result<()> {
        self.inner.kill().map_err(|_| anyhow!("NATIVE_GUARDIAN_FAILED"))
    }
    pub fn wait(&mut self) -> Result<ExitStatus> {
        loop {
            if let Some(status) = self.try_wait()? { return Ok(status); }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

// Called before ordinary CLI/authority dispatch. This private inherited-pipe
// protocol has no trust selection, credential, network or signing operation.
pub fn guardian_dispatch() -> Result<bool> {
    platform::guardian_dispatch().map_err(|_| anyhow!("NATIVE_GUARDIAN_FAILED"))
}

#[cfg(target_os = "linux")]
mod platform {
    use anyhow::{anyhow, ensure, Result};
    use serde::{Deserialize, Serialize};
    use std::ffi::{CString, OsString};
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::PathBuf;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const FLAG: &str = "--ki-process-guardian-v1";
    const MAX_FRAME: usize = 1024 * 1024;
    const MAX_CHILDREN: usize = 4096;
    static STOP: AtomicBool = AtomicBool::new(false);

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Launch {
        version: u32,
        program: Vec<u8>,
        arguments: Vec<Vec<u8>>,
        environment: Vec<(Vec<u8>, Vec<u8>)>,
        directory: Vec<u8>,
    }

    fn pipe() -> Result<(File, File)> {
        let mut descriptors = [-1; 2];
        ensure!(unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0);
        for index in 0..descriptors.len() {
            if descriptors[index] <= 2 {
                let duplicate = unsafe { libc::fcntl(descriptors[index], libc::F_DUPFD_CLOEXEC, 3) };
                if duplicate < 0 {
                    for descriptor in descriptors { unsafe { libc::close(descriptor); } }
                    return Err(anyhow!("guardian pipe"));
                }
                unsafe { libc::close(descriptors[index]); }
                descriptors[index] = duplicate;
            }
        }
        Ok(unsafe { (File::from_raw_fd(descriptors[0]), File::from_raw_fd(descriptors[1])) })
    }

    fn poll(fd: RawFd, events: i16, deadline: Instant) -> Result<i16> {
        loop {
            ensure!(Instant::now() < deadline);
            let mut item = libc::pollfd { fd, events, revents: 0 };
            let status = unsafe { libc::poll(&mut item, 1, 25) };
            if status < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
                return Err(anyhow!("guardian I/O"));
            }
            if status > 0 { return Ok(item.revents); }
        }
    }

    fn write_bounded(file: &mut File, bytes: &[u8]) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut position = 0;
        while position < bytes.len() {
            let events = poll(file.as_raw_fd(), libc::POLLOUT, deadline)?;
            ensure!(events & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) == 0);
            match file.write(&bytes[position..]) {
                Ok(0) => return Err(anyhow!("guardian I/O")),
                Ok(count) => position += count,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => {}
                Err(_) => return Err(anyhow!("guardian I/O")),
            }
        }
        Ok(())
    }

    fn read_bounded(file: &mut File, bytes: &mut [u8]) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut position = 0;
        while position < bytes.len() {
            ensure!(!STOP.load(Ordering::Relaxed));
            let events = poll(file.as_raw_fd(), libc::POLLIN, deadline)?;
            ensure!(events & (libc::POLLERR | libc::POLLNVAL) == 0);
            match file.read(&mut bytes[position..]) {
                Ok(0) => return Err(anyhow!("guardian I/O")),
                Ok(count) => position += count,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => {}
                Err(_) => return Err(anyhow!("guardian I/O")),
            }
        }
        Ok(())
    }

    pub(super) struct Tree {
        pub(super) child: Child,
        control: Option<File>,
        result: File,
        status: Option<ExitStatus>,
    }

    impl Tree {
        pub(super) fn spawn(command: &mut Command) -> Result<Self> {
            let executable = std::env::current_exe()?;
            let directory = match command.get_current_dir() {
                Some(path) => path.to_path_buf(),
                None => std::env::current_dir()?,
            };
            let frame = Launch {
                version: 1,
                program: command.get_program().as_bytes().to_vec(),
                arguments: command.get_args().map(|value| value.as_bytes().to_vec()).collect(),
                // Tool callers use env_clear and provide only their admitted
                // public environment. Ambient authority/key selectors are not
                // copied into either the guardian or the executed tool.
                environment: command.get_envs().filter_map(|(key, value)| value.map(|value|
                    (key.as_bytes().to_vec(), value.as_bytes().to_vec()))).collect(),
                directory: directory.as_os_str().as_bytes().to_vec(),
            };
            validate(&frame)?;
            let mut encoded = serde_json::to_vec(&frame)?;
            ensure!(!encoded.is_empty() && encoded.len() <= MAX_FRAME);
            let (control_read, control_write) = pipe()?;
            let (result_read, result_write) = pipe()?;
            let control_fd = control_read.as_raw_fd();
            let result_fd = result_write.as_raw_fd();
            let program = CString::new(executable.as_os_str().as_bytes())?;
            let flag = CString::new(FLAG)?;
            let control_argument = CString::new(control_fd.to_string())?;
            let result_argument = CString::new(result_fd.to_string())?;
            let parent_argument = CString::new(std::process::id().to_string())?;
            // The std::Command child has already established the requested
            // cwd and stdio when pre_exec runs. Only async-signal-safe libc
            // operations occur here; allocation was completed in the parent.
            unsafe {
                command.pre_exec(move || {
                    if libc::setpgid(0, 0) != 0 ||
                        libc::fcntl(control_fd, libc::F_SETFD, 0) < 0 ||
                        libc::fcntl(result_fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let arguments = [
                        program.as_ptr(), flag.as_ptr(), control_argument.as_ptr(),
                        result_argument.as_ptr(), parent_argument.as_ptr(), std::ptr::null(),
                    ];
                    let environment: [*const libc::c_char; 1] = [std::ptr::null()];
                    libc::execve(program.as_ptr(), arguments.as_ptr(), environment.as_ptr());
                    Err(std::io::Error::last_os_error())
                });
            }
            let child = command.spawn()?;
            drop(control_read);
            drop(result_write);
            let mut tree = Self { child, control: Some(control_write), result: result_read, status: None };
            let length = (encoded.len() as u32).to_le_bytes();
            let sent = (|| -> Result<()> {
                let writer = tree.control.as_mut().ok_or_else(|| anyhow!("guardian I/O"))?;
                write_bounded(writer, &length)?;
                write_bounded(writer, &encoded)
            })();
            encoded.fill(0);
            sent?;
            Ok(tree)
        }

        pub(super) fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
            if let Some(status) = self.status { return Ok(Some(status)); }
            if self.child.try_wait()?.is_none() { return Ok(None); }
            // The result descriptor is close-on-exec in every actual tool;
            // only the dedicated guardian can keep this writer alive.
            let mut message = [0u8; 8];
            self.result.read_exact(&mut message)?;
            ensure!(&message[..4] == b"KIP1");
            let raw = i32::from_le_bytes(message[4..].try_into()?);
            let status = ExitStatus::from_raw(raw);
            self.status = Some(status);
            self.control.take();
            Ok(Some(status))
        }

        pub(super) fn kill(&mut self) -> Result<()> {
            // EOF is the cancellation signal. It also occurs if this owning
            // process dies; no numeric PID lookup is used for cancellation.
            self.control.take();
            Ok(())
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            self.control.take();
            let deadline = Instant::now() + Duration::from_secs(12);
            loop {
                match self.child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                    _ => break,
                }
            }
            // Retain/reap the direct owned child even if the helper fails.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn validate(frame: &Launch) -> Result<()> {
        ensure!(frame.version == 1 && !frame.program.is_empty() && frame.program.len() <= 4096 &&
            !frame.program.contains(&0) && frame.arguments.len() <= 1024 &&
            frame.environment.len() <= 64 && !frame.directory.is_empty() &&
            frame.directory.len() <= 4096 && !frame.directory.contains(&0));
        ensure!(PathBuf::from(OsString::from_vec(frame.program.clone())).is_absolute() &&
            PathBuf::from(OsString::from_vec(frame.directory.clone())).is_absolute());
        for argument in &frame.arguments {
            ensure!(argument.len() <= 65536 && !argument.contains(&0));
        }
        let mut names = std::collections::BTreeSet::new();
        for (key, value) in &frame.environment {
            ensure!(!key.is_empty() && key.len() <= 256 && !key.contains(&0) && !key.contains(&b'=') &&
                value.len() <= 32768 && !value.contains(&0) && names.insert(key));
        }
        Ok(())
    }

    extern "C" fn interrupted(_: libc::c_int) { STOP.store(true, Ordering::Relaxed); }

    fn leader_done(child: libc::pid_t) -> Result<bool> {
        let mut information: libc::siginfo_t = unsafe { std::mem::zeroed() };
        loop {
            let status = unsafe { libc::waitid(libc::P_PID, child as libc::id_t, &mut information,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) };
            if status == 0 { return Ok(unsafe { information.si_pid() } == child); }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return Err(anyhow!("guardian wait"));
            }
        }
    }

    fn signal_child(child: libc::pid_t) -> Result<()> {
        if unsafe { libc::kill(child, libc::SIGKILL) } < 0 {
            ensure!(std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH));
        }
        Ok(())
    }

    fn reap_adopted(leader: libc::pid_t) -> Result<usize> {
        let own = std::process::id();
        let path = format!("/proc/{own}/task/{own}/children");
        let mut bytes = Vec::with_capacity(65536);
        File::open(path)?.take(65537).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 65536);
        let mut count = 0;
        for number in std::str::from_utf8(&bytes)?.split_whitespace() {
            let pid: libc::pid_t = number.parse()?;
            ensure!(pid > 0);
            if pid == leader { continue; }
            count += 1;
            ensure!(count <= MAX_CHILDREN);
            // The kernel lists only this single-threaded subreaper's children.
            // They remain unreaped here, so their PIDs cannot be reassigned.
            signal_child(pid)?;
            let mut status = 0;
            let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            ensure!(result >= 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR));
        }
        bytes.fill(0);
        Ok(count)
    }

    fn finish_tree(child: &mut Child) -> Result<ExitStatus> {
        let leader = child.id() as libc::pid_t;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut quiet = 0;
        loop {
            // WNOWAIT keeps the process-group leader reserved until every
            // ordinary and adopted descendant has been cancelled and reaped.
            signal_child(-leader)?;
            let done = leader_done(leader)?;
            let others = reap_adopted(leader)?;
            if done && others == 0 { quiet += 1; } else { quiet = 0; }
            if quiet >= 3 { break; }
            ensure!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(child.wait()?)
    }

    struct Leader { child: Child, finished: bool }
    impl Drop for Leader {
        fn drop(&mut self) {
            if !self.finished { let _ = finish_tree(&mut self.child); }
        }
    }

    fn guardian(control: &mut File, result: &mut File, parent: libc::pid_t) -> Result<()> {
        ensure!(parent > 1 && unsafe { libc::getppid() } == parent);
        let own_executable = File::open("/proc/self/exe")?;
        let parent_executable = File::open(format!("/proc/{parent}/exe"))?;
        let own_file = own_executable.metadata()?;
        let parent_file = parent_executable.metadata()?;
        ensure!(own_file.dev() == parent_file.dev() && own_file.ino() == parent_file.ino());
        let mut parent_command = Vec::with_capacity(4096);
        File::open(format!("/proc/{parent}/cmdline"))?.take(65537).read_to_end(&mut parent_command)?;
        ensure!(!parent_command.is_empty() && parent_command.len() <= 65536 &&
            parent_command.last() == Some(&0) &&
            parent_command.split(|byte| *byte == 0).nth(1) == Some(b"serve".as_slice()));
        parent_command.fill(0);
        ensure!(unsafe { libc::getppid() } == parent);
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = interrupted as usize;
            libc::sigemptyset(&mut action.sa_mask);
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                ensure!(libc::sigaction(signal, &action, std::ptr::null_mut()) == 0);
            }
            ensure!(libc::signal(libc::SIGPIPE, libc::SIG_IGN) != libc::SIG_ERR);
            ensure!(libc::signal(libc::SIGCHLD, libc::SIG_DFL) != libc::SIG_ERR);
            ensure!(libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0);
            ensure!(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) == 0);
            ensure!(libc::getppid() == parent);
            ensure!(libc::fcntl(control.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) == 0 &&
                libc::fcntl(result.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) == 0);
        }
        let mut length = [0u8; 4];
        read_bounded(control, &mut length)?;
        let count = u32::from_le_bytes(length) as usize;
        ensure!(count > 0 && count <= MAX_FRAME);
        let mut encoded = vec![0; count];
        read_bounded(control, &mut encoded)?;
        let parsed = serde_json::from_slice::<Launch>(&encoded);
        encoded.fill(0);
        let frame = parsed?;
        validate(&frame)?;
        ensure!(!STOP.load(Ordering::Relaxed));
        let mut command = Command::new(OsString::from_vec(frame.program));
        command.args(frame.arguments.into_iter().map(OsString::from_vec))
            .env_clear().current_dir(OsString::from_vec(frame.directory))
            .stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
        for (key, value) in frame.environment {
            command.env(OsString::from_vec(key), OsString::from_vec(value));
        }
        let guardian_pid = unsafe { libc::getpid() };
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 ||
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 ||
                    libc::getppid() != guardian_pid {
                    return Err(std::io::Error::other("guardian child"));
                }
                for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGPIPE, libc::SIGCHLD] {
                    if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut leader = Leader { child: command.spawn()?, finished: false };
        let monitored = (|| -> Result<()> {
            loop {
                if leader_done(leader.child.id() as libc::pid_t)? || STOP.load(Ordering::Relaxed) { break; }
                let mut event = libc::pollfd { fd: control.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                let status = unsafe { libc::poll(&mut event, 1, 20) };
                if status < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
                    return Err(anyhow!("guardian control"));
                }
                if status > 0 && event.revents != 0 { break; }
            }
            Ok(())
        })();
        let status = finish_tree(&mut leader.child)?;
        leader.finished = true;
        monitored?;
        let mut message = [0u8; 8];
        message[..4].copy_from_slice(b"KIP1");
        message[4..].copy_from_slice(&status.into_raw().to_le_bytes());
        write_bounded(result, &message)
    }

    pub(super) fn guardian_dispatch() -> Result<bool> {
        let arguments: Vec<OsString> = std::env::args_os().collect();
        if arguments.get(1).is_none_or(|value| value != FLAG) { return Ok(false); }
        ensure!(arguments.len() == 5);
        let number = |index: usize| -> Result<i32> {
            let value: i32 = arguments[index].to_str().ok_or_else(|| anyhow!("guardian protocol"))?.parse()?;
            ensure!(value > 2); Ok(value)
        };
        let control_fd = number(2)?, result_fd = number(3)?, parent = number(4)?;
        ensure!(control_fd != result_fd);
        let mut control = unsafe { File::from_raw_fd(control_fd) };
        let mut result = unsafe { File::from_raw_fd(result_fd) };
        for descriptor in [control.as_raw_fd(), result.as_raw_fd()] {
            let mut state: libc::stat = unsafe { std::mem::zeroed() };
            ensure!(unsafe { libc::fstat(descriptor, &mut state) } == 0 &&
                state.st_mode & libc::S_IFMT == libc::S_IFIFO);
        }
        let outcome = guardian(&mut control, &mut result, parent);
        if outcome.is_err() {
            let _ = write_bounded(&mut result, b"KIF1\0\0\0\x01");
        }
        std::process::exit(if outcome.is_ok() { 0 } else { 125 });
    }
}

#[cfg(windows)]
mod platform {
    use anyhow::{ensure, Result};
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, ExitStatus};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, THREADENTRY32, TH32CS_SNAPTHREAD,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, QueryInformationJobObject,
        SetInformationJobObject, TerminateJobObject, JobObjectBasicAccountingInformation,
        JobObjectExtendedLimitInformation, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIdOfThread, OpenThread, ResumeThread, CREATE_NO_WINDOW, CREATE_SUSPENDED,
        THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
    };

    pub(super) struct Tree {
        pub(super) child: Child,
        job: OwnedHandle,
        status: Option<ExitStatus>,
        terminating: bool,
    }

    fn job() -> Result<OwnedHandle> {
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        ensure!(!raw.is_null());
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        ensure!(unsafe { SetInformationJobObject(job.as_raw_handle(), JobObjectExtendedLimitInformation,
            &limits as *const _ as *const _, size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32) } != 0);
        Ok(job)
    }

    fn resume_primary(child: &Child) -> Result<()> {
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        ensure!(raw != INVALID_HANDLE_VALUE && !raw.is_null());
        let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut entry: THREADENTRY32 = unsafe { zeroed() };
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut found = None;
        let mut count = 0usize;
        let mut present = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
        while present != 0 {
            count += 1; ensure!(count <= 65536);
            if entry.th32OwnerProcessID == child.id() {
                ensure!(found.is_none());
                let raw = unsafe { OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                    0, entry.th32ThreadID) };
                ensure!(!raw.is_null());
                let thread = unsafe { OwnedHandle::from_raw_handle(raw) };
                ensure!(unsafe { GetProcessIdOfThread(thread.as_raw_handle()) } == child.id());
                found = Some(thread);
            }
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            present = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
        }
        ensure!(unsafe { GetLastError() } == ERROR_NO_MORE_FILES);
        let thread = found.ok_or_else(|| anyhow::anyhow!("guardian thread"))?;
        ensure!(unsafe { ResumeThread(thread.as_raw_handle()) } == 1);
        Ok(())
    }

    impl Tree {
        pub(super) fn spawn(command: &mut Command) -> Result<Self> {
            let job = job()?;
            // std preserves exact env/cwd/stdio. CREATE_SUSPENDED guarantees no
            // target code runs before its private Job assignment succeeds.
            command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
            let mut child = command.spawn()?;
            let assigned = unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } != 0;
            if !assigned || resume_primary(&child).is_err() {
                let _ = child.kill();
                let _ = unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
                let _ = child.wait();
                anyhow::bail!("guardian launch");
            }
            Ok(Self { child, job, status: None, terminating: false })
        }

        fn empty(&self) -> Result<bool> {
            let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
            ensure!(unsafe { QueryInformationJobObject(self.job.as_raw_handle(), JobObjectBasicAccountingInformation,
                &mut accounting as *mut _ as *mut _, size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut()) } != 0);
            Ok(accounting.ActiveProcesses == 0)
        }

        pub(super) fn kill(&mut self) -> Result<()> {
            if !self.terminating {
                ensure!(unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } != 0);
                self.terminating = true;
            }
            Ok(())
        }

        pub(super) fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
            if self.status.is_none() { self.status = self.child.try_wait()?; }
            if self.status.is_some() {
                self.kill()?;
                if self.empty()? { return Ok(self.status); }
            }
            Ok(None)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = self.kill();
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline && !self.empty().unwrap_or(false) {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            // Closing the private Job handle also cancels any remaining job
            // members. No breakaway flag is enabled.
        }
    }

    pub(super) fn guardian_dispatch() -> Result<bool> { Ok(false) }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use anyhow::{bail, Result};
    use std::process::{Child, Command, ExitStatus};
    pub(super) struct Tree { pub(super) child: Child }
    impl Tree {
        pub(super) fn spawn(_: &mut Command) -> Result<Self> { bail!("unsupported packaged process platform") }
        pub(super) fn try_wait(&mut self) -> Result<Option<ExitStatus>> { bail!("unsupported packaged process platform") }
        pub(super) fn kill(&mut self) -> Result<()> { bail!("unsupported packaged process platform") }
    }
    pub(super) fn guardian_dispatch() -> Result<bool> { Ok(false) }
}
