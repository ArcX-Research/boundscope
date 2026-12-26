use crate::{Result, isolation::Isolation};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::net::UnixStream,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Install cancellation for an executing CLI or MCP host. Process-wide
/// settings belong to these binaries, not to shared library callers.
pub fn install_supervisor(cancel: Arc<AtomicBool>) -> Result<()> {
    // A container entrypoint may never reap an orphaned symbolizer. Let
    // this dedicated host adopt it, so the per-group wait can reap it.
    #[cfg(target_os = "linux")]
    // SAFETY: prctl acts on this host process and takes integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1 as libc::c_ulong, 0, 0, 0) } != 0 {
        return Err("cannot supervise orphaned helper processes".into());
    }
    ctrlc::set_handler(move || cancel.store(true, Ordering::Release))
        .map_err(|_| "cannot install cancellation handler")?;
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: the first call writes the installed SIGINT action to our own
    // storage. Only on success is that action passed to the second call.
    // Both signals use ctrlc's process-lifetime cancellation handler.
    if unsafe { libc::sigaction(libc::SIGINT, std::ptr::null(), action.as_mut_ptr()) } != 0
        || unsafe { libc::sigaction(libc::SIGQUIT, action.as_ptr(), std::ptr::null_mut()) } != 0
    {
        return Err("cannot install SIGQUIT cancellation handler".into());
    }
    Ok(())
}

/// Why the supervisor stopped watching a process. `Exited` means the process
/// ended by itself (normally or by a signal); every other value means the
/// supervisor intervened or could not observe a complete run.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Termination {
    Exited,
    Cancelled,
    TimedOut,
    OutputLimit,
    DescendantsTerminated,
    DescendantsEscaped,
    OutputIncomplete,
    SupervisorError,
}

impl Termination {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exited => "exited",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::OutputLimit => "output_limit",
            Self::DescendantsTerminated => "descendants_terminated",
            Self::DescendantsEscaped => "descendants_escaped",
            Self::OutputIncomplete => "output_incomplete",
            Self::SupervisorError => "supervisor_error",
        }
    }
}

impl std::fmt::Display for Termination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the supervisor observed about one process: enumerations and numbers
/// only. What the process wrote is kept apart, in [`Finished`], so that text a
/// process chose can never be stored as a fact about it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProcessResult {
    pub termination: Termination,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub duration_ms: u64,
    /// Bytes captured from standard output and standard error together.
    pub captured_bytes: usize,
    /// The capture reached `output_bytes`; the process was stopped there.
    pub output_truncated: bool,
}

/// A supervised process after it ended: the facts, and the bytes it wrote.
#[derive(Debug, Clone)]
pub struct Finished {
    pub result: ProcessResult,
    /// The process ID the direct child had; absent when none was started.
    /// It tells the child's own sanitizer report from a descendant's.
    pub pid: Option<u32>,
    pub stdout: Vec<u8>,
    /// Standard error; for `supervisor_error`, the supervisor's own message.
    pub stderr: Vec<u8>,
}

struct ChildGroup {
    child: Child,
    liveness: UnixStream,
    cleaned: bool,
}

impl ChildGroup {
    fn spawn(mut command: Command) -> io::Result<Self> {
        // A helper can change groups and redirect all of stdio. Unless it
        // closes this separate descriptor too, its lifetime remains visible.
        let (liveness, inherited) = UnixStream::pair()?;
        liveness.set_nonblocking(true)?;
        if inherited.as_raw_fd() <= 2 {
            return Err(io::Error::other("missing standard descriptor"));
        }
        // SAFETY: the closure owns the socket until exec. This hook runs
        // after protect_descriptors and only clears FD_CLOEXEC on the child's
        // copy. fcntl takes integer arguments and is async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(inherited.as_raw_fd(), libc::F_SETFD, 0) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
        // Dropping command releases the parent's copy of the inherited end.
        Ok(Self {
            child: command.spawn()?,
            liveness,
            cleaned: false,
        })
    }

    fn liveness_closed(&mut self) -> Result<bool> {
        // Only EOF establishes closure. This channel carries no data and
        // cannot create findings or turn a failure into a clean observation.
        match self.liveness.read(&mut [0]) {
            Ok(0) => Ok(true),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            _ => Err("could not verify descendant completion".into()),
        }
    }

    // Observe termination without releasing the PID. Until the final reap,
    // the group number cannot be reused by an unrelated invocation.
    fn leader_exited(&mut self) -> Result<bool> {
        // SAFETY: zero is a valid empty siginfo_t. WNOHANG may leave its
        // fields untouched. The syscall writes only to this stack object,
        // selecting our own child and explicitly leaving it waitable.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let child = self.child.id();
        // SAFETY: info is live and writable, and child belongs to this guard.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                child as libc::id_t,
                &mut info,
                libc::WNOHANG | libc::WNOWAIT | libc::WEXITED,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::EINTR) => Ok(false),
                Some(libc::ECHILD) => {
                    // Another reaper may have released the PID.
                    self.cleaned = true;
                    Err("lost supervision of direct child".into())
                }
                _ => Err("could not observe direct child".into()),
            };
        }
        // SAFETY: WEXITED selects only the child status variant of siginfo.
        // The initial zero also covers the no-status WNOHANG case.
        Ok(unsafe { info.si_pid() } == child as libc::pid_t)
    }

    fn reap(&mut self) -> Result<ExitStatus> {
        // From this point Drop may never signal this numeric PID or group.
        self.cleaned = true;
        self.child
            .try_wait()
            .map_err(|_| "child reap failed")?
            .ok_or_else(|| "child exit could not be confirmed".into())
    }

    fn has_members(&self) -> Result<bool> {
        // PID 1 and subreapers adopt orphaned symbolizers. A zombie still
        // counts as a group member on Linux. Bound each batch so we keep
        // polling cancellation and the deadline even with many descendants.
        #[cfg(target_os = "linux")]
        for _ in 0..1024 {
            let group = self.group_id()?;
            // SAFETY: only called after try_wait reaped the leader. A group
            // less than -1 selects only our own children in this invocation's
            // group. A null status pointer discards the unused exit status.
            if unsafe { libc::waitpid(group, std::ptr::null_mut(), libc::WNOHANG) } <= 0 {
                break;
            }
        }
        // macOS returns EPERM for a group with only zombies. It still
        // exists, so wait within the budget instead of declaring it empty.
        match self.signal_group(0) {
            Err(libc::EPERM) => Ok(true),
            Err(_) => Err("could not inspect the supervised process group".into()),
            Ok(present) => Ok(present),
        }
    }

    fn group_id(&self) -> Result<i32> {
        let pid = self.child.id();
        if pid <= 1 || pid > i32::MAX as u32 {
            return Err("invalid child process group".into());
        }
        Ok(-(pid as i32))
    }

    fn signal_group(&self, signal: i32) -> std::result::Result<bool, i32> {
        let group = self.group_id().map_err(|_| libc::EINVAL)?;
        // SAFETY: group is the negated ID of the group started for this
        // invocation, never -1 or 0. Signal 0 only queries existence.
        if unsafe { libc::kill(group, signal) } == 0 {
            Ok(true)
        } else {
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::ESRCH) => Ok(false),
                code => Err(code.unwrap_or(libc::EIO)),
            }
        }
    }

    fn kill_group(&mut self) -> Result<bool> {
        self.cleaned = true;
        self.signal_group(libc::SIGKILL)
            .map_err(|_| "could not signal the supervised process group".into())
    }

    fn stop(&mut self) -> Result<ExitStatus> {
        // A leader can leave its own group. Always signal both, even when
        // one signal fails. Child::kill will not signal a reaped child.
        let group = self.kill_group();
        let leader = self.child.kill();
        let until = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(status) = self.child.try_wait().map_err(|e| e.to_string())? {
                group?;
                if let Err(error) = leader {
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        return Err("could not stop the supervised process".into());
                    }
                }
                return Ok(status);
            }
            if Instant::now() >= until {
                return Err(
                    "could not reap the supervised process before the cleanup deadline".into(),
                );
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

// After the leader exits, macOS can report EPERM for a zombie-only group.
// Do not claim that helpers were stopped without a successful signal.
// Preserve the original stop reason for cancellation, timeout and output
// limits. Those remain true even if no live process received a signal.
fn after_group_stop(reason: Termination, signalled: bool) -> Termination {
    match (reason, signalled) {
        (Termination::DescendantsTerminated, false) => Termination::DescendantsEscaped,
        _ => reason,
    }
}

impl Drop for ChildGroup {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = self.stop();
        }
    }
}

// Mark inherited descriptors in the child. Closing them immediately could
// break the internal pipe Rust uses to return an exec failure. The parent
// (including other callers of the engine) keeps its original descriptor flags.
#[cfg(target_os = "linux")]
fn protect_descriptors(command: &mut Command) -> Result<()> {
    let parent = std::process::id();
    // SAFETY: between fork and exec we only use raw syscalls with integer
    // arguments on this child, getppid and errno. A kernel without
    // CLOSE_RANGE_CLOEXEC must fail before executing the tool.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            // Close the race with the supervisor dying before prctl.
            if libc::getppid() as u32 != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) == 0
            {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn protect_descriptors(command: &mut Command) -> Result<()> {
    // The soft descriptor limit can be lowered below an inherited descriptor.
    // Use the kernel's per-process limit rather than the current soft limit.
    let mut mib = [libc::CTL_KERN, libc::KERN_MAXFILESPERPROC];
    let mut limit = 0i32;
    let mut size = size_of_val(&limit);
    // SAFETY: mib has two initialized elements, limit owns size writable bytes,
    // and the null new-value pointer makes this a read-only sysctl.
    let result = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            (&raw mut limit).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 || size != size_of_val(&limit) || !(3..=1_048_576).contains(&limit) {
        return Err("cannot establish a bounded descriptor range".into());
    }
    // SAFETY: after fork only fcntl and errno are needed. The loop is
    // bounded. F_SETFD operates on the child's descriptors and takes an
    // integer flag. Slots with no open descriptor return EBADF.
    unsafe {
        command.pre_exec(move || {
            for fd in 3..limit {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EBADF) {
                        return Err(error);
                    }
                }
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn protect_descriptors(_: &mut Command) -> Result<()> {
    Err("cannot protect inherited descriptors on this platform".into())
}

fn nonblocking(fd: i32) -> Result<()> {
    // fcntl only changes flags on a live pipe owned by this process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

fn drain(
    reader: &mut impl Read,
    output: &mut Vec<u8>,
    total: &mut usize,
    limit: usize,
    truncated: &mut bool,
) -> Result<bool> {
    let mut buffer = [0u8; 8192];
    // Bounded work per pipe keeps deadlines and cancellation responsive under a flood.
    for _ in 0..16 {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                let keep = n.min(limit.saturating_sub(*total));
                output.extend_from_slice(&buffer[..keep]);
                *total += keep;
                if keep != n {
                    *truncated = true;
                    return Ok(false);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("reading process output: {e}")),
        }
    }
    Ok(false)
}

pub struct Invocation<'a> {
    pub program: &'a Path,
    pub args: &'a [String],
    pub cwd: &'a Path,
    pub stdin: Option<File>,
    /// The complete environment of the child, apart from HOME and TMPDIR,
    /// which always point inside `cwd`. Nothing is inherited.
    pub env: &'a BTreeMap<String, String>,
    pub isolation: &'a Isolation,
    pub timeout_ms: u64,
    pub output_bytes: usize,
}

impl Finished {
    /// A process that never ran, or that the supervisor could not observe.
    fn without_process(termination: Termination, message: String) -> Self {
        Self {
            result: ProcessResult {
                termination,
                exit_code: None,
                signal: None,
                duration_ms: 0,
                captured_bytes: message.len(),
                output_truncated: false,
            },
            pid: None,
            stdout: Vec::new(),
            stderr: message.into_bytes(),
        }
    }

    /// A result for work the supervisor could not start or observe. The
    /// supervisor's message takes the place of standard error.
    pub fn supervisor_error(error: String) -> Self {
        Self::without_process(Termination::SupervisorError, error)
    }
}

/// Run under the supervisor; a failure to start or observe the process is
/// recorded as `supervisor_error` instead of being lost.
pub fn execute(invocation: Invocation<'_>, cancelled: &AtomicBool) -> Finished {
    run(invocation, cancelled).unwrap_or_else(Finished::supervisor_error)
}

pub fn run(invocation: Invocation<'_>, cancelled: &AtomicBool) -> Result<Finished> {
    let start = Instant::now();
    if cancelled.load(Ordering::Acquire) {
        return Ok(Finished::without_process(
            Termination::Cancelled,
            String::new(),
        ));
    }
    let mut command = Command::new(invocation.program);
    command
        .args(invocation.args)
        .current_dir(invocation.cwd)
        .env_clear()
        .envs(invocation.env)
        .env("HOME", invocation.cwd.join("home"))
        .env("TMPDIR", invocation.cwd.join("tmp"))
        .stdin(match invocation.stdin {
            Some(input) => Stdio::from(input),
            None => Stdio::null(),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    protect_descriptors(&mut command)?;
    invocation.isolation.apply(&mut command)?;
    let mut group = ChildGroup::spawn(command)
        .map_err(|e| format!("starting {}: {e}", invocation.program.display()))?;
    let mut stdout_pipe = group.child.stdout.take().ok_or("stdout pipe missing")?;
    let mut stderr_pipe = group.child.stderr.take().ok_or("stderr pipe missing")?;
    nonblocking(stdout_pipe.as_raw_fd())?;
    nonblocking(stderr_pipe.as_raw_fd())?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut captured_bytes = 0;
    let mut truncated = false;
    let mut termination = Termination::Exited;
    let status;
    loop {
        drain(
            &mut stdout_pipe,
            &mut stdout,
            &mut captured_bytes,
            invocation.output_bytes,
            &mut truncated,
        )?;
        drain(
            &mut stderr_pipe,
            &mut stderr,
            &mut captured_bytes,
            invocation.output_bytes,
            &mut truncated,
        )?;
        if cancelled.load(Ordering::Acquire) {
            termination = Termination::Cancelled;
        } else if truncated {
            termination = Termination::OutputLimit;
        } else if start.elapsed() >= Duration::from_millis(invocation.timeout_ms) {
            termination = Termination::TimedOut;
        }
        if termination != Termination::Exited {
            status = group.stop()?;
            break;
        }
        if group.leader_exited()? {
            // Hold the leader until all decisions that may require a signal
            // have been made. A zombie leader can itself count as a member,
            // so membership checks belong after the last possible signal.
            let deadline = start + Duration::from_millis(invocation.timeout_ms);
            let until = (Instant::now() + Duration::from_millis(200)).min(deadline);
            loop {
                let out_done = drain(
                    &mut stdout_pipe,
                    &mut stdout,
                    &mut captured_bytes,
                    invocation.output_bytes,
                    &mut truncated,
                )?;
                let err_done = drain(
                    &mut stderr_pipe,
                    &mut stderr,
                    &mut captured_bytes,
                    invocation.output_bytes,
                    &mut truncated,
                )?;
                let closed = group.liveness_closed()?;
                let now = Instant::now();
                if cancelled.load(Ordering::Acquire) {
                    termination = Termination::Cancelled;
                } else if truncated {
                    termination = Termination::OutputLimit;
                } else if now >= deadline {
                    termination = Termination::TimedOut;
                } else if closed && out_done && err_done {
                    break;
                } else if now >= until {
                    termination = if closed {
                        Termination::OutputIncomplete
                    } else {
                        Termination::DescendantsTerminated
                    };
                } else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                termination = after_group_stop(termination, matches!(group.kill_group(), Ok(true)));
                break;
            }
            status = group.reap()?;
            if termination == Termination::Exited {
                // A symbolizer can close its descriptors just before exit.
                // Reap adopted members without ever sending another signal.
                while group.has_members()? {
                    if cancelled.load(Ordering::Acquire) {
                        termination = Termination::Cancelled;
                        break;
                    }
                    if Instant::now() >= until {
                        termination = Termination::DescendantsEscaped;
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                if termination == Termination::Exited && Instant::now() >= deadline {
                    termination = Termination::TimedOut;
                }
            } else if termination == Termination::DescendantsTerminated {
                let settle = Instant::now() + Duration::from_millis(100);
                while !group.liveness_closed()? {
                    if Instant::now() >= settle {
                        termination = Termination::DescendantsEscaped;
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    // Capture the tail after terminating a process, still within the same byte cap.
    if termination != Termination::Exited {
        // On Linux an adopted helper killed along with its leader may
        // take another scheduling turn to become waitable. Limit the
        // cleanup time and collect only members of this invocation.
        #[cfg(target_os = "linux")]
        {
            let until = Instant::now() + Duration::from_millis(200);
            while group.has_members()? && Instant::now() < until {
                thread::sleep(Duration::from_millis(5));
            }
        }
        let _ = drain(
            &mut stdout_pipe,
            &mut stdout,
            &mut captured_bytes,
            invocation.output_bytes,
            &mut truncated,
        )?;
        let _ = drain(
            &mut stderr_pipe,
            &mut stderr,
            &mut captured_bytes,
            invocation.output_bytes,
            &mut truncated,
        )?;
    }
    Ok(Finished {
        result: ProcessResult {
            termination,
            exit_code: status.code(),
            signal: status.signal(),
            duration_ms: start.elapsed().as_millis().min(u64::MAX as u128) as u64,
            captured_bytes,
            output_truncated: truncated,
        },
        pid: Some(group.child.id()),
        stdout,
        stderr,
    })
}

impl ProcessResult {
    pub fn succeeded(&self) -> bool {
        self.termination == Termination::Exited
            && self.exit_code == Some(0)
            && !self.output_truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_group_cannot_erase_a_capture_limit_or_confirm_cleanup() {
        use Termination::*;
        for reason in [OutputLimit, TimedOut, Cancelled, OutputIncomplete] {
            assert_eq!(after_group_stop(reason, false), reason);
        }
        assert_eq!(
            after_group_stop(DescendantsTerminated, false),
            DescendantsEscaped
        );
        assert_eq!(
            after_group_stop(DescendantsTerminated, true),
            DescendantsTerminated
        );
    }

    #[test]
    fn observing_exit_leaves_the_leader_waitable_until_cleanup() {
        let mut command = Command::new("/usr/bin/true");
        command.process_group(0);
        protect_descriptors(&mut command).unwrap();
        let mut group = ChildGroup::spawn(command).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while !group.leader_exited().unwrap() {
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(5));
        }
        assert!(group.leader_exited().unwrap());
        assert!(!group.cleaned);
        assert!(group.reap().unwrap().success());
        assert!(group.cleaned);
    }
}
