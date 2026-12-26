use crate::{Result, isolation::Isolation};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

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
    cleaned: bool,
}

impl ChildGroup {
    fn has_members(&self) -> bool {
        let pid = self.child.id();
        if pid <= 1 || pid > i32::MAX as u32 {
            return false;
        }
        let group = -(pid as i32);
        // PID 1 and subreapers adopt orphaned symbolizers. A zombie still
        // counts as a group member on Linux. Bound each batch so we keep
        // polling cancellation and the deadline even with many descendants.
        #[cfg(target_os = "linux")]
        for _ in 0..1024 {
            // SAFETY: only called after try_wait reaped the leader. A group
            // less than -1 selects only our own children in this invocation's
            // group. A null status pointer discards the unused exit status.
            if unsafe { libc::waitpid(group, std::ptr::null_mut(), libc::WNOHANG) } <= 0 {
                break;
            }
        }
        // SAFETY: group is the negated process group ID of our child.
        // Signal 0 only queries existence.
        unsafe { libc::kill(group, 0) == 0 }
    }

    fn kill_group(&mut self) -> bool {
        if self.cleaned {
            return false;
        }
        self.cleaned = true;
        // Each child starts a new process group whose ID is its PID. Never signal
        // the supervisor's own group. Killing the group also closes inherited pipes.
        let pid = self.child.id();
        if pid > 1 && pid <= i32::MAX as u32 {
            return unsafe { libc::kill(-(pid as i32), libc::SIGKILL) == 0 };
        }
        false
    }
}

impl Drop for ChildGroup {
    fn drop(&mut self) {
        self.kill_group();
        let _ = self.child.wait();
    }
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
    pub stdin: Option<&'a Path>,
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
            Some(path) => Stdio::from(File::open(path).map_err(|e| e.to_string())?),
            None => Stdio::null(),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    invocation.isolation.apply(&mut command)?;
    let mut group = ChildGroup {
        cleaned: false,
        child: command
            .spawn()
            .map_err(|e| format!("starting {}: {e}", invocation.program.display()))?,
    };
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
            group.kill_group();
            status = group.child.wait().map_err(|e| e.to_string())?;
            break;
        }
        if let Some(exit) = group.child.try_wait().map_err(|e| e.to_string())? {
            status = exit;
            // Sanitizer symbolizers can exit just after the instrumented process.
            // Allow a bounded drain/reap interval, without extending its deadline.
            let until = (Instant::now() + Duration::from_millis(200))
                .min(start + Duration::from_millis(invocation.timeout_ms));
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
                if truncated {
                    termination = Termination::OutputLimit;
                    group.kill_group();
                    break;
                }
                if cancelled.load(Ordering::Acquire) {
                    termination = Termination::Cancelled;
                    group.kill_group();
                    break;
                }
                if out_done && err_done && !group.has_members() {
                    group.cleaned = true;
                    break;
                }
                if Instant::now() >= until {
                    if group.kill_group() {
                        termination = Termination::DescendantsTerminated;
                    } else if !out_done || !err_done {
                        termination = Termination::OutputIncomplete;
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    // Capture the tail after terminating a process, still within the same byte cap.
    if termination != Termination::Exited {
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
