//! Identity of the local tools a run depends on, and the environment its
//! children receive. Tools are named by absolute path in the configuration;
//! nothing is looked up through the caller's PATH.
//!
//! A registered compiler path is not always the compiler: on macOS
//! `/usr/bin/clang` is a small shim that runs the driver of the selected
//! Xcode, and package managers install links. The driver is therefore asked
//! which executable it is, and that file is fingerprinted as well.
use crate::{
    Result,
    isolation::Isolation,
    process::{self, Invocation, Termination},
    trace::Trace,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

/// Optional tools a configuration may register. An operation identifies only
/// the tools it uses.
pub const KNOWN_TOOLS: [&str; 5] = [
    "llvm-symbolizer",
    "llvm-profdata",
    "llvm-cov",
    "clang-tidy",
    "cbmc",
];

/// Largest executable that is fingerprinted.
pub const TOOL_BYTES: u64 = 512 * 1024 * 1024;
/// Longest a tool may take to answer one question about itself. Answers
/// take milliseconds; the first start of a program on a busy machine can
/// take seconds, and a slow answer is not a wrong compiler.
const PROBE_TIMEOUT_MS: u64 = 30_000;
const PROBE_OUTPUT_BYTES: usize = 16_384;
/// Longest version text that is recorded.
pub const VERSION_BYTES: usize = 512;
const CHANGED: &str = "changed during execution; evidence was not published";

/// A registered helper tool, such as `llvm-symbolizer`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub path: PathBuf,
    pub sha256: String,
    /// What `--version` printed, as one bounded line of printable ASCII.
    pub version: String,
}

/// The registered compiler and the driver executable it runs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Compiler {
    /// The path registered in the configuration.
    pub path: PathBuf,
    /// SHA-256 of the registered file, which may be a shim or a wrapper.
    pub sha256: String,
    /// What `--version` printed, as one bounded line of printable ASCII.
    pub version: String,
    /// The driver the registered path runs, from `-print-prog-name=clang`.
    pub resolved_path: PathBuf,
    /// SHA-256 of the resolved driver.
    pub resolved_sha256: String,
    /// The default target triple, from `-dumpmachine`.
    pub target: String,
    /// Where builtin headers and sanitizer runtimes come from, from
    /// `-print-resource-dir`.
    pub resource_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    pub compiler: Compiler,
    /// Registered tools this operation used, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, Tool>,
}

/// The environment every child starts from. Profiles add their sanitizer
/// options; nothing is inherited from the caller.
pub fn base_environment() -> BTreeMap<String, String> {
    [
        ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value.into()))
    .collect()
}

/// SHA-256 of an opened regular file of at most [`TOOL_BYTES`], as lowercase
/// hex. The caller chooses how the file is opened (for example without
/// following a link).
pub fn sha256_of(mut file: File) -> Result<String> {
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > TOOL_BYTES {
        return Err("expected a regular file no larger than 512 MiB".into());
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    let mut read = 0u64;
    loop {
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        read += n as u64;
        if read > TOOL_BYTES {
            return Err("file grew beyond its size limit while it was read".into());
        }
        hasher.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn sha256_path(path: &Path) -> Result<String> {
    // Follow compiler symlinks, but never wait for a FIFO writer if a path
    // changes between the probe and this open. sha256_of checks the opened file.
    File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())
        .and_then(sha256_of)
        .map_err(|e| format!("fingerprinting toolchain executable: {e}"))
}

/// Only the wire form is checked when reading historical evidence. A fresh
/// probe also checks the type of the file on the current host.
pub(crate) fn valid_probe_path(path: &Path) -> bool {
    path.is_absolute()
        && path.to_str().is_some_and(|s| {
            s.len() <= 1024 && s.bytes().all(|c| c == b' ' || c.is_ascii_graphic())
        })
}

pub(crate) fn valid_triple(triple: &str) -> bool {
    (1..=128).contains(&triple.len())
        && triple
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.+".contains(&c))
}

/// The supervised, bounded way this module asks a tool about itself.
struct Probe<'a> {
    work: &'a Path,
    isolation: &'a Isolation,
    cancel: &'a AtomicBool,
    trace: &'a mut Trace,
}

impl Probe<'_> {
    /// Standard output, or only the process facts when the probe did not
    /// succeed. The process facts go to the trace either way.
    fn ask(
        &mut self,
        program: &Path,
        argument: &str,
    ) -> Result<std::result::Result<String, String>> {
        let args = vec![argument.to_string()];
        let answer = process::run(
            Invocation {
                program,
                args: &args,
                cwd: self.work,
                stdin: None,
                env: &base_environment(),
                isolation: self.isolation,
                timeout_ms: PROBE_TIMEOUT_MS,
                output_bytes: PROBE_OUTPUT_BYTES,
            },
            self.cancel,
        )?;
        self.trace.process(&answer.result)?;
        // A cancelled question says nothing about the tool that was asked.
        if answer.result.termination == Termination::Cancelled {
            return Err("cancelled before the toolchain was identified".into());
        }
        let stdout = String::from_utf8_lossy(&answer.stdout);
        Ok(if answer.result.succeeded() && !stdout.trim().is_empty() {
            // Remove only the line terminator. Trimming paths could
            // silently change which file gets fingerprinted.
            Ok(stdout.strip_suffix('\n').unwrap_or(&stdout).to_owned())
        } else {
            let facts = answer.result;
            Err(match (facts.exit_code, facts.signal) {
                (Some(code), _) => format!("({}) exit code {code}", facts.termination),
                (_, Some(signal)) => format!("({}) signal {signal}", facts.termination),
                _ => format!("({})", facts.termination),
            })
        })
    }

    /// What a tool says about its version, in the form that is recorded.
    fn version(&mut self, program: &Path) -> Result<std::result::Result<String, String>> {
        Ok(self
            .ask(program, "--version")?
            .map(|answer| printable(&answer)))
    }

    /// An answer that must be one line naming an absolute path.
    fn path(&mut self, program: &Path, argument: &str) -> Result<PathBuf> {
        let answer = self
            .ask(program, argument)?
            .map_err(|failure| format!("compiler did not answer {argument} {failure}"))?;
        let path = PathBuf::from(&answer);
        if !valid_probe_path(&path)
            || !match argument {
                "-print-prog-name=clang" => path.is_file(),
                "-print-resource-dir" => path.is_dir(),
                _ => false,
            }
        {
            return Err(format!(
                "compiler did not answer {argument} with an absolute path of the required type"
            ));
        }
        Ok(path)
    }

    fn compiler(&mut self, registered: &Path) -> Result<Compiler> {
        let version = match self.version(registered)? {
            Ok(version) if version.to_ascii_lowercase().contains("clang") => version,
            Ok(_) => {
                return Err(
                    "compiler must successfully identify itself as Clang (exited): its version does not name Clang"
                        .into(),
                );
            }
            Err(failure) => {
                return Err(format!(
                    "compiler must successfully identify itself as Clang {failure}"
                ));
            }
        };
        let resolved_path = self.path(registered, "-print-prog-name=clang")?;
        let target = self
            .ask(registered, "-dumpmachine")?
            .map_err(|failure| format!("compiler did not answer -dumpmachine {failure}"))?;
        if !valid_triple(&target) {
            return Err("compiler did not answer -dumpmachine with a target triple".into());
        }
        let resource_dir = self.path(registered, "-print-resource-dir")?;
        let sha256 = sha256_path(registered)?;
        let resolved_sha256 = if same_file(registered, &resolved_path) {
            sha256.clone()
        } else {
            sha256_path(&resolved_path)?
        };
        Ok(Compiler {
            path: registered.to_path_buf(),
            sha256,
            version,
            resolved_path,
            resolved_sha256,
            target,
            resource_dir,
        })
    }

    fn tool(&mut self, name: &str, path: &Path) -> Result<Tool> {
        let version = self.version(path)?.map_err(|failure| {
            format!("registered tool {name} did not report a version {failure}")
        })?;
        Ok(Tool {
            path: path.to_path_buf(),
            sha256: sha256_path(path)?,
            version,
        })
    }
}

/// A tool's answer as one bounded line of printable ASCII: lines joined with
/// `; `, any other byte shown as `?`. Version text is written by a local
/// tool, and it is stored in reports that other programs and AI agents read.
fn printable(answer: &str) -> String {
    let mut text = String::new();
    for line in answer
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if !text.is_empty() {
            text.push_str("; ");
        }
        text.extend(line.chars().map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        }));
        if text.len() >= VERSION_BYTES {
            text.truncate(VERSION_BYTES);
            break;
        }
    }
    text
}

/// Whether two paths name one file once links are followed.
fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

impl Toolchain {
    /// Identify the compiler and the registered tools named in `used`.
    /// A used tool that is not registered is an error for the caller to
    /// prevent: checks only name tools their definition found in the catalog.
    pub fn identify(
        compiler: &Path,
        registered: &BTreeMap<String, PathBuf>,
        used: &[&str],
        work: &Path,
        isolation: &Isolation,
        cancel: &AtomicBool,
        trace: &mut Trace,
    ) -> Result<Self> {
        let mut probe = Probe {
            work,
            isolation,
            cancel,
            trace,
        };
        let compiler = probe.compiler(compiler)?;
        let mut tools = BTreeMap::new();
        for name in used {
            let path = registered
                .get(*name)
                .ok_or_else(|| format!("tool {name} is not registered in the configuration"))?;
            tools.insert((*name).to_string(), probe.tool(name, path)?);
        }
        Ok(Self { compiler, tools })
    }

    /// Fingerprint the same files again after they were used. A compiler or
    /// tool that was replaced while the run was in progress means the saved
    /// identity does not describe what produced the evidence.
    pub fn verify_unchanged(&self) -> Result<()> {
        let compiler = &self.compiler;
        let registered = sha256_path(&compiler.path)?;
        let resolved = if same_file(&compiler.path, &compiler.resolved_path) {
            registered.clone()
        } else {
            sha256_path(&compiler.resolved_path)?
        };
        if registered != compiler.sha256 || resolved != compiler.resolved_sha256 {
            return Err(format!("compiler {CHANGED}"));
        }
        for (name, tool) in &self.tools {
            if sha256_path(&tool.path)? != tool.sha256 {
                return Err(format!("registered tool {name} {CHANGED}"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn version_text_is_one_bounded_printable_line() {
        assert_eq!(
            printable(
                "Apple clang version 21.0.0 (clang-2100.0.123.102)\nTarget: arm64-apple-darwin25.5.0\n\n  Thread model: posix\n"
            ),
            "Apple clang version 21.0.0 (clang-2100.0.123.102); Target: arm64-apple-darwin25.5.0; Thread model: posix"
        );
        // Control characters, escapes and non-ASCII text never reach a report.
        assert_eq!(
            printable("clang \u{1b}[2J\u{7}v\u{202e}1\ttab\r\nnext\u{0}"),
            "clang ?[2J?v?1?tab; next?"
        );
        let long = printable(&"clang version 1\n".repeat(200));
        assert_eq!(long.len(), VERSION_BYTES);
        assert!(long.bytes().all(|c| c == b' ' || c.is_ascii_graphic()));
        assert_eq!(printable("\n \n"), "");
    }

    #[test]
    fn fingerprints_are_bounded_to_regular_files_and_detect_replacement() {
        let scratch = tempfile::tempdir().unwrap();
        let tool = scratch.path().join("tool");
        fs::write(&tool, b"first").unwrap();
        assert_eq!(sha256_path(&tool).unwrap(), crate::digest(b"first"));
        assert!(sha256_path(scratch.path()).is_err());
        assert!(sha256_path(&scratch.path().join("missing")).is_err());
        let identity = |sha256: String| Compiler {
            path: tool.clone(),
            sha256: sha256.clone(),
            version: "clang".into(),
            resolved_path: tool.clone(),
            resolved_sha256: sha256,
            target: "t".into(),
            resource_dir: scratch.path().into(),
        };
        let mut toolchain = Toolchain {
            compiler: identity(crate::digest(b"first")),
            tools: BTreeMap::new(),
        };
        toolchain.verify_unchanged().unwrap();
        toolchain.tools.insert(
            "llvm-symbolizer".into(),
            Tool {
                path: tool.clone(),
                sha256: crate::digest(b"other"),
                version: "1".into(),
            },
        );
        assert_eq!(
            toolchain.verify_unchanged().unwrap_err(),
            "registered tool llvm-symbolizer changed during execution; evidence was not published"
        );
        fs::write(&tool, b"second").unwrap();
        assert_eq!(
            toolchain.verify_unchanged().unwrap_err(),
            "compiler changed during execution; evidence was not published"
        );
    }

    #[test]
    fn fingerprinting_a_fifo_never_waits_for_a_writer() {
        let scratch = tempfile::tempdir().unwrap();
        let fifo = scratch.path().join("tool");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        // Keep a regression from blocking the entire test executable.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(sha256_path(&fifo)).unwrap());
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(result.is_err());
    }

    #[test]
    fn the_base_environment_is_fixed_and_minimal() {
        let environment = base_environment();
        let keys: Vec<&str> = environment.keys().map(String::as_str).collect();
        assert_eq!(keys, ["LANG", "LC_ALL", "PATH"]);
        assert_eq!(environment["PATH"], "/usr/bin:/bin:/usr/sbin:/sbin");
    }
}
