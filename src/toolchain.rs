//! Identity of the local tools a run depends on, and the environment its
//! children receive. Tools are named by absolute path in the configuration;
//! nothing is looked up through the caller's PATH.
use crate::{
    Result,
    isolation::Isolation,
    process::{self, Invocation},
    trace::Trace,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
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

const TOOL_BYTES: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub path: PathBuf,
    pub sha256: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    pub compiler: Tool,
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

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|e| format!("tool: {e}"))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > TOOL_BYTES as u64 {
        return Err("a registered tool must be a regular file no larger than 512 MiB".into());
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65_536];
    let mut read = 0usize;
    loop {
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        read += n;
        if read > TOOL_BYTES {
            return Err("a registered tool grew beyond its size limit".into());
        }
        hasher.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Ask a tool for its version under the supervisor and fingerprint its file.
/// `require` is a lowercase word the version text must contain.
fn identify(
    path: &Path,
    require: Option<&str>,
    work: &Path,
    isolation: &Isolation,
    cancel: &AtomicBool,
    trace: &mut Trace,
) -> Result<Tool> {
    let args = vec!["--version".into()];
    let environment = base_environment();
    let version = process::run(
        Invocation {
            program: path,
            args: &args,
            cwd: work,
            stdin: None,
            env: &environment,
            isolation,
            timeout_ms: 5000,
            output_bytes: 16_384,
        },
        cancel,
    )?;
    trace.process(&version)?;
    let identified = version.succeeded()
        && !version.stdout.trim().is_empty()
        && require.is_none_or(|word| version.stdout.to_ascii_lowercase().contains(word));
    if !identified {
        return Err(match require {
            Some("clang") => format!(
                "compiler must successfully identify itself as Clang ({}): {}",
                version.termination, version.stderr
            ),
            _ => format!(
                "registered tool did not report a version ({}): {}",
                version.termination, version.stderr
            ),
        });
    }
    Ok(Tool {
        path: path.to_path_buf(),
        sha256: sha256_file(path)?,
        version: version.stdout.trim().into(),
    })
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
        let compiler = identify(compiler, Some("clang"), work, isolation, cancel, trace)?;
        let mut tools = BTreeMap::new();
        for name in used {
            let path = registered
                .get(*name)
                .ok_or_else(|| format!("tool {name} is not registered in the configuration"))?;
            tools.insert(
                (*name).to_string(),
                identify(path, None, work, isolation, cancel, trace)?,
            );
        }
        Ok(Self { compiler, tools })
    }
}
