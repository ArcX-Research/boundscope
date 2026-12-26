//! Saved evidence: the report format, the staging directory a run fills, the
//! store that publishes and re-verifies reports, and the lock that marks a
//! run as live.
use crate::{
    Result,
    checks::{ComparisonDetail, Evidence, Plan},
    config::{FILE_BYTES, TOTAL_SOURCE_BYTES, Target, relative_path},
    digest,
    files::{Directory, rename_new},
    isolation::{Isolation, IsolationFacts, Policy},
    json,
    model::{Execution, Limitation, OperationKind, Outcome},
    report_v1,
    stream::{StreamPage, StreamRecord, StreamRef},
    toolchain::{self, Toolchain},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr},
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

pub const SCHEMA: &str = "boundscope.report.v2";
pub const DEFINITION_FORMAT: &str = "boundscope.definition.v1";
pub const REPORT_BYTES: usize = 64 * 1024 * 1024;
/// One evidence file, and all evidence files of one report.
pub const EVIDENCE_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const EVIDENCE_BYTES: usize = 256 * 1024 * 1024;
pub const EVIDENCE_FILES: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFile {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
}

/// Everything that decides what a run does, fixed before anything executes.
/// A retest is accepted only when its definition has the same digest.
///
/// The digest covers the canonical JSON of the definition as it is stored
/// ([`definition_digest`]), not a re-serialization of these types. A field
/// added later must therefore be left out when it holds its default, so that
/// existing definitions keep their digest and stay comparable.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub format: String,
    pub operation: OperationKind,
    pub target: Target,
    /// One snapshot digest per protected path, in declaration order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_sha256: Vec<String>,
    pub toolchain: Toolchain,
    pub plan: Plan,
    pub isolation: Policy,
}

/// SHA-256 over the canonical form ([`json::canonical`]) of a definition
/// value: its members sorted, nothing between tokens, integers only.
pub fn definition_digest(definition: &Value) -> Result<String> {
    json::canonical(definition).map(|bytes| digest(&bytes))
}

impl Definition {
    /// The digest this definition has once it is stored.
    pub fn sha256(&self) -> Result<String> {
        definition_digest(&serde_json::to_value(self).map_err(|e| e.to_string())?)
    }
}

/// What the store held under a comparison's baseline ID when the report was
/// read. A fact about the store at that moment: it is never saved with a
/// report, and a saved report that states it is refused.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Baseline {
    /// The baseline is in the store, passes verification, has the same
    /// definition, and yields exactly the saved comparison.
    Verified,
    /// No report with that ID is in the store. The comparison was checked
    /// against this report's own evidence only.
    Absent,
    /// An entry with that ID is in the store and cannot be read or does not
    /// pass verification. The comparison was checked against this report's
    /// own evidence only.
    Unreadable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub baseline_report_id: String,
    /// Set by the store whenever it reads the report.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Baseline>,
    pub detail: ComparisonDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema: String,
    pub id: String,
    pub trace_id: String,
    pub created_unix_ms: u64,
    pub tool_version: String,
    pub platform: Platform,
    pub definition: Definition,
    pub definition_sha256: String,
    pub isolation: IsolationFacts,
    /// Where the evidence directory was while the run executed. Saved logs and
    /// arguments name files below this path; the same files now sit beside
    /// this report.
    pub snapshot_at_execution: PathBuf,
    /// Every evidence file, with its size and SHA-256.
    pub files: Vec<SnapshotFile>,
    pub evidence: Evidence,
    pub outcome: Outcome,
    pub execution: Execution,
    pub comparison: Option<Comparison>,
    /// What this result does not establish, as codes.
    pub limitations: Vec<Limitation>,
}

impl Report {
    /// A retest can establish unchanged files only against a verified
    /// baseline. This is a fact about the store at the time of the read.
    pub(crate) fn protected_files(&self) -> &'static str {
        if self.definition.target.protected.is_empty() {
            "none_declared"
        } else {
            match &self.comparison {
                None => "recorded",
                Some(comparison) if comparison.baseline == Some(Baseline::Verified) => "unchanged",
                Some(_) => "unverified",
            }
        }
    }

    /// The compact form returned to agents; `get_report` has the full record.
    pub fn summary(&self) -> Value {
        let mut summary = self.evidence.summarize(self);
        for (key, value) in [
            ("schema", json!(self.schema)),
            ("id", json!(self.id)),
            ("trace_id", json!(self.trace_id)),
            ("target", json!(self.definition.target.id)),
            ("operation", json!(self.definition.operation)),
            ("created_unix_ms", json!(self.created_unix_ms)),
            ("outcome", json!(self.outcome)),
            ("execution", json!(self.execution)),
            ("comparison", json!(self.comparison)),
            ("protected_files", json!(self.protected_files())),
            (
                "protected_count",
                json!(self.definition.target.protected.len()),
            ),
            ("limitations", json!(self.limitations)),
        ] {
            summary.insert(key.into(), value);
        }
        Value::Object(summary)
    }
}

pub fn valid_report_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Reports and traces record values generated by the build. Check the
/// wire form without requiring the reader to run on the same host.
pub(crate) fn valid_origin(version: &str, os: &str, architecture: &str) -> bool {
    version.len() <= 32
        && version.split('.').count() == 3
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && matches!(os, "linux" | "macos")
        && (1..=32).contains(&architecture.len())
        && architecture
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_root(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().len() <= 4096
        && path
            .to_str()
            .is_some_and(|s| !s.chars().any(char::is_control))
}

fn valid_tools(tools: &Toolchain) -> bool {
    let version = |s: &str| {
        (1..=toolchain::VERSION_BYTES).contains(&s.len())
            && s.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
    };
    let compiler = &tools.compiler;
    toolchain::valid_probe_path(&compiler.path)
        && toolchain::valid_probe_path(&compiler.resolved_path)
        && toolchain::valid_probe_path(&compiler.resource_dir)
        && toolchain::valid_triple(&compiler.target)
        && version(&compiler.version)
        && compiler.version.to_ascii_lowercase().contains("clang")
        && valid_digest(&compiler.sha256)
        && valid_digest(&compiler.resolved_sha256)
        && tools.tools.iter().all(|(name, tool)| {
            toolchain::KNOWN_TOOLS.contains(&name.as_str())
                && toolchain::valid_probe_path(&tool.path)
                && version(&tool.version)
                && valid_digest(&tool.sha256)
        })
}

/// Fails unless `path` is a real directory that only the current user can use.
fn check_private(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // geteuid reads the current effective user ID and has no pointer arguments.
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
    {
        return Err(format!(
            "{} must be a directory owned by you with mode 0700 (no group/other access)",
            path.display()
        ));
    }
    Ok(())
}

/// Create `path` (and missing parents) as a private directory, or accept an
/// existing one that already is private.
pub fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    check_private(path)
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| e.to_string())
}

/// The evidence directory of a run in progress. Every file enters through
/// [`Staging::capture`], which keeps the manifest that the report publishes
/// and later readers verify.
pub struct Staging {
    directory: tempfile::TempDir,
    files: Vec<SnapshotFile>,
    bytes: usize,
}

impl Staging {
    /// A private directory inside the store, so publication is one rename.
    pub fn create(store: &Store) -> Result<Self> {
        Self::create_in(&store.root, false)
    }

    pub(crate) fn create_in(parent: &Path, owned_by_workspace: bool) -> Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix(".evidence-")
            .disable_cleanup(owned_by_workspace)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            directory,
            files: Vec::new(),
            bytes: 0,
        })
    }

    pub fn path(&self) -> &Path {
        self.directory.path()
    }

    pub fn files(&self) -> &[SnapshotFile] {
        &self.files
    }

    /// Save one new evidence file and record it in the manifest. Returns the
    /// file's absolute path. Existing files are never replaced.
    pub fn capture(&mut self, relative: &Path, bytes: &[u8]) -> Result<PathBuf> {
        relative_path(relative)?;
        if relative == Path::new("report.json") {
            return Err("report.json is reserved for the report itself".into());
        }
        if bytes.len() > EVIDENCE_FILE_BYTES
            || self.bytes + bytes.len() > EVIDENCE_BYTES
            || self.files.len() >= EVIDENCE_FILES
        {
            return Err(format!(
                "evidence exceeds its bounds at {}",
                relative.display()
            ));
        }
        let destination = self.path().join(relative);
        self.directory(relative.parent().unwrap_or(Path::new("")))?;
        write_private(&destination, bytes)?;
        self.bytes += bytes.len();
        self.files.push(SnapshotFile {
            path: relative.to_path_buf(),
            sha256: digest(bytes),
            bytes: bytes.len(),
        });
        Ok(destination)
    }

    /// Save one captured stream and return what the report records about it.
    /// A stream that captured nothing gets a record and no file.
    pub fn stream(
        &mut self,
        reference: &StreamRef,
        bytes: &[u8],
        truncated: bool,
    ) -> Result<StreamRecord> {
        let path = reference.path()?;
        if !bytes.is_empty() {
            self.capture(&path, bytes)?;
        }
        Ok(StreamRecord::of(bytes, truncated))
    }

    /// Create a private directory inside the evidence, such as an include root.
    pub fn directory(&self, relative: &Path) -> Result<PathBuf> {
        let destination = self.path().join(relative);
        if !relative.as_os_str().is_empty() {
            relative_path(relative)?;
            private_dir(&destination)?;
        }
        Ok(destination)
    }

    /// Programs under test run with the user's permissions and could rewrite
    /// the snapshot or the output captured so far. Never publish modified
    /// files as original evidence.
    pub fn verify(&self) -> Result<()> {
        self.verify_with_includes(&[])
    }

    /// A target can explicitly declare empty include directories, which
    /// must also be checked for entries outside the manifest.
    pub(crate) fn verify_with_includes(&self, include_dirs: &[PathBuf]) -> Result<()> {
        let evidence = Directory::open(self.path())?;
        for file in &self.files {
            let unchanged = evidence
                .read(&file.path, EVIDENCE_FILE_BYTES)
                .is_ok_and(|bytes| bytes.len() == file.bytes && digest(&bytes) == file.sha256);
            if !unchanged {
                return Err(
                    "snapshot or captured output changed during execution; evidence was not published"
                        .into(),
                );
            }
        }
        verify_directory(&evidence, &self.files, include_dirs, false)
    }
}

/// Derive the exact listing of every directory from the manifest. Declared
/// include directories can be empty. Never descend into a directory discovered
/// on disk. Each listing stops at the expected number of entries plus one.
fn verify_directory(
    root: &Directory,
    files: &[SnapshotFile],
    include_dirs: &[PathBuf],
    published: bool,
) -> Result<()> {
    let includes: Vec<_> = include_dirs
        .iter()
        .map(|dir| Path::new("project").join(dir))
        .collect();
    let mut expected: BTreeMap<&Path, BTreeSet<&OsStr>> = BTreeMap::new();
    let top = expected.entry(Path::new("")).or_default();
    if published {
        top.insert(OsStr::new("report.json"));
    }
    for dir in &includes {
        expected.entry(dir).or_default();
    }
    for path in files.iter().map(|file| &file.path).chain(&includes) {
        relative_path(path).map_err(|_| "invalid evidence path")?;
        for child in path.ancestors() {
            let (Some(parent), Some(name)) = (child.parent(), child.file_name()) else {
                break;
            };
            if !expected.entry(parent).or_default().insert(name) {
                break;
            }
        }
    }
    for (path, names) in expected {
        let subdir;
        let dir = if path.as_os_str().is_empty() {
            root
        } else {
            subdir = root.directory(path)?;
            &subdir
        };
        let (entries, more) = dir.names(names.len())?;
        if more
            || entries.len() != names.len()
            || entries
                .iter()
                .any(|entry| !names.contains(entry.as_os_str()))
        {
            return Err("evidence directory entries differ from the manifest".into());
        }
    }
    Ok(())
}

/// A saved report of either format.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum Saved {
    V1(Box<report_v1::Report>),
    V2(Box<Report>),
}

impl Saved {
    pub fn summary(&self) -> Value {
        match self {
            Self::V1(report) => report.summary(),
            Self::V2(report) => report.summary(),
        }
    }
}

#[derive(Deserialize)]
struct Header {
    schema: String,
}

#[derive(Clone)]
pub struct Store {
    pub root: PathBuf,
}

impl Store {
    /// Create the store if it does not exist yet. For operations that write:
    /// check, retest and the MCP server.
    pub fn create(path: &Path) -> Result<Self> {
        private_dir(path)?;
        let store = Self {
            root: path.canonicalize().map_err(|e| e.to_string())?,
        };
        if crate::cleanup::sweep(&store).is_err() {
            crate::cleanup::warn();
        }
        Ok(store)
    }

    /// Open a store that already exists and create nothing. Commands that
    /// only read use this, so a mistyped path is an error instead of an empty
    /// store.
    pub fn open(path: &Path) -> Result<Self> {
        if let Err(error) = fs::symlink_metadata(path) {
            return Err(if error.kind() == io::ErrorKind::NotFound {
                format!("report store does not exist: {}", path.display())
            } else {
                format!("{}: {error}", path.display())
            });
        }
        check_private(path)?;
        Ok(Self {
            root: path.canonicalize().map_err(|e| e.to_string())?,
        })
    }

    /// Load and verify a report of the current format.
    pub fn load(&self, id: &str) -> Result<Report> {
        match self.load_any(id)? {
            Saved::V2(report) => Ok(*report),
            Saved::V1(_) => Err(format!(
                "report {id} uses schema {}; this operation needs {SCHEMA}",
                report_v1::SCHEMA
            )),
        }
    }

    /// Load and verify a report of any supported format. Errors name the report.
    pub fn load_any(&self, id: &str) -> Result<Saved> {
        self.load_with_bytes(id).map(|(saved, _)| saved)
    }

    /// Bind an export or offline digest to the exact bytes checked by the
    /// reader. Never reopen report.json after checking it.
    pub(crate) fn load_with_bytes(&self, id: &str) -> Result<(Saved, Vec<u8>)> {
        if !valid_report_id(id) {
            return Err("report ID must be 32 lowercase hexadecimal characters".into());
        }
        self.read(id, true)
    }

    /// Read and verify one report. With `baseline`, a retest's comparison is
    /// also held to the baseline it names. The baseline itself is read
    /// without that step, so one call verifies at most two reports.
    fn read(&self, id: &str, baseline: bool) -> Result<(Saved, Vec<u8>)> {
        (|| {
            let dir = Directory::open(&self.root)?.directory(Path::new(id))?;
            let bytes = dir.read(Path::new("report.json"), REPORT_BYTES)?;
            let header: Header =
                serde_json::from_slice(&bytes).map_err(|_| "invalid saved report")?;
            let saved = match header.schema.as_str() {
                report_v1::SCHEMA => {
                    report_v1::load(&dir, id, &bytes).map(|r| Saved::V1(Box::new(r)))
                }
                SCHEMA => {
                    let mut report = verify(&dir, id, &bytes)?;
                    if baseline {
                        self.check_baseline(&mut report)?;
                    }
                    Ok(Saved::V2(Box::new(report)))
                }
                _ => Err("saved report identity/schema mismatch".into()),
            }?;
            Ok((saved, bytes))
        })()
        .map_err(|error: String| format!("report {id}: {error}"))
    }

    /// Hold a retest's comparison to the baseline it names, and record what
    /// the store holds under that name. A baseline that is here and verifies
    /// must have the same definition and yield exactly the saved comparison.
    /// Without one, the comparison rests on the report's own evidence.
    fn check_baseline(&self, report: &mut Report) -> Result<()> {
        let Some(comparison) = &report.comparison else {
            return Ok(());
        };
        let id = &comparison.baseline_report_id;
        let state = match self.read(id, false).map(|(saved, _)| saved) {
            Ok(Saved::V2(baseline)) => {
                if baseline.definition_sha256 != report.definition_sha256 {
                    return Err("saved comparison names a baseline with another definition".into());
                }
                let supported = report
                    .evidence
                    .compare(&report.definition.target, &baseline.evidence);
                if supported.as_ref() != Some(&comparison.detail) {
                    return Err(
                        "saved comparison differs from the one its baseline supports".into(),
                    );
                }
                Baseline::Verified
            }
            // No retest compares against a report of schema v1.
            Ok(Saved::V1(_)) => {
                return Err("saved comparison names a baseline of another schema".into());
            }
            Err(_) => match fs::symlink_metadata(self.root.join(id)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Baseline::Absent,
                _ => Baseline::Unreadable,
            },
        };
        if let Some(comparison) = &mut report.comparison {
            comparison.baseline = Some(state);
        }
        Ok(())
    }

    /// A bounded part of one captured stream of a saved report: at most
    /// `max_bytes` bytes starting at `offset`, exactly as captured. The whole
    /// report is verified first, and the bytes served are checked against
    /// the stream's recorded digest.
    pub fn read_stream(
        &self,
        report_id: &str,
        stream: &StreamRef,
        offset: usize,
        max_bytes: usize,
    ) -> Result<StreamPage> {
        let report = self.load(report_id)?;
        let record = report
            .evidence
            .streams()
            .into_iter()
            .find(|(reference, _)| reference == stream)
            .map(|(_, record)| record.clone())
            .ok_or_else(|| format!("report {report_id}: no such stream was recorded"))?;
        let bytes = if record.bytes == 0 {
            Vec::new()
        } else {
            Directory::open(&self.root)?
                .directory(Path::new(report_id))?
                .read(&stream.path()?, EVIDENCE_FILE_BYTES)?
        };
        if record != StreamRecord::of(&bytes, record.truncated) {
            return Err(format!(
                "report {report_id}: saved stream differs from its record"
            ));
        }
        let start = offset.min(bytes.len());
        let end = start.saturating_add(max_bytes).min(bytes.len());
        Ok(StreamPage {
            bytes: bytes[start..end].to_vec(),
            total_bytes: record.bytes,
            truncated_capture: record.truncated,
        })
    }

    /// The newest reports, one entry each: a summary, or `{id, error}` for a
    /// report that cannot be read or verified. One damaged entry never hides
    /// the others.
    pub fn list(&self, limit: usize) -> Result<Vec<Value>> {
        if !(1..=100).contains(&limit) {
            return Err("report list limit must be 1–100".into());
        }
        let mut candidates = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|e| e.to_string())? {
            let Ok(entry) = entry else { continue };
            let id = entry.file_name().to_string_lossy().into_owned();
            if valid_report_id(&id) {
                // Keep only bounded metadata while selecting the newest reports.
                // An entry without a readable report file sorts last and is
                // reported as an error below.
                let modified = fs::symlink_metadata(entry.path().join("report.json"))
                    .and_then(|meta| meta.modified())
                    .unwrap_or(UNIX_EPOCH);
                candidates.push((modified, id));
                candidates.sort_unstable_by(|a, b| b.cmp(a));
                candidates.truncate(limit);
            }
        }
        Ok(candidates
            .into_iter()
            .map(|(_, id)| match self.load_any(&id) {
                Ok(report) => report.summary(),
                Err(error) => json!({"id": id, "error": error}),
            })
            .collect())
    }

    /// Publish staged evidence under the report's ID without replacing
    /// anything. The report is first read back and verified exactly as a
    /// later reader would, so nothing is published that could not be loaded.
    pub fn publish(&self, staging: Staging, report: &Report) -> Result<()> {
        if !valid_report_id(&report.id) {
            return Err("invalid report identity for publication".into());
        }
        if report.files != staging.files {
            return Err("report manifest differs from the staged evidence".into());
        }
        let bytes = serde_json::to_vec_pretty(report).map_err(|e| e.to_string())?;
        if bytes.len() > REPORT_BYTES {
            return Err("report exceeds size limit".into());
        }
        write_private(&staging.path().join("report.json"), &bytes)?;
        let directory = Directory::open(staging.path())?;
        if directory.read(Path::new("report.json"), REPORT_BYTES)? != bytes {
            return Err("staged report changed before publication".into());
        }
        let mut saved = verify(&directory, &report.id, &bytes)
            .and_then(|mut saved| self.check_baseline(&mut saved).map(|()| saved))
            .map_err(|error| format!("report failed its own verification: {error}"))?;
        // A retest is published only while the baseline its comparison rests
        // on is still in the store and still verifies.
        if saved
            .comparison
            .take()
            .is_some_and(|comparison| comparison.baseline != Some(Baseline::Verified))
        {
            return Err("baseline changed during execution; evidence was not published".into());
        }
        let destination = self.root.join(&report.id);
        rename_new(staging.path(), &destination)?;
        // The directory moved; dropping the guard only attempts to remove the old path.
        Ok(())
    }
}

/// Parse a saved v2 report and check it against the evidence beside it.
fn verify(dir: &Directory, id: &str, bytes: &[u8]) -> Result<Report> {
    // Duplicate keys would make the stored definition ambiguous.
    let document = json::parse(bytes).map_err(|_| "invalid saved report")?;
    // The digest covers the definition exactly as stored. Only a definition
    // that passes is interpreted.
    let stated = document.get("definition_sha256").and_then(Value::as_str);
    let computed = document
        .get("definition")
        .map(definition_digest)
        .transpose()?;
    if stated.is_none() || computed.as_deref() != stated {
        return Err("saved target definition fingerprint mismatch".into());
    }
    let report: Report = serde_json::from_value(document).map_err(|_| "invalid saved report")?;
    if report.id != id || report.schema != SCHEMA {
        return Err("saved report identity/schema mismatch".into());
    }
    if report.trace_id != id {
        return Err("saved report trace identity mismatch".into());
    }
    let definition = &report.definition;
    // Validation is local to the saved values. Do not probe any tool or
    // open any project path named in a saved definition.
    if !valid_origin(
        &report.tool_version,
        &report.platform.os,
        &report.platform.architecture,
    ) || !valid_root(&report.snapshot_at_execution)
        || !valid_root(&definition.target.root)
        || !valid_tools(&definition.toolchain)
        || definition.target.validate().is_err()
    {
        return Err("invalid saved report metadata or target definition".into());
    }
    let isolation =
        Isolation::resolve(definition.isolation).map_err(|_| "invalid saved isolation policy")?;
    if report.isolation != *isolation.facts() {
        return Err("saved isolation facts are inconsistent".into());
    }
    if definition.format != DEFINITION_FORMAT {
        return Err("saved definition format is not supported".into());
    }
    if definition.plan.operation() != definition.operation
        || report.evidence.operation() != definition.operation
        || report
            .comparison
            .as_ref()
            .is_some_and(|comparison| comparison.detail.operation() != definition.operation)
    {
        return Err("saved report parts describe different operations".into());
    }
    if report.comparison.as_ref().is_some_and(|comparison| {
        !valid_report_id(&comparison.baseline_report_id) || comparison.baseline_report_id == id
    }) {
        return Err("saved comparison does not name a baseline report".into());
    }
    // The manifest lists exactly the files this definition and evidence call
    // for, and each of them still has its recorded size and digest. A stream
    // has a file exactly when it captured something, and its record agrees
    // with the manifest.
    if report.files.len() > EVIDENCE_FILES
        || report
            .files
            .iter()
            .any(|file| file.bytes > EVIDENCE_FILE_BYTES || relative_path(&file.path).is_err())
        || report
            .files
            .iter()
            .map(|file| file.bytes as u64)
            .sum::<u64>()
            > EVIDENCE_BYTES as u64
    {
        return Err("invalid saved evidence manifest".into());
    }
    // Project files have tighter limits than streams and other evidence.
    // Apply the same per-file and aggregate limits as snapshot creation
    // before reading any file named by the manifest.
    let mut source_bytes = 0;
    for file in &report.files {
        if file.path.starts_with("project") {
            if file.bytes > FILE_BYTES || file.bytes > TOTAL_SOURCE_BYTES - source_bytes {
                return Err("saved sources and headers exceed snapshot limits".into());
            }
            source_bytes += file.bytes;
        }
    }
    let mut expected: BTreeSet<PathBuf> = definition
        .target
        .sources
        .iter()
        .chain(&definition.target.headers)
        .map(|path| Path::new("project").join(path))
        .chain(report.evidence.expected_files(&report))
        .collect();
    for (reference, record) in report.evidence.streams() {
        let path = reference.path()?;
        let listed = report.files.iter().find(|file| file.path == path);
        let consistent = match listed {
            Some(file) => {
                record.bytes > 0 && file.bytes == record.bytes && file.sha256 == record.sha256
            }
            None => record.bytes == 0 && record.consistent_when_empty(),
        };
        if !consistent || (record.bytes > 0 && !expected.insert(path)) {
            return Err("saved stream differs from its record".into());
        }
    }
    let listed: BTreeSet<&PathBuf> = report.files.iter().map(|file| &file.path).collect();
    if listed.len() != report.files.len()
        || listed.len() != expected.len()
        || !listed.iter().all(|path| expected.contains(*path))
    {
        return Err("saved snapshot file list mismatch".into());
    }
    // The linked baseline check compares definition digests. Bind these
    // protected digests to the manifest even for a standalone report.
    let protected = &definition.target.protected;
    if protected.len() != definition.protected_sha256.len()
        || protected
            .iter()
            .zip(&definition.protected_sha256)
            .any(|(path, expected)| {
                let relative = Path::new("project").join(path);
                !report
                    .files
                    .iter()
                    .any(|file| file.path == relative && file.sha256 == *expected)
            })
    {
        return Err("protected snapshot differs from the saved definition".into());
    }
    verify_directory(dir, &report.files, &definition.target.include_dirs, true)?;
    // Index the validated stream records by digest so the header check runs
    // on the exact bytes being verified, with no second open or retained logs.
    let checks = match &report.evidence {
        Evidence::Cases(evidence) => evidence.header_checks(),
        _ => Vec::new(),
    };
    let mut headers: BTreeMap<&str, bool> = checks
        .iter()
        .flat_map(|(streams, _)| [&streams.stdout, &streams.stderr])
        .filter(|record| record.bytes > 0)
        .map(|record| (record.sha256.as_str(), false))
        .collect();
    for file in &report.files {
        let data = dir.read(&file.path, file.bytes)?;
        if data.len() != file.bytes || digest(&data) != file.sha256 {
            return Err("saved evidence fingerprint mismatch".into());
        }
        if let Some(printed) = headers.get_mut(file.sha256.as_str()) {
            *printed = crate::instrument::report_header(&data);
        }
    }
    for (streams, expected) in checks {
        let printed = [&streams.stdout, &streams.stderr]
            .iter()
            .any(|record| headers.get(record.sha256.as_str()) == Some(&true));
        if printed != expected {
            return Err("saved observation contradicts captured output".into());
        }
    }
    report.evidence.verify(&report)?;
    if let Evidence::Cases(evidence) = &report.evidence {
        let mut limitations = crate::checks::cases::limitations(evidence);
        limitations.extend(crate::engine::common_limitations(&isolation));
        if report.limitations != limitations {
            return Err("saved limitations are inconsistent".into());
        }
    }
    Ok(report)
}

/// Marks one traced run as live for as long as its supervisor exists.
///
/// The lock is a file `locks/<trace-id>.lock` in the store, held with an
/// exclusive `flock`. The kernel releases the lock when the holding process
/// ends for any reason, so a lock file nobody holds belongs to a dead run.
/// The descriptor is close-on-exec: programs under test never hold it.
pub struct RunLock {
    /// Holds the lock; closing it releases the lock.
    _file: File,
    workspace: Option<crate::cleanup::Workspace>,
    directory: Directory,
    name: CString,
}

impl RunLock {
    /// Take the lock for a new run. The lock file appears under its name only
    /// once it is held, so an observer never sees a live run as abandoned.
    pub fn acquire(store: &Store, trace_id: &str) -> Result<Self> {
        if !valid_report_id(trace_id) {
            return Err("trace ID must be 32 lowercase hexadecimal characters".into());
        }
        private_dir(&store.root.join("locks"))?;
        let directory = Directory::open(&store.root)?.directory(Path::new("locks"))?;
        let name = CString::new(format!("{trace_id}.lock")).map_err(|e| e.to_string())?;
        let pending = CString::new(format!(".{trace_id}.pending")).map_err(|e| e.to_string())?;
        let failed = |step: &str| format!("{step} run lock: {}", io::Error::last_os_error());
        // directory is a live descriptor owned by this function and pending is
        // NUL-terminated. O_EXCL|O_NOFOLLOW never opens an existing file or a
        // link; the mode argument is read because O_CREAT is set.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                pending.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(failed("creating"));
        }
        // openat returned a new descriptor that nothing else owns.
        let file = unsafe { File::from_raw_fd(fd) };
        // flock takes only the live descriptor; LOCK_NB makes it return
        // instead of waiting. Nothing else can know the pending name.
        let mut result =
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                Ok(())
            } else {
                Err(failed("locking"))
            };
        if result.is_ok() {
            // Both names are NUL-terminated and relative to the live directory
            // descriptor. linkat refuses an existing name, so another run's
            // lock is never replaced.
            let linked = unsafe {
                libc::linkat(
                    directory.as_raw_fd(),
                    pending.as_ptr(),
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    0,
                )
            };
            if linked != 0 {
                result = Err(failed("publishing"));
            }
        }
        // Same descriptor and name as above; removes only the pending name.
        unsafe { libc::unlinkat(directory.as_raw_fd(), pending.as_ptr(), 0) };
        result.map(|()| Self {
            _file: file,
            workspace: None,
            directory,
            name,
        })
    }

    /// Link all temporary files, including unpublished evidence, to the run
    /// lock for recovery if the supervisor dies before publication.
    pub(crate) fn workspace(&mut self, store: &Store) -> Result<PathBuf> {
        let id = self
            .name
            .to_str()
            .ok()
            .and_then(|name| name.strip_suffix(".lock"))
            .ok_or("invalid run lock")?;
        let (workspace, path) = crate::cleanup::Workspace::create(store, id)?;
        self.workspace = Some(workspace);
        Ok(path)
    }

    /// Whether the run with this trace ID is still supervised, by this or any
    /// other process. `false` means its lock is missing or nobody holds it.
    pub fn is_live(store: &Store, trace_id: &str) -> io::Result<bool> {
        if !valid_report_id(trace_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "trace ID must be 32 lowercase hexadecimal characters",
            ));
        }
        let missing = |error: io::Error| match error.kind() {
            io::ErrorKind::NotFound => Ok(false),
            _ => Err(error),
        };
        let locks = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(store.root.join("locks"))
        {
            Ok(locks) => locks,
            Err(error) => return missing(error),
        };
        let name = CString::new(format!("{trace_id}.lock"))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // locks is a live descriptor and name is NUL-terminated. Nothing is
        // created, and a link in place of the lock file is not followed.
        let fd = unsafe {
            libc::openat(
                locks.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return missing(io::Error::last_os_error());
        }
        // openat returned a new descriptor that nothing else owns.
        let file = unsafe { File::from_raw_fd(fd) };
        // A shared lock conflicts only with the supervisor's exclusive lock.
        // LOCK_NB returns instead of waiting; closing `file` drops the shared
        // lock again if it was granted.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::WouldBlock => Ok(true),
            _ => Err(error),
        }
    }
}

impl Drop for RunLock {
    fn drop(&mut self) {
        if self
            .workspace
            .as_ref()
            .is_some_and(|work| work.remove().is_err())
        {
            // Leave the lock file so a later writer can retry recovery.
            crate::cleanup::warn();
            return;
        }
        // Remove the name before the descriptor closes, so an observer sees a
        // held lock or no lock. directory is live and name is NUL-terminated.
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) } != 0 {
            crate::cleanup::warn();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        instrument::Profile,
        stream::{StreamName, StreamSource},
    };

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn run_lock_is_live_while_held_and_not_when_released_missing_or_stale() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        // Missing: no locks directory, then no lock file.
        assert!(!RunLock::is_live(&store, ID).unwrap());
        let lock = RunLock::acquire(&store, ID).unwrap();
        let path = store.root.join("locks").join(format!("{ID}.lock"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Live: observed through a separate open file description, as another
        // process would.
        assert!(RunLock::is_live(&store, ID).unwrap());
        assert!(
            RunLock::is_live(&store, ID).unwrap(),
            "observing must not take the lock"
        );
        let other = "f".repeat(32);
        assert!(!RunLock::is_live(&store, &other).unwrap());
        // A second supervisor cannot take the same run.
        assert!(RunLock::acquire(&store, ID).is_err());
        assert!(RunLock::is_live(&store, ID).unwrap());
        // Only the lock file is left in the directory while the run is live.
        let names: Vec<String> = fs::read_dir(store.root.join("locks"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [format!("{ID}.lock")]);
        // Released: the name is gone.
        drop(lock);
        assert!(!path.exists());
        assert!(!RunLock::is_live(&store, ID).unwrap());
        // Stale: a lock file nobody holds, as left behind by a killed supervisor.
        fs::write(&path, b"").unwrap();
        assert!(!RunLock::is_live(&store, ID).unwrap());
        // A link in place of a lock is not followed, and bad IDs are refused.
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(scratch.path(), &path).unwrap();
        assert!(RunLock::is_live(&store, ID).is_err());
        assert!(RunLock::is_live(&store, "../x").is_err());
        assert!(RunLock::acquire(&store, "../x").is_err());
    }

    #[test]
    fn a_dead_supervisor_leaves_a_lock_that_reads_as_not_live() {
        // Keep the lock in a separate process. In a multithreaded test
        // runner a concurrent fork can otherwise inherit a copy before
        // exec, keeping the simulated supervisor's lock alive briefly.
        const CHILD_STORE: &str = "BOUNDSCOPE_TEST_DEAD_SUPERVISOR_STORE";
        if let Some(path) = std::env::var_os(CHILD_STORE) {
            let store = Store::open(Path::new(&path)).unwrap();
            let _lock = RunLock::acquire(&store, ID).unwrap();
            assert!(RunLock::is_live(&store, ID).unwrap());
            // Leave the directory entry behind, without running Drop.
            std::process::exit(0);
        }
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        let path = store.root.join("locks").join(format!("{ID}.lock"));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "report::tests::a_dead_supervisor_leaves_a_lock_that_reads_as_not_live",
            ])
            .env(CHILD_STORE, &store.root)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(path.exists());
        assert!(!RunLock::is_live(&store, ID).unwrap());
    }

    #[test]
    fn read_only_opening_never_creates_a_store() {
        let scratch = tempfile::tempdir().unwrap();
        let missing = scratch.path().join("deep/store");
        let error = Store::open(&missing).err().unwrap();
        assert!(
            error.starts_with("report store does not exist: "),
            "{error}"
        );
        assert!(!scratch.path().join("deep").exists());
        let created = Store::create(&missing).unwrap();
        assert_eq!(Store::open(&missing).unwrap().root, created.root);
        // A store that others can enter is refused by both.
        fs::set_permissions(&missing, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::open(&missing).is_err() && Store::create(&missing).is_err());
        let file = scratch.path().join("file");
        fs::write(&file, b"").unwrap();
        assert!(Store::open(&file).is_err());
    }

    #[test]
    fn staging_keeps_a_manifest_and_refuses_escapes_replacement_and_oversize() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        let mut staging = Staging::create(&store).unwrap();
        let path = staging
            .capture(Path::new("project/a/b.c"), b"int x;")
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"int x;");
        assert_eq!(
            staging.files(),
            [SnapshotFile {
                path: "project/a/b.c".into(),
                sha256: digest(b"int x;"),
                bytes: 6
            }]
        );
        for bad in ["../x", "/abs", "report.json", ""] {
            assert!(staging.capture(Path::new(bad), b"").is_err(), "{bad}");
        }
        assert!(
            staging
                .capture(Path::new("project/a/b.c"), b"again")
                .is_err()
        );
        assert!(
            staging
                .capture(Path::new("big"), &vec![0; EVIDENCE_FILE_BYTES + 1])
                .is_err()
        );
        assert_eq!(staging.files().len(), 1);
        // A stream is a file only when it captured something, and its name
        // never comes from text.
        let stream = |source: StreamSource| StreamRef {
            profile: Profile::AsanUbsan,
            source,
            name: StreamName::Stderr,
        };
        let build = stream(StreamSource::Build);
        assert_eq!(
            staging.stream(&build, b"", false).unwrap(),
            StreamRecord::of(b"", false)
        );
        assert_eq!(staging.files().len(), 1);
        let record = staging.stream(&build, b"warning", true).unwrap();
        assert_eq!(record, StreamRecord::of(b"warning", true));
        assert_eq!(
            staging.files()[1].path,
            Path::new("streams/asan-ubsan/build.stderr")
        );
        assert!(staging.stream(&build, b"again", false).is_err());
        assert!(
            staging
                .stream(&stream(StreamSource::Case("../x".into())), b"x", false)
                .is_err()
        );
        assert_eq!(staging.files().len(), 2);
        staging.verify().unwrap();
        fs::write(&path, b"int y;").unwrap();
        let changed = "changed during execution; evidence was not published";
        assert!(staging.verify().unwrap_err().contains(changed));
        fs::remove_file(&path).unwrap();
        assert!(staging.verify().unwrap_err().contains(changed));
    }
}
