//! Saved evidence: the report format, the staging directory a run fills, and
//! the store that publishes and re-verifies reports.
use crate::{
    Result,
    checks::{ComparisonDetail, Evidence, Plan},
    config::{Target, relative_path},
    digest,
    files::{Directory, rename_new},
    isolation::{IsolationFacts, Policy},
    model::{Execution, OperationKind, Outcome},
    report_v1,
    toolchain::Toolchain,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const SCHEMA: &str = "boundscope.report.v2";
pub const DEFINITION_FORMAT: &str = "boundscope.definition.v1";
pub const REPORT_BYTES: usize = 64 * 1024 * 1024;
/// One evidence file, and all evidence files of one report.
pub const EVIDENCE_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const EVIDENCE_BYTES: usize = 256 * 1024 * 1024;
pub const EVIDENCE_FILES: usize = 1024;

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
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub format: String,
    pub operation: OperationKind,
    pub target: Target,
    pub toolchain: Toolchain,
    pub plan: Plan,
    pub isolation: Policy,
}

impl Definition {
    pub fn sha256(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub baseline_report_id: String,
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
    pub limitations: Vec<String>,
}

impl Report {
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

pub fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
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
        let directory = tempfile::Builder::new()
            .prefix(".evidence-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&store.root)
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
    /// the snapshot. Never publish modified files as original evidence.
    pub fn verify(&self) -> Result<()> {
        let evidence = Directory::open(self.path())?;
        for file in &self.files {
            let bytes = evidence.read(&file.path, EVIDENCE_FILE_BYTES)?;
            if bytes.len() != file.bytes || digest(&bytes) != file.sha256 {
                return Err(
                    "source/input snapshot changed during execution; evidence was not published"
                        .into(),
                );
            }
        }
        Ok(())
    }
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
    pub fn open(path: &Path) -> Result<Self> {
        private_dir(path)?;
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

    /// Load and verify a report of any supported format.
    pub fn load_any(&self, id: &str) -> Result<Saved> {
        if !valid_report_id(id) {
            return Err("report ID must be 32 lowercase hexadecimal characters".into());
        }
        let dir = Directory::open(&self.root)?.directory(Path::new(id))?;
        let bytes = dir.read(Path::new("report.json"), REPORT_BYTES)?;
        let header: Header =
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid saved report: {e}"))?;
        match header.schema.as_str() {
            report_v1::SCHEMA => report_v1::load(&dir, id, &bytes).map(|r| Saved::V1(Box::new(r))),
            SCHEMA => verify(&dir, id, &bytes).map(|r| Saved::V2(Box::new(r))),
            _ => Err("saved report identity/schema mismatch".into()),
        }
    }

    pub fn list(&self, limit: usize) -> Result<Vec<Value>> {
        if !(1..=100).contains(&limit) {
            return Err("report list limit must be 1–100".into());
        }
        let mut candidates = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if valid_report_id(&id) && entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                // Keep only bounded metadata while selecting the newest reports.
                let modified = fs::metadata(entry.path().join("report.json"))
                    .and_then(|m| m.modified())
                    .map_err(|e| format!("saved report {id}: {e}"))?;
                candidates.push((modified, id));
                candidates.sort_unstable_by(|a, b| b.cmp(a));
                candidates.truncate(limit);
            }
        }
        candidates
            .into_iter()
            .map(|(_, id)| self.load_any(&id).map(|r| r.summary()))
            .collect()
    }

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
        let destination = self.root.join(&report.id);
        rename_new(staging.path(), &destination)?;
        // The directory moved; dropping the guard only attempts to remove the old path.
        Ok(())
    }
}

/// Parse a saved v2 report and check it against the evidence beside it.
fn verify(dir: &Directory, id: &str, bytes: &[u8]) -> Result<Report> {
    let report: Report =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid saved report: {e}"))?;
    if report.id != id || report.schema != SCHEMA {
        return Err("saved report identity/schema mismatch".into());
    }
    if report.trace_id != id {
        return Err("saved report trace identity mismatch".into());
    }
    let definition = &report.definition;
    definition.target.validate()?;
    if definition.format != DEFINITION_FORMAT || definition.sha256()? != report.definition_sha256 {
        return Err("saved target definition fingerprint mismatch".into());
    }
    if definition.plan.operation() != definition.operation
        || report.evidence.operation() != definition.operation
        || report.isolation.policy != definition.isolation
        || report.comparison.as_ref().is_some_and(|comparison| {
            comparison.detail.operation() != definition.operation
                || !valid_report_id(&comparison.baseline_report_id)
        })
    {
        return Err("saved report parts describe different operations".into());
    }
    // The manifest lists exactly the files this definition and evidence call
    // for, and each of them still has its recorded size and digest.
    let expected: BTreeSet<PathBuf> = definition
        .target
        .sources
        .iter()
        .chain(&definition.target.headers)
        .map(|path| Path::new("project").join(path))
        .chain(report.evidence.expected_files(&report))
        .collect();
    let listed: BTreeSet<&PathBuf> = report.files.iter().map(|file| &file.path).collect();
    if listed.len() != report.files.len()
        || listed.len() != expected.len()
        || !listed.iter().all(|path| expected.contains(*path))
    {
        return Err("saved snapshot file list mismatch".into());
    }
    for file in &report.files {
        let data = dir.read(&file.path, EVIDENCE_FILE_BYTES)?;
        if data.len() != file.bytes || digest(&data) != file.sha256 {
            return Err(format!(
                "saved evidence fingerprint mismatch: {}",
                file.path.display()
            ));
        }
    }
    report.evidence.verify(&report)?;
    Ok(report)
}
