//! Frozen reader for `boundscope.report.v1`, the format written by 0.1.
//!
//! Preserve the types and digest inputs that 0.1 used. Check the closed
//! vocabulary and relationships the writer guaranteed before summarizing.
//! A v1 report is never written, converted or used as a retest baseline.
use crate::{
    Result,
    config::{identifier, relative_path},
    digest,
    files::Directory,
    report::{valid_origin, valid_report_id},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
};

pub const SCHEMA: &str = "boundscope.report.v1";
const FILE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub id: String,
    pub root: PathBuf,
    pub language: Language,
    pub sources: Vec<PathBuf>,
    #[serde(default)]
    pub headers: Vec<PathBuf>,
    #[serde(default)]
    pub include_dirs: Vec<PathBuf>,
    pub cases: Vec<Case>,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    C,
    Cpp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub stdin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub build_timeout_ms: u64,
    pub test_timeout_ms: u64,
    pub output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            build_timeout_ms: 30_000,
            test_timeout_ms: 5_000,
            output_bytes: 65_536,
        }
    }
}

impl Target {
    fn validate(&self) -> Result<()> {
        if !identifier(&self.id) {
            return Err(
                "target ID must use 1–64 letters, digits, dots, underscores or hyphens".into(),
            );
        }
        if self.sources.is_empty()
            || self.sources.len() > 16
            || self.sources.len() + self.headers.len() > 64
        {
            return Err(format!(
                "{} requires 1–16 sources and at most 64 total files",
                self.id
            ));
        }
        if self.include_dirs.len() > 16 {
            return Err("at most 16 include directories are supported".into());
        }
        let mut files = HashSet::new();
        for path in self.sources.iter().chain(&self.headers) {
            relative_path(path)?;
            if !files.insert(path) {
                return Err(format!("duplicate declared file: {}", path.display()));
            }
        }
        for path in &self.include_dirs {
            relative_path(path)?;
        }
        if self.cases.is_empty() || self.cases.len() > 8 {
            return Err("a target requires 1–8 cases".into());
        }
        let mut cases = HashSet::new();
        for case in &self.cases {
            if !identifier(&case.id) || !cases.insert(&case.id) {
                return Err("case IDs must be valid and unique".into());
            }
            if case.args.len() > 16
                || case.args.iter().any(|a| a.len() > 4096 || a.contains('\0'))
                || case.stdin.len() > 65_536
            {
                return Err(format!(
                    "case {} exceeds argument/input limits or contains a NUL argument",
                    case.id
                ));
            }
        }
        if !(100..=30_000).contains(&self.limits.test_timeout_ms)
            || !(100..=120_000).contains(&self.limits.build_timeout_ms)
            || !(1024..=1_048_576).contains(&self.limits.output_bytes)
        {
            return Err("limits require test_timeout_ms 100–30000, build_timeout_ms 100–120000, output_bytes 1024–1048576".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessResult {
    pub termination: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub captured_bytes: usize,
    pub output_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Compiler {
    pub path: PathBuf,
    pub sha256: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFile {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub sanitizer: String,
    pub kind: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseResult {
    pub id: String,
    pub status: String,
    pub findings: Vec<Finding>,
    pub process: ProcessResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseComparison {
    pub case_id: String,
    pub earlier: String,
    pub current: String,
    pub observation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub baseline_report_id: String,
    pub cases: Vec<CaseComparison>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub created_unix_ms: u64,
    pub tool_version: String,
    pub os: String,
    pub architecture: String,
    pub target: Target,
    pub compiler: Compiler,
    pub configuration_sha256: String,
    pub instrumentation_arguments: Vec<String>,
    pub runtime_options: BTreeMap<String, String>,
    pub files: Vec<SnapshotFile>,
    pub build_arguments: Vec<String>,
    pub source_snapshot_at_execution: PathBuf,
    pub build: ProcessResult,
    pub cases: Vec<CaseResult>,
    pub outcome: String,
    pub execution: String,
    pub comparison: Option<Comparison>,
    pub limitations: Vec<String>,
}

fn intervention(value: &str) -> bool {
    matches!(
        value,
        "cancelled"
            | "timed_out"
            | "output_limit"
            | "descendants_terminated"
            | "output_incomplete"
            | "supervisor_error"
    )
}

impl ProcessResult {
    fn succeeded(&self) -> bool {
        self.termination == "exited"
            && self.exit_code == Some(0)
            && self.signal.is_none()
            && !self.output_truncated
    }
}

impl CaseResult {
    fn consistent(&self) -> bool {
        let status = if self.process.termination != "exited" {
            return intervention(&self.process.termination)
                && self.status == self.process.termination;
        } else if !self.findings.is_empty() {
            "sanitizer_error"
        } else if self.process.succeeded()
            && !self.process.stderr.contains("Sanitizer:")
            && !self.process.stderr.contains(": runtime error:")
        {
            "no_error_observed"
        } else {
            "execution_failed"
        };
        self.status == status
    }
}

impl CaseComparison {
    fn consistent(&self, planned: &Case, current: Option<&CaseResult>) -> bool {
        let after = current.map_or("not_executed", |case| case.status.as_str());
        let before = self.earlier.as_str();
        if self.case_id != planned.id
            || self.current != after
            || !(intervention(before)
                || matches!(
                    before,
                    "not_executed" | "execution_failed" | "no_error_observed" | "sanitizer_error"
                ))
        {
            return false;
        }
        self.observation
            == match (before, after) {
                ("sanitizer_error", "no_error_observed") => {
                    "earlier diagnostic not observed in this retest"
                }
                ("no_error_observed", "no_error_observed") => {
                    "no diagnostic observed in either execution"
                }
                ("no_error_observed", "sanitizer_error") => "new sanitizer diagnostic observed",
                ("sanitizer_error", "sanitizer_error") => {
                    "sanitizer diagnostics remain; compare the saved logs"
                }
                _ => "incomplete evidence; no clean comparison established",
            }
    }
}

impl Report {
    fn consistent(&self) -> bool {
        if !valid_origin(&self.tool_version, &self.os, &self.architecture)
            || (self.build.termination != "exited" && !intervention(&self.build.termination))
            || (!self.build.succeeded() && !self.cases.is_empty())
            || self.cases.len() > self.target.cases.len()
            || !self
                .cases
                .iter()
                .zip(&self.target.cases)
                .all(|(case, planned)| case.id == planned.id && case.consistent())
        {
            return false;
        }
        if self.comparison.as_ref().is_some_and(|comparison| {
            !valid_report_id(&comparison.baseline_report_id)
                || comparison.baseline_report_id == self.id
                || comparison.cases.len() != self.target.cases.len()
                || !comparison
                    .cases
                    .iter()
                    .zip(&self.target.cases)
                    .enumerate()
                    .all(|(i, (compared, planned))| compared.consistent(planned, self.cases.get(i)))
        }) {
            return false;
        }
        // The cancellation flag could have been raised after the last process.
        let cancelled = self.execution == "cancelled";
        let complete = self.build.succeeded()
            && self.cases.len() == self.target.cases.len()
            && self
                .cases
                .iter()
                .all(|c| matches!(c.status.as_str(), "no_error_observed" | "sanitizer_error"));
        let execution = if cancelled
            || self.build.termination == "cancelled"
            || self.cases.iter().any(|case| case.status == "cancelled")
        {
            "cancelled"
        } else if complete {
            "complete"
        } else {
            "incomplete"
        };
        let outcome = if self.cases.iter().any(|case| !case.findings.is_empty()) {
            "findings_observed"
        } else if execution == "complete" {
            "no_errors_observed"
        } else {
            "incomplete"
        };
        self.execution == execution && self.outcome == outcome
    }

    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": self.schema,
            "id": self.id, "target": self.target.id, "created_unix_ms": self.created_unix_ms,
            "trace_id": self.trace_id,
            "outcome": self.outcome, "execution": self.execution,
            "cases_planned": self.target.cases.len(), "cases_executed": self.cases.len(),
            "finding_count": self.cases.iter().map(|c| c.findings.len()).sum::<usize>(),
            "cases": self.cases.iter().map(|c| serde_json::json!({"id": c.id, "status": c.status, "finding_count": c.findings.len()})).collect::<Vec<_>>(),
            "build_termination": self.build.termination, "build_exit_code": self.build.exit_code,
            "comparison": self.comparison,
            "interpretation": "No errors observed applies only to these inputs and this instrumented build; it is not proof of memory safety."
        })
    }
}

/// Parse and verify a saved v1 report against the evidence beside it.
pub(crate) fn load(dir: &Directory, id: &str, bytes: &[u8]) -> Result<Report> {
    let report: Report = serde_json::from_slice(bytes).map_err(|_| "invalid saved report")?;
    if report.id != id || report.schema != SCHEMA {
        return Err("saved report identity/schema mismatch".into());
    }
    if report.trace_id.as_ref().is_some_and(|trace| trace != id) {
        return Err("saved report trace identity mismatch".into());
    }
    report
        .target
        .validate()
        .map_err(|_| "invalid saved v1 target")?;
    let definition = serde_json::to_vec(&(
        &report.target,
        &report.compiler,
        &report.instrumentation_arguments,
        &report.runtime_options,
    ))
    .map_err(|e| e.to_string())?;
    if digest(&definition) != report.configuration_sha256 {
        return Err("saved target definition fingerprint mismatch".into());
    }
    if !report.consistent() {
        return Err("saved v1 report is inconsistent".into());
    }
    let expected = report
        .target
        .sources
        .iter()
        .chain(&report.target.headers)
        .map(|p| Path::new("project").join(p))
        .chain(
            report
                .target
                .cases
                .iter()
                .map(|c| Path::new("inputs").join(format!("{}.stdin", c.id))),
        )
        .collect::<Vec<_>>();
    if report.files.len() != expected.len() {
        return Err("saved snapshot file list mismatch".into());
    }
    for (file, expected_path) in report.files.iter().zip(expected) {
        if file.path != expected_path {
            return Err("saved snapshot file order/path mismatch".into());
        }
        let data = dir
            .read(&file.path, FILE_BYTES)
            .map_err(|_| "cannot read saved v1 evidence")?;
        if data.len() != file.bytes || digest(&data) != file.sha256 {
            return Err("saved evidence fingerprint mismatch".into());
        }
    }
    for case in &report.target.cases {
        let data = dir.read(
            &Path::new("inputs").join(format!("{}.stdin", case.id)),
            65_536,
        )?;
        if data != case.stdin.as_bytes() {
            return Err("saved case input differs from its definition".into());
        }
    }
    Ok(report)
}
