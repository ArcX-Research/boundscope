//! The one traced pipeline every operation runs through:
//!
//! trace start, announcement, baseline, configuration, isolation, toolchain
//! identity, definition (and its comparison with the baseline), snapshot,
//! the operation itself ([`crate::checks`]), verification, publication.
//!
//! The order carries the guarantees: the trace is durable before its ID is
//! announced, the definition is fixed and compared before anything is
//! compiled, evidence is staged inside the store, and nothing is published
//! unless the snapshot, the built programs and the toolchain are unchanged.
use crate::{
    Result,
    checks::{self, Context},
    config::{Catalog, FILE_BYTES, TOTAL_SOURCE_BYTES, identifier},
    files::Directory,
    instrument::Profile,
    isolation::{Isolation, Policy},
    model::{Limitation, OperationKind},
    report::{
        Baseline, Comparison, DEFINITION_FORMAT, Definition, Platform, Report, RunLock, SCHEMA,
        Saved, Staging, Store, private_dir, valid_report_id,
    },
    toolchain::Toolchain,
    trace::{Operation, Phase, Trace},
};
use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub struct Engine {
    pub config: PathBuf,
    pub store: Store,
}

/// What a caller may ask the engine to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Run the operation the target's kind selects: fixed cases, fuzzing or proof.
    Check { target: String },
    /// Analyze the target's source without executing it.
    Analyze { target: String },
    /// Repeat the operation of a saved report on current source and compare.
    Retest { report_id: String },
}

/// The registered targets and what this build can do with them. Reads only
/// the configuration; nothing is created or executed.
pub fn describe_targets(config: &Path) -> Result<serde_json::Value> {
    let catalog = Catalog::load(config)?;
    let profiles: Vec<serde_json::Value> = Profile::ALL
        .iter()
        .map(|profile| {
            serde_json::json!({
                "profile": profile,
                "supported": profile.unsupported().is_none(),
                "detail": profile.unsupported(),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "targets": catalog.targets,
        "compiler": catalog.compiler,
        "tools": catalog.tools,
        "isolation": catalog.isolation,
        "profiles": profiles,
        "scope": "Registered C/C++ programs with fixed test inputs. Local execution with your permissions; no OS sandbox."
    }))
}

fn unix_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis()
        .min(u64::MAX as u128) as u64)
}

/// Limitations that hold for every operation, generated from what applied.
pub(crate) fn common_limitations(isolation: &Isolation) -> Vec<Limitation> {
    let sandbox = match isolation.facts().policy {
        _ if isolation.sandboxed() => None,
        Policy::Off => Some(Limitation::NotSandboxed),
        Policy::Auto | Policy::Required => Some(Limitation::IsolationUnavailable),
    };
    sandbox
        .into_iter()
        .chain([
            Limitation::ToolchainIdentityPartial,
            Limitation::OutputBounded,
        ])
        .collect()
}

impl Engine {
    /// Open the engine for work that writes evidence; creates the store.
    pub fn new(config: PathBuf, store: PathBuf) -> Result<Self> {
        Ok(Self {
            config,
            store: Store::create(&store)?,
        })
    }

    pub fn list_targets(&self) -> Result<serde_json::Value> {
        describe_targets(&self.config)
    }

    pub fn check(&self, target: &str, cancel: &AtomicBool) -> Result<Report> {
        let request = Request::Check {
            target: target.into(),
        };
        self.execute(&request, cancel, &mut |_| Ok(()))
    }

    pub fn analyze(&self, target: &str, cancel: &AtomicBool) -> Result<Report> {
        let request = Request::Analyze {
            target: target.into(),
        };
        self.execute(&request, cancel, &mut |_| Ok(()))
    }

    pub fn retest(&self, report_id: &str, cancel: &AtomicBool) -> Result<Report> {
        let request = Request::Retest {
            report_id: report_id.into(),
        };
        self.execute(&request, cancel, &mut |_| Ok(()))
    }

    /// Run one request to a published report. `started` receives the trace ID
    /// once the trace is durable and before any registered code is compiled
    /// or executed; an error from it aborts the run.
    pub fn execute(
        &self,
        request: &Request,
        cancel: &AtomicBool,
        started: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<Report> {
        // Malformed identifiers are refused before a trace exists.
        let operation = match request {
            Request::Check { target } | Request::Analyze { target } => {
                if !identifier(target) {
                    return Err(
                        "target ID must use 1–64 letters, digits, dots, underscores or hyphens"
                            .into(),
                    );
                }
                if matches!(request, Request::Check { .. }) {
                    Operation::Check
                } else {
                    Operation::Analyze
                }
            }
            Request::Retest { report_id } => {
                if !valid_report_id(report_id) {
                    return Err("report ID must be 32 lowercase hexadecimal characters".into());
                }
                Operation::Retest
            }
        };
        let mut trace = Trace::start(&self.store, operation)?;
        // Held until the trace has its final record, so that another process
        // can tell a running execution from an abandoned one.
        let lock = RunLock::acquire(&self.store, &trace.id);
        let result = lock
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|_| self.run(request, cancel, started, &mut trace))
            .and_then(|report| {
                trace.saved(&report.id)?;
                Ok(report)
            });
        match result {
            Ok(report) => Ok(report),
            Err(error) => {
                let saved = trace.failed(cancel.load(Ordering::Acquire));
                let note = if saved.is_ok() {
                    ""
                } else {
                    " (trace could not be finalized)"
                };
                Err(format!(
                    "{error}. Trace ID: {}{note}; inspect with get_trace or the trace command.",
                    trace.id
                ))
            }
        }
    }

    fn run(
        &self,
        request: &Request,
        cancel: &AtomicBool,
        started: &mut dyn FnMut(&str) -> Result<()>,
        trace: &mut Trace,
    ) -> Result<Report> {
        // The trace is durable before a client can correlate it. Failure to
        // announce it aborts before compiling or executing registered code.
        started(&trace.id)?;
        let baseline = match request {
            Request::Retest { report_id } => {
                trace.phase(Phase::Baseline, None)?;
                match self.store.load_any(report_id)? {
                    Saved::V2(report) => Some(*report),
                    Saved::V1(_) => {
                        return Err("baseline uses report schema v1; run a new check".into());
                    }
                }
            }
            Request::Check { .. } | Request::Analyze { .. } => None,
        };
        trace.phase(Phase::Configuration, None)?;
        let catalog = Catalog::load(&self.config)?;
        let target = catalog.target(match (request, &baseline) {
            (_, Some(baseline)) => &baseline.definition.target.id,
            (Request::Check { target } | Request::Analyze { target }, None) => target,
            (Request::Retest { .. }, None) => unreachable!("a retest has a baseline"),
        })?;
        let operation = match (request, &baseline) {
            (_, Some(baseline)) => baseline.definition.operation,
            (Request::Analyze { .. }, None) => OperationKind::Analyze,
            _ => checks::operation(&target),
        };
        trace.resolved(operation, baseline.is_some())?;
        // A required sandbox that cannot be had stops the run here, before
        // any tool is asked for its version and before anything is built.
        if !catalog.isolation.is_off() {
            trace.phase(Phase::Isolation, None)?;
        }
        let isolation = Isolation::resolve(catalog.isolation)?;
        let working = tempfile::Builder::new()
            .prefix(".work-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&self.store.root)
            .map_err(|e| e.to_string())?;
        private_dir(&working.path().join("home"))?;
        private_dir(&working.path().join("tmp"))?;
        trace.phase(Phase::Toolchain, None)?;
        let toolchain = Toolchain::identify(
            &catalog.compiler,
            &catalog.tools,
            &checks::tools(operation, &target, &catalog),
            working.path(),
            &isolation,
            cancel,
            trace,
        )?;
        // The definition is complete, and compared with the baseline, before
        // anything is compiled or executed.
        trace.phase(Phase::Definition, None)?;
        let project = Directory::open(&target.root)?;
        let prepared = checks::prepare(operation, &target, &catalog, &project)?;
        // Keep the bytes used to bind the definition, so the build
        // consumes that same snapshot even if the project changes.
        let mut protected = BTreeMap::new();
        let mut protected_sha256 = Vec::new();
        let mut source_bytes = 0usize;
        let mut read_source = |relative: &Path| -> Result<Vec<u8>> {
            let bytes = project.read(relative, FILE_BYTES)?;
            source_bytes += bytes.len();
            if source_bytes > TOTAL_SOURCE_BYTES {
                return Err("declared source exceeds 16 MiB combined limit".into());
            }
            Ok(bytes)
        };
        for relative in &target.protected {
            let bytes = read_source(relative)?;
            protected_sha256.push(crate::digest(&bytes));
            protected.insert(relative.clone(), bytes);
        }
        let definition = Definition {
            protected_sha256,
            format: DEFINITION_FORMAT.into(),
            operation,
            target,
            toolchain,
            plan: prepared.plan,
            isolation: catalog.isolation,
        };
        let definition_sha256 = definition.sha256()?;
        if baseline
            .as_ref()
            .is_some_and(|report| report.definition_sha256 != definition_sha256)
        {
            return Err(
                "registered definition or compiler changed; start a new check instead of a retest"
                    .into(),
            );
        }
        let target = &definition.target;
        let mut staging = Staging::create(&self.store)?;
        trace.phase(Phase::Snapshot, None)?;
        let mut source_lines = BTreeMap::new();
        for relative in target.sources.iter().chain(&target.headers) {
            let bytes = match protected.remove(relative) {
                Some(bytes) => bytes,
                None => read_source(relative)?,
            };
            source_lines.insert(relative.clone(), crate::diagnostics::line_count(&bytes));
            staging.capture(&Path::new("project").join(relative), &bytes)?;
        }
        for dir in &target.include_dirs {
            project.directory(dir)?;
            staging.directory(&Path::new("project").join(dir))?;
        }
        for (path, bytes) in &prepared.captures {
            staging.capture(path, bytes)?;
        }
        let verdict = checks::run(Context {
            catalog: &catalog,
            target,
            toolchain: &definition.toolchain,
            plan: &definition.plan,
            working: working.path(),
            staging: &mut staging,
            source_lines: &source_lines,
            isolation: &isolation,
            cancel,
            trace: &mut *trace,
            baseline: baseline.as_ref(),
        })?;
        // Programs under test run with the user's permissions. Evidence is
        // published only if what was snapshotted, built and used to build is
        // still what was recorded.
        trace.phase(Phase::Verification, None)?;
        staging.verify_with_includes(&target.include_dirs)?;
        for program in &verdict.programs {
            program.verify()?;
        }
        definition.toolchain.verify_unchanged()?;
        let comparison = match (&baseline, verdict.comparison) {
            (Some(baseline), Some(detail)) => Some(Comparison {
                baseline_report_id: baseline.id.clone(),
                baseline: None,
                detail,
            }),
            (None, None) => None,
            _ => return Err("comparison does not match the request".into()),
        };
        let mut limitations = verdict.limitations;
        limitations.extend(common_limitations(&isolation));
        let mut report = Report {
            schema: SCHEMA.into(),
            id: trace.id.clone(),
            trace_id: trace.id.clone(),
            created_unix_ms: unix_ms()?,
            tool_version: env!("CARGO_PKG_VERSION").into(),
            platform: Platform {
                os: std::env::consts::OS.into(),
                architecture: std::env::consts::ARCH.into(),
            },
            definition,
            definition_sha256,
            isolation: isolation.facts().clone(),
            snapshot_at_execution: staging.path().to_path_buf(),
            files: staging.files().to_vec(),
            evidence: verdict.evidence,
            outcome: verdict.outcome,
            execution: verdict.execution,
            comparison,
            limitations,
        };
        trace.phase(Phase::Publication, None)?;
        self.store.publish(staging, &report)?;
        // Publication held the comparison to the baseline in the store.
        if let Some(comparison) = &mut report.comparison {
            comparison.baseline = Some(Baseline::Verified);
        }
        Ok(report)
    }
}
