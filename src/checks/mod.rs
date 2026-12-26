//! The check kinds.
//!
//! The engine owns the common pipeline: trace, configuration, toolchain
//! identity, definition, snapshot, verification and publication. Each kind
//! owns one module here that plans its work before anything runs, runs it,
//! and describes its evidence.
//!
//! To add a kind, give its module `Plan`, `Evidence` and `Comparison` types
//! with `prepare`, `run`, `verify`, `expected_files`, `streams` and
//! `summarize`, then route it in the `match` blocks of this file. Nothing
//! else needs to change.
use crate::{
    Result,
    config::{Catalog, Target, TargetKind},
    files::Directory,
    instrument::BuiltProgram,
    isolation::Isolation,
    model::{Execution, Limitation, OperationKind, Outcome},
    report::{Report, Staging},
    stream::{StreamRecord, StreamRef},
    toolchain::Toolchain,
    trace::Trace,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

pub mod analyze;
pub mod cases;
pub mod fuzz;
pub mod prove;

/// What a run will do, fixed before anything is compiled or executed. Part of
/// the definition whose digest decides whether a retest is comparable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Plan {
    Cases(cases::Plan),
    Fuzz(fuzz::Plan),
    Proof(prove::Plan),
    Static(analyze::Plan),
}

/// What a run observed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    Cases(cases::Evidence),
    Fuzz(fuzz::Evidence),
    Proof(prove::Evidence),
    Static(analyze::Evidence),
}

/// How a retest differs from its baseline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ComparisonDetail {
    Cases(cases::Comparison),
    Fuzz(fuzz::Comparison),
    Proof(prove::Comparison),
    Static(analyze::Comparison),
}

impl Plan {
    pub fn operation(&self) -> OperationKind {
        match self {
            Self::Cases(_) => OperationKind::Check,
            Self::Fuzz(_) => OperationKind::Fuzz,
            Self::Proof(_) => OperationKind::Prove,
            Self::Static(_) => OperationKind::Analyze,
        }
    }
}

impl Evidence {
    pub fn operation(&self) -> OperationKind {
        match self {
            Self::Cases(_) => OperationKind::Check,
            Self::Fuzz(_) => OperationKind::Fuzz,
            Self::Proof(_) => OperationKind::Prove,
            Self::Static(_) => OperationKind::Analyze,
        }
    }

    /// Evidence files this evidence accounts for, in addition to the declared
    /// source files. A saved report must list exactly these.
    pub fn expected_files(&self, report: &Report) -> Vec<PathBuf> {
        match self {
            Self::Cases(evidence) => evidence.expected_files(report),
            Self::Fuzz(_) | Self::Proof(_) | Self::Static(_) => Vec::new(),
        }
    }

    /// Every captured stream this evidence records, with its address. The
    /// report reader checks each against the evidence files.
    pub fn streams(&self) -> Vec<(StreamRef, &StreamRecord)> {
        match self {
            Self::Cases(evidence) => evidence.streams(),
            Self::Fuzz(_) | Self::Proof(_) | Self::Static(_) => Vec::new(),
        }
    }

    /// How this evidence differs from a baseline's, as a retest of `target`
    /// states it. `None` when the two are not evidence of one kind.
    pub fn compare(&self, target: &Target, baseline: &Self) -> Option<ComparisonDetail> {
        match (self, baseline) {
            (Self::Cases(current), Self::Cases(earlier)) => Some(ComparisonDetail::Cases(
                cases::compare(target, earlier, current),
            )),
            _ => None,
        }
    }

    /// Check saved evidence against its definition, and that it supports the
    /// outcome and execution the report states.
    pub fn verify(&self, report: &Report) -> Result<()> {
        match self {
            Self::Cases(evidence) => evidence.verify(report),
            Self::Fuzz(evidence) => evidence.verify(report),
            Self::Proof(evidence) => evidence.verify(report),
            Self::Static(evidence) => evidence.verify(report),
        }
    }

    /// The compact, agent-facing members this evidence adds to a summary.
    pub fn summarize(&self, report: &Report) -> Map<String, Value> {
        match self {
            Self::Cases(evidence) => evidence.summarize(report),
            Self::Fuzz(_) | Self::Proof(_) | Self::Static(_) => Map::new(),
        }
    }
}

impl ComparisonDetail {
    pub fn operation(&self) -> OperationKind {
        match self {
            Self::Cases(_) => OperationKind::Check,
            Self::Fuzz(_) => OperationKind::Fuzz,
            Self::Proof(_) => OperationKind::Prove,
            Self::Static(_) => OperationKind::Analyze,
        }
    }
}

/// A plan and the input files it was computed from. The engine saves the
/// files into the evidence before anything runs.
pub struct Prepared {
    pub plan: Plan,
    /// Evidence-relative path and content.
    pub captures: Vec<(PathBuf, Vec<u8>)>,
}

/// Everything a kind may use while it runs.
pub struct Context<'a> {
    pub catalog: &'a Catalog,
    pub target: &'a Target,
    pub toolchain: &'a Toolchain,
    pub plan: &'a Plan,
    /// A private scratch directory, removed after the run.
    pub working: &'a Path,
    /// The evidence being collected. Declared sources are under `project/`;
    /// add files only through [`Staging::capture`].
    pub staging: &'a mut Staging,
    /// Line counts of the source and header snapshots, relative to the project.
    pub source_lines: &'a std::collections::BTreeMap<PathBuf, usize>,
    pub isolation: &'a Isolation,
    pub cancel: &'a AtomicBool,
    pub trace: &'a mut Trace,
    /// The report a retest compares against. Its definition has the same
    /// digest as this run's.
    pub baseline: Option<&'a Report>,
}

/// What a kind hands back to the engine.
pub struct Verdict {
    pub evidence: Evidence,
    pub outcome: Outcome,
    pub execution: Execution,
    /// What this run did not establish, generated from what was done.
    pub limitations: Vec<Limitation>,
    /// Present exactly when the context had a baseline.
    pub comparison: Option<ComparisonDetail>,
    /// Programs the run built and executed. The engine verifies them once
    /// more before publication.
    pub programs: Vec<BuiltProgram>,
}

/// The operation a `check` of this target performs.
pub fn operation(target: &Target) -> OperationKind {
    match target.kind {
        TargetKind::Cases => OperationKind::Check,
        TargetKind::Fuzz => OperationKind::Fuzz,
        TargetKind::Proof => OperationKind::Prove,
    }
}

/// Registered tools the operation will use, so that they are identified
/// before the definition is fixed.
pub fn tools(operation: OperationKind, target: &Target, catalog: &Catalog) -> Vec<&'static str> {
    match operation {
        OperationKind::Check => cases::tools(target, catalog),
        OperationKind::Fuzz | OperationKind::Prove | OperationKind::Analyze => Vec::new(),
    }
}

/// Plan the operation without compiling or executing anything.
pub fn prepare(
    operation: OperationKind,
    target: &Target,
    catalog: &Catalog,
    project: &Directory,
) -> Result<Prepared> {
    match operation {
        OperationKind::Check => cases::prepare(target, catalog, project),
        OperationKind::Fuzz => fuzz::prepare(target, catalog, project),
        OperationKind::Prove => prove::prepare(target, catalog, project),
        OperationKind::Analyze => analyze::prepare(target, catalog, project),
    }
}

/// Run the planned operation.
pub fn run(context: Context<'_>) -> Result<Verdict> {
    match context.plan {
        Plan::Cases(_) => cases::run(context),
        Plan::Fuzz(_) => fuzz::run(context),
        Plan::Proof(_) => prove::run(context),
        Plan::Static(_) => analyze::run(context),
    }
}
