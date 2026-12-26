//! Fixed cases under sanitizer profiles.
//!
//! For each profile of the target: show that the instruments work with the
//! profile's built-in control, build the target, and run every declared case
//! on its exact recorded input. Findings come from the sanitizers' private
//! report channel ([`instrument::observe`]), never from what a case prints.
use super::{ComparisonDetail, Context, Prepared, Verdict};
use crate::{
    Result,
    config::{Catalog, ExpectedOutput, INPUT_BYTES, TOTAL_INPUT_BYTES, Target, TargetKind},
    diagnostics::{self, CWE_MAPPING, Finding, SourceContext},
    digest,
    files::Directory,
    instrument::{
        self, BuildRecord, Compile, ControlRunner, ControlStatus, Controls, Profile, ProfilePlan,
        Reason, Reporter, SANITIZER_EXIT,
    },
    model::{CaseStatus, Execution, Limitation, Outcome},
    process::{ProcessResult, Termination},
    report::{Report, private_dir},
    stream::{StreamRecord, StreamRef, StreamSource, Streams},
    toolchain::base_environment,
    trace::Phase,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

/// The exact standard input of one case.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InputPlan {
    pub case: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// The environment every process starts from, before a profile's additions.
    pub environment: BTreeMap<String, String>,
    pub profiles: Vec<ProfilePlan>,
    /// One entry per case of the target, in order. A changed input file
    /// changes the definition, so it cannot be retested against old evidence.
    pub inputs: Vec<InputPlan>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProfileStatus {
    /// Controls verified, target built, and every case ran to its own end.
    Complete,
    /// Controls verified, but the build or at least one case did not finish.
    Incomplete,
    /// This build cannot run the profile; nothing ran.
    Unsupported,
    /// The control did not behave as expected. Cases still ran, but nothing
    /// observed under this profile can support a clean result.
    InstrumentUnverified,
    /// The run was cancelled before this profile started.
    NotRun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseResult {
    pub id: String,
    pub status: CaseStatus,
    /// Why, when the status is `execution_failed` or `sanitizer_log_incomplete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    /// Which process wrote the reports, when there are findings. With
    /// `descendant`, the case's own process reported nothing and may have
    /// exited 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_by: Option<Reporter>,
    /// From the sanitizers' report files only.
    pub findings: Vec<Finding>,
    pub process: ProcessResult,
    /// What the case printed and what its sanitizers reported, kept as
    /// evidence files.
    pub streams: Streams,
}

// Use the digest of the exact captured bytes. The report reader checks the
// stream record against the manifest and the file, including empty streams.
fn stdout_matches(expect: Option<&ExpectedOutput>, stdout: &StreamRecord) -> bool {
    expect.is_none_or(|expected| expected.stdout_sha256 == stdout.sha256)
}

impl CaseResult {
    /// Whether the recorded facts support the status, the reason and the
    /// reporter. These relations hold for every run [`instrument::observe`]
    /// can produce, so a saved report that breaks one was edited.
    fn consistent(&self, expect: Option<&ExpectedOutput>) -> bool {
        let Some(log) = &self.streams.sanitizer_log else {
            return false;
        };
        let quiet = log.bytes == 0 && self.findings.is_empty();
        let exit = self.process.exit_code;
        let matches = stdout_matches(expect, &self.streams.stdout);
        let explained = match (
            CaseStatus::from_termination(self.process.termination),
            self.status,
            self.reason,
        ) {
            (Some(forced), status, None) => forced == status,
            (None, CaseStatus::NoErrorObserved, None) => {
                quiet && self.process.succeeded() && matches
            }
            (None, CaseStatus::SanitizerError, None) => !self.findings.is_empty(),
            (None, status, Some(reason)) if reason.status() == status => match reason {
                Reason::StdoutMismatch => quiet && self.process.succeeded() && !matches,
                Reason::NonzeroExit => {
                    quiet && exit.is_some_and(|code| code != 0 && code != SANITIZER_EXIT)
                }
                Reason::Signal => quiet && self.process.signal.is_some(),
                Reason::SanitizerExitWithoutReport => quiet && exit == Some(SANITIZER_EXIT),
                Reason::UnparsedReport => self.findings.is_empty(),
                // A header was found in what the case printed.
                Reason::ReportOutsideChannel => {
                    quiet && self.streams.stdout.bytes + self.streams.stderr.bytes > 0
                }
                Reason::UnexpectedLogEntry
                | Reason::TooManyReports
                | Reason::ReportTooLarge
                | Reason::ReportUnreadable => true,
            },
            _ => false,
        };
        explained
            && self.reported_by.is_some() != self.findings.is_empty()
            && (self.findings.is_empty() || log.bytes > 0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRun {
    pub profile: Profile,
    pub status: ProfileStatus,
    /// Absent when nothing ran under the profile.
    pub controls: Option<Controls>,
    /// The target build. Absent when nothing ran under the profile.
    pub build: Option<BuildRecord>,
    /// Executed cases, in the order of the definition.
    pub cases: Vec<CaseResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// The table that assigned `cwe` to the findings below.
    pub cwe_mapping: String,
    /// One entry per profile of the plan, in order.
    pub profiles: Vec<ProfileRun>,
    /// The run was cancelled before every planned step had finished.
    pub cancelled: bool,
}

/// What two executions of one case show together, in terms of the finding
/// fingerprints each reported. `same_diagnostic_persists` and
/// `different_diagnostic_observed` are kept apart: after a change that trades
/// one error for another, the earlier report is gone and the case is still
/// not fixed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    /// The case reported before and finished without a report now.
    EarlierDiagnosticNotObserved,
    NoDiagnosticInEitherExecution,
    /// The case was quiet before and reports now.
    NewDiagnosticObserved,
    /// Exactly the earlier fingerprints were reported again.
    SameDiagnosticPersists,
    /// None of the earlier fingerprints was reported; another one was.
    DifferentDiagnosticObserved,
    /// An earlier fingerprint was reported again, and the set changed.
    DiagnosticPersistsAndSetChanged,
    /// One of the two executions did not establish what the case shows
    /// ([`established`]); nothing is compared.
    IncompleteEvidence,
}

/// The three lists name what was seen and nothing more. A case stops at its
/// first report, so a fingerprint that is new here may have been reachable
/// all along, and one that is gone may only be hidden behind another. All
/// three are empty when the observation is `incomplete_evidence`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CaseComparison {
    pub case_id: String,
    /// `null` when the case was not executed in the baseline.
    pub earlier: Option<CaseStatus>,
    /// `null` when the case was not executed in this run.
    pub current: Option<CaseStatus>,
    /// Fingerprints reported in the baseline and not in this run.
    pub no_longer_observed: Vec<String>,
    /// Fingerprints reported in both runs.
    pub still_observed: Vec<String>,
    /// Fingerprints reported in this run and not in the baseline.
    pub newly_observed: Vec<String>,
    pub observation: Observation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileComparison {
    pub profile: Profile,
    pub cases: Vec<CaseComparison>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub profiles: Vec<ProfileComparison>,
}

/// The evidence path of a case's standard input.
pub fn input_path(case_id: &str) -> PathBuf {
    Path::new("inputs").join(format!("{case_id}.stdin"))
}

pub fn tools(target: &Target, catalog: &Catalog) -> Vec<&'static str> {
    instrument::tools(target, catalog)
}

/// Read every case input and fix the plan. Nothing is compiled or executed.
pub fn prepare(target: &Target, catalog: &Catalog, project: &Directory) -> Result<Prepared> {
    let mut inputs = Vec::new();
    let mut captures = Vec::new();
    let mut total = 0usize;
    for case in &target.cases {
        let bytes = case.input(project)?;
        total += bytes.len();
        if total > TOTAL_INPUT_BYTES {
            return Err(format!("{}: case inputs exceed 16 MiB combined", target.id));
        }
        inputs.push(InputPlan {
            case: case.id.clone(),
            sha256: digest(&bytes),
            bytes: bytes.len(),
        });
        captures.push((input_path(&case.id), bytes));
    }
    Ok(Prepared {
        plan: super::Plan::Cases(Plan {
            environment: base_environment(),
            profiles: instrument::plan(target, catalog),
            inputs,
        }),
        captures,
    })
}

/// The files a finding of this target may name.
fn declared(target: &Target) -> Vec<PathBuf> {
    target
        .sources
        .iter()
        .chain(&target.headers)
        .cloned()
        .collect()
}

impl ProfileRun {
    fn idle(plan: &ProfilePlan, status: ProfileStatus) -> Self {
        Self {
            profile: plan.profile,
            status,
            controls: None,
            build: None,
            cases: Vec::new(),
        }
    }

    /// The status the recorded facts support.
    fn conclusion(&self, plan: &ProfilePlan, planned_cases: usize) -> ProfileStatus {
        let Some(controls) = &self.controls else {
            return if plan.unsupported.is_some() {
                ProfileStatus::Unsupported
            } else {
                ProfileStatus::NotRun
            };
        };
        let built = self
            .build
            .as_ref()
            .is_some_and(|build| build.process.succeeded() && build.program_sha256.is_some());
        if controls.status != ControlStatus::Verified {
            ProfileStatus::InstrumentUnverified
        } else if built
            && self.cases.len() == planned_cases
            && self.cases.iter().all(|case| case.status.observed())
        {
            ProfileStatus::Complete
        } else {
            ProfileStatus::Incomplete
        }
    }

    fn cancelled(&self) -> bool {
        let cancelled = |process: &ProcessResult| process.termination == Termination::Cancelled;
        self.status == ProfileStatus::NotRun
            || self
                .build
                .as_ref()
                .is_some_and(|build| cancelled(&build.process))
            || self.controls.as_ref().is_some_and(|controls| {
                cancelled(&controls.build.process)
                    || controls
                        .runs
                        .iter()
                        .any(|run| run.termination == Termination::Cancelled)
            })
            || self.cases.iter().any(|case| cancelled(&case.process))
    }
}

/// The outcome and execution a plan's evidence supports. The engine and the
/// report reader both use this, so a saved report cannot state more than its
/// evidence does.
pub fn conclusion(plan: &Plan, evidence: &Evidence) -> (Outcome, Execution) {
    let findings = evidence
        .profiles
        .iter()
        .flat_map(|run| &run.cases)
        .any(|case| !case.findings.is_empty());
    let mut complete = !evidence.cancelled && plan.profiles.len() == evidence.profiles.len();
    let mut clean = complete;
    let mut verified_required = false;
    for (planned, run) in plan.profiles.iter().zip(&evidence.profiles) {
        match run.status {
            ProfileStatus::Complete => {
                verified_required |= planned.required;
                clean &= run
                    .cases
                    .iter()
                    .all(|case| case.status == CaseStatus::NoErrorObserved);
            }
            // An optional profile this build cannot run is recorded, and
            // does not stand in the way of the profiles that did run.
            ProfileStatus::Unsupported if !planned.required => (),
            _ => {
                complete = false;
                clean = false;
            }
        }
    }
    let outcome = if findings {
        Outcome::FindingsObserved
    } else if clean && verified_required {
        Outcome::NoErrorsObserved
    } else {
        Outcome::Incomplete
    };
    let execution = if evidence.cancelled {
        Execution::Cancelled
    } else if complete {
        Execution::Complete
    } else {
        Execution::Incomplete
    };
    (outcome, execution)
}

fn fingerprints(case: Option<&CaseResult>) -> BTreeSet<&str> {
    case.into_iter()
        .flat_map(|case| &case.findings)
        .map(|finding| finding.fingerprint.as_str())
        .collect()
}

/// One run's half of a case comparison: the profile run, and the case in it.
type Side<'a> = (Option<&'a ProfileRun>, Option<&'a CaseResult>);

/// Whether a run established what a case shows: the profile's controls were
/// verified, the case ran to an observation, and every finding has a frame
/// in the project. A fingerprint without one rests on frames outside the
/// project and changes with the symbolizer.
fn established((run, case): Side<'_>) -> bool {
    let verified = run
        .and_then(|run| run.controls.as_ref())
        .is_some_and(|controls| controls.status == ControlStatus::Verified);
    verified
        && case.is_some_and(|case| {
            case.status.observed() && case.findings.iter().all(Finding::in_project)
        })
}

/// Compare one case. Fingerprints are compared only when both runs
/// established the case; otherwise nothing is listed, so that a case that
/// did not run, or ran under instruments that were not verified, never reads
/// as a finding that went away.
fn compare_case(id: &str, earlier: Side<'_>, current: Side<'_>) -> CaseComparison {
    let mut compared = CaseComparison {
        case_id: id.into(),
        earlier: earlier.1.map(|case| case.status),
        current: current.1.map(|case| case.status),
        no_longer_observed: Vec::new(),
        still_observed: Vec::new(),
        newly_observed: Vec::new(),
        observation: Observation::IncompleteEvidence,
    };
    if established(earlier) && established(current) {
        let before = fingerprints(earlier.1);
        let after = fingerprints(current.1);
        let list = |prints: Vec<&&str>| prints.into_iter().map(|print| print.to_string()).collect();
        compared.no_longer_observed = list(before.difference(&after).collect());
        compared.still_observed = list(before.intersection(&after).collect());
        compared.newly_observed = list(after.difference(&before).collect());
        compared.observation = compared.conclusion();
    }
    compared
}

impl CaseComparison {
    /// The observation the statuses and fingerprint lists support when both
    /// runs established the case. One rule for writing a comparison and for
    /// checking a saved one.
    fn conclusion(&self) -> Observation {
        use CaseStatus::{NoErrorObserved as Quiet, SanitizerError as Diagnosed};
        match (self.earlier, self.current) {
            (Some(Diagnosed), Some(Quiet)) => Observation::EarlierDiagnosticNotObserved,
            (Some(Quiet), Some(Quiet)) => Observation::NoDiagnosticInEitherExecution,
            (Some(Quiet), Some(Diagnosed)) => Observation::NewDiagnosticObserved,
            (Some(Diagnosed), Some(Diagnosed)) => {
                if self.no_longer_observed.is_empty() && self.newly_observed.is_empty() {
                    Observation::SameDiagnosticPersists
                } else if self.still_observed.is_empty() {
                    Observation::DifferentDiagnosticObserved
                } else {
                    Observation::DiagnosticPersistsAndSetChanged
                }
            }
            _ => Observation::IncompleteEvidence,
        }
    }

    /// Whether this comparison agrees with the case as this report executed
    /// it. The half that describes the current run is checked against the
    /// evidence beside it, and the half that describes the baseline for
    /// coherence; the store checks that half against the baseline itself
    /// when it holds one ([`crate::report::Baseline`]).
    fn supported_by(&self, current: Side<'_>) -> bool {
        let (gone, still, new) = (
            &self.no_longer_observed,
            &self.still_observed,
            &self.newly_observed,
        );
        if self.current != current.1.map(|case| case.status) {
            return false;
        }
        if self.observation == Observation::IncompleteEvidence {
            // Nothing is claimed, so nothing is listed.
            return gone.is_empty() && still.is_empty() && new.is_empty();
        }
        let before = union(gone, still);
        let after = union(still, new);
        established(current)
            && self.earlier.is_some_and(CaseStatus::observed)
            && after == fingerprints(current.1)
            // No fingerprint is listed twice, in one list or across two.
            && before.len() == gone.len() + still.len()
            && after.len() == still.len() + new.len()
            && before.intersection(&after).count() == still.len()
            // The baseline reported exactly when it has fingerprints.
            && (self.earlier == Some(CaseStatus::SanitizerError)) != before.is_empty()
            && self.observation == self.conclusion()
    }
}

/// The fingerprints two lists of a comparison name together.
fn union<'a>(first: &'a [String], second: &'a [String]) -> BTreeSet<&'a str> {
    first.iter().chain(second).map(String::as_str).collect()
}

fn executed<'a>(run: Option<&'a ProfileRun>, id: &str) -> Option<&'a CaseResult> {
    run.and_then(|run| run.cases.iter().find(|case| case.id == id))
}

/// The comparison of a run with its baseline. A retest computes it, and the
/// store computes it again from a baseline it still holds.
pub fn compare(target: &Target, earlier: &Evidence, current: &Evidence) -> Comparison {
    Comparison {
        profiles: current
            .profiles
            .iter()
            .map(|run| {
                let old = earlier
                    .profiles
                    .iter()
                    .find(|candidate| candidate.profile == run.profile);
                ProfileComparison {
                    profile: run.profile,
                    cases: if run.controls.is_none() && old.is_none_or(|old| old.controls.is_none())
                    {
                        // Nothing ran under this profile in either run.
                        Vec::new()
                    } else {
                        target
                            .cases
                            .iter()
                            .map(|case| {
                                compare_case(
                                    &case.id,
                                    (old, executed(old, &case.id)),
                                    (Some(run), executed(Some(run), &case.id)),
                                )
                            })
                            .collect()
                    },
                }
            })
            .collect(),
    }
}

/// What this evidence does not establish, generated from what ran.
pub(crate) fn limitations(evidence: &Evidence) -> Vec<Limitation> {
    let ran = |profile: Profile| {
        evidence.profiles.iter().any(|run| {
            run.profile == profile
                && matches!(
                    run.status,
                    ProfileStatus::Complete | ProfileStatus::Incomplete
                )
        })
    };
    // No profile of this build reports leaks: asan-ubsan runs with
    // detect_leaks=0, because leak checking is not available on every platform.
    let mut limitations = vec![Limitation::DeclaredInputsOnly, Limitation::LeaksNotChecked];
    if !ran(Profile::Tsan) {
        limitations.push(Limitation::DataRacesNotChecked);
    }
    if !ran(Profile::Msan) {
        limitations.push(Limitation::UninitializedReadsNotChecked);
    }
    for run in &evidence.profiles {
        let profile = run.profile;
        limitations.push(match run.status {
            ProfileStatus::Unsupported => Limitation::ProfileUnsupported { profile },
            ProfileStatus::InstrumentUnverified => Limitation::ControlsFailed { profile },
            ProfileStatus::NotRun => Limitation::ProfileNotRun { profile },
            ProfileStatus::Complete | ProfileStatus::Incomplete => {
                Limitation::ControlsAreSpotChecks { profile }
            }
        });
    }
    // Every profile that runs anything instruments source that can exempt
    // itself, and uses the report channel, which this build has no isolation
    // backend to keep a program away from.
    if evidence.profiles.iter().any(|run| run.controls.is_some()) {
        limitations.push(Limitation::SourceCanDisableInstruments);
        limitations.push(Limitation::ReportChannelNotIsolated);
    }
    limitations
}

pub fn run(context: Context<'_>) -> Result<Verdict> {
    let Context {
        target,
        toolchain,
        plan,
        working,
        staging,
        isolation,
        cancel,
        trace,
        baseline,
        ..
    } = context;
    let super::Plan::Cases(plan) = plan else {
        return Err("fixed cases need a cases plan".into());
    };
    let earlier = match baseline.map(|report| &report.evidence) {
        Some(super::Evidence::Cases(evidence)) => Some(evidence),
        Some(_) => return Err("baseline holds no fixed-case evidence".into()),
        None => None,
    };
    instrument::check_report_paths(working)?;
    let snapshot = staging.path().join("project");
    let staged = Directory::open(staging.path())?;
    let mut profiles = Vec::new();
    let mut programs = Vec::new();
    for planned in &plan.profiles {
        if planned.unsupported.is_some() {
            profiles.push(ProfileRun::idle(planned, ProfileStatus::Unsupported));
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            profiles.push(ProfileRun::idle(planned, ProfileStatus::NotRun));
            continue;
        }
        trace.profile(Some(planned.profile));
        let directory = working.join(planned.profile.name());
        private_dir(&directory.join("home"))?;
        private_dir(&directory.join("tmp"))?;
        // Report directories live beside the working directories of the
        // processes, never inside one.
        let logs = directory.join("logs");
        private_dir(&logs)?;
        trace.phase(Phase::Controls, None)?;
        let controls = instrument::run_controls(
            planned,
            ControlRunner {
                compiler: &toolchain.compiler.path,
                working: &directory,
                staging: &mut *staging,
                limits: &target.limits,
                isolation,
                cancel,
                trace: &mut *trace,
            },
        )?;
        trace.phase(Phase::Build, None)?;
        let program = directory.join("program");
        let mut arguments = planned.compile_args.clone();
        arguments.extend(instrument::target_arguments(
            planned, target, &snapshot, &program,
        ));
        let (build, built) = instrument::compile(
            Compile {
                compiler: &toolchain.compiler.path,
                arguments,
                program: &program,
                cwd: &directory,
                limits: &target.limits,
                isolation,
                cancel,
                staging: &mut *staging,
                profile: planned.profile,
                source: StreamSource::Build,
            },
            trace,
        )?;
        let mut cases = Vec::new();
        if let Some(built) = &built {
            let source = SourceContext {
                snapshot: &snapshot,
                files: context.source_lines,
            };
            for (index, case) in target.cases.iter().enumerate() {
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                trace.phase(Phase::Case, Some(index))?;
                // An earlier case could have replaced the program.
                built.verify()?;
                let recorded = &plan.inputs[index];
                let input = staged.checked_input(
                    &input_path(&case.id),
                    recorded.bytes,
                    &recorded.sha256,
                )?;
                // A previous case can still write in the parent directory.
                // Create a fresh name exclusively just before each run, and
                // use the same random suffix for its separate report channel.
                let scratch = tempfile::Builder::new()
                    .prefix(&format!("case-{}-", case.id))
                    .rand_bytes(12)
                    .permissions(std::fs::Permissions::from_mode(0o700))
                    .disable_cleanup(true) // the run lock owns the whole tree
                    .tempdir_in(&directory)
                    .map_err(|_| "cannot create a fresh case directory")?;
                let case_directory = scratch.path();
                let name = case_directory
                    .file_name()
                    .ok_or("missing case directory name")?;
                private_dir(&case_directory.join("home"))?;
                private_dir(&case_directory.join("tmp"))?;
                private_dir(&logs)?;
                let mut observed = instrument::observe(
                    instrument::Run {
                        plan: planned,
                        program: &built.path,
                        args: &case.args,
                        cwd: case_directory,
                        stdin: Some(input),
                        logs: &logs.join(name),
                        limits: &target.limits,
                        isolation,
                        cancel,
                        context: &source,
                        stream: StreamSource::Case(case.id.clone()),
                    },
                    staging,
                    trace,
                )?;
                // Output can only lower a quiet observation. Preserve every
                // diagnostic, process failure and report-channel failure.
                if observed.status == CaseStatus::NoErrorObserved
                    && !stdout_matches(case.expect.as_ref(), &observed.streams.stdout)
                {
                    observed.status = CaseStatus::ExecutionFailed;
                    observed.reason = Some(Reason::StdoutMismatch);
                }
                cases.push(CaseResult {
                    id: case.id.clone(),
                    status: observed.status,
                    reason: observed.reason,
                    reported_by: observed.reported_by,
                    findings: observed.findings,
                    process: observed.process,
                    streams: observed.streams,
                });
            }
        }
        programs.extend(built);
        let mut run = ProfileRun {
            profile: planned.profile,
            status: ProfileStatus::Incomplete,
            controls: Some(controls),
            build: Some(build),
            cases,
        };
        run.status = run.conclusion(planned, target.cases.len());
        profiles.push(run);
    }
    trace.profile(None);
    let cancelled = cancel.load(Ordering::Acquire) || profiles.iter().any(|run| run.cancelled());
    let evidence = Evidence {
        cwe_mapping: CWE_MAPPING.into(),
        profiles,
        cancelled,
    };
    let (outcome, execution) = conclusion(plan, &evidence);
    Ok(Verdict {
        comparison: earlier
            .map(|earlier| ComparisonDetail::Cases(compare(target, earlier, &evidence))),
        limitations: limitations(&evidence),
        outcome,
        execution,
        evidence: super::Evidence::Cases(evidence),
        programs,
    })
}

// Output is capped across the two pipes together. A final drain after
// cancellation or timeout can also hit the cap without changing termination.
fn consistent_capture(
    streams: &Streams,
    termination: Termination,
    exit: Option<i32>,
    signal: Option<i32>,
    limit: usize,
) -> bool {
    let truncated = streams.stdout.truncated;
    let Some(bytes) = streams.stdout.bytes.checked_add(streams.stderr.bytes) else {
        return false;
    };
    let terminated = match termination {
        Termination::Exited => !truncated && (exit.is_some() != signal.is_some()),
        Termination::OutputLimit => truncated,
        Termination::SupervisorError => !truncated,
        _ => true,
    };
    terminated
        && !(exit.is_some() && signal.is_some())
        && exit.is_none_or(|code| (0..=255).contains(&code))
        && signal.is_none_or(|number| number > 0)
        && streams.stderr.truncated == truncated
        && (!truncated || bytes == limit)
        && (termination == Termination::SupervisorError || bytes <= limit)
        && streams.sanitizer_log.as_ref().is_none_or(|log| {
            let limit = limit.max(instrument::LOG_BYTES);
            log.bytes <= limit && (!log.truncated || log.bytes == limit)
        })
}

fn consistent_process(process: &ProcessResult, streams: &Streams, limit: usize) -> bool {
    process.output_truncated == streams.stdout.truncated
        && streams.stdout.bytes.checked_add(streams.stderr.bytes) == Some(process.captured_bytes)
        && consistent_capture(
            streams,
            process.termination,
            process.exit_code,
            process.signal,
            limit,
        )
}

fn consistent_build(build: &BuildRecord, limit: usize) -> bool {
    build.streams.sanitizer_log.is_none()
        && consistent_process(&build.process, &build.streams, limit)
        && build
            .program_sha256
            .as_ref()
            .is_none_or(|value| build.process.succeeded() && crate::report::valid_digest(value))
}

impl Evidence {
    /// Streams whose contents can contradict a saved observation. The
    /// boolean says whether stdout or stderr must contain a report header.
    /// Positive controls and actual findings rely on the private channel.
    pub(crate) fn header_checks(&self) -> Vec<(&Streams, bool)> {
        let mut checks = Vec::new();
        for run in &self.profiles {
            if let Some(controls) = &run.controls {
                for control in &controls.runs {
                    if control.verified && control.expected.is_none() {
                        checks.push((&control.streams, false));
                    }
                }
            }
            for case in &run.cases {
                if case.status == CaseStatus::NoErrorObserved
                    || case.reason == Some(Reason::StdoutMismatch)
                {
                    checks.push((&case.streams, false));
                } else if case.reason == Some(Reason::ReportOutsideChannel) {
                    checks.push((&case.streams, true));
                }
            }
        }
        checks
    }

    /// Every captured stream this evidence records, with its address.
    pub fn streams(&self) -> Vec<(StreamRef, &StreamRecord)> {
        let mut streams = Vec::new();
        for run in &self.profiles {
            let mut processes: Vec<(StreamSource, &Streams)> = Vec::new();
            if let Some(controls) = &run.controls {
                processes.push((StreamSource::ControlBuild, &controls.build.streams));
                for control in &controls.runs {
                    processes.push((
                        StreamSource::Control(control.mode.clone()),
                        &control.streams,
                    ));
                }
            }
            if let Some(build) = &run.build {
                processes.push((StreamSource::Build, &build.streams));
            }
            for case in &run.cases {
                processes.push((StreamSource::Case(case.id.clone()), &case.streams));
            }
            for (source, recorded) in processes {
                streams.extend(recorded.list(run.profile, &source));
            }
        }
        streams
    }

    /// Case inputs, and the control source of every profile that ran.
    pub fn expected_files(&self, report: &Report) -> Vec<PathBuf> {
        let inputs = report
            .definition
            .target
            .cases
            .iter()
            .map(|case| input_path(&case.id));
        let controls = self.profiles.iter().filter_map(|run| {
            run.controls
                .as_ref()
                .map(|controls| controls.source.clone())
        });
        inputs.chain(controls).collect()
    }

    /// Reject evidence that does not belong to the report's definition, or
    /// that does not support the outcome and execution the report states.
    /// The full sanitizer diagnostic is never parsed again. The store checks
    /// stdout and stderr for report headers as it reads the evidence.
    pub fn verify(&self, report: &Report) -> Result<()> {
        let mismatch = |what: &str| Err(format!("saved evidence is inconsistent: {what}"));
        let target = &report.definition.target;
        let super::Plan::Cases(plan) = &report.definition.plan else {
            return mismatch("fixed-case evidence without a cases plan");
        };
        if self.cwe_mapping != CWE_MAPPING {
            return mismatch("unknown weakness mapping");
        }
        let files = declared(target);
        // The definition fixes each input by digest; the manifest must agree.
        if plan.inputs.len() != target.cases.len() {
            return mismatch("planned inputs differ from the cases");
        }
        let mut total = 0;
        for (input, case) in plan.inputs.iter().zip(&target.cases) {
            let path = input_path(&case.id);
            let listed = report.files.iter().find(|file| file.path == path);
            let inline = case
                .inline_input()
                .map_err(|_| "invalid saved case input")?;
            if input.case != case.id
                || input.bytes > INPUT_BYTES
                || inline.is_some_and(|bytes| {
                    bytes.len() != input.bytes || digest(&bytes) != input.sha256
                })
                || listed
                    .is_none_or(|file| file.sha256 != input.sha256 || file.bytes != input.bytes)
            {
                return mismatch("a case input differs from its definition");
            }
            total += input.bytes;
            if total > TOTAL_INPUT_BYTES {
                return mismatch("case inputs exceed the combined limit");
            }
        }
        let symbolizer = report
            .definition
            .toolchain
            .tools
            .get("llvm-symbolizer")
            .map(|tool| tool.path.as_path());
        if target.kind != TargetKind::Cases
            || plan.environment != base_environment()
            || plan.profiles != instrument::plan_for(target, symbolizer, &report.platform.os)
            || self.profiles.len() != plan.profiles.len()
        {
            return mismatch("profiles or environment differ from the plan");
        }
        let limit = target.limits.output_bytes;
        let control_limit = instrument::control_limits(&target.limits).output_bytes;
        for (planned, run) in plan.profiles.iter().zip(&self.profiles) {
            if run.profile != planned.profile
                || run.controls.is_some() != run.build.is_some()
                || (planned.unsupported.is_some() && run.controls.is_some())
            {
                return mismatch("a profile run differs from its plan");
            }
            if run.build.as_ref().is_some_and(|build| {
                !consistent_build(build, limit)
                    || (build.program_sha256.is_none() && !run.cases.is_empty())
            }) || (run.build.is_none() && !run.cases.is_empty())
            {
                return mismatch("a target build is inconsistent");
            }
            if let Some(controls) = &run.controls {
                if !consistent_build(&controls.build, control_limit)
                    || !controls.match_profile(run.profile)
                    || controls.status != controls.conclusion()
                    || controls.source != instrument::control_path(run.profile)
                {
                    return mismatch("control status is not supported by its runs");
                }
                let valid_control = |run: &instrument::ControlRun| {
                    consistent_capture(
                        &run.streams,
                        run.termination,
                        run.exit_code,
                        run.signal,
                        control_limit,
                    ) && run
                        .streams
                        .sanitizer_log
                        .as_ref()
                        .is_some_and(|log| !run.verified || !log.truncated)
                        && run
                            .expected
                            .iter()
                            .chain(&run.observed)
                            .all(|kind| diagnostics::known_kind(kind))
                };
                if !controls.runs.iter().all(valid_control) {
                    return mismatch("a control run is inconsistent");
                }
            }
            // Cases run in order and stop early only when the run is cut short.
            if run.cases.len() > target.cases.len()
                || run
                    .cases
                    .iter()
                    .zip(&target.cases)
                    .any(|(executed, planned)| executed.id != planned.id)
            {
                return mismatch("executed cases differ from the definition");
            }
            for (case, registered) in run.cases.iter().zip(&target.cases) {
                if !consistent_process(&case.process, &case.streams, limit)
                    || case.streams.sanitizer_log.as_ref().is_some_and(|log| {
                        (log.truncated
                            && case.process.termination == Termination::Exited
                            && case.status != CaseStatus::SanitizerLogIncomplete)
                            || (!log.truncated && case.reason == Some(Reason::ReportTooLarge))
                    })
                    || !case.consistent(registered.expect.as_ref())
                {
                    return mismatch("a case status is not supported by its process and findings");
                }
                if case.findings.len() > diagnostics::FINDINGS {
                    return mismatch("a case holds more findings than a run records");
                }
                for finding in &case.findings {
                    finding.verify(&files)?;
                }
            }
            if run.status != run.conclusion(planned, target.cases.len()) {
                return mismatch("a profile status is not supported by its evidence");
            }
        }
        if self.profiles.iter().any(|run| run.cancelled()) && !self.cancelled {
            return mismatch("a cancelled step in a run not marked cancelled");
        }
        if (report.outcome, report.execution) != conclusion(plan, self) {
            return mismatch("outcome or execution is not supported by the evidence");
        }
        match &report.comparison {
            None => Ok(()),
            Some(comparison) => {
                let ComparisonDetail::Cases(detail) = &comparison.detail else {
                    return mismatch("comparison of another kind");
                };
                if detail.profiles.len() != self.profiles.len() {
                    return mismatch("comparison differs from the definition");
                }
                for (compared, run) in detail.profiles.iter().zip(&self.profiles) {
                    // Every case of the definition in order, or none when
                    // nothing ran under the profile in either execution.
                    let listed = compared.cases.iter().map(|case| &case.case_id);
                    if compared.profile != run.profile
                        || !(listed.eq(target.cases.iter().map(|case| &case.id))
                            || (compared.cases.is_empty() && run.controls.is_none()))
                        || compared
                            .cases
                            .iter()
                            .flat_map(|case| {
                                case.no_longer_observed
                                    .iter()
                                    .chain(&case.still_observed)
                                    .chain(&case.newly_observed)
                            })
                            .any(|print| !diagnostics::valid_fingerprint(print))
                    {
                        return mismatch("comparison differs from the definition");
                    }
                    if !compared.cases.iter().all(|case| {
                        case.supported_by((Some(run), executed(Some(run), &case.case_id)))
                    }) {
                        return mismatch("comparison is not supported by the evidence");
                    }
                }
                Ok(())
            }
        }
    }

    /// Per-profile status, cases with their status, and findings grouped by
    /// fingerprint and displayed evidence. A call path may contain several faults.
    pub fn summarize(&self, report: &Report) -> Map<String, Value> {
        let planned_cases = report.definition.target.cases.len();
        let mut findings: Vec<Value> = Vec::new();
        let mut index = BTreeMap::new();
        let mut cases_executed = 0usize;
        let mut runnable = 0usize;
        let mut profiles = Vec::new();
        for run in &self.profiles {
            cases_executed += run.cases.len();
            runnable += usize::from(run.status != ProfileStatus::Unsupported);
            for case in &run.cases {
                for finding in &case.findings {
                    let key = (
                        run.profile,
                        &finding.fingerprint,
                        &finding.location,
                        finding.cwe,
                        &finding.rejected_fields,
                    );
                    let at = *index.entry(key).or_insert_with(|| {
                        findings.push(json!({
                            "fingerprint": finding.fingerprint,
                            "sanitizer": finding.sanitizer,
                            "kind": finding.kind,
                            "cwe": finding.cwe,
                            "location": finding.location,
                            "rejected_fields": finding.rejected_fields,
                            "profile": run.profile,
                            "cases": [],
                        }));
                        findings.len() - 1
                    });
                    let cases = findings[at]["cases"].as_array_mut().expect("case list");
                    if !cases.iter().any(|id| id == &case.id) {
                        cases.push(json!(case.id));
                    }
                }
            }
            profiles.push(json!({
                "profile": run.profile,
                "status": run.status,
                "controls": run.controls.as_ref().map(|controls| controls.status),
                "build_termination": run.build.as_ref().map(|build| build.process.termination),
                "build_exit_code": run.build.as_ref().and_then(|build| build.process.exit_code),
                "cases": run.cases.iter().map(|case| {
                    let mut summary = json!({
                        "id": case.id,
                        "status": case.status,
                        "findings": case.findings.iter().map(|f| &f.fingerprint).collect::<Vec<_>>(),
                    });
                    if let Some(reason) = case.reason {
                        summary["reason"] = json!(reason);
                    }
                    if let Some(reporter) = case.reported_by {
                        summary["reported_by"] = json!(reporter);
                    }
                    summary
                }).collect::<Vec<_>>(),
            }));
        }
        let mut summary = Map::new();
        for (key, value) in [
            ("profiles", json!(profiles)),
            ("findings", json!(findings)),
            ("finding_count", json!(findings.len())),
            ("cases_planned", json!(planned_cases * runnable)),
            ("cases_executed", json!(cases_executed)),
        ] {
            summary.insert(key.into(), value);
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(termination: &str, exit_code: Option<i32>) -> ProcessResult {
        serde_json::from_value(json!({
            "termination": termination, "exit_code": exit_code, "signal": null, "duration_ms": 1,
            "captured_bytes": 0, "output_truncated": false
        }))
        .unwrap()
    }

    /// The streams of a run whose sanitizers wrote `log`.
    fn logged(log: &[u8]) -> Streams {
        Streams {
            stdout: StreamRecord::of(b"", false),
            stderr: StreamRecord::of(b"", false),
            sanitizer_log: Some(StreamRecord::of(log, false)),
        }
    }

    /// A finding whose stack has one frame, in the project or outside it.
    fn framed(fingerprint: &str, scope: &str) -> Finding {
        let mut frame = json!({"index": 0, "function": "main", "scope": scope});
        if scope == "project" {
            frame["file"] = json!("main.c");
            frame["line"] = json!(1);
        }
        serde_json::from_value(json!({
            "sanitizer": "AddressSanitizer", "kind": "heap-buffer-overflow",
            "stack": [frame], "fingerprint": fingerprint
        }))
        .unwrap()
    }

    fn finding(fingerprint: &str) -> Finding {
        framed(fingerprint, "project")
    }

    fn case(id: &str, status: CaseStatus, prints: &[&str]) -> CaseResult {
        CaseResult {
            id: id.into(),
            status,
            reason: None,
            reported_by: (!prints.is_empty()).then_some(Reporter::Process),
            findings: prints.iter().map(|print| finding(print)).collect(),
            process: process("exited", Some(0)),
            streams: logged(if prints.is_empty() { b"" } else { b"report" }),
        }
    }

    fn planned(profile: Profile, required: bool, supported: bool) -> ProfilePlan {
        ProfilePlan {
            profile,
            required,
            compile_args: Vec::new(),
            target_args: Vec::new(),
            runtime_env: BTreeMap::new(),
            log_variables: Vec::new(),
            unsupported: (!supported).then_some(instrument::Unsupported::NotImplemented),
        }
    }

    fn plan(profiles: Vec<ProfilePlan>) -> Plan {
        Plan {
            environment: BTreeMap::new(),
            profiles,
            inputs: Vec::new(),
        }
    }

    fn ran(profile: Profile, status: ProfileStatus, cases: Vec<CaseResult>) -> ProfileRun {
        ProfileRun {
            profile,
            status,
            controls: None,
            build: None,
            cases,
        }
    }

    /// A profile run whose controls ended with `status`.
    fn controlled(status: ControlStatus) -> ProfileRun {
        let controls = Controls {
            status,
            source: instrument::control_path(Profile::AsanUbsan),
            build: BuildRecord {
                arguments: Vec::new(),
                process: process("exited", Some(0)),
                streams: logged(b""),
                program_sha256: None,
            },
            runs: Vec::new(),
        };
        ProfileRun {
            controls: Some(controls),
            ..ran(Profile::AsanUbsan, ProfileStatus::Complete, Vec::new())
        }
    }

    fn evidence(profiles: Vec<ProfileRun>, cancelled: bool) -> Evidence {
        Evidence {
            cwe_mapping: CWE_MAPPING.into(),
            profiles,
            cancelled,
        }
    }

    #[test]
    fn saved_case_facts_must_support_their_status() {
        use CaseStatus::*;
        let result = |status, reason, exit: Option<i32>, prints: &[&str], log: &[u8]| CaseResult {
            reason,
            process: process("exited", exit),
            streams: logged(log),
            ..case("a", status, prints)
        };
        let found = ["a".repeat(32)];
        let found = [found[0].as_str()];
        // What a run can produce.
        for supported in [
            result(NoErrorObserved, None, Some(0), &[], b""),
            result(SanitizerError, None, Some(97), &found, b"report"),
            // A descendant reported while the case's own process exited 0.
            CaseResult {
                reported_by: Some(Reporter::Descendant),
                ..result(SanitizerError, None, Some(0), &found, b"report")
            },
            result(
                ExecutionFailed,
                Some(Reason::NonzeroExit),
                Some(3),
                &[],
                b"",
            ),
            result(
                ExecutionFailed,
                Some(Reason::SanitizerExitWithoutReport),
                Some(97),
                &[],
                b"",
            ),
            result(
                ExecutionFailed,
                Some(Reason::UnparsedReport),
                Some(0),
                &[],
                b"text",
            ),
            result(
                SanitizerLogIncomplete,
                Some(Reason::TooManyReports),
                Some(97),
                &found,
                b"report",
            ),
            result(
                SanitizerLogIncomplete,
                Some(Reason::ReportUnreadable),
                Some(0),
                &[],
                b"",
            ),
            // A supervisor intervention decides the status even beside a finding.
            CaseResult {
                process: process("timed_out", None),
                ..result(TimedOut, None, None, &found, b"report")
            },
        ] {
            assert!(supported.consistent(None), "{supported:#?}");
        }
        let mut signalled = result(ExecutionFailed, Some(Reason::Signal), None, &[], b"");
        assert!(!signalled.consistent(None));
        signalled.process.signal = Some(9);
        assert!(signalled.consistent(None));
        // A report header in what the case printed needs something printed,
        // and an empty channel.
        let outside = Some(Reason::ReportOutsideChannel);
        let mut printed = result(ExecutionFailed, outside, Some(0), &[], b"");
        assert!(!printed.consistent(None));
        printed.streams.stderr = StreamRecord::of(b"SUMMARY: AddressSanitizer: x", false);
        assert!(printed.consistent(None));
        printed.streams.sanitizer_log = Some(StreamRecord::of(b"report", false));
        assert!(!printed.consistent(None));

        // What only an edit can produce.
        let mut unlogged = result(NoErrorObserved, None, Some(0), &[], b"");
        unlogged.streams.sanitizer_log = None;
        for edited in [
            unlogged,
            // Clean, with a report in the channel, a nonzero exit, or findings.
            result(NoErrorObserved, None, Some(0), &[], b"report"),
            result(NoErrorObserved, None, Some(97), &[], b""),
            result(NoErrorObserved, None, Some(0), &found, b"report"),
            // A finding without a report, or without a reporter.
            result(SanitizerError, None, Some(97), &found, b""),
            result(SanitizerError, None, Some(97), &[], b"report"),
            CaseResult {
                reported_by: None,
                ..result(SanitizerError, None, Some(97), &found, b"report")
            },
            CaseResult {
                reported_by: Some(Reporter::Process),
                ..result(NoErrorObserved, None, Some(0), &[], b"")
            },
            // A failure without its reason, with another status's reason, or
            // with a reason the process facts contradict.
            result(ExecutionFailed, None, Some(3), &[], b""),
            result(
                ExecutionFailed,
                Some(Reason::TooManyReports),
                Some(3),
                &[],
                b"",
            ),
            result(
                SanitizerLogIncomplete,
                Some(Reason::NonzeroExit),
                Some(3),
                &[],
                b"",
            ),
            result(
                SanitizerError,
                Some(Reason::NonzeroExit),
                Some(3),
                &found,
                b"report",
            ),
            result(
                ExecutionFailed,
                Some(Reason::NonzeroExit),
                Some(0),
                &[],
                b"",
            ),
            result(
                ExecutionFailed,
                Some(Reason::NonzeroExit),
                Some(97),
                &[],
                b"",
            ),
            result(
                ExecutionFailed,
                Some(Reason::NonzeroExit),
                Some(3),
                &[],
                b"report",
            ),
            result(
                ExecutionFailed,
                Some(Reason::SanitizerExitWithoutReport),
                Some(1),
                &[],
                b"",
            ),
            result(
                ExecutionFailed,
                Some(Reason::UnparsedReport),
                Some(0),
                &found,
                b"report",
            ),
            // A status the termination does not force, or does not allow.
            result(TimedOut, None, Some(0), &[], b""),
            CaseResult {
                process: process("timed_out", None),
                ..result(NoErrorObserved, None, None, &[], b"")
            },
        ] {
            assert!(!edited.consistent(None), "{edited:#?}");
        }
    }

    #[test]
    fn clean_needs_every_required_profile_complete_and_every_case_quiet() {
        use CaseStatus::{NoErrorObserved as Quiet, SanitizerError as Diagnosed, TimedOut};
        use ProfileStatus::*;
        let asan = Profile::AsanUbsan;
        let one = plan(vec![planned(asan, true, true)]);
        let quiet = || vec![case("a", Quiet, &[]), case("b", Quiet, &[])];
        let conclude =
            |plan: &Plan, profiles, cancelled| conclusion(plan, &evidence(profiles, cancelled));
        assert_eq!(
            conclude(&one, vec![ran(asan, Complete, quiet())], false),
            (Outcome::NoErrorsObserved, Execution::Complete)
        );
        // Cancellation is never clean, whatever else was recorded.
        assert_eq!(
            conclude(&one, vec![ran(asan, Complete, quiet())], true),
            (Outcome::Incomplete, Execution::Cancelled)
        );
        for status in [Incomplete, InstrumentUnverified, NotRun, Unsupported] {
            assert_eq!(
                conclude(&one, vec![ran(asan, status, quiet())], false),
                (Outcome::Incomplete, Execution::Incomplete),
                "{status:?}"
            );
        }
        // A finding is reported even when the rest of the run is incomplete.
        let mixed = vec![case("a", Diagnosed, &["x"]), case("b", TimedOut, &[])];
        assert_eq!(
            conclude(&one, vec![ran(asan, Incomplete, mixed.clone())], false),
            (Outcome::FindingsObserved, Execution::Incomplete)
        );
        assert_eq!(
            conclude(
                &one,
                vec![ran(asan, InstrumentUnverified, mixed.clone())],
                false
            ),
            (Outcome::FindingsObserved, Execution::Incomplete)
        );
        assert_eq!(
            conclude(&one, vec![ran(asan, Complete, mixed)], true),
            (Outcome::FindingsObserved, Execution::Cancelled)
        );
        assert_eq!(
            conclude(
                &one,
                vec![ran(asan, Complete, vec![case("a", Diagnosed, &["x"])])],
                false
            ),
            (Outcome::FindingsObserved, Execution::Complete)
        );
        // An optional profile this build cannot run does not block a clean result...
        let optional = plan(vec![
            planned(asan, true, true),
            planned(Profile::Tsan, false, false),
        ]);
        let idle = |status| ran(Profile::Tsan, status, Vec::new());
        assert_eq!(
            conclude(
                &optional,
                vec![ran(asan, Complete, quiet()), idle(Unsupported)],
                false
            ),
            (Outcome::NoErrorsObserved, Execution::Complete)
        );
        // ...but an optional profile that ran and failed its control does,
        for status in [InstrumentUnverified, Incomplete, NotRun] {
            assert_eq!(
                conclude(
                    &optional,
                    vec![ran(asan, Complete, quiet()), idle(status)],
                    false
                ),
                (Outcome::Incomplete, Execution::Incomplete)
            );
        }
        // and so does a required profile that is unsupported.
        let required = plan(vec![
            planned(asan, true, true),
            planned(Profile::Tsan, true, false),
        ]);
        assert_eq!(
            conclude(
                &required,
                vec![ran(asan, Complete, quiet()), idle(Unsupported)],
                false
            ),
            (Outcome::Incomplete, Execution::Incomplete)
        );
        // Evidence with fewer profiles than the plan, or none at all, is not clean.
        assert_eq!(
            conclude(&optional, vec![ran(asan, Complete, quiet())], false),
            (Outcome::Incomplete, Execution::Incomplete)
        );
        assert_eq!(
            conclude(&plan(Vec::new()), Vec::new(), false).0,
            Outcome::Incomplete
        );
        let only_optional = plan(vec![planned(Profile::Tsan, false, false)]);
        assert_eq!(
            conclude(&only_optional, vec![idle(Unsupported)], false).0,
            Outcome::Incomplete
        );
    }

    #[test]
    fn comparison_tells_a_persisting_diagnostic_from_a_different_one() {
        use CaseStatus::{NoErrorObserved as Quiet, SanitizerError as Diagnosed};
        let verified = controlled(ControlStatus::Verified);
        let observe = |earlier: CaseResult, current: CaseResult| {
            compare_case(
                "c",
                (Some(&verified), Some(&earlier)),
                (Some(&verified), Some(&current)),
            )
        };
        let lists = |compared: &CaseComparison| {
            [
                compared.no_longer_observed.join(","),
                compared.still_observed.join(","),
                compared.newly_observed.join(","),
            ]
        };
        let same = observe(case("c", Diagnosed, &["aa"]), case("c", Diagnosed, &["aa"]));
        assert_eq!(same.observation, Observation::SameDiagnosticPersists);
        assert_eq!(lists(&same), ["", "aa", ""]);
        let different = observe(case("c", Diagnosed, &["aa"]), case("c", Diagnosed, &["bb"]));
        assert_eq!(
            different.observation,
            Observation::DifferentDiagnosticObserved
        );
        assert_eq!(lists(&different), ["aa", "", "bb"]);
        let partly = observe(
            case("c", Diagnosed, &["aa", "bb"]),
            case("c", Diagnosed, &["bb", "cc"]),
        );
        assert_eq!(
            partly.observation,
            Observation::DiagnosticPersistsAndSetChanged
        );
        assert_eq!(lists(&partly), ["aa", "bb", "cc"]);
        let gone = observe(case("c", Diagnosed, &["aa"]), case("c", Quiet, &[]));
        assert_eq!(gone.observation, Observation::EarlierDiagnosticNotObserved);
        assert_eq!(lists(&gone), ["aa", "", ""]);
        let quiet = observe(case("c", Quiet, &[]), case("c", Quiet, &[]));
        assert_eq!(
            quiet.observation,
            Observation::NoDiagnosticInEitherExecution
        );
        assert_eq!(lists(&quiet), ["", "", ""]);
        let new = observe(case("c", Quiet, &[]), case("c", Diagnosed, &["aa"]));
        assert_eq!(new.observation, Observation::NewDiagnosticObserved);
        assert_eq!(lists(&new), ["", "", "aa"]);
        let wire = serde_json::to_value(&partly).unwrap();
        assert_eq!(
            (
                &wire["no_longer_observed"],
                &wire["still_observed"],
                &wire["newly_observed"],
                &wire["observation"]
            ),
            (
                &json!(["aa"]),
                &json!(["bb"]),
                &json!(["cc"]),
                &json!("diagnostic_persists_and_set_changed")
            )
        );
        assert_eq!(
            serde_json::to_value(Observation::DifferentDiagnosticObserved).unwrap(),
            "different_diagnostic_observed"
        );
    }

    /// Every pair of statuses a comparison could be asked about, with
    /// findings in the project.
    fn pairs() -> Vec<(CaseResult, CaseResult)> {
        use CaseStatus::{NoErrorObserved as Quiet, SanitizerError as Diagnosed};
        vec![
            (case("c", Diagnosed, &["aa"]), case("c", Quiet, &[])),
            (case("c", Quiet, &[]), case("c", Diagnosed, &["aa"])),
            (case("c", Quiet, &[]), case("c", Quiet, &[])),
            (case("c", Diagnosed, &["aa"]), case("c", Diagnosed, &["aa"])),
            (case("c", Diagnosed, &["aa"]), case("c", Diagnosed, &["bb"])),
        ]
    }

    fn assert_nothing_established(compared: &CaseComparison, context: &str) {
        assert_eq!(
            compared.observation,
            Observation::IncompleteEvidence,
            "{context}"
        );
        assert!(
            compared.no_longer_observed.is_empty()
                && compared.still_observed.is_empty()
                && compared.newly_observed.is_empty(),
            "{context}: {compared:?}"
        );
    }

    #[test]
    fn a_comparison_needs_verified_controls_in_both_runs() {
        let verified = controlled(ControlStatus::Verified);
        let failed = controlled(ControlStatus::Failed);
        let idle = ran(Profile::AsanUbsan, ProfileStatus::NotRun, Vec::new());
        // The baseline, the retest, or both ran under instruments that were
        // not shown to work, or the profile is missing from the baseline.
        let runs = [
            (Some(&verified), Some(&failed)),
            (Some(&failed), Some(&verified)),
            (Some(&failed), Some(&failed)),
            (Some(&idle), Some(&verified)),
            (None, Some(&verified)),
        ];
        for (number, (before, after)) in runs.into_iter().enumerate() {
            for (earlier, current) in pairs() {
                let compared = compare_case("c", (before, Some(&earlier)), (after, Some(&current)));
                assert_nothing_established(&compared, &format!("runs {number}"));
                // What each run recorded for the case is still stated.
                assert_eq!(
                    (compared.earlier, compared.current),
                    (Some(earlier.status), Some(current.status))
                );
            }
        }
        // A saved comparison cannot state more under a failed control either.
        for (earlier, current) in pairs() {
            let stated = compare_case(
                "c",
                (Some(&verified), Some(&earlier)),
                (Some(&verified), Some(&current)),
            );
            assert!(stated.supported_by((Some(&verified), Some(&current))));
            assert!(!stated.supported_by((Some(&failed), Some(&current))));
            assert!(!stated.supported_by((Some(&idle), Some(&current))));
            assert!(!stated.supported_by((None, Some(&current))));
        }
    }

    #[test]
    fn a_case_that_did_not_reach_an_observation_is_compared_with_nothing() {
        use CaseStatus::*;
        let verified = controlled(ControlStatus::Verified);
        let reported = case("c", SanitizerError, &["aa"]);
        let run = Some(&verified);
        for status in [
            ExecutionFailed,
            SanitizerLogIncomplete,
            TimedOut,
            OutputLimit,
            DescendantsTerminated,
            DescendantsEscaped,
            OutputIncomplete,
            Cancelled,
            SupervisorError,
        ] {
            let stopped = case("c", status, &[]);
            // The case reported before and did not finish now: its earlier
            // fingerprint is not listed as no longer observed.
            let after = compare_case("c", (run, Some(&reported)), (run, Some(&stopped)));
            assert_nothing_established(&after, &format!("{status:?} now"));
            assert_eq!(after.current, Some(status));
            assert!(after.supported_by((run, Some(&stopped))));
            let before = compare_case("c", (run, Some(&stopped)), (run, Some(&reported)));
            assert_nothing_established(&before, &format!("{status:?} before"));
        }
        // The same when the case did not run at all, as after a failed build.
        let missing = compare_case("c", (run, Some(&reported)), (run, None));
        assert_nothing_established(&missing, "not run now");
        assert_eq!(
            (missing.earlier, missing.current),
            (Some(SanitizerError), None)
        );
        assert!(missing.supported_by((run, None)));
        let wire = serde_json::to_value(&missing).unwrap();
        assert_eq!(wire["current"], Value::Null);
        assert_eq!(wire["observation"], "incomplete_evidence");
        assert_eq!(wire["no_longer_observed"], json!([]));
        assert_nothing_established(
            &compare_case("c", (run, None), (run, Some(&reported))),
            "not run before",
        );
        // A saved comparison that lists a fingerprint while it claims nothing
        // is refused.
        let mut listed = missing.clone();
        listed.no_longer_observed.push("aa".into());
        assert!(!listed.supported_by((run, None)));
    }

    #[test]
    fn a_finding_without_a_frame_in_the_project_is_not_compared() {
        use CaseStatus::{NoErrorObserved as Quiet, SanitizerError as Diagnosed};
        let verified = controlled(ControlStatus::Verified);
        let run = Some(&verified);
        // The same report as the symbolizer left it when it could name no
        // file: its fingerprint rests on frames outside the project.
        let outside = CaseResult {
            findings: vec![framed("ee", "outside_project")],
            ..case("c", Diagnosed, &["ee"])
        };
        assert!(!outside.findings[0].stack[0].in_project());
        let inside = case("c", Diagnosed, &["aa"]);
        let quiet = case("c", Quiet, &[]);
        for (earlier, current) in [
            (&outside, &inside),
            (&inside, &outside),
            (&outside, &quiet),
            (&quiet, &outside),
            (&outside, &outside),
        ] {
            let compared = compare_case("c", (run, Some(earlier)), (run, Some(current)));
            assert_nothing_established(&compared, "outside the project");
            assert!(compared.supported_by((run, Some(current))));
        }
        // One finding outside the project is enough.
        let mixed = CaseResult {
            findings: vec![finding("aa"), framed("ee", "outside_project")],
            ..case("c", Diagnosed, &["aa"])
        };
        let compared = compare_case("c", (run, Some(&inside)), (run, Some(&mixed)));
        assert_nothing_established(&compared, "one outside");
        // A saved comparison that states more about such a case is refused.
        let mut stated = compared.clone();
        stated.still_observed = vec!["aa".into()];
        stated.newly_observed = vec!["ee".into()];
        stated.observation = Observation::DiagnosticPersistsAndSetChanged;
        assert_eq!(stated.observation, stated.conclusion());
        assert!(!stated.supported_by((run, Some(&mixed))));
    }

    #[test]
    fn a_saved_comparison_is_held_to_the_run_beside_it_and_to_itself() {
        use CaseStatus::{NoErrorObserved as Quiet, SanitizerError as Diagnosed};
        let verified = controlled(ControlStatus::Verified);
        let run = Some(&verified);
        let now = case("c", Diagnosed, &["bb", "cc"]);
        let partly = compare_case(
            "c",
            (run, Some(&case("c", Diagnosed, &["aa", "bb"]))),
            (run, Some(&now)),
        );
        assert!(partly.supported_by((run, Some(&now))));
        type Edit = fn(&mut CaseComparison);
        let edits: [Edit; 9] = [
            // The claim that matters most: "the earlier diagnostic is gone".
            |c| c.observation = Observation::EarlierDiagnosticNotObserved,
            |c| c.current = Some(Quiet),
            |c| c.newly_observed.clear(),
            |c| c.still_observed.push("dd".into()),
            |c| c.newly_observed.push("bb".into()),
            |c| c.no_longer_observed.push("cc".into()),
            |c| c.no_longer_observed.push("aa".into()),
            |c| c.earlier = None,
            |c| c.earlier = Some(CaseStatus::TimedOut),
        ];
        for (number, edit) in edits.iter().enumerate() {
            let mut edited = partly.clone();
            edit(&mut edited);
            assert!(!edited.supported_by((run, Some(&now))), "edit {number}");
        }
        assert!(!partly.supported_by((run, None)));
        assert!(!partly.supported_by((run, Some(&case("c", Diagnosed, &["bb"])))));

        // The half that describes the baseline has to agree with itself: a
        // baseline that reported has fingerprints, and a quiet one has none.
        // Each edit below keeps the observation its statuses and lists
        // support, and is refused for that half alone.
        let quiet_now = case("c", Quiet, &[]);
        let both_quiet = compare_case("c", (run, Some(&quiet_now)), (run, Some(&quiet_now)));
        let mut invented = both_quiet.clone();
        invented.earlier = Some(Diagnosed);
        invented.observation = Observation::EarlierDiagnosticNotObserved;
        assert_eq!(invented.observation, invented.conclusion());
        assert!(both_quiet.supported_by((run, Some(&quiet_now))));
        assert!(!invented.supported_by((run, Some(&quiet_now))));

        let reports_now = case("c", Diagnosed, &["aa"]);
        let new = compare_case("c", (run, Some(&quiet_now)), (run, Some(&reports_now)));
        let mut different = new.clone();
        different.earlier = Some(Diagnosed);
        different.observation = Observation::DifferentDiagnosticObserved;
        assert_eq!(different.observation, different.conclusion());
        assert!(new.supported_by((run, Some(&reports_now))));
        assert!(!different.supported_by((run, Some(&reports_now))));

        let gone = compare_case("c", (run, Some(&reports_now)), (run, Some(&quiet_now)));
        let mut hidden = gone.clone();
        hidden.earlier = Some(Quiet);
        hidden.observation = Observation::NoDiagnosticInEitherExecution;
        assert_eq!(hidden.observation, hidden.conclusion());
        assert!(gone.supported_by((run, Some(&quiet_now))));
        assert!(!hidden.supported_by((run, Some(&quiet_now))));
    }

    #[test]
    fn limitations_are_generated_from_what_ran() {
        use ProfileStatus::*;
        let asan = Profile::AsanUbsan;
        let listed = |profiles| limitations(&evidence(profiles, false));
        let complete = listed(vec![ran(asan, Complete, Vec::new())]);
        assert_eq!(
            complete,
            [
                Limitation::DeclaredInputsOnly,
                Limitation::LeaksNotChecked,
                Limitation::DataRacesNotChecked,
                Limitation::UninitializedReadsNotChecked,
                Limitation::ControlsAreSpotChecks { profile: asan },
            ]
        );
        let mixed = listed(vec![
            ran(asan, InstrumentUnverified, Vec::new()),
            ran(Profile::Tsan, Unsupported, Vec::new()),
            ran(Profile::Msan, NotRun, Vec::new()),
        ]);
        assert_eq!(
            mixed[4..],
            [
                Limitation::ControlsFailed { profile: asan },
                Limitation::ProfileUnsupported {
                    profile: Profile::Tsan
                },
                Limitation::ProfileNotRun {
                    profile: Profile::Msan
                },
            ]
        );
        // A profile that did run lifts the statement about what it checks.
        let threads = listed(vec![ran(Profile::Tsan, Incomplete, Vec::new())]);
        assert!(!threads.contains(&Limitation::DataRacesNotChecked));
        assert!(threads.contains(&Limitation::UninitializedReadsNotChecked));
    }
}
