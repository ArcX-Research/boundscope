//! Fixed cases under sanitizer profiles.
//!
//! For each profile of the target: show that the instruments work with the
//! profile's built-in control, build the target, and run every declared case
//! on its exact recorded input.
use super::{ComparisonDetail, Context, Prepared, Verdict};
use crate::{
    Result,
    config::{Catalog, TOTAL_INPUT_BYTES, Target},
    diagnostics::{self, CWE_MAPPING, Finding, SourceContext},
    digest,
    files::Directory,
    instrument::{
        self, BuildRecord, Compile, ControlRunner, ControlStatus, Controls, Profile, ProfilePlan,
    },
    model::{CaseStatus, Execution, Outcome},
    process::{self, Invocation, ProcessResult, Termination},
    report::{Report, private_dir},
    toolchain::base_environment,
    trace::Phase,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

const INTERPRETATION: &str = "No errors observed applies only to these inputs and this instrumented build; it is not proof of memory safety.";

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
    pub findings: Vec<Finding>,
    pub process: ProcessResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRun {
    pub profile: Profile,
    pub status: ProfileStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CaseComparison {
    pub case_id: String,
    /// `null` when the case was not executed in the baseline.
    pub earlier: Option<CaseStatus>,
    /// `null` when the case was not executed in this run.
    pub current: Option<CaseStatus>,
    /// Finding fingerprints seen in the baseline and not in this run.
    pub resolved: Vec<String>,
    /// Finding fingerprints seen in both runs.
    pub persisting: Vec<String>,
    /// Finding fingerprints seen only in this run.
    pub introduced: Vec<String>,
    pub observation: String,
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

/// A supervisor intervention decides the status; otherwise a complete finding
/// does; otherwise only a quiet, successful run counts as no error observed.
fn case_status(process: &ProcessResult, findings: &[Finding]) -> CaseStatus {
    if let Some(forced) = CaseStatus::from_termination(process.termination) {
        forced
    } else if !findings.is_empty() {
        CaseStatus::SanitizerError
    } else if process.succeeded() && !diagnostics::has_fragment(&process.stderr) {
        CaseStatus::NoErrorObserved
    } else {
        CaseStatus::ExecutionFailed
    }
}

impl ProfileRun {
    fn idle(plan: &ProfilePlan, status: ProfileStatus, detail: &str) -> Self {
        Self {
            profile: plan.profile,
            status,
            detail: Some(detail.into()),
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

fn compare_case(
    id: &str,
    earlier: Option<&CaseResult>,
    current: Option<&CaseResult>,
) -> CaseComparison {
    let before = fingerprints(earlier);
    let after = fingerprints(current);
    let list = |set: Vec<&&str>| {
        set.into_iter()
            .map(|print| print.to_string())
            .collect::<Vec<_>>()
    };
    let resolved = list(before.difference(&after).collect());
    let persisting = list(before.intersection(&after).collect());
    let introduced = list(after.difference(&before).collect());
    let earlier = earlier.map(|case| case.status);
    let current = current.map(|case| case.status);
    use CaseStatus::{NoErrorObserved as Quiet, SanitizerError as Diagnosed};
    let observation = match (earlier, current) {
        (Some(Diagnosed), Some(Quiet)) => "earlier diagnostic not observed in this retest",
        (Some(Quiet), Some(Quiet)) => "no diagnostic observed in either execution",
        (Some(Quiet), Some(Diagnosed)) => "new sanitizer diagnostic observed",
        (Some(Diagnosed), Some(Diagnosed)) => {
            if resolved.is_empty() && introduced.is_empty() {
                "same sanitizer diagnostic persists"
            } else if persisting.is_empty() {
                "earlier diagnostic not observed; a different diagnostic is now observed"
            } else {
                "an earlier diagnostic persists and the set of diagnostics changed"
            }
        }
        _ => "incomplete evidence; no clean comparison established",
    };
    CaseComparison {
        case_id: id.into(),
        earlier,
        current,
        resolved,
        persisting,
        introduced,
        observation: observation.into(),
    }
}

fn executed<'a>(run: Option<&'a ProfileRun>, id: &str) -> Option<&'a CaseResult> {
    run.and_then(|run| run.cases.iter().find(|case| case.id == id))
}

fn compare(target: &Target, earlier: &Evidence, current: &Evidence) -> Comparison {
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
                                    executed(old, &case.id),
                                    executed(Some(run), &case.id),
                                )
                            })
                            .collect()
                    },
                }
            })
            .collect(),
    }
}

fn limitations(plan: &Plan, evidence: &Evidence) -> Vec<String> {
    let mut limitations = vec![
        "Only declared inputs and instrumented code were exercised; no path-coverage claim.".into(),
        "Leak detection, thread checking, fuzzing and static analysis were not performed.".into(),
    ];
    for (planned, run) in plan.profiles.iter().zip(&evidence.profiles) {
        let name = planned.profile.name();
        match run.status {
            ProfileStatus::Unsupported => limitations.push(format!(
                "Profile {name} was requested but is {}; nothing ran under it.",
                planned.unsupported.as_deref().unwrap_or("unsupported")
            )),
            ProfileStatus::InstrumentUnverified => limitations.push(format!(
                "Profile {name}: the built-in control did not behave as expected, so nothing observed under this profile shows the absence of errors."
            )),
            ProfileStatus::NotRun => {
                limitations.push(format!("Profile {name} did not run before cancellation."))
            }
            ProfileStatus::Complete | ProfileStatus::Incomplete => limitations.push(format!(
                "Profile {name}: the built-in control showed that known faults were reported in this environment at the time of the run; it does not show that every kind of error is detected."
            )),
        }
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
    let snapshot = staging.path().join("project");
    let files: Vec<PathBuf> = target
        .sources
        .iter()
        .chain(&target.headers)
        .cloned()
        .collect();
    let mut profiles = Vec::new();
    let mut programs = Vec::new();
    for planned in &plan.profiles {
        if let Some(reason) = &planned.unsupported {
            profiles.push(ProfileRun::idle(
                planned,
                ProfileStatus::Unsupported,
                reason,
            ));
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            profiles.push(ProfileRun::idle(
                planned,
                ProfileStatus::NotRun,
                "cancelled before this profile started",
            ));
            continue;
        }
        trace.profile(Some(planned.profile));
        let directory = working.join(planned.profile.name());
        private_dir(&directory.join("home"))?;
        private_dir(&directory.join("tmp"))?;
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
        arguments.extend(instrument::target_arguments(target, &snapshot, &program));
        let (build, built) = instrument::compile(
            Compile {
                compiler: &toolchain.compiler.path,
                arguments,
                program: &program,
                cwd: &directory,
                limits: &target.limits,
                isolation,
                cancel,
            },
            trace,
        )?;
        let mut cases = Vec::new();
        if let Some(built) = &built {
            let environment = instrument::environment(planned);
            let source = SourceContext {
                snapshot: &snapshot,
                files: &files,
            };
            for (index, case) in target.cases.iter().enumerate() {
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                trace.phase(Phase::Case, Some(index))?;
                // An earlier case could have replaced the program.
                built.verify()?;
                let input = staging.path().join(input_path(&case.id));
                let case_directory = directory.join(format!("case-{}", case.id));
                private_dir(&case_directory.join("home"))?;
                private_dir(&case_directory.join("tmp"))?;
                let process = process::execute(
                    Invocation {
                        program: &built.path,
                        args: &case.args,
                        cwd: &case_directory,
                        stdin: Some(&input),
                        env: &environment,
                        isolation,
                        timeout_ms: target.limits.test_timeout_ms,
                        output_bytes: target.limits.output_bytes,
                    },
                    cancel,
                );
                trace.process(&process)?;
                let findings =
                    diagnostics::parse(&process.stderr, &source, planned.profile.families());
                cases.push(CaseResult {
                    id: case.id.clone(),
                    status: case_status(&process, &findings),
                    findings,
                    process,
                });
            }
        }
        programs.extend(built);
        let mut run = ProfileRun {
            profile: planned.profile,
            status: ProfileStatus::Incomplete,
            detail: None,
            controls: Some(controls),
            build: Some(build),
            cases,
        };
        run.status = run.conclusion(planned, target.cases.len());
        run.detail = match run.status {
            ProfileStatus::InstrumentUnverified => Some(
                "the built-in control did not behave as expected; this profile cannot support a clean result"
                    .into(),
            ),
            ProfileStatus::Incomplete if run.build.as_ref().is_some_and(|b| b.program_sha256.is_none()) => {
                Some("the target build did not produce a program".into())
            }
            ProfileStatus::Incomplete => Some("not every case ran to its own end".into()),
            _ => None,
        };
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
        limitations: limitations(plan, &evidence),
        outcome,
        execution,
        evidence: super::Evidence::Cases(evidence),
        programs,
    })
}

impl Evidence {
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
    /// Only relations that hold in every version are checked: saved logs are
    /// never parsed again, so a later parser cannot invalidate old evidence.
    pub fn verify(&self, report: &Report) -> Result<()> {
        let mismatch = |what: &str| Err(format!("saved evidence is inconsistent: {what}"));
        let target = &report.definition.target;
        let super::Plan::Cases(plan) = &report.definition.plan else {
            return mismatch("fixed-case evidence without a cases plan");
        };
        if self.cwe_mapping != CWE_MAPPING {
            return mismatch("unknown weakness mapping");
        }
        // The definition fixes each input by digest; the manifest must agree.
        if plan.inputs.len() != target.cases.len() {
            return mismatch("planned inputs differ from the cases");
        }
        for (input, case) in plan.inputs.iter().zip(&target.cases) {
            let path = input_path(&case.id);
            let listed = report.files.iter().find(|file| file.path == path);
            if input.case != case.id
                || listed
                    .is_none_or(|file| file.sha256 != input.sha256 || file.bytes != input.bytes)
            {
                return mismatch("a case input differs from its definition");
            }
        }
        if self.profiles.len() != plan.profiles.len() {
            return mismatch("profiles differ from the plan");
        }
        for (planned, run) in plan.profiles.iter().zip(&self.profiles) {
            if run.profile != planned.profile
                || run.controls.is_some() != run.build.is_some()
                || (planned.unsupported.is_some() && run.controls.is_some())
            {
                return mismatch("a profile run differs from its plan");
            }
            if let Some(controls) = &run.controls {
                if controls.status != controls.conclusion()
                    || controls.source != instrument::control_path(run.profile)
                {
                    return mismatch("control status is not supported by its runs");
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
            for case in &run.cases {
                let forced = CaseStatus::from_termination(case.process.termination);
                let consistent = match (forced, case.status) {
                    (Some(forced), status) => forced == status,
                    (None, CaseStatus::SanitizerError) => !case.findings.is_empty(),
                    (None, CaseStatus::NoErrorObserved) => {
                        case.findings.is_empty() && case.process.succeeded()
                    }
                    (None, CaseStatus::ExecutionFailed) => case.findings.is_empty(),
                    (None, _) => false,
                };
                if !consistent {
                    return mismatch("a case status is not supported by its process and findings");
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
                let known = |id: &str| target.cases.iter().any(|case| case.id == id);
                if detail.profiles.len() != self.profiles.len()
                    || detail
                        .profiles
                        .iter()
                        .zip(&self.profiles)
                        .any(|(compared, run)| {
                            compared.profile != run.profile
                                || compared.cases.iter().any(|case| !known(&case.case_id))
                        })
                {
                    return mismatch("comparison differs from the definition");
                }
                Ok(())
            }
        }
    }

    /// Per-profile status, cases with their status, and findings grouped by
    /// fingerprint so that one defect reached by many cases is listed once.
    pub fn summarize(&self, report: &Report) -> Map<String, Value> {
        let planned_cases = report.definition.target.cases.len();
        let mut findings: Vec<Value> = Vec::new();
        let mut index: BTreeMap<(Profile, &str), usize> = BTreeMap::new();
        let mut cases_executed = 0usize;
        let mut runnable = 0usize;
        let mut profiles = Vec::new();
        for run in &self.profiles {
            cases_executed += run.cases.len();
            runnable += usize::from(run.status != ProfileStatus::Unsupported);
            for case in &run.cases {
                for finding in &case.findings {
                    let key = (run.profile, finding.fingerprint.as_str());
                    let at = *index.entry(key).or_insert_with(|| {
                        findings.push(json!({
                            "fingerprint": finding.fingerprint,
                            "sanitizer": finding.sanitizer,
                            "kind": finding.kind,
                            "cwe": finding.cwe,
                            "summary": finding.summary,
                            "location": finding.location,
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
                "detail": run.detail,
                "controls": run.controls.as_ref().map(|controls| controls.status),
                "build_termination": run.build.as_ref().map(|build| build.process.termination),
                "build_exit_code": run.build.as_ref().and_then(|build| build.process.exit_code),
                "cases": run.cases.iter().map(|case| json!({
                    "id": case.id,
                    "status": case.status,
                    "findings": case.findings.iter().map(|f| &f.fingerprint).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            }));
        }
        let mut summary = Map::new();
        for (key, value) in [
            ("profiles", json!(profiles)),
            ("findings", json!(findings)),
            ("finding_count", json!(findings.len())),
            ("cases_planned", json!(planned_cases * runnable)),
            ("cases_executed", json!(cases_executed)),
            ("interpretation", json!(INTERPRETATION)),
        ] {
            summary.insert(key.into(), value);
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(termination: &str, exit_code: Option<i32>, stderr: &str) -> ProcessResult {
        serde_json::from_value(json!({
            "termination": termination, "exit_code": exit_code, "signal": null, "duration_ms": 1,
            "stdout": "", "stderr": stderr, "captured_bytes": stderr.len(), "output_truncated": false
        }))
        .unwrap()
    }

    fn finding(fingerprint: &str) -> Finding {
        serde_json::from_value(json!({
            "sanitizer": "AddressSanitizer", "kind": "heap-buffer-overflow", "summary": "s",
            "stack": [], "fingerprint": fingerprint
        }))
        .unwrap()
    }

    fn case(id: &str, status: CaseStatus, prints: &[&str]) -> CaseResult {
        CaseResult {
            id: id.into(),
            status,
            findings: prints.iter().map(|print| finding(print)).collect(),
            process: process("exited", Some(0), ""),
        }
    }

    fn planned(profile: Profile, required: bool, supported: bool) -> ProfilePlan {
        ProfilePlan {
            profile,
            required,
            compile_args: Vec::new(),
            runtime_env: BTreeMap::new(),
            unsupported: (!supported).then(|| "not implemented in this build".into()),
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
            detail: None,
            controls: None,
            build: None,
            cases,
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
    fn a_case_is_clean_only_when_it_exits_zero_without_sanitizer_text() {
        let found = [finding("a")];
        assert_eq!(
            case_status(&process("exited", Some(0), ""), &[]),
            CaseStatus::NoErrorObserved
        );
        assert_eq!(
            case_status(&process("exited", Some(97), "report"), &found),
            CaseStatus::SanitizerError
        );
        // A complete finding still counts when the process died from a signal.
        let mut signalled = process("exited", None, "report");
        signalled.signal = Some(6);
        assert_eq!(case_status(&signalled, &found), CaseStatus::SanitizerError);
        assert_eq!(case_status(&signalled, &[]), CaseStatus::ExecutionFailed);
        assert_eq!(
            case_status(&process("exited", Some(3), ""), &[]),
            CaseStatus::ExecutionFailed
        );
        // Runtime failures and cut-off reports are never clean, even with exit 0.
        for stderr in [
            "AddressSanitizer: ERROR: Flag parsing failed.",
            "==7==AddressSanitizer: detect_leaks is not supported on this platform.",
            "==7==WARNING: Can't read from symbolizer at fd 3",
            "==7==ERROR: AddressSanitizer: heap-buffer-overflow on address",
            "a.c:1:2: runtime error: signed integer overflow",
            "AddressSanitizer:DEADLYSIGNAL",
        ] {
            assert_eq!(
                case_status(&process("exited", Some(0), stderr), &[]),
                CaseStatus::ExecutionFailed,
                "{stderr}"
            );
        }
        // A supervisor intervention decides the status even beside a finding.
        for (termination, status) in [
            ("timed_out", CaseStatus::TimedOut),
            ("cancelled", CaseStatus::Cancelled),
            ("output_limit", CaseStatus::OutputLimit),
            ("descendants_terminated", CaseStatus::DescendantsTerminated),
            ("output_incomplete", CaseStatus::OutputIncomplete),
            ("supervisor_error", CaseStatus::SupervisorError),
        ] {
            assert_eq!(case_status(&process(termination, None, ""), &found), status);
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
        use CaseStatus::{NoErrorObserved as Quiet, SanitizerError as Diagnosed, TimedOut};
        let observe = |earlier: Option<CaseResult>, current: Option<CaseResult>| {
            compare_case("c", earlier.as_ref(), current.as_ref())
        };
        let same = observe(
            Some(case("c", Diagnosed, &["aa"])),
            Some(case("c", Diagnosed, &["aa"])),
        );
        assert_eq!(same.observation, "same sanitizer diagnostic persists");
        assert_eq!(
            (
                same.resolved.len(),
                same.persisting.as_slice(),
                same.introduced.len()
            ),
            (0, &["aa".to_string()][..], 0)
        );
        let different = observe(
            Some(case("c", Diagnosed, &["aa"])),
            Some(case("c", Diagnosed, &["bb"])),
        );
        assert_eq!(
            different.observation,
            "earlier diagnostic not observed; a different diagnostic is now observed"
        );
        assert_eq!(different.resolved, ["aa"]);
        assert_eq!(different.introduced, ["bb"]);
        assert!(different.persisting.is_empty());
        let partly = observe(
            Some(case("c", Diagnosed, &["aa", "bb"])),
            Some(case("c", Diagnosed, &["bb", "cc"])),
        );
        assert_eq!(
            partly.observation,
            "an earlier diagnostic persists and the set of diagnostics changed"
        );
        assert_eq!(
            (partly.resolved, partly.persisting, partly.introduced),
            (
                vec!["aa".to_string()],
                vec!["bb".to_string()],
                vec!["cc".to_string()]
            )
        );
        let fixed = observe(
            Some(case("c", Diagnosed, &["aa"])),
            Some(case("c", Quiet, &[])),
        );
        assert_eq!(
            fixed.observation,
            "earlier diagnostic not observed in this retest"
        );
        assert_eq!(fixed.resolved, ["aa"]);
        assert_eq!(
            observe(Some(case("c", Quiet, &[])), Some(case("c", Quiet, &[]))).observation,
            "no diagnostic observed in either execution"
        );
        assert_eq!(
            observe(
                Some(case("c", Quiet, &[])),
                Some(case("c", Diagnosed, &["aa"]))
            )
            .observation,
            "new sanitizer diagnostic observed"
        );
        // Anything short of two complete observations establishes nothing.
        for (earlier, current) in [
            (
                Some(case("c", Diagnosed, &["aa"])),
                Some(case("c", TimedOut, &[])),
            ),
            (Some(case("c", TimedOut, &[])), Some(case("c", Quiet, &[]))),
            (None, Some(case("c", Quiet, &[]))),
            (Some(case("c", Diagnosed, &["aa"])), None),
        ] {
            let compared = observe(earlier, current);
            assert_eq!(
                compared.observation,
                "incomplete evidence; no clean comparison established"
            );
        }
        let missing = observe(Some(case("c", Diagnosed, &["aa"])), None);
        assert_eq!((missing.earlier, missing.current), (Some(Diagnosed), None));
        assert_eq!(
            serde_json::to_value(&missing).unwrap()["current"],
            Value::Null
        );
    }
}
