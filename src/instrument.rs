//! Sanitizer profiles: how code is instrumented, the environment its processes
//! run in, and the built-in controls that show the instruments were working.
//!
//! One row of the profile table ([`spec`]) defines a profile. To add one, fill
//! in its row and add its control program under `src/controls/`.
use crate::{
    Result,
    config::{Catalog, Language, Limits, Target},
    diagnostics::{self, SourceContext},
    isolation::Isolation,
    process::{self, Invocation, ProcessResult, Termination},
    report::Staging,
    toolchain::base_environment,
    trace::Trace,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Profile {
    #[serde(rename = "asan-ubsan")]
    AsanUbsan,
    #[serde(rename = "tsan")]
    Tsan,
    #[serde(rename = "msan")]
    Msan,
    #[serde(rename = "coverage")]
    Coverage,
}

/// One deliberate run of a control program.
pub struct ControlSpec {
    /// The single argument passed to the control program.
    pub mode: &'static str,
    /// The finding kind the instrument must report, or `None` for the clean run.
    pub expected: Option<&'static str>,
}

struct Spec {
    name: &'static str,
    /// Why this build cannot run the profile, when it cannot.
    unsupported: Option<&'static str>,
    /// Compiler flags that select and configure the instrument.
    sanitize: &'static [&'static str],
    /// Runtime options, in addition to the base environment.
    environment: &'static [(&'static str, &'static str)],
    /// Variables that receive the registered llvm-symbolizer path.
    symbolizer_variables: &'static [&'static str],
    control_source: &'static str,
    controls: &'static [ControlSpec],
}

const NOT_IMPLEMENTED: &str = "not implemented in this build";

const fn unimplemented(name: &'static str) -> Spec {
    Spec {
        name,
        unsupported: Some(NOT_IMPLEMENTED),
        sanitize: &[],
        environment: &[],
        symbolizer_variables: &[],
        control_source: "",
        controls: &[],
    }
}

const fn spec(profile: Profile) -> Spec {
    match profile {
        Profile::AsanUbsan => Spec {
            name: "asan-ubsan",
            unsupported: None,
            sanitize: &["-fsanitize=address,undefined", "-fno-sanitize-recover=all"],
            environment: &[
                (
                    "ASAN_OPTIONS",
                    "halt_on_error=1:abort_on_error=0:detect_leaks=0",
                ),
                (
                    "UBSAN_OPTIONS",
                    "halt_on_error=1:print_stacktrace=1:report_error_type=1",
                ),
            ],
            symbolizer_variables: &["ASAN_SYMBOLIZER_PATH", "UBSAN_SYMBOLIZER_PATH"],
            control_source: include_str!("controls/asan-ubsan.c"),
            controls: &[
                ControlSpec {
                    mode: "heap-buffer-overflow",
                    expected: Some("heap-buffer-overflow"),
                },
                ControlSpec {
                    mode: "signed-integer-overflow",
                    expected: Some("signed-integer-overflow"),
                },
                ControlSpec {
                    mode: "clean",
                    expected: None,
                },
            ],
        },
        Profile::Tsan => unimplemented("tsan"),
        Profile::Msan => unimplemented("msan"),
        Profile::Coverage => unimplemented("coverage"),
    }
}

impl Profile {
    pub const ALL: [Profile; 4] = [
        Profile::AsanUbsan,
        Profile::Tsan,
        Profile::Msan,
        Profile::Coverage,
    ];

    pub fn name(self) -> &'static str {
        spec(self).name
    }

    /// Why this build cannot run the profile, if it cannot.
    pub fn unsupported(self) -> Option<&'static str> {
        spec(self).unsupported
    }
}

impl std::fmt::Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// How one profile will be built and run. Part of the run definition, so a
/// retest is refused when any of it changes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfilePlan {
    pub profile: Profile,
    /// False for `optional_profiles`: recorded, but not needed for a clean outcome.
    pub required: bool,
    /// Instrumentation arguments shared by the control and the target build.
    pub compile_args: Vec<String>,
    /// Sanitizer options added to the base environment of every run.
    pub runtime_env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported: Option<String>,
}

fn compile_arguments(profile: Profile, target: &Target) -> Vec<String> {
    let (driver, language) = match target.language {
        Language::C => ("gcc", "c"),
        Language::Cpp => ("g++", "c++"),
    };
    let mut args = vec![
        // C++ driver mode selects both the standard library and the C++ UBSan
        // runtime, even when the registered executable is named `clang`.
        format!("--driver-mode={driver}"),
        "-x".into(),
        language.into(),
        format!("-std={}", target.standard().flag()),
        "-O1".into(),
        "-g".into(),
        "-fno-omit-frame-pointer".into(),
        "-fno-optimize-sibling-calls".into(),
    ];
    args.extend(spec(profile).sanitize.iter().map(|flag| flag.to_string()));
    args.extend(["-fno-common", "-Wall", "-Wextra", "-Wpedantic"].map(String::from));
    args
}

/// The plans for every profile a target names, required profiles first.
pub fn plan(target: &Target, catalog: &Catalog) -> Vec<ProfilePlan> {
    let profiles = target.profiles.iter().map(|profile| (*profile, true));
    let optional = target
        .optional_profiles
        .iter()
        .map(|profile| (*profile, false));
    profiles
        .chain(optional)
        .map(|(profile, required)| {
            let spec = spec(profile);
            if let Some(reason) = spec.unsupported {
                return ProfilePlan {
                    profile,
                    required,
                    compile_args: Vec::new(),
                    runtime_env: BTreeMap::new(),
                    unsupported: Some(reason.into()),
                };
            }
            let mut runtime_env: BTreeMap<String, String> = spec
                .environment
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect();
            if let Some(symbolizer) = catalog.tools.get("llvm-symbolizer") {
                for variable in spec.symbolizer_variables {
                    runtime_env.insert(
                        variable.to_string(),
                        symbolizer.to_string_lossy().into_owned(),
                    );
                }
            }
            ProfilePlan {
                profile,
                required,
                compile_args: compile_arguments(profile, target),
                runtime_env,
                unsupported: None,
            }
        })
        .collect()
}

/// Registered tools the profiles of a target make use of.
pub fn tools(target: &Target, catalog: &Catalog) -> Vec<&'static str> {
    let symbolized = target
        .profiles
        .iter()
        .chain(&target.optional_profiles)
        .any(|profile| {
            let spec = spec(*profile);
            spec.unsupported.is_none() && !spec.symbolizer_variables.is_empty()
        });
    if symbolized && catalog.tools.contains_key("llvm-symbolizer") {
        vec!["llvm-symbolizer"]
    } else {
        Vec::new()
    }
}

/// The complete environment of a process run under a profile.
pub fn environment(plan: &ProfilePlan) -> BTreeMap<String, String> {
    let mut environment = base_environment();
    environment.extend(plan.runtime_env.clone());
    environment
}

/// Target-specific compiler arguments: definitions, include directories,
/// sources from the evidence snapshot, and the output path.
pub fn target_arguments(target: &Target, snapshot: &Path, program: &Path) -> Vec<String> {
    let mut args: Vec<String> = target
        .defines
        .iter()
        .map(|define| format!("-D{define}"))
        .collect();
    for dir in &target.include_dirs {
        args.push("-I".into());
        args.push(snapshot.join(dir).to_string_lossy().into_owned());
    }
    args.extend(
        target
            .sources
            .iter()
            .map(|source| snapshot.join(source).to_string_lossy().into_owned()),
    );
    args.push("-o".into());
    args.push(program.to_string_lossy().into_owned());
    args
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRecord {
    pub arguments: Vec<String>,
    pub process: ProcessResult,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    /// Every positive control was detected and the clean control stayed clean.
    Verified,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRun {
    pub mode: String,
    /// The finding kind that had to be reported; absent for the clean control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// Finding kinds the instrument actually reported.
    pub observed: Vec<String>,
    pub termination: Termination,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub verified: bool,
}

/// Evidence that a profile's instruments detected a known fault, and stayed
/// silent on a known-clean run, in this environment at the time of the check.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Controls {
    pub status: ControlStatus,
    /// Evidence path of the control source that was compiled.
    pub source: PathBuf,
    pub build: BuildRecord,
    pub positive: Vec<ControlRun>,
    /// Absent only when the control could not be built or the run was cut short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negative: Option<ControlRun>,
}

/// The evidence path of a profile's control source.
pub fn control_path(profile: Profile) -> PathBuf {
    Path::new("controls").join(format!("{}.c", profile.name()))
}

pub struct ControlRunner<'a> {
    pub compiler: &'a Path,
    /// A private directory for this profile; the control lives beneath it.
    pub working: &'a Path,
    pub staging: &'a mut Staging,
    pub limits: &'a Limits,
    pub isolation: &'a Isolation,
    pub cancel: &'a AtomicBool,
    pub trace: &'a mut Trace,
}

/// Build the profile's control with exactly its instrumentation arguments and
/// run each mode under exactly its runtime environment and isolation. Target
/// definitions and include paths are deliberately left out, so that a target
/// macro can neither break nor fake a control.
pub fn run_controls(plan: &ProfilePlan, runner: ControlRunner<'_>) -> Result<Controls> {
    let spec = spec(plan.profile);
    let relative = control_path(plan.profile);
    let source = runner
        .staging
        .capture(&relative, spec.control_source.as_bytes())?;
    let directory = runner.working.join("control");
    crate::report::private_dir(&directory.join("home"))?;
    crate::report::private_dir(&directory.join("tmp"))?;
    let program = directory.join("control");
    let mut arguments = plan.compile_args.clone();
    arguments.push(source.to_string_lossy().into_owned());
    arguments.push("-o".into());
    arguments.push(program.to_string_lossy().into_owned());
    let build = process::execute(
        Invocation {
            program: runner.compiler,
            args: &arguments,
            cwd: &directory,
            stdin: None,
            env: &base_environment(),
            isolation: runner.isolation,
            timeout_ms: runner.limits.build_timeout_ms,
            output_bytes: runner.limits.output_bytes,
        },
        runner.cancel,
    );
    runner.trace.process(&build)?;
    let mut positive = Vec::new();
    let mut negative = None;
    if build.succeeded() {
        let environment = environment(plan);
        let files = [PathBuf::from(
            relative.file_name().expect("control file name"),
        )];
        let context = SourceContext {
            snapshot: source.parent().expect("control directory"),
            files: &files,
            program: &program,
        };
        for control in spec.controls {
            let args = vec![control.mode.to_string()];
            let run = process::execute(
                Invocation {
                    program: &program,
                    args: &args,
                    cwd: &directory,
                    stdin: None,
                    env: &environment,
                    isolation: runner.isolation,
                    timeout_ms: runner.limits.test_timeout_ms,
                    output_bytes: runner.limits.output_bytes,
                },
                runner.cancel,
            );
            runner.trace.process(&run)?;
            let observed: Vec<String> = diagnostics::parse(&run.stderr, &context)
                .into_iter()
                .map(|finding| finding.kind)
                .collect();
            let exited = run.termination == Termination::Exited;
            let verified = match control.expected {
                Some(kind) => exited && observed.iter().any(|seen| seen == kind),
                None => {
                    run.succeeded()
                        && observed.is_empty()
                        && !diagnostics::has_fragment(&run.stderr)
                }
            };
            let record = ControlRun {
                mode: control.mode.into(),
                expected: control.expected.map(String::from),
                observed,
                termination: run.termination,
                exit_code: run.exit_code,
                signal: run.signal,
                verified,
            };
            match control.expected {
                Some(_) => positive.push(record),
                None => negative = Some(record),
            }
        }
    }
    let expected_positive = spec
        .controls
        .iter()
        .filter(|control| control.expected.is_some())
        .count();
    let verified = build.succeeded()
        && expected_positive > 0
        && positive.len() == expected_positive
        && positive.iter().all(|run| run.verified)
        && negative.as_ref().is_some_and(|run| run.verified);
    Ok(Controls {
        status: if verified {
            ControlStatus::Verified
        } else {
            ControlStatus::Failed
        },
        source: relative,
        build: BuildRecord {
            arguments,
            process: build,
        },
        positive,
        negative,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_are_stable_and_only_asan_ubsan_is_implemented() {
        let names: Vec<&str> = Profile::ALL.iter().map(|profile| profile.name()).collect();
        assert_eq!(names, ["asan-ubsan", "tsan", "msan", "coverage"]);
        for profile in Profile::ALL {
            assert_eq!(
                serde_json::to_value(profile).unwrap(),
                profile.name(),
                "wire name"
            );
            assert_eq!(
                serde_json::from_value::<Profile>(profile.name().into()).unwrap(),
                profile
            );
        }
        assert!(Profile::AsanUbsan.unsupported().is_none());
        for profile in [Profile::Tsan, Profile::Msan, Profile::Coverage] {
            assert_eq!(profile.unsupported(), Some(NOT_IMPLEMENTED));
        }
        assert!(serde_json::from_str::<Profile>("\"asan\"").is_err());
    }

    #[test]
    fn every_implemented_profile_has_positive_and_clean_controls() {
        for profile in Profile::ALL {
            let spec = spec(profile);
            if spec.unsupported.is_some() {
                continue;
            }
            assert!(!spec.control_source.is_empty());
            assert!(spec.controls.iter().any(|c| c.expected.is_some()));
            assert_eq!(
                spec.controls.iter().filter(|c| c.expected.is_none()).count(),
                1
            );
            // Each mode must be an argument the control source tests for.
            for control in spec.controls {
                assert!(
                    spec.control_source
                        .contains(&format!("\"{}\"", control.mode)),
                    "{} lacks mode {}",
                    spec.name,
                    control.mode
                );
            }
        }
    }
}
