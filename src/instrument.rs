//! Sanitizer profiles: how code is instrumented, the environment its processes
//! run in, and the built-in controls that show the instruments were working.
//!
//! One row of the profile table ([`spec`]) defines a profile. To add one, fill
//! in its row, add its control program under `src/controls/`, and list the
//! report families its runtime prints.
use crate::{
    Result,
    config::{Catalog, Language, Limits, Target},
    diagnostics::{self, Family, SourceContext},
    isolation::Isolation,
    process::{self, Invocation, ProcessResult, Termination},
    report::Staging,
    stream::{StreamName, StreamRecord, StreamRef, StreamSource, Streams},
    toolchain::{base_environment, sha256_of},
    trace::Trace,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    os::unix::fs::OpenOptionsExt,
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

/// Why a build of this tool cannot run a profile. A code, not a sentence.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Unsupported {
    /// The profile is declared, and this build does not implement it.
    NotImplemented,
}

/// One deliberate run of a control program.
pub struct ControlSpec {
    /// The single argument passed to the control program.
    pub mode: &'static str,
    /// The finding kind the instrument must report, or `None` for the run
    /// that must stay clean.
    pub expected: Option<&'static str>,
}

struct Spec {
    name: &'static str,
    /// Why this build cannot run the profile, when it cannot.
    unsupported: Option<Unsupported>,
    /// The value of `-fsanitize=` for C and for C++.
    sanitize: [&'static str; 2],
    /// Further flags that configure the instrument.
    flags: &'static [&'static str],
    /// Runtime options, in addition to the base environment.
    environment: &'static [(&'static str, &'static str)],
    /// Variables that receive the registered llvm-symbolizer path.
    symbolizer_variables: &'static [&'static str],
    /// The report families the profile's runtimes print.
    families: &'static [Family],
    control_source: &'static str,
    controls: &'static [ControlSpec],
}

const fn unimplemented(name: &'static str) -> Spec {
    Spec {
        name,
        unsupported: Some(Unsupported::NotImplemented),
        sanitize: ["", ""],
        flags: &[],
        environment: &[],
        symbolizer_variables: &[],
        families: &[],
        control_source: "",
        controls: &[],
    }
}

const fn spec(profile: Profile) -> Spec {
    match profile {
        Profile::AsanUbsan => Spec {
            name: "asan-ubsan",
            unsupported: None,
            // Since Clang 21 `undefined` no longer includes `vptr`; without it
            // a bad C++ downcast passes unnoticed.
            sanitize: ["address,undefined", "address,undefined,vptr"],
            flags: &[
                "-fno-sanitize-recover=all",
                "-fsanitize-address-use-after-return=always",
            ],
            // Common flags are process-global and the UBSan value wins, so
            // both variables carry the same exit behaviour. The exit code
            // only corroborates a report; the report text is the evidence.
            environment: &[
                (
                    "ASAN_OPTIONS",
                    "abort_on_error=0:halt_on_error=1:exitcode=97:detect_leaks=0:detect_stack_use_after_return=1:strict_string_checks=1:check_initialization_order=1:strict_init_order=1:detect_container_overflow=1:alloc_dealloc_mismatch=1:detect_odr_violation=2:allocator_may_return_null=0:handle_abort=1:handle_sigtrap=1:handle_sigill=1:handle_segv=1:handle_sigbus=1:handle_sigfpe=1:symbolize=1:log_to_syslog=0:color=never",
                ),
                (
                    "UBSAN_OPTIONS",
                    "abort_on_error=0:halt_on_error=1:exitcode=97:print_stacktrace=1:report_error_type=1:symbolize=1:log_to_syslog=0:color=never",
                ),
            ],
            symbolizer_variables: &["ASAN_SYMBOLIZER_PATH", "UBSAN_SYMBOLIZER_PATH"],
            families: &[diagnostics::ADDRESS, diagnostics::UNDEFINED],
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
    pub fn unsupported(self) -> Option<Unsupported> {
        spec(self).unsupported
    }

    /// The report families to look for in the output of this profile's runs.
    pub fn families(self) -> &'static [Family] {
        spec(self).families
    }
}

impl std::str::FromStr for Profile {
    type Err = String;

    fn from_str(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.name() == name)
            .ok_or_else(|| format!("unknown profile: {name}"))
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
    pub unsupported: Option<Unsupported>,
}

fn compile_arguments(profile: Profile, target: &Target) -> Vec<String> {
    let spec = spec(profile);
    let (driver, language, sanitize) = match target.language {
        Language::C => ("gcc", "c", spec.sanitize[0]),
        Language::Cpp => ("g++", "c++", spec.sanitize[1]),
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
        // DWARF 4 keeps every supported symbolizer able to read the build.
        "-gdwarf-4".into(),
        "-fno-omit-frame-pointer".into(),
        "-fno-optimize-sibling-calls".into(),
        format!("-fsanitize={sanitize}"),
    ];
    args.extend(spec.flags.iter().map(|flag| flag.to_string()));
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
                    unsupported: Some(reason),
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
    /// What the compiler printed, kept as evidence files.
    pub streams: Streams,
    /// SHA-256 of the program the build produced. An observation of this
    /// run: linked programs are not bit-reproducible, so it is never compared
    /// across runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_sha256: Option<String>,
}

/// A program this run built, pinned by content. A program under test runs
/// with the user's permissions and could replace the executable that later
/// cases run; [`BuiltProgram::verify`] is called before every use and once
/// more before publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltProgram {
    pub path: PathBuf,
    pub sha256: String,
}

impl BuiltProgram {
    fn fingerprint(path: &Path) -> Result<String> {
        // A link in place of the program is a replacement, not the program.
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| e.to_string())
            .and_then(sha256_of)
    }

    pub fn record(path: &Path) -> Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            sha256: Self::fingerprint(path)
                .map_err(|e| format!("fingerprinting the built program: {e}"))?,
        })
    }

    /// Fails unless the file still has the content the build produced.
    pub fn verify(&self) -> Result<()> {
        match Self::fingerprint(&self.path) {
            Ok(sha256) if sha256 == self.sha256 => Ok(()),
            _ => Err("built program changed during execution; evidence was not published".into()),
        }
    }
}

/// One supervised compiler invocation that should produce `program`.
pub struct Compile<'a> {
    pub compiler: &'a Path,
    /// Every argument, including the sources and `-o program`.
    pub arguments: Vec<String>,
    pub program: &'a Path,
    pub cwd: &'a Path,
    pub limits: &'a Limits,
    pub isolation: &'a Isolation,
    pub cancel: &'a AtomicBool,
    /// Where the compiler's output is kept.
    pub staging: &'a mut Staging,
    pub profile: Profile,
    /// Which build this is: the target's or the control's.
    pub source: StreamSource,
}

/// Save what one process printed as evidence files and return their records.
/// Both streams are marked truncated when the capture reached its limit,
/// because the limit applies to them together.
pub fn capture_output(
    staging: &mut Staging,
    profile: Profile,
    source: &StreamSource,
    finished: &process::Finished,
) -> Result<Streams> {
    let mut save = |name: StreamName, bytes: &[u8]| -> Result<StreamRecord> {
        let reference = StreamRef {
            profile,
            source: source.clone(),
            name,
        };
        staging.stream(&reference, bytes, finished.result.output_truncated)
    };
    Ok(Streams {
        stdout: save(StreamName::Stdout, &finished.stdout)?,
        stderr: save(StreamName::Stderr, &finished.stderr)?,
        sanitizer_log: None,
    })
}

/// Run the compiler and pin the program it produced. The program is `None`
/// when the build failed or left no regular file behind.
pub fn compile(
    request: Compile<'_>,
    trace: &mut Trace,
) -> Result<(BuildRecord, Option<BuiltProgram>)> {
    let finished = process::execute(
        Invocation {
            program: request.compiler,
            args: &request.arguments,
            cwd: request.cwd,
            stdin: None,
            env: &base_environment(),
            isolation: request.isolation,
            timeout_ms: request.limits.build_timeout_ms,
            output_bytes: request.limits.output_bytes,
        },
        request.cancel,
    );
    trace.process(&finished.result)?;
    let streams = capture_output(request.staging, request.profile, &request.source, &finished)?;
    let program = finished
        .result
        .succeeded()
        .then(|| BuiltProgram::record(request.program).ok())
        .flatten();
    Ok((
        BuildRecord {
            arguments: request.arguments,
            process: finished.result,
            streams,
            program_sha256: program.as_ref().map(|program| program.sha256.clone()),
        },
        program,
    ))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    /// Every expected fault was reported and the clean run stayed clean.
    Verified,
    Failed,
}

/// One run of a profile's control program.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRun {
    pub mode: String,
    /// The finding kind that had to be reported; absent for the run that had
    /// to stay clean.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// Finding kinds the instrument actually reported.
    pub observed: Vec<String>,
    pub termination: Termination,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub verified: bool,
    /// What the control printed, kept as evidence files.
    pub streams: Streams,
}

/// Evidence that a profile's instruments detected known faults, and stayed
/// silent on a known-clean run, in this environment at the time of the check.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Controls {
    pub status: ControlStatus,
    /// Evidence path of the control source that was compiled.
    pub source: PathBuf,
    pub build: BuildRecord,
    /// One entry per control run, in the order they ran. Empty when the
    /// control could not be built.
    pub runs: Vec<ControlRun>,
}

impl ControlRun {
    /// Whether the recorded facts support `verified`: the expected kind was
    /// reported, or the clean run exited 0 without a report.
    fn supported(&self) -> bool {
        self.termination == Termination::Exited
            && match &self.expected {
                Some(kind) => self.observed.contains(kind),
                None => self.exit_code == Some(0) && self.observed.is_empty(),
            }
    }
}

impl Controls {
    /// The status the recorded runs support: the control was built, at least
    /// one fault was reported, at least one clean run stayed clean, and no
    /// run failed. A saved report must agree.
    pub fn conclusion(&self) -> ControlStatus {
        let positive = self
            .runs
            .iter()
            .filter(|run| run.expected.is_some())
            .count();
        if self.build.process.succeeded()
            && self.build.program_sha256.is_some()
            && positive > 0
            && positive < self.runs.len()
            && self.runs.iter().all(|run| run.verified && run.supported())
        {
            ControlStatus::Verified
        } else {
            ControlStatus::Failed
        }
    }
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
    let (build, built) = compile(
        Compile {
            compiler: runner.compiler,
            arguments,
            program: &program,
            cwd: &directory,
            limits: runner.limits,
            isolation: runner.isolation,
            cancel: runner.cancel,
            staging: &mut *runner.staging,
            profile: plan.profile,
            source: StreamSource::ControlBuild,
        },
        runner.trace,
    )?;
    let mut runs = Vec::new();
    if let Some(built) = built {
        let environment = environment(plan);
        let files = [PathBuf::from(
            relative.file_name().expect("control file name"),
        )];
        let context = SourceContext {
            snapshot: source.parent().expect("control directory"),
            files: &files,
        };
        for control in spec.controls {
            built.verify()?;
            let args = vec![control.mode.to_string()];
            let run = process::execute(
                Invocation {
                    program: &built.path,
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
            runner.trace.process(&run.result)?;
            let streams = capture_output(
                runner.staging,
                plan.profile,
                &StreamSource::Control(control.mode.into()),
                &run,
            )?;
            let stderr = String::from_utf8_lossy(&run.stderr);
            let observed: Vec<String> = diagnostics::parse(&stderr, &context, spec.families)
                .into_iter()
                .map(|finding| finding.kind)
                .collect();
            let run = run.result;
            let verified = match control.expected {
                // The report is the evidence; the exit code is not consulted.
                Some(kind) => {
                    run.termination == Termination::Exited
                        && observed.iter().any(|seen| seen == kind)
                }
                None => {
                    run.succeeded() && observed.is_empty() && !diagnostics::has_fragment(&stderr)
                }
            };
            runs.push(ControlRun {
                mode: control.mode.into(),
                expected: control.expected.map(String::from),
                observed,
                termination: run.termination,
                exit_code: run.exit_code,
                signal: run.signal,
                verified,
                streams,
            });
        }
    }
    let mut controls = Controls {
        status: ControlStatus::Failed,
        source: relative,
        build,
        runs,
    };
    if controls.runs.len() == spec.controls.len() {
        controls.status = controls.conclusion();
    }
    Ok(controls)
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
        assert_eq!(Profile::AsanUbsan.families().len(), 2);
        for profile in [Profile::Tsan, Profile::Msan, Profile::Coverage] {
            assert_eq!(profile.unsupported(), Some(Unsupported::NotImplemented));
            assert_eq!(profile.name().parse::<Profile>(), Ok(profile));
        }
        assert!("asan".parse::<Profile>().is_err());
        assert_eq!(
            serde_json::to_value(Unsupported::NotImplemented).unwrap(),
            "not_implemented"
        );
        assert!(serde_json::from_str::<Profile>("\"asan\"").is_err());
    }

    #[test]
    fn every_implemented_profile_has_positive_and_clean_controls() {
        for profile in Profile::ALL {
            let spec = spec(profile);
            if spec.unsupported.is_some() {
                continue;
            }
            assert!(!spec.control_source.is_empty() && !spec.families.is_empty());
            assert!(spec.controls.iter().any(|c| c.expected.is_some()));
            assert_eq!(
                spec.controls
                    .iter()
                    .filter(|c| c.expected.is_none())
                    .count(),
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

    fn target(language: &str, extra: serde_json::Value) -> Target {
        let mut value = serde_json::json!({
            "id": "t", "root": ".", "language": language, "sources": ["main.c"],
            "cases": [{"id": "one"}]
        });
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(value).unwrap()
    }

    fn catalog(tools: serde_json::Value) -> Catalog {
        serde_json::from_value(serde_json::json!({
            "schema": crate::config::SCHEMA_V2, "compiler": "/usr/bin/clang",
            "tools": tools, "targets": []
        }))
        .unwrap()
    }

    #[test]
    fn asan_ubsan_plan_carries_the_documented_flags_and_environment() {
        let plans = plan(
            &target("c", serde_json::json!({"standard": "c99"})),
            &catalog(serde_json::json!({})),
        );
        assert_eq!(plans.len(), 1);
        assert_eq!(
            plans[0].compile_args,
            [
                "--driver-mode=gcc",
                "-x",
                "c",
                "-std=c99",
                "-O1",
                "-g",
                "-gdwarf-4",
                "-fno-omit-frame-pointer",
                "-fno-optimize-sibling-calls",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-fsanitize-address-use-after-return=always",
                "-fno-common",
                "-Wall",
                "-Wextra",
                "-Wpedantic"
            ]
        );
        let keys: Vec<&str> = plans[0].runtime_env.keys().map(String::as_str).collect();
        assert_eq!(keys, ["ASAN_OPTIONS", "UBSAN_OPTIONS"]);
        for (variable, options) in &plans[0].runtime_env {
            for option in [
                "abort_on_error=0",
                "halt_on_error=1",
                "exitcode=97",
                "symbolize=1",
                "log_to_syslog=0",
                "color=never",
            ] {
                assert!(
                    options.split(':').any(|set| set == option),
                    "{variable} lacks {option}"
                );
            }
        }
        let asan: Vec<&str> = plans[0].runtime_env["ASAN_OPTIONS"].split(':').collect();
        for option in [
            "detect_leaks=0",
            "detect_stack_use_after_return=1",
            "strict_string_checks=1",
            "alloc_dealloc_mismatch=1",
            "handle_abort=1",
            "handle_segv=1",
        ] {
            assert!(asan.contains(&option), "{option}");
        }
        let ubsan: Vec<&str> = plans[0].runtime_env["UBSAN_OPTIONS"].split(':').collect();
        assert!(ubsan.contains(&"print_stacktrace=1") && ubsan.contains(&"report_error_type=1"));

        // C++ adds vptr, which `undefined` stopped including in Clang 21.
        let cpp = plan(
            &target("cpp", serde_json::json!({})),
            &catalog(serde_json::json!({})),
        );
        assert!(
            cpp[0]
                .compile_args
                .contains(&"-fsanitize=address,undefined,vptr".to_string())
        );
        assert!(
            cpp[0]
                .compile_args
                .contains(&"--driver-mode=g++".to_string())
        );
        assert!(cpp[0].compile_args.contains(&"-std=c++17".to_string()));
    }

    #[test]
    fn a_registered_symbolizer_reaches_both_runtimes_and_counts_as_used() {
        let target = target(
            "c",
            serde_json::json!({"profiles": ["asan-ubsan"], "optional_profiles": ["tsan"]}),
        );
        let without = catalog(serde_json::json!({}));
        assert!(tools(&target, &without).is_empty());
        let with = catalog(serde_json::json!({"llvm-symbolizer": "/opt/llvm/bin/llvm-symbolizer"}));
        assert_eq!(tools(&target, &with), ["llvm-symbolizer"]);
        let plans = plan(&target, &with);
        for variable in ["ASAN_SYMBOLIZER_PATH", "UBSAN_SYMBOLIZER_PATH"] {
            assert_eq!(
                plans[0].runtime_env[variable],
                "/opt/llvm/bin/llvm-symbolizer"
            );
        }
        // An unsupported profile is planned, with its reason and nothing to run.
        assert_eq!(
            (plans[1].profile, plans[1].required),
            (Profile::Tsan, false)
        );
        assert_eq!(plans[1].unsupported, Some(Unsupported::NotImplemented));
        assert!(plans[1].compile_args.is_empty() && plans[1].runtime_env.is_empty());
        let environment = environment(&plans[0]);
        assert_eq!(environment["LC_ALL"], "C");
        assert!(environment.contains_key("ASAN_OPTIONS"));
    }

    #[test]
    fn a_built_program_is_pinned_by_content_and_links_are_refused() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("program");
        std::fs::write(&path, b"original").unwrap();
        let built = BuiltProgram::record(&path).unwrap();
        assert_eq!(built.sha256, crate::digest(b"original"));
        built.verify().unwrap();
        std::fs::write(&path, b"replaced").unwrap();
        let error = built.verify().unwrap_err();
        assert_eq!(
            error,
            "built program changed during execution; evidence was not published"
        );
        // The same bytes behind a link are still a replacement.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(scratch.path().join("copy"), b"original").unwrap();
        std::os::unix::fs::symlink("copy", &path).unwrap();
        assert!(built.verify().is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(built.verify().is_err());
        assert!(BuiltProgram::record(&path).is_err());
    }

    #[test]
    fn control_conclusion_needs_a_built_program_and_every_run_verified() {
        let silent = || Streams {
            stdout: StreamRecord::of(b"", false),
            stderr: StreamRecord::of(b"", false),
            sanitizer_log: None,
        };
        let run = |expected: Option<&str>, verified: bool| ControlRun {
            mode: "m".into(),
            expected: expected.map(String::from),
            observed: expected.map(String::from).into_iter().collect(),
            termination: Termination::Exited,
            exit_code: Some(if expected.is_some() { 97 } else { 0 }),
            signal: None,
            verified,
            streams: silent(),
        };
        let controls = |runs: Vec<ControlRun>, built: bool| Controls {
            status: ControlStatus::Failed,
            source: control_path(Profile::AsanUbsan),
            build: BuildRecord {
                arguments: Vec::new(),
                process: serde_json::from_value(serde_json::json!({
                    "termination": "exited", "exit_code": 0, "signal": null, "duration_ms": 1,
                    "captured_bytes": 0, "output_truncated": false
                }))
                .unwrap(),
                streams: silent(),
                program_sha256: built.then(|| "0".repeat(64)),
            },
            runs,
        };
        let good = vec![run(Some("k"), true), run(None, true)];
        assert_eq!(
            controls(good.clone(), true).conclusion(),
            ControlStatus::Verified
        );
        assert_eq!(controls(good, false).conclusion(), ControlStatus::Failed);
        // A `verified` flag the recorded facts do not support counts for nothing.
        let mut unreported = run(Some("k"), true);
        unreported.observed.clear();
        let mut noisy = run(None, true);
        noisy.observed.push("k".into());
        let mut nonzero = run(None, true);
        nonzero.exit_code = Some(1);
        let mut killed = run(Some("k"), true);
        killed.termination = Termination::TimedOut;
        for runs in [
            vec![],
            vec![run(Some("k"), true)],
            vec![run(None, true)],
            vec![run(Some("k"), false), run(None, true)],
            vec![run(Some("k"), true), run(None, false)],
            vec![unreported, run(None, true)],
            vec![run(Some("k"), true), noisy],
            vec![run(Some("k"), true), nonzero],
            vec![killed, run(None, true)],
        ] {
            assert_eq!(controls(runs, true).conclusion(), ControlStatus::Failed);
        }
    }
}
