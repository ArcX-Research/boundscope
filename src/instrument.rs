//! Sanitizer profiles: how code is instrumented, the environment its processes
//! run in, how their reports reach the supervisor, and the built-in controls
//! that show the instruments were working.
//!
//! One row of the profile table ([`spec`]) defines a profile. To add one, fill
//! in its row, add its control program under `src/controls/`, and list the
//! report families its runtime prints.
//!
//! Every instrumented process runs through [`observe`]. Its sanitizer runtimes
//! write their reports to a private directory ([`ProfilePlan::log_variables`]);
//! findings are read from there and from nowhere else. What the program prints
//! is kept as evidence and never becomes a finding. The header of a sanitizer
//! report in it only keeps the run from counting as clean ([`report_header`]).
use crate::{
    Result,
    config::{Catalog, Language, Limits, Target},
    diagnostics::{self, Family, Finding, SourceContext},
    files::Directory,
    isolation::Isolation,
    model::CaseStatus,
    process::{self, Invocation, ProcessResult, Termination},
    report::Staging,
    stream::{StreamName, StreamRecord, StreamRef, StreamSource, Streams},
    toolchain::{base_environment, sha256_of},
    trace::Trace,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{DirBuilder, OpenOptions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

/// The exit code every profile reserves for a process that a sanitizer
/// stopped. It corroborates a report and is never taken for one.
pub const SANITIZER_EXIT: i32 = 97;
/// Report files read for one process and its descendants.
pub const LOG_FILES: usize = 16;
/// The least room given to the sanitizer reports of one run, whatever the
/// target's output limit: a limit sized for a quiet program must not cut a
/// report short.
pub const LOG_BYTES: usize = 64 * 1024;
/// A runtime names its report file `<prefix>.<pid>`.
const LOG_PREFIX: &str = "san";
/// Entries examined in a report directory; one that holds more is not trusted
/// to have been listed in full.
const LOG_ENTRIES: usize = 256;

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
    /// Linker arguments the instrument needs on Linux.
    linux_link: &'static [&'static str],
    /// Arguments of the target build only: see [`ProfilePlan::target_args`].
    target_flags: &'static [&'static str],
    /// Runtime options, in addition to the base environment.
    environment: &'static [(&'static str, &'static str)],
    /// Variables that receive the registered llvm-symbolizer path.
    symbolizer_variables: &'static [&'static str],
    /// Variables that receive each process's private `log_path`.
    log_variables: &'static [&'static str],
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
        linux_link: &[],
        target_flags: &[],
        environment: &[],
        symbolizer_variables: &[],
        log_variables: &[],
        families: &[],
        control_source: "",
        controls: &[],
    }
}

/// Options that the ASan and the UBSan runtime both read, from either
/// variable. They are process-global and the variable parsed last wins, so
/// both variables carry the same text.
///
/// A program can ship defaults of its own (`__asan_default_options` and its
/// relatives); a value in the environment overrides a default, option by
/// option. Every option listed here and in the two lists below is one a
/// default could otherwise use to switch a check off, to lose a report, or
/// to change what a report looks like. Each has existed for years in the
/// runtimes this tool is tested with, which ignore an unknown option in
/// silence while `verbosity` is 0.
macro_rules! common_options {
    () => {
        concat!(
            // How a report ends the process, and where it goes.
            "abort_on_error=0:exitcode=97:log_to_syslog=0:log_exe_name=0:log_suffix=:",
            "verbosity=0:help=0:print_summary=1:color=never:",
            // What a report looks like.
            "symbolize=1:symbolize_inline_frames=1:demangle=1:stack_trace_format=DEFAULT:",
            "strip_path_prefix=:",
            // The runtime reports fatal signals itself. With 2, a handler the
            // program installs for one of them is not installed.
            "handle_segv=2:handle_sigbus=2:handle_abort=2:handle_sigill=2:handle_sigfpe=2:",
            "handle_sigtrap=2:use_sigaltstack=1:",
            // Checks in the library functions the runtime intercepts.
            "strict_string_checks=1:strict_memcmp=1:check_printf=1:intercept_intrin=1:",
            "intercept_memcmp=1:intercept_memmem=1:intercept_send=1:intercept_stat=1:",
            "intercept_strchr=1:intercept_strcmp=1:intercept_strlen=1:intercept_strndup=1:",
            "intercept_strpbrk=1:intercept_strspn=1:intercept_strstr=1:intercept_strtok=1:",
            // Leaks are not checked on every platform; a failed allocation is
            // reported instead of returning null.
            "detect_leaks=0:allocator_may_return_null=0"
        )
    };
}

const ASAN_OPTIONS: &str = concat!(
    "halt_on_error=1:suppressions=:",
    "detect_stack_use_after_return=1:min_uar_stack_size_log=16:max_uar_stack_size_log=20:",
    "check_initialization_order=1:strict_init_order=1:detect_container_overflow=1:",
    "detect_odr_violation=2:alloc_dealloc_mismatch=1:new_delete_type_mismatch=1:",
    "check_malloc_usable_size=1:",
    // Without these the heap, globals or the string functions go unchecked.
    "poison_heap=1:poison_partial=1:poison_array_cookie=1:allow_user_poisoning=1:",
    "report_globals=1:replace_str=1:replace_intrin=1:",
    // Freed memory stays poisoned while it is quarantined; redzones bound
    // every allocation.
    "quarantine_size_mb=256:thread_local_quarantine_size_kb=1024:redzone=16:max_redzone=2048:",
    "start_deactivated=0:",
    common_options!()
);

const UBSAN_OPTIONS: &str = concat!(
    "halt_on_error=1:suppressions=:print_stacktrace=1:report_error_type=1:",
    common_options!()
);

/// glibc compiles `signal` as a call of `__sysv_signal` when a program is
/// built as strict ISO C, and the sanitizer runtime does not see that call:
/// a handler installed through it would replace the runtime's own, and a
/// fatal signal would end as whatever the handler does. The alias sends the
/// call to the runtime's `signal`. The handler then has the semantics glibc
/// gives `signal` outside strict mode (it stays installed, and interrupted
/// calls restart).
const SIGNAL_ALIAS: &[&str] = &["-Wl,--defsym=__sysv_signal=signal"];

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
            linux_link: SIGNAL_ALIAS,
            // The functions a program defines to give the runtimes defaults
            // and suppressions of its own. A suppression cannot be overridden
            // from the environment, so the functions are renamed in the
            // target's source and the runtimes keep their empty ones.
            target_flags: &[
                "-D__asan_default_options=__boundscope_unused_asan_default_options",
                "-D__asan_default_suppressions=__boundscope_unused_asan_default_suppressions",
                "-D__ubsan_default_options=__boundscope_unused_ubsan_default_options",
                "-D__ubsan_default_suppressions=__boundscope_unused_ubsan_default_suppressions",
                "-D__lsan_default_options=__boundscope_unused_lsan_default_options",
                "-D__lsan_default_suppressions=__boundscope_unused_lsan_default_suppressions",
            ],
            environment: &[
                ("ASAN_OPTIONS", ASAN_OPTIONS),
                ("UBSAN_OPTIONS", UBSAN_OPTIONS),
            ],
            symbolizer_variables: &["ASAN_SYMBOLIZER_PATH", "UBSAN_SYMBOLIZER_PATH"],
            log_variables: &["ASAN_OPTIONS", "UBSAN_OPTIONS"],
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
    /// Arguments of the target build only, placed after the target's own
    /// definitions so that none of those can undo them. They rename the
    /// functions with which a program gives a sanitizer runtime defaults and
    /// suppressions of its own, so that the runtime never calls them. The
    /// control defines no such function and is built without them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_args: Vec<String>,
    /// Sanitizer options added to the base environment of every run.
    pub runtime_env: BTreeMap<String, String>,
    /// Variables of `runtime_env` that also receive `log_path=<directory>/san`,
    /// with a private directory per process. The directory differs from run
    /// to run, so the definition names the variables and not the value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_variables: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported: Option<Unsupported>,
}

fn compile_arguments(profile: Profile, target: &Target, os: &str) -> Vec<String> {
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
        "-fno-inline".into(),
        "-fno-omit-frame-pointer".into(),
        "-fno-optimize-sibling-calls".into(),
        format!("-fsanitize={sanitize}"),
    ];
    args.extend(spec.flags.iter().map(|flag| flag.to_string()));
    args.extend(["-fno-common", "-Wall", "-Wextra", "-Wpedantic"].map(String::from));
    if os == "linux" {
        args.extend(spec.linux_link.iter().map(|flag| flag.to_string()));
    }
    args
}

/// The plans for every profile a target names, required profiles first.
pub fn plan(target: &Target, catalog: &Catalog) -> Vec<ProfilePlan> {
    plan_for(
        target,
        catalog.tools.get("llvm-symbolizer").map(PathBuf::as_path),
        std::env::consts::OS,
    )
}

/// Rebuild the flags and environment for the platform that produced the
/// evidence. Verifying a saved plan never opens the symbolizer or project.
pub(crate) fn plan_for(target: &Target, symbolizer: Option<&Path>, os: &str) -> Vec<ProfilePlan> {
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
                    target_args: Vec::new(),
                    runtime_env: BTreeMap::new(),
                    log_variables: Vec::new(),
                    unsupported: Some(reason),
                };
            }
            let mut runtime_env: BTreeMap<String, String> = spec
                .environment
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect();
            if let Some(symbolizer) = symbolizer {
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
                compile_args: compile_arguments(profile, target, os),
                target_args: spec.target_flags.iter().map(|f| f.to_string()).collect(),
                runtime_env,
                log_variables: spec.log_variables.iter().map(|v| v.to_string()).collect(),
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

/// The environment of a process run under a profile, before its report
/// directory is added.
pub fn environment(plan: &ProfilePlan) -> BTreeMap<String, String> {
    let mut environment = base_environment();
    environment.extend(plan.runtime_env.clone());
    environment
}

/// `log_path=<directory>/san` in the quoting of the runtimes' option parser,
/// which splits values at spaces, commas and colons unless they are quoted.
fn log_option(directory: &Path) -> Result<String> {
    let path = directory.join(LOG_PREFIX);
    // `%` starts a substitution pattern in newer runtimes and is literal in
    // older ones, so no spelling of it means the same everywhere.
    let text = path
        .to_str()
        .filter(|text| !text.contains('%') && !text.chars().any(char::is_control));
    let quote = text.and_then(|text| ['\'', '"'].into_iter().find(|quote| !text.contains(*quote)));
    match (text, quote) {
        (Some(text), Some(quote)) => Ok(format!("log_path={quote}{text}{quote}")),
        _ => Err(
            "the store path cannot be given to a sanitizer runtime as a report path: it must be UTF-8 without '%', without control characters, and without both kinds of quote"
                .into(),
        ),
    }
}

/// Fails when no report directory below `working` could be named to a
/// runtime. Checked before anything is built, so that the answer does not
/// arrive as a failed control.
pub fn check_report_paths(working: &Path) -> Result<()> {
    log_option(working).map(drop)
}

/// The complete environment of one process: the profile's, with the report
/// path appended last to each of its log variables, where it wins.
fn run_environment(plan: &ProfilePlan, logs: &Path) -> Result<BTreeMap<String, String>> {
    let mut environment = environment(plan);
    let option = log_option(logs)?;
    for variable in &plan.log_variables {
        let value = environment.entry(variable.clone()).or_default();
        if !value.is_empty() {
            value.push(':');
        }
        value.push_str(&option);
    }
    Ok(environment)
}

/// Target-specific compiler arguments: definitions, the profile's own
/// definitions for a target, include directories, sources from the evidence
/// snapshot, and the output path.
pub fn target_arguments(
    plan: &ProfilePlan,
    target: &Target,
    snapshot: &Path,
    program: &Path,
) -> Vec<String> {
    let mut args: Vec<String> = target
        .defines
        .iter()
        .map(|define| format!("-D{define}"))
        .collect();
    args.extend(plan.target_args.iter().cloned());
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

/// Which process wrote the sanitizer reports of a run.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Reporter {
    /// The program itself.
    Process,
    /// A process the program started. The program itself reported nothing,
    /// and may have exited 0.
    Descendant,
    ProcessAndDescendant,
}

/// Why a run that reached its own end is `execution_failed` or
/// `sanitizer_log_incomplete`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The program ended with an exit code of its own.
    NonzeroExit,
    /// An otherwise quiet exit 0 failed its declared stdout digest check.
    StdoutMismatch,
    /// A signal ended the program and no sanitizer reported on it.
    Signal,
    /// The exit code reserved for sanitizer reports, and no report arrived.
    SanitizerExitWithoutReport,
    /// The report directory held a file that formed no complete finding.
    UnparsedReport,
    /// The report directory held no finding, and what the program printed
    /// holds the opening or the summary of a sanitizer report: a process
    /// reported outside the channel, or text was printed to look like it.
    ReportOutsideChannel,
    /// The report directory held an entry that is not named like a report.
    UnexpectedLogEntry,
    /// More than [`LOG_FILES`] report files; those of the lowest process IDs
    /// were read.
    TooManyReports,
    /// The reports exceed their byte limit; the rest was not read.
    ReportTooLarge,
    /// The report directory, or an entry named like a report, could not be
    /// read as a regular file.
    ReportUnreadable,
}

impl Reason {
    /// The status this reason explains.
    pub fn status(self) -> CaseStatus {
        match self {
            Self::NonzeroExit
            | Self::StdoutMismatch
            | Self::Signal
            | Self::SanitizerExitWithoutReport
            | Self::UnparsedReport
            | Self::ReportOutsideChannel => CaseStatus::ExecutionFailed,
            Self::UnexpectedLogEntry
            | Self::TooManyReports
            | Self::ReportTooLarge
            | Self::ReportUnreadable => CaseStatus::SanitizerLogIncomplete,
        }
    }
}

/// What the report directory of one run held.
#[derive(Default)]
struct Log {
    /// The report files that were read, joined in ascending process ID order.
    bytes: Vec<u8>,
    truncated: bool,
    findings: Vec<Finding>,
    reported_by: Option<Reporter>,
    /// A report file formed no complete finding.
    unparsed: bool,
    problem: Option<Reason>,
}

/// The process ID in a report file name: `san.<pid>` in canonical decimal.
fn report_pid(name: &OsStr) -> Option<u32> {
    let digits = name.to_str()?.strip_prefix(LOG_PREFIX)?.strip_prefix('.')?;
    digits
        .parse::<u32>()
        .ok()
        .filter(|pid| pid.to_string() == digits)
}

/// Read a report directory within its bounds. Everything in it is data from
/// the processes that ran: nothing here trusts a name, a size or a file type.
fn read_log(
    directory: &Directory,
    pid: Option<u32>,
    limit: usize,
    context: &SourceContext<'_>,
    families: &[Family],
) -> Log {
    let mut log = Log::default();
    let (names, more) = match directory.names(LOG_ENTRIES) {
        Ok(listing) => listing,
        Err(_) => {
            log.problem = Some(Reason::ReportUnreadable);
            return log;
        }
    };
    let mut pids: Vec<u32> = Vec::new();
    for name in &names {
        match report_pid(name) {
            Some(pid) => pids.push(pid),
            None => {
                log.problem.get_or_insert(Reason::UnexpectedLogEntry);
            }
        }
    }
    pids.sort_unstable();
    if more || pids.len() > LOG_FILES {
        log.problem.get_or_insert(Reason::TooManyReports);
        pids.truncate(LOG_FILES);
    }
    let (mut own, mut other) = (false, false);
    for report in pids {
        let name = format!("{LOG_PREFIX}.{report}");
        let room = limit - log.bytes.len();
        match directory.read_prefix(Path::new(&name), room) {
            Ok((bytes, more)) => {
                if more {
                    log.problem.get_or_insert(Reason::ReportTooLarge);
                    log.truncated = true;
                }
                let found = diagnostics::parse(&String::from_utf8_lossy(&bytes), context, families);
                if found.is_empty() {
                    log.unparsed = true;
                } else if Some(report) == pid {
                    own = true;
                } else {
                    other = true;
                }
                log.findings.extend(found);
                log.bytes.extend(bytes);
            }
            Err(_) => {
                log.problem.get_or_insert(Reason::ReportUnreadable);
            }
        }
    }
    log.findings.truncate(diagnostics::FINDINGS);
    log.reported_by = match (own, other) {
        (true, false) => Some(Reporter::Process),
        (false, true) => Some(Reporter::Descendant),
        (true, true) => Some(Reporter::ProcessAndDescendant),
        (false, false) => None,
    };
    log
}

/// Every place in `haystack` where `needle` starts.
fn positions<'a>(haystack: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    haystack
        .windows(needle.len())
        .enumerate()
        .filter(move |(_, window)| *window == needle)
        .map(|(at, _)| at)
}

/// Whether captured output holds the opening or the summary of a sanitizer
/// report: `ERROR: <Name>Sanitizer:`, `SUMMARY: <Name>Sanitizer:`, or the
/// `<file>:<line>:<column>: runtime error:` of UBSan.
///
/// A runtime prints these on standard error when it does not report through
/// the channel: a child started with an environment of its own has neither
/// the report path nor the reserved exit code. Anything can print the same
/// text, so it is never a finding and none of it is kept outside the stream
/// files. It lowers a result and cannot raise one: a run whose output holds
/// it is not counted as clean.
pub(crate) fn report_header(output: &[u8]) -> bool {
    let named = positions(output, b"Sanitizer:").any(|at| {
        let name = output[..at]
            .iter()
            .rev()
            .take_while(|byte| byte.is_ascii_alphabetic())
            .count();
        let before = &output[..at - name];
        name > 0 && (before.ends_with(b"ERROR: ") || before.ends_with(b"SUMMARY: "))
    });
    named
        || positions(output, b": runtime error:").any(|at| {
            let mut before = &output[..at];
            // The column, then the line.
            for _ in 0..2 {
                let digits = before
                    .iter()
                    .rev()
                    .take_while(|byte| byte.is_ascii_digit())
                    .count();
                before = &before[..before.len() - digits];
                if digits == 0 || before.last() != Some(&b':') {
                    return false;
                }
                before = &before[..before.len() - 1];
            }
            before
                .last()
                .is_some_and(|byte| !byte.is_ascii_whitespace())
        })
}

/// The status of a run. A supervisor intervention decides it; otherwise a
/// report directory that could not be read in full does; otherwise a complete
/// finding does; and only a quiet exit with an empty report directory and no
/// report header in what was printed counts as no error observed.
fn classify(process: &ProcessResult, log: &Log, printed: bool) -> (CaseStatus, Option<Reason>) {
    if let Some(forced) = CaseStatus::from_termination(process.termination) {
        return (forced, None);
    }
    let reason = if let Some(problem) = log.problem {
        problem
    } else if !log.findings.is_empty() {
        return (CaseStatus::SanitizerError, None);
    } else if log.unparsed {
        Reason::UnparsedReport
    } else if printed {
        Reason::ReportOutsideChannel
    } else if process.succeeded() {
        return (CaseStatus::NoErrorObserved, None);
    } else if process.exit_code == Some(SANITIZER_EXIT) {
        Reason::SanitizerExitWithoutReport
    } else if process.signal.is_some() {
        Reason::Signal
    } else {
        Reason::NonzeroExit
    };
    (reason.status(), Some(reason))
}

/// One supervised run of a program built under a profile.
pub struct Run<'a> {
    pub plan: &'a ProfilePlan,
    pub program: &'a Path,
    pub args: &'a [String],
    pub cwd: &'a Path,
    pub stdin: Option<std::fs::File>,
    /// Where this process's sanitizers report: a directory that does not
    /// exist yet, in the run's work area and outside `cwd`. Its parent must
    /// exist. It is created here, mode 0700, and nothing else may create it.
    pub logs: &'a Path,
    pub limits: &'a Limits,
    pub isolation: &'a Isolation,
    pub cancel: &'a AtomicBool,
    /// The files the program was compiled from.
    pub context: &'a SourceContext<'a>,
    /// Which streams of the evidence this run's output becomes.
    pub stream: StreamSource,
}

/// What one instrumented run showed.
pub struct Observed {
    pub process: ProcessResult,
    pub status: CaseStatus,
    /// Present exactly when `status` is `execution_failed` or
    /// `sanitizer_log_incomplete`.
    pub reason: Option<Reason>,
    /// Present exactly when there are findings.
    pub reported_by: Option<Reporter>,
    pub findings: Vec<Finding>,
    /// Standard output, standard error and the sanitizer log.
    pub streams: Streams,
}

/// Run an instrumented program and read what its sanitizers reported.
///
/// The runtimes are told to write reports to `<logs>/san.<pid>` instead of
/// standard error. Findings come only from those files, read through the
/// directory's descriptor without following links: at most [`LOG_FILES`]
/// files and the larger of the target's output limit and [`LOG_BYTES`] in
/// total. They are kept as the `sanitizer_log` stream. What the program
/// printed is searched for the header of a report ([`report_header`]) and
/// for nothing else.
///
/// The program can read the directory's path in its environment. One written
/// to deceive can write a report there itself, or remove one: that is the
/// `report_channel_not_isolated` limitation, and only isolation changes it.
pub fn observe(run: Run<'_>, staging: &mut Staging, trace: &mut Trace) -> Result<Observed> {
    let profile = run.plan.profile;
    DirBuilder::new()
        .mode(0o700)
        .create(run.logs)
        .map_err(|e| format!("creating a sanitizer report directory: {e}"))?;
    // Opened before the program starts, so that replacing the path later
    // cannot redirect what is read.
    let logs = Directory::open(run.logs)?;
    let environment = run_environment(run.plan, run.logs)?;
    let finished = process::execute(
        Invocation {
            program: run.program,
            args: run.args,
            cwd: run.cwd,
            stdin: run.stdin,
            env: &environment,
            isolation: run.isolation,
            timeout_ms: run.limits.test_timeout_ms,
            output_bytes: run.limits.output_bytes,
        },
        run.cancel,
    );
    trace.process(&finished.result)?;
    let log = read_log(
        &logs,
        finished.pid,
        run.limits.output_bytes.max(LOG_BYTES),
        run.context,
        profile.families(),
    );
    let mut streams = capture_output(staging, profile, &run.stream, &finished)?;
    streams.sanitizer_log = Some(staging.stream(
        &StreamRef {
            profile,
            source: run.stream,
            name: StreamName::SanitizerLog,
        },
        &log.bytes,
        log.truncated,
    )?);
    let printed = report_header(&finished.stdout) || report_header(&finished.stderr);
    let (status, reason) = classify(&finished.result, &log, printed);
    Ok(Observed {
        process: finished.result,
        status,
        reason,
        reported_by: log.reported_by,
        findings: log.findings,
        streams,
    })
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
    /// reported and the process ended with the reserved exit code, or the
    /// clean run exited 0 and left nothing in its report directory.
    fn supported(&self) -> bool {
        let Some(log) = &self.streams.sanitizer_log else {
            return false;
        };
        let reported = log.bytes > 0;
        self.termination == Termination::Exited
            && match &self.expected {
                Some(kind) => {
                    reported
                        && self.observed.contains(kind)
                        && self.exit_code == Some(SANITIZER_EXIT)
                }
                None => !reported && self.exit_code == Some(0) && self.observed.is_empty(),
            }
    }
}

impl Controls {
    /// The writer attempts every mode in order when a control program
    /// was built. Dropping one failed mode must not verify a profile.
    pub(crate) fn match_profile(&self, profile: Profile) -> bool {
        if self.build.program_sha256.is_none() {
            return self.runs.is_empty();
        }
        let expected = spec(profile).controls;
        self.runs.len() == expected.len()
            && self.runs.iter().zip(expected).all(|(run, mode)| {
                run.mode == mode.mode && run.expected.as_deref() == mode.expected
            })
    }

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

/// The least time and output a control is given.
const CONTROL_LIMITS: Limits = Limits {
    build_timeout_ms: 60_000,
    test_timeout_ms: 30_000,
    output_bytes: 65_536,
};

/// Limits for a profile's control: the target's, and never less than
/// [`CONTROL_LIMITS`]. A target's limits describe the target; a control cut
/// short by a limit meant for a fast case would read as a broken instrument.
pub(crate) fn control_limits(target: &Limits) -> Limits {
    Limits {
        build_timeout_ms: target.build_timeout_ms.max(CONTROL_LIMITS.build_timeout_ms),
        test_timeout_ms: target.test_timeout_ms.max(CONTROL_LIMITS.test_timeout_ms),
        output_bytes: target.output_bytes.max(CONTROL_LIMITS.output_bytes),
    }
}

pub struct ControlRunner<'a> {
    pub compiler: &'a Path,
    /// A private directory for this profile; the control lives beneath it.
    pub working: &'a Path,
    pub staging: &'a mut Staging,
    /// The target's limits; see [`control_limits`].
    pub limits: &'a Limits,
    pub isolation: &'a Isolation,
    pub cancel: &'a AtomicBool,
    pub trace: &'a mut Trace,
}

/// Build the profile's control with exactly its instrumentation arguments and
/// run each mode under exactly its runtime environment and isolation, through
/// the same report channel as a case. Target definitions and include paths
/// are deliberately left out, so that a target macro can neither break nor
/// fake a control.
pub fn run_controls(plan: &ProfilePlan, runner: ControlRunner<'_>) -> Result<Controls> {
    let spec = spec(plan.profile);
    let limits = &control_limits(runner.limits);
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
            limits,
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
        let files = BTreeMap::from([(
            PathBuf::from(relative.file_name().expect("control file name")),
            diagnostics::line_count(spec.control_source.as_bytes()),
        )]);
        let context = SourceContext {
            snapshot: source.parent().expect("control directory"),
            files: &files,
        };
        for control in spec.controls {
            built.verify()?;
            let args = vec![control.mode.to_string()];
            let run = observe(
                Run {
                    plan,
                    program: &built.path,
                    args: &args,
                    cwd: &directory,
                    stdin: None,
                    logs: &runner
                        .working
                        .join("logs")
                        .join(format!("control-{}", control.mode)),
                    limits,
                    isolation: runner.isolation,
                    cancel: runner.cancel,
                    context: &context,
                    stream: StreamSource::Control(control.mode.into()),
                },
                runner.staging,
                runner.trace,
            )?;
            // A control is this tool's own program, so more is asked of it
            // than of a case: the report must be its own, arrive through the
            // channel, and end the process with the reserved exit code. That
            // shows the pinned options are in force here.
            let verified = match control.expected {
                Some(kind) => {
                    run.status == CaseStatus::SanitizerError
                        && run.reported_by == Some(Reporter::Process)
                        && run.process.exit_code == Some(SANITIZER_EXIT)
                        && run.findings.iter().any(|finding| finding.kind == kind)
                }
                None => run.status == CaseStatus::NoErrorObserved,
            };
            runs.push(ControlRun {
                mode: control.mode.into(),
                expected: control.expected.map(String::from),
                observed: run.findings.into_iter().map(|f| f.kind).collect(),
                termination: run.process.termination,
                exit_code: run.process.exit_code,
                signal: run.process.signal,
                verified,
                streams: run.streams,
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
        let mut expected = vec![
            "--driver-mode=gcc",
            "-x",
            "c",
            "-std=c99",
            "-O1",
            "-g",
            "-gdwarf-4",
            "-fno-inline",
            "-fno-omit-frame-pointer",
            "-fno-optimize-sibling-calls",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-fsanitize-address-use-after-return=always",
            "-fno-common",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
        ];
        // Only glibc needs the alias, and only its linkers take it.
        if cfg!(target_os = "linux") {
            expected.push("-Wl,--defsym=__sysv_signal=signal");
        }
        assert_eq!(plans[0].compile_args, expected);
        // One definition per function a program can give a runtime, for the
        // target build only.
        assert_eq!(plans[0].target_args.len(), 6);
        for (hook, argument) in [
            "__asan_default_options",
            "__asan_default_suppressions",
            "__ubsan_default_options",
            "__ubsan_default_suppressions",
            "__lsan_default_options",
            "__lsan_default_suppressions",
        ]
        .iter()
        .zip(&plans[0].target_args)
        {
            assert_eq!(
                argument,
                &format!("-D{hook}=__boundscope_unused_{}", &hook[2..])
            );
        }
        let keys: Vec<&str> = plans[0].runtime_env.keys().map(String::as_str).collect();
        assert_eq!(keys, ["ASAN_OPTIONS", "UBSAN_OPTIONS"]);
        let options =
            |variable: &str| -> Vec<&str> { plans[0].runtime_env[variable].split(':').collect() };
        let (asan, ubsan) = (options("ASAN_OPTIONS"), options("UBSAN_OPTIONS"));
        // Options both runtimes read are process-global: both variables
        // carry them, with the same value.
        for option in [
            "abort_on_error=0",
            "exitcode=97",
            "symbolize=1",
            "log_to_syslog=0",
            "log_exe_name=0",
            "print_summary=1",
            "verbosity=0",
            "color=never",
            "detect_leaks=0",
            "strict_string_checks=1",
            "intercept_strlen=1",
            // 2: a handler the program installs for the signal is not installed.
            "handle_segv=2",
            "handle_sigbus=2",
            "handle_abort=2",
            "handle_sigill=2",
            "handle_sigfpe=2",
            "handle_sigtrap=2",
            // Each runtime has its own flag of these names.
            "halt_on_error=1",
            "suppressions=",
        ] {
            assert!(asan.contains(&option), "ASAN_OPTIONS lacks {option}");
            assert!(ubsan.contains(&option), "UBSAN_OPTIONS lacks {option}");
        }
        for option in [
            "detect_stack_use_after_return=1",
            "alloc_dealloc_mismatch=1",
            "poison_heap=1",
            "poison_partial=1",
            "allow_user_poisoning=1",
            "report_globals=1",
            "replace_str=1",
            "replace_intrin=1",
            "quarantine_size_mb=256",
        ] {
            assert!(asan.contains(&option), "{option}");
            assert!(!ubsan.contains(&option), "{option} is not a UBSan option");
        }
        assert!(ubsan.contains(&"print_stacktrace=1") && ubsan.contains(&"report_error_type=1"));
        // No option is set twice, and none carries a value with a separator.
        for listed in [&asan, &ubsan] {
            let names: std::collections::BTreeSet<&str> = listed
                .iter()
                .map(|option| option.split_once('=').expect("name=value").0)
                .collect();
            assert_eq!(names.len(), listed.len());
            assert!(
                listed
                    .iter()
                    .all(|option| !option.contains([' ', ',', '\'']))
            );
        }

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
        assert!(plans[1].target_args.is_empty());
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
        let logged = |log: &[u8]| Streams {
            stdout: StreamRecord::of(b"", false),
            stderr: StreamRecord::of(b"", false),
            sanitizer_log: Some(StreamRecord::of(log, false)),
        };
        let silent = || Streams {
            sanitizer_log: None,
            ..logged(b"")
        };
        let run = |expected: Option<&str>, verified: bool| ControlRun {
            mode: "m".into(),
            expected: expected.map(String::from),
            observed: expected.map(String::from).into_iter().collect(),
            termination: Termination::Exited,
            exit_code: Some(if expected.is_some() { 97 } else { 0 }),
            signal: None,
            verified,
            streams: logged(if expected.is_some() { b"report" } else { b"" }),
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
        // The report must have come through the channel and ended the process
        // with the reserved exit code; the clean run must leave the channel empty.
        let mut unlogged = run(Some("k"), true);
        unlogged.streams = logged(b"");
        let mut survived = run(Some("k"), true);
        survived.exit_code = Some(0);
        let mut whispered = run(None, true);
        whispered.streams = logged(b"text");
        let mut unchannelled = run(None, true);
        unchannelled.streams = silent();
        for runs in [
            vec![unlogged, run(None, true)],
            vec![survived, run(None, true)],
            vec![run(Some("k"), true), whispered],
            vec![run(Some("k"), true), unchannelled],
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
    #[test]
    fn every_implemented_profile_pins_its_exit_code_and_report_path_in_the_environment() {
        for profile in Profile::ALL {
            let spec = spec(profile);
            if spec.unsupported.is_some() {
                assert!(spec.log_variables.is_empty());
                continue;
            }
            // A value in the environment overrides an in-source default, so
            // everything the classification relies on must be set there, in
            // every variable that takes the report path.
            assert!(!spec.log_variables.is_empty(), "{}", spec.name);
            for variable in spec.log_variables {
                let options = spec
                    .environment
                    .iter()
                    .find(|(name, _)| name == variable)
                    .expect("a log variable is a runtime variable")
                    .1;
                for option in [
                    format!("exitcode={SANITIZER_EXIT}"),
                    "halt_on_error=1".into(),
                    "abort_on_error=0".into(),
                ] {
                    assert!(
                        options.split(':').any(|set| set == option),
                        "{variable} lacks {option}"
                    );
                }
                assert!(!options.contains("log_path"), "{variable}");
            }
        }
        let plans = plan(
            &target("c", serde_json::json!({})),
            &catalog(serde_json::json!({})),
        );
        assert_eq!(plans[0].log_variables, ["ASAN_OPTIONS", "UBSAN_OPTIONS"]);
        assert_eq!(
            serde_json::to_value(&plans[0]).unwrap()["log_variables"],
            serde_json::json!(["ASAN_OPTIONS", "UBSAN_OPTIONS"])
        );

        // The path is appended last, where it wins, and quoted, because the
        // runtimes split unquoted values at spaces, commas and colons.
        let environment = run_environment(&plans[0], Path::new("/store dir:a,b/logs/case-a"));
        let environment = environment.unwrap();
        for variable in ["ASAN_OPTIONS", "UBSAN_OPTIONS"] {
            let value = &environment[variable];
            assert!(value.starts_with(&plans[0].runtime_env[variable]));
            assert!(
                value.ends_with(":log_path='/store dir:a,b/logs/case-a/san'"),
                "{value}"
            );
        }
        assert_eq!(environment["LC_ALL"], "C");
        assert_eq!(
            log_option(Path::new("/o'brien/logs")).unwrap(),
            "log_path=\"/o'brien/logs/san\""
        );
        // A path no runtime option can carry is refused before anything runs.
        for path in ["/a'b\"c", "/100%/logs", "/line\nbreak", "/tab\tbed"] {
            assert!(check_report_paths(Path::new(path)).is_err(), "{path:?}");
        }
        check_report_paths(Path::new("/plain/store/.work-1")).unwrap();
    }

    #[test]
    fn target_arguments_end_with_the_profile_definitions_so_that_none_can_be_undone() {
        let target = target(
            "c",
            serde_json::json!({"defines": ["A=1", "__asan_default_options=mine"], "include_dirs": ["include"]}),
        );
        let plans = plan(&target, &catalog(serde_json::json!({})));
        let arguments = target_arguments(
            &plans[0],
            &target,
            Path::new("/snapshot"),
            Path::new("/work/program"),
        );
        let mut expected = vec![
            "-DA=1".to_string(),
            "-D__asan_default_options=mine".to_string(),
        ];
        expected.extend(plans[0].target_args.iter().cloned());
        expected.extend(
            [
                "-I",
                "/snapshot/include",
                "/snapshot/main.c",
                "-o",
                "/work/program",
            ]
            .map(String::from),
        );
        assert_eq!(arguments, expected);
        // The last definition of a name is the one the compiler uses.
        let own = arguments
            .iter()
            .position(|a| a == "-D__asan_default_options=mine");
        let renamed = arguments
            .iter()
            .position(|a| a.starts_with("-D__asan_default_options=__boundscope_unused_"));
        assert!(own < renamed);
        // The control is built from `compile_args` alone.
        assert!(
            plans[0]
                .compile_args
                .iter()
                .all(|a| !a.contains("default_"))
        );
    }

    #[test]
    fn a_report_header_in_output_is_recognized_and_nothing_else_is() {
        for printed in [
            "==4242==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n",
            "ERROR: AddressSanitizer: SEGV on unknown address",
            "==1==ERROR: LeakSanitizer: detected memory leaks\n",
            "SUMMARY: AddressSanitizer: heap-use-after-free main.c:9 in store\n",
            "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior main.c:5:9\n",
            "SUMMARY: ThreadSanitizer: data race main.c:5 in worker\n",
            "==9==ERROR: HWAddressSanitizer: tag-mismatch on address 0x1\n",
            "main.c:5:9: runtime error: signed integer overflow\n",
            "worker says\n/src/a b/main.cpp:120:31: runtime error: load of null pointer\n",
            "x\0y ERROR: MemorySanitizer: use-of-uninitialized-value",
        ] {
            assert!(report_header(printed.as_bytes()), "{printed:?}");
        }
        for printed in [
            "",
            "ok\n",
            // The line a runtime writes to standard error before a report
            // that goes through the channel.
            "AddressSanitizer:DEADLYSIGNAL\n",
            "the AddressSanitizer: a tool\n",
            "ERROR: Sanitizer: nothing is named\n",
            "ERROR: the Sanitizer: no name directly before\n",
            "ERROR:AddressSanitizer: no space\n",
            "error: AddressSanitizer: lower case\n",
            "SUMMARY AddressSanitizer: no colon\n",
            "WARNING: AddressSanitizer failed to allocate\n",
            "panic: runtime error: index out of range\n",
            "main.c:5: runtime error: no column\n",
            ":5:9: runtime error: no file\n",
            "main.c 5:9: runtime error: no file before the line\n",
            "main.c:5:9 runtime error: no colon\n",
            "main.c:x:9: runtime error: no line\n",
            "runtime error:",
            "Sanitizer:",
        ] {
            assert!(!report_header(printed.as_bytes()), "{printed:?}");
        }
        // Bytes that are not text are searched like any others.
        let mut noisy = vec![0xff, 0xfe, 0x00];
        noisy.extend(b"SUMMARY: AddressSanitizer: x");
        assert!(report_header(&noisy));
        assert!(!report_header(&[0xff; 64]));
    }

    #[test]
    fn a_printed_report_header_lowers_a_result_and_never_raises_one() {
        let (empty, _keep) = log_of(&[], 4096);
        let outside = (
            CaseStatus::ExecutionFailed,
            Some(Reason::ReportOutsideChannel),
        );
        // A quiet exit is no longer clean, and no other exit explains more.
        for code in [0, 1, SANITIZER_EXIT] {
            assert_eq!(
                classify(&exited(code), &empty, true),
                outside,
                "exit {code}"
            );
        }
        let mut killed = exited(0);
        (killed.exit_code, killed.signal) = (None, Some(6));
        assert_eq!(classify(&killed, &empty, true), outside);
        // It is not a finding, and it takes nothing from one.
        let (own, _keep) = log_of(&[("san.100", FREED.as_bytes())], 1 << 20);
        assert_eq!(
            classify(&exited(SANITIZER_EXIT), &own, true),
            (CaseStatus::SanitizerError, None)
        );
        // What the channel and the supervisor say comes first.
        let (text, _keep) = log_of(&[("san.100", b"hello\n")], 1 << 20);
        assert_eq!(
            classify(&exited(0), &text, true),
            (CaseStatus::ExecutionFailed, Some(Reason::UnparsedReport))
        );
        let (note, _keep) = log_of(&[("notes.txt", b"")], 1 << 20);
        assert_eq!(
            classify(&exited(0), &note, true),
            (
                CaseStatus::SanitizerLogIncomplete,
                Some(Reason::UnexpectedLogEntry)
            )
        );
        let mut timed_out = exited(0);
        timed_out.termination = Termination::TimedOut;
        assert_eq!(
            classify(&timed_out, &empty, true),
            (CaseStatus::TimedOut, None)
        );
    }

    const FREED: &str =
        include_str!("../tests/fixtures/diagnostics/llvm-23-symbolizer/use-after-free.stderr");
    const SIGNED: &str =
        include_str!("../tests/fixtures/diagnostics/llvm-23-symbolizer/signed-overflow.stderr");

    /// A report directory holding `files`, read as process 100 would be.
    fn log_of(files: &[(&str, &[u8])], limit: usize) -> (Log, tempfile::TempDir) {
        let scratch = tempfile::tempdir().unwrap();
        for (name, bytes) in files {
            std::fs::write(scratch.path().join(name), bytes).unwrap();
        }
        (read(scratch.path(), limit), scratch)
    }

    fn read(directory: &Path, limit: usize) -> Log {
        let files = BTreeMap::from([(
            PathBuf::from("faults.c"),
            diagnostics::line_count(include_bytes!("../tests/fixtures/diagnostics/faults.c")),
        )]);
        read_log(
            &Directory::open(directory).unwrap(),
            Some(100),
            limit,
            &SourceContext {
                snapshot: Path::new("/fixture/evidence staging/project"),
                files: &files,
            },
            Profile::AsanUbsan.families(),
        )
    }

    fn exited(code: i32) -> ProcessResult {
        serde_json::from_value(serde_json::json!({
            "termination": "exited", "exit_code": code, "signal": null, "duration_ms": 1,
            "captured_bytes": 0, "output_truncated": false
        }))
        .unwrap()
    }

    fn kinds(log: &Log) -> Vec<&str> {
        log.findings.iter().map(|f| f.kind.as_str()).collect()
    }

    #[test]
    fn findings_come_from_report_files_and_say_which_process_wrote_them() {
        let (empty, _keep) = log_of(&[], 4096);
        assert!(empty.bytes.is_empty() && empty.findings.is_empty());
        assert_eq!(
            (empty.problem, empty.unparsed, empty.reported_by),
            (None, false, None)
        );
        // Without a report, the exit decides; the reserved code alone is no finding.
        for (code, expected) in [
            (0, (CaseStatus::NoErrorObserved, None)),
            (
                SANITIZER_EXIT,
                (
                    CaseStatus::ExecutionFailed,
                    Some(Reason::SanitizerExitWithoutReport),
                ),
            ),
            (3, (CaseStatus::ExecutionFailed, Some(Reason::NonzeroExit))),
        ] {
            assert_eq!(
                classify(&exited(code), &empty, false),
                expected,
                "exit {code}"
            );
        }
        let mut killed = exited(0);
        (killed.exit_code, killed.signal) = (None, Some(9));
        assert_eq!(
            classify(&killed, &empty, false),
            (CaseStatus::ExecutionFailed, Some(Reason::Signal))
        );

        // The program's own report.
        let (own, _keep) = log_of(&[("san.100", FREED.as_bytes())], 1 << 20);
        assert_eq!(kinds(&own), ["heap-use-after-free"]);
        assert_eq!(own.reported_by, Some(Reporter::Process));
        assert_eq!(own.bytes, FREED.as_bytes());
        assert!(!own.truncated && !own.unparsed && own.problem.is_none());
        assert_eq!(
            classify(&exited(SANITIZER_EXIT), &own, false),
            (CaseStatus::SanitizerError, None)
        );
        // A report is a finding whatever the exit code says.
        assert_eq!(
            classify(&exited(0), &own, false),
            (CaseStatus::SanitizerError, None)
        );

        // A descendant's report, while the program itself exited 0.
        let (child, _keep) = log_of(&[("san.101", SIGNED.as_bytes())], 1 << 20);
        assert_eq!(kinds(&child), ["signed-integer-overflow"]);
        assert_eq!(child.reported_by, Some(Reporter::Descendant));
        assert_eq!(
            classify(&exited(0), &child, false),
            (CaseStatus::SanitizerError, None)
        );

        // Several processes: joined in ascending process ID order.
        let (both, _keep) = log_of(
            &[
                ("san.2000", SIGNED.as_bytes()),
                ("san.100", FREED.as_bytes()),
                ("san.99", SIGNED.as_bytes()),
            ],
            1 << 20,
        );
        assert_eq!(
            kinds(&both),
            [
                "signed-integer-overflow",
                "heap-use-after-free",
                "signed-integer-overflow"
            ]
        );
        assert_eq!(both.reported_by, Some(Reporter::ProcessAndDescendant));
        assert_eq!(both.bytes, [SIGNED, FREED, SIGNED].concat().as_bytes());

        // A supervisor intervention decides the status even beside a finding.
        let mut timed_out = exited(0);
        timed_out.termination = Termination::TimedOut;
        assert_eq!(
            classify(&timed_out, &own, false),
            (CaseStatus::TimedOut, None)
        );
    }

    #[test]
    fn a_report_file_without_a_complete_finding_is_never_clean() {
        let cut = &FREED[..FREED.find("SUMMARY:").unwrap()];
        let failed =
            include_str!("../tests/fixtures/diagnostics/runtime/flag-parsing-failed.stderr");
        let warned = include_str!("../tests/fixtures/diagnostics/runtime/allocator-warning.stderr");
        for text in [
            cut,
            failed,
            warned,
            "==7==WARNING: Can't read from symbolizer at fd 3\n",
            "hello\n",
            "",
        ] {
            let (log, _keep) = log_of(&[("san.100", text.as_bytes())], 1 << 20);
            assert!(log.findings.is_empty() && log.unparsed && log.problem.is_none());
            assert_eq!(log.bytes, text.as_bytes());
            for code in [0, 1, SANITIZER_EXIT] {
                assert_eq!(
                    classify(&exited(code), &log, false),
                    (CaseStatus::ExecutionFailed, Some(Reason::UnparsedReport)),
                    "exit {code}: {text:?}"
                );
            }
        }
        // Beside a complete report, the finding stands.
        let (mixed, _keep) = log_of(
            &[("san.100", FREED.as_bytes()), ("san.101", b"hello\n")],
            1 << 20,
        );
        assert!(mixed.unparsed);
        assert_eq!(
            classify(&exited(0), &mixed, false),
            (CaseStatus::SanitizerError, None)
        );
    }

    #[test]
    fn a_report_directory_is_read_within_bounds_and_trusts_nothing_in_it() {
        let incomplete = |reason| (CaseStatus::SanitizerLogIncomplete, Some(reason));
        // Names that are not `san.<pid>` in canonical decimal.
        for name in [
            "notes.txt",
            "san",
            "san.",
            "san.x",
            "san.01",
            "san.1.2",
            "san.-1",
            "san.+1",
            "san. 1",
            "SAN.1",
            "san.99999999999",
            "xsan.1",
        ] {
            assert_eq!(report_pid(OsStr::new(name)), None, "{name}");
            let (log, _keep) = log_of(
                &[(name, FREED.as_bytes()), ("san.100", SIGNED.as_bytes())],
                1 << 20,
            );
            assert_eq!(log.problem, Some(Reason::UnexpectedLogEntry), "{name}");
            // What is named like a report is still read, and still a finding.
            assert_eq!(kinds(&log), ["signed-integer-overflow"], "{name}");
            assert_eq!(
                classify(&exited(SANITIZER_EXIT), &log, false),
                incomplete(Reason::UnexpectedLogEntry)
            );
            // Without a finding, an unread entry still keeps the run from clean.
            let (alone, _keep) = log_of(&[(name, b"")], 1 << 20);
            assert_eq!(
                classify(&exited(0), &alone, false),
                incomplete(Reason::UnexpectedLogEntry)
            );
        }
        assert_eq!(report_pid(OsStr::new("san.0")), Some(0));
        assert_eq!(report_pid(OsStr::new("san.4294967295")), Some(u32::MAX));
        assert_eq!(report_pid(OsStr::new("san.4294967296")), None);

        // More files than the bound: the lowest process IDs are read.
        let names: Vec<String> = (0..LOG_FILES + 3)
            .map(|n| format!("san.{}", 500 - n))
            .collect();
        let files: Vec<(&str, &[u8])> = names
            .iter()
            .map(|name| (name.as_str(), SIGNED.as_bytes()))
            .collect();
        let (many, _keep) = log_of(&files, 1 << 20);
        assert_eq!(many.problem, Some(Reason::TooManyReports));
        assert_eq!(many.findings.len(), LOG_FILES);
        assert_eq!(many.bytes.len(), LOG_FILES * SIGNED.len());
        assert_eq!(many.reported_by, Some(Reporter::Descendant));
        assert_eq!(
            classify(&exited(0), &many, false),
            incomplete(Reason::TooManyReports)
        );
        // A directory with more entries than are examined at all.
        let scratch = tempfile::tempdir().unwrap();
        for n in 0..LOG_ENTRIES + 1 {
            std::fs::write(scratch.path().join(format!("san.{n}")), b"").unwrap();
        }
        assert_eq!(
            read(scratch.path(), 4096).problem,
            Some(Reason::TooManyReports)
        );

        // More bytes than the bound: the rest is not read, and the cut is marked.
        let limit = FREED.len() + 10;
        let (large, _keep) = log_of(
            &[
                ("san.100", FREED.as_bytes()),
                ("san.101", SIGNED.as_bytes()),
            ],
            limit,
        );
        assert_eq!(large.problem, Some(Reason::ReportTooLarge));
        assert!(large.truncated);
        assert_eq!(large.bytes.len(), limit);
        assert_eq!(kinds(&large), ["heap-use-after-free"]);
        assert_eq!(
            classify(&exited(SANITIZER_EXIT), &large, false),
            incomplete(Reason::ReportTooLarge)
        );
        // A report cut before its summary is no finding, and never clean.
        let before_summary = FREED.find("SUMMARY:").unwrap() + 4;
        let (cut, _keep) = log_of(&[("san.100", FREED.as_bytes())], before_summary);
        assert!(cut.findings.is_empty() && cut.truncated);
        assert_eq!(cut.bytes.len(), before_summary);
        for code in [0, SANITIZER_EXIT] {
            assert_eq!(
                classify(&exited(code), &cut, false),
                incomplete(Reason::ReportTooLarge)
            );
        }
        // Exactly at the bound nothing is cut.
        let (exact, _keep) = log_of(&[("san.100", FREED.as_bytes())], FREED.len());
        assert_eq!((exact.problem, exact.truncated), (None, false));

        // A link, a directory and a FIFO under a report's name are not read.
        let scratch = tempfile::tempdir().unwrap();
        let outside = scratch.path().join("outside");
        std::fs::write(&outside, FREED).unwrap();
        let logs = scratch.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        std::os::unix::fs::symlink(&outside, logs.join("san.100")).unwrap();
        let linked = read(&logs, 1 << 20);
        assert!(linked.findings.is_empty() && linked.bytes.is_empty());
        assert_eq!(linked.problem, Some(Reason::ReportUnreadable));
        assert_eq!(
            classify(&exited(0), &linked, false),
            incomplete(Reason::ReportUnreadable)
        );
        std::fs::remove_file(logs.join("san.100")).unwrap();
        std::fs::create_dir(logs.join("san.100")).unwrap();
        assert_eq!(read(&logs, 1 << 20).problem, Some(Reason::ReportUnreadable));
        // The directory itself replaced by a link is not followed either.
        let moved = scratch.path().join("moved");
        std::fs::rename(&logs, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &logs).unwrap();
        assert!(Directory::open(&logs).is_err());

        // Every reason belongs to exactly one of the two statuses.
        for (reason, status) in [
            (Reason::NonzeroExit, CaseStatus::ExecutionFailed),
            (Reason::StdoutMismatch, CaseStatus::ExecutionFailed),
            (Reason::Signal, CaseStatus::ExecutionFailed),
            (
                Reason::SanitizerExitWithoutReport,
                CaseStatus::ExecutionFailed,
            ),
            (Reason::UnparsedReport, CaseStatus::ExecutionFailed),
            (Reason::ReportOutsideChannel, CaseStatus::ExecutionFailed),
            (
                Reason::UnexpectedLogEntry,
                CaseStatus::SanitizerLogIncomplete,
            ),
            (Reason::TooManyReports, CaseStatus::SanitizerLogIncomplete),
            (Reason::ReportTooLarge, CaseStatus::SanitizerLogIncomplete),
            (Reason::ReportUnreadable, CaseStatus::SanitizerLogIncomplete),
        ] {
            assert_eq!(reason.status(), status);
            assert!(!status.observed());
        }
        assert_eq!(
            serde_json::to_value(Reason::SanitizerExitWithoutReport).unwrap(),
            "sanitizer_exit_without_report"
        );
        assert_eq!(
            serde_json::to_value(Reason::ReportOutsideChannel).unwrap(),
            "report_outside_channel"
        );
        assert_eq!(
            serde_json::to_value(Reporter::ProcessAndDescendant).unwrap(),
            "process_and_descendant"
        );
    }
}
