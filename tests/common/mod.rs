//! Helpers shared by the integration tests: capability checks that skip
//! loudly, the compiler under test, and a disposable project with its own
//! store.
#![allow(dead_code)]

use boundscope::{
    checks::{
        self,
        cases::{CaseComparison, CaseResult, ProfileRun},
    },
    engine::Engine,
    report::{Report, Store},
    stream::{StreamName, StreamRef, StreamSource},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{OnceLock, atomic::AtomicBool},
};

/// Whether a test that needs `capability` should run.
///
/// Returns true when the capability is available. Otherwise the test must
/// return early: this prints `SKIPPED: <capability> not available` where the
/// test harness cannot hide it, so a missing capability never looks like a
/// pass. When the environment variable `BOUNDSCOPE_REQUIRE` (comma-separated
/// capability names) lists the capability, a missing one fails the test.
pub fn require(capability: &str, available: bool) -> bool {
    if available {
        return true;
    }
    let required = std::env::var("BOUNDSCOPE_REQUIRE").unwrap_or_default();
    if required.split(',').any(|name| name.trim() == capability) {
        panic!("required capability {capability} is not available");
    }
    // The harness captures print! and eprint!; a direct write always shows.
    let _ = writeln!(std::io::stderr(), "SKIPPED: {capability} not available");
    false
}

/// The compiler the tests register: `BOUNDSCOPE_TEST_CLANG`, or the system Clang.
pub fn compiler() -> PathBuf {
    std::env::var_os("BOUNDSCOPE_TEST_CLANG")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/usr/bin/clang".into())
}

/// Build and run a small program with the compiler under test.
fn builds_and_runs(arguments: &[&str], source: &str, file: &str) -> bool {
    let Ok(dir) = tempfile::tempdir() else {
        return false;
    };
    let path = dir.path().join(file);
    let program = dir.path().join("probe");
    if fs::write(&path, source).is_err() {
        return false;
    }
    let built = Command::new(compiler())
        .args(arguments)
        .arg(&path)
        .arg("-o")
        .arg(&program)
        .output()
        .is_ok_and(|output| output.status.success());
    built
        && Command::new(&program)
            .output()
            .is_ok_and(|output| output.status.success())
}

/// Capability `clang-sanitizers`: the compiler builds and runs C with ASan and UBSan.
pub fn sanitizers() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        builds_and_runs(
            &["-fsanitize=address,undefined"],
            "int main(void) { return 0; }\n",
            "probe.c",
        )
    })
}

/// Capability `clang-cxx`: the compiler builds and runs C++ with the
/// standard library, ASan and UBSan.
pub fn cxx() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        builds_and_runs(
            &["--driver-mode=g++", "-fsanitize=address,undefined"],
            "#include <vector>\nint main() { std::vector<int> v(1); return v[0]; }\n",
            "probe.cpp",
        )
    })
}

/// Capability `llvm-symbolizer`: `BOUNDSCOPE_TEST_SYMBOLIZER`, or one found
/// beside the compiler or in a usual place.
pub fn symbolizer() -> Option<PathBuf> {
    static FOUND: OnceLock<Option<PathBuf>> = OnceLock::new();
    FOUND
        .get_or_init(|| {
            let named = std::env::var_os("BOUNDSCOPE_TEST_SYMBOLIZER").map(PathBuf::from);
            let beside = compiler()
                .canonicalize()
                .ok()
                .and_then(|path| Some(path.parent()?.join("llvm-symbolizer")));
            named
                .into_iter()
                .chain(beside)
                .chain(
                    [
                        "/usr/bin/llvm-symbolizer",
                        "/opt/homebrew/opt/llvm/bin/llvm-symbolizer",
                    ]
                    .map(PathBuf::from),
                )
                .find(|path| path.is_file())
        })
        .clone()
}

/// A disposable project directory with one target named `test`, its
/// configuration, and an engine with a store of its own. The limits are
/// generous, so that a busy machine does not turn into a timeout; tests of
/// limits set their own.
pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub config: PathBuf,
    pub engine: Engine,
}

impl Fixture {
    fn create(schema: &str, source: &str, cases: Vec<Value>) -> Self {
        // The space keeps every path-handling step honest.
        let dir = tempfile::Builder::new()
            .prefix("boundscope test ")
            .tempdir()
            .unwrap();
        fs::write(dir.path().join("main.c"), source).unwrap();
        let config = dir.path().join("targets.json");
        let value = json!({"schema": schema, "compiler": compiler(), "targets": [{
            "id": "test", "root": ".", "language": "c", "sources": ["main.c"], "cases": cases,
            "limits": {"build_timeout_ms": 120000, "test_timeout_ms": 30000, "output_bytes": 65536}
        }]});
        fs::write(&config, serde_json::to_vec(&value).unwrap()).unwrap();
        let engine = Engine::new(config.clone(), dir.path().join("reports")).unwrap();
        Self {
            dir,
            config,
            engine,
        }
    }

    /// A project whose `main.c` is `source`, registered with the v1 schema.
    pub fn new(source: &str, cases: Vec<Value>) -> Self {
        Self::create("boundscope.targets.v1", source, cases)
    }

    /// The same project registered with the v2 schema.
    pub fn v2(source: &str, cases: Vec<Value>) -> Self {
        Self::create("boundscope.targets.v2", source, cases)
    }

    pub fn edit_config(&self, edit: impl FnOnce(&mut Value)) {
        let mut value: Value = serde_json::from_slice(&fs::read(&self.config).unwrap()).unwrap();
        edit(&mut value);
        fs::write(&self.config, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    /// Edit the only target of the configuration.
    pub fn edit_target(&self, edit: impl FnOnce(&mut Value)) {
        self.edit_config(|document| edit(&mut document["targets"][0]));
    }

    /// Write a project file, creating its directories.
    pub fn write(&self, relative: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.dir.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    /// Write an executable shell script into the project directory.
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        // The script itself is written by another process. A file that any
        // process holds open for writing cannot be executed, and a descriptor
        // this process opened could be inherited, for a moment, by a child
        // that another test thread is starting.
        let text = self.write(&format!("{name}.txt"), format!("#!/bin/sh\n{body}"));
        let path = self.dir.path().join(name);
        let copied = Command::new("/bin/cp").arg(&text).arg(&path).status();
        assert!(copied.is_ok_and(|status| status.success()));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    /// Register another compiler, such as a script that wraps the real one.
    pub fn use_compiler(&self, path: &Path) {
        self.edit_config(|document| document["compiler"] = json!(path));
    }

    pub fn store(&self) -> &Store {
        &self.engine.store
    }

    /// The only trace of a store that has seen one run.
    pub fn only_trace(&self) -> boundscope::trace::TraceView {
        let listed = boundscope::trace::list(self.store(), 20).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        let id = listed[0]["trace_id"].as_str().unwrap();
        boundscope::trace::load(self.store(), id).unwrap()
    }

    pub fn try_check(&self) -> Result<Report, String> {
        self.engine.check("test", &AtomicBool::new(false))
    }

    pub fn check(&self) -> Report {
        self.try_check().unwrap()
    }

    pub fn retest(&self, report_id: &str) -> Result<Report, String> {
        self.engine.retest(report_id, &AtomicBool::new(false))
    }

    /// The directory of a published report.
    pub fn saved(&self, report_id: &str) -> PathBuf {
        self.store().root.join(report_id)
    }

    /// Names in the store that a finished run must not leave behind.
    pub fn leftovers(&self) -> Vec<String> {
        fs::read_dir(&self.store().root)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".work-") || name.starts_with(".evidence-"))
            .collect()
    }
}

/// A path as one word of a POSIX shell script.
pub fn shell_word(path: &Path) -> String {
    let text = path.to_str().expect("a UTF-8 path");
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// A case that passes its own name as the only argument.
pub fn case(name: &str) -> Value {
    json!({"id": name, "args": [name], "stdin": "hello\n"})
}

/// The fixed-case evidence of a report.
pub fn evidence(report: &Report) -> &checks::cases::Evidence {
    match &report.evidence {
        checks::Evidence::Cases(evidence) => evidence,
        other => panic!("expected fixed-case evidence, found {other:?}"),
    }
}

/// The first profile run of a report: `asan-ubsan` unless a test says otherwise.
pub fn profile(report: &Report) -> &ProfileRun {
    &evidence(report).profiles[0]
}

/// The executed cases of the first profile.
pub fn cases(report: &Report) -> &[CaseResult] {
    &profile(report).cases
}

/// The per-case comparison of a retest's first profile.
pub fn comparison(report: &Report) -> &[CaseComparison] {
    match &report.comparison.as_ref().expect("a comparison").detail {
        checks::ComparisonDetail::Cases(detail) => &detail.profiles[0].cases,
        other => panic!("expected a fixed-case comparison, found {other:?}"),
    }
}

/// The wire form of any serializable value, for comparing typed vocabulary
/// with the strings the formats promise.
pub fn wire<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap()
}

/// Whether the target build of the first profile succeeded.
pub fn built(report: &Report) -> bool {
    profile(report)
        .build
        .as_ref()
        .is_some_and(|build| build.process.succeeded() && build.program_sha256.is_some())
}

/// Address of a stream of the first profile.
pub fn stream_of(report: &Report, source: StreamSource, name: StreamName) -> StreamRef {
    StreamRef {
        profile: profile(report).profile,
        source,
        name,
    }
}

/// The whole of one captured stream, read back through the store.
pub fn stream(
    fixture: &Fixture,
    report: &Report,
    source: StreamSource,
    name: StreamName,
) -> Vec<u8> {
    fixture
        .store()
        .read_stream(&report.id, &stream_of(report, source, name), 0, usize::MAX)
        .unwrap()
        .bytes
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("the fixture prints UTF-8")
}

/// Standard output of a case of the first profile.
pub fn stdout(fixture: &Fixture, report: &Report, case_id: &str) -> String {
    let source = StreamSource::Case(case_id.into());
    text(stream(fixture, report, source, StreamName::Stdout))
}

/// Standard error of a case of the first profile.
pub fn stderr(fixture: &Fixture, report: &Report, case_id: &str) -> String {
    let source = StreamSource::Case(case_id.into());
    text(stream(fixture, report, source, StreamName::Stderr))
}

/// What the sanitizers of a case of the first profile reported.
pub fn sanitizer_log(fixture: &Fixture, report: &Report, case_id: &str) -> String {
    let source = StreamSource::Case(case_id.into());
    text(stream(fixture, report, source, StreamName::SanitizerLog))
}

/// Standard error of the target build of the first profile.
pub fn build_stderr(fixture: &Fixture, report: &Report) -> String {
    text(stream(
        fixture,
        report,
        StreamSource::Build,
        StreamName::Stderr,
    ))
}

/// The result of one executed case of the first profile.
pub fn executed<'a>(report: &'a Report, case_id: &str) -> &'a CaseResult {
    cases(report)
        .iter()
        .find(|case| case.id == case_id)
        .unwrap_or_else(|| panic!("case {case_id} was not executed"))
}

/// Rewrite a saved report in place, as someone editing the store would.
pub fn rewrite_report(directory: &Path, edit: impl FnOnce(&mut Value)) {
    let path = directory.join("report.json");
    let mut document: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut document);
    fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
}
