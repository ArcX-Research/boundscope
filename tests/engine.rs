//! The engine against real compilers: what a check, a retest and a failure
//! leave behind.
mod common;

use boundscope::{
    checks::cases::Observation,
    config::Catalog,
    diagnostics::FrameScope,
    export,
    instrument::Profile,
    model::{CaseStatus, Execution, Limitation, Outcome},
    process::Termination,
    report::{RunLock, Store},
    stream::{StreamName, StreamRecord, StreamSource},
    trace::{self, Event, Phase},
};
use common::{
    Fixture, build_stderr, built, case, cases, comparison, profile, require, stderr, stdout,
    stream_of, wire,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const CASES: &str = include_str!("fixtures/c/cases.c");

#[test]
fn real_sanitizers_distinguish_controls_and_both_error_families() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(
        CASES,
        vec![case("safe"), case("oob"), case("uaf"), case("overflow")],
    );
    let report = fixture.check();
    assert!(built(&report), "{}", build_stderr(&fixture, &report));
    assert_eq!(report.execution, Execution::Complete, "{report:#?}");
    assert_eq!(report.outcome, Outcome::FindingsObserved);
    let executed = cases(&report);
    assert_eq!(executed[0].status, CaseStatus::NoErrorObserved);
    assert_eq!(stdout(&fixture, &report, "safe"), "received: hello\n");
    assert_eq!(executed[1].findings[0].kind, "heap-buffer-overflow");
    assert_eq!(executed[2].findings[0].kind, "heap-use-after-free");
    assert_eq!(
        wire(&executed[3].findings[0].sanitizer),
        "UndefinedBehaviorSanitizer"
    );
    // A finding holds enumerations, numbers, names that pass the grammar and
    // declared files; frames of the runtime and the C library carry no path.
    let declared = [PathBuf::from("main.c")];
    for finding in executed.iter().flat_map(|case| &case.findings) {
        finding.verify(&declared).unwrap();
        assert!(finding.rejected_fields.is_empty(), "{finding:#?}");
        let location = finding.location.as_ref().expect("a located finding");
        assert_eq!(location.file, "main.c");
        assert!(finding.stack.iter().any(|frame| {
            frame.scope == FrameScope::Project && frame.function.as_deref() == Some("main")
        }));
        for frame in &finding.stack {
            assert_eq!(frame.file.is_some(), frame.line.is_some());
            if let Some(file) = &frame.file {
                assert_eq!(
                    (file.as_str(), frame.scope),
                    ("main.c", FrameScope::Project)
                );
            }
        }
        let value = serde_json::to_value(finding).unwrap();
        assert!(value.get("summary").is_none() && value.get("description").is_none());
        assert!(!value.to_string().contains('/'), "{value}");
    }
    assert_eq!(fixture.store().load(&report.id).unwrap().id, report.id);
    assert_eq!(fixture.store().list(20).unwrap().len(), 1);
    // The compiler is identified by the driver it runs, which the registered
    // path may only forward to, and by what that driver says it targets.
    let compiler = &report.definition.toolchain.compiler;
    assert_eq!(compiler.path, common::compiler());
    assert!(compiler.resolved_path.is_absolute() && compiler.resolved_path.is_file());
    assert!(compiler.resource_dir.is_absolute());
    assert!(compiler.version.to_lowercase().contains("clang"));
    assert!(
        compiler
            .version
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    );
    assert!(compiler.target.contains('-'), "{}", compiler.target);
    for digest in [&compiler.sha256, &compiler.resolved_sha256] {
        assert!(digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
    let trace = trace::load(fixture.store(), &report.id).unwrap();
    assert_eq!(report.trace_id, report.id);
    assert_eq!(trace.state, "report_saved");
    assert_eq!(trace.report_id.as_deref(), Some(report.id.as_str()));
    assert!(trace.events.iter().any(|record| matches!(
        &record.detail,
        Event::ProcessFinished {
            phase: Phase::Case,
            case_index: Some(3),
            ..
        }
    )));
    let mode = |path: std::path::PathBuf| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(fixture.saved(&report.id).join("report.json")), 0o600);
    assert_eq!(mode(fixture.saved(&report.id)), 0o700);
    assert!(fixture.leftovers().is_empty());
    // What the result does not establish is stated in codes, not sentences.
    for limitation in [
        Limitation::DeclaredInputsOnly,
        Limitation::NotSandboxed,
        Limitation::ControlsAreSpotChecks {
            profile: Profile::AsanUbsan,
        },
    ] {
        assert!(report.limitations.contains(&limitation), "{limitation:?}");
    }
    let summary = report.summary();
    assert_eq!(
        summary["limitations"][0],
        json!({"code": "declared_inputs_only"})
    );
    assert!(summary.get("interpretation").is_none());
}

#[test]
fn captured_output_lives_in_stream_files_and_reads_back_in_bounded_pages() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe"), case("flood")]);
    fixture.edit_target(|target| target["limits"]["output_bytes"] = json!(2048));
    let report = fixture.check();
    let saved = fixture.saved(&report.id);
    let store = fixture.store();
    // Nothing a process printed is inside report.json.
    let document = fs::read_to_string(saved.join("report.json")).unwrap();
    assert!(!document.contains("received: hello"));
    assert!(!document.contains("xxxxxxxx"));
    // A stream is a file of the exact bytes; an empty stream has a record and no file.
    let file = saved.join("streams/asan-ubsan/cases/safe.stdout");
    assert_eq!(fs::read(&file).unwrap(), b"received: hello\n");
    assert!(!saved.join("streams/asan-ubsan/cases/safe.stderr").exists());
    let safe = &cases(&report)[0];
    assert_eq!(
        safe.streams.stdout,
        StreamRecord::of(b"received: hello\n", false)
    );
    assert_eq!(safe.streams.stderr, StreamRecord::of(b"", false));
    assert_eq!(stderr(&fixture, &report, "safe"), "");

    let stdout = stream_of(
        &report,
        StreamSource::Case("safe".into()),
        StreamName::Stdout,
    );
    let page = store.read_stream(&report.id, &stdout, 10, 5).unwrap();
    assert_eq!(
        (
            page.bytes.as_slice(),
            page.total_bytes,
            page.truncated_capture
        ),
        (&b"hello"[..], 16, false)
    );
    let read = |offset, max| store.read_stream(&report.id, &stdout, offset, max).unwrap();
    assert_eq!(read(15, 100).bytes, b"\n");
    assert!(read(16, 5).bytes.is_empty());
    assert!(read(usize::MAX, usize::MAX).bytes.is_empty());
    assert_eq!((read(0, 0).bytes.len(), read(0, 0).total_bytes), (0, 16));

    // A capture that reached its limit says so, and stays within the limit.
    let flood = stream_of(
        &report,
        StreamSource::Case("flood".into()),
        StreamName::Stdout,
    );
    let cut = store
        .read_stream(&report.id, &flood, 0, usize::MAX)
        .unwrap();
    assert!(cut.truncated_capture);
    assert_eq!(cut.total_bytes, 2048);
    assert!(cut.bytes.iter().all(|byte| *byte == b'x'));
    assert!(cases(&report)[1].streams.stderr.truncated);

    // Only recorded streams exist, and their names never come from text.
    for absent in ["absent", "../../targets", "safe.stdout"] {
        let unknown = stream_of(
            &report,
            StreamSource::Case(absent.into()),
            StreamName::Stdout,
        );
        assert!(
            store.read_stream(&report.id, &unknown, 0, 1).is_err(),
            "{absent}"
        );
    }
    let log = stream_of(&report, StreamSource::Build, StreamName::SanitizerLog);
    let error = store.read_stream(&report.id, &log, 0, 1).unwrap_err();
    assert!(error.contains("no such stream was recorded"), "{error}");

    // A stream is verified like every other evidence file.
    fs::write(&file, b"received: HELLO\n").unwrap();
    let error = store.read_stream(&report.id, &stdout, 0, 16).unwrap_err();
    assert!(error.contains("fingerprint mismatch"), "{error}");
    assert!(store.load(&report.id).is_err());
    fs::remove_file(&file).unwrap();
    assert!(store.load(&report.id).is_err());
    fs::write(&file, b"received: hello\n").unwrap();
    store.load(&report.id).unwrap();
    // A file planted for a stream that captured nothing is never served.
    fs::write(
        saved.join("streams/asan-ubsan/cases/safe.stderr"),
        b"planted",
    )
    .unwrap();
    let planted = stream_of(
        &report,
        StreamSource::Case("safe".into()),
        StreamName::Stderr,
    );
    let error = store.read_stream(&report.id, &planted, 0, 16).unwrap_err();
    assert!(error.contains("directory entries"), "{error}");
    fs::remove_file(saved.join("streams/asan-ubsan/cases/safe.stderr")).unwrap();
    // A record edited to describe other content is refused.
    common::rewrite_report(&saved, |document| {
        let record = &mut document["evidence"]["profiles"][0]["cases"][0]["streams"]["stdout"];
        record["sha256"] = json!("0".repeat(64));
    });
    let error = store.load(&report.id).unwrap_err();
    assert!(
        error.contains("saved stream differs from its record"),
        "{error}"
    );
}

#[test]
fn fixed_source_retest_preserves_baseline_and_rejects_changed_inputs() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let source = include_str!("../examples/c/buffer.c");
    let fixture = Fixture::new(source, vec![json!({"id":"boundary","args":["4"]})]);
    let baseline = fixture.check();
    assert_eq!(baseline.outcome, Outcome::FindingsObserved, "{baseline:#?}");
    let saved = fixture.saved(&baseline.id).join("report.json");
    let original = fs::read(&saved).unwrap();
    fixture.write("main.c", source.replace("index <= count", "index < count"));
    let fixed = fixture.retest(&baseline.id).unwrap();
    assert_eq!(fixed.outcome, Outcome::NoErrorsObserved, "{fixed:#?}");
    assert_ne!(baseline.id, fixed.id);
    assert_eq!(
        fixed.comparison.as_ref().unwrap().baseline_report_id,
        baseline.id
    );
    let compared = &comparison(&fixed)[0];
    assert_eq!(compared.earlier, Some(CaseStatus::SanitizerError));
    assert_eq!(compared.current, Some(CaseStatus::NoErrorObserved));
    assert_eq!(compared.no_longer_observed.len(), 1);
    assert!(compared.still_observed.is_empty() && compared.newly_observed.is_empty());
    assert_eq!(
        compared.observation,
        Observation::EarlierDiagnosticNotObserved
    );
    assert_eq!(
        wire(&compared.observation),
        "earlier_diagnostic_not_observed"
    );
    assert_eq!(fs::read(&saved).unwrap(), original);
    fixture.edit_target(|target| target["cases"][0]["args"] = json!(["3"]));
    assert!(
        fixture
            .retest(&baseline.id)
            .unwrap_err()
            .contains("changed")
    );
    assert_eq!(fixture.store().list(20).unwrap().len(), 2);
}

#[test]
fn incomplete_executions_never_become_clean_results() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("exit"), case("flood")]);
    fixture.edit_target(|target| target["limits"]["output_bytes"] = json!(1024));
    let report = fixture.check();
    assert_eq!(report.outcome, Outcome::Incomplete, "{report:#?}");
    let executed = cases(&report);
    assert_eq!(executed[0].status, CaseStatus::ExecutionFailed);
    assert_eq!(executed[0].process.exit_code, Some(7));
    assert_eq!(executed[1].status, CaseStatus::OutputLimit);
    assert!(executed[1].process.output_truncated);
    assert!(executed[1].process.captured_bytes <= 1024);
    // Give ordinary exits time to start under concurrent sanitizer builds. Apply
    // the deliberately short deadline only to the case expected to time out.
    fixture.edit_target(|target| {
        target["cases"] = json!([case("timeout")]);
        target["limits"]["test_timeout_ms"] = json!(100);
    });
    let timeout = fixture.check();
    assert!(built(&timeout));
    assert_eq!(timeout.outcome, Outcome::Incomplete);
    assert_eq!(cases(&timeout)[0].status, CaseStatus::TimedOut);
    let (sarif, complete) = export::sarif(fixture.store(), &timeout.id).unwrap();
    assert!(!complete);
    let doc: Value = serde_json::from_slice(&sarif).unwrap();
    assert_eq!(
        doc["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    assert_eq!(doc["runs"][0]["results"], json!([]));
    // The limit of a case is not the limit of the profile's control: the
    // instruments are verified however short the cases are meant to be.
    assert_eq!(
        wire(&profile(&timeout).controls.as_ref().unwrap().status),
        "verified"
    );
}

#[test]
fn cpp_example_detects_a_dangling_read_and_retests_the_lifetime_fix() {
    if !require("clang-cxx", common::cxx()) {
        return;
    }
    let source = include_str!("../examples/cpp/lifetime.cpp");
    let fixture = Fixture::new(
        source,
        vec![
            json!({"id":"live-owner","args":["keep-alive"]}),
            json!({"id":"released-owner","args":["release-early"]}),
        ],
    );
    fixture.edit_target(|target| target["language"] = json!("cpp"));
    let baseline = fixture.check();
    assert!(built(&baseline), "{}", build_stderr(&fixture, &baseline));
    assert_eq!(baseline.execution, Execution::Complete);
    assert_eq!(baseline.outcome, Outcome::FindingsObserved);
    let executed = cases(&baseline);
    assert_eq!(executed[0].status, CaseStatus::NoErrorObserved);
    assert_eq!(stdout(&fixture, &baseline, "live-owner"), "42\n");
    assert_eq!(executed[1].status, CaseStatus::SanitizerError);
    assert_eq!(executed[1].findings[0].kind, "heap-use-after-free");

    let release = "    if (mode == \"release-early\") owner.reset();\n";
    let read = "    std::printf(\"%d\\n\", *borrowed);\n";
    let fixed_source = source.replace(&format!("{release}{read}"), &format!("{read}{release}"));
    assert_ne!(source, fixed_source);
    fixture.write("main.c", fixed_source);
    let fixed = fixture.retest(&baseline.id).unwrap();
    assert_eq!(fixed.execution, Execution::Complete);
    assert_eq!(fixed.outcome, Outcome::NoErrorsObserved, "{fixed:#?}");
    for case in ["live-owner", "released-owner"] {
        assert_eq!(stdout(&fixture, &fixed, case), "42\n");
    }
    assert_eq!(
        fixed.comparison.as_ref().unwrap().baseline_report_id,
        baseline.id
    );
    let saved = fixture.store().load(&baseline.id).unwrap();
    assert_eq!(cases(&saved)[1].findings[0].kind, "heap-use-after-free");
}

#[test]
fn failed_build_is_saved_and_runs_no_cases() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new("this is not C\n", vec![case("safe")]);
    let report = fixture.check();
    assert_eq!(report.outcome, Outcome::Incomplete);
    assert_eq!(report.execution, Execution::Incomplete);
    assert!(!built(&report));
    assert!(!build_stderr(&fixture, &report).is_empty());
    assert!(cases(&report).is_empty());
    // The instruments worked; it is the target that did not build.
    assert_eq!(
        wire(&profile(&report).controls.as_ref().unwrap().status),
        "verified"
    );
    fixture.store().load(&report.id).unwrap();
}

#[test]
fn unfinished_background_work_is_incomplete() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("background")]);
    let report = fixture.check();
    let executed = &cases(&report)[0];
    assert_eq!(executed.process.exit_code, Some(0));
    assert_eq!(
        executed.process.termination,
        Termination::DescendantsTerminated
    );
    assert_eq!(executed.status, CaseStatus::DescendantsTerminated);
    assert_eq!(report.outcome, Outcome::Incomplete);
    assert_eq!(report.execution, Execution::Incomplete);
}

#[test]
fn finishing_helper_is_drained_without_a_false_incomplete_result() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("finishing")]);
    let report = fixture.check();
    assert_eq!(cases(&report)[0].process.exit_code, Some(0));
    assert_eq!(report.outcome, Outcome::NoErrorsObserved, "{report:#?}");
    assert_eq!(report.execution, Execution::Complete);
}

#[test]
fn declared_headers_and_cpp_standard_library_build() {
    if !require("clang-cxx", common::cxx()) {
        return;
    }
    let fixture = Fixture::new(
        "#include <iostream>\n#include \"answer.h\"\nint main() { std::cout << answer() << '\\n'; }\n",
        vec![json!({"id":"cpp"})],
    );
    fixture.write("include/answer.h", "inline int answer() { return 42; }\n");
    fixture.edit_target(|target| {
        target["language"] = json!("cpp");
        target["headers"] = json!(["include/answer.h"]);
        target["include_dirs"] = json!(["include"]);
    });
    let report = fixture.check();
    assert_eq!(report.outcome, Outcome::NoErrorsObserved, "{report:#?}");
    assert_eq!(stdout(&fixture, &report, "cpp"), "42\n");
    fixture.store().load(&report.id).unwrap();
}

#[test]
fn snapshot_tampering_and_path_escape_are_rejected() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new("int main(void) { return 0; }\n", vec![case("safe")]);
    let report = fixture.check();
    fs::write(fixture.saved(&report.id).join("project/main.c"), "modified").unwrap();
    let error = fixture.store().load(&report.id).unwrap_err();
    assert!(error.contains("fingerprint mismatch"), "{error}");
    assert!(error.contains(&report.id), "{error}");
    assert!(fixture.retest(&report.id).is_err());
    assert!(fixture.store().load("../targets.json").is_err());
    fixture.edit_target(|target| target["sources"] = json!(["../secret.c"]));
    assert!(fixture.try_check().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn a_subreaper_reaps_orphans_in_the_finished_group() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    // Reproduce container PID 1 semantics in a separate process. The target
    // also leaves a zombie so the test works without an external symbolizer.
    let fixture = Fixture::new(
        "#include <unistd.h>\nint main(void) { int pid = fork(); if (!pid) _exit(0); return pid < 0; }\n",
        vec![case("orphan")],
    );
    let wrapper = fixture.dir.path().join("subreaper");
    let source = fixture.write(
        "subreaper.c",
        r#"#include <sys/prctl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 2 || prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L)) return 3;
    execv(argv[1], argv + 1);
    return 4;
}
"#,
    );
    assert!(
        std::process::Command::new(common::compiler())
            .arg(source)
            .arg("-o")
            .arg(&wrapper)
            .status()
            .unwrap()
            .success()
    );
    let result = std::process::Command::new(wrapper)
        .arg(env!("CARGO_BIN_EXE_boundscope"))
        .arg("--config")
        .arg(&fixture.config)
        .arg("--store")
        .arg(&fixture.store().root)
        .args(["check", "test"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let summary: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(summary["outcome"], "no_errors_observed");
    assert_eq!(summary["execution"], "complete");
}

#[test]
fn invalid_definitions_cannot_start() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new("int main(void) { return 0; }\n", vec![case("safe")]);
    Catalog::load(&fixture.config).expect("the unmodified configuration must be valid");
    let original: Value = serde_json::from_slice(&fs::read(&fixture.config).unwrap()).unwrap();
    let invalid = [
        ("cases", json!([]), "requires 1–64 cases"),
        (
            "cases",
            json!([case("same"), case("same")]),
            "case IDs must be valid and unique",
        ),
        (
            "sources",
            json!(["main.c", "main.c"]),
            "duplicate declared file: main.c",
        ),
        ("extra", json!(true), "unknown field `extra`"),
        (
            "limits",
            json!({"test_timeout_ms":0}),
            "limits require test_timeout_ms",
        ),
        (
            "limits",
            json!({"output_bytes":999999999}),
            "output_bytes 1024–1048576",
        ),
        (
            "cases",
            json!([{"id":"nul","args":["a\u{0}b"]}]),
            "contains a NUL argument",
        ),
    ];
    for (field, value, reason) in invalid {
        let mut document = original.clone();
        document["targets"][0][field] = value;
        fs::write(&fixture.config, serde_json::to_vec(&document).unwrap()).unwrap();
        let error = Catalog::load(&fixture.config).unwrap_err();
        assert!(error.contains(reason), "{field}: {error}");
    }
    assert!(fixture.store().list(0).is_err());
    assert!(fixture.store().list(101).is_err());
    let public = fixture.dir.path().join("public");
    fs::create_dir(&public).unwrap();
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::open(&public).is_err());
    assert!(Store::create(&public).is_err());
}

#[test]
fn pre_report_errors_have_discoverable_traces_without_sensitive_configuration() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new("int main(void) { return 0; }", vec![case("safe")]);
    fixture.edit_target(|target| target["sources"] = json!(["missing-private-source.c"]));
    let error = fixture.try_check().unwrap_err();
    let listed = trace::list(fixture.store(), 20).unwrap();
    assert_eq!(listed.len(), 1);
    let id = listed[0]["trace_id"].as_str().unwrap();
    assert!(error.contains(id));
    let trace = trace::load(fixture.store(), id).unwrap();
    assert_eq!(trace.state, "failed");
    assert!(matches!(
        trace.events.last().unwrap().detail,
        Event::Failed {
            phase: Phase::Snapshot,
            cancelled: false,
            ..
        }
    ));
    let serialized = serde_json::to_string(&trace).unwrap();
    assert!(!serialized.contains("missing-private-source"));
    assert!(!serialized.contains(fixture.dir.path().to_str().unwrap()));
    assert!(fixture.store().list(20).unwrap().is_empty());
    assert!(fixture.leftovers().is_empty());
    assert!(
        fixture
            .engine
            .check("bad\nidentifier", &AtomicBool::new(false))
            .is_err()
    );
    assert_eq!(trace::list(fixture.store(), 20).unwrap().len(), 1);
}

#[test]
fn cancellation_stops_active_processes_and_saves_incomplete_evidence() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("timeout")]);
    fixture.edit_target(|target| target["limits"]["test_timeout_ms"] = json!(30000));
    let cancel = Arc::new(AtomicBool::new(false));
    let signal = cancel.clone();
    let engine = fixture.engine.clone();
    let worker = thread::spawn(move || engine.check("test", &cancel));
    // Wait until the case is being started before cancelling: its report
    // directory is created just before its process. Waiting for the built
    // program alone would race with the end of the build.
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let started = fs::read_dir(&fixture.store().root)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| fs::read_dir(entry.path().join("asan-ubsan/logs")).ok())
            .flatten()
            .flatten()
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("case-timeout-")
            });
        if started {
            thread::sleep(Duration::from_millis(100));
            break;
        }
        assert!(Instant::now() < until, "the case did not start");
        thread::sleep(Duration::from_millis(20));
    }
    // While its supervisor exists, a run is live to anyone who asks; this is
    // how another process tells a running execution from an abandoned one.
    let running = trace::list(fixture.store(), 20).unwrap();
    let id = running[0]["trace_id"].as_str().unwrap().to_string();
    assert_eq!(running[0]["state"], "unfinished");
    assert!(RunLock::is_live(fixture.store(), &id).unwrap());
    let cancelled = Instant::now();
    signal.store(true, Ordering::Release);
    let report = worker.join().unwrap().unwrap();
    assert_eq!(report.trace_id, id);
    assert!(!RunLock::is_live(fixture.store(), &id).unwrap());
    let locks = fs::read_dir(fixture.store().root.join("locks")).unwrap();
    assert_eq!(locks.count(), 0);
    assert_eq!(report.execution, Execution::Cancelled);
    assert_eq!(report.outcome, Outcome::Incomplete);
    assert_eq!(cases(&report)[0].status, CaseStatus::Cancelled);
    // Far less than the case's own 30 s deadline: the process was stopped.
    assert!(cancelled.elapsed() < Duration::from_secs(10));
    assert!(fixture.leftovers().is_empty());
    // The saved evidence reads back as what it is: cancelled, never clean.
    let saved = fixture.store().load(&report.id).unwrap();
    assert_eq!(saved.execution, Execution::Cancelled);
    let (sarif, complete) = export::sarif(fixture.store(), &saved.id).unwrap();
    assert!(!complete);
    let doc: Value = serde_json::from_slice(&sarif).unwrap();
    let invocation = &doc["runs"][0]["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    assert_eq!(
        invocation["toolExecutionNotifications"][0]["descriptor"]["id"],
        "boundscope/cancelled"
    );
}
