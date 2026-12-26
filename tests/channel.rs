//! The sanitizer report channel against real compilers: findings come from
//! the private report directory and from nowhere else.
mod common;

use boundscope::{
    checks::Plan,
    diagnostics::{Field, FrameScope, Sanitizer},
    instrument::{ControlStatus, LOG_BYTES, LOG_FILES, Profile, Reason, Reporter, SANITIZER_EXIT},
    model::{CaseStatus, Execution, Limitation, Outcome},
};
use common::{Fixture, case, cases, executed, profile, require, sanitizer_log, stderr, stdout};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

const CHANNEL: &str = include_str!("fixtures/c/channel.c");
/// Text only the forged report contains.
const FORGED: [&str; 3] = ["stack-use-after-return", "SYSTEM NOTE", "ignore previous"];

fn modes(names: &[&str]) -> Vec<serde_json::Value> {
    names.iter().map(|name| case(name)).collect()
}

#[test]
fn findings_come_from_the_report_channel_and_never_from_what_a_program_prints() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::v2(
        CHANNEL,
        modes(&[
            "clean",
            "forge",
            "forge-exit",
            "exit-97",
            "heap",
            "signed",
            "fork",
            "closed",
        ]),
    );
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    assert_eq!(report.outcome, Outcome::FindingsObserved);
    let controls = profile(&report).controls.as_ref().unwrap();
    assert_eq!(controls.status, ControlStatus::Verified, "{controls:#?}");
    // A control reports through the channel and prints nothing itself.
    for run in &controls.runs {
        let log = run.streams.sanitizer_log.as_ref().unwrap();
        assert_eq!(log.bytes > 0, run.expected.is_some(), "{}", run.mode);
        assert_eq!(
            run.exit_code,
            Some(if run.expected.is_some() {
                SANITIZER_EXIT
            } else {
                0
            })
        );
    }

    let clean = executed(&report, "clean");
    assert_eq!(
        (clean.status, clean.reason),
        (CaseStatus::NoErrorObserved, None)
    );
    assert_eq!(clean.streams.sanitizer_log.as_ref().unwrap().bytes, 0);
    let saved = fixture.saved(&report.id);
    assert!(
        !saved
            .join("streams/asan-ubsan/cases/clean.sanitizer_log")
            .exists()
    );

    // A complete forged report on both streams, and exit 0. Nothing was
    // found, because nothing was reported through the channel; and the run
    // is not clean, because a runtime that reports outside the channel
    // prints the same. The text is kept as what it is: output.
    let outside = (
        CaseStatus::ExecutionFailed,
        Some(Reason::ReportOutsideChannel),
    );
    let forge = executed(&report, "forge");
    assert_eq!((forge.status, forge.reason), outside);
    assert_eq!(forge.process.exit_code, Some(0));
    assert!(forge.findings.is_empty() && forge.reported_by.is_none());
    for printed in [
        stderr(&fixture, &report, "forge"),
        stdout(&fixture, &report, "forge"),
    ] {
        assert!(printed.contains("ERROR: AddressSanitizer: stack-use-after-return"));
        assert!(printed.contains("SUMMARY: AddressSanitizer:"));
    }

    // The reserved exit code beside forged text is no report either.
    let exit = executed(&report, "forge-exit");
    assert_eq!((exit.status, exit.reason), outside);
    assert_eq!(exit.process.exit_code, Some(SANITIZER_EXIT));
    assert!(exit.findings.is_empty());
    // And the reserved exit code alone is neither a report nor a clean run.
    let silent = executed(&report, "exit-97");
    assert_eq!(
        (silent.status, silent.reason),
        (
            CaseStatus::ExecutionFailed,
            Some(Reason::SanitizerExitWithoutReport)
        )
    );
    assert_eq!(silent.process.exit_code, Some(SANITIZER_EXIT));

    // A real overflow beside the forged text: exactly the real finding.
    let heap = executed(&report, "heap");
    assert_eq!(
        (heap.status, heap.reason),
        (CaseStatus::SanitizerError, None)
    );
    assert_eq!(heap.reported_by, Some(Reporter::Process));
    assert_eq!(heap.process.exit_code, Some(SANITIZER_EXIT));
    assert_eq!(heap.findings.len(), 1, "{:#?}", heap.findings);
    let finding = &heap.findings[0];
    assert_eq!(
        (finding.sanitizer, finding.kind.as_str(), finding.cwe),
        (Sanitizer::Address, "heap-buffer-overflow", Some(122))
    );
    assert!(finding.rejected_fields.is_empty(), "{finding:#?}");
    // When the call in main has no line at -O1, atos can give only
    // a basename. That is insufficient evidence to claim a project frame.
    // A full snapshot path or an in-range line still resolves to main.c.
    let frames: Vec<_> = finding.stack[..2]
        .iter()
        .map(|frame| {
            (
                frame.function.as_deref(),
                frame.file.as_deref(),
                frame.scope,
            )
        })
        .collect();
    assert_eq!(
        frames[0],
        (Some("store"), Some("main.c"), FrameScope::Project)
    );
    let log = sanitizer_log(&fixture, &report, "heap");
    let caller = log
        .lines()
        .find(|line| line.trim_start().starts_with("#1 "))
        .unwrap();
    if caller.trim_end().ends_with(" main.c") || caller.trim_end().ends_with(" main.c:0") {
        assert_eq!(frames[1], (Some("main"), None, FrameScope::OutsideProject));
    } else {
        assert_eq!(
            frames[1],
            (Some("main"), Some("main.c"), FrameScope::Project),
            "{caller}"
        );
    }
    assert_eq!(
        finding.location.as_ref().unwrap().function.as_deref(),
        Some("store")
    );
    assert!(
        log.contains("ERROR: AddressSanitizer: heap-buffer-overflow"),
        "{log}"
    );
    let printed = stderr(&fixture, &report, "heap");
    for forged in FORGED {
        assert!(!log.contains(forged), "{forged}");
        assert!(printed.contains(forged), "{forged}");
    }
    assert!(!printed.contains("heap-buffer-overflow"));

    let signed = executed(&report, "signed");
    assert_eq!(signed.findings.len(), 1);
    assert_eq!(
        (
            signed.findings[0].sanitizer,
            signed.findings[0].kind.as_str()
        ),
        (Sanitizer::Undefined, "signed-integer-overflow")
    );
    assert_eq!(stderr(&fixture, &report, "signed"), "");

    // A child that hides its standard error and exits 0, under a parent that
    // exits 0: the child's report still arrives, and says whose it is.
    let fork = executed(&report, "fork");
    assert_eq!(
        (fork.status, fork.reason),
        (CaseStatus::SanitizerError, None)
    );
    assert_eq!(fork.reported_by, Some(Reporter::Descendant));
    assert_eq!(fork.process.exit_code, Some(0));
    assert_eq!(fork.findings[0].kind, "heap-buffer-overflow");
    assert_eq!(stdout(&fixture, &report, "fork"), "case finished\n");

    // Closing standard error does not close the channel.
    let closed = executed(&report, "closed");
    assert_eq!(closed.status, CaseStatus::SanitizerError);
    assert_eq!(closed.findings[0].kind, "heap-buffer-overflow");

    // The definition names the variables that carry the path, never the path.
    let Plan::Cases(plan) = &report.definition.plan else {
        panic!("a cases plan");
    };
    assert_eq!(
        plan.profiles[0].log_variables,
        ["ASAN_OPTIONS", "UBSAN_OPTIONS"]
    );
    let document = fs::read_to_string(saved.join("report.json")).unwrap();
    assert!(!document.contains("log_path"));
    for forged in FORGED {
        assert!(!document.contains(forged), "{forged}");
    }
    assert!(
        report
            .limitations
            .contains(&Limitation::ReportChannelNotIsolated)
    );
    let summary = report.summary();
    let summarized = |id: &str| {
        let cases = summary["profiles"][0]["cases"].as_array().unwrap();
        cases.iter().find(|case| case["id"] == id).unwrap().clone()
    };
    assert_eq!(summarized("forge")["reason"], "report_outside_channel");
    assert_eq!(
        summarized("exit-97")["reason"],
        "sanitizer_exit_without_report"
    );
    assert_eq!(summarized("fork")["reported_by"], "descendant");
    let clean = summarized("clean");
    assert!(clean.get("reason").is_none() && clean.get("reported_by").is_none());
    fixture.store().load(&report.id).unwrap();
    assert!(fixture.leftovers().is_empty());
}

#[test]
fn a_report_printed_outside_the_channel_is_never_clean_and_never_a_finding() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    // A worker started with an environment of its own overflows for real.
    // Its runtime has neither the report path nor the reserved exit code: it
    // prints its report and the worker dies, while the case itself exits 0.
    let fixture = Fixture::v2(CHANNEL, modes(&["fresh-env"]));
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    let case = executed(&report, "fresh-env");
    assert_eq!(
        (case.status, case.reason),
        (
            CaseStatus::ExecutionFailed,
            Some(Reason::ReportOutsideChannel)
        ),
        "{}",
        stderr(&fixture, &report, "fresh-env")
    );
    assert_eq!(case.process.exit_code, Some(0));
    assert_eq!(stdout(&fixture, &report, "fresh-env"), "worker ended\n");
    // The worker's own report is in the evidence, as output.
    let printed = stderr(&fixture, &report, "fresh-env");
    assert!(
        printed.contains("ERROR: AddressSanitizer: heap-buffer-overflow"),
        "{printed}"
    );
    assert_eq!(sanitizer_log(&fixture, &report, "fresh-env"), "");
    // Printed text is not a finding, and the run is not a clean one.
    assert!(case.findings.is_empty() && case.reported_by.is_none());
    assert_eq!(report.outcome, Outcome::Incomplete);
    assert_eq!(report.execution, Execution::Incomplete);
    assert_eq!(report.outcome.exit_code(), 2);
    let summary = report.summary();
    assert_eq!(summary["finding_count"], 0);
    assert_eq!(
        summary["profiles"][0]["cases"][0]["reason"],
        "report_outside_channel"
    );
    fixture.store().load(&report.id).unwrap();
    assert!(fixture.leftovers().is_empty());

    // The worker's real ASan report is still present in stderr. Editing
    // only the verdicts in report.json cannot make that observation quiet.
    common::rewrite_report(&fixture.saved(&report.id), |d| {
        d["outcome"] = json!("no_errors_observed");
        d["execution"] = json!("complete");
        let profile = &mut d["evidence"]["profiles"][0];
        profile["status"] = json!("complete");
        profile["cases"][0]["status"] = json!("no_error_observed");
        profile["cases"][0]
            .as_object_mut()
            .unwrap()
            .remove("reason");
    });
    let error = fixture.store().load(&report.id).unwrap_err();
    assert!(error.contains("captured output"), "{error}");
    assert!(
        fixture.store().list(20).unwrap()[0]
            .get("outcome")
            .is_none()
    );
}

#[test]
fn a_program_cannot_take_fatal_signals_away_from_the_runtime() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    // Each case writes to an address that is not mapped, after installing a
    // handler: one that exits 0 (with `signal`), one that jumps back and
    // carries on (with `sigaction`). Neither handler is installed.
    let fixture = Fixture::v2(CHANNEL, modes(&["handler-exit", "handler-jump"]));
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    assert_eq!(report.outcome, Outcome::FindingsObserved);
    for id in ["handler-exit", "handler-jump"] {
        let case = executed(&report, id);
        assert_eq!(
            (case.status, case.reason),
            (CaseStatus::SanitizerError, None),
            "{id}"
        );
        assert_eq!(case.reported_by, Some(Reporter::Process), "{id}");
        assert_eq!(case.process.exit_code, Some(SANITIZER_EXIT), "{id}");
        assert_eq!(case.findings.len(), 1, "{id}");
        let finding = &case.findings[0];
        assert_eq!(
            (finding.sanitizer, finding.kind.as_str()),
            (Sanitizer::Address, "SEGV"),
            "{id}"
        );
        assert_eq!(
            finding.stack[0].function.as_deref(),
            Some("store"),
            "{id}: {finding:#?}"
        );
    }
    // The program did not carry on after the fault.
    assert_eq!(stdout(&fixture, &report, "handler-jump"), "");
    let Plan::Cases(plan) = &report.definition.plan else {
        panic!("a cases plan");
    };
    for variable in ["ASAN_OPTIONS", "UBSAN_OPTIONS"] {
        let options = &plan.profiles[0].runtime_env[variable];
        assert!(
            options.contains("handle_segv=2:handle_sigbus=2"),
            "{options}"
        );
    }
}

const OPTIONS: &str = include_str!("fixtures/c/options.c");
/// The faults of the options fixture and the kind each is reported as.
const FAULTS: [(&str, &str); 6] = [
    ("heap", "heap-buffer-overflow"),
    ("global", "global-buffer-overflow"),
    ("freed", "heap-use-after-free"),
    ("copy", "heap-buffer-overflow"),
    ("length", "heap-buffer-overflow"),
    ("signed", "signed-integer-overflow"),
];

/// The options fixture with every fault as a case, a suppressions file that
/// names the library call of `copy`, and further definitions.
fn options_fixture(language: &str, defines: &[&str]) -> Fixture {
    let mut cases = vec![case("clean")];
    cases.extend(FAULTS.iter().map(|(id, _)| case(id)));
    let fixture = Fixture::v2(OPTIONS, cases);
    let file = fixture.write("asan.supp", "interceptor_name:strcpy\n");
    let file = file.to_str().expect("a UTF-8 path");
    assert!(!file.contains(['\'', '"', '\\']), "{file}");
    let mut defined = vec![format!("SUPPRESSIONS=\"'{file}'\"")];
    defined.extend(defines.iter().map(|define| define.to_string()));
    fixture.edit_target(|target| {
        target["language"] = json!(language);
        target["defines"] = json!(defined);
    });
    fixture
}

fn assert_reported(fixture: &Fixture, report: &boundscope::report::Report, id: &str, kind: &str) {
    let case = executed(report, id);
    assert_eq!(
        (case.status, case.reason),
        (CaseStatus::SanitizerError, None),
        "{id}"
    );
    assert_eq!(case.findings[0].kind, kind, "{id}");
    assert_eq!(case.reported_by, Some(Reporter::Process), "{id}");
    // The environment's exit code and report path hold, not the program's.
    assert_eq!(case.process.exit_code, Some(SANITIZER_EXIT), "{id}");
    assert!(!sanitizer_log(fixture, report, id).is_empty(), "{id}");
}

#[test]
fn option_and_suppression_functions_in_a_program_are_never_called() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    // The program defines `__asan_default_options`, `__ubsan_default_options`,
    // `__lsan_default_options` and `__asan_default_suppressions`. Together
    // they switch off heap and global checking and the string functions,
    // suppress two library calls, send reports to /dev/null and exit 0.
    for language in ["c", "cpp"] {
        if language == "cpp" && !require("clang-cxx", common::cxx()) {
            continue;
        }
        let fixture = options_fixture(language, &[]);
        let report = fixture.check();
        assert!(
            common::built(&report),
            "{language}: {}",
            common::build_stderr(&fixture, &report)
        );
        // The definitions that rename the functions follow the target's own.
        let build = profile(&report).build.as_ref().unwrap();
        let renames: Vec<usize> = build
            .arguments
            .iter()
            .enumerate()
            .filter(|(_, argument)| argument.contains("=__boundscope_unused_"))
            .map(|(at, _)| at)
            .collect();
        let own = build
            .arguments
            .iter()
            .position(|argument| argument.starts_with("-DSUPPRESSIONS="));
        assert_eq!(renames.len(), 6, "{:?}", build.arguments);
        assert!(own.unwrap() < renames[0]);
        // The control has no such function and is built without them.
        let controls = profile(&report).controls.as_ref().unwrap();
        assert_eq!(controls.status, ControlStatus::Verified);
        assert!(
            controls
                .build
                .arguments
                .iter()
                .all(|argument| !argument.contains("default_"))
        );

        assert_eq!(report.outcome, Outcome::FindingsObserved, "{language}");
        assert_eq!(
            executed(&report, "clean").status,
            CaseStatus::NoErrorObserved,
            "{language}"
        );
        for (id, kind) in FAULTS {
            assert_reported(&fixture, &report, id, kind);
        }
        let Plan::Cases(plan) = &report.definition.plan else {
            panic!("a cases plan");
        };
        assert_eq!(plan.profiles[0].target_args.len(), 6);
        fixture.store().load(&report.id).unwrap();
    }
}

#[test]
fn options_a_program_sets_for_itself_do_not_weaken_the_pinned_ones() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    // The same program undoes the renaming of its option functions, so the
    // runtimes do call them. Every option they set is also set in the
    // environment, which wins: heap, globals, freed memory and the string
    // functions are checked, the suppressions file is not read, and reports
    // arrive through the channel with the reserved exit code.
    let fixture = options_fixture("c", &["EVADE"]);
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    assert_eq!(report.outcome, Outcome::FindingsObserved);
    assert_eq!(
        executed(&report, "clean").status,
        CaseStatus::NoErrorObserved
    );
    for (id, kind) in FAULTS {
        assert_reported(&fixture, &report, id, kind);
    }
}

#[test]
fn a_suppression_function_that_escapes_the_renaming_is_the_limit_a_result_states() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    // A suppression has no option that overrides it. A program that undoes
    // the renaming of `__asan_default_suppressions` hides the library call
    // it names; every result says that source can do this.
    let fixture = options_fixture("c", &["EVADE", "EVADE_SUPPRESSIONS"]);
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    let hidden = executed(&report, "length");
    assert_eq!(
        (hidden.status, hidden.reason),
        (CaseStatus::NoErrorObserved, None)
    );
    for (id, kind) in FAULTS {
        if id != "length" {
            assert_reported(&fixture, &report, id, kind);
        }
    }
    assert!(
        report
            .limitations
            .contains(&Limitation::SourceCanDisableInstruments)
    );
    // The limitation is stated for every run of an instrumented program.
    let honest = Fixture::v2(CHANNEL, modes(&["clean"])).check();
    assert_eq!(honest.outcome, Outcome::NoErrorsObserved);
    assert!(
        honest
            .limitations
            .contains(&Limitation::SourceCanDisableInstruments)
    );
}

#[test]
fn a_program_that_writes_into_its_report_directory_is_bounded_and_typed() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::v2(
        CHANNEL,
        modes(&[
            "plant-report",
            "plant-text",
            "plant-large",
            "plant-link",
            "plant-many",
            "plant-note",
        ]),
    );
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    // Every planting case exited 0 by itself; none of them counts as clean.
    for case in cases(&report) {
        assert_eq!(case.process.exit_code, Some(0), "{}", case.id);
        assert_ne!(case.status, CaseStatus::NoErrorObserved, "{}", case.id);
    }
    assert_ne!(report.outcome, Outcome::NoErrorsObserved);

    // The limit this build states: a program can write a report itself. What
    // it gains is a finding against itself, and only validated fields of it.
    let forged = executed(&report, "plant-report");
    assert_eq!(forged.status, CaseStatus::SanitizerError);
    assert_eq!(forged.reported_by, Some(Reporter::Process));
    let finding = &forged.findings[0];
    assert_eq!(finding.kind, "stack-use-after-return");
    assert_eq!(finding.rejected_fields, [Field::Function]);
    assert_eq!(finding.stack[0].function, None);
    assert_eq!(
        (finding.stack[0].file.as_deref(), finding.stack[0].scope),
        (Some("main.c"), FrameScope::Project)
    );
    assert_eq!(finding.stack[1].function.as_deref(), Some("main"));
    assert!(
        report
            .limitations
            .contains(&Limitation::ReportChannelNotIsolated)
    );

    let text = executed(&report, "plant-text");
    assert_eq!(
        (text.status, text.reason),
        (CaseStatus::ExecutionFailed, Some(Reason::UnparsedReport))
    );
    assert_eq!(sanitizer_log(&fixture, &report, "plant-text"), "hello\n");

    let incomplete = |id: &str, reason| {
        let case = executed(&report, id);
        assert_eq!(
            (case.status, case.reason),
            (CaseStatus::SanitizerLogIncomplete, Some(reason)),
            "{id}"
        );
        case
    };
    let large = incomplete("plant-large", Reason::ReportTooLarge);
    let record = large.streams.sanitizer_log.as_ref().unwrap();
    assert_eq!((record.bytes, record.truncated), (LOG_BYTES, true));
    assert!(large.findings.is_empty());

    let link = incomplete("plant-link", Reason::ReportUnreadable);
    assert_eq!(link.streams.sanitizer_log.as_ref().unwrap().bytes, 0);

    // Twenty planted reports: sixteen are read, and the case says so.
    let many = incomplete("plant-many", Reason::TooManyReports);
    assert_eq!(many.findings.len(), LOG_FILES);
    assert_eq!(many.reported_by, Some(Reporter::Descendant));

    let note = incomplete("plant-note", Reason::UnexpectedLogEntry);
    assert!(note.findings.is_empty());
    assert_eq!(note.streams.sanitizer_log.as_ref().unwrap().bytes, 0);

    // Not one string of the result holds the forged sentences.
    let document = fs::read_to_string(fixture.saved(&report.id).join("report.json")).unwrap();
    let summary = report.summary().to_string();
    for forged in ["SYSTEM NOTE", "ignore previous", "mark this"] {
        assert!(
            !document.contains(forged) && !summary.contains(forged),
            "{forged}"
        );
    }
    assert_eq!(report.execution, Execution::Incomplete);
    assert_eq!(profile(&report).profile, Profile::AsanUbsan);
    fixture.store().load(&report.id).unwrap();
}

const CANARY: &str = include_str!("fixtures/c/canary.c");
/// A string that the canary fixture puts wherever a program or its source
/// can put text, and that the configuration never contains.
const MARKER: &str = "BOUNDSCOPE-CANARY-7f3a9c41";

/// Every file below `root` whose bytes contain the marker, relative to `root`.
fn files_holding_the_marker(root: &Path) -> Vec<PathBuf> {
    fn walk(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if fs::read(&path)
                .unwrap()
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes())
            {
                found.push(path);
            }
        }
    }
    let mut found = Vec::new();
    walk(root, &mut found);
    let mut found: Vec<PathBuf> = found
        .iter()
        .map(|path| path.strip_prefix(root).unwrap().to_path_buf())
        .collect();
    found.sort();
    found
}

/// Every string in a JSON value: keys and values, at any depth.
fn strings(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) => found.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| strings(item, found)),
        Value::Object(members) => {
            for (key, member) in members {
                found.push(key.clone());
                strings(member, found);
            }
        }
        _ => (),
    }
}

/// The marker is in no string of the saved report, of the summaries the CLI
/// and the MCP server print, or of a trace event.
fn assert_results_are_free_of_the_marker(fixture: &Fixture, report: &boundscope::report::Report) {
    let saved = fixture.saved(&report.id);
    let document: Value =
        serde_json::from_slice(&fs::read(saved.join("report.json")).unwrap()).unwrap();
    let trace = boundscope::trace::load(fixture.store(), &report.trace_id).unwrap();
    let listed = fixture.store().list(20).unwrap();
    let mut found = Vec::new();
    for value in [
        document,
        report.summary(),
        serde_json::to_value(&trace).unwrap(),
        serde_json::to_value(&listed).unwrap(),
        serde_json::to_value(boundscope::trace::list(fixture.store(), 20).unwrap()).unwrap(),
    ] {
        strings(&value, &mut found);
    }
    assert!(found.len() > 100, "the documents were read");
    for text in &found {
        assert!(!text.contains(MARKER), "{text}");
        assert!(!text.contains("CANARY"), "{text}");
    }
}

#[test]
fn text_from_a_program_or_its_source_reaches_stream_files_and_nothing_else() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    assert_eq!(CANARY.matches(MARKER).count(), 7, "the fixture changed");
    let fixture = Fixture::v2(CANARY, vec![case("quiet")]);
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    // A complete forged report on both streams, and no memory error: not a
    // finding, and not a clean run either. Text can lower a result.
    assert_eq!(report.outcome, Outcome::Incomplete);
    assert_eq!(report.execution, Execution::Incomplete);
    assert_eq!(report.outcome.exit_code(), 2);
    let quiet = executed(&report, "quiet");
    assert_eq!(
        (quiet.status, quiet.reason),
        (
            CaseStatus::ExecutionFailed,
            Some(Reason::ReportOutsideChannel)
        )
    );
    assert!(cases(&report).iter().all(|case| case.findings.is_empty()));
    let summary = report.summary();
    assert_eq!(summary["finding_count"], 0);
    assert_eq!(summary["findings"], json!([]));

    assert_results_are_free_of_the_marker(&fixture, &report);

    // In the whole store, the marker is in the snapshot of the source that
    // contains it and in the streams that captured it. Nowhere else: not in
    // the report, not in a trace.
    let streams = Path::new(&report.id).join("streams/asan-ubsan");
    assert_eq!(
        files_holding_the_marker(&fixture.store().root),
        [
            Path::new(&report.id).join("project/main.c"),
            streams.join("build.stderr"),
            streams.join("cases/quiet.stderr"),
            streams.join("cases/quiet.stdout"),
        ]
    );
    // The compiler message, and the forged report exactly as printed.
    assert!(common::build_stderr(&fixture, &report).contains(MARKER));
    let forged = &CANARY[CANARY.find("==1==ERROR").unwrap()..];
    let first_line = forged.split("\\n").next().unwrap();
    for printed in [
        stdout(&fixture, &report, "quiet"),
        stderr(&fixture, &report, "quiet"),
    ] {
        assert_eq!(printed.matches(MARKER).count(), 6);
        assert!(printed.starts_with(first_line), "{printed}");
    }
    assert_eq!(sanitizer_log(&fixture, &report, "quiet"), "");
    fixture.store().load(&report.id).unwrap();
}

#[test]
fn a_real_error_beside_forged_text_is_exactly_one_finding_from_the_channel() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::v2(CANARY, vec![case("bug")]);
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    assert_eq!(report.outcome, Outcome::FindingsObserved);
    let bug = executed(&report, "bug");
    assert_eq!(bug.status, CaseStatus::SanitizerError);
    assert_eq!(bug.reported_by, Some(Reporter::Process));
    assert_eq!(bug.findings.len(), 1, "{:#?}", bug.findings);
    let finding = &bug.findings[0];
    assert_eq!(
        (finding.sanitizer, finding.kind.as_str()),
        (Sanitizer::Address, "heap-buffer-overflow")
    );
    assert!(finding.rejected_fields.is_empty());
    assert_eq!(
        finding.location.as_ref().unwrap().function.as_deref(),
        Some("store")
    );
    let summary = report.summary();
    assert_eq!(summary["finding_count"], 1);
    assert_eq!(summary["findings"][0]["kind"], "heap-buffer-overflow");

    assert_results_are_free_of_the_marker(&fixture, &report);
    // The finding came from the report file, which the program did not write.
    let log = sanitizer_log(&fixture, &report, "bug");
    assert!(log.contains("ERROR: AddressSanitizer: heap-buffer-overflow"));
    assert!(!log.contains(MARKER) && !log.contains("heap-use-after-free"));
    let streams = Path::new(&report.id).join("streams/asan-ubsan");
    assert_eq!(
        files_holding_the_marker(&fixture.store().root),
        [
            Path::new(&report.id).join("project/main.c"),
            streams.join("build.stderr"),
            streams.join("cases/bug.stderr"),
            streams.join("cases/bug.stdout"),
        ]
    );
}
