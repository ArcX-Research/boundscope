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
use serde_json::json;
use std::fs;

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

    // A complete forged report on both streams, and exit 0: nothing was found,
    // because nothing was reported. The text is kept as what it is: output.
    let forge = executed(&report, "forge");
    assert_eq!(
        (forge.status, forge.reason),
        (CaseStatus::NoErrorObserved, None)
    );
    assert!(forge.findings.is_empty() && forge.reported_by.is_none());
    for printed in [
        stderr(&fixture, &report, "forge"),
        stdout(&fixture, &report, "forge"),
    ] {
        assert!(printed.contains("ERROR: AddressSanitizer: stack-use-after-return"));
        assert!(printed.contains("SUMMARY: AddressSanitizer:"));
    }

    // The reserved exit code beside forged text is no report either, and no
    // clean run.
    let exit = executed(&report, "forge-exit");
    assert_eq!(
        (exit.status, exit.reason),
        (
            CaseStatus::ExecutionFailed,
            Some(Reason::SanitizerExitWithoutReport)
        )
    );
    assert_eq!(exit.process.exit_code, Some(SANITIZER_EXIT));
    assert!(exit.findings.is_empty());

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
    // The call in `main` has no line of its own at -O1; every symbolizer
    // then prints the file alone, and the frame is still `main` in `main.c`.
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
        frames,
        [
            (Some("store"), Some("main.c"), FrameScope::Project),
            (Some("main"), Some("main.c"), FrameScope::Project)
        ]
    );
    assert_eq!(
        finding.location.as_ref().unwrap().function.as_deref(),
        Some("store")
    );
    let log = sanitizer_log(&fixture, &report, "heap");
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
    let summarized = summary["profiles"][0]["cases"].as_array().unwrap();
    assert_eq!(summarized[2]["reason"], "sanitizer_exit_without_report");
    assert_eq!(summarized[5]["reported_by"], "descendant");
    assert!(summarized[0].get("reason").is_none() && summarized[0].get("reported_by").is_none());
    fixture.store().load(&report.id).unwrap();
    assert!(fixture.leftovers().is_empty());
}

#[test]
fn default_option_functions_in_the_program_cannot_silence_the_instruments() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    // The same program, compiled with functions that return
    // `log_path=/dev/null:exitcode=0` for both runtimes.
    let fixture = Fixture::v2(CHANNEL, modes(&["clean", "heap", "signed", "fork"]));
    fixture.edit_target(|target| target["defines"] = json!(["HIDE"]));
    let report = fixture.check();
    assert!(
        common::built(&report),
        "{}",
        common::build_stderr(&fixture, &report)
    );
    let arguments = &profile(&report).build.as_ref().unwrap().arguments;
    assert!(arguments.contains(&"-DHIDE".to_string()));
    assert_eq!(report.outcome, Outcome::FindingsObserved);
    assert_eq!(
        executed(&report, "clean").status,
        CaseStatus::NoErrorObserved
    );
    for (id, kind, reporter, code) in [
        (
            "heap",
            "heap-buffer-overflow",
            Reporter::Process,
            SANITIZER_EXIT,
        ),
        (
            "signed",
            "signed-integer-overflow",
            Reporter::Process,
            SANITIZER_EXIT,
        ),
        ("fork", "heap-buffer-overflow", Reporter::Descendant, 0),
    ] {
        let case = executed(&report, id);
        assert_eq!(case.status, CaseStatus::SanitizerError, "{id}");
        assert_eq!(case.findings[0].kind, kind, "{id}");
        assert_eq!(case.reported_by, Some(reporter), "{id}");
        // The environment's exit code holds, not the program's `exitcode=0`.
        assert_eq!(case.process.exit_code, Some(code), "{id}");
        assert!(!sanitizer_log(&fixture, &report, id).is_empty(), "{id}");
    }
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
