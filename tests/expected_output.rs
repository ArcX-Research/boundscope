//! A stdout contract only constrains an otherwise quiet observation.
mod common;
use boundscope::{
    checks::cases::Observation,
    digest,
    instrument::Reason,
    model::{CaseStatus, Execution, Outcome},
    report::definition_digest,
};
use common::{Fixture, comparison, executed, require, rewrite_report};
use serde_json::{Value, json};
use std::fs;

const EXPECTED: &[u8] = b"\0\xff\n";
const SOURCE: &str = r#"#include <stdio.h>
int main(void) {
    const unsigned char bytes[] = {0, 255, 10};
    fputs("PRIVATE_OUTPUT_MARKER", stderr);
    return fwrite(bytes, 1, sizeof bytes, stdout) != sizeof bytes;
}
"#;

#[test]
fn exact_bytes_bind_a_retest_and_a_silent_replacement_cannot_pass() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let f = Fixture::v2(
        SOURCE,
        vec![json!({"id":"binary","expect":{"stdout_sha256":digest(EXPECTED)}})],
    );
    let first = f.check();
    assert_eq!(first.outcome, Outcome::NoErrorsObserved);
    assert_eq!(
        executed(&first, "binary").streams.stdout.bytes,
        EXPECTED.len()
    );
    let original = f.saved(&first.id).join("report.json");
    let bytes = fs::read(&original).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("PRIVATE_OUTPUT_MARKER"));

    f.write("main.c", "int main(void) { return 0; }\n");
    let second = f.retest(&first.id).unwrap();
    let saved = f.store().load(&second.id).unwrap();
    assert_eq!(saved.definition_sha256, first.definition_sha256);
    assert_eq!(saved.outcome, Outcome::Incomplete);
    assert_eq!(saved.execution, Execution::Incomplete);
    let case = executed(&saved, "binary");
    assert_eq!(case.status, CaseStatus::ExecutionFailed);
    assert_eq!(case.reason, Some(Reason::StdoutMismatch));
    assert!(case.process.succeeded());
    assert_eq!(case.streams.stdout.sha256, digest(b""));
    assert_eq!(
        saved.summary()["profiles"][0]["cases"][0]["reason"],
        "stdout_mismatch"
    );
    let compared = &comparison(&saved)[0];
    assert_eq!(compared.observation, Observation::IncompleteEvidence);
    assert!(compared.no_longer_observed.is_empty());
    assert!(compared.newly_observed.is_empty());
    assert!(compared.still_observed.is_empty());

    f.edit_target(|t| t["cases"][0]["expect"]["stdout_sha256"] = json!(digest(b"")));
    assert!(
        f.retest(&first.id)
            .unwrap_err()
            .contains("definition or compiler changed")
    );
    f.edit_target(|t| {
        t["cases"][0].as_object_mut().unwrap().remove("expect");
    });
    assert!(
        f.retest(&first.id)
            .unwrap_err()
            .contains("definition or compiler changed")
    );
    assert_eq!(fs::read(original).unwrap(), bytes);
}

#[test]
fn a_matching_or_mismatching_digest_never_overrides_other_evidence() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let wrong = digest(b"not the output");
    let f = Fixture::v2(
        include_str!("fixtures/c/cases.c"),
        vec![
            json!({"id":"nonzero","expect":{"stdout_sha256":digest(b"")}}),
            json!({"id":"outside","args":["safe"],"stdin":"ERROR: AddressSanitizer: x\n","expect":{"stdout_sha256":wrong}}),
            json!({"id":"limit","args":["flood"],"expect":{"stdout_sha256":digest(&[b'x';1024])}}),
            json!({"id":"fault","args":["oob"],"expect":{"stdout_sha256":wrong}}),
        ],
    );
    f.edit_target(|t| t["limits"]["output_bytes"] = json!(1024));
    let report = f.check();
    assert_eq!(report.outcome, Outcome::FindingsObserved);
    assert_eq!(report.execution, Execution::Incomplete);
    assert_eq!(
        executed(&report, "nonzero").reason,
        Some(Reason::NonzeroExit)
    );
    assert_eq!(
        executed(&report, "outside").reason,
        Some(Reason::ReportOutsideChannel)
    );
    assert_eq!(executed(&report, "limit").status, CaseStatus::OutputLimit);
    assert_eq!(
        executed(&report, "fault").status,
        CaseStatus::SanitizerError
    );
    assert!(!executed(&report, "fault").findings.is_empty());
    f.store().load(&report.id).unwrap();

    // Replacing the implementation with a silent exit must not make the
    // previous diagnostic appear resolved in the comparison.
    f.write("main.c", "int main(void) { return 0; }\n");
    let retest = f.retest(&report.id).unwrap();
    assert_eq!(retest.outcome, Outcome::Incomplete);
    let fault = &comparison(&retest)[3];
    assert_eq!(fault.case_id, "fault");
    assert_eq!(fault.earlier, Some(CaseStatus::SanitizerError));
    assert_eq!(fault.current, Some(CaseStatus::ExecutionFailed));
    assert_eq!(fault.observation, Observation::IncompleteEvidence);
    assert!(fault.no_longer_observed.is_empty());
    f.store().load(&retest.id).unwrap();

    // A digest mismatch cannot account for a printed sanitizer header.
    rewrite_report(&f.saved(&report.id), |d| {
        d["evidence"]["profiles"][0]["cases"][1]["reason"] = json!("stdout_mismatch");
    });
    assert!(
        f.store()
            .load(&report.id)
            .unwrap_err()
            .contains("captured output")
    );
}

#[test]
fn the_report_reader_checks_quiet_and_mismatched_cases_against_the_definition() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let f = Fixture::v2(
        "int main(void){return 0;}",
        vec![
            json!({"id":"empty","expect":{"stdout_sha256":digest(b"")}}),
            json!({"id":"missing","expect":{"stdout_sha256":digest(b"required")}}),
            json!({"id":"legacy"}),
        ],
    );
    let report = f.check();
    assert_eq!(
        executed(&report, "empty").status,
        CaseStatus::NoErrorObserved
    );
    assert_eq!(
        executed(&report, "missing").reason,
        Some(Reason::StdoutMismatch)
    );
    assert_eq!(
        executed(&report, "legacy").status,
        CaseStatus::NoErrorObserved
    );
    let saved = f.saved(&report.id);
    let original = fs::read(saved.join("report.json")).unwrap();
    // Keep the saved definition fingerprint consistent with each edit.
    for (index, expect) in [
        (0, Some(json!({"stdout_sha256":digest(b"different")}))),
        (1, Some(json!({"stdout_sha256":digest(b"")}))),
        (1, None),
        (2, Some(Value::Null)),
        (2, Some(json!({"stdout_sha256":"INVALID"}))),
    ] {
        rewrite_report(&saved, |d| {
            let case = &mut d["definition"]["target"]["cases"][index];
            match expect {
                Some(value) => case["expect"] = value,
                None => {
                    case.as_object_mut().unwrap().remove("expect");
                }
            }
            d["definition_sha256"] = json!(definition_digest(&d["definition"]).unwrap());
        });
        assert!(f.store().load(&report.id).is_err());
        fs::write(saved.join("report.json"), &original).unwrap();
    }
    f.store().load(&report.id).unwrap();
}
