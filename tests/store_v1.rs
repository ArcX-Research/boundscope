//! A store written by Boundscope 0.1.0 stays readable: its reports verify,
//! its traces load, it lists beside new reports, tampering is still
//! detected, and a retest of its reports is refused with a clear reason.
mod common;

use boundscope::{
    engine::Engine,
    instrument::Profile,
    report::{Saved, Store},
    stream::{StreamName, StreamRef, StreamSource},
    trace,
};
use common::{Fixture, require};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

const CHECK: &str = "7db2bd171aaf8ec68493eb21eb989bfc";
const RETEST: &str = "fb0893507c4b2cb1b1f39bb3c1f380ee";
const FAILED: &str = "b2fa159304dd6c31b1fa576beaab8927";

/// Copy a directory tree as a store requires it: directories 0700, files 0600.
fn copy_private(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    fs::set_permissions(to, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_private(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

/// A private copy of the committed v1 store.
fn golden() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("store");
    copy_private(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/store-v1"),
        &root,
    );
    (dir, root)
}

#[test]
fn v1_reports_verify_and_their_summaries_render() {
    let (_dir, root) = golden();
    let store = Store::open(&root).unwrap();
    let Saved::V1(check) = store.load_any(CHECK).unwrap() else {
        panic!("the check is a v1 report");
    };
    assert_eq!(check.schema, "boundscope.report.v1");
    assert_eq!(check.outcome, "findings_observed");
    assert_eq!(check.cases[1].findings[0].kind, "heap-buffer-overflow");
    let summary = store.load_any(CHECK).unwrap().summary();
    assert_eq!(summary["schema"], "boundscope.report.v1");
    assert_eq!(summary["id"], CHECK);
    assert_eq!(summary["outcome"], "findings_observed");
    assert_eq!(summary["finding_count"], 1);
    assert_eq!(summary["cases"][1]["status"], "sanitizer_error");

    let retest = store.load_any(RETEST).unwrap().summary();
    assert_eq!(retest["outcome"], "no_errors_observed");
    assert_eq!(retest["comparison"]["baseline_report_id"], CHECK);
    assert_eq!(
        retest["comparison"]["cases"][1]["observation"],
        "earlier diagnostic not observed in this retest"
    );
    // The current-format reader says which format it needs instead of guessing.
    let error = store.load(CHECK).unwrap_err();
    assert!(error.contains("boundscope.report.v1"), "{error}");
    // v1 reports keep their output inline; they have no streams to page.
    let stream = StreamRef {
        profile: Profile::AsanUbsan,
        source: StreamSource::Case("boundary".into()),
        name: StreamName::Stderr,
    };
    let error = store.read_stream(CHECK, &stream, 0, 64).unwrap_err();
    assert!(error.contains("boundscope.report.v1"), "{error}");
    assert!(check.cases[1].process.stderr.contains("AddressSanitizer"));
}

#[test]
fn v1_traces_load_with_their_final_states() {
    let (_dir, root) = golden();
    let store = Store::open(&root).unwrap();
    for (id, state, report) in [
        (CHECK, "report_saved", Some(CHECK)),
        (RETEST, "report_saved", Some(RETEST)),
        (FAILED, "failed", None),
    ] {
        let view = trace::load(&store, id).unwrap();
        assert_eq!(view.schema, "boundscope.trace.v1", "{id}");
        assert_eq!(view.state, state, "{id}");
        assert_eq!(view.report_id.as_deref(), report, "{id}");
        assert!(!view.incomplete_tail);
    }
    let failed = trace::load(&store, FAILED).unwrap();
    assert!(matches!(
        failed.events.last().unwrap().detail,
        trace::Event::Failed {
            phase: trace::Phase::Configuration,
            cancelled: false,
            ..
        }
    ));
    let listed = trace::list(&store, 20).unwrap();
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().all(|entry| entry.get("error").is_none()));
}

#[test]
fn v1_tampering_is_still_detected() {
    let (_dir, root) = golden();
    let store = Store::open(&root).unwrap();
    fs::write(root.join(CHECK).join("project/buffer.c"), "int main;\n").unwrap();
    let error = store.load_any(CHECK).unwrap_err();
    assert!(error.contains("fingerprint mismatch"), "{error}");
    assert!(error.contains(CHECK), "{error}");
    // The damaged report is listed as an error; the intact one is still shown.
    let listed = store.list(20).unwrap();
    assert_eq!(listed.len(), 2);
    let damaged = listed.iter().find(|entry| entry["id"] == CHECK).unwrap();
    assert!(damaged["error"].as_str().unwrap().contains("mismatch"));
    let intact = listed.iter().find(|entry| entry["id"] == RETEST).unwrap();
    assert_eq!(intact["outcome"], "no_errors_observed");

    // An edited definition is caught by the v1 fingerprint as well.
    let (_dir, root) = golden();
    let store = Store::open(&root).unwrap();
    common::rewrite_report(&root.join(RETEST), |report| {
        report["target"]["cases"][0]["args"] = json!(["9"]);
    });
    let error = store.load_any(RETEST).unwrap_err();
    assert!(error.contains("definition fingerprint mismatch"), "{error}");
}

#[test]
fn a_v1_baseline_cannot_be_retested_and_says_why() {
    let (dir, root) = golden();
    // The configuration is never read: the baseline is refused first.
    let engine = Engine::new(dir.path().join("absent.json"), root.clone()).unwrap();
    let error = engine.retest(CHECK, &AtomicBool::new(false)).unwrap_err();
    assert!(
        error.contains("baseline uses report schema v1; run a new check"),
        "{error}"
    );
    // The refusal left a trace and no report.
    let store = Store::open(&root).unwrap();
    assert_eq!(store.list(20).unwrap().len(), 2);
    let traces = trace::list(&store, 20).unwrap();
    assert_eq!(traces.len(), 4);
    let refused = traces
        .iter()
        .find(|entry| ![CHECK, RETEST, FAILED].contains(&entry["trace_id"].as_str().unwrap()))
        .unwrap();
    assert_eq!(refused["state"], "failed");
    assert_eq!(refused["last"]["detail"]["phase"], "baseline");
}

#[test]
fn v1_and_v2_reports_list_together() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let (_dir, root) = golden();
    let fixture = Fixture::new(
        "int main(void) { return 0; }\n",
        vec![json!({"id": "quiet"})],
    );
    let engine = Engine::new(fixture.config.clone(), root.clone()).unwrap();
    let report = engine.check("test", &AtomicBool::new(false)).unwrap();
    let store = Store::open(&root).unwrap();
    let listed = store.list(20).unwrap();
    assert_eq!(listed.len(), 3);
    let schema_of = |id: &str| {
        listed
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap_or_else(|| panic!("{id} is listed"))["schema"]
            .clone()
    };
    assert_eq!(schema_of(CHECK), "boundscope.report.v1");
    assert_eq!(schema_of(RETEST), "boundscope.report.v1");
    assert_eq!(schema_of(&report.id), "boundscope.report.v2");
    // The newest report comes first, and both trace formats list together.
    assert_eq!(listed[0]["id"], report.id.as_str());
    assert_eq!(trace::list(&store, 20).unwrap().len(), 4);
    assert!(matches!(store.load_any(&report.id).unwrap(), Saved::V2(_)));
}

#[test]
fn a_legacy_summary_keeps_counts_without_inline_program_text() {
    let (_dir, root) = golden();
    let store = Store::open(&root).unwrap();
    common::rewrite_report(&root.join(CHECK), |report| {
        let marker = json!("UNTRUSTED\n\u{1b}[2J");
        report["cases"][0]["process"]["stdout"] = marker.clone();
        report["cases"][1]["process"]["stderr"] = marker.clone();
        report["cases"][1]["findings"][0]["summary"] = marker.clone();
        report["cases"][1]["findings"][0]["kind"] = marker.clone();
        report["limitations"][0] = marker;
    });
    let summary = store.load_any(CHECK).unwrap().summary();
    assert_eq!(summary["cases"][1]["finding_count"], 1);
    assert!(!summary.to_string().contains("UNTRUSTED"));
}

#[test]
fn legacy_outcomes_and_comparisons_cannot_contradict_the_cases() {
    let (_dir, root) = golden();
    let store = Store::open(&root).unwrap();
    let mut accepted = Vec::new();
    for (id, key, value) in [
        (CHECK, "/outcome", "no_errors_observed"),
        (CHECK, "/execution", "UNTRUSTED"),
        (CHECK, "/cases/1/status", "no_error_observed"),
        (CHECK, "/cases/1/status", "UNTRUSTED"),
        (CHECK, "/cases/1/id", "UNTRUSTED"),
        (CHECK, "/build/termination", "UNTRUSTED"),
        (CHECK, "/cases/0/process/termination", "UNTRUSTED"),
        (RETEST, "/comparison/cases/1/observation", "UNTRUSTED"),
        (RETEST, "/comparison/cases/1/earlier", "UNTRUSTED"),
        (RETEST, "/comparison/cases/1/current", "UNTRUSTED"),
        (RETEST, "/comparison/cases/1/case_id", "UNTRUSTED"),
        (RETEST, "/comparison/baseline_report_id", "UNTRUSTED"),
        (RETEST, "/outcome", "findings_observed"),
        (RETEST, "/execution", "cancelled"),
    ] {
        let path = root.join(id).join("report.json");
        let original = fs::read(&path).unwrap();
        common::rewrite_report(&root.join(id), |report| {
            *report.pointer_mut(key).unwrap() = json!(value);
        });
        match store.load_any(id) {
            Ok(_) => accepted.push(key),
            Err(e) => assert!(!e.contains("UNTRUSTED")),
        }
        fs::write(&path, original).unwrap();
    }
    assert!(accepted.is_empty(), "accepted edits: {accepted:?}");
}
