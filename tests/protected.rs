//! The harness and a header stay fixed while implementation edits are tested.
mod common;

use boundscope::{
    digest,
    model::Outcome,
    report::{Baseline, definition_digest},
    trace::{self, Event, Phase},
};
use common::{Fixture, case, require, rewrite_report};
use serde_json::json;
use std::fs;

const HARNESS: &str = "#include \"inc/expected.h\"\nint twice(int);\nint main(void) { return twice(3) != EXPECTED; }\n";
const HEADER: &str = "#define EXPECTED 6\n";

#[test]
fn retests_bind_protected_source_and_header_bytes_to_the_definition() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::v2(HARNESS, vec![case("small")]);
    fixture.write("inc/expected.h", HEADER);
    fixture.write("twice.c", "int twice(int n) { return n+n; }\n");
    fixture.edit_target(|target| {
        target["sources"] = json!(["main.c", "twice.c"]);
        target["headers"] = json!(["inc/expected.h"]);
        // In a different order from the source manifest.
        target["protected"] = json!(["inc/expected.h", "main.c"]);
    });

    let first = fixture.check();
    assert_eq!(
        first.outcome,
        Outcome::NoErrorsObserved,
        "{}",
        first.summary()
    );
    assert_eq!(first.summary()["protected_files"], "recorded");
    assert_eq!(
        first.definition.protected_sha256,
        [digest(HEADER.as_bytes()), digest(HARNESS.as_bytes())]
    );
    let original_path = fixture.saved(&first.id).join("report.json");
    let original = fs::read(&original_path).unwrap();

    // Each change independently stops the retest before controls or builds.
    let refused = || {
        let reason = fixture.retest(&first.id).unwrap_err();
        assert!(
            reason.starts_with("registered definition or compiler changed"),
            "{reason}"
        );
        let reports = fixture.store().list(20).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0]["id"], first.id);
        assert!(fixture.leftovers().is_empty());
    };
    fixture.write("main.c", "int main(void) { return 0; }\n");
    refused();
    fixture.write("main.c", HARNESS);
    fixture.write("inc/expected.h", "#define EXPECTED 7\n");
    refused();
    fixture.write("inc/expected.h", HEADER);
    fixture.edit_target(|target| target["protected"] = json!([]));
    refused();
    let failures: Vec<_> = trace::list(fixture.store(), 20)
        .unwrap()
        .into_iter()
        .filter(|t| t["state"] == "failed")
        .collect();
    assert_eq!(failures.len(), 3);
    for entry in failures {
        let trace = trace::load(fixture.store(), entry["trace_id"].as_str().unwrap()).unwrap();
        assert!(matches!(
            trace.events.last().unwrap().detail,
            Event::Failed {
                phase: Phase::Definition,
                cancelled: false,
                ..
            }
        ));
        assert!(!trace.events.iter().any(|e| matches!(
            e.detail,
            Event::PhaseStarted {
                phase: Phase::Controls | Phase::Build | Phase::Case,
                ..
            }
        )));
    }

    fixture.edit_target(|target| target["protected"] = json!(["inc/expected.h", "main.c"]));
    fixture.write("twice.c", "int twice(int n) { return 2*n; }\n");
    let second = fixture.retest(&first.id).unwrap();
    assert_eq!(second.definition_sha256, first.definition_sha256);
    assert_eq!(
        second.outcome,
        Outcome::NoErrorsObserved,
        "{}",
        second.summary()
    );
    assert_eq!(second.summary()["protected_files"], "unchanged");
    assert_eq!(fs::read(&original_path).unwrap(), original);

    // Read saved evidence independently of anything in the live project.
    fixture.write("main.c", "changed since execution");
    let load = || fixture.store().load(&second.id);
    assert_eq!(load().unwrap().summary()["protected_files"], "unchanged");
    let old = fixture.saved(&first.id);
    let moved = fixture.dir.path().join("set-aside");
    fs::rename(&old, &moved).unwrap();
    let alone = load().unwrap();
    assert_eq!(alone.summary()["protected_files"], "unverified");
    assert_eq!(alone.comparison.unwrap().baseline, Some(Baseline::Absent));

    // Missing or reordered digests must fail even with a recomputed
    // definition hash. No baseline or live source is needed for this check.
    let saved = fixture.saved(&second.id);
    let saved_path = saved.join("report.json");
    let retest_bytes = fs::read(&saved_path).unwrap();
    for digests in [
        json!([]),
        json!([digest(HARNESS.as_bytes()), digest(HEADER.as_bytes())]),
    ] {
        rewrite_report(&saved, |document| {
            document["definition"]["protected_sha256"] = digests;
            document["definition_sha256"] =
                json!(definition_digest(&document["definition"]).unwrap());
        });
        let error = load().unwrap_err();
        assert!(error.contains("protected snapshot differs"), "{error}");
    }
    fs::write(&saved_path, retest_bytes).unwrap();

    // A changed protected header and matching new manifest still disagree
    // with the definition. This must hold without a baseline in the store.
    let bytes = b"#define EXPECTED 8\n";
    fs::write(saved.join("project/inc/expected.h"), bytes).unwrap();
    rewrite_report(&saved, |document| {
        let file = document["files"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|f| f["path"] == "project/inc/expected.h")
            .unwrap();
        file["sha256"] = json!(digest(bytes));
    });
    let error = load().unwrap_err();
    assert!(error.contains("protected snapshot differs"), "{error}");

    // Consistently rewriting this whole report cannot establish a
    // compatible comparison against the original baseline.
    rewrite_report(&saved, |document| {
        document["definition"]["protected_sha256"][0] = json!(digest(bytes));
        document["definition_sha256"] = json!(definition_digest(&document["definition"]).unwrap());
    });
    assert_eq!(load().unwrap().summary()["protected_files"], "unverified");
    fs::rename(&moved, &old).unwrap();
    let error = load().unwrap_err();
    assert!(
        error.contains("baseline with another definition"),
        "{error}"
    );
    assert_eq!(fs::read(&original_path).unwrap(), original);
}

#[test]
fn saved_sources_obey_live_limits_even_with_matching_manifest_and_definition() {
    use boundscope::config::{FILE_BYTES, TOTAL_SOURCE_BYTES};

    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let source = "int main(void) { return 0; }\n";
    let f = Fixture::v2(source, vec![case("small")]);
    let headers: Vec<_> = (0..TOTAL_SOURCE_BYTES / FILE_BYTES)
        .map(|i| format!("header{i}.h"))
        .collect();
    for header in &headers {
        f.write(header, "");
    }
    f.edit_target(|t| {
        t["headers"] = json!(headers);
        t["protected"] = json!([headers[0]]);
    });
    let report = f.check();
    assert_eq!(report.outcome, Outcome::NoErrorsObserved);
    let saved = f.saved(&report.id);
    // Keep the manifest and the protected digest consistent with the
    // bytes on disk. Only the source-specific bounds should reject them.
    let rewrite = |name: &str, length: usize| {
        let path = format!("project/{name}");
        let bytes = vec![b' '; length];
        let hash = digest(&bytes);
        fs::write(saved.join(&path), bytes).unwrap();
        rewrite_report(&saved, |doc| {
            let file = doc["files"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|file| file["path"] == path)
                .unwrap();
            file["bytes"] = json!(length);
            file["sha256"] = json!(hash);
            if name == headers[0] {
                doc["definition"]["protected_sha256"] = json!([hash]);
                doc["definition_sha256"] = json!(definition_digest(&doc["definition"]).unwrap());
            }
        });
    };
    let refused = || {
        let error = f.store().load(&report.id).unwrap_err();
        assert!(error.contains("snapshot limits"), "{error}");
    };
    rewrite(&headers[0], FILE_BYTES + 1);
    refused();
    let (last, rest) = headers.split_last().unwrap();
    for header in rest {
        rewrite(header, FILE_BYTES);
    }
    // Each file fits. Counting the unprotected source puts the combined
    // snapshot one byte over budget, then exactly on the permitted limit.
    rewrite(last, FILE_BYTES - source.len() + 1);
    refused();
    rewrite(last, FILE_BYTES - source.len());
    f.store().load(&report.id).unwrap();
}
