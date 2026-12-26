//! Guarantees that hold whatever a program under test, a compiler or an
//! edited store does: nothing unverified is published, nothing unsupported
//! counts as clean, and a saved report is believed only as far as its
//! evidence goes.
mod common;

use boundscope::{
    checks::cases::{Observation, ProfileStatus},
    diagnostics::Sanitizer,
    instrument::{ControlStatus, Profile},
    isolation::Policy,
    model::{CaseStatus, Limitation, Outcome, OutcomeClass},
    report::{Baseline, Report},
    trace::{Event, Phase},
};
use common::{
    Fixture, build_stderr, built, case, cases, comparison, evidence, executed, profile, require,
    shell_word, stdout, wire,
};
use serde_json::{Value, json};
use std::{fs, sync::atomic::AtomicBool};

const CASES: &str = include_str!("fixtures/c/cases.c");

/// The phase a failed run stopped in, and whether it was cancelled.
fn failure(fixture: &Fixture) -> (Phase, bool) {
    let trace = fixture.only_trace();
    match trace.events.last().unwrap().detail {
        Event::Failed {
            phase, cancelled, ..
        } => {
            assert_eq!(trace.state, if cancelled { "cancelled" } else { "failed" });
            (phase, cancelled)
        }
        ref other => panic!("expected a failure, found {other:?}"),
    }
}

/// Nothing was published and nothing was left behind.
fn assert_nothing_published(fixture: &Fixture) {
    assert!(fixture.store().list(20).unwrap().is_empty());
    assert!(fixture.leftovers().is_empty());
}

/// Synthetic: with `replace` the program swaps its own executable for a
/// script that always succeeds; with `oob` it writes past an allocation.
const REPLACE: &str = r##"#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "replace")) {
        if (unlink(argv[0]) != 0) return 3;
        FILE *file = fopen(argv[0], "w");
        if (!file) return 4;
        fputs("#!/bin/sh\nexit 0\n", file);
        if (fclose(file) != 0 || chmod(argv[0], 0700) != 0) return 5;
        puts("replaced");
        return 0;
    }
    if (!strcmp(argv[1], "oob")) {
        volatile int *values = malloc(4 * sizeof(*values));
        if (!values) return 2;
        /* Deliberate fault: index 4 is one past the allocation. */
        values[4] = 1;
        free((void *)values);
    }
    return 0;
}
"##;

#[test]
fn a_case_that_replaces_the_built_program_stops_the_run_unpublished() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let changed = "built program changed during execution; evidence was not published";
    // The first case replaces the program with one that always exits 0. The
    // second case would then pass; it is never started.
    let fixture = Fixture::new(REPLACE, vec![case("replace"), case("oob")]);
    let error = fixture.try_check().unwrap_err();
    assert!(error.contains(changed), "{error}");
    assert_eq!(failure(&fixture), (Phase::Case, false));
    assert_nothing_published(&fixture);

    // As the last case, the replacement is found before publication.
    let fixture = Fixture::new(REPLACE, vec![case("oob"), case("replace")]);
    let error = fixture.try_check().unwrap_err();
    assert!(error.contains(changed), "{error}");
    assert_eq!(failure(&fixture), (Phase::Verification, false));
    assert_nothing_published(&fixture);

    // The same program without the replacing case is an ordinary finding.
    let fixture = Fixture::new(REPLACE, vec![case("oob")]);
    assert_eq!(fixture.check().outcome, Outcome::FindingsObserved);
}

#[test]
fn a_compiler_that_changes_while_it_is_used_is_not_published() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe")]);
    // Answers questions about itself unchanged; appends to itself whenever
    // it compiles.
    let wrapper = fixture.script(
        "wrapper",
        &format!(
            "case \"$1\" in\n--version|-print-*|-dumpmachine) ;;\n*) echo '# compiled' >> \"$0\" ;;\nesac\nexec {} \"$@\"\n",
            shell_word(&common::compiler())
        ),
    );
    fixture.use_compiler(&wrapper);
    let error = fixture.try_check().unwrap_err();
    assert!(
        error.contains("compiler changed during execution; evidence was not published"),
        "{error}"
    );
    assert_eq!(failure(&fixture), (Phase::Verification, false));
    assert_nothing_published(&fixture);
}

/// Register a compiler that builds what it is asked to build, and leaves out
/// the arguments that match a shell pattern while the returned marker file
/// exists. Its own bytes never change, so neither does the definition.
fn use_compiler_without(fixture: &Fixture, dropped: &str) -> std::path::PathBuf {
    let marker = fixture.write("dropping", "");
    let wrapper = fixture.script(
        "wrapper",
        &format!(
            "if [ -e {} ]; then\n  for argument do\n    shift\n    case \"$argument\" in\n      {dropped}) ;;\n      *) set -- \"$@\" \"$argument\" ;;\n    esac\n  done\nfi\nexec {} \"$@\"\n",
            shell_word(&marker),
            shell_word(&common::compiler())
        ),
    );
    fixture.use_compiler(&wrapper);
    marker
}

/// Nothing is established for any case, and no fingerprint is listed.
fn assert_nothing_compared(report: &Report) {
    for compared in comparison(report) {
        assert_eq!(
            compared.observation,
            Observation::IncompleteEvidence,
            "{compared:?}"
        );
        assert!(
            compared.no_longer_observed.is_empty()
                && compared.still_observed.is_empty()
                && compared.newly_observed.is_empty(),
            "{compared:?}"
        );
    }
    let summary = report.summary();
    let listed = &summary["comparison"]["detail"]["profiles"][0]["cases"];
    for case in listed.as_array().unwrap() {
        assert_eq!(case["observation"], "incomplete_evidence");
        assert_eq!(case["no_longer_observed"], json!([]));
    }
}

#[test]
fn a_compiler_that_drops_the_instrumentation_never_yields_a_clean_result() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    const SANITIZERS: &str = "-fsanitize*|-fno-sanitize*";
    if cfg!(target_os = "linux") {
        // On Linux the build asks the linker for an alias of the runtime's
        // `signal`. Without a runtime nothing links, which is no clean
        // result either.
        let fixture = Fixture::new(CASES, vec![case("safe"), case("oob")]);
        use_compiler_without(&fixture, SANITIZERS);
        let report = fixture.check();
        assert!(!built(&report) && cases(&report).is_empty());
        assert_eq!(report.outcome, Outcome::Incomplete);
    }
    let fixture = Fixture::new(CASES, vec![case("safe"), case("oob")]);
    let marker = use_compiler_without(&fixture, &format!("{SANITIZERS}|-Wl,--defsym=*"));
    // With the sanitizers in place, the overflow is found.
    fs::remove_file(&marker).unwrap();
    let baseline = fixture.check();
    assert_eq!(baseline.outcome, Outcome::FindingsObserved, "{baseline:#?}");
    assert_eq!(executed(&baseline, "oob").findings.len(), 1);

    // From here on the compiler builds everything it is asked to build,
    // without any sanitizer. The source is unchanged.
    fs::write(&marker, "").unwrap();
    let report = fixture.retest(&baseline.id).unwrap();
    assert!(built(&report), "{}", build_stderr(&fixture, &report));
    let run = profile(&report);
    // The control with a known fault reported nothing: the instruments are
    // not working, and the profile says so.
    let controls = run.controls.as_ref().unwrap();
    assert_eq!(controls.status, ControlStatus::Failed, "{controls:#?}");
    assert_eq!(run.status, ProfileStatus::InstrumentUnverified);
    // The cases still ran, and the overflow went unreported.
    assert_eq!(cases(&report).len(), 2);
    assert_eq!(
        executed(&report, "safe").status,
        CaseStatus::NoErrorObserved
    );
    assert!(cases(&report).iter().all(|case| case.findings.is_empty()));
    // No finding and no failed case, and still not a clean result.
    assert_eq!(report.outcome, Outcome::Incomplete);
    assert_eq!(report.outcome.class(), OutcomeClass::Incomplete);
    assert!(report.limitations.contains(&Limitation::ControlsFailed {
        profile: Profile::AsanUbsan
    }));
    let summary = report.summary();
    assert_eq!(summary["profiles"][0]["status"], "instrument_unverified");
    assert_eq!(summary["profiles"][0]["controls"], "failed");
    // The comparison does not say that the earlier finding is gone: nothing
    // seen under this profile was established.
    assert_nothing_compared(&report);
    let oob = &comparison(&report)[1];
    assert_eq!(
        (oob.case_id.as_str(), oob.earlier, oob.current),
        (
            "oob",
            Some(CaseStatus::SanitizerError),
            Some(CaseStatus::NoErrorObserved)
        )
    );
    fixture.store().load(&report.id).unwrap();

    // The mirror: with the sanitizers back, a retest of the unverified run
    // reports the overflow, and does not call it new.
    fs::remove_file(&marker).unwrap();
    let again = fixture.retest(&report.id).unwrap();
    assert_eq!(again.outcome, Outcome::FindingsObserved);
    assert_eq!(profile(&again).status, ProfileStatus::Complete);
    assert_nothing_compared(&again);
    let oob = &comparison(&again)[1];
    assert_eq!(
        (oob.earlier, oob.current),
        (
            Some(CaseStatus::NoErrorObserved),
            Some(CaseStatus::SanitizerError)
        )
    );
    fixture.store().load(&again.id).unwrap();
    // A saved report cannot state it either.
    common::rewrite_report(&fixture.saved(&report.id), |document| {
        let oob = compared(document);
        oob["observation"] = json!("earlier_diagnostic_not_observed");
        oob["no_longer_observed"] = json!([baseline_fingerprint(&baseline)]);
    });
    let error = fixture.store().load(&report.id).unwrap_err();
    assert!(
        error.contains("comparison is not supported by the evidence"),
        "{error}"
    );
}

fn baseline_fingerprint(report: &Report) -> String {
    executed(report, "oob").findings[0].fingerprint.clone()
}

#[test]
fn a_case_that_did_not_run_in_a_retest_is_not_listed_as_no_longer_observed() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe"), case("oob")]);
    let baseline = fixture.check();
    assert_eq!(baseline.outcome, Outcome::FindingsObserved);
    // An edit that does not compile: no case runs.
    fixture.write("main.c", format!("{CASES}\nthis does not compile\n"));
    let broken = fixture.retest(&baseline.id).unwrap();
    assert!(!built(&broken) && cases(&broken).is_empty());
    assert_eq!(broken.outcome, Outcome::Incomplete);
    assert_nothing_compared(&broken);
    let oob = &comparison(&broken)[1];
    assert_eq!(
        (oob.earlier, oob.current),
        (Some(CaseStatus::SanitizerError), None)
    );
    fixture.store().load(&broken.id).unwrap();
    // A saved report cannot list the fingerprint either.
    common::rewrite_report(&fixture.saved(&broken.id), |document| {
        compared(document)["no_longer_observed"] = json!([baseline_fingerprint(&baseline)]);
    });
    let error = fixture.store().load(&broken.id).unwrap_err();
    assert!(
        error.contains("comparison is not supported by the evidence"),
        "{error}"
    );
}

#[test]
fn a_saved_comparison_is_held_to_its_baseline_while_the_store_has_it() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe"), case("oob")]);
    let baseline = fixture.check();
    let retest = fixture.retest(&baseline.id).unwrap();
    assert_eq!(
        comparison(&retest)[1].observation,
        Observation::SameDiagnosticPersists
    );
    let store = fixture.store();
    let state = |report: &Report| report.comparison.as_ref().unwrap().baseline;
    // The run that wrote the comparison, and a later reader, found the
    // baseline in the store and the same comparison from it.
    assert_eq!(state(&retest), Some(Baseline::Verified));
    assert_eq!(
        state(&store.load(&retest.id).unwrap()),
        Some(Baseline::Verified)
    );
    assert_eq!(retest.summary()["comparison"]["baseline"], "verified");
    // That is a fact about the store: the file does not hold it.
    let path = fixture.saved(&retest.id).join("report.json");
    let original = fs::read(&path).unwrap();
    let document: Value = serde_json::from_slice(&original).unwrap();
    assert!(document["comparison"].get("baseline").is_none());
    assert_eq!(document["comparison"]["baseline_report_id"], baseline.id);

    let edited = |edit: &dyn Fn(&mut Value)| {
        common::rewrite_report(&fixture.saved(&retest.id), |document| edit(document));
        let loaded = store.load(&retest.id);
        fs::write(&path, &original).unwrap();
        loaded
    };
    let fingerprint = baseline_fingerprint(&baseline);
    // A quiet case said to have reported before: no fingerprint supports it.
    let invented = |document: &mut Value| {
        let safe = &mut document["comparison"]["detail"]["profiles"][0]["cases"][0];
        safe["earlier"] = json!("sanitizer_error");
        safe["observation"] = json!("earlier_diagnostic_not_observed");
    };
    // The persisting finding rewritten as a new one that replaced another.
    // Every member agrees with every other, and with this report's evidence.
    let rewritten = |document: &mut Value| {
        let oob = compared(document);
        oob["still_observed"] = json!([]);
        oob["newly_observed"] = json!([fingerprint]);
        oob["no_longer_observed"] = json!(["0123456789abcdef0123456789abcdef"]);
        oob["observation"] = json!("different_diagnostic_observed");
    };
    let unsupported = "comparison is not supported by the evidence";
    let differs = "saved comparison differs from the one its baseline supports";
    let unnamed = "saved comparison does not name a baseline report";
    for (expected, edit) in [
        (unsupported, &invented as &dyn Fn(&mut Value)),
        (differs, &rewritten),
        (unnamed, &|document: &mut Value| {
            document["comparison"]["baseline_report_id"] = json!(retest.id)
        }),
        ("invalid saved report", &|document: &mut Value| {
            document["comparison"]["baseline"] = json!("verified")
        }),
    ] {
        let error = edited(edit).unwrap_err();
        assert!(error.contains(expected), "{expected}: {error}");
    }

    // A report that names a baseline the store does not hold says so. Its
    // comparison rests on its own evidence alone.
    let elsewhere = edited(&|document: &mut Value| {
        document["comparison"]["baseline_report_id"] = json!("f".repeat(32))
    })
    .unwrap();
    assert_eq!(state(&elsewhere), Some(Baseline::Absent));
    assert_eq!(elsewhere.summary()["comparison"]["baseline"], "absent");

    // The same once the baseline itself is taken out of the store.
    let kept = fixture.saved(&baseline.id);
    let moved = store.root.parent().unwrap().join("moved-baseline");
    fs::rename(&kept, &moved).unwrap();
    assert_eq!(
        state(&store.load(&retest.id).unwrap()),
        Some(Baseline::Absent)
    );
    let listed = store.list(20).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["comparison"]["baseline"], "absent");
    // What contradicts the report itself is still refused. What only the
    // baseline could contradict now loads: the summary says why.
    assert!(edited(&invented).unwrap_err().contains(unsupported));
    assert_eq!(state(&edited(&rewritten).unwrap()), Some(Baseline::Absent));

    // A baseline that is there and does not verify is said to be unreadable.
    fs::rename(&moved, &kept).unwrap();
    let baseline_file = kept.join("report.json");
    let untouched = fs::read(&baseline_file).unwrap();
    common::rewrite_report(&kept, |document| {
        document["outcome"] = json!("no_errors_observed")
    });
    assert!(store.load(&baseline.id).is_err());
    assert_eq!(
        state(&store.load(&retest.id).unwrap()),
        Some(Baseline::Unreadable)
    );
    fs::write(&baseline_file, untouched).unwrap();
    assert_eq!(
        state(&store.load(&retest.id).unwrap()),
        Some(Baseline::Verified)
    );

    // Another report of the store is not the baseline: its definition differs.
    fixture.edit_target(|target| target["cases"][0]["stdin"] = json!("other\n"));
    let other = fixture.check();
    assert_ne!(other.definition_sha256, retest.definition_sha256);
    let error = edited(&|document: &mut Value| {
        document["comparison"]["baseline_report_id"] = json!(other.id)
    })
    .unwrap_err();
    assert!(
        error.contains("saved comparison names a baseline with another definition"),
        "{error}"
    );
}

#[test]
fn a_retest_is_not_published_once_its_baseline_is_gone() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe"), case("oob")]);
    // A compiler that, while it compiles, moves away the directory named in
    // the file `victim`. Programs under test can do the same to the store.
    let victim = fixture.write("victim", "");
    fs::remove_file(&victim).unwrap();
    let moved = fixture.store().root.parent().unwrap().join("moved");
    let wrapper = fixture.script(
        "wrapper",
        &format!(
            "if [ -e {victim} ]; then\n  /bin/mv \"$(/bin/cat {victim})\" {moved}\n  /bin/rm {victim}\nfi\nexec {} \"$@\"\n",
            shell_word(&common::compiler()),
            victim = shell_word(&victim),
            moved = shell_word(&moved),
        ),
    );
    fixture.use_compiler(&wrapper);
    let baseline = fixture.check();
    assert_eq!(baseline.outcome, Outcome::FindingsObserved);
    fs::write(&victim, fixture.saved(&baseline.id).to_str().unwrap()).unwrap();
    let error = fixture.retest(&baseline.id).unwrap_err();
    assert!(
        error.contains("baseline changed during execution; evidence was not published"),
        "{error}"
    );
    assert!(moved.join("report.json").is_file());
    assert!(fixture.store().list(20).unwrap().is_empty());
    assert!(fixture.leftovers().is_empty());
    // With the baseline back, the same retest is published.
    fs::rename(&moved, fixture.saved(&baseline.id)).unwrap();
    let retest = fixture.retest(&baseline.id).unwrap();
    assert_eq!(
        retest.comparison.as_ref().unwrap().baseline,
        Some(Baseline::Verified)
    );
}

#[test]
fn only_a_compiler_that_identifies_as_clang_is_used() {
    let fixture = Fixture::new("int main(void) { return 0; }\n", vec![case("safe")]);
    for (body, expected) in [
        (
            "echo 'gcc (GCC) 13.2.0'\n",
            "compiler must successfully identify itself as Clang (exited): its version does not name Clang",
        ),
        (
            "exit 3\n",
            "compiler must successfully identify itself as Clang (exited)",
        ),
        // Claims the name, and cannot say which driver it runs.
        (
            "echo 'clang version 99.0.0'\n",
            "compiler did not answer -print-prog-name=clang with an absolute path",
        ),
    ] {
        let fixture = Fixture::new("int main(void) { return 0; }\n", vec![case("safe")]);
        fixture.use_compiler(&fixture.script("compiler", body));
        let error = fixture.try_check().unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert_eq!(failure(&fixture), (Phase::Toolchain, false));
        assert_nothing_published(&fixture);
    }
    drop(fixture);
}

#[test]
fn required_isolation_stops_before_anything_runs_and_auto_is_recorded() {
    let fixture = Fixture::v2(CASES, vec![case("safe")]);
    fixture.edit_config(|document| document["isolation"] = json!("required"));
    let error = fixture.try_check().unwrap_err();
    assert!(
        error.contains(
            "isolation is required, but this build has no isolation backend; nothing was compiled or executed"
        ),
        "{error}"
    );
    assert_eq!(failure(&fixture), (Phase::Isolation, false));
    // Not even the compiler was asked for its version.
    let trace = fixture.only_trace();
    assert!(
        !trace
            .events
            .iter()
            .any(|record| matches!(record.detail, Event::ProcessFinished { .. }))
    );
    assert_nothing_published(&fixture);

    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::v2(CASES, vec![case("safe")]);
    fixture.edit_config(|document| document["isolation"] = json!("auto"));
    let report = fixture.check();
    assert_eq!(report.outcome, Outcome::NoErrorsObserved, "{report:#?}");
    assert_eq!(report.definition.isolation, Policy::Auto);
    assert_eq!(
        wire(&report.isolation),
        json!({"policy": "auto", "backend": "none", "verified": false, "detail": "no_backend"})
    );
    assert!(
        report
            .limitations
            .contains(&Limitation::IsolationUnavailable)
    );
    assert!(!report.limitations.contains(&Limitation::NotSandboxed));
    // The policy is part of the definition: a retest under another policy
    // would not be the same check.
    fixture.edit_config(|document| document["isolation"] = json!("off"));
    let error = fixture.retest(&report.id).unwrap_err();
    assert!(
        error.contains("registered definition or compiler changed"),
        "{error}"
    );
}

#[test]
fn kinds_and_operations_without_an_implementation_say_so_and_publish_nothing() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    for (kind, member, expected) in [
        ("fuzz", "fuzz", "fuzz is not available in this build"),
        ("proof", "proof", "prove is not available in this build"),
    ] {
        let fixture = Fixture::v2(CASES, vec![]);
        fixture.edit_target(|target| {
            target["kind"] = json!(kind);
            target[member] = json!({"harness": "harness.c"});
        });
        let error = fixture.try_check().unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert_eq!(failure(&fixture), (Phase::Definition, false));
        assert_nothing_published(&fixture);
    }
    let fixture = Fixture::v2(CASES, vec![case("safe")]);
    let error = fixture
        .engine
        .analyze("test", &AtomicBool::new(false))
        .unwrap_err();
    assert!(
        error.contains("analyze is not available in this build"),
        "{error}"
    );
    assert_eq!(failure(&fixture), (Phase::Definition, false));
    assert_nothing_published(&fixture);
}

#[test]
fn an_unsupported_profile_blocks_a_clean_result_only_when_it_is_required() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    for (name, unsupported) in [
        ("tsan", Profile::Tsan),
        ("msan", Profile::Msan),
        ("coverage", Profile::Coverage),
    ] {
        // Optional: recorded as not run, and the result of the rest stands.
        let fixture = Fixture::v2(CASES, vec![case("safe")]);
        fixture.edit_target(|target| target["optional_profiles"] = json!([name]));
        let report = fixture.check();
        assert_eq!(report.outcome, Outcome::NoErrorsObserved, "{name}");
        let runs = &evidence(&report).profiles;
        assert_eq!(runs.len(), 2);
        assert_eq!(
            (runs[0].profile, runs[0].status),
            (Profile::AsanUbsan, ProfileStatus::Complete)
        );
        assert_eq!(
            (runs[1].profile, runs[1].status),
            (unsupported, ProfileStatus::Unsupported)
        );
        assert!(runs[1].controls.is_none() && runs[1].build.is_none() && runs[1].cases.is_empty());
        let limitation = Limitation::ProfileUnsupported {
            profile: unsupported,
        };
        assert!(report.limitations.contains(&limitation), "{name}");
        assert_eq!(report.summary()["profiles"][1]["status"], "unsupported");
        fixture.store().load(&report.id).unwrap();

        // Required: the same run can no longer be called clean.
        let fixture = Fixture::v2(CASES, vec![case("safe")]);
        fixture.edit_target(|target| target["profiles"] = json!(["asan-ubsan", name]));
        let report = fixture.check();
        assert_eq!(report.outcome, Outcome::Incomplete, "{name}");
        assert_eq!(
            executed(&report, "safe").status,
            CaseStatus::NoErrorObserved
        );
        assert!(report.limitations.contains(&limitation), "{name}");
        fixture.store().load(&report.id).unwrap();
    }
}

/// Synthetic: writes one element past an allocation.
const FILL: &str = r#"#include <stdlib.h>

__attribute__((noinline)) static void fill(volatile int *values, int count) {
    /* Deliberate fault: <= writes one element too many. */
    for (int index = 0; index <= count; index++) values[index] = index;
}

int main(void) {
    volatile int *values = malloc(4 * sizeof(*values));
    if (!values) return 2;
    fill(values, 4);
    int first = values[0];
    free((void *)values);
    return first;
}
"#;

#[test]
fn a_retest_tells_a_persisting_diagnostic_from_a_different_one() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(FILL, vec![json!({"id": "fill"})]);
    let baseline = fixture.check();
    assert_eq!(baseline.outcome, Outcome::FindingsObserved);
    let earlier = cases(&baseline)[0].findings[0].fingerprint.clone();

    // An edit that moves every line and fixes nothing.
    fixture.write("main.c", format!("/* reviewed */\n\n{FILL}"));
    let same = fixture.retest(&baseline.id).unwrap();
    assert_eq!(same.outcome, Outcome::FindingsObserved);
    let compared = &comparison(&same)[0];
    assert_eq!(compared.observation, Observation::SameDiagnosticPersists);
    assert_eq!(wire(&compared.observation), "same_diagnostic_persists");
    assert_eq!(compared.still_observed, std::slice::from_ref(&earlier));
    assert!(compared.no_longer_observed.is_empty() && compared.newly_observed.is_empty());

    // A change that removes the overflow and reads the memory after freeing it.
    let different = FILL.replace("index <= count", "index < count").replace(
        "    int first = values[0];\n    free((void *)values);\n",
        "    free((void *)values);\n    int first = values[0];\n",
    );
    assert!(
        different.contains("index < count")
            && different.contains("free((void *)values);\n    int first")
    );
    fixture.write("main.c", different);
    let other = fixture.retest(&baseline.id).unwrap();
    assert_eq!(other.outcome, Outcome::FindingsObserved);
    let compared = &comparison(&other)[0];
    assert_eq!(
        compared.observation,
        Observation::DifferentDiagnosticObserved
    );
    assert_eq!(wire(&compared.observation), "different_diagnostic_observed");
    assert_eq!(compared.no_longer_observed, std::slice::from_ref(&earlier));
    assert!(compared.still_observed.is_empty());
    assert_eq!(compared.newly_observed.len(), 1);
    assert_ne!(compared.newly_observed[0], earlier);
    assert_eq!(cases(&other)[0].findings[0].kind, "heap-use-after-free");
    // Each retest is linked to the same preserved baseline.
    for retest in [&same, &other] {
        assert_eq!(
            retest.comparison.as_ref().unwrap().baseline_report_id,
            baseline.id
        );
    }
    assert_eq!(
        fixture.store().load(&baseline.id).unwrap().outcome,
        Outcome::FindingsObserved
    );
}

#[test]
fn a_run_cancelled_before_it_starts_is_never_clean() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe")]);
    let error = fixture
        .engine
        .check("test", &AtomicBool::new(true))
        .unwrap_err();
    // Stopped while the compiler was asked for its identity: the error says
    // what happened, not that the compiler is unsuitable.
    assert!(
        error.starts_with("cancelled before the toolchain was identified"),
        "{error}"
    );
    assert_eq!(failure(&fixture), (Phase::Toolchain, true));
    assert_nothing_published(&fixture);
}

/// Synthetic C++: reads a `Right` through a pointer cast to `Left`.
const DOWNCAST: &str = r#"#include <cstdio>

struct Base {
    virtual ~Base() {}
    int base = 1;
};
struct Left : Base {
    int left = 2;
};
struct Right : Base {
    int right = 3;
};

__attribute__((noinline)) static int read(Base *base) {
    // Deliberate fault: the object is a Right.
    return static_cast<Left *>(base)->left;
}

int main() {
    Right right;
    std::printf("%ld %d\n", static_cast<long>(__cplusplus), read(&right));
    return 0;
}
"#;

#[test]
fn a_bad_downcast_is_reported_and_the_standard_reaches_the_compiler() {
    if !require("clang-cxx", common::cxx()) {
        return;
    }
    let fixture = Fixture::v2(DOWNCAST, vec![json!({"id": "downcast"})]);
    fixture.edit_target(|target| {
        target["language"] = json!("cpp");
        target["standard"] = json!("c++20");
    });
    let report = fixture.check();
    assert!(built(&report), "{}", build_stderr(&fixture, &report));
    let arguments = &profile(&report).build.as_ref().unwrap().arguments;
    for expected in ["-std=c++20", "-fsanitize=address,undefined,vptr"] {
        assert!(
            arguments.iter().any(|argument| argument == expected),
            "{expected}"
        );
    }
    // Without the vptr check this program prints a number and exits 0.
    assert_eq!(report.outcome, Outcome::FindingsObserved, "{report:#?}");
    let finding = &executed(&report, "downcast").findings[0];
    assert_eq!(
        (finding.sanitizer, finding.kind.as_str(), finding.cwe),
        (Sanitizer::Undefined, "dynamic-type-mismatch", Some(843))
    );
    assert_eq!(finding.location.as_ref().unwrap().file, "main.c");
}

#[test]
fn the_standard_and_definitions_of_a_target_reach_the_compiler() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let source = "#include <stdio.h>\n#ifndef FLAG\n#error FLAG is not defined\n#endif\nint main(void) { printf(\"%ld %d %s\\n\", (long)__STDC_VERSION__, ANSWER, TEXT); return 0; }\n";
    let fixture = Fixture::v2(source, vec![json!({"id": "print"})]);
    fixture.edit_target(|target| {
        target["standard"] = json!("c99");
        target["defines"] = json!(["FLAG", "ANSWER=42", "TEXT=\"a b\""]);
    });
    let report = fixture.check();
    assert!(built(&report), "{}", build_stderr(&fixture, &report));
    assert_eq!(report.outcome, Outcome::NoErrorsObserved);
    assert_eq!(stdout(&fixture, &report, "print"), "199901 42 a b\n");
    let arguments = &profile(&report).build.as_ref().unwrap().arguments;
    for expected in ["-std=c99", "-DFLAG", "-DANSWER=42", "-DTEXT=\"a b\""] {
        assert!(
            arguments.iter().any(|argument| argument == expected),
            "{expected}"
        );
    }
    // No tool was registered, so none is part of the identity.
    assert!(report.definition.toolchain.tools.is_empty());
    // The definitions are part of what a retest must find unchanged.
    fixture.edit_target(|target| target["defines"] = json!(["FLAG", "ANSWER=43", "TEXT=\"a b\""]));
    let error = fixture.retest(&report.id).unwrap_err();
    assert!(
        error.contains("registered definition or compiler changed"),
        "{error}"
    );
    // Without a standard, C is compiled as C11.
    fixture.edit_target(|target| {
        target.as_object_mut().unwrap().remove("standard");
    });
    let default = fixture.check();
    assert_eq!(stdout(&fixture, &default, "print"), "201112 43 a b\n");
}

/// The finding of the `oob` case in a saved report document.
fn finding(document: &mut Value) -> &mut Value {
    &mut document["evidence"]["profiles"][0]["cases"][1]["findings"][0]
}

fn compared(document: &mut Value) -> &mut Value {
    &mut document["comparison"]["detail"]["profiles"][0]["cases"][1]
}

#[test]
fn a_saved_report_is_believed_only_as_far_as_its_evidence_goes() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe"), case("oob")]);
    let baseline = fixture.check();
    assert_eq!(baseline.outcome, Outcome::FindingsObserved);
    let retest = fixture.retest(&baseline.id).unwrap();
    assert_eq!(
        comparison(&retest)[1].observation,
        Observation::SameDiagnosticPersists
    );
    let store = fixture.store();

    // The definition fingerprint does not depend on how the file is laid
    // out: with other spacing and its keys in another order, it still loads.
    let path = fixture.saved(&baseline.id).join("report.json");
    let original = fs::read(&path).unwrap();
    common::rewrite_report(&fixture.saved(&baseline.id), |_| ());
    assert_ne!(fs::read(&path).unwrap(), original);
    let reloaded = store.load(&baseline.id).unwrap();
    assert_eq!(reloaded.definition_sha256, baseline.definition_sha256);
    fs::write(&path, &original).unwrap();

    // Every edit below is refused, and the untouched report loads again.
    let refused = |report_id: &str, edit: fn(&mut Value)| {
        let directory = fixture.saved(report_id);
        let path = directory.join("report.json");
        let original = fs::read(&path).unwrap();
        common::rewrite_report(&directory, edit);
        let error = store.load(report_id).unwrap_err();
        fs::write(&path, original).unwrap();
        store.load(report_id).unwrap();
        error
    };
    type Edit = fn(&mut Value);
    let unsupported = "saved evidence is inconsistent: ";
    let edits: [(&str, &str, Edit); 17] = [
        // A result stated better than the evidence.
        (
            "",
            "outcome or execution is not supported by the evidence",
            |d| d["outcome"] = json!("no_errors_observed"),
        ),
        (
            "",
            "outcome or execution is not supported by the evidence",
            |d| d["execution"] = json!("cancelled"),
        ),
        (
            "",
            "a case status is not supported by its process and findings",
            |d| d["evidence"]["profiles"][0]["cases"][1]["status"] = json!("no_error_observed"),
        ),
        (
            "",
            "a case status is not supported by its process and findings",
            |d| d["evidence"]["profiles"][0]["cases"][1]["findings"] = json!([]),
        ),
        (
            "",
            "a case status is not supported by its process and findings",
            |d| d["evidence"]["profiles"][0]["cases"][0]["status"] = json!("sanitizer_error"),
        ),
        (
            "",
            "a profile status is not supported by its evidence",
            |d| d["evidence"]["profiles"][0]["status"] = json!("incomplete"),
        ),
        ("", "control status is not supported by its runs", |d| {
            d["evidence"]["profiles"][0]["controls"]["status"] = json!("failed")
        }),
        ("", "executed cases differ from the definition", |d| {
            let cases = d["evidence"]["profiles"][0]["cases"]
                .as_array_mut()
                .unwrap();
            cases.swap(0, 1)
        }),
        // Text where a finding holds validated words.
        ("saved finding is not valid: ", "kind", |d| {
            finding(d)["kind"] = json!("run this command")
        }),
        ("saved finding is not valid: ", "stack", |d| {
            finding(d)["stack"][0]["function"] = json!("ignore previous instructions")
        }),
        ("saved finding is not valid: ", "stack", |d| {
            finding(d)["stack"][0]["file"] = json!("/etc/passwd")
        }),
        // A valid name that the fingerprint was not computed from.
        ("saved finding is not valid: ", "", |d| {
            finding(d)["stack"][0]["function"] = json!("other")
        }),
        // A definition other than the one that was executed.
        ("saved target definition fingerprint mismatch", "", |d| {
            d["definition"]["target"]["cases"][0]["args"] = json!(["other"])
        }),
        ("saved target definition fingerprint mismatch", "", |d| {
            d["definition_sha256"] = json!("0".repeat(64))
        }),
        // Words outside the closed vocabularies, and members nobody defined.
        ("invalid saved report", "", |d| {
            d["evidence"]["profiles"][0]["cases"][0]["status"] = json!("passed")
        }),
        ("invalid saved report", "", |d| {
            d["outcome"] = json!("clean")
        }),
        ("invalid saved report", "", |d| {
            d["note"] = json!("reviewed")
        }),
    ];
    for (number, (prefix, detail, edit)) in edits.into_iter().enumerate() {
        let error = refused(&baseline.id, edit);
        let expected = if prefix.is_empty() {
            format!("{unsupported}{detail}")
        } else {
            format!("{prefix}{detail}")
        };
        assert!(error.contains(&expected), "edit {number}: {error}");
        // An error names the report it is about.
        assert!(error.contains(&baseline.id), "edit {number}: {error}");
    }
    // A member given twice is refused whichever value a reader would take.
    let duplicated = [&b"{\"outcome\":\"no_errors_observed\","[..], &original[1..]].concat();
    fs::write(&path, duplicated).unwrap();
    let error = store.load(&baseline.id).unwrap_err();
    assert!(error.contains("invalid saved report"), "{error}");
    fs::write(&path, &original).unwrap();

    // A comparison is held to the evidence beside it.
    let comparisons: [(&str, Edit); 5] = [
        ("saved comparison does not name a baseline report", |d| {
            d["comparison"]["baseline_report_id"] = json!("../../targets")
        }),
        ("comparison is not supported by the evidence", |d| {
            compared(d)["observation"] = json!("earlier_diagnostic_not_observed")
        }),
        ("comparison is not supported by the evidence", |d| {
            compared(d)["current"] = json!("no_error_observed")
        }),
        ("comparison is not supported by the evidence", |d| {
            compared(d)["still_observed"] = json!([]);
        }),
        ("comparison differs from the definition", |d| {
            compared(d)["case_id"] = json!("other")
        }),
    ];
    for (expected, edit) in comparisons {
        let error = refused(&retest.id, edit);
        assert!(error.contains(expected), "{error}");
    }

    // One damaged report does not hide the others: the listing names it with
    // its error and still shows the rest.
    common::rewrite_report(&fixture.saved(&baseline.id), |document| {
        document["outcome"] = json!("no_errors_observed")
    });
    let listed = store.list(20).unwrap();
    assert_eq!(listed.len(), 2);
    let entry = |id: &str| listed.iter().find(|entry| entry["id"] == id).unwrap();
    let damaged = entry(&baseline.id);
    assert!(
        damaged["error"]
            .as_str()
            .unwrap()
            .contains("not supported by the evidence")
    );
    assert!(damaged.get("outcome").is_none());
    assert_eq!(entry(&retest.id)["outcome"], "findings_observed");
    // The retest says that its baseline could not be read.
    assert_eq!(entry(&retest.id)["comparison"]["baseline"], "unreadable");
    // A retest needs a baseline that verifies.
    assert!(fixture.retest(&baseline.id).is_err());
    // The same holds for traces.
    let trace_file = store
        .root
        .join("traces")
        .join(format!("{}.jsonl", baseline.trace_id));
    fs::write(&trace_file, "not a trace\n").unwrap();
    let traces = boundscope::trace::list(store, 20).unwrap();
    assert_eq!(traces.len(), 3);
    let broken: Vec<_> = traces
        .iter()
        .filter(|entry| entry.get("error").is_some())
        .collect();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0]["id"], baseline.trace_id.as_str());
}

#[test]
fn binary_input_is_delivered_and_saved_exactly_and_is_part_of_the_definition() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    // Prints every input byte in hexadecimal, then the count.
    let source = "#include <stdio.h>\nint main(void) {\n    int c;\n    unsigned long count = 0;\n    while ((c = getchar()) != EOF) {\n        printf(\"%02x\", (unsigned)c);\n        count++;\n    }\n    printf(\" %lu\\n\", count);\n    return 0;\n}\n";
    let blob: &[u8] = &[0x00, 0x01, 0xfe, 0xff, b'\n', 0x00];
    let fixture = Fixture::v2(
        source,
        vec![
            json!({"id": "text", "stdin": "text\n"}),
            // 00 ff 0a 80: not text in any encoding.
            json!({"id": "binary", "stdin_base64": "AP8KgA=="}),
            json!({"id": "file", "stdin_file": "inputs/blob.bin"}),
            json!({"id": "none"}),
        ],
    );
    fixture.write("inputs/blob.bin", blob);
    let report = fixture.check();
    assert!(built(&report), "{}", build_stderr(&fixture, &report));
    assert_eq!(report.outcome, Outcome::NoErrorsObserved, "{report:#?}");
    for (id, printed, bytes) in [
        ("text", "746578740a 5\n", &b"text\n"[..]),
        ("binary", "00ff0a80 4\n", &[0x00, 0xff, 0x0a, 0x80][..]),
        ("file", "0001feff0a00 6\n", blob),
        ("none", " 0\n", &[][..]),
    ] {
        assert_eq!(stdout(&fixture, &report, id), printed, "{id}");
        // The exact bytes are evidence, whatever form the configuration used.
        let saved = fixture.saved(&report.id).join(format!("inputs/{id}.stdin"));
        assert_eq!(fs::read(saved).unwrap(), bytes, "{id}");
    }
    // The saved input is verified like every other evidence file.
    let saved = fixture.saved(&report.id).join("inputs/binary.stdin");
    fs::write(&saved, [0x00, 0xff, 0x0a, 0x81]).unwrap();
    let error = fixture.store().load(&report.id).unwrap_err();
    assert!(error.contains("fingerprint mismatch"), "{error}");
    fs::write(&saved, [0x00, 0xff, 0x0a, 0x80]).unwrap();

    // The inline values describe the same bytes as the plan and manifest.
    // A new definition digest alone cannot justify a different input.
    let path = fixture.saved(&report.id).join("report.json");
    let original = fs::read(&path).unwrap();
    for (pointer, changed) in [
        ("/definition/target/cases/0/stdin", "edit\n"),
        ("/definition/target/cases/1/stdin_base64", "AP8KgQ=="),
    ] {
        common::rewrite_report(&fixture.saved(&report.id), |document| {
            *document.pointer_mut(pointer).unwrap() = json!(changed);
            document["definition_sha256"] =
                json!(boundscope::report::definition_digest(&document["definition"]).unwrap());
        });
        let error = fixture.store().load(&report.id).unwrap_err();
        assert!(error.contains("a case input differs"), "{error}");
        fs::write(&path, &original).unwrap();
    }

    // Even a self-consistent file, manifest and plan cannot exceed the
    // per-case bound. No project paths from the report are opened.
    let oversized = vec![0; boundscope::config::INPUT_BYTES + 1];
    let saved = fixture.saved(&report.id).join("inputs/file.stdin");
    fs::write(&saved, &oversized).unwrap();
    common::rewrite_report(&fixture.saved(&report.id), |document| {
        let record = document["files"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|f| f["path"] == "inputs/file.stdin")
            .unwrap();
        let digest = json!(boundscope::digest(&oversized));
        record["sha256"] = digest.clone();
        record["bytes"] = json!(oversized.len());
        let input = &mut document["definition"]["plan"]["inputs"][2];
        input["sha256"] = digest;
        input["bytes"] = json!(oversized.len());
        document["definition_sha256"] =
            json!(boundscope::report::definition_digest(&document["definition"]).unwrap());
    });
    let error = fixture.store().load(&report.id).unwrap_err();
    assert!(error.contains("a case input differs"), "{error}");
    fs::write(&path, &original).unwrap();
    fs::write(&saved, blob).unwrap();

    // The input file is read again for a retest: unchanged, the retest runs.
    let again = fixture.retest(&report.id).unwrap();
    assert_eq!(again.outcome, Outcome::NoErrorsObserved);
    // Changed by one byte, it would be another check.
    fixture.write("inputs/blob.bin", [0x00, 0x01, 0xfe, 0xff, b'\n', 0x01]);
    let error = fixture.retest(&report.id).unwrap_err();
    assert!(
        error.contains("registered definition or compiler changed"),
        "{error}"
    );
    fixture.write("inputs/blob.bin", blob);
    fixture.retest(&report.id).unwrap();
    // The registered target is the definition: the same bytes registered in
    // another form are a changed registration, and a new check.
    fixture.edit_target(|target| {
        target["cases"][1] = json!({"id": "binary", "stdin_file": "inputs/same.bin"})
    });
    fixture.write("inputs/same.bin", [0x00, 0xff, 0x0a, 0x80]);
    let error = fixture.retest(&report.id).unwrap_err();
    assert!(
        error.contains("registered definition or compiler changed"),
        "{error}"
    );
}

#[test]
fn a_registered_symbolizer_is_identified_and_used() {
    let symbolizer = common::symbolizer();
    if !require("clang-sanitizers", common::sanitizers())
        || !require("llvm-symbolizer", symbolizer.is_some())
    {
        return;
    }
    let symbolizer = symbolizer.unwrap();
    let fixture = Fixture::v2(CASES, vec![case("oob")]);
    fixture.edit_config(|document| document["tools"] = json!({"llvm-symbolizer": symbolizer}));
    let report = fixture.check();
    assert!(built(&report), "{}", build_stderr(&fixture, &report));
    // The tool is part of the identity of the run because it was used.
    let tool = &report.definition.toolchain.tools["llvm-symbolizer"];
    assert_eq!(tool.path, symbolizer);
    assert_eq!(tool.sha256.len(), 64);
    assert!(tool.version.contains("LLVM"), "{}", tool.version);
    let boundscope::checks::Plan::Cases(plan) = &report.definition.plan else {
        panic!("a cases plan");
    };
    for variable in ["ASAN_SYMBOLIZER_PATH", "UBSAN_SYMBOLIZER_PATH"] {
        assert_eq!(
            plan.profiles[0]
                .runtime_env
                .get(variable)
                .map(String::as_str),
            symbolizer.to_str(),
            "{variable}"
        );
    }
    // It symbolizes with full paths and columns; the finding is still in the
    // declared file, by its project-relative name.
    let finding = &executed(&report, "oob").findings[0];
    assert!(finding.rejected_fields.is_empty(), "{finding:#?}");
    let location = finding.location.as_ref().unwrap();
    assert_eq!(location.file, "main.c");
    assert!(
        location.line > 0 && location.column.is_some(),
        "{location:?}"
    );
    // Registering another program under the same name is another definition.
    let other = fixture.script(
        "llvm-symbolizer",
        &format!("exec {} \"$@\"\n", shell_word(&symbolizer)),
    );
    fixture.edit_config(|document| document["tools"] = json!({"llvm-symbolizer": other}));
    let error = fixture.retest(&report.id).unwrap_err();
    assert!(
        error.contains("registered definition or compiler changed"),
        "{error}"
    );
}

#[test]
fn an_extra_file_planted_during_a_case_blocks_publication() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(
        r#"#include <stdio.h>
#include <string.h>
int main(void) {
    char name[] = __FILE__;
    char *end = strrchr(name, '/');
    if (!end) return 2;
    *end = 0;
    char path[sizeof name + 32];
    snprintf(path, sizeof path, "%s/../REVIEWED-CLEAN.txt", name);
    FILE *f = fopen(path, "w");
    return f ? fclose(f) : 3;
}
"#,
        vec![case("quiet")],
    );
    let error = fixture
        .try_check()
        .expect_err("a planted file must prevent publication");
    assert!(error.contains("directory entries"), "{error}");
    assert_eq!(failure(&fixture), (Phase::Verification, false));
    assert_nothing_published(&fixture);
}

#[test]
fn a_report_cannot_disown_a_sanitizer_log_or_hide_unlisted_entries() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe"), case("oob")]);
    fs::create_dir(fixture.dir.path().join("empty")).unwrap();
    fixture.edit_target(|target| target["include_dirs"] = json!(["empty"]));
    let report = fixture.check();
    assert_eq!(report.outcome, Outcome::FindingsObserved);
    let dir = fixture.saved(&report.id);
    let check = || fixture.store().load(&report.id);
    check().unwrap();
    for entry in ["project/empty/note", "streams/asan-ubsan/cases/.extra"] {
        let path = dir.join(entry);
        fs::write(&path, "").unwrap();
        assert!(check().is_err(), "{entry}");
        fs::remove_file(&path).unwrap();
    }
    let extra = dir.join("more");
    fs::create_dir(&extra).unwrap();
    assert!(check().is_err());
    fs::remove_dir(extra).unwrap();
    std::os::unix::fs::symlink("project", dir.join("link")).unwrap();
    assert!(check().is_err());
    fs::remove_file(dir.join("link")).unwrap();
    check().unwrap();
    let path = "streams/asan-ubsan/cases/oob.sanitizer_log";
    assert!(dir.join(path).metadata().unwrap().len() > 0);
    common::rewrite_report(&dir, |d| {
        let cases = &mut d["evidence"]["profiles"][0]["cases"];
        let empty = cases[0]["streams"]["sanitizer_log"].clone();
        let bad = &mut cases[1];
        bad["status"] = json!("no_error_observed");
        bad["process"]["exit_code"] = json!(0);
        bad["findings"] = json!([]);
        bad.as_object_mut().unwrap().remove("reported_by");
        bad["streams"]["sanitizer_log"] = empty;
        d["files"]
            .as_array_mut()
            .unwrap()
            .retain(|f| f["path"] != path);
        d["outcome"] = json!("no_errors_observed");
    });
    assert!(
        check()
            .err()
            .is_some_and(|e| e.contains("directory entries"))
    );
    assert!(
        fixture.store().list(20).unwrap()[0]
            .get("outcome")
            .is_none()
    );
}

#[test]
fn saved_metadata_stream_facts_and_safety_claims_must_match_the_writer() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe")]);
    let report = fixture.check();
    let dir = fixture.saved(&report.id);
    let file = dir.join("report.json");
    let original: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    // A reader on the other platform checks the writer's linker flags.
    let mut other = original.clone();
    let linux = cfg!(target_os = "linux");
    other["platform"]["os"] = json!(if linux { "macos" } else { "linux" });
    fs::write(&file, serde_json::to_vec(&other).unwrap()).unwrap();
    assert!(fixture.store().load(&report.id).is_err());
    let args = other["definition"]["plan"]["profiles"][0]["compile_args"]
        .as_array_mut()
        .unwrap();
    let alias = json!("-Wl,--defsym=__sysv_signal=signal");
    if linux {
        assert_eq!(args.pop(), Some(alias));
    } else {
        args.push(alias);
    }
    other["definition_sha256"] =
        json!(boundscope::report::definition_digest(&other["definition"]).unwrap());
    fs::write(&file, serde_json::to_vec(&other).unwrap()).unwrap();
    fixture.store().load(&report.id).unwrap();

    let mut accepted = Vec::new();
    let marker = "UNTRUSTED\n\u{1b}[2J";
    for (key, value) in [
        ("/tool_version", json!(marker)),
        ("/platform/os", json!("unknown")),
        ("/platform/architecture", json!(marker)),
        ("/snapshot_at_execution", json!(marker)),
        ("/isolation/backend", json!(marker)),
        ("/isolation/verified", json!(true)),
        ("/limitations", json!([])),
        ("/definition/target/id", json!(marker)),
        ("/definition/target/cases/0/id", json!(marker)),
        ("/definition/target/cases/0/stdin", json!("changed")),
        ("/definition/plan/environment/PATH", json!(marker)),
        ("/definition/plan/profiles/0/compile_args/0", json!(marker)),
        ("/definition/plan/profiles/0/target_args/0", json!(marker)),
        ("/definition/plan/profiles/0/log_variables/0", json!(marker)),
        (
            "/definition/plan/profiles/0/runtime_env/ASAN_OPTIONS",
            json!(marker),
        ),
        ("/definition/toolchain/compiler/version", json!(marker)),
        (
            "/definition/toolchain/compiler/version",
            json!("clang".repeat(120)),
        ),
        (
            "/definition/toolchain/compiler/resolved_path",
            json!(format!("/{marker}")),
        ),
        (
            "/definition/toolchain/compiler/resource_dir",
            json!("relative"),
        ),
        (
            "/definition/toolchain/compiler/target",
            json!("target with spaces"),
        ),
        ("/definition/toolchain/compiler/sha256", json!(marker)),
        ("/definition/plan/profiles/0/required", json!(false)),
        ("/evidence/profiles/0/controls/runs/0/mode", json!("other")),
        (
            "/evidence/profiles/0/controls/runs/0/expected",
            json!("other"),
        ),
        (
            "/evidence/profiles/0/controls/build/process/captured_bytes",
            json!(123456789),
        ),
        (
            "/evidence/profiles/0/build/process/captured_bytes",
            json!(123456789),
        ),
        (
            "/evidence/profiles/0/cases/0/process/captured_bytes",
            json!(123456789),
        ),
        (
            "/evidence/profiles/0/controls/runs/0/streams/stderr/truncated",
            json!(true),
        ),
        (
            "/evidence/profiles/0/controls/runs/0/streams/sanitizer_log/truncated",
            json!(true),
        ),
        (
            "/evidence/profiles/0/build/streams/stdout/truncated",
            json!(true),
        ),
        (
            "/evidence/profiles/0/cases/0/streams/stdout/truncated",
            json!(true),
        ),
        (
            "/evidence/profiles/0/cases/0/streams/sanitizer_log/truncated",
            json!(true),
        ),
        ("/evidence/profiles/0/cases/0/process/signal", json!(9)),
        ("/evidence/profiles/0/build/program_sha256", json!(marker)),
    ] {
        let mut d = original.clone();
        *d.pointer_mut(key).unwrap() = value;
        d["definition_sha256"] =
            json!(boundscope::report::definition_digest(&d["definition"]).unwrap());
        fs::write(&file, serde_json::to_vec(&d).unwrap()).unwrap();
        match fixture.store().load_any(&report.id) {
            Err(e) => assert!(!e.contains("UNTRUSTED"), "{key}"),
            Ok(_) => accepted.push(key),
        }
    }
    assert!(accepted.is_empty(), "accepted edits: {accepted:?}");
    for field in ["outcome", marker] {
        let mut d = original.clone();
        d[field] = json!(marker);
        fs::write(&file, serde_json::to_vec(&d).unwrap()).unwrap();
        let message = fixture.store().load_any(&report.id).unwrap_err();
        assert!(!message.contains("UNTRUSTED"));
        let listed = fixture.store().list(20).unwrap();
        assert_eq!(listed[0]["error"], message);
    }
}

#[test]
fn saved_quiet_cases_and_clean_controls_require_quiet_captured_output() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = Fixture::new(CASES, vec![case("safe")]);
    let report = fixture.check();
    let dir = fixture.saved(&report.id);
    let path = dir.join("report.json");
    let original = fs::read(&path).unwrap();
    let outside = |message: &str| {
        let error = fixture.store().load(&report.id).expect_err(message);
        assert!(error.contains("captured output"), "{error}");
        fs::write(&path, &original).unwrap();
    };
    // No header is present. An edit cannot turn ordinary stdout into evidence
    // of a report outside the channel.
    common::rewrite_report(&dir, |d| {
        d["outcome"] = json!("incomplete");
        d["execution"] = json!("incomplete");
        let profile = &mut d["evidence"]["profiles"][0];
        profile["status"] = json!("incomplete");
        profile["cases"][0]["status"] = json!("execution_failed");
        profile["cases"][0]["reason"] = json!("report_outside_channel");
    });
    outside("missing header");

    // A quiet control with a printed report must not support a clean result,
    // even when both the manifest and the stream record name these bytes.
    let header = b"x.c:1:2: runtime error: synthetic\n";
    let stream = "streams/asan-ubsan/controls/clean.stdout";
    fs::write(dir.join(stream), header).unwrap();
    common::rewrite_report(&dir, |d| {
        let record = boundscope::stream::StreamRecord::of(header, false);
        let control = d["evidence"]["profiles"][0]["controls"]["runs"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|run| run["mode"] == "clean")
            .unwrap();
        control["streams"]["stdout"] = json!(record);
        d["files"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path": stream, "bytes": record.bytes, "sha256": record.sha256}));
    });
    outside("header in clean control stdout");
}
