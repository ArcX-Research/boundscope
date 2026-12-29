mod common;
use common::*;
use serde_json::json;

#[test]
fn an_unrelated_call_does_not_change_the_reported_call_path() {
    if !require("clang-sanitizers", sanitizers()) {
        return;
    }
    let source = include_str!("fixtures/c/call_path.c");
    let fixture = Fixture::v2(source, vec![json!({"id":"eight","args":["8"]})]);
    let before = fixture.check();
    let marker = "  unsigned char *data =";
    fixture.write("main.c", source.replace(marker, &format!(
        "  printf(\"%d\\n\", digest((const unsigned char *)argv[0], (int)strlen(argv[0]) - 1, mode));\n{marker}"
    )));
    let after = fixture.retest(&before.id).unwrap();
    for report in [&before, &after] {
        let finding = &cases(report)[0].findings[0];
        assert_eq!(
            finding.location.as_ref().unwrap().function.as_deref(),
            Some("digest")
        );
    }
    assert_eq!(
        wire(&comparison(&after)[0].observation),
        "same_diagnostic_persists"
    );
}

#[test]
fn a_shared_fingerprint_does_not_put_cases_under_someone_elses_location() {
    if !require("clang-sanitizers", sanitizers()) {
        return;
    }
    let fixture = Fixture::v2(
        r#"#include <stdlib.h>
#include <stdio.h>
int main(int argc, char **argv) {
    int *values = malloc(sizeof(int) * argc);
    if (argv[1][0] == 'a') {
        printf("%d", values[argc]);
    } else {
        values[argc + 1] = 2;
        puts((char *)values);
    }
    free((void *)values);
    return 0;
}
"#,
        vec![case("alpha"), case("beta"), case("again")],
    );
    let report = fixture.check();
    let first = &cases(&report)[0].findings[0];
    let second = &cases(&report)[1].findings[0];
    assert_eq!(first.fingerprint, second.fingerprint);
    assert_ne!(first.location, second.location, "{first:?} {second:?}");
    let summary = report.summary();
    assert_eq!(summary["finding_count"], 2);
    let listed = summary["findings"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0]["cases"], json!(["alpha", "again"]));
    assert_eq!(listed[0]["location"], wire(&first.location));
    assert_eq!(listed[1]["cases"], json!(["beta"]));
    assert_eq!(listed[1]["location"], wire(&second.location));
}
