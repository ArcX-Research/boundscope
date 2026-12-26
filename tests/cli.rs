//! The opt-in CLI has one compact JSON document for every invocation.
mod common;

use common::{Fixture, case, require, sanitizers};
use serde_json::{Value, json};
use std::{fs, process::Command};

const MARKER: &str = "private-cli-argument";

fn cli(f: &Fixture) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_boundscope"));
    cmd.current_dir(f.dir.path())
        .arg("--store")
        .arg(&f.store().root);
    cmd
}

fn agent(f: &Fixture, args: &[&str], exit: i32) -> Value {
    let output = cli(f).arg("--agent").args(args).output().unwrap();
    assert_eq!(output.status.code(), Some(exit), "{args:?}: {output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(!text.contains(MARKER) && !text.contains(f.dir.path().to_str().unwrap()));
    let value: Value = serde_json::from_str(&text).unwrap();
    if let Some(error) = value.get("error") {
        assert!(exit != 0 && error["message"].is_string() && error["retryable"].is_boolean());
        if let Some(id) = error["trace_id"].as_str() {
            assert!(boundscope::report::valid_report_id(id));
            assert!(
                String::from_utf8(output.stderr)
                    .unwrap()
                    .contains(&format!("boundscope: trace {id}\n"))
            );
        }
    }
    value
}

#[test]
fn usage_configuration_and_evidence_errors_are_distinct() {
    let f = Fixture::v2("", vec![case("safe")]);
    assert!(agent(&f, &["--help"], 0)["help"].is_string());
    assert_eq!(
        agent(&f, &["--version"], 0)["version"],
        env!("CARGO_PKG_VERSION")
    );
    let id = "0".repeat(32);
    for args in [
        vec![],
        vec![MARKER],
        vec!["check"],
        vec!["check", "../invalid"],
        vec!["trace", MARKER],
        vec!["attest", MARKER, "--key", MARKER],
        vec![
            "verify-attestation",
            MARKER,
            "--envelope",
            MARKER,
            "--public-key",
            MARKER,
        ],
        vec!["list-reports", "--limit", "0"],
        vec!["verify", &id, "--expected-sha256", MARKER],
        vec!["stream", &id, "--case", "safe", "--name", "stdout"],
    ] {
        let result = agent(&f, &args, 64);
        assert_eq!(result["error"]["code"], "invalid_arguments");
        assert!(result["error"].get("trace_id").is_none());
    }
    assert!(boundscope::trace::list(f.store(), 1).unwrap().is_empty());
    assert_eq!(
        agent(&f, &["report", &id], 2)["error"]["code"],
        "operation_failed"
    );
    let broken = f.script("compiler", &format!("echo {MARKER} >&2\nexit 19\n"));
    f.use_compiler(&broken);
    let unknown = agent(&f, &["check", MARKER], 64);
    assert_eq!(unknown["error"]["code"], "unknown_target");
    assert_eq!(unknown["error"]["trace_id"], f.only_trace().trace_id);
    let existing = f.write("run.id", MARKER);
    let failed = agent(&f, &["check", "test", "--trace-id-file", "run.id"], 78);
    assert_eq!(failed["error"]["code"], "trace_file_unavailable");
    assert_eq!(fs::read_to_string(existing).unwrap(), MARKER);
    let probe = agent(&f, &["check", "test"], 78);
    assert_eq!(probe["error"]["code"], "compiler_error");
    assert_eq!(probe["error"]["exit_code"], 19);
    f.write("targets.json", MARKER);
    for command in [vec!["doctor"], vec!["list-targets"], vec!["check", "test"]] {
        assert_eq!(
            agent(&f, &command, 78)["error"]["code"],
            "configuration_invalid"
        );
    }
    let result = Command::new(env!("CARGO_BIN_EXE_boundscope"))
        .current_dir(f.dir.path())
        .args(["list-traces", "--store", MARKER, "--agent"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(78));
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["error"]["code"],
        "store_unavailable"
    );
    assert!(!f.dir.path().join(MARKER).exists());
}

#[test]
fn listings_replace_local_diagnostics_with_closed_codes() {
    let f = Fixture::v2("", vec![case("safe")]);
    let id = "b".repeat(32);
    f.write(&format!("reports/{id}/report.json"), MARKER);
    f.write(&format!("reports/traces/{id}.jsonl"), MARKER);
    for name in ["report", "trace"] {
        let list = agent(&f, &[&format!("list-{name}s")], 0);
        assert_eq!(
            list[format!("{name}s")][0],
            json!({"id":id,"error":format!("unreadable_{name}")})
        );
    }
}

#[test]
fn findings_survive_incomplete_execution_and_agent_reads_omit_inputs() {
    if !require("clang-sanitizers", sanitizers()) {
        return;
    }
    let f = Fixture::v2(
        include_str!("fixtures/c/cases.c"),
        vec![case("oob"), case("flood")],
    );
    f.edit_target(|t| t["cases"][0]["stdin"] = json!(MARKER));
    assert_eq!(
        agent(&f, &["list-targets"], 0)["targets"][0]["cases"][0]["input"],
        "text"
    );
    assert_eq!(agent(&f, &["doctor"], 0)["status"], "verified");
    assert_eq!(
        agent(&f, &["analyze", "test"], 2)["error"]["code"],
        "unavailable"
    );
    let finding = agent(&f, &["check", "test", "--trace-id-file", "run.id"], 1);
    assert_eq!(finding["outcome"], "findings_observed");
    assert_eq!(finding["execution"], "incomplete");
    let id = finding["id"].as_str().unwrap();
    assert_eq!(
        fs::read_to_string(f.dir.path().join("run.id")).unwrap(),
        format!("{id}\n")
    );
    assert_eq!(agent(&f, &["report", id], 0), finding);
    assert_eq!(agent(&f, &["trace", id], 0)["state"], "report_saved");
    assert_eq!(agent(&f, &["verify", id], 0)["integrity"], "consistent");
    let key = agent(&f, &["keygen", "--out", "keys"], 0);
    let envelope = agent(&f, &["attest", id, "--key", "keys/private.pem"], 0);
    f.write("proof.json", &envelope.to_string());
    let verified = agent(
        &f,
        &[
            "verify-attestation",
            id,
            "--envelope",
            "proof.json",
            "--public-key",
            "keys/public.pem",
        ],
        0,
    );
    assert_eq!(verified["signature"], "verified");
    assert_eq!(verified["keyid"], key["keyid"]);
    assert_eq!(verified["outcome"], "findings_observed");
    assert_eq!(verified["execution"], "incomplete");
    let export = ["export", id, "--format", "sarif"];
    let sarif = agent(&f, &export, 2);
    assert_eq!(
        sarif["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    let normal = cli(&f).args(export).output().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&normal.stdout).unwrap(),
        sarif
    );
    f.write("main.c", "#error private-cli-argument\n");
    assert_eq!(agent(&f, &["retest", id], 2)["outcome"], "incomplete");
    f.write("main.c", "int main(void) { return 0; }\n");
    let quiet = agent(&f, &["retest", id], 0);
    assert_eq!(quiet["outcome"], "no_errors_observed");
    assert_eq!(quiet["comparison"]["baseline_report_id"], id);
}
