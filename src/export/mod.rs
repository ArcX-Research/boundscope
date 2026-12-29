//! Offline checks and exports share the store reader. No compiler, executable,
//! or source path in the saved definition is consulted.
pub mod attest;
mod sarif;

use crate::{
    Result, digest,
    report::{Baseline, Saved, Store, valid_digest},
};
use serde_json::{Value, json};

/// Standalone evidence must support every v2 comparison it carries. The
/// ordinary report viewer can still display the current run on its own.
fn checked(store: &Store, id: &str) -> Result<(Saved, String)> {
    let (saved, bytes) = store.load_with_bytes(id)?;
    if let Saved::V2(report) = &saved {
        match report.comparison.as_ref().map(|c| c.baseline) {
            None | Some(Some(Baseline::Verified)) => (),
            Some(Some(Baseline::Absent)) => return Err("baseline_absent".into()),
            _ => return Err("baseline_unreadable".into()),
        }
    }
    Ok((saved, digest(&bytes)))
}

/// Check the report, its definition and the files it names. An independent
/// pin can detect a consistent rewrite, including a change only to metadata.
pub fn verify(store: &Store, id: &str, expected_sha256: Option<&str>) -> Result<Value> {
    if expected_sha256.is_some_and(|s| !valid_digest(s)) {
        return Err("expected SHA-256 must be 64 lowercase hexadecimal characters".into());
    }
    let (saved, sha256) = checked(store, id)?;
    let anchor = match expected_sha256 {
        Some(expected) if expected != sha256 => return Err("report_digest_mismatch".into()),
        Some(_) => "digest_matched",
        None => "unanchored",
    };
    let mut result = json!({
        "id": id, "report_sha256": sha256, "integrity": "consistent", "anchor": anchor,
    });
    match saved {
        Saved::V2(report) => {
            result["schema"] = json!(report.schema);
            result["definition_sha256"] = json!(report.definition_sha256);
            result["outcome"] = json!(report.outcome);
            result["execution"] = json!(report.execution);
            result["files_checked"] = json!(report.files.len());
            result["protected_files"] = json!(report.protected_files());
            result["protected_count"] = json!(report.definition.target.protected.len());
            if let Some(comparison) = report.comparison {
                result["baseline_checked"] = json!(comparison.baseline_report_id);
            }
        }
        Saved::V1(report) => {
            result["schema"] = json!(report.schema);
            result["configuration_sha256"] = json!(report.configuration_sha256);
            result["outcome"] = json!(report.outcome);
            result["execution"] = json!(report.execution);
            result["files_checked"] = json!(report.files.len());
            result["legacy"] = json!(true);
        }
    }
    Ok(result)
}

/// An entire SARIF document and whether execution completed.
pub fn sarif(store: &Store, id: &str) -> Result<(Vec<u8>, bool)> {
    let (saved, sha256) = checked(store, id)?;
    sarif::encode(&saved, &sha256)
}
