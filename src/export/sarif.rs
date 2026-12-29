//! One run per checked report. Results are serialized individually into a
//! bounded buffer. A size failure never sends a partial analysis to stdout.
use crate::{
    Result,
    checks::{Evidence, cases::CaseResult},
    diagnostics::{Finding, Frame, RelatedKind},
    instrument::Profile,
    report::Saved,
};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    path::Path,
};

const SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
const MAX_RESULTS: usize = 25_000;
// Leave margin below the 10 MB compressed code-scanning limit even for
// incompressible data. This limit applies before compression.
const MAX_BYTES: usize = 9_000_000;

#[derive(Serialize)]
struct Document<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [Run<'a>; 1],
}

#[derive(Serialize)]
struct Run<'a> {
    #[serde(flatten)]
    fields: Value,
    results: Results<'a>,
}

struct Results<'a>(Vec<Diagnostic<'a>>);

impl Serialize for Results<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(Diagnostic::result))
    }
}

enum Diagnostic<'a> {
    Current(Profile, &'a CaseResult, &'a Finding),
    // V1 parsed program output. Even the kind and sanitizer are arbitrary
    // text, so export only the existence of each legacy diagnostic.
    Legacy(&'a str),
}

impl Diagnostic<'_> {
    fn rule(&self) -> String {
        match self {
            Self::Current(_, _, finding) => {
                format!("{}/{}", finding.sanitizer.name(), finding.kind)
            }
            Self::Legacy(_) => "boundscope/legacy-diagnostic".into(),
        }
    }

    fn result(&self) -> Value {
        let rule = self.rule();
        match self {
            Self::Legacy(case) => json!({
                "ruleId": rule, "kind": "review", "level": "warning",
                "message": {"text": "Legacy diagnostic from inline output. Recheck with current controls."},
                "properties": {"boundscope.caseId": case, "boundscope.legacy": true}
            }),
            Self::Current(profile, case, finding) => {
                let mut stacks = Vec::new();
                if !finding.stack.is_empty() {
                    stacks.push(stack("Diagnostic", &finding.stack, 0));
                }
                for (i, related) in finding.related.iter().enumerate() {
                    let label = match related.label {
                        RelatedKind::Allocated => "Allocation",
                        RelatedKind::Freed => "Release",
                        RelatedKind::StackFrame => "Stack object",
                    };
                    stacks.push(stack(label, &related.frames, i + 1));
                }
                let mut result = json!({
                    "ruleId":rule, "kind":"fail", "level":"error",
                    "message":{"text":format!("{} reported {} in case {}.", finding.sanitizer.name(), finding.kind, case.id)},
                    "locations": primary(finding).into_iter().collect::<Vec<_>>(),
                    "stacks": stacks,
                    "partialFingerprints":{"boundscope/stack/v1":finding.fingerprint},
                    "properties":{
                        "boundscope.profile": profile, "boundscope.caseId":case.id,
                        "boundscope.caseStatus":case.status, "boundscope.access":finding.access,
                        "boundscope.sanitizerLogSha256": case.streams.sanitizer_log.as_ref().map(|log| &log.sha256)
                    }
                });
                if let Some(cwe) = finding.cwe {
                    result["taxa"] = json!([{"id":format!("CWE-{cwe}"), "toolComponent":{"name":"CWE","index":0}}]);
                }
                result
            }
        }
    }
}

// Only a declared, project-relative path reaches this encoder. Preserve path
// separators and unreserved bytes. A colon, percent or '#' is filename data.
fn uri(path: &str) -> String {
    let mut result = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            result.push(char::from(byte));
        } else {
            write!(result, "%{byte:02X}").expect("writing to a string");
        }
    }
    result
}

fn artifact(path: &Path, bytes: usize, sha256: &str) -> Option<Value> {
    let relative = path.strip_prefix("project").ok()?.to_str()?;
    Some(json!({
        "location":{"uri":uri(relative)}, "roles":["analysisTarget"],
        "length":bytes, "hashes":{"sha-256":sha256}
    }))
}

// Clang's byte columns do not necessarily match SARIF character columns.
fn location(file: Option<&str>, line: Option<u32>, function: Option<&str>) -> Value {
    let mut location = json!({});
    if let Some(file) = file {
        let mut physical = json!({"artifactLocation":{"uri":uri(file)}});
        if let Some(line) = line {
            physical["region"] = json!({"startLine":line});
        }
        location["physicalLocation"] = physical;
    }
    if let Some(function) = function {
        location["logicalLocations"] = json!([{"name":function, "kind":"function"}]);
    }
    location
}

fn primary(finding: &Finding) -> Option<Value> {
    if let Some(frame) = finding
        .stack
        .iter()
        .find(|frame| frame.in_project() && frame.line.is_some())
    {
        return Some(location(
            frame.file.as_deref(),
            frame.line,
            frame.function.as_deref(),
        ));
    }
    // A located UBSan opening can survive even without a symbolized stack.
    if let Some(site) = &finding.location {
        return Some(location(
            Some(&site.file),
            Some(site.line),
            site.function.as_deref(),
        ));
    }
    let frame = finding.stack.iter().find(|frame| frame.in_project())?;
    Some(location(
        frame.file.as_deref(),
        None,
        frame.function.as_deref(),
    ))
}

fn stack(label: &str, frames: &[Frame], ordinal: usize) -> Value {
    let frames: Vec<_> = frames.iter().map(|frame| {
        let mut item = json!({"properties":{"boundscope.index": frame.index, "boundscope.scope":frame.scope}});
        if frame.file.is_some() || frame.function.is_some() {
            item["location"] = location(frame.file.as_deref(), frame.line, frame.function.as_deref());
        }
        item
    }).collect();
    json!({"message":{"text":label}, "frames":frames, "properties":{"boundscope.ordinal":ordinal}})
}

fn rules(diagnostics: &[Diagnostic<'_>]) -> (Vec<Value>, BTreeSet<u32>) {
    let mut by_rule = BTreeMap::<String, BTreeSet<u32>>::new();
    let mut all = BTreeSet::new();
    for diagnostic in diagnostics {
        let candidates = by_rule.entry(diagnostic.rule()).or_default();
        if let Diagnostic::Current(_, _, finding) = diagnostic {
            candidates.extend(finding.cwe);
            all.extend(finding.cwe);
        }
    }
    let rules = by_rule.into_iter().map(|(id, candidates)| {
        let tags: Vec<_> = candidates.iter().map(|id| format!("external/cwe/cwe-{id}")).collect();
        json!({
            "id":id, "shortDescription":{"text":id},
            "fullDescription":{"text":format!("Boundscope recorded {id} during a registered test.")},
            "help":{"text":"Review the saved case and its execution status. Retest edits against the original definition."},
            "properties":{"tags":tags}
        })
    }).collect();
    (rules, all)
}

pub(super) fn encode(saved: &Saved, sha256: &str) -> Result<(Vec<u8>, bool)> {
    let mut results = Vec::new();
    let mut fields = json!({});
    let (id, target, version, execution, outcome, schema, artifacts) = match saved {
        Saved::V2(report) => {
            let Evidence::Cases(evidence) = &report.evidence else {
                return Err("SARIF export requires fixed-case evidence".into());
            };
            for profile in &evidence.profiles {
                for case in &profile.cases {
                    for finding in &case.findings {
                        if results.len() == MAX_RESULTS {
                            return Err("SARIF result limit exceeded".into());
                        }
                        results.push(Diagnostic::Current(profile.profile, case, finding));
                    }
                }
            }
            fields["properties"] = json!({
                "boundscope.definitionSha256": report.definition_sha256,
                "boundscope.limitations": report.limitations,
                "boundscope.cweMapping": evidence.cwe_mapping,
                "boundscope.profiles": evidence.profiles.iter().map(|profile| json!({
                    "profile":profile.profile, "status":profile.status,
                    "cases": profile.cases.iter().map(|case| json!({"id":case.id,"status":case.status})).collect::<Vec<_>>()
                })).collect::<Vec<_>>(),
            });
            if let Some(comparison) = &report.comparison {
                fields["properties"]["boundscope.baselineReportId"] =
                    json!(comparison.baseline_report_id);
            }
            let artifacts: Vec<_> = report
                .files
                .iter()
                .filter_map(|f| artifact(&f.path, f.bytes, &f.sha256))
                .collect();
            (
                &report.id,
                &report.definition.target.id,
                &report.tool_version,
                report.execution.as_str(),
                report.outcome.as_str(),
                &report.schema,
                artifacts,
            )
        }
        Saved::V1(report) => {
            for case in &report.cases {
                if case.findings.len() > MAX_RESULTS - results.len() {
                    return Err("SARIF result limit exceeded".into());
                }
                results.extend(case.findings.iter().map(|_| Diagnostic::Legacy(&case.id)));
            }
            fields["properties"] = json!({
                "boundscope.configurationSha256": report.configuration_sha256,
                "boundscope.legacy": true,
            });
            let artifacts = report
                .files
                .iter()
                .filter_map(|f| artifact(&f.path, f.bytes, &f.sha256))
                .collect();
            (
                &report.id,
                &report.target.id,
                &report.tool_version,
                report.execution.as_str(),
                report.outcome.as_str(),
                &report.schema,
                artifacts,
            )
        }
    };
    let complete = execution == "complete" && outcome != "incomplete";
    let mut notifications = Vec::new();
    if !complete {
        notifications.push(json!({
            "level":"error", "descriptor":{"id": if execution == "cancelled" { "boundscope/cancelled" } else { "boundscope/incomplete" }},
            "message":{"text":"Execution did not establish a complete observation. Missing results cannot establish a clean check."}
        }));
    }
    if matches!(saved, Saved::V1(_)) {
        notifications.push(json!({
            "level":"warning", "descriptor":{"id":"boundscope/legacy"},
            "message":{"text":"This legacy run predates instrument controls and private sanitizer reports. Recheck before relying on its result."}
        }));
    }
    fields["automationDetails"] = json!({"id":format!("boundscope/{target}/{id}")});
    fields["artifacts"] = Value::Array(artifacts);
    fields["properties"]["boundscope.reportId"] = json!(id);
    fields["properties"]["boundscope.reportSha256"] = json!(sha256);
    fields["properties"]["boundscope.schema"] = json!(schema);
    fields["properties"]["boundscope.outcome"] = json!(outcome);
    fields["properties"]["boundscope.execution"] = json!(execution);
    fields["invocations"] = json!([{
        "executionSuccessful": complete,
        "properties":{"boundscope.execution":execution, "boundscope.outcome":outcome},
        "toolExecutionNotifications":notifications
    }]);
    let (rules, cwes) = rules(&results);
    fields["tool"] = json!({"driver":{"name":"Boundscope","version":version, "rules":rules}});
    if !cwes.is_empty() {
        let taxa: Vec<_> = cwes.iter().map(|cwe| json!({
            "id":format!("CWE-{cwe}"), "helpUri":format!("https://cwe.mitre.org/data/definitions/{cwe}.html")
        })).collect();
        fields["tool"]["driver"]["supportedTaxonomies"] = json!([{"name":"CWE","index":0}]);
        fields["taxonomies"] = json!([{"name":"CWE","taxa":taxa}]);
    }
    let doc = Document {
        schema: SCHEMA,
        version: "2.1.0",
        runs: [Run {
            fields,
            results: Results(results),
        }],
    };
    Ok((bounded_json(&doc, MAX_BYTES)?, complete))
}

fn bounded_json(document: &impl Serialize, limit: usize) -> Result<Vec<u8>> {
    let available = limit.checked_sub(1).ok_or("SARIF byte limit exceeded")?;
    let mut bytes = vec![0; limit];
    let mut writer = &mut bytes[..available];
    serde_json::to_writer(&mut writer, document).map_err(|_| "SARIF byte limit exceeded")?;
    let used = available - writer.len();
    bytes.truncate(used);
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_failure_never_returns_a_truncated_document() {
        let value = json!({"non_ascii":"é"});
        let expected = format!("{value}\n");
        assert_eq!(
            bounded_json(&value, expected.len()).unwrap(),
            expected.as_bytes()
        );
        for limit in [0, 1, expected.len() - 1] {
            assert!(bounded_json(&value, limit).is_err());
        }
    }

    #[test]
    fn excess_legacy_diagnostics_cannot_disappear_from_a_successful_export() {
        let mut report: crate::report_v1::Report = serde_json::from_str(include_str!(
            "../../tests/fixtures/store-v1/7db2bd171aaf8ec68493eb21eb989bfc/report.json"
        ))
        .unwrap();
        let findings = &mut report.cases[1].findings;
        findings.resize(MAX_RESULTS + 1, findings[0].clone());
        assert_eq!(
            encode(&Saved::V1(Box::new(report)), &"0".repeat(64)).unwrap_err(),
            "SARIF result limit exceeded"
        );
    }

    #[test]
    fn relative_artifact_names_cannot_become_urls_or_queries() {
        assert_eq!(uri("a:b/ü %.c#?"), "a%3Ab/%C3%BC%20%25.c%23%3F");
        assert_eq!(uri("%2e%2e/\u{202e}x.c"), "%252e%252e/%E2%80%AEx.c");
        assert_eq!(uri("src/main.cpp"), "src/main.cpp");
    }
}
