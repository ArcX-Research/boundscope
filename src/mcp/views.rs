//! Wire views are deliberately smaller than the evidence on disk.
use crate::{
    Result,
    engine::Engine,
    instrument::Profile,
    report::{Report, Saved, Store},
    stream::{StreamName, StreamRef, StreamSource},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fmt::Write;

const SUMMARY: usize = 8_000;
pub(super) const DETAIL: usize = 32_000;
pub(super) const LARGE: &str = "response too large";
pub(super) const INVALID: &str = "invalid tool arguments";

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Detail {
    Summary,
    Findings,
    Full,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inspect {
    report_id: String,
    detail: Option<Detail>,
    case: Option<String>,
    finding_id: Option<String>,
    offset: Option<usize>,
    stream: Option<Stream>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Build,
    ControlBuild,
    Control,
    Case,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stream {
    of: Source,
    profile: Option<Profile>,
    mode: Option<String>,
    name: StreamName,
    offset: Option<usize>,
    max_bytes: Option<usize>,
}

fn visible(bytes: &[u8]) -> (String, usize, usize) {
    let mut text = String::new();
    let mut escaped = 0;
    let mut invalid = 0;
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            // Allow only printable ASCII, tab and LF. Escape literal slashes
            // too, so rendering a control cannot mimic a literal escape.
            match ch {
                '\\' => {
                    text.push_str("\\\\");
                    escaped += 1;
                }
                ' '..='~' | '\n' | '\t' => text.push(ch),
                _ => {
                    write!(text, "\\u{{{:04X}}}", ch as u32).unwrap();
                    escaped += 1;
                }
            }
        }
        if !chunk.invalid().is_empty() {
            invalid += 1;
            for byte in chunk.invalid() {
                write!(text, "\\x{byte:02X}").unwrap();
            }
        }
    }
    (text, escaped, invalid)
}

impl Stream {
    fn page(self, store: &Store, id: &str, case: Option<String>) -> Result<Value> {
        let source = match (self.of, case, self.mode) {
            (Source::Build, None, None) => StreamSource::Build,
            (Source::ControlBuild, None, None) => StreamSource::ControlBuild,
            (Source::Case, Some(case), None) => StreamSource::Case(case),
            (Source::Control, None, Some(mode)) => StreamSource::Control(mode),
            _ => return Err(INVALID.into()),
        };
        let reference = StreamRef {
            profile: self.profile.unwrap_or(Profile::AsanUbsan),
            source,
            name: self.name,
        };
        let offset = self.offset.unwrap_or(0);
        let size = self.max_bytes.unwrap_or(4096);
        if !(1..=16_384).contains(&size) {
            return Err(INVALID.into());
        }
        let page = store.read_stream(id, &reference, offset, size)?;
        if offset > page.total_bytes {
            return Err(INVALID.into());
        }
        // Escape expansion can exceed the wire budget. Reduce the returned
        // raw byte count without re-reading the file or advancing past bytes.
        let mut n = page.bytes.len();
        loop {
            let (text, escaped, invalid) = visible(&page.bytes[..n]);
            let end = offset + n;
            let result = json!({"id":id,"untrusted":{
                "origin":self.name, "encoding":"escaped_utf8", "text":text,
                "bytes":n, "offset":offset, "next_offset":(end < page.total_bytes).then_some(end),
                "total_bytes":page.total_bytes, "capture_truncated":page.truncated_capture,
                "escaped_characters":escaped,"invalid_utf8_sequences":invalid
            }});
            if result.to_string().len() < DETAIL {
                return Ok(result);
            }
            n /= 2;
        }
    }
}

fn annotate(summary: &mut Value) {
    summary["outcome_class"] = match summary["outcome"].as_str() {
        Some("findings_observed" | "counterexample_found" | "warnings_reported") => {
            json!("findings")
        }
        Some("no_errors_observed" | "proved_within_bounds" | "no_warnings_reported")
            if summary["execution"] == "complete" =>
        {
            json!("clean")
        }
        _ => json!("incomplete"),
    };
    if let Some(findings) = summary["findings"].as_array_mut() {
        for (index, finding) in findings.iter_mut().enumerate() {
            finding["finding_id"] = json!(format!("F{}", index + 1));
        }
    }
}

// Remove whole entries, never part of a diagnostic or the facts that
// determine the verdict. Keep the first omissions addressable by offset.
fn findings_page(summary: &mut Value, offset: usize, budget: usize) -> Result<()> {
    let mut findings = summary["findings"].take();
    let all = findings.as_array_mut().ok_or(INVALID)?;
    if offset > all.len() {
        return Err(INVALID.into());
    }
    let mut remaining = budget
        .checked_sub(summary.to_string().len() + 256)
        .ok_or(LARGE)?;
    let mut listed = Vec::new();
    for finding in all.iter_mut().skip(offset).take(10) {
        let Some(left) = remaining.checked_sub(finding.to_string().len() + 1) else {
            break;
        };
        remaining = left;
        listed.push(finding.take());
    }
    let end = offset + listed.len();
    summary["findings_omitted"] = json!(all.len() - listed.len());
    if end < all.len() {
        summary["next"] = json!({"tool":"get_report","arguments":{"report_id":summary["id"],"detail":"findings","offset":end}});
    }
    summary["findings"] = Value::Array(listed);
    Ok(())
}

fn case_request(id: &Value, case: &str) -> Value {
    json!({"tool":"get_report","arguments":{"report_id":id,"detail":"full","case":case}})
}

fn compact(mut value: Value, first_case: Option<&str>) -> Result<Value> {
    annotate(&mut value);
    // For a large retest the case lists in the observation and comparison
    // can each exceed a context window. Keep profile/control status visible.
    let findings = value["findings"].take();
    if value.to_string().len() > SUMMARY / 2 {
        if let Some(profiles) = value["profiles"].as_array_mut() {
            for p in profiles {
                p["cases_omitted"] = json!(p["cases"].as_array().map(Vec::len));
                p["cases"] = json!([]);
            }
        }
        if let Some(detail) = value
            .pointer_mut("/comparison/detail/profiles")
            .and_then(Value::as_array_mut)
        {
            for p in detail {
                p["cases_omitted"] = json!(p["cases"].as_array().map(Vec::len));
                p["cases"] = json!([]);
            }
        }
        if let Some(case) = first_case {
            value["case_details"] = case_request(&value["id"], case);
        }
    }
    value["findings"] = findings;
    findings_page(&mut value, 0, SUMMARY)?;
    if value.to_string().len() >= SUMMARY {
        return Err(LARGE.into());
    }
    Ok(value)
}

pub(super) fn summary(report: &Report) -> Result<Value> {
    let cases = &report.definition.target.cases;
    compact(report.summary(), cases.first().map(|case| case.id.as_str()))
}

pub(super) fn page(value: &mut Value, key: &str, offset: usize) -> Result<()> {
    let mut entries = value[key].take();
    let entries = entries.as_array_mut().ok_or(INVALID)?;
    if offset > entries.len() {
        return Err(INVALID.into());
    }
    let mut available = DETAIL
        .checked_sub(value.to_string().len() + 128)
        .ok_or(LARGE)?;
    let mut selected = Vec::new();
    for item in entries.iter_mut().skip(offset) {
        let Some(left) = available.checked_sub(item.to_string().len() + 1) else {
            break;
        };
        available = left;
        selected.push(item.take());
    }
    let end = offset + selected.len();
    if offset == end && end < entries.len() {
        return Err(LARGE.into());
    }
    value["next_offset"] = json!((end < entries.len()).then_some(end));
    value[key] = Value::Array(selected);
    Ok(())
}

pub(super) fn targets(engine: &Engine, offset: usize) -> Result<Value> {
    let catalog = crate::config::Catalog::load(&engine.config)?;
    let targets:Vec<_> = catalog.targets.iter().map(|target| {
        let cases:Vec<_> = target.cases.iter().map(|case| json!({
            "id":case.id,"argument_count":case.args.len(),"expects_stdout":case.expect.is_some(),
            "input":if case.stdin_file.is_some() {"file"} else if case.stdin_base64.is_some() {"base64"} else if !case.stdin.is_empty() {"text"} else {"empty"}
        })).collect();
        json!({"id":target.id,"kind":target.kind,"language":target.language,"standard":target.standard(),
            "profiles":target.profiles,"optional_profiles":target.optional_profiles,
            "cases":cases,"source_count":target.sources.len(),"protected_count":target.protected.len(),
            "limits":target.limits})
    }).collect();
    let mut list = json!({"targets":targets,"isolation":catalog.isolation});
    page(&mut list, "targets", offset)?;
    Ok(list)
}

impl Inspect {
    pub fn read(self, store: &Store) -> Result<Value> {
        let id = self.report_id;
        if self.finding_id.is_some()
            && (self.stream.is_some()
                || self.offset.is_some()
                || !matches!(self.detail, None | Some(Detail::Findings)))
        {
            return Err(INVALID.into());
        }
        if let Some(stream) = self.stream {
            if self.detail.is_some() || self.offset.is_some() {
                return Err(INVALID.into());
            }
            return stream.page(store, &id, self.case);
        }
        let detail = self.detail.unwrap_or(if self.finding_id.is_some() {
            Detail::Findings
        } else {
            Detail::Summary
        });
        if (self.offset.is_some() && !matches!(detail, Detail::Findings))
            || (self.case.is_some() && !matches!(detail, Detail::Full))
        {
            return Err(INVALID.into());
        }
        let report = match store.load_any(&id)? {
            Saved::V1(report) => {
                if !matches!(detail, Detail::Summary) {
                    return Err(INVALID.into());
                }
                let mut summary = report.summary();
                annotate(&mut summary);
                if summary.to_string().len() >= SUMMARY {
                    return Err(LARGE.into());
                }
                return Ok(summary);
            }
            Saved::V2(report) => report,
        };
        match detail {
            Detail::Summary => summary(&report),
            Detail::Findings => {
                let mut value = report.summary();
                annotate(&mut value);
                let mut detail = json!({"id":id, "finding_count":value["finding_count"],
                    "protected_files":value["protected_files"], "protected_count":value["protected_count"],
                    "findings":value["findings"].take()});
                if let Some(filter) = self.finding_id {
                    let all = detail["findings"].as_array_mut().ok_or(INVALID)?;
                    let Some(index) = all
                        .iter()
                        .position(|finding| finding["finding_id"] == filter)
                    else {
                        return Err(INVALID.into());
                    };
                    let omitted = all.len() - 1;
                    let selected = all.swap_remove(index);
                    detail["findings"] = json!([selected]);
                    detail["findings_omitted"] = json!(omitted);
                } else {
                    findings_page(&mut detail, self.offset.unwrap_or(0), DETAIL)?;
                }
                Ok(detail)
            }
            Detail::Full => {
                // Leave configuration, arguments, compiler output and host
                // paths to the local CLI. They do not belong in a tool result.
                let mut value = json!({"id":id,"schema":report.schema,"target":report.definition.target.id,
                    "trace_id":report.trace_id,"outcome":report.outcome,"execution":report.execution,
                    "definition_sha256":report.definition_sha256,"comparison":report.comparison,
                    "protected_files":report.protected_files(),"protected_count":report.definition.target.protected.len(),
                    "files":report.files,
                    "evidence":report.evidence,"limitations":report.limitations});
                annotate(&mut value);
                // The build record contains command-line arguments with
                // host paths. Use the same allowlist for both build kinds.
                if let Some(profiles) = value
                    .pointer_mut("/evidence/profiles")
                    .and_then(Value::as_array_mut)
                {
                    for profile in profiles {
                        for path in ["/build", "/controls/build"] {
                            if let Some(build) =
                                profile.pointer_mut(path).and_then(Value::as_object_mut)
                            {
                                build.retain(|key, _| {
                                    matches!(key.as_str(), "process" | "streams" | "program_sha256")
                                });
                            }
                        }
                    }
                }
                if let Some(case) = self.case {
                    // Follow the saved plan, even if execution stopped early
                    // or the live catalog has since changed.
                    let cases = &report.definition.target.cases;
                    let index = cases.iter().position(|c| c.id == case).ok_or(INVALID)?;
                    if let Some(next) = cases.get(index + 1) {
                        value["next_case"] = case_request(&value["id"], &next.id);
                    }
                    for path in ["/evidence/profiles", "/comparison/detail/profiles"] {
                        if let Some(profiles) =
                            value.pointer_mut(path).and_then(Value::as_array_mut)
                        {
                            for p in profiles {
                                if let Some(cases) = p["cases"].as_array_mut() {
                                    cases.retain(|c| c["id"] == case || c["case_id"] == case);
                                }
                            }
                        }
                    }
                    // In a case view the records already identify its
                    // streams. The store verified the complete manifest.
                    value.as_object_mut().unwrap().remove("files");
                    value["case_filter"] = json!(case);
                }
                Ok(value)
            }
        }
    }
}

pub(super) fn report_entry(mut value: Value) -> Value {
    if value.get("error").is_some() {
        return json!({"id":value["id"],"error":"unreadable_report"});
    }
    annotate(&mut value);
    if let Some(fields) = value.as_object_mut() {
        fields.retain(|key, _| {
            matches!(
                key.as_str(),
                "id" | "target"
                    | "schema"
                    | "outcome"
                    | "execution"
                    | "outcome_class"
                    | "created_unix_ms"
                    | "finding_count"
            )
        });
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_full_history_of_long_target_names_fits_the_response_budget() {
        let entry = report_entry(
            json!({"id":"f".repeat(32),"trace_id":"f".repeat(32),"target":"a".repeat(64),
            "schema":"boundscope.report.v2","outcome":"no_errors_observed","execution":"complete",
            "created_unix_ms":u64::MAX,"finding_count":65536,
            "protected_files":"none_declared","protected_count":0}),
        );
        assert!(json!({"reports":vec![entry;100]}).to_string().len() < DETAIL);
    }

    #[test]
    fn escape_controls_and_malformed_utf8_without_losing_visible_escapes() {
        assert_eq!(
            visible("a\n\t\r\u{200b}\u{202e}\u{2066}\u{feff}\\u{000D}".as_bytes()),
            (
                "a\n\t\\u{000D}\\u{200B}\\u{202E}\\u{2066}\\u{FEFF}\\\\u{000D}".into(),
                6,
                0
            )
        );
        assert_eq!(
            visible(b"\xff\x01\xf0\x90"),
            ("\\xFF\\u{0001}\\xF0\\x90".into(), 1, 2)
        );
    }
    #[test]
    fn summaries_keep_count_and_incomplete_verdict_even_when_details_are_huge() {
        let findings = vec![json!({"location":{"function":"x".repeat(2048)}}); 64];
        let cases = vec![json!({"id":"y".repeat(64)}); 64];
        let mut source = json!({"id":"a".repeat(32),"protected_files":"unverified","protected_count":256,"outcome":"findings_observed","execution":"incomplete","profiles":[{"cases":cases}], "comparison":{"detail":{"profiles":[{"cases":cases}]}},"findings":findings});
        let short = compact(source.clone(), Some("first")).unwrap();
        assert_eq!(short["outcome_class"], "findings");
        assert_eq!(short["execution"], "incomplete");
        assert_eq!(short["protected_files"], "unverified");
        assert_eq!(short["protected_count"], 256);
        assert_eq!(short["profiles"][0]["cases_omitted"], 64);
        assert_eq!(short["case_details"]["arguments"]["case"], "first");
        assert_eq!(
            short["comparison"]["detail"]["profiles"][0]["cases_omitted"],
            64
        );
        assert!(short.to_string().len() < SUMMARY);
        let count = short["findings"].as_array().unwrap().len();
        assert_eq!(short["findings_omitted"], 64 - count);
        assert_eq!(short["next"]["arguments"]["offset"], count);
        source["outcome"] = json!("no_errors_observed");
        assert_eq!(
            compact(source, Some("first")).unwrap()["outcome_class"],
            "incomplete"
        );
    }
}
