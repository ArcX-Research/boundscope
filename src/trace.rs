//! Local diagnostic breadcrumbs, deliberately separate from sensitive evidence.
//! SECURITY: events accept typed phases, typed profiles and numeric process
//! facts, never raw errors, paths, inputs, arguments, source, environment
//! values or process logs.
use crate::{
    Result,
    files::Directory,
    instrument::Profile,
    model::OperationKind,
    process::{ProcessResult, Termination},
    report::{Store, private_dir, valid_origin, valid_report_id},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// Written by 0.1. Still read; never written.
const SCHEMA_V1: &str = "boundscope.trace-event.v1";
const SCHEMA: &str = "boundscope.trace-event.v2";
pub const TRACE_BYTES: usize = 512 * 1024;
pub const EVENT_LIMIT: usize = 512;

/// What was asked for. The concrete operation is only known once the
/// configuration or baseline has been read; see [`Event::Resolved`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Check,
    Retest,
    Analyze,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Configuration,
    Baseline,
    /// v1 name of `Toolchain`; kept so v1 traces read back unchanged.
    Compiler,
    Isolation,
    Toolchain,
    Definition,
    Snapshot,
    Controls,
    Build,
    Case,
    Fuzz,
    Replay,
    Minimize,
    Analysis,
    Proof,
    Coverage,
    Verification,
    Publication,
}

impl Phase {
    fn in_v1(self) -> bool {
        matches!(
            self,
            Self::Configuration
                | Self::Baseline
                | Self::Compiler
                | Self::Definition
                | Self::Snapshot
                | Self::Build
                | Self::Case
                | Self::Verification
                | Self::Publication
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFacts {
    pub termination: Termination,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub duration_ms: u64,
    pub captured_bytes: usize,
    pub output_truncated: bool,
}

impl ProcessFacts {
    fn from_process(p: &ProcessResult) -> Self {
        Self {
            termination: p.termination,
            exit_code: p.exit_code,
            signal: p.signal,
            duration_ms: p.duration_ms,
            captured_bytes: p.captured_bytes,
            output_truncated: p.output_truncated,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Started {
        operation: Operation,
        created_unix_ms: u64,
        tool_version: String,
        os: String,
        architecture: String,
    },
    /// The operation the request turned out to be, and whether it compares
    /// against a baseline. Not present in v1 traces.
    Resolved {
        operation: OperationKind,
        retest: bool,
    },
    PhaseStarted {
        phase: Phase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<Profile>,
        case_index: Option<usize>,
    },
    ProcessFinished {
        phase: Phase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<Profile>,
        case_index: Option<usize>,
        process: ProcessFacts,
    },
    ReportSaved {
        report_id: String,
    },
    Failed {
        phase: Phase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<Profile>,
        case_index: Option<usize>,
        cancelled: bool,
    },
}

impl Event {
    /// Whether a v1 writer could have produced this event.
    fn in_v1(&self) -> bool {
        match self {
            Self::Started { operation, .. } => *operation != Operation::Analyze,
            Self::Resolved { .. } => false,
            Self::PhaseStarted { phase, profile, .. }
            | Self::ProcessFinished { phase, profile, .. }
            | Self::Failed { phase, profile, .. } => phase.in_v1() && profile.is_none(),
            Self::ReportSaved { .. } => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: String,
    pub trace_id: String,
    pub sequence: usize,
    pub elapsed_ms: u64,
    pub detail: Event,
}

#[derive(Debug, Serialize)]
pub struct TraceView {
    pub schema: &'static str,
    pub trace_id: String,
    pub state: &'static str,
    pub report_id: Option<String>,
    pub incomplete_tail: bool,
    pub events: Vec<Record>,
}

impl TraceView {
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({"trace_id":self.trace_id,"state":self.state,"report_id":self.report_id,
            "incomplete_tail":self.incomplete_tail,"first":self.events.first(),"last":self.events.last()})
    }
}

pub struct Trace {
    pub id: String,
    file: File,
    started: Instant,
    sequence: usize,
    bytes: usize,
    /// A write or sync failed. The file may end in a partial record, so
    /// nothing is appended after it: readers then see an unfinished trace
    /// with an incomplete tail instead of a corrupt one.
    poisoned: bool,
    phase: Phase,
    profile: Option<Profile>,
    case_index: Option<usize>,
}

impl Trace {
    // Doctor shares the process recorder but publishes no report or trace.
    pub(crate) fn probe(store: &Store) -> Result<Self> {
        Self::new(tempfile::tempfile_in(&store.root).map_err(|e| e.to_string())?)
    }

    fn new(file: File) -> Result<Self> {
        let mut random = [0u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(|e| e.to_string())?;
        let id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self {
            id,
            file,
            started: Instant::now(),
            sequence: 0,
            bytes: 0,
            poisoned: false,
            phase: Phase::Configuration,
            profile: None,
            case_index: None,
        })
    }

    pub fn start(store: &Store, operation: Operation) -> Result<Self> {
        let directory = store.root.join("traces");
        private_dir(&directory)?;
        // O_APPEND: every record lands at the end of the file, whatever else
        // happened to the file offset.
        let temporary = tempfile::Builder::new()
            .append(true)
            .tempfile_in(&directory)
            .map_err(|e| e.to_string())?;
        let mut trace = Self::new(temporary.as_file().try_clone().map_err(|e| e.to_string())?)?;
        let created_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_millis()
            .min(u64::MAX as u128) as u64;
        trace.write(Event::Started {
            operation,
            created_unix_ms,
            tool_version: env!("CARGO_PKG_VERSION").into(),
            os: std::env::consts::OS.into(),
            architecture: std::env::consts::ARCH.into(),
        })?;
        // Readers see a fully written initial record. Never replace another trace.
        temporary
            .persist_noclobber(directory.join(format!("{}.jsonl", trace.id)))
            .map_err(|e| e.to_string())?;
        Ok(trace)
    }

    fn write(&mut self, detail: Event) -> Result<()> {
        let record = Record {
            schema: SCHEMA.into(),
            trace_id: self.id.clone(),
            sequence: self.sequence,
            elapsed_ms: self.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            detail,
        };
        let mut bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        if self.poisoned {
            return Err("execution trace was closed by an earlier write failure".into());
        }
        if self.sequence >= EVENT_LIMIT || self.bytes + bytes.len() > TRACE_BYTES {
            return Err("execution trace exceeds its bounds".into());
        }
        if let Err(error) = self
            .file
            .write_all(&bytes)
            .and_then(|()| self.file.sync_all())
        {
            self.poisoned = true;
            return Err(format!("saving execution trace: {error}"));
        }
        self.bytes += bytes.len();
        self.sequence += 1;
        Ok(())
    }

    pub fn resolved(&mut self, operation: OperationKind, retest: bool) -> Result<()> {
        self.write(Event::Resolved { operation, retest })
    }

    /// The profile later phases and processes belong to; `None` outside one.
    pub fn profile(&mut self, profile: Option<Profile>) {
        self.profile = profile;
    }

    pub fn phase(&mut self, phase: Phase, case_index: Option<usize>) -> Result<()> {
        self.phase = phase;
        self.case_index = case_index;
        self.write(Event::PhaseStarted {
            phase,
            profile: self.profile,
            case_index,
        })
    }

    pub fn process(&mut self, process: &ProcessResult) -> Result<()> {
        self.write(Event::ProcessFinished {
            phase: self.phase,
            profile: self.profile,
            case_index: self.case_index,
            process: ProcessFacts::from_process(process),
        })
    }

    pub fn saved(&mut self, report_id: &str) -> Result<()> {
        if report_id != self.id {
            return Err("trace/report identity mismatch".into());
        }
        self.write(Event::ReportSaved {
            report_id: report_id.into(),
        })
    }

    pub fn failed(&mut self, cancelled: bool) -> Result<()> {
        self.write(Event::Failed {
            phase: self.phase,
            profile: self.profile,
            case_index: self.case_index,
            cancelled,
        })
    }
}

/// Load and check one trace. Errors name the trace.
pub fn load(store: &Store, id: &str) -> Result<TraceView> {
    if !valid_report_id(id) {
        return Err("trace ID must be 32 lowercase hexadecimal characters".into());
    }
    read(store, id).map_err(|error| format!("trace {id}: {error}"))
}

fn read(store: &Store, id: &str) -> Result<TraceView> {
    let root = Directory::open(&store.root)?.directory(Path::new("traces"))?;
    let bytes = root.read(Path::new(&format!("{id}.jsonl")), TRACE_BYTES)?;
    let complete_len = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let mut events: Vec<Record> = Vec::new();
    let mut state = "unfinished";
    let mut report_id = None;
    for line in bytes[..complete_len].split_inclusive(|b| *b == b'\n') {
        if events.len() >= EVENT_LIMIT || state != "unfinished" {
            return Err("trace has too many records or records after completion".into());
        }
        let record: Record = serde_json::from_slice(line).map_err(|_| "invalid trace record")?;
        // One file holds one schema; a v1 file holds only what v1 could write.
        let schema_matches = match events.first() {
            Some(first) => record.schema == first.schema,
            None => record.schema == SCHEMA || record.schema == SCHEMA_V1,
        };
        if !schema_matches
            || (record.schema == SCHEMA_V1 && !record.detail.in_v1())
            || record.trace_id != id
            || record.sequence != events.len()
            || events
                .last()
                .is_some_and(|previous| previous.elapsed_ms > record.elapsed_ms)
        {
            return Err("trace schema, identity, sequence or time mismatch".into());
        }
        if matches!(record.detail, Event::Started { .. }) != events.is_empty() {
            return Err("trace must start with exactly one started event".into());
        }
        match &record.detail {
            Event::Started {
                tool_version,
                os,
                architecture,
                ..
            } if !valid_origin(tool_version, os, architecture) => {
                return Err("invalid trace origin".into());
            }
            Event::ReportSaved { report_id: saved } => {
                if saved != id {
                    return Err("trace/report identity mismatch".into());
                }
                state = "report_saved";
                report_id = Some(saved.clone());
            }
            Event::Failed { cancelled, .. } => {
                state = if *cancelled { "cancelled" } else { "failed" }
            }
            _ => (),
        }
        events.push(record);
    }
    let Some(first) = events.first() else {
        return Err("trace has no complete start record".into());
    };
    if state != "unfinished" && complete_len != bytes.len() {
        return Err("trace has data after completion".into());
    }
    Ok(TraceView {
        schema: if first.schema == SCHEMA_V1 {
            "boundscope.trace.v1"
        } else {
            "boundscope.trace.v2"
        },
        trace_id: id.into(),
        state,
        report_id,
        incomplete_tail: complete_len != bytes.len(),
        events,
    })
}

/// The traces with the newest activity, one entry each: a summary, or
/// `{id, error}` for a trace that cannot be read. One damaged entry never
/// hides the others.
pub fn list(store: &Store, limit: usize) -> Result<Vec<serde_json::Value>> {
    if !(1..=100).contains(&limit) {
        return Err("trace list limit must be 1–100".into());
    }
    let directory = store.root.join("traces");
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    // Validate the directory even for empty results; never follow a substituted link.
    Directory::open(&directory)?;
    let mut candidates = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(id) = name.strip_suffix(".jsonl").filter(|id| valid_report_id(id)) {
            // An entry whose time cannot be read sorts last; loading it below
            // reports what is wrong with it.
            let modified = fs::symlink_metadata(entry.path())
                .and_then(|meta| meta.modified())
                .unwrap_or(UNIX_EPOCH);
            candidates.push((modified, id.to_string()));
            candidates.sort_unstable_by(|a, b| b.cmp(a));
            candidates.truncate(limit);
        }
    }
    Ok(candidates
        .into_iter()
        .map(|(_, id)| match load(store, &id) {
            Ok(trace) => trace.summary(),
            Err(error) => serde_json::json!({"id": id, "error": error}),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn trace_reads_handle_interrupted_tail_and_reject_corruption_links_and_oversize() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        assert!(list(&store, 20).unwrap().is_empty());
        let mut trace = Trace::start(&store, Operation::Check).unwrap();
        trace.phase(Phase::Snapshot, None).unwrap();
        let path = store
            .root
            .join("traces")
            .join(format!("{}.jsonl", trace.id));
        let original = fs::read(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let mut partial = original.clone();
        partial.extend_from_slice(b"{\"schema\":");
        fs::write(&path, partial).unwrap();
        let interrupted = load(&store, &trace.id).unwrap();
        assert_eq!(interrupted.state, "unfinished");
        assert!(interrupted.incomplete_tail);
        assert_eq!(interrupted.events.len(), 2);
        let corrupted = String::from_utf8(original.clone())
            .unwrap()
            .replace("\"sequence\":1", "\"sequence\":9");
        fs::write(&path, corrupted).unwrap();
        assert!(load(&store, &trace.id).is_err());
        fs::write(&path, vec![b'x'; TRACE_BYTES + 1]).unwrap();
        assert!(load(&store, &trace.id).is_err());
        fs::remove_file(&path).unwrap();
        let outside = scratch.path().join("private.jsonl");
        fs::write(&outside, original).unwrap();
        symlink(&outside, &path).unwrap();
        assert!(load(&store, &trace.id).is_err());
        // A damaged entry is reported by ID and does not hide a good one.
        let good = Trace::start(&store, Operation::Check).unwrap();
        let listed = list(&store, 20).unwrap();
        assert_eq!(listed.len(), 2);
        let damaged = listed
            .iter()
            .find(|entry| entry["id"] == trace.id.as_str())
            .unwrap();
        assert!(
            damaged["error"]
                .as_str()
                .unwrap()
                .starts_with(&format!("trace {}: ", trace.id)),
            "{damaged}"
        );
        assert!(damaged.get("trace_id").is_none());
        let intact = listed
            .iter()
            .find(|entry| entry["trace_id"] == good.id.as_str())
            .unwrap();
        assert_eq!(intact["state"], "unfinished");
        assert!(intact.get("error").is_none());
        assert!(load(&store, "../private").is_err());
        assert!(list(&store, 0).is_err());
        assert!(list(&store, 101).is_err());
    }

    #[test]
    fn a_failed_write_closes_the_trace_instead_of_corrupting_it() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        let mut trace = Trace::start(&store, Operation::Check).unwrap();
        trace.phase(Phase::Configuration, None).unwrap();
        let path = store
            .root
            .join("traces")
            .join(format!("{}.jsonl", trace.id));
        let committed = fs::read(&path).unwrap();
        // Inject a write failure: a descriptor that is not open for writing.
        let writable = std::mem::replace(&mut trace.file, File::open(&path).unwrap());
        let error = trace.phase(Phase::Build, None).unwrap_err();
        assert!(error.starts_with("saving execution trace: "), "{error}");
        // The fault is gone, but the trace stays closed: an append after a
        // possibly partial record would make the file unreadable.
        trace.file = writable;
        for attempt in [trace.phase(Phase::Build, None), trace.failed(false)] {
            assert_eq!(
                attempt.unwrap_err(),
                "execution trace was closed by an earlier write failure"
            );
        }
        assert_eq!(fs::read(&path).unwrap(), committed);
        let view = load(&store, &trace.id).unwrap();
        assert_eq!((view.state, view.events.len()), ("unfinished", 2));
        // A partial record left by the failure reads as an incomplete tail.
        let mut partial = committed.clone();
        partial.extend_from_slice(b"{\"schema\":\"boundscope.trace-event.v2\",\"t");
        fs::write(&path, partial).unwrap();
        let view = load(&store, &trace.id).unwrap();
        assert!(view.incomplete_tail && view.state == "unfinished");
    }

    #[test]
    fn records_are_appended_even_if_the_file_offset_moved() {
        use std::io::{Seek, SeekFrom};
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        let mut trace = Trace::start(&store, Operation::Check).unwrap();
        trace.file.seek(SeekFrom::Start(0)).unwrap();
        trace.phase(Phase::Build, None).unwrap();
        let view = load(&store, &trace.id).unwrap();
        assert_eq!(view.events.len(), 2);
    }

    #[test]
    fn trace_writer_stops_at_a_fixed_event_bound() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        let mut trace = Trace::start(&store, Operation::Check).unwrap();
        for _ in 1..EVENT_LIMIT {
            trace.phase(Phase::Build, None).unwrap();
        }
        assert!(trace.phase(Phase::Build, None).is_err());
        let view = load(&store, &trace.id).unwrap();
        assert_eq!(view.events.len(), EVENT_LIMIT);
        let size = fs::metadata(
            store
                .root
                .join("traces")
                .join(format!("{}.jsonl", trace.id)),
        )
        .unwrap()
        .len() as usize;
        assert!(size <= TRACE_BYTES, "{size}");
    }

    #[test]
    fn v2_events_carry_only_typed_facts_and_read_back() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        let mut trace = Trace::start(&store, Operation::Retest).unwrap();
        trace.resolved(OperationKind::Check, true).unwrap();
        trace.profile(Some(Profile::AsanUbsan));
        trace.phase(Phase::Controls, None).unwrap();
        trace.phase(Phase::Case, Some(3)).unwrap();
        trace
            .process(
                &crate::process::Finished::supervisor_error("secret /private/path".into()).result,
            )
            .unwrap();
        trace.profile(None);
        trace.phase(Phase::Verification, None).unwrap();
        trace.failed(true).unwrap();
        let view = load(&store, &trace.id).unwrap();
        assert_eq!(view.schema, "boundscope.trace.v2");
        assert_eq!(view.state, "cancelled");
        let text = serde_json::to_string(&view).unwrap();
        assert!(!text.contains("secret") && !text.contains("/private"));
        let events: Vec<serde_json::Value> = view
            .events
            .iter()
            .map(|record| serde_json::to_value(&record.detail).unwrap())
            .collect();
        assert_eq!(events[0]["operation"], "retest");
        assert_eq!(
            events[1],
            serde_json::json!({"event":"resolved","operation":"check","retest":true})
        );
        assert_eq!(
            events[2],
            serde_json::json!({"event":"phase_started","phase":"controls","profile":"asan-ubsan","case_index":null})
        );
        assert_eq!(events[4]["process"]["termination"], "supervisor_error");
        assert_eq!(events[4]["profile"], "asan-ubsan");
        assert_eq!(events[4]["case_index"], 3);
        // Outside a profile the field is absent, as in v1.
        assert_eq!(
            events[5],
            serde_json::json!({"event":"phase_started","phase":"verification","case_index":null})
        );
        for phase in [
            "isolation",
            "toolchain",
            "controls",
            "fuzz",
            "replay",
            "minimize",
            "analysis",
            "proof",
            "coverage",
        ] {
            assert!(
                serde_json::from_value::<Phase>(phase.into()).is_ok(),
                "{phase}"
            );
        }
        assert!(serde_json::from_value::<Phase>("shell".into()).is_err());
    }

    #[test]
    fn v1_traces_still_load_and_schemas_do_not_mix() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        private_dir(&store.root.join("traces")).unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        let path = store.root.join("traces").join(format!("{id}.jsonl"));
        let line = |schema: &str, sequence: usize, detail: &str| {
            format!(
                "{{\"schema\":\"{schema}\",\"trace_id\":\"{id}\",\"sequence\":{sequence},\"elapsed_ms\":{sequence},\"detail\":{detail}}}\n"
            )
        };
        let started = r#"{"event":"started","operation":"check","created_unix_ms":1,"tool_version":"0.1.0","os":"linux","architecture":"aarch64"}"#;
        let compiler = r#"{"event":"phase_started","phase":"compiler","case_index":null}"#;
        let saved = format!(r#"{{"event":"report_saved","report_id":"{id}"}}"#);
        let v1 = [
            line(SCHEMA_V1, 0, started),
            line(SCHEMA_V1, 1, compiler),
            line(SCHEMA_V1, 2, &saved),
        ]
        .concat();
        fs::write(&path, &v1).unwrap();
        let view = load(&store, id).unwrap();
        assert_eq!(view.schema, "boundscope.trace.v1");
        assert_eq!(view.state, "report_saved");
        // Reading a v1 trace back out reproduces its records exactly.
        let rewritten: String = view
            .events
            .iter()
            .map(|record| serde_json::to_string(record).unwrap() + "\n")
            .collect();
        assert_eq!(rewritten, v1);

        let rejected = |text: String| {
            fs::write(&path, text).unwrap();
            assert!(load(&store, id).is_err());
        };
        for schema in [SCHEMA_V1, SCHEMA] {
            for value in ["0.1.0", "linux", "aarch64"] {
                for invalid in ["", r"UNTRUSTED\n\u001b[2J", &"A".repeat(512)] {
                    let detail = started.replace(value, invalid);
                    rejected(line(schema, 0, &detail));
                    let error = load(&store, id).unwrap_err();
                    assert!(!error.contains("UNTRUSTED"));
                    assert_eq!(list(&store, 20).unwrap()[0]["error"], error);
                }
            }
            for value in ["operation", "check"] {
                let detail = started.replace(value, "UNTRUSTED\\n\\u001b[2J");
                rejected(line(schema, 0, &detail));
                let error = load(&store, id).unwrap_err();
                assert!(!error.contains("UNTRUSTED"));
                assert_eq!(list(&store, 20).unwrap()[0]["error"], error);
            }
        }
        // A later record with another schema, in either direction.
        rejected([line(SCHEMA_V1, 0, started), line(SCHEMA, 1, compiler)].concat());
        rejected([line(SCHEMA, 0, started), line(SCHEMA_V1, 1, compiler)].concat());
        // v2-only content under the v1 schema name.
        for detail in [
            r#"{"event":"resolved","operation":"check","retest":false}"#,
            r#"{"event":"phase_started","phase":"controls","case_index":null}"#,
            r#"{"event":"phase_started","phase":"build","profile":"asan-ubsan","case_index":null}"#,
        ] {
            rejected([line(SCHEMA_V1, 0, started), line(SCHEMA_V1, 1, detail)].concat());
            fs::write(
                &path,
                [line(SCHEMA, 0, started), line(SCHEMA, 1, detail)].concat(),
            )
            .unwrap();
            load(&store, id).unwrap();
        }
        rejected(line(
            SCHEMA_V1,
            0,
            &started.replace("\"check\"", "\"analyze\""),
        ));
        rejected(line("boundscope.trace-event.v3", 0, started));
        // Untyped additions are refused in both schemas.
        rejected([
            line(SCHEMA, 0, started),
            line(SCHEMA, 1, r#"{"event":"phase_started","phase":"build","case_index":null,"path":"/tmp/x"}"#),
        ]
        .concat());
    }
}
