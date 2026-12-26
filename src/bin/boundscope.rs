use boundscope::{
    Result,
    agent::{self, Error},
    config::{Catalog, identifier},
    engine::{self, Engine, Request},
    export,
    instrument::Profile,
    report::{Store, valid_digest, valid_report_id},
    stream::{StreamName, StreamRef, StreamSource},
    trace,
};
use clap::{Args as Arguments, Parser, Subcommand};
use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

#[derive(Parser)]
#[command(
    version,
    about = "Find memory errors in registered C/C++ programs and preserve reproducible evidence"
)]
struct Args {
    #[arg(long, default_value = "targets.json", global = true)]
    config: PathBuf,
    #[arg(long, default_value = "local/reports", global = true)]
    store: PathBuf,
    /// Print JSON results on one line. Raw streams retain their exact bytes.
    #[arg(long, global = true)]
    compact: bool,
    /// Emit one compact JSON result or typed error. Raw streams are unavailable.
    #[arg(long, global = true)]
    agent: bool,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Review registered programs, inputs and execution limits.
    ListTargets,
    /// Verify the registered instrumentation with built-in controls only.
    Doctor,
    /// Create a private directory containing a new Ed25519 key pair.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a checked v2 report and its manifest as an in-toto statement.
    Attest {
        report_id: String,
        #[arg(long)]
        key: PathBuf,
    },
    /// Match checked evidence to a statement signed by an independently trusted key.
    VerifyAttestation {
        report_id: String,
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Compile and run a trusted registered target under its sanitizer profiles.
    Check {
        target: String,
        /// Publish the trace ID in a new file before execution.
        #[arg(long)]
        trace_id_file: Option<PathBuf>,
    },
    /// Analyze a registered target's source without executing it.
    Analyze { target: String },
    /// Run the original definition against current source; preserve the baseline.
    Retest {
        report_id: String,
        /// Publish the trace ID in a new file before execution.
        #[arg(long)]
        trace_id_file: Option<PathBuf>,
    },
    /// Inspect a saved report and verify its source/input fingerprints.
    Report { report_id: String },
    /// Check saved evidence offline. Exit 0 means consistent, even for a finding.
    Verify {
        report_id: String,
        /// Also compare report.json against this independent SHA-256 digest.
        #[arg(long)]
        expected_sha256: Option<String>,
    },
    /// Write SARIF 2.1.0. Incomplete executions produce a document and exit 2.
    Export {
        report_id: String,
        #[arg(long, value_enum)]
        format: ExportFormat,
    },
    /// List saved report summaries, newest first.
    ListReports {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Print one captured output stream of a saved report as raw bytes.
    Stream {
        report_id: String,
        #[command(flatten)]
        source: Source,
        /// stdout, stderr or sanitizer_log.
        #[arg(long)]
        name: StreamName,
        /// The profile whose run to read; needed when several recorded the stream.
        #[arg(long)]
        profile: Option<Profile>,
    },
    /// Inspect execution phases, including attempts that failed before a report.
    Trace { trace_id: String },
    /// List local execution traces, newest activity first.
    ListTraces {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Clone, clap::ValueEnum)]
enum ExportFormat {
    Sarif,
}

/// The process whose output to print: exactly one of these.
#[derive(Arguments)]
#[group(required = true, multiple = false)]
struct Source {
    /// A case, by its ID.
    #[arg(long)]
    case: Option<String>,
    /// The build of the target.
    #[arg(long)]
    build: bool,
    /// A run of the profile's control program, by its mode.
    #[arg(long)]
    control: Option<String>,
    /// The build of the profile's control program.
    #[arg(long)]
    control_build: bool,
}

impl Source {
    fn stream(self) -> StreamSource {
        match (self.case, self.control, self.control_build) {
            (Some(case), ..) => StreamSource::Case(case),
            (None, Some(mode), _) => StreamSource::Control(mode),
            (None, None, true) => StreamSource::ControlBuild,
            (None, None, false) => StreamSource::Build,
        }
    }
}

/// What a command prints: a JSON document, or the exact bytes of a stream.
enum Printed {
    Json(serde_json::Value),
    EncodedJson(Vec<u8>),
    Raw(Vec<u8>),
}

/// A stream as a terminal may show it. What a program printed can hold
/// sequences that move the cursor, rewrite lines already shown or set the
/// window title. Printable ASCII, newlines and tabs are kept; every other
/// byte is shown as `\xNN`, and a backslash is doubled so that the shown form
/// is unambiguous.
fn visible(bytes: &[u8]) -> Vec<u8> {
    let mut shown = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'\\' => shown.extend(b"\\\\"),
            b'\n' | b'\t' | 0x20..=0x7e => shown.push(byte),
            _ => shown.extend(format!("\\x{byte:02x}").bytes()),
        }
    }
    shown
}

/// The whole of one stream. Without `--profile`, the only profile that
/// recorded it.
fn stream(
    store: &Store,
    report_id: &str,
    source: StreamSource,
    name: StreamName,
    profile: Option<Profile>,
) -> Result<Vec<u8>> {
    let report = store.load(report_id)?;
    let recorded: Vec<StreamRef> = report
        .evidence
        .streams()
        .into_iter()
        .map(|(reference, _)| reference)
        .filter(|reference| {
            reference.source == source
                && reference.name == name
                && profile.is_none_or(|profile| reference.profile == profile)
        })
        .collect();
    match recorded.as_slice() {
        [reference] => {
            let page = store.read_stream(report_id, reference, 0, usize::MAX)?;
            if page.truncated_capture {
                diagnostic("boundscope: this capture was cut at its limit\n");
            }
            Ok(page.bytes)
        }
        [] => Err(format!("report {report_id}: no such stream was recorded")),
        _ => Err(format!(
            "report {report_id}: several profiles recorded this stream; choose one with --profile"
        )),
    }
}

fn announce(store: &Store, path: Option<&Path>, id: &str) -> Result<()> {
    let published = path.map_or(Ok(()), |path| publish_trace_id(store, path, id));
    diagnostic(&format!("boundscope: trace {id}\n"));
    published
}

fn publish_trace_id(store: &Store, path: &Path, id: &str) -> Result<()> {
    // Path::file_name normalizes a trailing slash or dot component. Neither
    // spelling can be opened as a regular file at the requested path.
    let literal = path.as_os_str().as_encoded_bytes();
    if literal.ends_with(b"/") || literal.ends_with(b"/.") {
        return Err("invalid trace ID file name".into());
    }
    let name = path.file_name().ok_or("invalid trace ID file name")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(|_| "cannot open trace ID directory")?;
    if parent.starts_with(&store.root) {
        return Err("choose a trace ID file outside the evidence store".into());
    }
    // Publish the complete line with exclusive creation. A reader must
    // never see a partially written ID or have an existing file replaced.
    let mut file =
        tempfile::NamedTempFile::new_in(&parent).map_err(|_| "cannot create trace ID file")?;
    writeln!(file, "{id}")
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| "cannot write trace ID file")?;
    file.persist_noclobber(parent.join(name))
        .map_err(|_| "cannot publish trace ID file at a new path")?;
    Ok(())
}

struct Failure {
    detail: String,
    kind: Error,
    trace_id: Option<String>,
}

impl From<String> for Failure {
    fn from(detail: String) -> Self {
        Self {
            detail,
            kind: Error::Failed,
            trace_id: None,
        }
    }
}

fn classify(kind: Error) -> impl FnOnce(String) -> Failure {
    move |detail| Failure {
        kind,
        ..detail.into()
    }
}

// A valid CLI invocation is independent of whether its store and catalog exist.
fn valid_agent_request(action: &Action) -> bool {
    match action {
        Action::Stream { .. } => false,
        Action::Check { target, .. } | Action::Analyze { target } => identifier(target),
        Action::Trace { trace_id } => valid_report_id(trace_id),
        Action::Retest { report_id, .. }
        | Action::Attest { report_id, .. }
        | Action::VerifyAttestation { report_id, .. }
        | Action::Report { report_id }
        | Action::Export { report_id, .. } => valid_report_id(report_id),
        Action::Verify {
            report_id,
            expected_sha256,
        } => valid_report_id(report_id) && expected_sha256.as_deref().is_none_or(valid_digest),
        Action::ListTraces { limit } | Action::ListReports { limit } => (1..=100).contains(limit),
        Action::Keygen { .. } | Action::Doctor | Action::ListTargets => true,
    }
}

// The trace records the failing phase without the configuration, tool output
// or arguments. Missing or cancelled evidence stays an operational failure.
fn run_error(store: &Store, id: Option<&str>, detail: &str) -> Error {
    use trace::{Event, Phase};
    let Some(view) = id.and_then(|id| trace::load(store, id).ok()) else {
        return Error::Failed;
    };
    match view.events.last().map(|event| &event.detail) {
        Some(Event::Failed {
            phase,
            cancelled: false,
            ..
        }) => match (phase, Error::engine(detail)) {
            (Phase::Configuration, Error::UnknownTarget) => Error::UnknownTarget,
            (Phase::Configuration | Phase::Isolation, _) => Error::Configuration,
            (Phase::Toolchain, Error::Failed) => Error::Compiler(None),
            (_, kind) => kind,
        },
        _ => Error::Failed,
    }
}

/// Run one command. Only commands that execute create a store.
fn execute(args: Args, cancel: &AtomicBool) -> std::result::Result<(Printed, i32), Failure> {
    let json = |value: &dyn erased::Json| value.to_json();
    let store = || Store::open(&args.store).map_err(classify(Error::Store));
    let engine =
        || Engine::new(args.config.clone(), args.store.clone()).map_err(classify(Error::Store));
    let run = |request: Request, path: Option<PathBuf>| {
        let engine = engine()?;
        let mut trace_id = None;
        let mut trace_file_failed = false;
        let report = engine
            .execute(&request, cancel, &mut |id| {
                trace_id = Some(id.to_owned());
                if args.agent || !matches!(request, Request::Analyze { .. }) {
                    announce(&engine.store, path.as_deref(), id)
                        .inspect_err(|_| trace_file_failed = true)?;
                }
                Ok(())
            })
            .map_err(|detail| {
                let kind = if trace_file_failed {
                    Error::TraceFile
                } else if args.agent {
                    run_error(&engine.store, trace_id.as_deref(), &detail)
                } else {
                    Error::Failed
                };
                Failure {
                    detail,
                    kind,
                    trace_id,
                }
            })?;
        Ok::<_, Failure>((report.summary(), report.outcome.exit_code()))
    };
    let listing = |mut entries: Vec<serde_json::Value>, code: &str| {
        if args.agent {
            for entry in &mut entries {
                if entry.get("error").is_some() {
                    entry["error"] = serde_json::json!(code);
                }
            }
        }
        entries
    };
    let (value, code) = match args.command {
        Action::Stream {
            report_id,
            source,
            name,
            profile,
        } => {
            let bytes = stream(&store()?, &report_id, source.stream(), name, profile)?;
            return Ok((Printed::Raw(bytes), 0));
        }
        Action::Doctor => {
            let view = engine()?
                .capabilities(cancel)
                .map_err(classify(Error::Configuration))?;
            (json(&view)?, if view.verified() { 0 } else { 2 })
        }
        Action::Keygen { out } => (export::attest::keygen(&out)?, 0),
        Action::Attest { report_id, key } => {
            (export::attest::sign(&store()?, &report_id, &key)?, 0)
        }
        Action::VerifyAttestation {
            report_id,
            envelope,
            public_key,
        } => (
            export::attest::verify(&store()?, &report_id, &envelope, &public_key)?,
            0,
        ),
        Action::ListTargets if args.agent => {
            let catalog = Catalog::load(&args.config).map_err(classify(Error::Configuration))?;
            (agent::targets(&catalog), 0)
        }
        Action::ListTargets => (engine::describe_targets(&args.config)?, 0),
        Action::Trace { trace_id } => (json(&trace::load(&store()?, &trace_id)?)?, 0),
        Action::ListTraces { limit } => {
            let traces = listing(trace::list(&store()?, limit)?, "unreadable_trace");
            (serde_json::json!({"traces": traces}), 0)
        }
        Action::Report { report_id } => {
            let saved = store()?.load_any(&report_id)?;
            (
                if args.agent {
                    saved.summary()
                } else {
                    json(&saved)?
                },
                0,
            )
        }
        Action::Verify {
            report_id,
            expected_sha256,
        } => (
            export::verify(&store()?, &report_id, expected_sha256.as_deref())?,
            0,
        ),
        Action::Export {
            report_id,
            format: ExportFormat::Sarif,
        } => {
            let (bytes, complete) = export::sarif(&store()?, &report_id)?;
            return Ok((Printed::EncodedJson(bytes), if complete { 0 } else { 2 }));
        }
        Action::ListReports { limit } => {
            let reports = listing(store()?.list(limit)?, "unreadable_report");
            (serde_json::json!({"reports": reports}), 0)
        }
        Action::Check {
            target,
            trace_id_file,
        } => run(Request::Check { target }, trace_id_file)?,
        Action::Analyze { target } => run(Request::Analyze { target }, None)?,
        Action::Retest {
            report_id,
            trace_id_file,
        } => run(Request::Retest { report_id }, trace_id_file)?,
    };
    Ok((Printed::Json(value), code))
}

mod erased {
    /// Any serializable result, turned into a JSON value with a text error.
    pub trait Json {
        fn to_json(&self) -> boundscope::Result<serde_json::Value>;
    }

    impl<T: serde::Serialize> Json for T {
        fn to_json(&self) -> boundscope::Result<serde_json::Value> {
            serde_json::to_value(self).map_err(|e| e.to_string())
        }
    }
}

fn diagnostic(message: &str) {
    let mut err = std::io::stderr().lock();
    if err.is_terminal() {
        let _ = err.write_all(&visible(message.as_bytes()));
    } else {
        let _ = err.write_all(message.as_bytes());
    }
}

fn reply(value: serde_json::Value, code: i32) -> ! {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{value}").and_then(|()| out.flush()).is_err() {
        diagnostic("boundscope: could not write the result to standard output\n");
        std::process::exit(2);
    }
    std::process::exit(code)
}

fn main() {
    let args = Args::try_parse().unwrap_or_else(|error| {
        // A parse failure has no Args. Respect the option terminator even
        // when a later positional value literally spells the flag.
        if std::env::args_os()
            .skip(1)
            .take_while(|arg| arg != "--")
            .any(|arg| arg == "--agent")
        {
            use clap::error::ErrorKind;
            match error.kind() {
                ErrorKind::DisplayHelp => reply(serde_json::json!({"help":error.to_string()}), 0),
                ErrorKind::DisplayVersion => {
                    reply(serde_json::json!({"version":env!("CARGO_PKG_VERSION")}), 0)
                }
                _ => reply(Error::Usage.document(None), 64),
            }
        }
        if !error.use_stderr() {
            error.exit();
        }
        diagnostic(&error.to_string());
        std::process::exit(error.exit_code());
    });
    let agent = args.agent;
    if agent && !valid_agent_request(&args.command) {
        reply(Error::Usage.document(None), 64);
    }
    let cancel = Arc::new(AtomicBool::new(false));
    // Read commands have no active process to cancel. Leave their signal
    // handling alone so even a blocked write can be interrupted.
    let saves_report = matches!(
        args.command,
        Action::Check { .. } | Action::Retest { .. } | Action::Analyze { .. }
    );
    if saves_report || matches!(args.command, Action::Doctor) {
        if let Err(e) = boundscope::process::install_supervisor(cancel.clone()) {
            if agent {
                reply(Error::Failed.document(None), 2);
            }
            diagnostic(&format!("boundscope: {e}\n"));
            std::process::exit(2);
        }
    }
    let compact = agent || args.compact;
    let exit = match execute(args, &cancel) {
        Ok((printed, code)) => {
            let mut out = std::io::stdout().lock();
            let written = match printed {
                Printed::Json(value) if compact => writeln!(out, "{value}"),
                Printed::Json(value) => {
                    let text =
                        serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                    writeln!(out, "{text}")
                }
                Printed::EncodedJson(bytes) => out.write_all(&bytes),
                // A stream is evidence: a file or a pipe receives its bytes
                // exactly as captured. A terminal would act on them.
                Printed::Raw(bytes) if out.is_terminal() => out.write_all(&visible(&bytes)),
                Printed::Raw(bytes) => out.write_all(&bytes),
            };
            if let Err(error) = written.and_then(|()| out.flush()) {
                diagnostic(&format!(
                    "boundscope: could not write the result to standard output: {error}\n"
                ));
                // Agent mode requires delivery of a complete JSON document.
                // The ordinary CLI retains a saved verdict on a broken pipe.
                if agent || !saves_report {
                    std::process::exit(2);
                }
            }
            code
        }
        Err(error) => {
            if agent {
                let code = match error.kind {
                    Error::Usage | Error::UnknownTarget => 64,
                    Error::Configuration | Error::Store | Error::Compiler(_) | Error::TraceFile => {
                        78
                    }
                    _ => 2,
                };
                reply(error.kind.document(error.trace_id.as_deref()), code)
            }
            diagnostic(&format!("boundscope: {}\n", error.detail));
            2
        }
    };
    std::process::exit(exit);
}

#[cfg(test)]
mod tests {
    use super::visible;

    #[test]
    fn a_stream_shown_on_a_terminal_keeps_text_and_shows_every_other_byte() {
        assert_eq!(
            visible(b"plain text\n\tindented ~\n"),
            b"plain text\n\tindented ~\n"
        );
        // An escape sequence, a carriage return, a C1 control in UTF-8 and a
        // right-to-left override reach the terminal as visible text.
        assert_eq!(
            visible(b"\x1b]0;title\x07\rA\xc2\x9bB\xe2\x80\xae\x00\x7f"),
            b"\\x1b]0;title\\x07\\x0dA\\xc2\\x9bB\\xe2\\x80\\xae\\x00\\x7f"
        );
        // The shown form cannot be mistaken for bytes that were printed.
        assert_eq!(visible(b"\\x1b"), b"\\\\x1b");
        assert!(
            visible(&(0..=255).collect::<Vec<u8>>())
                .iter()
                .all(|byte| { matches!(byte, b'\n' | b'\t' | 0x20..=0x7e) })
        );
    }
}
