use boundscope::{
    Result,
    engine::{self, Engine, Request},
    export,
    instrument::Profile,
    report::Store,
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

/// Run one command. Commands that only read open an existing store and never
/// create one; commands that execute create it.
fn execute(args: Args, cancel: &AtomicBool) -> Result<(Printed, i32)> {
    let json = |value: &dyn erased::Json| value.to_json();
    let (value, code) = match args.command {
        Action::Stream {
            report_id,
            source,
            name,
            profile,
        } => {
            let bytes = stream(
                &Store::open(&args.store)?,
                &report_id,
                source.stream(),
                name,
                profile,
            )?;
            return Ok((Printed::Raw(bytes), 0));
        }
        Action::Doctor => {
            let view = Engine::new(args.config, args.store)?.capabilities(cancel)?;
            (json(&view)?, if view.verified() { 0 } else { 2 })
        }
        Action::Keygen { out } => (export::attest::keygen(&out)?, 0),
        Action::Attest { report_id, key } => (
            export::attest::sign(&Store::open(&args.store)?, &report_id, &key)?,
            0,
        ),
        Action::VerifyAttestation {
            report_id,
            envelope,
            public_key,
        } => (
            export::attest::verify(
                &Store::open(&args.store)?,
                &report_id,
                &envelope,
                &public_key,
            )?,
            0,
        ),
        Action::ListTargets => (engine::describe_targets(&args.config)?, 0),
        Action::Trace { trace_id } => (
            json(&trace::load(&Store::open(&args.store)?, &trace_id)?)?,
            0,
        ),
        Action::ListTraces { limit } => (
            serde_json::json!({"traces": trace::list(&Store::open(&args.store)?, limit)?}),
            0,
        ),
        Action::Report { report_id } => {
            (json(&Store::open(&args.store)?.load_any(&report_id)?)?, 0)
        }
        Action::Verify {
            report_id,
            expected_sha256,
        } => (
            export::verify(
                &Store::open(&args.store)?,
                &report_id,
                expected_sha256.as_deref(),
            )?,
            0,
        ),
        Action::Export {
            report_id,
            format: ExportFormat::Sarif,
        } => {
            let (bytes, complete) = export::sarif(&Store::open(&args.store)?, &report_id)?;
            return Ok((Printed::EncodedJson(bytes), if complete { 0 } else { 2 }));
        }
        Action::ListReports { limit } => (
            serde_json::json!({"reports": Store::open(&args.store)?.list(limit)?}),
            0,
        ),
        Action::Check {
            target,
            trace_id_file,
        } => {
            let engine = Engine::new(args.config, args.store)?;
            let report = engine.execute(&Request::Check { target }, cancel, &mut |id| {
                announce(&engine.store, trace_id_file.as_deref(), id)
            })?;
            (report.summary(), report.outcome.exit_code())
        }
        Action::Analyze { target } => {
            let report = Engine::new(args.config, args.store)?.analyze(&target, cancel)?;
            (report.summary(), report.outcome.exit_code())
        }
        Action::Retest {
            report_id,
            trace_id_file,
        } => {
            let engine = Engine::new(args.config, args.store)?;
            let report = engine.execute(&Request::Retest { report_id }, cancel, &mut |id| {
                announce(&engine.store, trace_id_file.as_deref(), id)
            })?;
            (report.summary(), report.outcome.exit_code())
        }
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

fn main() {
    let args = Args::try_parse().unwrap_or_else(|error| {
        if !error.use_stderr() {
            error.exit();
        }
        diagnostic(&error.to_string());
        std::process::exit(error.exit_code());
    });
    let cancel = Arc::new(AtomicBool::new(false));
    // Read commands have no active process to cancel. Leave their signal
    // handling alone so even a blocked write can be interrupted.
    let saves_report = matches!(
        args.command,
        Action::Check { .. } | Action::Retest { .. } | Action::Analyze { .. }
    );
    if saves_report || matches!(args.command, Action::Doctor) {
        if let Err(e) = boundscope::process::install_supervisor(cancel.clone()) {
            diagnostic(&format!("boundscope: {e}\n"));
            std::process::exit(2);
        }
    }
    let compact = args.compact;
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
                // Checks and retests have a saved verdict. For read-only
                // commands the write itself is the entire result.
                if !saves_report {
                    std::process::exit(2);
                }
            }
            code
        }
        Err(error) => {
            diagnostic(&format!("boundscope: {error}\n"));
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
