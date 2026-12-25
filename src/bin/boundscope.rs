use boundscope::{
    Result,
    engine::{self, Engine},
    report::Store,
    trace,
};
use clap::{Parser, Subcommand};
use std::{
    io::Write,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Review registered programs, inputs and execution limits.
    ListTargets,
    /// Compile and run a trusted registered target under its sanitizer profiles.
    Check { target: String },
    /// Analyze a registered target's source without executing it.
    Analyze { target: String },
    /// Run the original definition against current source; preserve the baseline.
    Retest { report_id: String },
    /// Inspect a saved report and verify its source/input fingerprints.
    Report { report_id: String },
    /// List saved report summaries, newest first.
    ListReports {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Inspect execution phases, including attempts that failed before a report.
    Trace { trace_id: String },
    /// List local execution traces, newest activity first.
    ListTraces {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

/// Run one command. Commands that only read open an existing store and never
/// create one; commands that execute create it.
fn execute(args: Args, cancel: &AtomicBool) -> Result<(serde_json::Value, i32)> {
    let json = |value: &dyn erased::Json| value.to_json();
    Ok(match args.command {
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
        Action::ListReports { limit } => (
            serde_json::json!({"reports": Store::open(&args.store)?.list(limit)?}),
            0,
        ),
        Action::Check { target } => {
            eprintln!(
                "Building and checking the registered target; Ctrl-C cancels the active process group."
            );
            let report = Engine::new(args.config, args.store)?.check(&target, cancel)?;
            (report.summary(), report.outcome.exit_code())
        }
        Action::Analyze { target } => {
            let report = Engine::new(args.config, args.store)?.analyze(&target, cancel)?;
            (report.summary(), report.outcome.exit_code())
        }
        Action::Retest { report_id } => {
            eprintln!("Retesting against current source; the baseline stays unchanged.");
            let report = Engine::new(args.config, args.store)?.retest(&report_id, cancel)?;
            (report.summary(), report.outcome.exit_code())
        }
    })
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

fn main() {
    let args = Args::parse();
    let cancel = Arc::new(AtomicBool::new(false));
    let signal = cancel.clone();
    if let Err(e) = ctrlc::set_handler(move || signal.store(true, Ordering::Release)) {
        eprintln!("boundscope: cannot install cancellation handler: {e}");
        std::process::exit(2);
    }
    let exit = match execute(args, &cancel) {
        Ok((value, code)) => {
            // The result of the work is already decided and saved. A reader
            // that went away must not turn it into a crash or another code.
            let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
            let mut out = std::io::stdout().lock();
            if let Err(error) = writeln!(out, "{text}").and_then(|()| out.flush()) {
                eprintln!("boundscope: could not write the result to standard output: {error}");
            }
            code
        }
        Err(error) => {
            eprintln!("boundscope: {error}");
            2
        }
    };
    std::process::exit(exit);
}
