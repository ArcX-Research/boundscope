//! Machine-readable errors shared by MCP and the opt-in CLI mode.
//! Never copy a local diagnostic, argument or client ID into a response.
use crate::{config::Catalog, report::valid_report_id};
use serde_json::{Value, json};

#[derive(Clone, Copy)]
pub enum Error {
    Usage,
    InvalidArguments,
    ResponseTooLarge,
    ReadQueueFull,
    AlreadyActive,
    UnknownTarget,
    DefinitionChanged,
    Unavailable,
    Compiler(Option<i32>),
    Configuration,
    Store,
    TraceFile,
    Failed,
}

impl Error {
    /// The engine also serves local callers that need human diagnostics.
    /// Map only known failures and extract only the numeric process fact.
    pub fn engine(reason: &str) -> Self {
        match reason {
            s if s.starts_with("unknown registered target:") => Self::UnknownTarget,
            s if s.starts_with("registered definition or compiler changed") => {
                Self::DefinitionChanged
            }
            s if s.starts_with("analyze is not available")
                || s.starts_with("prove is not available")
                || s.starts_with("fuzz is not available") =>
            {
                Self::Unavailable
            }
            s if s.starts_with("compiler ") => Self::Compiler(
                s.split_once("(exited) exit code ")
                    .and_then(|(_, tail)| tail.split('.').next()?.parse().ok()),
            ),
            _ => Self::Failed,
        }
    }

    pub fn document(self, trace_id: Option<&str>) -> Value {
        let (code, message) = match self {
            Self::Usage => (
                "invalid_arguments",
                "Review the command arguments with --help.",
            ),
            Self::InvalidArguments => ("invalid_arguments", "Review the tool's input schema."),
            Self::ResponseTooLarge => (
                "response_too_large",
                "Request a smaller page, a single case or a summary.",
            ),
            Self::ReadQueueFull => ("read_queue_full", "Wait for pending reads."),
            Self::AlreadyActive => (
                "check_already_active",
                "Wait for the running check or cancel it.",
            ),
            Self::UnknownTarget => (
                "unknown_target",
                "Choose a target from the registered list.",
            ),
            Self::DefinitionChanged => ("definition_changed", "Start a new check."),
            Self::Unavailable => ("unavailable", "Operation unavailable in this build."),
            Self::Compiler(_) => ("compiler_error", "Compiler identification failed."),
            Self::Configuration => (
                "configuration_invalid",
                "Check the target configuration and required tools.",
            ),
            Self::Store => (
                "store_unavailable",
                "Check the evidence store and its permissions.",
            ),
            Self::TraceFile => (
                "trace_file_unavailable",
                "Choose a new trace ID file outside the evidence store.",
            ),
            Self::Failed => (
                "operation_failed",
                "No usable result. Check configuration and evidence locally.",
            ),
        };
        let retryable = matches!(self, Self::ReadQueueFull | Self::AlreadyActive);
        let mut error = json!({"code":code,"message":message,"retryable":retryable});
        if let Some(id) = trace_id.filter(|id| valid_report_id(id)) {
            // A busy rejection has no trace of its own.
            let field = if matches!(self, Self::AlreadyActive) {
                "active_trace_id"
            } else {
                "trace_id"
            };
            error[field] = json!(id);
        }
        if let Self::Compiler(Some(exit)) = self {
            error["message"] = json!(format!("Compiler probe failed (exited) exit code {exit}"));
            error["exit_code"] = json!(exit);
        }
        json!({"error":error})
    }
}

/// A catalog view without paths, arguments, or input bytes.
pub fn targets(catalog: &Catalog) -> Value {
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
    json!({"targets":targets,"isolation":catalog.isolation})
}
