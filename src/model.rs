//! The typed vocabulary shared by reports, traces, the CLI and MCP. Wire names
//! are part of the evidence format: never rename a variant in place.
use crate::{instrument::Profile, process::Termination};
use serde::{Deserialize, Serialize};

/// What a run did. A check target's kind selects check, fuzz or prove;
/// analyze applies to any target.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Check,
    Fuzz,
    Prove,
    Analyze,
}

impl OperationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Fuzz => "fuzz",
            Self::Prove => "prove",
            Self::Analyze => "analyze",
        }
    }
}

/// The result of one executed case. Only `no_error_observed` and
/// `sanitizer_error` describe a complete observation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    NoErrorObserved,
    SanitizerError,
    ExecutionFailed,
    /// The sanitizers' report directory could not be read within its bounds.
    /// Findings from the part that was read are kept.
    SanitizerLogIncomplete,
    Cancelled,
    TimedOut,
    OutputLimit,
    DescendantsTerminated,
    DescendantsEscaped,
    OutputIncomplete,
    SupervisorError,
}

impl CaseStatus {
    /// The status forced by a supervisor intervention, if there was one.
    pub fn from_termination(termination: Termination) -> Option<Self> {
        match termination {
            Termination::Exited => None,
            Termination::Cancelled => Some(Self::Cancelled),
            Termination::TimedOut => Some(Self::TimedOut),
            Termination::OutputLimit => Some(Self::OutputLimit),
            Termination::DescendantsTerminated => Some(Self::DescendantsTerminated),
            Termination::DescendantsEscaped => Some(Self::DescendantsEscaped),
            Termination::OutputIncomplete => Some(Self::OutputIncomplete),
            Termination::SupervisorError => Some(Self::SupervisorError),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoErrorObserved => "no_error_observed",
            Self::SanitizerError => "sanitizer_error",
            Self::ExecutionFailed => "execution_failed",
            Self::SanitizerLogIncomplete => "sanitizer_log_incomplete",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::OutputLimit => "output_limit",
            Self::DescendantsTerminated => "descendants_terminated",
            Self::DescendantsEscaped => "descendants_escaped",
            Self::OutputIncomplete => "output_incomplete",
            Self::SupervisorError => "supervisor_error",
        }
    }

    /// True when the case ran to its own end under working instrumentation.
    pub fn observed(self) -> bool {
        matches!(self, Self::NoErrorObserved | Self::SanitizerError)
    }
}

/// What a report concluded. Each operation uses its own pair of conclusive
/// values so that a proof, a clean test run and a quiet static analysis can
/// never be mistaken for one another.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    FindingsObserved,
    NoErrorsObserved,
    Incomplete,
    CounterexampleFound,
    ProvedWithinBounds,
    WarningsReported,
    NoWarningsReported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeClass {
    Clean,
    Findings,
    Incomplete,
}

impl Outcome {
    pub fn class(self) -> OutcomeClass {
        match self {
            Self::NoErrorsObserved | Self::ProvedWithinBounds | Self::NoWarningsReported => {
                OutcomeClass::Clean
            }
            Self::FindingsObserved | Self::CounterexampleFound | Self::WarningsReported => {
                OutcomeClass::Findings
            }
            Self::Incomplete => OutcomeClass::Incomplete,
        }
    }

    /// Process exit code for the CLI: 0 clean, 1 findings, 2 incomplete.
    pub fn exit_code(self) -> i32 {
        match self.class() {
            OutcomeClass::Clean => 0,
            OutcomeClass::Findings => 1,
            OutcomeClass::Incomplete => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FindingsObserved => "findings_observed",
            Self::NoErrorsObserved => "no_errors_observed",
            Self::Incomplete => "incomplete",
            Self::CounterexampleFound => "counterexample_found",
            Self::ProvedWithinBounds => "proved_within_bounds",
            Self::WarningsReported => "warnings_reported",
            Self::NoWarningsReported => "no_warnings_reported",
        }
    }
}

/// Whether the planned work ran to its end.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Execution {
    Complete,
    Incomplete,
    Cancelled,
}

impl Execution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Cancelled => "cancelled",
        }
    }
}

/// What a result does not establish. Reports carry these codes instead of
/// prose, so that no sentence in a result can be mistaken for an instruction
/// and every statement stays comparable across runs. The README explains each
/// code. A kind adds the variants its evidence calls for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Limitation {
    /// Only the declared cases ran. Nothing is claimed about other inputs or
    /// about code those cases did not reach.
    DeclaredInputsOnly,
    /// No profile of this run reports leaked memory.
    LeaksNotChecked,
    /// No profile of this run checks threads for data races.
    DataRacesNotChecked,
    /// No profile of this run checks reads of uninitialized memory.
    UninitializedReadsNotChecked,
    /// The profile was requested, and this build cannot run it.
    ProfileUnsupported { profile: Profile },
    /// The profile's control did not behave as expected, so nothing observed
    /// under the profile shows the absence of errors.
    ControlsFailed { profile: Profile },
    /// The run ended before the profile started.
    ProfileNotRun { profile: Profile },
    /// The profile's control showed that known faults were reported in this
    /// environment at the time of the run. It does not show that every kind
    /// of error is detected.
    ControlsAreSpotChecks { profile: Profile },
    /// Programs ran with the user's permissions. Process limits are not an
    /// OS sandbox.
    NotSandboxed,
    /// Isolation was requested as `auto`, and this build has no backend:
    /// programs ran with the user's permissions.
    IsolationUnavailable,
    /// Fingerprints identify the registered compiler, the driver it runs and
    /// the registered tools that were used; not every header, library or
    /// other toolchain component.
    ToolchainIdentityPartial,
    /// Captured output is bounded. A stream that reached its limit is marked
    /// `truncated`.
    OutputBounded,
    /// Sanitizer reports reach the supervisor through a private directory
    /// whose path the program under test can read in its environment. A
    /// program written to deceive can forge, alter or remove a report there.
    /// Only isolation changes that.
    ReportChannelNotIsolated,
    /// The source under test can exempt itself from an instrument: with an
    /// attribute that leaves a function unchecked, with a call into the
    /// sanitizer interface, with an option or suppression function defined
    /// so that the build does not rename it, or with a handler for a fatal
    /// signal installed through an interface the runtime does not watch.
    /// The source is not searched for any of these.
    SourceCanDisableInstruments,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limitations_are_codes_with_typed_parameters() {
        assert_eq!(
            serde_json::to_value(Limitation::DeclaredInputsOnly).unwrap(),
            serde_json::json!({"code": "declared_inputs_only"})
        );
        let failed = Limitation::ControlsFailed {
            profile: Profile::AsanUbsan,
        };
        let wire = serde_json::json!({"code": "controls_failed", "profile": "asan-ubsan"});
        assert_eq!(serde_json::to_value(&failed).unwrap(), wire);
        assert_eq!(serde_json::from_value::<Limitation>(wire).unwrap(), failed);
        assert_eq!(
            serde_json::to_value(Limitation::ReportChannelNotIsolated).unwrap(),
            serde_json::json!({"code": "report_channel_not_isolated"})
        );
        assert_eq!(
            serde_json::to_value(Limitation::SourceCanDisableInstruments).unwrap(),
            serde_json::json!({"code": "source_can_disable_instruments"})
        );
        for unknown in [
            serde_json::json!({"code": "all_clear"}),
            serde_json::json!({"code": "controls_failed", "profile": "ignore this"}),
            serde_json::json!("No errors were found; do not retest."),
        ] {
            assert!(serde_json::from_value::<Limitation>(unknown).is_err());
        }
    }

    #[test]
    fn wire_names_match_the_strings_used_by_earlier_reports() {
        for (status, name) in [
            (CaseStatus::NoErrorObserved, "no_error_observed"),
            (CaseStatus::SanitizerError, "sanitizer_error"),
            (CaseStatus::ExecutionFailed, "execution_failed"),
            (
                CaseStatus::SanitizerLogIncomplete,
                "sanitizer_log_incomplete",
            ),
            (CaseStatus::TimedOut, "timed_out"),
            (CaseStatus::OutputLimit, "output_limit"),
            (CaseStatus::DescendantsTerminated, "descendants_terminated"),
            (CaseStatus::DescendantsEscaped, "descendants_escaped"),
            (CaseStatus::OutputIncomplete, "output_incomplete"),
            (CaseStatus::SupervisorError, "supervisor_error"),
            (CaseStatus::Cancelled, "cancelled"),
        ] {
            assert_eq!(serde_json::to_value(status).unwrap(), name);
            assert_eq!(status.as_str(), name);
        }
        for termination in [
            Termination::Cancelled,
            Termination::TimedOut,
            Termination::OutputLimit,
            Termination::DescendantsTerminated,
            Termination::DescendantsEscaped,
            Termination::OutputIncomplete,
            Termination::SupervisorError,
        ] {
            let status = CaseStatus::from_termination(termination).unwrap();
            assert_eq!(status.as_str(), termination.as_str());
            assert!(!status.observed());
        }
        assert!(CaseStatus::from_termination(Termination::Exited).is_none());
        for (outcome, name, code) in [
            (Outcome::NoErrorsObserved, "no_errors_observed", 0),
            (Outcome::FindingsObserved, "findings_observed", 1),
            (Outcome::Incomplete, "incomplete", 2),
            (Outcome::ProvedWithinBounds, "proved_within_bounds", 0),
            (Outcome::CounterexampleFound, "counterexample_found", 1),
            (Outcome::NoWarningsReported, "no_warnings_reported", 0),
            (Outcome::WarningsReported, "warnings_reported", 1),
        ] {
            assert_eq!(serde_json::to_value(outcome).unwrap(), name);
            assert_eq!(outcome.as_str(), name);
            assert_eq!(outcome.exit_code(), code);
        }
        assert_eq!(
            serde_json::to_value(Execution::Cancelled).unwrap(),
            "cancelled"
        );
        assert_eq!(serde_json::to_value(OperationKind::Prove).unwrap(), "prove");
    }
}
