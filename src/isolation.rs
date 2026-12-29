//! The seam for running registered programs under an OS sandbox.
//!
//! This build has no isolation backend: programs run with the user's
//! permissions. The seam exists so that a backend can be added in this module
//! and applied in one place (`process::run` calls [`Isolation::apply`] on every
//! child) without touching the checks. A backend must demonstrate its
//! restrictions before `IsolationFacts::verified` may be true.
use crate::Result;
use serde::{Deserialize, Serialize};
use std::process::Command;

/// The operator's requirement, from the target configuration.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    /// Run without a sandbox.
    #[default]
    Off,
    /// Use a verified sandbox when one is available; otherwise run without
    /// one and say so in the report.
    Auto,
    /// Refuse to compile or execute anything unless a verified sandbox applies.
    Required,
}

impl Policy {
    pub fn is_off(&self) -> bool {
        *self == Self::Off
    }
}

/// What actually applied to a run. Saved in every report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IsolationFacts {
    pub policy: Policy,
    /// `none` in this build.
    pub backend: String,
    /// True only when the backend demonstrated its restrictions for this run.
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<IsolationDetail>,
}

/// Why isolation did not apply as requested. A code, not a sentence; a
/// backend adds the variants it needs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IsolationDetail {
    /// This build has no isolation backend; programs ran unsandboxed.
    NoBackend,
}

/// The isolation resolved for one run and handed to every child process.
#[derive(Debug, Clone)]
pub struct Isolation {
    facts: IsolationFacts,
}

impl Isolation {
    /// Resolve a policy before anything is compiled or executed. `Required`
    /// fails closed while no backend exists.
    pub fn resolve(policy: Policy) -> Result<Self> {
        let facts = Self::status(policy);
        if policy == Policy::Required && !facts.verified {
            return Err(
                "isolation is required, but this build has no isolation backend; nothing was compiled or executed"
                    .into(),
            );
        }
        Ok(Self { facts })
    }

    /// Report an unavailable required policy without authorizing execution.
    pub(crate) fn status(policy: Policy) -> IsolationFacts {
        IsolationFacts {
            policy,
            backend: "none".into(),
            verified: false,
            detail: (!policy.is_off()).then_some(IsolationDetail::NoBackend),
        }
    }

    /// No sandbox, for work that only inspects local tools.
    pub fn none() -> Self {
        Self {
            facts: IsolationFacts {
                policy: Policy::Off,
                backend: "none".into(),
                verified: false,
                detail: None,
            },
        }
    }

    pub fn facts(&self) -> &IsolationFacts {
        &self.facts
    }

    pub fn sandboxed(&self) -> bool {
        self.facts.verified
    }

    /// Apply the sandbox to a child before it is spawned. A backend that
    /// cannot apply its restrictions must return an error: the supervisor
    /// then records `supervisor_error` and the run is never reported clean.
    pub(crate) fn apply(&self, _command: &mut Command) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_isolation_fails_closed_and_auto_is_recorded_as_unsandboxed() {
        assert!(
            Isolation::resolve(Policy::Required)
                .unwrap_err()
                .contains("nothing was compiled or executed")
        );
        let auto = Isolation::resolve(Policy::Auto).unwrap();
        assert_eq!(auto.facts().backend, "none");
        assert!(!auto.facts().verified && !auto.sandboxed());
        assert_eq!(auto.facts().detail, Some(IsolationDetail::NoBackend));
        assert_eq!(
            serde_json::to_value(auto.facts()).unwrap(),
            serde_json::json!({
                "policy": "auto", "backend": "none", "verified": false, "detail": "no_backend"
            })
        );
        let off = Isolation::resolve(Policy::Off).unwrap();
        assert_eq!(off.facts(), Isolation::none().facts());
        assert_eq!(serde_json::to_value(Policy::Required).unwrap(), "required");
        assert!(serde_json::from_str::<Policy>("\"sandbox\"").is_err());
    }
}
