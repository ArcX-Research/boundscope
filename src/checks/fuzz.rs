//! Coverage-guided fuzzing of a registered harness.
//!
//! Not available in this build. This module is the seam: it owns the settings
//! a target may carry, the plan that enters the run definition, the evidence
//! and comparison it will save, and the functions `checks` routes to.
use super::{Context, Prepared, Verdict};
use crate::{
    Result,
    config::{Catalog, Target},
    files::Directory,
    report::Report,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The `fuzz` member of a target of kind `fuzz`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The harness source, relative to the target root.
    pub harness: PathBuf,
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        crate::config::relative_path(&self.harness)
    }
}

/// What the operation will do; part of the run definition.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {}

/// What the operation observed.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {}

/// How a retest differs from its baseline.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Comparison {}

const UNAVAILABLE: &str = "fuzz is not available in this build";

impl Evidence {
    pub fn verify(&self, _report: &Report) -> Result<()> {
        Err(UNAVAILABLE.into())
    }
}

pub fn prepare(_target: &Target, _catalog: &Catalog, _project: &Directory) -> Result<Prepared> {
    Err(UNAVAILABLE.into())
}

pub fn run(_context: Context<'_>) -> Result<Verdict> {
    Err(UNAVAILABLE.into())
}
