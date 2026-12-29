//! Static analysis of a registered target, without executing it.
//!
//! Not available in this build. This module is the seam: it owns the plan that
//! enters the run definition, the evidence and comparison it will save, and
//! the functions `checks` routes to.
use super::{Context, Prepared, Verdict};
use crate::{
    Result,
    config::{Catalog, Target},
    files::Directory,
    report::Report,
};
use serde::{Deserialize, Serialize};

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

const UNAVAILABLE: &str = "analyze is not available in this build";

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
