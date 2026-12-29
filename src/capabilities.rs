//! A point-in-time check of the catalog's instruments, independent of project
//! sources and cases. Only the configured compiler, symbolizer and Boundscope's
//! own controls participate. Nothing here can replace the controls in a check.
use crate::{
    Result,
    config::{Catalog, Limits, Standard},
    engine::Engine,
    instrument::{self, ControlRunner, ControlStatus, Profile, ProfilePlan, Unsupported},
    isolation::{Isolation, IsolationFacts},
    process::Termination,
    report::{RunLock, Staging, private_dir},
    toolchain::{KNOWN_TOOLS, Toolchain},
    trace::{Phase, Trace},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Serialize)]
pub struct Capabilities {
    pub schema: &'static str,
    pub status: Status,
    pub isolation: IsolationFacts,
    pub compiler: Option<CompilerIdentity>,
    pub tools: BTreeMap<&'static str, ToolStatus>,
    pub profiles: Vec<ProfileCapability>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Verified,
    Incomplete,
    Cancelled,
    IsolationUnavailable,
    ToolchainUnverified,
    ToolchainChanged,
}

impl Capabilities {
    /// A verified instrument is no assurance about any project or case.
    pub fn verified(&self) -> bool {
        self.status == Status::Verified
    }
}

#[derive(Debug, Serialize)]
pub struct CompilerIdentity {
    pub sha256: String,
    pub resolved_sha256: String,
    pub target: String,
}

/// Identification tests a tool's version response and fingerprints its file.
/// It does not demonstrate correct symbolization, analysis or coverage.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ToolStatus {
    NotRegistered,
    NotUsedByControls,
    Unverified,
    Identified { sha256: String },
    NotImplemented,
}

#[derive(Debug, Serialize)]
pub struct ProfileCapability {
    pub profile: Profile,
    pub standard: Standard,
    pub required: bool,
    pub status: ProfileStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Unsupported>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<Termination>,
    pub controls: Vec<Canary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileStatus {
    Unsupported,
    Untested,
    BuildFailed,
    ControlsFailed,
    Unverified,
    Verified,
}

#[derive(Debug, Serialize)]
pub struct Canary {
    pub mode: String,
    pub expected: Option<String>,
    pub observed: Vec<String>,
    pub termination: Termination,
    pub verified: bool,
}

// The standard determines the language. Defines, includes, sources and cases
// do not enter control builds. At most eight standards times four profiles.
fn plans(catalog: &Catalog) -> Vec<(Standard, ProfilePlan)> {
    let mut plans: Vec<(Standard, ProfilePlan)> = Vec::new();
    for target in &catalog.targets {
        let standard = target.standard();
        for plan in instrument::plan(target, catalog) {
            if let Some((_, prior)) = plans
                .iter_mut()
                .find(|(s, p)| *s == standard && p.profile == plan.profile)
            {
                prior.required |= plan.required;
            } else {
                plans.push((standard, plan));
            }
        }
    }
    plans.sort_by_key(|(standard, plan)| (standard.flag(), plan.profile));
    plans
}

impl Engine {
    /// Exercise each distinct registered instrument configuration once.
    /// Temporary files belong to a recoverable workspace. The returned value
    /// contains no paths, compiler output, case data, timings or random IDs.
    pub fn capabilities(&self, cancel: &AtomicBool) -> Result<Capabilities> {
        let catalog = Catalog::load(&self.config)?;
        let plans = plans(&catalog);
        let used: BTreeSet<_> = catalog
            .targets
            .iter()
            .flat_map(|t| instrument::tools(t, &catalog))
            .collect();
        let mut tools: BTreeMap<_, _> = KNOWN_TOOLS
            .into_iter()
            .map(|name| {
                let state = if used.contains(name) {
                    ToolStatus::Unverified
                } else if catalog.tools.contains_key(name) {
                    ToolStatus::NotUsedByControls
                } else {
                    ToolStatus::NotRegistered
                };
                (name, state)
            })
            .collect();
        tools.insert("libFuzzer", ToolStatus::NotImplemented);
        let mut view = Capabilities {
            schema: "boundscope.capabilities.v1",
            status: Status::Incomplete,
            isolation: Isolation::status(catalog.isolation),
            compiler: None,
            tools,
            profiles: plans
                .iter()
                .map(|(standard, plan)| ProfileCapability {
                    profile: plan.profile,
                    standard: *standard,
                    required: plan.required,
                    status: if plan.unsupported.is_some() {
                        ProfileStatus::Unsupported
                    } else {
                        ProfileStatus::Untested
                    },
                    reason: plan.unsupported,
                    build: None,
                    controls: Vec::new(),
                })
                .collect(),
        };
        let used: Vec<_> = used.into_iter().collect();
        let status = self.probe(&catalog, plans, &used, &mut view, cancel)?;
        view.status = if cancel.load(Ordering::Acquire) {
            Status::Cancelled
        } else {
            status
        };
        if view.compiler.is_none() {
            // The observations remain visible, but cannot attest a particular
            // instrument without a stable identity through the last run.
            for row in &mut view.profiles {
                if row.status == ProfileStatus::Verified {
                    row.status = ProfileStatus::Unverified;
                }
            }
        }
        Ok(view)
    }

    fn probe(
        &self,
        catalog: &Catalog,
        plans: Vec<(Standard, ProfilePlan)>,
        used: &[&'static str],
        view: &mut Capabilities,
        cancel: &AtomicBool,
    ) -> Result<Status> {
        let Ok(isolation) = Isolation::resolve(catalog.isolation) else {
            return Ok(Status::IsolationUnavailable);
        };
        if cancel.load(Ordering::Acquire) {
            return Ok(Status::Cancelled);
        }
        let mut trace = Trace::probe(&self.store)?;
        let mut lock = RunLock::acquire(&self.store, &trace.id)?;
        let work = lock.workspace(&self.store)?;
        instrument::check_report_paths(&work)?;
        private_dir(&work.join("home"))?;
        private_dir(&work.join("tmp"))?;
        trace.phase(Phase::Toolchain, None)?;
        let Ok(chain) = Toolchain::identify(
            &catalog.compiler,
            &catalog.tools,
            used,
            &work,
            &isolation,
            cancel,
            &mut trace,
        ) else {
            return Ok(Status::ToolchainUnverified);
        };
        let mut evidence = Vec::new();
        for ((standard, plan), row) in plans.into_iter().zip(&mut view.profiles) {
            if cancel.load(Ordering::Acquire) {
                return Ok(Status::Cancelled);
            }
            if plan.unsupported.is_some() {
                continue;
            }
            let dir = work.join(standard.flag()).join(plan.profile.name());
            private_dir(&dir.join("logs"))?;
            let mut staging = Staging::create_in(&dir, true)?;
            trace.profile(Some(plan.profile));
            trace.phase(Phase::Controls, None)?;
            let controls = instrument::run_controls(
                &plan,
                ControlRunner {
                    compiler: &catalog.compiler,
                    working: &dir,
                    staging: &mut staging,
                    limits: &Limits::default(),
                    isolation: &isolation,
                    cancel,
                    trace: &mut trace,
                },
            )?;
            evidence.push(staging);
            row.build = Some(controls.build.process.termination);
            row.status = if controls.build.program_sha256.is_none() {
                ProfileStatus::BuildFailed
            } else if controls.status == ControlStatus::Verified {
                ProfileStatus::Verified
            } else {
                ProfileStatus::ControlsFailed
            };
            row.controls = controls
                .runs
                .into_iter()
                .map(|run| Canary {
                    mode: run.mode,
                    expected: run.expected,
                    observed: run.observed,
                    termination: run.termination,
                    verified: run.verified,
                })
                .collect();
        }
        if cancel.load(Ordering::Acquire) {
            return Ok(Status::Cancelled);
        }
        for staging in evidence {
            staging.verify()?;
        }
        if chain.verify_unchanged().is_err() {
            return Ok(Status::ToolchainChanged);
        }
        view.compiler = Some(CompilerIdentity {
            sha256: chain.compiler.sha256,
            resolved_sha256: chain.compiler.resolved_sha256,
            target: chain.compiler.target,
        });
        for &name in used {
            view.tools.insert(
                name,
                ToolStatus::Identified {
                    sha256: chain.tools[name].sha256.clone(),
                },
            );
        }
        Ok(
            if view
                .profiles
                .iter()
                .all(|p| !p.required || p.status == ProfileStatus::Verified)
            {
                Status::Verified
            } else {
                Status::Incomplete
            },
        )
    }
}
