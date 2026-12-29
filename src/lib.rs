#![cfg(unix)]

pub mod agent;
pub mod capabilities;
pub mod checks;
mod cleanup;
pub mod config;
pub mod diagnostics;
pub mod engine;
pub mod export;
pub mod files;
pub mod instrument;
pub mod isolation;
pub mod json;
pub mod mcp;
pub mod model;
pub mod process;
pub mod report;
pub mod report_v1;
pub mod stream;
pub mod toolchain;
pub mod trace;

pub type Result<T> = std::result::Result<T, String>;

pub fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
