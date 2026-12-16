#![forbid(unsafe_code)]
//! Open-source static security audit CLI and library (`sentrytower-scanner`) built on `allen 1.7.0`.

pub mod agent;
pub mod audit;
pub mod budget;
pub mod budget_hook;
pub mod change;
pub mod cli;
pub mod codex;
pub mod config;
pub mod coverage;
#[cfg(feature = "tui")]
pub mod credentials;
pub mod doctor;
pub mod domain;
pub mod events;
pub mod findings;
pub mod html_report;
pub mod identity;
pub mod inventory;
pub mod paths;
pub mod policies;
pub mod profile;
pub mod provider;
pub mod report;
pub mod result;
pub mod router;
pub mod sarif;
pub mod strategy;
#[cfg(feature = "tui")]
pub mod tui;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ALLEN_VERSION: &str = "1.7.0";

#[must_use]
pub fn package_version() -> &'static str {
    VERSION
}

#[must_use]
pub fn version_string() -> String {
    format!("sentrytower-scanner {VERSION}")
}
