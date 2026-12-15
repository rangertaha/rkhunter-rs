//! rkhunter-rs: a Linux host integrity and hardening auditor.
//!
//! The library holds the checks, the baseline, the /proc and sock_diag
//! readers and the report; the `rkhunter-rs` binary is a thin command line
//! over it.

pub mod baseline;
pub mod check;
pub mod checks;
pub mod cli;
pub mod config;
pub mod context;
pub mod procfs;
pub mod report;
pub mod sockdiag;
pub mod util;
