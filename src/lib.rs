//! Agent Config Gate (`acg`).
//!
//! SemVer stability promise: the CLI flags, exit codes, JSON 1.0 schema, and SARIF 2.1.0 output
//! are the public SemVer-stable surface. Internal Rust library modules are exposed for
//! integration testing and are NOT covered by SemVer stability guarantees.

#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod adapter;
pub mod cli;
#[doc(hidden)]
pub mod config;
#[doc(hidden)]
pub mod engine;
#[doc(hidden)]
pub mod fs_safe;
#[doc(hidden)]
pub mod include;
#[doc(hidden)]
pub mod model;
#[doc(hidden)]
pub mod parse;
#[doc(hidden)]
pub mod report;
#[doc(hidden)]
pub mod rules;
