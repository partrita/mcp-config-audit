//! mcp-config-audit — security audit for local MCP (Model Context Protocol)
//! server configs, pure Rust.

pub mod cli;
pub mod config;
pub mod helptext;
pub mod json;
pub mod masking;
pub mod models;
pub mod pathutil;
pub mod printable_table;
pub mod pyval;
pub mod report;
pub mod rules;
pub mod urlparse;

/// Crate version (kept in sync with `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// CLI tool name used in help, reports and error messages.
pub const TOOL_NAME: &str = "mcp-config-audit";
