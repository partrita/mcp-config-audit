# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-30

### Changed

- **Rewritten in pure Rust** — the CLI is now a single statically linked binary (x86_64 Linux musl,
  2,091,320 B / 2.09 MB, stripped, static-pie) with only one pure-Rust dependency (`regex =1.13.2`,
  no C compiler, no Python runtime, no libc needed). The v0.1.0 Python implementation (zero dependencies)
  remains in git history at tag `v0.1.0`.
- CLI parity preserved 1:1: `scan`, `rules`, `version`, `--path`, `--discover`, `--format text|json|markdown`,
  `--fail-on`, `--output`, `--version`, `--help`, help/usage/error messages, exit codes (`0`/`1`/`2`),
  rules `MCP001`–`MCP009`, cross-config duplicate detection, the masking layer, and CPython
  `urlsplit`/`urlparse`/`parse_qsl` semantics with CPython `JSONDecodeError` wording — verified by a
  155-case Python-vs-Rust parity harness (154 byte-identical stdout, stderr, exit codes and generated files;
  1 known difference: an invalid UTF-8 config file produces a clean `cannot read file: 'utf-8' codec can't
  decode ...` error (exit 2) instead of the uncaught Python `UnicodeDecodeError` traceback (exit 1)).
  Deliberate difference: long options must be spelled out in full (argparse's unambiguous prefix
  abbreviation is not supported).
- Obsolete Python packaging (`pyproject.toml`, `src/mcp_config_audit/`, pytest suite, wheel/sdist) removed;
  crate layout is `Cargo.toml`, `src/lib.rs` + `src/main.rs`, `tests/cli.rs`, `tests/examples.rs`.
- `examples/run_demo.sh` runs the Rust binary (`MCP_CONFIG_AUDIT_BIN`,
  `target/.../release/mcp-config-audit` or `mcp-config-audit` on `PATH`); all committed `examples/` outputs
  were regenerated for `0.2.0` (only the embedded version string changed).
- `ci/ci.yml` rewritten for Rust CI: `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  `cargo test --locked`, release build, CLI exit-code smoke tests, and a static
  `x86_64-unknown-linux-musl` build job that uploads the binary as an artifact.

### Added

- **Benchmarks (Python v0.1.0 → Rust v0.2.0, warm median of 3 runs, byte-identical output; version string
  normalised):** synthetic corpus of 36 MCP config files across 12 project directories, 432 server
  definitions covering every rule family, plus a HOME with `.claude.json` / `.cursor/mcp.json` for
  `--discover`.
  - `scan --path dataset --format text` (36 files, 432 servers): **0.0563 s → 0.0117 s (4.81×)**
  - `scan --path dataset --format json --output r.json`: **0.0536 s → 0.0115 s (4.66×)**
  - `scan --path dataset --format markdown --output r.md`: **0.0547 s → 0.0125 s (4.38×)**
  - `scan --discover` (HOME discovery): **0.0336 s → 0.0037 s (9.08×)**
  - `scan --path dataset/project_00/.mcp.json --format json` (one file): **0.0367 s → 0.0042 s (8.74×)**
  - `rules`: **0.0331 s → 0.0003 s (110.3×)**
  - `version` (process startup): **0.0322 s → 0.0003 s (107.3×)**
- 101 Rust tests (74 unit: masking patterns, URL parsing, JSON parser, rules MCP001–MCP009, config
  discovery, report renderers; 22 CLI end-to-end; 5 bundled `examples/` tests) replacing the v0.1.0 pytest
  suite (95 tests).
- Prebuilt static binary asset attached to the GitHub Release:
  `mcp-config-audit-x86_64-unknown-linux-musl`.

## [0.1.0] - 2026-12-29

### Added

- `mcp-config-audit scan [--path PATH ...] [--discover] [--format text|json|markdown] [--fail-on high|medium|low] [--output FILE]`
  — audits local MCP server configs (Claude Code / Claude Desktop, Cursor, VS Code, Windsurf, Cline) with
  rules `MCP001`–`MCP009`: wildcard network bind, hardcoded credential, root filesystem grant,
  auto-approval flags, shell / inline-code launch, unpinned package runner, plain HTTP endpoint, duplicate
  server definitions and credentials in URLs.
- Secret masking (token-family prefix + last 4 characters), environment-reference detection and
  placeholder filtering so no full credential is ever printed.
- `mcp-config-audit rules` and `mcp-config-audit version [--format text|json]`.
- Zero-dependency Python 3.10+ implementation with pytest suite and `examples/` demo.
