# mcp-config-audit

[![GitHub release](https://img.shields.io/github/release/partrita/mcp-config-audit?color=blue)](https://github.com/partrita/mcp-config-audit/releases)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg?logo=rust&logoColor=white)](Cargo.toml)
[![pure Rust](https://img.shields.io/badge/pure%20Rust-single%20binary-brightgreen.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

**One command to audit your local MCP (Model Context Protocol) server configs before an agent runs them.**

`mcp-config-audit` **v0.2.0 — a pure Rust rewrite (single static binary)** — produces the same findings,
reports and exit codes as v0.1.0 with byte-identical output.

<sub>v0.2.0 is a pure Rust rewrite of the v0.1.0 Python CLI (the zero-dependency Python 3.10+ baseline is
preserved at git tag `v0.1.0`). The only crate dependency is `regex` — no Python runtime, no libc, no C
compiler needed; the release asset is a statically linked x86_64 Linux musl binary.</sub>

`mcp-config-audit` scans the JSON config files your AI clients read — Claude Code / Claude Desktop, Cursor, VS Code, Windsurf, Cline — and flags the mistakes that turn a helpful MCP server into a leak: credentials committed in plaintext, `0.0.0.0` binds without auth, `--dangerously-skip-permissions`, root filesystem grants, unpinned `npx`/`uvx` packages, plain HTTP endpoints and conflicting duplicate definitions.

- **Single static binary, zero runtime dependencies** — pure Rust (only the `regex` crate at build time). No Python, no libc: `chmod +x` the release asset and run.
- **Never prints your secrets** — every credential is masked (`sk-***0000`, `Bearer ***LDER`) before it reaches any report.
- **CI ready** — `--format json|markdown|text`, `--fail-on high|medium|low` → exit code `1` on a breach.
- **Read-only** — it parses config files; it never executes a server or edits your config.

> ⚠️ Every key in `examples/` is a fake placeholder (`EXAMPLE_KEY_PLACEHOLDER`, `sk-example-NOT-REAL-0000`). Nothing in this repository is a real credential.

---

## Install

**Prebuilt static binary (Linux x86_64, musl — no libc, no Python):** download the
`mcp-config-audit-x86_64-unknown-linux-musl` asset from the
[v0.2.0 release](https://github.com/partrita/mcp-config-audit/releases/tag/v0.2.0), `chmod +x` it and run it:

```bash
curl -LO https://github.com/partrita/mcp-config-audit/releases/download/v0.2.0/mcp-config-audit-x86_64-unknown-linux-musl
chmod +x mcp-config-audit-x86_64-unknown-linux-musl
mv mcp-config-audit-x86_64-unknown-linux-musl ~/.local/bin/mcp-config-audit
mcp-config-audit scan --discover
```

**From source** (Rust 1.80+):

```bash
git clone https://github.com/partrita/mcp-config-audit && cd mcp-config-audit
cargo build --release            # target/release/mcp-config-audit
# or a static musl build:
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Quick start

```bash
# audit one file / directory
mcp-config-audit scan --path ~/.cursor/mcp.json
mcp-config-audit scan --path ./examples/duplicate

# PR-comment ready report + CI gate
mcp-config-audit scan --discover --format markdown --output mcp-audit.md --fail-on high
```

With no `--path`, `scan` automatically uses the well-known discovery locations below.
`--discover` adds them on top of explicit `--path` arguments.

### Discovered locations

| Client | Paths |
|---|---|
| Claude Code | `~/.claude.json` (global `mcpServers` **and** every `projects[*].mcpServers`), `.mcp.json`, `.claude/settings.json` |
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/Claude/claude_desktop_config.json`, `~/AppData/Roaming/Claude/claude_desktop_config.json` |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json` |
| VS Code | `~/.vscode/mcp.json`, `~/.config/Code/User/mcp.json`, `.vscode/mcp.json` (uses the `servers` key) |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Cline | `~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |

Directories passed to `--path` are walked recursively for `.mcp.json`, `mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `cline_mcp_settings.json`, `.claude.json`, `settings.json` and `*.mcp.json` (heavy folders such as `node_modules`, `.git`, `.venv` are skipped).

---

## Detection rules

| Rule | Severity | What it catches | Example |
|---|---|---|---|
| `MCP001` | HIGH / MEDIUM | Wildcard bind (`0.0.0.0`, `[::]`) with no auth config → HIGH; with auth configured → MEDIUM | `"args": ["--host", "0.0.0.0"]` |
| `MCP002` | HIGH | Plaintext API key / token / password in `env`, `headers` or CLI flags (`--api-key`, `--token`, …) | `"OPENAI_API_KEY": "sk-example-NOT-REAL-0000"` |
| `MCP003` | HIGH | Filesystem root granted as an argument or path env var (`/`, `~`, `$HOME`, `C:\`) | `"args": ["-m", "filesystem-server", "/"]` |
| `MCP004` | HIGH | Auto-approval / unsandboxed flags (`--dangerously-*`, `--yolo`, `--no-sandbox`, `--allow-all-tools`, …) | `"args": ["--dangerously-skip-permissions"]` |
| `MCP005` | MEDIUM | Server launched through a shell (`bash -c`, `powershell -enc`) or inline code (`python -c`, `node -e`) | `"command": "bash", "args": ["-c", "node server.js"]` |
| `MCP006` | MEDIUM | Unpinned package runner (`npx`, `uvx`, `bunx`, `pnpm dlx`, `pipx run`) | `npx -y @modelcontextprotocol/server-github` (no `@1.2.3`) |
| `MCP007` | MEDIUM | Remote endpoint over plain HTTP/WS (non-loopback) | `"url": "http://mcp.internal.example.com:8080/sse"` |
| `MCP008` | MEDIUM / LOW | Same server name defined more than once: conflicting → MEDIUM, identical → LOW | global + project `filesystem` with different args |
| `MCP009` | HIGH | Credentials in the URL (`https://user:pass@host`, `?api_key=…`) | `https://user:EXAMPLE_PASSWORD_PLACEHOLDER@mcp.example.com/api` |

Run `mcp-config-audit rules` to list them from the CLI.

### Secret masking

No report ever contains a full secret. Values are reduced to the token family prefix and the last four characters:

| Input | Rendered as |
|---|---|
| `sk-example-NOT-REAL-0000` | `sk-***0000` |
| `ghp_EXAMPLE_KEY_PLACEHOLDER_0000` | `ghp_***0000` |
| `Bearer EXAMPLE_TOKEN_PLACEHOLDER` | `Bearer ***LDER` |
| `https://user:pass@host/api?api_key=…` | `https://host/api?api_key=***…` (userinfo dropped) |

Values that reference the environment (`${OPENAI_API_KEY}`, `$TOKEN`, `env:TOKEN`, `Bearer ${TOKEN}`, `<API_KEY>`) are treated as safe and not flagged.

---

## Real output

Scanning the synthetic examples in this repository (`examples/vulnerable.mcp.json` + `examples/duplicate/`):

```console
$ mcp-config-audit scan --path examples/vulnerable.mcp.json --path examples/duplicate
mcp-config-audit v0.2.0
Scanned 3 config file(s), 12 server definition(s).
  - examples/vulnerable.mcp.json (9 server(s))
  - examples/duplicate/global/.claude.json (2 server(s))
  - examples/duplicate/project/.mcp.json (1 server(s))

[HIGH] MCP001 · Wildcard network bind
  where: examples/vulnerable.mcp.json › mcpServers.metrics.args[2]
  why:   Server 'metrics' binds to a wildcard address (0.0.0.0) with no authentication environment variable, header or auth flag detected.
  value: 0.0.0.0
  fix:   Bind to 127.0.0.1 by default, or put the server behind an authenticated reverse proxy.

[HIGH] MCP002 · Hardcoded credential
  where: examples/vulnerable.mcp.json › mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN
  why:   Plaintext credential hardcoded in 'GITHUB_PERSONAL_ACCESS_TOKEN' for server 'github': ghp_***0000 — placeholder-like literal; replace it with an env reference.
  value: GITHUB_PERSONAL_ACCESS_TOKEN=ghp_***0000
  fix:   Reference an environment variable (${VAR}) or a secret manager instead of a literal.

... (14 more findings)

Summary: 9 HIGH · 7 MEDIUM · 0 LOW (16 finding(s))
Result: FAIL (--fail-on HIGH)
$ echo $?
1
```

Clean config:

```console
$ mcp-config-audit scan --path examples/clean.mcp.json
mcp-config-audit v0.2.0
Scanned 1 config file(s), 4 server definition(s).
  - examples/clean.mcp.json (4 server(s))

No findings.

Summary: 0 HIGH · 0 MEDIUM · 0 LOW (0 finding(s))
Result: PASS (--fail-on HIGH)
```

Markdown (`--format markdown`, excerpt — full file in [`examples/report.md`](examples/report.md)):

| Severity | Rule | Location | Evidence | Why | Fix |
|---|---|---|---|---|---|
| 🔴 HIGH | `MCP001` Wildcard network bind | `examples/vulnerable.mcp.json` › `mcpServers.metrics.args[2]` | `0.0.0.0` | Server 'metrics' binds to a wildcard address (0.0.0.0) with no authentication environment variable, header or auth flag detected. | Bind to 127.0.0.1 by default, or put the server behind an authenticated reverse proxy. |
| 🟠 MEDIUM | `MCP007` Plain HTTP remote endpoint | `examples/vulnerable.mcp.json` › `mcpServers.legacy-http.url` | `http://mcp.internal.example.com:8080/sse` | Server 'legacy-http' uses unencrypted HTTP for remote host mcp.internal.example.com. | Use HTTPS, or tunnel local servers through localhost / SSH. |

JSON (`--format json`, excerpt — full file in [`examples/report.json`](examples/report.json)):

```json
{
  "tool": "mcp-config-audit",
  "version": "0.2.0",
  "summary": {
    "files_scanned": 3,
    "servers": 12,
    "errors": 0,
    "counts": {"HIGH": 9, "MEDIUM": 7, "LOW": 0, "total": 16},
    "fail_on": "HIGH",
    "failed": true
  },
  "findings": [
    {
      "rule_id": "MCP002",
      "severity": "HIGH",
      "title": "Hardcoded credential",
      "message": "Plaintext credential hardcoded in 'GITHUB_PERSONAL_ACCESS_TOKEN' for server 'github': ghp_***0000 — placeholder-like literal; replace it with an env reference.",
      "file": "examples/vulnerable.mcp.json",
      "location": "mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN",
      "evidence": "GITHUB_PERSONAL_ACCESS_TOKEN=ghp_***0000",
      "remediation": "Reference an environment variable (${VAR}) or a secret manager instead of a literal."
    }
  ]
}
```

Full text output: [`examples/report.txt`](examples/report.txt) · clean run: [`examples/report-clean.txt`](examples/report-clean.txt)

---

## CLI reference

```
mcp-config-audit scan [--path PATH ...] [--discover]
                      [--format text|json|markdown]
                      [--fail-on high|medium|low]
                      [--output FILE]
mcp-config-audit rules
mcp-config-audit version [--format text|json]
```

| Exit code | Meaning |
|---|---|
| `0` | No finding at or above `--fail-on` (default `high`) |
| `1` | At least one finding at or above `--fail-on` |
| `2` | A path was missing, a directory held no config files, or a config file was invalid JSON / not readable UTF-8 |

Use it in CI before an agent step:

```yaml
- name: Audit MCP config
  run: |
    curl -fsSL -o mcp-config-audit https://github.com/partrita/mcp-config-audit/releases/download/v0.2.0/mcp-config-audit-x86_64-unknown-linux-musl
    chmod +x mcp-config-audit
    ./mcp-config-audit scan --discover --fail-on high --format markdown --output mcp-audit.md
```

---

## How it works

1. **Resolve** — `--path` files/directories plus the well-known discovery locations.
2. **Parse** — `mcpServers` and VS Code `servers` blocks, including `projects[*].mcpServers` inside `~/.claude.json`.
3. **Normalise** — one `ServerEntry` per server: command, args, env, headers, url, transport.
4. **Check** — nine rules run per server, then a cross-config duplicate-name pass.
5. **Mask & report** — every message, evidence string and URL passes through the masking layer before rendering.

Project layout:

```
src/
  lib.rs        # crate root
  main.rs       # binary entry point
  cli.rs        # argparse-compatible CLI, exit codes
  config.rs     # discovery, path resolution, JSON parsing
  models.rs     # Finding / ScanResult / ServerEntry
  masking.rs    # secret patterns, placeholder detection, masking
  rules.rs      # MCP001–MCP009
  report.rs     # text / markdown / json renderers
  json.rs       # in-crate JSON parser/serializer (CPython-compatible wording)
  urlparse.rs   # CPython urlsplit/urlparse/parse_qsl semantics
  pyval.rs      # Python value semantics (str/repr/truthiness/slicing)
  pathutil.rs   # pathlib/os.path helpers
  helptext.rs   # verbatim argparse help texts / usage lines
  printable_table.rs # CPython printable-character table (repr)
tests/
  cli.rs        # 22 CLI end-to-end tests
  examples.rs   # 5 bundled-example tests
examples/       # synthetic vulnerable/clean/duplicate configs + real outputs
```

## Benchmarks — Python v0.1.0 vs Rust v0.2.0

Warm median of 3 runs, byte-identical stdout/stderr/exit code/output file verified on every run (only the
embedded version string is normalised). Synthetic corpus: 36 MCP config files across 12 project directories,
432 server definitions covering every rule family (wildcard bind, hardcoded credential, root grant,
auto-approval flag, shell/inline launch, unpinned runner, plain HTTP endpoint, credentials in URL, clean
servers), plus a HOME with `.claude.json` and `.cursor/mcp.json` for `--discover`. Scripts and raw results
live in `work/rust-migration/benchmarks/` of the workspace that built this release.

| Workload | Python v0.1.0 | Rust v0.2.0 | Speed-up |
|---|---:|---:|---:|
| `scan --path dataset --format text` (36 files, 432 servers) | 0.0563 s | 0.0117 s | **4.8×** |
| `scan --path dataset --format json --output r.json` | 0.0536 s | 0.0115 s | **4.7×** |
| `scan --path dataset --format markdown --output r.md` | 0.0547 s | 0.0125 s | **4.4×** |
| `scan --discover` (HOME discovery: `.claude.json`, `.cursor/mcp.json`) | 0.0336 s | 0.0037 s | **9.1×** |
| `scan --path dataset/project_00/.mcp.json --format json` (one file) | 0.0367 s | 0.0042 s | **8.7×** |
| `rules` | 0.0331 s | 0.0003 s | **110×** |
| `version` (process startup) | 0.0322 s | 0.0003 s | **107×** |

## Development

```bash
cargo fmt --all -- --check
cargo clippy --target x86_64-unknown-linux-musl --all-targets -- -D warnings
cargo test --locked --target x86_64-unknown-linux-musl   # 101 tests (unit + CLI + bundled examples)
bash examples/run_demo.sh   # regenerate examples/ outputs with the built binary
cargo build --release --target x86_64-unknown-linux-musl  # static binary (2.09 MB)
```

The GitHub Actions workflow is kept at [`ci/ci.yml`](ci/ci.yml): copy it to `.github/workflows/ci.yml` once the repository token has `Workflows: write` permission.


## Roadmap

- [ ] MCP config lint for `.mcp.json` JSON schema (field typos, unknown keys)
- [ ] SARIF output for GitHub code scanning
- [ ] Optional rule severity overrides via `--config .mcp-audit.toml`
- [ ] `--fix` suggestions that rewrite literal credentials to `${VAR}` references (dry-run first)
- [ ] Windows `%APPDATA%` discovery hardening

## License

MIT © 2026 Taeyoon Kim — see [LICENSE](LICENSE).
