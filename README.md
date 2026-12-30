# mcp-config-audit

[![Release](https://img.shields.io/github/v/release/partrita/mcp-config-audit?sort=semver)](https://github.com/partrita/mcp-config-audit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero dependencies](https://img.shields.io/badge/runtime%20dependencies-0-success.svg)](pyproject.toml)

**One command to audit your local MCP (Model Context Protocol) server configs before an agent runs them.**

`mcp-config-audit` scans the JSON config files your AI clients read — Claude Code / Claude Desktop, Cursor, VS Code, Windsurf, Cline — and flags the mistakes that turn a helpful MCP server into a leak: credentials committed in plaintext, `0.0.0.0` binds without auth, `--dangerously-skip-permissions`, root filesystem grants, unpinned `npx`/`uvx` packages, plain HTTP endpoints and conflicting duplicate definitions.

- **Zero runtime dependencies** — pure Python standard library, Python 3.10+. Runs instantly with `uvx mcp-config-audit`.
- **Never prints your secrets** — every credential is masked (`sk-***0000`, `Bearer ***LDER`) before it reaches any report.
- **CI ready** — `--format json|markdown|text`, `--fail-on high|medium|low` → exit code `1` on a breach.
- **Read-only** — it parses config files; it never executes a server or edits your config.

> ⚠️ Every key in `examples/` is a fake placeholder (`EXAMPLE_KEY_PLACEHOLDER`, `sk-example-NOT-REAL-0000`). Nothing in this repository is a real credential.

---

## Quick start

```bash
# zero-install run
uvx mcp-config-audit scan --discover

# or install
pipx install git+https://github.com/partrita/mcp-config-audit.git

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
mcp-config-audit v0.1.0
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
mcp-config-audit v0.1.0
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
  "version": "0.1.0",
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
| `2` | A path was missing, a directory held no config files, or a config file was invalid JSON |

Use it in CI before an agent step:

```yaml
- name: Audit MCP config
  run: uvx --from git+https://github.com/partrita/mcp-config-audit.git mcp-config-audit scan --discover --fail-on high --format markdown --output mcp-audit.md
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
src/mcp_config_audit/
  cli.py        # argparse CLI, exit codes
  config.py     # discovery, path resolution, JSON parsing
  models.py     # Finding / ScanResult / ServerEntry
  masking.py    # secret patterns, placeholder detection, masking
  rules.py      # MCP001–MCP009
  report.py     # text / markdown / json renderers
tests/          # 95 pytest cases (rules, masking, config, CLI, exit codes)
examples/       # synthetic vulnerable/clean/duplicate configs + real outputs
```

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
python -m build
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
