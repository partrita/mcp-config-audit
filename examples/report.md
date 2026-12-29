# MCP Config Audit Report

**Verdict:** ❌ FAIL (threshold `HIGH`) · **Scanned:** 3 file(s), 12 server(s)

| Severity | Count |
|---|---:|
| 🔴 HIGH | 9 |
| 🟠 MEDIUM | 7 |
| 🟡 LOW | 0 |
| **Total** | **16** |

## Findings

| Severity | Rule | Location | Evidence | Why | Fix |
|---|---|---|---|---|---|
| 🔴 HIGH | `MCP001` Wildcard network bind | `examples/vulnerable.mcp.json` › `mcpServers.metrics.args[2]` | `0.0.0.0` | Server 'metrics' binds to a wildcard address (0.0.0.0) with no authentication environment variable, header or auth flag detected. | Bind to 127.0.0.1 by default, or put the server behind an authenticated reverse proxy. |
| 🔴 HIGH | `MCP002` Hardcoded credential | `examples/vulnerable.mcp.json` › `mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN` | `GITHUB_PERSONAL_ACCESS_TOKEN=ghp_***0000` | Plaintext credential hardcoded in 'GITHUB_PERSONAL_ACCESS_TOKEN' for server 'github': ghp_***0000 — placeholder-like literal; replace it with an env reference. | Reference an environment variable (${VAR}) or a secret manager instead of a literal. |
| 🔴 HIGH | `MCP002` Hardcoded credential | `examples/vulnerable.mcp.json` › `mcpServers.legacy-http.headers.Authorization` | `Authorization=Bearer ***LDER` | Plaintext header credential hardcoded in 'Authorization' for server 'legacy-http': Bearer ***LDER — placeholder-like literal; replace it with an env reference. | Reference an environment variable (${VAR}) or a secret manager instead of a literal. |
| 🔴 HIGH | `MCP002` Hardcoded credential | `examples/vulnerable.mcp.json` › `mcpServers.openai-bridge.env.OPENAI_API_KEY` | `OPENAI_API_KEY=sk-***0000` | Plaintext credential hardcoded in 'OPENAI_API_KEY' for server 'openai-bridge': sk-***0000 — placeholder-like literal; replace it with an env reference. | Reference an environment variable (${VAR}) or a secret manager instead of a literal. |
| 🔴 HIGH | `MCP003` Broad filesystem root access | `examples/vulnerable.mcp.json` › `mcpServers.local-files.args[2]` | `/` | Server 'local-files' receives a filesystem root argument (/). | Scope the server to a dedicated project directory and drop root-level path arguments. |
| 🔴 HIGH | `MCP003` Broad filesystem root access | `examples/vulnerable.mcp.json` › `mcpServers.local-files.env.ALLOWED_DIR` | `ALLOWED_DIR=/` | Server 'local-files' exposes a root directory through ALLOWED_DIR=/. | Scope the server to a dedicated project directory and drop root-level path arguments. |
| 🔴 HIGH | `MCP004` Dangerous auto-approval flag | `examples/vulnerable.mcp.json` › `mcpServers.auto-coder.args[2]` | `--dangerously-skip-permissions` | Server 'auto-coder' is started with auto-approval / unsandboxed flag: --dangerously-skip-permissions. | Remove auto-approval flags and approve tool calls explicitly. |
| 🔴 HIGH | `MCP009` Credentials embedded in URL | `examples/vulnerable.mcp.json` › `mcpServers.remote-with-creds.url` | `https://mcp.example.com/api?api_key=***LDER` | Server 'remote-with-creds' embeds credentials in its URL userinfo. | Move credentials to headers or env references and rotate the exposed value. |
| 🔴 HIGH | `MCP009` Credentials embedded in URL | `examples/vulnerable.mcp.json` › `mcpServers.remote-with-creds.url` | `https://mcp.example.com/api?api_key=***LDER` | Server 'remote-with-creds' passes a credential in the URL query parameter 'api_key': ***LDER. | Move credentials to headers or env references and rotate the exposed value. |
| 🟠 MEDIUM | `MCP001` Wildcard network bind | `examples/vulnerable.mcp.json` › `mcpServers.openai-bridge.args[2]` | `0.0.0.0` | Server 'openai-bridge' binds to a wildcard address (0.0.0.0) but authentication settings are present. Confirm the exposure is intentional. | Bind to 127.0.0.1 by default, or put the server behind an authenticated reverse proxy. |
| 🟠 MEDIUM | `MCP005` Shell or inline code execution | `examples/vulnerable.mcp.json` › `mcpServers.shell-runner.command` | `bash -c node server.js` | Server 'shell-runner' is launched through a shell interpreter (bash). | Launch the server binary directly instead of wrapping it in a shell. |
| 🟠 MEDIUM | `MCP006` Unpinned package runner | `examples/duplicate/project/.mcp.json` › `mcpServers.filesystem.args` | `npx -y @modelcontextprotocol/server-filesystem /home/dev` | Server 'filesystem' runs '@modelcontextprotocol/server-filesystem' without an exact version pin (npx can resolve a different release on every start). | Pin the version (e.g. pkg@1.2.3 or pkg==1.2.3) to prevent silent supply-chain swaps. |
| 🟠 MEDIUM | `MCP006` Unpinned package runner | `examples/vulnerable.mcp.json` › `mcpServers.auto-coder.args` | `npx -y claude-code-mcp@latest --dangerously-skip-permissions` | Server 'auto-coder' runs 'claude-code-mcp@latest' without an exact version pin (npx can resolve a different release on every start). | Pin the version (e.g. pkg@1.2.3 or pkg==1.2.3) to prevent silent supply-chain swaps. |
| 🟠 MEDIUM | `MCP006` Unpinned package runner | `examples/vulnerable.mcp.json` › `mcpServers.github.args` | `npx -y @modelcontextprotocol/server-github` | Server 'github' runs '@modelcontextprotocol/server-github' without an exact version pin (npx can resolve a different release on every start). | Pin the version (e.g. pkg@1.2.3 or pkg==1.2.3) to prevent silent supply-chain swaps. |
| 🟠 MEDIUM | `MCP007` Plain HTTP remote endpoint | `examples/vulnerable.mcp.json` › `mcpServers.legacy-http.url` | `http://mcp.internal.example.com:8080/sse` | Server 'legacy-http' uses unencrypted HTTP for remote host mcp.internal.example.com. | Use HTTPS, or tunnel local servers through localhost / SSH. |
| 🟠 MEDIUM | `MCP008` Duplicate or conflicting server name | `examples/duplicate/global/.claude.json` › `mcpServers.filesystem` | `conflicting definitions` | Server 'filesystem' is defined 3 times with conflicting settings; other definitions: examples/duplicate/global/.claude.json [projects[/home/dev/projects].mcpServers.filesystem], examples/duplicate/project/.mcp.json [mcpServers.filesystem]. | Keep one definition per server name and remove stale copies. |

## Scanned files

- `examples/vulnerable.mcp.json` — 9 server(s)
- `examples/duplicate/global/.claude.json` — 2 server(s)
- `examples/duplicate/project/.mcp.json` — 1 server(s)
