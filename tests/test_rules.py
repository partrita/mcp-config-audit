from __future__ import annotations

import json

import pytest

from mcp_config_audit.config import load_config_file
from mcp_config_audit.models import ServerEntry, Severity
from mcp_config_audit.rules import (
    check_broad_root,
    check_dangerous_flags,
    check_duplicate_names,
    check_entries,
    check_hardcoded_credentials,
    check_plain_http,
    check_shell_execution,
    check_unpinned_package,
    check_url_credentials,
    check_wildcard_bind,
    is_pinned_spec,
)


def ids(findings):
    return [f.rule_id for f in findings]


# --- MCP001 wildcard bind ---------------------------------------------------


def test_wildcard_bind_without_auth_is_high(make_entry):
    entry = make_entry({"command": "uvx", "args": ["mcp-metrics==0.9.0", "--host", "0.0.0.0"]})
    findings = check_wildcard_bind(entry)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "0.0.0.0" in findings[0].evidence


def test_wildcard_bind_with_auth_is_medium(make_entry):
    entry = make_entry(
        {
            "command": "uvx",
            "args": ["mcp-bridge==1.0.0", "--host=::"],
            "env": {"BRIDGE_API_KEY": "${BRIDGE_API_KEY}"},
        }
    )
    findings = check_wildcard_bind(entry)
    assert [f.severity for f in findings] == [Severity.MEDIUM]


def test_wildcard_bind_ignores_loopback(make_entry):
    entry = make_entry({"command": "uvx", "args": ["mcp-metrics==0.9.0", "--host", "127.0.0.1"]})
    assert check_wildcard_bind(entry) == []


def test_wildcard_bind_detects_ipv6_wildcard_but_not_loopback(make_entry):
    assert check_wildcard_bind(make_entry({"command": "srv", "args": ["--bind", "[::]"]}))
    assert check_wildcard_bind(make_entry({"command": "srv", "args": ["--bind", "[::1]"]})) == []


def test_wildcard_bind_in_env(make_entry):
    entry = make_entry({"command": "srv", "env": {"HOST": "0.0.0.0"}})
    findings = check_wildcard_bind(entry)
    assert findings and findings[0].location.endswith(".env.HOST")


# --- MCP002 hardcoded credentials -------------------------------------------


def test_env_literal_secret_flagged_and_masked(make_entry):
    entry = make_entry(
        {"command": "npx", "args": ["pkg@1.0.0"], "env": {"OPENAI_API_KEY": "sk-example-NOT-REAL-0000"}}
    )
    findings = check_hardcoded_credentials(entry)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "sk-***0000" in findings[0].evidence
    assert "NOT-REAL-0000" not in findings[0].message
    assert "NOT-REAL-0000" not in findings[0].evidence


def test_env_reference_is_clean(make_entry):
    entry = make_entry({"command": "srv", "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}"}})
    assert check_hardcoded_credentials(entry) == []


def test_env_non_secret_name_keeps_max_tokens_clean(make_entry):
    entry = make_entry({"command": "srv", "env": {"MAX_TOKENS": "4096", "TOKENIZERS_PARALLELISM": "false"}})
    assert check_hardcoded_credentials(entry) == []


def test_env_value_with_token_pattern_under_innocent_key(make_entry):
    entry = make_entry({"command": "srv", "env": {"DEBUG_NOTE": "sk-zz-zz-zz-zz-zz-zz-zz-zz"}})
    findings = check_hardcoded_credentials(entry)
    assert len(findings) == 1
    assert "zz-zz-zz" not in findings[0].message


def test_placeholder_token_under_innocent_key_is_ignored(make_entry):
    entry = make_entry({"command": "srv", "env": {"DEBUG_NOTE": "sk-example-NOT-REAL-0000"}})
    assert check_hardcoded_credentials(entry) == []


def test_authorization_header_flagged(make_entry):
    entry = make_entry(
        {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer EXAMPLE_TOKEN_PLACEHOLDER"}}
    )
    findings = check_hardcoded_credentials(entry)
    assert len(findings) == 1
    assert "Bearer ***LDER" in findings[0].evidence
    assert "PLACEHOLDER" not in findings[0].evidence


def test_authorization_header_with_reference_is_clean(make_entry):
    entry = make_entry({"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer ${REMOTE_TOKEN}"}})
    assert check_hardcoded_credentials(entry) == []


@pytest.mark.parametrize(
    "args",
    [
        ["--api-key", "sk-example-NOT-REAL-0000"],
        ["--api-key=sk-example-NOT-REAL-0000"],
        ["--token", "EXAMPLE_TOKEN_PLACEHOLDER"],
    ],
)
def test_cli_flag_credentials_flagged(make_entry, args):
    entry = make_entry({"command": "srv", "args": args})
    findings = check_hardcoded_credentials(entry)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "NOT-REAL" not in findings[0].evidence


def test_cli_flag_with_env_reference_is_clean(make_entry):
    entry = make_entry({"command": "srv", "args": ["--api-key", "${MY_API_KEY}"]})
    assert check_hardcoded_credentials(entry) == []


# --- MCP003 broad root ------------------------------------------------------


@pytest.mark.parametrize("root", ["/", "~", "~/", "$HOME", "C:\\", "C:/", "c:\\"])
def test_broad_root_args(make_entry, root):
    entry = make_entry({"command": "srv", "args": ["--root", root]})
    findings = check_broad_root(entry)
    assert findings and findings[0].severity == Severity.HIGH


def test_broad_root_equals_form(make_entry):
    entry = make_entry({"command": "srv", "args": ["--root=/"]})
    assert len(check_broad_root(entry)) == 1


def test_scoped_path_is_not_root(make_entry):
    entry = make_entry({"command": "srv", "args": ["--root", "/home/dev/projects/notes"]})
    assert check_broad_root(entry) == []


def test_broad_root_env(make_entry):
    entry = make_entry({"command": "srv", "env": {"ALLOWED_DIR": "/"}})
    findings = check_broad_root(entry)
    assert len(findings) == 1
    assert findings[0].location.endswith(".env.ALLOWED_DIR")


# --- MCP004 dangerous flags -------------------------------------------------


@pytest.mark.parametrize(
    "flag",
    [
        "--dangerously-skip-permissions",
        "--yolo",
        "--auto-approve",
        "--allow-all-tools",
        "--no-sandbox",
        "--dangerously-bypass-approvals-and-sandbox",
    ],
)
def test_dangerous_flags(make_entry, flag):
    entry = make_entry({"command": "srv", "args": [flag]})
    findings = check_dangerous_flags(entry)
    assert findings and findings[0].severity == Severity.HIGH


def test_safe_flags_are_ignored(make_entry):
    entry = make_entry({"command": "srv", "args": ["--port", "3000", "--verbose"]})
    assert check_dangerous_flags(entry) == []


# --- MCP005 shell / inline code ---------------------------------------------


def test_shell_command_flagged_medium(make_entry):
    entry = make_entry({"command": "/bin/bash", "args": ["-c", "node server.js"]})
    findings = check_shell_execution(entry)
    assert [f.severity for f in findings] == [Severity.MEDIUM]
    assert "bash" in findings[0].message


def test_inline_python_flagged(make_entry):
    entry = make_entry({"command": "python3", "args": ["-c", "import os; print(os.getcwd())"]})
    findings = check_shell_execution(entry)
    assert len(findings) == 1
    assert findings[0].location.endswith(".args[0]")


def test_normal_python_module_is_clean(make_entry):
    entry = make_entry({"command": "python", "args": ["-m", "mcp_server_filesystem", "/tmp/x"]})
    assert check_shell_execution(entry) == []


# --- MCP006 unpinned runner -------------------------------------------------


@pytest.mark.parametrize(
    "spec,pinned",
    [
        ("@modelcontextprotocol/server-github", False),
        ("@modelcontextprotocol/server-github@1.2.3", True),
        ("claude-code-mcp@latest", False),
        ("claude-code-mcp@2.0.1", True),
        ("mcp-server-fetch==2025.1.1", True),
        ("mcp-server-fetch==2025.*", False),
        ("mcp-server-fetch>=1.0", False),
        ("server@^1.2.3", False),
        ("server", False),
    ],
)
def test_is_pinned_spec(spec, pinned):
    assert is_pinned_spec(spec) is pinned


def test_npx_unpinned_flagged(make_entry):
    entry = make_entry({"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]})
    findings = check_unpinned_package(entry)
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM


def test_npx_pinned_is_clean(make_entry):
    entry = make_entry({"command": "npx", "args": ["-y", "pkg@1.2.3"]})
    assert check_unpinned_package(entry) == []


def test_uvx_unpinned_flagged(make_entry):
    entry = make_entry({"command": "uvx", "args": ["mcp-server-fetch"]})
    assert len(check_unpinned_package(entry)) == 1


def test_uvx_with_from_pinned_clean(make_entry):
    entry = make_entry({"command": "uvx", "args": ["--from", "mcp-server-fetch==1.0.0", "fetch"]})
    assert check_unpinned_package(entry) == []


def test_pnpm_dlx_unpinned(make_entry):
    entry = make_entry({"command": "pnpm", "args": ["dlx", "some-mcp-server"]})
    assert len(check_unpinned_package(entry)) == 1


def test_regular_command_not_runner(make_entry):
    entry = make_entry({"command": "node", "args": ["server.js"]})
    assert check_unpinned_package(entry) == []


# --- MCP007 plain http ------------------------------------------------------


def test_plain_http_remote_flagged(make_entry):
    entry = make_entry({"url": "http://mcp.internal.example.com:8080/sse"})
    findings = check_plain_http(entry)
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM


def test_plain_http_localhost_clean(make_entry):
    entry = make_entry({"url": "http://localhost:8765/mcp"})
    assert check_plain_http(entry) == []


def test_https_remote_clean(make_entry):
    entry = make_entry({"url": "https://mcp.example.com/mcp"})
    assert check_plain_http(entry) == []


# --- MCP009 URL credentials -------------------------------------------------


def test_url_userinfo_flagged_and_redacted(make_entry):
    entry = make_entry({"url": "https://user:EXAMPLE_PASSWORD_PLACEHOLDER@mcp.example.com/api"})
    findings = check_url_credentials(entry)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "EXAMPLE_PASSWORD_PLACEHOLDER" not in findings[0].evidence
    assert "user" not in findings[0].evidence


def test_url_query_secret_flagged_and_masked(make_entry):
    entry = make_entry({"url": "https://mcp.example.com/api?api_key=EXAMPLE_KEY_PLACEHOLDER&mode=fast"})
    findings = check_url_credentials(entry)
    assert len(findings) == 1
    assert "api_key=***LDER" in findings[0].evidence
    assert "mode=fast" in findings[0].evidence


def test_url_query_reference_clean(make_entry):
    entry = make_entry({"url": "https://mcp.example.com/api?api_key=${API_KEY}"})
    assert check_url_credentials(entry) == []


# --- MCP008 duplicates ------------------------------------------------------


def test_identical_duplicates_low(make_entry):
    first = make_entry({"command": "uvx", "args": ["pkg==1.0.0"]}, file_name="a.json")
    second = make_entry({"command": "uvx", "args": ["pkg==1.0.0"]}, file_name="b.json")
    findings = check_duplicate_names([first, second])
    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW


def test_conflicting_duplicates_medium(make_entry):
    first = make_entry({"command": "uvx", "args": ["pkg==1.0.0"]}, file_name="a.json")
    second = make_entry({"command": "uvx", "args": ["pkg==2.0.0"]}, file_name="b.json")
    findings = check_duplicate_names([first, second])
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert "b.json" in findings[0].message


def test_unique_names_no_duplicate_findings(make_entry):
    first = make_entry({"command": "uvx", "args": ["a==1.0.0"]}, name="alpha")
    second = make_entry({"command": "uvx", "args": ["b==1.0.0"]}, name="beta")
    assert check_duplicate_names([first, second]) == []


# --- integration through load_config_file -----------------------------------


def test_check_entries_over_loaded_file(write_config):
    path = write_config(
        "mcp.json",
        {
            "mcpServers": {
                "bad": {
                    "command": "bash",
                    "args": ["-c", "run", "--dangerously-skip-permissions"],
                    "env": {"GITHUB_TOKEN": "ghp_EXAMPLE_KEY_PLACEHOLDER_0000"},
                }
            }
        },
    )
    entries, warnings = load_config_file(path)
    assert warnings == []
    findings = check_entries(entries)
    assert sorted(set(ids(findings))) == ["MCP002", "MCP004", "MCP005"]
    for finding in findings:
        assert "PLACEHOLDER" not in finding.evidence
        assert "PLACEHOLDER" not in finding.message


def test_vscode_servers_key_is_loaded(write_config):
    path = write_config(
        ".vscode/mcp.json",
        {"servers": {"fetch": {"type": "stdio", "command": "uvx", "args": ["mcp-server-fetch==1.0.0"]}}},
    )
    entries, _ = load_config_file(path)
    assert [e.name for e in entries] == ["fetch"]
    assert entries[0].transport == "stdio"


def test_claude_json_projects_are_flattened(write_config):
    path = write_config(
        ".claude.json",
        {
            "mcpServers": {"global-srv": {"command": "uvx", "args": ["a==1.0.0"]}},
            "projects": {
                "/home/dev/app": {
                    "mcpServers": {"app-srv": {"command": "uvx", "args": ["b==1.0.0"]}}
                }
            },
        },
    )
    entries, _ = load_config_file(path)
    assert [e.name for e in entries] == ["global-srv", "app-srv"]
    assert entries[1].scope == "projects[/home/dev/app]"
    assert entries[1].location.startswith("projects[")


def test_non_object_server_entry_warns(write_config):
    path = write_config("mcp.json", {"mcpServers": {"bad": "not-a-dict", "ok": {"command": "srv"}}})
    entries, warnings = load_config_file(path)
    assert [e.name for e in entries] == ["ok"]
    assert warnings and "bad" in warnings[0]


def test_duplicate_name_across_loaded_configs(tmp_path, write_config):
    a = write_config("a/mcp.json", {"mcpServers": {"fs": {"command": "npx", "args": ["pkg@1.0.0"]}}})
    b = write_config("b/mcp.json", {"mcpServers": {"fs": {"command": "npx", "args": ["pkg@2.0.0"]}}})
    entries_a, _ = load_config_file(a, display="a/mcp.json")
    entries_b, _ = load_config_file(b, display="b/mcp.json")
    findings = check_duplicate_names(entries_a + entries_b)
    assert len(findings) == 1 and findings[0].rule_id == "MCP008"


def test_entry_canonical_is_stable(make_entry):
    raw = json.loads('{"command": "srv", "env": {"A": "1", "B": "2"}}')
    entry = make_entry(raw)
    assert entry.canonical() == entry.canonical()
    other = ServerEntry(name="x", scope="", location="", file="f", file_path=entry.file_path, raw=raw)
    assert entry.canonical() == other.canonical()
