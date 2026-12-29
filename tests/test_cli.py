from __future__ import annotations

import json


def test_scan_text_clean_config_returns_zero(run_cli, write_config):
    path = write_config(
        "clean.mcp.json",
        {
            "mcpServers": {
                "fetch": {
                    "command": "uvx",
                    "args": ["mcp-server-fetch==2025.1.1"],
                    "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}"},
                }
            }
        },
    )
    code, out, err = run_cli("scan", "--path", str(path))
    assert code == 0
    assert "No findings" in out
    assert "PASS" in out
    assert err == ""


def test_scan_json_output_and_masking(run_cli, write_config):
    path = write_config(
        "vuln.mcp.json",
        {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                    "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_EXAMPLE_KEY_PLACEHOLDER_0000"},
                },
                "metrics": {"command": "uvx", "args": ["mcp-metrics==0.9.0", "--host", "0.0.0.0"]},
            }
        },
    )
    code, out, _ = run_cli("scan", "--path", str(path), "--format", "json")
    assert code == 1
    payload = json.loads(out)
    assert payload["tool"] == "mcp-config-audit"
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["servers"] == 2
    assert payload["summary"]["failed"] is True
    rules = sorted(f["rule_id"] for f in payload["findings"])
    assert rules == ["MCP001", "MCP002", "MCP006"]
    assert "PLACEHOLDER" not in out
    assert "ghp_***0000" in out
    # every finding is fully populated
    for finding in payload["findings"]:
        for key in ("rule_id", "severity", "title", "message", "file", "location", "evidence", "remediation"):
            assert finding[key] != ""


def test_scan_markdown_output(run_cli, write_config):
    path = write_config(
        "md.mcp.json",
        {"mcpServers": {"shell": {"command": "bash", "args": ["-c", "node server.js"]}}},
    )
    code, out, _ = run_cli("scan", "--path", str(path), "--format", "markdown")
    assert code == 0  # MEDIUM only, threshold is HIGH by default
    assert "# MCP Config Audit Report" in out
    assert "| Severity | Rule | Location | Evidence | Why | Fix |" in out
    assert "MCP005" in out
    assert "🟠 MEDIUM" in out
    assert "✅ PASS" in out


def test_fail_on_thresholds(run_cli, write_config):
    medium_only = write_config(
        "medium.mcp.json",
        {"mcpServers": {"shell": {"command": "bash", "args": ["-c", "node server.js"]}}},
    )
    assert run_cli("scan", "--path", str(medium_only))[0] == 0
    assert run_cli("scan", "--path", str(medium_only), "--fail-on", "medium")[0] == 1

    low_only = write_config(
        "low.mcp.json",
        {"mcpServers": {"dup": {"command": "uvx", "args": ["pkg==1.0.0"]}}},
    )
    # duplicate LOW requires two definitions; build them from two files
    second = write_config(
        "low2.mcp.json",
        {"mcpServers": {"dup": {"command": "uvx", "args": ["pkg==1.0.0"]}}},
    )
    code, out, _ = run_cli(
        "scan", "--path", str(low_only), "--path", str(second), "--fail-on", "low", "--format", "json"
    )
    assert code == 1
    payload = json.loads(out)
    assert any(f["rule_id"] == "MCP008" and f["severity"] == "LOW" for f in payload["findings"])


def test_multiple_paths_and_directory_scan(run_cli, tmp_path, write_config):
    write_config(
        "a/.mcp.json",
        {"mcpServers": {"filesystem": {"command": "npx", "args": ["pkg@1.0.0", "/home/dev/projects"]}}},
    )
    write_config(
        "b/.mcp.json",
        {"mcpServers": {"filesystem": {"command": "npx", "args": ["pkg@2.0.0", "/home/dev"]}}},
    )
    code, out, _ = run_cli("scan", "--path", str(tmp_path / "a"), "--path", str(tmp_path / "b"), "--format", "json")
    payload = json.loads(out)
    assert payload["summary"]["files_scanned"] == 2
    assert payload["summary"]["servers"] == 2
    assert any(f["rule_id"] == "MCP008" for f in payload["findings"])
    assert code == 0


def test_output_file_written_and_summary_printed(run_cli, tmp_path, write_config):
    path = write_config(
        "out.mcp.json",
        {"mcpServers": {"m": {"command": "uvx", "args": ["m==1.0.0", "--host", "0.0.0.0"]}}},
    )
    out_file = tmp_path / "reports" / "audit.md"
    code, out, _ = run_cli("scan", "--path", str(path), "--format", "markdown", "--output", str(out_file))
    assert code == 1
    assert out_file.is_file()
    content = out_file.read_text(encoding="utf-8")
    assert "# MCP Config Audit Report" in content
    assert "MCP001" in content
    assert "wrote" in out
    assert "FAIL" in out


def test_missing_path_exits_2(run_cli, tmp_path):
    code, out, _ = run_cli("scan", "--path", str(tmp_path / "does-not-exist.json"), "--format", "json")
    assert code == 2
    payload = json.loads(out)
    assert payload["errors"]
    assert payload["summary"]["failed"] is False


def test_invalid_json_reported_as_error_exit_2(run_cli, write_config):
    bad = write_config("broken.json", "{ this is not json")
    code, out, _ = run_cli("scan", "--path", str(bad), "--format", "json")
    assert code == 2
    payload = json.loads(out)
    assert payload["errors"][0]["message"].startswith("invalid JSON")


def test_invalid_json_with_high_finding_in_other_file_exits_1(run_cli, write_config):
    bad = write_config("broken.json", "{ nope")
    good = write_config(
        "good.json",
        {"mcpServers": {"m": {"command": "uvx", "args": ["m==1.0.0", "--host", "0.0.0.0"]}}},
    )
    code, out, _ = run_cli("scan", "--path", str(bad), "--path", str(good), "--format", "json")
    assert code == 1
    payload = json.loads(out)
    assert payload["errors"] and payload["summary"]["failed"] is True


def test_discover_uses_home_and_redacts(run_cli, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".claude.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "leak": {
                        "command": "npx",
                        "args": ["-y", "leaky-mcp"],
                        "env": {"OPENAI_API_KEY": "sk-example-NOT-REAL-0000"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    code, out, _ = run_cli("scan", "--discover", "--format", "json")
    assert code == 1
    payload = json.loads(out)
    assert payload["summary"]["files_scanned"] >= 1
    assert payload["findings"]
    assert "NOT-REAL-0000" not in out
    assert "sk-***0000" in out


def test_default_without_paths_uses_discovery(run_cli, tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"x": {"command": "bash", "args": ["-c", "echo hi"]}}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    code, out, _ = run_cli("scan", "--format", "json")
    payload = json.loads(out)
    assert payload["summary"]["files_scanned"] == 1
    assert any(f["rule_id"] == "MCP005" for f in payload["findings"])
    assert code == 0


def test_rules_command_lists_all_rules(run_cli):
    code, out, _ = run_cli("rules")
    assert code == 0
    for rule_id in ("MCP001", "MCP002", "MCP003", "MCP004", "MCP005", "MCP006", "MCP007", "MCP008", "MCP009"):
        assert rule_id in out


def test_version_command_and_flag(run_cli):
    code, out, _ = run_cli("version")
    assert code == 0 and "mcp-config-audit 0.1.0" in out
    code, out, _ = run_cli("version", "--format", "json")
    assert json.loads(out)["version"] == "0.1.0"
    code, out, _ = run_cli("--version")
    assert "0.1.0" in out
