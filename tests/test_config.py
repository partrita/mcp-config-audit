from __future__ import annotations

import pytest

from mcp_config_audit.config import (
    ConfigParseError,
    collect_from_directory,
    discover,
    load_config_file,
    resolve_paths,
)


def test_discover_user_and_project_paths(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "project"
    (home / ".cursor").mkdir(parents=True)
    (home / ".claude.json").write_text("{}", encoding="utf-8")
    (home / ".cursor" / "mcp.json").write_text("{}", encoding="utf-8")
    project.mkdir()
    (project / ".mcp.json").write_text("{}", encoding="utf-8")
    (project / ".vscode").mkdir()
    (project / ".vscode" / "mcp.json").write_text("{}", encoding="utf-8")

    found = {str(p.relative_to(tmp_path)) for p in discover(home=home, cwd=project)}
    assert found == {
        "home/.claude.json",
        "home/.cursor/mcp.json",
        "project/.mcp.json",
        "project/.vscode/mcp.json",
    }


def test_discover_ignores_missing(tmp_path):
    assert discover(home=tmp_path / "nohome", cwd=tmp_path / "noproject") == []


def test_collect_from_directory_skips_heavy_dirs(tmp_path):
    (tmp_path / "app" / ".vscode").mkdir(parents=True)
    (tmp_path / "app" / ".vscode" / "mcp.json").write_text("{}", encoding="utf-8")
    (tmp_path / "app" / "custom.mcp.json").write_text("{}", encoding="utf-8")
    for skipped in ("node_modules", ".git", "__pycache__"):
        d = tmp_path / skipped
        d.mkdir()
        (d / "mcp.json").write_text("{}", encoding="utf-8")
    found = collect_from_directory(tmp_path)
    rel = sorted(str(p.relative_to(tmp_path)) for p in found)
    assert rel == ["app/.vscode/mcp.json", "app/custom.mcp.json"]


def test_resolve_paths_file_dir_and_errors(tmp_path):
    config = tmp_path / "my-mcp.json"
    config.write_text("{}", encoding="utf-8")
    directory = tmp_path / "dir"
    directory.mkdir()
    (directory / ".mcp.json").write_text("{}", encoding="utf-8")
    empty = tmp_path / "empty"
    empty.mkdir()

    resolved, errors = resolve_paths([str(config), str(directory), str(tmp_path / "missing"), str(empty)], False)
    assert len(resolved) == 2
    assert any("path not found" in e for e in errors)
    assert any("no MCP config files found" in e for e in errors)


def test_resolve_paths_dedupes_with_discover(tmp_path):
    config = tmp_path / ".mcp.json"
    config.write_text("{}", encoding="utf-8")
    resolved, errors = resolve_paths([str(config)], False)
    again, _ = resolve_paths([str(config), str(config)], False)
    assert len(resolved) == 1 and len(again) == 1
    assert errors == []


def test_invalid_json_raises_parse_error(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigParseError) as exc:
        load_config_file(bad)
    assert "invalid JSON" in str(exc.value)


def test_non_object_root_raises(tmp_path):
    arr = tmp_path / "arr.json"
    arr.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ConfigParseError):
        load_config_file(arr)


def test_bom_is_tolerated(tmp_path):
    path = tmp_path / "bom.json"
    path.write_text('\ufeff{"mcpServers": {"s": {"command": "srv"}}}', encoding="utf-8")
    entries, _ = load_config_file(path)
    assert [e.name for e in entries] == ["s"]


def test_server_accessors_handle_missing_fields(tmp_path):
    path = tmp_path / "min.json"
    path.write_text('{"mcpServers": {"s": {"url": "https://example.com/mcp"}}}', encoding="utf-8")
    entries, _ = load_config_file(path)
    entry = entries[0]
    assert entry.command == ""
    assert entry.args == []
    assert entry.env == {}
    assert entry.headers == {}
    assert entry.url == "https://example.com/mcp"
    assert entry.transport == "http"
