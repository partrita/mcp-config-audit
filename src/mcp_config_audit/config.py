"""Discovery and parsing of MCP client configuration files."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .models import ServerEntry

# Well-known per-user config locations. ``~`` is expanded at discovery time.
USER_DISCOVERY_PATHS: tuple[str, ...] = (
    "~/.claude.json",
    "~/.claude/settings.json",
    "~/.cursor/mcp.json",
    "~/.vscode/mcp.json",
    "~/.codeium/windsurf/mcp_config.json",
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.config/Claude/claude_desktop_config.json",
    "~/AppData/Roaming/Claude/claude_desktop_config.json",
    "~/.config/Code/User/mcp.json",
    "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
    "~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json",
)

# Project-relative config locations searched from the current working directory.
PROJECT_DISCOVERY_PATHS: tuple[str, ...] = (
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".claude/settings.json",
)

# File names recognised when a directory is passed to ``--path``.
CONFIG_BASENAMES: frozenset[str] = frozenset(
    {
        ".mcp.json",
        "mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
        "cline_mcp_settings.json",
        ".claude.json",
        "settings.json",
    }
)

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".next",
        "target",
    }
)


class ConfigParseError(Exception):
    """Raised when a discovered/given config file is not valid JSON."""


def _server_sections(data: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """Return (scope, section_label, servers_dict) for every servers block."""
    sections: list[tuple[str, str, dict[str, Any]]] = []
    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            sections.append(("", key, block))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project_path, project in projects.items():
            if not isinstance(project, dict):
                continue
            for key in ("mcpServers", "servers"):
                block = project.get(key)
                if isinstance(block, dict):
                    sections.append(
                        (f"projects[{project_path}]", f"projects[{project_path}].{key}", block)
                    )
    return sections


def load_config_file(path: Path, display: str | None = None) -> tuple[list[ServerEntry], list[str]]:
    """Parse one config file into ServerEntry objects.

    Returns ``(entries, warnings)``. Raises ConfigParseError if the file is not
    valid JSON or does not contain a JSON object.
    """
    label = display or str(path)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ConfigParseError(f"cannot read file: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigParseError(f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise ConfigParseError("top-level JSON value is not an object")

    entries: list[ServerEntry] = []
    warnings: list[str] = []
    for scope, section_label, block in _server_sections(data):
        for name, raw in block.items():
            if not isinstance(raw, dict):
                warnings.append(f"{label}: servers.{name} is not an object; skipped")
                continue
            location = f"{section_label}.{name}"
            entries.append(
                ServerEntry(
                    name=str(name),
                    scope=scope,
                    location=location,
                    file=label,
                    file_path=path,
                    raw=raw,
                )
            )
    return entries, warnings


def _dedupe(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    result: list[Path] = []
    for path in paths:
        key = os.path.normcase(os.path.abspath(str(path)))
        if key in seen:
            continue
        seen.add(key)
        result.append(path)
    return result


def discover(home: Path | None = None, cwd: Path | None = None) -> list[Path]:
    """Return existing config files in well-known user and project locations."""
    home = home or Path(os.path.expanduser("~"))
    cwd = cwd or Path.cwd()
    candidates: list[Path] = []
    for raw in USER_DISCOVERY_PATHS:
        if raw.startswith("~/"):
            candidates.append(home / raw[2:])
        else:  # pragma: no cover - every entry starts with ~/
            candidates.append(Path(os.path.expanduser(raw)))
    for raw in PROJECT_DISCOVERY_PATHS:
        candidates.append(cwd / raw)
    return _dedupe([p for p in candidates if p.is_file()])


def collect_from_directory(directory: Path) -> list[Path]:
    """Recursively find MCP config files under a directory."""
    found: list[Path] = []
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for filename in sorted(files):
            if filename in CONFIG_BASENAMES or filename.endswith(".mcp.json"):
                found.append(Path(root) / filename)
    return _dedupe(found)


def resolve_paths(raw_paths: list[str], use_discover: bool) -> tuple[list[tuple[Path, str]], list[str]]:
    """Expand CLI paths into (file_path, display_label) pairs.

    ``use_discover`` adds the well-known discovery locations. When neither
    explicit paths nor ``use_discover`` are given the caller decides the
    default; this function only resolves what it is handed.
    """
    resolved: list[tuple[Path, str]] = []
    errors: list[str] = []
    seen: set[str] = set()

    def add(path: Path, display: str) -> None:
        key = os.path.normcase(os.path.abspath(str(path)))
        if key in seen:
            return
        seen.add(key)
        resolved.append((path, display))

    for raw in raw_paths:
        path = Path(os.path.expanduser(raw))
        if not path.exists():
            errors.append(f"path not found: {raw}")
            continue
        if path.is_dir():
            matches = collect_from_directory(path)
            if not matches:
                errors.append(f"no MCP config files found under directory: {raw}")
                continue
            for match in matches:
                try:
                    display = str(match.relative_to(Path.cwd()))
                except ValueError:
                    display = str(match)
                add(match, display)
        else:
            add(path, raw)

    if use_discover:
        for path in discover():
            add(path, str(path))

    return resolved, errors
