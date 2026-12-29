from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_config_audit.cli import main
from mcp_config_audit.models import ServerEntry


@pytest.fixture
def run_cli(capsys):
    def _run(*args: str) -> tuple[int, str, str]:
        try:
            code = main(list(args))
        except SystemExit as exc:  # argparse --version / --help
            code = int(exc.code or 0)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


@pytest.fixture
def make_entry(tmp_path: Path):
    def _make(raw: dict, name: str = "srv", file_name: str = "mcp.json") -> ServerEntry:
        path = tmp_path / file_name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"mcpServers": {name: raw}}), encoding="utf-8")
        return ServerEntry(
            name=name,
            scope="",
            location=f"mcpServers.{name}",
            file=file_name,
            file_path=path,
            raw=raw,
        )

    return _make


@pytest.fixture
def write_config(tmp_path: Path):
    def _write(rel: str, data: dict | str) -> Path:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    return _write
