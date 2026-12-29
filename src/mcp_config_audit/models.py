"""Data models shared across the auditor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def severity_rank(severity: str | Severity) -> int:
    value = severity.value if isinstance(severity, Severity) else str(severity)
    return SEVERITY_RANK[value.upper()]


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    file: str
    location: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ScanError:
    file: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"file": self.file, "message": self.message}


@dataclass
class ConfigFile:
    path: str
    servers: int = 0


@dataclass
class ScanResult:
    files: list[ConfigFile] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)

    @property
    def server_count(self) -> int:
        return sum(f.servers for f in self.files)

    def counts(self) -> dict[str, int]:
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        counts["total"] = len(self.findings)
        return counts

    def sort_findings(self) -> None:
        self.findings.sort(
            key=lambda f: (-severity_rank(f.severity), f.rule_id, f.file, f.location)
        )


@dataclass
class ServerEntry:
    """A single MCP server definition found inside a config file."""

    name: str
    scope: str
    location: str
    file: str
    file_path: Path
    raw: dict[str, Any]

    # -- normalised accessors ------------------------------------------------
    @property
    def command(self) -> str:
        value = self.raw.get("command")
        return value if isinstance(value, str) else ""

    @property
    def args(self) -> list[str]:
        value = self.raw.get("args")
        if not isinstance(value, list):
            return []
        return [str(item) for item in value]

    @property
    def env(self) -> dict[str, str]:
        value = self.raw.get("env")
        if not isinstance(value, dict):
            return {}
        return {str(k): "" if v is None else str(v) for k, v in value.items()}

    @property
    def headers(self) -> dict[str, str]:
        value = self.raw.get("headers")
        if not isinstance(value, dict):
            return {}
        return {str(k): "" if v is None else str(v) for k, v in value.items()}

    @property
    def url(self) -> str:
        for key in ("url", "serverUrl", "httpUrl"):
            value = self.raw.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ""

    @property
    def transport(self) -> str:
        declared = str(self.raw.get("type") or self.raw.get("transport") or "").lower()
        if self.url or declared in {"http", "sse", "streamable-http", "streamablehttp"}:
            return declared or "http"
        if self.command:
            return "stdio"
        return declared or "unknown"

    def canonical(self) -> tuple[Any, ...]:
        """Comparable representation used to detect conflicting duplicates."""

        def frozen(value: Any) -> Any:
            if isinstance(value, dict):
                return tuple(sorted((str(k), frozen(v)) for k, v in value.items()))
            if isinstance(value, list):
                return tuple(frozen(v) for v in value)
            return str(value)

        return frozen(self.raw)
