"""Render scan results as text, Markdown or JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import ScanResult, severity_rank

SEVERITY_ICON = {
    "HIGH": "🔴",
    "MEDIUM": "🟠",
    "LOW": "🟡",
}

SEVERITY_LABEL = {
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}


def summarize(result: ScanResult, fail_on: str) -> dict[str, Any]:
    counts = result.counts()
    threshold = severity_rank(fail_on)
    failed = any(severity_rank(f.severity) >= threshold for f in result.findings)
    return {
        "files_scanned": len(result.files),
        "servers": result.server_count,
        "errors": len(result.errors),
        "counts": counts,
        "fail_on": fail_on.upper(),
        "failed": failed,
    }


def exit_code_for(result: ScanResult, fail_on: str) -> int:
    summary = summarize(result, fail_on)
    if summary["failed"]:
        return 1
    if result.errors:
        return 2
    return 0


def render_json(result: ScanResult, fail_on: str) -> str:
    summary = summarize(result, fail_on)
    payload = {
        "tool": "mcp-config-audit",
        "version": __version__,
        "summary": summary,
        "files": [{"path": f.path, "servers": f.servers} for f in result.files],
        "findings": [f.to_dict() for f in result.findings],
        "errors": [e.to_dict() for e in result.errors],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_text(result: ScanResult, fail_on: str) -> str:
    lines: list[str] = []
    lines.append(f"mcp-config-audit v{__version__}")
    lines.append(
        f"Scanned {len(result.files)} config file(s), {result.server_count} server definition(s)."
    )
    if result.files:
        for cfg in result.files:
            lines.append(f"  - {cfg.path} ({cfg.servers} server(s))")
    lines.append("")
    if result.findings:
        for finding in result.findings:
            lines.append(f"[{finding.severity.value}] {finding.rule_id} · {finding.title}")
            lines.append(f"  where: {finding.file} › {finding.location}")
            lines.append(f"  why:   {finding.message}")
            if finding.evidence:
                lines.append(f"  value: {finding.evidence}")
            lines.append(f"  fix:   {finding.remediation}")
            lines.append("")
    else:
        lines.append("No findings.")
        lines.append("")
    if result.errors:
        lines.append("Errors:")
        for error in result.errors:
            lines.append(f"  - {error.file}: {error.message}")
        lines.append("")
    counts = result.counts()
    summary = summarize(result, fail_on)
    lines.append(
        f"Summary: {counts['HIGH']} HIGH · {counts['MEDIUM']} MEDIUM · {counts['LOW']} LOW "
        f"({counts['total']} finding(s))"
    )
    verdict = "FAIL" if summary["failed"] else "PASS"
    lines.append(f"Result: {verdict} (--fail-on {fail_on.upper()})")
    return "\n".join(lines) + "\n"


def _escape_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ScanResult, fail_on: str) -> str:
    counts = result.counts()
    summary = summarize(result, fail_on)
    verdict = "❌ FAIL" if summary["failed"] else "✅ PASS"
    lines: list[str] = []
    lines.append("# MCP Config Audit Report")
    lines.append("")
    lines.append(f"**Verdict:** {verdict} (threshold `{fail_on.upper()}`) · "
                 f"**Scanned:** {len(result.files)} file(s), {result.server_count} server(s)")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    for name in ("HIGH", "MEDIUM", "LOW"):
        lines.append(f"| {SEVERITY_ICON[name]} {name} | {counts[name]} |")
    lines.append(f"| **Total** | **{counts['total']}** |")
    lines.append("")

    if result.findings:
        lines.append("## Findings")
        lines.append("")
        lines.append("| Severity | Rule | Location | Evidence | Why | Fix |")
        lines.append("|---|---|---|---|---|---|")
        for finding in result.findings:
            icon = SEVERITY_ICON[finding.severity.value]
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"{icon} {finding.severity.value}",
                        f"`{finding.rule_id}` {_escape_cell(finding.title)}",
                        f"`{_escape_cell(finding.file)}` › `{_escape_cell(finding.location)}`",
                        f"`{_escape_cell(finding.evidence)}`" if finding.evidence else "",
                        _escape_cell(finding.message),
                        _escape_cell(finding.remediation),
                    ]
                )
                + " |"
            )
        lines.append("")
    else:
        lines.append("No findings. 🎉")
        lines.append("")

    if result.errors:
        lines.append("## Errors")
        lines.append("")
        for error in result.errors:
            lines.append(f"- `{error.file}`: {error.message}")
        lines.append("")

    lines.append("## Scanned files")
    lines.append("")
    for cfg in result.files:
        lines.append(f"- `{cfg.path}` — {cfg.servers} server(s)")
    lines.append("")
    return "\n".join(lines)


def render(result: ScanResult, fmt: str, fail_on: str) -> str:
    if fmt == "json":
        return render_json(result, fail_on)
    if fmt == "markdown":
        return render_markdown(result, fail_on)
    return render_text(result, fail_on)
