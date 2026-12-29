"""Command line interface for mcp-config-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import ConfigParseError, load_config_file, resolve_paths
from .models import ConfigFile, ScanError, ScanResult, ServerEntry
from .report import exit_code_for, render, summarize
from .rules import RULES, check_entries


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-config-audit",
        description="Security audit for local MCP (Model Context Protocol) server configs. Zero dependencies.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-config-audit {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan MCP config files for risky settings")
    scan.add_argument(
        "--path",
        "-p",
        action="append",
        default=[],
        help="Config file or directory to scan (repeatable). Defaults to well-known discovery paths.",
    )
    scan.add_argument(
        "--discover",
        action="store_true",
        help="Also scan well-known user/project config locations (~/.claude.json, ~/.cursor/mcp.json, ...).",
    )
    scan.add_argument(
        "--format",
        "-f",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text).",
    )
    scan.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default="high",
        help="Exit 1 when a finding at or above this severity exists (default: high).",
    )
    scan.add_argument(
        "--output",
        "-o",
        help="Write the report to this file instead of stdout.",
    )

    sub.add_parser("rules", help="List all detection rules")

    version = sub.add_parser("version", help="Print the version")
    version.add_argument("--format", "-f", choices=["text", "json"], default="text")
    return parser


def _load_entries(resolved: list[tuple[Path, str]]) -> tuple[list[ServerEntry], list[ConfigFile], list[ScanError]]:
    entries: list[ServerEntry] = []
    files: list[ConfigFile] = []
    errors: list[ScanError] = []
    for path, display in resolved:
        try:
            file_entries, _warnings = load_config_file(path, display=display)
        except ConfigParseError as exc:
            errors.append(ScanError(file=display, message=str(exc)))
            continue
        files.append(ConfigFile(path=display, servers=len(file_entries)))
        entries.extend(file_entries)
    return entries, files, errors


def run_scan(args: argparse.Namespace) -> int:
    raw_paths = list(args.path or [])
    use_discover = bool(args.discover) or not raw_paths
    resolved, path_errors = resolve_paths(raw_paths, use_discover)

    result = ScanResult()
    for message in path_errors:
        result.errors.append(ScanError(file="<path>", message=message))

    entries, files, load_errors = _load_entries(resolved)
    result.files.extend(files)
    result.errors.extend(load_errors)

    result.findings.extend(check_entries(entries))
    result.sort_findings()

    output = render(result, args.format, args.fail_on)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
        summary = summarize(result, args.fail_on)
        counts = summary["counts"]
        print(
            f"mcp-config-audit: wrote {out_path} "
            f"({counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM, {counts['LOW']} LOW; "
            f"{'FAIL' if summary['failed'] else 'PASS'})"
        )
    else:
        sys.stdout.write(output if output.endswith("\n") else output + "\n")

    if not resolved and not result.errors:
        print("mcp-config-audit: no MCP configuration files found.", file=sys.stderr)

    return exit_code_for(result, args.fail_on)


def run_rules() -> int:
    print("Detection rules\n")
    for rule in RULES:
        print(f"{rule.rule_id}  [{rule.severity.value:<6}]  {rule.title}")
        print(f"            {rule.description}")
        print(f"            fix: {rule.remediation}")
        print()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    if args.command == "rules":
        return run_rules()
    if args.command == "version":
        if args.format == "json":
            print(f'{{"name": "mcp-config-audit", "version": "{__version__}"}}')
        else:
            print(f"mcp-config-audit {__version__}")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
