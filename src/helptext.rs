//! Verbatim `--help` texts and usage lines (argparse wording from v0.1.0).

pub const TOP_USAGE: &str = r####"usage: mcp-config-audit [-h] [--version] {scan,rules,version} ...
"####;

pub const TOP_HELP: &str = r####"usage: mcp-config-audit [-h] [--version] {scan,rules,version} ...

Security audit for local MCP (Model Context Protocol) server configs. Zero
dependencies.

positional arguments:
  {scan,rules,version}
    scan                Scan MCP config files for risky settings
    rules               List all detection rules
    version             Print the version

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
"####;

pub const SCAN_USAGE: &str = r####"usage: mcp-config-audit scan [-h] [--path PATH] [--discover]
                             [--format {text,json,markdown}]
                             [--fail-on {high,medium,low}] [--output OUTPUT]
"####;

pub const SCAN_HELP: &str = r####"usage: mcp-config-audit scan [-h] [--path PATH] [--discover]
                             [--format {text,json,markdown}]
                             [--fail-on {high,medium,low}] [--output OUTPUT]

options:
  -h, --help            show this help message and exit
  --path PATH, -p PATH  Config file or directory to scan (repeatable).
                        Defaults to well-known discovery paths.
  --discover            Also scan well-known user/project config locations
                        (~/.claude.json, ~/.cursor/mcp.json, ...).
  --format {text,json,markdown}, -f {text,json,markdown}
                        Output format (default: text).
  --fail-on {high,medium,low}
                        Exit 1 when a finding at or above this severity exists
                        (default: high).
  --output OUTPUT, -o OUTPUT
                        Write the report to this file instead of stdout.
"####;

pub const RULES_USAGE: &str = r####"usage: mcp-config-audit rules [-h]
"####;

pub const RULES_HELP: &str = r####"usage: mcp-config-audit rules [-h]

options:
  -h, --help  show this help message and exit
"####;

pub const VERSION_USAGE: &str = r####"usage: mcp-config-audit version [-h] [--format {text,json}]
"####;

pub const VERSION_HELP: &str = r####"usage: mcp-config-audit version [-h] [--format {text,json}]

options:
  -h, --help            show this help message and exit
  --format {text,json}, -f {text,json}
"####;
