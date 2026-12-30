//! Command-line interface for mcp-config-audit (argparse-compatible behaviour:
//! same options, help texts, error messages and exit codes as v0.1.0).
//! Deliberate difference: long options must be spelled out in full (argparse's
//! unambiguous-prefix abbreviation is not supported).

use std::fs;
use std::io::Write;

use crate::config::{load_config_file, resolve_paths};
use crate::helptext::{
    RULES_HELP, RULES_USAGE, SCAN_HELP, SCAN_USAGE, TOP_HELP, TOP_USAGE, VERSION_HELP,
    VERSION_USAGE,
};
use crate::models::{ConfigFile, ScanError, ScanResult};
use crate::pathutil::display_path;
use crate::pyval::py_repr_str;
use crate::report::{exit_code_for, render, summarize};
use crate::rules::{check_entries, RULES};
use crate::{TOOL_NAME, VERSION};

pub const EXIT_OK: i32 = 0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum OptKind {
    Flag,
    Value,
    Choice(&'static [&'static str]),
}

struct OptSpec {
    /// argparse action name used in error messages, e.g. "--format/-f".
    display: &'static str,
    long: &'static str,
    short: Option<char>,
    kind: OptKind,
}

const FORMATS_SCAN: &[&str] = &["text", "json", "markdown"];
const FAIL_ON: &[&str] = &["high", "medium", "low"];
const FORMATS_VERSION: &[&str] = &["text", "json"];

const SCAN_OPTS: &[OptSpec] = &[
    OptSpec {
        display: "--path/-p",
        long: "--path",
        short: Some('p'),
        kind: OptKind::Value,
    },
    OptSpec {
        display: "--discover",
        long: "--discover",
        short: None,
        kind: OptKind::Flag,
    },
    OptSpec {
        display: "--format/-f",
        long: "--format",
        short: Some('f'),
        kind: OptKind::Choice(FORMATS_SCAN),
    },
    OptSpec {
        display: "--fail-on",
        long: "--fail-on",
        short: None,
        kind: OptKind::Choice(FAIL_ON),
    },
    OptSpec {
        display: "--output/-o",
        long: "--output",
        short: Some('o'),
        kind: OptKind::Value,
    },
];

const VERSION_OPTS: &[OptSpec] = &[OptSpec {
    display: "--format/-f",
    long: "--format",
    short: Some('f'),
    kind: OptKind::Choice(FORMATS_VERSION),
}];

const RULES_OPTS: &[OptSpec] = &[];

struct SubFlow {
    msg: Option<String>,
    unrecognized: Option<Vec<String>>,
    help: Option<&'static str>,
}

impl SubFlow {
    fn error(msg: String) -> SubFlow {
        SubFlow {
            msg: Some(msg),
            unrecognized: None,
            help: None,
        }
    }
    fn unrecognized(items: Vec<String>) -> SubFlow {
        SubFlow {
            msg: None,
            unrecognized: Some(items),
            help: None,
        }
    }
    fn help(text: &'static str) -> SubFlow {
        SubFlow {
            msg: None,
            unrecognized: None,
            help: Some(text),
        }
    }
}

fn is_negative_number(tok: &str) -> bool {
    let Some(body) = tok.strip_prefix('-') else {
        return false;
    };
    if !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some((int_part, frac)) = body.split_once('.') {
        return int_part.bytes().all(|b| b.is_ascii_digit())
            && !frac.is_empty()
            && frac.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn looks_like_option(tok: &str) -> bool {
    tok.starts_with('-') && tok != "-" && !is_negative_number(tok) && !tok.contains(' ')
}

#[derive(Debug, Clone)]
enum TokenClass {
    /// A positional argument (pattern 'A').
    Positional,
    /// The `--` end-of-options marker (pattern '-').
    DashDash,
    /// A known option: (spec index, explicit argument if attached).
    /// Index usize::MAX is the help action.
    Option(usize, Option<String>),
    /// An unknown option-looking token (pattern 'O').
    UnknownOption,
}

fn classify(tok: &str, opts: &[OptSpec]) -> TokenClass {
    if tok == "--" {
        return TokenClass::DashDash;
    }
    if tok.is_empty() {
        return TokenClass::Positional;
    }
    if !tok.starts_with('-') {
        return TokenClass::Positional;
    }
    // exact match against known option strings
    if tok == "-h" || tok == "--help" {
        return TokenClass::Option(usize::MAX, None); // help sentinel
    }
    for (idx, spec) in opts.iter().enumerate() {
        if tok == spec.long {
            return TokenClass::Option(idx, None);
        }
        if let Some(c) = spec.short {
            if tok == format!("-{}", c) {
                return TokenClass::Option(idx, None);
            }
        }
    }
    if tok.chars().count() == 1 {
        // "-" alone
        return TokenClass::Positional;
    }
    // option before '='
    if let Some((left, right)) = tok.split_once('=') {
        if left == "-h" || left == "--help" {
            return TokenClass::Option(usize::MAX, Some(right.to_string()));
        }
        for (idx, spec) in opts.iter().enumerate() {
            if left == spec.long {
                return TokenClass::Option(idx, Some(right.to_string()));
            }
            if let Some(c) = spec.short {
                if left == format!("-{}", c) {
                    return TokenClass::Option(idx, Some(right.to_string()));
                }
            }
        }
    }
    // single-dash short option with attached argument: -fjson
    let chars: Vec<char> = tok.chars().collect();
    if chars.len() >= 2 && chars[1] != '-' {
        let prefix: String = chars[..2].iter().collect();
        let rest: String = chars[2..].iter().collect();
        if prefix == "-h" {
            return TokenClass::Option(usize::MAX, Some(rest));
        }
        for (idx, spec) in opts.iter().enumerate() {
            if let Some(c) = spec.short {
                if prefix == format!("-{}", c) {
                    return TokenClass::Option(idx, Some(rest));
                }
            }
        }
    }
    if is_negative_number(tok) || tok.contains(' ') {
        return TokenClass::Positional;
    }
    TokenClass::UnknownOption
}

struct ScanArgs {
    paths: Vec<String>,
    discover: bool,
    format: String,
    fail_on: String,
    output: Option<String>,
}

struct VersionArgs {
    format: String,
}

fn scan_defaults() -> ScanArgs {
    ScanArgs {
        paths: Vec::new(),
        discover: false,
        format: "text".to_string(),
        fail_on: "high".to_string(),
        output: None,
    }
}

fn version_defaults() -> VersionArgs {
    VersionArgs {
        format: "text".to_string(),
    }
}

/// Parse one subcommand's arguments (no positional arguments besides help).
fn parse_no_positionals<T>(
    args: &[String],
    opts: &[OptSpec],
    help: &'static str,
    mut apply: impl FnMut(&mut T, usize, Option<String>) -> Result<(), String>,
    defaults: T,
) -> Result<T, SubFlow> {
    let mut state = defaults;
    let mut extras: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        match classify(tok, opts) {
            TokenClass::DashDash => {
                // No positional actions here, so argparse leaves the `--` marker in extras.
                extras.push(tok.to_string());
                extras.extend(args[i + 1..].iter().cloned());
                break;
            }
            TokenClass::Positional | TokenClass::UnknownOption => {
                extras.push(tok.to_string());
                i += 1;
            }
            TokenClass::Option(usize::MAX, explicit) => {
                // -h / --help
                if let Some(exp) = explicit {
                    if !exp.is_empty() && (tok.contains('=') || exp.starts_with('-')) {
                        return Err(SubFlow::error(format!(
                            "argument -h/--help: ignored explicit argument {}",
                            py_repr_str(&exp)
                        )));
                    }
                }
                return Err(SubFlow::help(help));
            }
            TokenClass::Option(idx, explicit) => {
                let spec = &opts[idx];
                match spec.kind {
                    OptKind::Flag => {
                        if let Some(exp) = explicit {
                            return Err(SubFlow::error(format!(
                                "argument {}: ignored explicit argument {}",
                                spec.display,
                                py_repr_str(&exp)
                            )));
                        }
                        if let Err(msg) = apply(&mut state, idx, None) {
                            return Err(SubFlow::error(msg));
                        }
                        i += 1;
                    }
                    OptKind::Value | OptKind::Choice(_) => {
                        let (value, next) = if let Some(exp) = explicit {
                            (exp, i + 1)
                        } else {
                            match args.get(i + 1) {
                                Some(next_tok)
                                    if matches!(
                                        classify(next_tok, opts),
                                        TokenClass::Positional
                                    ) =>
                                {
                                    (next_tok.clone(), i + 2)
                                }
                                _ => {
                                    return Err(SubFlow::error(format!(
                                        "argument {}: expected one argument",
                                        spec.display
                                    )));
                                }
                            }
                        };
                        if let OptKind::Choice(choices) = spec.kind {
                            if !choices.contains(&value.as_str()) {
                                return Err(SubFlow::error(format!(
                                    "argument {}: invalid choice: {} (choose from {})",
                                    spec.display,
                                    py_repr_str(&value),
                                    choices.join(", ")
                                )));
                            }
                        }
                        if let Err(msg) = apply(&mut state, idx, Some(value)) {
                            return Err(SubFlow::error(msg));
                        }
                        i = next;
                    }
                }
            }
        }
    }
    if !extras.is_empty() {
        return Err(SubFlow::unrecognized(extras));
    }
    Ok(state)
}

fn apply_scan(args: &mut ScanArgs, idx: usize, value: Option<String>) -> Result<(), String> {
    match idx {
        0 => args.paths.push(value.unwrap_or_default()),
        1 => args.discover = true,
        2 => args.format = value.unwrap_or_default(),
        3 => args.fail_on = value.unwrap_or_default(),
        4 => args.output = Some(value.unwrap_or_default()),
        _ => {}
    }
    Ok(())
}

fn apply_version(args: &mut VersionArgs, idx: usize, value: Option<String>) -> Result<(), String> {
    if idx == 0 {
        args.format = value.unwrap_or_default();
    }
    Ok(())
}

fn load_entries(
    resolved: &[(String, String)],
) -> (
    Vec<crate::models::ServerEntry>,
    Vec<ConfigFile>,
    Vec<ScanError>,
) {
    let mut entries = Vec::new();
    let mut files = Vec::new();
    let mut errors = Vec::new();
    for (path, display) in resolved {
        match load_config_file(path, Some(display)) {
            Ok((file_entries, _warnings)) => {
                files.push(ConfigFile {
                    path: display.clone(),
                    servers: file_entries.len(),
                });
                entries.extend(file_entries);
            }
            Err(message) => errors.push(ScanError {
                file: display.clone(),
                message,
            }),
        }
    }
    (entries, files, errors)
}

fn run_scan(args: &ScanArgs) -> i32 {
    let raw_paths = args.paths.clone();
    let use_discover = args.discover || raw_paths.is_empty();
    let (resolved, path_errors) = resolve_paths(&raw_paths, use_discover);

    let mut result = ScanResult::default();
    for message in path_errors {
        result.errors.push(ScanError {
            file: "<path>".to_string(),
            message,
        });
    }

    let (entries, files, load_errors) = load_entries(&resolved);
    result.files.extend(files);
    result.errors.extend(load_errors);

    result.findings.extend(check_entries(&entries));
    result.sort_findings();

    let output = render(&result, &args.format, &args.fail_on);
    match &args.output {
        Some(raw_out) => {
            let out_path = display_path(raw_out);
            let parent = match out_path.rfind('/') {
                Some(idx) => {
                    if idx == 0 {
                        "/".to_string()
                    } else {
                        out_path[..idx].to_string()
                    }
                }
                None => ".".to_string(),
            };
            let _ = fs::create_dir_all(&parent);
            let _ = fs::write(&out_path, output.as_bytes());
            let summary = summarize(&result, &args.fail_on);
            println!(
                "mcp-config-audit: wrote {} ({} HIGH, {} MEDIUM, {} LOW; {})",
                out_path,
                summary.count("HIGH"),
                summary.count("MEDIUM"),
                summary.count("LOW"),
                if summary.failed { "FAIL" } else { "PASS" }
            );
        }
        None => {
            let text = if output.ends_with('\n') {
                output
            } else {
                format!("{}\n", output)
            };
            let mut stdout = std::io::stdout();
            let _ = stdout.write_all(text.as_bytes());
            let _ = stdout.flush();
        }
    }

    if resolved.is_empty() && result.errors.is_empty() {
        eprintln!("mcp-config-audit: no MCP configuration files found.");
    }

    exit_code_for(&result, &args.fail_on)
}

fn run_rules() -> i32 {
    let mut out = String::new();
    out.push_str("Detection rules\n\n");
    for rule in RULES {
        out.push_str(&format!(
            "{}  [{:<6}]  {}\n",
            rule.rule_id,
            rule.severity.value(),
            rule.title
        ));
        out.push_str(&format!("            {}\n", rule.description));
        out.push_str(&format!("            fix: {}\n", rule.remediation));
        out.push('\n');
    }
    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(out.as_bytes());
    let _ = stdout.flush();
    0
}

fn run_version(args: &VersionArgs) -> i32 {
    if args.format == "json" {
        println!(
            "{{\"name\": \"{}\", \"version\": \"{}\"}}",
            TOOL_NAME, VERSION
        );
    } else {
        println!("{} {}", TOOL_NAME, VERSION);
    }
    0
}

fn top_error(msg: &str) -> i32 {
    eprintln!("{}{}: error: {}", TOP_USAGE, TOOL_NAME, msg);
    2
}

fn sub_error(usage: &str, prog: &str, msg: &str) -> i32 {
    eprintln!("{}{}: error: {}", usage, prog, msg);
    2
}

enum SubOutcome {
    Parsed(ParsedSub),
    Help(&'static str),
    Error(String),
    Unrecognized(Vec<String>),
}

enum ParsedSub {
    Scan(ScanArgs),
    Rules,
    Version(VersionArgs),
}

fn flow_to_outcome(flow: SubFlow) -> SubOutcome {
    if let Some(help) = flow.help {
        return SubOutcome::Help(help);
    }
    if let Some(msg) = flow.msg {
        return SubOutcome::Error(msg);
    }
    SubOutcome::Unrecognized(flow.unrecognized.unwrap_or_default())
}

fn dispatch_subcommand(command: &str, sub_args: &[String]) -> SubOutcome {
    match command {
        "scan" => match parse_no_positionals::<ScanArgs>(
            sub_args,
            SCAN_OPTS,
            SCAN_HELP,
            apply_scan,
            scan_defaults(),
        ) {
            Ok(args) => SubOutcome::Parsed(ParsedSub::Scan(args)),
            Err(flow) => flow_to_outcome(flow),
        },
        "rules" => {
            match parse_no_positionals::<()>(sub_args, RULES_OPTS, RULES_HELP, |_, _, _| Ok(()), ())
            {
                Ok(()) => SubOutcome::Parsed(ParsedSub::Rules),
                Err(flow) => flow_to_outcome(flow),
            }
        }
        "version" => match parse_no_positionals::<VersionArgs>(
            sub_args,
            VERSION_OPTS,
            VERSION_HELP,
            apply_version,
            version_defaults(),
        ) {
            Ok(args) => SubOutcome::Parsed(ParsedSub::Version(args)),
            Err(flow) => flow_to_outcome(flow),
        },
        _ => SubOutcome::Parsed(ParsedSub::Rules),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut top_extras: Vec<String> = Vec::new();
    let mut command: Option<String> = None;
    let mut sub_args: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            if i + 1 < args.len() {
                command = Some(args[i + 1].clone());
                sub_args = args[i + 2..].to_vec();
            }
            break;
        }
        if tok == "-h" || tok == "--help" {
            print!("{}", TOP_HELP);
            let _ = std::io::stdout().flush();
            return EXIT_OK;
        }
        if tok == "--version" {
            println!("{} {}", TOOL_NAME, VERSION);
            return EXIT_OK;
        }
        if looks_like_option(tok) {
            top_extras.push(tok.to_string());
            i += 1;
            continue;
        }
        command = Some(tok.to_string());
        sub_args = args[i + 1..].to_vec();
        break;
    }

    let Some(command) = command else {
        if !top_extras.is_empty() {
            return top_error(&format!("unrecognized arguments: {}", top_extras.join(" ")));
        }
        print!("{}", TOP_HELP);
        let _ = std::io::stdout().flush();
        return EXIT_OK;
    };

    const CHOICES: [&str; 3] = ["scan", "rules", "version"];
    if !CHOICES.contains(&command.as_str()) {
        return top_error(&format!(
            "argument command: invalid choice: {} (choose from scan, rules, version)",
            py_repr_str(&command)
        ));
    }

    let (usage, prog) = match command.as_str() {
        "scan" => (SCAN_USAGE, "mcp-config-audit scan"),
        "rules" => (RULES_USAGE, "mcp-config-audit rules"),
        _ => (VERSION_USAGE, "mcp-config-audit version"),
    };

    match dispatch_subcommand(&command, &sub_args) {
        SubOutcome::Help(text) => {
            print!("{}", text);
            let _ = std::io::stdout().flush();
            EXIT_OK
        }
        SubOutcome::Error(msg) => sub_error(usage, prog, &msg),
        SubOutcome::Unrecognized(mut extras) => {
            let mut all = top_extras;
            all.append(&mut extras);
            top_error(&format!("unrecognized arguments: {}", all.join(" ")))
        }
        SubOutcome::Parsed(parsed) => {
            // argparse reports top-level extras before main() dispatches the subcommand.
            if !top_extras.is_empty() {
                return top_error(&format!("unrecognized arguments: {}", top_extras.join(" ")));
            }
            match parsed {
                ParsedSub::Scan(args) => run_scan(&args),
                ParsedSub::Rules => run_rules(),
                ParsedSub::Version(args) => run_version(&args),
            }
        }
    }
}
