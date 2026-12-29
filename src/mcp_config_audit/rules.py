"""Detection rules for MCP server configurations."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Iterable
from urllib.parse import parse_qsl, urlparse

from .masking import (
    find_secret_tokens,
    is_env_reference,
    is_placeholder,
    is_reference_value,
    mask_text,
    mask_value,
)
from .models import Finding, ServerEntry, Severity


@dataclass(frozen=True)
class RuleInfo:
    rule_id: str
    severity: Severity
    title: str
    description: str
    remediation: str


RULES: tuple[RuleInfo, ...] = (
    RuleInfo(
        "MCP001",
        Severity.HIGH,
        "Wildcard network bind",
        "Server binds to 0.0.0.0 / :: (all interfaces) with no authentication config detected.",
        "Bind to 127.0.0.1 by default, or put the server behind an authenticated reverse proxy.",
    ),
    RuleInfo(
        "MCP002",
        Severity.HIGH,
        "Hardcoded credential",
        "A plaintext API key, token or password is embedded in env, headers or args.",
        "Reference an environment variable (${VAR}) or a secret manager instead of a literal.",
    ),
    RuleInfo(
        "MCP003",
        Severity.HIGH,
        "Broad filesystem root access",
        "Server is granted a filesystem root (/, ~, $HOME, C:\\) instead of a scoped directory.",
        "Scope the server to a dedicated project directory and drop root-level path arguments.",
    ),
    RuleInfo(
        "MCP004",
        Severity.HIGH,
        "Dangerous auto-approval flag",
        "Arguments disable human approval or sandboxing (--dangerously-*, --yolo, --no-sandbox, ...).",
        "Remove auto-approval flags and approve tool calls explicitly.",
    ),
    RuleInfo(
        "MCP005",
        Severity.MEDIUM,
        "Shell or inline code execution",
        "Server is launched through a shell interpreter or runs inline code (bash -c, python -c, ...).",
        "Launch the server binary directly instead of wrapping it in a shell.",
    ),
    RuleInfo(
        "MCP006",
        Severity.MEDIUM,
        "Unpinned package runner",
        "npx / uvx / bunx launches a package without an exact version pin.",
        "Pin the version (e.g. pkg@1.2.3 or pkg==1.2.3) to prevent silent supply-chain swaps.",
    ),
    RuleInfo(
        "MCP007",
        Severity.MEDIUM,
        "Plain HTTP remote endpoint",
        "Remote MCP endpoint uses unencrypted HTTP (non-loopback host).",
        "Use HTTPS, or tunnel local servers through localhost / SSH.",
    ),
    RuleInfo(
        "MCP008",
        Severity.MEDIUM,
        "Duplicate or conflicting server name",
        "The same server name is defined in multiple places with different settings.",
        "Keep one definition per server name and remove stale copies.",
    ),
    RuleInfo(
        "MCP009",
        Severity.HIGH,
        "Credentials embedded in URL",
        "URL contains a password or a secret-like query parameter.",
        "Move credentials to headers or env references and rotate the exposed value.",
    ),
)


# ---------------------------------------------------------------------------
# shared helpers


SECRET_KEY_RE = re.compile(
    r"(API[_-]?KEY|ACCESS[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|"
    r"CREDENTIAL|AUTH[_-]?KEY|CLIENT[_-]?SECRET|SESSION[_-]?KEY|BEARER)",
    re.IGNORECASE,
)

# Env vars that contain words such as TOKEN but are not secrets.
NON_SECRET_KEY_RE = re.compile(
    r"(MAX[_-]?TOKENS?|TOKEN[_-]?(LIMIT|COUNT|SIZE|LEN|BUDGET|USAGE|IZER)|"
    r"TOKENIZERS?|CONTEXT[_-]?LENGTH|PASSWORD[_-]?MIN[_-]?LENGTH)",
    re.IGNORECASE,
)

SECRET_FLAGS = frozenset(
    {
        "--api-key",
        "--apikey",
        "--api_key",
        "--token",
        "--auth-token",
        "--access-token",
        "--bearer",
        "--password",
        "--passwd",
        "--secret",
        "--client-secret",
        "--private-key",
        "--secret-key",
        "--access-key",
    }
)

AUTH_FLAG_RE = re.compile(
    r"^--?(auth|auth[-_]?token|api[-_]?key|token|bearer|password|oauth|client[-_]?secret|secret)(=|$)",
    re.IGNORECASE,
)

AUTH_ENV_RE = re.compile(r"(TOKEN|API[_-]?KEY|SECRET|PASSWORD|PASSWD|AUTH)", re.IGNORECASE)
AUTH_HEADERS = frozenset(
    {"authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token", "x-goog-api-key"}
)

# 0.0.0.0 anywhere, or a bare / bracketed IPv6 wildcard (but not ::1).
WILDCARD_RE = re.compile(
    r"(?<![\d.])0\.0\.0\.0(?![\d.])|(?:^|[=\s\[])(?:\[::\]|::)(?=$|\]|\s|:)"
)

ROOT_VALUES = frozenset(
    {"/", "/*", "~", "~/", "~/*", "\\", "$HOME", "$HOME/", "${HOME}", "${HOME}/", "%USERPROFILE%"}
)
DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:(?:[\\/]\*?)?$")
PATH_KEY_RE = re.compile(r"(DIR|PATH|ROOT|FOLDER|WORKSPACE)", re.IGNORECASE)

DANGEROUS_FLAGS = frozenset(
    {
        "--yolo",
        "--auto-approve",
        "--auto-approve-tools",
        "--trust-all-tools",
        "--allow-all-tools",
        "--allow-all-paths",
        "--bypass-permissions",
        "--skip-permissions",
        "--no-sandbox",
        "--full-auto",
        "--unsafe",
    }
)

SHELLS = frozenset(
    {"sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh"}
)
INTERPRETERS = frozenset(
    {"python", "python3", "python2", "py", "node", "nodejs", "deno", "bun", "perl", "ruby", "php"}
)
INLINE_FLAGS = frozenset({"-c", "-e", "--eval", "-r", "eval"})

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0:0:0:0:0:0:0:1"})


def _basename(command: str) -> str:
    name = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def _where(entry: ServerEntry, suffix: str = "") -> str:
    return entry.location + suffix


def _finding(
    info: RuleInfo,
    entry: ServerEntry,
    *,
    message: str,
    location_suffix: str = "",
    evidence: str = "",
    severity: Severity | None = None,
    remediation: str | None = None,
) -> Finding:
    return Finding(
        rule_id=info.rule_id,
        severity=severity or info.severity,
        title=info.title,
        message=mask_text(message),
        file=entry.file,
        location=_where(entry, location_suffix),
        evidence=mask_text(evidence),
        remediation=remediation or info.remediation,
    )


RULE_INDEX: dict[str, RuleInfo] = {rule.rule_id: rule for rule in RULES}


def has_auth_config(entry: ServerEntry) -> bool:
    for key, value in entry.env.items():
        if AUTH_ENV_RE.search(key) and value.strip():
            return True
    for key, value in entry.headers.items():
        if (key.lower() in AUTH_HEADERS or AUTH_ENV_RE.search(key)) and value.strip():
            return True
    for arg in entry.args:
        if AUTH_FLAG_RE.match(arg):
            return True
    return False


# ---------------------------------------------------------------------------
# individual rules


def check_wildcard_bind(entry: ServerEntry) -> list[Finding]:
    info = RULE_INDEX["MCP001"]
    tokens: list[tuple[str, str]] = []
    for idx, arg in enumerate(entry.args):
        if WILDCARD_RE.search(arg):
            tokens.append((f".args[{idx}]", arg))
    for key, value in entry.env.items():
        if WILDCARD_RE.search(value):
            tokens.append((f".env.{key}", f"{key}={value}"))
    if entry.command and WILDCARD_RE.search(entry.command):
        tokens.append((".command", entry.command))
    if not tokens:
        return []
    findings: list[Finding] = []
    authenticated = has_auth_config(entry)
    for suffix, token in tokens:
        if authenticated:
            message = (
                f"Server '{entry.name}' binds to a wildcard address ({token}) but authentication "
                "settings are present. Confirm the exposure is intentional."
            )
            findings.append(
                _finding(info, entry, message=message, location_suffix=suffix, evidence=token, severity=Severity.MEDIUM)
            )
        else:
            message = (
                f"Server '{entry.name}' binds to a wildcard address ({token}) with no authentication "
                "environment variable, header or auth flag detected."
            )
            findings.append(
                _finding(info, entry, message=message, location_suffix=suffix, evidence=token)
            )
    return findings


def _looks_secret_key(name: str) -> bool:
    return bool(SECRET_KEY_RE.search(name)) and not bool(NON_SECRET_KEY_RE.search(name))


def check_hardcoded_credentials(entry: ServerEntry) -> list[Finding]:
    info = RULE_INDEX["MCP002"]
    findings: list[Finding] = []

    def add_literal(location_suffix: str, field_name: str, value: str, kind: str) -> None:
        masked = mask_value(value)
        placeholder_note = (
            " — placeholder-like literal; replace it with an env reference" if is_placeholder(value) else ""
        )
        message = (
            f"Plaintext {kind} hardcoded in '{field_name}' for server '{entry.name}': "
            f"{masked}{placeholder_note}."
        )
        findings.append(
            _finding(
                info,
                entry,
                message=message,
                location_suffix=location_suffix,
                evidence=f"{field_name}={masked}",
            )
        )

    def add_pattern(location_suffix: str, field_name: str, label: str, token: str) -> None:
        masked = mask_value(token)
        message = f"{label} hardcoded in '{field_name}' for server '{entry.name}': {masked}."
        findings.append(
            _finding(
                info,
                entry,
                message=message,
                location_suffix=location_suffix,
                evidence=f"{field_name}={masked}",
            )
        )

    # env values
    for key, value in entry.env.items():
        stripped = value.strip()
        if not stripped or is_reference_value(stripped):
            continue
        if _looks_secret_key(key):
            add_literal(f".env.{key}", key, stripped, "credential")
            continue
        for label, token in find_secret_tokens(stripped):
            if is_placeholder(token):
                continue
            add_pattern(f".env.{key}", key, label, token)

    # header values
    for key, value in entry.headers.items():
        stripped = value.strip()
        if not stripped or is_reference_value(stripped):
            continue
        if _looks_secret_key(key) or key.lower() in AUTH_HEADERS:
            add_literal(f".headers.{key}", key, stripped, "header credential")
            continue
        for label, token in find_secret_tokens(stripped):
            if is_placeholder(token):
                continue
            add_pattern(f".headers.{key}", key, label, token)

    # args: --api-key VALUE / --api-key=VALUE and free-form token patterns
    args = entry.args
    idx = 0
    while idx < len(args):
        arg = args[idx]
        flag: str | None = None
        value: str | None = None
        if "=" in arg and arg.split("=", 1)[0].lower() in SECRET_FLAGS:
            flag, value = arg.split("=", 1)
        elif arg.lower() in SECRET_FLAGS and idx + 1 < len(args):
            flag, value = arg, args[idx + 1]
        if flag is not None and value is not None:
            stripped = value.strip()
            if stripped and not is_reference_value(stripped):
                add_literal(f".args[{idx}]", flag, stripped, "command-line credential")
            idx += 2 if "=" not in arg else 1
            continue
        for label, token in find_secret_tokens(arg):
            if is_placeholder(token):
                continue
            add_pattern(f".args[{idx}]", "args", label, token)
        idx += 1

    return findings


def _is_root_path(value: str) -> bool:
    candidate = value.strip().strip('"').strip("'")
    if candidate.startswith("-") and "=" in candidate:
        candidate = candidate.split("=", 1)[1]
    if candidate in ROOT_VALUES:
        return True
    if DRIVE_ROOT_RE.match(candidate):
        return True
    return False


def check_broad_root(entry: ServerEntry) -> list[Finding]:
    info = RULE_INDEX["MCP003"]
    findings: list[Finding] = []
    for idx, arg in enumerate(entry.args):
        if _is_root_path(arg):
            findings.append(
                _finding(
                    info,
                    entry,
                    message=f"Server '{entry.name}' receives a filesystem root argument ({arg}).",
                    location_suffix=f".args[{idx}]",
                    evidence=arg,
                )
            )
    for key, value in entry.env.items():
        if PATH_KEY_RE.search(key) and _is_root_path(value):
            findings.append(
                _finding(
                    info,
                    entry,
                    message=f"Server '{entry.name}' exposes a root directory through {key}={value}.",
                    location_suffix=f".env.{key}",
                    evidence=f"{key}={value}",
                )
            )
    return findings


def check_dangerous_flags(entry: ServerEntry) -> list[Finding]:
    info = RULE_INDEX["MCP004"]
    findings: list[Finding] = []
    for idx, arg in enumerate(entry.args):
        lowered = arg.lower()
        is_dangerous = (
            lowered in DANGEROUS_FLAGS
            or lowered.startswith("--dangerously")
            or lowered.startswith("--yolo")
        )
        if not is_dangerous:
            continue
        findings.append(
            _finding(
                info,
                entry,
                message=f"Server '{entry.name}' is started with auto-approval / unsandboxed flag: {arg}.",
                location_suffix=f".args[{idx}]",
                evidence=arg,
            )
        )
    return findings


def check_shell_execution(entry: ServerEntry) -> list[Finding]:
    info = RULE_INDEX["MCP005"]
    name = _basename(entry.command)
    if not name:
        return []
    if name in SHELLS:
        return [
            _finding(
                info,
                entry,
                message=f"Server '{entry.name}' is launched through a shell interpreter ({name}).",
                location_suffix=".command",
                evidence=" ".join([entry.command, *entry.args])[:200],
            )
        ]
    if name in INTERPRETERS:
        for idx, arg in enumerate(entry.args):
            if arg in INLINE_FLAGS:
                return [
                    _finding(
                        info,
                        entry,
                        message=f"Server '{entry.name}' runs inline code via {name} {arg}.",
                        location_suffix=f".args[{idx}]",
                        evidence=" ".join([entry.command, *entry.args])[:200],
                    )
                ]
    return []


def _split_package_spec(spec: str) -> tuple[str, str | None]:
    if spec.startswith("@"):
        at = spec.find("@", 1)
    else:
        at = spec.find("@")
    if at == -1:
        return spec, None
    return spec[:at], spec[at + 1 :]


def is_pinned_spec(spec: str) -> bool:
    spec = spec.strip()
    if not spec:
        return False
    if "==" in spec:
        version = spec.split("==", 1)[1]
        return bool(version) and "*" not in version and not version.endswith(".*")
    _, version = _split_package_spec(spec)
    if not version:
        return False
    lowered = version.lower()
    if lowered in {"latest", "next", "beta", "alpha", "canary", "nightly", "*", "x"}:
        return False
    if any(ch in version for ch in "*^~<>") or version.startswith("x"):
        return False
    return True


def _package_runner_package(entry: ServerEntry) -> str | None:
    """Return the package spec launched by a package runner, if this is one."""
    name = _basename(entry.command)
    args = entry.args
    if name in {"npx", "bunx", "pnpx"}:
        skip_next = False
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if skip_next:
                skip_next = False
                idx += 1
                continue
            if arg in {"-p", "--package"}:
                if idx + 1 < len(args):
                    return args[idx + 1]
                return None
            if arg.startswith("--package="):
                return arg.split("=", 1)[1]
            if arg in {"-c", "--call"}:
                return None
            if arg.startswith("-"):
                if arg in {"--registry", "--node-options", "--cache"}:
                    skip_next = True
                idx += 1
                continue
            return arg
        return None
    if name == "uvx":
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg == "--from" and idx + 1 < len(args):
                return args[idx + 1]
            if arg.startswith("--from="):
                return arg.split("=", 1)[1]
            if arg in {"--with", "--python", "-p", "--index", "--index-url", "--directory", "--cache-dir"}:
                idx += 2
                continue
            if arg.startswith("-"):
                idx += 1
                continue
            return arg
        return None
    if name == "pipx" and args[:1] == ["run"]:
        for arg in args[1:]:
            if arg.startswith("-"):
                continue
            return arg
        return None
    if name in {"pnpm", "yarn"} and args[:1] == ["dlx"]:
        for arg in args[1:]:
            if arg.startswith("-"):
                continue
            return arg
        return None
    if name == "npm" and args[:1] == ["exec"]:
        for arg in args[1:]:
            if arg == "--":
                continue
            if arg.startswith("-"):
                continue
            return arg
    if name == "deno" and args[:1] == ["run"]:
        for arg in args[1:]:
            if arg.startswith("-"):
                continue
            return arg
    return None


def check_unpinned_package(entry: ServerEntry) -> list[Finding]:
    info = RULE_INDEX["MCP006"]
    spec = _package_runner_package(entry)
    if not spec:
        return []
    if is_pinned_spec(spec):
        return []
    command_line = " ".join([entry.command, *entry.args])
    return [
        _finding(
            info,
            entry,
            message=(
                f"Server '{entry.name}' runs '{spec}' without an exact version pin "
                f"({_basename(entry.command)} can resolve a different release on every start)."
            ),
            location_suffix=".args",
            evidence=command_line[:200],
        )
    ]


def _sanitize_url(url: str) -> str:
    """Remove userinfo and mask secret query values before echoing a URL."""
    parsed = urlparse(url)
    netloc = parsed.hostname or ""
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    safe_pairs = []
    for key, value in query_pairs:
        if _looks_secret_key(key) or is_env_reference(value):
            safe_pairs.append(f"{key}={mask_value(value) if not is_env_reference(value) else value}")
        else:
            safe_pairs.append(f"{key}={value}")
    query = "&".join(safe_pairs)
    rebuilt = f"{parsed.scheme}://{netloc}{parsed.path}"
    if query:
        rebuilt += f"?{query}"
    return mask_text(rebuilt)


def check_plain_http(entry: ServerEntry) -> list[Finding]:
    info = RULE_INDEX["MCP007"]
    url = entry.url
    if not url:
        return []
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "ws"}:
        return []
    host = (parsed.hostname or "").lower()
    if host in LOOPBACK_HOSTS or host.endswith(".localhost"):
        return []
    return [
        _finding(
            info,
            entry,
            message=f"Server '{entry.name}' uses unencrypted {scheme.upper()} for remote host {host}.",
            location_suffix=".url",
            evidence=_sanitize_url(url),
        )
    ]


def check_url_credentials(entry: ServerEntry) -> list[Finding]:
    info = RULE_INDEX["MCP009"]
    url = entry.url
    if not url:
        return []
    findings: list[Finding] = []
    parsed = urlparse(url)
    if parsed.password or parsed.username:
        findings.append(
            _finding(
                info,
                entry,
                message=f"Server '{entry.name}' embeds credentials in its URL userinfo.",
                location_suffix=".url",
                evidence=_sanitize_url(url),
            )
        )
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        if value and _looks_secret_key(key) and not is_env_reference(value):
            findings.append(
                _finding(
                    info,
                    entry,
                    message=(
                        f"Server '{entry.name}' passes a credential in the URL query parameter "
                        f"'{key}': {mask_value(value)}."
                    ),
                    location_suffix=".url",
                    evidence=_sanitize_url(url),
                )
            )
    if not findings:
        for label, token in find_secret_tokens(url):
            if is_placeholder(token):
                continue
            findings.append(
                _finding(
                    info,
                    entry,
                    message=f"{label} embedded in the URL of server '{entry.name}'.",
                    location_suffix=".url",
                    evidence=_sanitize_url(url),
                )
            )
    return findings


def check_duplicate_names(entries: Iterable[ServerEntry]) -> list[Finding]:
    info = RULE_INDEX["MCP008"]
    grouped: dict[str, list[ServerEntry]] = defaultdict(list)
    for entry in entries:
        grouped[entry.name].append(entry)
    findings: list[Finding] = []
    for name, group in sorted(grouped.items()):
        if len(group) < 2:
            continue
        first = group[0]
        canonical = {e.canonical() for e in group}
        places = ", ".join(f"{e.file} [{e.location}]" for e in group[1:])
        if len(canonical) == 1:
            severity = Severity.LOW
            message = f"Server '{name}' is defined {len(group)} times with identical settings ({places})."
            evidence = f"identical definitions: {len(group)}"
        else:
            severity = Severity.MEDIUM
            message = (
                f"Server '{name}' is defined {len(group)} times with conflicting settings; "
                f"other definitions: {places}."
            )
            evidence = "conflicting definitions"
        findings.append(
            _finding(
                info,
                first,
                message=message,
                severity=severity,
                evidence=evidence,
            )
        )
    return findings


PER_ENTRY_RULES: tuple[Callable[[ServerEntry], list[Finding]], ...] = (
    check_wildcard_bind,
    check_hardcoded_credentials,
    check_broad_root,
    check_dangerous_flags,
    check_shell_execution,
    check_unpinned_package,
    check_plain_http,
    check_url_credentials,
)


def check_entries(entries: list[ServerEntry]) -> list[Finding]:
    findings: list[Finding] = []
    for entry in entries:
        for rule in PER_ENTRY_RULES:
            findings.extend(rule(entry))
    findings.extend(check_duplicate_names(entries))
    return findings
