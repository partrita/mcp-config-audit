"""Secret detection helpers and masking.

Every secret-like value that reaches a report must pass through this module
first. Full secret values are never emitted: only a short prefix (for known
token families) and the last four characters are kept.
"""

from __future__ import annotations

import re

# Longest prefixes first so ``sk-ant-`` wins over ``sk-``.
TOKEN_PREFIXES = (
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AKIA",
    "AIza",
    "ya29.",
)

# (label, compiled pattern). Used both for detection and for masking free text.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/Anthropic-style key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{16,}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("Google OAuth token", re.compile(r"\bya29\.[A-Za-z0-9_\-]{16,}")),
    ("Bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{8,}", re.IGNORECASE)),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

# Values that are obviously placeholders / references rather than real secrets.
PLACEHOLDER_RE = re.compile(
    r"(?:YOUR[_\-]|PLACEHOLDER|NOT[_\-]?A?[_\-]?REAL|EXAMPLE|CHANGEME|CHANGE[_\-]?ME|"
    r"REDACTED|\*\*\*|\{\{|\$\{|<[A-Za-z_]+>|\bXXXX+\b|\bDUMMY\b|\bFAKE\b|"
    r"INSERT[_\-]|REPLACE[_\-]?ME|TODO)",
    re.IGNORECASE,
)

# Environment references such as ${VAR}, $VAR, env:VAR, %VAR%, <placeholder>.
ENV_REFERENCE_RE = re.compile(
    r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|env:[A-Za-z_][A-Za-z0-9_]*|"
    r"%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[A-Za-z_][A-Za-z0-9_]*>)$"
)


def is_placeholder(value: str) -> bool:
    """Return True when a value is clearly a placeholder, not a live secret."""
    return bool(PLACEHOLDER_RE.search(value or ""))


def is_env_reference(value: str) -> bool:
    """Return True when a value points at another env var instead of a literal."""
    return bool(ENV_REFERENCE_RE.match((value or "").strip()))


def is_reference_value(value: str) -> bool:
    """Like is_env_reference, also accepting ``Bearer ${TOKEN}`` style values."""
    v = (value or "").strip()
    if is_env_reference(v):
        return True
    match = re.match(r"^(?:Bearer|Basic|Token)\s+(.+)$", v, re.IGNORECASE)
    if match and is_env_reference(match.group(1).strip()):
        return True
    return False


def mask_secret(value: str) -> str:
    """Mask a single secret-ish value, keeping only a family prefix and last 4 chars."""
    v = (value or "").strip().strip('"').strip("'")
    if not v:
        return ""
    for prefix in TOKEN_PREFIXES:
        if v.startswith(prefix):
            if len(v) >= len(prefix) + 8:
                return f"{prefix}***{v[-4:]}"
            return f"{prefix}***"
    if len(v) >= 8:
        return f"***{v[-4:]}"
    return "***"


def mask_value(value: str) -> str:
    """Mask a config value: Bearer headers keep their scheme, others use mask_secret."""
    v = (value or "").strip()
    match = re.match(r"^(Bearer|Basic|Token)\s+(.+)$", v, re.IGNORECASE)
    if match:
        inner = match.group(2)
        if is_env_reference(inner):
            return f"{match.group(1)} {inner}"
        return f"{match.group(1)} {mask_secret(inner)}"
    return mask_secret(v)


def mask_text(text: str) -> str:
    """Replace any secret-like substrings inside free text with masked forms."""
    if not text:
        return text
    out = text
    for _, pattern in SECRET_PATTERNS:
        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            if token.startswith("-----BEGIN"):
                return token
            return mask_value(token)

        out = pattern.sub(_replace, out)
    return out


def find_secret_tokens(text: str) -> list[tuple[str, str]]:
    """Return (label, matched token) pairs found in text."""
    found: list[tuple[str, str]] = []
    if not text:
        return found
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            found.append((label, match.group(0)))
    return found
