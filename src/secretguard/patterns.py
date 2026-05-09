"""
Known secret patterns (regex signatures) grouped by provider and severity.
"""

import re
from dataclasses import dataclass, field


@dataclass
class SecretPattern:
    pattern: re.Pattern
    label: str
    severity: str = "high"
    provider: str = "generic"


@dataclass
class Finding:
    file: str
    line: int
    match: str
    label: str
    type: str  # "regex" or "entropy"
    severity: str = "medium"
    provider: str = "generic"
    entropy: float | None = None


# Severity levels: critical, high, medium, low
PATTERNS: list[SecretPattern] = [
    # ── AWS ──
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
        "AWS AKIA Access Key ID", "critical", "aws",
    ),
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
        "Potential AWS Secret Access Key", "critical", "aws",
    ),
    # ── GCP ──
    SecretPattern(
        re.compile(r"(?i)AIza[0-9A-Za-z\-_]{35}"),
        "GCP API Key", "critical", "gcp",
    ),
    SecretPattern(
        re.compile(r"(?i)[0-9]+-[0-9A-Za-z_]{32}\.[0-9a-z]{3}\.apps\.googleusercontent\.com"),
        "GCP OAuth Client ID", "high", "gcp",
    ),
    # ── Stripe ──
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])(sk_live|sk_test|rk_live|rk_test|pk_live|pk_test)_[0-9a-zA-Z]{24,}(?![A-Za-z0-9])"),
        "Stripe Secret Key", "critical", "stripe",
    ),
    # ── GitHub ──
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])ghp_[0-9a-zA-Z]{36}(?![A-Za-z0-9])"),
        "GitHub Personal Access Token", "critical", "github",
    ),
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])gho_[0-9a-zA-Z]{36}(?![A-Za-z0-9])"),
        "GitHub OAuth Access Token", "critical", "github",
    ),
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])ghu_[0-9a-zA-Z]{36}(?![A-Za-z0-9])"),
        "GitHub OAuth User Token", "critical", "github",
    ),
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])ghr_[0-9a-zA-Z]{76}(?![A-Za-z0-9])"),
        "GitHub Refresh Token", "critical", "github",
    ),
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])ghs_[0-9a-zA-Z]{36}(?![A-Za-z0-9])"),
        "GitHub App Installation Token", "critical", "github",
    ),
    # ── Slack ──
    SecretPattern(
        re.compile(r"(?i)xox[baprs]-[0-9a-zA-Z]{10,48}"),
        "Slack Token", "high", "slack",
    ),
    # ── JWT ──
    SecretPattern(
        re.compile(r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]+"),
        "JWT Token", "high", "generic",
    ),
    # ── Generic Credentials ──
    SecretPattern(
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])"
            r"(password|passwd|pwd|secret|api_?key|token|auth|credential|secret_key|private_key)"
            r"\s*[=:]\s*[\"'`]?[A-Za-z0-9_\-!@#$%^&*]{8,}[\"'`]?"
        ),
        "Generic Credential Assignment", "high", "generic",
    ),
    # ── Private Keys ──
    SecretPattern(
        re.compile(r"-----BEGIN (RSA|EC|DSA|OPENSSH|SSH2|PGP) PRIVATE KEY-----"),
        "Private Key Block", "critical", "crypto",
    ),
    # ─── NPM / .npmrc ──
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])npm_[a-zA-Z0-9]{36,}(?![A-Za-z0-9])"),
        "npm Access Token", "high", "npm",
    ),
    # ── Docker ──
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])dckr_pat_[a-zA-Z0-9_-]{20,}(?![A-Za-z0-9])"),
        "Docker Personal Access Token", "high", "docker",
    ),
    # ── Telegram ──
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])[0-9]{8,10}:[A-Za-z0-9_-]{35,}(?![A-Za-z0-9])"),
        "Telegram Bot Token", "high", "telegram",
    ),
    # ── Discord ──
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])[MN][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}(?![A-Za-z0-9])"),
        "Discord Bot Token", "high", "discord",
    ),
    # ── Generic connection strings ──
    SecretPattern(
        re.compile(r"(?i)(?<![A-Za-z0-9])"
                    r"(mongodb(?:\+srv)?|postgresql|mysql|redis|amqp|rabbitmq)"
                    r"://[^\s\"'`]{8,}(?![A-Za-z0-9])"),
        "Database Connection String", "high", "database",
    ),
]
