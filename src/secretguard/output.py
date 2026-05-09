"""
Output formatters: color terminal, plain text, JSON, SARIF.
"""

import json
import sys
from typing import TextIO

from secretguard.patterns import Finding


def mask_value(value: str, max_show: int = 8) -> str:
    if len(value) <= max_show + 4:
        return value[:4] + "****"
    return value[:4] + "*" * (len(value) - max_show - 4) + value[-4:]


def format_color(findings: list[Finding], cfg) -> str:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    GRAY = "\033[90m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

    lines = []
    for f in findings:
        tag_color = RED if f.severity in ("critical", "high") else YELLOW
        kind = f.type.upper()
        tag = f"{tag_color}[{kind}]{RESET}"
        sev_tag = f"({f.severity})"
        ent_str = f" entropy={f.entropy:.2f}" if f.entropy is not None else ""
        display_match = f.match[:cfg.max_line_length]
        if cfg.mask_secrets and f.severity in ("critical", "high"):
            display_match = mask_value(f.match)
        lines.append(
            f"{tag} {BOLD}{MAGENTA}{f.label}{RESET} {GRAY}{sev_tag}{RESET}{ent_str}\n"
            f"  {CYAN}{f.file}:{f.line}{RESET}  ->  {GREEN}{display_match}{RESET}"
        )
    return "\n".join(lines)


def format_plain(findings: list[Finding], cfg) -> str:
    lines = []
    for f in findings:
        ent_str = f" entropy={f.entropy:.2f}" if f.entropy is not None else ""
        display_match = f.match[:cfg.max_line_length]
        if cfg.mask_secrets and f.severity in ("critical", "high"):
            display_match = mask_value(f.match)
        lines.append(
            f"[{f.type.upper()}] ({f.severity}) {f.label}{ent_str}\n"
            f"  {f.file}:{f.line}  ->  {display_match}"
        )
    return "\n".join(lines)


def format_json(findings: list[Finding], cfg) -> str:
    data = []
    for f in findings:
        display_match = f.match[:cfg.max_line_length]
        if cfg.mask_secrets and f.severity in ("critical", "high"):
            display_match = mask_value(f.match)
        entry = {
            "type": f.type,
            "label": f.label,
            "severity": f.severity,
            "provider": f.provider,
            "file": f.file,
            "line": f.line,
        }
        if f.entropy is not None:
            entry["entropy"] = f.entropy
        entry["match"] = display_match
        data.append(entry)
    return json.dumps(data, indent=2, ensure_ascii=False)


def format_sarif(findings: list[Finding], cfg) -> str:
    """Generate SARIF 2.1 output for GitHub Advanced Security integration."""
    results = []
    rules = {}
    rule_id_counter = 0

    severity_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }

    for f in findings:
        rule_id = f.label.replace(" ", "-").lower()
        if rule_id not in rules:
            rule_id_counter += 1
            rules[rule_id] = {
                "id": rule_id,
                "name": f.label,
                "shortDescription": {"text": f.label},
                "properties": {"severity": f.severity, "provider": f.provider},
            }

        display_match = f.match[:cfg.max_line_length]
        if cfg.mask_secrets and f.severity in ("critical", "high"):
            display_match = mask_value(f.match)

        results.append({
            "ruleId": rule_id,
            "level": severity_map.get(f.severity, "warning"),
            "message": {"text": f"{f.label}: {display_match}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {
                        "startLine": f.line,
                        "snippet": {"text": display_match},
                    },
                }
            }],
            "properties": {
                "type": f.type,
                "entropy": f.entropy,
            },
        })

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/..." "sarif-schema-2.1.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SecretGuard",
                    "version": "2.0.0",
                    "informationUri": "https://github.com/secretguard/secretguard",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def print_findings(
    findings: list[Finding],
    cfg,
    file: TextIO = sys.stdout,
) -> None:
    if not findings:
        return

    formatters = {
        "color": format_color,
        "plain": format_plain,
        "json": format_json,
        "sarif": format_sarif,
    }
    fmt = formatters.get(cfg.output_format, format_color)
    output = fmt(findings, cfg)
    file.write(output + "\n")
    file.flush()
