"""
File system scanner: walks directories, skips ignored paths/binaries,
applies regex patterns and entropy analysis to each text file.
"""

import os
from pathlib import Path

from secretguard.patterns import Finding, PATTERNS
from secretguard.entropy import extract_entropy_tokens
from secretguard.config import Config


__all__ = ["scan_target", "scan_file", "scan_directory"]


def is_binary_file(filepath: Path) -> bool:
    try:
        with open(filepath, "rb") as f:
            chunk = f.read(1024)
        if b"\x00" in chunk:
            return True
        text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x7F)))
        return sum(1 for b in chunk if b not in text_chars) > len(chunk) / 2
    except Exception:
        return True


def should_ignore(path: Path, cfg: Config) -> bool:
    if path.suffix.lower() in cfg.ignored_extensions:
        return True
    for part in path.parts:
        if part in cfg.ignored_dirs:
            return True
    return False


def scan_file(filepath: Path, cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    try:
        content = filepath.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return findings

    # Track matched strings from regex to avoid dupes in entropy pass
    regex_matched: set[str] = set()

    for i, line in enumerate(content.splitlines(), start=1):
        for sp in PATTERNS:
            for match in sp.pattern.finditer(line):
                matched = match.group()
                if cfg.is_allowlisted(matched):
                    continue
                regex_matched.add(matched)
                findings.append(Finding(
                    file=str(filepath),
                    line=i,
                    match=matched,
                    label=sp.label,
                    type="regex",
                    severity=sp.severity,
                    provider=sp.provider,
                ))

        for token, ent in extract_entropy_tokens(line):
            if token in regex_matched:
                continue
            if cfg.is_allowlisted(token):
                continue
            if ent > cfg.entropy_threshold:
                findings.append(Finding(
                    file=str(filepath),
                    line=i,
                    match=token,
                    label="High-entropy string",
                    type="entropy",
                    severity="low",
                    provider="entropy",
                    entropy=round(ent, 2),
                ))

    return findings


def scan_directory(root: Path, cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in cfg.ignored_dirs]
        for fname in filenames:
            fp = Path(dirpath) / fname
            if should_ignore(fp, cfg) or is_binary_file(fp):
                continue
            findings.extend(scan_file(fp, cfg))
    return findings


def scan_target(target: Path, cfg: Config) -> list[Finding]:
    if target.is_file():
        return scan_file(target, cfg)
    return scan_directory(target, cfg)
