# Changelog

## [2.0.0] - 2026-05-09

### Added
- Modular package structure (`src/secretguard/`)
- Config file support (`.secretguardrc` / `.secretguardrc.json`)
- Allowlist mechanism (`.secretguard-allowlist` file)
- Output formats: JSON and SARIF 2.1
- Secret masking in output (enabled by default)
- Severity levels (critical / high / medium / low)
- New patterns: Stripe `rk_*`/`pk_*`, GitHub `ghu_*`/`ghs_*`, npm, Docker, Telegram, Discord, database URIs
- Word boundaries on all regex patterns to reduce false positives
- Proper packaging (`pyproject.toml`) — installable via `pip install`
- `secretguard` CLI entry point
- Comprehensive test suite (pytest)
- CHANGELOG.md

### Fixed
- Typo: `,dat` → `.dat` in ignored extensions
- AWS Secret Key pattern too broad — now requires word boundaries
- Generic credential regex improved with word boundaries and context
- Duplicate findings when both regex and entropy match the same token
- Pre-commit hook script uses `python3 -m secretguard`

### Changed
- Codebase fully restructured from monolithic script to package
- All regex patterns compiled with word boundaries
- Config is now a dataclass with proper defaults
- Output functions separated into dedicated module
- README fully rewritten in English with expanded documentation

### Removed
- ANSI color hardcoding — now handled by output formatters
- Spanish-only comments — codebase now in English
