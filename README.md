# SecretGuard CLI

**Security-First Developer Tool** — proactive detection of hardcoded secrets in your codebase.

> Hybrid engine: **Regex + Shannon Entropy** | Zero external dependencies | Python 3.8+

---

## Features

| Feature | Description |
|---------|-------------|
| Hybrid engine | Known signatures (AWS, GCP, Stripe, GitHub, Slack, Discord, Telegram, Docker, npm, JWT, database URIs, private keys) + Shannon entropy analysis |
| Zero dependencies | Python standard library only |
| Git integration | Native pre-commit hook blocks insecure commits |
| Config file | `.secretguardrc` JSON config for customized scans |
| Allowlist | `.secretguard-allowlist` to suppress known false positives |
| Output formats | Color terminal, plain text, JSON, SARIF 2.1 |
| Secret masking | Sensitive values are masked in output by default |
| Severity levels | critical / high / medium / low for each finding |
| CI/CD ready | Exit code 0 = clean, 1 = findings found; SARIF for GitHub Advanced Security |

---

## Quick start

```bash
# Install from source
pip install .

# Or run directly
python3 -m secretguard scan .

# Scan a specific file
python3 -m secretguard scan config/settings.py

# Adjust entropy sensitivity (lower = more alerts)
python3 -m secretguard scan . --entropy 4.0

# JSON output
python3 -m secretguard scan . --format json

# SARIF output (for GitHub Advanced Security)
python3 -m secretguard scan . --format sarif --output results.sarif

# Install pre-commit hook
python3 -m secretguard init
```

---

## Detected secrets

- **AWS** Access Key ID / Secret Access Key
- **GCP** API Key and OAuth Client ID
- **Stripe** `sk_live`, `sk_test`, `rk_live`, `pk_live`
- **GitHub** PAT, OAuth, Refresh, and App Installation tokens
- **Slack** tokens (`xoxb`, `xoxa`, `xoxp`, `xoxr`, `xoxs`)
- **npm** access tokens
- **Docker** personal access tokens
- **Telegram** bot tokens
- **Discord** bot tokens
- **JWT** tokens (generic)
- **Database** connection strings (MongoDB, PostgreSQL, MySQL, Redis, AMQP, RabbitMQ)
- **Generic credentials** (`password =`, `api_key =`, `token =`, etc.)
- **Private key blocks** (RSA/EC/DSA/OpenSSH/SSH2/PGP)
- **Any high-entropy string** (configurable threshold, default `4.5`)

---

## Configuration

Create a `.secretguardrc` (or `.secretguardrc.json`, or `secretguard.config.json`) in your project root:

```json
{
  "entropy_threshold": 4.5,
  "output_format": "color",
  "mask_secrets": true,
  "ignored_dirs": ["node_modules", ".git", "vendor"],
  "ignored_extensions": [".pyc", ".png", ".jpg"]
}
```

### Allowlist

Create a `.secretguard-allowlist` file (one pattern per line, `#` for comments):

```
# Known false positives
example_access_key
test_password_123
```

---

## Output formats

### `color` (default)
Terminal output with ANSI colors, severity indicators, and masked secrets.

### `plain`
Plain text without colors (ideal for CI logs).

### `json`
Machine-readable JSON array with all finding details.

### `sarif`
SARIF 2.1 format for integration with GitHub Advanced Security / Code Scanning.

---

## Pre-commit hook

```bash
python3 -m secretguard init
```

This installs a `pre-commit` hook that runs SecretGuard on every commit. Commits with findings will be blocked.

---

## CI/CD integration

### Local / pre-commit (recommended, no CI needed)

```bash
secretguard init              # runs on every git commit
make scan                     # or: secretguard scan . --format plain
```

### pre-commit.com framework

If you use [pre-commit](https://pre-commit.com/), add to your `.pre-commit-config.yaml`:

```yaml
- repo: https://github.com/ArnoldZamoratec/secretguard
  rev: v2.0.0
  hooks:
    - id: secretguard
```

### GitHub Actions (requires billing credits)

The `.github/workflows/secretguard.yml` workflow runs on every push and PR, but requires active GitHub Actions billing.

### Any CI system

```bash
secretguard scan . --format plain
secretguard scan . --format json --output results.json
secretguard scan . --format sarif --output results.sarif
```

---

## Development

```bash
# Install in editable mode
pip install -e .

# Run tests
pip install pytest
pytest

# Run directly
python3 -m secretguard scan .
```

---

## License

MIT License. See `LICENSE` for details.

> SecretGuard runs **100% locally**. Your secrets never leave your machine.
