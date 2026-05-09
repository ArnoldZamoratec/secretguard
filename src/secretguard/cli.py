"""
Command-line interface for SecretGuard.
"""

import argparse
import sys
from pathlib import Path

from secretguard import __version__
from secretguard.config import Config
from secretguard.scanner import scan_target
from secretguard.output import print_findings


ESC = "\033"
BANNER = (
    f"{ESC}[96m"
    "\n"
    " ____                     _    ____                     _\n"
    "|  _ \\___  ___ _ __ ___| |_ / ___|_   _  __ _ _ __ __| |\n"
    "| |_) / _ \\/ __| '__/ _ \\ __| |  _| | | |/ _` | '__/ _` |\n"
    "|  _ <  __/ (__| | |  __/ |_| |_| | |_| | (_| | | | (_| |\n"
    "|_| \\_\\___|\\___|_|  \\___|\\__|\\____|\\__,_|\\__,_|_|  \\__,_|\n"
    f"{ESC}[0m{ESC}[90m"
    "  Security-First CLI  |  Hybrid Regex + Shannon Entropy  |  v"
    f"{__version__}{ESC}[0m"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretguard",
        description="SecretGuard: detect hardcoded secrets in your codebase.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  secretguard scan .\n"
            "  secretguard scan app/config.py --entropy 4.0\n"
            "  secretguard scan . --format json\n"
            "  secretguard scan . --format sarif --output results.sarif\n"
            "  secretguard init\n"
        ),
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    scan_parser = sub.add_parser("scan", help="Scan files/directories for secrets")
    scan_parser.add_argument(
        "target", nargs="?", default=".",
        help="Target file or directory (default: .)",
    )
    scan_parser.add_argument(
        "--entropy", type=float, default=None,
        help=f"Shannon entropy threshold (default: {Config.entropy_threshold})",
    )
    scan_parser.add_argument(
        "--format", "-f", dest="output_format",
        choices=["color", "plain", "json", "sarif"],
        default=None,
        help="Output format (default: color)",
    )
    scan_parser.add_argument(
        "--output", "-o", type=str, default=None,
        help="Write output to file instead of stdout",
    )
    scan_parser.add_argument(
        "--no-mask", action="store_true",
        help="Show full secret values in output (not recommended)",
    )
    scan_parser.add_argument(
        "--no-config", action="store_true",
        help="Skip loading .secretguardrc config file",
    )

    # init
    init_parser = sub.add_parser("init", help="Install pre-commit hook")
    init_parser.add_argument(
        "target", nargs="?", default=".",
        help="Git repository root (default: .)",
    )

    # version
    sub.add_parser("version", help="Show version")

    return parser


def install_hook(repo_path: Path) -> None:
    import stat
    hook_dir = repo_path / ".git" / "hooks"
    hook_dir.mkdir(parents=True, exist_ok=True)
    hook_file = hook_dir / "pre-commit"
    lines_hook = [
        "#!/usr/bin/env bash",
        "# SecretGuard pre-commit hook",
        f'python3 -m secretguard scan "$(git rev-parse --show-toplevel)" --format plain',
        "exit $?",
    ]
    hook_file.write_text("\n".join(lines_hook) + "\n", encoding="utf-8")
    hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"  Hook installed at {hook_file}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"SecretGuard v{__version__}")
        return 0

    print(BANNER)

    if args.command == "init":
        repo = Path(args.target).resolve()
        if not (repo / ".git").exists():
            print("  Not a Git repository.", file=sys.stderr)
            return 1
        install_hook(repo)
        return 0

    # ── scan command ──
    target = Path(args.target).resolve()
    if not target.exists():
        print(f"  Path not found: {target}", file=sys.stderr)
        return 1

    cfg = Config.load(target) if not args.no_config else Config()

    if args.entropy is not None:
        cfg.entropy_threshold = args.entropy
    if args.output_format is not None:
        cfg.output_format = args.output_format
    if args.no_mask:
        cfg.mask_secrets = False

    print(f"  Scanning: {target}")
    print(f"  Entropy threshold: {cfg.entropy_threshold}")
    print(f"  Output format: {cfg.output_format}")
    if cfg.mask_secrets:
        print("  Secret masking: enabled")
    print()

    findings = scan_target(target, cfg)

    if not findings:
        print("  Scan complete. No secrets found.")
        return 0

    print(f"  Found {len(findings)} potential secret(s):\n")
    print_findings(findings, cfg)
    print(f"\n  Total findings: {len(findings)}")

    return 1


if __name__ == "__main__":
    sys.exit(main())
