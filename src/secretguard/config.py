"""
Configuration handling: defaults, ignore lists, and config file loading.
"""

import json
import os
from pathlib import Path
from dataclasses import dataclass, field


IGNORED_EXTENSIONS: set[str] = {
    ".exe", ".dll", ".so", ".bin", ".img", ".iso",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".ico",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".flac", ".ogg",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".class", ".jar", ".war", ".ear",
    ".pyc", ".pyo", ".pyd", ".o", ".a", ".lib", ".obj", ".dat",
    ".whl", ".egg", ".deb", ".rpm",
    ".ttf", ".otf", ".woff", ".woff2",
    ".svg", ".ico", ".cur",
}

IGNORED_DIRS: set[str] = {
    "node_modules", "venv", ".venv", "env", ".env",
    "dist", "build", ".next", ".cache", "__pycache__",
    ".git", ".svn", ".hg",
    ".idea", ".vscode",
    ".tox", ".eggs", "eggs",
    ".mypy_cache", ".pytest_cache", ".ruff_cache",
}

DEFAULT_ENTROPY_THRESHOLD = 4.5

CONFIG_FILENAMES = [
    ".secretguardrc",
    ".secretguardrc.json",
    "secretguard.config.json",
]

ALLOWLIST_FILENAMES = [
    ".secretguard-allowlist",
    ".secretguard_allowlist",
]


@dataclass
class Config:
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD
    ignored_extensions: set[str] = field(default_factory=lambda: set(IGNORED_EXTENSIONS))
    ignored_dirs: set[str] = field(default_factory=lambda: set(IGNORED_DIRS))
    allowlist: set[str] = field(default_factory=set)
    output_format: str = "color"  # color, plain, json, sarif
    max_line_length: int = 120
    mask_secrets: bool = True
    extra_patterns: list = field(default_factory=list)

    @classmethod
    def load(cls, target: Path) -> "Config":
        cfg = cls()
        cfg._load_from_file(target)
        cfg._load_allowlist(target)
        return cfg

    def _load_from_file(self, target: Path) -> None:
        search_root = target if target.is_dir() else target.parent
        for fname in CONFIG_FILENAMES:
            cfg_file = search_root / fname
            if cfg_file.exists():
                try:
                    data = json.loads(cfg_file.read_text(encoding="utf-8"))
                    if "entropy_threshold" in data:
                        self.entropy_threshold = float(data["entropy_threshold"])
                    if "ignored_extensions" in data:
                        self.ignored_extensions = set(data["ignored_extensions"])
                    if "ignored_dirs" in data:
                        self.ignored_dirs = set(data["ignored_dirs"])
                    if "output_format" in data:
                        self.output_format = data["output_format"]
                    if "max_line_length" in data:
                        self.max_line_length = int(data["max_line_length"])
                    if "mask_secrets" in data:
                        self.mask_secrets = bool(data["mask_secrets"])
                except (json.JSONDecodeError, OSError):
                    pass
                break

    def _load_allowlist(self, target: Path) -> None:
        search_root = target if target.is_dir() else target.parent
        for fname in ALLOWLIST_FILENAMES:
            aw_file = search_root / fname
            if aw_file.exists():
                try:
                    for line in aw_file.read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if line and not line.startswith("#"):
                            self.allowlist.add(line)
                except OSError:
                    pass
                break

    def is_allowlisted(self, text: str) -> bool:
        return text in self.allowlist
