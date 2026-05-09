import tempfile
import json
from pathlib import Path
from secretguard.config import Config


class TestConfigLoad:
    def test_default_config(self):
        cfg = Config()
        assert cfg.entropy_threshold == 4.5
        assert ".git" in cfg.ignored_dirs
        assert ".pyc" in cfg.ignored_extensions
        assert cfg.output_format == "color"
        assert cfg.mask_secrets is True

    def test_load_from_json_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_data = {
                "entropy_threshold": 3.5,
                "output_format": "json",
                "ignored_dirs": ["custom_dir"],
                "ignored_extensions": [".custom"],
            }
            (root / ".secretguardrc").write_text(json.dumps(cfg_data), encoding="utf-8")
            cfg = Config.load(root)
            assert cfg.entropy_threshold == 3.5
            assert cfg.output_format == "json"
            assert "custom_dir" in cfg.ignored_dirs
            assert ".custom" in cfg.ignored_extensions

    def test_allowlist_loaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".secretguard-allowlist").write_text(
                "known_false_positive\nanother_fp\n", encoding="utf-8"
            )
            cfg = Config.load(root)
            assert "known_false_positive" in cfg.allowlist
            assert "another_fp" in cfg.allowlist

    def test_allowlist_ignores_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".secretguard-allowlist").write_text(
                "# this is a comment\nreal_value\n", encoding="utf-8"
            )
            cfg = Config.load(root)
            assert "real_value" in cfg.allowlist
            assert "# this is a comment" not in cfg.allowlist

    def test_is_allowlisted(self):
        cfg = Config(allowlist={"supersecret"})
        assert cfg.is_allowlisted("supersecret")
        assert not cfg.is_allowlisted("not_in_list")
