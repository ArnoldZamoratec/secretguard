import tempfile
from pathlib import Path
from secretguard.config import Config
from secretguard.scanner import scan_file, scan_directory, is_binary_file, should_ignore


def _make_file(tmpdir: Path, name: str, content: str) -> Path:
    fp = tmpdir / name
    fp.parent.mkdir(parents=True, exist_ok=True)
    fp.write_text(content, encoding="utf-8")
    return fp


class TestScanFile:
    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = _make_file(Path(tmp), "empty.txt", "")
            findings = scan_file(fp, Config())
            assert findings == []

    def test_aws_key_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = _make_file(Path(tmp), "config.txt", "AWS_KEY=AKIA1234567890123456")
            findings = scan_file(fp, Config())
            assert len(findings) >= 1
            assert findings[0].type == "regex"
            assert "AKIA" in findings[0].label

    def test_private_key_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = _make_file(Path(tmp), "key.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...")
            findings = scan_file(fp, Config())
            assert any(f.type == "regex" and "Private Key" in f.label for f in findings)

    def test_entropy_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = _make_file(Path(tmp), "data.txt", "aB3xK9mP2qR7zW1vY5_abcdefgh")
            cfg = Config(entropy_threshold=4.0)
            findings = scan_file(fp, cfg)
            assert any(f.type == "entropy" for f in findings)

    def test_allowlist_suppresses(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = _make_file(Path(tmp), "data.txt", "AKIA1234567890123456")
            cfg = Config(allowlist={"AKIA1234567890123456"})
            findings = scan_file(fp, cfg)
            assert len(findings) == 0

    def test_binary_file_scan_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "data.bin"
            fp.write_bytes(b"\x00\x01\x02\x03")
            cfg = Config()
            findings = scan_file(fp, cfg)
            assert findings == []

    def test_no_duplicate_regex_and_entropy(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = _make_file(Path(tmp), "creds.txt",
                            "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            cfg = Config(entropy_threshold=0.1)
            findings = scan_file(fp, cfg)
            labels = [f.label for f in findings]
            assert labels.count("GitHub Personal Access Token") == 1


class TestIsBinaryFile:
    def test_text_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "test.txt"
            fp.write_text("hello world")
            assert not is_binary_file(fp)

    def test_binary_with_null(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "test.bin"
            fp.write_bytes(b"hello\x00world")
            assert is_binary_file(fp)


class TestShouldIgnore:
    def test_ignored_extension(self):
        cfg = Config()
        assert should_ignore(Path("image.png"), cfg)
        assert should_ignore(Path("archive.zip"), cfg)
        assert not should_ignore(Path("main.py"), cfg)

    def test_ignored_dir(self):
        cfg = Config()
        assert should_ignore(Path("project/node_modules/pkg/index.js"), cfg)
        assert should_ignore(Path("project/.git/config"), cfg)
        assert not should_ignore(Path("project/src/main.py"), cfg)


class TestScanDirectory:
    def test_skips_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_file(root, "src/main.py", "x = 1")
            _make_file(root, "node_modules/pkg/index.js", "secret = 1")
            findings = scan_directory(root, Config())
            assert len(findings) == 0
