import re
from secretguard.patterns import PATTERNS, SecretPattern


class TestPatternsStructure:
    def test_all_patterns_have_required_attrs(self):
        for sp in PATTERNS:
            assert isinstance(sp.pattern, re.Pattern)
            assert isinstance(sp.label, str)
            assert sp.severity in ("critical", "high", "medium", "low")
            assert isinstance(sp.provider, str)

    def test_no_duplicate_labels(self):
        labels = [sp.label for sp in PATTERNS]
        assert len(labels) == len(set(labels))


def _get_pattern(label_contains):
    for sp in PATTERNS:
        if label_contains in sp.label:
            return sp.pattern
    raise AssertionError(f"Pattern containing '{label_contains}' not found")

class TestAwsPatterns:
    def test_aws_access_key(self):
        pat = _get_pattern("AKIA")
        assert pat.search("AKIA1234567890123456")
        assert not pat.search("XAKIA1234567890123456")

    def test_aws_secret_key_not_broad(self):
        pat = _get_pattern("Potential AWS")
        assert pat.search("A" * 40)
        assert not pat.search("short_string_here_x")


class TestGithubPatterns:
    @classmethod
    def setup_class(cls):
        cls.gh_pats = [sp for sp in PATTERNS if sp.provider == "github"]

    def test_ghp_token(self):
        pat = [sp for sp in self.gh_pats if "Personal" in sp.label][0].pattern
        token = "ghp_" + "a" * 36
        assert pat.search(token)
        assert not pat.search("xghp_" + "a" * 36)


class TestPrivateKey:
    def test_rsa_key(self):
        pat = [sp for sp in PATTERNS if "Private Key" in sp.label][0].pattern
        assert pat.search("-----BEGIN RSA PRIVATE KEY-----")
        assert pat.search("-----BEGIN EC PRIVATE KEY-----")
        assert pat.search("-----BEGIN OPENSSH PRIVATE KEY-----")


class TestJWT:
    def test_jwt_token(self):
        pat = [sp for sp in PATTERNS if "JWT" in sp.label][0].pattern
        header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
        sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        assert pat.search(f"{header}.{payload}.{sig}")


class TestStripe:
    def test_sk_live(self):
        pat = [sp for sp in PATTERNS if sp.provider == "stripe"][0].pattern
        assert pat.search("sk_live_" + "a" * 24)
        assert not pat.search("not_a_key_here")
