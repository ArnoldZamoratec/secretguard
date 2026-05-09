import pytest
from secretguard.entropy import shannon_entropy, extract_entropy_tokens


class TestShannonEntropy:
    def test_empty_string(self):
        assert shannon_entropy("") == 0.0

    def test_single_char(self):
        assert shannon_entropy("a") == 0.0

    def test_repeated_char(self):
        assert shannon_entropy("aaaaa") == 0.0

    def test_high_entropy(self):
        ent = shannon_entropy("aB3$xK9#mP2@qR7!zW")
        assert ent > 4.0

    def test_low_entropy(self):
        ent = shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        assert ent == 0.0


class TestExtractEntropyTokens:
    def test_no_tokens(self):
        assert extract_entropy_tokens("hello world") == []

    def test_short_token(self):
        assert extract_entropy_tokens("short") == []

    def test_long_token_found(self):
        tokens = extract_entropy_tokens("abcdefGHIJKLMNOPQRSTUVWXYZ")
        assert len(tokens) == 1
        assert tokens[0][1] > 4.0

    def test_multiple_tokens(self):
        tokens = extract_entropy_tokens("token1_abcdefghijklmnop token2_abcdefghijklmnop")
        assert len(tokens) == 2

    def test_deduplicates(self):
        tokens = extract_entropy_tokens("dup_abcdefghijklmnop dup_abcdefghijklmnop")
        assert len(tokens) == 1
