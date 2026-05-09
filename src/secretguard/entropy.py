"""
Shannon entropy calculation for detecting high-entropy strings
that may represent secrets, tokens, or keys.
"""

import math
import re


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: dict = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+./=]{16,}")


def extract_entropy_tokens(line: str) -> list[tuple[str, float]]:
    tokens = []
    seen = set()
    for token in ENTROPY_TOKEN_RE.findall(line):
        if token in seen:
            continue
        seen.add(token)
        ent = shannon_entropy(token)
        tokens.append((token, ent))
    return tokens
