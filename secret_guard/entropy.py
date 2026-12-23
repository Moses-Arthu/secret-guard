"""Finds quoted strings that look randomly generated, for keys no pattern knows."""

import math
import re
from collections import Counter

THRESHOLD = 4.3  # Lower catches more, but raises more false alarms.

_CANDIDATE = re.compile(r"([\"'`])(?P<secret>[A-Za-z0-9+/_=-]{24,200})\1")

# Generated files full of harmless checksums.
SKIP_FILES = (
    "*.lock", "*-lock.json", "*-lock.yaml", "go.sum", "*.min.js", "*.map", "*.ipynb",
    "*.svg",
)


def shannon_entropy(text: str) -> float:
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def find_random_strings(line: str):
    """Yield regex matches whose `secret` group looks random."""
    for match in _CANDIDATE.finditer(line):
        value = match["secret"]
        mixed = (
            any(c.isdigit() for c in value)
            and any(c.isupper() for c in value)
            and any(c.islower() for c in value)
        )
        if mixed and shannon_entropy(value) >= THRESHOLD:
            yield match
