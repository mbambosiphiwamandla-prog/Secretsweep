"""Shannon entropy helper for spotting random-looking strings."""
import math
import re
from collections import Counter

CANDIDATE = re.compile(
    r"(?i)\b[\w.-]*(?:key|secret|token|passw\w*|auth)[\w.-]*\b\s*[:=]\s*['\"]?([A-Za-z0-9+/=_-]{20,})['\"]?")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def find_high_entropy(line: str, threshold: float = 4.0):
    """Yield (secret, entropy) for values assigned to secret-like names."""
    for m in CANDIDATE.finditer(line):
        val = m.group(1)
        e = shannon(val)
        if e >= threshold:
            yield val, e
