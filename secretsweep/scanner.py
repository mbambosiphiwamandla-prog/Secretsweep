"""Walk files, apply rules, build findings with a 0-100 score per file."""
import os
from dataclasses import dataclass, field

from .entropy import find_high_entropy
from .rules import MITRE, RULES

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
IGNORE_MARK = "secretsweep:ignore"
MAX_BYTES = 1_000_000


@dataclass
class Finding:
    path: str
    line: int
    rule_id: str
    title: str
    severity: str
    points: int
    why: str
    preview: str  # masked, never the full secret
    mitre: str = MITRE


@dataclass
class FileResult:
    path: str
    findings: list = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(f.points for f in self.findings))


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:2] + "*" * (len(secret) - 4) + secret[-2:]


def scan_text(text: str, path: str = "<text>") -> FileResult:
    res = FileResult(path)
    for no, line in enumerate(text.splitlines(), 1):
        if IGNORE_MARK in line:
            continue
        seen = set()
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                secret = m.group(rule.secret_group)
                if rule.rule_id == "SS007" and secret.lower() in {"changeme", "password", "example"}:
                    continue
                seen.add(secret)
                res.findings.append(Finding(path, no, rule.rule_id, rule.title, rule.severity,
                                            rule.points, rule.why, mask(secret)))
        for val, ent in find_high_entropy(line):
            if val in seen:
                continue
            res.findings.append(Finding(
                path, no, "SS008", "High-entropy secret value", "medium", 20,
                f"Random-looking value (entropy {ent:.1f} bits/char) assigned to a secret-like name.",
                mask(val)))
    return res


def is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def scan_path(root: str):
    results = []
    if os.path.isfile(root):
        paths = [root]
    else:
        paths = []
        for d, dirs, files in os.walk(root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
            paths += [os.path.join(d, f) for f in sorted(files)]
    for p in paths:
        try:
            if os.path.getsize(p) > MAX_BYTES:
                continue
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        if is_binary(raw[:1024]):
            continue
        r = scan_text(raw.decode("utf-8", errors="replace"), p)
        if r.findings:
            results.append(r)
    return results
