"""Detection rules. Each rule maps to MITRE ATT&CK T1552.001 (Credentials In Files)."""
import re
from dataclasses import dataclass

MITRE = "T1552.001"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str  # high / medium / low
    points: int
    pattern: re.Pattern
    why: str
    secret_group: int = 0


def _r(rule_id, title, severity, points, regex, why, group=0):
    return Rule(rule_id, title, severity, points, re.compile(regex), why, group)


RULES = [
    _r("SS001", "AWS access key ID", "high", 40,
       r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
       "AWS key IDs start with AKIA or ASIA. Paired with a secret key they give API access."),
    _r("SS002", "GitHub token", "high", 40,
       r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b",
       "GitHub tokens grant repository access and should never be committed."),
    _r("SS003", "Private key block", "high", 50,
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----",
       "A private key in a file lets anyone who reads it impersonate the owner."),
    _r("SS004", "Slack token", "high", 35,
       r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
       "Slack tokens can read or post messages in a workspace."),
    _r("SS005", "JSON Web Token", "medium", 20,
       r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
       "A JWT may still be valid and carries identity claims."),
    _r("SS006", "Credentials in URL", "high", 35,
       r"\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]+:([^\s/@'\"]{3,})@[^\s/'\"]+",
       "A password inside a URL is stored in logs, history and config files.", 1),
    _r("SS007", "Hardcoded password", "medium", 25,
       r"(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|token)[\w.-]*\s*[:=]\s*['\"]([^'\"\s]{6,})['\"]",
       "A literal password or key assigned in code is readable by anyone with the file.", 1),
]
