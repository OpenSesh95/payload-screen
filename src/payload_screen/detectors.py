"""Detector catalogue. Each one is a compiled pattern plus an optional validator that cuts
false positives (a Luhn check for card numbers, a length check for tokens).

Kinds:
  secret   credentials that grant access; always refuse
  pii      personal data; refuse or redact by policy
  infra    internal addresses; useful to keep out of public artifacts
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable


def luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _not_env_name(match: str) -> bool:
    """`token_env = "API_TOKEN"` names a variable; it is not a secret value."""
    value = re.split(r"[:=]", match, maxsplit=1)[1].strip().strip("'\"")
    return not re.fullmatch(r"[A-Z][A-Z0-9_]*", value)


def _private_ipv4(match: str) -> bool:
    parts = [int(p) for p in match.split(".")]
    if any(p > 255 for p in parts):
        return False
    a, b = parts[0], parts[1]
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127)


@dataclass(frozen=True)
class Detector:
    name: str
    kind: str
    pattern: re.Pattern
    validate: Callable[[str], bool] | None = None

    def find(self, text: str):
        for m in self.pattern.finditer(text):
            if self.validate is None or self.validate(m.group(0)):
                yield m


def _d(name, kind, rx, validate=None, flags=0):
    return Detector(name, kind, re.compile(rx, flags), validate)


DETECTORS: tuple[Detector, ...] = (
    _d("private-key", "secret",
       r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    _d("aws-access-key", "secret", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _d("github-token", "secret", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    _d("slack-token", "secret", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    _d("google-api-key", "secret", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    _d("stripe-secret-key", "secret", r"\b[rs]k_live_[0-9A-Za-z]{20,}\b"),
    _d("llm-api-key", "secret", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b"),
    _d("jwt", "secret", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    _d("bearer-header", "secret", r"(?i)\bauthorization:\s*bearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    _d("password-assignment", "secret",
       r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\w*\b['\"]?\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
       _not_env_name),
    _d("dotenv-secret", "secret",
       r"(?m)^[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN)[A-Z0-9_]*=[^\s#'\"$]{8,}$"),
    _d("url-credentials", "secret", r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@[^\s/]+"),
    _d("email", "pii", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    _d("card-number", "pii", r"\b(?:\d[ -]?){12,18}\d\b", luhn_ok),
    _d("us-ssn", "pii", r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    _d("phone", "pii", r"(?<![\w.])\+?\d{1,3}[ .-]?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}(?![\w.])"),
    _d("private-ipv4", "infra", r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", _private_ipv4),
    _d("tailnet-hostname", "infra", r"\b[a-z0-9-]+\.[a-z0-9-]+\.ts\.net\b"),
)


def by_name() -> dict[str, Detector]:
    return {d.name: d for d in DETECTORS}
