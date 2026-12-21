"""Find keys, passwords, identity numbers and contact details in a piece of text.

Every rule is a regular expression, sometimes followed by a check that the value is real (a card number
must pass the Luhn check, a Chilean RUT its check digit, an IBAN its mod-97 check). Values that look like
documentation placeholders ("sk-...", "your-api-key", "AKIAIOSFODNN7EXAMPLE") are ignored.

The raw value is kept in memory only to compare it with others; anything printed uses ``masked``.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field

SECRET, IDENTITY, CONTACT = "secret", "identity", "contact"
HIGH, LOW = "high", "low"


@dataclass(frozen=True)
class Hit:
    rule: str
    label: str
    group: str
    severity: str
    value: str = field(repr=False)

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.value.encode("utf-8")).hexdigest()[:10]

    @property
    def masked(self) -> str:
        return mask(self.value, self.group)


def mask(value: str, group: str) -> str:
    """Enough of the value to recognise it, never enough to use it."""
    n = len(value)
    if group == SECRET:
        if n >= 24:
            return f"{value[:7]}…{value[-2:]}"
        if n >= 16 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", value):
            return f"{value[:4]}…{value[-2:]}"
        if n >= 6:
            return f"{value[0]}{'*' * (n - 2)}{value[-1]} ({n} characters)"
        return "*" * n
    if group == IDENTITY:
        compact = re.sub(r"[\s.-]", "", value)
        return "…" + compact[-4:] if len(compact) > 6 else "*" * len(compact)
    if "@" in value:
        user, _, domain = value.partition("@")
        return f"{user[:1]}***@{domain}"
    digits = re.sub(r"\D", "", value)
    return "…" + digits[-4:]


# ---------------------------------------------------------------------------
# checks that a value is real

_PLACEHOLDER = re.compile(
    r"example|your[_-]?|xxxx|\.\.\.|…|<|>|\{|\}|\*\*\*|changeme|change_me|placeholder|dummy|redacted|sample|"
    r"insert|replace|fake|test[_-]?key|my[_-]?(api[_-]?)?key|secret_here|token_here|password_here",
    re.IGNORECASE,
)


_DOC_EMAIL = re.compile(
    r"@(?:[\w-]+\.)*(?:example|test|invalid|localhost)(?:\.[a-z]+)?$|^(?:noreply|no-reply|user|name|you)@", re.IGNORECASE
)


def entropy(value: str) -> float:
    counts = {ch: value.count(ch) for ch in set(value)}
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def real_value(value: str) -> bool:
    return bool(value) and not _PLACEHOLDER.search(value) and len(set(value)) > 3


_CODE = re.compile(r"[()\[\]$%]|^(?:os|env|process|self|this|config|settings|request|params|args|data|getenv)\b", re.I)


def random_looking(value: str) -> bool:
    return real_value(value) and not _CODE.search(value) and entropy(value) >= 3.0 and any(ch.isdigit() for ch in value)


def password_like(value: str) -> bool:
    """A password typed in prose: not a plain word, not a piece of code."""
    value = value.rstrip(".?")
    return real_value(value) and not _CODE.search(value) and not value.isalpha() and len(value) >= 6


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def card_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    return 13 <= len(digits) <= 19 and len(set(digits)) > 1 and bool(re.match(r"4|5[1-5]|2[2-7]|3[47]|6", digits)) and luhn_ok(digits)


def rut_ok(value: str) -> bool:
    body, _, dv = value.replace(".", "").upper().partition("-")
    if not body.isdigit() or len(body) < 7:
        return False
    total, factor = 0, 2
    for ch in reversed(body):
        total += int(ch) * factor
        factor = 2 if factor == 7 else factor + 1
    expected = {10: "K", 11: "0"}.get(11 - total % 11, str(11 - total % 11))
    return dv == expected


def cpf_ok(value: str) -> bool:
    digits = [int(ch) for ch in re.sub(r"\D", "", value)]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for size in (9, 10):
        check = sum(d * (size + 1 - i) for i, d in enumerate(digits[:size])) * 10 % 11 % 10
        if check != digits[size]:
            return False
    return True


def iban_ok(value: str) -> bool:
    compact = value.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34:
        return False
    moved = compact[4:] + compact[:4]
    number = "".join(str(int(ch, 36)) for ch in moved)
    return int(number) % 97 == 1


def dni_ok(value: str) -> bool:
    compact = value.replace("-", "").upper()
    return compact[:8].isdigit() and "TRWAGMYFPDXBNJZSQVHLCKE"[int(compact[:8]) % 23] == compact[8]


# ---------------------------------------------------------------------------
# rules: (rule id, label, group, severity, pattern, value group, check)

Rule = tuple[str, str, str, str, "re.Pattern[str]", int, Callable[[str], bool]]


def _rule(rule: str, label: str, group: str, severity: str, pattern: str, value_group: int = 0, check=real_value, flags=0) -> Rule:
    return (rule, label, group, severity, re.compile(pattern, flags), value_group, check)


RULES: list[Rule] = [
    # keys with a known shape
    _rule("anthropic-key", "Anthropic API key", SECRET, HIGH, r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}"),
    _rule("openai-key", "OpenAI API key", SECRET, HIGH, r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"),
    _rule("openai-key", "OpenAI API key", SECRET, HIGH, r"\bsk-[A-Za-z0-9]{40,}\b"),
    _rule("stripe-key", "Stripe secret key", SECRET, HIGH, r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
    _rule("github-token", "GitHub token", SECRET, HIGH, r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"),
    _rule("aws-key-id", "AWS access key ID", SECRET, HIGH, r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    _rule(
        "aws-secret",
        "AWS secret access key",
        SECRET,
        HIGH,
        r"aws_?secret_?access_?key\s*[=:]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])",
        1,
        flags=re.IGNORECASE,
    ),
    _rule("google-key", "Google API key", SECRET, HIGH, r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
    _rule("slack-token", "Slack token", SECRET, HIGH, r"\bxox[abprs]-[A-Za-z0-9-]{20,}"),
    _rule("huggingface-token", "Hugging Face token", SECRET, HIGH, r"\bhf_[A-Za-z0-9]{30,}"),
    _rule("private-key", "private key", SECRET, HIGH, r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]{20,}?-----END", 0, lambda v: True),
    _rule("jwt", "session or access token (JWT)", SECRET, HIGH, r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}"),
    # passwords
    _rule(
        "url-password",
        "password in a connection string",
        SECRET,
        HIGH,
        r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"']+:([^\s@/\"']{4,})@",
        1,
        flags=re.IGNORECASE,
    ),
    _rule(
        "env-secret",
        "secret in a config line",
        SECRET,
        HIGH,
        r"\b[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)[A-Za-z0-9_]*[\"']?\s*[=:]\s*[\"']?([^\s\"',;]{12,})",
        1,
        random_looking,
        re.IGNORECASE,
    ),
    _rule(
        "password",
        "password",
        SECRET,
        HIGH,
        r"\b(?:password|passcode|passwd|contraseña|contrasena|clave|senha)\s*(?:is|es|é|era|was|:|=)\s*[\"']?([^\s\"',;]{6,})",
        1,
        password_like,
        re.IGNORECASE,
    ),
    # identity and payment
    _rule("card", "card number", IDENTITY, HIGH, r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])", 0, card_ok),
    _rule("iban", "bank account (IBAN)", IDENTITY, HIGH, r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b", 0, iban_ok),
    _rule("rut", "Chilean RUT", IDENTITY, HIGH, r"(?<![\d.])\d{1,2}\.?\d{3}\.?\d{3}-[\dkK](?![\w-])", 0, rut_ok),
    _rule("cpf", "Brazilian CPF", IDENTITY, HIGH, r"(?<![\d.])\d{3}\.\d{3}\.\d{3}-\d{2}(?![\d-])", 0, cpf_ok),
    _rule("dni", "Spanish DNI", IDENTITY, HIGH, r"\b\d{8}-?[A-Z]\b", 0, dni_ok),
    _rule(
        "ssn",
        "US Social Security number",
        IDENTITY,
        HIGH,
        r"\b(?:ssn|social security(?: number| no\.?)?)\D{0,12}((?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4})\b",
        1,
        flags=re.IGNORECASE,
    ),
    _rule(
        "passport",
        "passport number",
        IDENTITY,
        HIGH,
        r"\b(?:passport|pasaporte|passaporte)(?: number| no\.?| n[º°o]\.?| número| numero)?"
        r"\s*(?:is|es|:|#)?\s*([A-Z]{0,3}\d[A-Z0-9]{5,8})\b",
        1,
        flags=re.IGNORECASE,
    ),
    # contact details
    _rule(
        "email",
        "e-mail address",
        CONTACT,
        LOW,
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        0,
        lambda v: not _DOC_EMAIL.search(v),
    ),
    _rule("phone", "phone number", CONTACT, LOW, r"(?<![\w+])\+\d{1,3}[ -]?\(?\d{1,4}\)?(?:[ -]?\d){6,10}(?!\d)"),
]


def scan_text(text: str) -> list[Hit]:
    """All hits in ``text``, longest first when two rules match the same characters."""
    found: list[tuple[int, int, Hit]] = []
    for rule, label, group, severity, pattern, value_group, check in RULES:
        for match in pattern.finditer(text):
            value = match.group(value_group).strip()
            if rule == "password":
                value = value.rstrip(".?")
            if not value or not check(value):
                continue
            start, end = match.span(value_group)
            if any(s <= start < e or start <= s < end for s, e, _ in found):
                continue
            found.append((start, end, Hit(rule, label, group, severity, value)))
    found.sort(key=lambda item: item[0])
    return [hit for _, _, hit in found]
