"""
Data-egress scanner — detects and redacts secrets + PII in a text payload
BEFORE it leaves for an LLM or external API.

The egress counterpart to stack/mcp_audit.py (which audits MCP configs). It
reuses mcp_audit's CREDENTIAL_PATTERNS and Finding shape, and adds PII patterns
(email, phone, SSN, credit-card PAN + Luhn, IBAN, passport) that do not exist
anywhere else in the repo.

Pure module: only re, json, dataclasses. No external service, no DB, no network.
Safe to import from any service or to run offline (e.g. as an MCP tool).

    from stack.pii_detect import scan_text
    report = scan_text("My key is sk-abc123... email me at rob@example.com", redact=True)
    # report["findings"]      -> 2 findings (DeepSeek key + email)
    # report["redacted_text"] -> "My key is [REDACTED-KEY] email me at [REDACTED-EMAIL]"
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from stack.mcp_audit import CREDENTIAL_PATTERNS, Finding

# ---------------------------------------------------------------------------
# PII patterns (gap closed: these did not exist anywhere in the repo).
# Format matches CREDENTIAL_PATTERNS: (label, regex, severity).
# Patterns are intentionally conservative to limit false positives — PII regex
# is noisier than secret regex, so PAN uses Luhn validation (see _scan_pii).
# ---------------------------------------------------------------------------
PII_PATTERNS: list[tuple[str, str, str]] = [
    # Email — anchored on @ with a TLD to avoid matching version strings / ids.
    ("Email address", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "medium"),
    # US Social Security Number — MUST come before the phone pattern so its
    # stricter NNN-NN-NNNN shape wins the overlap resolution.
    ("US SSN", r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", "high"),
    # International phone: require a leading '+' to avoid swallowing SSNs and
    # other digit runs. With '+', spaces/dashes/digits for 7-15 total digits.
    ("Phone number", r"\+[0-9][0-9 \-]{6,14}[0-9]", "low"),
    # Credit-card PAN (13-19 digits, optionally grouped) — validated by Luhn below.
    ("Credit card number", r"\b(?:\d[ \-]?){13,19}\b", "high"),
    # IBAN (2 country letters + 2 check digits + 11-30 alphanumeric).
    ("IBAN", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", "high"),
    # US/UK passport-ish (1-2 letters + 6-9 digits). Conservative; tagged low.
    ("Passport number", r"\b[A-Z]{1,2}\d{6,9}\b", "low"),
]

# Short uppercase tag used as the Finding.rule + the redaction placeholder token.
# e.g. ("Email address", ...) -> rule "PII" -> placeholder "[REDACTED-EMAIL]".
_REDACT_TOKEN: dict[str, str] = {
    "Email address": "[REDACTED-EMAIL]",
    "Phone number": "[REDACTED-PHONE]",
    "US SSN": "[REDACTED-SSN]",
    "Credit card number": "[REDACTED-CARD]",
    "IBAN": "[REDACTED-IBAN]",
    "Passport number": "[REDACTED-PASSPORT]",
}

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _luhn_ok(candidate: str) -> bool:
    """Return True if the digits in candidate satisfy the Luhn checksum."""
    digits = [int(c) for c in candidate if c.isdigit()]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


@dataclass
class _Hit:
    """A single detected match: span + the finding it produced + redaction token."""
    start: int
    end: int
    finding: Finding
    token: str


def _collect_hits(text: str) -> list[_Hit]:
    """Scan text for secrets + PII and return all non-overlapping hits.

    Overlapping matches are resolved by keeping the earlier-starting, longer
    span (so e.g. a DeepSeek key is not also redacted separately as an OpenAI
    key). This also dedupes the case where two patterns match the same span.
    """
    hits: list[_Hit] = []

    # Secrets — reuse the mcp_audit patterns. We SKIP the last "Generic password
    # in config" rule: it matches "token=..."/"password=..." assignments, which is
    # right for auditing an MCP config file but too noisy (and span-greedy) for a
    # payload-in-flight scanner — it would mask specific high/critical token
    # matches that overlap it. Specific token patterns are always preferred here.
    for label, pattern, severity in CREDENTIAL_PATTERNS:
        if label == "Generic password in config":
            continue
        for m in re.finditer(pattern, text):
            snippet = m.group(0)
            hits.append(_Hit(
                start=m.start(), end=m.end(),
                finding=Finding(
                    rule="SECRET", severity=severity, server="payload",
                    detail=f"{label} detectado en el texto: '{snippet[:12]}…'",
                    remediation="Elimina el secreto del payload antes de enviarlo; rótalo por si ya fue expuesto.",
                ),
                token="[REDACTED-KEY]",
            ))

    # PII — credit-card candidates require Luhn to count, to cut false positives.
    for label, pattern, severity in PII_PATTERNS:
        for m in re.finditer(pattern, text):
            if label == "Credit card number" and not _luhn_ok(m.group(0)):
                continue
            snippet = m.group(0)
            hits.append(_Hit(
                start=m.start(), end=m.end(),
                finding=Finding(
                    rule="PII", severity=severity, server="payload",
                    detail=f"{label} detectado en el texto: '{snippet[:12]}…'",
                    remediation="Redacta o quita este dato personal antes de enviar el payload a un servicio externo.",
                ),
                token=_REDACT_TOKEN.get(label, "[REDACTED]"),
            ))

    return _resolve_overlaps(hits)


def _resolve_overlaps(hits: list[_Hit]) -> list[_Hit]:
    """Drop overlapping hits, preferring earliest start then longest span."""
    if not hits:
        return []
    hits.sort(key=lambda h: (h.start, -(h.end - h.start)))
    kept: list[_Hit] = [hits[0]]
    for h in hits[1:]:
        if h.start >= kept[-1].end:
            kept.append(h)
    return kept


def _redact(text: str, hits: list[_Hit]) -> str:
    """Replace each hit span with its token, right-to-left to keep offsets valid."""
    out = text
    for h in sorted(hits, key=lambda h: h.start, reverse=True):
        out = out[:h.start] + h.token + out[h.end:]
    return out


def scan_text(text: str, redact: bool = True) -> dict:
    """
    Scan a text payload for secrets and PII; optionally return a redacted copy.

    Returns a report dict with the same verdict/by_severity/findings shape as
    audit_mcp_config(), plus a 'redacted_text' field (the input unchanged when
    redact=False or when nothing is found).
    """
    if not text:
        return {
            "total_findings": 0,
            "verdict": "CLEAN — sin datos sensibles detectados en las reglas actuales",
            "by_severity": {s: 0 for s in ("critical", "high", "medium", "low")},
            "findings": [],
            "redacted_text": text or "",
        }

    hits = _collect_hits(text)
    findings = [h.finding for h in hits]

    worst = max((_SEV_RANK.get(f.severity, 0) for f in findings), default=0)
    verdict = {
        4: "CRITICAL — contiene secretos críticos: NO enviar este payload sin redactar",
        3: "HIGH RISK — datos sensibles detectados: redacta antes de enviar",
        2: "MEDIUM — datos personales detectados: revisa antes de enviar",
        1: "LOW — posible dato sensible: revisa antes de enviar",
        0: "CLEAN — sin datos sensibles detectados en las reglas actuales",
    }[worst]

    return {
        "total_findings": len(findings),
        "verdict": verdict,
        "by_severity": {s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low")},
        "findings": [
            {"rule": f.rule, "severity": f.severity, "server": f.server,
             "detail": f.detail, "remediation": f.remediation}
            for f in sorted(findings, key=lambda f: -_SEV_RANK.get(f.severity, 0))
        ],
        "redacted_text": _redact(text, hits) if redact else text,
    }
