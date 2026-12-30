"""Pull an OTP / verification code / magic-link / reset-token out of an email body,
and evaluate OTP/token entropy for predictable or brute-forceable patterns.
"""
from __future__ import annotations

import re

OTP_RE = re.compile(r"\b(\d{4,8})\b")
LINK_RE = re.compile(r"https?://[^\s\"'>]+")
TOKEN_IN_LINK_RE = re.compile(r"(?:token|code|reset|confirm)=([A-Za-z0-9\-_\.]{8,})", re.I)


def extract_otp(body: str) -> str | None:
    # prefer a code near words like 'code'/'otp'
    for m in re.finditer(r"(?i)(?:code|otp|pin)[^\d]{0,12}(\d{4,8})", body or ""):
        return m.group(1)
    m = OTP_RE.search(body or "")
    return m.group(1) if m else None


def extract_all_otps(body: str) -> list[str]:
    found: list[str] = []
    for m in re.finditer(r"(?i)(?:code|otp|pin)[^\d]{0,12}(\d{4,8})", body or ""):
        if m.group(1) not in found:
            found.append(m.group(1))
    for m in OTP_RE.finditer(body or ""):
        if m.group(1) not in found:
            found.append(m.group(1))
    return found


def extract_link(body: str) -> str | None:
    m = LINK_RE.search(body or "")
    return m.group(0) if m else None


def extract_token(body: str) -> str | None:
    m = TOKEN_IN_LINK_RE.search(body or "")
    return m.group(1) if m else None


def analyze_otp_security(code: str) -> list[str]:
    """Return security weaknesses observed in an extracted OTP/reset token."""
    issues: list[str] = []
    if not code:
        return issues
    if code.isdigit():
        if len(code) <= 4:
            issues.append("short_4_digit_otp (10,000 combinations)")
        if len(set(code)) <= 2:
            issues.append("low_entropy_repeated_digits")
        if code in "0123456789" or code in "9876543210":
            issues.append("sequential_otp_pattern")
    elif len(code) < 16:
        issues.append("short_alphanumeric_token (<16 chars)")
    return issues
