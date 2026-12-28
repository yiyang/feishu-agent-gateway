"""PII detection and masking for Chinese & common international identifiers.

Includes checksum-verified detectors to keep false positives low:
  * Chinese resident ID (GB 11643-1999, ISO 7064 MOD 11-2 check digit)
  * Bank card numbers (ISO/IEC 7812 Luhn checksum)
  * Mainland mobile numbers (strict prefix + boundaries)
  * Email addresses, IPv4 addresses, mainland passport numbers
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_ID_CHECK_MAP = "10X98765432"

_PHONE_RE = re.compile(r"(?<!\d)(?:\+86[- ]?)?1[3-9]\d{9}(?!\d)")
_ID_RE = re.compile(r"(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx](?![0-9A-Za-z])")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
_IPV4_RE = re.compile(r"(?<!\d)(?:\b(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_PASSPORT_RE = re.compile(r"(?<![0-9A-Za-z])(?:[EeGgPpSs]\d{8}|[Ee][A-Za-z]\d{7})(?![0-9A-Za-z])")


@dataclass(frozen=True)
class PIIMatch:
    kind: str
    value: str
    start: int
    end: int
    replacement: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "start": self.start, "end": self.end, "masked": self.replacement}


@dataclass
class PIIScanResult:
    text: str
    matches: list[PIIMatch] = field(default_factory=list)

    @property
    def found(self) -> bool:
        return bool(self.matches)

    @property
    def counts_by_kind(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for m in self.matches:
            out[m.kind] = out.get(m.kind, 0) + 1
        return out


def valid_cn_id(value: str) -> bool:
    if len(value) != 18:
        return False
    body = value[:17]
    if not body.isdigit():
        return False
    total = sum(int(d) * w for d, w in zip(body, _ID_WEIGHTS))
    return _ID_CHECK_MAP[total % 11] == value[17].upper()


def valid_luhn(digits: str) -> bool:
    digits = re.sub(r"[ -]", "", digits)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated digits like 0000000000000000.
    if len(set(digits)) == 1:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class PIIDetector:
    """Scans and masks PII while resolving overlapping matches deterministically."""

    ALL_KINDS = ("id_card_cn", "bank_card", "phone_cn", "email", "passport_cn", "ipv4")

    def __init__(self, *, enabled_kinds: tuple[str, ...] | None = None) -> None:
        self.enabled_kinds = set(enabled_kinds or self.ALL_KINDS)

    def detect(self, text: str) -> list[PIIMatch]:
        if not text:
            return []
        raw: list[PIIMatch] = []

        if "id_card_cn" in self.enabled_kinds:
            for m in _ID_RE.finditer(text):
                if valid_cn_id(m.group(0)):
                    raw.append(PIIMatch("id_card_cn", m.group(0), m.start(), m.end()))

        if "phone_cn" in self.enabled_kinds:
            for m in _PHONE_RE.finditer(text):
                raw.append(PIIMatch("phone_cn", m.group(0), m.start(), m.end()))

        if "bank_card" in self.enabled_kinds:
            for m in _CARD_CANDIDATE_RE.finditer(text):
                compact = re.sub(r"[ -]", "", m.group(0))
                if 13 <= len(compact) <= 19 and valid_luhn(compact):
                    # Avoid flagging a pure 16-digit slice of an ID number context
                    raw.append(PIIMatch("bank_card", m.group(0), m.start(), m.end()))

        if "email" in self.enabled_kinds:
            for m in _EMAIL_RE.finditer(text):
                raw.append(PIIMatch("email", m.group(0), m.start(), m.end()))

        if "passport_cn" in self.enabled_kinds:
            for m in _PASSPORT_RE.finditer(text):
                raw.append(PIIMatch("passport_cn", m.group(0), m.start(), m.end()))

        if "ipv4" in self.enabled_kinds:
            for m in _IPV4_RE.finditer(text):
                parts = m.group(0).split(".")
                if len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts):
                    raw.append(PIIMatch("ipv4", m.group(0), m.start(), m.end()))

        # Sort by priority of specific kinds then longest span first.
        priority = {"id_card_cn": 0, "phone_cn": 1, "bank_card": 2, "email": 3, "passport_cn": 4, "ipv4": 5}
        raw.sort(key=lambda x: (priority.get(x.kind, 9), -(x.end - x.start), x.start))
        kept: list[PIIMatch] = []
        occupied: list[tuple[int, int]] = []
        for item in raw:
            if any(not (item.end <= s or item.start >= e) for s, e in occupied):
                continue
            occupied.append((item.start, item.end))
            kept.append(item)
        kept.sort(key=lambda x: x.start)
        return kept

    def redact(self, text: str, *, style: str = "placeholder") -> PIIScanResult:
        """Mask PII in ``text``.

        Styles:
          * ``placeholder`` -> ``[PHONE]`` / ``[ID_CARD_CN]`` ...
          * ``mask`` -> preserve first 3 and last 2 chars with ``*`` fill
          * ``hash`` -> ``[sha256:xxxxxxxxxxxx]`` pseudonym for correlation
        """
        matches = self.detect(text)
        if not matches:
            return PIIScanResult(text=text, matches=[])
        pieces: list[str] = []
        last = 0
        out_matches: list[PIIMatch] = []
        for m in matches:
            rep = self._replacement(m, style)
            pieces.append(text[last:m.start])
            pieces.append(rep)
            last = m.end
            out_matches.append(PIIMatch(m.kind, m.value, m.start, m.start + len(rep), rep))
        pieces.append(text[last:])
        return PIIScanResult(text="".join(pieces), matches=out_matches)

    @staticmethod
    def _replacement(m: PIIMatch, style: str) -> str:
        if style == "mask":
            v = m.value
            if len(v) <= 6:
                return v[0] + "*" * (len(v) - 1)
            return f"{v[:3]}{'*' * min(8, len(v) - 5)}{v[-2:]}"
        if style == "hash":
            import hashlib

            return f"[sha256:{hashlib.sha256(m.value.encode()).hexdigest()[:12]}]"
        return f"[{m.kind.upper()}]"

    def contains_pii(self, text: str) -> bool:
        return bool(self.detect(text))
