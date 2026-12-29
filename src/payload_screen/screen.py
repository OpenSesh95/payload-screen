"""Scan, redact, and gate records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from .detectors import DETECTORS, Detector

ALLOW_MARKER = "screen:allow"


@dataclass(frozen=True)
class Finding:
    detector: str
    kind: str
    start: int
    end: int
    line: int
    preview: str  # masked: never the full matched value

    def as_dict(self) -> dict:
        return self.__dict__.copy()


class Refused(ValueError):
    def __init__(self, findings: list[Finding], field: str | None = None) -> None:
        where = f" in field {field!r}" if field else ""
        names = ", ".join(sorted({f.detector for f in findings}))
        super().__init__(f"refused{where}: {names}")
        self.findings = findings
        self.field = field


def _mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{'*' * 4}({len(value)} chars)"


def _select(kinds: Iterable[str] | None, skip: Iterable[str] = ()) -> list[Detector]:
    kinds = set(kinds) if kinds else None
    skip = set(skip)
    return [d for d in DETECTORS if (kinds is None or d.kind in kinds) and d.name not in skip]


def screen(text: str, kinds: Iterable[str] | None = None, skip: Iterable[str] = ()) -> list[Finding]:
    """Every finding, in order. Lines containing `screen:allow` are ignored (for docs and tests)."""
    allowed_lines = {i for i, ln in enumerate(text.splitlines(), 1) if ALLOW_MARKER in ln}
    found: list[Finding] = []
    taken: list[tuple[int, int]] = []
    for det in _select(kinds, skip):  # catalogue order = priority, so a key isn't also a "phone"
        for m in det.find(text):
            s, e = m.span()
            if any(s < te and e > ts for ts, te in taken):
                continue
            line = text.count("\n", 0, s) + 1
            if line in allowed_lines:
                continue
            taken.append((s, e))
            found.append(Finding(det.name, det.kind, s, e, line, _mask(m.group(0))))
    return sorted(found, key=lambda f: f.start)


def redact(text: str, kinds: Iterable[str] | None = None, skip: Iterable[str] = ()) -> str:
    out, pos = [], 0
    for f in screen(text, kinds, skip):
        out.append(text[pos:f.start])
        out.append(f"<redacted:{f.detector}>")
        pos = f.end
    out.append(text[pos:])
    return "".join(out)


def screen_record(record: Mapping, allow_fields: Iterable[str] | None = None,
                  free_text: Iterable[str] = (), kinds: Iterable[str] | None = None) -> dict:
    """Gate a record before it is stored or sent.

    - allow_fields: if given, any other field is refused outright (allowlist, not blocklist).
    - free_text: fields that are scanned; a finding refuses the whole record.
    Returns a shallow copy of the record when it passes.
    """
    if allow_fields is not None:
        extra = set(record) - set(allow_fields)
        if extra:
            raise ValueError(f"refused: fields not on the allowlist: {sorted(extra)}")
    for field in free_text:
        value = record.get(field)
        if isinstance(value, str):
            hits = screen(value, kinds)
            if hits:
                raise Refused(hits, field)
    return dict(record)
