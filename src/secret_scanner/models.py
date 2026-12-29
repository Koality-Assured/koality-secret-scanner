"""Detector and rule-pack interfaces, separated from the scan engine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal, Protocol

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]

# Documented default Shannon entropy threshold (bits per code point) for generic detection.
DEFAULT_ENTROPY_THRESHOLD = 3.5
MAX_ENTROPY_THRESHOLD = 8.0


@dataclass(frozen=True)
class Rule:
    """Single compiled detection rule loaded from a versioned rule pack."""

    id: str
    severity: Severity
    confidence: Confidence
    pattern: re.Pattern[str]
    version: str | None = None
    description: str = ""
    secret_group: int = 0
    keywords: tuple[str, ...] = field(default_factory=tuple)
    entropy_threshold: float | None = None
    stopwords: tuple[str, ...] = field(default_factory=tuple)
    stopword_group: int | None = None


@dataclass(frozen=True)
class RulePack:
    """Versioned collection of rules decoupled from the scanner engine."""

    name: str
    version: str
    schema_version: str
    description: str = ""
    default_entropy_threshold: float | None = None
    rules: tuple[Rule, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ScanTarget:
    """Normalized text target passed to a detector."""

    path: str
    content: str
    source: Literal["file", "stdin"] = "file"


@dataclass(frozen=True)
class RawMatch:
    """Detector match before envelope normalization and hashing."""

    rule_id: str
    rule_version: str | None
    severity: Severity
    confidence: Confidence
    path: str
    start_line: int
    start_column: int
    end_line: int
    evidence: str
    message: str


class Detector(Protocol):
    """Protocol implemented by secret detectors executed by the scan engine."""

    def scan_target(self, target: ScanTarget) -> list[RawMatch]:
        """Inspect a normalized scan target and return raw matches."""
