"""Rule-pack-backed detector implementing the Detector protocol."""

from __future__ import annotations

from bisect import bisect_right

from secret_scanner.models import RawMatch, RulePack, ScanTarget


def _line_starts(text: str) -> list[int]:
    """Return sorted character offsets for the start of each 1-based line."""
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _offset_to_line_col(starts: list[int], offset: int) -> tuple[int, int]:
    """Convert a 0-based character offset to 1-based (line, column)."""
    line_idx = bisect_right(starts, offset) - 1
    return line_idx + 1, (offset - starts[line_idx]) + 1


class RulePackDetector:
    """Offline deterministic detector driven by a validated RulePack."""

    def __init__(self, pack: RulePack) -> None:
        self._pack = pack

    @property
    def pack(self) -> RulePack:
        return self._pack

    def scan_target(self, target: ScanTarget) -> list[RawMatch]:
        """Run all rules in the pack against a single normalized target."""
        if not self._pack.rules or not target.content:
            return []

        lowered = target.content.lower()
        starts = _line_starts(target.content)
        matches: list[RawMatch] = []

        for rule in self._pack.rules:
            if rule.keywords and not any(kw in lowered for kw in rule.keywords):
                continue

            for found in rule.pattern.finditer(target.content):
                group_idx = rule.secret_group
                evidence = found.group(group_idx)
                span_start, span_end = found.span(group_idx)
                if not evidence:
                    continue

                start_line, start_col = _offset_to_line_col(starts, span_start)
                end_offset = max(span_start, span_end - 1)
                end_line, _ = _offset_to_line_col(starts, end_offset)
                message = rule.description or f"Matched rule {rule.id}."

                matches.append(
                    RawMatch(
                        rule_id=rule.id,
                        rule_version=rule.version,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        path=target.path,
                        start_line=start_line,
                        start_column=start_col,
                        end_line=end_line,
                        evidence=evidence,
                        message=message,
                    )
                )

        return matches
