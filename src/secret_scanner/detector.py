"""Rule-pack-backed detector implementing the Detector protocol."""

from __future__ import annotations

from bisect import bisect_right

from secret_scanner.filters import (
    MAX_DECODE_CANDIDATES_PER_TARGET,
    MAX_DECODE_TOTAL_BYTES,
    decode_base64_once,
    decode_percent_once,
    is_line_allowlisted,
    iter_base64_candidates,
    matches_stopword,
    shannon_entropy,
)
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


def _split_lines_lf(text: str) -> list[str]:
    """Split normalized LF text into lines without losing trailing empty lines."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


class RulePackDetector:
    """Offline deterministic detector driven by a validated RulePack."""

    def __init__(
        self,
        pack: RulePack,
        *,
        decode_base64: bool = False,
        decode_url: bool = False,
    ) -> None:
        self._pack = pack
        self._decode_base64 = decode_base64
        self._decode_url = decode_url

    @property
    def pack(self) -> RulePack:
        return self._pack

    @property
    def decode_base64(self) -> bool:
        return self._decode_base64

    @property
    def decode_url(self) -> bool:
        return self._decode_url

    def _scan_text(
        self,
        text: str,
        path: str,
        *,
        check_allow: bool = True,
        message_suffix: str = "",
        override_location: tuple[int, int, int] | None = None,
    ) -> list[RawMatch]:
        if not self._pack.rules or not text:
            return []

        lowered = text.lower()
        starts = _line_starts(text)
        lines = _split_lines_lf(text) if check_allow else []
        matches: list[RawMatch] = []

        for rule in self._pack.rules:
            if rule.keywords and not any(kw in lowered for kw in rule.keywords):
                continue

            for found in rule.pattern.finditer(text):
                group_idx = rule.secret_group
                evidence = found.group(group_idx)
                if not evidence:
                    continue

                span_start, span_end = found.span(group_idx)
                start_line, start_col = _offset_to_line_col(starts, span_start)
                end_offset = max(span_start, span_end - 1)
                end_line, end_col_inclusive = _offset_to_line_col(starts, end_offset)

                if check_allow:
                    col_start_0 = start_col - 1
                    col_end_0 = (
                        end_col_inclusive if span_end > span_start else col_start_0
                    )
                    if is_line_allowlisted(
                        lines, start_line, end_line, col_start_0, col_end_0
                    ):
                        continue

                if rule.stopwords:
                    sw_target = (
                        found.group(rule.stopword_group) or ""
                        if rule.stopword_group is not None
                        else evidence
                    )
                    if matches_stopword(sw_target, rule.stopwords):
                        continue

                if (
                    rule.entropy_threshold is not None
                    and rule.entropy_threshold > 0.0
                    and shannon_entropy(evidence) < rule.entropy_threshold
                ):
                    continue

                if override_location is not None:
                    out_start_line, out_start_col, out_end_line = override_location
                else:
                    out_start_line, out_start_col, out_end_line = (
                        start_line,
                        start_col,
                        end_line,
                    )

                base_message = rule.description or f"Matched rule {rule.id}."
                matches.append(
                    RawMatch(
                        rule_id=rule.id,
                        rule_version=rule.version,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        path=path,
                        start_line=out_start_line,
                        start_column=out_start_col,
                        end_line=out_end_line,
                        evidence=evidence,
                        message=f"{base_message}{message_suffix}",
                    )
                )

        return matches

    def _scan_base64(
        self,
        target: ScanTarget,
        starts: list[int],
        source_lines: list[str],
        seen: set[tuple[str, int, str]],
    ) -> list[RawMatch]:
        decoded_matches: list[RawMatch] = []
        candidates = 0
        total_decoded_bytes = 0

        for span_start, span_end, token in iter_base64_candidates(target.content):
            if candidates >= MAX_DECODE_CANDIDATES_PER_TARGET:
                break
            candidates += 1

            decoded = decode_base64_once(token)
            if decoded is None:
                continue

            total_decoded_bytes += len(decoded.encode("utf-8"))
            if total_decoded_bytes > MAX_DECODE_TOTAL_BYTES:
                break

            src_start_line, src_start_col = _offset_to_line_col(starts, span_start)
            src_end_offset = max(span_start, span_end - 1)
            src_end_line, src_end_col_inclusive = _offset_to_line_col(
                starts, src_end_offset
            )

            if is_line_allowlisted(
                source_lines,
                src_start_line,
                src_end_line,
                src_start_col - 1,
                src_end_col_inclusive,
            ):
                continue

            for match in self._scan_text(
                decoded,
                target.path,
                check_allow=False,
                message_suffix=" [decoded:base64]",
                override_location=(src_start_line, src_start_col, src_end_line),
            ):
                dedup_key = (match.rule_id, match.start_line, match.evidence)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                decoded_matches.append(match)

        return decoded_matches

    def _scan_url(
        self,
        target: ScanTarget,
        source_lines: list[str],
        seen: set[tuple[str, int, str]],
    ) -> list[RawMatch]:
        decoded_matches: list[RawMatch] = []
        candidates = 0
        total_decoded_bytes = 0

        for line_no, source_line in enumerate(source_lines, start=1):
            if "%" not in source_line:
                continue
            if candidates >= MAX_DECODE_CANDIDATES_PER_TARGET:
                break
            candidates += 1

            decoded = decode_percent_once(source_line)
            if decoded is None:
                continue

            total_decoded_bytes += len(decoded.encode("utf-8"))
            if total_decoded_bytes > MAX_DECODE_TOTAL_BYTES:
                break

            if is_line_allowlisted(source_lines, line_no, line_no, 0, 0):
                continue

            for match in self._scan_text(
                decoded,
                target.path,
                check_allow=False,
                message_suffix=" [decoded:url]",
                override_location=(line_no, 1, line_no),
            ):
                dedup_key = (match.rule_id, match.start_line, match.evidence)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                decoded_matches.append(match)

        return decoded_matches

    def scan_target(self, target: ScanTarget) -> list[RawMatch]:
        """Run all rules in the pack against a single normalized target."""
        if not self._pack.rules or not target.content:
            return []

        matches = self._scan_text(target.content, target.path, check_allow=True)
        if not self._decode_base64 and not self._decode_url:
            return matches

        source_lines = _split_lines_lf(target.content)
        seen = {(m.rule_id, m.start_line, m.evidence) for m in matches}

        if self._decode_base64:
            starts = _line_starts(target.content)
            matches.extend(self._scan_base64(target, starts, source_lines, seen))

        if self._decode_url:
            matches.extend(self._scan_url(target, source_lines, seen))

        return matches
