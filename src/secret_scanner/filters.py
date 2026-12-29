"""Entropy scoring, stopword filtering, inline allow annotations, and bounded decoders."""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from typing import Iterator

INLINE_ALLOW_TOKENS = ("koality-secret:allow", "tool:allow")

# Bounded single-pass decode limits (DoS / memory protection).
MAX_DECODE_INPUT_BYTES = 16 * 1024
MAX_DECODE_OUTPUT_BYTES = 32 * 1024
MAX_DECODE_TOTAL_BYTES = 1024 * 1024
MAX_DECODE_CANDIDATES_PER_TARGET = 256
MIN_BASE64_TOKEN_LEN = 20

_ALLOW_TOKEN_BODY = r"(?:koality-secret:allow|tool:allow)(?![A-Za-z0-9_:-])"
_ALLOW_AFTER_MARKER_RE = re.compile(
    rf"\A\s*{_ALLOW_TOKEN_BODY}",
    re.IGNORECASE | re.ASCII,
)
_PREV_LINE_ALLOW_RE = re.compile(
    rf"\A\s*(?:#|//|--|;)\s*{_ALLOW_TOKEN_BODY}",
    re.IGNORECASE | re.ASCII,
)
_PREV_LINE_BLOCK_ALLOW_RE = re.compile(
    rf"\A\s*(?:(?:/\*\s*{_ALLOW_TOKEN_BODY}.*?\*/)|(?:<!--\s*{_ALLOW_TOKEN_BODY}.*?-->))\s*\Z",
    re.IGNORECASE | re.ASCII,
)
_LEADING_LINE_COMMENT_RE = re.compile(
    rf"\A\s*(?:#|//|--|;)\s*{_ALLOW_TOKEN_BODY}",
    re.IGNORECASE | re.ASCII,
)
_LEADING_BLOCK_COMMENT_RE = re.compile(
    rf"\A\s*(?:(?:/\*\s*{_ALLOW_TOKEN_BODY}.*?\*/)|(?:<!--\s*{_ALLOW_TOKEN_BODY}.*?-->))",
    re.IGNORECASE | re.ASCII,
)
_BASE64_CANDIDATE_RE = re.compile(
    rf"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{{{MIN_BASE64_TOKEN_LEN},}}={{0,2}})(?![A-Za-z0-9+/_=-])",
    re.ASCII,
)
_BASE64_VALID_CHARS_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z", re.ASCII)
_HEX_BYTES = frozenset(b"0123456789abcdefABCDEF")
_ALLOWED_CONTROL_CHARS = frozenset({"\n", "\r", "\t"})
_LINE_COMMENT_MARKERS = ("//", "--", "#")
_BLOCK_COMMENT_MARKERS = (("<!--", "-->"), ("/*", "*/"))


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per Unicode code point for text."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return 0.0 if entropy == 0.0 else entropy


def _is_ascii_alnum(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("0" <= ch <= "9")


def matches_stopword(evidence: str, stopwords: tuple[str, ...]) -> bool:
    """Return True if any pre-lowercased stopword matches evidence (case-insensitive).

    Matching policy:
      - Repeated-character fill patterns (single unique char, len >= 4, e.g.
        `00000000`, `xxxxxxxx`) match as substrings anywhere in `evidence`.
      - Word/phrase stopwords (e.g. `example`, `dummy`, `placeholder`,
        `changeme`) require ASCII alphanumeric token boundaries so high-entropy
        random tokens that happen to contain those letters are not suppressed.
    """
    if not stopwords or not evidence:
        return False
    lowered = evidence.lower()
    ev_len = len(lowered)

    for sw in stopwords:
        if sw not in lowered:
            continue
        # Repeated-character mask/fill run (e.g., "00000000", "xxxxxxxx").
        if len(sw) >= 4 and len(set(sw)) == 1:
            return True
        # ASCII alphanumeric token-bounded check across all occurrences.
        sw_len = len(sw)
        pos = 0
        while True:
            idx = lowered.find(sw, pos)
            if idx == -1:
                break
            end = idx + sw_len
            left_ok = idx == 0 or not _is_ascii_alnum(lowered[idx - 1])
            right_ok = end == ev_len or not _is_ascii_alnum(lowered[end])
            if left_ok and right_ok:
                return True
            pos = idx + 1
    return False


def _has_trailing_inline_allow(line: str, min_offset: int) -> bool:
    """Return True if a real comment outside string literals starts with an allow token.

    Tracks single/double quote state (with backslash escapes) so comment markers
    embedded inside open string literals are ignored. Mid-line `;` is NOT treated
    as a comment marker because it terminates statements in C/JS/TS/Java/SQL/etc.
    The allow token must appear as the first token immediately after the comment
    marker, preventing prose/negation bypasses.
    """
    n = len(line)
    quote: str | None = None
    escape = False
    i = 0

    while i < n:
        ch = line[i]
        if quote is not None:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue

        # Check block comment markers (require matching closer).
        matched_block = False
        for opener, closer in _BLOCK_COMMENT_MARKERS:
            if line.startswith(opener, i):
                close_idx = line.find(closer, i + len(opener))
                if close_idx == -1:
                    # Unclosed block comment: do not treat as valid allow annotation.
                    return False
                body = line[i + len(opener) : close_idx]
                if i >= min_offset and (i == 0 or line[i - 1].isspace()):
                    if _ALLOW_AFTER_MARKER_RE.match(body):
                        return True
                i = close_idx + len(closer)
                matched_block = True
                break
        if matched_block:
            continue

        # Check line comment markers (`//`, `--`, `#`). Stop scanning at the first
        # real line comment so subsequent markers inside prose cannot spoof allow.
        for marker in _LINE_COMMENT_MARKERS:
            if line.startswith(marker, i) and (i == 0 or line[i - 1].isspace()):
                if i >= min_offset:
                    body = line[i + len(marker) :]
                    return bool(_ALLOW_AFTER_MARKER_RE.match(body))
                return False

        i += 1

    return False


def is_line_allowlisted(
    lines: list[str],
    start_line: int,
    end_line: int,
    start_col_0: int,
    end_col_0: int,
) -> bool:
    """Return True if a match span is suppressed by an inline comment allow annotation.

    Recognized tokens (ASCII, case-insensitive, word-bounded, first token in comment):
      - `koality-secret:allow`
      - `tool:allow`

    Accepted placement:
      1. Comment-only line immediately preceding `start_line` (`#`, `//`, `--`, `;`,
         or closed `/* ... */` / `<!-- ... -->`).
      2. Leading comment on `start_line` before the matched span (`#`, `//`, `--`, `;`,
         or closed `/* ... */` / `<!-- ... -->`).
      3. Trailing comment outside string literals on any line in `[start_line, end_line]`
         after the matched span (`#`, `//`, `--`, or closed `/* ... */` / `<!-- ... -->`).
    """
    if not lines or start_line < 1:
        return False

    total_lines = len(lines)
    if start_line > total_lines:
        return False

    # 1. Previous-line comment-only allow annotation.
    if start_line > 1:
        prev_line = lines[start_line - 2]
        if _PREV_LINE_ALLOW_RE.match(prev_line) or _PREV_LINE_BLOCK_ALLOW_RE.match(
            prev_line
        ):
            return True

    # 2. Leading comment on start_line before the match.
    first_line = lines[start_line - 1]
    prefix = first_line[: max(0, start_col_0)]
    if prefix and (
        _LEADING_LINE_COMMENT_RE.match(prefix)
        or _LEADING_BLOCK_COMMENT_RE.match(prefix)
    ):
        return True

    # 3. Trailing comment outside string literals on lines covered by the match.
    clamped_end_line = min(max(end_line, start_line), total_lines)
    for line_no in range(start_line, clamped_end_line + 1):
        line = lines[line_no - 1]
        if line_no == start_line and line_no == clamped_end_line:
            min_offset = max(0, end_col_0)
        elif line_no == start_line:
            min_offset = max(0, start_col_0)
        elif line_no == clamped_end_line:
            min_offset = max(0, end_col_0)
        else:
            min_offset = 0

        if _has_trailing_inline_allow(line, min_offset):
            return True

    return False


def iter_base64_candidates(text: str) -> Iterator[tuple[int, int, str]]:
    """Yield `(span_start, span_end, token)` for candidate base64/base64url tokens."""
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        if len(token) > MAX_DECODE_INPUT_BYTES:
            continue
        yield match.start(1), match.end(1), token


def _is_printable_text(text: str) -> bool:
    return all(ch.isprintable() or ch in _ALLOWED_CONTROL_CHARS for ch in text)


def decode_base64_once(
    token: str,
    *,
    max_output_bytes: int = MAX_DECODE_OUTPUT_BYTES,
) -> str | None:
    """Strictly decode a single base64/base64url token to printable UTF-8 text.

    Returns None for invalid base64, oversized inputs/outputs, NUL bytes, or
    non-UTF-8 / non-printable payloads. Never recurses.
    """
    if len(token) < MIN_BASE64_TOKEN_LEN or len(token) > MAX_DECODE_INPUT_BYTES:
        return None
    if len(token) % 4 == 1:
        return None

    normalized = token.replace("-", "+").replace("_", "/")
    # Reject internal padding before stripping to re-pad cleanly.
    stripped = normalized.rstrip("=")
    if "=" in stripped:
        return None

    pad_len = (-len(stripped)) % 4
    # If original token carried explicit padding, require valid length match.
    if "=" in normalized and len(normalized) % 4 != 0:
        return None
    padded = stripped + ("=" * pad_len)

    if not _BASE64_VALID_CHARS_RE.match(padded):
        return None

    # Bound estimated output before allocating decode buffer.
    if (len(padded) // 4) * 3 > max_output_bytes + 2:
        return None

    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None

    if not raw or len(raw) > max_output_bytes or b"\x00" in raw:
        return None

    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if not decoded or not _is_printable_text(decoded):
        return None
    return decoded.replace("\r\n", "\n").replace("\r", "\n")


def decode_percent_once(
    text: str,
    *,
    max_input_bytes: int = MAX_DECODE_INPUT_BYTES,
    max_output_bytes: int = MAX_DECODE_OUTPUT_BYTES,
) -> str | None:
    """Perform single-pass RFC 3986 percent-decoding without importing urllib.

    Returns None if no valid `%XX` sequence exists, if input/output exceeds bounds,
    or if decoding produces a NUL byte. Never recurses.
    """
    if "%" not in text:
        return None

    raw = text.encode("utf-8", errors="replace")
    if len(raw) > max_input_bytes:
        return None

    out = bytearray()
    changed = False
    i = 0
    n = len(raw)
    while i < n:
        byte = raw[i]
        if (
            byte == 0x25
            and i + 2 < n
            and raw[i + 1] in _HEX_BYTES
            and raw[i + 2] in _HEX_BYTES
        ):
            out.append(int(raw[i + 1 : i + 3], 16))
            changed = True
            i += 3
        else:
            out.append(byte)
            i += 1
        if len(out) > max_output_bytes:
            return None

    if not changed or b"\x00" in out:
        return None
    return out.decode("utf-8", errors="replace")
