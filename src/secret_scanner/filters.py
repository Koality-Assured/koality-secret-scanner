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

_ALLOW_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_:-])(?:koality-secret:allow|tool:allow)(?![A-Za-z0-9_:-])",
    re.IGNORECASE,
)
_LEADING_COMMENT_RE = re.compile(r"\A\s*(?:#|//|--|/\*|<!--|;)")
_PREV_LINE_ALLOW_RE = re.compile(
    r"\A\s*(?:#|//|--|/\*|<!--|;)\s*(?:koality-secret:allow|tool:allow)(?![A-Za-z0-9_:-])",
    re.IGNORECASE,
)
_TRAILING_COMMENT_RE = re.compile(r"(?:\A|\s)(?:#|//|--|/\*|<!--|;)")
_BASE64_CANDIDATE_RE = re.compile(
    rf"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{{{MIN_BASE64_TOKEN_LEN},}})(?![A-Za-z0-9+/=_-])"
)
_BASE64_VALID_CHARS_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z")
_HEX_BYTES = frozenset(b"0123456789abcdefABCDEF")
_ALLOWED_CONTROL_CHARS = frozenset({"\n", "\r", "\t"})


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character for text."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return 0.0 if entropy == 0.0 else entropy


def matches_stopword(evidence: str, stopwords: tuple[str, ...]) -> bool:
    """Return True if any pre-lowercased stopword appears in evidence (case-insensitive)."""
    if not stopwords or not evidence:
        return False
    lowered = evidence.lower()
    return any(sw in lowered for sw in stopwords)


def is_line_allowlisted(
    lines: list[str],
    start_line: int,
    end_line: int,
    start_col_0: int,
    end_col_0: int,
) -> bool:
    """Return True if a match span is suppressed by an inline comment allow annotation.

    Recognized tokens (case-insensitive, word-bounded):
      - `koality-secret:allow`
      - `tool:allow`

    Accepted placement:
      1. Trailing comment on any line in `[start_line, end_line]` after the matched span
         (comment marker `#`, `//`, `--`, `/*`, `<!--`, or `;` at start or after whitespace).
      2. Leading comment on `start_line` before the matched span.
      3. Comment-only line immediately preceding `start_line` whose first token is the
         allow annotation.
    """
    if not lines or start_line < 1:
        return False

    total_lines = len(lines)
    if start_line > total_lines:
        return False

    # 1. Previous-line comment-only allow annotation.
    if start_line > 1:
        prev_line = lines[start_line - 2]
        if _PREV_LINE_ALLOW_RE.match(prev_line):
            return True

    # 2. Leading comment on start_line before the match.
    first_line = lines[start_line - 1]
    prefix = first_line[: max(0, start_col_0)]
    if _LEADING_COMMENT_RE.match(prefix) and _ALLOW_TOKEN_RE.search(prefix):
        return True

    # 3. Trailing comment on any line covered by the match.
    clamped_end_line = min(max(end_line, start_line), total_lines)
    for line_no in range(start_line, clamped_end_line + 1):
        line = lines[line_no - 1]
        if line_no == clamped_end_line and end_col_0 > 0:
            # Include the preceding character so \A does not masquerade as whitespace.
            search_slice = line[end_col_0 - 1 :]
        else:
            search_slice = line
        comment_match = _TRAILING_COMMENT_RE.search(search_slice)
        if comment_match is not None:
            comment_tail = search_slice[comment_match.start() :]
            if _ALLOW_TOKEN_RE.search(comment_tail):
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
