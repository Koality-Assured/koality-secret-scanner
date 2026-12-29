"""Envelope v0 emission, hashing, RFC 3339 normalization, and schema validation.

Matches the frozen canonical contract from:
  Koality-Assured/koality-findings-normalizer@fb3e585
  schemas/findings-envelope-v0.schema.json
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import math
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from secret_scanner import (
    DIALECT_VERSION,
    ENGINE_NAME,
    ENVELOPE_VERSION,
    EPOCH_SENTINEL,
    OUTPUT_DIALECT,
    __version__,
)
from secret_scanner.models import RawMatch

SCHEMA_FILENAME = "findings-envelope-v0.schema.json"
MAX_JSON_DEPTH = 64
EXT_BASELINE_KEY_FIELD = "ext_secret_baseline_key"
_WINDOWS_DRIVE_RE = re.compile(r"\A[A-Za-z]:", re.ASCII)


def has_forbidden_text_char(value: str) -> bool:
    """Return True if text contains control, format, line-sep, or surrogate chars.

    Rejects Unicode `Cc` (C0/DEL/C1 controls), `Cf` (BiDi overrides/isolates,
    zero-width chars, BOM), `Cs` (lone UTF-16 surrogates), and U+2028/U+2029.
    """
    for ch in value:
        if ch in ("\u2028", "\u2029"):
            return True
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            return True
    return False


_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _strict_parse_float(token: str) -> float:
    """Parse JSON float and reject overflow/non-finite numbers."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"Non-finite JSON number not allowed: {token!r}")
    return value


def _reject_lone_surrogates(text: str) -> None:
    """Reject lone UTF-16 surrogates (U+D800..U+DFFF) in decoded JSON strings."""
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("Lone UTF-16 surrogate not allowed in JSON")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a dict while rejecting duplicate object keys and lone surrogates."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        _reject_lone_surrogates(key)
        if key in obj:
            raise ValueError(f"Duplicate JSON object key not allowed: {key!r}")
        obj[key] = value
    return obj


def _check_json_depth(text: str, max_depth: int) -> None:
    """Iteratively guard JSON nesting depth outside string literals."""
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError(
                    f"JSON nesting depth exceeds maximum allowed ({max_depth})"
                )
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


def _validate_no_lone_surrogates(data: Any) -> None:
    """Iteratively verify no decoded JSON string contains lone surrogates."""
    stack: list[Any] = [data]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            _reject_lone_surrogates(current)
        elif isinstance(current, dict):
            for key, value in current.items():
                if isinstance(key, str):
                    _reject_lone_surrogates(key)
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


def strict_json_loads(text: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON strictly per RFC 8259.

    Rejects NaN/Infinity/-Infinity, float overflow, duplicate object keys,
    lone UTF-16 surrogates, unescaped control characters, and nesting beyond
    `max_depth`.
    """
    if not isinstance(text, str):
        raise ValueError("JSON input must be a string")
    if max_depth < 1:
        raise ValueError("max_depth must be >= 1")
    _check_json_depth(text, max_depth)
    parsed = json.loads(
        text,
        strict=True,
        parse_constant=_reject_json_constant,
        parse_float=_strict_parse_float,
        object_pairs_hook=_reject_duplicate_keys,
    )
    _validate_no_lone_surrogates(parsed)
    return parsed


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize an object to compact canonical RFC 8259 JSON for hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def serialize_envelope(envelope: dict[str, Any]) -> str:
    """Serialize an envelope deterministically: sorted keys, 2-space indent, LF, trailing newline."""
    return (
        json.dumps(
            envelope,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def compute_evidence_hash(
    *,
    snippet: str | None = None,
    rule_id: str,
    location: dict[str, Any],
) -> str:
    """Compute SHA-256 hex hash of evidence snippet or deterministic signature."""
    if snippet is not None and snippet != "":
        return sha256_hex(snippet)

    signature_payload: dict[str, Any] = {
        "location": {
            key: location[key]
            for key in _LOCATION_HASH_FIELDS
            if key in location and location[key] is not None
        },
        "rule_id": rule_id,
    }
    return sha256_hex(canonical_json(signature_payload))


def compute_finding_id(
    *,
    scanner_name: str,
    rule_id: str,
    rule_version: str | None,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    """Compute deterministic finding_id over canonical tuple."""
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner_name": scanner_name,
    }
    return sha256_hex(canonical_json(payload))


def normalize_rfc3339_utc(value: str) -> str:
    """Parse an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'."""
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    raw = value.strip()
    if not raw or ("T" not in raw and "t" not in raw):
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    parsed = datetime.fromisoformat(iso_candidate)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone designator: {value!r}")

    utc_dt = parsed.astimezone(timezone.utc)
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_baseline_path(path: str) -> str:
    """Normalize and validate a relative POSIX path for baseline fingerprinting.

    Rejects control/format/line-sep/surrogate characters (before stripping),
    empty/whitespace-only paths, absolute paths (leading `/` or Windows drive
    letters), trailing slashes, and `.` / `..` / empty segments.
    """
    if not isinstance(path, str):
        raise ValueError("Baseline path must be a string")
    if has_forbidden_text_char(path):
        raise ValueError(f"Baseline path contains forbidden character: {path!r}")
    if not path or not path.strip():
        raise ValueError("Baseline path must be a non-empty string")
    posix = path.replace("\\", "/")
    while posix.startswith("./"):
        posix = posix[2:]
    if not posix:
        raise ValueError(f"Baseline path resolves to empty path: {path!r}")
    if posix.startswith("/") or _WINDOWS_DRIVE_RE.match(posix):
        raise ValueError(f"Baseline path must be relative: {path!r}")
    if posix.endswith("/"):
        raise ValueError(f"Baseline path must not end with '/': {path!r}")
    parts = posix.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError(f"Baseline path contains invalid segment: {path!r}")
    return posix


def compute_baseline_key(
    *,
    rule_id: str,
    path: str,
    evidence_hash: str,
) -> str:
    """Compute line-agnostic content-addressed baseline fingerprint.

    Hashes the canonical `(rule_id, normalized path, evidence_hash)` tuple so
    fingerprints survive line-number and column shifts while remaining scoped
    to the specific rule and file path. Excluded from `finding_id`.
    """
    normalized_path = normalize_baseline_path(path)
    payload = {
        "evidence_hash": evidence_hash,
        "path": normalized_path,
        "rule_id": rule_id,
    }
    return sha256_hex(canonical_json(payload))


def match_to_finding(
    match: RawMatch,
    *,
    ingested_at: str | None = None,
    scanner_name: str = ENGINE_NAME,
    scanner_version: str = __version__,
    output_dialect: str = OUTPUT_DIALECT,
    dialect_version: str = DIALECT_VERSION,
) -> dict[str, Any]:
    """Convert a RawMatch into an envelope v0 finding dictionary."""
    resolved_ingested_at = (
        normalize_rfc3339_utc(ingested_at)
        if ingested_at is not None
        else EPOCH_SENTINEL
    )
    location: dict[str, Any] = {
        "end_line": match.end_line,
        "path": match.path,
        "start_column": match.start_column,
        "start_line": match.start_line,
    }
    evidence_hash = compute_evidence_hash(
        snippet=match.evidence,
        rule_id=match.rule_id,
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name=scanner_name,
        rule_id=match.rule_id,
        rule_version=match.rule_version,
        location=location,
        evidence_hash=evidence_hash,
    )
    baseline_key = compute_baseline_key(
        rule_id=match.rule_id,
        path=location["path"],
        evidence_hash=evidence_hash,
    )
    return {
        "confidence": match.confidence,
        "envelope_version": ENVELOPE_VERSION,
        "evidence_hash": evidence_hash,
        EXT_BASELINE_KEY_FIELD: baseline_key,
        "finding_id": finding_id,
        "location": location,
        "message": match.message,
        "rule_id": match.rule_id,
        "rule_version": match.rule_version,
        "scanner": {
            "dialect_version": dialect_version,
            "name": scanner_name,
            "output_dialect": output_dialect,
            "version": scanner_version,
        },
        "severity": match.severity,
        "timestamps": {
            "ingested_at": resolved_ingested_at,
        },
    }


def build_envelope(
    *,
    pack_name: str,
    pack_version: str,
    findings: list[dict[str, Any]],
    engine_name: str = ENGINE_NAME,
    engine_version: str = __version__,
) -> dict[str, Any]:
    """Assemble a top-level v0 envelope with fully deterministic finding ordering."""
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            f["finding_id"],
            f["scanner"]["name"],
            f["scanner"]["version"],
            f["rule_id"],
            f["location"]["path"],
            f["location"].get("start_line") or 0,
            f["location"].get("start_column") or 0,
            f["evidence_hash"],
            f["severity"],
            f["confidence"],
            f.get("message") or "",
            f["timestamps"].get("scan_time") or "",
            canonical_json(f),
        ),
    )
    return {
        "engine": {
            "name": engine_name,
            "version": engine_version,
        },
        "envelope_version": ENVELOPE_VERSION,
        "findings": sorted_findings,
        "pack": {
            "name": pack_name,
            "version": pack_version,
        },
    }


def _schema_path() -> Path:
    """Locate the vendored findings-envelope-v0 JSON schema in wheel or source checkout."""
    try:
        pkg_schema = (
            importlib.resources.files("secret_scanner") / "schemas" / SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / SCHEMA_FILENAME
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate vendored schema {SCHEMA_FILENAME}")


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the vendored Draft 2020-12 findings envelope v0 schema."""
    return strict_json_loads(_schema_path().read_text(encoding="utf-8"))


def _build_format_checker() -> FormatChecker:
    """Build a FormatChecker validating RFC 3339 date-time without optional extras."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        normalize_rfc3339_utc(value)
        return True

    return checker


def validate_envelope(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope object against the vendored v0 schema.

    Returns a sorted list of human-readable validation error strings (empty if valid).
    Includes cross-field checks (e.g. `location.end_line >= location.start_line`).
    """
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        for idx, finding in enumerate(data["findings"]):
            if not isinstance(finding, dict):
                continue
            location = finding.get("location")
            if not isinstance(location, dict):
                continue
            start_line = location.get("start_line")
            end_line = location.get("end_line")
            if (
                isinstance(start_line, int)
                and not isinstance(start_line, bool)
                and isinstance(end_line, int)
                and not isinstance(end_line, bool)
                and end_line < start_line
            ):
                errors.append(
                    f"findings.{idx}.location.end_line: must be >= start_line ({start_line})"
                )

    return sorted(errors)
