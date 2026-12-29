"""Versioned, content-addressed baseline loading, matching, pruning, and atomic writes.

Baselines NEVER store plaintext secret values or raw matched lines. Each entry
stores only safe non-secret metadata and a line-agnostic SHA-256 fingerprint
(`baseline_key`) derived from `(rule_id, normalized path, evidence_hash)`.
Duplicate identical secrets in the same file are tracked via multiset `count`
so adding an extra copy of an existing secret is detected as a new finding.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secret_scanner import ENGINE_NAME, __version__
from secret_scanner.engine import (
    ScanError,
    _is_link_or_junction_stat,
    check_no_link_or_junction_components,
    safe_read_regular_file_bytes,
    validate_fs_path_arg,
)
from secret_scanner.envelope import (
    EXT_BASELINE_KEY_FIELD,
    build_envelope,
    compute_baseline_key,
    has_forbidden_text_char,
    normalize_baseline_path,
    strict_json_loads,
)

BASELINE_VERSION = "0"
EXT_BASELINE_SUMMARY_FIELD = "ext_secret_baseline"
MAX_BASELINE_BYTES = 10 * 1024 * 1024
MAX_BASELINE_ENTRIES = 100_000
MAX_BASELINE_ENTRY_COUNT = 1_000_000
MAX_BASELINE_JSON_DEPTH = 16

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_RULE_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]*\Z", re.ASCII)

_ALLOWED_TOP_KEYS = frozenset({"baseline_version", "entries", "pack", "scanner"})
_ALLOWED_COMPONENT_KEYS = frozenset({"name", "version"})
_ALLOWED_ENTRY_KEYS = frozenset(
    {"baseline_key", "count", "evidence_hash", "path", "rule_id"}
)


class BaselineError(ValueError):
    """Raised when a baseline file is unreadable, unsafe, malformed, or tampered."""


@dataclass(frozen=True)
class BaselineEntry:
    """Single content-addressed baseline entry with multiset occurrence count."""

    baseline_key: str
    rule_id: str
    path: str
    evidence_hash: str
    count: int = 1


@dataclass(frozen=True)
class Baseline:
    """Versioned, deterministically sorted baseline document."""

    baseline_version: str
    scanner_name: str
    scanner_version: str
    pack_name: str
    pack_version: str
    entries: tuple[BaselineEntry, ...]


@dataclass(frozen=True)
class BaselineFilterResult:
    """Outcome of filtering an envelope against a baseline."""

    filtered_envelope: dict[str, Any]
    pruned_baseline: Baseline
    active_entries: int
    active_occurrences: int
    matched_findings: int
    new_findings: int
    stale_entries: int
    stale_occurrences: int


def _check_mapping_keys(
    obj: dict[Any, Any],
    allowed: frozenset[str],
    required: frozenset[str],
    context: str,
) -> None:
    """Validate mapping keys are all strings and match allowed/required sets."""
    for key in obj.keys():
        if not isinstance(key, str):
            raise BaselineError(f"{context} keys must be strings")
    keys = set(obj.keys())
    unknown = sorted(keys - allowed)
    if unknown:
        raise BaselineError(f"{context} contains unknown keys: {', '.join(unknown)}")
    missing = sorted(required - keys)
    if missing:
        raise BaselineError(f"{context} missing required keys: {', '.join(missing)}")


def _validate_clean_string(value: Any, field_name: str) -> str:
    """Validate non-empty string with no control/format/line-sep/surrogate chars."""
    if not isinstance(value, str):
        raise BaselineError(f"Field '{field_name}' must be a string")
    if has_forbidden_text_char(value):
        raise BaselineError(f"Field '{field_name}' contains forbidden characters")
    if not value or not value.strip():
        raise BaselineError(f"Field '{field_name}' must be a non-empty string")
    return value


def _validate_strict_posix_baseline_path(value: Any, field_name: str) -> str:
    """Validate an already-normalized relative POSIX path in a baseline file."""
    raw = _validate_clean_string(value, field_name)
    if "\\" in raw:
        raise BaselineError(
            f"Field '{field_name}' must use POSIX '/' separators: {raw!r}"
        )
    if raw.startswith("./"):
        raise BaselineError(
            f"Field '{field_name}' must not have leading './' prefix: {raw!r}"
        )
    try:
        normalized = normalize_baseline_path(raw)
    except ValueError as exc:
        raise BaselineError(f"Field '{field_name}' invalid path: {exc}") from exc
    if normalized != raw:
        raise BaselineError(f"Field '{field_name}' is not in canonical form: {raw!r}")
    return normalized


def _validate_component(value: Any, field_name: str) -> tuple[str, str]:
    if not isinstance(value, dict):
        raise BaselineError(f"Field '{field_name}' must be an object")
    _check_mapping_keys(
        value,
        _ALLOWED_COMPONENT_KEYS,
        _ALLOWED_COMPONENT_KEYS,
        f"Field '{field_name}'",
    )
    name = _validate_clean_string(value["name"], f"{field_name}.name")
    version = _validate_clean_string(value["version"], f"{field_name}.version")
    return name, version


def _validate_entry(raw: Any, index: int) -> BaselineEntry:
    if not isinstance(raw, dict):
        raise BaselineError(f"entries[{index}] must be an object")
    _check_mapping_keys(
        raw,
        _ALLOWED_ENTRY_KEYS,
        _ALLOWED_ENTRY_KEYS,
        f"entries[{index}]",
    )

    rule_id = _validate_clean_string(raw["rule_id"], f"entries[{index}].rule_id")
    if not _RULE_ID_RE.match(rule_id):
        raise BaselineError(
            f"entries[{index}].rule_id must match {_RULE_ID_RE.pattern}: {rule_id!r}"
        )

    path = _validate_strict_posix_baseline_path(raw["path"], f"entries[{index}].path")

    evidence_hash = _validate_clean_string(
        raw["evidence_hash"], f"entries[{index}].evidence_hash"
    )
    if not _HEX64_RE.match(evidence_hash):
        raise BaselineError(
            f"entries[{index}].evidence_hash must be 64 lowercase ASCII hex characters"
        )

    baseline_key = _validate_clean_string(
        raw["baseline_key"], f"entries[{index}].baseline_key"
    )
    if not _HEX64_RE.match(baseline_key):
        raise BaselineError(
            f"entries[{index}].baseline_key must be 64 lowercase ASCII hex characters"
        )

    count = raw["count"]
    if isinstance(count, bool) or not isinstance(count, int):
        raise BaselineError(f"entries[{index}].count must be an integer")
    if count < 1 or count > MAX_BASELINE_ENTRY_COUNT:
        raise BaselineError(
            f"entries[{index}].count must be in [1, {MAX_BASELINE_ENTRY_COUNT}]"
        )

    expected_key = compute_baseline_key(
        rule_id=rule_id,
        path=path,
        evidence_hash=evidence_hash,
    )
    if baseline_key != expected_key:
        raise BaselineError(
            f"entries[{index}].baseline_key does not match content hash "
            "(possible tampering or corruption)"
        )

    return BaselineEntry(
        baseline_key=baseline_key,
        rule_id=rule_id,
        path=path,
        evidence_hash=evidence_hash,
        count=count,
    )


def _sort_entries(entries: list[BaselineEntry]) -> tuple[BaselineEntry, ...]:
    return tuple(
        sorted(
            entries,
            key=lambda e: (e.path, e.rule_id, e.evidence_hash, e.baseline_key),
        )
    )


def validate_baseline_data(data: Any) -> Baseline:
    """Strictly validate a parsed baseline JSON object and return a Baseline."""
    if not isinstance(data, dict):
        raise BaselineError("Baseline root must be a JSON object")

    _check_mapping_keys(
        data,
        _ALLOWED_TOP_KEYS,
        _ALLOWED_TOP_KEYS,
        "Baseline",
    )

    version = _validate_clean_string(data["baseline_version"], "baseline_version")
    if version != BASELINE_VERSION:
        raise BaselineError(
            f"Unsupported baseline_version {version!r}; expected {BASELINE_VERSION!r}"
        )

    scanner_name, scanner_version = _validate_component(data["scanner"], "scanner")
    pack_name, pack_version = _validate_component(data["pack"], "pack")

    raw_entries = data["entries"]
    if not isinstance(raw_entries, list):
        raise BaselineError("Field 'entries' must be a list")
    if len(raw_entries) > MAX_BASELINE_ENTRIES:
        raise BaselineError(
            f"Baseline exceeds maximum entries ({MAX_BASELINE_ENTRIES})"
        )

    entries: list[BaselineEntry] = []
    seen_keys: set[str] = set()
    for idx, raw_entry in enumerate(raw_entries):
        entry = _validate_entry(raw_entry, idx)
        if entry.baseline_key in seen_keys:
            raise BaselineError(
                f"Duplicate baseline_key in entries: {entry.baseline_key}"
            )
        seen_keys.add(entry.baseline_key)
        entries.append(entry)

    return Baseline(
        baseline_version=version,
        scanner_name=scanner_name,
        scanner_version=scanner_version,
        pack_name=pack_name,
        pack_version=pack_version,
        entries=_sort_entries(entries),
    )


def load_baseline(path: Path | str, *, max_bytes: int = MAX_BASELINE_BYTES) -> Baseline:
    """Safely read, strictly parse, and validate a baseline JSON file."""
    try:
        raw_bytes = safe_read_regular_file_bytes(
            path, max_bytes=max_bytes, label="baseline"
        )
    except ScanError as exc:
        raise BaselineError(str(exc)) from exc

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise BaselineError(f"Baseline file is not valid UTF-8: {exc}") from exc

    try:
        parsed = strict_json_loads(text, max_depth=MAX_BASELINE_JSON_DEPTH)
    except ValueError as exc:
        raise BaselineError(f"Invalid baseline JSON: {exc}") from exc

    return validate_baseline_data(parsed)


def _extract_finding_baseline_entry(
    finding: dict[str, Any],
) -> tuple[str, str, str, str]:
    """Extract `(baseline_key, rule_id, normalized_path, evidence_hash)` from a finding."""
    rule_id = _validate_clean_string(finding.get("rule_id"), "finding.rule_id")
    if not _RULE_ID_RE.match(rule_id):
        raise BaselineError(f"Invalid rule_id in finding: {rule_id!r}")

    location = finding.get("location")
    if not isinstance(location, dict):
        raise BaselineError("Finding missing location object")
    path = normalize_baseline_path(location.get("path", ""))

    evidence_hash = _validate_clean_string(
        finding.get("evidence_hash"), "finding.evidence_hash"
    )
    if not _HEX64_RE.match(evidence_hash):
        raise BaselineError(f"Invalid evidence_hash in finding: {evidence_hash!r}")

    expected_key = compute_baseline_key(
        rule_id=rule_id,
        path=path,
        evidence_hash=evidence_hash,
    )
    carried_key = finding.get(EXT_BASELINE_KEY_FIELD)
    if carried_key is not None and carried_key != expected_key:
        raise BaselineError(
            f"Finding {EXT_BASELINE_KEY_FIELD} mismatch: expected {expected_key}"
        )
    return expected_key, rule_id, path, evidence_hash


def build_baseline_from_envelope(envelope: dict[str, Any]) -> Baseline:
    """Build a deterministic, content-addressed Baseline from an envelope's findings."""
    engine = envelope.get("engine") or {}
    pack = envelope.get("pack") or {}
    findings = envelope.get("findings") or []

    counts: Counter[str] = Counter()
    meta: dict[str, tuple[str, str, str]] = {}
    for finding in findings:
        key, rule_id, path, evidence_hash = _extract_finding_baseline_entry(finding)
        counts[key] += 1
        meta[key] = (rule_id, path, evidence_hash)

    if len(counts) > MAX_BASELINE_ENTRIES:
        raise BaselineError(
            f"Baseline exceeds maximum entries ({MAX_BASELINE_ENTRIES})"
        )

    entries: list[BaselineEntry] = []
    for key, count in counts.items():
        if count > MAX_BASELINE_ENTRY_COUNT:
            raise BaselineError(
                f"Finding occurrence count exceeds maximum ({MAX_BASELINE_ENTRY_COUNT})"
            )
        rule_id, path, evidence_hash = meta[key]
        entries.append(
            BaselineEntry(
                baseline_key=key,
                rule_id=rule_id,
                path=path,
                evidence_hash=evidence_hash,
                count=count,
            )
        )

    return Baseline(
        baseline_version=BASELINE_VERSION,
        scanner_name=str(engine.get("name") or ENGINE_NAME),
        scanner_version=str(engine.get("version") or __version__),
        pack_name=str(pack.get("name") or "unknown"),
        pack_version=str(pack.get("version") or "0.0.0"),
        entries=_sort_entries(entries),
    )


def apply_baseline(
    envelope: dict[str, Any],
    baseline: Baseline,
) -> BaselineFilterResult:
    """Filter live findings against a baseline using deterministic multiset matching.

    Live findings are matched in `(baseline_key, start_line, start_column, end_line,
    finding_id)` order so that if a duplicate copy of a baselined secret is appended
    later in the same file, the earlier occurrence stays matched and the newly added
    occurrence is reported as new.

    The returned `pruned_baseline` retains only matched entries/counts and NEVER
    absorbs new findings.
    """
    baseline_by_key = {entry.baseline_key: entry for entry in baseline.entries}
    remaining_quota = {entry.baseline_key: entry.count for entry in baseline.entries}
    matched_counts: Counter[str] = Counter()

    live_findings = list(envelope.get("findings") or [])
    indexed: list[tuple[tuple[Any, ...], str, dict[str, Any]]] = []
    for finding in live_findings:
        key, _rule_id, _path, _ev = _extract_finding_baseline_entry(finding)
        loc = finding.get("location") or {}
        sort_key = (
            key,
            loc.get("start_line") or 0,
            loc.get("start_column") or 0,
            loc.get("end_line") or 0,
            finding.get("finding_id") or "",
        )
        indexed.append((sort_key, key, finding))

    indexed.sort(key=lambda item: item[0])

    new_findings: list[dict[str, Any]] = []
    matched_total = 0
    for _sort_key, key, finding in indexed:
        if remaining_quota.get(key, 0) > 0:
            remaining_quota[key] -= 1
            matched_counts[key] += 1
            matched_total += 1
        else:
            new_findings.append(finding)

    stale_entries = 0
    stale_occurrences = 0
    pruned_entries: list[BaselineEntry] = []
    active_occurrences = 0
    for entry in baseline.entries:
        active_occurrences += entry.count
        matched = matched_counts.get(entry.baseline_key, 0)
        if matched < entry.count:
            stale_occurrences += entry.count - matched
            if matched == 0:
                stale_entries += 1
        if matched > 0:
            pruned_entries.append(
                BaselineEntry(
                    baseline_key=entry.baseline_key,
                    rule_id=entry.rule_id,
                    path=entry.path,
                    evidence_hash=entry.evidence_hash,
                    count=matched,
                )
            )

    engine = envelope.get("engine") or {}
    pack = envelope.get("pack") or {}
    filtered_envelope = build_envelope(
        pack_name=str(pack.get("name") or "unknown"),
        pack_version=str(pack.get("version") or "0.0.0"),
        findings=new_findings,
        engine_name=str(engine.get("name") or ENGINE_NAME),
        engine_version=str(engine.get("version") or __version__),
    )
    filtered_envelope[EXT_BASELINE_SUMMARY_FIELD] = {
        "active_entries": len(baseline_by_key),
        "baseline_version": baseline.baseline_version,
        "filtered_findings": matched_total,
        "new_findings": len(new_findings),
        "stale_entries": stale_entries,
        "stale_occurrences": stale_occurrences,
    }

    pruned_baseline = Baseline(
        baseline_version=BASELINE_VERSION,
        scanner_name=str(engine.get("name") or baseline.scanner_name),
        scanner_version=str(engine.get("version") or baseline.scanner_version),
        pack_name=str(pack.get("name") or baseline.pack_name),
        pack_version=str(pack.get("version") or baseline.pack_version),
        entries=_sort_entries(pruned_entries),
    )

    return BaselineFilterResult(
        filtered_envelope=filtered_envelope,
        pruned_baseline=pruned_baseline,
        active_entries=len(baseline_by_key),
        active_occurrences=active_occurrences,
        matched_findings=matched_total,
        new_findings=len(new_findings),
        stale_entries=stale_entries,
        stale_occurrences=stale_occurrences,
    )


def baseline_to_dict(baseline: Baseline) -> dict[str, Any]:
    """Convert a Baseline into a strictly ordered JSON-serializable dict."""
    return {
        "baseline_version": baseline.baseline_version,
        "entries": [
            {
                "baseline_key": entry.baseline_key,
                "count": entry.count,
                "evidence_hash": entry.evidence_hash,
                "path": entry.path,
                "rule_id": entry.rule_id,
            }
            for entry in _sort_entries(list(baseline.entries))
        ],
        "pack": {
            "name": baseline.pack_name,
            "version": baseline.pack_version,
        },
        "scanner": {
            "name": baseline.scanner_name,
            "version": baseline.scanner_version,
        },
    }


def serialize_baseline(baseline: Baseline) -> str:
    """Serialize a Baseline deterministically: sorted keys, 2-space indent, LF, trailing newline."""
    return (
        json.dumps(
            baseline_to_dict(baseline),
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def _probe_write_target(target: Path, *, label: str) -> int | None:
    """Inspect target via os.lstat and return existing mode bits (or None if missing)."""
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BaselineError(f"Failed to access {label} '{target}': {exc}") from exc
    if _is_link_or_junction_stat(target, st):
        raise BaselineError(
            f"Refusing to overwrite symlink or reparse point for {label}: {target}"
        )
    if not stat.S_ISREG(st.st_mode):
        raise BaselineError(
            f"Refusing to overwrite non-regular file for {label}: {target}"
        )
    return stat.S_IMODE(st.st_mode)


def safe_write_file_atomic(
    path: Path | str,
    content: str,
    *,
    label: str = "baseline",
) -> None:
    """Atomically write LF UTF-8 content without following symlinks/junctions.

    Walks existing ancestor components (without collapsing `..`), probes target
    via `os.lstat` (catching broken NTFS junctions before creating any temp file),
    preserves existing POSIX mode bits via `os.fchmod`, and leaves the existing
    file untouched on any failure.
    """
    try:
        target = validate_fs_path_arg(path, label=label)
        check_no_link_or_junction_components(target, label=label, include_leaf=True)
    except ScanError as exc:
        raise BaselineError(str(exc)) from exc

    existing_mode = _probe_write_target(target, label=label)

    encoded = content.replace("\r\n", "\n").encode("utf-8")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        check_no_link_or_junction_components(target, label=label, include_leaf=True)
    except ScanError as exc:
        raise BaselineError(str(exc)) from exc
    if not parent.is_dir():
        raise BaselineError(f"Parent path is not a directory for {label}: {parent}")

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            if existing_mode is not None and hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), existing_mode)
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            check_no_link_or_junction_components(target, label=label, include_leaf=True)
        except ScanError as exc:
            raise BaselineError(str(exc)) from exc
        _probe_write_target(target, label=label)
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def format_hygiene_summary(result: BaselineFilterResult) -> str:
    """Format a deterministic non-secret baseline hygiene summary line for stderr."""
    return (
        f"baseline: {result.active_entries} entries "
        f"({result.active_occurrences} total), "
        f"{result.matched_findings} matched, "
        f"{result.new_findings} new, "
        f"{result.stale_entries} stale entries "
        f"({result.stale_occurrences} stale occurrences)"
    )
