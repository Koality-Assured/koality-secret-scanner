"""Tests for envelope v0 emission, hashing, RFC 3339, and schema validation."""

from __future__ import annotations

import pytest

from secret_scanner.envelope import (
    build_envelope,
    compute_evidence_hash,
    compute_finding_id,
    normalize_rfc3339_utc,
    serialize_envelope,
    strict_json_loads,
    validate_envelope,
)


def test_serialize_envelope_key_order_independent() -> None:
    env_a = {
        "pack": {"version": "0.0.0", "name": "empty-pack"},
        "findings": [],
        "envelope_version": "0",
        "engine": {"version": "0.1.0", "name": "koality-secret-scanner"},
    }
    env_b = {
        "engine": {"name": "koality-secret-scanner", "version": "0.1.0"},
        "envelope_version": "0",
        "findings": [],
        "pack": {"name": "empty-pack", "version": "0.0.0"},
    }
    serialized_a = serialize_envelope(env_a)
    serialized_b = serialize_envelope(env_b)
    assert serialized_a == serialized_b
    assert serialized_a.endswith("\n")
    assert "\r\n" not in serialized_a


def test_strict_json_rejects_non_rfc8259_constants() -> None:
    for raw in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
        with pytest.raises(ValueError, match="Non-standard JSON constant"):
            strict_json_loads(raw)

    with pytest.raises(ValueError):
        serialize_envelope({"bad": float("nan")})


def test_normalize_rfc3339_utc_variants() -> None:
    assert normalize_rfc3339_utc("2026-12-28T07:00:00-05:00") == "2026-12-28T12:00:00Z"
    assert (
        normalize_rfc3339_utc("2026-12-28T12:00:00.000000z") == "2026-12-28T12:00:00Z"
    )
    assert (
        normalize_rfc3339_utc("2026-12-28T12:00:00.123400Z")
        == "2026-12-28T12:00:00.1234Z"
    )

    with pytest.raises(ValueError):
        normalize_rfc3339_utc("2026-12-28T12:00:00")  # missing timezone
    with pytest.raises(ValueError):
        normalize_rfc3339_utc("2026-12-28")


def test_finding_id_and_evidence_hash_stability() -> None:
    loc = {"path": "src/app.py", "start_line": 10, "start_column": 5, "end_line": 10}
    ev_with_snippet = compute_evidence_hash(
        snippet="SYNTH_001", rule_id="r-1", location=loc
    )
    ev_fallback_a = compute_evidence_hash(snippet=None, rule_id="r-1", location=loc)
    ev_fallback_b = compute_evidence_hash(snippet="", rule_id="r-1", location=loc)
    assert ev_fallback_a == ev_fallback_b
    assert ev_with_snippet != ev_fallback_a

    fid_a = compute_finding_id(
        scanner_name="koality-secret-scanner",
        rule_id="r-1",
        rule_version="1.0.0",
        location=loc,
        evidence_hash=ev_with_snippet,
    )
    fid_b = compute_finding_id(
        scanner_name="koality-secret-scanner",
        rule_id="r-1",
        rule_version="1.0.0",
        location={
            "end_line": 10,
            "start_column": 5,
            "start_line": 10,
            "path": "src/app.py",
        },
        evidence_hash=ev_with_snippet,
    )
    assert fid_a == fid_b
    assert len(fid_a) == 64


def test_validate_envelope_rejects_unknown_top_key() -> None:
    env = build_envelope(pack_name="empty-pack", pack_version="0.0.0", findings=[])
    assert validate_envelope(env) == []

    env_ext = dict(env)
    env_ext["ext_scanner_meta"] = {"ok": True}
    assert validate_envelope(env_ext) == []

    env_bad = dict(env)
    env_bad["unexpected"] = True
    errors = validate_envelope(env_bad)
    assert errors
    assert any("unexpected" in err for err in errors)


def test_build_envelope_multi_finding_key_order_determinism() -> None:
    def _make_finding(rule_id: str, path: str, line: int, reverse_keys: bool) -> dict:
        loc = {"path": path, "start_line": line, "start_column": 1, "end_line": line}
        ev = compute_evidence_hash(
            snippet=f"{rule_id}:{line}", rule_id=rule_id, location=loc
        )
        fid = compute_finding_id(
            scanner_name="koality-secret-scanner",
            rule_id=rule_id,
            rule_version="1.0.0",
            location=loc,
            evidence_hash=ev,
        )
        base = {
            "confidence": "high",
            "envelope_version": "0",
            "evidence_hash": ev,
            "finding_id": fid,
            "location": dict(reversed(list(loc.items()))) if reverse_keys else loc,
            "message": f"Matched {rule_id}.",
            "rule_id": rule_id,
            "rule_version": "1.0.0",
            "scanner": {
                "dialect_version": "0",
                "name": "koality-secret-scanner",
                "output_dialect": "koality-secret-scanner-json",
                "version": "0.1.0",
            },
            "severity": "low",
            "timestamps": {"ingested_at": "1970-01-01T00:00:00Z"},
        }
        return dict(reversed(list(base.items()))) if reverse_keys else base

    f1 = _make_finding("r-alpha", "a.txt", 1, reverse_keys=False)
    f2 = _make_finding("r-beta", "b.txt", 2, reverse_keys=False)
    f1_rev = _make_finding("r-alpha", "a.txt", 1, reverse_keys=True)
    f2_rev = _make_finding("r-beta", "b.txt", 2, reverse_keys=True)

    env_a = build_envelope(pack_name="synth", pack_version="0.0.1", findings=[f1, f2])
    env_b = build_envelope(
        pack_name="synth", pack_version="0.0.1", findings=[f2_rev, f1_rev]
    )
    assert serialize_envelope(env_a) == serialize_envelope(env_b)
    assert validate_envelope(env_a) == []


def test_validate_envelope_rejects_end_line_before_start_line() -> None:
    loc = {"path": "src/app.py", "start_line": 10, "start_column": 1, "end_line": 5}
    ev = compute_evidence_hash(snippet="SYNTH_BAD_RANGE", rule_id="r-1", location=loc)
    fid = compute_finding_id(
        scanner_name="koality-secret-scanner",
        rule_id="r-1",
        rule_version="1.0.0",
        location=loc,
        evidence_hash=ev,
    )
    finding = {
        "confidence": "high",
        "envelope_version": "0",
        "evidence_hash": ev,
        "finding_id": fid,
        "location": loc,
        "message": "Synthetic range test.",
        "rule_id": "r-1",
        "rule_version": "1.0.0",
        "scanner": {
            "dialect_version": "0",
            "name": "koality-secret-scanner",
            "output_dialect": "koality-secret-scanner-json",
            "version": "0.1.0",
        },
        "severity": "low",
        "timestamps": {"ingested_at": "1970-01-01T00:00:00Z"},
    }
    env = build_envelope(pack_name="synth", pack_version="0.0.1", findings=[finding])
    errors = validate_envelope(env)
    assert any("end_line" in err and "start_line" in err for err in errors)
