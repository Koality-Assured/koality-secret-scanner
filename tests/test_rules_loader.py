"""Tests for strict TOML rule-pack loading and schema validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from secret_scanner.rules_loader import (
    RulePackError,
    default_empty_pack_path,
    default_pack_v1_path,
    load_rule_pack,
    validate_pack_data,
)


def test_default_empty_pack_loads_cleanly() -> None:
    pack = load_rule_pack(default_empty_pack_path())
    assert pack.schema_version == "0"
    assert pack.name == "empty-pack"
    assert pack.version == "0.0.0"
    assert pack.rules == ()


def test_default_pack_v1_loads_cleanly() -> None:
    pack = load_rule_pack(default_pack_v1_path())
    assert pack.schema_version == "0"
    assert pack.name == "pack-v1"
    assert pack.version == "1.1.0"
    assert len(pack.rules) == 11
    rule_ids = [r.id for r in pack.rules]
    assert len(rule_ids) == len(set(rule_ids))
    assert all(r.description.strip() for r in pack.rules)
    assert all(r.keywords for r in pack.rules)
    assert all(r.secret_group >= 1 for r in pack.rules)


def test_load_rule_pack_from_directory_and_file(tmp_path: Path) -> None:
    pack_dir = tmp_path / "empty-dir"
    pack_dir.mkdir()
    pack_file = pack_dir / "pack.toml"
    pack_file.write_text(
        'schema_version = "0"\n'
        'pack_name = "sample-pack"\n'
        'pack_version = "1.2.3"\n'
        "rules = []\n",
        encoding="utf-8",
    )

    from_dir = load_rule_pack(pack_dir)
    from_file = load_rule_pack(pack_file)
    assert from_dir == from_file
    assert from_dir.name == "sample-pack"
    assert from_dir.version == "1.2.3"


@pytest.mark.parametrize(
    "payload",
    [
        "not-a-dict",
        {},
        {"pack_name": "p", "pack_version": "0.0.0"},  # missing rules
        {"pack_name": "p", "rules": []},  # missing pack_version
        {"pack_version": "0.0.0", "rules": []},  # missing pack_name
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [],
            "extra": 1,
        },  # unknown key
        {"schema_version": "9", "pack_name": "p", "pack_version": "0.0.0", "rules": []},
        {"pack_name": "INVALID NAME", "pack_version": "0.0.0", "rules": []},
        {"pack_name": "p", "pack_version": "not-semver", "rules": []},
        {"pack_name": "p", "pack_version": "0.0.0", "rules": "nope"},
        {"pack_name": "p", "pack_version": "0.0.0", "rules": ["nope"]},
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [
                {"id": "r1", "severity": "low", "confidence": "low"}
            ],  # missing regex
        },
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [
                {"id": "r1", "severity": "severe", "confidence": "low", "regex": "abc"}
            ],
        },
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [
                {"id": "r1", "severity": "low", "confidence": "certain", "regex": "abc"}
            ],
        },
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [
                {
                    "id": "r1",
                    "severity": "low",
                    "confidence": "low",
                    "regex": "[unclosed",
                }
            ],
        },
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [
                {
                    "id": "r1",
                    "severity": "low",
                    "confidence": "low",
                    "regex": "abc",
                    "secret_group": 1,
                }
            ],
        },
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [
                {
                    "id": "r1",
                    "severity": "low",
                    "confidence": "low",
                    "regex": "abc",
                    "secret_group": True,
                }
            ],
        },
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [
                {"id": "dup", "severity": "low", "confidence": "low", "regex": "a"},
                {"id": "dup", "severity": "low", "confidence": "low", "regex": "b"},
            ],
        },
        {
            "pack_name": "p",
            "pack_version": "0.0.0",
            "rules": [
                {
                    "id": "r1",
                    "severity": "low",
                    "confidence": "low",
                    "regex": "a",
                    "unknown": "x",
                }
            ],
        },
    ],
)
def test_validate_pack_data_rejects_invalid_shapes(payload: object) -> None:
    with pytest.raises(RulePackError):
        validate_pack_data(payload)


def test_load_rule_pack_missing_pack_toml(tmp_path: Path) -> None:
    empty_dir = tmp_path / "no-toml"
    empty_dir.mkdir()
    with pytest.raises(RulePackError, match="missing pack.toml"):
        load_rule_pack(empty_dir)


def test_load_rule_pack_deeply_nested_toml_raises_rule_pack_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nested = tmp_path / "nested.toml"
    nested.write_text("a = " + "[" * 2000 + "]" * 2000 + "\n", encoding="utf-8")
    with pytest.raises(RulePackError, match="Invalid TOML"):
        load_rule_pack(nested)

    # Also verify RecursionError is converted explicitly regardless of Python build.
    valid = tmp_path / "valid.toml"
    valid.write_text(
        'schema_version = "0"\npack_name = "p"\npack_version = "0.0.0"\nrules = []\n',
        encoding="utf-8",
    )

    def _boom(_text: str) -> dict[str, object]:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr("secret_scanner.rules_loader.tomllib.loads", _boom)
    with pytest.raises(RulePackError, match="Invalid TOML"):
        load_rule_pack(valid)
