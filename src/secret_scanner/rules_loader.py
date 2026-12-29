"""Strict TOML rule-pack loader using stdlib `tomllib`."""

from __future__ import annotations

import importlib.resources
import math
import re
import tomllib
from pathlib import Path
from typing import Any, cast

from secret_scanner.models import (
    MAX_ENTROPY_THRESHOLD,
    Confidence,
    Rule,
    RulePack,
    Severity,
)

SUPPORTED_PACK_SCHEMA_VERSION = "0"
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_CONFIDENCES = ("high", "medium", "low")

_PACK_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]*\Z")
_SEMVER_RE = re.compile(r"\A\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\Z")
_RULE_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]*\Z")

_ALLOWED_TOP_KEYS = frozenset(
    {
        "schema_version",
        "pack_name",
        "pack_version",
        "description",
        "default_entropy_threshold",
        "rules",
    }
)
_ALLOWED_RULE_KEYS = frozenset(
    {
        "id",
        "version",
        "description",
        "severity",
        "confidence",
        "regex",
        "secret_group",
        "keywords",
        "entropy_threshold",
        "stopwords",
        "stopword_group",
    }
)
_REQUIRED_RULE_KEYS = frozenset({"id", "severity", "confidence", "regex"})


class RulePackError(ValueError):
    """Raised when a rule pack file cannot be read or fails schema validation."""


def _bundled_pack_path(pack_dir_name: str) -> Path:
    """Locate a bundled rule pack in wheel resources or source checkout."""
    try:
        pkg_pack = (
            importlib.resources.files("secret_scanner")
            / "rules"
            / pack_dir_name
            / "pack.toml"
        )
        if pkg_pack.is_file():
            return Path(str(pkg_pack))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_pack = (
        Path(__file__).resolve().parents[2] / "rules" / pack_dir_name / "pack.toml"
    )
    if repo_pack.is_file():
        return repo_pack

    raise RulePackError(f"Could not locate bundled {pack_dir_name}/pack.toml")


def default_empty_pack_path() -> Path:
    """Locate the bundled empty v0 rule pack in wheel or source checkout."""
    return _bundled_pack_path("empty-pack")


def default_pack_v1_path() -> Path:
    """Locate the bundled provider rule pack v1 in wheel or source checkout."""
    return _bundled_pack_path("pack-v1")


def _resolve_pack_file(pack_path: Path) -> Path:
    if not pack_path.exists():
        raise RulePackError(f"Rule pack path does not exist: {pack_path}")
    if pack_path.is_dir():
        candidate = pack_path / "pack.toml"
        if not candidate.is_file():
            raise RulePackError(f"Rule pack directory missing pack.toml: {pack_path}")
        return candidate
    if not pack_path.is_file():
        raise RulePackError(f"Rule pack path is not a file or directory: {pack_path}")
    return pack_path


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RulePackError(f"Field '{field_name}' must be a non-empty string")
    return value


def _validate_entropy_threshold(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RulePackError(
            f"Field '{field_name}' must be a finite number in [0.0, {MAX_ENTROPY_THRESHOLD}]"
        )
    result = float(value)
    if not math.isfinite(result) or result < 0.0 or result > MAX_ENTROPY_THRESHOLD:
        raise RulePackError(
            f"Field '{field_name}' must be a finite number in [0.0, {MAX_ENTROPY_THRESHOLD}]"
        )
    return 0.0 if result == 0.0 else result


def _validate_rule(
    raw: Any,
    index: int,
    *,
    default_entropy_threshold: float | None = None,
) -> Rule:
    if not isinstance(raw, dict):
        raise RulePackError(f"rules[{index}] must be a TOML table")

    keys = set(raw.keys())
    unknown = sorted(keys - _ALLOWED_RULE_KEYS)
    if unknown:
        raise RulePackError(
            f"rules[{index}] contains unknown keys: {', '.join(unknown)}"
        )

    missing = sorted(_REQUIRED_RULE_KEYS - keys)
    if missing:
        raise RulePackError(
            f"rules[{index}] missing required keys: {', '.join(missing)}"
        )

    rule_id = _validate_non_empty_str(raw["id"], f"rules[{index}].id")
    if not _RULE_ID_RE.match(rule_id):
        raise RulePackError(
            f"rules[{index}].id must match {_RULE_ID_RE.pattern}: {rule_id!r}"
        )

    severity = _validate_non_empty_str(raw["severity"], f"rules[{index}].severity")
    if severity not in VALID_SEVERITIES:
        raise RulePackError(
            f"rules[{index}].severity must be one of {VALID_SEVERITIES}: {severity!r}"
        )

    confidence = _validate_non_empty_str(
        raw["confidence"], f"rules[{index}].confidence"
    )
    if confidence not in VALID_CONFIDENCES:
        raise RulePackError(
            f"rules[{index}].confidence must be one of {VALID_CONFIDENCES}: {confidence!r}"
        )

    regex_src = _validate_non_empty_str(raw["regex"], f"rules[{index}].regex")
    try:
        pattern = re.compile(regex_src)
    except re.error as exc:
        raise RulePackError(f"rules[{index}].regex failed to compile: {exc}") from exc

    secret_group = raw.get("secret_group", 0)
    if isinstance(secret_group, bool) or not isinstance(secret_group, int):
        raise RulePackError(f"rules[{index}].secret_group must be an integer")
    if secret_group < 0 or secret_group > pattern.groups:
        raise RulePackError(
            f"rules[{index}].secret_group ({secret_group}) out of range "
            f"for pattern with {pattern.groups} capture group(s)"
        )

    version: str | None = None
    if "version" in raw:
        version = _validate_non_empty_str(raw["version"], f"rules[{index}].version")

    description = ""
    if "description" in raw:
        if not isinstance(raw["description"], str):
            raise RulePackError(f"rules[{index}].description must be a string")
        description = raw["description"]

    keywords: tuple[str, ...] = ()
    if "keywords" in raw:
        raw_keywords = raw["keywords"]
        if not isinstance(raw_keywords, list):
            raise RulePackError(f"rules[{index}].keywords must be a list of strings")
        validated_kw: list[str] = []
        for kw_idx, kw in enumerate(raw_keywords):
            validated_kw.append(
                _validate_non_empty_str(
                    kw, f"rules[{index}].keywords[{kw_idx}]"
                ).lower()
            )
        keywords = tuple(validated_kw)

    if "entropy_threshold" in raw:
        entropy_threshold: float | None = _validate_entropy_threshold(
            raw["entropy_threshold"], f"rules[{index}].entropy_threshold"
        )
    else:
        entropy_threshold = default_entropy_threshold

    stopwords: tuple[str, ...] = ()
    if "stopwords" in raw:
        raw_stopwords = raw["stopwords"]
        if not isinstance(raw_stopwords, list):
            raise RulePackError(f"rules[{index}].stopwords must be a list of strings")
        validated_sw: list[str] = []
        for sw_idx, sw in enumerate(raw_stopwords):
            validated_sw.append(
                _validate_non_empty_str(
                    sw, f"rules[{index}].stopwords[{sw_idx}]"
                ).lower()
            )
        stopwords = tuple(validated_sw)

    stopword_group: int | None = None
    if "stopword_group" in raw:
        raw_sw_group = raw["stopword_group"]
        if isinstance(raw_sw_group, bool) or not isinstance(raw_sw_group, int):
            raise RulePackError(f"rules[{index}].stopword_group must be an integer")
        if raw_sw_group < 0 or raw_sw_group > pattern.groups:
            raise RulePackError(
                f"rules[{index}].stopword_group ({raw_sw_group}) out of range "
                f"for pattern with {pattern.groups} capture group(s)"
            )
        stopword_group = raw_sw_group

    return Rule(
        id=rule_id,
        severity=cast(Severity, severity),
        confidence=cast(Confidence, confidence),
        pattern=pattern,
        version=version,
        description=description,
        secret_group=secret_group,
        keywords=keywords,
        entropy_threshold=entropy_threshold,
        stopwords=stopwords,
        stopword_group=stopword_group,
    )


def validate_pack_data(data: Any) -> RulePack:
    """Validate parsed TOML rule-pack mapping and return a typed RulePack."""
    if not isinstance(data, dict):
        raise RulePackError("Rule pack root must be a TOML table")

    keys = set(data.keys())
    unknown = sorted(keys - _ALLOWED_TOP_KEYS)
    if unknown:
        raise RulePackError(f"Unknown top-level rule pack keys: {', '.join(unknown)}")

    schema_version = data.get("schema_version", SUPPORTED_PACK_SCHEMA_VERSION)
    if not isinstance(schema_version, str):
        raise RulePackError("Field 'schema_version' must be a string")
    if schema_version != SUPPORTED_PACK_SCHEMA_VERSION:
        raise RulePackError(
            f"Unsupported rule pack schema_version {schema_version!r}; "
            f"expected {SUPPORTED_PACK_SCHEMA_VERSION!r}"
        )

    if "pack_name" not in data:
        raise RulePackError("Missing required field 'pack_name'")
    pack_name = _validate_non_empty_str(data["pack_name"], "pack_name")
    if not _PACK_NAME_RE.match(pack_name):
        raise RulePackError(
            f"Field 'pack_name' must match {_PACK_NAME_RE.pattern}: {pack_name!r}"
        )

    if "pack_version" not in data:
        raise RulePackError("Missing required field 'pack_version'")
    pack_version = _validate_non_empty_str(data["pack_version"], "pack_version")
    if not _SEMVER_RE.match(pack_version):
        raise RulePackError(
            f"Field 'pack_version' must be valid semver: {pack_version!r}"
        )

    description = ""
    if "description" in data:
        if not isinstance(data["description"], str):
            raise RulePackError("Field 'description' must be a string")
        description = data["description"]

    default_entropy_threshold: float | None = None
    if "default_entropy_threshold" in data:
        default_entropy_threshold = _validate_entropy_threshold(
            data["default_entropy_threshold"], "default_entropy_threshold"
        )

    if "rules" not in data:
        raise RulePackError("Missing required field 'rules'")
    raw_rules = data["rules"]
    if not isinstance(raw_rules, list):
        raise RulePackError("Field 'rules' must be a list of rule tables")

    rules: list[Rule] = []
    seen_ids: set[str] = set()
    for idx, raw_rule in enumerate(raw_rules):
        rule = _validate_rule(
            raw_rule,
            idx,
            default_entropy_threshold=default_entropy_threshold,
        )
        if rule.id in seen_ids:
            raise RulePackError(f"Duplicate rule id in pack: {rule.id!r}")
        seen_ids.add(rule.id)
        rules.append(rule)

    return RulePack(
        name=pack_name,
        version=pack_version,
        schema_version=schema_version,
        description=description,
        default_entropy_threshold=default_entropy_threshold,
        rules=tuple(rules),
    )


def load_rule_pack(pack_path: Path | str) -> RulePack:
    """Load and validate a TOML rule pack from a directory or TOML file path."""
    pack_file = _resolve_pack_file(Path(pack_path))
    try:
        raw_bytes = pack_file.read_bytes()
    except OSError as exc:
        raise RulePackError(f"Failed to read rule pack '{pack_file}': {exc}") from exc

    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
        raise RulePackError(f"Invalid TOML in rule pack '{pack_file}': {exc}") from exc

    return validate_pack_data(data)
