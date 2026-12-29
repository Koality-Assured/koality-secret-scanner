"""Tests for Slice 1 provider rule pack v1, demo repo, and scripts/lint_rules.py."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

from secret_scanner.cli import EXIT_FINDINGS, main
from secret_scanner.detector import RulePackDetector
from secret_scanner.envelope import strict_json_loads, validate_envelope
from secret_scanner.models import Rule, RulePack, ScanTarget
from secret_scanner.rules_loader import default_pack_v1_path, load_rule_pack

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_V1_DIR = REPO_ROOT / "rules" / "pack-v1"
RULES_FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "rules"
DEMO_REPO_DIR = REPO_ROOT / "tests" / "fixtures" / "demo_repo"
LINT_SCRIPT = REPO_ROOT / "scripts" / "lint_rules.py"


def _load_lint_module():
    spec = importlib.util.spec_from_file_location("lint_rules", LINT_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lint_rules"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_pack_v1_passes_rule_lint() -> None:
    lint_rules = _load_lint_module()
    errors = lint_rules.lint_pack(PACK_V1_DIR, RULES_FIXTURES_DIR)
    assert errors == []
    assert lint_rules.main([str(PACK_V1_DIR)]) == 0


def test_lint_rules_detects_missing_and_failing_fixtures(tmp_path: Path) -> None:
    lint_rules = _load_lint_module()
    pack_dir = tmp_path / "mini_pack"
    pack_dir.mkdir()
    (pack_dir / "pack.toml").write_text(
        'schema_version = "0"\n'
        'pack_name = "mini-pack"\n'
        'pack_version = "0.1.0"\n'
        "\n"
        "[[rules]]\n"
        'id = "synth-mini"\n'
        'version = "1.0.0"\n'
        'description = "Synthetic mini rule."\n'
        'severity = "low"\n'
        'confidence = "high"\n'
        "regex = 'mini=([A-Z]{4})'\n"
        "secret_group = 1\n"
        'keywords = ["mini="]\n',
        encoding="utf-8",
    )
    fixtures_dir = tmp_path / "fixtures"
    # Missing fixtures must fail.
    errs_missing = lint_rules.lint_pack(pack_dir, fixtures_dir)
    assert any("missing positive fixture directory" in e for e in errs_missing)
    assert any("missing negative fixture directory" in e for e in errs_missing)

    # Positive with no match + negative with unexpected match must both fail.
    pos = fixtures_dir / "synth-mini" / "positive"
    neg = fixtures_dir / "synth-mini" / "negative"
    pos.mkdir(parents=True)
    neg.mkdir(parents=True)
    (pos / "bad_pos.txt").write_text("no match here\n", encoding="utf-8")
    (neg / "bad_neg.txt").write_text("mini=ABCD\n", encoding="utf-8")
    errs_mismatch = lint_rules.lint_pack(pack_dir, fixtures_dir)
    assert any("positive fixture produced 0 matches" in e for e in errs_mismatch)
    assert any(
        "negative fixture produced 1 unexpected match" in e for e in errs_mismatch
    )


def test_lint_rules_detects_nested_quantifiers() -> None:
    lint_rules = _load_lint_module()
    assert lint_rules.has_nested_quantifier(r"(a+)+") is True
    assert lint_rules.has_nested_quantifier(r"(?:foo|a*)+") is True
    assert lint_rules.has_nested_quantifier(r"((a{2,}))+") is True
    assert lint_rules.has_nested_quantifier(r"(?:a+)*") is True
    # Named capturing groups and backreferences.
    assert lint_rules.has_nested_quantifier(r"(?P<name>a+)+") is True
    assert lint_rules.has_nested_quantifier(r"(?P<outer>(?P<inner>a+))+") is True
    assert lint_rules.has_nested_quantifier(r"(?P<name>abc)+") is False
    assert lint_rules.has_nested_quantifier(r"(?P<name>a+)(?P=name)") is False
    # Inline flag scoped alternation inside negative lookahead.
    assert lint_rules.has_nested_quantifier(r"(?!(?i:ant-))") is False

    pack = load_rule_pack(default_pack_v1_path())
    for rule in pack.rules:
        assert lint_rules.has_nested_quantifier(rule.pattern.pattern) is False, rule.id


def test_lint_rules_timing_probe_hard_kills_exponential_regex() -> None:
    lint_rules = _load_lint_module()
    # Deliberately exponential alternation pattern that bypasses the static
    # nested-quantifier heuristic; built dynamically so CodeQL does not flag
    # this security-defense regression test as a production ReDoS bug.
    exp_pattern = "^(" + "a|" + ("a" * 2) + ")+$"
    assert lint_rules.has_nested_quantifier(exp_pattern) is False
    exp_rule = Rule(
        id="exp-alt",
        severity="low",
        confidence="low",
        pattern=re.compile(exp_pattern),
        description="Synthetic exponential alternation test rule.",
        secret_group=0,
        keywords=("a",),
    )
    _, timed_out = lint_rules._probe_redos_timing(exp_rule, timeout_seconds=0.5)
    assert timed_out is True


def test_pack_v1_review_reconciliation_edge_cases() -> None:
    pack = load_rule_pack(default_pack_v1_path())
    rules_by_id = {r.id: r for r in pack.rules}

    def _matches(rule_id: str, content: str) -> list[str]:
        single = RulePack(
            name=pack.name,
            version=pack.version,
            schema_version=pack.schema_version,
            rules=(rules_by_id[rule_id],),
        )
        return [
            m.evidence
            for m in RulePackDetector(single).scan_target(
                ScanTarget(path="edge.txt", content=content)
            )
        ]

    # PGP private key block header.
    assert _matches("private-key-header", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n")
    # Quoted JSON key in generic-api-key.
    assert _matches(
        "generic-api-key", '{"api_key": "SYNTH_JSON_VALUE_0123456789"}'
    ) == ["SYNTH_JSON_VALUE_0123456789"]
    # Case-insensitive DB scheme and empty username (redis://:pass@host).
    assert _matches(
        "database-url", "POSTGRES://demo_user:demo_pass@db.example.invalid:5432/app\n"
    )
    assert _matches("database-url", "redis://:demo_pass@cache.example.invalid:6379/0\n")
    # Case-insensitive Anthropic exclusion in OpenAI rule.
    assert (
        _matches("openai-api-key", "sk-ANT-SYNTHETIC0000000000000000000000TEST\n") == []
    )


def test_lint_rules_rejects_nested_quantifier_rule_in_pack(tmp_path: Path) -> None:
    lint_rules = _load_lint_module()
    pack_dir = tmp_path / "redos_pack"
    pack_dir.mkdir()
    (pack_dir / "pack.toml").write_text(
        'schema_version = "0"\n'
        'pack_name = "redos-pack"\n'
        'pack_version = "0.1.0"\n'
        "\n"
        "[[rules]]\n"
        'id = "bad-redos"\n'
        'version = "1.0.0"\n'
        'description = "Bad nested quantifier rule."\n'
        'severity = "low"\n'
        'confidence = "low"\n'
        "regex = '(a+)+'\n"
        "secret_group = 1\n"
        'keywords = ["a"]\n',
        encoding="utf-8",
    )
    pos = tmp_path / "fx" / "bad-redos" / "positive"
    neg = tmp_path / "fx" / "bad-redos" / "negative"
    pos.mkdir(parents=True)
    neg.mkdir(parents=True)
    (pos / "p.txt").write_text("aaa\n", encoding="utf-8")
    (neg / "n.txt").write_text("bbb\n", encoding="utf-8")

    errors = lint_rules.lint_pack(pack_dir, tmp_path / "fx")
    assert any("nested variable quantifiers" in e for e in errors)


def test_lint_rules_parts_json_assembly_and_validation(tmp_path: Path) -> None:
    lint_rules = _load_lint_module()
    good = tmp_path / "good.parts.json"
    good.write_text('{"lines": [["ab", "cd"], ["ef"]]}', encoding="utf-8")
    assert lint_rules._read_fixture_text(good) == "abcd\nef\n"

    bad = tmp_path / "bad.parts.json"
    bad.write_text('{"lines": "not-a-list"}', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid parts fixture schema"):
        lint_rules._read_fixture_text(bad)


def test_demo_repo_scan_default_and_explicit_pack_v1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code_default = main(["scan", "--path", str(DEMO_REPO_DIR)])
    captured_default = capsys.readouterr()
    assert code_default == EXIT_FINDINGS
    assert captured_default.err == ""
    assert "\r\n" not in captured_default.out

    out_explicit = tmp_path / "demo.json"
    code_explicit = main(
        [
            "scan",
            "--path",
            str(DEMO_REPO_DIR),
            "--rules",
            str(PACK_V1_DIR),
            "--out",
            str(out_explicit),
        ]
    )
    assert code_explicit == EXIT_FINDINGS
    assert out_explicit.read_bytes().decode("utf-8") == captured_default.out

    parsed = strict_json_loads(captured_default.out)
    assert validate_envelope(parsed) == []
    assert parsed["pack"] == {"name": "pack-v1", "version": "1.1.0"}

    found_rules = {f["rule_id"] for f in parsed["findings"]}
    assert found_rules == {"aws-access-key-id", "database-url", "jwt-token"}

    # Ensure no raw planted placeholder values leak into envelope message text.
    forbidden_fragments = (
        "AKIAIOSFODNN7EXAMPLE",
        "demo_pass_placeholder",
        "synthetic_signature_0000",
    )
    for finding in parsed["findings"]:
        for frag in forbidden_fragments:
            assert frag not in finding["message"]
