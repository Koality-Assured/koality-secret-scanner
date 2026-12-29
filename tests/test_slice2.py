"""Tests for Slice 2: entropy scoring, stopwords, allow annotations, decoders, and corpora."""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from pathlib import Path

import pytest

from secret_scanner.cli import EXIT_CLEAN, EXIT_FINDINGS, main
from secret_scanner.detector import RulePackDetector
from secret_scanner.envelope import strict_json_loads, validate_envelope
from secret_scanner.filters import (
    MAX_DECODE_CANDIDATES_PER_TARGET,
    MAX_DECODE_INPUT_BYTES,
    decode_base64_once,
    decode_percent_once,
    is_line_allowlisted,
    matches_stopword,
    shannon_entropy,
)
from secret_scanner.models import DEFAULT_ENTROPY_THRESHOLD, Rule, RulePack, ScanTarget
from secret_scanner.rules_loader import (
    RulePackError,
    default_pack_v1_path,
    load_rule_pack,
    validate_pack_data,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BENIGN_CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "corpus" / "benign"
CANARY_PARTS_FILE = (
    REPO_ROOT / "tests" / "fixtures" / "corpus" / "canary" / "all_rules.parts.json"
)
ENCODED_PARTS_FILE = (
    REPO_ROOT / "tests" / "fixtures" / "corpus" / "canary" / "encoded.parts.json"
)


def _assemble_lines(lines: list[list[str]]) -> str:
    return "\n".join("".join(parts) for parts in lines) + "\n"


def test_shannon_entropy_edge_cases() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("a") == 0.0
    assert shannon_entropy("0000000000000000") == 0.0
    assert not math.copysign(1.0, shannon_entropy("0")) < 0.0
    assert math.isclose(shannon_entropy("ab"), 1.0, rel_tol=1e-9)
    assert math.isclose(shannon_entropy("abcd"), 2.0, rel_tol=1e-9)
    assert (
        shannon_entropy("Q4wE9rT2yU7iO1pA6sD3fG8hJ5kL0zX8") > DEFAULT_ENTROPY_THRESHOLD
    )


def test_rules_loader_entropy_stopwords_and_strict_anchors() -> None:
    # Pack default entropy applies when rule omits entropy_threshold,
    # and explicit 0.0 on a rule disables the gate.
    pack = validate_pack_data(
        {
            "schema_version": "0",
            "pack_name": "entropy-pack",
            "pack_version": "1.0.0",
            "default_entropy_threshold": 3.5,
            "rules": [
                {
                    "id": "inherits-default",
                    "severity": "medium",
                    "confidence": "low",
                    "regex": r"k=([A-Za-z0-9]+)",
                    "secret_group": 1,
                    "stopwords": ["PlaceHolder", "CHANGEME"],
                },
                {
                    "id": "disables-gate",
                    "severity": "high",
                    "confidence": "high",
                    "regex": r"p=([A-Za-z0-9]+)",
                    "secret_group": 1,
                    "entropy_threshold": 0.0,
                },
                {
                    "id": "overrides-gate",
                    "severity": "medium",
                    "confidence": "medium",
                    "regex": r"o=([A-Za-z0-9]+)",
                    "secret_group": 1,
                    "entropy_threshold": 4.2,
                },
            ],
        }
    )
    by_id = {r.id: r for r in pack.rules}
    assert pack.default_entropy_threshold == 3.5
    assert by_id["inherits-default"].entropy_threshold == 3.5
    assert by_id["inherits-default"].stopwords == ("placeholder", "changeme")
    assert by_id["disables-gate"].entropy_threshold == 0.0
    assert by_id["overrides-gate"].entropy_threshold == 4.2


@pytest.mark.parametrize(
    "bad_threshold",
    [True, False, -0.1, float("nan"), float("inf"), float("-inf"), "3.5", None],
)
def test_rules_loader_rejects_invalid_entropy_threshold(bad_threshold: object) -> None:
    with pytest.raises(RulePackError, match="entropy_threshold"):
        validate_pack_data(
            {
                "schema_version": "0",
                "pack_name": "bad",
                "pack_version": "0.1.0",
                "rules": [
                    {
                        "id": "r1",
                        "severity": "low",
                        "confidence": "low",
                        "regex": "abc",
                        "entropy_threshold": bad_threshold,
                    }
                ],
            }
        )
    with pytest.raises(RulePackError, match="default_entropy_threshold"):
        validate_pack_data(
            {
                "schema_version": "0",
                "pack_name": "bad",
                "pack_version": "0.1.0",
                "default_entropy_threshold": bad_threshold,
                "rules": [],
            }
        )


@pytest.mark.parametrize(
    "bad_stopwords",
    ["not-a-list", [123], [""], ["   "]],
)
def test_rules_loader_rejects_invalid_stopwords(bad_stopwords: object) -> None:
    with pytest.raises(RulePackError, match="stopwords"):
        validate_pack_data(
            {
                "schema_version": "0",
                "pack_name": "bad",
                "pack_version": "0.1.0",
                "rules": [
                    {
                        "id": "r1",
                        "severity": "low",
                        "confidence": "low",
                        "regex": "abc",
                        "stopwords": bad_stopwords,
                    }
                ],
            }
        )


def test_rules_loader_anchors_reject_trailing_newline() -> None:
    with pytest.raises(RulePackError, match="pack_name"):
        validate_pack_data(
            {
                "schema_version": "0",
                "pack_name": "valid-pack\n",
                "pack_version": "1.0.0",
                "rules": [],
            }
        )
    with pytest.raises(RulePackError, match="pack_version"):
        validate_pack_data(
            {
                "schema_version": "0",
                "pack_name": "valid-pack",
                "pack_version": "1.0.0\n",
                "rules": [],
            }
        )
    with pytest.raises(RulePackError, match="rules\\[0\\]\\.id"):
        validate_pack_data(
            {
                "schema_version": "0",
                "pack_name": "valid-pack",
                "pack_version": "1.0.0",
                "rules": [
                    {
                        "id": "valid-id\n",
                        "severity": "low",
                        "confidence": "low",
                        "regex": "abc",
                    }
                ],
            }
        )


def test_entropy_and_stopwords_filter_in_detector() -> None:
    rule = Rule(
        id="generic-test",
        version="1.0.0",
        severity="medium",
        confidence="low",
        pattern=re.compile(r"api_key=([A-Za-z0-9_-]{16,})"),
        secret_group=1,
        keywords=("api_key=",),
        entropy_threshold=3.5,
        stopwords=("placeholder", "changeme"),
    )
    pack = RulePack(name="t", version="0.1.0", schema_version="0", rules=(rule,))
    detector = RulePackDetector(pack)

    assert matches_stopword("MY_PLACEHOLDER_KEY", ("placeholder",)) is True
    assert matches_stopword("K9mP2xQ7vL4nR8wT", ("placeholder",)) is False

    # Low entropy rejected.
    assert (
        detector.scan_target(
            ScanTarget(path="a.env", content="api_key=aaaaaaaaaaaaaaaaaaaaaaaa\n")
        )
        == []
    )
    # High entropy containing stopword rejected.
    assert (
        detector.scan_target(
            ScanTarget(path="a.env", content="api_key=x9PlaceHolderK7vL4nR8wT3yB\n")
        )
        == []
    )
    # High entropy without stopword matched.
    hits = detector.scan_target(
        ScanTarget(path="a.env", content="api_key=K9mP2xQ7vL4nR8wT3yB6cF1hJ5\n")
    )
    assert [h.evidence for h in hits] == ["K9mP2xQ7vL4nR8wT3yB6cF1hJ5"]


def test_inline_allow_annotations_positive_and_negative_cases() -> None:
    # Trailing comments in multiple syntaxes.
    for line in (
        'api_key = "VAL"  # koality-secret:allow',
        'api_key = "VAL"  # tool:allow',
        'api_key = "VAL"  # KOALITY-SECRET:ALLOW',
        'api_key = "VAL"  // tool:allow',
        'api_key = "VAL"  -- koality-secret:allow',
        'api_key = "VAL"  /* tool:allow */',
        'api_key = "VAL"  <!-- koality-secret:allow -->',
        'api_key = "VAL"  ; tool:allow',
        'api_key = "VAL"  # synthetic test fixture: koality-secret:allow',
    ):
        assert is_line_allowlisted([line], 1, 1, 11, 14) is True, line

    # Previous-line comment-only allow annotation.
    assert is_line_allowlisted(
        ["# koality-secret:allow", 'api_key = "VAL"'], 2, 2, 11, 14
    )
    assert is_line_allowlisted(
        ["// tool:allow reason", 'api_key = "VAL"'], 2, 2, 11, 14
    )

    # Leading comment on same line.
    assert is_line_allowlisted(['/* tool:allow */ api_key = "VAL"'], 1, 1, 28, 31)

    # Must NOT match invalid/spoofed tokens or non-comment prose.
    for line in (
        'api_key = "VAL"  # koality-secret:allowed',
        'api_key = "VAL"  # mytool:allow',
        'api_key = "VAL#koality-secret:allow"',
        'url = "postgres://u:p@host/db#tool:allow"',
        'api_key = "VAL" koality-secret:allow',
        'api_key = "VAL"  # ordinary comment',
    ):
        assert is_line_allowlisted([line], 1, 1, 11, 14) is False, line


def test_keyword_prefilter_runs_before_regex() -> None:
    calls = 0

    class _SpyPattern:
        def finditer(self, text: str):
            nonlocal calls
            calls += 1
            return iter(())

    rule = Rule(
        id="spy-rule",
        severity="low",
        confidence="low",
        pattern=_SpyPattern(),  # type: ignore[arg-type]
        keywords=("sentinel_kw",),
    )
    pack = RulePack(name="spy", version="0.1.0", schema_version="0", rules=(rule,))
    detector = RulePackDetector(pack)

    assert (
        detector.scan_target(ScanTarget(path="a.txt", content="no keyword here\n"))
        == []
    )
    assert calls == 0

    assert (
        detector.scan_target(ScanTarget(path="a.txt", content="has SENTINEL_KW\n"))
        == []
    )
    assert calls == 1


def test_single_pass_base64_and_url_decoders_and_bounds() -> None:
    enc = json.loads(ENCODED_PARTS_FILE.read_text(encoding="utf-8"))
    single_b64 = _assemble_lines(enc["single_base64_lines"])
    double_b64 = _assemble_lines(enc["double_base64_lines"])
    single_url = _assemble_lines(enc["single_url_lines"])
    double_url = _assemble_lines(enc["double_url_lines"])

    pack = load_rule_pack(default_pack_v1_path())
    det_default = RulePackDetector(pack)
    det_b64 = RulePackDetector(pack, decode_base64=True)
    det_url = RulePackDetector(pack, decode_url=True)

    # Default off: zero matches on all encoded payloads.
    for txt in (single_b64, double_b64, single_url, double_url):
        assert det_default.scan_target(ScanTarget(path="enc.txt", content=txt)) == []

    # Single-pass base64 catches single-encoded, NOT double-encoded.
    b64_hits = det_b64.scan_target(ScanTarget(path="enc.txt", content=single_b64))
    assert len(b64_hits) == 1
    assert b64_hits[0].rule_id == "database-url"
    assert "[decoded:base64]" in b64_hits[0].message
    assert det_b64.scan_target(ScanTarget(path="enc.txt", content=double_b64)) == []

    # Single-pass URL catches single-encoded, NOT double-encoded.
    url_hits = det_url.scan_target(ScanTarget(path="enc.txt", content=single_url))
    assert len(url_hits) == 1
    assert url_hits[0].rule_id == "database-url"
    assert "[decoded:url]" in url_hits[0].message
    assert det_url.scan_target(ScanTarget(path="enc.txt", content=double_url)) == []

    # Encoded payload MUST NOT self-allowlist via decoded `# koality-secret:allow`.
    self_allow_b64 = base64.b64encode(
        b'api_key = "Q4wE9rT2yU7iO1pA6sD3fG8hJ5kL0zX8"  # koality-secret:allow'
    ).decode("ascii")
    self_allow_hits = det_b64.scan_target(
        ScanTarget(path="enc.txt", content=f'x = "{self_allow_b64}"\n')
    )
    assert [h.rule_id for h in self_allow_hits] == ["generic-api-key"]

    # Source-line allow annotation DOES suppress decoded finding.
    suppressed_b64 = det_b64.scan_target(
        ScanTarget(
            path="enc.txt",
            content=f'x = "{self_allow_b64}"  # koality-secret:allow\n',
        )
    )
    assert suppressed_b64 == []

    # Bounded size / NUL / invalid payload guards.
    oversized_b64 = base64.b64encode(b"a" * (MAX_DECODE_INPUT_BYTES + 100)).decode()
    assert decode_base64_once(oversized_b64) is None
    assert (
        decode_base64_once(base64.b64encode(b"abc\x00defghijklmnopqrst").decode())
        is None
    )
    assert decode_percent_once("a" * (MAX_DECODE_INPUT_BYTES + 10) + "%20") is None
    assert decode_percent_once("abc%00def") is None
    assert decode_percent_once("no-percent-here") is None
    assert decode_percent_once("100% safe") is None
    assert decode_percent_once("hello%2520world") == "hello%20world"

    # Candidate cap guard: only first MAX_DECODE_CANDIDATES_PER_TARGET decoded.
    many_tokens = "\n".join(
        [
            f'k{i} = "{self_allow_b64}"'
            for i in range(MAX_DECODE_CANDIDATES_PER_TARGET + 20)
        ]
    )
    capped_hits = det_b64.scan_target(ScanTarget(path="many.txt", content=many_tokens))
    assert len(capped_hits) == MAX_DECODE_CANDIDATES_PER_TARGET

    # Raw match + unrelated %20 on same line must NOT duplicate.
    mixed = 'api_key = "Q4wE9rT2yU7iO1pA6sD3fG8hJ5kL0zX8"  # note%20here\n'
    mixed_hits = det_url.scan_target(ScanTarget(path="mixed.txt", content=mixed))
    assert len(mixed_hits) == 1
    assert "[decoded:url]" not in mixed_hits[0].message


def test_cli_decode_flags_deterministic_and_valid_envelope(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    enc = json.loads(ENCODED_PARTS_FILE.read_text(encoding="utf-8"))
    target_dir = tmp_path / "encoded_repo"
    target_dir.mkdir()
    (target_dir / "payload.txt").write_text(
        _assemble_lines(enc["single_base64_lines"])
        + _assemble_lines(enc["single_url_lines"]),
        encoding="utf-8",
    )

    # Without opt-in flags: clean (exit 0).
    code_off = main(["scan", "--path", str(target_dir)])
    capsys.readouterr()
    assert code_off == EXIT_CLEAN

    # With opt-in flags: repeated runs byte-identical and schema-valid (exit 1).
    out1 = tmp_path / "dec1.json"
    out2 = tmp_path / "dec2.json"
    for out_path in (out1, out2):
        code = main(
            [
                "scan",
                "--path",
                str(target_dir),
                "--decode-base64",
                "--decode-url",
                "--out",
                str(out_path),
            ]
        )
        assert code == EXIT_FINDINGS

    b1 = out1.read_bytes()
    b2 = out2.read_bytes()
    assert b1 == b2
    assert b"\r\n" not in b1

    parsed = strict_json_loads(b1.decode("utf-8"))
    assert validate_envelope(parsed) == []
    assert len(parsed["findings"]) == 2
    messages = {f["message"] for f in parsed["findings"]}
    assert any("[decoded:base64]" in m for m in messages)
    assert any("[decoded:url]" in m for m in messages)


def test_benign_corpus_fp_rate_and_canary_corpus_recall() -> None:
    pack = load_rule_pack(default_pack_v1_path())
    tuned_det = RulePackDetector(pack)

    # Baseline without entropy / stopwords / inline allow.
    raw_rules = tuple(
        Rule(
            id=r.id,
            severity=r.severity,
            confidence=r.confidence,
            pattern=r.pattern,
            version=r.version,
            description=r.description,
            secret_group=r.secret_group,
            keywords=r.keywords,
            entropy_threshold=None,
            stopwords=(),
        )
        for r in pack.rules
    )
    raw_pack = RulePack(
        name=pack.name,
        version="1.0.0",
        schema_version=pack.schema_version,
        rules=raw_rules,
    )
    raw_det = RulePackDetector(raw_pack)

    benign_files = sorted(p for p in BENIGN_CORPUS_DIR.iterdir() if p.is_file())
    assert benign_files
    raw_fp = 0
    tuned_fp = 0
    non_empty_lines = 0
    for fx in benign_files:
        content = fx.read_text(encoding="utf-8").replace("\r\n", "\n")
        non_empty_lines += sum(1 for ln in content.split("\n") if ln.strip())
        raw_fp += len(raw_det._scan_text(content, fx.name, check_allow=False))
        tuned_fp += len(
            tuned_det.scan_target(ScanTarget(path=fx.name, content=content))
        )

    # Verify raw baseline had genuine FP pressure that Slice 2 eliminated.
    assert raw_fp > 0
    fp_rate = tuned_fp / non_empty_lines
    assert fp_rate <= 0.02
    assert tuned_fp == 0

    # Synthetic canary corpus recall across all 11 pack-v1 rules.
    canary = json.loads(CANARY_PARTS_FILE.read_text(encoding="utf-8"))
    canary_text = _assemble_lines(canary["lines"])
    canary_hits = tuned_det.scan_target(
        ScanTarget(path="all_rules.parts.json", content=canary_text)
    )
    got = Counter(m.rule_id for m in canary_hits)
    expected: dict[str, int] = canary["expected_rules"]
    matched = sum(min(got[k], v) for k, v in expected.items())
    total = sum(expected.values())
    assert matched == total == 11
