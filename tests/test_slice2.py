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
    [True, False, -0.1, 8.01, float("nan"), float("inf"), float("-inf"), "3.5", None],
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


def test_rules_loader_normalizes_negative_zero_and_validates_stopword_group() -> None:
    pack = validate_pack_data(
        {
            "schema_version": "0",
            "pack_name": "norm-pack",
            "pack_version": "1.0.0",
            "default_entropy_threshold": -0.0,
            "rules": [
                {
                    "id": "r-sw",
                    "severity": "high",
                    "confidence": "high",
                    "regex": r"u:([^@]+)@h",
                    "secret_group": 0,
                    "stopword_group": 1,
                    "entropy_threshold": -0.0,
                    "stopwords": ["changeme"],
                }
            ],
        }
    )
    assert pack.default_entropy_threshold == 0.0
    assert not math.copysign(1.0, pack.default_entropy_threshold) < 0.0
    rule = pack.rules[0]
    assert rule.entropy_threshold == 0.0
    assert not math.copysign(1.0, rule.entropy_threshold) < 0.0
    assert rule.stopword_group == 1

    for bad_group in (True, -1, 2, "1"):
        with pytest.raises(RulePackError, match="stopword_group"):
            validate_pack_data(
                {
                    "schema_version": "0",
                    "pack_name": "bad",
                    "pack_version": "1.0.0",
                    "rules": [
                        {
                            "id": "r1",
                            "severity": "low",
                            "confidence": "low",
                            "regex": r"a(b)",
                            "stopword_group": bad_group,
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
        stopwords=("placeholder", "changeme", "example", "dummy", "00000000"),
    )
    pack = RulePack(name="t", version="0.1.0", schema_version="0", rules=(rule,))
    detector = RulePackDetector(pack)

    # Token-bounded matching for word stopwords; substring matching for repeated runs.
    assert matches_stopword("MY_PLACEHOLDER_KEY", ("placeholder",)) is True
    assert matches_stopword("example_auth_token", ("example",)) is True
    assert matches_stopword("Xexample_example_token", ("example",)) is True
    assert matches_stopword("K9mP2xdummyQ7vL4nR8wT3yB6", ("dummy",)) is False
    assert matches_stopword("X4rT9exampleP2qL8vN5mK3wB", ("example",)) is False
    assert matches_stopword("sk_00000000_real_suffix", ("00000000",)) is True

    # Low entropy rejected.
    assert (
        detector.scan_target(
            ScanTarget(path="a.env", content="api_key=aaaaaaaaaaaaaaaaaaaaaaaa\n")
        )
        == []
    )
    # Token-bounded stopword rejected.
    assert (
        detector.scan_target(
            ScanTarget(path="a.env", content="api_key=x9_placeholder_K7vL4nR8wT\n")
        )
        == []
    )
    # High entropy containing embedded "dummy"/"example" inside an alnum run is RETAINED.
    embedded_hits = detector.scan_target(
        ScanTarget(path="a.env", content="api_key=K9mP2xdummyQ7vL4nR8wT3yB6\n")
    )
    assert [h.evidence for h in embedded_hits] == ["K9mP2xdummyQ7vL4nR8wT3yB6"]

    # High entropy without stopword matched.
    hits = detector.scan_target(
        ScanTarget(path="a.env", content="api_key=K9mP2xQ7vL4nR8wT3yB6cF1hJ5\n")
    )
    assert [h.evidence for h in hits] == ["K9mP2xQ7vL4nR8wT3yB6cF1hJ5"]


def test_database_url_stopwords_gate_only_password_group() -> None:
    pack = load_rule_pack(default_pack_v1_path())
    det = RulePackDetector(pack)

    # Placeholder username with real high-entropy password MUST still be detected.
    real_pw_url = (
        "postgres://changeme:W4qA9sZ2xE7dC1rF6vT@db.prod.example.invalid:5432/app\n"
    )
    hits = det.scan_target(ScanTarget(path="db.env", content=real_pw_url))
    assert [h.rule_id for h in hits] == ["database-url"]

    # Placeholder db/host with real high-entropy password MUST still be detected.
    real_pw_host = "postgres://app:W4qA9sZ2xE7dC1rF6vT@changeme.example.invalid:5432/your_password\n"
    hits_host = det.scan_target(ScanTarget(path="db.env", content=real_pw_host))
    assert [h.rule_id for h in hits_host] == ["database-url"]

    # Placeholder password MUST be suppressed.
    for benign_url in (
        "postgres://app_user:your_password@localhost:5432/appdb\n",
        "mysql://root:changeme@127.0.0.1:3306/devdb\n",
    ):
        assert det.scan_target(ScanTarget(path="db.env", content=benign_url)) == []


def test_inline_allow_annotations_positive_and_negative_cases() -> None:
    # Trailing comments in valid comment syntaxes (token must be first in comment).
    for line in (
        'api_key = "VAL"  # koality-secret:allow',
        'api_key = "VAL"  # tool:allow',
        'api_key = "VAL"  # KOALITY-SECRET:ALLOW',
        'api_key = "VAL"  // tool:allow',
        'api_key = "VAL"  -- koality-secret:allow',
        'api_key = "VAL"  /* tool:allow */',
        'api_key = "VAL"  <!-- koality-secret:allow -->',
        'api_key = "VAL"  # koality-secret:allow (synthetic test fixture)',
        'const k = "VAL"; // tool:allow',
    ):
        assert is_line_allowlisted([line], 1, 1, 11, 14) is True, line

    # Previous-line comment-only allow annotation (including closed block & INI `;`).
    assert is_line_allowlisted(
        ["# koality-secret:allow", 'api_key = "VAL"'], 2, 2, 11, 14
    )
    assert is_line_allowlisted(
        ["// tool:allow reason", 'api_key = "VAL"'], 2, 2, 11, 14
    )
    assert is_line_allowlisted(
        ["; koality-secret:allow", 'api_key = "VAL"'], 2, 2, 11, 14
    )
    assert is_line_allowlisted(["/* tool:allow */", 'api_key = "VAL"'], 2, 2, 11, 14)
    assert is_line_allowlisted(
        ["<!-- koality-secret:allow -->", 'api_key = "VAL"'], 2, 2, 11, 14
    )

    # Leading comment on same line (block comments require matching closer).
    assert is_line_allowlisted(['/* tool:allow */ api_key = "VAL"'], 1, 1, 28, 31)
    assert is_line_allowlisted(
        ['<!-- koality-secret:allow --> api_key = "VAL"'], 1, 1, 41, 44
    )
    assert (
        is_line_allowlisted(['/* tool:allow  api_key = "VAL"'], 1, 1, 26, 29) is False
    )
    assert (
        is_line_allowlisted(
            ['<!-- koality-secret:allow  api_key = "VAL"'], 1, 1, 38, 41
        )
        is False
    )

    # Multiline span: comment before start_col on start_line is NOT a trailing comment.
    assert (
        is_line_allowlisted(
            ["# note # tool:allow\n", 'second_line = "VAL"'],
            1,
            2,
            10,
            18,
        )
        is False
    )

    # Spoof vectors: prose/negation, fake comments in strings, escaped quotes,
    # mid-line semicolon, unclosed block comment, Unicode homoglyphs (Kelvin K).
    for line in (
        'api_key = "VAL"  # koality-secret:allowed',
        'api_key = "VAL"  # mytool:allow',
        'api_key = "VAL#koality-secret:allow"',
        'url = "postgres://u:p@host/db#tool:allow"',
        'api_key = "VAL" koality-secret:allow',
        'api_key = "VAL"  # ordinary comment',
        'api_key = "VAL"  # do NOT suppress with koality-secret:allow',
        'api_key = "VAL" + "  # koality-secret:allow"',
        "api_key = 'VAL' + '  // tool:allow'",
        'msg = "VAL \\"  # koality-secret:allow"',
        'api_key = "VAL"; tool:allow',
        'api_key = "VAL"  /* tool:allow',
        'api_key = "VAL"  // \u212aoality-secret:allow',
    ):
        assert is_line_allowlisted([line], 1, 1, 11, 14) is False, line

    # Previous-line unclosed block comment and prose negation must not allow.
    assert (
        is_line_allowlisted(["/* tool:allow", 'api_key = "VAL"'], 2, 2, 11, 14) is False
    )
    assert (
        is_line_allowlisted(
            ["# do NOT suppress with tool:allow", 'api_key = "VAL"'], 2, 2, 11, 14
        )
        is False
    )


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

    # Single-pass base64 catches unquoted KEY=<b64>, ?tok=<b64>, and unpadded tok=<b64>.
    raw_b64_payload = base64.b64encode(
        b"postgres://svc_b64:K9mP2xQ7vL4nR8wT3@db.example.invalid:5432/app"
    ).decode("ascii")
    raw_b64_nopad = raw_b64_payload.rstrip("=")
    for snippet in (
        f"SECRET={raw_b64_payload}\n",
        f"https://example.invalid/cb?tok={raw_b64_payload}&ok=1\n",
        f"tok={raw_b64_nopad}\n",
        f"LONG_ENV_VAR_NAME_OVER_20={raw_b64_payload}\n",
    ):
        hits = det_b64.scan_target(ScanTarget(path="kv.txt", content=snippet))
        assert [h.rule_id for h in hits] == ["database-url"], snippet

    # Fake `# tool:allow` inside a string literal preceding a URL-encoded secret
    # MUST NOT suppress the URL-encoded finding.
    url_payload = single_url.split('"')[1]
    spoof_url_line = f'prefix = "note # tool:allow"; url = "{url_payload}"\n'
    spoof_url_hits = det_url.scan_target(
        ScanTarget(path="spoof.txt", content=spoof_url_line)
    )
    assert [h.rule_id for h in spoof_url_hits] == ["database-url"]

    # Prose negation on previous line MUST NOT suppress a URL-encoded secret.
    neg_prev_url = f'# do NOT suppress with tool:allow\nurl = "{url_payload}"\n'
    assert [
        h.rule_id
        for h in det_url.scan_target(ScanTarget(path="spoof.txt", content=neg_prev_url))
    ] == ["database-url"]

    # Real previous-line and trailing allow annotations DO suppress URL-encoded secrets.
    assert (
        det_url.scan_target(
            ScanTarget(path="ok.txt", content=f'# tool:allow\nurl = "{url_payload}"\n')
        )
        == []
    )
    assert (
        det_url.scan_target(
            ScanTarget(path="ok.txt", content=f'url = "{url_payload}"  # tool:allow\n')
        )
        == []
    )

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
    tuned_dec_det = RulePackDetector(pack, decode_base64=True, decode_url=True)

    # Baseline without entropy / stopwords / inline allow (decode flags off).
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
            stopword_group=None,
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

    all_benign = sorted(p for p in BENIGN_CORPUS_DIR.iterdir() if p.is_file())
    assert all_benign

    allow_file_name = "inline_allow_samples.py"
    subset_names = {
        "lockfile_snippet.json",
        "lockfile_uv.toml",
        "ids_and_hashes.txt",
        "code_and_config.py",
    }

    # 1. Non-annotated benign corpus (6 files, 82 non-empty lines).
    raw_fp = tuned_fp = tuned_dec_fp = non_empty_lines = 0
    for fx in all_benign:
        if fx.name == allow_file_name:
            continue
        content = fx.read_text(encoding="utf-8").replace("\r\n", "\n")
        non_empty_lines += sum(1 for ln in content.split("\n") if ln.strip())
        raw_fp += len(raw_det._scan_text(content, fx.name, check_allow=False))
        target = ScanTarget(path=fx.name, content=content)
        tuned_fp += len(tuned_det.scan_target(target))
        tuned_dec_fp += len(tuned_dec_det.scan_target(target))

    assert non_empty_lines == 82
    assert raw_fp == 15
    assert tuned_fp == 0
    assert tuned_dec_fp == 0
    assert (tuned_fp / non_empty_lines) <= 0.02

    # 2. Lockfile/hash/code subset (4 files, 57 non-empty lines).
    sub_lines = sub_fp = 0
    for fx in all_benign:
        if fx.name not in subset_names:
            continue
        content = fx.read_text(encoding="utf-8").replace("\r\n", "\n")
        sub_lines += sum(1 for ln in content.split("\n") if ln.strip())
        sub_fp += len(tuned_det.scan_target(ScanTarget(path=fx.name, content=content)))
    assert sub_lines == 57
    assert sub_fp == 0

    # 3. Separate inline-allow verification file (1 file, 9 non-empty lines).
    allow_fx = BENIGN_CORPUS_DIR / allow_file_name
    allow_content = allow_fx.read_text(encoding="utf-8").replace("\r\n", "\n")
    allow_lines = sum(1 for ln in allow_content.split("\n") if ln.strip())
    allow_raw = len(
        raw_det._scan_text(allow_content, allow_file_name, check_allow=False)
    )
    allow_suppressed = len(
        tuned_det.scan_target(ScanTarget(path=allow_file_name, content=allow_content))
    )
    assert allow_lines == 9
    assert allow_raw == 5
    assert allow_suppressed == 0

    # 4. Synthetic canary corpus recall across all 11 pack-v1 rules.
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
