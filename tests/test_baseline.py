"""Comprehensive tests for Slice 3: baseline format, verify mode, pruning, and hardening."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from secret_scanner.baseline import (
    BASELINE_VERSION,
    MAX_BASELINE_BYTES,
    BaselineError,
    apply_baseline,
    build_baseline_from_envelope,
    load_baseline,
    safe_write_file_atomic,
    serialize_baseline,
    validate_baseline_data,
)
from secret_scanner.cli import (
    EXIT_CLEAN,
    EXIT_FINDINGS,
    EXIT_USAGE_ERROR,
    main,
)
from secret_scanner.detector import RulePackDetector
from secret_scanner.engine import ScanError, scan_directory
from secret_scanner.envelope import (
    EXT_BASELINE_KEY_FIELD,
    compute_baseline_key,
    has_forbidden_text_char,
    normalize_baseline_path,
    sha256_hex,
    strict_json_loads,
    validate_envelope,
)
from secret_scanner.rules_loader import default_pack_v1_path, load_rule_pack

REPO_ROOT = Path(__file__).resolve().parents[1]
CLEAN_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "clean_repo"
DEMO_REPO = REPO_ROOT / "tests" / "fixtures" / "demo_repo"
CANARY_PARTS_FILE = (
    REPO_ROOT / "tests" / "fixtures" / "corpus" / "canary" / "all_rules.parts.json"
)
GOLDEN_DIR = REPO_ROOT / "tests" / "golden"


def _write_synthetic_pack(pack_dir: Path) -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "pack.toml").write_text(
        'schema_version = "0"\n'
        'pack_name = "synth-baseline-pack"\n'
        'pack_version = "1.0.0"\n'
        "\n"
        "[[rules]]\n"
        'id = "synth-marker"\n'
        'version = "1.0.0"\n'
        'description = "Synthetic test marker detected."\n'
        'severity = "low"\n'
        'confidence = "high"\n'
        'regex = "marker=([A-Z]{4}_[0-9]{4})"\n'
        "secret_group = 1\n"
        'keywords = ["marker="]\n',
        encoding="utf-8",
    )
    return pack_dir


def _make_empty_baseline_dict() -> dict:
    return {
        "baseline_version": BASELINE_VERSION,
        "entries": [],
        "pack": {"name": "pack-v1", "version": "1.1.0"},
        "scanner": {"name": "koality-secret-scanner", "version": "0.1.0"},
    }


def test_strict_json_loads_hardening() -> None:
    # Non-standard constants.
    for raw in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
        with pytest.raises(ValueError):
            strict_json_loads(raw)

    # Float overflow (Python's json.loads parses 1e999 as inf without parse_constant).
    for raw in ('{"a": 1e999}', '{"a": -1e400}', "[1e500]"):
        with pytest.raises(ValueError, match="Non-finite"):
            strict_json_loads(raw)

    # Duplicate keys (top-level and nested).
    with pytest.raises(ValueError, match="Duplicate JSON object key"):
        strict_json_loads('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="Duplicate JSON object key"):
        strict_json_loads('{"outer": {"k": 1, "k": 1}}')

    # Lone UTF-16 surrogates in keys and values.
    for raw in (
        r'{"a": "\ud800"}',
        r'{"\udfff": "ok"}',
        r'{"list": ["ok", "\ud83d"]}',
    ):
        with pytest.raises(ValueError, match="Lone UTF-16 surrogate"):
            strict_json_loads(raw)

    # Unescaped control characters.
    with pytest.raises(ValueError):
        strict_json_loads('{"a": "line1\nline2"}')

    # Nesting depth guard (does not trigger RecursionError).
    deep_nested = "[" * 100 + "1" + "]" * 100
    with pytest.raises(ValueError, match="nesting depth"):
        strict_json_loads(deep_nested, max_depth=16)

    # Braces inside string literals must NOT inflate nesting depth.
    harmless_braces = json.dumps({"text": "{" * 80 + "[" * 80})
    assert strict_json_loads(harmless_braces, max_depth=8)["text"].startswith("{")


def test_normalize_baseline_path_validation() -> None:
    assert normalize_baseline_path("src/app.py") == "src/app.py"
    assert normalize_baseline_path(r"src\sub\app.py") == "src/sub/app.py"
    assert normalize_baseline_path("././src/app.py") == "src/app.py"
    assert normalize_baseline_path("stdin") == "stdin"

    invalid_paths = (
        "",
        "   ",
        "/etc/passwd",
        "C:/Windows/file.txt",
        "c:\\temp\\file.txt",
        "../secret.py",
        "a/../b.py",
        "a/./b.py",
        "a//b.py",
        "a/b/",
        "a\x00b.py",
        "\na.py",
        "a.py\n",
        "a\tb.py",
        "a\x7fb.py",
    )
    for bad in invalid_paths:
        with pytest.raises(ValueError):
            normalize_baseline_path(bad)


def test_goldens_subset_new_finding_and_stale(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Subset golden
    subset_in = GOLDEN_DIR / "baseline_subset_input.baseline.json"
    subset_expected = (GOLDEN_DIR / "baseline_subset.envelope.json").read_text(
        encoding="utf-8"
    )
    code_subset = main(
        ["verify", "--path", str(DEMO_REPO), "--baseline", str(subset_in)]
    )
    cap_subset = capsys.readouterr()
    assert code_subset == EXIT_CLEAN
    assert cap_subset.out == subset_expected
    assert "\r\n" not in cap_subset.out
    assert validate_envelope(strict_json_loads(cap_subset.out)) == []
    assert "3 entries (3 total), 3 matched, 0 new, 0 stale entries" in cap_subset.err

    # 2. New-finding golden
    new_in = GOLDEN_DIR / "baseline_new_finding_input.baseline.json"
    new_expected = (GOLDEN_DIR / "baseline_new_finding.envelope.json").read_text(
        encoding="utf-8"
    )
    code_new = main(["verify", "--path", str(DEMO_REPO), "--baseline", str(new_in)])
    cap_new = capsys.readouterr()
    assert code_new == EXIT_FINDINGS
    assert cap_new.out == new_expected
    assert "\r\n" not in cap_new.out
    assert validate_envelope(strict_json_loads(cap_new.out)) == []
    assert "2 entries (2 total), 2 matched, 1 new, 0 stale entries" in cap_new.err

    # 3. Stale-baseline golden + --baseline-prune golden
    stale_in = GOLDEN_DIR / "baseline_stale_input.baseline.json"
    stale_copy = tmp_path / "stale.baseline.json"
    stale_copy.write_bytes(stale_in.read_bytes())

    stale_expected_env = (GOLDEN_DIR / "baseline_stale.envelope.json").read_text(
        encoding="utf-8"
    )
    stale_expected_pruned = (
        GOLDEN_DIR / "baseline_stale_pruned.baseline.json"
    ).read_bytes()

    code_stale = main(
        [
            "verify",
            "--path",
            str(DEMO_REPO),
            "--baseline",
            str(stale_copy),
            "--baseline-prune",
        ]
    )
    cap_stale = capsys.readouterr()
    assert code_stale == EXIT_CLEAN
    assert cap_stale.out == stale_expected_env
    assert stale_copy.read_bytes() == stale_expected_pruned
    assert "4 entries (4 total), 3 matched, 0 new, 1 stale entries" in cap_stale.err


def test_fingerprint_survives_line_and_column_shifts(tmp_path: Path) -> None:
    pack_dir = _write_synthetic_pack(tmp_path / "pack")
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "app.py"
    target.write_text("marker=TEST_0001\n", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    code_gen = main(
        [
            "scan",
            "--path",
            str(repo),
            "--rules",
            str(pack_dir),
            "--baseline-out",
            str(baseline_file),
            "--out",
            str(tmp_path / "gen_env.json"),
        ]
    )
    assert code_gen == EXIT_FINDINGS
    gen_env = strict_json_loads((tmp_path / "gen_env.json").read_text(encoding="utf-8"))
    orig_finding = gen_env["findings"][0]

    # Shift both line number (+10 lines) and column (+4 spaces).
    target.write_text(
        ("\n" * 10) + "    marker=TEST_0001\n",
        encoding="utf-8",
    )
    env_out = tmp_path / "shifted_env.json"
    code_verify = main(
        [
            "verify",
            "--path",
            str(repo),
            "--rules",
            str(pack_dir),
            "--baseline",
            str(baseline_file),
            "--out",
            str(env_out),
        ]
    )
    assert code_verify == EXIT_CLEAN

    # Confirm finding_id changed due to line/col offset, while ext_secret_baseline_key stayed identical.
    raw_shifted = scan_directory(
        repo,
        RulePackDetector(load_rule_pack(pack_dir)),
        load_rule_pack(pack_dir),
    )
    shifted_finding = raw_shifted["findings"][0]
    assert shifted_finding["finding_id"] != orig_finding["finding_id"]
    assert (
        shifted_finding[EXT_BASELINE_KEY_FIELD] == orig_finding[EXT_BASELINE_KEY_FIELD]
    )

    # Changing rule_id, path, or evidence_hash must change the baseline key.
    k_base = compute_baseline_key(
        rule_id="synth-marker",
        path="app.py",
        evidence_hash=orig_finding["evidence_hash"],
    )
    assert (
        compute_baseline_key(
            rule_id="other-rule",
            path="app.py",
            evidence_hash=orig_finding["evidence_hash"],
        )
        != k_base
    )
    assert (
        compute_baseline_key(
            rule_id="synth-marker",
            path="other.py",
            evidence_hash=orig_finding["evidence_hash"],
        )
        != k_base
    )
    assert (
        compute_baseline_key(
            rule_id="synth-marker",
            path="app.py",
            evidence_hash=sha256_hex("different-secret"),
        )
        != k_base
    )


def test_duplicate_identical_secrets_multiset_semantics(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack_dir = _write_synthetic_pack(tmp_path / "pack")
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "dupes.txt"
    target.write_text("marker=DUPP_0001\n", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    assert (
        main(
            [
                "scan",
                "--path",
                str(repo),
                "--rules",
                str(pack_dir),
                "--baseline-out",
                str(baseline_file),
            ]
        )
        == EXIT_FINDINGS
    )
    capsys.readouterr()

    # Add a second identical copy later in the same file -> MUST report 1 NEW finding!
    target.write_text(
        "marker=DUPP_0001\nsome code\nmarker=DUPP_0001\n",
        encoding="utf-8",
    )
    code_dup_new = main(
        [
            "verify",
            "--path",
            str(repo),
            "--rules",
            str(pack_dir),
            "--baseline",
            str(baseline_file),
        ]
    )
    cap_dup_new = capsys.readouterr()
    assert code_dup_new == EXIT_FINDINGS
    parsed = strict_json_loads(cap_dup_new.out)
    assert len(parsed["findings"]) == 1
    # Earlier line stayed baselined; newly added line 3 is reported as new.
    assert parsed["findings"][0]["location"]["start_line"] == 3
    assert parsed["ext_secret_baseline"]["filtered_findings"] == 1
    assert parsed["ext_secret_baseline"]["new_findings"] == 1

    # Baseline with count=2 matches both copies cleanly.
    baseline_two = tmp_path / "baseline_two.json"
    assert (
        main(
            [
                "scan",
                "--path",
                str(repo),
                "--rules",
                str(pack_dir),
                "--baseline-out",
                str(baseline_two),
            ]
        )
        == EXIT_FINDINGS
    )
    capsys.readouterr()
    assert load_baseline(baseline_two).entries[0].count == 2
    assert (
        main(
            [
                "verify",
                "--path",
                str(repo),
                "--rules",
                str(pack_dir),
                "--baseline",
                str(baseline_two),
            ]
        )
        == EXIT_CLEAN
    )
    capsys.readouterr()

    # Remove one copy -> verify exits 0 with 1 stale occurrence, prune reduces count to 1.
    target.write_text("marker=DUPP_0001\n", encoding="utf-8")
    code_pruned = main(
        [
            "verify",
            "--path",
            str(repo),
            "--rules",
            str(pack_dir),
            "--baseline",
            str(baseline_two),
            "--baseline-prune",
        ]
    )
    cap_pruned = capsys.readouterr()
    assert code_pruned == EXIT_CLEAN
    assert "0 stale entries (1 stale occurrences)" in cap_pruned.err
    assert load_baseline(baseline_two).entries[0].count == 1


def test_prune_never_absorbs_new_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack_dir = _write_synthetic_pack(tmp_path / "pack")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "old.txt").write_text("marker=OLDD_0001\n", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    assert (
        main(
            [
                "scan",
                "--path",
                str(repo),
                "--rules",
                str(pack_dir),
                "--baseline-out",
                str(baseline_file),
            ]
        )
        == EXIT_FINDINGS
    )
    capsys.readouterr()

    # Delete old secret and introduce a brand-new secret.
    (repo / "old.txt").unlink()
    (repo / "new.txt").write_text("marker=NEWW_0002\n", encoding="utf-8")

    code = main(
        [
            "verify",
            "--path",
            str(repo),
            "--rules",
            str(pack_dir),
            "--baseline",
            str(baseline_file),
            "--baseline-prune",
        ]
    )
    cap = capsys.readouterr()
    assert code == EXIT_FINDINGS
    assert len(strict_json_loads(cap.out)["findings"]) == 1
    # Stale old entry removed, new entry NOT absorbed!
    pruned = load_baseline(baseline_file)
    assert pruned.entries == ()


def test_baseline_never_leaks_plaintext_secret_values(tmp_path: Path) -> None:
    # Assemble canary corpus from *.parts.json only inside tmp_path (never committed raw).
    data = strict_json_loads(CANARY_PARTS_FILE.read_text(encoding="utf-8"))
    assembled_lines = ["".join(parts) for parts in data["lines"]]
    repo = tmp_path / "canary_repo"
    repo.mkdir()
    (repo / "canary.txt").write_text(
        "\n".join(assembled_lines) + "\n", encoding="utf-8"
    )

    pack = load_rule_pack(default_pack_v1_path())
    detector = RulePackDetector(pack)
    env = scan_directory(repo, detector, pack)
    baseline = build_baseline_from_envelope(env)
    serialized = serialize_baseline(baseline)
    res = apply_baseline(env, baseline)
    filtered_serialized = json.dumps(res.filtered_envelope)

    # Extract actual matched secret values from live detector matches.
    from secret_scanner.models import ScanTarget

    raw_matches = detector.scan_target(
        ScanTarget(path="canary.txt", content="\n".join(assembled_lines) + "\n")
    )
    assert len(raw_matches) >= 10
    for match in raw_matches:
        assert match.evidence not in serialized
        assert match.evidence not in filtered_serialized
        # Also verify no key/fragment from demo_repo leaks.
    for frag in (
        "AKIAIOSFODNN7EXAMPLE",
        "demo_pass_placeholder",
        "synthetic_signature_0000",
    ):
        assert frag not in serialized


def test_empty_baseline_behavior(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_bl = tmp_path / "empty.baseline.json"
    empty_bl.write_text(
        json.dumps(_make_empty_baseline_dict(), indent=2) + "\n",
        encoding="utf-8",
    )

    assert (
        main(["verify", "--path", str(CLEAN_FIXTURE), "--baseline", str(empty_bl)])
        == EXIT_CLEAN
    )
    capsys.readouterr()

    code = main(["verify", "--path", str(DEMO_REPO), "--baseline", str(empty_bl)])
    cap = capsys.readouterr()
    assert code == EXIT_FINDINGS
    parsed = strict_json_loads(cap.out)
    assert len(parsed["findings"]) == 3


def test_tampered_corrupt_and_schema_invalid_baselines_rejected(
    tmp_path: Path,
) -> None:
    ev = sha256_hex("synth-secret-value")
    valid_key = compute_baseline_key(
        rule_id="synth-marker", path="a.py", evidence_hash=ev
    )
    valid_entry = {
        "baseline_key": valid_key,
        "count": 1,
        "evidence_hash": ev,
        "path": "a.py",
        "rule_id": "synth-marker",
    }

    def _base(entries=None, **overrides):
        doc = _make_empty_baseline_dict()
        doc["entries"] = [dict(valid_entry)] if entries is None else entries
        doc.update(overrides)
        return doc

    invalid_docs = [
        [],  # root not object
        _base(extra_field=True),  # unknown top key
        {k: v for k, v in _base().items() if k != "entries"},  # missing key
        _base(baseline_version="1"),  # wrong version
        _base(entries="not-a-list"),  # wrong entries type
        _base(entries=[{**valid_entry, "secret": "leak"}]),  # plaintext secret field
        _base(entries=[{**valid_entry, "baseline_key": "0" * 64}]),  # tampered key
        _base(entries=[{**valid_entry, "path": "b.py"}]),  # tampered path
        _base(entries=[{**valid_entry, "rule_id": "other-rule"}]),  # tampered rule_id
        _base(entries=[{**valid_entry, "evidence_hash": "a" * 64}]),  # tampered hash
        _base(entries=[{**valid_entry, "evidence_hash": "A" * 64}]),  # uppercase hex
        _base(entries=[{**valid_entry, "count": 0}]),  # count < 1
        _base(entries=[{**valid_entry, "count": -1}]),  # negative count
        _base(entries=[{**valid_entry, "count": True}]),  # bool count
        _base(entries=[{**valid_entry, "count": 1.5}]),  # float count
        _base(entries=[{**valid_entry, "count": 2_000_000}]),  # oversized count
        _base(entries=[valid_entry, valid_entry]),  # duplicate baseline_key
        _base(entries=[{**valid_entry, "rule_id": "\nsynth-marker"}]),  # control char
        _base(entries=[{**valid_entry, "path": "./a.py"}]),  # non-canonical path
        _base(entries=[{**valid_entry, "path": "a\\b.py"}]),  # backslash path
        _base(entries=[{**valid_entry, "path": "../a.py"}]),  # traversal path
        _base(
            scanner={"name": "kss\n", "version": "0.1.0"}
        ),  # control char before strip
        _base(pack={"name": "pack-v1", "version": "1.0.0", "extra": 1}),  # extra key
    ]

    for doc in invalid_docs:
        with pytest.raises(BaselineError):
            validate_baseline_data(doc)

    # Corrupt JSON, invalid UTF-8, and non-corrupting --baseline-prune check.
    corrupt_file = tmp_path / "corrupt.json"
    corrupt_bytes = b'{"baseline_version": "0", bad json'
    corrupt_file.write_bytes(corrupt_bytes)
    assert (
        main(
            [
                "verify",
                "--path",
                str(CLEAN_FIXTURE),
                "--baseline",
                str(corrupt_file),
                "--baseline-prune",
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert corrupt_file.read_bytes() == corrupt_bytes

    bad_utf8 = tmp_path / "bad_utf8.json"
    raw_bad_utf8 = b"\xff\xfe{}"
    bad_utf8.write_bytes(raw_bad_utf8)
    with pytest.raises(BaselineError, match="not valid UTF-8"):
        load_baseline(bad_utf8)
    assert bad_utf8.read_bytes() == raw_bad_utf8


def test_safe_file_open_rejects_dir_oversized_and_links(tmp_path: Path) -> None:
    # Directory passed as --baseline
    d = tmp_path / "dir_baseline"
    d.mkdir()
    assert (
        main(["verify", "--path", str(CLEAN_FIXTURE), "--baseline", str(d)])
        == EXIT_USAGE_ERROR
    )

    # Oversized baseline
    big = tmp_path / "big.json"
    big.write_bytes(b"{" + (b" " * (MAX_BASELINE_BYTES + 10)) + b"}")
    with pytest.raises(BaselineError, match="exceeds maximum size"):
        load_baseline(big)

    # Control char in path argument rejected before strip
    assert (
        main(["verify", "--path", str(CLEAN_FIXTURE), "--baseline", "b.json\n"])
        == EXIT_USAGE_ERROR
    )

    # Symlink (POSIX or Windows with symlink privilege)
    real_bl = tmp_path / "real.json"
    real_bl.write_text(json.dumps(_make_empty_baseline_dict()) + "\n", encoding="utf-8")
    link_bl = tmp_path / "link.json"
    created_symlink = False
    try:
        os.symlink(real_bl, link_bl)
        created_symlink = True
    except (OSError, NotImplementedError):
        pass

    if created_symlink:
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            load_baseline(link_bl)
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            safe_write_file_atomic(link_bl, "{}\n")
        assert real_bl.read_text(encoding="utf-8").startswith("{")

    # Windows NTFS directory junction pointing to directory holding baseline
    if os.name == "nt":
        target_dir = tmp_path / "target_dir"
        target_dir.mkdir()
        junction_dir = tmp_path / "junction_dir"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_dir), str(target_dir)],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            try:
                assert (
                    main(
                        [
                            "verify",
                            "--path",
                            str(CLEAN_FIXTURE),
                            "--baseline",
                            str(junction_dir),
                        ]
                    )
                    == EXIT_USAGE_ERROR
                )
            finally:
                subprocess.run(
                    ["cmd", "/c", "rmdir", str(junction_dir)],
                    capture_output=True,
                    check=False,
                )


def test_atomic_write_preserves_existing_file_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "baseline.json"
    original = json.dumps(_make_empty_baseline_dict(), indent=2) + "\n"
    target.write_text(original, encoding="utf-8")

    def _boom(src: Path, dst: Path) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="simulated replace failure"):
        safe_write_file_atomic(target, '{"baseline_version":"0"}\n')

    # Original file intact and no stray .tmp files left behind.
    assert target.read_text(encoding="utf-8") == original
    assert list(tmp_path.glob("*.tmp")) == []


def test_exit_code_matrix_and_cli_combinations(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_bl = tmp_path / "empty.json"
    empty_bl.write_text(
        json.dumps(_make_empty_baseline_dict()) + "\n", encoding="utf-8"
    )
    subset_bl = GOLDEN_DIR / "baseline_subset_input.baseline.json"
    new_bl = GOLDEN_DIR / "baseline_new_finding_input.baseline.json"
    stale_bl = GOLDEN_DIR / "baseline_stale_input.baseline.json"
    out_env = tmp_path / "env.json"

    # scan clean -> 0
    assert main(["scan", "--path", str(CLEAN_FIXTURE)]) == EXIT_CLEAN
    # scan findings -> 1
    assert main(["scan", "--path", str(DEMO_REPO)]) == EXIT_FINDINGS
    # scan --baseline subset -> 0
    assert (
        main(["scan", "--path", str(DEMO_REPO), "--baseline", str(subset_bl)])
        == EXIT_CLEAN
    )
    # scan --baseline stale -> 0
    assert (
        main(["scan", "--path", str(DEMO_REPO), "--baseline", str(stale_bl)])
        == EXIT_CLEAN
    )
    # scan --baseline new finding -> 1
    assert (
        main(["scan", "--path", str(DEMO_REPO), "--baseline", str(new_bl)])
        == EXIT_FINDINGS
    )
    # scan --baseline-out clean -> 0
    assert (
        main(
            [
                "scan",
                "--path",
                str(CLEAN_FIXTURE),
                "--baseline-out",
                str(tmp_path / "clean_bl.json"),
            ]
        )
        == EXIT_CLEAN
    )
    # scan --baseline-out findings -> 1
    assert (
        main(
            [
                "scan",
                "--path",
                str(DEMO_REPO),
                "--baseline-out",
                str(tmp_path / "demo_bl.json"),
            ]
        )
        == EXIT_FINDINGS
    )
    # verify clean + empty -> 0
    assert (
        main(["verify", "--path", str(CLEAN_FIXTURE), "--baseline", str(empty_bl)])
        == EXIT_CLEAN
    )
    # verify subset -> 0
    assert (
        main(["verify", "--path", str(DEMO_REPO), "--baseline", str(subset_bl)])
        == EXIT_CLEAN
    )
    # verify stale -> 0
    assert (
        main(["verify", "--path", str(DEMO_REPO), "--baseline", str(stale_bl)])
        == EXIT_CLEAN
    )
    # verify new -> 1
    assert (
        main(["verify", "--path", str(DEMO_REPO), "--baseline", str(new_bl)])
        == EXIT_FINDINGS
    )
    # Usage errors -> 2
    assert (
        main(
            [
                "scan",
                "--path",
                str(DEMO_REPO),
                "--baseline",
                str(subset_bl),
                "--baseline-out",
                str(tmp_path / "conflict.json"),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert (
        main(
            [
                "scan",
                "--path",
                str(DEMO_REPO),
                "--baseline-out",
                "-",
                "--out",
                "-",
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert (
        main(["scan", "--path", str(DEMO_REPO), "--baseline-prune"]) == EXIT_USAGE_ERROR
    )
    assert (
        main(
            [
                "verify",
                "--path",
                str(DEMO_REPO),
                "--baseline",
                str(subset_bl),
                "--baseline-prune-out",
                str(tmp_path / "p.json"),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert (
        main(
            [
                "verify",
                "--path",
                str(DEMO_REPO),
                "--baseline",
                str(subset_bl),
                "--baseline-prune",
                "--baseline-prune-out",
                "-",
                "--out",
                "-",
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert main(["verify", "--path", str(DEMO_REPO)]) == EXIT_USAGE_ERROR
    assert main(["verify", "--baseline", str(subset_bl)]) == EXIT_USAGE_ERROR
    assert (
        main(
            [
                "verify",
                "--path",
                str(DEMO_REPO),
                "--baseline",
                str(tmp_path / "nonexistent.json"),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    capsys.readouterr()

    # --baseline-prune-out - writes pure pruned baseline JSON to stdout.
    code_stdout = main(
        [
            "verify",
            "--path",
            str(DEMO_REPO),
            "--baseline",
            str(stale_bl),
            "--baseline-prune",
            "--baseline-prune-out",
            "-",
            "--out",
            str(out_env),
        ]
    )
    cap_stdout = capsys.readouterr()
    assert code_stdout == EXIT_CLEAN
    assert cap_stdout.out == (
        GOLDEN_DIR / "baseline_stale_pruned.baseline.json"
    ).read_text(encoding="utf-8")
    assert strict_json_loads(out_env.read_text(encoding="utf-8"))["findings"] == []


def test_verify_subprocess_utf8_lf_stdio() -> None:
    subset_bl = GOLDEN_DIR / "baseline_subset_input.baseline.json"
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "secret_scanner.cli",
            "verify",
            "--path",
            str(DEMO_REPO),
            "--baseline",
            str(subset_bl),
        ],
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == EXIT_CLEAN, proc.stderr.decode("utf-8", errors="replace")
    assert b"\r\n" not in proc.stdout
    assert proc.stdout.endswith(b"\n")
    assert validate_envelope(strict_json_loads(proc.stdout.decode("utf-8"))) == []
    assert b"baseline: 3 entries" in proc.stderr


def test_ancestor_symlink_and_junction_blocked_for_read_and_write(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    real_bl = outside / "baseline.json"
    empty_text = json.dumps(_make_empty_baseline_dict()) + "\n"
    real_bl.write_text(empty_text, encoding="utf-8")

    # 1. Symlinked ancestor directory (POSIX or Windows with symlink privilege).
    sym_dir = tmp_path / "sym_dir"
    created_dir_symlink = False
    try:
        os.symlink(outside, sym_dir, target_is_directory=True)
        created_dir_symlink = True
    except (OSError, NotImplementedError):
        pass

    if created_dir_symlink:
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            load_baseline(sym_dir / "baseline.json")
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            load_baseline(sym_dir / ".." / "outside" / "baseline.json")
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            load_baseline(tmp_path / "no_such_dir" / ".." / "sym_dir" / "baseline.json")
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            safe_write_file_atomic(
                tmp_path / "a" / "b" / ".." / ".." / "sym_dir" / "new.json", empty_text
            )
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            safe_write_file_atomic(sym_dir / "new.json", empty_text)
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            safe_write_file_atomic(sym_dir / "new_sub" / "nested.json", empty_text)
        assert not (outside / "new.json").exists()
        assert not (outside / "new_sub").exists()
        assert real_bl.read_text(encoding="utf-8") == empty_text

        # Broken leaf symlink must fail before creating any temp file.
        broken_link = tmp_path / "broken.json"
        os.symlink(tmp_path / "does_not_exist.json", broken_link)
        with pytest.raises(BaselineError, match="symlink or reparse point"):
            safe_write_file_atomic(broken_link, empty_text)
        assert list(tmp_path.glob("*.tmp")) == []

    # 2. Windows NTFS directory junction ancestor (read, create, nested create, ../, broken).
    if os.name == "nt":
        junc_dir = tmp_path / "junc_dir"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_dir), str(outside)],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            try:
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    load_baseline(junc_dir / "baseline.json")
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    load_baseline(junc_dir / ".." / "outside" / "baseline.json")
                # R2-1: Win32 lexical collapsing of nonexistent/../junc_dir and a/b/../../junc_dir.
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    load_baseline(
                        tmp_path / "no_such_dir" / ".." / "junc_dir" / "baseline.json"
                    )
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    safe_write_file_atomic(
                        tmp_path / "no_such_dir" / ".." / "junc_dir" / "baseline.json",
                        "{}\n",
                    )
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    safe_write_file_atomic(
                        tmp_path / "no_such_dir" / ".." / "junc_dir" / "created.json",
                        "{}\n",
                    )
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    load_baseline(
                        tmp_path
                        / "a"
                        / "b"
                        / ".."
                        / ".."
                        / "junc_dir"
                        / "baseline.json"
                    )
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    safe_write_file_atomic(
                        tmp_path
                        / "a"
                        / "b"
                        / ".."
                        / ".."
                        / "junc_dir"
                        / "created2.json",
                        "{}\n",
                    )
                assert not (outside / "created.json").exists()
                assert not (outside / "created2.json").exists()
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    safe_write_file_atomic(junc_dir / "baseline.json", "{}\n")
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    safe_write_file_atomic(junc_dir / "new_file.json", "{}\n")
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    safe_write_file_atomic(
                        junc_dir / "nested" / "new_file.json", "{}\n"
                    )
                assert not (outside / "new_file.json").exists()
                assert not (outside / "nested").exists()
                assert real_bl.read_text(encoding="utf-8") == empty_text
                assert list(outside.glob("*.tmp")) == []
            finally:
                subprocess.run(
                    ["cmd", "/c", "rmdir", str(junc_dir)],
                    capture_output=True,
                    check=False,
                )

        # Broken NTFS junction as leaf target must fail before creating any .tmp file.
        missing_target = tmp_path / "removed_target"
        missing_target.mkdir()
        broken_junc = tmp_path / "broken_junc"
        proc_broken = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(broken_junc), str(missing_target)],
            capture_output=True,
            check=False,
        )
        if proc_broken.returncode == 0:
            missing_target.rmdir()
            try:
                with pytest.raises(BaselineError, match="symlink or reparse point"):
                    safe_write_file_atomic(broken_junc, "{}\n")
                assert list(tmp_path.glob("*.tmp")) == []
            finally:
                subprocess.run(
                    ["cmd", "/c", "rmdir", str(broken_junc)],
                    capture_output=True,
                    check=False,
                )

        # Windows drive-relative path (e.g. D:foo) must be rejected.
        with pytest.raises(BaselineError, match="drive-relative"):
            load_baseline("D:relative_baseline.json")


def test_value_error_during_scan_exits_2_not_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_dir = _write_synthetic_pack(tmp_path / "pack")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sample.txt").write_text("marker=TEST_0001\n", encoding="utf-8")

    from secret_scanner import engine as engine_mod
    from secret_scanner.models import RawMatch

    def _bad_match_to_finding(match: RawMatch, **kwargs: object) -> dict:
        raise ValueError("Baseline path contains forbidden character: 'C:config.py'")

    monkeypatch.setattr(engine_mod, "match_to_finding", _bad_match_to_finding)

    # engine.scan_directory wraps ValueError into ScanError.
    with pytest.raises(ScanError, match="forbidden character"):
        scan_directory(
            repo,
            RulePackDetector(load_rule_pack(pack_dir)),
            load_rule_pack(pack_dir),
        )

    # CLI exits 2 (EXIT_USAGE_ERROR), never 1 (EXIT_FINDINGS).
    code = main(["scan", "--path", str(repo), "--rules", str(pack_dir)])
    cap = capsys.readouterr()
    assert code == EXIT_USAGE_ERROR
    assert "error:" in cap.err.lower()


def test_unicode_control_format_separators_and_surrogates_rejected() -> None:
    forbidden_samples = (
        "a\x85b",  # C1 control (NEL)
        "a\x9bb",  # C1 control (CSI)
        "a\u202eb",  # BiDi RLO
        "a\u2066b",  # BiDi LRI
        "a\u200bb",  # Zero-width space
        "\ufeffa",  # BOM (Cf)
        "a\u2028b",  # Line separator
        "a\u2029b",  # Paragraph separator
        "a\ud800b",  # Lone surrogate (Cs)
    )
    for sample in forbidden_samples:
        assert has_forbidden_text_char(sample) is True, repr(sample)
        with pytest.raises(ValueError):
            normalize_baseline_path(sample)
        doc = _make_empty_baseline_dict()
        doc["scanner"] = {"name": sample, "version": "0.1.0"}
        with pytest.raises(BaselineError, match="forbidden"):
            validate_baseline_data(doc)


def test_validate_baseline_rejects_non_string_dict_keys() -> None:
    bad_root = _make_empty_baseline_dict()
    bad_root[1] = "unexpected"  # type: ignore[index]
    with pytest.raises(BaselineError, match="keys must be strings"):
        validate_baseline_data(bad_root)

    bad_scanner = _make_empty_baseline_dict()
    bad_scanner["scanner"] = {1: "kss", "version": "0.1.0"}  # type: ignore[dict-item]
    with pytest.raises(BaselineError, match="keys must be strings"):
        validate_baseline_data(bad_scanner)

    bad_entry = _make_empty_baseline_dict()
    bad_entry["entries"] = [{1: "bad"}]
    with pytest.raises(BaselineError, match="keys must be strings"):
        validate_baseline_data(bad_entry)


def test_identical_output_paths_rejected_with_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    same_file = tmp_path / "shared.json"
    # scan --out and --baseline-out identical (same literal path & ./ alias)
    assert (
        main(
            [
                "scan",
                "--path",
                str(DEMO_REPO),
                "--out",
                str(same_file),
                "--baseline-out",
                str(same_file),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert not same_file.exists()

    alias_file = tmp_path / "." / "shared.json"
    assert (
        main(
            [
                "scan",
                "--path",
                str(DEMO_REPO),
                "--out",
                str(same_file),
                "--baseline-out",
                str(alias_file),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert not same_file.exists()

    # verify --baseline --baseline-prune --out <same baseline>
    stale_in = GOLDEN_DIR / "baseline_stale_input.baseline.json"
    bl_copy = tmp_path / "baseline.json"
    orig_bytes = stale_in.read_bytes()
    bl_copy.write_bytes(orig_bytes)
    assert (
        main(
            [
                "verify",
                "--path",
                str(DEMO_REPO),
                "--baseline",
                str(bl_copy),
                "--baseline-prune",
                "--out",
                str(bl_copy),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert bl_copy.read_bytes() == orig_bytes

    # verify --baseline-prune-out colliding with --out
    prune_out = tmp_path / "pruned.json"
    assert (
        main(
            [
                "verify",
                "--path",
                str(DEMO_REPO),
                "--baseline",
                str(bl_copy),
                "--baseline-prune",
                "--baseline-prune-out",
                str(prune_out),
                "--out",
                str(prune_out),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert not prune_out.exists()
    capsys.readouterr()


def test_atomic_write_preserves_posix_mode_bits(tmp_path: Path) -> None:
    if not hasattr(os, "fchmod"):
        pytest.skip("os.fchmod not available on this platform")
    target = tmp_path / "mode_test.json"
    target.write_text('{"baseline_version":"0"}\n', encoding="utf-8")
    os.chmod(target, 0o640)
    safe_write_file_atomic(target, '{"baseline_version":"0"}\n')
    import stat as stat_mod

    assert stat_mod.S_IMODE(os.lstat(target).st_mode) == 0o640
