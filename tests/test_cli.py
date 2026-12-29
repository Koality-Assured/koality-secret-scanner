"""CLI, exit-code, golden-file, and offline-import tests for Slice 0."""

from __future__ import annotations

import ast
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from secret_scanner.cli import (
    EXIT_CLEAN,
    EXIT_FINDINGS,
    EXIT_USAGE_ERROR,
    main,
)
from secret_scanner.envelope import (
    compute_evidence_hash,
    compute_finding_id,
    strict_json_loads,
    validate_envelope,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CLEAN_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "clean_repo"
EMPTY_PACK = REPO_ROOT / "rules" / "empty-pack"
GOLDEN_EMPTY = REPO_ROOT / "tests" / "golden" / "empty_scan.envelope.json"

FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "http",
        "urllib",
        "urllib3",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "websocket",
        "websockets",
    }
)


def _write_synthetic_pack(pack_dir: Path) -> Path:
    """Create a synthetic marker-only rule pack (no real secrets or provider rules)."""
    pack_dir.mkdir(parents=True, exist_ok=True)
    pack_file = pack_dir / "pack.toml"
    pack_file.write_text(
        'schema_version = "0"\n'
        'pack_name = "synthetic-test-pack"\n'
        'pack_version = "0.0.1"\n'
        'description = "Synthetic non-secret marker rule for Slice 0 tests."\n'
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


def test_scan_directory_empty_pack_matches_golden(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    expected = GOLDEN_EMPTY.read_bytes().decode("utf-8")

    code = main(["scan", "--path", str(CLEAN_FIXTURE), "--rules", str(EMPTY_PACK)])
    captured = capsys.readouterr()

    assert code == EXIT_CLEAN
    assert captured.err == ""
    assert captured.out == expected
    assert "\r\n" not in captured.out
    assert validate_envelope(strict_json_loads(captured.out)) == []

    out_file = tmp_path / "nested" / "envelope.json"
    code_file = main(
        [
            "scan",
            "--path",
            str(CLEAN_FIXTURE),
            "--rules",
            str(EMPTY_PACK),
            "--out",
            str(out_file),
        ]
    )
    assert code_file == EXIT_CLEAN
    assert out_file.read_bytes() == GOLDEN_EMPTY.read_bytes()


def test_scan_directory_default_pack_v1_clean_repo(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["scan", "--path", str(CLEAN_FIXTURE)])
    captured = capsys.readouterr()

    assert code == EXIT_CLEAN
    assert captured.err == ""
    assert "\r\n" not in captured.out
    parsed = strict_json_loads(captured.out)
    assert validate_envelope(parsed) == []
    assert parsed["pack"] == {"name": "pack-v1", "version": "1.1.0"}
    assert parsed["findings"] == []


def test_scan_directory_repeated_runs_byte_identical(tmp_path: Path) -> None:
    pack_dir = _write_synthetic_pack(tmp_path / "pack")
    target_dir = tmp_path / "repo"
    target_dir.mkdir()
    (target_dir / "sample.txt").write_text(
        "line1\nmarker=TEST_0001\n", encoding="utf-8"
    )

    out1 = tmp_path / "run1.json"
    out2 = tmp_path / "run2.json"

    code1 = main(
        [
            "scan",
            "--path",
            str(target_dir),
            "--rules",
            str(pack_dir),
            "--out",
            str(out1),
        ]
    )
    code2 = main(
        [
            "scan",
            "--path",
            str(target_dir),
            "--rules",
            str(pack_dir),
            "--out",
            str(out2),
        ]
    )

    assert code1 == EXIT_FINDINGS
    assert code2 == EXIT_FINDINGS
    b1 = out1.read_bytes()
    b2 = out2.read_bytes()
    assert b1 == b2
    assert b"\r\n" not in b1

    data = strict_json_loads(b1.decode("utf-8"))
    assert validate_envelope(data) == []
    assert len(data["findings"]) == 1
    finding = data["findings"][0]
    assert finding["timestamps"]["ingested_at"] == "1970-01-01T00:00:00Z"
    assert finding["location"] == {
        "end_line": 2,
        "path": "sample.txt",
        "start_column": 8,
        "start_line": 2,
    }
    expected_evidence_hash = compute_evidence_hash(
        snippet="TEST_0001",
        rule_id="synth-marker",
        location=finding["location"],
    )
    assert finding["evidence_hash"] == expected_evidence_hash
    assert finding["finding_id"] == compute_finding_id(
        scanner_name="koality-secret-scanner",
        rule_id="synth-marker",
        rule_version="1.0.0",
        location=finding["location"],
        evidence_hash=expected_evidence_hash,
    )
    # Synthetic matched marker value must not appear in human message.
    assert "TEST_0001" not in finding["message"]


def test_scan_stdin_clean_and_finding_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("nothing interesting here\n"))
    code_clean = main(["scan", "--stdin", "--rules", str(EMPTY_PACK)])
    out_clean = capsys.readouterr()
    assert code_clean == EXIT_CLEAN
    assert out_clean.out == GOLDEN_EMPTY.read_text(encoding="utf-8")

    pack_dir = _write_synthetic_pack(tmp_path / "pack")
    monkeypatch.setattr("sys.stdin", io.StringIO("alpha\nmarker=DEMO_0042\n"))
    code_found = main(
        [
            "scan",
            "--stdin",
            "--rules",
            str(pack_dir),
            "--ingested-at",
            "2026-12-28T10:00:00-02:00",
        ]
    )
    out_found = capsys.readouterr()
    assert code_found == EXIT_FINDINGS
    parsed = json.loads(out_found.out)
    assert validate_envelope(parsed) == []
    assert parsed["findings"][0]["location"]["path"] == "stdin"
    assert parsed["findings"][0]["timestamps"]["ingested_at"] == "2026-12-28T12:00:00Z"


def test_exit_code_2_on_usage_and_config_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Missing --path / --stdin
    assert main(["scan"]) == EXIT_USAGE_ERROR
    # Both --path and --stdin
    assert main(["scan", "--path", str(CLEAN_FIXTURE), "--stdin"]) == EXIT_USAGE_ERROR
    # Missing scan directory
    assert (
        main(["scan", "--path", str(tmp_path / "does-not-exist")]) == EXIT_USAGE_ERROR
    )
    # Invalid --ingested-at
    assert (
        main(["scan", "--path", str(CLEAN_FIXTURE), "--ingested-at", "not-a-timestamp"])
        == EXIT_USAGE_ERROR
    )
    # Invalid rule pack -> exit 2
    bad_pack = tmp_path / "bad_pack"
    bad_pack.mkdir()
    (bad_pack / "pack.toml").write_text("not valid toml = [", encoding="utf-8")
    assert (
        main(["scan", "--path", str(CLEAN_FIXTURE), "--rules", str(bad_pack)])
        == EXIT_USAGE_ERROR
    )
    # Missing rule pack directory -> exit 2
    assert (
        main(
            [
                "scan",
                "--path",
                str(CLEAN_FIXTURE),
                "--rules",
                str(tmp_path / "missing_pack"),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    captured = capsys.readouterr()
    assert "error" in captured.err.lower()


def test_no_network_imports_in_package() -> None:
    pkg_dir = REPO_ROOT / "src" / "secret_scanner"
    py_files = sorted(pkg_dir.rglob("*.py"))
    assert py_files

    offenders: list[str] = []
    for path in py_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_NETWORK_MODULES:
                        offenders.append(f"{path.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_NETWORK_MODULES:
                    offenders.append(f"{path.name}: from {node.module} import ...")

    assert offenders == []


def test_subprocess_stdout_is_raw_utf8_lf_with_non_ascii_description(
    tmp_path: Path,
) -> None:
    pack_dir = tmp_path / "unicode_pack"
    pack_dir.mkdir()
    description = "Synthetic marker \u2014 caf\u00e9 \u65e5\u672c\u8a9e."
    (pack_dir / "pack.toml").write_text(
        'schema_version = "0"\n'
        'pack_name = "unicode-test-pack"\n'
        'pack_version = "0.0.1"\n'
        "\n"
        "[[rules]]\n"
        'id = "synth-unicode"\n'
        'version = "1.0.0"\n'
        f'description = "{description}"\n'
        'severity = "low"\n'
        'confidence = "high"\n'
        'regex = "marker=([A-Z]{4}_[0-9]{4})"\n'
        "secret_group = 1\n",
        encoding="utf-8",
    )

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "secret_scanner.cli",
            "scan",
            "--stdin",
            "--rules",
            str(pack_dir),
        ],
        input=b"marker=TEST_0007\n",
        capture_output=True,
        env=env,
        check=False,
    )

    assert proc.returncode == EXIT_FINDINGS, proc.stderr.decode(
        "utf-8", errors="replace"
    )
    assert b"\r\n" not in proc.stdout
    assert proc.stdout.endswith(b"\n")
    parsed = strict_json_loads(proc.stdout.decode("utf-8"))
    assert validate_envelope(parsed) == []
    assert parsed["findings"][0]["message"] == description


def test_subprocess_stdin_invalid_utf8_and_nul_bytes(tmp_path: Path) -> None:
    pack_dir = _write_synthetic_pack(tmp_path / "pack")

    proc_invalid = subprocess.run(
        [
            sys.executable,
            "-m",
            "secret_scanner.cli",
            "scan",
            "--stdin",
            "--rules",
            str(pack_dir),
        ],
        input=b"prefix=\xff\xfemarker=TEST_0009\n",
        capture_output=True,
        check=False,
    )
    assert proc_invalid.returncode == EXIT_FINDINGS, proc_invalid.stderr.decode(
        "utf-8", errors="replace"
    )
    assert b"\r\n" not in proc_invalid.stdout
    parsed_invalid = strict_json_loads(proc_invalid.stdout.decode("utf-8"))
    assert validate_envelope(parsed_invalid) == []
    assert len(parsed_invalid["findings"]) == 1

    proc_nul = subprocess.run(
        [
            sys.executable,
            "-m",
            "secret_scanner.cli",
            "scan",
            "--stdin",
            "--rules",
            str(pack_dir),
        ],
        input=b"marker=TEST_0009\x00\n",
        capture_output=True,
        check=False,
    )
    assert proc_nul.returncode == EXIT_CLEAN, proc_nul.stderr.decode(
        "utf-8", errors="replace"
    )
    parsed_nul = strict_json_loads(proc_nul.stdout.decode("utf-8"))
    assert parsed_nul["findings"] == []
