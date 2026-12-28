"""Tests for deterministic directory scanning and RulePackDetector."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from secret_scanner.detector import RulePackDetector
from secret_scanner.engine import (
    _is_within_root,
    iter_directory_targets,
    scan_directory,
    scan_stdin,
)
from secret_scanner.models import Rule, RulePack, ScanTarget


def test_iter_directory_targets_skips_git_and_binary(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("marker=SKIP_0001\n", encoding="utf-8")
    (tmp_path / "binary.bin").write_bytes(b"\x00\x01\x02marker=SKIP_0002")
    (tmp_path / "z_file.txt").write_text("z\n", encoding="utf-8")
    sub = tmp_path / "a_dir"
    sub.mkdir()
    (sub / "b.txt").write_bytes(b"b\r\nline2\r\n")
    (sub / "a.txt").write_text("a\n", encoding="utf-8")

    targets = iter_directory_targets(tmp_path)
    assert [t.path for t in targets] == ["a_dir/a.txt", "a_dir/b.txt", "z_file.txt"]
    assert targets[1].content == "b\nline2\n"


def test_detector_keyword_prefilter_and_line_columns() -> None:
    rule = Rule(
        id="synth-prefilter",
        version="1.0.0",
        severity="medium",
        confidence="high",
        pattern=re.compile(r"tag:([A-Z]{3}-[0-9]{3})"),
        secret_group=1,
        keywords=("tag:",),
        description="Synthetic tag matched.",
    )
    pack = RulePack(name="synth", version="0.0.1", schema_version="0", rules=(rule,))
    detector = RulePackDetector(pack)

    no_kw = ScanTarget(path="a.txt", content="no relevant prefix here\n")
    assert detector.scan_target(no_kw) == []

    with_match = ScanTarget(path="b.txt", content="first\n  tag:ABC-123 end\n")
    matches = detector.scan_target(with_match)
    assert len(matches) == 1
    m = matches[0]
    assert m.evidence == "ABC-123"
    assert m.start_line == 2
    assert m.start_column == 7
    assert m.end_line == 2
    assert m.message == "Synthetic tag matched."


def test_scan_directory_and_stdin_share_deterministic_contract(tmp_path: Path) -> None:
    rule = Rule(
        id="synth-marker",
        version="1.0.0",
        severity="low",
        confidence="medium",
        pattern=re.compile(r"marker=([A-Z]+_[0-9]+)"),
        secret_group=1,
        keywords=("marker=",),
    )
    pack = RulePack(name="synth", version="0.0.1", schema_version="0", rules=(rule,))
    detector = RulePackDetector(pack)

    (tmp_path / "one.txt").write_bytes(b"marker=SYN_01\r\n")
    env_crlf = scan_directory(tmp_path, detector, pack)

    (tmp_path / "one.txt").write_bytes(b"marker=SYN_01\n")
    env_lf = scan_directory(tmp_path, detector, pack)

    assert env_crlf == env_lf

    env_stdin = scan_stdin("marker=SYN_01\n", detector, pack)
    assert len(env_stdin["findings"]) == 1
    assert env_stdin["findings"][0]["location"]["path"] == "stdin"

    env_nul = scan_stdin("marker=SYN_01\x00\n", detector, pack)
    assert env_nul["findings"] == []


def test_iter_directory_targets_skips_out_of_root_junction(tmp_path: Path) -> None:
    scan_root = tmp_path / "root"
    outside = tmp_path / "outside"
    scan_root.mkdir()
    outside.mkdir()
    (scan_root / "inside.txt").write_text("ok\n", encoding="utf-8")
    (outside / "secret.txt").write_text("marker=OUT_0001\n", encoding="utf-8")

    # Always verify the root containment helper rejects out-of-root paths.
    assert _is_within_root(scan_root / "inside.txt", scan_root.resolve()) is True
    assert _is_within_root(outside / "secret.txt", scan_root.resolve()) is False

    # On Windows, also create a real NTFS directory junction pointing outside root.
    if os.name == "nt":
        junction = scan_root / "escape_junction"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            try:
                targets = iter_directory_targets(scan_root)
                assert [t.path for t in targets] == ["inside.txt"]
            finally:
                # Remove junction link only (never deleting target contents).
                subprocess.run(
                    ["cmd", "/c", "rmdir", str(junction)],
                    capture_output=True,
                    check=False,
                )
