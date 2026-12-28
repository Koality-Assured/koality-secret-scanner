"""Deterministic offline scan engine decoupled from rule definitions."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
from typing import Any

from secret_scanner.envelope import build_envelope, match_to_finding
from secret_scanner.models import Detector, RulePack, ScanTarget

DEFAULT_EXCLUDED_DIRS = frozenset({".git"})
STDIN_SOURCE_NAME = "stdin"


class ScanError(Exception):
    """Raised when a scan input path or stream cannot be scanned."""


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _normalize_rel_path(path: Path, root: Path) -> str:
    rel = path.relative_to(root)
    posix = PurePosixPath(*rel.parts).as_posix()
    if "\x00" in posix:
        raise ScanError(f"Path contains null byte: {posix!r}")
    if posix.startswith("/") or ".." in PurePosixPath(posix).parts:
        raise ScanError(f"Path escapes scan root: {posix!r}")
    return posix


def iter_directory_targets(
    root: Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> list[ScanTarget]:
    """Enumerate UTF-8 text files under root in deterministic POSIX-sorted order.

    Skips `.git` directories, symlinks, and binary files containing null bytes.
    """
    if not root.exists():
        raise ScanError(f"Scan path does not exist: {root}")
    if not root.is_dir():
        raise ScanError(f"Scan path is not a directory: {root}")

    resolved_root = root.resolve()
    collected: list[tuple[str, Path]] = []

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded_dirs)
        current_dir = Path(dirpath)
        for filename in sorted(filenames):
            candidate = current_dir / filename
            if candidate.is_symlink() or not candidate.is_file():
                continue
            rel_posix = _normalize_rel_path(candidate, resolved_root)
            collected.append((rel_posix, candidate))

    collected.sort(key=lambda item: item[0])

    targets: list[ScanTarget] = []
    for rel_posix, file_path in collected:
        try:
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            raise ScanError(f"Failed to read '{rel_posix}': {exc}") from exc
        if b"\x00" in raw_bytes:
            continue
        text = _normalize_newlines(raw_bytes.decode("utf-8", errors="replace"))
        targets.append(ScanTarget(path=rel_posix, content=text, source="file"))

    return targets


def scan_directory(
    root: Path | str,
    detector: Detector,
    pack: RulePack,
    *,
    ingested_at: str | None = None,
) -> dict[str, Any]:
    """Scan a directory tree offline and return a deterministic v0 envelope."""
    targets = iter_directory_targets(Path(root))
    findings = [
        match_to_finding(match, ingested_at=ingested_at)
        for target in targets
        for match in detector.scan_target(target)
    ]
    return build_envelope(
        pack_name=pack.name,
        pack_version=pack.version,
        findings=findings,
    )


def scan_stdin(
    text: str,
    detector: Detector,
    pack: RulePack,
    *,
    source_name: str = STDIN_SOURCE_NAME,
    ingested_at: str | None = None,
) -> dict[str, Any]:
    """Scan text read from stdin offline and return a deterministic v0 envelope."""
    if "\x00" in source_name or not source_name.strip():
        raise ScanError(f"Invalid stdin source name: {source_name!r}")
    normalized = _normalize_newlines(text)
    target = ScanTarget(path=source_name, content=normalized, source="stdin")
    findings = [
        match_to_finding(match, ingested_at=ingested_at)
        for match in detector.scan_target(target)
    ]
    return build_envelope(
        pack_name=pack.name,
        pack_version=pack.version,
        findings=findings,
    )
