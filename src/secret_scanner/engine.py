"""Deterministic offline scan engine decoupled from rule definitions."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from secret_scanner.envelope import (
    build_envelope,
    has_forbidden_text_char,
    match_to_finding,
)
from secret_scanner.models import Detector, RulePack, ScanTarget

DEFAULT_EXCLUDED_DIRS = frozenset({".git"})
STDIN_SOURCE_NAME = "stdin"
_DRIVE_RELATIVE_RE = re.compile(r"\A[A-Za-z]:(?![\\/])", re.ASCII)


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


def _is_link_or_junction_stat(path: Path, st: os.stat_result) -> bool:
    """Return True if lstat result or Path indicates a symlink, junction, or reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    file_attrs = getattr(st, "st_file_attributes", 0)
    if reparse_attr and (file_attrs & reparse_attr):
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except OSError:
            return True
    return False


def _is_link_or_junction(path: Path) -> bool:
    """Return True for symlinks, Windows directory junctions, or reparse points."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return _is_link_or_junction_stat(path, st)


def _is_within_root(path: Path, resolved_root: Path) -> bool:
    """Return True only if path resolves strictly inside resolved_root."""
    try:
        return path.resolve(strict=False).is_relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        return False


def validate_fs_path_arg(raw_path: str | Path, *, label: str = "path") -> Path:
    """Validate a filesystem path argument before stripping whitespace.

    Rejects control/format/line-sep/surrogate characters (checked before
    stripping), empty/whitespace-only values, and Windows drive-relative paths
    such as `D:foo`.
    """
    text = os.fspath(raw_path)
    if not isinstance(text, str):
        raise ScanError(f"Invalid {label}: expected string path")
    if has_forbidden_text_char(text):
        raise ScanError(f"Invalid {label}: contains forbidden character")
    if not text or not text.strip():
        raise ScanError(f"Invalid {label}: must not be empty")
    if os.name == "nt" and _DRIVE_RELATIVE_RE.match(text):
        raise ScanError(f"Invalid {label}: Windows drive-relative path not allowed")
    return Path(text)


def _anchor_path_parts(path: Path) -> tuple[str, ...]:
    """Anchor relative or Windows root-relative paths to cwd without collapsing `..`."""
    if os.name == "nt" and path.root and not path.drive:
        cwd_anchor = Path(os.getcwd()).drive + path.root
        return (cwd_anchor,) + path.parts[1:]
    if not path.is_absolute():
        return Path(os.getcwd()).parts + path.parts
    return path.parts


def _walk_path_prefixes_no_links(
    raw_parts: tuple[str, ...],
    *,
    label: str,
    include_leaf: bool,
) -> None:
    """Walk path component prefixes and raise ScanError on any link or reparse point."""
    if not raw_parts:
        return
    limit = len(raw_parts) if include_leaf else len(raw_parts) - 1
    current = Path(raw_parts[0])
    for part in raw_parts[1:limit]:
        if part in ("", "."):
            continue
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise ScanError(f"Failed to inspect {label} '{current}': {exc}") from exc

        if _is_link_or_junction_stat(current, st):
            raise ScanError(
                f"Refusing to traverse symlink or reparse point for {label}: {current}"
            )


def check_no_link_or_junction_components(
    path: Path,
    *,
    label: str = "path",
    include_leaf: bool = True,
) -> None:
    """Walk non-collapsed and lexically normalized prefixes to reject links/junctions.

    The non-collapsed pass catches paths like `junc_dir/../outside.json` at
    `junc_dir` before `..` traverses back out. The `os.path.normpath` pass
    catches Win32-style lexical collapsing such as `no_such_dir/../junc_dir/file`
    or `a/b/../../junc_dir/file` where an earlier missing directory would
    otherwise terminate the non-collapsed walk early.
    """
    raw_parts = _anchor_path_parts(path)
    _walk_path_prefixes_no_links(raw_parts, label=label, include_leaf=include_leaf)

    if ".." in raw_parts or "." in raw_parts:
        anchored_path = Path(raw_parts[0]).joinpath(*raw_parts[1:])
        norm_path = Path(os.path.normpath(os.fspath(anchored_path)))
        norm_parts = _anchor_path_parts(norm_path)
        if norm_parts != raw_parts:
            _walk_path_prefixes_no_links(
                norm_parts, label=label, include_leaf=include_leaf
            )


def safe_read_regular_file_bytes(
    path: Path | str,
    *,
    max_bytes: int,
    label: str = "file",
) -> bytes:
    """Safely read a regular file using a single descriptor, fstat, and size cap.

    Walks existing ancestor components without collapsing `..`, rejecting any
    symlink, Windows NTFS junction/reparse point, non-regular file (directory,
    FIFO, device), concurrent symlink/inode swap, or file exceeding `max_bytes`.
    """
    if max_bytes < 0:
        raise ScanError(f"Invalid max_bytes bound: {max_bytes}")
    target = validate_fs_path_arg(path, label=label)
    check_no_link_or_junction_components(target, label=label, include_leaf=True)
    try:
        lstat_info = os.lstat(target)
    except OSError as exc:
        raise ScanError(f"Failed to access {label} '{target}': {exc}") from exc

    if _is_link_or_junction_stat(target, lstat_info):
        raise ScanError(
            f"Refusing to read symlink or reparse point for {label}: {target}"
        )
    if not stat.S_ISREG(lstat_info.st_mode):
        raise ScanError(f"{label} is not a regular file: {target}")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK

    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise ScanError(f"Failed to open {label} '{target}': {exc}") from exc

    try:
        fstat_info = os.fstat(fd)
        reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        f_attrs = getattr(fstat_info, "st_file_attributes", 0)
        if reparse_attr and (f_attrs & reparse_attr):
            raise ScanError(f"Refusing to read reparse point for {label}: {target}")
        if not stat.S_ISREG(fstat_info.st_mode):
            raise ScanError(f"{label} is not a regular file: {target}")
        if lstat_info.st_ino != 0 and (
            fstat_info.st_dev != lstat_info.st_dev
            or fstat_info.st_ino != lstat_info.st_ino
        ):
            raise ScanError(f"{label} changed during open: {target}")
        if fstat_info.st_size > max_bytes:
            raise ScanError(
                f"{label} exceeds maximum size ({max_bytes} bytes): {target}"
            )

        with os.fdopen(fd, "rb", closefd=False) as fh:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = fh.read(min(65536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ScanError(
                        f"{label} exceeds maximum size ({max_bytes} bytes): {target}"
                    )
                chunks.append(chunk)
            return b"".join(chunks)
    except OSError as exc:
        raise ScanError(f"Failed to read {label} '{target}': {exc}") from exc
    finally:
        os.close(fd)


def iter_directory_targets(
    root: Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> list[ScanTarget]:
    """Enumerate UTF-8 text files under root in deterministic POSIX-sorted order.

    Skips `.git` directories, symlinks, Windows NTFS junctions/reparse points,
    any entry resolving outside the scan root, and binary files containing NUL bytes.
    """
    if not root.exists():
        raise ScanError(f"Scan path does not exist: {root}")
    if not root.is_dir():
        raise ScanError(f"Scan path is not a directory: {root}")

    resolved_root = root.resolve()
    collected: list[tuple[str, Path]] = []

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in excluded_dirs:
                continue
            subdir = current_dir / dirname
            if _is_link_or_junction(subdir) or not _is_within_root(
                subdir, resolved_root
            ):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            candidate = current_dir / filename
            if (
                _is_link_or_junction(candidate)
                or not _is_within_root(candidate, resolved_root)
                or not candidate.is_file()
            ):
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
    try:
        findings = [
            match_to_finding(match, ingested_at=ingested_at)
            for target in targets
            for match in detector.scan_target(target)
        ]
    except ValueError as exc:
        raise ScanError(f"Failed to build finding envelope: {exc}") from exc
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
    """Scan text read from stdin offline and return a deterministic v0 envelope.

    Consistent with directory scanning, input containing NUL bytes is treated
    as binary and skipped (producing an empty findings list).
    """
    if "\x00" in source_name or not source_name.strip():
        raise ScanError(f"Invalid stdin source name: {source_name!r}")
    if "\x00" in text:
        return build_envelope(
            pack_name=pack.name,
            pack_version=pack.version,
            findings=[],
        )
    normalized = _normalize_newlines(text)
    target = ScanTarget(path=source_name, content=normalized, source="stdin")
    try:
        findings = [
            match_to_finding(match, ingested_at=ingested_at)
            for match in detector.scan_target(target)
        ]
    except ValueError as exc:
        raise ScanError(f"Failed to build finding envelope: {exc}") from exc
    return build_envelope(
        pack_name=pack.name,
        pack_version=pack.version,
        findings=findings,
    )
