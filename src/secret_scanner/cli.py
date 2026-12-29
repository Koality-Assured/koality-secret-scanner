"""CLI entrypoint for `koality-secret-scanner`.

Exit codes:
  0 — clean / no findings (or all findings matched by baseline)
  1 — findings present (or new findings absent from baseline)
  2 — usage, configuration, baseline, or I/O error
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from secret_scanner import __version__
from secret_scanner.baseline import (
    BaselineError,
    apply_baseline,
    build_baseline_from_envelope,
    format_hygiene_summary,
    load_baseline,
    safe_write_file_atomic,
    serialize_baseline,
)
from secret_scanner.detector import RulePackDetector
from secret_scanner.engine import (
    ScanError,
    scan_directory,
    scan_stdin,
    validate_fs_path_arg,
)
from secret_scanner.envelope import (
    normalize_rfc3339_utc,
    serialize_envelope,
    validate_envelope,
)
from secret_scanner.rules_loader import (
    RulePackError,
    default_pack_v1_path,
    load_rule_pack,
)

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE_ERROR = 2


def _read_stdin_text() -> str:
    """Read raw stdin bytes and decode explicitly as UTF-8 (errors='replace').

    Matches directory scanning parity: avoids OS locale decode errors and
    preserves deterministic handling across platforms.
    """
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        raw = buffer.read()
        if b"\x00" in raw:
            return "\x00"
        return raw.decode("utf-8", errors="replace")
    return sys.stdin.read()


def _write_stdout(content: str) -> None:
    """Write deterministic LF UTF-8 bytes to stdout."""
    normalized = content.replace("\r\n", "\n")
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        buffer.write(normalized.encode("utf-8"))
        buffer.flush()
        return
    sys.stdout.write(normalized)


def _write_output(path_arg: str | None, content: str, *, label: str = "output") -> None:
    """Write deterministic LF UTF-8 output atomically to a file or raw stdout."""
    if path_arg is None or path_arg == "-":
        _write_stdout(content)
        return
    safe_write_file_atomic(path_arg, content, label=label)


def _add_common_scan_args(parser: argparse.ArgumentParser) -> None:
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--path",
        dest="scan_path",
        default=None,
        help="Directory path to scan recursively.",
    )
    source_group.add_argument(
        "--stdin",
        dest="use_stdin",
        action="store_true",
        help="Read scan input from stdin.",
    )
    parser.add_argument(
        "--rules",
        dest="rules_path",
        default=None,
        help="Path to rule pack directory or TOML file (defaults to bundled pack-v1).",
    )
    parser.add_argument(
        "--out",
        dest="output_file",
        default=None,
        help="Output file path for envelope v0 JSON (defaults to stdout; '-' for stdout).",
    )
    parser.add_argument(
        "--ingested-at",
        dest="ingested_at",
        default=None,
        help=(
            "Explicit RFC 3339 UTC timestamp for timestamps.ingested_at. "
            "Defaults to the deterministic epoch sentinel 1970-01-01T00:00:00Z."
        ),
    )
    parser.add_argument(
        "--decode-base64",
        dest="decode_base64",
        action="store_true",
        default=False,
        help=(
            "Inspect single-pass decoded base64/base64url candidate tokens "
            "(bounded size, no recursion)."
        ),
    )
    parser.add_argument(
        "--decode-url",
        dest="decode_url",
        action="store_true",
        default=False,
        help=(
            "Inspect single-pass URL percent-decoded lines "
            "(bounded size, no recursion)."
        ),
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        default=True,
        help="Run strictly offline with zero network access (enabled by default).",
    )


def _add_prune_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--baseline-prune",
        dest="baseline_prune",
        action="store_true",
        default=False,
        help=(
            "Remove stale baseline entries and reduce counts no longer matching "
            "live findings (never adds new findings)."
        ),
    )
    parser.add_argument(
        "--baseline-prune-out",
        dest="baseline_prune_out",
        default=None,
        help=(
            "Output path for pruned baseline JSON ('-' for stdout; requires "
            "--baseline-prune; defaults to atomically updating --baseline)."
        ),
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="koality-secret-scanner",
        description="Deterministic offline secret scanner emitting findings envelope v0 JSON.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a directory tree or stdin offline and emit envelope v0 JSON.",
    )
    _add_common_scan_args(scan_parser)
    scan_parser.add_argument(
        "--baseline",
        dest="baseline_path",
        default=None,
        help="Path to versioned baseline JSON file to filter known findings.",
    )
    scan_parser.add_argument(
        "--baseline-out",
        dest="baseline_out",
        default=None,
        help=(
            "Write a content-addressed baseline JSON file from live scan findings "
            "('-' for stdout; mutually exclusive with --baseline)."
        ),
    )
    _add_prune_args(scan_parser)

    verify_parser = subparsers.add_parser(
        "verify",
        help=(
            "Verify a directory tree or stdin against a committed baseline; "
            "exit 0 when findings are a subset, 1 only on new findings."
        ),
    )
    _add_common_scan_args(verify_parser)
    verify_parser.add_argument(
        "--baseline",
        dest="baseline_path",
        required=True,
        help="Path to versioned baseline JSON file.",
    )
    _add_prune_args(verify_parser)

    return parser


def _paths_refer_to_same_file(path_a: str, path_b: str) -> bool:
    """Return True if two filesystem path arguments refer to the same target file."""
    norm_a = os.path.normcase(os.path.realpath(path_a))
    norm_b = os.path.normcase(os.path.realpath(path_b))
    if norm_a == norm_b:
        return True
    try:
        if os.path.exists(path_a) and os.path.exists(path_b):
            return os.path.samefile(path_a, path_b)
    except OSError:
        pass
    return False


def _execute_scan_or_verify(args: argparse.Namespace, *, is_verify: bool) -> int:
    baseline_path: str | None = args.baseline_path
    baseline_out: str | None = getattr(args, "baseline_out", None)
    baseline_prune: bool = bool(args.baseline_prune)
    baseline_prune_out: str | None = args.baseline_prune_out

    if baseline_out is not None and baseline_path is not None:
        print(
            "error: --baseline-out cannot be combined with --baseline",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR
    if baseline_prune and baseline_path is None:
        print(
            "error: --baseline-prune requires --baseline",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR
    if baseline_prune_out is not None and not baseline_prune:
        print(
            "error: --baseline-prune-out requires --baseline-prune",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR
    if baseline_out == "-" and args.output_file == "-":
        print(
            "error: cannot write both envelope (--out -) and baseline (--baseline-out -) to stdout",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR
    if baseline_prune_out == "-" and args.output_file == "-":
        print(
            "error: cannot write both envelope (--out -) and pruned baseline (--baseline-prune-out -) to stdout",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    planned_baseline_write: str | None = None
    if baseline_prune:
        planned_baseline_write = (
            baseline_prune_out if baseline_prune_out is not None else baseline_path
        )
    elif baseline_out is not None:
        planned_baseline_write = baseline_out

    if (
        args.output_file is not None
        and args.output_file != "-"
        and planned_baseline_write is not None
        and planned_baseline_write != "-"
    ):
        try:
            env_path = validate_fs_path_arg(args.output_file, label="output")
            bl_path = validate_fs_path_arg(
                planned_baseline_write, label="baseline output"
            )
        except ScanError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR
        if _paths_refer_to_same_file(str(env_path), str(bl_path)):
            print(
                "error: --out and baseline output path must not refer to the same file",
                file=sys.stderr,
            )
            return EXIT_USAGE_ERROR

    ingested_at: str | None = None
    if args.ingested_at is not None:
        try:
            ingested_at = normalize_rfc3339_utc(args.ingested_at)
        except ValueError as exc:
            print(f"error: invalid --ingested-at timestamp: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR

    try:
        pack_path = (
            Path(args.rules_path)
            if args.rules_path is not None
            else default_pack_v1_path()
        )
        pack = load_rule_pack(pack_path)
    except RulePackError as exc:
        print(f"error: invalid rule pack: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    loaded_baseline = None
    if baseline_path is not None:
        try:
            loaded_baseline = load_baseline(baseline_path)
        except BaselineError as exc:
            print(f"error: invalid baseline: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR

    detector = RulePackDetector(
        pack,
        decode_base64=args.decode_base64,
        decode_url=args.decode_url,
    )

    try:
        if args.use_stdin:
            content = _read_stdin_text()
            envelope = scan_stdin(content, detector, pack, ingested_at=ingested_at)
        else:
            envelope = scan_directory(
                args.scan_path, detector, pack, ingested_at=ingested_at
            )
    except (
        ScanError,
        OSError,
        UnicodeDecodeError,
        UnicodeEncodeError,
        ValueError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    schema_errors = validate_envelope(envelope)
    if schema_errors:
        for err in schema_errors:
            print(f"internal schema error: {err}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    baseline_stdout_mode = False
    baseline_output_text: str | None = None
    baseline_target_path: str | None = None
    output_envelope = envelope
    hygiene_line: str | None = None

    if loaded_baseline is not None:
        try:
            result = apply_baseline(envelope, loaded_baseline)
        except BaselineError as exc:
            print(f"error: baseline comparison failed: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR

        output_envelope = result.filtered_envelope
        filtered_errors = validate_envelope(output_envelope)
        if filtered_errors:
            for err in filtered_errors:
                print(f"internal schema error: {err}", file=sys.stderr)
            return EXIT_USAGE_ERROR

        if is_verify:
            hygiene_line = format_hygiene_summary(result)

        if baseline_prune:
            baseline_output_text = serialize_baseline(result.pruned_baseline)
            baseline_target_path = (
                baseline_prune_out if baseline_prune_out is not None else baseline_path
            )
            if baseline_target_path == "-":
                baseline_stdout_mode = True
    elif baseline_out is not None:
        try:
            generated = build_baseline_from_envelope(envelope)
            baseline_output_text = serialize_baseline(generated)
        except (BaselineError, ValueError) as exc:
            print(f"error: failed to build baseline: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR
        baseline_target_path = baseline_out
        if baseline_target_path == "-":
            baseline_stdout_mode = True

    try:
        serialized_envelope = serialize_envelope(output_envelope)
    except ValueError as exc:
        print(f"internal serialization error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    try:
        if baseline_output_text is not None:
            _write_output(
                baseline_target_path,
                baseline_output_text,
                label="baseline output",
            )
        if not baseline_stdout_mode or args.output_file is not None:
            _write_output(args.output_file, serialized_envelope, label="output")
    except (BaselineError, OSError, UnicodeEncodeError) as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    if hygiene_line is not None:
        print(hygiene_line, file=sys.stderr)

    return EXIT_FINDINGS if output_envelope["findings"] else EXIT_CLEAN


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI dispatcher."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_USAGE_ERROR

    if args.command == "scan":
        return _execute_scan_or_verify(args, is_verify=False)
    if args.command == "verify":
        return _execute_scan_or_verify(args, is_verify=True)

    print(f"error: unsupported command: {args.command}", file=sys.stderr)
    return EXIT_USAGE_ERROR


if __name__ == "__main__":
    sys.exit(main())
