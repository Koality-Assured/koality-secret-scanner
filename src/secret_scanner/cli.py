"""CLI entrypoint for `koality-secret-scanner`.

Exit codes:
  0 — clean / no findings
  1 — findings present
  2 — usage or configuration error
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from secret_scanner import __version__
from secret_scanner.detector import RulePackDetector
from secret_scanner.engine import ScanError, scan_directory, scan_stdin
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


def _write_output(path_arg: str | None, content: str) -> None:
    """Write deterministic LF UTF-8 output to file path or raw stdout bytes."""
    if path_arg is None or path_arg == "-":
        buffer = getattr(sys.stdout, "buffer", None)
        if buffer is not None:
            buffer.write(content.encode("utf-8"))
            buffer.flush()
            return
        sys.stdout.write(content)
        return
    out_path = Path(path_arg)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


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
    source_group = scan_parser.add_mutually_exclusive_group(required=True)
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
    scan_parser.add_argument(
        "--rules",
        dest="rules_path",
        default=None,
        help="Path to rule pack directory or TOML file (defaults to bundled pack-v1).",
    )
    scan_parser.add_argument(
        "--out",
        dest="output_file",
        default=None,
        help="Output file path for envelope v0 JSON (defaults to stdout; '-' for stdout).",
    )
    scan_parser.add_argument(
        "--ingested-at",
        dest="ingested_at",
        default=None,
        help=(
            "Explicit RFC 3339 UTC timestamp for timestamps.ingested_at. "
            "Defaults to the deterministic epoch sentinel 1970-01-01T00:00:00Z."
        ),
    )
    scan_parser.add_argument(
        "--decode-base64",
        dest="decode_base64",
        action="store_true",
        default=False,
        help=(
            "Inspect single-pass decoded base64/base64url candidate tokens "
            "(bounded size, no recursion)."
        ),
    )
    scan_parser.add_argument(
        "--decode-url",
        dest="decode_url",
        action="store_true",
        default=False,
        help=(
            "Inspect single-pass URL percent-decoded lines "
            "(bounded size, no recursion)."
        ),
    )
    scan_parser.add_argument(
        "--offline",
        action="store_true",
        default=True,
        help="Run strictly offline with zero network access (enabled by default).",
    )
    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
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
    except (ScanError, OSError, UnicodeDecodeError, UnicodeEncodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    schema_errors = validate_envelope(envelope)
    if schema_errors:
        for err in schema_errors:
            print(f"internal schema error: {err}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    try:
        serialized = serialize_envelope(envelope)
    except ValueError as exc:
        print(f"internal serialization error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    try:
        _write_output(args.output_file, serialized)
    except (OSError, UnicodeEncodeError) as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    return EXIT_FINDINGS if envelope["findings"] else EXIT_CLEAN


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI dispatcher."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_USAGE_ERROR

    if args.command == "scan":
        return _cmd_scan(args)

    print(f"error: unsupported command: {args.command}", file=sys.stderr)
    return EXIT_USAGE_ERROR


if __name__ == "__main__":
    sys.exit(main())
