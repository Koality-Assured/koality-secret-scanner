"""Lint a TOML rule pack and verify every rule has positive & negative fixtures.

Usage:
    python scripts/lint_rules.py rules/pack-v1
    python scripts/lint_rules.py rules/pack-v1 --fixtures-dir tests/fixtures/rules

Exit codes:
    0 — all rules valid and all fixture checks passed
    1 — one or more lint violations found
    2 — usage or argument error
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from secret_scanner.detector import RulePackDetector  # noqa: E402
from secret_scanner.models import Rule, RulePack, ScanTarget  # noqa: E402
from secret_scanner.rules_loader import RulePackError, load_rule_pack  # noqa: E402

DEFAULT_FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "rules"
MAX_REDOS_PROBE_SECONDS = 0.25
REDOS_SUBPROCESS_TIMEOUT_SECONDS = 2.0

_REDOS_PROBE_WORKER = (
    "import json, re, sys, time\n"
    "payload = json.loads(sys.stdin.read())\n"
    "pat = re.compile(payload['pattern'])\n"
    "worst = 0.0\n"
    "for probe in payload['probes']:\n"
    "    t0 = time.perf_counter()\n"
    "    list(pat.finditer(probe))\n"
    "    dt = time.perf_counter() - t0\n"
    "    if dt > worst:\n"
    "        worst = dt\n"
    "print(f'{worst:.6f}')\n"
)


def _parse_quantifier_end(pattern: str, index: int) -> tuple[int, bool] | None:
    """If pattern[index] starts a quantifier, return (end_index, is_unbounded_or_var).

    Handles `+`, `*`, `?`, `{m}`, `{m,}`, `{m,n}` (and lazy/possessive suffixes).
    Returns None if pattern[index] is not a quantifier.
    """
    n = len(pattern)
    if index >= n:
        return None
    ch = pattern[index]
    end = index
    variable = False
    if ch in ("+", "*"):
        end = index + 1
        variable = True
    elif ch == "?":
        end = index + 1
        variable = False
    elif ch == "{":
        close = pattern.find("}", index + 1)
        if close == -1:
            return None
        body = pattern[index + 1 : close]
        if not body or not all(c.isdigit() or c == "," for c in body):
            return None
        parts = body.split(",")
        if len(parts) == 1 and parts[0].isdigit():
            variable = False
        elif len(parts) == 2 and (parts[0].isdigit() or parts[0] == ""):
            if parts[1] == "":
                variable = True
            elif parts[1].isdigit():
                lo = int(parts[0]) if parts[0] else 0
                hi = int(parts[1])
                variable = hi > lo
            else:
                return None
        else:
            return None
        end = close + 1
    else:
        return None

    # Ignore non-greedy / possessive modifier (`?` or `+`) if present.
    if end < n and pattern[end] in ("?", "+"):
        end += 1
    return end, variable


def has_nested_quantifier(pattern: str) -> bool:
    """Return True if a regex pattern contains a variable quantifier inside a repeated group."""
    stack: list[bool] = [False]
    in_char_class = False
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            continue
        if ch == "(":
            # Skip inline group prefix flags like `(?:`, `(?!`, `(?=`, `(?P<name>`, `(?i)` etc.
            if i + 1 < n and pattern[i + 1] == "?":
                if i + 2 < n and pattern[i + 2] == "P":
                    if i + 3 < n and pattern[i + 3] == "<":
                        close_gt = pattern.find(">", i + 4)
                        if close_gt != -1:
                            stack.append(False)
                            i = close_gt + 1
                            continue
                    if i + 3 < n and pattern[i + 3] == "=":
                        close_paren = pattern.find(")", i + 4)
                        if close_paren != -1:
                            i = close_paren + 1
                            continue
                if i + 2 < n and pattern[i + 2] == "#":
                    close_paren = pattern.find(")", i + 3)
                    if close_paren != -1:
                        i = close_paren + 1
                        continue
                if i + 2 < n and pattern[i + 2] in (":", "=", "!", ">"):
                    stack.append(False)
                    i += 3
                    continue
                if i + 3 < n and pattern[i + 2 : i + 4] in ("<=", "<!"):
                    stack.append(False)
                    i += 4
                    continue
                # Inline flag group such as `(?i)` or `(?i:...)`.
                j = i + 2
                while j < n and pattern[j] not in (")", ":"):
                    j += 1
                if j < n and pattern[j] == ")":
                    i = j + 1
                    continue
                if j < n and pattern[j] == ":":
                    stack.append(False)
                    i = j + 1
                    continue
            stack.append(False)
            i += 1
            continue
        if ch == ")":
            if len(stack) > 1:
                inner_has_var = stack.pop()
                q = _parse_quantifier_end(pattern, i + 1)
                if q is not None:
                    q_end, outer_var = q
                    if inner_has_var and outer_var:
                        return True
                    if outer_var:
                        stack[-1] = True
                    elif inner_has_var:
                        stack[-1] = True
                    i = q_end
                    continue
                if inner_has_var:
                    stack[-1] = True
            i += 1
            continue

        q = _parse_quantifier_end(pattern, i)
        if q is not None:
            q_end, is_var = q
            if is_var:
                stack[-1] = True
            i = q_end
            continue

        i += 1

    return False


def _probe_redos_timing(
    rule: Rule,
    *,
    timeout_seconds: float = REDOS_SUBPROCESS_TIMEOUT_SECONDS,
) -> tuple[float, bool]:
    """Run pathological-input probes in an isolated subprocess with a hard kill timeout.

    Returns `(elapsed_seconds, timed_out)`.
    """
    prefix = rule.keywords[0] if rule.keywords else "a"
    probes = [
        ("a" * 35) + "!",
        prefix + ("a" * 64) + "!",
        prefix + ("0" * 64) + "!",
        prefix + ("A" * 32) + ("-" * 32) + "!",
        prefix + ("a:a" * 24) + "!",
        prefix + (" " * 64) + "!",
    ]
    payload = json.dumps({"pattern": rule.pattern.pattern, "probes": probes})
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _REDOS_PROBE_WORKER],
            input=payload,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return timeout_seconds, True

    if proc.returncode != 0:
        stderr_msg = proc.stderr.strip() or f"exit code {proc.returncode}"
        raise RuntimeError(f"ReDoS probe worker failed for {rule.id}: {stderr_msg}")
    return float(proc.stdout.strip()), False


def _iter_fixture_files(directory: Path) -> list[Path]:
    return sorted(p for p in directory.iterdir() if p.is_file())


def _read_fixture_text(path: Path) -> str:
    """Read a fixture file, assembling `*.parts.json` token segments at runtime.

    Standard scanner test convention: obviously fake provider fixtures that would
    otherwise trigger GitHub Push Protection are split into documented string
    segments in JSON and joined in memory solely for rule evaluation.
    """
    raw = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    if not path.name.endswith(".parts.json"):
        return raw
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("lines"), list):
        raise ValueError(f"Invalid parts fixture schema in {path.name}")
    assembled: list[str] = []
    for line in data["lines"]:
        if not isinstance(line, list) or not all(isinstance(p, str) for p in line):
            raise ValueError(f"Invalid line entry in parts fixture {path.name}")
        assembled.append("".join(line))
    return "\n".join(assembled) + ("\n" if assembled else "")


def lint_pack(pack_path: Path, fixtures_dir: Path) -> list[str]:
    """Lint a rule pack and return a sorted list of error messages (empty if clean)."""
    try:
        pack = load_rule_pack(pack_path)
    except RulePackError as exc:
        return [f"rule pack error: {exc}"]

    if not pack.rules:
        return ["rule pack contains zero rules; expected at least one rule"]

    errors: list[str] = []

    for rule in pack.rules:
        if not rule.description.strip():
            errors.append(f"{rule.id}: missing non-empty description")

        if not rule.keywords:
            errors.append(f"{rule.id}: missing keywords prefilter")

        if has_nested_quantifier(rule.pattern.pattern):
            errors.append(
                f"{rule.id}: regex contains nested variable quantifiers (ReDoS risk)"
            )

        try:
            worst, timed_out = _probe_redos_timing(rule)
        except (RuntimeError, ValueError) as exc:
            errors.append(f"{rule.id}: regex timing probe failed ({exc})")
        else:
            if timed_out:
                errors.append(
                    f"{rule.id}: regex timing probe timed out after "
                    f"{REDOS_SUBPROCESS_TIMEOUT_SECONDS:.2f}s (ReDoS risk)"
                )
            elif worst > MAX_REDOS_PROBE_SECONDS:
                errors.append(
                    f"{rule.id}: regex probe exceeded {MAX_REDOS_PROBE_SECONDS:.2f}s "
                    f"({worst:.3f}s)"
                )

        single_pack = RulePack(
            name=pack.name,
            version=pack.version,
            schema_version=pack.schema_version,
            description=pack.description,
            default_entropy_threshold=pack.default_entropy_threshold,
            rules=(rule,),
        )
        detector = RulePackDetector(single_pack)

        rule_dir = fixtures_dir / rule.id
        pos_dir = rule_dir / "positive"
        neg_dir = rule_dir / "negative"

        if not pos_dir.is_dir():
            errors.append(f"{rule.id}: missing positive fixture directory ({pos_dir})")
            pos_files: list[Path] = []
        else:
            pos_files = _iter_fixture_files(pos_dir)
            if not pos_files:
                errors.append(
                    f"{rule.id}: positive fixture directory is empty ({pos_dir})"
                )

        if not neg_dir.is_dir():
            errors.append(f"{rule.id}: missing negative fixture directory ({neg_dir})")
            neg_files: list[Path] = []
        else:
            neg_files = _iter_fixture_files(neg_dir)
            if not neg_files:
                errors.append(
                    f"{rule.id}: negative fixture directory is empty ({neg_dir})"
                )

        for fx in pos_files:
            try:
                content = _read_fixture_text(fx)
            except (ValueError, json.JSONDecodeError) as exc:
                errors.append(f"{rule.id}: invalid positive fixture ({fx.name}): {exc}")
                continue
            matches = detector.scan_target(
                ScanTarget(path=f"{rule.id}/positive/{fx.name}", content=content)
            )
            if not matches:
                errors.append(
                    f"{rule.id}: positive fixture produced 0 matches ({fx.name})"
                )
            for match in matches:
                if match.evidence and match.evidence in rule.description:
                    errors.append(
                        f"{rule.id}: description leaks matched fixture value from {fx.name}"
                    )

        for fx in neg_files:
            try:
                content = _read_fixture_text(fx)
            except (ValueError, json.JSONDecodeError) as exc:
                errors.append(f"{rule.id}: invalid negative fixture ({fx.name}): {exc}")
                continue
            matches = detector.scan_target(
                ScanTarget(path=f"{rule.id}/negative/{fx.name}", content=content)
            )
            if matches:
                errors.append(
                    f"{rule.id}: negative fixture produced {len(matches)} unexpected match(es) ({fx.name})"
                )

    return sorted(errors)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lint_rules",
        description="Validate rule pack definitions, regex safety, and positive/negative fixtures.",
    )
    parser.add_argument(
        "pack_path",
        help="Path to rule pack directory or pack.toml file.",
    )
    parser.add_argument(
        "--fixtures-dir",
        default=str(DEFAULT_FIXTURES_DIR),
        help="Root directory containing <rule_id>/{positive,negative}/ fixtures.",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2

    pack_path = Path(args.pack_path)
    fixtures_dir = Path(args.fixtures_dir)
    if not pack_path.exists():
        print(f"error: rule pack path does not exist: {pack_path}", file=sys.stderr)
        return 2

    errors = lint_pack(pack_path, fixtures_dir)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        print(f"Rule lint failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    pack = load_rule_pack(pack_path)
    print(
        f"OK: {pack.name}@{pack.version} — {len(pack.rules)} rule(s) passed "
        f"schema, safety, and positive/negative fixture checks."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
