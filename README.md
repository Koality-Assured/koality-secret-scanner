<div align="center">

![Koality Secret Scanner Banner](assets/koality-secret-scanner-banner.svg)

# Koality Secret Scanner

<p align="center">
  <img src="assets/koality-secret-scanner-logo.svg" alt="Koality Secret Scanner Logo" width="128" height="128" />
</p>

**Deterministic offline secret scanner with CI baseline semantics.**

[![CI](https://github.com/Koality-Assured/koality-secret-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-secret-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Scanner](https://img.shields.io/badge/domain-scanner-blueviolet.svg)](https://github.com/Koality-Assured/koality-secret-scanner)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slice 3 (Baseline File & Verify Mode)

This repository implements **Slices 0, 1, 2, and 3** of `koality-secret-scanner`:

- **Engine/rules separation**: core scan engine under `src/secret_scanner/` decoupled from versioned rule packs under `rules/`.
- **Detector interface**: typed `Rule`, `RulePack`, `ScanTarget`, `RawMatch`, and `Detector` protocol in [`src/secret_scanner/models.py`](src/secret_scanner/models.py).
- **TOML rule-pack loader**: stdlib `tomllib` loader with strict schema validation (`\A...\Z` anchors, finite non-negative entropy thresholds, lowercased stopwords) in [`src/secret_scanner/rules_loader.py`](src/secret_scanner/rules_loader.py).
- **Bundled `pack-v1` (default)**: versioned independently of the engine at [`rules/pack-v1/pack.toml`](rules/pack-v1/pack.toml) (`pack_version = "1.1.0"`, 11 rules; see [`rules/pack-v1/CHANGELOG.md`](rules/pack-v1/CHANGELOG.md) for measured FP/recall metrics). The empty v0 pack remains available at [`rules/empty-pack/pack.toml`](rules/empty-pack/pack.toml) via `--rules rules/empty-pack`.
- **Entropy & FP controls** ([`src/secret_scanner/filters.py`](src/secret_scanner/filters.py)):
  - **Keyword prefilters**: case-insensitive substring gate executed before regex matching.
  - **Shannon entropy scoring**: per-rule `entropy_threshold` (bits per Unicode code point, `[0.0, 8.0]`) evaluated on the rule's `secret_group` capture, with optional pack-level `default_entropy_threshold` (`0.0` explicitly disables gating on a rule; `-0.0` normalized to `0.0`; documented generic default `DEFAULT_ENTROPY_THRESHOLD = 3.5`).
  - **Stopwords filtering**: per-rule case-insensitive suppression targeting `stopword_group` (when set, e.g. password-only for `database-url`) or `secret_group`, using ASCII alphanumeric token boundaries for word/phrase stopwords and substring matching for repeated-char fills (`00000000`, `xxxxxxxx`, etc.).
  - **Inline allow annotations**: ASCII, comment-scoped `koality-secret:allow` and `tool:allow` tokens required as the first token inside real comments outside string literals (case-insensitive, word-bounded; block comments require closing `*/` / `-->`).
  - **Opt-in single-pass decoding**: `--decode-base64` (base64/base64url) and `--decode-url` (pure-stdlib RFC 3986 percent decoding, zero `urllib` import), bounded in input/output/total bytes and candidate count, with no recursive decoding and no self-allowlisting from decoded payloads.
- **Rule lint gate**: [`scripts/lint_rules.py`](scripts/lint_rules.py) validates schema, non-empty descriptions, keyword prefilters, nested-quantifier heuristic + bounded timing probe, and mandatory positive/negative synthetic fixtures under `tests/fixtures/rules/<rule_id>/{positive,negative}/` (using documented `*.parts.json` segment assembly for provider shapes that would otherwise trip GitHub Push Protection).
- **Envelope v0 emission & validation**: validates every output against the vendored canonical schema at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (`Koality-Assured/koality-findings-normalizer@fb3e585`; see [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)).
- **Strict RFC 8259 JSON**: `allow_nan=False`, sorted keys, 2-space indent, raw UTF-8 LF stdout/file output, trailing newline, deterministic SHA-256 `finding_id` / `evidence_hash`, and deterministic `ingested_at` (epoch sentinel `1970-01-01T00:00:00Z` when omitted). Strict parser rejects `NaN`/`Infinity`/`-Infinity`, float overflow, duplicate keys, lone UTF-16 surrogates, unescaped control characters, and excessive nesting depth.
- **Content-addressed baselines & `verify` mode** ([`src/secret_scanner/baseline.py`](src/secret_scanner/baseline.py)): versioned (`baseline_version = "0"`), committable JSON baseline storing **only** non-secret metadata and line-agnostic SHA-256 fingerprints (`ext_secret_baseline_key` over `(rule_id, normalized path, evidence_hash)`), multiset `count` tracking for duplicate identical secrets, `scan --baseline` filtering, `scan --baseline-out` generation, `verify` CI gating with stderr hygiene summary, and atomic `--baseline-prune`.
- **Offline by default**: zero network imports or calls anywhere in the package; no LLM calls.
- **`koality-secret-scanner` CLI**: supports directory (`--path`, skipping `.git`, symlinks/Windows junctions, out-of-root paths, and NUL-byte binary files) and stdin (`--stdin`, explicit UTF-8 `errors="replace"` decoding and NUL-byte binary skipping) scan modes with documented exit codes (`0`, `1`, `2`).

Deterministic redaction, SARIF emission, and GHCR/Action packaging are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-secret-scanner.git
cd koality-secret-scanner
python -m pip install -e ".[dev]"
```

## One-Command Demo

Run against the synthetic demo repository (contains only fake, non-live placeholders — official AWS docs example ID, `.invalid` database URL, and unsigned `alg: none` JWT):

```bash
koality-secret-scanner scan --path tests/fixtures/demo_repo
# emits envelope v0 JSON with 3 findings (aws-access-key-id, database-url, jwt-token) and exits 1
```

## Rule Inventory (`pack-v1` v1.1.0)

Full changelog and FP/recall measurements: [`rules/pack-v1/CHANGELOG.md`](rules/pack-v1/CHANGELOG.md).

| Rule ID | Provider / Pattern | Severity | Confidence | Entropy Gate |
| --- | --- | --- | --- | --- |
| `openai-api-key` | OpenAI API keys (`sk-...`, `sk-proj-...`, `sk-svcacct-...`, `sk-admin-...`; excludes `sk-ant-...`) | `high` | `high` | `0.0` (prefix-gated) |
| `anthropic-api-key` | Anthropic API keys (`sk-ant-...`, `sk-ant-api03-...`, `sk-ant-admin01-...`) | `high` | `high` | `0.0` (prefix-gated) |
| `google-api-key` | Google / Gemini API keys (`AIza...`, 39 chars) | `high` | `high` | `0.0` (prefix-gated) |
| `aws-access-key-id` | AWS IAM access key IDs (`AKIA...`, `ASIA...`) | `high` | `high` | `0.0` (prefix-gated) |
| `github-token` | GitHub classic (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) and fine-grained (`github_pat_`) tokens | `critical` | `high` | `0.0` (prefix-gated) |
| `slack-token` | Slack API tokens (`xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-`) | `high` | `high` | `0.0` (prefix-gated) |
| `stripe-api-key` | Stripe live / restricted-live secret keys (`sk_live_...`, `rk_live_...`) | `critical` | `high` | `0.0` (prefix-gated) |
| `jwt-token` | Three-part base64url JWTs (`eyJ...`) | `medium` | `medium` | `3.5` bits/char |
| `private-key-header` | PEM private key headers (`PRIVATE KEY`, `RSA`, `EC`, `DSA`, `OPENSSH`, `PGP`, `ENCRYPTED`) | `critical` | `high` | `0.0` (header-gated) |
| `database-url` | Database URLs with embedded credentials (`postgres://`, `postgresql://`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`) + stopwords | `high` | `high` | `0.0` (URL-gated) |
| `generic-api-key` | Keyword-prefixed credential assignments (`api_key`, `secret_key`, `access_token`, `auth_token`, `client_secret`, len ≥ 20) + stopwords | `medium` | `low` | `3.5` bits/char |

## CLI Usage

```bash
# Scan a directory tree with the bundled default rule pack (pack-v1)
koality-secret-scanner scan --path ./my-repo

# Scan with an explicit rule pack directory (e.g. empty-pack or custom pack) and output file
koality-secret-scanner scan --path ./my-repo --rules ./rules/pack-v1 --out findings.json
koality-secret-scanner scan --path ./my-repo --rules ./rules/empty-pack

# Scan text from stdin
cat sample.txt | koality-secret-scanner scan --stdin --out -

# Stamp an explicit RFC 3339 UTC ingestion timestamp
koality-secret-scanner scan --path ./my-repo --ingested-at 2026-12-28T12:00:00Z

# Opt-in single-pass encoded-variant inspection (bounded size, no recursion)
koality-secret-scanner scan --path ./my-repo --decode-base64 --decode-url

# Generate a committable baseline from live findings (contains hashes only, never secret values)
koality-secret-scanner scan --path ./my-repo --baseline-out baseline.json

# Filter known findings during scan (exits 0 if no new findings remain, 1 otherwise)
koality-secret-scanner scan --path ./my-repo --baseline baseline.json

# CI verify mode (exits 0 when live findings are a subset of baseline, 1 only on new findings)
koality-secret-scanner verify --path ./my-repo --baseline baseline.json

# Prune stale baseline entries atomically (never absorbs new findings)
koality-secret-scanner verify --path ./my-repo --baseline baseline.json --baseline-prune

# Write pruned baseline to a separate path (or '-' for stdout)
koality-secret-scanner verify --path ./my-repo --baseline baseline.json --baseline-prune --baseline-prune-out pruned.json
```

`python -m secret_scanner.cli` accepts the exact same arguments.

### Baseline Format & Semantics (`baseline_version = "0"`)

- **No plaintext secrets:** Baselines store only `baseline_key`, `rule_id`, normalized relative POSIX `path`, `evidence_hash`, and multiset `count`. Secret values and matched lines are never persisted.
- **Line-shift resilience:** Every finding carries `ext_secret_baseline_key`, computed as `sha256(canonical_json({"evidence_hash": ..., "path": ..., "rule_id": ...}))`. Moving a secret to a different line or column preserves its baseline key while keeping Envelope v0's `finding_id` unchanged.
- **Duplicate tracking (multiset):** Identical secrets in the same file share a single entry with an integer `count`. Adding an extra copy exceeding `count` triggers a new finding (exit `1`); removing copies leaves stale occurrences reported in the hygiene summary and reduced by `--baseline-prune`.
- **Integrity & safety checks:** Baselines are opened via a single descriptor with `fstat`, reparse-point/symlink/junction checks, size/entry/depth caps, strict UTF-8 decoding, strict RFC 8259 parsing (rejecting NaN/Infinity, float overflow, duplicate keys, lone surrogates), and hash recomputation (`baseline_key` must match `(rule_id, path, evidence_hash)`). Atomic temp-file + `fsync` + `os.replace` writes ensure invalid inputs or write failures never corrupt an existing baseline.
- **Prune safety:** `--baseline-prune` removes stale entries and decrements stale counts only. New findings are **never** added to the baseline, and `verify` still exits `1` if new findings are present.
- **Hygiene summary:** Every `verify` run prints a single non-secret summary line to stderr (`baseline: <entries> entries (<total> total), <matched> matched, <new> new, <stale_entries> stale entries (<stale_occurrences> stale occurrences)`). stdout remains pure Envelope v0 JSON (with `ext_secret_baseline` metadata summary).

### Inline Allow Annotations

Suppress intentional synthetic or non-secret values with either exact comment token (ASCII, case-insensitive, word-bounded, **first token** after the comment marker):

- `koality-secret:allow`
- `tool:allow`

Supported placements:

- Trailing comment outside string literals on the same line after the match, separated by whitespace (`#`, `//`, `--`, or closed `/* ... */` / `<!-- ... -->`; mid-line `;` is ignored so statement terminators cannot spoof suppression).
- Leading comment on the same line before the match (`#`, `//`, `--`, `;`, or closed `/* ... */` / `<!-- ... -->`).
- Comment-only line immediately preceding the match (`#`, `//`, `--`, `;`, or closed `/* ... */` / `<!-- ... -->`).

Encoded payloads cannot self-allowlist: allow annotations inside decoded base64 or URL-encoded text are ignored; only annotations visible in the source text apply.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean / no findings (or all live findings matched by baseline) |
| `1` | Findings present (or one or more new findings absent from / exceeding baseline) |
| `2` | Usage, configuration, rule pack, baseline (missing/unsafe/malformed/tampered), or write error |

## Package Layout

```text
koality-secret-scanner/
├── rules/
│   ├── empty-pack/
│   │   └── pack.toml          # Empty v0 rule pack (pack_version = "0.0.0", rules = [])
│   └── pack-v1/
│       ├── CHANGELOG.md       # Independent rule-pack semver changelog & FP/recall log
│       └── pack.toml          # Default provider rule pack v1 (11 rules, v1.1.0)
├── schemas/
│   ├── findings-envelope-v0.schema.json   # Vendored from koality-findings-normalizer@fb3e585
│   └── PROVENANCE.md
├── scripts/
│   └── lint_rules.py          # Rule pack schema, ReDoS safety, and fixture linter
├── src/
│   └── secret_scanner/
│       ├── baseline.py        # Versioned baseline loading, matching, pruning, atomic writes
│       ├── cli.py             # CLI entrypoint (koality-secret-scanner)
│       ├── detector.py        # RulePackDetector implementing Detector protocol
│       ├── engine.py          # Offline directory & stdin scan engine
│       ├── envelope.py        # Envelope v0 emission, hashing, validation
│       ├── filters.py         # Entropy, stopwords, allow annotations, bounded decoders
│       ├── models.py          # Rule, RulePack, ScanTarget, RawMatch, Detector
│       └── rules_loader.py    # Strict TOML loader (stdlib tomllib)
└── tests/
    ├── fixtures/
    │   ├── clean_repo/
    │   ├── corpus/
    │   │   ├── benign/        # Lockfiles, UUIDs/hashes, docs, placeholders, allow samples
    │   │   └── canary/        # Segment-assembled synthetic canary & encoded corpora
    │   ├── demo_repo/         # Planted synthetic findings for one-command demo
    │   └── rules/<rule_id>/{positive,negative}/
    └── golden/
```

## Development & Checks

```bash
python scripts/lint_rules.py rules/pack-v1
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Repo scaffold, beautification, CLI skeleton (`--path` / `--stdin`), detector interface, empty TOML pack loader, envelope v0 emission & validation, exit codes `0`/`1`/`2`, golden tests | **Implemented** |
| Slice 1 | Provider rule pack v1 (OpenAI, Anthropic, Gemini, AWS, GitHub, Slack, Stripe, JWTs, private keys, DB URLs, generic API key), rule lint script, positive/negative synthetic fixtures, demo repo, wheel-install CI smoke test | **Implemented** |
| Slice 2 | Shannon entropy tuning, stopwords, inline allow annotations (`koality-secret:allow` / `tool:allow`), opt-in single-pass base64/URL decode, benign/canary FP & recall evaluation | **Implemented** |
| Slice 3 | Committable baseline file, `verify` mode, and `--baseline-prune` | **Implemented** |
| Slice 4 | Deterministic redaction by default across all carrier fields | Planned |
| Slice 5 | Multi-arch Docker image, GitHub Action wrapper, SARIF output, offline syscall enforcement test | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
