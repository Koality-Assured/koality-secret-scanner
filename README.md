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

## Status: Slice 1 (Provider Rule Pack v1)

This repository implements **Slices 0 and 1** of `koality-secret-scanner` (the POC bar: scan a fixture tree and fail CI with exit code `1` on planted synthetic findings):

- **Engine/rules separation**: core scan engine under `src/secret_scanner/` decoupled from versioned rule packs under `rules/`.
- **Detector interface**: typed `Rule`, `RulePack`, `ScanTarget`, `RawMatch`, and `Detector` protocol in [`src/secret_scanner/models.py`](src/secret_scanner/models.py).
- **TOML rule-pack loader**: stdlib `tomllib` loader with strict schema validation in [`src/secret_scanner/rules_loader.py`](src/secret_scanner/rules_loader.py).
- **Bundled `pack-v1` (default)**: versioned independently of the engine at [`rules/pack-v1/pack.toml`](rules/pack-v1/pack.toml) (`pack_version = "1.0.0"`, 11 rules; see [`rules/pack-v1/CHANGELOG.md`](rules/pack-v1/CHANGELOG.md)). The empty v0 pack remains available at [`rules/empty-pack/pack.toml`](rules/empty-pack/pack.toml) via `--rules rules/empty-pack`.
- **Rule lint gate**: [`scripts/lint_rules.py`](scripts/lint_rules.py) validates schema, non-empty descriptions, keyword prefilters, linear-time regex safety (nested-quantifier check + bounded timing probe), and mandatory positive/negative synthetic fixtures under `tests/fixtures/rules/<rule_id>/{positive,negative}/` (using documented `*.parts.json` segment assembly for provider shapes that would otherwise trip GitHub Push Protection).
- **Envelope v0 emission & validation**: validates every output against the vendored canonical schema at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (`Koality-Assured/koality-findings-normalizer@fb3e585`; see [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)).
- **Strict RFC 8259 JSON**: `allow_nan=False`, sorted keys, 2-space indent, raw UTF-8 LF stdout/file output, trailing newline, deterministic SHA-256 `finding_id` / `evidence_hash`, and deterministic `ingested_at` (epoch sentinel `1970-01-01T00:00:00Z` when omitted).
- **Offline by default**: zero network imports or calls anywhere in the package; no LLM calls.
- **`koality-secret-scanner` CLI**: supports directory (`--path`, skipping `.git`, symlinks/Windows junctions, out-of-root paths, and NUL-byte binary files) and stdin (`--stdin`, explicit UTF-8 `errors="replace"` decoding and NUL-byte binary skipping) scan modes with documented exit codes (`0`, `1`, `2`).

Entropy tuning, CI baselines, deterministic redaction, SARIF emission, and GHCR/Action packaging are **not implemented yet** — see [Roadmap](#roadmap) below.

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

## Rule Inventory (`pack-v1` v1.0.0)

Full changelog: [`rules/pack-v1/CHANGELOG.md`](rules/pack-v1/CHANGELOG.md).

| Rule ID | Provider / Pattern | Severity | Confidence |
| --- | --- | --- | --- |
| `openai-api-key` | OpenAI API keys (`sk-...`, `sk-proj-...`, `sk-svcacct-...`, `sk-admin-...`; excludes `sk-ant-...`) | `high` | `high` |
| `anthropic-api-key` | Anthropic API keys (`sk-ant-...`, `sk-ant-api03-...`, `sk-ant-admin01-...`) | `high` | `high` |
| `google-api-key` | Google / Gemini API keys (`AIza...`, 39 chars) | `high` | `high` |
| `aws-access-key-id` | AWS IAM access key IDs (`AKIA...`, `ASIA...`) | `high` | `high` |
| `github-token` | GitHub classic (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) and fine-grained (`github_pat_`) tokens | `critical` | `high` |
| `slack-token` | Slack API tokens (`xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-`) | `high` | `high` |
| `stripe-api-key` | Stripe live / restricted-live secret keys (`sk_live_...`, `rk_live_...`) | `critical` | `high` |
| `jwt-token` | Three-part base64url JWTs (`eyJ...`) | `medium` | `medium` |
| `private-key-header` | PEM private key headers (`PRIVATE KEY`, `RSA`, `EC`, `DSA`, `OPENSSH`, `PGP`, `ENCRYPTED`) | `critical` | `high` |
| `database-url` | Database URLs with embedded credentials (`postgres://`, `postgresql://`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`) | `high` | `high` |
| `generic-api-key` | Keyword-prefixed credential assignments (`api_key`, `secret_key`, `access_token`, `auth_token`, `client_secret`, len ≥ 20) | `medium` | `low` |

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
```

`python -m secret_scanner.cli` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean / no findings |
| `1` | Findings present |
| `2` | Usage or configuration error (bad args, missing path, invalid rule pack, invalid timestamp, write error) |

## Package Layout

```text
koality-secret-scanner/
├── rules/
│   ├── empty-pack/
│   │   └── pack.toml          # Empty v0 rule pack (pack_version = "0.0.0", rules = [])
│   └── pack-v1/
│       ├── CHANGELOG.md       # Independent rule-pack semver changelog
│       └── pack.toml          # Default provider rule pack v1 (11 rules, v1.0.0)
├── schemas/
│   ├── findings-envelope-v0.schema.json   # Vendored from koality-findings-normalizer@fb3e585
│   └── PROVENANCE.md
├── scripts/
│   └── lint_rules.py          # Rule pack schema, ReDoS safety, and fixture linter
├── src/
│   └── secret_scanner/
│       ├── cli.py             # CLI entrypoint (koality-secret-scanner)
│       ├── detector.py        # RulePackDetector implementing Detector protocol
│       ├── engine.py          # Offline directory & stdin scan engine
│       ├── envelope.py        # Envelope v0 emission, hashing, validation
│       ├── models.py          # Rule, RulePack, ScanTarget, RawMatch, Detector
│       └── rules_loader.py    # Strict TOML loader (stdlib tomllib)
└── tests/
    ├── fixtures/
    │   ├── clean_repo/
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
| Slice 2 | Shannon entropy tuning, stopwords, inline allow annotations, opt-in encoded-variant handling | Planned |
| Slice 3 | Committable baseline file, `verify` mode, and `--baseline-prune` | Planned |
| Slice 4 | Deterministic redaction by default across all carrier fields | Planned |
| Slice 5 | Multi-arch Docker image, GitHub Action wrapper, SARIF output, offline syscall enforcement test | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
