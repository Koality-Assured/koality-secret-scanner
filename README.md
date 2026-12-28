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

## Status: Slice 0 (Engine Foundation)

This repository implements **Slice 0** of `koality-secret-scanner`:

- **Engine/rules separation**: core scan engine under `src/secret_scanner/` decoupled from versioned rule packs under `rules/`.
- **Detector interface**: typed `Rule`, `RulePack`, `ScanTarget`, `RawMatch`, and `Detector` protocol in [`src/secret_scanner/models.py`](src/secret_scanner/models.py).
- **TOML rule-pack loader**: stdlib `tomllib` loader with strict schema validation in [`src/secret_scanner/rules_loader.py`](src/secret_scanner/rules_loader.py), wired to the bundled empty v0 pack at [`rules/empty-pack/pack.toml`](rules/empty-pack/pack.toml) (`pack_version = "0.0.0"`, `rules = []`).
- **Envelope v0 emission & validation**: validates every output against the vendored canonical schema at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (`Koality-Assured/koality-findings-normalizer@fb3e585`; see [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)).
- **Strict RFC 8259 JSON**: `allow_nan=False`, sorted keys, 2-space indent, raw UTF-8 LF stdout/file output, trailing newline, deterministic SHA-256 `finding_id` / `evidence_hash`, and deterministic `ingested_at` (epoch sentinel `1970-01-01T00:00:00Z` when omitted).
- **Offline by default**: zero network imports or calls anywhere in the package; no LLM calls.
- **`koality-secret-scanner` CLI**: supports directory (`--path`, skipping `.git`, symlinks/Windows junctions, out-of-root paths, and NUL-byte binary files) and stdin (`--stdin`, explicit UTF-8 `errors="replace"` decoding and NUL-byte binary skipping) scan modes with documented exit codes (`0`, `1`, `2`).

Provider rule packs, entropy tuning, CI baselines, deterministic redaction, SARIF emission, and GHCR/Action packaging are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-secret-scanner.git
cd koality-secret-scanner
python -m pip install -e ".[dev]"
```

## CLI Usage

```bash
# Scan a directory tree with the bundled empty v0 rule pack
koality-secret-scanner scan --path ./my-repo

# Scan with an explicit rule pack directory (or pack.toml) and output file
koality-secret-scanner scan --path ./my-repo --rules ./rules/empty-pack --out findings.json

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
│   └── empty-pack/
│       └── pack.toml          # Empty v0 rule pack (pack_version = "0.0.0", rules = [])
├── schemas/
│   ├── findings-envelope-v0.schema.json   # Vendored from koality-findings-normalizer@fb3e585
│   └── PROVENANCE.md
├── src/
│   └── secret_scanner/
│       ├── cli.py             # CLI entrypoint (koality-secret-scanner)
│       ├── detector.py        # RulePackDetector implementing Detector protocol
│       ├── engine.py          # Offline directory & stdin scan engine
│       ├── envelope.py        # Envelope v0 emission, hashing, validation
│       ├── models.py          # Rule, RulePack, ScanTarget, RawMatch, Detector
│       └── rules_loader.py    # Strict TOML loader (stdlib tomllib)
└── tests/
```

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Repo scaffold, beautification, CLI skeleton (`--path` / `--stdin`), detector interface, empty TOML pack loader, envelope v0 emission & validation, exit codes `0`/`1`/`2`, golden tests | **Implemented** |
| Slice 1 | Provider rule pack v1 (OpenAI, Anthropic, Gemini, AWS, GitHub, Slack, Stripe, JWTs, private keys, DB URLs, generic API key) | Planned |
| Slice 2 | Shannon entropy tuning, stopwords, inline allow annotations, opt-in encoded-variant handling | Planned |
| Slice 3 | Committable baseline file, `verify` mode, and `--baseline-prune` | Planned |
| Slice 4 | Deterministic redaction by default across all carrier fields | Planned |
| Slice 5 | Multi-arch Docker image, GitHub Action wrapper, SARIF output, offline syscall enforcement test | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
