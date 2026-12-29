# Rule Pack `pack-v1` Changelog

This rule pack is versioned independently of the `koality-secret-scanner` engine semver.

## 1.1.0 — 2026-12-29

Entropy tuning and false-positive controls release (Slice 2).

### Changed

- Enabled pack-level `default_entropy_threshold = 0.0` (explicitly preserving high-precision prefix rules for structured/synthetic tokens without dropping low-entropy provider test fixtures).
- `jwt-token` (`1.1.0`): added per-rule `entropy_threshold = 3.5` bits per Unicode code point.
- `database-url` (`1.1.0`): added `stopword_group = 2` (password capture group only) and `stopwords` (`changeme`, `your_password`, `your-password`, `replace_me`, `replaceme`, `xxxxxxxx`), ensuring placeholder usernames/hosts/db names never suppress real passwords.
- `generic-api-key` (`1.1.0`): added per-rule `entropy_threshold = 3.5` bits per Unicode code point (documented default threshold for generic entropy-gated detection) and placeholder/doc `stopwords` (`placeholder`, `changeme`, `replace_me`, `replaceme`, `your_api_key`, `your-api-key`, `your_secret`, `your-secret`, `your_token`, `your-token`, `your_client_secret`, `your-client-secret`, `redacted`, `example`, `dummy`, `xxxxxxxx`, `00000000`, `aaaaaaaa`, `ffffffff`).

### Stopword Matching Policy

- Word/phrase stopwords (`example`, `dummy`, `placeholder`, `changeme`, `redacted`, `your_password`, etc.) require **ASCII alphanumeric token boundaries**, preventing high-entropy random keys that coincidentally contain those substrings from being suppressed.
- Single-character repeated fill patterns (len ≥ 4, e.g. `00000000`, `aaaaaaaa`, `ffffffff`, `xxxxxxxx`) match as substrings anywhere in the stopword target group.

### Measured False-Positive Rate & Recall

Evaluated deterministically in `tests/test_slice2.py::test_benign_corpus_fp_rate_and_canary_corpus_recall`:

| Corpus | Configuration | Result | Target |
| --- | --- | --- | --- |
| Non-annotated benign corpus (6 files, 82 non-empty lines) | Raw regex baseline (no entropy, stopwords, or inline allow; decode flags off) | **15 / 82** (18.3% FP) | — |
| Non-annotated benign corpus (6 files, 82 non-empty lines) | `pack-v1` `1.1.0` (decode flags off) | **0 / 82** (0.0% FP) | ≤ 2.0% |
| Non-annotated benign corpus (6 files, 82 non-empty lines) | `pack-v1` `1.1.0` (`--decode-base64 --decode-url`) | **0 / 82** (0.0% FP) | ≤ 2.0% |
| Lockfile / hash / code subset (4 files, 57 non-empty lines) | `pack-v1` `1.1.0` (raw & tuned, decode flags off) | **0 / 57** (0.0% FP) | ≤ 2.0% |
| Inline-allow verification (`inline_allow_samples.py`, 1 file, 9 non-empty lines) | Raw regex baseline → with inline allow (`koality-secret:allow` / `tool:allow`) | **5 / 9** → **0 / 9** | 100% suppressed |
| Synthetic canary corpus (`tests/fixtures/corpus/canary/all_rules.parts.json`, 11 rules) | Recall across all 11 rules | **11 / 11** (100.0%) | 100.0% |
| Encoded canary corpus (`tests/fixtures/corpus/canary/encoded.parts.json`, opt-in single-pass) | Single-pass recall (`--decode-base64` / `--decode-url`) | **2 / 2** single-encoded detected; **0 / 2** double-encoded (no recursion) | Single-pass only |

### Notes

- Inline allow annotations support `koality-secret:allow` and `tool:allow` (ASCII, case-insensitive, word-bounded, first token inside real comments outside string literals; `;` accepted only on comment-only previous/leading lines; block comments require matching `*/` / `-->` closers).
- Base64/base64url and URL percent-decoding are strictly single-pass, opt-in (`--decode-base64`, `--decode-url`), bounded against DoS, and never allow encoded payloads to self-allowlist.

## 1.0.0 — 2026-12-28

Initial release of provider rule pack v1 (Slice 1).

### Added

- `openai-api-key` (`1.0.0`): OpenAI API keys (`sk-...`, `sk-proj-...`, `sk-svcacct-...`, `sk-admin-...`), excluding `sk-ant-...` prefixes.
- `anthropic-api-key` (`1.0.0`): Anthropic API keys (`sk-ant-...`, `sk-ant-api03-...`, `sk-ant-admin01-...`).
- `google-api-key` (`1.0.0`): Google / Gemini API keys (`AIza...`, 39 chars total).
- `aws-access-key-id` (`1.0.0`): AWS IAM access key IDs (`AKIA...`, `ASIA...`).
- `github-token` (`1.0.0`): GitHub classic (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) and fine-grained (`github_pat_`) tokens.
- `slack-token` (`1.0.0`): Slack API tokens (`xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-`).
- `stripe-api-key` (`1.0.0`): Stripe live and restricted-live secret keys (`sk_live_...`, `rk_live_...`). Test keys (`sk_test_...`, `rk_test_...`) are intentionally excluded to avoid noise in test suites.
- `jwt-token` (`1.0.0`): Three-part base64url-encoded JSON Web Tokens (`eyJ...`).
- `private-key-header` (`1.0.0`): PEM private key headers (`PRIVATE KEY`, `RSA`, `EC`, `DSA`, `OPENSSH`, `PGP`, `ENCRYPTED`).
- `database-url` (`1.0.0`): Database connection strings with embedded credentials (`postgres://`, `postgresql://`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`).
- `generic-api-key` (`1.0.0`): Keyword-prefixed credential assignment fallback (`api_key`, `secret_key`, `access_token`, `auth_token`, `client_secret`) for values of length 20+.

### Notes

- All rules use keyword prefilters and avoid nested unbounded quantifiers (checked via static nested-quantifier heuristic and bounded timing probe).
- Rule descriptions never echo matched secret bytes.
- Shannon entropy scoring, stopwords, and inline allow annotations are scheduled for Slice 2.
- Every rule is verified with synthetic positive and negative fixtures via `python scripts/lint_rules.py rules/pack-v1`.
