# Rule Pack `pack-v1` Changelog

This rule pack is versioned independently of the `koality-secret-scanner` engine semver.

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
