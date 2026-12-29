# Configuration Guide

Set your environment variables before launching the service:

```bash
api_key = "your-api-key-placeholder-here"
secret_key = "changeme_changeme_changeme"
access_token = "replace_me_with_your_token"
auth_token = "example_auth_token_for_docs"
client_secret = "dummy_client_secret_value_01"
```

Database URL template:

```text
postgres://app_user:your_password@localhost:5432/appdb
mysql://root:changeme@127.0.0.1:3306/devdb
```

To suppress intentional test values, add `# koality-secret:allow` or `# tool:allow`.
Test-mode Stripe keys (`sk_test_...` / `rk_test_...`) are intentionally ignored.
Documentation examples sometimes show `api_key = "redacted_value_0123456789"`.
