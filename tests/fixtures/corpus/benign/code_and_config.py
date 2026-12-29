"""Benign application code and benign base64 / URL examples."""

API_KEY_HEADER = "X-Api-Key"
AUTH_TOKEN_TTL_SECONDS = 3600
DATABASE_SCHEMES = ("postgres://", "mysql://", "redis://")
BENIGN_GREETING_B64 = "SGVsbG8sIHdvcmxkISBUaGlzIGlzIGJlbmlnbiB0ZXh0Lg=="
DOC_URL = "https://example.invalid/docs?topic=auth%20tokens&page=1"
PUBLIC_NOTE = "No credentials stored in this module."
# A URL without embedded credentials must not match database-url
READ_ONLY_ENDPOINT = "postgres://db.example.invalid:5432/public"
