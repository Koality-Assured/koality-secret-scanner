"""Koality Secret Scanner — deterministic offline secret scanner."""

__version__ = "0.1.0"

ENGINE_NAME = "koality-secret-scanner"
OUTPUT_DIALECT = "koality-secret-scanner-json"
DIALECT_VERSION = "0"
ENVELOPE_VERSION = "0"
EPOCH_SENTINEL = "1970-01-01T00:00:00Z"

__all__ = [
    "DIALECT_VERSION",
    "ENGINE_NAME",
    "ENVELOPE_VERSION",
    "EPOCH_SENTINEL",
    "OUTPUT_DIALECT",
    "__version__",
]
