"""Credential scanning with SARIF output."""

from .core import Finding, fingerprint, scan_diff, scan_path, scan_text, shannon_entropy, to_sarif

__version__ = "0.1.0"
__all__ = [
    "Finding",
    "fingerprint",
    "scan_diff",
    "scan_path",
    "scan_text",
    "shannon_entropy",
    "to_sarif",
]
