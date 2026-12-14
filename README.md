# sec-secret-scan

High-entropy and regex credential scanner with allowlists, git-diff mode, and SARIF output for CI code scanning.
A Python package for application security and software supply-chain safety that runs locally, with a test suite designed to pass completely offline.

## Problem

Secrets in commits persist in history. This scanner finds known credential shapes and high-entropy tokens, emits SARIF for GitHub code scanning, and can scan only added diff lines.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Scan files as SARIF:

```bash
sec-secret-scan scan src/ --format sarif --fail-on-findings > results.sarif
```

3. Scan a diff:

```bash
git diff --cached | sec-secret-scan diff --fail-on-findings
```

## Architecture

Known patterns run first with span deduplication, then mixed alphanumeric tokens are entropy-scored. Findings carry only a SHA-256 fingerprint prefix. Diff mode tracks new-file line numbers and scans added lines only.

## Usage

```python
from sec_secret_scan import scan_text, to_sarif

print(to_sarif(scan_text("AKIAIOSFODNN7EXAMPLE")))
```

CLI commands: `scan [PATHS] [--allowlist CSV] [--format text|json|sarif] [--fail-on-findings]` and `diff [--format ...] [--fail-on-findings]`.

## License

Apache-2.0. See [LICENSE](LICENSE).
