"""Credential scanner with git-diff mode and SARIF output."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

PATTERNS = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    "openai_key": re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
    "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "generic_assignment": re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    ),
}
ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", "dist", "build"}


def shannon_entropy(value):
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()[:12]


@dataclass(frozen=True, slots=True)
class Finding:
    path: str
    line: int
    kind: str
    fingerprint_value: str = ""
    severity: str = "high"

    def to_dict(self):
        return {
            "path": self.path,
            "line": self.line,
            "kind": self.kind,
            "fingerprint": self.fingerprint_value,
            "severity": self.severity,
        }

    def sarif_result(self):
        return {
            "ruleId": self.kind,
            "level": "error" if self.severity == "high" else "warning",
            "message": {"text": f"Possible {self.kind} secret ({self.fingerprint_value})"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": self.path},
                        "region": {"startLine": max(1, self.line)},
                    }
                }
            ],
        }


def scan_text(text, path="<stdin>", allowlist=()):
    findings = []
    allow = set(allowlist or ())
    for lineno, line in enumerate(str(text).splitlines(), 1):
        if any(item and item in line for item in allow):
            continue
        spans = []
        for kind, pattern in PATTERNS.items():
            for match in pattern.finditer(line):
                start, end = match.span()
                if any(start < e and end > s for s, e in spans):
                    continue
                spans.append((start, end))
                findings.append(Finding(str(path), lineno, kind, fingerprint(match.group(0))))
        if "example" in line.lower() or "placeholder" in line.lower():
            continue
        for match in ENTROPY_TOKEN.finditer(line):
            start, end = match.span()
            if any(start < e and end > s for s, e in spans):
                continue
            token = match.group(0)
            if (
                shannon_entropy(token) >= 4.5
                and any(c.isdigit() for c in token)
                and any(c.isalpha() for c in token)
            ):
                findings.append(
                    Finding(str(path), lineno, "high_entropy", fingerprint(token), "medium")
                )
    return findings


def scan_diff(diff_text):
    findings = []
    current_path = "<diff>"
    new_line = 0
    for raw in str(diff_text).splitlines():
        if raw.startswith("+++ b/"):
            current_path = raw[6:].strip()
            continue
        if raw.startswith("@@"):
            match = re.search(r"\+(\d+)", raw)
            new_line = int(match.group(1)) if match else 0
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added = raw[1:]
            for finding in scan_text(added, current_path):
                findings.append(
                    Finding(
                        finding.path,
                        new_line,
                        finding.kind,
                        finding.fingerprint_value,
                        finding.severity,
                    )
                )
            new_line += 1
        elif not raw.startswith("-"):
            new_line += 1
    return findings


def scan_path(root, allowlist=()):
    base = Path(root)
    files = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file())
    findings = []
    for path in files:
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(scan_text(text, path, allowlist=allowlist))
    return findings


def to_sarif(findings):
    rules = []
    seen = set()
    for finding in findings:
        if finding.kind not in seen:
            seen.add(finding.kind)
            rules.append(
                {
                    "id": finding.kind,
                    "name": finding.kind,
                    "shortDescription": {"text": f"Possible {finding.kind}"},
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "sec-secret-scan", "version": "0.1.0", "rules": rules}},
                "results": [f.sarif_result() for f in findings],
            }
        ],
    }
