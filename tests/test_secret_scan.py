import json

from sec_secret_scan import scan_diff, scan_path, scan_text, to_sarif
from sec_secret_scan.cli import main


def test_patterns_no_duplicates():
    findings = scan_text("token = 'sk-1234567890abcdefghij'\n")
    assert [f.kind for f in findings] == ["openai_key"]


def test_diff_mode_only_added():
    diff = (
        "--- a/x.py\n"
        "+++ b/x.py\n"
        "@@ -1,2 +1,3 @@\n"
        " context\n"
        "+key = 'AKIAIOSFODNN7EXAMPLE'\n"
        "-old AKIAIOSFODNN7EXAMPLE\n"
    )
    findings = scan_diff(diff)
    assert len(findings) == 1
    assert findings[0].line == 2


def test_sarif_and_allowlist(tmp_path):
    sarif = to_sarif(scan_text("AKIAIOSFODNN7EXAMPLE"))
    assert sarif["runs"][0]["results"]
    assert scan_text("AKIAIOSFODNN7EXAMPLE", allowlist=["AKIA"]) == []
    (tmp_path / "a.txt").write_text("ghp_1234567890abcdefghijklmnopqrstuv\n")
    assert scan_path(tmp_path)


def test_cli(tmp_path, capsys):
    bad = tmp_path / "bad.txt"
    bad.write_text("sk-1234567890abcdefghij\n")
    assert main(["scan", str(bad), "--format", "sarif", "--fail-on-findings"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["runs"][0]["results"]
