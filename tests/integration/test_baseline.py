"""Exercise reviewed baselines through the installed CLI callback."""

import json

import pytest
from typer.testing import CliRunner

from agentguard.cli import app
from agentguard.engine.baseline import MAX_BYTES

runner = CliRunner()
SECRET = "sk-proj-" + "TrainingOnly1234" * 2


@pytest.fixture
def paths(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "one.txt").write_text(SECRET, encoding="utf-8")
    return root, tmp_path / "baseline.json"


def scan(root, *args):
    return runner.invoke(app, ["scan", str(root), "--no-config", *args])


def capture(root, baseline):
    result = scan(root, "--fail-on", "off", "--save-baseline", str(baseline))
    assert result.exit_code == 0, result.output


def test_capture_and_compare(paths):
    root, baseline = paths
    capture(root, baseline)
    original = baseline.read_bytes()
    assert SECRET.encode() not in original and b"one.txt" not in original
    data = json.loads(original)
    assert data["schema_version"] == 1 and len(data["fingerprints"]) == 1
    assert scan(root, "--fail-on", "off", "--save-baseline", str(baseline)).exit_code == 2
    assert baseline.read_bytes() == original
    assert scan(root).exit_code == 1
    args = ("--baseline", str(baseline), "--format", "json")
    old_only = scan(root, *args)
    assert old_only.exit_code == 0
    report = json.loads(old_only.stdout)
    assert report["baseline"] == {"existing": 1, "new": 0}
    assert report["findings"][0]["baseline_status"] == "existing"
    assert "baseline" not in json.loads(scan(root, "--format", "json").stdout)
    (root / "two.txt").write_text(SECRET, encoding="utf-8")
    mixed = scan(root, *args)
    assert mixed.exit_code == 1
    report = json.loads(mixed.stdout)
    assert report["baseline"] == {"existing": 1, "new": 1}
    assert [f["baseline_status"] for f in report["findings"]] == ["existing", "new"]
    (root / "two.txt").write_text('DB_PASSWORD="Training-Only_27."', encoding="utf-8")
    filtered = scan(root, *args, "--min-severity", "critical")
    assert filtered.exit_code == 1
    assert [f["baseline_status"] for f in json.loads(filtered.stdout)["findings"]] == ["existing"]
    assert scan(root, *args, "--fail-on", "off").exit_code == 0


@pytest.mark.parametrize("fmt", ["terminal", "markdown", "sarif"])
def test_report_format(paths, fmt):
    root, baseline = paths
    capture(root, baseline)
    (root / "one.txt").write_text(SECRET + "\n" + SECRET, encoding="utf-8")
    result = scan(root, "--baseline", str(baseline), "--format", fmt)
    assert result.exit_code == 1, result.output
    if fmt == "sarif":
        findings = json.loads(result.stdout)["runs"][0]["results"]
        assert [f["baselineState"] for f in findings] == ["unchanged", "new"]
    else:
        assert "1 new, 1 existing" in result.stdout
        assert "[existing]" in result.stdout and "[new]" in result.stdout
    assert SECRET not in result.output


@pytest.mark.parametrize(
    "body",
    [
        "{",
        "null",
        '{"schema_version":2,"fingerprints":[]}',
        '{"schema_version":true,"fingerprints":[]}',
        '{"schema_version":2,"schema_version":1,"fingerprints":[]}',
        '{"schema_version":1,"fingerprints":[null]}',
        '{"schema_version":1,"fingerprints":["untrusted private text"]}',
        '{"schema_version":1,"fingerprints":["' + "a" * 64 + '","' + "a" * 64 + '"]}',
        " " * (MAX_BYTES + 1),
    ],
    ids=[
        "syntax",
        "type",
        "version",
        "boolean",
        "duplicate-key",
        "null-digest",
        "bad-digest",
        "duplicate",
        "size",
    ],
)
def test_bad_baseline_exits_two(paths, body):
    root, baseline = paths
    baseline.write_text(body, encoding="utf-8")
    result = scan(root, "--baseline", str(baseline))
    assert result.exit_code == 2
    assert "baseline" in result.stderr and "untrusted private text" not in result.output


def test_bad_paths_and_conflicting_outputs(paths):
    root, baseline = paths
    assert scan(root, "--baseline", str(baseline)).exit_code == 2
    assert scan(root, "--baseline", str(root)).exit_code == 2
    assert scan(root, "--save-baseline", str(baseline), "--baseline", str(baseline)).exit_code == 2
    assert scan(root, "--save-baseline", str(baseline), "--output", str(baseline)).exit_code == 2
    assert not baseline.exists()
    assert scan(root, "--save-baseline", str(root / ".git" / "baseline.json")).exit_code == 2


def test_incomplete_scan_never_saves_or_passes(paths):
    root, baseline = paths
    capture(root, baseline)
    (root / ".mcp.json").write_text("{!", encoding="utf-8")
    other = baseline.with_name("other.json")
    result = scan(root, "--save-baseline", str(other), "--fail-on", "off")
    assert result.exit_code == 2 and not other.exists()
    assert "incomplete scan" in result.stderr
    assert scan(root, "--baseline", str(baseline), "--fail-on", "off").exit_code == 2


def test_empty_snapshot_and_quiet(paths):
    root, baseline = paths
    (root / "one.txt").unlink()
    capture(root, baseline)
    assert json.loads(baseline.read_bytes())["fingerprints"] == []
    assert scan(root, "--baseline", str(baseline), "--quiet").exit_code == 0
    (root / "one.txt").write_text(SECRET, encoding="utf-8")
    result = scan(root, "--baseline", str(baseline), "--quiet")
    assert result.exit_code == 1 and "(1 new)" in result.stderr
