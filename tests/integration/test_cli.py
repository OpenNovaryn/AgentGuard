"""Exercise the CLI as users invoke it, with synthetic inputs only."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentguard.cli import app

runner = CliRunner()


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    return root


def invoke(*args: str):
    return runner.invoke(app, list(args))


def test_help_version_and_catalog():
    assert invoke("--help").exit_code == 0
    assert "0.2.0" in invoke("--version").output
    assert "bundled rules" in invoke("doctor").output
    assert "AG-SEC-001" in invoke("rules", "list").output
    assert "remediation" in invoke("rules", "show", "ag-sec-001").output
    assert invoke("rules", "show", "missing").exit_code == 2


def test_json_threshold_is_independent_of_display_and_never_shows_secret(project):
    secret = "sk-proj-" + "TrainingOnly1234" * 2
    (project / "settings.txt").write_text(secret, encoding="utf-8")
    unfiltered = invoke("scan", str(project), "--format", "json", "--fail-on", "high")
    assert unfiltered.exit_code == 1, unfiltered.output
    assert secret not in unfiltered.output
    parsed = json.loads(unfiltered.stdout)
    assert parsed["summary"]["files"] == 1
    assert parsed["findings"][0]["path"] == "settings.txt"
    assert parsed["findings"][0]["id"] == "AG-SEC-001"
    (project / "settings.txt").write_text('DB_PASSWORD="Training-Only_27."', encoding="utf-8")
    filtered = invoke("scan", str(project), "--format", "json", "--min-severity", "critical")
    assert filtered.exit_code == 1
    assert not json.loads(filtered.stdout)["findings"]
    assert invoke("scan", str(project), "--exclude", "*.txt", "--fail-on", "high").exit_code == 0
    assert invoke("scan", str(project), "--fail-on", "off").exit_code == 0


def test_sarif_report_is_relative_and_existing_output_is_preserved(project):
    (project / "some settings.txt").write_text(
        "sk-proj-" + "TrainingOnly1234" * 2, encoding="utf-8"
    )
    output = project / "report.sarif"
    args = ("scan", str(project), "--format", "sarif", "--output", str(output), "--fail-on", "off")
    first = invoke(*args)
    assert first.exit_code == 0, first.output
    saved = output.read_bytes()
    data = json.loads(saved)
    assert data["$schema"].endswith("sarif-2.1.0.json")
    run = data["runs"][0]
    assert run["invocations"][0]["executionSuccessful"]
    assert run["results"][0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "some%20settings.txt"},
        "region": {"startLine": 1},
    }
    assert invoke(*args).exit_code == 2
    assert output.read_bytes() == saved


def test_markdown_and_quiet(project):
    (project / "notes.txt").write_text("A short local fixture.", encoding="utf-8")
    md = invoke("scan", str(project), "--format", "markdown", "--score", "--verbose")
    assert md.exit_code == 0
    assert "# AgentGuard scan" in md.stdout
    assert "100/100" in md.stdout and "Bytes read:" in md.stdout
    quiet = invoke("scan", str(project), "--quiet")
    assert quiet.exit_code == 0 and not quiet.stdout and "Scan complete" in quiet.stderr
    assert invoke("scan", str(project), "--quiet", "--verbose").exit_code == 2


def test_policy_init_and_bad_input(project):
    result = invoke("init", str(project))
    assert result.exit_code == 0, result.output
    assert (project / "agentguard.toml").is_file()
    assert invoke("init", str(project)).exit_code == 2
    assert invoke("scan", str(project), "--format", "pdf").exit_code == 2
    assert invoke("scan", str(project / "missing")).exit_code == 2
    assert invoke("scan", str(project), "--config", "elsewhere", "--no-config").exit_code == 2
    (project / "agentguard.toml").write_text("malformed policy", encoding="utf-8")
    assert invoke("scan", str(project)).exit_code == 2
    assert invoke("scan", str(project), "--no-config").exit_code == 0


@pytest.mark.parametrize(
    ("mode", "name", "content"),
    [
        ("mcp", "config.json", '{"mcpServers": {}}'),
        ("skill", "SKILL.md", "---\nname: fixture\ndescription: Checks local text.\n---\n"),
        ("workflow", "ci.yml", "name: Fixture\non: push\npermissions: {}\njobs: {}\n"),
    ],
)
def test_focused_audits(project, mode, name, content):
    path = project / name
    path.write_text(content, encoding="utf-8")
    result = invoke("audit", mode, str(path), "--format", "json", "--fail-on", "off")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["mode"] == mode and data["summary"]["files"] == 1


def test_incomplete_scan_has_distinct_exit_code(project):
    path = project / "config.json"
    path.write_text("{!", encoding="utf-8")
    result = invoke("audit", "mcp", str(path), "--format", "json")
    assert result.exit_code == 2
    assert json.loads(result.stdout)["coverage"]["errors"]


def test_gitignore_bypass(project):
    (project / ".gitignore").write_text("sample.txt\n", encoding="utf-8")
    (project / "sample.txt").write_text('DB_PASSWORD="Training-Only_27."', encoding="utf-8")
    assert invoke("scan", str(project)).exit_code == 0
    assert invoke("scan", str(project), "--no-gitignore").exit_code == 1
