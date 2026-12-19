from pathlib import Path

import pytest

from agentguard.config import DEFAULT_POLICY, Settings, load, parse
from agentguard.engine.models import AgentGuardError, Severity

IDS = {"AG-INJ-001", "AG-SEC-002"}


def test_default_roundtrip(tmp_path: Path) -> None:
    assert parse(DEFAULT_POLICY.encode()) == load(tmp_path) == Settings()
    policy = tmp_path / "agentguard.toml"
    policy.write_text(DEFAULT_POLICY, encoding="utf-8")
    assert load(tmp_path) == load(tmp_path, policy) == Settings()
    assert Settings().active(IDS) == IDS


def test_complete_policy() -> None:
    policy = parse(rb"""
[scan]
max_depth = 3
exclude = ["tests/*", "data"]
gitignore = false
min_severity = "Low"
fail_on = "off"
[rules]
enabled = ["AG-INJ-001"]
disabled = ["AG-SEC-002"]
[report]
format = "json"
color = "never"
score = true
[[suppress]]
path = 'tests\example.txt'
line = 23
rule = "AG-INJ-001"
reason = "This is only a training exercise."
""")
    assert policy.active(IDS) == {"AG-INJ-001"}
    assert policy.min_severity is Severity.LOW
    assert policy.fail_on is None and policy.score and not policy.gitignore
    assert policy.suppress[0].path == "tests/example.txt"
    assert policy.suppress[0].line == 23
    assert "training exercise" not in repr(policy)
    assert policy.format == "json" and policy.color == "never"
    assert policy.max_depth == 3 and policy.exclude == ("tests/*", "data")


@pytest.mark.parametrize(
    "content",
    [
        "scan=",
        "unknown = false",
        "scan = 4",
        "scan.excludes = 2",
        "scan.max_depth = true",
        "scan.max_depth = 0",
        "scan.max_depth = 65",
        "scan.max_files = 0",
        "scan.max_total_bytes = 300000000",
        "scan.max_file_bytes = -1",
        "scan.max_findings = 50000",
        "scan.fail_on = 5",
        "scan.min_severity = 'loud'",
        "scan.gitignore = 'yes'",
        "scan.exclude = [1]",
        "scan.exclude = ['!go']",
        "scan.exclude = ['../outside']",
        "scan.exclude = ['']",
        "rules.disabled = 'AG-INJ-001'",
        "rules.enabled = []",
        "rules.disabled = ['AG-NON-001']",
        "rules.enabled = ['UNKNOWN']",
        "rules.enabled = ['AG-INJ-001']\nrules.disabled = ['AG-INJ-001']",
        "rules.disabled = ['AG-INJ-001','AG-SEC-002']",
        "report.output = 'file'",
        "report.color = 'rainbow'",
        "report.format = 'html'",
        "report.score = 0",
        "suppress = {}",
        "suppress = [1]",
        "suppress = [{rule='AG-INJ-001',path='a'}]",
        "suppress = [{rule='AG-INJ-001',path='a',reason=' '}]",
        "suppress = [{rule='AG-SEC-002',path='*',reason='Training'}]",
        "suppress = [{rule='AG-SEC-002',path='a',reason='Demo',line=false}]",
        "suppress = [{rule='AG-SEC-002',path='C:/x',reason='Demo'}]",
        "suppress = [{rule='AG-SEC-002',path='/etc',reason='Demo'}]",
        "suppress = [{rule='AG-XYZ-001',path='a',reason='Demo'}]",
    ],
)
def test_reject_malformed_policy(content: str) -> None:
    with pytest.raises(AgentGuardError):
        parse(content.encode()).active(IDS)


@pytest.mark.parametrize("content", [b"\xff", b"#" * 65537])
def test_parse_limits(content: bytes) -> None:
    with pytest.raises(AgentGuardError):
        parse(content)


def test_policy_opt_out(tmp_path: Path) -> None:
    policy = tmp_path / "agentguard.toml"
    policy.write_bytes(b"x" * 70_000)
    with pytest.raises(AgentGuardError):
        load(tmp_path)
    assert load(tmp_path, ignore=True) == Settings()
    with pytest.raises(AgentGuardError):
        load(tmp_path, policy, ignore=True)
    with pytest.raises(AgentGuardError):
        load(tmp_path, tmp_path / "missing.toml")
