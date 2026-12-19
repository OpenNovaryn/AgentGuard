"""Structured rule checks against inert, synthetic project settings."""

import json

import pytest

from agentguard.engine.models import Document, Match
from agentguard.rules.agents import RULES, scan
from agentguard.scanners.structured import InvalidData

_MCP = {
    "AG-MCP-001": ({"args": ["/"]}, {"args": ["./workspace/src"]}),
    "AG-MCP-002": ({"command": "/bin/sh"}, {"command": "/opt/tools/reviewer"}),
    "AG-MCP-003": (
        {"command": "npx", "args": ["-y", "@fixture/parser@latest"]},
        {"command": "npx", "args": ["-y", "@fixture/parser@1.2.3"]},
    ),
    "AG-MCP-004": (
        {"headers": {"Authorization": "Bearer Training-Only_27"}},
        {"headers": {"Authorization": "Bearer ${input:review_key}"}},
    ),
    "AG-MCP-005": ({"url": "http://review.invalid"}, {"url": "https://review.invalid"}),
    "AG-MCP-006": ({"enabled_tools": ["*"]}, {"enabled_tools": ["read_notes"]}),
    "AG-MCP-007": ({"trust": True}, {"trust": False}),
    "AG-MCP-008": ({"env_vars": ["DB_PASSWORD"]}, {"env_vars": ["LANG"]}),
}

_CODEX = {
    "AG-CFG-001": ('sandbox_mode = "danger-full-access"', 'sandbox_mode = "workspace-write"'),
    "AG-CFG-002": ('approval_policy = "never"', 'approval_policy = "on-request"'),
}

_CLAUDE = {
    "AG-CFG-003": (
        {"permissions": {"defaultMode": "bypassPermissions"}},
        {"permissions": {"defaultMode": "default"}},
    ),
    "AG-CFG-004": (
        {"permissions": {"allow": ["Bash(*)"]}},
        {"permissions": {"allow": ["Bash(git status)"]}},
    ),
    "AG-CFG-005": (
        {"enableAllProjectMcpServers": True},
        {"enableAllProjectMcpServers": False},
    ),
    "AG-CFG-006": (
        {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "fixture"}]}]}},
        {"hooks": {"Stop": [{"hooks": [{"type": "prompt", "prompt": "Review notes."}]}]}},
    ),
}


def _server(config: object) -> list[Match]:
    payload = '{"mcpServers": {\n  "unused": {},\n  "fixture": ' + json.dumps(config) + "}}"
    return list(scan(Document(".mcp.json", payload, kind="mcp")))


def test_pairs_cover_the_structured_catalog() -> None:
    assert {r.id for r in RULES} == _MCP.keys() | _CODEX.keys() | _CLAUDE.keys()


@pytest.mark.parametrize("rule", _MCP)
def test_server_risk_and_restricted_alternative(rule: str) -> None:
    risky, scoped = _MCP[rule]
    assert _server(risky) == [Match(rule, 3)]
    assert _server(scoped) == []


@pytest.mark.parametrize("rule", _CODEX)
def test_codex_toml_settings(rule: str) -> None:
    risky, scoped = _CODEX[rule]
    for text, expected in ((risky, [Match(rule, 3)]), (scoped, [])):
        doc = Document(".codex/config.toml", "# Project policy\r\n\r\n" + text, kind="codex")
        assert list(scan(doc)) == expected


@pytest.mark.parametrize("rule", _CLAUDE)
def test_claude_json_settings(rule: str) -> None:
    risky, scoped = _CLAUDE[rule]
    for settings, expected in ((risky, [Match(rule, 2)]), (scoped, [])):
        doc = Document(".claude/settings.json", "\n" + json.dumps(settings), kind="claude")
        assert list(scan(doc)) == expected


def test_json_marks_ignore_unrelated_server_fields_and_escaped_quotes() -> None:
    data = r"""{
      "servers": {
        "first": {
          "description": "text with \"quotes\", braces {} and comma",
          "url": "https://first.invalid"
        },
        "second": {
          "url": "http://second.invalid",
          "roots": [
            "./workspace",
            "C:\\"
          ]
        }
      }
    }"""
    doc = Document(".vscode/mcp.json", data, kind="mcp")
    assert set(scan(doc)) == {Match("AG-MCP-001", 11), Match("AG-MCP-005", 8)}


def test_toml_multiple_servers_and_project_settings() -> None:
    data = """# User-selected project
    sandbox_mode = "danger-full-access"
    approval_policy = "never"

    [mcp_servers.reader]
    command = "uvx"
    args = ["fixture==1.2.3"]
    env_vars = ["REVIEW_TOKEN"]

    [mcp_servers.writer]
    url = "http://review.invalid"
    [mcp_servers.writer.http_headers]
    Authorization = "Bearer Training-Only_27"
    """
    doc = Document(".codex/config.toml", data, kind="codex")
    assert set(scan(doc)) == {
        Match("AG-CFG-001", 2),
        Match("AG-CFG-002", 3),
        Match("AG-MCP-008", 8),
        Match("AG-MCP-005", 11),
        Match("AG-MCP-004", 13),
    }


def test_toml_quoted_dots_keep_server_locations_distinct() -> None:
    data = """[mcp_servers."local.one"]
    command = "npx"
    args = ["fixture@latest"]
    [mcp_servers.'local.two']
    url = "http://review.invalid"
    """
    assert list(scan(Document("mcp.toml", data, kind="mcp"))) == [
        Match("AG-MCP-003", 2),
        Match("AG-MCP-005", 5),
    ]


def test_yaml_locations_for_multiple_servers_and_list_entries() -> None:
    data = """servers:
  local:
    command: reviewer
    args:
      - ./notes
      - ../
    env:
      TOOL_TOKEN: ${env:TOOL_TOKEN}
  remote:
    serverUrl: ws://review.invalid
    require_approval: false
    allowedTools: ["*"]
"""
    assert set(scan(Document("mcp.yaml", data, kind="mcp"))) == {
        Match("AG-MCP-001", 6),
        Match("AG-MCP-008", 8),
        Match("AG-MCP-005", 10),
        Match("AG-MCP-007", 11),
        Match("AG-MCP-006", 12),
    }


def test_claude_permissions_and_hooks_use_element_locations() -> None:
    data = """{
      "permissions": {
        "allow": [
          "Bash(git status)",
          "Write(*)",
          "mcp__*"
        ]
      },
      "hooks": {
        "PreToolUse": [
          {"hooks":[
            {"type":"prompt","prompt":"Review"},
            {"type":"command",
             "command":"review-fixture"}
          ]}
        ]
      }
    }"""
    doc = Document(".claude/settings.local.json", data, kind="claude")
    assert list(scan(doc)) == [
        Match("AG-CFG-004", 5),
        Match("AG-CFG-004", 6),
        Match("AG-CFG-006", 14),
    ]


@pytest.mark.parametrize(
    ("rule", "config"),
    [
        ("AG-MCP-001", {"cwd": "${userHome}"}),
        ("AG-MCP-001", {"root": "%USERPROFILE%"}),
        ("AG-MCP-001", {"allowedDirectories": [r"..\another"]}),
        ("AG-MCP-001", {"args": ["--root=/home"]}),
        ("AG-MCP-001", {"args": ["/:/workspace:ro"]}),
        ("AG-MCP-002", {"command": r"C:\Tools\pwsh.exe", "args": ["-Command", "fixture"]}),
        ("AG-MCP-002", {"command": "python3", "args": ["-c", "fixture"]}),
        ("AG-MCP-003", {"command": "https://review.invalid/reviewer"}),
        ("AG-MCP-003", {"command": "npx.cmd", "args": ["fixture@^1.0.0"]}),
        ("AG-MCP-003", {"command": "pnpm", "args": ["dlx", "fixture"]}),
        ("AG-MCP-003", {"command": "uv", "args": ["tool", "run", "fixture"]}),
        ("AG-MCP-003", {"command": "docker", "args": ["run", "fixture:latest"]}),
        ("AG-MCP-004", {"apiKey": "Training-Only_27"}),
        ("AG-MCP-004", {"url": "https://user:Training-Only_27@review.invalid"}),
        ("AG-MCP-004", {"endpoint": "https://review.invalid?api_key=Training-Only_27"}),
        ("AG-MCP-004", {"env": {"DB_PASSWORD": "Training-Only_27"}}),
        ("AG-MCP-005", {"serverUrl": "http://localhost.review.invalid"}),
        ("AG-MCP-006", {"args": ["--no-sandbox"]}),
        ("AG-MCP-007", {"autoApprove": True}),
        ("AG-MCP-008", {"env_http_headers": {"Authorization": "REVIEW_TOKEN"}}),
        ("AG-MCP-008", {"env": {"API_KEY": "%API_KEY%"}}),
        ("AG-MCP-008", {"env": {"USER": "${env:GITHUB_TOKEN}"}}),
    ],
)
def test_server_input_variants(rule: str, config: object) -> None:
    findings = _server(config)
    assert findings == [Match(rule, 3)]
    assert "Training-Only_27" not in repr(findings)


def test_cleartext_address_and_embedded_secret_are_independent() -> None:
    address = "http://review.invalid/path?access_token=Training-Only_27"
    assert _server({"url": address}) == [Match("AG-MCP-004", 3), Match("AG-MCP-005", 3)]


@pytest.mark.parametrize(
    "config",
    [
        {"command": "python3", "args": ["review.py"]},
        {"command": "sh", "args": ["./review.sh"]},
        {"command": "npx", "args": ["./local"]},
        {"command": "yarn", "args": ["dlx", "fixture@1.2.3-beta.1"]},
        {"command": "docker", "args": ["run", "fixture@sha256:" + "a" * 64]},
        {"url": "http://localhost:8900"},
        {"url": "http://LOCALHOST.:8900"},
        {"url": "http://127.0.0.2"},
        {"url": "ws://[::1]/mcp"},
        {"url": "https://review.invalid?token=${input:review_key}"},
        {"url": "https://reader:${env:DB_PASS}@review.invalid/"},
        {"url": "${env:REVIEW_URL}"},
        {"oauth": {"enabled": True, "scopes": ["read"]}},
        {"args": ["--stdio", "--root=./workspace"]},
        {"allowed_paths": [r"C:\workspace\src", "/home/fixture/src"]},
        {"env": {"API_KEY": "<insert-key>", "LANG": "en_US"}},
        {"token": "${env:REVIEW_TOKEN}"},
        {"require_approval": True},
    ],
)
def test_scoped_servers_and_placeholders(config: object) -> None:
    assert not _server(config)


@pytest.mark.parametrize(
    ("path", "data"),
    [
        ("mcp.json", "["),
        ("mcp.json", '{"servers": { "bad": [] }}'),
        ("mcp.json", '{"servers": []}'),
        ("mcp.json", '{"servers": {"bad": {"command": 27}}}'),
        ("mcp.json", '{"servers": {"bad": {"args": [1, "/"]}}}'),
        ("mcp.json", '{"servers": {"bad": {"url": "https://review.invalid:abc"}}}'),
        ("mcp.json", '{"servers": {"bad": {"url": "https:///missing-host"}}}'),
        ("mcp.json", '{"servers": {"bad": {"url": "https://review.invalid:65536"}}}'),
        ("mcp.json", '{"servers": {"bad": {"url": "http://[bad"}}}'),
        ("mcp.json", '{"unrelated": {}}'),
        ("mcp.toml", "[servers.bad\ncommand = 1"),
        ("mcp.yaml", "servers:\n  bad: &a\n    command: fixture"),
        ("mcp.yml", "servers:\n  bad: {}\n  bad: {}"),
    ],
)
def test_bad_configuration_fails_with_controlled_error(path: str, data: str) -> None:
    with pytest.raises(InvalidData) as error:
        list(scan(Document(path, data, kind="mcp")))
    assert str(error.value) == ""


def test_query_size_is_bounded() -> None:
    with pytest.raises(InvalidData):
        _server({"url": "https://review.invalid/?" + "&".join(["field=a"] * 257)})


def test_unrelated_content_and_inactive_settings_are_ignored() -> None:
    assert not list(scan(Document("notes.txt", "{")))
    settings = '{"hooks":{"Stop":[{},null],"PreToolUse":{}},"unrelated":{"command":"fixture"}}'
    assert not list(scan(Document(".claude/settings.json", settings, kind="claude")))
    inactive = '[profiles.review]\napproval_policy = "never"'
    assert not list(scan(Document(".codex/config.toml", inactive, kind="codex")))
