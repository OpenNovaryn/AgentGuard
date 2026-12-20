# AgentGuard by OpenNovaryn

![AgentGuard banner](assets/banner.svg)

[English](README.md) · [简体中文](docs/i18n/README.zh-CN.md) · [Español](docs/i18n/README.es.md) · [日本語](docs/i18n/README.ja.md) · [Tiếng Việt](docs/i18n/README.vi.md)

Local security checks for AI coding projects. Review agent instructions, MCP settings, skills, and GitHub Actions before giving tools access to your repository.

## Install and run

From this checkout, use Python 3.11 or newer. The first code block shows local commands; the second is an illustrative clean scan (timing varies). If activation is restricted, invoke the executables under `.venv` directly.

```sh
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install .
agentguard --version
agentguard scan .
agentguard scan . --no-config --fail-on high
agentguard scan . --format sarif --output agentguard-report.sarif
agentguard audit mcp ./config.json
agentguard audit skill ./skills/example
agentguard audit workflow ./.github/workflows
agentguard rules list
agentguard rules show AG-SEC-001
agentguard doctor
agentguard init
```

```text
OpenNovaryn / AgentGuard

Scanned 1 file(s); 0 finding(s) across 0 rule(s).
Severity: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0, INFO 0
Duration: 0.001 s
```

## What it checks

AgentGuard inspects instructions for Codex, Claude Code, Cursor, and GitHub Copilot, along with common MCP configurations, skill packages and workflows. It flags possible secrets, dangerous commands, suspicious instructions, agent settings, skill behavior, MCP permissions/settings, and workflow risks.

## Configuration and CI

Run `agentguard init` for a sample `agentguard.toml`. `--no-config` ignores project policy, which is recommended for untrusted changes. Formats: terminal, JSON, SARIF and Markdown. In CI, run `agentguard scan . --no-config --fail-on high`: exit 0 means no finding met the threshold, 1 means a finding met it, and 2 means an incomplete scan or error. Use `--fail-on off` for report-only runs.

**Existing projects:** use a reviewed baseline to fail CI only on new findings. Keep the baseline from a trusted branch or artifact, not the PR being scanned. See the [baseline guide](docs/configuration.md#reviewed-baselines).

```sh
agentguard scan . --no-config --fail-on off --save-baseline ../agentguard-baseline.json
agentguard scan . --no-config --baseline ../agentguard-baseline.json --fail-on high
```

## Privacy and limitations

Scanning runs offline without telemetry and does not execute scanned content. Reports omit source lines and credential values. Findings are heuristic: investigate false positives, check coverage, and never interpret a clean scan or score as certification. If a scan fails, try `agentguard doctor`, check the target path and run with `--verbose`.

[Configuration](docs/configuration.md) · [Contributing](CONTRIBUTING.md) · [Report a security issue](SECURITY.md) · [Roadmap](ROADMAP.md)

[MIT](LICENSE) · [OpenNovaryn](https://github.com/OpenNovaryn)
