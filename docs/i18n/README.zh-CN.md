# AgentGuard by OpenNovaryn

![AgentGuard banner](../../assets/banner.svg)

[English](../../README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [日本語](README.ja.md) · [Tiếng Việt](README.vi.md)

面向 AI 编程项目的本地安全检查工具。在授权工具访问仓库之前，先检查代理指令、MCP 配置、技能包和 GitHub Actions 工作流。

## 安装与使用

需要 Python 3.11 或更高版本。请在项目目录执行第一段命令。第二段是无告警的示例输出，耗时因机器而异。如果系统限制激活虚拟环境，可直接调用 `.venv` 中的可执行文件。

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

## 检查范围

检查 Codex、Claude Code、Cursor 和 GitHub Copilot 的指令文件，以及常见的 MCP 配置、技能包和工作流。报告可能的密钥泄露、危险命令、可疑指令、代理设置、技能行为、MCP 权限与设置和工作流风险。

## 配置与持续集成

运行 `agentguard init` 生成示例 `agentguard.toml`。扫描不可信的修改时，建议用 `--no-config` 忽略项目策略。支持终端、JSON、SARIF 和 Markdown。CI 可运行 `agentguard scan . --no-config --fail-on high`：退出码 0 表示未达到阈值，1 表示有告警达到阈值，2 表示扫描不完整或出错。仅生成报告时使用 `--fail-on off`。

**现有项目：**使用经过审查的基线，让 CI 只因新增问题而失败。请从可信分支或构建产物获取基线，不要使用被扫描的 PR 所提供的基线。参见[基线指南](../configuration.md#reviewed-baselines)。

```sh
agentguard scan . --no-config --fail-on off --save-baseline ../agentguard-baseline.json
agentguard scan . --no-config --baseline ../agentguard-baseline.json --fail-on high
```

## 隐私与局限

扫描离线运行，不收集遥测数据，也不执行被扫描的内容。报告不输出源文件行或密钥值。结果仅是启发式判断，请人工复核误报与扫描范围；无告警或高分不代表通过安全认证。出错时可运行 `agentguard doctor`、检查路径并加上 `--verbose`。

[配置说明](../configuration.md) · [参与贡献](../../CONTRIBUTING.md) · [报告安全问题](../../SECURITY.md) · [路线图](../../ROADMAP.md)

[MIT](../../LICENSE) · [OpenNovaryn](https://github.com/OpenNovaryn)
