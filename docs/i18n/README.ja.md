# AgentGuard by OpenNovaryn

![AgentGuard banner](../../assets/banner.svg)

[English](../../README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [日本語](README.ja.md) · [Tiếng Việt](README.vi.md)

AI コーディング向けのローカルセキュリティ検査ツールです。リポジトリへのアクセスを許可する前に、エージェントの指示、MCP 設定、スキル、GitHub Actions のワークフローを確認できます。

## インストールと実行

このリポジトリの作業ディレクトリで Python 3.11 以降を使用してください。最初のブロックは実行例、次のブロックは検出なしの場合の出力例です。仮想環境を有効化できない場合は、`.venv` 内の実行ファイルを直接起動してください。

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

## 検査対象

Codex、Claude Code、Cursor、GitHub Copilot の指示ファイルと、一般的な MCP 設定、スキル、ワークフローを検査します。認証情報の露出、危険なコマンド、不審な指示、エージェント設定、スキルの動作、MCP の権限や設定、CI のリスクを検出します。

## 設定と CI

`agentguard init` でサンプルの `agentguard.toml` を作成できます。信頼していない変更を調べる場合は `--no-config` でプロジェクトのポリシーを無効にします。形式は端末用テキスト、JSON、SARIF、Markdown です。CI では `agentguard scan . --no-config --fail-on high` を実行できます。終了コードは、しきい値未満が 0、到達が 1、検査未完了またはエラーが 2 です。レポートの生成だけなら `--fail-on off` を指定します。

**既存のプロジェクト:** レビュー済みのベースラインを使うと、新しい検出だけで CI を失敗させられます。ベースラインは検査対象の PR ではなく、信頼できるブランチや成果物から取得してください。[ベースラインのガイド](../configuration.md#reviewed-baselines)を参照してください。

```sh
agentguard scan . --no-config --fail-on off --save-baseline ../agentguard-baseline.json
agentguard scan . --no-config --baseline ../agentguard-baseline.json --fail-on high
```

## プライバシーと制約

検査はオフラインで動作し、テレメトリを送信せず、対象のファイルも実行しません。レポートにソース行や認証情報の値は載りません。検出結果と検査範囲は人が確認してください。検出なしや高得点でも安全性は保証されません。エラー時は `agentguard doctor` とパスを確認し、`--verbose` を試してください。

[設定ガイド](../configuration.md) · [開発に参加](../../CONTRIBUTING.md) · [脆弱性の報告](../../SECURITY.md) · [ロードマップ](../../ROADMAP.md)

[MIT](../../LICENSE) · [OpenNovaryn](https://github.com/OpenNovaryn)
