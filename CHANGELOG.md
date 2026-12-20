# Changelog

## 0.2.0

- Save and compare reviewed baselines so CI can gate new findings without hiding existing ones.
- Show new/existing findings in terminal, JSON, SARIF and Markdown output.
- Store only bounded fingerprint snapshots and reject invalid or incomplete baselines.
- Document trusted-branch usage and snapshot limitations in all five READMEs.

## 0.1.0

- Local-first scanning for agent instructions, configurations, MCP files, skills and GitHub Actions.
- Bundled heuristic rules, configurable limits, justified suppressions and a separate CI threshold.
- Terminal, JSON, SARIF and Markdown output, focused audits and a safe configuration initializer.
- Offline operation without telemetry or execution of scanned files.
