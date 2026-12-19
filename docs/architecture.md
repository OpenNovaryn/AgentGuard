# Architecture and threat model

The CLI validates its arguments and policy, then invokes the scan engine. The engine applies bounded file traversal, classifies candidate documents, runs bundled detectors, and turns matches into a list of rule IDs and sanitized relative paths. Reports never serialize document bodies. Project files and settings are data, not instructions; project policy may suppress true findings, so use `--no-config` on untrusted changes.

The scanner does not start tools or MCP servers, perform network checks, validate credentials, or sandbox other programs. Credential-shaped path segments and control characters are handled before reporting, but arbitrary sensitive names are not recognizable as secrets. Treat reports as potentially sensitive. Symlinks, ordinary hard-linked regular files and Windows reparse points are not scanned. Do not rely on the tool for actively mutating workspaces or as the sole boundary protecting secrets from a hostile local process.

## Compatibility

| Input | Coverage |
| --- | --- |
| Codex, Claude Code, Cursor and GitHub Copilot | Recognized instruction files and selected common configuration patterns |
| MCP and skills | Recognized local JSON, TOML or YAML configuration where applicable; skill instructions and related local files |
| GitHub Actions | Local YAML policy checks for selected workflow patterns |
| Generic repositories | Supported text and configuration files under the configured limits |

The scan is a heuristic review, not an exhaustive audit. It cannot reason about dynamically generated configuration, runtime permissions, credential validity or behavior on remote hosts.
