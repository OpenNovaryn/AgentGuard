# Configuration

`agentguard init` creates `agentguard.toml` without replacing an existing file. A directory scan looks for policy at its root; a single-file scan uses the file's parent. Use `--config PATH` to pick another policy, or `--no-config` to rely solely on built-in defaults when inspecting an untrusted checkout.

- `[scan]`: `fail_on` defaults to `"high"` (`"off"` disables the findings threshold). `min_severity` filters display only. `exclude` takes relative wildcard patterns; `gitignore` enables basic root ignore patterns. The size, byte, file, directory-depth and findings limits bound work.
- `[rules]`: omit `enabled` to include all bundled rules. Use `disabled` to turn off specific rule IDs.
- `[[suppress]]`: specify the exact project-relative path, rule ID, documented reason and an optional one-based line.
- `[report]`: choose terminal, JSON, SARIF or Markdown. An optional score starts at 100 and subtracts 25/10/4/1/0 per unique file and rule at critical/high/medium/low/info respectively, with a floor of zero. Empty or incomplete scans are not scored.

An exit status of 2 indicates invalid input, a bad output path or incomplete coverage. Use JSON to collect machine-readable coverage and run with `--verbose` for limited diagnostic locations in human reports. Output files are created only on explicit request and are never overwritten. Review all skipped input and do not upload a report from an untrusted checkout without reviewing its filenames.
