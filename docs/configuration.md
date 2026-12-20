# Configuration

`agentguard init` creates `agentguard.toml` without replacing an existing file. A directory scan looks for policy at its root; a single-file scan uses the file's parent. Use `--config PATH` to pick another policy, or `--no-config` to rely solely on built-in defaults when inspecting an untrusted checkout.

- `[scan]`: `fail_on` defaults to `"high"` (`"off"` disables the findings threshold). `min_severity` filters display only. `exclude` takes relative wildcard patterns; `gitignore` enables basic root ignore patterns. The size, byte, file, directory-depth and findings limits bound work.
- `[rules]`: omit `enabled` to include all bundled rules. Use `disabled` to turn off specific rule IDs.
- `[[suppress]]`: specify the exact project-relative path, rule ID, documented reason and an optional one-based line.
- `[report]`: choose terminal, JSON, SARIF or Markdown. An optional score starts at 100 and subtracts 25/10/4/1/0 per unique file and rule at critical/high/medium/low/info respectively, with a floor of zero. Empty or incomplete scans are not scored.

An exit status of 2 indicates invalid input, a bad output path or incomplete coverage. Use JSON to collect machine-readable coverage and run with `--verbose` for limited diagnostic locations in human reports. Output files are created only on explicit request and are never overwritten. Review all skipped input and do not upload a report from an untrusted checkout without reviewing its filenames.


## Reviewed baselines

Start on a trusted revision, review the full scan report, and save a snapshot
with the same root, policy, and exclusions you intend to use in CI:

```sh
agentguard scan . --no-config --fail-on off --save-baseline ../agentguard-baseline.json
agentguard scan . --no-config --baseline ../agentguard-baseline.json --fail-on high
```

Without a baseline, the exit threshold still applies to all findings. With a
baseline, reports still show existing and new findings (subject to the display
filter), but only new findings can trigger exit 1. Invalid baselines and
incomplete scans still return exit 2. The capture command refuses to write an
incomplete scan or overwrite any file; pass `--fail-on off` at capture time
if the snapshot intentionally contains findings above your normal threshold.

The JSON snapshot stores only opaque fingerprints. Each identifies a rule,
project-relative filename, and line number; it contains no file contents,
literal paths, or detected secrets. Moving a finding or renaming its file may
flag it as new; a different finding of the same rule on the same line in the
same file can be treated as existing. Use a regular full scan when auditing
the whole project or updating the baseline. A baseline is not a fix.

Keep the file outside the scanned workspace, preferably checked out separately
from a protected branch or stored as a trusted build artifact. Do not accept
baselines from a PR under review or let PR code regenerate them. JSON
reports add a `baseline` summary and a per-finding `baseline_status`.
SARIF reports use `baselineState`; terminal and Markdown add visible labels.
