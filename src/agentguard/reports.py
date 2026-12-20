"""Reports expose only fixed rule metadata and sanitized relative locations."""

import json
from urllib.parse import quote

from agentguard.engine.models import Finding, Rule, Severity
from agentguard.engine.results import Result

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def rule_data(rule: Rule) -> dict[str, str]:
    return {
        "id": rule.id,
        "title": rule.title,
        "severity": rule.severity.value,
        "confidence": rule.confidence.value,
        "category": rule.category,
        "description": rule.description,
        "remediation": rule.remediation,
    }


def sarif_result(finding: Finding) -> dict[str, object]:
    rank = finding.rule.severity.rank
    return {
        "ruleId": finding.rule.id,
        "level": "error"
        if rank >= Severity.HIGH.rank
        else "warning"
        if rank >= Severity.MEDIUM.rank
        else "note",
        "message": {"text": finding.rule.evidence},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(finding.path, safe="/")},
                    "region": {"startLine": finding.line},
                }
            }
        ],
    }


def render(result: Result, fmt: str, version: str, *, verbose: bool = False) -> str:
    coverage = result.coverage
    visible = result.visible
    if fmt == "json":
        data = {
            "schema_version": 1,
            "mode": result.mode.value,
            "exit_code": result.exit_code,
            "score": result.score,
            "summary": {
                "files": coverage.files,
                "rules_enabled": len(result.active),
                "rules_triggered": result.triggered,
                "severity": result.counts,
            },
            "coverage": {
                "bytes_read": coverage.bytes_read,
                "entries": coverage.entries,
                "suppressed": coverage.suppressed,
                "skipped": dict(coverage.skipped),
                "errors": dict(coverage.errors),
                "issues": [{"path": p, "reason": reason} for p, reason in coverage.issues],
            },
            "findings": [
                {
                    **rule_data(f.rule),
                    "path": f.path,
                    "line": f.line,
                    "evidence": f.rule.evidence,
                    **(
                        {"baseline_status": "existing" if result.is_existing(f) else "new"}
                        if result.baseline is not None
                        else {}
                    ),
                }
                for f in visible
            ],
        }
        if result.baseline is not None:
            new = len(result.new_findings)
            data["baseline"] = {"new": new, "existing": len(result.findings) - new}
        return json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    if fmt == "sarif":
        rules = {f.rule.id: f.rule for f in visible}
        return (
            json.dumps(
                {
                    "$schema": SARIF_SCHEMA,
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {
                                "driver": {
                                    "name": "OpenNovaryn AgentGuard",
                                    "version": version,
                                    "rules": [
                                        {
                                            "id": r.id,
                                            "shortDescription": {"text": r.title},
                                            "help": {"text": r.remediation},
                                        }
                                        for _, r in sorted(rules.items())
                                    ],
                                }
                            },
                            "invocations": [
                                {
                                    "executionSuccessful": result.exit_code != 2,
                                    "exitCode": result.exit_code,
                                }
                            ],
                            "results": [
                                {
                                    **sarif_result(f),
                                    **(
                                        {
                                            "baselineState": "unchanged"
                                            if result.is_existing(f)
                                            else "new"
                                        }
                                        if result.baseline is not None
                                        else {}
                                    ),
                                }
                                for f in visible
                            ],
                        }
                    ],
                },
                ensure_ascii=True,
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
    markdown = fmt == "markdown"
    lines = ["# AgentGuard scan" if markdown else "OpenNovaryn / AgentGuard"]
    lines += [
        "",
        f"Scanned {coverage.files} file(s); {len(result.findings)} finding(s) across {result.triggered} rule(s).",
        "Severity: " + ", ".join(f"{key} {value}" for key, value in result.counts.items()),
    ]
    if not markdown:
        lines.append(f"Duration: {result.duration:.3f} s")
    if result.baseline is not None:
        new = len(result.new_findings)
        lines.append(
            f"Baseline: {new} new, {len(result.findings) - new} existing. "
            "Only new findings count toward the exit threshold."
        )
    if len(visible) < len(result.findings):
        lines.append(
            f"Display filter shows {len(visible)} finding(s); it does not affect exit status."
        )
    if coverage.errors:
        lines.append(
            "Scan incomplete: " + ", ".join(f"{k}={v}" for k, v in sorted(coverage.errors.items()))
        )
    if coverage.skipped:
        lines.append(
            "Skipped: " + ", ".join(f"{k}={v}" for k, v in sorted(coverage.skipped.items()))
        )
    if result.score is not None:
        lines.append(f"Heuristic score: {result.score}/100 (not a security guarantee).")
    if verbose:
        lines += [f"Bytes read: {coverage.bytes_read}; suppressed: {coverage.suppressed}."]
        for path, reason in coverage.issues:
            lines.append(f"  {quote(path, safe='/') if markdown else path}: {reason}")
    for f in visible:
        path = quote(f.path, safe="/") if markdown else f.path
        label = f"{f.rule.severity.value} {f.rule.id}: {f.rule.title}"
        if result.baseline is not None:
            label += " [existing]" if result.is_existing(f) else " [new]"
        lines.extend(
            [
                "",
                f"## {label}" if markdown else label,
                f"  {path}:{f.line}",
                f"  {f.rule.remediation}",
            ]
        )
    return "\n".join(lines) + "\n"
