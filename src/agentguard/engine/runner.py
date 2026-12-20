"""Coordinate policy, traversal, static rules, redaction and deterministic decisions."""

from collections.abc import Callable
from pathlib import Path
from time import perf_counter

from agentguard.config import Settings, load
from agentguard.engine.baseline import fingerprint
from agentguard.engine.models import Finding, Match, Mode
from agentguard.engine.results import Coverage, Result
from agentguard.engine.walk import documents
from agentguard.rules import Registry
from agentguard.scanners import builtins
from agentguard.scanners.structured import InvalidData
from agentguard.utils.display import display_path
from agentguard.utils.files import input_path

REGISTRY = builtins()


def scan(
    path: Path,
    *,
    mode: Mode = Mode.SCAN,
    settings: Settings | None = None,
    progress: Callable[[int], None] | None = None,
    registry: Registry = REGISTRY,
) -> Result:
    start = perf_counter()
    target = input_path(path)
    policy = settings or load(target if target.is_dir() else target.parent)
    catalog = registry.catalog
    active = policy.active(catalog.keys())
    suppress = {(entry.path, entry.rule, entry.line) for entry in policy.suppress}
    coverage = Coverage()
    findings: list[Finding] = []
    for doc in documents(target, mode, policy, coverage):
        if progress and coverage.files % 25 == 0:
            progress(coverage.files)
        safe_path = display_path(doc.path)
        seen: set[Match] = set()
        try:
            for match in registry.detect(doc, active):
                if match in seen:
                    continue
                seen.add(match)
                if (doc.path, match.rule_id, match.line) in suppress or (
                    doc.path,
                    match.rule_id,
                    None,
                ) in suppress:
                    coverage.suppressed += 1
                    continue
                if len(findings) == policy.max_findings:
                    coverage.problem(safe_path, "finding_limit")
                    break
                findings.append(
                    Finding(
                        catalog[match.rule_id],
                        safe_path,
                        match.line,
                        fingerprint(match.rule_id, doc.path, match.line),
                    )
                )
        except InvalidData:
            coverage.problem(safe_path, "invalid_or_unsupported_structure")
        if coverage.errors["finding_limit"]:
            break
    findings.sort(key=lambda f: (-f.rule.severity.rank, f.path, f.line, f.rule.id))
    return Result(mode, tuple(findings), coverage, perf_counter() - start, active, policy)
