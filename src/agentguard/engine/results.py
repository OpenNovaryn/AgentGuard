"""Separate coverage, presentation, and CI decisions."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from agentguard.config import Settings
from agentguard.engine.models import Finding, Mode, Severity

PENALTY = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass(slots=True)
class Coverage:
    files: int = 0
    bytes_read: int = 0
    entries: int = 0
    suppressed: int = 0
    skipped: Counter[str] = field(default_factory=Counter)
    errors: Counter[str] = field(default_factory=Counter)
    issues: list[tuple[str, str]] = field(default_factory=list)

    def problem(self, path: str, reason: str) -> None:
        """Use a sanitized relative path and a fixed reason. Bound diagnostic storage."""
        self.errors[reason] += 1
        if len(self.issues) < 20:
            self.issues.append((path, reason))


@dataclass(frozen=True, slots=True)
class Result:
    mode: Mode
    findings: tuple[Finding, ...]
    coverage: Coverage
    duration: float
    active: frozenset[str]
    settings: Settings = field(repr=False)

    baseline: frozenset[str] | None = field(default=None, repr=False)

    def is_existing(self, finding: Finding) -> bool:
        return self.baseline is not None and finding.fingerprint in self.baseline

    @property
    def new_findings(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if not self.is_existing(f))

    @property
    def visible(self) -> tuple[Finding, ...]:
        floor = self.settings.min_severity.rank
        return tuple(item for item in self.findings if item.rule.severity.rank >= floor)

    @property
    def exit_code(self) -> int:
        if self.coverage.errors:
            return 2
        threshold = self.settings.fail_on
        return int(
            threshold is not None
            and any(item.rule.severity.rank >= threshold.rank for item in self.new_findings)
        )

    @property
    def counts(self) -> dict[str, int]:
        counts = Counter(item.rule.severity for item in self.findings)
        return {level.value: counts[level] for level in reversed(Severity)}

    @property
    def triggered(self) -> int:
        return len({item.rule.id for item in self.findings})

    @property
    def score(self) -> int | None:
        if not self.settings.score or not self.coverage.files or self.coverage.errors:
            return None
        # Repeated copies of one signal in one file incur one penalty.
        signals = {(item.path, item.rule.id): item.rule.severity for item in self.findings}
        return max(0, 100 - sum(PENALTY[level] for level in signals.values()))
