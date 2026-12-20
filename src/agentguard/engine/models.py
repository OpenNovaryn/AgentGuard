"""Immutable records crossing the boundary between untrusted inputs and reports."""

from dataclasses import dataclass, field
from enum import StrEnum


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return tuple(Severity).index(self)


class Confidence(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class Mode(StrEnum):
    SCAN = "scan"
    MCP = "mcp"
    SKILL = "skill"
    WORKFLOW = "workflow"


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    severity: Severity
    confidence: Confidence
    description: str
    remediation: str
    evidence: str

    @property
    def category(self) -> str:
        return self.id.split("-")[1]


@dataclass(frozen=True, slots=True)
class Document:
    """Short-lived input. Never serialize or include file bodies in diagnostics."""

    path: str = field(repr=False)
    text: str = field(repr=False)
    is_skill: bool = False
    executable: bool = False
    binary: bool = False
    kind: str = "text"


@dataclass(frozen=True, slots=True)
class Match:
    """The only information a detector may return about a source location."""

    rule_id: str
    line: int


@dataclass(frozen=True, slots=True)
class Finding:
    rule: Rule
    path: str
    line: int
    fingerprint: str = field(default="", repr=False, compare=False)


class AgentGuardError(Exception):
    """Expected failure with a fixed, safe-to-display public message."""
