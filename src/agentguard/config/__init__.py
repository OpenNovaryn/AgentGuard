"""Strict project policy. No paths for writes, code, URLs or custom regular expressions."""

from __future__ import annotations

import tomllib
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from agentguard.engine.models import AgentGuardError, Severity
from agentguard.utils.files import input_path, read_bytes

FORMATS = ("terminal", "json", "sarif", "markdown")
DEFAULT_POLICY = """# AgentGuard by OpenNovaryn
[scan]
fail_on = "high"
min_severity = "info"
exclude = []
gitignore = true
max_file_bytes = 1048576
max_total_bytes = 67108864
max_files = 10000
max_depth = 32
max_findings = 2000

[rules]
# Omit enabled to run the entire catalog.
disabled = []

[report]
format = "terminal"
score = false
color = "auto"

# [[suppress]]
# rule = "AG-INJ-001"
# path = "training/example.md"
# line = 8
# reason = "Quoted text in a reviewed training example"
"""


@dataclass(frozen=True, slots=True)
class Suppression:
    rule: str
    path: str
    line: int | None
    reason: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class Settings:
    enabled: frozenset[str] | None = None
    disabled: frozenset[str] = frozenset()
    suppress: tuple[Suppression, ...] = ()
    fail_on: Severity | None = Severity.HIGH
    min_severity: Severity = Severity.INFO
    exclude: tuple[str, ...] = ()
    gitignore: bool = True
    max_file_bytes: int = 1_048_576
    max_total_bytes: int = 67_108_864
    max_files: int = 10_000
    max_depth: int = 32
    max_findings: int = 2_000
    format: str = "terminal"
    score: bool = False
    color: str = "auto"

    def __post_init__(self) -> None:
        for name, ceiling in {
            "max_file_bytes": 4_194_304,
            "max_total_bytes": 268_435_456,
            "max_files": 50_000,
            "max_depth": 64,
            "max_findings": 10_000,
        }.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise AgentGuardError(f"{name} must be an integer from 1 to {ceiling}.")
        if self.format not in FORMATS:
            raise AgentGuardError("Expected format terminal, json, markdown or sarif.")
        if self.color not in ("auto", "always", "never"):
            raise AgentGuardError("Expected color auto, always or never.")
        if type(self.gitignore) is not bool or type(self.score) is not bool:
            raise AgentGuardError("gitignore and score must be booleans.")
        if self.enabled is not None and (not self.enabled or self.enabled & self.disabled):
            raise AgentGuardError(
                "The enabled rule list must be nonempty and disjoint from disabled."
            )
        if len(self.exclude) > 256 or any(not valid_pattern(pattern) for pattern in self.exclude):
            raise AgentGuardError(
                "Invalid exclusion patterns. Check length, path and wildcard limits."
            )

    def active(self, catalog: Collection[str]) -> frozenset[str]:
        known = frozenset(catalog)
        selected = known if self.enabled is None else self.enabled
        if (selected | self.disabled | {s.rule for s in self.suppress}) - known:
            raise AgentGuardError("Unknown rule ID in policy. Use 'agentguard rules list'.")
        if not selected - self.disabled:
            raise AgentGuardError("Policy must leave at least one rule enabled.")
        return selected - self.disabled


def valid_pattern(value: str) -> bool:
    return (
        0 < len(value) <= 256
        and value.isprintable()
        and bool(value.strip(" /"))
        and value.count("*") <= 12
        and not value.startswith("!")
        and ".." not in PurePosixPath(value.replace("\\", "/")).parts
    )


def severity(value: str) -> Severity:
    try:
        return Severity(value.upper())
    except (ValueError, AttributeError) as exc:
        raise AgentGuardError("Expected severity info, low, medium, high or critical.") from exc


def threshold(value: str) -> Severity | None:
    return None if value == "off" else severity(value)


def _table(value: object, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - keys:
        raise AgentGuardError("Unknown policy key or invalid TOML table.")
    return value


def _strings(values: object) -> tuple[str, ...]:
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise AgentGuardError("Expected a list of strings in the project policy.")
    return tuple(values)


def _suppression(raw: object) -> Suppression:
    item = _table(raw, {"rule", "path", "line", "reason"})
    rule, path, line, reason = (item.get(key) for key in ("rule", "path", "line", "reason"))
    if (
        not isinstance(rule, str)
        or not isinstance(path, str)
        or not valid_pattern(path)
        or any(ch in path for ch in "*?[]:")
        or path.startswith(("/", "\\"))
        or str(PurePosixPath(path.replace("\\", "/"))) in {".", ".."}
        or (line is not None and (type(line) is not int or line < 1))
        or not isinstance(reason, str)
        or not reason.strip()
        or len(reason) > 500
    ):
        raise AgentGuardError(
            "Suppressions need a rule, exact relative path, reason and optional positive line."
        )
    return Suppression(rule, PurePosixPath(path.replace("\\", "/")).as_posix(), line, reason)


def parse(data: bytes) -> Settings:
    if len(data) > 65_536:
        raise AgentGuardError("Policy exceeds 64 KiB.")
    try:
        raw = tomllib.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError, OverflowError) as exc:
        raise AgentGuardError("Cannot parse project policy as UTF-8 TOML.") from exc
    _table(raw, {"scan", "rules", "report", "suppress"})
    scan = _table(
        raw.get("scan", {}),
        {
            "fail_on",
            "min_severity",
            "exclude",
            "gitignore",
            "max_file_bytes",
            "max_total_bytes",
            "max_files",
            "max_depth",
            "max_findings",
        },
    )
    rules = _table(raw.get("rules", {}), {"enabled", "disabled"})
    report = _table(raw.get("report", {}), {"format", "score", "color"})
    suppress = raw.get("suppress", [])
    if not isinstance(suppress, list) or len(suppress) > 256:
        raise AgentGuardError("Use at most 256 suppression tables.")
    return Settings(
        enabled=frozenset(_strings(rules["enabled"])) if "enabled" in rules else None,
        disabled=frozenset(_strings(rules.get("disabled", []))),
        suppress=tuple(_suppression(item) for item in suppress),
        fail_on=threshold(scan.pop("fail_on", "high")),
        min_severity=severity(scan.pop("min_severity", "info")),
        exclude=_strings(scan.pop("exclude", [])),
        **scan,
        **report,
    )


def load(root: Path, config: Path | None = None, *, ignore: bool = False) -> Settings:
    if ignore:
        if config is not None:
            raise AgentGuardError("Use either --config or --no-config.")
        return Settings()
    try:
        if config is None:
            path = root / "agentguard.toml"
            try:
                path.lstat()
            except FileNotFoundError:
                return Settings()
        else:
            path = input_path(config)
        return parse(read_bytes(path, 65_536))
    except (OSError, OverflowError) as exc:
        raise AgentGuardError(
            "Cannot safely read project policy. Check file type and size."
        ) from exc
