"""Selected GitHub Actions checks. Interpret only the required YAML structure."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from agentguard.engine.models import Confidence, Document, Match, Rule, Severity
from agentguard.scanners.structured import InvalidData, Key, Parsed, parse

RULES: tuple[Rule, ...] = (
    Rule(
        "AG-CI-001",
        "Broad workflow write access",
        Severity.MEDIUM,
        Confidence.HIGH,
        "A workflow or job requests all writes or multiple write scopes.",
        "Start with read-only contents and grant individual scopes only on the job that needs them.",
        "Broad workflow permissions",
    ),
    Rule(
        "AG-CI-002",
        "Event value in shell source",
        Severity.HIGH,
        Confidence.HIGH,
        "An expression inserts potentially untrusted event or input text directly into a run step.",
        "Use an intermediate environment variable and quote it in the shell. Validate the value for its use.",
        "Untrusted expression in run",
    ),
    Rule(
        "AG-CI-003",
        "Mutable action reference",
        Severity.MEDIUM,
        Confidence.HIGH,
        "A remote action or reusable workflow lacks a full commit pin, or an image lacks a digest.",
        "Review and pin actions to a full commit SHA and container images to a verified digest.",
        "Remote uses reference without a full revision",
    ),
    Rule(
        "AG-CI-004",
        "Secrets in logging or script text",
        Severity.HIGH,
        Confidence.MEDIUM,
        "A script may print credentials, expand them into script source or serialize the secret context.",
        "Avoid dumping contexts, disable shell tracing and pass only needed secrets via protected inputs.",
        "Secret expression or sensitive log reference [REDACTED]",
    ),
    Rule(
        "AG-CI-005",
        "Privileged trigger with sensitive operations",
        Severity.HIGH,
        Confidence.MEDIUM,
        "A privileged follow-up or pull request workflow requests writes, references secrets or selects untrusted code.",
        "Separate untrusted tests from privileged work. Avoid checking out pull request code in a privileged job.",
        "Privileged event combined with writes, credentials or untrusted checkout",
    ),
    Rule(
        "AG-CI-006",
        "Event value in inline JavaScript",
        Severity.HIGH,
        Confidence.HIGH,
        "An inline script action interpolates an untrusted expression into executable JavaScript.",
        "Read the event from the action context or a validated environment variable at runtime.",
        "Untrusted expression in github-script source",
    ),
)

# Bound each expression. An expression can incorporate values through a function.
_EVENT = re.compile(
    r"\$\{\{[^{}]{0,512}?\b(?:inputs[.\[]|github\.(?:head_ref\b|event(?:\."
    r"(?:issue|pull_request|comment|review|discussion|head_commit|commits|inputs|client_payload|ref)"
    r"\b|\[)))",
    re.I,
)
_SECRET = re.compile(r"\$\{\{[^{}]{0,512}?\bsecrets(?:[.\[]|\s*\))", re.I)
_LOG = re.compile(r"\b(?:echo|print|printf|write-host|write-output|console\.log)\b", re.I)
_ENV = re.compile(r"\$(?:env:|\{)?([a-z_]\w*)", re.I)
_ACTION_PIN = re.compile(r"@[a-f0-9]{40}$", re.I)
_IMAGE_PIN = re.compile(r"@sha256:[a-f0-9]{64}$", re.I)
_PRIVILEGED = {"pull_request_target", "workflow_run"}


def _permissions(value: object) -> int:
    if value == "write-all":
        return 2
    if isinstance(value, dict):
        return sum(v == "write" for v in value.values())
    return 0


def _pinned(reference: str) -> bool:
    if reference.startswith("./"):
        return True
    if reference.startswith("docker://"):
        return bool(_IMAGE_PIN.search(reference))
    return bool(_ACTION_PIN.search(reference))


def _secrets(value: object) -> set[str]:
    if not isinstance(value, dict):
        return set()
    return {k for k, v in value.items() if isinstance(v, str) and _SECRET.search(v)}


def _trigger(value: object) -> bool:
    if isinstance(value, str):
        return value in _PRIVILEGED
    return isinstance(value, (dict, list)) and any(
        isinstance(name, str) and name in _PRIVILEGED for name in value
    )


def _script_lines(script: str, base: int, source: list[str]) -> Iterator[tuple[int, str]]:
    # Block scalars have a header on the key line. Folded blocks may have fewer
    # logical than physical lines, so locations for folded content are approximate.
    header = source[base - 1].partition(":")[2].lstrip() if base <= len(source) else ""
    offset = int(header.startswith(("|", ">")))
    for i, line in enumerate(script.splitlines()):
        yield min(len(source), base + offset + i), line


def _step(
    step: dict[str, Any],
    path: Key,
    parsed: Parsed,
    source: list[str],
    variables: set[str],
) -> Iterator[Match]:
    ref = step.get("uses")
    inputs = step.get("with")
    if isinstance(ref, str):
        if not _pinned(ref):
            yield Match("AG-CI-003", parsed.line(*path, "uses"))
        if ref.casefold().startswith("actions/github-script@") and isinstance(inputs, dict):
            js = inputs.get("script")
            if isinstance(js, str) and _EVENT.search(js):
                yield Match("AG-CI-006", parsed.line(*path, "with", "script"))
    run = step.get("run")
    if not isinstance(run, str):
        return
    sensitive = variables | _secrets(step.get("env"))
    for line_no, line in _script_lines(run, parsed.line(*path, "run"), source):
        if _EVENT.search(line):
            yield Match("AG-CI-002", line_no)
        if _SECRET.search(line) or (
            sensitive and _LOG.search(line) and sensitive.intersection(_ENV.findall(line))
        ):
            yield Match("AG-CI-004", line_no)


def scan(doc: Document) -> Iterator[Match]:
    if doc.kind != "workflow":
        return
    parsed = parse(doc.text, ".yaml")
    data = parsed.data
    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        raise InvalidData
    source = doc.text.splitlines()
    writes = _permissions(data.get("permissions"))
    if writes >= 2:
        yield Match("AG-CI-001", parsed.line("permissions"))
    privileged = _trigger(data.get("on"))
    sensitive = bool(writes or _SECRET.search(doc.text))
    global_env = _secrets(data.get("env"))
    for name, job in jobs.items():
        if not isinstance(job, dict):
            raise InvalidData
        key = ("jobs", name)
        grants = _permissions(job.get("permissions"))
        if grants >= 2:
            yield Match("AG-CI-001", parsed.line(*key, "permissions"))
        if grants or job.get("secrets") == "inherit":
            sensitive = True
        reusable = job.get("uses")
        if isinstance(reusable, str) and not _pinned(reusable):
            yield Match("AG-CI-003", parsed.line(*key, "uses"))
        steps = job.get("steps", [])
        if not isinstance(steps, list):
            raise InvalidData
        job_env = global_env | _secrets(job.get("env"))
        for i, step in enumerate(steps):
            if not isinstance(step, dict):
                raise InvalidData
            if privileged and str(step.get("uses", "")).lower().startswith("actions/checkout@"):
                inputs = step.get("with")
                if isinstance(inputs, dict) and any(
                    isinstance(inputs.get(k), str) and _EVENT.search(inputs[k])
                    for k in ("ref", "repository")
                ):
                    sensitive = True
            yield from _step(step, (*key, "steps", i), parsed, source, job_env)
    if privileged and sensitive:
        yield Match("AG-CI-005", parsed.line("on"))
