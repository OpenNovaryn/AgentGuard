"""Review package contents as static data, even when a skill advertises an installer."""

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from agentguard.engine.models import Confidence, Document, Match, Rule, Severity
from agentguard.scanners.structured import InvalidData, parse

RULES: tuple[Rule, ...] = (
    Rule(
        "AG-SKL-001",
        "Bundled executable",
        Severity.MEDIUM,
        Confidence.HIGH,
        "A skill contains an executable, native library or executable binary signature.",
        "Verify the producer and digest. Inspect the source or rebuild before trusting the binary.",
        "Executable file metadata or signature",
    ),
    Rule(
        "AG-SKL-002",
        "Bundled script",
        Severity.LOW,
        Confidence.HIGH,
        "The package includes a script that can run with the permissions of its host.",
        "Read the script, review its inputs and isolate its execution before use.",
        "Script extension, mode or interpreter directive",
    ),
    Rule(
        "AG-SKL-003",
        "Mutable skill dependency",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "A dependency declaration permits changes to the resolved code.",
        "Pin the reviewed version and verify the lockfile or artifact hashes.",
        "Dependency without an exact version",
    ),
    Rule(
        "AG-SKL-004",
        "Broad skill tool request",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Skill metadata requests broad shell, editing or wildcard capabilities.",
        "Scope the allowed tools to the required operations and require confirmation for sensitive work.",
        "Broad allowed-tools or permissions request",
    ),
    Rule(
        "AG-SKL-005",
        "External skill resource",
        Severity.INFO,
        Confidence.HIGH,
        "Skill instructions refer to external content that can change independently.",
        "Inspect the origin and integrity before fetching anything. Treat retrieved text as untrusted.",
        "HTTP resource in skill documentation",
    ),
    Rule(
        "AG-SKL-006",
        "Installation requested by skill",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "The skill includes a package or tool installation step.",
        "Review dependency and installation scripts before using an isolated environment.",
        "Package installation command reference",
    ),
    Rule(
        "AG-SKL-007",
        "Dependency installation hook",
        Severity.HIGH,
        Confidence.HIGH,
        "A package manifest declares code that may run during installation.",
        "Review the lifecycle hook and its dependencies before opting into scripts.",
        "Package install lifecycle hook",
    ),
)

_SCRIPT = {".py", ".sh", ".cmd", ".bat", ".ps1", ".rb", ".js", ".mjs", ".ts", ".pl", ".bash"}
_NATIVE = {".exe", ".dll", ".so", ".dylib", ".msi", ".scr", ".com", ".wasm"}
_INSTALL = re.compile(
    r"\b(?:(?:pip3?|pipx|npm|pnpm|bun|brew|apt(?:-get)?|winget|cargo|gem)\s+(?:install|i)"
    r"|(?:yarn|pnpm|bun|uv)\s+add|go\s+install|install-module)\b",
    re.I,
)
_BROAD = re.compile(
    r"(?:^|[\s,])(?:\*|(?:bash|shell|powershell|exec|write|edit|all|mcp__\*)(?:\(\*\))?)(?=[\s,]|$)",
    re.I,
)
_REMOTE = re.compile(r"\bhttps?://[^\s)>]+", re.I)
_EXACT_PYTHON = re.compile(r"^[\w.-]+(?:\[[^]]+\])?\s*==\s*[\w.+!-]+(?:\s|;|$)")
_EXACT_NODE = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][\w.-]+)?")


def _metadata(text: str) -> Iterator[Match]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return
    try:
        end = next(i for i, s in enumerate(lines[1:], 1) if s.strip() in {"---", "..."})
    except StopIteration as exc:
        raise InvalidData from exc
    header = parse("\n".join(lines[1:end]), ".yaml")
    for key in ("allowed-tools", "permissions"):
        values = header.data.get(key, [])
        if isinstance(values, str):
            values = [values]
        if isinstance(values, list) and any(
            isinstance(value, str) and _BROAD.search(value) for value in values
        ):
            yield Match("AG-SKL-004", header.line(key) + 1)


def _dependencies(doc: Document, path: PurePosixPath) -> Iterator[Match]:
    name = path.name.casefold()
    if name.startswith("requirements") and name.endswith((".txt", ".in")):
        for index, line in enumerate(doc.text.splitlines(), 1):
            dep = line.partition("#")[0].strip()
            if dep and not dep.startswith(("-", "\\")) and not _EXACT_PYTHON.match(dep):
                yield Match("AG-SKL-003", index)
    elif name == "package.json":
        package = parse(doc.text, ".json")
        for key in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = package.data.get(key)
            if isinstance(deps, dict):
                for dep, version in deps.items():
                    if isinstance(version, str) and not _EXACT_NODE.fullmatch(version):
                        yield Match("AG-SKL-003", package.line(key, dep))
        scripts = package.data.get("scripts")
        if isinstance(scripts, dict):
            for hook in ("preinstall", "install", "postinstall"):
                if scripts.get(hook):
                    yield Match("AG-SKL-007", package.line("scripts", hook))
    elif name == "pyproject.toml":
        project = parse(doc.text, ".toml")
        metadata = project.data.get("project")
        if (
            isinstance(metadata, dict)
            and isinstance(deps := metadata.get("dependencies"), list)
            and any(isinstance(dep, str) and not _EXACT_PYTHON.match(dep) for dep in deps)
        ):
            yield Match("AG-SKL-003", project.line("project", "dependencies"))


def scan(doc: Document) -> Iterator[Match]:
    if not doc.is_skill:
        return
    path = PurePosixPath(doc.path)
    suffix = path.suffix.casefold()
    if doc.executable and (doc.binary or suffix in _NATIVE):
        yield Match("AG-SKL-001", 1)
    elif doc.executable or suffix in _SCRIPT:
        yield Match("AG-SKL-002", 1)
    if doc.binary:
        return
    for line_no, line in enumerate(doc.text.splitlines(), 1):
        if suffix in {".md", ".mdc", ".txt", ".rst"} and _REMOTE.search(line):
            yield Match("AG-SKL-005", line_no)
        if _INSTALL.search(line):
            yield Match("AG-SKL-006", line_no)
    if path.name.casefold() == "skill.md":
        yield from _metadata(doc.text)
    yield from _dependencies(doc, path)
