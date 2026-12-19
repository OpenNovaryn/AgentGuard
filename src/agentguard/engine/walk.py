"""Deterministic, bounded project traversal. Paths below the target are untrusted."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from fnmatch import fnmatchcase
from pathlib import Path

from agentguard.config import Settings, valid_pattern
from agentguard.engine.models import AgentGuardError, Document, Mode
from agentguard.engine.results import Coverage
from agentguard.utils.display import display_path
from agentguard.utils.files import is_link, is_protected, names, read_bytes

DEFAULT_DIRS = frozenset(
    {
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "htmlcov",
        ".next",
        ".cache",
        ".venv",
        ".gradle",
        ".idea",
        ".terraform",
    }
)
MAX_LINE = 16_384
MCP_SUFFIXES = (".json", ".toml", ".yaml", ".yml")
BINARY_SUFFIXES = (".exe", ".com", ".dll", ".dylib", ".so", ".msi", ".scr", ".wasm")


def _gitignore(root: Path) -> tuple[str, ...]:
    """Support a small, bounded subset of root .gitignore syntax."""
    try:
        data = read_bytes(root / ".gitignore", 65_536).decode("utf-8-sig")
    except FileNotFoundError:
        return ()
    except (OSError, ValueError, OverflowError) as exc:
        raise AgentGuardError(
            "Cannot safely read .gitignore. Review it or use --no-gitignore."
        ) from exc
    result: list[str] = []
    for raw in data.splitlines():
        pattern = raw.strip()
        if not pattern or pattern.startswith("#"):
            continue
        if len(result) == 256 or not valid_pattern(pattern.removeprefix("!")):
            raise AgentGuardError(
                "Unsupported .gitignore pattern or limit. Review it or use --no-gitignore."
            )
        result.append(pattern)
    return tuple(result)


def _matches(path: str, directory: bool, pattern: str) -> bool:
    pattern = pattern.replace("\\", "/")
    if pattern.endswith("/") and not directory:
        return False
    anchored = "/" in pattern.rstrip("/")
    pattern = pattern.strip("/")
    candidate = path if anchored else path.rsplit("/", 1)[-1]
    return fnmatchcase(candidate, pattern) or (
        pattern.startswith("**/") and fnmatchcase(candidate, pattern[3:])
    )


def _ignored(path: str, directory: bool, patterns: tuple[str, ...]) -> bool:
    for pat in reversed(patterns):
        if _matches(path, directory, pat.removeprefix("!")):
            return not pat.startswith("!")
    return False


def classify(path: Path, mode: Mode, *, single: bool) -> str | None:
    """Assign parsing by explicit audit mode or documented file location."""
    name = path.name.casefold()
    parent = path.parent.name.casefold()
    workflow = name.endswith((".yml", ".yaml"))
    if mode == Mode.WORKFLOW:
        return "workflow" if workflow else None
    if mode == Mode.MCP and single:
        return "mcp" if name.endswith(MCP_SUFFIXES) else None
    if parent == ".codex" and name == "config.toml":
        return "codex"
    if name in {"mcp" + ext for ext in MCP_SUFFIXES} | {".mcp.json", "claude_desktop_config.json"}:
        return "mcp"
    if mode == Mode.MCP:
        return None
    if parent == ".claude" and name in {"settings.json", "settings.local.json"}:
        return "claude"
    if workflow and parent == "workflows" and path.parent.parent.name.casefold() == ".github":
        return "workflow"
    if name == "skill.md":
        return "manifest"
    return "text"


def documents(
    target: Path, mode: Mode, settings: Settings, coverage: Coverage
) -> Iterator[Document]:
    single = target.is_file()
    root = target.parent if single else target
    ignores = _gitignore(root) if settings.gitignore and not single else ()
    entry_cap = min(100_000, max(2_048, 10 * settings.max_files))
    selected = 0

    def walk(path: Path, depth: int, skill: bool) -> Iterator[Document]:
        nonlocal selected
        relative = path.relative_to(root)
        name = relative.as_posix()
        try:
            info = path.lstat()
        except OSError:
            coverage.problem(display_path(name), "inaccessible")
            return
        directory = stat.S_ISDIR(info.st_mode)
        if is_link(info) or (not directory and info.st_nlink != 1):
            coverage.skipped["linked"] += 1
            return
        if path != root and (
            is_protected(relative)
            or (
                directory
                and (path.name.casefold() in DEFAULT_DIRS or path.name.startswith(".venv"))
            )
            or any(_matches(name, directory, p) for p in settings.exclude)
            or _ignored(name, directory, ignores)
        ):
            coverage.skipped["excluded"] += 1
            return
        if directory:
            if depth > settings.max_depth:
                coverage.problem(display_path(name), "depth_limit")
                return
            try:
                children = names(path, entry_cap - coverage.entries)
            except OSError:
                coverage.problem(display_path(name), "inaccessible")
                return
            coverage.entries += len(children)
            in_skill = skill or any(child.casefold() == "skill.md" for child in children)
            for child in children:
                yield from walk(path / child, depth + 1, in_skill)
            return
        if not stat.S_ISREG(info.st_mode):
            coverage.skipped["special"] += 1
            return
        kind = classify(path, mode, single=single)
        if kind is None:
            coverage.skipped["outside_audit"] += 1
            return
        if selected >= settings.max_files:
            coverage.problem(display_path(name), "file_limit")
            raise StopWalk
        selected += 1
        if info.st_size > settings.max_file_bytes:
            coverage.skipped["oversized"] += 1
            return
        remaining = settings.max_total_bytes - coverage.bytes_read
        if info.st_size > remaining:
            coverage.problem(display_path(name), "byte_limit")
            raise StopWalk
        try:
            raw = read_bytes(path, min(settings.max_file_bytes, remaining))
        except (OSError, OverflowError):
            coverage.problem(display_path(name), "unreadable_or_changed")
            return
        coverage.bytes_read += len(raw)
        executable = (
            path.name.casefold().endswith(BINARY_SUFFIXES)
            or (os.name != "nt" and bool(info.st_mode & 0o111))
            or raw.startswith((b"#!", b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe"))
        )
        try:
            text = raw.decode("utf-8-sig") if b"\x00" not in raw else None
        except UnicodeDecodeError:
            text = None
        if text is None:
            coverage.skipped["binary_or_encoding"] += 1
            if kind != "text":
                coverage.problem(display_path(name), "invalid_encoding")
            if skill and executable:
                yield Document(name, "", is_skill=True, executable=True, binary=True)
            return
        if len(text) > MAX_LINE and any(len(line) > MAX_LINE for line in text.splitlines()):
            coverage.problem(display_path(name), "line_limit")
            return
        coverage.files += 1
        yield Document(name, text, skill or kind == "manifest", executable, kind=kind)

    inspected = False
    try:
        for document in walk(target, 0, mode == Mode.SKILL):
            inspected = True
            yield document
    except OverflowError:
        coverage.problem(".", "entry_limit")
    except StopWalk:
        return
    if mode != Mode.SCAN and not inspected and not coverage.errors:
        raise AgentGuardError("No matching files for this audit. Check the target and exclusions.")


class StopWalk(Exception):
    """End recursion once a global budget has been reached."""
