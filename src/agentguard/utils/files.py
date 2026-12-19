"""Filesystem boundaries for explicit user paths and untrusted directory entries."""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath

from agentguard.engine.models import AgentGuardError

# Never traverse a credential/profile store, even when .gitignore is disabled.
PROTECTED = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".password-store",
        ".pki",
        ".mozilla",
        ".netrc",
        "_netrc",
        ".pypirc",
        ".npmrc",
        "keychains",
        "login data",
        "cookies",
        "gcloud",
        ".git-credentials",
    }
)
WINDOWS_DEVICES = frozenset(
    {"con", "prn", "aux", "nul", "conin$", "conout$"}
    | {f"{prefix}{n}" for prefix in ("com", "lpt") for n in "0123456789¹²³"}
)


def is_link(info: os.stat_result) -> bool:
    """On Windows also skip junctions and other reparse points."""
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def is_protected(path: Path) -> bool:
    parts = tuple(s.casefold() for s in path.parts)
    if PROTECTED.intersection(parts):
        return True
    normalized = "/" + "/".join(parts) + "/"
    if "/appdata/" in normalized and "/appdata/local/temp/" not in normalized:
        return True
    return any(
        name in normalized
        for name in (
            "/.config/google-chrome/",
            "/.config/chromium/",
            "/.config/bravesoftware/",
            "/.config/microsoft-edge/",
            "/.local/share/keyrings/",
            "/.docker/config.json/",
            "/.codex/auth.json/",
            "/.claude/.credentials.json/",
            "/.config/gh/hosts.yml/",
            "/library/application support/google/chrome/",
            "/library/application support/firefox/",
            "/library/safari/",
        )
    )


def _unsafe_windows_path(path: Path) -> bool:
    windows = PureWindowsPath(path)
    if windows.drive.startswith("\\\\"):
        return True
    return any(
        ":" in part
        or part.endswith((" ", "."))
        or part.partition(".")[0].rstrip().casefold() in WINDOWS_DEVICES
        for part in windows.parts[bool(windows.anchor) :]
    )


def check_parents(path: Path) -> None:
    for parent in reversed(path.parents):
        # The standard temporary directory on macOS has a system alias.
        if sys.platform == "darwin" and parent in (Path("/tmp"), Path("/var")):
            continue
        if is_link(parent.lstat()):
            raise OSError("Linked parent")


def input_path(path: Path) -> Path:
    """Only a local project directory or individual regular file is eligible."""
    if os.name == "nt" and _unsafe_windows_path(path):
        raise AgentGuardError("Choose a local project path without device or network names.")
    try:
        absolute = Path(os.path.abspath(path))
        home = Path.home().resolve()
        if absolute == Path(absolute.anchor) or absolute == home or absolute in home.parents:
            raise AgentGuardError("Select a project below the home or filesystem root.")
        if os.name == "posix" and (
            absolute.parts[1] in {"proc", "sys", "dev", "etc", "boot", "root"}
            and not absolute.is_relative_to(home)
        ):
            raise AgentGuardError("System paths are outside the scan scope.")
        if os.name == "nt" and absolute.parts[1].casefold() in {
            "windows",
            "program files",
            "program files (x86)",
            "programdata",
        }:
            raise AgentGuardError("System paths are outside the scan scope.")
        # Temp projects can live below AppData. Check the selected subtree rather
        # than rejecting a local project merely because an ancestor is a temp root.
        if is_protected(absolute.relative_to(home) if absolute.is_relative_to(home) else absolute):
            raise AgentGuardError("Credential and browser stores are outside the scan scope.")
        check_parents(absolute)
        info = absolute.lstat()
        if is_link(info) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise OSError("Unsupported input")
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise OSError("Linked input")
        return absolute.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise AgentGuardError(
            "Input must exist and be a readable, unlinked local file or directory."
        ) from exc


@contextmanager
def _parent_fd(path: Path) -> Iterator[int | None]:
    """Anchor each POSIX lookup. Untrusted path components cannot redirect an open."""
    if os.name == "nt":
        check_parents(path)
        yield None
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:-1]:
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def _open(path: Path, flags: int, mode: int = 0o600) -> int:
    with _parent_fd(path) as parent:
        return os.open(
            path if parent is None else path.name,
            flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0),
            mode,
            dir_fd=parent,
        )


def read_bytes(path: Path, limit: int) -> bytes:
    """Read at most limit + 1 bytes, checking file identity before and after open."""
    info = path.lstat()
    if is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise OSError("Expected an unlinked regular file")
    if info.st_size > limit:
        raise OverflowError
    fd = _open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as handle:
        opened = os.fstat(fd)
        if (
            opened.st_nlink != 1
            or not os.path.samestat(info, opened)
            or not stat.S_ISREG(opened.st_mode)
        ):
            raise OSError("File changed during open")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise OverflowError
    return data


def names(path: Path, remaining: int) -> list[str]:
    """Sort a bounded directory. Reject an over-budget directory as a whole."""
    if is_link(path.lstat()):
        raise OSError("Linked directory")
    fd = None
    if os.name == "nt":
        check_parents(path)
    else:
        fd = _open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        result: list[str] = []
        with os.scandir(path if fd is None else fd) as entries:
            for entry in entries:
                if len(result) >= remaining:
                    raise OverflowError
                result.append(entry.name)
        return sorted(result)
    finally:
        if fd is not None:
            os.close(fd)


def write_new(path: Path, text: str) -> None:
    """Create a private, new report or policy. Never replace or follow an existing file."""
    if os.name == "nt" and _unsafe_windows_path(path):
        raise AgentGuardError("Choose a local output file.")
    try:
        absolute = Path(os.path.abspath(path))
        if sys.platform == "darwin":
            check_parents(absolute)
            absolute = absolute.parent.resolve(strict=True) / absolute.name
        fd = _open(absolute, os.O_WRONLY | os.O_EXCL | os.O_CREAT)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
    except FileExistsError as exc:
        raise AgentGuardError("Output already exists. Choose a new file.") from exc
    except (OSError, ValueError) as exc:
        raise AgentGuardError("Cannot create the output file. Check its parent directory.") from exc
