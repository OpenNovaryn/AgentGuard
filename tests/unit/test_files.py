"""Boundary checks use synthetic files inside pytest's own temporary directory."""

import os
import re
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentguard.engine.models import AgentGuardError
from agentguard.utils import files
from agentguard.utils.display import display_path


def test_input_is_local_and_explicit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "user"
    project = home / "project"
    project.mkdir(parents=True)
    note = project / "notes.md"
    note.write_bytes(b"hello")
    monkeypatch.chdir(project)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    assert files.input_path(Path(".")) == project.resolve()
    assert files.input_path(Path("notes.md")) == note.resolve()
    for forbidden in [Path(tmp_path.anchor), tmp_path, home, project / "absent"]:
        with pytest.raises(AgentGuardError):
            files.input_path(forbidden)


@pytest.mark.parametrize(
    "name",
    [
        ".Git/config",
        ".ssh/config",
        ".AWS/credentials",
        ".npmrc",
        ".docker/config.json",
        ".codex/auth.json",
        ".claude/.credentials.json",
        ".config/gh/hosts.yml",
        ".config/chromium/profile",
        "AppData/Local/Google/Chrome/User Data",
        "Library/Application Support/Firefox/Profiles",
        ".local/share/keyrings/user",
    ],
)
def test_explicit_file_cannot_bypass_store_checks(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Make the synthetic home independent of the Windows runner's AppData/Local/Temp.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    target = tmp_path / name
    target.parent.mkdir(exist_ok=True, parents=True)
    target.write_bytes(b"inert")
    with pytest.raises(AgentGuardError, match="outside the scan scope"):
        files.input_path(target)


def test_store_checks_match_whole_components() -> None:
    for name in [
        ".github/workflows/ci.yml",
        ".codex/config.toml",
        ".claude/settings.local.json",
        "AppData/Local/Temp/project/AGENTS.md",
        "example.ssh/README.md",
    ]:
        assert not files.is_protected(Path(name))


def test_system_paths_rejected_before_opening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "user"))
    system = Path(tmp_path.anchor) / ("Windows" if os.name == "nt" else "etc")
    with pytest.raises(AgentGuardError, match="System paths"):
        files.input_path(system / "fictional-test-input")


@pytest.mark.parametrize(
    "path",
    [
        r"\\host.invalid\share\file.md",
        r"\\?\C:\project",
        r"C:\work\report.json:stream",
        r"C:\work\con.txt",
        r"C:\work\LPT².log",
        r"C:\work\PRN .json",
        r"C:\work\trailing.",
        r"C:\work\trailing ",
    ],
)
def test_windows_devices_and_network_names_are_rejected_lexically(path: str) -> None:
    # Never open the path, even on failure.
    assert files._unsafe_windows_path(Path(path))
    assert not files._unsafe_windows_path(Path(r"C:\work\config.toml"))


def test_reparse_points_are_links_even_if_mode_is_directory() -> None:
    info = SimpleNamespace(
        st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
    )
    assert files.is_link(info)
    assert files.is_link(SimpleNamespace(st_mode=stat.S_IFLNK))


def test_no_linked_inputs_or_output_parents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "file").write_bytes(b"inert")
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        # Unprivileged Windows runners may forbid creating symlinks. Mark a
        # synthetic directory as a reparse point and exercise the same checks.
        alias.mkdir()
        (alias / "file").write_bytes(b"inert")
        original = Path.lstat

        def reparse(path: Path):
            if path == alias:
                return SimpleNamespace(
                    st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                )
            return original(path)

        monkeypatch.setattr(Path, "lstat", reparse)

    with pytest.raises(AgentGuardError):
        files.input_path(alias)
    with pytest.raises(AgentGuardError):
        files.input_path(alias / "file")
    with pytest.raises(OSError):
        files.names(alias, 10)
    with pytest.raises(OSError):
        files.read_bytes(alias / "file", 10)
    with pytest.raises(AgentGuardError):
        files.write_new(alias / "report", "value")
    assert not (target / "report").exists()
    assert not (alias / "report").exists()


def test_hard_links_do_not_bypass_read_checks(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_bytes(b"inert")
    alias = tmp_path / "alias"
    alias.hardlink_to(path)
    for candidate in (alias, path):
        with pytest.raises(AgentGuardError):
            files.input_path(candidate)
        with pytest.raises(OSError):
            files.read_bytes(candidate, 20)


def test_byte_and_directory_budgets(tmp_path: Path) -> None:
    file = tmp_path / "b.txt"
    file.write_bytes(b"abc")
    (tmp_path / "a.txt").touch()
    assert files.names(tmp_path, 2) == ["a.txt", "b.txt"]
    with pytest.raises(OverflowError):
        files.names(tmp_path, 1)
    assert files.read_bytes(file, 3) == b"abc"
    with pytest.raises(OverflowError):
        files.read_bytes(file, 2)
    with pytest.raises(OSError):
        files.read_bytes(tmp_path, 3)


@pytest.mark.parametrize("change", ["replacement", "growth", "hardlink"])
def test_changed_file_between_stat_and_open(
    change: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "source"
    file.write_bytes(b"123")
    other = tmp_path / "other"
    original = files._open

    def changed_open(path: Path, flags: int) -> int:
        if change == "replacement":
            other.write_bytes(b"456")
            return original(other, flags)
        if change == "growth":
            with path.open("ab") as stream:
                stream.write(b"4")
        else:
            other.hardlink_to(path)
        return original(path, flags)

    monkeypatch.setattr(files, "_open", changed_open)
    with pytest.raises(OverflowError if change == "growth" else OSError):
        files.read_bytes(file, 3)


def test_write_is_create_only_and_private(tmp_path: Path) -> None:
    output = tmp_path / "report.md"
    files.write_new(output, "Café\n")
    assert output.read_bytes() == "Café\n".encode()
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) & 0o077 == 0
    with pytest.raises(AgentGuardError, match="already exists"):
        files.write_new(output, "replacement")
    assert output.read_bytes() == "Café\n".encode()
    with pytest.raises(AgentGuardError):
        files.write_new(tmp_path / "absent" / "report.md", "unwritten")
    assert not (tmp_path / "absent").exists()


def test_display_mask_is_deterministic_and_preserves_other_components() -> None:
    token = "ghp_" + "SyntheticTraining" * 2
    path = f"文档/{token}/sample.json"
    shown = display_path(path)
    assert re.fullmatch(r"文档/_redacted_[0-9a-f]{12}/sample\.json", shown)
    assert shown == display_path(path)
    assert shown != display_path(path.replace(token, token + "A"))
    assert token not in shown


def test_display_neutralizes_control_characters_and_workflow_commands() -> None:
    shown = display_path("a/\x1b[31m\r\n::warning::##[error]\u202e\u2028\u2029\udcff.txt")
    assert (
        shown
        == r"a/\u001b[31m\u000d\u000a%3A%3Awarning%3A%3A%23%23[error]\u202e\u2028\u2029\udcff.txt"
    )
