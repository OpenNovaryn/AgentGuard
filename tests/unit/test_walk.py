"""Exercise traversal policy without ever invoking a bundled script."""

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentguard.config import Settings
from agentguard.engine import walk
from agentguard.engine.models import AgentGuardError, Document, Mode
from agentguard.engine.results import Coverage


def _write(root: Path, samples: dict[str, bytes]) -> None:
    for name, data in samples.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def _collect(
    root: Path, mode: Mode = Mode.SCAN, settings: Settings | None = None
) -> tuple[list[Document], Coverage]:
    coverage = Coverage()
    docs = list(walk.documents(root.resolve(), mode, settings or Settings(), coverage))
    return docs, coverage


def test_prune_generated_and_private_trees_before_recursion(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "z.txt": b"Z",
            ".git/config": b"internal",
            ".ssh/key": b"internal",
            ".codex/auth.json": b"internal",
            ".codex/config.toml": b"# config",
            "src/AGENTS.md": b"public",
            "src/node_modules/a.js": b"ignored",
            "src/.venv-3.11/pyvenv.cfg": b"ignored",
            "src/BUILD/a": b"ignored",
        },
    )
    docs, coverage = _collect(tmp_path, settings=Settings(gitignore=False))
    assert [doc.path for doc in docs] == [".codex/config.toml", "src/AGENTS.md", "z.txt"]
    assert coverage.files == 3
    assert coverage.entries == 11
    assert coverage.skipped == {"excluded": 6}
    assert coverage.bytes_read == len(b"# configpublicZ")
    assert not coverage.errors


def test_gitignore_anchoring_negation_and_opt_out(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            ".gitignore": b"\xef\xbb\xbf# comment\n\n*.log\n!keep.log\n/temp/\n**/x.txt\n",
            "hide.log": b"x",
            "x.txt": b"x",
            "temp/z": b"x",
            "src/temp/z": b"y",
            "src/x.txt": b"x",
            "src/keep.log": b"y",
        },
    )
    docs, coverage = _collect(tmp_path)
    assert [d.path for d in docs] == [".gitignore", "src/keep.log", "src/temp/z"]
    assert coverage.skipped == {"excluded": 4}
    docs, coverage = _collect(tmp_path, settings=Settings(gitignore=False))
    assert len(docs) == coverage.files == 7
    assert not coverage.skipped
    assert _collect(tmp_path / "hide.log")[0] == [Document("hide.log", "x")]


def test_policy_exclusions_use_relative_paths_and_directory_markers(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "src/test.md": b"ignored",
            "docs/test.md": b"keep",
            "folder/inner": b"ignored",
            "docs/folder": b"keep",
            "src/other.txt": b"ignored",
        },
    )
    settings = Settings(exclude=(r"src\*.md", "folder/", "*.txt"))
    docs, coverage = _collect(tmp_path, settings=settings)
    assert [d.path for d in docs] == ["docs/folder", "docs/test.md"]
    assert coverage.skipped == {"excluded": 3}


@pytest.mark.parametrize(
    "content",
    [b"\xff", b"#" * 65_537, b"a\n" * 257, b"!../outside", b"!", b"*" * 13],
    ids=["encoding", "size", "count", "traversal", "empty-negation", "wildcards"],
)
def test_unusable_gitignore_reports_a_controlled_error(tmp_path: Path, content: bytes) -> None:
    _write(tmp_path, {".gitignore": content, "sample": b"readable"})
    with pytest.raises(AgentGuardError, match="--no-gitignore"):
        _collect(tmp_path)
    docs, _ = _collect(tmp_path, settings=Settings(gitignore=False))
    assert docs[-1].path == "sample"


def test_scan_classifies_known_locations_and_focused_audits_filter_them(tmp_path: Path) -> None:
    kinds = {
        ".codex/config.toml": "codex",
        ".claude/settings.local.json": "claude",
        ".claude/settings.json": "claude",
        ".github/workflows/test.YML": "workflow",
        ".mcp.json": "mcp",
        ".cursor/mcp.json": "mcp",
        "mcp.yaml": "mcp",
        "claude_desktop_config.json": "mcp",
        "user/config.json": "text",
        "workflows/other.yaml": "text",
        "SKILL.md": "manifest",
    }
    _write(tmp_path, dict.fromkeys(kinds, b"{}"))
    docs, _ = _collect(tmp_path)
    assert {doc.path: doc.kind for doc in docs} == kinds
    docs, coverage = _collect(tmp_path, Mode.MCP)
    assert {doc.path for doc in docs} == {p for p, k in kinds.items() if k in ("codex", "mcp")}
    assert coverage.skipped == {"outside_audit": 6}
    docs, _ = _collect(tmp_path, Mode.WORKFLOW)
    assert {d.path for d in docs} == {
        ".github/workflows/test.YML",
        "mcp.yaml",
        "workflows/other.yaml",
    }
    assert all(d.kind == "workflow" for d in docs)


@pytest.mark.parametrize("name", ["config.json", "custom.yml", "server.YAML", "custom.toml"])
def test_single_mcp_audit_honors_explicit_filename(tmp_path: Path, name: str) -> None:
    _write(tmp_path, {name: b"{}"})
    assert _collect(tmp_path / name, Mode.MCP)[0] == [Document(name, "{}", kind="mcp")]
    with pytest.raises(AgentGuardError):
        _collect(tmp_path, Mode.MCP)


@pytest.mark.parametrize(
    ("mode", "name", "content"),
    [
        (Mode.MCP, "mcp.json", b"large"),
        (Mode.WORKFLOW, "ci.yml", b"large"),
        (Mode.SKILL, "sample", b"\x00"),
        (Mode.WORKFLOW, "notes.txt", b"ok"),
    ],
)
def test_focused_audit_cannot_succeed_without_an_inspected_document(
    tmp_path: Path, mode: Mode, name: str, content: bytes
) -> None:
    _write(tmp_path, {name: content})
    with pytest.raises(AgentGuardError):
        _collect(tmp_path, mode, Settings(max_file_bytes=2))


def test_skill_scope_and_binary_capabilities(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "outside.bin": b"MZ\x00",
            "s/skill.md": b"description",
            "s/scripts/tool": b"#!/inert\n",
            "s/sub/module.WASM": b"\x00asm",
            "s/sub/native": b"\x7fELF\x00",
            "s/data.bin": b"\x00",
            "z.md": b"text",
        },
    )
    docs, coverage = _collect(tmp_path)
    assert {d.path for d in docs if d.binary} == {"s/sub/module.WASM", "s/sub/native"}
    for doc in docs:
        assert doc.is_skill == doc.path.startswith("s/")
        if doc.binary:
            assert doc.text == "" and doc.executable
    assert {d.path for d in docs if d.executable and not d.binary} == {"s/scripts/tool"}
    assert coverage.files == 3
    assert coverage.skipped == {"binary_or_encoding": 4}
    assert not coverage.errors
    docs, _ = _collect(tmp_path / "outside.bin", Mode.SKILL)
    assert docs == [Document("outside.bin", "", is_skill=True, executable=True, binary=True)]


def test_executable_mode_is_platform_specific(tmp_path: Path) -> None:
    script = tmp_path / "script"
    script.write_bytes(b"plain text")
    if os.name == "posix":
        script.chmod(0o700)
    docs, _ = _collect(tmp_path, Mode.SKILL)
    assert docs == [Document("script", "plain text", is_skill=True, executable=os.name == "posix")]


def test_encoding_failures_and_utf8_bom_are_counted(tmp_path: Path) -> None:
    _write(tmp_path, {"a": b"\xff", "b": b"\xef\xbb\xbfok", "mcp.json": b"{}\x00"})
    docs, coverage = _collect(tmp_path)
    assert docs == [Document("b", "ok")]
    assert coverage.files == 1 and coverage.bytes_read == 9
    assert coverage.skipped == {"binary_or_encoding": 2}
    assert coverage.issues == [("mcp.json", "invalid_encoding")]
    docs, coverage = _collect(tmp_path, Mode.MCP)
    assert not docs
    assert coverage.errors == {"invalid_encoding": 1}


def test_limits_apply_to_each_line_instead_of_the_whole_text(tmp_path: Path) -> None:
    line = b"x" * walk.MAX_LINE
    _write(tmp_path, {"ok": line + b"\n" + line, "long": line + b"x"})
    docs, coverage = _collect(tmp_path)
    assert [d.path for d in docs] == ["ok"]
    assert coverage.issues == [("long", "line_limit")]
    assert coverage.bytes_read == 3 * len(line) + 2


def test_oversized_and_deep_paths_are_pruned_without_losing_siblings(tmp_path: Path) -> None:
    _write(tmp_path, {"a/b/c": b"deep", "a/x": b"1", "big": b"123", "small": b"12"})
    docs, coverage = _collect(tmp_path, settings=Settings(max_depth=1, max_file_bytes=2))
    assert [d.path for d in docs] == ["a/x", "small"]
    assert coverage.skipped == {"oversized": 1}
    assert coverage.issues == [("a/b", "depth_limit")]
    assert coverage.bytes_read == 3


@pytest.mark.parametrize(
    ("settings", "reason"),
    [(Settings(max_files=1), "file_limit"), (Settings(max_total_bytes=3), "byte_limit")],
)
def test_global_budgets_stop_in_sorted_order(
    tmp_path: Path, settings: Settings, reason: str
) -> None:
    _write(tmp_path, {"z": b"3", "b/y": b"22", "a": b"111"})
    docs, coverage = _collect(tmp_path, settings=settings)
    assert docs == [Document("a", "111")]
    assert coverage.issues == [("b/y", reason)]
    assert coverage.files == 1 and coverage.bytes_read == 3


def test_directory_budget_rejects_partial_listings(tmp_path: Path) -> None:
    _write(tmp_path, {"a": b"1", "b": b"2"})
    coverage = Coverage(entries=2047)
    assert not list(walk.documents(tmp_path.resolve(), Mode.SCAN, Settings(max_files=1), coverage))
    assert coverage.issues == [(".", "entry_limit")]
    assert coverage.bytes_read == 0


def test_untrusted_links_and_special_files_are_never_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path.resolve() / "project"
    _write(tmp_path, {"other": b"outside", "project/fifo": b"ignore", "project/a": b"safe"})
    (root / "alias").hardlink_to(tmp_path / "other")
    try:
        (root / "loop").symlink_to(root, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        (root / "loop").mkdir()
    simulated = not (root / "loop").is_symlink()
    original = Path.lstat

    def synthetic_files(path: Path):
        if path == root / "fifo":
            return SimpleNamespace(st_mode=stat.S_IFIFO, st_nlink=1)
        if simulated and path == root / "loop":
            return SimpleNamespace(
                st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
            )
        return original(path)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", synthetic_files)
        docs, coverage = _collect(root)
    assert docs == [Document("a", "safe")]
    assert coverage.skipped == {"linked": 2, "special": 1}
    assert not coverage.errors and coverage.bytes_read == 4


def test_filesystem_errors_are_sanitized_and_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hidden = "ghp_" + "SyntheticTraining" * 2
    tmp_path = tmp_path.resolve()
    _write(tmp_path, {"a/b": b"inert", "c": b"inert", hidden: b"inert", "z": b"safe"})
    original_names = walk.names
    original_read = walk.read_bytes
    original_stat = Path.lstat

    def names(path: Path, limit: int) -> list[str]:
        if path.name == "a":
            raise PermissionError(hidden)
        return original_names(path, limit)

    def read(path: Path, limit: int) -> bytes:
        if path.name == hidden:
            raise OverflowError(hidden)
        return original_read(path, limit)

    def lstat(path: Path) -> os.stat_result:
        if path == tmp_path / "c":
            raise FileNotFoundError(hidden)
        return original_stat(path)

    monkeypatch.setattr(walk, "names", names)
    monkeypatch.setattr(walk, "read_bytes", read)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", lstat)
        docs, coverage = _collect(tmp_path)
    assert docs == [Document("z", "safe")]
    assert coverage.errors == {"inaccessible": 2, "unreadable_or_changed": 1}
    assert coverage.issues[-1][0].startswith("_redacted_")
    assert hidden not in repr(coverage)
