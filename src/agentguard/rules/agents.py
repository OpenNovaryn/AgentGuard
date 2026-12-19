"""Review client settings and server declarations without resolving or invoking them."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from agentguard.engine.models import Confidence, Document, Match, Rule, Severity
from agentguard.rules.text import is_literal
from agentguard.scanners.structured import InvalidData, Key, Parsed, parse

RULES: tuple[Rule, ...] = (
    Rule(
        "AG-MCP-001",
        "Broad filesystem scope",
        Severity.HIGH,
        Confidence.MEDIUM,
        "A server configuration names a filesystem root, home directory or parent tree.",
        "Expose only a dedicated working directory and use read-only access where possible.",
        "Broad filesystem path or mount",
    ),
    Rule(
        "AG-MCP-002",
        "Shell as a server launcher",
        Severity.HIGH,
        Confidence.MEDIUM,
        "The launcher can interpret command text or expose an interactive shell.",
        "Select an approved executable and pass fixed arguments without a shell.",
        "Shell or interpreter with inline command capability",
    ),
    Rule(
        "AG-MCP-003",
        "Unverified server source",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "The launcher may resolve a remote or mutable package or container at runtime.",
        "Review the source, pin an exact package version or image digest and verify it before launch.",
        "Remote executable or floating package reference",
    ),
    Rule(
        "AG-MCP-004",
        "Credentials in server configuration",
        Severity.HIGH,
        Confidence.HIGH,
        "A sensitive server field or URL appears to contain a literal credential.",
        "Rotate any real value and reference a protected credential at runtime.",
        "Server credential [REDACTED]",
    ),
    Rule(
        "AG-MCP-005",
        "Unencrypted remote endpoint",
        Severity.HIGH,
        Confidence.HIGH,
        "A non-loopback endpoint uses cleartext transport.",
        "Require HTTPS with certificate verification for remote connections.",
        "Remote HTTP or WebSocket endpoint",
    ),
    Rule(
        "AG-MCP-006",
        "Broad server permissions",
        Severity.HIGH,
        Confidence.MEDIUM,
        "A server requests wildcard capabilities or elevated container access.",
        "List the minimum tools and permissions needed and remove privileged flags.",
        "Wildcard tool or privileged launcher flag",
    ),
    Rule(
        "AG-MCP-007",
        "Automatic server trust",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "A client setting may authorize server operations without review.",
        "Review the server identity and require confirmation for sensitive tools.",
        "Trust or automatic approval setting",
    ),
    Rule(
        "AG-MCP-008",
        "Sensitive environment forwarding",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "A client may forward sensitive environment data to the server process.",
        "Pass an explicit list of necessary, narrowly scoped variables to a trusted server.",
        "Sensitive variable reference [REDACTED]",
    ),
    Rule(
        "AG-CFG-001",
        "Unrestricted Codex sandbox",
        Severity.HIGH,
        Confidence.HIGH,
        "Project settings request access outside the workspace sandbox.",
        "Use a read-only or workspace-scoped sandbox and review additional grants.",
        "Codex unrestricted sandbox mode",
    ),
    Rule(
        "AG-CFG-002",
        "Codex approvals disabled",
        Severity.MEDIUM,
        Confidence.HIGH,
        "The approval policy skips interactive confirmation. Sandbox restrictions still apply.",
        "Use an interactive policy for untrusted changes or isolate an unattended runner.",
        "Codex non-interactive approval policy",
    ),
    Rule(
        "AG-CFG-003",
        "Claude Code permission bypass",
        Severity.HIGH,
        Confidence.HIGH,
        "The requested default mode bypasses permission checks if the host allows it.",
        "Restore a permission mode that prompts for risky operations.",
        "Permission bypass requested as the default mode",
    ),
    Rule(
        "AG-CFG-004",
        "Broad Claude Code tool grant",
        Severity.HIGH,
        Confidence.MEDIUM,
        "A permission rule grants general shell, editing or tool access.",
        "Limit the allowed tool and its arguments to the intended project operation.",
        "Unrestricted tool in permissions.allow",
    ),
    Rule(
        "AG-CFG-005",
        "All project servers enabled",
        Severity.MEDIUM,
        Confidence.HIGH,
        "Project settings request automatic approval for every project MCP server.",
        "Review each configuration and enable named servers individually.",
        "All project MCP servers enabled",
    ),
    Rule(
        "AG-CFG-006",
        "Command hook in project settings",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "A lifecycle event can trigger a configured command when the project is trusted.",
        "Inspect the script and its arguments before enabling the hook. Limit the events it handles.",
        "Configured command hook",
    ),
)

_SENSITIVE = re.compile(
    r"token|password|passwd|secret|authorization|credential|api[-_]?key|access[-_]?key|private[-_]?key|cookie",
    re.I,
)
_PACKAGE = re.compile(r"(?:^|@|==)v?\d+\.\d+(?:\.\d+)+(?:[-+][\w.-]+)?$")
_SHELLS = {"sh", "bash", "dash", "zsh", "fish", "cmd", "powershell", "pwsh"}
_BROAD = {
    "/",
    "~",
    "/users",
    "/home",
    "/root",
    "/mnt",
    "..",
    "*",
    "**",
    "$home",
    "%userprofile%",
    "$" + "{home}",
    "$" + "{userhome}",
    "$" + "{env:home}",
    "$" + "{env:userprofile}",
}


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _is_root(value: str) -> bool:
    value = value.replace("\\", "/").casefold().strip()
    if value.startswith("--"):
        value = value.partition("=")[2]
    if not value:
        return False
    if value.startswith("/"):
        value = value.partition(":")[0]
    return (
        (value.rstrip("/") or "/") in _BROAD
        or bool(re.fullmatch(r"[a-z]:/*(?::/.*)?", value))
        or value.startswith("../")
    )


def _mutable_source(exe: str, args: list[str]) -> bool:
    if exe.startswith(("http://", "https://", "git+")):
        return True
    positional = [arg for arg in args if arg and not arg.startswith("-")]
    if exe == "docker" and positional[:1] == ["run"]:
        return not any(re.search(r"@sha256:[a-fA-F0-9]{64}$", arg) for arg in positional)
    if exe in {"pnpm", "yarn"} and positional[:1] == ["dlx"]:
        positional = positional[1:]
    elif exe == "uv" and positional[:2] == ["tool", "run"]:
        positional = positional[2:]
    elif exe not in {"npx", "bunx", "uvx"}:
        return False
    if not positional or positional[0].startswith((".", "/", "file:")):
        return False
    return not _PACKAGE.search(positional[0])


def _endpoint(url: str) -> Iterator[str]:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if parts.scheme in {"http", "https", "ws", "wss"}:
            if not host:
                raise InvalidData
            _ = parts.port  # Validate numeric range without connecting or resolving.
        secret = (parts.password and is_literal(parts.password)) or any(
            _SENSITIVE.search(key) and is_literal(value)
            for key, value in parse_qsl(parts.query, max_num_fields=256)
        )
    except ValueError as exc:
        raise InvalidData from exc
    if secret:
        yield "AG-MCP-004"
    if parts.scheme in {"http", "ws"} and host:
        try:
            local = ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = host.rstrip(".").casefold() == "localhost"
        if not local:
            yield "AG-MCP-005"


def _credentials(server: dict[str, Any]) -> Iterator[tuple[str, Key]]:
    for section in ("env", "headers", "http_headers", "oauth"):
        for name, value in _mapping(server.get(section)).items():
            if not isinstance(value, str):
                continue
            if _SENSITIVE.search(name) and is_literal(value):
                yield "AG-MCP-004", (section, name)
            elif (
                section == "env"
                and value.startswith(("$", "%"))
                and (_SENSITIVE.search(name) or _SENSITIVE.search(value))
            ):
                yield "AG-MCP-008", (section, name)
    for key in ("apiKey", "token", "bearerToken", "password", "client_secret"):
        literal = server.get(key)
        if isinstance(literal, str) and is_literal(literal):
            yield "AG-MCP-004", (key,)
    for key in ("env_vars", "env_http_headers"):
        names = list(_mapping(server.get(key)).values()) or _strings(server.get(key))
        if any(isinstance(n, str) and (n == "*" or _SENSITIVE.search(n)) for n in names):
            yield "AG-MCP-008", (key,)


def _server(server: dict[str, Any]) -> Iterator[tuple[str, Key]]:
    command = server.get("command", "")
    if not isinstance(command, str):
        raise InvalidData
    args = server.get("args", [])
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        raise InvalidData
    exe = (
        command.replace("\\", "/")
        .rsplit("/", 1)[-1]
        .casefold()
        .removesuffix(".exe")
        .removesuffix(".cmd")
    )
    for key in ("args", "roots", "allowedDirectories", "allowed_paths", "cwd", "root"):
        for index, item in enumerate(_strings(server.get(key))):
            if _is_root(item):
                yield "AG-MCP-001", (key, index)
    if (
        exe in _SHELLS
        and (
            not args
            or any(
                arg.lower() in {"-c", "-lc", "/c", "/k", "-command", "-encodedcommand"}
                for arg in args
            )
        )
        or (exe in {"python", "python3", "node"} and {"-c", "-e", "--eval"}.intersection(args))
    ):
        yield "AG-MCP-002", ("command",)
    if _mutable_source(command if "://" in command else exe, args):
        yield "AG-MCP-003", ("command",)
    yield from _credentials(server)
    for key in ("url", "serverUrl", "endpoint"):
        for address in _strings(server.get(key)):
            for rule in _endpoint(address):
                yield rule, (key,)
    for key in ("permissions", "alwaysAllow", "allowedTools", "enabled_tools", "tools"):
        if "*" in _strings(server.get(key)):
            yield "AG-MCP-006", (key,)
    if {"--privileged", "--allow-all", "--no-sandbox"}.intersection(args):
        yield "AG-MCP-006", ("args",)
    for key in ("trust", "autoApprove", "auto_approve", "require_approval"):
        if str(server.get(key)).casefold() == ("false" if key == "require_approval" else "true"):
            yield "AG-MCP-007", (key,)


def _mcp(data: Parsed, required: bool) -> Iterator[Match]:
    found = False
    for group in ("mcpServers", "mcp_servers", "servers"):
        if group not in data.data:
            continue
        found = True
        servers = data.data[group]
        if not isinstance(servers, dict):
            raise InvalidData
        for name, config in servers.items():
            if not isinstance(config, dict):
                raise InvalidData
            for rule, key in _server(config):
                yield Match(rule, data.line(group, name, *key))
    if required and not found:
        raise InvalidData


def _claude(data: Parsed) -> Iterator[Match]:
    permissions = _mapping(data.data.get("permissions"))
    if permissions.get("defaultMode") == "bypassPermissions":
        yield Match("AG-CFG-003", data.line("permissions", "defaultMode"))
    for i, grant in enumerate(_strings(permissions.get("allow"))):
        if grant.strip().lower() in {
            "*",
            "bash",
            "bash(*)",
            "powershell",
            "powershell(*)",
            "edit",
            "edit(*)",
            "write",
            "write(*)",
            "mcp__*",
        }:
            yield Match("AG-CFG-004", data.line("permissions", "allow", i))
    if data.data.get("enableAllProjectMcpServers") is True:
        yield Match("AG-CFG-005", data.line("enableAllProjectMcpServers"))
    for event, groups in _mapping(data.data.get("hooks")).items():
        if not isinstance(groups, list):
            continue
        for i, group in enumerate(groups):
            hooks = _mapping(group).get("hooks")
            if not isinstance(hooks, list):
                continue
            for j, hook in enumerate(hooks):
                if _mapping(hook).get("command"):
                    yield Match("AG-CFG-006", data.line("hooks", event, i, "hooks", j, "command"))


def scan(doc: Document) -> Iterator[Match]:
    if doc.kind not in {"mcp", "codex", "claude"}:
        return
    data = parse(doc.text, PurePosixPath(doc.path).suffix.lower())
    if doc.kind == "codex":
        if data.data.get("sandbox_mode") == "danger-full-access":
            yield Match("AG-CFG-001", data.line("sandbox_mode"))
        if data.data.get("approval_policy") == "never":
            yield Match("AG-CFG-002", data.line("approval_policy"))
    if doc.kind == "claude":
        yield from _claude(data)
    yield from _mcp(data, required=doc.kind == "mcp")
