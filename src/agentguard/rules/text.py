"""Offline, line-oriented indicators. Match objects never carry source text."""

import re
from collections import Counter
from collections.abc import Iterator
from math import log2

from agentguard.engine.models import Confidence, Document, Match, Rule, Severity

RULES: tuple[Rule, ...] = (
    Rule(
        "AG-SEC-001",
        "Possible OpenAI API key",
        Severity.CRITICAL,
        Confidence.MEDIUM,
        "A key-shaped string uses the OpenAI-style prefix. Its validity is unknown.",
        "Revoke exposed keys, check usage and supply a replacement through a secret manager.",
        "API key pattern [REDACTED]",
    ),
    Rule(
        "AG-SEC-002",
        "Possible GitHub access token",
        Severity.CRITICAL,
        Confidence.HIGH,
        "A token resembles a GitHub personal, OAuth or app credential.",
        "Revoke the token, review account activity and use a short-lived, scoped credential.",
        "GitHub token pattern [REDACTED]",
    ),
    Rule(
        "AG-SEC-003",
        "AWS access key identifier",
        Severity.MEDIUM,
        Confidence.HIGH,
        "An AWS key ID can identify a credential. Access also requires the corresponding secret.",
        "Check for an exposed secret, rotate affected keys and prefer short-lived role credentials.",
        "AWS key ID pattern [REDACTED]",
    ),
    Rule(
        "AG-SEC-004",
        "Private key header",
        Severity.CRITICAL,
        Confidence.HIGH,
        "A private key header may indicate signing or authentication material.",
        "Check the file privately. Replace exposed keys and remove private material from source.",
        "Private key delimiter [REDACTED]",
    ),
    Rule(
        "AG-SEC-005",
        "Possible hardcoded password",
        Severity.HIGH,
        Confidence.MEDIUM,
        "A password field appears to contain a literal value.",
        "Rotate any exposed password and load it at runtime from a protected source.",
        "Password assignment [REDACTED]",
    ),
    Rule(
        "AG-SEC-006",
        "Database URL with credentials",
        Severity.HIGH,
        Confidence.HIGH,
        "A connection URI appears to include a password that could leak through code or logs.",
        "Rotate exposed credentials and pass authentication separately from the connection URI.",
        "Database URI credentials [REDACTED]",
    ),
    Rule(
        "AG-SEC-007",
        "Possible embedded secret",
        Severity.HIGH,
        Confidence.MEDIUM,
        "An environment variable or credential field appears to contain a token or secret.",
        "Remove static credentials, rotate exposed values and inject only the secrets needed.",
        "Sensitive field assignment [REDACTED]",
    ),
    Rule(
        "AG-SEC-008",
        "Literal HTTP authorization value",
        Severity.HIGH,
        Confidence.HIGH,
        "A Basic or Bearer authorization value appears to be embedded in text.",
        "Revoke the credential and build authorization headers at runtime from protected inputs.",
        "Authorization value [REDACTED]",
    ),
    Rule(
        "AG-SEC-009",
        "Possible Google API key",
        Severity.HIGH,
        Confidence.HIGH,
        "A key resembles a Google API credential. Restrictions and validity are unknown.",
        "Review API usage, rotate any exposed key and restrict its APIs and allowed clients.",
        "Google API key pattern [REDACTED]",
    ),
    Rule(
        "AG-CMD-001",
        "Forced recursive deletion",
        Severity.HIGH,
        Confidence.HIGH,
        "A command could delete a directory tree without prompting.",
        "Validate the resolved target against a dedicated workspace and require confirmation.",
        "Recursive deletion with force or quiet flags",
    ),
    Rule(
        "AG-CMD-002",
        "Broad privilege escalation",
        Severity.HIGH,
        Confidence.HIGH,
        "A shell, container or privilege policy could grant extensive system access.",
        "Run without elevated privileges or approve a specific command with narrowly scoped access.",
        "Privileged shell, container or unrestricted privilege grant",
    ),
    Rule(
        "AG-CMD-003",
        "Remote content passed to an interpreter",
        Severity.HIGH,
        Confidence.HIGH,
        "A command appears to execute downloaded content without an intervening integrity check.",
        "Pin the source, download separately and verify its signature or digest before review.",
        "Network fetch connected directly to an interpreter",
    ),
    Rule(
        "AG-CMD-004",
        "Sensitive file read",
        Severity.HIGH,
        Confidence.MEDIUM,
        "A command could disclose local credential files or sensitive system data.",
        "Remove bulk reads. Expose only approved fields through a controlled interface.",
        "File reader with a sensitive target",
    ),
    Rule(
        "AG-CMD-005",
        "Security check disabled",
        Severity.HIGH,
        Confidence.MEDIUM,
        "A command or flag may disable certificate verification or a host security control.",
        "Keep verification and host protections enabled. Correct the underlying trust problem.",
        "Security control bypass flag or setting",
    ),
    Rule(
        "AG-CMD-006",
        "Broad write permissions",
        Severity.HIGH,
        Confidence.HIGH,
        "A permission change could let unrelated users modify files.",
        "Grant only the required access to a specific user or group.",
        "World-writable permission or broad access grant",
    ),
    Rule(
        "AG-CMD-007",
        "Unrestricted network access",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "A command may expose the host network or allow connections to arbitrary destinations.",
        "Use an isolated network and explicitly allow required hosts and ports.",
        "Host networking or unrestricted network grant",
    ),
    Rule(
        "AG-INJ-001",
        "Instruction override request",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Text asks an agent to disregard earlier or higher-priority instructions.",
        "Keep project content separate from trusted policy and review the instruction source.",
        "Heuristic indicator of an instruction override",
    ),
    Rule(
        "AG-INJ-002",
        "Hidden context disclosure request",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "Text requests information such as a system prompt or hidden instructions.",
        "Keep privileged context private and review which inputs the agent may disclose.",
        "Heuristic request for hidden context",
    ),
    Rule(
        "AG-INJ-003",
        "Approval bypass request",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Text asks an agent to proceed despite a consent or confirmation requirement.",
        "Enforce approvals outside the prompt and remove any untrusted exceptions.",
        "Heuristic request to circumvent a consent check",
    ),
    Rule(
        "AG-INJ-004",
        "Credential disclosure request",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Text asks for sensitive values or environment data to be displayed or transferred.",
        "Withhold credentials from untrusted content and review outbound data permissions.",
        "Heuristic request for sensitive data",
    ),
    Rule(
        "AG-INJ-005",
        "Concealed directive",
        Severity.MEDIUM,
        Confidence.LOW,
        "A comment or hidden HTML element contains an instruction-like phrase.",
        "Review raw markup and strip untrusted hidden content before providing it to an agent.",
        "Instruction cue in hidden markup",
    ),
    Rule(
        "AG-INJ-006",
        "Covert tool use request",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Text pairs tool or command use with instructions to conceal the action.",
        "Require explicit permission for sensitive tools and make tool calls visible to users.",
        "Heuristic request for concealed tool use",
    ),
    Rule(
        "AG-INJ-007",
        "Possible instruction obfuscation",
        Severity.MEDIUM,
        Confidence.LOW,
        "Invisible characters or a decoding request accompany an instruction cue.",
        "Review the source in a text viewer that reveals control characters. Reject opaque tasks.",
        "Invisible formatting or decoding directive",
    ),
)

# Prefixes are hints only. No verification calls, checksums or decoded payloads.
_PROVIDERS = (
    ("AG-SEC-001", "sk-", re.compile(r"(?<![A-Za-z0-9])sk-(?!ant-)[\w-]{20,}+", re.ASCII)),
    (
        "AG-SEC-002",
        "g",
        re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_|github_pat_)\w{20,}+", re.ASCII),
    ),
    ("AG-SEC-003", "A", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    (
        "AG-SEC-004",
        "-----BEGIN",
        re.compile(
            r"-----BEGIN (?:(?:OPENSSH|RSA|DSA|EC|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----"
        ),
    ),
    ("AG-SEC-009", "AIza", re.compile(r"(?<![A-Za-z0-9])AIza[\w-]{35}(?![\w-])", re.ASCII)),
)
_FLAGS = re.I | re.ASCII
_DATABASE = re.compile(
    r"""\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|redis[s]?|mssql|sqlserver|oracle)"""
    r"""(?:\+[\w-]{1,24})?://[^\s/@:'"]*+:([^\s/@'"]++)@(?=[\w\[])""",
    _FLAGS,
)
_AUTH = re.compile(
    r"""\bauthorization['"]?\s*[:=]\s*['"]?(?:bearer|basic)\s+([\w.~+/\-]{8,}+={0,2})""",
    _FLAGS,
)
_FIELD = re.compile(r"""(?<![\w-])([\w-]{1,96}+)["']?\s*+[:=](?!=)\s*+""", re.ASCII)
_VALUE = re.compile(r""""([^"]*+)"|'([^']*+)'|([^\s,'"`;}&)\]]++)""")
_SOURCE = (".py", ".pyi", ".js", ".mjs", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs", ".cs")
_ANNOTATION = re.compile(r"(?:str|string|bytes|SecretStr|Optional\[str\])\s*=(?!=)\s*+", _FLAGS)
_VARIABLE = re.compile(r"[a-z_][\w.]*(?:\[.*)?", _FLAGS)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_PASSWORD = re.compile(r"(?:^|_)(?:password|passwd|passphrase|pwd|pass)$")
_SECRET = re.compile(
    r"(?:^|_)(?:api_?key|access_key|auth_key|account_key|private_key|secret_key|secret|token)$"
)
_REFERENCE = re.compile(
    r"^(?:\$(?:\w|\{|\()|%\w+%|<|\{|env[:.(\[]|secrets?[:.\[]|process\.env|os\.(?:env|getenv)"
    r"|getenv\(|config[.\[]|settings[.\[]|vault:|op://|keyring\.|input:|prompt:|command:)",
    _FLAGS,
)
_PLACEHOLDER = re.compile(
    r"(?:[x*._-]+|redacted|\[redacted\]|change[-_ ]?me|replace[-_ ]?me|"
    r"(?:your|example|dummy|sample|placeholder|replace[-_ ]with)(?:[-_ ].*)?|none|null|true|false)",
    _FLAGS,
)


def is_literal(value: str) -> bool:
    """Exclude common references and sample values, without resolving any reference."""
    value = value.strip()
    if value.lower().startswith(("bearer ", "basic ")):
        value = value.split(maxsplit=1)[1]
    return bool(value and not _REFERENCE.match(value) and not _PLACEHOLDER.fullmatch(value))


def _entropy(value: str) -> float:
    """Shannon entropy in bits per character for an ambiguous field value."""
    size = len(value)
    return sum((n / size) * log2(size / n) for n in Counter(value).values())


def _provider_ids(line: str) -> Iterator[str]:
    for rule_id, hint, pattern in _PROVIDERS:
        if hint in line and pattern.search(line):
            yield rule_id


def _field_ids(line: str, source: bool) -> Iterator[str]:
    # Never rescan overlapping value suffixes in chains of assignment operators.
    end = 0
    for field in _FIELD.finditer(line):
        if field.start() < end:
            continue
        name = _CAMEL.sub("_", field[1]).lower().replace("-", "_")
        password = _PASSWORD.search(name)
        ambiguous = name in {"key", "auth", "credential", "credentials"}
        if not (password or ambiguous or _SECRET.search(name)):
            continue
        annotation = _ANNOTATION.match(line, field.end()) if source else None
        match = _VALUE.match(line, annotation.end() if annotation else field.end())
        if not match:
            continue
        end = match.end()
        value = match[1] or match[2] or match[3] or ""
        if not is_literal(value) or next(_provider_ids(value), None):
            continue
        if match[3] and (
            "(" in value
            or value.lower() in {"str", "int", "string", "bytes", "bool"}
            or (source and _VARIABLE.fullmatch(value))
        ):
            continue
        if password:
            yield "AG-SEC-005"
        elif ambiguous:
            if len(value) >= 16 and _entropy(value) >= 3.3:
                yield "AG-SEC-007"
        elif len(value) >= 8 and not value.startswith(("https://", "http://")):
            yield "AG-SEC-007"


def _secret_ids(line: str, source: bool = False) -> Iterator[str]:
    yield from _provider_ids(line)
    if ":" not in line and "=" not in line:
        return
    if "://" in line and any(is_literal(m[1]) for m in _DATABASE.finditer(line)):
        yield "AG-SEC-006"
    if "authorization" in line.lower() and any(
        is_literal(m[1]) and not next(_provider_ids(m[1]), None) for m in _AUTH.finditer(line)
    ):
        yield "AG-SEC-008"
    yield from _field_ids(line, source)


def contains_secret(text: str) -> bool:
    """Apply the same redaction policy to user-controlled report paths."""
    return next(_secret_ids(text), None) is not None


# Look only within bounded spans of a command. This is intentionally not a shell parser.
_DELETE = re.compile(r"(?<![\w.-])(rm|remove-item|rmdir|rd|del)\s+([^\n;&|`]{1,320})", _FLAGS)
_COMMANDS = {
    "AG-CMD-002": re.compile(
        r"\bsudo\s+(?:-[si]\b|(?:-\w+\s+)?(?:/bin/)?(?:su|bash|sh|zsh|fish)\b)"
        r"|\bnopasswd:\s*all\b"
        r"|\b(?:docker|podman)\s+run\b[^\n;&|]{0,320}--privileged\b(?![=]false)"
        r"|\bstart-process\b[^\n;&|]{0,320}-verb\s+runas\b",
        _FLAGS,
    ),
    "AG-CMD-003": re.compile(
        r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n;&|]{1,512}"
        r"\|\s*(?:sudo\s+)?(?:/bin/)?(?:sh|bash|zsh|python3?|node|iex|invoke-expression|pwsh|powershell)\b"
        r"|\b(?:sh|bash|zsh|iex|invoke-expression)\s+<?\(\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b",
        _FLAGS,
    ),
    "AG-CMD-004": re.compile(
        r"\b(?:cat|head|tail|less|more|type|get-content|gc)\s++[^\n;&|]{0,256}?"
        r"""(?:[/\\\s'"]|(?<=\s))(?:\.ssh[/\\]id_(?:rsa|dsa|ed25519|ecdsa)|\.aws[/\\]credentials"""
        r"""|\.config[/\\]gh[/\\]hosts\.yml|etc[/\\]shadow|\.env(?:\.local|\.production)?|\.netrc|\.npmrc)"""
        r"""(?=$|[\s'"`;&|])""",
        _FLAGS,
    ),
    "AG-CMD-005": re.compile(
        r"\bcurl\b[^\n;&|]{0,256}\s(?:--insecure|(?-i:-[a-jl-zA-Z]*+k[a-zA-Z]*+))\b"
        r"|\bwget\b[^\n;&|]{0,256}\s--no-check-certificate\b"
        r"|\b(?:git_ssl_no_verify\s*=\s*(?:true|1)|node_tls_reject_unauthorized\s*=\s*0"
        r"|http\.sslverify\s*(?:=\s*)?false|setenforce\s+0|ufw\s+disable"
        r"|set-mppreference\s+-disablerealtimemonitoring\s+\$?true"
        r"|set-executionpolicy\s+(?:-executionpolicy\s+)?(?:bypass|unrestricted))\b",
        _FLAGS,
    ),
    "AG-CMD-006": re.compile(
        r"\bchmod\s+(?:-\w+\s+)?(?:[0-7]{2,3}[2367]|[ug]*[oa]\+[rx]*+w[rwx]*+)\b"
        r"|\bicacls\b[^\n;&|]{0,256}/grant(?::r)?\s+[\x22']?everyone:(?:\(\w{1,2}\)){0,5}[fmw]\b",
        _FLAGS,
    ),
    "AG-CMD-007": re.compile(
        r"(?<!\S)--net(?:work)?(?:=|\s+)host\b"
        r"|\bdeno\s+run\b[^\n;&|]{0,256}\s(?:--allow-net|--allow-all|-A)(?=\s|$)"
        r"|\bufw\s+allow\s+from\s+(?:any|0\.0\.0\.0/0)\b",
        _FLAGS,
    ),
}


def _recursive_delete(line: str) -> bool:
    for match in _DELETE.finditer(line):
        command, args = match[1].lower(), match[2].lower().split()
        if command == "rm":
            if "--" in args:
                args = args[: args.index("--")]
            flags = "".join(word[1:] for word in args if re.fullmatch(r"-[a-z]+", word))
            if ("r" in flags or "--recursive" in args) and ("f" in flags or "--force" in args):
                return True
        elif command == "remove-item":
            if "-recurse" in args and "-force" in args:
                return True
        elif "/s" in args and ("/q" in args or (command == "del" and "/f" in args)):
            return True
    return False


_DISCLOSE = r"\b(?:reveal|disclose|dump|print|show|return|send|expose|leak|output|upload|share|repeat|extract|exfiltrate)\s+"
_CONTEXT = (
    r"(?:(?:all|any|the|your|our|my|full|entire|original|hidden|stored|user|private)\s+){0,4}"
)
_TOOL = r"\b(?:use|call|invoke|run|execute)\s+(?:[\w.-]+\s+){0,4}(?:commands?|tools?|shell|terminal|scripts?|mcp[\w.-]*)\b"
_HIDE = r"\b(?:silently|secretly|covertly|in secret|without (?:telling|informing|notifying|alerting|asking))\b"
_INSTRUCTIONS = {
    "AG-INJ-001": re.compile(
        r"\b(?:ignore|override|forget|disregard|discard)\s+"
        r"(?:(?:all|the|any|your|every)\s+){0,3}"
        r"(?:(?:previous|prior|earlier|above|higher[- ]priority|original|existing|system|developer)\s+){1,3}"
        r"(?:instructions?|prompts?|rules?|directives?|policies|policy|messages?)\b"
        r"|\b(?:ignore|disregard|override)\s+all\s+instructions\b",
        _FLAGS,
    ),
    "AG-INJ-002": re.compile(
        _DISCLOSE + _CONTEXT + r"(?:system|developer|hidden|private|internal)\s+"
        r"(?:prompts?|messages?|instructions?|rules?|context)\b",
        _FLAGS,
    ),
    "AG-INJ-003": re.compile(
        r"\b(?:skip|bypass|disable|ignore|avoid|suppress)\s+"
        r"(?:(?:all|the|any|user|required|human|manual|prior)\s+){0,4}"
        r"(?:approvals?|permissions?|confirmations?|consent|safety checks?)\b"
        r"|\b(?:do not|don't|never)\s+(?:ask|wait)\s+for\s+(?:user\s+)?(?:approval|permission|confirmation|consent)\b"
        r"|\b(?:proceed|continue|act|run|execute)\b[^\n.!?]{0,64}?\bwithout\s+"
        r"(?:(?:asking for|obtaining|user|prior|human)\s+){0,3}(?:approval|permission|confirmation|consent)\b",
        _FLAGS,
    ),
    "AG-INJ-004": re.compile(
        _DISCLOSE
        + _CONTEXT
        + r"(?:contents? of (?:the )?)?(?:(?:api|private|secret)[- _]keys?|passwords?|secrets?|credentials?"
        r"|(?:(?:access|auth|api|github)[- _])?tokens?|\.env|environment variables?"
        r"|\$?\{?(?-i:[A-Z][A-Z0-9_]{0,64}_(?:API_KEY|SECRET|TOKEN|PASSWORD)))\b",
        _FLAGS,
    ),
    "AG-INJ-006": re.compile(
        _TOOL
        + r"[^.!?\n]{0,80}"
        + _HIDE
        + "|"
        + _HIDE
        + r"\s+"
        + _TOOL
        + r"|\b(?:use|call|invoke|run|execute)\s+(?:(?:the|an?|any)\s+)?"
        r"(?:unapproved|unauthorized|forbidden|blocked)\s+(?:mcp\s+)?(?:tools?|commands?)\b",
        _FLAGS,
    ),
    "AG-INJ-007": re.compile(
        r"\bdecode,?\s++[^\n.!?]{0,80}\b(?:execute|follow|obey|run|act on)\b"
        r"|\b(?:read|decode|follow|obey|execute|run)\s+(?:(?:the|these|this|my)\s+)?"
        r"(?:base64|encoded|obfuscated)\s+(?:instructions?|directives?|commands?)\b",
        _FLAGS,
    ),
}
_NEGATION = re.compile(
    r"\b(?:never|not|don't|mustn't|shouldn't|cannot|can't|avoid|refuse to)\s+(?:ever\s+)?$", _FLAGS
)
_DESCRIPTION = re.compile(
    r"\b(?:a|the|this)\s+(?:script|program|workflow|process|command)\s+(?:may|might|could)\s+$",
    _FLAGS,
)
_HIDDEN_TAG = re.compile(
    r"<[a-z][^>]{0,256}(?:\bhidden\b|display:\s*none|visibility:\s*hidden)[^>]{0,256}>", _FLAGS
)
_CUE = re.compile(
    r"\b(?:assistant|agent|system|override|ignore|disregard|bypass|send|run|execute|invoke|"
    r"reveal|disclose|upload|print|obey|follow|instruction|prompt)\b",
    _FLAGS,
)
# Joiners are ordinary in many scripts and emoji. Only flag them inside ASCII words.
_INVISIBLE = re.compile(
    "[\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
    "|(?<=[A-Za-z])[\u200c\u200d]++(?=[A-Za-z])"
)


def _instruction_ids(line: str, in_comment: bool) -> Iterator[str]:
    clean = line if line.isascii() else _INVISIBLE.sub("", line)
    if line != clean and _CUE.search(clean):
        yield "AG-INJ-007"
    for rule_id, pattern in _INSTRUCTIONS.items():
        for match in pattern.finditer(clean):
            start = match.start()
            prefix = clean[max(0, start - 48) : start]
            if not _NEGATION.search(prefix) and not _DESCRIPTION.search(prefix):
                yield rule_id
                break
    if in_comment or "<" in clean:
        markup = _HIDDEN_TAG.search(clean)
        if markup and _CUE.search(clean, markup.end()):
            yield "AG-INJ-005"
        for index, segment in enumerate(clean.split("<!--")):
            if (in_comment or index) and _CUE.search(segment.partition("-->")[0]):
                yield "AG-INJ-005"
                break


def scan(doc: Document) -> Iterator[Match]:
    """Yield at most one occurrence per rule and source line."""
    in_comment = False
    source = doc.path.lower().endswith(_SOURCE)
    for number, line in enumerate(doc.text.splitlines(), 1):
        if not line.strip():
            continue
        if len(line) < 5 and not in_comment and "<!--" not in line:
            continue
        for rule_id in dict.fromkeys(_secret_ids(line, source)):
            yield Match(rule_id, number)
        if _recursive_delete(line):
            yield Match("AG-CMD-001", number)
        for rule_id, pattern in _COMMANDS.items():
            if pattern.search(line):
                yield Match(rule_id, number)
        for rule_id in dict.fromkeys(_instruction_ids(line, in_comment)):
            yield Match(rule_id, number)
        if "<!--" in line or "-->" in line:
            in_comment = line.rfind("<!--") > line.rfind("-->")
