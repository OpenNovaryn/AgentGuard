"""Bounded snapshots of finding identities, never source evidence."""

import json
import re
from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path

from agentguard.engine.models import AgentGuardError
from agentguard.utils.files import input_path, read_bytes, write_new

MAX_BYTES = 4 * 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")


def fingerprint(rule_id: str, relative_path: str, line: int) -> str:
    identity = json.dumps([rule_id, relative_path, line], ensure_ascii=True)
    return sha256(identity.encode("ascii")).hexdigest()


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate object key")
    return result


def load_baseline(path: Path) -> frozenset[str]:
    try:
        data = json.loads(
            read_bytes(input_path(path), MAX_BYTES).decode("utf-8"), object_pairs_hook=_unique_keys
        )
    except (OSError, OverflowError, ValueError, RecursionError) as exc:
        raise AgentGuardError("Cannot read baseline: expected bounded UTF-8 JSON.") from exc
    if (
        not isinstance(data, dict)
        or data.keys() != {"schema_version", "fingerprints"}
        or type(data["schema_version"]) is not int
        or data["schema_version"] != 1
        or not isinstance(data["fingerprints"], list)
        or not all(isinstance(key, str) and DIGEST.fullmatch(key) for key in data["fingerprints"])
    ):
        raise AgentGuardError("Invalid AgentGuard baseline. Expected schema version 1.")
    keys = frozenset(data["fingerprints"])
    if len(keys) != len(data["fingerprints"]):
        raise AgentGuardError("Invalid AgentGuard baseline: duplicate findings.")
    return keys


def save_baseline(path: Path, fingerprints: Iterable[str]) -> None:
    data = {"schema_version": 1, "fingerprints": sorted(set(fingerprints))}
    text = json.dumps(data, indent=2) + "\n"
    if len(text) > MAX_BYTES:
        raise AgentGuardError("Baseline exceeds the size limit.")
    write_new(path, text)
