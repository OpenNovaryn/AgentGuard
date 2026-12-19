"""Normalize untrusted path components before presentation."""

import hashlib
import unicodedata

from agentguard.rules.text import contains_secret


def display_path(path: str) -> str:
    """Mask credential-shaped components. Escape controls and workflow command prefixes."""
    safe: list[str] = []
    for part in path.split("/"):
        if contains_secret(part):
            # Only hash a hidden path component to distinguish separate files.
            digest = hashlib.sha256(part.encode("utf-8", "surrogatepass")).hexdigest()[:12]
            safe.append(f"_redacted_{digest}")
            continue
        value = "".join(
            f"\\u{ord(ch):04x}"
            if unicodedata.category(ch)[0] == "C" or ch in "\u2028\u2029"
            else ch
            for ch in part
        )
        safe.append(value.replace("::", "%3A%3A").replace("##[", "%23%23["))
    return "/".join(safe)
