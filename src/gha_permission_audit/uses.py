"""Parse a `uses:` value. Local paths, docker images, actions, reusable workflows."""

from __future__ import annotations

import re
from dataclasses import dataclass

_FULL_SHA = re.compile(r"[0-9a-fA-F]{40}")
_DIGEST = re.compile(r"[0-9a-fA-F]{64}")


@dataclass(frozen=True)
class UsesRef:
    raw: str
    kind: str
    action_id: str | None
    ref: str | None
    digest: str | None


def parse_uses(raw: str) -> UsesRef:
    text = raw.strip()
    if text.startswith("./"):
        return UsesRef(text, "local", None, None, None)
    if text.startswith("docker://"):
        image = text[len("docker://") :]
        marker = "@sha256:"
        if marker in image:
            digest = image.rsplit(marker, 1)[1]
            return UsesRef(text, "docker", None, None, digest)
        return UsesRef(text, "docker", None, None, None)
    if "@" in text:
        path, ref = text.rsplit("@", 1)
    else:
        path, ref = text, None
    if not path or "/" not in path:
        return UsesRef(text, "invalid", None, ref, None)
    if "/.github/workflows/" in path and path.endswith((".yml", ".yaml")):
        kind = "reusable"
    else:
        kind = "action"
    return UsesRef(text, kind, path.lower(), ref, None)


def is_full_sha(ref: str | None) -> bool:
    return ref is not None and _FULL_SHA.fullmatch(ref) is not None


def is_sha256_digest(digest: str | None) -> bool:
    return digest is not None and _DIGEST.fullmatch(digest) is not None


def is_pinned(parsed: UsesRef) -> bool:
    if parsed.kind == "local":
        return True
    if parsed.kind == "docker":
        return is_sha256_digest(parsed.digest)
    if parsed.kind in {"action", "reusable"}:
        return is_full_sha(parsed.ref)
    return False
