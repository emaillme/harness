"""Per-tenant envelope-encrypted virtual workspace (Filesystem-as-Context).

Objects are stored under ``workspaces/<tenant_id>/<rel_path>`` via a
:class:`~emaillme_harness.protocols.BlobStore` and encrypted client-side with
AES-256-GCM through an :class:`~emaillme_harness.protocols.EnvelopeCrypto`
provider, binding ciphertext AAD to ``(owner_id, rel_path)``.
"""

from __future__ import annotations

import base64
import logging
import time
from dataclasses import dataclass
from typing import Any

from emaillme_harness.policy import TierPolicy, standard_policy, validate_identifier
from emaillme_harness.protocols import BlobStore, EnvelopeCrypto, StateStore
from emaillme_harness.skills import SkillMeta, parse_skill_frontmatter

logger = logging.getLogger(__name__)

PROFILE_PATH = "PROFILE.md"
MEMORY_PATH = "MEMORY.md"
MAX_PROFILE_BYTES = 4096
MAX_MEMORY_BYTES = 16_384
MAX_READ_CHARS = 12_000
ALLOWED_ROOT_FILES = frozenset({PROFILE_PATH, MEMORY_PATH})
ALLOWED_PREFIXES = ("skills/", "files/", "scratch/", "plans/")
OWNER_ONLY_WRITE_PATHS = frozenset({PROFILE_PATH})
OWNER_ONLY_WRITE_PREFIXES = ("skills/",)
SEALED_OVERHEAD_BYTES = 32  # 4-byte magic + 12-byte nonce + 16-byte GCM tag


class WorkspaceAccessError(PermissionError):
    """Raised when a path escapes the workspace jail or violates write permissions."""


class WorkspaceQuotaError(ValueError):
    """Raised when a workspace write would exceed the tenant's storage quota."""


def normalize_workspace_path(rel_path: str) -> str:
    """Validate and canonicalize a relative path inside a tenant workspace."""
    raw = (rel_path or "").strip().replace("\\", "/")
    while raw.startswith("/"):
        raw = raw[1:]
    if not raw or "\x00" in raw:
        raise WorkspaceAccessError("invalid_workspace_path")
    parts = [p for p in raw.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise WorkspaceAccessError("path_traversal_blocked")
    norm = "/".join(parts)
    if norm in ALLOWED_ROOT_FILES:
        return norm
    if any(norm.startswith(prefix) and len(norm) > len(prefix) for prefix in ALLOWED_PREFIXES):
        return norm
    raise WorkspaceAccessError(f"path_not_allowed:{norm}")


@dataclass(frozen=True)
class WorkspaceFileInfo:
    path: str
    size_bytes: int
    last_modified: str = ""


class SealedWorkspace:
    """Per-tenant virtual filesystem backed by ``BlobStore`` + ``EnvelopeCrypto``."""

    def __init__(
        self,
        *,
        blobs: BlobStore,
        crypto: EnvelopeCrypto,
        tenant_id: str,
        owner_id: str,
        state: StateStore | None = None,
        policy: TierPolicy | None = None,
    ) -> None:
        self._blobs = blobs
        self._crypto = crypto
        self._state = state
        self._tenant_id = validate_identifier(tenant_id, field="tenant_id")
        self._owner_id = owner_id
        self._policy = policy or standard_policy()

    @property
    def tenant_id(self) -> str:
        return self._tenant_id

    @property
    def prefix(self) -> str:
        return f"workspaces/{self._tenant_id}/"

    def _blob_key(self, rel_path: str) -> str:
        return f"{self.prefix}{normalize_workspace_path(rel_path)}"

    def _check_write_permission(self, rel_path: str, *, caller: str) -> None:
        if caller == "owner":
            return
        if rel_path in OWNER_ONLY_WRITE_PATHS or any(
            rel_path.startswith(p) for p in OWNER_ONLY_WRITE_PREFIXES
        ):
            raise WorkspaceAccessError(f"owner_only_write:{rel_path}")

    def list_files(self, subdir: str = "") -> list[WorkspaceFileInfo]:
        clean_sub = (subdir or "").strip().replace("\\", "/").lstrip("/")
        if clean_sub and not clean_sub.endswith("/"):
            clean_sub += "/"
        if clean_sub and clean_sub not in ALLOWED_PREFIXES:
            raise WorkspaceAccessError(f"invalid_list_prefix:{clean_sub}")
        full_prefix = f"{self.prefix}{clean_sub}"
        out: list[WorkspaceFileInfo] = []
        for obj in self._blobs.list_prefix(full_prefix):
            if not obj.key.startswith(self.prefix):
                continue
            rel = obj.key[len(self.prefix) :]
            if not rel:
                continue
            out.append(
                WorkspaceFileInfo(
                    path=rel,
                    size_bytes=max(0, int(obj.size_bytes) - SEALED_OVERHEAD_BYTES),
                    last_modified=obj.last_modified,
                )
            )
        out.sort(key=lambda item: item.path)
        return out

    def read_bytes(self, rel_path: str) -> bytes | None:
        norm = normalize_workspace_path(rel_path)
        raw = self._blobs.get_bytes(self._blob_key(norm))
        if raw is None:
            return None
        return self._crypto.open_bytes(self._owner_id, norm, raw)

    def read_text(
        self, rel_path: str, *, offset: int = 0, limit: int = MAX_READ_CHARS
    ) -> str | None:
        data = self.read_bytes(rel_path)
        if data is None:
            return None
        text = data.decode("utf-8", errors="replace")
        start = max(0, int(offset))
        cap = max(1, min(int(limit), MAX_READ_CHARS))
        return text[start : start + cap]

    def write_bytes(self, rel_path: str, data: bytes, *, caller: str = "agent") -> int:
        norm = normalize_workspace_path(rel_path)
        self._check_write_permission(norm, caller=caller)
        if norm == PROFILE_PATH and len(data) > MAX_PROFILE_BYTES:
            raise WorkspaceQuotaError("profile_exceeds_4kb")
        if norm == MEMORY_PATH and len(data) > MAX_MEMORY_BYTES:
            raise WorkspaceQuotaError("memory_exceeds_16kb")
        if len(data) > self._policy.max_file_bytes:
            raise WorkspaceQuotaError("file_exceeds_max_bytes")

        existing = self.list_files()
        current_total = sum(f.size_bytes for f in existing if f.path != norm)
        if current_total + len(data) > self._policy.workspace_quota_bytes:
            raise WorkspaceQuotaError("workspace_quota_exceeded")

        if norm.startswith("skills/"):
            existing_skills = {f.path for f in existing if f.path.startswith("skills/")}
            if norm not in existing_skills and len(existing_skills) >= self._policy.max_skills:
                raise WorkspaceQuotaError("max_skills_exceeded")

        sealed = self._crypto.seal_bytes(self._owner_id, norm, data)
        self._blobs.put_bytes(self._blob_key(norm), sealed, content_type="application/octet-stream")
        file_count = len(existing) + (0 if any(f.path == norm for f in existing) else 1)
        self._refresh_manifest(total_bytes=current_total + len(data), file_count=file_count)
        return len(data)

    def write_text(self, rel_path: str, content: str, *, caller: str = "agent") -> int:
        return self.write_bytes(rel_path, (content or "").encode("utf-8"), caller=caller)

    def delete_file(self, rel_path: str, *, caller: str = "agent") -> bool:
        norm = normalize_workspace_path(rel_path)
        self._check_write_permission(norm, caller=caller)
        self._blobs.delete(self._blob_key(norm))
        remaining = self.list_files()
        self._refresh_manifest(
            total_bytes=sum(f.size_bytes for f in remaining),
            file_count=len(remaining),
        )
        return True

    def search_text(
        self, query: str, *, subdir: str = "", max_hits: int = 20
    ) -> list[dict[str, Any]]:
        needle = (query or "").strip().lower()
        if not needle:
            return []
        hits: list[dict[str, Any]] = []
        for item in self.list_files(subdir):
            if item.size_bytes > 512_000:
                continue
            text = self.read_text(item.path, offset=0, limit=MAX_READ_CHARS)
            if not text:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                if needle in line.lower():
                    hits.append({"path": item.path, "line": line_no, "snippet": line[:200]})
                    if len(hits) >= max_hits:
                        return hits
        return hits

    def list_skills(self) -> list[SkillMeta]:
        metas: list[SkillMeta] = []
        for item in self.list_files("skills/"):
            if not item.path.endswith(".md"):
                continue
            text = self.read_text(item.path, offset=0, limit=2048)
            if text is not None:
                metas.append(parse_skill_frontmatter(item.path, text))
        return metas

    def offload_scratch(self, run_id: str, tool_name: str, seq: int, content: str) -> str:
        safe_run = (
            "".join(c for c in (run_id or "run") if c.isalnum() or c in "-_")[:32] or "run"
        )
        safe_tool = (
            "".join(c for c in (tool_name or "tool") if c.isalnum() or c in "-_")[:32] or "tool"
        )
        rel_path = f"scratch/{safe_run}/{safe_tool}_{seq:02d}.txt"
        self.write_text(rel_path, content, caller="agent")
        return rel_path

    def _refresh_manifest(self, *, total_bytes: int, file_count: int) -> None:
        if self._state is None:
            return
        try:
            self._state.put_item(
                {
                    "pk": f"ws#{self._tenant_id}",
                    "sk": "meta",
                    "total_bytes": int(total_bytes),
                    "file_count": int(file_count),
                    "updated_at": int(time.time()),
                }
            )
        except Exception:
            # Manifest is an advisory cache; BlobStore remains the source of truth.
            logger.warning("workspace_manifest_refresh_failed tenant=%s", self._tenant_id)

    def export_public_file(self, rel_path: str) -> dict[str, Any] | None:
        norm = normalize_workspace_path(rel_path)
        data = self.read_bytes(norm)
        if data is None:
            return None
        try:
            text = data.decode("utf-8")
            return {"path": norm, "encoding": "utf-8", "content": text, "size_bytes": len(data)}
        except UnicodeDecodeError:
            return {
                "path": norm,
                "encoding": "base64",
                "content": base64.b64encode(data).decode("ascii"),
                "size_bytes": len(data),
            }
