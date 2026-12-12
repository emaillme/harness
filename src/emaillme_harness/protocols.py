"""Pluggable backend protocols for emaillme-harness.

AWS-native implementations live in :mod:`emaillme_harness.backends.aws`
(DynamoDB, S3, KMS, Step Functions, EventBridge Scheduler). Zero-dependency
local/in-memory implementations live in :mod:`emaillme_harness.backends.local`.

To target another cloud (Cloudflare R2/D1/Workflows, GCP GCS/Firestore/Tasks,
Postgres/Vault, etc.), implement these four structural protocols.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class BlobObject:
    """Metadata for a stored workspace object."""

    key: str
    size_bytes: int
    last_modified: str = ""


@runtime_checkable
class BlobStore(Protocol):
    """Object storage for per-tenant sealed workspace files."""

    def get_bytes(self, key: str) -> bytes | None:
        """Return raw bytes for *key*, or ``None`` if not found."""
        ...

    def put_bytes(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> None:
        """Store raw bytes at *key*."""
        ...

    def delete(self, key: str) -> None:
        """Delete *key* if it exists."""
        ...

    def list_prefix(self, prefix: str) -> list[BlobObject]:
        """List all objects whose key starts with *prefix*."""
        ...


@runtime_checkable
class StateStore(Protocol):
    """Single-table key/value + prefix-query store for sessions, approvals, trust, and schedules."""

    def get_item(self, pk: str, sk: str) -> dict[str, Any] | None:
        """Return the stored item dict for ``(pk, sk)``, or ``None``."""
        ...

    def put_item(
        self,
        item: dict[str, Any],
        *,
        if_not_exists: bool = False,
    ) -> bool:
        """Persist *item* (which must contain ``pk`` and ``sk``).

        When ``if_not_exists=True``, returns ``False`` if the item already exists
        instead of overwriting it.
        """
        ...

    def update_fields(
        self,
        pk: str,
        sk: str,
        fields: dict[str, Any],
        *,
        expected_fields: dict[str, Any] | None = None,
    ) -> bool:
        """Merge *fields* into an existing item at ``(pk, sk)``.

        When *expected_fields* is provided, the update only succeeds if the
        item exists and every key/value in *expected_fields* matches the
        stored item; returns ``True`` if updated, ``False`` on condition failure.
        """
        ...

    def delete_item(self, pk: str, sk: str) -> None:
        """Delete the item at ``(pk, sk)`` if present."""
        ...

    def query_pk(
        self,
        pk: str,
        *,
        sk_prefix: str = "",
        ascending: bool = True,
    ) -> list[dict[str, Any]]:
        """Query all items with partition key *pk* (optionally filtered by *sk_prefix*)."""
        ...


@runtime_checkable
class EnvelopeCrypto(Protocol):
    """Per-owner envelope encryption for JSON fields and binary workspace objects."""

    def seal_json(self, owner_id: str, field: str, value: Any) -> str:
        """Encrypt a JSON-serializable *value* bound to ``(owner_id, field)``."""
        ...

    def open_json(self, owner_id: str, field: str, sealed: str) -> Any:
        """Decrypt a sealed JSON string produced by :meth:`seal_json`."""
        ...

    def is_sealed(self, value: Any) -> bool:
        """Return ``True`` if *value* is a sealed string produced by this crypto backend."""
        ...

    def seal_bytes(self, owner_id: str, path: str, payload: bytes) -> bytes:
        """Encrypt raw *payload* bytes bound to ``(owner_id, path)``."""
        ...

    def open_bytes(self, owner_id: str, path: str, sealed: bytes) -> bytes:
        """Decrypt raw bytes produced by :meth:`seal_bytes`."""
        ...


@runtime_checkable
class ApprovalGate(Protocol):
    """Optional pause-only orchestration for human-in-the-loop tool approvals."""

    def start_pause(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        thread_id: str,
        approval_id: str,
        tool_name: str,
    ) -> str:
        """Start a durable pause execution and return its execution identifier/ARN."""
        ...

    def complete_pause(
        self,
        *,
        task_token: str,
        approved: bool,
        payload: dict[str, Any],
    ) -> None:
        """Resume or fail the paused execution once a human decides."""
        ...


@runtime_checkable
class WakeupScheduler(Protocol):
    """Optional durable scheduler for proactive agent wakeups (reminders, follow-ups, dreaming)."""

    def create_schedule(
        self,
        *,
        name: str,
        schedule_expression: str,
        payload: dict[str, Any],
        one_shot: bool = False,
    ) -> None:
        """Register a scheduled wakeup."""
        ...

    def delete_schedule(self, *, name: str) -> None:
        """Remove a previously registered schedule."""
        ...
