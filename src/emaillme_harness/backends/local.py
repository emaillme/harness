"""Zero-dependency local/in-memory backend for development, demos, and unit tests.

Uses real AES-256-GCM envelope encryption with per-owner random 256-bit DEKs so
security invariants (AAD binding, ciphertext-at-rest, tamper detection) behave
identically to the AWS KMS backend without requiring AWS credentials.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from emaillme_harness.protocols import BlobObject

SEAL_PREFIX = "lv1:"
SEALED_BINARY_MAGIC = b"LV1B"


def owner_hash(owner_id: str) -> str:
    return hashlib.sha256((owner_id or "").strip().lower().encode("utf-8")).hexdigest()[:32]


class MemoryBlobStore:
    """In-memory implementation of :class:`~emaillme_harness.protocols.BlobStore`."""

    def __init__(self) -> None:
        self._objects: dict[str, tuple[bytes, str]] = {}

    def get_bytes(self, key: str) -> bytes | None:
        entry = self._objects.get(key)
        return entry[0] if entry is not None else None

    def put_bytes(
        self, key: str, data: bytes, *, content_type: str = "application/octet-stream"
    ) -> None:
        del content_type
        self._objects[key] = (bytes(data), datetime.now(UTC).isoformat())

    def delete(self, key: str) -> None:
        self._objects.pop(key, None)

    def list_prefix(self, prefix: str) -> list[BlobObject]:
        out: list[BlobObject] = []
        for k, (data, ts) in self._objects.items():
            if k.startswith(prefix):
                out.append(BlobObject(key=k, size_bytes=len(data), last_modified=ts))
        out.sort(key=lambda obj: obj.key)
        return out


class MemoryStateStore:
    """In-memory implementation of :class:`~emaillme_harness.protocols.StateStore`."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], dict[str, Any]] = {}

    def get_item(self, pk: str, sk: str) -> dict[str, Any] | None:
        item = self._items.get((pk, sk))
        return copy.deepcopy(item) if item is not None else None

    def put_item(self, item: dict[str, Any], *, if_not_exists: bool = False) -> bool:
        key = (str(item["pk"]), str(item["sk"]))
        if if_not_exists and key in self._items:
            return False
        self._items[key] = copy.deepcopy(item)
        return True

    def update_fields(
        self,
        pk: str,
        sk: str,
        fields: dict[str, Any],
        *,
        expected_fields: dict[str, Any] | None = None,
    ) -> bool:
        key = (pk, sk)
        existing = self._items.get(key)
        if expected_fields is not None:
            if existing is None:
                return False
            for k, expected in expected_fields.items():
                if existing.get(k) != expected:
                    return False
        if existing is None:
            existing = {"pk": pk, "sk": sk}
            self._items[key] = existing
        existing.update(copy.deepcopy(fields))
        return True

    def delete_item(self, pk: str, sk: str) -> None:
        self._items.pop((pk, sk), None)

    def query_pk(
        self,
        pk: str,
        *,
        sk_prefix: str = "",
        ascending: bool = True,
    ) -> list[dict[str, Any]]:
        matches = [
            copy.deepcopy(v)
            for (item_pk, item_sk), v in self._items.items()
            if item_pk == pk and (not sk_prefix or item_sk.startswith(sk_prefix))
        ]
        matches.sort(key=lambda row: str(row.get("sk", "")), reverse=not ascending)
        return matches


class LocalAesCrypto:
    """Local AES-256-GCM envelope encryption using per-owner ephemeral 256-bit DEKs."""

    def __init__(self) -> None:
        self._keys: dict[str, bytes] = {}

    def _owner_key(self, owner_id: str) -> tuple[str, bytes]:
        oh = owner_hash(owner_id)
        dek = self._keys.get(oh)
        if dek is None:
            dek = os.urandom(32)
            self._keys[oh] = dek
        return oh, dek

    def seal_json(self, owner_id: str, field: str, value: Any) -> str:
        oh, dek = self._owner_key(owner_id)
        nonce = os.urandom(12)
        data = json.dumps(value, separators=(",", ":"), default=str).encode("utf-8")
        ct = AESGCM(dek).encrypt(nonce, data, f"{oh}|{field}".encode())
        return SEAL_PREFIX + base64.b64encode(nonce + ct).decode("ascii")

    def open_json(self, owner_id: str, field: str, sealed: str) -> Any:
        if not self.is_sealed(sealed):
            raise ValueError("not_sealed")
        oh, dek = self._owner_key(owner_id)
        raw = base64.b64decode(sealed[len(SEAL_PREFIX) :])
        plain = AESGCM(dek).decrypt(raw[:12], raw[12:], f"{oh}|{field}".encode())
        return json.loads(plain)

    def is_sealed(self, value: Any) -> bool:
        return isinstance(value, str) and value.startswith(SEAL_PREFIX)

    def seal_bytes(self, owner_id: str, path: str, payload: bytes) -> bytes:
        oh, dek = self._owner_key(owner_id)
        nonce = os.urandom(12)
        aad = f"{oh}|ws:{path}".encode()
        ct = AESGCM(dek).encrypt(nonce, payload, aad)
        return SEALED_BINARY_MAGIC + nonce + ct

    def open_bytes(self, owner_id: str, path: str, sealed: bytes) -> bytes:
        if not sealed.startswith(SEALED_BINARY_MAGIC) or len(sealed) < len(SEALED_BINARY_MAGIC) + 28:
            raise ValueError("corrupt_sealed_workspace_object")
        oh, dek = self._owner_key(owner_id)
        body = sealed[len(SEALED_BINARY_MAGIC) :]
        nonce, ct = body[:12], body[12:]
        aad = f"{oh}|ws:{path}".encode()
        return AESGCM(dek).decrypt(nonce, ct, aad)


class MemoryApprovalGate:
    """In-memory :class:`~emaillme_harness.protocols.ApprovalGate` recording pauses & decisions."""

    def __init__(self) -> None:
        self.started: list[dict[str, Any]] = []
        self.completed: list[dict[str, Any]] = []

    def start_pause(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        thread_id: str,
        approval_id: str,
        tool_name: str,
    ) -> str:
        exec_ref = f"local:aprv:{approval_id}"
        self.started.append(
            {
                "execution_ref": exec_ref,
                "tenant_id": tenant_id,
                "owner_id": owner_id,
                "thread_id": thread_id,
                "approval_id": approval_id,
                "tool_name": tool_name,
            }
        )
        return exec_ref

    def complete_pause(
        self,
        *,
        task_token: str,
        approved: bool,
        payload: dict[str, Any],
    ) -> None:
        self.completed.append(
            {
                "task_token": task_token,
                "approved": approved,
                "payload": copy.deepcopy(payload),
            }
        )


class MemoryScheduler:
    """In-memory :class:`~emaillme_harness.protocols.WakeupScheduler`."""

    def __init__(self) -> None:
        self.schedules: dict[str, dict[str, Any]] = {}

    def create_schedule(
        self,
        *,
        name: str,
        schedule_expression: str,
        payload: dict[str, Any],
        one_shot: bool = False,
    ) -> None:
        self.schedules[name] = {
            "name": name,
            "schedule_expression": schedule_expression,
            "payload": copy.deepcopy(payload),
            "one_shot": one_shot,
        }

    def delete_schedule(self, *, name: str) -> None:
        self.schedules.pop(name, None)


@dataclass
class LocalBackend:
    """Convenience bundle of all local in-memory backend implementations."""

    blobs: MemoryBlobStore = field(default_factory=MemoryBlobStore)
    state: MemoryStateStore = field(default_factory=MemoryStateStore)
    crypto: LocalAesCrypto = field(default_factory=LocalAesCrypto)
    approval_gate: MemoryApprovalGate = field(default_factory=MemoryApprovalGate)
    scheduler: MemoryScheduler = field(default_factory=MemoryScheduler)
