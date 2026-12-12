"""Append-only durable session event log decoupled from the LLM context window.

Single-table key layout:
- Metadata: ``pk = sess#<tenant_id>#<thread_id>``, ``sk = meta``
- Events:   ``pk = sess#<tenant_id>#<thread_id>``, ``sk = ev#<000001>``
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from emaillme_harness.policy import validate_identifier
from emaillme_harness.protocols import EnvelopeCrypto, StateStore

SESSION_TTL_SECONDS = 90 * 24 * 3600
INLINE_PAYLOAD_MAX_BYTES = 4096
MAX_SEQ_RETRIES = 16


def session_pk(tenant_id: str, thread_id: str) -> str:
    clean_tid = validate_identifier(tenant_id, field="tenant_id")
    clean_thr = validate_identifier(thread_id, field="thread_id")
    return f"sess#{clean_tid}#{clean_thr}"


def event_sk(seq: int) -> str:
    return f"ev#{seq:06d}"


@dataclass
class SessionMetadata:
    tenant_id: str
    thread_id: str
    status: str = "active"  # active | paused | done
    last_seq: int = 0
    compaction_seq: int = 0
    execution_ref: str = ""
    updated_at: int = 0


@dataclass(frozen=True)
class SessionEvent:
    seq: int
    event_type: str
    payload: dict[str, Any]
    created_at: int = 0
    scratch_ref: str = ""


class SessionLog:
    """Append-only envelope-sealed session event store."""

    def __init__(
        self,
        *,
        state: StateStore,
        crypto: EnvelopeCrypto,
        tenant_id: str,
        thread_id: str,
        owner_id: str,
        ttl_seconds: int = SESSION_TTL_SECONDS,
    ) -> None:
        self._state = state
        self._crypto = crypto
        self._tenant_id = validate_identifier(tenant_id, field="tenant_id")
        self._thread_id = validate_identifier(thread_id, field="thread_id")
        self._owner_id = owner_id
        self._ttl_seconds = ttl_seconds
        self._pk = session_pk(self._tenant_id, self._thread_id)

    def load_meta(self) -> SessionMetadata:
        item = self._state.get_item(self._pk, "meta") or {}
        return SessionMetadata(
            tenant_id=self._tenant_id,
            thread_id=self._thread_id,
            status=str(item.get("status") or "active"),
            last_seq=int(item.get("last_seq") or 0),
            compaction_seq=int(item.get("compaction_seq") or 0),
            execution_ref=str(item.get("sfn_exec_arn") or item.get("execution_ref") or ""),
            updated_at=int(item.get("updated_at") or 0),
        )

    def save_meta(self, meta: SessionMetadata) -> None:
        now = int(time.time())
        self._state.put_item(
            {
                "pk": self._pk,
                "sk": "meta",
                "tenant_id": self._tenant_id,
                "thread_id": self._thread_id,
                "status": meta.status,
                "last_seq": int(meta.last_seq),
                "compaction_seq": int(meta.compaction_seq),
                "sfn_exec_arn": meta.execution_ref,
                "updated_at": now,
                "ttl": now + self._ttl_seconds,
            }
        )

    def append_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        scratch_ref: str = "",
        status: str | None = None,
        execution_ref: str | None = None,
    ) -> SessionEvent:
        meta = self.load_meta()
        seq = meta.last_seq + 1
        now = int(time.time())
        inserted = False
        for _ in range(MAX_SEQ_RETRIES):
            sealed_payload = self._crypto.seal_json(self._owner_id, f"sess_ev:{seq}", payload)
            inserted = self._state.put_item(
                {
                    "pk": self._pk,
                    "sk": event_sk(seq),
                    "seq": seq,
                    "event_type": event_type,
                    "payload": sealed_payload,
                    "scratch_ref": scratch_ref,
                    "created_at": now,
                    "ttl": now + self._ttl_seconds,
                },
                if_not_exists=True,
            )
            if inserted:
                break
            meta = self.load_meta()
            seq = max(seq + 1, meta.last_seq + 1)
        if not inserted:
            raise RuntimeError("session_seq_allocation_conflict")

        meta.last_seq = max(meta.last_seq, seq)
        if status is not None:
            meta.status = status
        if execution_ref is not None:
            meta.execution_ref = execution_ref
        if event_type == "context_compacted":
            meta.compaction_seq = seq
        self.save_meta(meta)
        return SessionEvent(
            seq=seq,
            event_type=event_type,
            payload=payload,
            created_at=now,
            scratch_ref=scratch_ref,
        )

    def load_events(self, *, after_seq: int = 0) -> list[SessionEvent]:
        items = self._state.query_pk(self._pk, sk_prefix="ev#", ascending=True)
        if not items:
            return []
        out: list[SessionEvent] = []
        for item in items:
            seq = int(item.get("seq") or 0)
            if seq <= after_seq:
                continue
            raw_payload = item.get("payload")
            if not self._crypto.is_sealed(raw_payload):
                raise ValueError(f"unsealed_session_event:{seq}")
            payload = self._crypto.open_json(self._owner_id, f"sess_ev:{seq}", raw_payload)
            out.append(
                SessionEvent(
                    seq=seq,
                    event_type=str(item.get("event_type") or ""),
                    payload=payload if isinstance(payload, dict) else {},
                    created_at=int(item.get("created_at") or 0),
                    scratch_ref=str(item.get("scratch_ref") or ""),
                )
            )
        return out
