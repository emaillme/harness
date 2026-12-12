"""Mid-loop pause/resume approval records and earned tool-approval trust."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from emaillme_harness.policy import validate_identifier
from emaillme_harness.protocols import ApprovalGate, EnvelopeCrypto, StateStore

APPROVAL_TTL_SECONDS = 7 * 24 * 3600
APPROVAL_RETENTION_TTL_SECONDS = 90 * 24 * 3600
TOOL_TRUST_STREAK_REQUIRED = 3
MAX_TRUST_UPDATE_RETRIES = 16
RESOLVED_STATUSES = frozenset({"approved", "done", "rejected", "declined", "failed", "expired"})


def _aprv_pk(tenant_id: str) -> str:
    return f"aprv#{validate_identifier(tenant_id, field='tenant_id')}"


def _tool_trust_pk(tenant_id: str) -> str:
    return f"aprv_trust#{validate_identifier(tenant_id, field='tenant_id')}"


def _tool_trust_sk(tool_name: str) -> str:
    clean = (tool_name or "").strip().lower()[:120] or "unknown"
    return f"tool#{clean}"


@dataclass(frozen=True)
class ApprovalRecord:
    approval_id: str
    tenant_id: str
    thread_id: str
    tool_name: str
    args_preview: dict[str, Any]
    status: str  # pending | approved | done | rejected | declined | failed | expired
    created_at: int
    expires_at: int
    execution_ref: str = ""
    owner_email: str = ""
    server_id: str = ""
    result: str = ""
    decline_reason: str = ""
    delivered_to_thread: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


class ApprovalManager:
    """Manage human-in-the-loop tool approvals and earned trust streaks."""

    def __init__(
        self,
        *,
        state: StateStore,
        crypto: EnvelopeCrypto,
        gate: ApprovalGate | None = None,
        ttl_seconds: int = APPROVAL_TTL_SECONDS,
        trust_streak_required: int = TOOL_TRUST_STREAK_REQUIRED,
    ) -> None:
        self._state = state
        self._crypto = crypto
        self._gate = gate
        self._ttl_seconds = ttl_seconds
        self._trust_streak_required = max(1, int(trust_streak_required))

    def _decode_item(
        self,
        item: dict[str, Any],
        *,
        tenant_id: str,
        owner_id: str,
    ) -> tuple[ApprovalRecord, str]:
        aid = str(item.get("approval_id") or item.get("sk") or "")
        item_owner = str(item.get("owner_email") or "").strip().lower()
        caller_owner = str(owner_id or "").strip().lower()
        authorized = bool(caller_owner) and (not item_owner or caller_owner == item_owner)

        raw_args = item.get("args_preview")
        raw_tok = item.get("task_token")
        if not authorized:
            args: Any = {}
            token = ""
        else:
            if not self._crypto.is_sealed(raw_args):
                raise ValueError(f"unsealed_approval_args:{aid}")
            args = self._crypto.open_json(caller_owner, f"aprv_args:{aid}", raw_args)
            if raw_tok:
                if not self._crypto.is_sealed(raw_tok):
                    raise ValueError(f"unsealed_approval_token:{aid}")
                token = str(self._crypto.open_json(caller_owner, f"aprv_token:{aid}", raw_tok))
            else:
                token = ""
        raw_meta = item.get("metadata")
        meta = dict(raw_meta) if isinstance(raw_meta, dict) else {}
        rec = ApprovalRecord(
            approval_id=aid,
            tenant_id=str(item.get("tenant_id") or tenant_id),
            thread_id=str(item.get("thread_id") or ""),
            tool_name=str(item.get("tool_name") or ""),
            args_preview=args if isinstance(args, dict) else {},
            status=str(item.get("status") or "pending"),
            created_at=int(item.get("created_at") or 0),
            expires_at=int(item.get("expires_at") or 0),
            execution_ref=str(item.get("sfn_exec_arn") or item.get("execution_ref") or ""),
            owner_email=str(item.get("owner_email") or ""),
            server_id=str(item.get("server_id") or ""),
            result=str(item.get("result") or ""),
            decline_reason=str(item.get("decline_reason") or ""),
            delivered_to_thread=bool(item.get("delivered_to_thread")),
            metadata=meta,
        )
        return rec, token

    def expire_stale(
        self,
        *,
        tenant_id: str,
        retention_ttl_seconds: int = APPROVAL_RETENTION_TTL_SECONDS,
    ) -> int:
        """Mark pending approvals past ``expires_at`` as expired."""
        pk = _aprv_pk(tenant_id)
        now = int(time.time())
        expired = 0
        for item in self._state.query_pk(pk):
            if str(item.get("status") or "") != "pending":
                continue
            exp = int(item.get("expires_at") or 0)
            if exp and exp <= now:
                aid = str(item.get("approval_id") or item.get("sk") or "")
                if not aid:
                    continue
                updated = self._state.update_fields(
                    pk,
                    aid,
                    {
                        "status": "expired",
                        "updated_at": now,
                        "delivered_to_thread": False,
                        "ttl": now + retention_ttl_seconds,
                    },
                    expected_fields={"status": "pending"},
                )
                if updated:
                    expired += 1
        return expired

    def find_pending_duplicate(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        thread_id: str,
        tool_name: str,
        server_id: str = "",
        args_fingerprint: str = "",
    ) -> ApprovalRecord | None:
        """Return an existing non-expired pending approval matching the call."""
        pk = _aprv_pk(tenant_id)
        clean_thread = validate_identifier(thread_id, field="thread_id")
        caller_owner = str(owner_id or "").strip().lower()
        if not caller_owner:
            return None
        now = int(time.time())
        for item in self._state.query_pk(pk):
            if str(item.get("status") or "") != "pending":
                continue
            item_owner = str(item.get("owner_email") or "").strip().lower()
            if not item_owner or item_owner != caller_owner:
                continue
            exp = int(item.get("expires_at") or 0)
            if exp and exp <= now:
                continue
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            if (
                str(item.get("thread_id") or "") == clean_thread
                and str(item.get("tool_name") or "") == tool_name
                and str(item.get("server_id") or "") == server_id
                and (not args_fingerprint or str(meta.get("args_fingerprint") or "") == args_fingerprint)
            ):
                rec, _ = self._decode_item(item, tenant_id=tenant_id, owner_id=caller_owner)
                return rec
        return None

    def record_request(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        thread_id: str,
        tool_name: str,
        args_preview: dict[str, Any],
        task_token: str = "",
        execution_ref: str = "",
        approval_id: str | None = None,
        server_id: str = "",
        metadata: dict[str, Any] | None = None,
        ttl_seconds: int | None = None,
    ) -> ApprovalRecord:
        clean_tid = validate_identifier(tenant_id, field="tenant_id")
        clean_thread = validate_identifier(thread_id, field="thread_id")
        aid = (
            validate_identifier(approval_id, field="approval_id")
            if approval_id is not None
            else secrets.token_hex(16)
        )
        owner_clean = str(owner_id or "").strip().lower()
        if not owner_clean:
            raise ValueError("owner_id_required")
        now = int(time.time())
        effective_ttl = self._ttl_seconds if ttl_seconds is None else max(60, int(ttl_seconds))
        expires_at = now + effective_ttl
        sealed_args = self._crypto.seal_json(owner_clean, f"aprv_args:{aid}", args_preview)
        sealed_token = (
            self._crypto.seal_json(owner_clean, f"aprv_token:{aid}", task_token)
            if task_token
            else ""
        )
        meta = dict(metadata) if isinstance(metadata, dict) else {}
        item: dict[str, Any] = {
            "pk": _aprv_pk(clean_tid),
            "sk": aid,
            "approval_id": aid,
            "tenant_id": clean_tid,
            "owner_email": owner_clean,
            "thread_id": clean_thread,
            "tool_name": tool_name,
            "server_id": server_id,
            "args_preview": sealed_args,
            "task_token": sealed_token,
            "sfn_exec_arn": execution_ref,
            "metadata": meta,
            "status": "pending",
            "delivered_to_thread": False,
            "created_at": now,
            "updated_at": now,
            "expires_at": expires_at,
            "ttl": expires_at,
        }
        self._state.put_item(item)
        return ApprovalRecord(
            approval_id=aid,
            tenant_id=clean_tid,
            thread_id=clean_thread,
            tool_name=tool_name,
            args_preview=args_preview,
            status="pending",
            created_at=now,
            expires_at=expires_at,
            execution_ref=execution_ref,
            owner_email=owner_clean,
            server_id=server_id,
            metadata=meta,
        )

    def start_pause(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        thread_id: str,
        approval_id: str,
        tool_name: str,
    ) -> str:
        clean_tid = validate_identifier(tenant_id, field="tenant_id")
        clean_thread = validate_identifier(thread_id, field="thread_id")
        clean_aid = validate_identifier(approval_id, field="approval_id")
        if self._gate is None:
            return ""
        return self._gate.start_pause(
            tenant_id=clean_tid,
            owner_id=owner_id,
            thread_id=clean_thread,
            approval_id=clean_aid,
            tool_name=tool_name,
        )

    def get(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        approval_id: str,
    ) -> tuple[ApprovalRecord | None, str]:
        """Return ``(ApprovalRecord, plaintext_task_token)`` or ``(None, "")``."""
        pk = _aprv_pk(tenant_id)
        clean_aid = validate_identifier(approval_id, field="approval_id")
        caller_owner = str(owner_id or "").strip().lower()
        if not caller_owner:
            return None, ""
        item = self._state.get_item(pk, clean_aid)
        if not item:
            return None, ""
        item_owner = str(item.get("owner_email") or "").strip().lower()
        if not item_owner or caller_owner != item_owner:
            return None, ""
        now = int(time.time())
        if (
            str(item.get("status") or "") == "pending"
            and int(item.get("expires_at") or 0) > 0
            and int(item.get("expires_at") or 0) <= now
        ):
            updated = self._state.update_fields(
                pk,
                clean_aid,
                {
                    "status": "expired",
                    "updated_at": now,
                    "delivered_to_thread": False,
                    "ttl": now + APPROVAL_RETENTION_TTL_SECONDS,
                },
                expected_fields={"status": "pending"},
            )
            if updated:
                item = {
                    **item,
                    "status": "expired",
                    "updated_at": now,
                    "delivered_to_thread": False,
                }
            else:
                item = self._state.get_item(pk, clean_aid) or item
        return self._decode_item(item, tenant_id=tenant_id, owner_id=caller_owner)

    def list(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        status: str = "pending",
    ) -> list[dict[str, Any]]:
        pk = _aprv_pk(tenant_id)
        caller_owner = str(owner_id or "").strip().lower()
        if not caller_owner:
            return []
        self.expire_stale(tenant_id=tenant_id)
        items = self._state.query_pk(pk)
        if not items:
            return []
        want_status = "" if status in ("", "all") else status
        out: list[dict[str, Any]] = []
        for item in items:
            item_owner = str(item.get("owner_email") or "").strip().lower()
            if not item_owner or item_owner != caller_owner:
                continue
            item_status = str(item.get("status") or "pending")
            if want_status and item_status != want_status:
                continue
            rec, _ = self._decode_item(item, tenant_id=tenant_id, owner_id=caller_owner)
            out.append(
                {
                    "approval_id": rec.approval_id,
                    "tenant_id": rec.tenant_id,
                    "thread_id": rec.thread_id,
                    "tool_name": rec.tool_name,
                    "server_id": rec.server_id,
                    "args_preview": rec.args_preview,
                    "status": rec.status,
                    "owner_email": rec.owner_email,
                    "result": rec.result if rec.status in {"approved", "done"} else None,
                    "decline_reason": rec.decline_reason if rec.status in {"rejected", "declined", "failed"} else None,
                    "metadata": rec.metadata,
                    "created_at": rec.created_at,
                    "expires_at": rec.expires_at,
                }
            )
        out.sort(key=lambda r: -int(r["created_at"]))
        return out

    def decide(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        approval_id: str,
        approved: bool,
        reason: str = "",
        update_trust: bool = True,
    ) -> dict[str, Any]:
        """Approve or reject a pending tool call, resume the gate if waiting, and update trust."""
        pk = _aprv_pk(tenant_id)
        clean_aid = validate_identifier(approval_id, field="approval_id")
        caller_owner = str(owner_id or "").strip().lower()
        if not caller_owner:
            return {"ok": False, "error": "forbidden"}

        raw_item = self._state.get_item(pk, clean_aid)
        if not raw_item:
            return {"ok": False, "error": "approval_not_found"}

        item_owner = str(raw_item.get("owner_email") or "").strip().lower()
        if not item_owner or caller_owner != item_owner:
            return {"ok": False, "error": "forbidden"}

        now = int(time.time())
        current_status = str(raw_item.get("status") or "pending")
        expires_at = int(raw_item.get("expires_at") or 0)
        if current_status == "pending" and expires_at > 0 and expires_at <= now:
            self._state.update_fields(
                pk,
                clean_aid,
                {
                    "status": "expired",
                    "updated_at": now,
                    "delivered_to_thread": False,
                    "ttl": now + APPROVAL_RETENTION_TTL_SECONDS,
                },
                expected_fields={"status": "pending"},
            )
            return {"ok": False, "error": "approval_expired", "status": "expired"}
        if current_status == "expired":
            return {"ok": False, "error": "approval_expired", "status": "expired"}
        if current_status != "pending":
            return {"ok": False, "error": "approval_already_decided", "status": current_status}

        rec, task_token = self._decode_item(raw_item, tenant_id=tenant_id, owner_id=caller_owner)

        new_status = "approved" if approved else "rejected"
        fields: dict[str, Any] = {
            "status": new_status,
            "decided_at": now,
            "updated_at": now,
            "delivered_to_thread": False,
            "ttl": now + APPROVAL_RETENTION_TTL_SECONDS,
        }
        if not approved and reason:
            fields["decline_reason"] = reason[:500]
        updated = self._state.update_fields(
            pk,
            clean_aid,
            fields,
            expected_fields={"status": "pending"},
        )
        if not updated:
            latest = self._state.get_item(pk, clean_aid) or {}
            latest_status = str(latest.get("status") or "unknown")
            if latest_status == "expired":
                return {"ok": False, "error": "approval_expired", "status": "expired"}
            return {"ok": False, "error": "approval_already_decided", "status": latest_status}

        if self._gate is not None and task_token:
            self._gate.complete_pause(
                task_token=task_token,
                approved=approved,
                payload={
                    "approved": approved,
                    "approval_id": clean_aid,
                    "tenant_id": tenant_id,
                    "thread_id": rec.thread_id,
                    "tool_name": rec.tool_name,
                },
            )

        trust = None
        if update_trust:
            trust = (
                self.record_tool_approval(tenant_id=tenant_id, tool_name=rec.tool_name)
                if approved
                else self.record_tool_rejection(tenant_id=tenant_id, tool_name=rec.tool_name)
            )
        return {
            "ok": True,
            "approval_id": clean_aid,
            "status": new_status,
            "tool_trust": trust,
        }

    def record_outcome(
        self,
        *,
        tenant_id: str,
        approval_id: str,
        status: str,
        result: str = "",
        decline_reason: str = "",
        delivered_to_thread: bool = False,
        retention_ttl_seconds: int = APPROVAL_RETENTION_TTL_SECONDS,
    ) -> None:
        """Persist execution result or failure state on an approval record."""
        pk = _aprv_pk(tenant_id)
        clean_aid = validate_identifier(approval_id, field="approval_id")
        now = int(time.time())
        fields: dict[str, Any] = {
            "status": status,
            "updated_at": now,
            "delivered_to_thread": delivered_to_thread,
            "ttl": now + retention_ttl_seconds,
        }
        if result:
            fields["result"] = result
        if decline_reason:
            fields["decline_reason"] = decline_reason[:500]
        self._state.update_fields(pk, clean_aid, fields)

    def pop_resolved_for_thread(
        self,
        *,
        tenant_id: str,
        owner_id: str = "",
        thread_id: str,
    ) -> list[ApprovalRecord]:
        """Return resolved approvals for *thread_id* not yet delivered, marking them delivered."""
        pk = _aprv_pk(tenant_id)
        clean_thread = validate_identifier(thread_id, field="thread_id")
        caller_owner = str(owner_id or "").strip().lower()
        if not caller_owner:
            return []
        self.expire_stale(tenant_id=tenant_id)
        now = int(time.time())
        resolved: list[ApprovalRecord] = []
        for item in self._state.query_pk(pk):
            if str(item.get("thread_id") or "") != clean_thread:
                continue
            item_owner = str(item.get("owner_email") or "").strip().lower()
            if not item_owner or item_owner != caller_owner:
                continue
            status = str(item.get("status") or "")
            if status not in RESOLVED_STATUSES:
                continue
            if item.get("delivered_to_thread") is True:
                continue
            aid = str(item.get("approval_id") or item.get("sk") or "")
            if not aid:
                continue
            updated = self._state.update_fields(
                pk,
                aid,
                {"delivered_to_thread": True, "updated_at": now},
                expected_fields={"delivered_to_thread": False},
            )
            if not updated:
                continue
            rec, _ = self._decode_item(
                {**item, "delivered_to_thread": True},
                tenant_id=tenant_id,
                owner_id=caller_owner,
            )
            resolved.append(rec)
        resolved.sort(key=lambda r: r.created_at)
        return resolved

    # --- Earned tool-approval trust ---

    def get_tool_trust(self, *, tenant_id: str, tool_name: str) -> dict[str, Any]:
        clean = (tool_name or "").strip().lower()[:120] or "unknown"
        row = self._state.get_item(_tool_trust_pk(tenant_id), _tool_trust_sk(clean)) or {}
        return {
            "tool_name": clean,
            "streak": int(row.get("streak") or 0),
            "trusted": bool(row.get("trusted")),
        }

    def is_tool_trusted(self, *, tenant_id: str, tool_name: str) -> bool:
        return bool(self.get_tool_trust(tenant_id=tenant_id, tool_name=tool_name)["trusted"])

    def list_tool_trust(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._state.query_pk(_tool_trust_pk(tenant_id), sk_prefix="tool#")
        out: list[dict[str, Any]] = []
        for row in rows:
            sk = str(row.get("sk") or "")
            if not sk.startswith("tool#"):
                continue
            out.append(
                {
                    "tool_name": sk[len("tool#") :],
                    "streak": int(row.get("streak") or 0),
                    "trusted": bool(row.get("trusted")),
                }
            )
        out.sort(key=lambda r: str(r["tool_name"]))
        return out

    def record_tool_approval(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        streak_required: int | None = None,
    ) -> dict[str, Any]:
        pk = _tool_trust_pk(tenant_id)
        clean = (tool_name or "").strip().lower()[:120] or "unknown"
        sk = _tool_trust_sk(clean)
        threshold = max(
            1, int(streak_required if streak_required is not None else self._trust_streak_required)
        )
        for _ in range(MAX_TRUST_UPDATE_RETRIES):
            existing = self._state.get_item(pk, sk)
            now = int(time.time())
            if existing is None:
                streak = 1
                trusted = streak >= threshold
                inserted = self._state.put_item(
                    {
                        "pk": pk,
                        "sk": sk,
                        "tenant_id": tenant_id,
                        "tool_name": clean,
                        "streak": streak,
                        "trusted": trusted,
                        "updated_at": now,
                    },
                    if_not_exists=True,
                )
                if inserted:
                    return {"tool_name": clean, "streak": streak, "trusted": trusted}
                continue
            cur_streak = int(existing.get("streak") or 0)
            streak = cur_streak + 1
            trusted = streak >= threshold
            updated = self._state.update_fields(
                pk,
                sk,
                {"streak": streak, "trusted": trusted, "updated_at": now},
                expected_fields={"streak": cur_streak},
            )
            if updated:
                return {"tool_name": clean, "streak": streak, "trusted": trusted}
        raise RuntimeError("tool_trust_update_conflict")

    def record_tool_rejection(self, *, tenant_id: str, tool_name: str) -> dict[str, Any]:
        clean = (tool_name or "").strip().lower()[:120] or "unknown"
        self._state.put_item(
            {
                "pk": _tool_trust_pk(tenant_id),
                "sk": _tool_trust_sk(clean),
                "tenant_id": tenant_id,
                "tool_name": clean,
                "streak": 0,
                "trusted": False,
                "updated_at": int(time.time()),
            }
        )
        return {"tool_name": clean, "streak": 0, "trusted": False}

    def revoke_tool_trust(self, *, tenant_id: str, tool_name: str) -> dict[str, Any]:
        """Explicitly revoke earned auto-approve trust for a tool."""
        return self.record_tool_rejection(tenant_id=tenant_id, tool_name=tool_name)
