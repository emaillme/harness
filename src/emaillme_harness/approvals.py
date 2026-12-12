"""Mid-loop pause/resume approval records and earned tool-approval trust."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from emaillme_harness.protocols import ApprovalGate, EnvelopeCrypto, StateStore

APPROVAL_TTL_SECONDS = 7 * 24 * 3600
APPROVAL_RETENTION_TTL_SECONDS = 90 * 24 * 3600
TOOL_TRUST_STREAK_REQUIRED = 3
RESOLVED_STATUSES = frozenset({"approved", "done", "rejected", "declined", "failed", "expired"})


def _aprv_pk(tenant_id: str) -> str:
    return f"aprv#{tenant_id}"


def _tool_trust_pk(tenant_id: str) -> str:
    return f"aprv#trust#{tenant_id}"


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
        owner_mismatch = bool(caller_owner and item_owner and caller_owner != item_owner)
        effective_owner = caller_owner or item_owner
        raw_args = item.get("args_preview")
        if owner_mismatch:
            args: Any = {}
        elif effective_owner and self._crypto.is_sealed(raw_args):
            args = self._crypto.open_json(effective_owner, f"aprv_args:{aid}", raw_args)
        else:
            args = raw_args if isinstance(raw_args, dict) else {}
        raw_tok = item.get("task_token")
        if owner_mismatch:
            token = ""
        elif effective_owner and self._crypto.is_sealed(raw_tok):
            token = str(self._crypto.open_json(effective_owner, f"aprv_token:{aid}", raw_tok))
        else:
            token = str(raw_tok or "")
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
        now = int(time.time())
        expired = 0
        for item in self._state.query_pk(_aprv_pk(tenant_id)):
            if str(item.get("status") or "") != "pending":
                continue
            exp = int(item.get("expires_at") or 0)
            if exp and exp <= now:
                aid = str(item.get("approval_id") or item.get("sk") or "")
                if not aid:
                    continue
                self._state.update_fields(
                    _aprv_pk(tenant_id),
                    aid,
                    {
                        "status": "expired",
                        "updated_at": now,
                        "delivered_to_thread": False,
                        "ttl": now + retention_ttl_seconds,
                    },
                )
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
        now = int(time.time())
        for item in self._state.query_pk(_aprv_pk(tenant_id)):
            if str(item.get("status") or "") != "pending":
                continue
            exp = int(item.get("expires_at") or 0)
            if exp and exp <= now:
                continue
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            if (
                str(item.get("thread_id") or "") == thread_id
                and str(item.get("tool_name") or "") == tool_name
                and str(item.get("server_id") or "") == server_id
                and (not args_fingerprint or str(meta.get("args_fingerprint") or "") == args_fingerprint)
            ):
                rec, _ = self._decode_item(item, tenant_id=tenant_id, owner_id=owner_id)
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
        aid = approval_id or secrets.token_hex(16)
        now = int(time.time())
        effective_ttl = self._ttl_seconds if ttl_seconds is None else max(60, int(ttl_seconds))
        expires_at = now + effective_ttl
        owner_clean = owner_id.strip().lower()
        sealed_args = self._crypto.seal_json(owner_id, f"aprv_args:{aid}", args_preview)
        sealed_token = (
            self._crypto.seal_json(owner_id, f"aprv_token:{aid}", task_token) if task_token else ""
        )
        meta = dict(metadata) if isinstance(metadata, dict) else {}
        item: dict[str, Any] = {
            "pk": _aprv_pk(tenant_id),
            "sk": aid,
            "approval_id": aid,
            "tenant_id": tenant_id,
            "owner_email": owner_clean,
            "thread_id": thread_id,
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
            tenant_id=tenant_id,
            thread_id=thread_id,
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
        if self._gate is None:
            return ""
        return self._gate.start_pause(
            tenant_id=tenant_id,
            owner_id=owner_id,
            thread_id=thread_id,
            approval_id=approval_id,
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
        item = self._state.get_item(_aprv_pk(tenant_id), approval_id)
        if not item:
            return None, ""
        now = int(time.time())
        if (
            str(item.get("status") or "") == "pending"
            and int(item.get("expires_at") or 0) > 0
            and int(item.get("expires_at") or 0) <= now
        ):
            self._state.update_fields(
                _aprv_pk(tenant_id),
                approval_id,
                {
                    "status": "expired",
                    "updated_at": now,
                    "delivered_to_thread": False,
                    "ttl": now + APPROVAL_RETENTION_TTL_SECONDS,
                },
            )
            item = {**item, "status": "expired", "updated_at": now, "delivered_to_thread": False}
        return self._decode_item(item, tenant_id=tenant_id, owner_id=owner_id)

    def list(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        status: str = "pending",
    ) -> list[dict[str, Any]]:
        self.expire_stale(tenant_id=tenant_id)
        items = self._state.query_pk(_aprv_pk(tenant_id))
        if not items:
            return []
        want_status = "" if status in ("", "all") else status
        out: list[dict[str, Any]] = []
        for item in items:
            item_status = str(item.get("status") or "pending")
            if want_status and item_status != want_status:
                continue
            rec, _ = self._decode_item(item, tenant_id=tenant_id, owner_id=owner_id)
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
        rec, task_token = self.get(
            tenant_id=tenant_id, owner_id=owner_id, approval_id=approval_id
        )
        if rec is None:
            return {"ok": False, "error": "approval_not_found"}
        if rec.status == "expired":
            return {"ok": False, "error": "approval_expired", "status": "expired"}
        if rec.status != "pending":
            return {"ok": False, "error": "approval_already_decided", "status": rec.status}

        now = int(time.time())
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
        self._state.update_fields(_aprv_pk(tenant_id), approval_id, fields)

        if self._gate is not None and task_token:
            self._gate.complete_pause(
                task_token=task_token,
                approved=approved,
                payload={
                    "approved": approved,
                    "approval_id": approval_id,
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
            "approval_id": approval_id,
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
        self._state.update_fields(_aprv_pk(tenant_id), approval_id, fields)

    def pop_resolved_for_thread(
        self,
        *,
        tenant_id: str,
        owner_id: str = "",
        thread_id: str,
    ) -> list[ApprovalRecord]:
        """Return resolved approvals for *thread_id* not yet delivered, marking them delivered."""
        self.expire_stale(tenant_id=tenant_id)
        now = int(time.time())
        resolved: list[ApprovalRecord] = []
        for item in self._state.query_pk(_aprv_pk(tenant_id)):
            if str(item.get("thread_id") or "") != thread_id:
                continue
            status = str(item.get("status") or "")
            if status not in RESOLVED_STATUSES:
                continue
            if item.get("delivered_to_thread") is True:
                continue
            aid = str(item.get("approval_id") or item.get("sk") or "")
            if not aid:
                continue
            self._state.update_fields(
                _aprv_pk(tenant_id),
                aid,
                {"delivered_to_thread": True, "updated_at": now},
            )
            rec, _ = self._decode_item(
                {**item, "delivered_to_thread": True},
                tenant_id=tenant_id,
                owner_id=owner_id or str(item.get("owner_email") or ""),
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
        clean = (tool_name or "").strip().lower()[:120] or "unknown"
        threshold = max(
            1, int(streak_required if streak_required is not None else self._trust_streak_required)
        )
        current = self.get_tool_trust(tenant_id=tenant_id, tool_name=clean)
        streak = int(current["streak"]) + 1
        trusted = streak >= threshold
        self._state.put_item(
            {
                "pk": _tool_trust_pk(tenant_id),
                "sk": _tool_trust_sk(clean),
                "tenant_id": tenant_id,
                "tool_name": clean,
                "streak": streak,
                "trusted": trusted,
                "updated_at": int(time.time()),
            }
        )
        return {"tool_name": clean, "streak": streak, "trusted": trusted}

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
