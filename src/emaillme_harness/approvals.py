"""Mid-loop pause/resume approval records and earned tool-approval trust."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Any

from emaillme_harness.protocols import ApprovalGate, EnvelopeCrypto, StateStore

APPROVAL_TTL_SECONDS = 7 * 24 * 3600
TOOL_TRUST_STREAK_REQUIRED = 3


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
    status: str  # pending | approved | rejected
    created_at: int
    expires_at: int
    execution_ref: str = ""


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
    ) -> ApprovalRecord:
        aid = approval_id or secrets.token_hex(16)
        now = int(time.time())
        expires_at = now + self._ttl_seconds
        sealed_args = self._crypto.seal_json(owner_id, f"aprv_args:{aid}", args_preview)
        sealed_token = (
            self._crypto.seal_json(owner_id, f"aprv_token:{aid}", task_token) if task_token else ""
        )
        self._state.put_item(
            {
                "pk": _aprv_pk(tenant_id),
                "sk": aid,
                "approval_id": aid,
                "tenant_id": tenant_id,
                "owner_email": owner_id.strip().lower(),
                "thread_id": thread_id,
                "tool_name": tool_name,
                "args_preview": sealed_args,
                "task_token": sealed_token,
                "sfn_exec_arn": execution_ref,
                "status": "pending",
                "created_at": now,
                "expires_at": expires_at,
                "ttl": expires_at,
            }
        )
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
        raw_args = item.get("args_preview")
        args = (
            self._crypto.open_json(owner_id, f"aprv_args:{approval_id}", raw_args)
            if self._crypto.is_sealed(raw_args)
            else (raw_args if isinstance(raw_args, dict) else {})
        )
        raw_tok = item.get("task_token")
        token = (
            str(self._crypto.open_json(owner_id, f"aprv_token:{approval_id}", raw_tok))
            if self._crypto.is_sealed(raw_tok)
            else str(raw_tok or "")
        )
        rec = ApprovalRecord(
            approval_id=str(item.get("approval_id") or approval_id),
            tenant_id=str(item.get("tenant_id") or tenant_id),
            thread_id=str(item.get("thread_id") or ""),
            tool_name=str(item.get("tool_name") or ""),
            args_preview=args if isinstance(args, dict) else {},
            status=str(item.get("status") or "pending"),
            created_at=int(item.get("created_at") or 0),
            expires_at=int(item.get("expires_at") or 0),
            execution_ref=str(item.get("sfn_exec_arn") or item.get("execution_ref") or ""),
        )
        return rec, token

    def list(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        status: str = "pending",
    ) -> list[dict[str, Any]]:
        items = self._state.query_pk(_aprv_pk(tenant_id))
        if not items:
            return []
        out: list[dict[str, Any]] = []
        for item in items:
            item_status = str(item.get("status") or "pending")
            if status and item_status != status:
                continue
            aid = str(item.get("approval_id") or item.get("sk") or "")
            raw_args = item.get("args_preview")
            args = (
                self._crypto.open_json(owner_id, f"aprv_args:{aid}", raw_args)
                if self._crypto.is_sealed(raw_args)
                else (raw_args if isinstance(raw_args, dict) else {})
            )
            out.append(
                {
                    "approval_id": aid,
                    "thread_id": str(item.get("thread_id") or ""),
                    "tool_name": str(item.get("tool_name") or ""),
                    "args_preview": args if isinstance(args, dict) else {},
                    "status": item_status,
                    "created_at": int(item.get("created_at") or 0),
                    "expires_at": int(item.get("expires_at") or 0),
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
    ) -> dict[str, Any]:
        """Approve or reject a pending tool call, resume the gate if waiting, and update trust."""
        rec, task_token = self.get(
            tenant_id=tenant_id, owner_id=owner_id, approval_id=approval_id
        )
        if rec is None:
            return {"ok": False, "error": "approval_not_found"}
        if rec.status != "pending":
            return {"ok": False, "error": "approval_already_decided", "status": rec.status}

        new_status = "approved" if approved else "rejected"
        self._state.update_fields(
            _aprv_pk(tenant_id),
            approval_id,
            {"status": new_status, "decided_at": int(time.time())},
        )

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
