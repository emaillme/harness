"""Per-tenant scheduled wakeups (reminders, follow-ups, memory dreaming)."""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass
from typing import Any

from emaillme_harness.policy import TierPolicy, standard_policy
from emaillme_harness.protocols import EnvelopeCrypto, StateStore, WakeupScheduler

logger = logging.getLogger(__name__)

VALID_SCHEDULE_KINDS = frozenset({"reminder", "followup", "dream"})


class ScheduleLimitError(ValueError):
    """Raised when a tenant exceeds its TierPolicy ``max_active_schedules`` limit."""


def _sched_pk(tenant_id: str) -> str:
    return f"sched#{tenant_id}"


@dataclass(frozen=True)
class ScheduledWakeup:
    schedule_id: str
    tenant_id: str
    kind: str
    schedule_expression: str
    prompt: str
    schedule_name: str
    created_at: int


class ScheduleManager:
    """Manage per-tenant scheduled wakeups with encrypted prompts and tier quotas."""

    def __init__(
        self,
        *,
        state: StateStore,
        crypto: EnvelopeCrypto,
        scheduler: WakeupScheduler | None = None,
        name_prefix: str = "harness",
    ) -> None:
        self._state = state
        self._crypto = crypto
        self._scheduler = scheduler
        self._name_prefix = (name_prefix or "harness").strip("-")

    def list(self, *, tenant_id: str, owner_id: str) -> list[dict[str, Any]]:
        items = self._state.query_pk(_sched_pk(tenant_id))
        if not items:
            return []
        out: list[dict[str, Any]] = []
        for item in items:
            sid = str(item.get("schedule_id") or item.get("sk") or "")
            raw_prompt = item.get("prompt")
            prompt = (
                str(self._crypto.open_json(owner_id, f"sched_prompt:{sid}", raw_prompt))
                if self._crypto.is_sealed(raw_prompt)
                else str(raw_prompt or "")
            )
            out.append(
                {
                    "schedule_id": sid,
                    "kind": str(item.get("kind") or "reminder"),
                    "schedule_expression": str(item.get("schedule_expression") or ""),
                    "prompt": prompt,
                    "created_at": int(item.get("created_at") or 0),
                }
            )
        out.sort(key=lambda r: -int(r["created_at"]))
        return out

    def create(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        schedule_expression: str,
        prompt: str,
        kind: str = "reminder",
        policy: TierPolicy | None = None,
    ) -> ScheduledWakeup:
        active_policy = policy or standard_policy()
        clean_kind = (kind or "reminder").strip().lower()
        if clean_kind not in VALID_SCHEDULE_KINDS:
            raise ValueError(f"invalid_schedule_kind:{clean_kind}")
        expr = (schedule_expression or "").strip()
        if not expr:
            raise ValueError("schedule_expression_required")

        existing = self.list(tenant_id=tenant_id, owner_id=owner_id)
        if len(existing) >= active_policy.max_active_schedules:
            raise ScheduleLimitError("max_active_schedules_exceeded")

        sid = secrets.token_hex(12)
        sched_name = f"{self._name_prefix}-{sid}"
        now = int(time.time())
        trimmed_prompt = (prompt or "")[:1000]
        sealed_prompt = self._crypto.seal_json(owner_id, f"sched_prompt:{sid}", trimmed_prompt)

        if self._scheduler is not None:
            self._scheduler.create_schedule(
                name=sched_name,
                schedule_expression=expr,
                payload={
                    "mode": "scheduled",
                    "tenant_id": tenant_id,
                    "owner_email": owner_id.strip().lower(),
                    "schedule_id": sid,
                    "kind": clean_kind,
                },
                one_shot=expr.startswith("at("),
            )

        self._state.put_item(
            {
                "pk": _sched_pk(tenant_id),
                "sk": sid,
                "schedule_id": sid,
                "tenant_id": tenant_id,
                "owner_email": owner_id.strip().lower(),
                "kind": clean_kind,
                "schedule_expression": expr,
                "eb_schedule_name": sched_name,
                "prompt": sealed_prompt,
                "created_at": now,
            }
        )
        return ScheduledWakeup(
            schedule_id=sid,
            tenant_id=tenant_id,
            kind=clean_kind,
            schedule_expression=expr,
            prompt=trimmed_prompt,
            schedule_name=sched_name,
            created_at=now,
        )

    def delete(self, *, tenant_id: str, schedule_id: str) -> bool:
        item = self._state.get_item(_sched_pk(tenant_id), schedule_id)
        if not item:
            return False
        sched_name = str(item.get("eb_schedule_name") or item.get("schedule_name") or "")
        if self._scheduler is not None and sched_name:
            try:
                self._scheduler.delete_schedule(name=sched_name)
            except Exception:
                logger.warning("scheduler_delete_failed name=%s", sched_name)
        self._state.delete_item(_sched_pk(tenant_id), schedule_id)
        return True
