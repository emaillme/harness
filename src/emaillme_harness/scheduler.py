"""Per-tenant scheduled wakeups (reminders, follow-ups, memory dreaming)."""

from __future__ import annotations

import logging
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from emaillme_harness.policy import TierPolicy, standard_policy, validate_identifier
from emaillme_harness.protocols import EnvelopeCrypto, StateStore, WakeupScheduler

logger = logging.getLogger(__name__)

VALID_SCHEDULE_KINDS = frozenset({"reminder", "followup", "dream"})
_AT_RE = re.compile(r"^at\((\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\)$")
_RATE_RE = re.compile(r"^rate\((\d+)\s+(minute|minutes|hour|hours|day|days)\)$")
_CRON_RE = re.compile(r"^cron\(([^()]+)\)$")
_CRON_FIELD_RE = re.compile(r"^[0-9A-Za-z*?/,#-]+$")


class ScheduleLimitError(ValueError):
    """Raised when a tenant exceeds its TierPolicy ``max_active_schedules`` limit."""


def _sched_pk(tenant_id: str) -> str:
    return f"sched#{validate_identifier(tenant_id, field='tenant_id')}"


def validate_schedule_expression(expr: str, *, allow_sub_hourly: bool = False) -> str:
    """Validate an EventBridge-compatible ``at(...)``, ``rate(...)``, or ``cron(...)`` expression.

    By default, rejects recurring schedules that fire more frequently than once per hour
    unless ``allow_sub_hourly=True``.
    """
    cleaned = (expr or "").strip()
    if not cleaned:
        raise ValueError("schedule_expression_required")

    at_match = _AT_RE.match(cleaned)
    if at_match:
        try:
            datetime.fromisoformat(at_match.group(1))
        except ValueError as exc:
            raise ValueError("invalid_schedule_expression") from exc
        return cleaned

    rate_match = _RATE_RE.match(cleaned)
    if rate_match:
        value = int(rate_match.group(1))
        unit = rate_match.group(2)
        if value <= 0:
            raise ValueError("invalid_schedule_expression")
        if unit in {"minute", "minutes"} and value < 60 and not allow_sub_hourly:
            raise ValueError("schedule_rate_too_frequent")
        return cleaned

    cron_match = _CRON_RE.match(cleaned)
    if cron_match:
        fields = cron_match.group(1).strip().split()
        if len(fields) != 6 or not all(_CRON_FIELD_RE.match(f) for f in fields):
            raise ValueError("invalid_schedule_expression")
        minute_field = fields[0]
        if not allow_sub_hourly:
            if not minute_field.isdigit() or not (0 <= int(minute_field) <= 59):
                raise ValueError("schedule_cron_too_frequent")
        return cleaned

    raise ValueError("invalid_schedule_expression")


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
        pk = _sched_pk(tenant_id)
        caller_owner = str(owner_id or "").strip().lower()
        if not caller_owner:
            return []
        items = self._state.query_pk(pk)
        if not items:
            return []
        out: list[dict[str, Any]] = []
        for item in items:
            item_owner = str(item.get("owner_email") or "").strip().lower()
            if item_owner and item_owner != caller_owner:
                continue
            sid = str(item.get("schedule_id") or item.get("sk") or "")
            raw_prompt = item.get("prompt")
            if not self._crypto.is_sealed(raw_prompt):
                raise ValueError(f"unsealed_schedule_prompt:{sid}")
            prompt = str(self._crypto.open_json(caller_owner, f"sched_prompt:{sid}", raw_prompt))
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
        allow_sub_hourly: bool = False,
    ) -> ScheduledWakeup:
        clean_tid = validate_identifier(tenant_id, field="tenant_id")
        caller_owner = str(owner_id or "").strip().lower()
        if not caller_owner:
            raise ValueError("owner_id_required")
        active_policy = policy or standard_policy()
        clean_kind = (kind or "reminder").strip().lower()
        if clean_kind not in VALID_SCHEDULE_KINDS:
            raise ValueError(f"invalid_schedule_kind:{clean_kind}")
        expr = validate_schedule_expression(
            schedule_expression, allow_sub_hourly=allow_sub_hourly
        )

        existing = self.list(tenant_id=clean_tid, owner_id=caller_owner)
        if len(existing) >= active_policy.max_active_schedules:
            raise ScheduleLimitError("max_active_schedules_exceeded")

        sid = secrets.token_hex(12)
        sched_name = f"{self._name_prefix}-{sid}"
        now = int(time.time())
        trimmed_prompt = (prompt or "")[:1000]
        sealed_prompt = self._crypto.seal_json(caller_owner, f"sched_prompt:{sid}", trimmed_prompt)

        if self._scheduler is not None:
            self._scheduler.create_schedule(
                name=sched_name,
                schedule_expression=expr,
                payload={
                    "mode": "scheduled",
                    "tenant_id": clean_tid,
                    "owner_email": caller_owner,
                    "schedule_id": sid,
                    "kind": clean_kind,
                },
                one_shot=expr.startswith("at("),
            )

        try:
            self._state.put_item(
                {
                    "pk": _sched_pk(clean_tid),
                    "sk": sid,
                    "schedule_id": sid,
                    "tenant_id": clean_tid,
                    "owner_email": caller_owner,
                    "kind": clean_kind,
                    "schedule_expression": expr,
                    "eb_schedule_name": sched_name,
                    "prompt": sealed_prompt,
                    "created_at": now,
                }
            )
        except Exception:
            if self._scheduler is not None:
                try:
                    self._scheduler.delete_schedule(name=sched_name)
                except Exception:
                    logger.warning("scheduler_rollback_failed name=%s", sched_name)
            raise

        return ScheduledWakeup(
            schedule_id=sid,
            tenant_id=clean_tid,
            kind=clean_kind,
            schedule_expression=expr,
            prompt=trimmed_prompt,
            schedule_name=sched_name,
            created_at=now,
        )

    def delete(self, *, tenant_id: str, owner_id: str, schedule_id: str) -> bool:
        pk = _sched_pk(tenant_id)
        clean_sid = validate_identifier(schedule_id, field="schedule_id")
        caller_owner = str(owner_id or "").strip().lower()
        if not caller_owner:
            return False
        item = self._state.get_item(pk, clean_sid)
        if not item:
            return False
        item_owner = str(item.get("owner_email") or "").strip().lower()
        if not item_owner or item_owner != caller_owner:
            return False
        sched_name = str(item.get("eb_schedule_name") or item.get("schedule_name") or "")
        if self._scheduler is not None and sched_name:
            try:
                self._scheduler.delete_schedule(name=sched_name)
            except Exception:
                logger.warning("scheduler_delete_failed name=%s", sched_name)
        self._state.delete_item(pk, clean_sid)
        return True
