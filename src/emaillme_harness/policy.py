"""Declarative per-tier harness policies and deterministic multi-party ActorMode classification."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum


class ActorMode(StrEnum):
    """Deterministic security mode for the actor triggering an agent wake.

    - ``OWNER_PRIVATE``: Direct 1:1 interaction with the tenant owner. Full workspace,
      memory, skills, and enabled tools.
    - ``OWNER_GROUP``: Tenant owner is speaking in a multi-party thread/channel.
      ``MEMORY.md`` is not auto-injected; external write actions always require approval.
    - ``GUEST_ON_THREAD``: A non-owner participant in an owner-bound thread.
      Structurally isolated: zero ``PROFILE.md``, ``MEMORY.md``, ``skills/``, or
      ``files/`` access; only explicitly allowlisted read-only/safe tools may run.
    - ``UNTRUSTED_GROUP``: Multi-party or unverified workspace/team thread where
      external connectors and workspace writes are hard-disabled.
    """

    OWNER_PRIVATE = "owner_private"
    OWNER_GROUP = "owner_group"
    GUEST_ON_THREAD = "guest_on_thread"
    UNTRUSTED_GROUP = "untrusted_group"


@dataclass(frozen=True)
class TierPolicy:
    """Declarative runtime quotas and guardrails for a tenant tier."""

    tier: str = "standard"
    max_turns_per_wake: int = 15
    soft_checkpoint_seconds: int = 70
    workspace_quota_bytes: int = 50 * 1024 * 1024
    max_file_bytes: int = 5 * 1024 * 1024
    max_skills: int = 10
    max_active_schedules: int = 5
    tool_offload_threshold_bytes: int = 4096
    compaction_token_threshold: int = 24_000
    external_write_requires_approval: bool = True
    verifier_mode: str = "deterministic"
    allow_multi_wake_continuation: bool = False
    allow_dreaming: bool = True


def standard_policy() -> TierPolicy:
    """Default policy suitable for individual / personal tenants."""
    return TierPolicy()


def pro_policy() -> TierPolicy:
    """Higher-quota policy suitable for team / business tenants."""
    return TierPolicy(
        tier="pro",
        max_turns_per_wake=25,
        soft_checkpoint_seconds=70,
        workspace_quota_bytes=500 * 1024 * 1024,
        max_file_bytes=5 * 1024 * 1024,
        max_skills=50,
        max_active_schedules=50,
        tool_offload_threshold_bytes=4096,
        compaction_token_threshold=24_000,
        external_write_requires_approval=True,
        verifier_mode="selective_llm",
        allow_multi_wake_continuation=True,
        allow_dreaming=True,
    )


def normalize_identifier(value: str) -> str:
    """Canonicalize an actor or owner identifier (email, user ID, handle)."""
    return (value or "").strip().lower()


def tenant_id_for_owner(owner_id: str, *, prefix: str = "u") -> str:
    """Derive a deterministic, non-PII tenant identifier from *owner_id*."""
    digest = hashlib.sha256(normalize_identifier(owner_id).encode("utf-8")).hexdigest()[:24]
    return f"{prefix}:{digest}"


def tenant_id_for_org(slug: str, *, prefix: str = "b") -> str:
    """Derive a tenant identifier for an organization or workspace slug."""
    clean = (slug or "").strip().lower()
    return f"{prefix}:{clean}"


def resolve_actor_mode(
    *,
    actor_id: str,
    owner_id: str,
    is_group: bool = False,
    connectors_allowed: bool = True,
    is_org_tier: bool = False,
) -> ActorMode:
    """Deterministically classify an inbound actor into an :class:`ActorMode`.

    For organization/team tenants, untrusted or ambiguous multi-party threads
    (``connectors_allowed=False``) map to :attr:`ActorMode.UNTRUSTED_GROUP`.
    For individual tenants, any non-owner participant on an owner-bound thread
    maps to :attr:`ActorMode.GUEST_ON_THREAD`.
    """
    actor = normalize_identifier(actor_id)
    owner = normalize_identifier(owner_id)

    if is_org_tier:
        if not connectors_allowed:
            return ActorMode.UNTRUSTED_GROUP
        return ActorMode.OWNER_GROUP if is_group else ActorMode.OWNER_PRIVATE

    if actor and owner and actor != owner:
        return ActorMode.GUEST_ON_THREAD
    if is_group:
        return ActorMode.OWNER_GROUP
    return ActorMode.OWNER_PRIVATE
