"""Deterministic middleware hooks: before_tool policy gate & after_tool offloading."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from emaillme_harness.policy import ActorMode, TierPolicy, standard_policy

if TYPE_CHECKING:
    from emaillme_harness.workspace import SealedWorkspace

WORKSPACE_TOOLS = frozenset({"ws_list", "ws_read", "ws_write", "ws_search"})
WORKSPACE_WRITE_TOOLS = frozenset({"ws_write"})
SCHEDULE_TOOLS = frozenset({"schedule_wakeup"})
DEFAULT_SAFE_GUEST_TOOLS: frozenset[str] = frozenset()


class PolicyDecision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True)
class ToolPolicyResult:
    decision: PolicyDecision
    reason: str = ""


def evaluate_tool_call(
    *,
    tool_name: str,
    actor_mode: ActorMode,
    policy: TierPolicy | None = None,
    injection_flagged: bool = False,
    is_external_tool: bool = False,
    is_write_action: bool = False,
    tool_trusted: bool = False,
    safe_guest_tools: frozenset[str] = DEFAULT_SAFE_GUEST_TOOLS,
) -> ToolPolicyResult:
    """Deterministically gate every tool call before execution."""
    active_policy = policy or standard_policy()
    name = (tool_name or "").strip()

    # 1. Guest on thread: hard-block writes, owner workspace, external connectors,
    #    scheduling, image tools, and any tool when prompt injection is flagged.
    if actor_mode == ActorMode.GUEST_ON_THREAD:
        if injection_flagged:
            return ToolPolicyResult(PolicyDecision.DENY, "injection_safeguard_denied")
        if (
            is_external_tool
            or is_write_action
            or name in WORKSPACE_TOOLS
            or name in SCHEDULE_TOOLS
            or name == "generate_image"
        ):
            return ToolPolicyResult(PolicyDecision.DENY, "guest_isolation_denied")
        if name not in safe_guest_tools:
            return ToolPolicyResult(PolicyDecision.DENY, "guest_tool_not_allowlisted")
        return ToolPolicyResult(PolicyDecision.ALLOW, "guest_safe_tool")

    # 2. Untrusted / ambiguous multi-party thread: disable external connectors,
    #    workspace tools, scheduling, and any write actions.
    if actor_mode == ActorMode.UNTRUSTED_GROUP:
        if is_external_tool:
            return ToolPolicyResult(PolicyDecision.DENY, "external_connectors_not_allowed")
        if is_write_action or name in WORKSPACE_TOOLS or name in SCHEDULE_TOOLS:
            return ToolPolicyResult(PolicyDecision.DENY, "untrusted_group_denied")

    # 3. Prompt injection flagged: restrict all writes, external connectors, and scheduling.
    if injection_flagged and (
        is_external_tool
        or is_write_action
        or name in WORKSPACE_WRITE_TOOLS
        or name in SCHEDULE_TOOLS
    ):
        return ToolPolicyResult(PolicyDecision.DENY, "injection_safeguard_denied")

    # 4. Owner group threads: ALWAYS require approval for external writes (even if tool_trusted).
    if actor_mode == ActorMode.OWNER_GROUP and is_external_tool and is_write_action:
        return ToolPolicyResult(PolicyDecision.REQUIRE_APPROVAL, "group_thread_write_approval")

    # 5. External write actions: allow if owner earned tool trust on OWNER_PRIVATE, else pause.
    if is_external_tool and is_write_action and active_policy.external_write_requires_approval:
        if tool_trusted and actor_mode == ActorMode.OWNER_PRIVATE:
            return ToolPolicyResult(PolicyDecision.ALLOW, "earned_tool_trust")
        return ToolPolicyResult(PolicyDecision.REQUIRE_APPROVAL, "external_write_requires_approval")

    return ToolPolicyResult(PolicyDecision.ALLOW, "allowed")


def offload_tool_output(
    *,
    output: str,
    tool_name: str,
    run_id: str,
    seq: int,
    workspace: SealedWorkspace | None = None,
    threshold_bytes: int = 4096,
    preview_chars: int = 1000,
) -> tuple[str, str]:
    """Offload large tool outputs to ``scratch/`` to prevent context rot.

    Returns ``(text_for_model, scratch_path)``. If below threshold or no
    workspace is configured, returns ``(output, "")``.
    """
    raw = output or ""
    encoded_len = len(raw.encode("utf-8"))
    if encoded_len <= threshold_bytes or workspace is None:
        return raw, ""

    scratch_path = workspace.offload_scratch(run_id, tool_name, seq, raw)
    head = raw[:preview_chars]
    tail = raw[-preview_chars:] if len(raw) > preview_chars * 2 else ""
    summary = (
        f"[Tool Output Offloaded to {scratch_path} ({encoded_len} bytes)]\n"
        f"--- Head ---\n{head}\n"
    )
    if tail:
        summary += f"--- Tail ---\n{tail}\n"
    summary += f"Use ws_read('{scratch_path}', offset=..., limit=4000) to inspect more."
    return summary, scratch_path
