"""Minimal, model-agnostic serverless agent turn loop.

Wires together :class:`~emaillme_harness.compiler.ContextCompiler`,
:class:`~emaillme_harness.workspace.SealedWorkspace`,
:class:`~emaillme_harness.session.SessionLog`,
:func:`~emaillme_harness.middleware.evaluate_tool_call`,
:func:`~emaillme_harness.middleware.offload_tool_output`, and
:class:`~emaillme_harness.approvals.ApprovalManager` into a bounded,
stateless wake cycle.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from emaillme_harness.approvals import ApprovalManager, ApprovalRecord
from emaillme_harness.compiler import CompiledContext, ContextCompiler
from emaillme_harness.middleware import PolicyDecision, evaluate_tool_call, offload_tool_output
from emaillme_harness.policy import (
    ActorMode,
    TierPolicy,
    resolve_actor_mode,
    standard_policy,
    tenant_id_for_owner,
)
from emaillme_harness.protocols import (
    ApprovalGate,
    BlobStore,
    EnvelopeCrypto,
    StateStore,
)
from emaillme_harness.session import SessionLog
from emaillme_harness.untrusted import wrap_untrusted_block
from emaillme_harness.workspace import MEMORY_PATH, PROFILE_PATH, SealedWorkspace


@dataclass(frozen=True)
class ToolCall:
    """A single tool invocation requested by the model."""

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    call_id: str = ""


@dataclass(frozen=True)
class ModelResponse:
    """Normalized model output for one turn of the loop."""

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


@dataclass(frozen=True)
class ToolSpec:
    """Declarative tool registration with security metadata for the policy gate."""

    name: str
    description: str
    handler: Callable[[dict[str, Any]], str]
    is_external: bool = False
    is_write: bool = False


class ModelClient(Protocol):
    """Minimal LLM provider protocol — wrap OpenAI, Anthropic, OpenRouter, Bedrock, etc."""

    def complete(
        self,
        *,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> ModelResponse: ...


@dataclass
class RunResult:
    """Outcome of a single stateless wake invocation."""

    status: Literal["completed", "paused_for_approval", "max_turns_reached"]
    reply: str
    actor_mode: ActorMode
    compiled: CompiledContext
    turns: int = 0
    pending_approval: ApprovalRecord | None = None
    offloaded_paths: list[str] = field(default_factory=list)


class AgentLoop:
    """Bounded, stateless serverless agent turn loop."""

    def __init__(
        self,
        *,
        blobs: BlobStore,
        state: StateStore,
        crypto: EnvelopeCrypto,
        model: ModelClient,
        base_system_prompt: str,
        tools: list[ToolSpec] | None = None,
        approval_gate: ApprovalGate | None = None,
        policy: TierPolicy | None = None,
        compiler: ContextCompiler | None = None,
    ) -> None:
        self._blobs = blobs
        self._state = state
        self._crypto = crypto
        self._model = model
        self._base_system_prompt = base_system_prompt
        self._tools = {t.name: t for t in (tools or [])}
        self._policy = policy or standard_policy()
        self._compiler = compiler or ContextCompiler()
        self._approvals = ApprovalManager(state=state, crypto=crypto, gate=approval_gate)

    @property
    def approvals(self) -> ApprovalManager:
        return self._approvals

    def workspace_for(self, *, tenant_id: str, owner_id: str) -> SealedWorkspace:
        return SealedWorkspace(
            blobs=self._blobs,
            state=self._state,
            crypto=self._crypto,
            tenant_id=tenant_id,
            owner_id=owner_id,
            policy=self._policy,
        )

    def session_for(self, *, tenant_id: str, thread_id: str, owner_id: str) -> SessionLog:
        return SessionLog(
            state=self._state,
            crypto=self._crypto,
            tenant_id=tenant_id,
            thread_id=thread_id,
            owner_id=owner_id,
        )

    def run_wake(
        self,
        *,
        owner_id: str,
        actor_id: str,
        thread_id: str,
        user_message: str,
        tenant_id: str | None = None,
        is_group: bool = False,
        is_org_tier: bool = False,
        connectors_allowed: bool = True,
        injection_flagged: bool = False,
        privacy_instruction: str = "",
    ) -> RunResult:
        """Execute one bounded serverless wake for an inbound message."""
        tid = tenant_id or tenant_id_for_owner(owner_id)
        actor_mode = resolve_actor_mode(
            actor_id=actor_id,
            owner_id=owner_id,
            is_group=is_group,
            connectors_allowed=connectors_allowed,
            is_org_tier=is_org_tier,
        )
        ws = self.workspace_for(tenant_id=tid, owner_id=owner_id)
        sess = self.session_for(tenant_id=tid, thread_id=thread_id, owner_id=owner_id)

        # Structural isolation: load workspace context strictly per ActorMode.
        profile_md = ""
        memory_md = ""
        skills = []
        if actor_mode != ActorMode.GUEST_ON_THREAD:
            profile_md = ws.read_text(PROFILE_PATH) or ""
            if actor_mode == ActorMode.OWNER_PRIVATE:
                memory_md = ws.read_text(MEMORY_PATH) or ""
            if actor_mode in {ActorMode.OWNER_PRIVATE, ActorMode.OWNER_GROUP}:
                skills = ws.list_skills()

        compiled = self._compiler.compile(
            base_system_prompt=self._base_system_prompt,
            actor_mode=actor_mode,
            profile_md=profile_md,
            memory_md=memory_md,
            skills=skills,
            privacy_instruction=privacy_instruction,
            injection_flagged=injection_flagged,
        )

        # Reconstruct prior thread messages from append-only SessionLog (Layer 2).
        messages: list[dict[str, Any]] = []
        for ev in sess.load_events():
            if ev.event_type == "user_message":
                messages.append({"role": "user", "content": str(ev.payload.get("content") or "")})
            elif ev.event_type == "assistant_message":
                messages.append({"role": "assistant", "content": str(ev.payload.get("content") or "")})

        inbound_body = (
            wrap_untrusted_block(f"guest:{actor_id}", user_message)
            if actor_mode == ActorMode.GUEST_ON_THREAD
            else user_message
        )
        user_content = f"{compiled.volatile_tail_prefix}\n\n{inbound_body}"
        messages.append({"role": "user", "content": user_content})

        sess.append_event(
            "user_message",
            {
                "actor_id": actor_id,
                "actor_mode": actor_mode.value,
                "content": inbound_body,
            },
            status="active",
        )

        run_id = secrets.token_hex(6)
        offloaded_paths: list[str] = []
        tool_list = list(self._tools.values())

        for turn in range(1, self._policy.max_turns_per_wake + 1):
            response = self._model.complete(
                system_prompt=compiled.system_prompt,
                messages=messages,
                tools=tool_list,
            )

            if not response.tool_calls:
                sess.append_event(
                    "assistant_message",
                    {"content": response.text, "turns": turn},
                    status="done",
                )
                return RunResult(
                    status="completed",
                    reply=response.text,
                    actor_mode=actor_mode,
                    compiled=compiled,
                    turns=turn,
                    offloaded_paths=offloaded_paths,
                )

            for call_idx, call in enumerate(response.tool_calls, start=1):
                spec = self._tools.get(call.name)
                if spec is None:
                    messages.append(
                        {
                            "role": "tool",
                            "tool_name": call.name,
                            "content": f"[DENIED: unknown tool '{call.name}']",
                        }
                    )
                    continue

                trusted = self._approvals.is_tool_trusted(tenant_id=tid, tool_name=spec.name)
                verdict = evaluate_tool_call(
                    tool_name=spec.name,
                    actor_mode=actor_mode,
                    policy=self._policy,
                    injection_flagged=injection_flagged,
                    is_external_tool=spec.is_external,
                    is_write_action=spec.is_write,
                    tool_trusted=trusted,
                )

                if verdict.decision == PolicyDecision.DENY:
                    sess.append_event(
                        "tool_denied",
                        {"tool_name": spec.name, "reason": verdict.reason},
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_name": spec.name,
                            "content": f"[DENIED by harness policy: {verdict.reason}]",
                        }
                    )
                    continue

                if verdict.decision == PolicyDecision.REQUIRE_APPROVAL:
                    aid = secrets.token_hex(16)
                    exec_ref = self._approvals.start_pause(
                        tenant_id=tid,
                        owner_id=owner_id,
                        thread_id=thread_id,
                        approval_id=aid,
                        tool_name=spec.name,
                    )
                    rec = self._approvals.record_request(
                        tenant_id=tid,
                        owner_id=owner_id,
                        thread_id=thread_id,
                        tool_name=spec.name,
                        args_preview=call.arguments,
                        execution_ref=exec_ref,
                        approval_id=aid,
                    )
                    sess.append_event(
                        "approval_requested",
                        {
                            "approval_id": rec.approval_id,
                            "tool_name": spec.name,
                            "reason": verdict.reason,
                        },
                        status="paused",
                        execution_ref=exec_ref,
                    )
                    return RunResult(
                        status="paused_for_approval",
                        reply=f"Paused awaiting owner approval for `{spec.name}` (id={rec.approval_id}).",
                        actor_mode=actor_mode,
                        compiled=compiled,
                        turns=turn,
                        pending_approval=rec,
                        offloaded_paths=offloaded_paths,
                    )

                raw_output = str(spec.handler(call.arguments))
                # Never offload into owner workspace during a guest wake.
                offload_ws = ws if actor_mode != ActorMode.GUEST_ON_THREAD else None
                model_text, scratch_path = offload_tool_output(
                    output=raw_output,
                    tool_name=spec.name,
                    run_id=run_id,
                    seq=turn * 100 + call_idx,
                    workspace=offload_ws,
                    threshold_bytes=self._policy.tool_offload_threshold_bytes,
                )
                if scratch_path:
                    offloaded_paths.append(scratch_path)
                sess.append_event(
                    "tool_result",
                    {"tool_name": spec.name, "bytes": len(raw_output.encode("utf-8"))},
                    scratch_ref=scratch_path,
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_name": spec.name,
                        "content": model_text,
                    }
                )

        return RunResult(
            status="max_turns_reached",
            reply="Reached max_turns_per_wake limit.",
            actor_mode=actor_mode,
            compiled=compiled,
            turns=self._policy.max_turns_per_wake,
            offloaded_paths=offloaded_paths,
        )
