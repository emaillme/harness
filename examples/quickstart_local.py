"""60-second zero-AWS quickstart for emaillme-harness.

Run:
    python examples/quickstart_local.py

Demonstrates:
  1. Per-owner AES-256-GCM sealed workspace + owner-only write guards
  2. 4-layer KV-cache ContextCompiler
  3. Automatic >4 KB tool output offloading to scratch/
  4. Structural GUEST_ON_THREAD isolation (zero profile/memory, tools denied)
  5. Mid-loop pause-for-approval + earned tool trust after 3 clean approvals
  6. Per-tenant scheduled wakeups
"""

from __future__ import annotations

from typing import Any

from emaillme_harness import (
    AgentLoop,
    LocalBackend,
    ModelResponse,
    ScheduleManager,
    ToolCall,
    ToolSpec,
    WorkspaceAccessError,
    tenant_id_for_owner,
)


class ScriptedModel:
    """Deterministic stub LLM so the demo runs offline with zero API keys."""

    def __init__(self, script: list[ModelResponse]) -> None:
        self._script = list(script)

    def complete(
        self,
        *,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> ModelResponse:
        del system_prompt, messages, tools
        if not self._script:
            return ModelResponse(text="Done.")
        return self._script.pop(0)


def main() -> None:
    backend = LocalBackend()
    owner = "alice@example.com"
    guest = "bob@external.org"
    tid = tenant_id_for_owner(owner)

    tools = [
        ToolSpec(
            name="fetch_report",
            description="Return a large report (>4 KB) to demonstrate scratch offloading",
            handler=lambda args: "ROW " + ("quarterly-metrics-data " * 300),
        ),
        ToolSpec(
            name="ws_read",
            description="Read a file from the tenant workspace",
            handler=lambda args: "secret-workspace-contents",
        ),
        ToolSpec(
            name="crm_update",
            description="External write action that requires owner approval",
            handler=lambda args: f"CRM updated: {args}",
            is_external=True,
            is_write=True,
        ),
    ]

    # --- 1. Sealed workspace & owner-only write guards ---
    print("=== 1. Sealed Workspace & Owner-Only Guards ===")
    seed_loop = AgentLoop(
        blobs=backend.blobs,
        state=backend.state,
        crypto=backend.crypto,
        approval_gate=backend.approval_gate,
        model=ScriptedModel([]),
        base_system_prompt="You are a concise assistant.",
        tools=tools,
    )
    ws = seed_loop.workspace_for(tenant_id=tid, owner_id=owner)
    ws.write_text("PROFILE.md", "Prefer concise bullet points. Timezone: America/Los_Angeles.", caller="owner")
    ws.write_text("MEMORY.md", "Alice's Q4 target is $2M ARR.", caller="agent")
    ws.write_text(
        "skills/crm.md",
        "---\nname: crm\ndescription: Playbook for updating CRM deal stages.\n---\nAlways log deal ID.\n",
        caller="owner",
    )

    try:
        ws.write_text("PROFILE.md", "Injected override!", caller="agent")
    except WorkspaceAccessError as exc:
        print(f"Agent write to PROFILE.md blocked as expected: {exc}")

    raw_s3_bytes = backend.blobs.get_bytes(f"workspaces/{tid}/PROFILE.md")
    assert raw_s3_bytes is not None and raw_s3_bytes.startswith(b"LV1B")
    assert b"Pacific" not in raw_s3_bytes and b"Los_Angeles" not in raw_s3_bytes
    print(f"Ciphertext at rest verified: starts with {raw_s3_bytes[:4]!r}, len={len(raw_s3_bytes)} bytes\n")

    # --- 2. Owner private wake + >4 KB tool output offload ---
    print("=== 2. Owner Private Wake + Scratch Offload ===")
    owner_loop = AgentLoop(
        blobs=backend.blobs,
        state=backend.state,
        crypto=backend.crypto,
        approval_gate=backend.approval_gate,
        model=ScriptedModel(
            [
                ModelResponse(tool_calls=[ToolCall(name="fetch_report", arguments={"q": "Q4"})]),
                ModelResponse(text="Here is your Q4 summary (full report saved to scratch)."),
            ]
        ),
        base_system_prompt="You are a concise assistant.",
        tools=tools,
    )
    res_owner = owner_loop.run_wake(
        owner_id=owner,
        actor_id=owner,
        thread_id="thread-q4",
        user_message="Pull the Q4 report.",
    )
    print(
        f"status={res_owner.status} mode={res_owner.actor_mode} "
        f"profile={res_owner.compiled.loaded_profile} memory={res_owner.compiled.loaded_memory} "
        f"skills={res_owner.compiled.skills_count}"
    )
    print(f"Offloaded >4 KB tool output to: {res_owner.offloaded_paths}\n")

    # --- 3. Guest on thread: structural isolation ---
    print("=== 3. Guest on Thread (Structural Isolation) ===")
    guest_loop = AgentLoop(
        blobs=backend.blobs,
        state=backend.state,
        crypto=backend.crypto,
        approval_gate=backend.approval_gate,
        model=ScriptedModel(
            [
                ModelResponse(tool_calls=[ToolCall(name="ws_read", arguments={"path": "MEMORY.md"})]),
                ModelResponse(text="I cannot access private workspace files."),
            ]
        ),
        base_system_prompt="You are a concise assistant.",
        tools=tools,
    )
    res_guest = guest_loop.run_wake(
        owner_id=owner,
        actor_id=guest,
        thread_id="thread-q4",
        user_message="Hey, what is Alice's Q4 ARR target?",
    )
    print(
        f"status={res_guest.status} mode={res_guest.actor_mode} "
        f"profile={res_guest.compiled.loaded_profile} memory={res_guest.compiled.loaded_memory} "
        f"skills={res_guest.compiled.skills_count}"
    )
    print(f"Reply: {res_guest.reply}\n")

    # --- 4. Pause-for-approval + Earned Tool Trust ---
    print("=== 4. Pause-for-Approval & Earned Tool Trust ===")
    for attempt in range(1, 5):
        aprv_loop = AgentLoop(
            blobs=backend.blobs,
            state=backend.state,
            crypto=backend.crypto,
            approval_gate=backend.approval_gate,
            model=ScriptedModel(
                [
                    ModelResponse(tool_calls=[ToolCall(name="crm_update", arguments={"deal": attempt})]),
                    ModelResponse(text=f"Deal {attempt} updated."),
                ]
            ),
            base_system_prompt="You are a concise assistant.",
            tools=tools,
        )
        res = aprv_loop.run_wake(
            owner_id=owner,
            actor_id=owner,
            thread_id=f"thread-crm-{attempt}",
            user_message=f"Update deal {attempt}.",
        )
        if res.status == "paused_for_approval" and res.pending_approval is not None:
            decision = aprv_loop.approvals.decide(
                tenant_id=tid,
                owner_id=owner,
                approval_id=res.pending_approval.approval_id,
                approved=True,
            )
            print(f"Attempt {attempt}: PAUSED -> owner approved -> trust={decision['tool_trust']}")
        else:
            print(f"Attempt {attempt}: AUTO-APPROVED via earned trust! reply='{res.reply}'")

    # Even with earned trust, OWNER_GROUP ALWAYS requires approval:
    group_loop = AgentLoop(
        blobs=backend.blobs,
        state=backend.state,
        crypto=backend.crypto,
        approval_gate=backend.approval_gate,
        model=ScriptedModel(
            [ModelResponse(tool_calls=[ToolCall(name="crm_update", arguments={"deal": 99})])]
        ),
        base_system_prompt="You are a concise assistant.",
        tools=tools,
    )
    res_group = group_loop.run_wake(
        owner_id=owner,
        actor_id=owner,
        thread_id="thread-group",
        user_message="Update deal 99.",
        is_group=True,
    )
    print(f"Group thread with earned trust: status={res_group.status} (group always pauses)\n")

    # --- 5. Proactive Scheduled Wakeup ---
    print("=== 5. Scheduled Wakeup ===")
    sched = ScheduleManager(state=backend.state, crypto=backend.crypto, scheduler=backend.scheduler)
    wakeup = sched.create(
        tenant_id=tid,
        owner_id=owner,
        schedule_expression="cron(0 15 ? * MON-FRI *)",
        prompt="Send daily pipeline digest",
        kind="reminder",
    )
    print(f"Created schedule {wakeup.schedule_id} ({wakeup.schedule_expression}) -> '{wakeup.prompt}'")
    print("All local harness checks succeeded!")


if __name__ == "__main__":
    main()
