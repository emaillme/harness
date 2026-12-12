"""Unit and integration tests for emaillme-harness using LocalBackend."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag

from emaillme_harness import (
    ActorMode,
    AgentLoop,
    ApprovalManager,
    ContextCompiler,
    LocalBackend,
    ModelResponse,
    PolicyDecision,
    ScheduleLimitError,
    ScheduleManager,
    SealedWorkspace,
    SessionLog,
    TierPolicy,
    ToolCall,
    ToolSpec,
    WorkspaceAccessError,
    WorkspaceQuotaError,
    evaluate_tool_call,
    normalize_workspace_path,
    offload_tool_output,
    parse_skill_frontmatter,
    promote_learning_to_workspace,
    resolve_actor_mode,
    tenant_id_for_owner,
)


class _ScriptedModel:
    def __init__(self, responses: list[ModelResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def complete(
        self,
        *,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> ModelResponse:
        self.calls.append({"system_prompt": system_prompt, "messages": list(messages)})
        return self._responses.pop(0) if self._responses else ModelResponse(text="ok")


def test_actor_mode_classification() -> None:
    assert (
        resolve_actor_mode(actor_id="alice@ex.com", owner_id="ALICE@ex.com")
        == ActorMode.OWNER_PRIVATE
    )
    assert (
        resolve_actor_mode(actor_id="alice@ex.com", owner_id="alice@ex.com", is_group=True)
        == ActorMode.OWNER_GROUP
    )
    assert (
        resolve_actor_mode(actor_id="bob@ex.com", owner_id="alice@ex.com")
        == ActorMode.GUEST_ON_THREAD
    )
    assert (
        resolve_actor_mode(
            actor_id="bob@ex.com",
            owner_id="alice@ex.com",
            is_org_tier=True,
            connectors_allowed=False,
        )
        == ActorMode.UNTRUSTED_GROUP
    )


def test_workspace_path_jail_encryption_and_quotas() -> None:
    backend = LocalBackend()
    owner = "alice@example.com"
    tid = tenant_id_for_owner(owner)
    policy = TierPolicy(workspace_quota_bytes=200, max_skills=1)
    ws = SealedWorkspace(
        blobs=backend.blobs,
        state=backend.state,
        crypto=backend.crypto,
        tenant_id=tid,
        owner_id=owner,
        policy=policy,
    )

    with pytest.raises(WorkspaceAccessError):
        normalize_workspace_path("../etc/passwd")
    with pytest.raises(WorkspaceAccessError):
        normalize_workspace_path("secret/file.txt")

    # Agent cannot write PROFILE.md or skills/
    with pytest.raises(WorkspaceAccessError):
        ws.write_text("PROFILE.md", "hijack", caller="agent")
    with pytest.raises(WorkspaceAccessError):
        ws.write_text("skills/a.md", "hijack", caller="agent")

    # Owner can write PROFILE.md and skills/
    ws.write_text("PROFILE.md", "Be concise.", caller="owner")
    ws.write_text("skills/crm.md", "---\nname: crm\ndescription: CRM rules\n---\nBody", caller="owner")
    assert ws.read_text("PROFILE.md") == "Be concise."

    # Raw blob is encrypted with LV1B magic and no plaintext
    raw = backend.blobs.get_bytes(f"workspaces/{tid}/PROFILE.md")
    assert raw is not None and raw.startswith(b"LV1B")
    assert b"concise" not in raw

    # AAD binds ciphertext to path: moving bytes to another path fails decryption
    backend.blobs.put_bytes(f"workspaces/{tid}/MEMORY.md", raw)
    with pytest.raises(InvalidTag):
        ws.read_text("MEMORY.md")

    # Max skills quota enforced
    with pytest.raises(WorkspaceQuotaError):
        ws.write_text("skills/second.md", "too many", caller="owner")

    # Total workspace quota enforced
    with pytest.raises(WorkspaceQuotaError):
        ws.write_text("files/big.txt", "x" * 300, caller="agent")


def test_skills_frontmatter_and_promotion() -> None:
    meta = parse_skill_frontmatter("skills/foo.md", "# Heading\nDetails")
    assert meta.name == "foo"
    assert meta.description == "Heading"

    backend = LocalBackend()
    ws = SealedWorkspace(
        blobs=backend.blobs,
        crypto=backend.crypto,
        tenant_id="u:1",
        owner_id="alice@example.com",
    )
    p1 = promote_learning_to_workspace(ws, text="Use ISO dates.")
    assert p1 == "PROFILE.md"
    assert "Use ISO dates." in (ws.read_text("PROFILE.md") or "")

    p2 = promote_learning_to_workspace(
        ws, text="Tag high-priority leads.", scope="connection", skill_name="HubSpot"
    )
    assert p2 == "skills/hubspot.md"
    skills = ws.list_skills()
    assert len(skills) == 1 and skills[0].name == "hubspot"


def test_session_log_append_seal_and_load() -> None:
    backend = LocalBackend()
    sess = SessionLog(
        state=backend.state,
        crypto=backend.crypto,
        tenant_id="u:1",
        thread_id="t-1",
        owner_id="alice@example.com",
    )
    e1 = sess.append_event("user_message", {"content": "hello secret"})
    e2 = sess.append_event("context_compacted", {"summary": "short"}, status="active")
    assert e1.seq == 1 and e2.seq == 2

    raw_row = backend.state.get_item("sess#u:1#t-1", "ev#000001")
    assert raw_row is not None
    assert str(raw_row["payload"]).startswith("lv1:")
    assert "hello secret" not in str(raw_row["payload"])

    meta = sess.load_meta()
    assert meta.last_seq == 2
    assert meta.compaction_seq == 2
    loaded = sess.load_events(after_seq=1)
    assert len(loaded) == 1 and loaded[0].payload == {"summary": "short"}


def test_compiler_structural_isolation_and_kv_stability() -> None:
    comp = ContextCompiler()
    now = datetime(2026, 12, 12, 18, 0, 0, tzinfo=UTC)
    skills = [parse_skill_frontmatter("skills/crm.md", "---\nname: crm\ndescription: CRM\n---")]

    owner_ctx = comp.compile(
        base_system_prompt="System.",
        actor_mode=ActorMode.OWNER_PRIVATE,
        profile_md="Owner profile",
        memory_md="Owner secret memory",
        skills=skills,
        now_utc=now,
    )
    assert owner_ctx.loaded_profile is True
    assert owner_ctx.loaded_memory is True
    assert owner_ctx.skills_count == 1
    assert "Owner profile" in owner_ctx.system_prompt
    assert "Owner secret memory" not in owner_ctx.system_prompt
    assert "BEGIN UNTRUSTED DATA (user_memory)" in owner_ctx.volatile_tail_prefix

    guest_ctx = comp.compile(
        base_system_prompt="System.",
        actor_mode=ActorMode.GUEST_ON_THREAD,
        profile_md="Owner profile",
        memory_md="Owner secret memory",
        skills=skills,
        now_utc=now,
    )
    assert guest_ctx.loaded_profile is False
    assert guest_ctx.loaded_memory is False
    assert guest_ctx.skills_count == 0
    assert "Owner profile" not in guest_ctx.system_prompt
    assert "Owner secret memory" not in guest_ctx.volatile_tail_prefix


def test_middleware_policy_gate_and_offload() -> None:
    assert (
        evaluate_tool_call(tool_name="ws_read", actor_mode=ActorMode.GUEST_ON_THREAD).decision
        == PolicyDecision.DENY
    )
    assert (
        evaluate_tool_call(tool_name="http_get", actor_mode=ActorMode.GUEST_ON_THREAD).decision
        == PolicyDecision.DENY
    )
    assert (
        evaluate_tool_call(
            tool_name="safe_read",
            actor_mode=ActorMode.GUEST_ON_THREAD,
            safe_guest_tools=frozenset({"safe_read"}),
        ).decision
        == PolicyDecision.ALLOW
    )
    assert (
        evaluate_tool_call(
            tool_name="crm_write",
            actor_mode=ActorMode.OWNER_PRIVATE,
            is_external_tool=True,
            is_write_action=True,
            tool_trusted=False,
        ).decision
        == PolicyDecision.REQUIRE_APPROVAL
    )
    assert (
        evaluate_tool_call(
            tool_name="crm_write",
            actor_mode=ActorMode.OWNER_PRIVATE,
            is_external_tool=True,
            is_write_action=True,
            tool_trusted=True,
        ).decision
        == PolicyDecision.ALLOW
    )
    # Earned trust NEVER overrides OWNER_GROUP or injection_flagged
    assert (
        evaluate_tool_call(
            tool_name="crm_write",
            actor_mode=ActorMode.OWNER_GROUP,
            is_external_tool=True,
            is_write_action=True,
            tool_trusted=True,
        ).decision
        == PolicyDecision.REQUIRE_APPROVAL
    )
    assert (
        evaluate_tool_call(
            tool_name="crm_write",
            actor_mode=ActorMode.OWNER_PRIVATE,
            is_external_tool=True,
            is_write_action=True,
            tool_trusted=True,
            injection_flagged=True,
        ).decision
        == PolicyDecision.DENY
    )

    backend = LocalBackend()
    ws = SealedWorkspace(
        blobs=backend.blobs,
        crypto=backend.crypto,
        tenant_id="u:1",
        owner_id="alice@example.com",
    )
    summary, path = offload_tool_output(
        output="A" * 5000,
        tool_name="search",
        run_id="r1",
        seq=1,
        workspace=ws,
        threshold_bytes=4096,
    )
    assert path.startswith("scratch/r1/")
    assert "[Tool Output Offloaded" in summary
    assert ws.read_text(path) == "A" * 5000


def test_approvals_earned_trust_and_scheduler() -> None:
    backend = LocalBackend()
    mgr = ApprovalManager(
        state=backend.state, crypto=backend.crypto, gate=backend.approval_gate
    )
    tid = "u:1"
    owner = "alice@example.com"

    for i in range(3):
        rec = mgr.record_request(
            tenant_id=tid,
            owner_id=owner,
            thread_id=f"t-{i}",
            tool_name="crm_write",
            args_preview={"id": i},
            task_token=f"tok-{i}",
        )
        res = mgr.decide(tenant_id=tid, owner_id=owner, approval_id=rec.approval_id, approved=True)
        assert res["ok"] is True
        assert res["tool_trust"]["streak"] == i + 1

    assert mgr.is_tool_trusted(tenant_id=tid, tool_name="crm_write") is True
    assert len(backend.approval_gate.completed) == 3

    # Revoke resets immediately
    mgr.revoke_tool_trust(tenant_id=tid, tool_name="crm_write")
    assert mgr.is_tool_trusted(tenant_id=tid, tool_name="crm_write") is False

    # Scheduler quota
    sched = ScheduleManager(state=backend.state, crypto=backend.crypto, scheduler=backend.scheduler)
    policy = TierPolicy(max_active_schedules=1)
    w = sched.create(
        tenant_id=tid,
        owner_id=owner,
        schedule_expression="at(2026-12-20T10:00:00)",
        prompt="Follow up",
        policy=policy,
    )
    assert backend.scheduler.schedules[w.schedule_name]["one_shot"] is True
    with pytest.raises(ScheduleLimitError):
        sched.create(
            tenant_id=tid,
            owner_id=owner,
            schedule_expression="rate(1 day)",
            prompt="Second",
            policy=policy,
        )
    assert sched.delete(tenant_id=tid, owner_id=owner, schedule_id=w.schedule_id) is True
    assert w.schedule_name not in backend.scheduler.schedules


def test_agent_loop_end_to_end() -> None:
    backend = LocalBackend()
    owner = "alice@example.com"
    tid = tenant_id_for_owner(owner)

    tools = [
        ToolSpec(
            name="big_fetch",
            description="Returns >4KB",
            handler=lambda args: "Z" * 5000,
        ),
        ToolSpec(
            name="crm_write",
            description="External write",
            handler=lambda args: "updated",
            is_external=True,
            is_write=True,
        ),
    ]

    model = _ScriptedModel(
        [
            ModelResponse(tool_calls=[ToolCall(name="big_fetch")]),
            ModelResponse(text="Fetched and offloaded."),
        ]
    )
    loop = AgentLoop(
        blobs=backend.blobs,
        state=backend.state,
        crypto=backend.crypto,
        approval_gate=backend.approval_gate,
        model=model,
        base_system_prompt="Be helpful.",
        tools=tools,
    )
    res = loop.run_wake(
        owner_id=owner, actor_id=owner, thread_id="t1", user_message="Fetch big data"
    )
    assert res.status == "completed"
    assert len(res.offloaded_paths) == 1

    # Pause for approval on external write
    pause_loop = AgentLoop(
        blobs=backend.blobs,
        state=backend.state,
        crypto=backend.crypto,
        approval_gate=backend.approval_gate,
        model=_ScriptedModel([ModelResponse(tool_calls=[ToolCall(name="crm_write", arguments={"x": 1})])]),
        base_system_prompt="Be helpful.",
        tools=tools,
    )
    paused = pause_loop.run_wake(
        owner_id=owner, actor_id=owner, thread_id="t2", user_message="Update CRM"
    )
    assert paused.status == "paused_for_approval"
    assert paused.pending_approval is not None
    assert paused.pending_approval.tenant_id == tid
