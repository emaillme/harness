# emaillme-harness

**A zero-idle-cost, multi-tenant serverless AI agent harness.**

Extracted directly from production [emaillme.com](https://emaillme.com), `emaillme-harness` provides the security, state, context-compilation, approval, and scheduling primitives needed to run per-user AI agents on serverless compute (AWS Lambda + DynamoDB + S3 + KMS + Step Functions + EventBridge Scheduler)—with **$0 idle cost per user** and **structural multi-party isolation**.

- **AWS-native primary backend** (`pip install "emaillme-harness[aws]"`), battle-tested on single-table DynamoDB, S3, KMS envelope encryption, pause-only Step Functions, and EventBridge Scheduler.
- **Pluggable by design:** All storage, encryption, approval, and scheduling layers sit behind 4 small Python `Protocol`s ([`protocols.py`](src/emaillme_harness/protocols.py)), with a zero-dependency **`LocalBackend`** included for 60-second local demos and fast unit tests.
- **Channel & model agnostic:** Bring any trigger (HTTP webhook, Slack, SMS, WhatsApp, email, queue) and any LLM provider (OpenAI, Anthropic, OpenRouter, Bedrock).

---

## Why serverless per-user agents?

Most agent frameworks assume a long-lived container or daemon per user. That works for a handful of internal bots, but falls apart at consumer or SMB SaaS scale where 99% of tenants are idle at any given second.

`emaillme-harness` flips the model: **stateless compute wakes on demand**, hydrates only the exact context allowed for the current actor, runs a bounded turn loop, spills large tool outputs to encrypted scratch space, pauses durably on human approval without holding a running container, and goes back to zero.

```mermaid
flowchart TB
  subgraph triggers [Wake Triggers]
    EV["Webhook / Queue / Chat / Email"]
    SCHED["EventBridge Scheduler\n(Reminders / Follow-ups / Dreaming)"]
  end

  subgraph compute [Stateless Serverless Wake - AWS Lambda]
    POLICY["resolve_actor_mode() + TierPolicy"]
    COMP["ContextCompiler\n4-Layer KV-Cache Prompt"]
    LOOP["AgentLoop + before_tool / offload_tool_output"]
  end

  subgraph state [Per-Tenant Sealed State - KMS AES-256-GCM]
    DDB[("DynamoDB Single Table\nsess# · aprv# · ws# · sched# · dek#")]
    S3[("S3 SealedWorkspace\nworkspaces/<tenant>/")]
  end

  subgraph pause [Pause-Only Human-in-the-Loop]
    SFN["Step Functions Standard\nwaitForTaskToken ($0 while waiting)"]
  end

  EV --> POLICY
  SCHED --> POLICY
  POLICY --> COMP --> LOOP
  LOOP <--> DDB
  LOOP <--> S3
  LOOP -->|REQUIRE_APPROVAL| SFN
  SFN -.->|Resume on approve/reject| POLICY
```

---

## Core primitives

| Module | What it gives you |
| --- | --- |
| [`policy.py`](src/emaillme_harness/policy.py) | Declarative `TierPolicy` quotas and deterministic `ActorMode` classification (`OWNER_PRIVATE`, `OWNER_GROUP`, `GUEST_ON_THREAD`, `UNTRUSTED_GROUP`). |
| [`workspace.py`](src/emaillme_harness/workspace.py) | `SealedWorkspace`: per-tenant virtual filesystem (`PROFILE.md`, `MEMORY.md`, `skills/`, `files/`, `scratch/`, `plans/`), AES-256-GCM encrypted with per-owner DEKs and path-bound AAD, path traversal jail, owner-only write guards, and storage quotas. |
| [`session.py`](src/emaillme_harness/session.py) | `SessionLog`: append-only, envelope-encrypted event log decoupled from the LLM context window. |
| [`skills.py`](src/emaillme_harness/skills.py) | Progressive-disclosure YAML frontmatter parser and deterministic skills index for `skills/*.md`. |
| [`compiler.py`](src/emaillme_harness/compiler.py) | 4-layer KV-cache-friendly `ContextCompiler`: Static (L0) → Tenant `PROFILE.md` + Skills index (L1) → Append-only Session (L2) → Volatile tail with untrusted `MEMORY.md` + UTC timestamp (L3). |
| [`middleware.py`](src/emaillme_harness/middleware.py) | Deterministic `evaluate_tool_call` (`ALLOW` / `DENY` / `REQUIRE_APPROVAL`) and `offload_tool_output` (>4 KB spilled to `scratch/` with head/tail preview). |
| [`approvals.py`](src/emaillme_harness/approvals.py) | `ApprovalManager`: mid-loop pause/resume records with sealed task tokens + **earned tool-approval trust** (auto-promotes after 3 consecutive clean owner approvals; resets immediately on rejection; never overrides group/guest/injection modes). |
| [`scheduler.py`](src/emaillme_harness/scheduler.py) | `ScheduleManager`: per-tenant scheduled wakeups (`reminder`, `followup`, `dream`) with encrypted prompts and tier limits. |
| [`loop.py`](src/emaillme_harness/loop.py) | Minimal, model-agnostic `AgentLoop` wiring all primitives into a bounded stateless wake. |

---

## Multi-party security model (`ActorMode`)

When multiple people participate in a thread bound to one tenant, isolation is enforced **structurally in code**—never delegated to prompt instructions alone:

| `ActorMode` | Context loaded | Tool policy (`evaluate_tool_call`) | Workspace / state writes |
| --- | --- | --- | --- |
| `OWNER_PRIVATE` | Full `PROFILE.md`, `MEMORY.md` (untrusted block), `skills/` | All enabled tools; earned trust applies to external writes | Full owner writes |
| `OWNER_GROUP` | `PROFILE.md` + `skills/`; `MEMORY.md` omitted | External writes **always** require approval (ignores earned trust) | No automatic memory injection |
| `GUEST_ON_THREAD` | **Guest-isolated:** thread turns only. Zero `PROFILE.md`, `MEMORY.md`, `skills/`, or `files/`. | **Hard-denied:** workspace tools, external connectors, scheduler, image gen. Allowlist only. | Zero owner workspace mutation; input wrapped as untrusted data |
| `UNTRUSTED_GROUP` | `PROFILE.md` only | External connectors & workspace/schedule writes hard-denied | Restricted |

---

## 60-second local quickstart (no AWS account needed)

```bash
pip install emaillme-harness
# or from source:
git clone https://github.com/emaillme/harness.git
cd harness
pip install -e ".[dev]"
python examples/quickstart_local.py
```

The quickstart runs completely locally using `LocalBackend` (in-memory stores + real AES-256-GCM encryption) and demonstrates:
1. Per-owner encrypted workspace + owner-only write guards on `PROFILE.md` and `skills/`
2. 4-layer KV-cache prompt compilation
3. Automatic >4 KB tool output offloading to `scratch/`
4. Structural `GUEST_ON_THREAD` isolation (zero profile/memory leakage, workspace tools denied)
5. Pause-for-approval on external writes + earned trust streak after 3 consecutive approvals (and why `OWNER_GROUP` still pauses)
6. Per-tenant scheduled wakeups

### Minimal code example

```python
from emaillme_harness import (
    AgentLoop,
    LocalBackend,
    ModelResponse,
    ToolSpec,
    tenant_id_for_owner,
)

backend = LocalBackend()
owner = "alice@example.com"
tid = tenant_id_for_owner(owner)

class EchoModel:
    def complete(self, *, system_prompt, messages, tools):
        return ModelResponse(text=f"Received {len(messages)} message(s).")

loop = AgentLoop(
    blobs=backend.blobs,
    state=backend.state,
    crypto=backend.crypto,
    approval_gate=backend.approval_gate,
    model=EchoModel(),
    base_system_prompt="You are a concise, helpful assistant.",
    tools=[
        ToolSpec(
            name="crm_update",
            description="Update a CRM record",
            handler=lambda args: f"Updated {args}",
            is_external=True,
            is_write=True,
        )
    ],
)

# Seed owner profile (only caller="owner" can write PROFILE.md or skills/)
ws = loop.workspace_for(tenant_id=tid, owner_id=owner)
ws.write_text("PROFILE.md", "Prefer bullet points and Pacific Time.", caller="owner")

res = loop.run_wake(
    owner_id=owner,
    actor_id=owner,
    thread_id="thread-1",
    user_message="Summarize my day.",
)
print(res.status, res.reply, res.compiled.loaded_profile)
```

---

## Deploying on AWS (Production)

Install with the AWS extra:

```bash
pip install "emaillme-harness[aws]"
```

Wire the AWS-native backend in your Lambda handler:

```python
import os
import boto3
from emaillme_harness.backends.aws import (
    AwsBackend,
    DynamoDBStateStore,
    EventBridgeScheduler,
    KmsEnvelopeCrypto,
    S3BlobStore,
    StepFunctionsApprovalGate,
)

ddb_table = boto3.resource("dynamodb").Table(os.environ["HARNESS_TABLE_NAME"])
s3 = boto3.client("s3")
sfn = boto3.client("stepfunctions")
eb_scheduler = boto3.client("scheduler")

backend = AwsBackend(
    blobs=S3BlobStore(s3_client=s3, bucket=os.environ["HARNESS_WORKSPACE_BUCKET"]),
    state=DynamoDBStateStore(table=ddb_table),
    crypto=KmsEnvelopeCrypto(table=ddb_table, kms_key_arn=os.environ["HARNESS_KMS_KEY_ARN"]),
    approval_gate=StepFunctionsApprovalGate(
        sfn_client=sfn,
        state_machine_arn=os.environ["HARNESS_APPROVAL_SM_ARN"],
    ),
    scheduler=EventBridgeScheduler(
        scheduler_client=eb_scheduler,
        group_name=os.environ["HARNESS_SCHEDULER_GROUP"],
        target_queue_arn=os.environ["HARNESS_WAKE_QUEUE_ARN"],
        target_role_arn=os.environ["HARNESS_SCHEDULER_ROLE_ARN"],
    ),
)

# At the start of every Lambda invocation, clear the in-memory DEK cache:
backend.crypto.clear_key_cache()
```

For full step-by-step AWS setup—including DynamoDB schema, S3 lifecycle rules, KMS key policy, Step Functions ASL JSON, EventBridge Scheduler configuration, least-privilege IAM policies, staged rollout, smoke tests, and cost breakdown—see **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

---

## Targeting other clouds or databases

Want to run on Cloudflare (R2 + D1 + Workflows), GCP (GCS + Firestore + KMS + Cloud Tasks), or Postgres? Implement the 4 small structural protocols in [`protocols.py`](src/emaillme_harness/protocols.py). See **[docs/CUSTOM_BACKENDS.md](docs/CUSTOM_BACKENDS.md)**.

---

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests examples
```

## License

MIT — see [LICENSE](LICENSE).
