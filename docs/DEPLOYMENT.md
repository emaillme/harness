# AWS Production Deployment Guide

This guide walks through deploying `emaillme-harness` on AWS with **zero idle cost per tenant**, **per-owner KMS envelope encryption**, **least-privilege IAM**, and **staged rollout**.

All resource definitions below match the production architecture running on [emaillme.com](https://emaillme.com).

---

## 1. AWS Resources Overview

| AWS Service | Role in Harness | Idle Cost |
| --- | --- | --- |
| **DynamoDB** (On-Demand) | Single-table store for `sess#`, `aprv#`, `aprv#trust#`, `ws#`, `sched#`, and wrapped `dek#` items | \$0 (pay per request + GB-month) |
| **S3** | Per-tenant sealed workspaces under `workspaces/<tenant_id>/` | \$0 (pennies/GB) |
| **KMS** (Symmetric CMK) | Generates & unwraps per-owner 256-bit AES-GCM DEKs (never sees user plaintext) | \$1/month per CMK |
| **SQS** (+ DLQ) | Durable wake queue for inbound events, approval notifications, and scheduled wakeups | \$0 (pay per million requests) |
| **AWS Lambda** | Stateless harness worker + control-plane API (approval decisions, workspace CRUD) | \$0 when idle |
| **Step Functions** (Standard) | Pause-only `waitForTaskToken` human-in-the-loop approval state machine (up to 7 days) | \$0 while waiting (2 transitions per pause) |
| **EventBridge Scheduler** | Per-tenant one-shot (`at(...)`) and recurring (`cron(...)`) wakeups targeting SQS | \$0 (first 14M/mo free tier) |

---

## 2. DynamoDB Single-Table Schema

Create one DynamoDB table (e.g., `HarnessState`) with:
- **Billing mode:** `PAY_PER_REQUEST` (On-Demand)
- **Partition key:** `pk` (`String`)
- **Sort key:** `sk` (`String`)
- **TTL attribute:** `ttl` (enabled)
- **Point-in-Time Recovery (PITR):** Recommended for production

### Key Access Patterns

| Entity | `pk` | `sk` | TTL | Notes |
| --- | --- | --- | --- | --- |
| Per-owner wrapped DEK | `dek#<owner_hash>` | `v1` | None | KMS-wrapped 256-bit key; created once with `attribute_not_exists(pk)` |
| Workspace manifest | `ws#<tenant_id>` | `meta` | None | Advisory cache (`total_bytes`, `file_count`) |
| Session metadata | `sess#<tenant_id>#<thread_id>` | `meta` | 90 days | `status`, `last_seq`, `compaction_seq`, `sfn_exec_arn` |
| Session events | `sess#<tenant_id>#<thread_id>` | `ev#<000001>` | 90 days | Envelope-sealed (`lv1:`) payload + `scratch_ref` |
| Approval records | `aprv#<tenant_id>` | `<approval_id>` | 7 days | Sealed `args_preview` + sealed `task_token` |
| Earned tool trust | `aprv#trust#<tenant_id>` | `tool#<tool_name>` | None | `streak`, `trusted` (resets on rejection/revoke) |
| Scheduled wakeups | `sched#<tenant_id>` | `<schedule_id>` | None | Sealed `prompt`, `schedule_expression`, `eb_schedule_name` |

AWS CLI creation command:

```bash
aws dynamodb create-table \
  --table-name HarnessState \
  --attribute-definitions AttributeName=pk,AttributeType=S AttributeName=sk,AttributeType=S \
  --key-schema AttributeName=pk,KeyType=HASH AttributeName=sk,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST

aws dynamodb update-time-to-live \
  --table-name HarnessState \
  --time-to-live-specification "Enabled=true,AttributeName=ttl"
```

---

## 3. S3 Workspace Bucket

Create a private, versioned S3 bucket for per-tenant sealed workspaces:
- **Block Public Access:** `BLOCK_ALL`
- **Enforce SSL:** Bucket policy denying `aws:SecureTransport = false`
- **Versioning:** Enabled (protects `PROFILE.md` and `skills/` from accidental overwrites)
- **Removal Policy:** `RETAIN`
- **Lifecycle rules:**
  1. Expire noncurrent versions under `workspaces/` after **90 days**.
  2. Optionally expire `scratch/` objects after **30 days** (offloaded >4 KB tool outputs).

Every object is encrypted client-side in Python (`LV1B` + 12-byte nonce + AES-256-GCM ciphertext with AAD `f"{owner_hash}|ws:{rel_path}"`) *before* `PutObject`, so S3 never stores plaintext.

---

## 4. KMS Key (Envelope Encryption)

Create a single symmetric AWS KMS CMK (`SYMMETRIC_DEFAULT`) with key rotation enabled:

```bash
aws kms create-key --description "emaillme-harness per-owner DEK wrapping key"
aws kms enable-key-rotation --key-id <KEY_ID>
```

How `KmsEnvelopeCrypto` uses it:
1. On a tenant's first write, `kms:GenerateDataKey` creates a unique 256-bit AES key with EncryptionContext `{"app": "<app_name>", "purpose": "user-data-key", "owner": "<owner_hash>"}`.
2. Only the KMS-wrapped `CiphertextBlob` is stored in DynamoDB (`dek#<owner_hash>`).
3. On subsequent wakes, `kms:Decrypt` unwraps the DEK once into memory for the duration of that Lambda invocation.
4. **Important:** Call `backend.crypto.clear_key_cache()` at the start of every Lambda handler invocation so plaintext keys never linger across warm container reuses for different tenants.

---

## 5. Pause-Only Step Functions Approval State Machine

Deploy a **Standard** Step Functions state machine (`harness-approvals-prod`). Standard workflows support `waitForTaskToken` pauses up to 1 year (we set `TimeoutSeconds: 604800` = 7 days) and charge **$0 while paused**.

Save as `approval_state_machine.asl.json` (replace `${WAKE_QUEUE_URL}` and `${WORKER_LAMBDA_ARN}`):

```json
{
  "Comment": "Pause-only human-in-the-loop approval state machine for emaillme-harness",
  "StartAt": "WaitForHumanApproval",
  "States": {
    "WaitForHumanApproval": {
      "Type": "Task",
      "Resource": "arn:aws:states:::sqs:sendMessage.waitForTaskToken",
      "TimeoutSeconds": 604800,
      "Parameters": {
        "QueueUrl": "${WAKE_QUEUE_URL}",
        "MessageBody": {
          "mode": "approval_notify",
          "taskToken.$": "$$.Task.Token",
          "payload.$": "$"
        }
      },
      "ResultPath": "$.decision",
      "Next": "ResumeWorker"
    },
    "ResumeWorker": {
      "Type": "Task",
      "Resource": "arn:aws:states:::lambda:invoke",
      "Parameters": {
        "FunctionName": "${WORKER_LAMBDA_ARN}",
        "Payload": {
          "mode": "resume",
          "tenant_id.$": "$.tenant_id",
          "owner_email.$": "$.owner_email",
          "thread_id.$": "$.thread_id",
          "approval_id.$": "$.approval_id",
          "decision.$": "$.decision"
        }
      },
      "End": true
    }
  }
}
```

### Flow
1. During a wake, `evaluate_tool_call` returns `REQUIRE_APPROVAL`.
2. Worker calls `ApprovalManager.start_pause(...)` → Step Functions starts execution and sends `{mode: "approval_notify", taskToken, payload}` to your SQS wake queue.
3. Worker consumes `approval_notify`, seals `taskToken` into DynamoDB via `ApprovalManager.record_request(...)`, and notifies the human owner (UI, Slack, email, webhook).
4. Hours or days later, the owner clicks Approve/Reject → your API Lambda calls `ApprovalManager.decide(...)` → calls `states:SendTaskSuccess` (or `SendTaskFailure`) with the unsealed `taskToken`.
5. Step Functions invokes `ResumeWorker` with `{mode: "resume", ...}` and the agent continues cleanly from `SessionLog`.

---

## 6. EventBridge Scheduler (Proactive Wakeups)

1. Create a dedicated Schedule Group:
   ```bash
   aws scheduler create-schedule-group --name harness-prod
   ```
2. Create an IAM role `HarnessSchedulerTargetRole` trusted by `scheduler.amazonaws.com` with **only** `sqs:SendMessage` on your wake queue ARN.
3. Configure `EventBridgeScheduler` with `group_name`, `target_queue_arn`, and `target_role_arn`. One-shot schedules (`at(...)`) automatically set `ActionAfterCompletion="DELETE"`.

---

## 7. Least-Privilege IAM Policies

### Worker Lambda Role

Grant only the exact prefixes and actions required:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "HarnessWorkspaceObjects",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::${WORKSPACE_BUCKET}/workspaces/*"
    },
    {
      "Sid": "HarnessWorkspaceList",
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::${WORKSPACE_BUCKET}",
      "Condition": {
        "StringLike": { "s3:prefix": ["workspaces/*"] }
      }
    },
    {
      "Sid": "HarnessStateTable",
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:Query"
      ],
      "Resource": "${STATE_TABLE_ARN}",
      "Condition": {
        "ForAllValues:StringLike": {
          "dynamodb:LeadingKeys": ["dek#*", "sess#*", "aprv#*", "ws#*", "sched#*"]
        }
      }
    },
    {
      "Sid": "HarnessKmsEnvelope",
      "Effect": "Allow",
      "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
      "Resource": "${KMS_KEY_ARN}"
    },
    {
      "Sid": "StartHarnessApproval",
      "Effect": "Allow",
      "Action": ["states:StartExecution"],
      "Resource": "${APPROVAL_SM_ARN}"
    },
    {
      "Sid": "ManageHarnessSchedules",
      "Effect": "Allow",
      "Action": [
        "scheduler:CreateSchedule",
        "scheduler:DeleteSchedule",
        "scheduler:GetSchedule",
        "scheduler:ListSchedules"
      ],
      "Resource": "arn:aws:scheduler:${REGION}:${ACCOUNT_ID}:schedule/harness-prod/*"
    },
    {
      "Sid": "PassSchedulerTargetRole",
      "Effect": "Allow",
      "Action": ["iam:PassRole"],
      "Resource": "${SCHEDULER_TARGET_ROLE_ARN}",
      "Condition": {
        "StringEquals": { "iam:PassedToService": "scheduler.amazonaws.com" }
      }
    }
  ]
}
```

### Control-Plane / API Lambda Role (Human Approvals & Workspace UI)

Use the same S3, DynamoDB (`LeadingKeys`), KMS, and Scheduler statements, plus:

```json
{
  "Sid": "DecideHarnessApproval",
  "Effect": "Allow",
  "Action": ["states:SendTaskSuccess", "states:SendTaskFailure"],
  "Resource": "${APPROVAL_SM_ARN}"
}
```

> **Security note:** If you also run a code-execution Sandbox Lambda, keep its IAM role at **zero AWS permissions** (no DynamoDB, no S3, no KMS). Sync only explicitly authorized files into the sandbox payload.

---

## 8. Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `HARNESS_TABLE_NAME` | Yes | DynamoDB single-table name |
| `HARNESS_WORKSPACE_BUCKET` | Yes | S3 workspace bucket name |
| `HARNESS_KMS_KEY_ARN` | Yes | KMS CMK ARN for per-owner DEK wrapping |
| `HARNESS_APPROVAL_SM_ARN` | Phase 2+ | Step Functions approval state machine ARN |
| `HARNESS_SCHEDULER_GROUP` | Phase 3+ | EventBridge Scheduler group name |
| `HARNESS_WAKE_QUEUE_ARN` | Phase 3+ | SQS wake queue ARN |
| `HARNESS_SCHEDULER_ROLE_ARN` | Phase 3+ | IAM role ARN assumed by EventBridge Scheduler |

---

## 9. Recommended Staged Rollout

Roll out in three independent phases behind feature flags (staging first, then prod):

1. **Phase 1 — Sealed Workspace & SessionLog:** Provision DynamoDB + S3 + KMS. Deploy code with `HARNESS_ENABLED=true`. Verify `PROFILE.md` and `sess#` items are encrypted at rest.
2. **Phase 2 — Pause-Only Approvals:** Provision the Step Functions state machine and wire `ApprovalManager.decide()` into your UI/API.
3. **Phase 3 — Proactive Scheduler:** Provision the EventBridge Schedule Group + target role and enable `ScheduleManager`.

---

## 10. Post-Deploy Smoke Checks

1. **Ciphertext verification (S3):** Write `PROFILE.md` for a test tenant via `SealedWorkspace.write_text(..., caller="owner")`. Download the raw object from `s3://<bucket>/workspaces/<tenant_id>/PROFILE.md` and confirm:
   - The first 4 bytes are `LV1B`
   - No plaintext from `PROFILE.md` appears anywhere in the object bytes
2. **Ciphertext verification (DynamoDB):** Inspect a `sess#` event item and confirm `payload` starts with `lv1:` and contains no plaintext.
3. **Guest isolation check:** Trigger a wake with `actor_id != owner_id` on an existing thread and verify `compiled.loaded_profile is False`, `compiled.loaded_memory is False`, and `ws_read` returns `PolicyDecision.DENY`.
4. **Queue health:** Confirm SQS DLQ depth remains `0` and CloudWatch logs show zero `AccessDenied` or `InvalidTag` errors.

---

## 11. Rollback

- **Instant app rollback:** Flip your `HARNESS_ENABLED` flag to `false` or shift your Lambda `live` alias back to the previous published version.
- **Infra safety:** Because the S3 workspace bucket uses `RETAIN` and DynamoDB uses single-table key prefixes (`sess#`, `aprv#`, `ws#`, `sched#`), disabling any phase preserves all tenant data cleanly without destructive migrations.
