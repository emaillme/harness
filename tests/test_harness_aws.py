"""Tests for AWS-native backend adapters verifying wire-format compatibility."""

from __future__ import annotations

import io
import os
from typing import Any

from botocore.exceptions import ClientError

from emaillme_harness import ApprovalManager, ScheduleManager, SealedWorkspace, SessionLog
from emaillme_harness.backends.aws import (
    DynamoDBStateStore,
    EventBridgeScheduler,
    KmsEnvelopeCrypto,
    S3BlobStore,
    StepFunctionsApprovalGate,
)


class _FakeS3:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_object(self, *, Bucket: str, Key: str, Body: bytes, **_: Any) -> None:
        self.objects[(Bucket, Key)] = bytes(Body)

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if (Bucket, Key) not in self.objects:
            raise ClientError({"Error": {"Code": "NoSuchKey", "Message": "missing"}}, "GetObject")
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

    def delete_object(self, *, Bucket: str, Key: str) -> None:
        self.objects.pop((Bucket, Key), None)

    def list_objects_v2(self, *, Bucket: str, Prefix: str = "", **_: Any) -> dict[str, Any]:
        contents = [
            {"Key": k, "Size": len(v), "LastModified": "2026-12-12T00:00:00Z"}
            for (b, k), v in self.objects.items()
            if b == Bucket and k.startswith(Prefix)
        ]
        return {"Contents": contents, "IsTruncated": False}


class _FakeTable:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict[str, Any]] = {}

    def get_item(self, *, Key: dict[str, str], **_: Any) -> dict[str, Any]:
        item = self.items.get((Key["pk"], Key["sk"]))
        return {"Item": dict(item)} if item is not None else {}

    def put_item(self, *, Item: dict[str, Any], ConditionExpression: str = "", **_: Any) -> None:
        key = (Item["pk"], Item["sk"])
        if ConditionExpression == "attribute_not_exists(pk)" and key in self.items:
            raise ClientError(
                {"Error": {"Code": "ConditionalCheckFailedException", "Message": "exists"}},
                "PutItem",
            )
        self.items[key] = dict(Item)

    def update_item(
        self,
        *,
        Key: dict[str, str],
        ExpressionAttributeNames: dict[str, str],
        ExpressionAttributeValues: dict[str, Any],
        ConditionExpression: str = "",
        **_: Any,
    ) -> None:
        key = (Key["pk"], Key["sk"])
        if ConditionExpression:
            if "attribute_exists(pk)" in ConditionExpression and key not in self.items:
                raise ClientError(
                    {"Error": {"Code": "ConditionalCheckFailedException", "Message": "missing"}},
                    "UpdateItem",
                )
            existing = self.items.get(key) or {}
            idx = 0
            while f"#c{idx}" in ExpressionAttributeNames:
                attr = ExpressionAttributeNames[f"#c{idx}"]
                expected = ExpressionAttributeValues[f":cv{idx}"]
                if existing.get(attr) != expected:
                    raise ClientError(
                        {
                            "Error": {
                                "Code": "ConditionalCheckFailedException",
                                "Message": "mismatch",
                            }
                        },
                        "UpdateItem",
                    )
                idx += 1
        row = self.items.setdefault(key, {"pk": Key["pk"], "sk": Key["sk"]})
        idx = 0
        while f"#f{idx}" in ExpressionAttributeNames:
            row[ExpressionAttributeNames[f"#f{idx}"]] = ExpressionAttributeValues[f":v{idx}"]
            idx += 1

    def delete_item(self, *, Key: dict[str, str]) -> None:
        self.items.pop((Key["pk"], Key["sk"]), None)

    def query(self, *, KeyConditionExpression: Any, ScanIndexForward: bool = True, **_: Any) -> dict[str, Any]:
        # Evaluate simple boto3 Key expressions used by DynamoDBStateStore.
        expr = KeyConditionExpression.get_expression()
        pk_val = None
        sk_prefix = ""
        if expr["operator"] == "AND":
            left, right = expr["values"]
            pk_val = left.get_expression()["values"][1]
            sk_prefix = right.get_expression()["values"][1]
        else:
            pk_val = expr["values"][1]
        rows = [
            dict(v)
            for (pk, sk), v in self.items.items()
            if pk == pk_val and (not sk_prefix or sk.startswith(sk_prefix))
        ]
        rows.sort(key=lambda r: r["sk"], reverse=not ScanIndexForward)
        return {"Items": rows}


class _FakeKms:
    def __init__(self) -> None:
        self._wrapped: dict[bytes, bytes] = {}

    def generate_data_key(self, *, KeyId: str, **_: Any) -> dict[str, Any]:
        plain = os.urandom(32)
        blob = b"wrapped:" + plain
        self._wrapped[blob] = plain
        return {"Plaintext": plain, "CiphertextBlob": blob, "KeyId": KeyId}

    def decrypt(self, *, CiphertextBlob: bytes, **_: Any) -> dict[str, Any]:
        return {"Plaintext": self._wrapped[CiphertextBlob]}


class _FakeSfn:
    def __init__(self) -> None:
        self.started: list[dict[str, Any]] = []
        self.success: list[dict[str, Any]] = []
        self.failure: list[dict[str, Any]] = []

    def start_execution(self, **kwargs: Any) -> dict[str, Any]:
        self.started.append(kwargs)
        return {"executionArn": f"arn:aws:states:us-east-1:123:execution:sm:{kwargs['name']}"}

    def send_task_success(self, **kwargs: Any) -> None:
        self.success.append(kwargs)

    def send_task_failure(self, **kwargs: Any) -> None:
        self.failure.append(kwargs)


class _FakeEbScheduler:
    def __init__(self) -> None:
        self.created: dict[str, dict[str, Any]] = {}

    def create_schedule(self, **kwargs: Any) -> None:
        self.created[kwargs["Name"]] = kwargs

    def delete_schedule(self, **kwargs: Any) -> None:
        self.created.pop(kwargs["Name"], None)


def test_aws_backend_roundtrip_and_wire_format() -> None:
    s3 = _FakeS3()
    table = _FakeTable()
    kms = _FakeKms()
    sfn = _FakeSfn()
    eb = _FakeEbScheduler()

    blobs = S3BlobStore(s3_client=s3, bucket="test-ws-bucket")
    state = DynamoDBStateStore(table=table)
    crypto = KmsEnvelopeCrypto(
        table=table,
        kms_key_arn="arn:aws:kms:us-east-1:123:key/test",
        kms_client=kms,
    )
    gate = StepFunctionsApprovalGate(
        sfn_client=sfn,
        state_machine_arn="arn:aws:states:us-east-1:123:stateMachine:aprv",
    )
    scheduler = EventBridgeScheduler(
        scheduler_client=eb,
        group_name="harness-test",
        target_queue_arn="arn:aws:sqs:us-east-1:123:wake",
        target_role_arn="arn:aws:iam::123:role/sched",
    )

    owner = "alice@example.com"
    tid = "u:testtenant"

    # Workspace round-trip + cache clear proves KMS decrypt works across cold wakes
    ws = SealedWorkspace(blobs=blobs, state=state, crypto=crypto, tenant_id=tid, owner_id=owner)
    ws.write_text("PROFILE.md", "AWS profile content", caller="owner")
    crypto.clear_key_cache()
    assert ws.read_text("PROFILE.md") == "AWS profile content"
    assert s3.objects[("test-ws-bucket", f"workspaces/{tid}/PROFILE.md")].startswith(b"LV1B")
    assert (f"ws#{tid}", "meta") in table.items

    # SessionLog wire format
    sess = SessionLog(state=state, crypto=crypto, tenant_id=tid, thread_id="thr1", owner_id=owner)
    sess.append_event("user_message", {"content": "hi aws"})
    assert str(table.items[(f"sess#{tid}#thr1", "ev#000001")]["payload"]).startswith("lv1:")
    assert sess.load_events()[0].payload == {"content": "hi aws"}

    # Step Functions approval pause/resume
    approvals = ApprovalManager(state=state, crypto=crypto, gate=gate)
    arn = approvals.start_pause(
        tenant_id=tid, owner_id=owner, thread_id="thr1", approval_id="a1", tool_name="crm_write"
    )
    assert arn.endswith("aprv-a1")
    approvals.record_request(
        tenant_id=tid,
        owner_id=owner,
        thread_id="thr1",
        tool_name="crm_write",
        args_preview={"deal": 1},
        task_token="sfn-tok-1",
        execution_ref=arn,
        approval_id="a1",
    )
    decision = approvals.decide(tenant_id=tid, owner_id=owner, approval_id="a1", approved=True)
    assert decision["ok"] is True
    assert len(sfn.success) == 1 and sfn.success[0]["taskToken"] == "sfn-tok-1"

    # EventBridge Scheduler
    sched = ScheduleManager(state=state, crypto=crypto, scheduler=scheduler, name_prefix="emaillme")
    wakeup = sched.create(
        tenant_id=tid,
        owner_id=owner,
        schedule_expression="cron(0 15 ? * MON-FRI *)",
        prompt="Morning briefing",
    )
    assert wakeup.schedule_name in eb.created
    assert eb.created[wakeup.schedule_name]["ActionAfterCompletion"] == "NONE"
    assert sched.delete(tenant_id=tid, owner_id=owner, schedule_id=wakeup.schedule_id) is True
    assert wakeup.schedule_name not in eb.created
