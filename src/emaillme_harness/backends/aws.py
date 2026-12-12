"""AWS-native serverless backend (S3, DynamoDB, KMS, Step Functions, EventBridge Scheduler).

Requires the ``aws`` extra (``pip install emaillme-harness[aws]``).

Wire format matches production ``emaillme`` single-table DynamoDB and S3 layouts:
- DynamoDB single-table keys: ``pk`` (String), ``sk`` (String), optional ``ttl`` (Number)
- Per-owner KMS DEK items: ``pk = dek#<owner_hash>``, ``sk = v1``
- Sealed JSON fields: ``lv1:<base64(nonce + AES-256-GCM ciphertext)>``
- Sealed binary S3 objects: ``LV1B + nonce(12) + AES-256-GCM ciphertext``
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from emaillme_harness.protocols import BlobObject

SEAL_PREFIX = "lv1:"
SEALED_BINARY_MAGIC = b"LV1B"
DEFAULT_DEK_CACHE_MAX_ENTRIES = 256
DEFAULT_DEK_CACHE_TTL_SECONDS = 300.0


def _require_boto3() -> tuple[Any, Any, Any]:
    try:
        import boto3
        from boto3.dynamodb.conditions import Key
        from botocore.exceptions import ClientError
    except ImportError as exc:
        raise ImportError(
            "AWS backend requires boto3. Install with: pip install 'emaillme-harness[aws]'"
        ) from exc
    return boto3, Key, ClientError


def owner_hash(owner_id: str) -> str:
    return hashlib.sha256((owner_id or "").strip().lower().encode("utf-8")).hexdigest()[:32]


class S3BlobStore:
    """Amazon S3 implementation of :class:`~emaillme_harness.protocols.BlobStore`."""

    def __init__(self, *, s3_client: Any, bucket: str) -> None:
        self._s3 = s3_client
        self._bucket = bucket

    def get_bytes(self, key: str) -> bytes | None:
        _, _, ClientError = _require_boto3()
        try:
            resp = self._s3.get_object(Bucket=self._bucket, Key=key)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in {"NoSuchKey", "404", "NotFound"}:
                return None
            raise
        return bytes(resp["Body"].read())

    def put_bytes(
        self, key: str, data: bytes, *, content_type: str = "application/octet-stream"
    ) -> None:
        self._s3.put_object(
            Bucket=self._bucket,
            Key=key,
            Body=data,
            ContentType=content_type,
        )

    def delete(self, key: str) -> None:
        self._s3.delete_object(Bucket=self._bucket, Key=key)

    def list_prefix(self, prefix: str) -> list[BlobObject]:
        out: list[BlobObject] = []
        token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"Bucket": self._bucket, "Prefix": prefix}
            if token:
                kwargs["ContinuationToken"] = token
            resp = self._s3.list_objects_v2(**kwargs)
            for obj in resp.get("Contents") or []:
                k = str(obj.get("Key") or "")
                if not k:
                    continue
                lm = obj.get("LastModified")
                out.append(
                    BlobObject(
                        key=k,
                        size_bytes=int(obj.get("Size") or 0),
                        last_modified=lm.isoformat() if hasattr(lm, "isoformat") else str(lm or ""),
                    )
                )
            if not resp.get("IsTruncated"):
                break
            token = resp.get("NextContinuationToken")
        out.sort(key=lambda o: o.key)
        return out


class DynamoDBStateStore:
    """Amazon DynamoDB single-table implementation of :class:`~emaillme_harness.protocols.StateStore`."""

    def __init__(self, *, table: Any) -> None:
        self._table = table

    @property
    def table(self) -> Any:
        return self._table

    def get_item(self, pk: str, sk: str) -> dict[str, Any] | None:
        resp = self._table.get_item(Key={"pk": pk, "sk": sk})
        item = resp.get("Item")
        return dict(item) if item is not None else None

    def put_item(self, item: dict[str, Any], *, if_not_exists: bool = False) -> bool:
        _, _, ClientError = _require_boto3()
        kwargs: dict[str, Any] = {"Item": item}
        if if_not_exists:
            kwargs["ConditionExpression"] = "attribute_not_exists(pk)"
        try:
            self._table.put_item(**kwargs)
            return True
        except ClientError as exc:
            if if_not_exists and exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def update_fields(
        self,
        pk: str,
        sk: str,
        fields: dict[str, Any],
        *,
        expected_fields: dict[str, Any] | None = None,
    ) -> bool:
        if not fields:
            return True
        _, _, ClientError = _require_boto3()
        expr_parts: list[str] = []
        names: dict[str, str] = {}
        values: dict[str, Any] = {}
        for idx, (k, v) in enumerate(fields.items()):
            nk = f"#f{idx}"
            vk = f":v{idx}"
            expr_parts.append(f"{nk} = {vk}")
            names[nk] = k
            values[vk] = v
        kwargs: dict[str, Any] = {
            "Key": {"pk": pk, "sk": sk},
            "UpdateExpression": "SET " + ", ".join(expr_parts),
            "ExpressionAttributeNames": names,
            "ExpressionAttributeValues": values,
        }
        if expected_fields is not None:
            cond_parts = ["attribute_exists(pk)"]
            for idx, (ck, cv) in enumerate(expected_fields.items()):
                cnk = f"#c{idx}"
                cvk = f":cv{idx}"
                cond_parts.append(f"{cnk} = {cvk}")
                names[cnk] = ck
                values[cvk] = cv
            kwargs["ConditionExpression"] = " AND ".join(cond_parts)
        try:
            self._table.update_item(**kwargs)
            return True
        except ClientError as exc:
            if (
                expected_fields is not None
                and exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"
            ):
                return False
            raise

    def delete_item(self, pk: str, sk: str) -> None:
        self._table.delete_item(Key={"pk": pk, "sk": sk})

    def query_pk(
        self,
        pk: str,
        *,
        sk_prefix: str = "",
        ascending: bool = True,
    ) -> list[dict[str, Any]]:
        _, Key, _ = _require_boto3()
        cond = Key("pk").eq(pk)
        if sk_prefix:
            cond = cond & Key("sk").begins_with(sk_prefix)
        items: list[dict[str, Any]] = []
        last_key: Any = None
        while True:
            kwargs: dict[str, Any] = {
                "KeyConditionExpression": cond,
                "ScanIndexForward": ascending,
            }
            if last_key is not None:
                kwargs["ExclusiveStartKey"] = last_key
            resp = self._table.query(**kwargs)
            items.extend(resp.get("Items") or [])
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                break
        return items


class KmsEnvelopeCrypto:
    """AWS KMS envelope encryption with per-owner bounded-TTL/LRU cached 256-bit AES-GCM DEKs.

    Call :meth:`clear_key_cache` at the end of each Lambda invocation (automatically
    invoked by :meth:`~emaillme_harness.loop.AgentLoop.run_wake`) so plaintext keys
    never outlive a single request.
    """

    def __init__(
        self,
        *,
        table: Any,
        kms_key_arn: str,
        kms_client: Any | None = None,
        app_name: str = "emaillme",
        region_name: str | None = None,
        max_cache_entries: int = DEFAULT_DEK_CACHE_MAX_ENTRIES,
        cache_ttl_seconds: float = DEFAULT_DEK_CACHE_TTL_SECONDS,
    ) -> None:
        self._table = table
        self._kms_key_arn = kms_key_arn
        self._kms_client = kms_client
        self._app_name = app_name
        self._region_name = (
            region_name
            or os.environ.get("AWS_REGION")
            or os.environ.get("AWS_DEFAULT_REGION")
            or "us-east-1"
        )
        self._max_cache_entries = max(1, int(max_cache_entries))
        self._cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self._key_cache: OrderedDict[str, tuple[bytes, float]] = OrderedDict()

    def _kms(self) -> Any:
        if self._kms_client is None:
            boto3, _, _ = _require_boto3()
            self._kms_client = boto3.client("kms", region_name=self._region_name)
        return self._kms_client

    def clear_key_cache(self) -> None:
        self._key_cache.clear()

    def _cache_get(self, owner: str) -> bytes | None:
        entry = self._key_cache.get(owner)
        if entry is None:
            return None
        dek, cached_at = entry
        if self._cache_ttl_seconds > 0 and (time.monotonic() - cached_at) > self._cache_ttl_seconds:
            self._key_cache.pop(owner, None)
            return None
        self._key_cache.move_to_end(owner)
        return dek

    def _cache_put(self, owner: str, dek: bytes) -> None:
        self._key_cache[owner] = (dek, time.monotonic())
        self._key_cache.move_to_end(owner)
        while len(self._key_cache) > self._max_cache_entries:
            self._key_cache.popitem(last=False)

    def _context(self, owner: str) -> dict[str, str]:
        return {"app": self._app_name, "purpose": "user-data-key", "owner": owner}

    def user_key(self, owner_id: str) -> tuple[str, bytes]:
        """Return ``(owner_hash, plaintext_dek)``, generating and storing it once in DynamoDB."""
        _, _, ClientError = _require_boto3()
        owner = owner_hash(owner_id)
        cached = self._cache_get(owner)
        if cached is not None:
            return owner, cached
        item_key = {"pk": f"dek#{owner}", "sk": "v1"}
        item = self._table.get_item(Key=item_key).get("Item")
        if item is None:
            resp = self._kms().generate_data_key(
                KeyId=self._kms_key_arn,
                KeySpec="AES_256",
                EncryptionContext=self._context(owner),
            )
            try:
                self._table.put_item(
                    Item={
                        **item_key,
                        "wrapped": resp["CiphertextBlob"],
                        "key_arn": resp["KeyId"],
                        "v": 1,
                    },
                    ConditionExpression="attribute_not_exists(pk)",
                )
                self._cache_put(owner, resp["Plaintext"])
                return owner, resp["Plaintext"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
                    raise
                item = self._table.get_item(Key=item_key, ConsistentRead=True)["Item"]
        wrapped = item["wrapped"]
        blob = bytes(wrapped.value if hasattr(wrapped, "value") else wrapped)
        plain = self._kms().decrypt(
            CiphertextBlob=blob,
            KeyId=self._kms_key_arn,
            EncryptionContext=self._context(owner),
        )["Plaintext"]
        self._cache_put(owner, plain)
        return owner, plain

    def seal_json(self, owner_id: str, field: str, value: Any) -> str:
        owner, dek = self.user_key(owner_id)
        nonce = os.urandom(12)
        data = json.dumps(value, separators=(",", ":"), default=str).encode("utf-8")
        ct = AESGCM(dek).encrypt(nonce, data, f"{owner}|{field}".encode())
        return SEAL_PREFIX + base64.b64encode(nonce + ct).decode("ascii")

    def open_json(self, owner_id: str, field: str, sealed: str) -> Any:
        if not self.is_sealed(sealed):
            raise ValueError("not_sealed")
        owner, dek = self.user_key(owner_id)
        raw = base64.b64decode(sealed[len(SEAL_PREFIX) :])
        plain = AESGCM(dek).decrypt(raw[:12], raw[12:], f"{owner}|{field}".encode())
        return json.loads(plain)

    def is_sealed(self, value: Any) -> bool:
        return isinstance(value, str) and value.startswith(SEAL_PREFIX)

    def seal_bytes(self, owner_id: str, path: str, payload: bytes) -> bytes:
        owner, dek = self.user_key(owner_id)
        nonce = os.urandom(12)
        aad = f"{owner}|ws:{path}".encode()
        ct = AESGCM(dek).encrypt(nonce, payload, aad)
        return SEALED_BINARY_MAGIC + nonce + ct

    def open_bytes(self, owner_id: str, path: str, sealed: bytes) -> bytes:
        if not sealed.startswith(SEALED_BINARY_MAGIC) or len(sealed) < len(SEALED_BINARY_MAGIC) + 28:
            raise ValueError("corrupt_sealed_workspace_object")
        owner, dek = self.user_key(owner_id)
        body = sealed[len(SEALED_BINARY_MAGIC) :]
        nonce, ct = body[:12], body[12:]
        aad = f"{owner}|ws:{path}".encode()
        return AESGCM(dek).decrypt(nonce, ct, aad)


class StepFunctionsApprovalGate:
    """AWS Step Functions Standard (``waitForTaskToken``) pause-only approval gate."""

    def __init__(self, *, sfn_client: Any, state_machine_arn: str) -> None:
        self._sfn = sfn_client
        self._state_machine_arn = state_machine_arn

    def start_pause(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        thread_id: str,
        approval_id: str,
        tool_name: str,
    ) -> str:
        payload = {
            "mode": "await_approval",
            "tenant_id": tenant_id,
            "owner_email": owner_id.strip().lower(),
            "thread_id": thread_id,
            "approval_id": approval_id,
            "tool_name": tool_name,
        }
        resp = self._sfn.start_execution(
            stateMachineArn=self._state_machine_arn,
            name=f"aprv-{approval_id}",
            input=json.dumps(payload, separators=(",", ":")),
        )
        return str(resp.get("executionArn") or "")

    def complete_pause(
        self,
        *,
        task_token: str,
        approved: bool,
        payload: dict[str, Any],
    ) -> None:
        if approved:
            self._sfn.send_task_success(
                taskToken=task_token,
                output=json.dumps(payload, separators=(",", ":")),
            )
        else:
            self._sfn.send_task_failure(
                taskToken=task_token,
                error="ApprovalRejected",
                cause="Owner rejected action",
            )


class EventBridgeScheduler:
    """AWS EventBridge Scheduler backend targeting an SQS wake queue."""

    def __init__(
        self,
        *,
        scheduler_client: Any,
        group_name: str,
        target_queue_arn: str,
        target_role_arn: str,
    ) -> None:
        self._client = scheduler_client
        self._group_name = group_name
        self._target_queue_arn = target_queue_arn
        self._target_role_arn = target_role_arn

    def create_schedule(
        self,
        *,
        name: str,
        schedule_expression: str,
        payload: dict[str, Any],
        one_shot: bool = False,
    ) -> None:
        self._client.create_schedule(
            Name=name,
            GroupName=self._group_name,
            ScheduleExpression=schedule_expression,
            FlexibleTimeWindow={"Mode": "OFF"},
            ActionAfterCompletion="DELETE" if one_shot else "NONE",
            Target={
                "Arn": self._target_queue_arn,
                "RoleArn": self._target_role_arn,
                "Input": json.dumps(payload, separators=(",", ":")),
            },
        )

    def delete_schedule(self, *, name: str) -> None:
        self._client.delete_schedule(Name=name, GroupName=self._group_name)


@dataclass
class AwsBackend:
    """Convenience bundle of AWS-native backend adapters."""

    blobs: S3BlobStore
    state: DynamoDBStateStore
    crypto: KmsEnvelopeCrypto
    approval_gate: StepFunctionsApprovalGate | None = None
    scheduler: EventBridgeScheduler | None = None
